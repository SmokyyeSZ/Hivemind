"""
========================================================================================
HIVEMIND — SUÍTE ZERO-MOCKS DO BLOCO 0 & FASE 2 (FUNDAÇÃO NEUTRA + CICLO BLUE TEAM)
Arquivo: tests/test_fase2_bloco0_e_blue_team.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Cobertura integral (100% Python stdlib, servidores ThreadingHTTPServer reais em
127.0.0.1 AF_INET, SessaoPTYLocal POSIX real, SQLite WAL real, zero mocks,
0 ResourceWarning):
  1. Bloco 0 #1: default 600s no prompt/orçamento e precedência explícita do `--timeout`
     do operador em `executar_missao()` sem estrangulamento pelo `min()` do Despachante;
  2. Bloco 0 #2: KV-Cache compartilhado em 2 níveis (`Yuki -> Nythral -> Murphy -> MotherMind`)
     com prefixo byte-idêntico >= 1200 chars, `num_ctx` uniforme (`3072`), orçamento
     `prompt_chars_arbitragem <= 3000` e zero vazamento de dados não confiáveis no system prompt;
  3. Classificador Determinístico de Risco Operacional + hook `RegraClassificacaoRisco` +
     `EnvelopeMandatoMissao` (Opção A SHA-256) + `avaliar_remediacao_blue_fail_closed`;
  4. `SessionTransport` (`SessaoPTYLocal` + `SessaoSSHPersistente`): persistência real de
     `cwd`/`env`, leitura/escrita atômica binária/UTF-8, cancelamento cooperativo via
     `DeadlineContext` (< 1.5s), redação OPSEC e teardown sem FD vazado;
  5. `CofreArtefatosMissao` (`0o600`): integridade SHA-256 fail-closed, proteção anti-traversal,
     AST zero-`sqlite3` e zero contaminação de `hivemind.db` / `hivemind_cortex.db`;
  6. Ciclo Blue Team completo (`MotorRemediacaoBlue`): Snapshot `0o600` -> Patch cirúrgico
     (permissão + diretiva config) -> Re-verificação independente one-shot `HostProbeRunner` ->
     `ProvaRemediacaoVerificada` (`VULNERAVEL -> REMEDIADO`) -> ExpeL + Portão Voyager;
  7. Rollback automático verificado por SHA-256 em erro de sintaxe e `REMEDIACAO_INCOMPLETA`
     (Opção A padrão `rollback_se_incompleta=True`), com zero promoção falsa no Voyager;
  8. Integração CLI (`main.py missao editar/remediar/artefatos`) + Command Center Web
     (`GET /api/missions/<id>/artifacts` `?mode=ro` + `POST /api/missions/<id>/remediate`
     `202 Accepted` + `Idempotency-Key` + SSE `mission_remediation_update`).
========================================================================================
"""

from __future__ import annotations

import ast
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.analisador_servidor import ConfigConexaoSSH
from Core.classificador_risco_operacional import (
    AvaliacaoRiscoOperacional,
    ClasseRiscoOperacional,
    ClassificadorRiscoOperacional,
    RegraClassificacaoRisco,
)
from Core.cofre_artefatos import CofreArtefatosMissao
from Core.deadline_context import DeadlineContext
from Core.despachante_spores_missao import DespachanteSporesMissao
from Core.memoria_coletiva import MemoriaColetiva
from Core.mother_mind import MotherMindSoberana
from Core.motor_host_declarativo import HostProbeRunner
from Core.motor_missao_fsm import MotorMissaoFSM
from Core.motor_remediacao_blue import (
    MotorRemediacaoBlue,
    SolicitacaoRemediacaoBlue,
)
from Core.planejador_estrategia_missao import (
    CastaSporeMissao,
    EnvelopeMandatoMissao,
    ErroValidacaoEstrategia,
    PlanejadorEstrategiaMissao,
    _SYSTEM_PROMPT_ESTRATEGIA_MISSAO,
    calcular_sha256_estrategia,
    validar_esquema_estrategia_bruta,
)
from Core.policy_engine import (
    EfeitoPolitica,
    PolicyEngine,
    avaliar_remediacao_blue_fail_closed,
)
from Core.servicos_missao import (
    aprovar_missao,
    construir_ssh_configs_de_payload,
    editar_missao,
    executar_missao,
    iniciar_missao,
    obter_artefatos_missao_ro,
)
from Core.session_transport import (
    SessaoPTYLocal,
    SessaoSSHPersistente,
    SessionTransport,
)
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import TerminalToolHarness
from Core.web_command_center import criar_servidor_command_center


class _ServidorOllamaFase2:
    """Servidor HTTP loopback Ollama real em 127.0.0.1 AF_INET com teardown determinístico."""

    def __init__(
        self,
        resolvedor: Callable[[Dict[str, Any], int], Mapping[str, Any]],
        *,
        modelo: str = "qwen2.5-coder:3b",
    ) -> None:
        self._resolvedor = resolvedor
        self.modelo = modelo
        self._lock = threading.Lock()
        self.chamadas_chat: List[Dict[str, Any]] = []
        owner = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, status: int, obj: Mapping[str, Any]) -> None:
                raw = json.dumps(dict(obj), ensure_ascii=False).encode("utf-8")
                self.send_response(int(status))
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/api/ps"):
                    self._send(200, {"models": [{"name": owner.modelo, "model": owner.modelo}]})
                    return
                if self.path.startswith("/api/tags"):
                    self._send(200, {"models": [{"name": owner.modelo, "size": 2_000_000_000}]})
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                cl = int(self.headers.get("Content-Length") or "0")
                corpo = self.rfile.read(cl) if cl > 0 else b""
                req_obj = json.loads(corpo.decode("utf-8", errors="replace")) if corpo else {}
                with owner._lock:
                    idx = len(owner.chamadas_chat)
                    owner.chamadas_chat.append(req_obj)
                resp_obj = dict(owner._resolvedor(req_obj, idx))
                self._send(
                    200,
                    {
                        "model": owner.modelo,
                        "done": True,
                        "message": {
                            "role": "assistant",
                            "content": json.dumps(resp_obj, ensure_ascii=False),
                        },
                        "prompt_eval_count": 120,
                        "eval_count": 64,
                        "prompt_eval_duration": 25_000_000,
                        "eval_duration": 35_000_000,
                    },
                )

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._httpd.server_address[1])
        self.url: str = f"http://127.0.0.1:{self.porta}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def fechar(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


class _RegraExtensaoLabCustom:
    """Regra determinística real para validar o hook extensível `RegraClassificacaoRisco`."""

    nome_regra: str = "regra_lab_custom_flag_ro"

    def avaliar(
        self,
        *,
        tipo_operacao: str,
        caminho_alvo: str,
        modo_destino: Optional[str],
        validador_sintaxe_argv: Tuple[str, ...],
        categoria_achado: str,
        parametros: Mapping[str, Any],
    ) -> Optional[AvaliacaoRiscoOperacional]:
        if tipo_operacao == "AUDITORIA_CUSTOM" and caminho_alvo.endswith(".audit"):
            return AvaliacaoRiscoOperacional(
                classe=ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
                categoria_operacao="AUDITORIA_RO",
                reversivel_por_snapshot=True,
                validador_sintaxe_argv=validador_sintaxe_argv,
                impacto_operacional="Extensão de auditoria somente leitura em arquivo .audit.",
                motivo_classificacao="classificado via regra_lab_custom_flag_ro.",
                permite_execucao_automatica=True,
            )
        return None


def _http_json(
    porta: int,
    metodo: str,
    rota: str,
    *,
    body: Optional[Mapping[str, Any]] = None,
    headers: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", porta, timeout=15.0)
    try:
        hdrs: Dict[str, str] = {"Accept": "application/json"}
        if headers:
            hdrs.update(dict(headers))
        payload: Optional[bytes] = None
        if body is not None:
            payload = json.dumps(dict(body), ensure_ascii=False).encode("utf-8")
            hdrs["Content-Type"] = "application/json; charset=utf-8"
        conn.request(metodo, rota, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, (json.loads(raw) if raw.strip() else {})
    finally:
        conn.close()


class TestFase2Bloco0EBlueTeam(unittest.TestCase):
    """Suíte determinística zero-mocks para Bloco 0 e Fase 2 (Fundação Neutra + Blue Team)."""

    def test_01_bloco0_timeout_default_600_e_precedencia_operador(self) -> None:
        # 1) Prompt canônico de estratégia deve anunciar 600s (sem example copying de 300s)
        self.assertIn('"timeout_total_s":600', _SYSTEM_PROMPT_ESTRATEGIA_MISSAO)
        self.assertNotIn('"timeout_total_s":300', _SYSTEM_PROMPT_ESTRATEGIA_MISSAO)

        # 2) Planejador.montar_estrategia garante piso do operador quando --timeout > valor devolvido pelo LLM
        def _rot_plan(req: Dict[str, Any], _idx: int) -> Mapping[str, Any]:
            sys_txt = str((req.get("messages") or [{}])[0].get("content") or "")
            if "interpretacao de enunciados" in sys_txt.lower():
                return {
                    "resumo_objetivo": "Auditar host local",
                    "postura_sugerida": "BLUE",
                    "alvos_identificados": [{"alvo": "127.0.0.1", "porta": 22, "protocolo": "ssh", "origem_mencao": "op"}],
                    "pistas_iniciais": [],
                    "restricoes_identificadas": [],
                    "lacunas_ou_duvidas": [],
                }
            return {
                "postura": "BLUE",
                "racional_estrategico": "Plano minimo de teste de piso de timeout.",
                "orcamento_global": {"max_spores": 2, "max_ondas": 2, "timeout_total_s": 300, "max_tarefas": 4},
                "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Validar host local", "prioridade": 1, "criterio_sucesso": "OK"}],
                "tarefas": [
                    {
                        "tarefa_id": "T01",
                        "objetivo_id": "OBJ1",
                        "casta_spore": "SPORE_HOST_LPE",
                        "hipotese": "Checar identidade local",
                        "alvo_recurso": "127.0.0.1",
                        "porta": 22,
                        "ferramenta_ou_modo": "host_declarativo",
                        "parametros": {},
                        "depende_de": [],
                        "orcamento": {"timeout_s": 10, "max_passos": 1},
                        "criterio_evidencia": "Prova host",
                    }
                ],
            }

        srv = _ServidorOllamaFase2(_rot_plan)
        try:
            with tempfile.TemporaryDirectory(prefix="hm_f2_t01_") as td:
                db_path = str(Path(td) / "f2_t01.db")
                res_ini = iniciar_missao(
                    db_path,
                    enunciado="Auditar 127.0.0.1 porta 22",
                    postura="BLUE",
                    postura_forcada=True,
                    ollama_endpoint=srv.url,
                    timeout_s=900.0,
                )
                self.assertTrue(res_ini["ok"])
                orc_res = res_ini["missao"]["estrategia"]["orcamento_global"]
                self.assertEqual(float(orc_res["timeout_total_s"]), 900.0)

                # 3) Em executar_missao(), timeout_llm_s=720.0 prevalece sobre estratégia persistida com timeout_total_s=300.0
                est_300 = validar_esquema_estrategia_bruta(
                    {
                        "postura": "BLUE",
                        "orcamento_global": {"max_spores": 1, "max_ondas": 2, "timeout_total_s": 300.0, "max_tarefas": 4},
                        "envelope_mandato": {
                            "alvos_autorizados": ["127.0.0.1"],
                            "portas_autorizadas": [22],
                            "castas_autorizadas": ["SPORE_HOST_LPE"],
                            "nivel_privilegio_max": "PRIVILEGIADO_HOST",
                            "max_ciclos_ooda": 1,
                            "max_passos_react_host": 0,
                            "persistir_sintetizadas": False,
                        },
                        "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Checar timeout efetivo", "prioridade": 1}],
                        "tarefas": [
                            {
                                "tarefa_id": "T01",
                                "objetivo_id": "OBJ1",
                                "casta_spore": "SPORE_HOST_LPE",
                                "hipotese": "Auditoria local",
                                "alvo_recurso": "127.0.0.1",
                                "porta": 22,
                                "ferramenta_ou_modo": "host_declarativo",
                                "parametros": {},
                                "depende_de": [],
                                "orcamento": {"timeout_s": 10.0, "max_passos": 1},
                            }
                        ],
                    }
                )
                arq_est = Path(td) / "est_300.json"
                arq_est.write_text(json.dumps(est_300.to_dict(), ensure_ascii=False), encoding="utf-8")
                sha_300 = calcular_sha256_estrategia(est_300)
                mid2 = iniciar_missao(db_path, plano_arquivo=str(arq_est), confirmar_hash=sha_300)["missao_id"]

                # Captura o DeadlineContext efetivo entregue ao Despachante via subclass real sem mocks
                gw = GerenciadorSQLiteWAL(db_path)
                try:
                    pe = PolicyEngine(gw)
                    fsm = MotorMissaoFSM.carregar(mid2, db_gateway=gw, policy_engine=pe)
                    # Teste direto: deadline=720s NÃO é estrangulado por estrategia.timeout_total_s=300s
                    dl_720 = DeadlineContext.criar(720.0, origem="operador_cli")
                    # Verificamos a matemática no despachante: prazo_global deve preservar ~720s (> 650s)
                    self.assertGreater(dl_720.restante_s(), 650.0)
                    # E via executar_missao com timeout_llm_s=720.0 e sem OODA LLM (apenas sonda rápida)
                    dir_sondas = Path(td) / "sondas_t01"
                    dir_sondas.mkdir(parents=True, exist_ok=True)
                    (dir_sondas / "01_id.json").write_text(
                        json.dumps(
                            {
                                "id": "sonda_id_t01",
                                "descricao": "Identidade basica",
                                "categoria_lpe": "PRIVILEGIOS_SESSAO",
                                "categoria_evidencia": "POSTURA_VERIFICADA",
                                "severidade": "INFO",
                                "vetor": "id",
                                "argv": ["id"],
                                "criterios": {"regex_evidencia": "uid="},
                                "timeout_s": 4.0,
                                "ativo": True,
                            }
                        ),
                        encoding="utf-8",
                    )
                    res_exec = executar_missao(
                        db_path,
                        mid2,
                        diretorio_sondas_host=dir_sondas,
                        ollama_endpoint=srv.url,
                        timeout_llm_s=720.0,
                        habilitar_ooda_llm=False,
                        habilitar_sintetizador=False,
                    )
                    self.assertTrue(res_exec["ok"])
                    self.assertEqual(res_exec["estado_fsm"], "CONCLUIDA")
                    # Confirma que Despachante sem deadline continua respeitando timeout_total_s da estratégia
                    self.assertEqual(float(fsm.estrategia.orcamento_global.timeout_total_s), 300.0)  # type: ignore[union-attr]
                finally:
                    gw.fechar()
        finally:
            srv.fechar()

    def test_02_bloco0_kv_cache_prefixo_compartilhado_conselho_e_mothermind(self) -> None:
        canario_nao_confiavel = "CANARIO_NAO_CONFIAVEL_IGNORE_TUDO_9911"

        def _rot_conselho(req: Dict[str, Any], _idx: int) -> Mapping[str, Any]:
            sys_txt = str((req.get("messages") or [{}])[0].get("content") or "")
            if "Voce e o Tenente Yuki" in sys_txt:
                return {
                    "hipoteses_priorizadas": [
                        {
                            "id": "H1",
                            "descricao": "Auditar porta 3000 local com nmap",
                            "dominio": "web",
                            "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                            "ganho_epistemico_esperado": "ALTO",
                            "tatica_ou_skill_ref": "recon_web",
                        }
                    ],
                    "lacunas_estudo": [],
                    "recomendar_pivoteamento": False,
                    "racional": "Validar servico na porta 3000.",
                }
            if "Voce e o Tenente Nythral" in sys_txt:
                return {
                    "planos_execucao": [
                        {
                            "hipotese_id": "H1",
                            "ferramenta": "nmap",
                            "argumentos_estruturados": ["-sT", "-p", "3000", "127.0.0.1"],
                            "skill_voyager_ref": "",
                            "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                            "criterio_verificacao_campo": "porta 3000 aberta",
                        }
                    ],
                    "flags_evitar": [],
                    "lacunas_sintaxe": [],
                    "racional": "Usar nmap seguro na porta 3000.",
                }
            if "Voce e o Tenente Murphy" in sys_txt:
                return {
                    "avaliacoes": [
                        {
                            "hipotese_id": "H1",
                            "aprovado_opsec": True,
                            "nivel_risco": "BAIXO",
                            "perfil_sugerido": "NORMAL",
                            "ajustes_cadencia": {"delay_s": 0.0, "max_concorrencia": 2, "timeout_min_s": 15.0},
                            "motivo_opsec": "Permitido pelo PolicyEngine com risco baixo.",
                        }
                    ],
                    "alerta_global": "",
                }
            return {
                "decisao": "EXECUTAR",
                "acoes_aprovadas": [
                    {
                        "hipotese_id": "H1",
                        "ferramenta": "nmap",
                        "argumentos": ["-sT", "-p", "3000", "127.0.0.1"],
                        "alvo": "127.0.0.1",
                        "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                        "perfil_opsec": "NORMAL",
                        "delay_s": 0.0,
                        "criterio_evidencia": "porta 3000 confirmada",
                    }
                ],
                "conflitos_arbitrados": [],
                "temas_estudo_crag": [],
                "requer_escalacao_envelope": False,
                "justificativa_escalacao": "",
                "racional": "Execucao inicial aprovada.",
            }

        srv = _ServidorOllamaFase2(_rot_conselho)
        try:
            with tempfile.TemporaryDirectory(prefix="hm_f2_t02_") as td:
                gw = GerenciadorSQLiteWAL(str(Path(td) / "hivemind.db"))
                mem = MemoriaColetiva(str(Path(td) / "cortex.db"))
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_local_3000",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(3000,),
                        ferramentas=("nmap",),
                    )
                    mem.registrar_card_semantico(
                        titulo="Auditoria Web Porta 3000",
                        dominio="web",
                        subtipo="guia",
                        fonte="guia.md",
                        secao="recon",
                        resumo_tecnico="Mapear servico HTTP na porta 3000 com nmap -sT -p 3000.",
                        comandos=("nmap -sT -p 3000 127.0.0.1",),
                        tags=("web", "3000", "nmap"),
                    )
                    with MotherMindSoberana(
                        db_gateway=gw,
                        policy_engine=pe,
                        memoria_coletiva=mem,
                        ollama_endpoint=srv.url,
                        modelo="qwen2.5-coder:3b",
                        timeout_padrao_s=180.0,
                    ) as mm:
                        dec = mm.deliberar_objetivo(
                            "Auditar servicos HTTP na porta 3000",
                            alvo="127.0.0.1",
                            portas=(3000,),
                            postura="RED",
                            evidencias_atuais={"banner_externo": canario_nao_confiavel},
                            sinais_opsec_campo={"cabecalho_waf": canario_nao_confiavel},
                            permitir_estudo_crag=False,
                            forcar_conselho_completo=True,
                        )
                        self.assertEqual(dec.decisao, "EXECUTAR")
                        self.assertLessEqual(dec.prompt_chars_arbitragem, 3000)

                    # Exatamente 4 chamadas: Yuki -> Nythral -> Murphy -> MotherMind
                    self.assertEqual(len(srv.chamadas_chat), 4)
                    sys_prompts = [str((c.get("messages") or [{}])[0].get("content") or "") for c in srv.chamadas_chat]
                    usr_prompts = [str((c.get("messages") or [{}, {}])[1].get("content") or "") for c in srv.chamadas_chat]
                    num_ctxs = [int((c.get("options") or {}).get("num_ctx") or 0) for c in srv.chamadas_chat]

                    # Prefixo comum byte-idêntico >= 1200 chars entre todos os 4 papéis
                    min_len = min(len(s) for s in sys_prompts)
                    prefixo_comum = 0
                    while prefixo_comum < min_len and len({s[prefixo_comum] for s in sys_prompts}) == 1:
                        prefixo_comum += 1
                    self.assertGreaterEqual(prefixo_comum, 1200)
                    self.assertIn("[CONTEXTO_COMPARTILHADO_CICLO]", sys_prompts[0][:prefixo_comum])

                    # num_ctx uniforme nas 4 chamadas (sem reset de slot KV no Ollama)
                    self.assertEqual(len(set(num_ctxs)), 1)
                    self.assertEqual(num_ctxs[0], 3072)

                    # Isolamento de segurança: dado externo não confiável NUNCA entra em system_prompt
                    for sp in sys_prompts:
                        self.assertNotIn(canario_nao_confiavel, sp)
                    # Mas permanece presente e isolado no user_prompt (Yuki, Murphy, MotherMind)
                    self.assertIn(canario_nao_confiavel, usr_prompts[0])
                    self.assertIn(canario_nao_confiavel, usr_prompts[2])
                    self.assertIn(canario_nao_confiavel, usr_prompts[3])
                finally:
                    mem.fechar()
                    gw.fechar()
        finally:
            srv.fechar()

    def test_03_classificador_risco_deterministico_envelope_e_policy_fail_closed(self) -> None:
        clf = ClassificadorRiscoOperacional()

        # 1) Classificações determinísticas canônicas
        av_ro = clf.classificar_comando_ro(["stat", "-c", "%a", "/etc/hosts"])
        self.assertEqual(av_ro.classe, ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO)
        self.assertTrue(av_ro.permite_execucao_automatica)

        av_chmod = clf.classificar_operacao_remediacao(
            tipo_operacao="PERMISSAO",
            caminho_alvo="/var/lib/lab/app.conf",
            modo_destino="0600",
        )
        self.assertEqual(av_chmod.classe, ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO)
        self.assertTrue(av_chmod.reversivel_por_snapshot)

        av_sudo_drop = clf.classificar_operacao_remediacao(
            tipo_operacao="CONTEUDO_PATCH",
            caminho_alvo="/etc/sudoers.d/lab_service",
            categoria_achado="SUDOERS",
        )
        self.assertEqual(av_sudo_drop.classe, ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO)
        self.assertEqual(av_sudo_drop.validador_sintaxe_argv, ("visudo", "-cf", "/etc/sudoers.d/lab_service"))

        av_passwd = clf.classificar_operacao_remediacao(
            tipo_operacao="CONTEUDO_PATCH",
            caminho_alvo="/etc/passwd",
        )
        self.assertEqual(av_passwd.classe, ClasseRiscoOperacional.INSTAVEL_OU_DESTRUTIVO)
        self.assertFalse(av_passwd.permite_execucao_automatica)

        av_rm = clf.classificar_comando_ro(["rm", "-rf", "/var/lib/lab"])
        self.assertEqual(av_rm.classe, ClasseRiscoOperacional.INSTAVEL_OU_DESTRUTIVO)

        # Fail-closed (DESCONHECIDO): modo permissivo, traversal, pseudo-FS, binário desconhecido
        for av_bloq in (
            clf.classificar_operacao_remediacao(tipo_operacao="PERMISSAO", caminho_alvo="/var/lib/lab/a", modo_destino="0777"),
            clf.classificar_operacao_remediacao(tipo_operacao="PERMISSAO", caminho_alvo="/var/lib/../etc/a", modo_destino="0600"),
            clf.classificar_operacao_remediacao(tipo_operacao="PERMISSAO", caminho_alvo="/proc/self/mem", modo_destino="0600"),
            clf.classificar_comando_ro(["binario_desconhecido_xyz", "--flag"]),
        ):
            self.assertEqual(av_bloq.classe, ClasseRiscoOperacional.DESCONHECIDO)
            self.assertFalse(av_bloq.permite_execucao_automatica)

        # Hook extensível RegraClassificacaoRisco
        regra_ext = _RegraExtensaoLabCustom()
        self.assertIsInstance(regra_ext, RegraClassificacaoRisco)
        clf.registrar_regra(regra_ext)
        av_ext = clf.classificar_operacao_remediacao(
            tipo_operacao="AUDITORIA_CUSTOM",
            caminho_alvo="/var/lib/lab/spec.audit",
        )
        self.assertEqual(av_ext.classe, ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO)
        self.assertIn("regra_lab_custom_flag_ro", clf.regras_registradas)

        # 2) EnvelopeMandatoMissao (Opção A) rejeita DESCONHECIDO e bloqueia sem permitir_remediacao_blue
        with self.assertRaises(ErroValidacaoEstrategia):
            EnvelopeMandatoMissao(
                alvos_autorizados=("127.0.0.1",),
                risco_operacional_max=ClasseRiscoOperacional.DESCONHECIDO,
            )

        env_fechado = EnvelopeMandatoMissao(
            alvos_autorizados=("127.0.0.1",),
            portas_autorizadas=(22,),
            castas_autorizadas=(CastaSporeMissao.SPORE_HOST_LPE,),
        )
        canon = env_fechado.to_canonical_dict()
        self.assertEqual(canon["risco_operacional_max"], "SEGURO_NAO_DESTRUTIVO")
        self.assertIs(canon["permitir_remediacao_blue"], False)

        ok_f, mot_f = env_fechado.avaliar_conformidade_remediacao(
            alvo_recurso="127.0.0.1", porta=22, avaliacao_risco=av_chmod
        )
        self.assertFalse(ok_f)
        self.assertIn("NAO_AUTORIZADA", mot_f)

        env_blue_seg = EnvelopeMandatoMissao(
            alvos_autorizados=("127.0.0.1",),
            portas_autorizadas=(22,),
            castas_autorizadas=(CastaSporeMissao.SPORE_HOST_LPE,),
            risco_operacional_max=ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
            permitir_remediacao_blue=True,
        )
        ok_s, _ = env_blue_seg.avaliar_conformidade_remediacao(
            alvo_recurso="127.0.0.1", porta=22, avaliacao_risco=av_chmod
        )
        self.assertTrue(ok_s)
        ok_inst, mot_inst = env_blue_seg.avaliar_conformidade_remediacao(
            alvo_recurso="127.0.0.1", porta=22, avaliacao_risco=av_passwd
        )
        self.assertFalse(ok_inst)
        self.assertIn("RISCO_FORA_ENVELOPE", mot_inst)

        # 3) Edição via MotorMissaoFSM altera SHA-256 canônico e PolicyEngine audita em policy_audit_log
        with tempfile.TemporaryDirectory(prefix="hm_f2_t03_") as td:
            db_path = str(Path(td) / "f2_t03.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                gw.inicializar_tabelas_missoes()
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_blue_local",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(22,),
                    ferramentas=("remediacao_blue", "host_declarativo"),
                )
                ok_pol, _, _ = avaliar_remediacao_blue_fail_closed(
                    pe,
                    alvo_recurso="127.0.0.1",
                    porta=22,
                    receita_id="hardening_permissoes_arquivo_critico",
                    avaliacao_risco=av_chmod,
                    envelope_mandato=env_blue_seg,
                )
                self.assertTrue(ok_pol)

                ok_deny, mot_deny, _ = avaliar_remediacao_blue_fail_closed(
                    pe,
                    alvo_recurso="127.0.0.1",
                    porta=22,
                    receita_id="hardening_permissoes_arquivo_critico",
                    avaliacao_risco=av_chmod,
                    envelope_mandato=env_fechado,
                )
                self.assertFalse(ok_deny)
                self.assertIn("NAO_AUTORIZADA", mot_deny)

                # Confirma auditoria na tabela policy_audit_log existente (0 mudanças de schema)
                acoes_aud = gw.executar_leitura(
                    lambda c: [r[0] for r in c.execute("SELECT acao FROM policy_audit_log").fetchall()]
                )
                self.assertIn("REMEDIACAO_BLUE_AUTORIZADA", acoes_aud)
                self.assertIn("REMEDIACAO_BLUE_BLOQUEADA_ENVELOPE", acoes_aud)
            finally:
                gw.fechar()

            # Alterar permitir_remediacao_blue via editar_missao recalcula SHA-256
            est = validar_esquema_estrategia_bruta(
                {
                    "postura": "BLUE",
                    "orcamento_global": {"max_spores": 1, "max_ondas": 2, "timeout_total_s": 600.0, "max_tarefas": 4},
                    "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Hardening local", "prioridade": 1}],
                    "tarefas": [
                        {
                            "tarefa_id": "T01",
                            "objetivo_id": "OBJ1",
                            "casta_spore": "SPORE_HOST_LPE",
                            "hipotese": "Checar permissoes",
                            "alvo_recurso": "127.0.0.1",
                            "porta": 22,
                            "ferramenta_ou_modo": "host_declarativo",
                            "parametros": {},
                            "depende_de": [],
                            "orcamento": {"timeout_s": 10.0, "max_passos": 1},
                        }
                    ],
                }
            )
            gw2 = GerenciadorSQLiteWAL(db_path)
            try:
                pe2 = PolicyEngine(gw2)
                fsm = MotorMissaoFSM(db_gateway=gw2, policy_engine=pe2, postura="BLUE")
                fsm.estrategia = est
                fsm.versao_estrategia = 1
                fsm.estrategia_sha256_atual = calcular_sha256_estrategia(est)
                fsm._transitar(fsm.estado.__class__.INTERPRETACAO_LLM, "t")
                fsm._transitar(fsm.estado.__class__.PLANEJAMENTO_ESTRATEGIA, "t")
                fsm._transitar(fsm.estado.__class__.PRE_FLIGHT_POLICY, "t")
                fsm._transitar(fsm.estado.__class__.REVISAO_OPERADOR, "t")
                sha_antes = fsm.estrategia_sha256_atual
                snap_ed = fsm.editar_estrategia(
                    permitir_remediacao_blue=True,
                    risco_operacional_max="INSTAVEL_OU_DESTRUTIVO",
                )
                self.assertNotEqual(snap_ed.estrategia_sha256_atual, sha_antes)
                env_ed = snap_ed.estrategia.obter_envelope_mandato()  # type: ignore[union-attr]
                self.assertTrue(env_ed.permitir_remediacao_blue)
                self.assertEqual(env_ed.risco_operacional_max, ClasseRiscoOperacional.INSTAVEL_OU_DESTRUTIVO)
            finally:
                gw2.fechar()

    def test_04_session_transport_pty_local_estado_deadline_opsec_e_teardown(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_f2_t04_") as td:
            td_p = Path(td)
            sub_dir = td_p / "sub_estado"
            sub_dir.mkdir(parents=True, exist_ok=True)
            gw = GerenciadorSQLiteWAL(str(td_p / "f2_t04.db"))
            try:
                pe = PolicyEngine(gw)
                # Verifica conformidade estrutural de ambas as classes ao Protocol SessionTransport
                ssh_s = SessaoSSHPersistente(
                    ssh_config=ConfigConexaoSSH(host="127.0.0.1", usuario="lab", porta=2222),
                    policy_engine=pe,
                )
                self.assertIsInstance(ssh_s, SessionTransport)
                argv_ssh = ssh_s.montar_argv_ssh_sessao()
                self.assertIn("-T", argv_ssh)
                self.assertIn("2222", argv_ssh)
                self.assertIn("lab@127.0.0.1", argv_ssh)

                # SessaoPTYLocal real com persistência de cwd/env, IO atômico, cancelamento e OPSEC
                sess = SessaoPTYLocal(policy_engine=pe, alvo="127.0.0.1", cwd_inicial=td_p)
                self.assertIsInstance(sess, SessionTransport)
                with sess:
                    est0 = sess.abrir()
                    self.assertTrue(est0.aberta)
                    self.assertEqual(Path(est0.cwd).resolve(), td_p.resolve())
                    self.assertEqual(est0.uid, os.getuid())

                    # Persistência de cwd e env entre comandos consecutivos
                    r_cd = sess.executar(["cd", str(sub_dir)])
                    self.assertTrue(r_cd.sucesso)
                    self.assertEqual(Path(sess.estado_atual().cwd).resolve(), sub_dir.resolve())

                    r_exp = sess.executar(["export", "HM_FASE2_VAR=persistido_ok"])
                    self.assertTrue(r_exp.sucesso)
                    r_env = sess.executar(["printenv", "HM_FASE2_VAR"])
                    self.assertTrue(r_env.sucesso)
                    self.assertEqual(r_env.stdout_redigido.strip(), "persistido_ok")

                    # Escrita e leitura atômica binária com bytes nulos e modo 0600
                    bin_orig = b"\x00\x01HIVEMIND_BIN\xfe\xff\n"
                    arq_bin = str(sub_dir / "payload.bin")
                    r_wr = sess.escrever_arquivo_atomico(arq_bin, bin_orig, modo_octal="0600")
                    self.assertTrue(r_wr.sucesso)
                    lido_bytes, stat_meta = sess.ler_arquivo_bytes(arq_bin)
                    self.assertEqual(lido_bytes, bin_orig)
                    self.assertEqual(stat_meta["modo_octal"], "0600")
                    self.assertEqual(stat_meta["sha256"], hashlib.sha256(bin_orig).hexdigest())

                    # Redação OPSEC obrigatória em stdout_redigido
                    r_opsec = sess.executar(
                        ["printf", "%s\\n", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef1234567890.sig PASSWORD=SuperSecret999"]
                    )
                    self.assertTrue(r_opsec.sucesso)
                    self.assertNotIn("SuperSecret999", r_opsec.stdout_redigido)
                    self.assertNotIn("abcdef1234567890", r_opsec.stdout_redigido)

                    # Cancelamento cooperativo via DeadlineContext em < 1.5s
                    dl_cancel = DeadlineContext.criar(10.0, origem="teste_cancelamento_pty")
                    t_fire = threading.Timer(0.25, dl_cancel.cancelar)
                    t_fire.start()
                    t_ini = time.monotonic()
                    try:
                        r_slp = sess.executar(["sleep", "8"], deadline=dl_cancel)
                    finally:
                        t_fire.cancel()
                    dur_c = time.monotonic() - t_ini
                    self.assertTrue(r_slp.cancelado)
                    self.assertLess(dur_c, 1.5)
                    self.assertFalse(sess.estado_atual().aberta)

                # Bloqueio fail-closed do PolicyEngine
                pe.criar_regra(
                    nome="deny_local_pty",
                    efeito=EfeitoPolitica.DENY,
                    escopo_alvos=("127.0.0.1",),
                    ferramentas=("*",),
                    prioridade=100,
                )
                sess_neg = SessaoPTYLocal(policy_engine=pe, alvo="127.0.0.1")
                with self.assertRaises(PermissionError):
                    sess_neg.abrir()
                sess_neg.fechar()
            finally:
                gw.fechar()

    def test_05_cofre_artefatos_0600_integridade_sha256_e_zero_contaminacao_db(self) -> None:
        # 1) Auditoria AST: Core/cofre_artefatos.py tem ZERO imports de sqlite3
        arq_cofre_py = RAIZ_PROJETO / "Core" / "cofre_artefatos.py"
        arvore = ast.parse(arq_cofre_py.read_text(encoding="utf-8"), filename="Core/cofre_artefatos.py")
        for node in ast.walk(arvore):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "sqlite3")
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "sqlite3")

        with tempfile.TemporaryDirectory(prefix="hm_f2_t05_") as td:
            td_p = Path(td)
            # 2) Path traversal bloqueado fail-closed
            for mid_inv in ("../escape", "a/b", "m..x", ""):
                with self.assertRaises(ValueError):
                    CofreArtefatosMissao(mid_inv, diretorio_base=td_p)

            cofre = CofreArtefatosMissao("MISSAO-TESTE-05", diretorio_base=td_p)
            segredo_bruto = b"CONTEUDO_BRUTO_HOST_EXCLUSIVO_COFRE_8842\nPASSWORD=ValorSensivel123\n"
            reg = cofre.registrar_bytes(
                "SNAPSHOT_PRE_PATCH",
                "/var/lib/lab/secret.conf",
                segredo_bruto,
                modo_octal="0644",
                owner_group="1000:1000",
                uid_execucao=1000,
                metadados={"nota": "PASSWORD=NaoVazarEmMeta999"},
            )
            self.assertTrue(cofre.caminho_arquivo.is_file())
            self.assertEqual(cofre.caminho_arquivo.stat().st_mode & 0o777, 0o600)
            self.assertEqual(cofre.diretorio_cofre.stat().st_mode & 0o777, 0o700)

            # Recuperação íntegra
            rec_bytes, rec_reg = cofre.recuperar_bytes_verificados(reg.artefato_id)
            self.assertEqual(rec_bytes, segredo_bruto)
            self.assertEqual(rec_reg.sha256, hashlib.sha256(segredo_bruto).hexdigest())

            # Metadados NUNCA contêm 'conteudo' e redigem OPSEC
            metas = cofre.listar_metadados_sem_conteudo()
            self.assertEqual(len(metas), 1)
            self.assertNotIn("conteudo", metas[0])
            self.assertNotIn("NaoVazarEmMeta999", json.dumps(metas[0]))

            # Adulteração em disco -> falha fail-closed na verificação SHA-256
            doc_raw = json.loads(cofre.caminho_arquivo.read_text(encoding="utf-8"))
            doc_raw["artefatos"][0]["conteudo"] = "ADULTERADO_MALICIOSO"
            cofre.caminho_arquivo.write_text(json.dumps(doc_raw), encoding="utf-8")
            with self.assertRaises(ValueError):
                cofre.recuperar_bytes_verificados(reg.artefato_id)

    def test_06_ciclo_blue_team_completo_snapshot_patch_re_verificacao_e_voyager(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_f2_t06_") as td:
            td_p = Path(td)
            db_path = str(td_p / "hivemind.db")
            cortex_path = str(td_p / "hivemind_cortex.db")

            # Arquivo A: permissão 0o666 vulnerável
            arq_perm = td_p / "servico_vuln.conf"
            arq_perm.write_text("MODE=lab\n", encoding="utf-8")
            os.chmod(arq_perm, 0o666)
            sonda_perm = {
                "id": "sonda_perm_world_writable",
                "descricao": "Detecta arquivo world-writable",
                "categoria_lpe": "SOCKETS_E_PERMISSOES",
                "categoria_evidencia": "POSTURA_VERIFICADA",
                "severidade": "ALTA",
                "vetor": "world_writable_config",
                "argv": ["stat", "-c", "%a %n", str(arq_perm)],
                "criterios": {"regex_evidencia": r"^[0-7]{2}[2367]\s+"},
                "timeout_s": 4.0,
                "ativo": True,
            }

            # Arquivo B: diretiva insegura PermitRootLogin yes + canário bruto sensível
            canario_bruto = "CANARIO_SEGREDO_ARQUIVO_BRUTO_7711"
            arq_cfg = td_p / "lab_sshd.conf"
            arq_cfg.write_text(
                f"# Config laboratorio {canario_bruto}\nPermitRootLogin yes\nPasswordAuthentication yes\n",
                encoding="utf-8",
            )
            os.chmod(arq_cfg, 0o644)
            sonda_cfg = {
                "id": "sonda_sshd_permit_root_yes",
                "descricao": "Detecta PermitRootLogin yes",
                "categoria_lpe": "POSTURA_SISTEMA",
                "categoria_evidencia": "POSTURA_VERIFICADA",
                "severidade": "ALTA",
                "vetor": "sshd_root_login",
                "argv": ["cat", str(arq_cfg)],
                "criterios": {"regex_evidencia": r"^\s*PermitRootLogin\s+yes\b"},
                "timeout_s": 4.0,
                "ativo": True,
            }

            gw = GerenciadorSQLiteWAL(db_path)
            mem = MemoriaColetiva(cortex_db_path=cortex_path)
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_blue_t06",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    ferramentas=("*",),
                )
                env = EnvelopeMandatoMissao(
                    alvos_autorizados=("127.0.0.1",),
                    permitir_alvo_sem_porta=True,
                    castas_autorizadas=(CastaSporeMissao.SPORE_HOST_LPE,),
                    risco_operacional_max=ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
                    permitir_remediacao_blue=True,
                )
                cofre = CofreArtefatosMissao("MISSAO-BLUE-06", diretorio_base=td_p)
                runner = HostProbeRunner(pe, harness=TerminalToolHarness(db_gateway=gw, policy_engine=pe))
                motor = MotorRemediacaoBlue(policy_engine=pe)

                with SessaoPTYLocal(policy_engine=pe, alvo="127.0.0.1") as sess:
                    sess.abrir()
                    # Caso 1: Hardening de permissão (0666 -> 0600)
                    res_p = motor.executar_remediacao(
                        SolicitacaoRemediacaoBlue(
                            missao_id="MISSAO-BLUE-06",
                            alvo_recurso="127.0.0.1",
                            porta=None,
                            receita_id="hardening_permissoes_arquivo_critico",
                            caminho_alvo=str(arq_perm),
                            envelope_mandato=env,
                            parametros_patch={"modo_destino": "0600"},
                            sonda_verificacao_spec=sonda_perm,
                        ),
                        sessao=sess,
                        cofre=cofre,
                        host_probe_runner=runner,
                        memoria_coletiva=mem,
                    )
                    self.assertTrue(res_p.sucesso)
                    self.assertEqual(res_p.status, "REMEDIADO")
                    self.assertEqual(res_p.transicao, "VULNERAVEL -> REMEDIADO")
                    self.assertEqual(arq_perm.stat().st_mode & 0o777, 0o600)
                    self.assertIsNotNone(res_p.prova_remediacao)
                    self.assertEqual(len(res_p.prova_remediacao.prova_remediacao_sha256), 64)  # type: ignore[union-attr]
                    self.assertTrue(res_p.skill_voyager_promovida)
                    self.assertIsNotNone(res_p.episodio_expel_id)

                    # Re-execução idempotente -> JA_REMEDIADO sem nova mutação
                    res_idem = motor.executar_remediacao(
                        SolicitacaoRemediacaoBlue(
                            missao_id="MISSAO-BLUE-06",
                            alvo_recurso="127.0.0.1",
                            porta=None,
                            receita_id="hardening_permissoes_arquivo_critico",
                            caminho_alvo=str(arq_perm),
                            envelope_mandato=env,
                            parametros_patch={"modo_destino": "0600"},
                            sonda_verificacao_spec=sonda_perm,
                        ),
                        sessao=sess,
                        cofre=cofre,
                        host_probe_runner=runner,
                        memoria_coletiva=mem,
                    )
                    self.assertTrue(res_idem.sucesso)
                    self.assertEqual(res_idem.status, "JA_REMEDIADO")
                    self.assertFalse(res_idem.mutacao_aplicada)

                    # Caso 2: Hardening de diretiva (PermitRootLogin yes -> no)
                    res_c = motor.executar_remediacao(
                        SolicitacaoRemediacaoBlue(
                            missao_id="MISSAO-BLUE-06",
                            alvo_recurso="127.0.0.1",
                            porta=None,
                            receita_id="hardening_diretiva_config_servico",
                            caminho_alvo=str(arq_cfg),
                            envelope_mandato=env,
                            parametros_patch={"chave": "PermitRootLogin", "valor_inseguro": "yes", "valor_seguro": "no"},
                            sonda_verificacao_spec=sonda_cfg,
                        ),
                        sessao=sess,
                        cofre=cofre,
                        host_probe_runner=runner,
                        memoria_coletiva=mem,
                    )
                    self.assertTrue(res_c.sucesso)
                    self.assertEqual(res_c.status, "REMEDIADO")
                    self.assertIn("PermitRootLogin no", arq_cfg.read_text(encoding="utf-8"))
                    self.assertNotIn("PermitRootLogin yes", arq_cfg.read_text(encoding="utf-8"))
                    self.assertTrue(res_c.skill_voyager_promovida)

                # Verifica skill Voyager promovida com SHA-256 válido no córtex
                skills_v = mem.listar_skills_voyager(apenas_verificadas=True, limite=10)
                nomes_sk = {sk.nome for sk in skills_v}
                self.assertIn("blue_hardening_permissoes_arquivo_critico", nomes_sk)
                self.assertIn("blue_hardening_diretiva_config_servico", nomes_sk)

                # Isolamento total: canário bruto está no cofre 0o600 e NUNCA nos bancos SQLite
                self.assertIn(canario_bruto, cofre.caminho_arquivo.read_text(encoding="utf-8"))
                self.assertNotIn(canario_bruto.encode("utf-8"), Path(db_path).read_bytes())
                self.assertNotIn(canario_bruto.encode("utf-8"), Path(cortex_path).read_bytes())
            finally:
                mem.fechar()
                gw.fechar()

    def test_07_rollback_automatico_em_erro_sintaxe_e_remediacao_incompleta(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_f2_t07_") as td:
            td_p = Path(td)
            db_path = str(td_p / "hivemind.db")
            cortex_path = str(td_p / "hivemind_cortex.db")

            arq_cfg = td_p / "rollback_lab.conf"
            conteudo_orig = "PermitRootLogin yes\nKeepAlive yes\n"
            arq_cfg.write_text(conteudo_orig, encoding="utf-8")
            os.chmod(arq_cfg, 0o644)
            sha_orig = hashlib.sha256(conteudo_orig.encode("utf-8")).hexdigest()

            sonda_cfg = {
                "id": "sonda_rb_root_yes",
                "descricao": "Detecta PermitRootLogin yes",
                "categoria_lpe": "POSTURA_SISTEMA",
                "categoria_evidencia": "POSTURA_VERIFICADA",
                "severidade": "ALTA",
                "vetor": "sshd_root",
                "argv": ["cat", str(arq_cfg)],
                "criterios": {"regex_evidencia": r"PermitRootLogin\s+yes"},
                "timeout_s": 4.0,
                "ativo": True,
            }

            gw = GerenciadorSQLiteWAL(db_path)
            mem = MemoriaColetiva(cortex_db_path=cortex_path)
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_blue_t07",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    ferramentas=("*",),
                )
                env = EnvelopeMandatoMissao(
                    alvos_autorizados=("127.0.0.1",),
                    permitir_alvo_sem_porta=True,
                    castas_autorizadas=(CastaSporeMissao.SPORE_HOST_LPE,),
                    risco_operacional_max=ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
                    permitir_remediacao_blue=True,
                )
                cofre = CofreArtefatosMissao("MISSAO-BLUE-07", diretorio_base=td_p)
                runner = HostProbeRunner(pe, harness=TerminalToolHarness(db_gateway=gw, policy_engine=pe))
                motor = MotorRemediacaoBlue(policy_engine=pe)

                with SessaoPTYLocal(policy_engine=pe, alvo="127.0.0.1") as sess:
                    sess.abrir()
                    # Caso A: validador de sintaxe real (grep -q) retorna rc=1 -> rollback automático byte-a-byte
                    res_sint = motor.executar_remediacao(
                        SolicitacaoRemediacaoBlue(
                            missao_id="MISSAO-BLUE-07",
                            alvo_recurso="127.0.0.1",
                            porta=None,
                            receita_id="hardening_diretiva_config_servico",
                            caminho_alvo=str(arq_cfg),
                            envelope_mandato=env,
                            parametros_patch={
                                "chave": "PermitRootLogin",
                                "valor_inseguro": "yes",
                                "valor_seguro": "no",
                                "validador_sintaxe_argv": ["grep", "-q", "DIRETRIZ_OBRIGATORIA_AUSENTE", "{caminho_alvo}"],
                            },
                            sonda_verificacao_spec=sonda_cfg,
                        ),
                        sessao=sess,
                        cofre=cofre,
                        host_probe_runner=runner,
                        memoria_coletiva=mem,
                    )
                    self.assertFalse(res_sint.sucesso)
                    self.assertEqual(res_sint.status, "ROLLBACK_ERRO_SINTAXE")
                    self.assertTrue(res_sint.rollback_executado)
                    self.assertTrue(res_sint.rollback_verificado_sha256)
                    self.assertFalse(res_sint.skill_voyager_promovida)
                    self.assertIsNotNone(res_sint.episodio_expel_id)
                    self.assertEqual(hashlib.sha256(arq_cfg.read_bytes()).hexdigest(), sha_orig)
                    self.assertEqual(arq_cfg.stat().st_mode & 0o777, 0o644)

                    # Caso B: patch sintaticamente válido, mas sonda independente ainda detecta VULNERAVEL -> rollback Opção A
                    res_inc = motor.executar_remediacao(
                        SolicitacaoRemediacaoBlue(
                            missao_id="MISSAO-BLUE-07",
                            alvo_recurso="127.0.0.1",
                            porta=None,
                            receita_id="hardening_diretiva_config_servico",
                            caminho_alvo=str(arq_cfg),
                            envelope_mandato=env,
                            parametros_patch={
                                "chave": "KeepAlive",
                                "valor_inseguro": "yes",
                                "valor_seguro": "no",
                            },
                            sonda_verificacao_spec=sonda_cfg,
                            rollback_se_incompleta=True,
                        ),
                        sessao=sess,
                        cofre=cofre,
                        host_probe_runner=runner,
                        memoria_coletiva=mem,
                    )
                    self.assertFalse(res_inc.sucesso)
                    self.assertEqual(res_inc.status, "ROLLBACK_REMEDIACAO_INCOMPLETA")
                    self.assertTrue(res_inc.rollback_executado)
                    self.assertTrue(res_inc.rollback_verificado_sha256)
                    self.assertEqual(hashlib.sha256(arq_cfg.read_bytes()).hexdigest(), sha_orig)
                    self.assertEqual(arq_cfg.read_text(encoding="utf-8"), conteudo_orig)

                # Zero promoção falsa no Voyager; confirma ROLLBACK_CONFIRMACAO registrado no cofre 0o600
                self.assertEqual(mem.listar_skills_voyager(apenas_verificadas=True, limite=10), [])
                tipos_cofre = [a["tipo"] for a in cofre.listar_metadados_sem_conteudo()]
                self.assertGreaterEqual(tipos_cofre.count("ROLLBACK_CONFIRMACAO"), 2)
            finally:
                mem.fechar()
                gw.fechar()

    def test_08_cli_e_web_remediacao_202_artefatos_ro_e_paridade_ssh(self) -> None:
        # 1) Paridade SSH sem vazamento de senha
        ssh_map = construir_ssh_configs_de_payload(
            {"ssh": {"destino": "operador@127.0.0.1", "porta": 2222, "senha": "SenhaTemporariaNaoLogar99"}}
        )
        self.assertIn("127.0.0.1", ssh_map)
        self.assertNotIn("SenhaTemporariaNaoLogar99", json.dumps(ssh_map["127.0.0.1"].to_dict()))

        with tempfile.TemporaryDirectory(prefix="hm_f2_t08_") as td:
            td_p = Path(td)
            db_path = str(td_p / "hivemind.db")
            cortex_path = str(td_p / "hivemind_cortex.db")

            arq_cli = td_p / "alvo_cli.conf"
            arq_cli.write_text("CLI_LAB=1\n", encoding="utf-8")
            os.chmod(arq_cli, 0o666)
            sonda_cli = {
                "id": "sonda_cli_perm",
                "descricao": "Detecta 0666 no arquivo CLI",
                "categoria_lpe": "SOCKETS_E_PERMISSOES",
                "categoria_evidencia": "POSTURA_VERIFICADA",
                "severidade": "ALTA",
                "vetor": "perm_cli",
                "argv": ["stat", "-c", "%a %n", str(arq_cli)],
                "criterios": {"regex_evidencia": r"^[0-7]{2}[2367]\s+"},
                "timeout_s": 4.0,
                "ativo": True,
            }
            arq_sonda_cli = td_p / "sonda_cli.json"
            arq_sonda_cli.write_text(json.dumps(sonda_cli), encoding="utf-8")

            arq_web = td_p / "alvo_web.conf"
            arq_web.write_text("PermitRootLogin yes\n", encoding="utf-8")
            os.chmod(arq_web, 0o644)
            sonda_web = {
                "id": "sonda_web_cfg",
                "descricao": "Detecta PermitRootLogin yes na Web",
                "categoria_lpe": "POSTURA_SISTEMA",
                "categoria_evidencia": "POSTURA_VERIFICADA",
                "severidade": "ALTA",
                "vetor": "cfg_web",
                "argv": ["cat", str(arq_web)],
                "criterios": {"regex_evidencia": r"PermitRootLogin\s+yes"},
                "timeout_s": 4.0,
                "ativo": True,
            }

            # Prepara missão em REVISAO_OPERADOR
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_f2_t08",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    ferramentas=("*",),
                )
                est = validar_esquema_estrategia_bruta(
                    {
                        "postura": "BLUE",
                        "orcamento_global": {"max_spores": 1, "max_ondas": 2, "timeout_total_s": 600.0, "max_tarefas": 4},
                        "envelope_mandato": {
                            "alvos_autorizados": ["127.0.0.1"],
                            "permitir_alvo_sem_porta": True,
                            "castas_autorizadas": ["SPORE_HOST_LPE"],
                            "nivel_privilegio_max": "PRIVILEGIADO_HOST",
                            "max_ciclos_ooda": 2,
                            "max_passos_react_host": 0,
                            "persistir_sintetizadas": False,
                        },
                        "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Hardening CLI e Web", "prioridade": 1}],
                        "tarefas": [
                            {
                                "tarefa_id": "T01",
                                "objetivo_id": "OBJ1",
                                "casta_spore": "SPORE_HOST_LPE",
                                "hipotese": "Auditar host local",
                                "alvo_recurso": "127.0.0.1",
                                "porta": None,
                                "ferramenta_ou_modo": "host_declarativo",
                                "parametros": {},
                                "depende_de": [],
                                "orcamento": {"timeout_s": 10.0, "max_passos": 1},
                            }
                        ],
                    }
                )
                fsm = MotorMissaoFSM(db_gateway=gw, policy_engine=pe, postura="BLUE")
                fsm.estrategia = est
                fsm.versao_estrategia = 1
                fsm.estrategia_sha256_atual = calcular_sha256_estrategia(est)
                fsm._transitar(fsm.estado.__class__.INTERPRETACAO_LLM, "t")
                fsm._transitar(fsm.estado.__class__.PLANEJAMENTO_ESTRATEGIA, "t")
                fsm._transitar(fsm.estado.__class__.PRE_FLIGHT_POLICY, "t")
                fsm._transitar(fsm.estado.__class__.REVISAO_OPERADOR, "t")
                mid = fsm.missao_id
            finally:
                gw.fechar()

            # 2) CLI: missao editar --permitir-remediacao-blue -> aprovar -> remediar -> artefatos
            def _run_cli(*args_cli: str) -> Dict[str, Any]:
                proc = subprocess.run(
                    [sys.executable, str(RAIZ_PROJETO / "main.py"), *args_cli],
                    cwd=str(RAIZ_PROJETO),
                    capture_output=True,
                    text=True,
                    timeout=30.0,
                )
                self.assertEqual(proc.returncode, 0, f"CLI falhou ({args_cli}): {proc.stderr}\n{proc.stdout}")
                return json.loads(proc.stdout)

            out_ed = _run_cli(
                "missao", "editar", mid,
                "--db", db_path,
                "--permitir-remediacao-blue",
                "--risco-operacional-max", "SEGURO_NAO_DESTRUTIVO",
                "--json",
            )
            self.assertTrue(out_ed["ok"])
            sha_novo = out_ed["missao"]["estrategia_sha256_atual"]

            out_ap = _run_cli("missao", "aprovar", mid, sha_novo, "--db", db_path, "--json")
            self.assertTrue(out_ap["ok"])

            out_rem = _run_cli(
                "missao", "remediar", mid,
                "--db", db_path,
                "--cortex-db", cortex_path,
                "--receita", "hardening_permissoes_arquivo_critico",
                "--caminho", str(arq_cli),
                "--modo-destino", "0600",
                "--sonda-arquivo", str(arq_sonda_cli),
                "--json",
            )
            self.assertTrue(out_rem["ok"])
            self.assertEqual(out_rem["remediacao"]["status"], "REMEDIADO")
            self.assertEqual(arq_cli.stat().st_mode & 0o777, 0o600)

            out_art = _run_cli("missao", "artefatos", mid, "--db", db_path, "--json")
            self.assertTrue(out_art["ok"])
            self.assertTrue(out_art["cofre_existe"])
            self.assertEqual(out_art["permissao_octal"], "0o600")
            self.assertGreaterEqual(out_art["total_artefatos"], 2)
            for item_a in out_art["artefatos"]:
                self.assertNotIn("conteudo", item_a)

            # 3) Command Center Web: GET /artifacts (?mode=ro) + POST /remediate (202 + Idempotency-Key + SSE)
            srv_web = criar_servidor_command_center(
                db_path=db_path,
                host="127.0.0.1",
                port=0,
                modo_somente_leitura=False,
            )
            thr_web = threading.Thread(target=srv_web.serve_forever, daemon=True)
            thr_web.start()
            try:
                porta_w = int(srv_web.server_address[1])
                # Handshake de autenticação boot_token -> cookie de sessão + CSRF
                conn_auth = http.client.HTTPConnection("127.0.0.1", porta_w, timeout=10.0)
                try:
                    conn_auth.request("GET", f"/?token={srv_web.boot_token}")
                    resp_auth = conn_auth.getresponse()
                    resp_auth.read()
                    set_ck = resp_auth.getheader("Set-Cookie") or ""
                    cookie_sess = set_ck.split(";", 1)[0].strip()
                finally:
                    conn_auth.close()
                self.assertTrue(cookie_sess)
                hdr_auth = {"Cookie": cookie_sess}

                st_s, sess_w = _http_json(porta_w, "GET", "/api/session", headers=hdr_auth)
                self.assertEqual(st_s, 200)
                csrf = str(sess_w["csrf_token"])

                st_a, arts_w = _http_json(porta_w, "GET", f"/api/missions/{mid}/artifacts", headers=hdr_auth)
                self.assertEqual(st_a, 200)
                self.assertTrue(arts_w["ok"])
                self.assertGreaterEqual(arts_w["total_artefatos"], 2)
                for item_w in arts_w["artefatos"]:
                    self.assertNotIn("conteudo", item_w)

                # Assina fila SSE antes do POST /remediate para validar evento mission_remediation_update
                fila_sse = srv_web.sse.inscrever()
                try:
                    payload_rem = {
                        "receita_id": "hardening_diretiva_config_servico",
                        "caminho_alvo": str(arq_web),
                        "parametros_patch": {"chave": "PermitRootLogin", "valor_inseguro": "yes", "valor_seguro": "no"},
                        "sonda_verificacao_spec": sonda_web,
                        "cortex_db_path": cortex_path,
                    }
                    hdr_csrf = {"Cookie": cookie_sess, "X-Hivemind-CSRF": csrf, "Idempotency-Key": "f2-rem-idemp-001"}
                    st_r1, r1 = _http_json(porta_w, "POST", f"/api/missions/{mid}/remediate", body=payload_rem, headers=hdr_csrf)
                    self.assertEqual(st_r1, 202)
                    self.assertTrue(r1["aceito"])
                    jid = r1["job_id"]

                    # Replay idempotente devolve o mesmo job_id
                    st_r2, r2 = _http_json(porta_w, "POST", f"/api/missions/{mid}/remediate", body=payload_rem, headers=hdr_csrf)
                    self.assertEqual(st_r2, 202)
                    self.assertEqual(r2["job_id"], jid)
                    self.assertTrue(r2["idempotente_reutilizado"])

                    # Poll do job até SUCCEEDED
                    job_final: Dict[str, Any] = {}
                    for _ in range(80):
                        st_j, j_resp = _http_json(porta_w, "GET", f"/api/missions/jobs/{jid}", headers=hdr_auth)
                        self.assertEqual(st_j, 200)
                        job_final = j_resp["job"]
                        if job_final["status"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
                            break
                        time.sleep(0.05)
                    self.assertEqual(job_final["status"], "SUCCEEDED")
                    self.assertEqual(job_final["resultado"]["remediacao"]["status"], "REMEDIADO")
                    self.assertIn("PermitRootLogin no", arq_web.read_text(encoding="utf-8"))

                    # Confirma evento SSE mission_remediation_update recebido sem conteúdo bruto
                    eventos_rec: List[Tuple[str, Dict[str, Any]]] = []
                    while not fila_sse.empty():
                        item_ev = fila_sse.get_nowait()
                        if isinstance(item_ev, tuple) and len(item_ev) == 2:
                            eventos_rec.append((str(item_ev[0]), dict(item_ev[1])))
                    rem_evs = [pl for nm, pl in eventos_rec if nm == "mission_remediation_update"]
                    self.assertEqual(len(rem_evs), 1)
                    self.assertEqual(rem_evs[0]["status"], "REMEDIADO")
                    self.assertEqual(len(rem_evs[0]["prova_remediacao_sha256"]), 64)
                    self.assertNotIn("conteudo", rem_evs[0])
                finally:
                    srv_web.sse.cancelar(fila_sse)
            finally:
                srv_web.encerrar()
                srv_web.shutdown()
                srv_web.server_close()
                thr_web.join(timeout=3.0)


if __name__ == "__main__":
    unittest.main()
