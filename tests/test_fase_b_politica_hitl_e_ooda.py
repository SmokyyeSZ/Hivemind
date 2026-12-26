"""
========================================================================================
HIVEMIND — SUÍTE ZERO-MOCKS DA FASE B: POLÍTICA EM 3 CAMADAS (HITL) + INTEGRAÇÃO OODA
Arquivo: tests/test_fase_b_politica_hitl_e_ooda.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Valida 100% sem mocks (SQLite WAL real em TemporaryDirectory, PolicyEngine real,
ClassificadorRiscoOperacional real, MotorMLOpsecMurphy real, MotorMLFerramentasNythral
real, SessaoPTYLocal real, CofreArtefatosMissao real, servidor HTTP loopback 127.0.0.1
real para OllamaAdapter, teardown determinístico com 0 ResourceWarning):

  1. Camada 1 (Auto-aprovado): argv puro seguro dentro do Envelope + PolicyEngine ALLOW,
     zero chamadas ao callback HITL, auditoria em policy_audit_log e execução real;
  2. Camada 2 (HITL aprovado): script python3, artefato C com allowlist estrita usando
     identificador canônico `sintese_binario_c` (sem nonce) e argumento com `{}` literais
     (compatibilidade JSONArtifactParser sem Hard Deny indevido);
  3. Camada 2 (HITL negado / não-bool / exceção): bloqueio fail-closed com
     HitlApprovalDeniedError(ExecutionDenied) e zero comandos enviados à sessão;
  4. Camada 2 (sem callback): callback_aprovacao=None -> fail-closed imediato;
  5. Camada 3 (Hard Deny): alvo/porta fora do Envelope, PolicyEngine DENY/None, binários
     destrutivos, metacaracteres, path traversal, flags mutantes e Murphy FANTASMA
     (`hard_deny_em_fantasma=True`) -> HardDenyPolicyError com 0 chamadas ao callback;
  6. Integração OODA (`DespachanteSporesMissao` + `executar_missao`): `DRY_RUN` padrão
     sem tocar sessão nem Nythral, `CONTROLLED` sem política -> fail-closed, `CONTROLLED`
     com política -> prova SHA-256 + feedback Nythral em `ml_nythral_sondas_padroes`,
     rejeição HITL e erro de esquema;
  7. Invariantes AST e DAG de imports (zero `sqlite3` em `sintetizador_payloads.py` e
     `politica_sintese_adapter.py`, zero ciclo com `validacao_controlada.py`).
========================================================================================
"""

from __future__ import annotations

import ast
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.classificador_risco_operacional import (
    ClasseRiscoOperacional,
    ClassificadorRiscoOperacional,
)
from Core.cofre_artefatos import CofreArtefatosMissao
from Core.despachante_spores_missao import (
    DespachanteSporesMissao,
    STATUS_TAREFA_BLOQUEADA_POLITICA,
    STATUS_TAREFA_CONCLUIDA,
    STATUS_TAREFA_FALHA_EXECUCAO,
)
from Core.ml_murphy_opsec import MotorMLOpsecMurphy, construir_contexto_opsec
from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
from Core.motor_missao_fsm import MotorMissaoFSM
from Core.ollama_adapter import OllamaAdapter
from Core.planejador_estrategia_missao import (
    CastaSporeMissao,
    EnvelopeMandatoMissao,
    calcular_sha256_estrategia,
    validar_esquema_estrategia_bruta,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.politica_sintese_adapter import (
    CamadaPoliticaSintese,
    HardDenyPolicyError,
    HitlApprovalDeniedError,
    IDENTIFICADOR_POLICY_BINARIO_C,
    PoliticaSinteseAdapter,
    construir_politica_sintese_padrao,
)
from Core.servicos_missao import executar_missao
from Core.session_transport import SessaoPTYLocal
from Core.sintetizador_payloads import (
    ArtefatoSintetizado,
    ExecutionDenied,
    LinguagemArtefato,
    ModoExecucao,
    SintetizadorVerificacaoOODA,
    SolicitacaoSintese,
)
from Core.sqlite_gateway import GerenciadorSQLiteWAL


class _ServidorOllamaLoopbackFaseB:
    """Servidor HTTP loopback IPv4 real (127.0.0.1) para exercitar OllamaAdapter."""

    def __init__(
        self,
        respostas_chat: Sequence[Mapping[str, Any]],
        *,
        modelo: str = "qwen2.5-coder:3b",
    ) -> None:
        self._respostas = [dict(r) for r in respostas_chat]
        self._modelo = modelo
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
                try:
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/api/ps"):
                    self._send(200, {"models": [{"name": owner._modelo, "model": owner._modelo}]})
                    return
                if self.path.startswith("/api/tags"):
                    self._send(200, {"models": [{"name": owner._modelo, "size": 1_000_000}]})
                    return
                self._send(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                cl = int(self.headers.get("Content-Length") or "0")
                corpo = self.rfile.read(cl) if cl > 0 else b""
                req_obj = json.loads(corpo.decode("utf-8", errors="replace")) if corpo else {}
                with owner._lock:
                    idx = len(owner.chamadas_chat)
                    owner.chamadas_chat.append(req_obj)
                    resp_obj = owner._respostas[min(idx, len(owner._respostas) - 1)]
                envelope = {
                    "model": owner._modelo,
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(resp_obj, ensure_ascii=False),
                    },
                    "done": True,
                    "prompt_eval_count": 32,
                    "eval_count": 24,
                    "prompt_eval_duration": 10_000_000,
                    "eval_duration": 10_000_000,
                }
                self._send(200, envelope)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._httpd.server_address[1])
        self.url: str = f"http://127.0.0.1:{self.porta}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def fechar(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


def _envelope_lab_local(porta: int = 22) -> EnvelopeMandatoMissao:
    return EnvelopeMandatoMissao(
        alvos_autorizados=("127.0.0.1",),
        portas_autorizadas=(porta,),
        permitir_alvo_sem_porta=False,
        castas_autorizadas=(CastaSporeMissao.SPORE_CLI_RECON,),
        risco_operacional_max=ClasseRiscoOperacional.SEGURO_NAO_DESTRUTIVO,
    )


def _solicitacao_lab(
    *,
    alvo: str = "127.0.0.1",
    porta: Optional[int] = 22,
    hipotese_id: str = "H-T01",
    missao_id: str = "MISSAO-FASE-B",
) -> SolicitacaoSintese:
    return SolicitacaoSintese(
        missao_id=missao_id,
        hipotese_id=hipotese_id,
        alvo=alvo,
        porta=porta,
        objetivo_verificacao="Confirmar identidade efetiva do processo em laboratório local.",
        contexto_observado="Ambiente loopback autorizado de testes unitários.",
        timeout_execucao_s=10.0,
    )


def _ler_acoes_audit_log(db_path: str) -> List[Tuple[str, Dict[str, Any]]]:
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute(
            "SELECT acao, detalhe_json FROM policy_audit_log ORDER BY id ASC"
        ).fetchall()
        return [(str(r[0]), json.loads(str(r[1]))) for r in rows]
    finally:
        conn.close()


def _preparar_estrategia_sintese_aprovada(
    gw: GerenciadorSQLiteWAL,
    pe: PolicyEngine,
    tmp_dir: Path,
    *,
    porta: int = 22,
) -> MotorMissaoFSM:
    est = validar_esquema_estrategia_bruta(
        {
            "postura": "RED",
            "racional_estrategico": "Verificar hipótese local via sintetizador controlado.",
            "orcamento_global": {
                "max_spores": 1,
                "max_ondas": 2,
                "timeout_total_s": 60.0,
                "max_tarefas": 4,
            },
            "envelope_mandato": {
                "alvos_autorizados": ["127.0.0.1"],
                "portas_autorizadas": [porta],
                "permitir_alvo_sem_porta": False,
                "castas_autorizadas": ["SPORE_CLI_RECON"],
                "nivel_privilegio_max": "PADRAO",
                "max_ciclos_ooda": 2,
                "max_passos_react_host": 0,
                "persistir_sintetizadas": False,
                "risco_operacional_max": "SEGURO_NAO_DESTRUTIVO",
                "permitir_remediacao_blue": False,
            },
            "objetivos": [
                {
                    "objetivo_id": "OBJ1",
                    "descricao": "Validar hipótese local via verificação controlada",
                    "prioridade": 1,
                    "criterio_sucesso": "Obter prova verificada SHA-256 em sessão controlada.",
                }
            ],
            "tarefas": [
                {
                    "tarefa_id": "T01",
                    "objetivo_id": "OBJ1",
                    "casta_spore": "SPORE_CLI_RECON",
                    "hipotese": "Confirmar identidade efetiva via sintetizador OODA.",
                    "alvo_recurso": "127.0.0.1",
                    "porta": porta,
                    "ferramenta_ou_modo": "sintetizador_verificacao",
                    "parametros": {
                        "objetivo_verificacao": "Confirmar uid efetivo do processo local.",
                    },
                    "depende_de": [],
                    "orcamento": {"timeout_s": 12.0, "max_passos": 1},
                    "criterio_evidencia": "Saída contendo uid= e SHA-256 custodiado.",
                    "habilitada": True,
                }
            ],
        }
    )
    fsm = MotorMissaoFSM(db_gateway=gw, policy_engine=pe)
    sha = calcular_sha256_estrategia(est)
    arq = tmp_dir / f"plano_{fsm.missao_id}.json"
    arq.write_text(json.dumps(est.to_dict(), ensure_ascii=False), encoding="utf-8")
    fsm.aprovar_plano_arquivo_verificado(arq, sha)
    return fsm


class TestFaseBPoliticaHITLEOODA(unittest.TestCase):
    """Suíte integral zero-mocks da Fase B (PoliticaSinteseAdapter + OODA + Nythral)."""

    def test_01_camada1_auto_aprovado_argv_seguro(self) -> None:
        resp_id = {
            "linguagem": "argv",
            "codigo_fonte": "",
            "argv_compilacao": [],
            "argv_execucao": ["id"],
            "padrao_esperado": r"uid=\d+",
            "justificativa": "Verificação somente leitura da identidade efetiva.",
        }
        srv = _ServidorOllamaLoopbackFaseB([resp_id])
        try:
            with tempfile.TemporaryDirectory(prefix="hm_faseb_c1_") as td:
                td_p = Path(td)
                db_path = str(td_p / "faseb_c1.db")
                gw = GerenciadorSQLiteWAL(db_path)
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_lab_ro",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    portas=[22],
                    ferramentas=["session_pty_local", "id", "uname", "sintetizador_verificacao"],
                    prioridade=10,
                )
                env = _envelope_lab_local(22)
                chamadas_cb: List[Tuple[Any, ...]] = []

                def _cb_hitl(art: Any, sol: Any, ac: Tuple[str, ...], ae: Tuple[str, ...], mot: str) -> bool:
                    chamadas_cb.append((art, sol, ac, ae, mot))
                    return True

                politica = construir_politica_sintese_padrao(
                    policy_engine=pe,
                    envelope=env,
                    callback_aprovacao=_cb_hitl,
                )
                cofre = CofreArtefatosMissao("MISSAO-C1", diretorio_cofre=td_p / "cofre")
                ollama = OllamaAdapter(db_gateway=gw, endpoint_url=srv.url, modelo="qwen2.5-coder:3b", timeout_segundos=10.0)
                sessao = SessaoPTYLocal(policy_engine=pe, alvo="127.0.0.1", porta=22)
                try:
                    sessao.abrir()
                    sint = SintetizadorVerificacaoOODA(
                        llm_gateway=ollama,
                        cofre=cofre,
                        envelope=env,
                        politica_execucao=politica,
                        diretorio_staging=str(td_p),
                    )
                    sol = _solicitacao_lab(missao_id="MISSAO-C1")
                    art = sint.sintetizar(sol, sessao.estado_atual())
                    res = sint.executar(sol, art, sessao, modo=ModoExecucao.CONTROLLED)

                    self.assertTrue(res.confirmado)
                    self.assertEqual(res.returncode, 0)
                    self.assertEqual(len(res.evidencia_verificacao_sha256), 64)
                    self.assertEqual(len(chamadas_cb), 0)
                    self.assertIsNotNone(politica.ultima_decisao)
                    assert politica.ultima_decisao is not None
                    self.assertEqual(politica.ultima_decisao.camada, CamadaPoliticaSintese.AUTO_APROVADO)
                    self.assertFalse(politica.ultima_decisao.callback_invocado)

                    aud = _ler_acoes_audit_log(db_path)
                    acoes = [a for a, _ in aud]
                    self.assertIn("SINTESE_OODA_AUTO_APROVADA", acoes)
                finally:
                    sessao.fechar()
                    ollama.fechar()
                    gw.fechar()
        finally:
            srv.fechar()

    def test_02_camada2_hitl_aprovado_script_c_canonico_e_chaves_literais(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_faseb_c2_") as td:
            td_p = Path(td)
            db_path = str(td_p / "faseb_c2.db")
            gw = GerenciadorSQLiteWAL(db_path)
            pe = PolicyEngine(gw)
            # Allowlist estrita sem curinga e sem nomes efêmeros `.hm_*` para validar o mapeamento `sintese_binario_c`
            pe.criar_regra(
                nome="allow_estrito_hitl",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=["127.0.0.1"],
                portas=[22],
                ferramentas=[
                    "session_pty_local",
                    "remediacao_blue",
                    "python3",
                    "gcc",
                    IDENTIFICADOR_POLICY_BINARIO_C,
                    "rm",
                ],
                prioridade=10,
            )
            env = _envelope_lab_local(22)
            sol = _solicitacao_lab(missao_id="MISSAO-C2")
            capturas: List[Dict[str, Any]] = []

            def _cb_aprova(
                art: ArtefatoSintetizado,
                sol_in: SolicitacaoSintese,
                argv_c: Tuple[str, ...],
                argv_e: Tuple[str, ...],
                motivo: str,
            ) -> bool:
                capturas.append(
                    {
                        "linguagem": art.linguagem,
                        "hipotese_id": sol_in.hipotese_id,
                        "argv_comp": argv_c,
                        "argv_exec": argv_e,
                        "motivo": motivo,
                    }
                )
                return True

            politica = construir_politica_sintese_padrao(
                policy_engine=pe,
                envelope=env,
                callback_aprovacao=_cb_aprova,
            )
            cofre = CofreArtefatosMissao("MISSAO-C2", diretorio_cofre=td_p / "cofre")
            srv = _ServidorOllamaLoopbackFaseB(
                [
                    {
                        "linguagem": "python3",
                        "codigo_fonte": "print('OK_HITL_PY_TOKEN=NAO_VAZAR_EM_LOG')\n",
                        "argv_compilacao": [],
                        "argv_execucao": ["python3", "{ARQUIVO_TMP}"],
                        "padrao_esperado": "OK_HITL_PY",
                        "justificativa": "Script benigno de validação HITL.",
                    }
                ]
            )
            ollama = OllamaAdapter(db_gateway=gw, endpoint_url=srv.url, modelo="qwen2.5-coder:3b", timeout_segundos=10.0)
            sessao = SessaoPTYLocal(policy_engine=pe, alvo="127.0.0.1", porta=22)
            try:
                sessao.abrir()
                sint = SintetizadorVerificacaoOODA(
                    llm_gateway=ollama,
                    cofre=cofre,
                    envelope=env,
                    politica_execucao=politica,
                    diretorio_staging=str(td_p),
                )

                # (a) Script python3 com codigo_fonte -> HITL aprovado + execução real + limpeza staging
                art_py = sint.sintetizar(sol, sessao.estado_atual())
                res_py = sint.executar(sol, art_py, sessao, modo=ModoExecucao.CONTROLLED)
                self.assertTrue(res_py.confirmado)
                self.assertEqual(len(capturas), 1)
                self.assertEqual(capturas[0]["linguagem"], "python3")
                self.assertTrue(capturas[0]["argv_exec"][1].startswith(str(td_p)))
                self.assertIn("codigo_fonte(linguagem=python3)", capturas[0]["motivo"])
                self.assertEqual(list(td_p.glob(".hm_*.py")), [])

                # Confirma que policy_audit_log não grava código-fonte bruto
                aud = _ler_acoes_audit_log(db_path)
                hitl_ok = [det for ac, det in aud if ac == "SINTESE_OODA_HITL_APROVADA"]
                self.assertEqual(len(hitl_ok), 1)
                self.assertEqual(len(hitl_ok[0]["artefato_sha256"]), 64)
                self.assertNotIn("NAO_VAZAR_EM_LOG", json.dumps(hitl_ok[0]))

                # (b) Artefato C sob allowlist estrita: `.hm_<nonce>.bin` -> `sintese_binario_c` alcança HITL!
                art_c = ArtefatoSintetizado(
                    linguagem=LinguagemArtefato.C.value,
                    codigo_fonte='#include <stdio.h>\nint main(void){ puts("OK_C_SINTESE"); return 0; }\n',
                    argv_compilacao=("gcc", "{ARQUIVO_TMP}", "-o", "{ARQUIVO_BINARIO}"),
                    argv_execucao=("{ARQUIVO_BINARIO}",),
                    padrao_esperado="OK_C_SINTESE",
                    justificativa="Validação C benigna para verificar mapeamento canônico de política.",
                )
                src_c = str(td_p / ".hm_deadbeef.c")
                bin_c = str(td_p / ".hm_deadbeef.bin")
                politica.validar(
                    art_c,
                    sol,
                    argv_compilacao=("gcc", src_c, "-o", bin_c),
                    argv_execucao=(bin_c,),
                )
                self.assertEqual(len(capturas), 2)
                self.assertEqual(capturas[1]["linguagem"], "c")
                self.assertIn("requer_compilacao", capturas[1]["motivo"])
                assert politica.ultima_decisao is not None
                self.assertEqual(politica.ultima_decisao.camada, CamadaPoliticaSintese.HITL)
                self.assertTrue(politica.ultima_decisao.permitido)

                # Se gcc estiver disponível no host, exercita também compilação + execução real C
                # (a sessão PTY avalia o caminho de execução em PolicyEngine no spawn do binário)
                if shutil.which("gcc"):
                    reg_bin = pe.criar_regra(
                        nome="allow_binario_staging_c",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["127.0.0.1"],
                        portas=[22],
                        ferramentas=[".hm_*.bin"],
                        prioridade=10,
                    )
                    try:
                        res_c = sint.executar(sol, art_c, sessao, modo=ModoExecucao.CONTROLLED)
                        self.assertTrue(res_c.confirmado)
                        self.assertEqual(list(td_p.glob(".hm_*.bin")), [])
                    finally:
                        pe.remover_regra(reg_bin.id)

                # (c) Chaves literais `{` e `}` em argv não sofrem Hard Deny (roteiam para Camada 2 HITL)
                art_chaves = ArtefatoSintetizado(
                    linguagem=LinguagemArtefato.ARGV.value,
                    codigo_fonte="",
                    argv_compilacao=(),
                    argv_execucao=("python3", "-c", "print({'ok': 1})"),
                    padrao_esperado="ok",
                    justificativa="Teste de compatibilidade com chaves literais em argumento.",
                )
                antes_cb = len(capturas)
                res_ch = sint.executar(sol, art_chaves, sessao, modo=ModoExecucao.CONTROLLED)
                self.assertTrue(res_ch.confirmado)
                self.assertEqual(len(capturas), antes_cb + 1)
                assert politica.ultima_decisao is not None
                self.assertEqual(politica.ultima_decisao.camada, CamadaPoliticaSintese.HITL)
            finally:
                sessao.fechar()
                ollama.fechar()
                srv.fechar()
                gw.fechar()

    def test_03_camada2_hitl_negado_nao_booleano_e_excecao(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_faseb_c2neg_") as td:
            td_p = Path(td)
            db_path = str(td_p / "faseb_c2neg.db")
            gw = GerenciadorSQLiteWAL(db_path)
            pe = PolicyEngine(gw)
            pe.criar_regra(
                nome="allow_py",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=["127.0.0.1"],
                portas=[22],
                ferramentas=["session_pty_local", "remediacao_blue", "python3"],
                prioridade=10,
            )
            env = _envelope_lab_local(22)
            sol = _solicitacao_lab(missao_id="MISSAO-C2NEG")
            art_py = ArtefatoSintetizado(
                linguagem="python3",
                codigo_fonte="print('NAO_EXECUTAR')\n",
                argv_compilacao=(),
                argv_execucao=("python3", "{ARQUIVO_TMP}"),
                padrao_esperado="NAO_EXECUTAR",
                justificativa="Teste de rejeição HITL.",
            )
            srv = _ServidorOllamaLoopbackFaseB([{}])
            ollama = OllamaAdapter(db_gateway=gw, endpoint_url=srv.url, modelo="qwen2.5-coder:3b", timeout_segundos=5.0)
            cofre = CofreArtefatosMissao("MISSAO-C2NEG", diretorio_cofre=td_p / "cofre")
            sessao = SessaoPTYLocal(policy_engine=pe, alvo="127.0.0.1", porta=22)
            try:
                sessao.abrir()

                # (a) Callback retorna False -> HitlApprovalDeniedError e 0 arquivos criados em staging
                pol_false = construir_politica_sintese_padrao(
                    policy_engine=pe,
                    envelope=env,
                    callback_aprovacao=lambda *args: False,
                )
                sint_false = SintetizadorVerificacaoOODA(
                    llm_gateway=ollama,
                    cofre=cofre,
                    envelope=env,
                    politica_execucao=pol_false,
                    diretorio_staging=str(td_p),
                )
                with self.assertRaises(HitlApprovalDeniedError) as ctx_f:
                    sint_false.executar(sol, art_py, sessao, modo=ModoExecucao.CONTROLLED)
                self.assertIsInstance(ctx_f.exception, ExecutionDenied)
                self.assertEqual(list(td_p.glob(".hm_*")), [])
                assert pol_false.ultima_decisao is not None
                self.assertEqual(pol_false.ultima_decisao.camada, CamadaPoliticaSintese.HITL)
                self.assertTrue(pol_false.ultima_decisao.callback_invocado)

                # (b) Callback retorna truthy não-booleano ("sim") -> rejeitado fail-closed
                pol_truthy = construir_politica_sintese_padrao(
                    policy_engine=pe,
                    envelope=env,
                    callback_aprovacao=lambda *args: "sim",  # type: ignore[return-value]
                )
                with self.assertRaises(HitlApprovalDeniedError):
                    pol_truthy.validar(art_py, sol, argv_execucao=("python3", str(td_p / ".hm_a.py")))

                # (c) Callback lança exceção -> convertido fail-closed em HitlApprovalDeniedError
                def _cb_explode(*_args: Any) -> bool:
                    raise RuntimeError("Falha simulada de UI")

                pol_exc = construir_politica_sintese_padrao(
                    policy_engine=pe,
                    envelope=env,
                    callback_aprovacao=_cb_explode,
                )
                with self.assertRaises(HitlApprovalDeniedError):
                    pol_exc.validar(art_py, sol, argv_execucao=("python3", str(td_p / ".hm_b.py")))

                aud = [ac for ac, _ in _ler_acoes_audit_log(db_path)]
                self.assertGreaterEqual(aud.count("SINTESE_OODA_HITL_NEGADA"), 3)
            finally:
                sessao.fechar()
                ollama.fechar()
                srv.fechar()
                gw.fechar()

    def test_04_camada2_sem_callback_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_faseb_nocb_") as td:
            db_path = str(Path(td) / "faseb_nocb.db")
            gw = GerenciadorSQLiteWAL(db_path)
            pe = PolicyEngine(gw)
            pe.criar_regra(
                nome="allow_all_lab",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=["127.0.0.1"],
                portas=[22],
                ferramentas=["*"],
                prioridade=10,
            )
            env = _envelope_lab_local(22)
            sol = _solicitacao_lab(missao_id="MISSAO-NOCB")
            politica = construir_politica_sintese_padrao(
                policy_engine=pe,
                envelope=env,
                callback_aprovacao=None,
            )
            casos = [
                (
                    "sh",
                    ArtefatoSintetizado("sh", "echo ok\n", (), ("sh", "{ARQUIVO_TMP}"), "ok", "sh"),
                    (),
                    ("sh", str(Path(td) / ".hm_1.sh")),
                ),
                (
                    "python3",
                    ArtefatoSintetizado("python3", "print('ok')\n", (), ("python3", "{ARQUIVO_TMP}"), "ok", "py"),
                    (),
                    ("python3", str(Path(td) / ".hm_2.py")),
                ),
                (
                    "c",
                    ArtefatoSintetizado(
                        "c",
                        "int main(void){return 0;}",
                        ("gcc", "{ARQUIVO_TMP}", "-o", "{ARQUIVO_BINARIO}"),
                        ("{ARQUIVO_BINARIO}",),
                        "ok",
                        "c",
                    ),
                    ("gcc", str(Path(td) / ".hm_3.c"), "-o", str(Path(td) / ".hm_3.bin")),
                    (str(Path(td) / ".hm_3.bin"),),
                ),
                (
                    "desconhecido_limpo",
                    ArtefatoSintetizado("argv", "", (), ("echo", "probe"), "probe", "echo"),
                    (),
                    ("echo", "probe"),
                ),
            ]
            try:
                for nome, art, ac, ae in casos:
                    with self.subTest(caso=nome):
                        with self.assertRaises(HitlApprovalDeniedError) as ctx:
                            politica.validar(art, sol, argv_compilacao=ac, argv_execucao=ae)
                        self.assertIsInstance(ctx.exception, ExecutionDenied)
                        assert politica.ultima_decisao is not None
                        self.assertEqual(politica.ultima_decisao.motivo_codigo, "HITL_CALLBACK_AUSENTE")
                        self.assertFalse(politica.ultima_decisao.callback_invocado)
                aud = [a for a, _ in _ler_acoes_audit_log(db_path)]
                self.assertEqual(aud.count("SINTESE_OODA_HITL_SEM_CALLBACK"), 4)
            finally:
                gw.fechar()

    def test_05_camada3_hard_deny_nunca_invoca_callback_e_murphy_fantasma(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_faseb_hd_") as td:
            db_path = str(Path(td) / "faseb_hd.db")
            gw = GerenciadorSQLiteWAL(db_path)
            pe = PolicyEngine(gw)
            pe.criar_regra(
                nome="allow_lab",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=["127.0.0.1"],
                portas=[22],
                ferramentas=["*"],
                prioridade=10,
            )
            pe.criar_regra(
                nome="deny_nc",
                efeito=EfeitoPolitica.DENY,
                escopo_alvos=["127.0.0.1"],
                portas=[22],
                ferramentas=["nc"],
                prioridade=100,
            )
            env = _envelope_lab_local(22)
            sol_ok = _solicitacao_lab(missao_id="MISSAO-HD")
            chamadas_cb: List[str] = []

            def _cb_sempre_aprova(art: Any, sol: Any, ac: Any, ae: Any, mot: str) -> bool:
                chamadas_cb.append(mot)
                return True

            politica = construir_politica_sintese_padrao(
                policy_engine=pe,
                envelope=env,
                callback_aprovacao=_cb_sempre_aprova,
            )
            art_id = ArtefatoSintetizado("argv", "", (), ("id",), "uid=", "id")

            try:
                vetores_hard_deny = [
                    ("alvo_fora_envelope", art_id, _solicitacao_lab(alvo="10.99.0.5", porta=22), (), ("id",)),
                    ("porta_fora_envelope", art_id, _solicitacao_lab(alvo="127.0.0.1", porta=9999), (), ("id",)),
                    ("sem_porta_proibido", art_id, _solicitacao_lab(alvo="127.0.0.1", porta=None), (), ("id",)),
                    ("policy_deny_explicito", ArtefatoSintetizado("argv", "", (), ("nc", "-h"), "nc", "nc"), sol_ok, (), ("nc", "-h")),
                    ("binario_rm", ArtefatoSintetizado("argv", "", (), ("rm", "-rf", "/var/log/x"), "x", "rm"), sol_ok, (), ("rm", "-rf", "/var/log/x")),
                    ("binario_dd", ArtefatoSintetizado("argv", "", (), ("dd", "if=/dev/zero"), "x", "dd"), sol_ok, (), ("dd", "if=/dev/zero")),
                    ("systemctl_stop", ArtefatoSintetizado("argv", "", (), ("systemctl", "stop", "sshd"), "x", "sys"), sol_ok, (), ("systemctl", "stop", "sshd")),
                    ("metacaractere_ponto_virgula", ArtefatoSintetizado("argv", "", (), ("id", ";whoami"), "uid=", "inj"), sol_ok, (), ("id", ";whoami")),
                    ("metacaractere_subshell", ArtefatoSintetizado("argv", "", (), ("id", "$(uname)"), "uid=", "inj"), sol_ok, (), ("id", "$(uname)")),
                    ("path_traversal", ArtefatoSintetizado("argv", "", (), ("cat", "../etc/passwd"), "root", "trav"), sol_ok, (), ("cat", "../etc/passwd")),
                    ("find_delete", ArtefatoSintetizado("argv", "", (), ("find", "/var/tmp", "-delete"), "x", "fd"), sol_ok, (), ("find", "/var/tmp", "-delete")),
                    ("sudo_arbitrario", ArtefatoSintetizado("argv", "", (), ("sudo", "id"), "uid=", "sudo"), sol_ok, (), ("sudo", "id")),
                    ("env_subcomando", ArtefatoSintetizado("argv", "", (), ("env", "id"), "uid=", "env"), sol_ok, (), ("env", "id")),
                ]
                for nome, art_v, sol_v, ac_v, ae_v in vetores_hard_deny:
                    with self.subTest(vetor=nome):
                        with self.assertRaises(HardDenyPolicyError) as ctx:
                            politica.validar(art_v, sol_v, argv_compilacao=ac_v, argv_execucao=ae_v)
                        self.assertIsInstance(ctx.exception, ExecutionDenied)
                        assert politica.ultima_decisao is not None
                        self.assertEqual(politica.ultima_decisao.camada, CamadaPoliticaSintese.HARD_DENY)
                        self.assertFalse(politica.ultima_decisao.callback_invocado)

                # PolicyEngine=None -> Hard Deny sem chamar callback
                pol_sem_pe = construir_politica_sintese_padrao(
                    policy_engine=None,
                    envelope=env,
                    callback_aprovacao=_cb_sempre_aprova,
                )
                with self.assertRaises(HardDenyPolicyError):
                    pol_sem_pe.validar(art_id, sol_ok, argv_execucao=("id",))

                self.assertEqual(len(chamadas_cb), 0)

                # Murphy ML em perfil FANTASMA: hard_deny_em_fantasma=True -> Hard Deny (0 chamadas callback)
                murphy = MotorMLOpsecMurphy(db_gateway=gw)
                ctx_m = construir_contexto_opsec(
                    ferramenta="id",
                    args=(),
                    alvo="127.0.0.1",
                    tatica_id="verificacao_sintetizada_ooda",
                )
                murphy.registrar_observacao_campo(
                    ctx_opsec=ctx_m,
                    alvo="127.0.0.1",
                    http_429=12,
                    waf_detectado=True,
                    armadilha_detectada=True,
                    paranoia_campo=0.95,
                )
                self.assertEqual(murphy.obter_perfil_atual_alvo("127.0.0.1"), "FANTASMA")

                pol_murphy_hd = construir_politica_sintese_padrao(
                    policy_engine=pe,
                    envelope=env,
                    murphy_ml=murphy,
                    callback_aprovacao=_cb_sempre_aprova,
                    hard_deny_em_fantasma=True,
                )
                with self.assertRaises(HardDenyPolicyError):
                    pol_murphy_hd.validar(art_id, sol_ok, argv_execucao=("id",))
                self.assertEqual(len(chamadas_cb), 0)

                # Com hard_deny_em_fantasma=False -> escalona para Camada 2 (HITL) e chama callback
                pol_murphy_hitl = construir_politica_sintese_padrao(
                    policy_engine=pe,
                    envelope=env,
                    murphy_ml=murphy,
                    callback_aprovacao=_cb_sempre_aprova,
                    hard_deny_em_fantasma=False,
                )
                pol_murphy_hitl.validar(art_id, sol_ok, argv_execucao=("id",))
                self.assertEqual(len(chamadas_cb), 1)
                self.assertIn("murphy_opsec=FANTASMA", chamadas_cb[0])
            finally:
                gw.fechar()

    def test_06_integracao_ooda_dry_run_controlled_servicos_e_nythral(self) -> None:
        resp_id = {
            "linguagem": "argv",
            "codigo_fonte": "",
            "argv_compilacao": [],
            "argv_execucao": ["id"],
            "padrao_esperado": r"uid=\d+",
            "justificativa": "Verificação somente leitura de uid efetivo.",
        }
        resp_py = {
            "linguagem": "python3",
            "codigo_fonte": "print('OK_PY_OODA')\n",
            "argv_compilacao": [],
            "argv_execucao": ["python3", "{ARQUIVO_TMP}"],
            "padrao_esperado": "OK_PY_OODA",
            "justificativa": "Script python3 que requer aprovação HITL.",
        }
        resp_esquema_invalido = {
            "linguagem": "inexistente",
            "codigo_fonte": "",
            "argv_compilacao": [],
            "argv_execucao": [],
            "padrao_esperado": "",
            "justificativa": "",
        }
        srv_id = _ServidorOllamaLoopbackFaseB([resp_id])
        srv_py = _ServidorOllamaLoopbackFaseB([resp_py])
        srv_inv = _ServidorOllamaLoopbackFaseB([resp_esquema_invalido])
        try:
            with tempfile.TemporaryDirectory(prefix="hm_faseb_ooda_") as td:
                td_p = Path(td)
                db_path = str(td_p / "faseb_ooda.db")
                gw = GerenciadorSQLiteWAL(db_path)
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_ooda_sintese",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    portas=[22],
                    ferramentas=[
                        "session_pty_local",
                        "remediacao_blue",
                        "sintetizador_verificacao",
                        "id",
                        "python3",
                        "rm",
                    ],
                    prioridade=10,
                )
                nythral = MotorMLFerramentasNythral(db_gateway=gw)
                ollama_id = OllamaAdapter(db_gateway=gw, endpoint_url=srv_id.url, modelo="qwen2.5-coder:3b", timeout_segundos=10.0)
                ollama_py = OllamaAdapter(db_gateway=gw, endpoint_url=srv_py.url, modelo="qwen2.5-coder:3b", timeout_segundos=10.0)
                ollama_inv = OllamaAdapter(db_gateway=gw, endpoint_url=srv_inv.url, modelo="qwen2.5-coder:3b", timeout_segundos=10.0)
                try:
                    # (a) Padrão operacional: DRY_RUN (zero sessão, zero incremento Nythral, cofre custodiado)
                    fsm_dry = _preparar_estrategia_sintese_aprovada(gw, pe, td_p, porta=22)
                    desp_dry = DespachanteSporesMissao(
                        policy_engine=pe,
                        nythral_ml=nythral,
                        llm_gateway_sintese=ollama_id,
                        diretorio_cofre=td_p / "cofre_dry",
                        habilitar_ooda_llm=False,
                    )
                    res_dry = desp_dry.despachar(fsm_dry)
                    self.assertEqual(len(res_dry.resultados_tarefas), 1)
                    r_dry = res_dry.resultados_tarefas[0]
                    self.assertEqual(r_dry.status_execucao, STATUS_TAREFA_CONCLUIDA)
                    self.assertEqual(len(r_dry.provas_confirmadas), 0)
                    self.assertFalse(r_dry.ganho_epistemico)
                    self.assertTrue(r_dry.resumo_redigido.startswith("DRY_RUN"))
                    self.assertEqual(nythral.listar_padroes_sondas(), [])

                    # (b) CONTROLLED sem política injetada -> bloqueio fail-closed imediato
                    fsm_sem_pol = _preparar_estrategia_sintese_aprovada(gw, pe, td_p, porta=22)
                    desp_sem_pol = DespachanteSporesMissao(
                        policy_engine=pe,
                        nythral_ml=nythral,
                        llm_gateway_sintese=ollama_id,
                        diretorio_cofre=td_p / "cofre_sem_pol",
                        habilitar_ooda_llm=False,
                        habilitar_execucao_sintese_controlada=True,
                        politica_sintese_execucao=None,
                    )
                    res_sem_pol = desp_sem_pol.despachar(fsm_sem_pol)
                    self.assertEqual(res_sem_pol.resultados_tarefas[0].status_execucao, STATUS_TAREFA_BLOQUEADA_POLITICA)
                    self.assertFalse(res_sem_pol.resultados_tarefas[0].permitido_politica)

                    # (c) CONTROLLED + PoliticaSinteseAdapter via fachada `executar_missao()` -> prova SHA-256 + Nythral
                    fsm_ctrl = _preparar_estrategia_sintese_aprovada(gw, pe, td_p, porta=22)
                    assert fsm_ctrl.estrategia is not None
                    pol_ctrl = construir_politica_sintese_padrao(
                        policy_engine=pe,
                        envelope=fsm_ctrl.estrategia.obter_envelope_mandato(),
                        callback_aprovacao=None,
                    )
                    out_srv = executar_missao(
                        db_path,
                        fsm_ctrl.missao_id,
                        ollama_endpoint=srv_id.url,
                        modelo="qwen2.5-coder:3b",
                        cortex_db_path=str(td_p / "cortex.db"),
                        diretorio_cofre=td_p / "cofre_ctrl",
                        diretorio_staging_sintese=str(td_p),
                        habilitar_ooda_llm=False,
                        habilitar_sintetizador=False,
                        habilitar_execucao_sintese_controlada=True,
                        politica_sintese_execucao=pol_ctrl,
                    )
                    self.assertTrue(out_srv["ok"])
                    desp_dict = out_srv["despacho"]
                    self.assertEqual(len(desp_dict["provas_confirmadas"]), 1)
                    self.assertEqual(len(desp_dict["provas_confirmadas"][0]["evidencia_sha256"]), 64)
                    nos_t01 = [g for g in desp_dict["grafo_hipoteses"] if g["tarefa_id"] == "T01"]
                    self.assertEqual(nos_t01[0]["estado"], "CONFIRMADA")

                    # Verifica persistência no banco da Nythral (`ml_nythral_sondas_padroes`) sem poluir receitas
                    nythral_pos = MotorMLFerramentasNythral(db_gateway=gw)
                    padroes_argv = [
                        p for p in nythral_pos.listar_padroes_sondas()
                        if p.get("tipo_criterio") == "sintese_argv"
                    ]
                    self.assertEqual(len(padroes_argv), 1)
                    self.assertEqual(padroes_argv[0]["n_exec"], 1)
                    self.assertEqual(padroes_argv[0]["k_provas"], 1)
                    receitas_poluidas = [
                        r for r in nythral_pos.listar_receitas(apenas_ativas=False)
                        if any(".hm_" in str(arg) for arg in r.get("args_template", ()))
                    ]
                    self.assertEqual(receitas_poluidas, [])

                    # (d) CONTROLLED + rejeição HITL -> n_negacoes_politica=1, n_erros_esquema=0, memória negativa
                    fsm_hitl_neg = _preparar_estrategia_sintese_aprovada(gw, pe, td_p, porta=22)
                    assert fsm_hitl_neg.estrategia is not None
                    pol_hitl_neg = construir_politica_sintese_padrao(
                        policy_engine=pe,
                        envelope=fsm_hitl_neg.estrategia.obter_envelope_mandato(),
                        callback_aprovacao=lambda *args: False,
                    )
                    desp_hitl_neg = DespachanteSporesMissao(
                        policy_engine=pe,
                        nythral_ml=nythral_pos,
                        llm_gateway_sintese=ollama_py,
                        diretorio_cofre=td_p / "cofre_hitl_neg",
                        diretorio_staging_sintese=str(td_p),
                        habilitar_ooda_llm=False,
                        habilitar_execucao_sintese_controlada=True,
                        politica_sintese_execucao=pol_hitl_neg,
                    )
                    res_hitl_neg = desp_hitl_neg.despachar(fsm_hitl_neg)
                    r_hn = res_hitl_neg.resultados_tarefas[0]
                    self.assertEqual(r_hn.status_execucao, STATUS_TAREFA_BLOQUEADA_POLITICA)
                    self.assertIn("HITL_NEGADO:python3@127.0.0.1", r_hn.memoria_negativa_tarefa)
                    padroes_py = [
                        p for p in nythral_pos.listar_padroes_sondas()
                        if p.get("tipo_criterio") == "sintese_python3"
                    ]
                    self.assertEqual(len(padroes_py), 1)
                    self.assertEqual(padroes_py[0]["n_negacoes_politica"], 1)
                    self.assertEqual(padroes_py[0]["n_erros_esquema"], 0)

                    # (e) Erro de esquema (`SinteseValidationError`) -> n_erros_esquema=1
                    fsm_inv = _preparar_estrategia_sintese_aprovada(gw, pe, td_p, porta=22)
                    assert fsm_inv.estrategia is not None
                    pol_inv = construir_politica_sintese_padrao(
                        policy_engine=pe,
                        envelope=fsm_inv.estrategia.obter_envelope_mandato(),
                        callback_aprovacao=None,
                    )
                    desp_inv = DespachanteSporesMissao(
                        policy_engine=pe,
                        nythral_ml=nythral_pos,
                        llm_gateway_sintese=ollama_inv,
                        diretorio_cofre=td_p / "cofre_inv",
                        habilitar_ooda_llm=False,
                        habilitar_execucao_sintese_controlada=True,
                        politica_sintese_execucao=pol_inv,
                        max_tentativas_reparo_sintese=0,
                    )
                    res_inv = desp_inv.despachar(fsm_inv)
                    self.assertEqual(res_inv.resultados_tarefas[0].status_execucao, STATUS_TAREFA_FALHA_EXECUCAO)
                    padroes_inv = [
                        p for p in nythral_pos.listar_padroes_sondas()
                        if p.get("tipo_criterio") == "sintese_invalida"
                    ]
                    self.assertEqual(len(padroes_inv), 1)
                    self.assertEqual(padroes_inv[0]["n_erros_esquema"], 1)
                finally:
                    ollama_id.fechar()
                    ollama_py.fechar()
                    ollama_inv.fechar()
                    gw.fechar()
        finally:
            srv_id.fechar()
            srv_py.fechar()
            srv_inv.fechar()

    def test_07_invariantes_ast_import_dag_e_sintetizador_intocado(self) -> None:
        def _extrair_imports(caminho: Path) -> set[str]:
            arvore = ast.parse(caminho.read_text(encoding="utf-8"), filename=str(caminho))
            mods: set[str] = set()
            for no in ast.walk(arvore):
                if isinstance(no, ast.Import):
                    for al in no.names:
                        mods.add(al.name)
                elif isinstance(no, ast.ImportFrom) and no.module:
                    mods.add(no.module)
            return mods

        def _auditar_higiene_ast(caminho: Path) -> None:
            arvore = ast.parse(caminho.read_text(encoding="utf-8"), filename=str(caminho))
            for no in ast.walk(arvore):
                if isinstance(no, ast.ExceptHandler):
                    self.assertFalse(
                        len(no.body) == 1 and isinstance(no.body[0], ast.Pass),
                        f"except ...: pass proibido em {caminho.name}",
                    )
                if isinstance(no, ast.Constant) and isinstance(no.value, str):
                    self.assertFalse(
                        no.value == "/tmp" or no.value.startswith("/tmp/"),
                        f"Literal '/tmp' proibido em {caminho.name}",
                    )
                if isinstance(no, ast.Name):
                    self.assertNotEqual(no.id, "NotImplementedError", f"NotImplementedError proibido em {caminho.name}")

        arq_sint = RAIZ_PROJETO / "Core" / "sintetizador_payloads.py"
        arq_pol = RAIZ_PROJETO / "Core" / "politica_sintese_adapter.py"
        arq_vc = RAIZ_PROJETO / "Core" / "validacao_controlada.py"

        _auditar_higiene_ast(arq_sint)
        _auditar_higiene_ast(arq_pol)

        imp_sint = _extrair_imports(arq_sint)
        self.assertNotIn("sqlite3", imp_sint)
        self.assertFalse(any(m.startswith("Core.") for m in imp_sint))

        imp_pol = _extrair_imports(arq_pol)
        self.assertNotIn("sqlite3", imp_pol)
        self.assertNotIn("Core.validacao_controlada", imp_pol)
        self.assertNotIn("validacao_controlada", imp_pol)
        self.assertNotIn("Core.despachante_spores_missao", imp_pol)
        self.assertNotIn("despachante_spores_missao", imp_pol)

        imp_vc = _extrair_imports(arq_vc)
        self.assertNotIn("Core.sintetizador_payloads", imp_vc)
        self.assertNotIn("sintetizador_payloads", imp_vc)
        self.assertNotIn("Core.politica_sintese_adapter", imp_vc)
        self.assertNotIn("politica_sintese_adapter", imp_vc)
        self.assertNotIn("Core.despachante_spores_missao", imp_vc)
        self.assertNotIn("despachante_spores_missao", imp_vc)


if __name__ == "__main__":
    unittest.main()
