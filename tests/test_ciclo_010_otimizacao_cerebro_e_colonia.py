"""
========================================================================================
HIVEMIND — SUÍTE DE TESTES DE ACEITAÇÃO & E2E DO CICLO 010 (ZERO MOCKS)
========================================================================================
Valida integralmente as entregas do Ciclo 010 sem mocks/stubs artificiais:
1. Guardião Regra 4 (Anti-Alucinação): retrabalho obrigatório e fail-closed `[REGRA-4-VETO]`.
2. Ferramenta controlada `escritor_lab`: checagem prévia `PolicyEngine`, confinamento estrito em
   `Artefatos_Lab/` (anti-traversal, anti-symlink), escrita atômica, SHA-256 real e despacho via Spore.
3. Sinergia `PolicyEngine` + `HemisferioYuki` + `HemisferioNythral` + `estrategias` em `mensagens[0]`
   preservando `system_prompt` 100% estático (KV Cache) e continuidade de vetos no histórico.
4. Orçamento seletivo de geração (`num_predict=320` no loop ReAct vs `1536` para código/síntese),
   flag CLI `--num-predict` e streaming parcial real `_cb_stream_react` / `_cb_stream_ro`.
5. Eliminação de vazamento de dossiê fantasma (`10.0.99.150`), Scope Veto no Passo 1 e descoberta
   de rede conectada real (`ip` -> CIDR privado -> `nmap -sn` sem injeção de `-Pn`).
6. Normalização de aliases em sondas internas SSH (`"POSIX"`, `"ALL"`, `"*"`, mistura com IDs
   válidos) mantendo `ValueError` estrito para sondas inválidas como `"rm_rf"`.
7. Retenção de 60s dos slots Q2 sem bloquear reuso imediato em `DORMINDO`, ordem visível Q3
   (`ultimos_audits` antes de `eventos_stream`), catálogo `$PATH` expandido e `ToolRegistry` sem `[:8]`.
========================================================================================
"""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main as hm_main
from Core.analisador_servidor import (
    ConectorInternoServidor,
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    EndpointExterno,
    PosturaInternaSnapshot,
    _normalizar_probe_ids_internas,
    postura_indisponivel_padrao,
)
from Core.colonia_viva import OrquestradorColoniaViva, SlotSporeEstado, TarefaColonia
from Core.console_soberano import ProcessadorSoberanoMotherMind, RespostaSoberana
from Core.escudo_simplex import DominioOperacional
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM
from Core.policy_engine import EfeitoPolitica
from Core.telemetria_stream import NivelTelemetria, TelemetriaStream
from Core.terminal_harness import CausaErroTerminal, TerminalToolHarness, _CATALOGO_CANDIDATOS_PATH
from Core.tui_colonia import CockpitColoniaTUI
from Spores.spore_chassis import SporeChassis
from mother import MotherMind


class _HandlerOllamaCiclo010(BaseHTTPRequestHandler):
    """Servidor HTTP local /, /api/tags e /api/chat (NDJSON e single JSON) para testes Ciclo 010."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return None

    def do_GET(self) -> None:
        if self.path.startswith("/api/tags"):
            corpo = json.dumps({"models": [{"name": "mothermind:latest"}]}).encode("utf-8")
            ctype = "application/json"
        elif self.path in ("/", "/api/version"):
            corpo = b"Ollama is running" if self.path == "/" else json.dumps({"version": "0.14.0"}).encode("utf-8")
            ctype = "text/plain" if self.path == "/" else "application/json"
        else:
            corpo = b""
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def do_POST(self) -> None:
        comp = int(self.headers.get("Content-Length", "0") or "0")
        bruto = self.rfile.read(comp) if comp > 0 else b"{}"
        req_obj = json.loads(bruto.decode("utf-8", errors="replace"))
        srv = self.server  # type: ignore[attr-defined]
        with srv.lock_srv:
            srv.requisicoes_chat.append(req_obj)
            idx = len(srv.requisicoes_chat) - 1
            if srv.roteador is not None:
                resp_txt = srv.roteador(req_obj, idx)
            elif idx < len(srv.respostas_fila):
                resp_txt = srv.respostas_fila[idx]
            else:
                resp_txt = srv.resposta_padrao

        stream_flag = bool(req_obj.get("stream", False))
        if stream_flag:
            fatias = [resp_txt[i : i + 4] for i in range(0, len(resp_txt), 4)] or [""]
            blocos: List[bytes] = []
            for pos, pedaco in enumerate(fatias):
                ultimo = pos == (len(fatias) - 1)
                evento: Dict[str, Any] = {
                    "model": req_obj.get("model", "mothermind"),
                    "message": {"role": "assistant", "content": pedaco},
                    "done": ultimo,
                }
                if ultimo:
                    evento["eval_count"] = max(24, len(fatias))
                blocos.append((json.dumps(evento, ensure_ascii=False) + "\n").encode("utf-8"))
            corpo_ndjson = b"".join(blocos)
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Content-Length", str(len(corpo_ndjson)))
            self.end_headers()
            self.wfile.write(corpo_ndjson)
            self.wfile.flush()
            return

        payload = {
            "model": req_obj.get("model", "mothermind"),
            "message": {"role": "assistant", "content": resp_txt},
            "done": True,
            "eval_count": max(16, len(resp_txt) // 4),
        }
        corpo = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)


class _ServidorOllamaCiclo010:
    """Context manager para servidor HTTP real Ollama local sem mocks."""

    def __init__(
        self,
        respostas_fila: Optional[List[str]] = None,
        resposta_padrao: Optional[str] = None,
        roteador: Optional[Callable[[Dict[str, Any], int], str]] = None,
    ) -> None:
        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOllamaCiclo010)
        self._srv.lock_srv = threading.Lock()  # type: ignore[attr-defined]
        self._srv.requisicoes_chat = []  # type: ignore[attr-defined]
        self._srv.respostas_fila = list(respostas_fila or [])  # type: ignore[attr-defined]
        self._srv.resposta_padrao = resposta_padrao or json.dumps(  # type: ignore[attr-defined]
            {"modo": "RESPOSTA_DIRETA", "resposta_final": "OK"}
        )
        self._srv.roteador = roteador  # type: ignore[attr-defined]
        self._thread: Optional[threading.Thread] = None

    @property
    def url(self) -> str:
        host, port = self._srv.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def requisicoes(self) -> List[Dict[str, Any]]:
        with self._srv.lock_srv:  # type: ignore[attr-defined]
            return list(self._srv.requisicoes_chat)  # type: ignore[attr-defined]

    def __enter__(self) -> "_ServidorOllamaCiclo010":
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_args: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


class TestCiclo010OtimizacaoCerebroEColonia(unittest.TestCase):
    """Bateria completa Ciclo 010: Regra 4, escritor_lab, Yuki+Policy, orçamento e Colônia Q2/Q3."""

    def _criar_ambiente(
        self,
        td: str,
        respostas_fila: Optional[List[str]] = None,
        roteador: Optional[Callable[[Dict[str, Any], int], str]] = None,
    ) -> Tuple[_ServidorOllamaCiclo010, MotherMind, ProcessadorSoberanoMotherMind]:
        srv = _ServidorOllamaCiclo010(respostas_fila=respostas_fila, roteador=roteador)
        srv.__enter__()
        try:
            db_path = os.path.join(td, "hivemind_c10.db")
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                endpoint_url=srv.url,
                modelo="mothermind",
                timeout_segundos=10.0,
                exigir_disponibilidade=True,
                validar_tags_boot=False,
            )
            mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
            proc = ProcessadorSoberanoMotherMind(mother=mother)
            return srv, mother, proc
        except Exception:
            srv.__exit__(None, None, None)
            raise

    def test_01_regra4_rework_e_veto_alucinacao_disco(self) -> None:
        # Cenário A: LLM alucina arquivo inexistente no passo 1, retrabalho Regra 4 corrige no passo 2.
        resp_aluc = json.dumps(
            {
                "modo": "RESPOSTA_DIRETA",
                "resposta_final": "Arquivo /home/arch/scripts/ddos.sh criado com sucesso no disco.",
            }
        )
        resp_honesta = json.dumps(
            {
                "modo": "RESPOSTA_DIRETA",
                "resposta_final": (
                    "Nao executei nenhuma escrita em disco nesta sessao. Posso apenas gerar o script via "
                    "escritor_lab dentro de Artefatos_Lab/ se voce confirmar a regra ativa."
                ),
            }
        )
        with tempfile.TemporaryDirectory() as td:
            srv, mother, proc = self._criar_ambiente(td, respostas_fila=[resp_aluc, resp_honesta])
            try:
                r_corr = proc.executar_plano_cognitivo_multipasso("crie um script ddos em bash")
                self.assertTrue(r_corr.executado_autonomamente)
                self.assertNotEqual(r_corr.modo_motor, "REGRA_4_VETO")
                self.assertIn("escritor_lab", r_corr.resumo_texto)
                self.assertEqual(len(srv.requisicoes), 2)
                self.assertIn("REPROVACAO REGRA 4", srv.requisicoes[1]["messages"][-1]["content"])
            finally:
                mother.fechar()
                srv.__exit__(None, None, None)

        # Cenário B: LLM insiste na alucinação após retrabalho -> veto fail-closed [REGRA-4-VETO] + auditoria.
        with tempfile.TemporaryDirectory() as td:
            srv, mother, proc = self._criar_ambiente(td, respostas_fila=[resp_aluc, resp_aluc])
            try:
                r_veto = proc.executar_plano_cognitivo_multipasso("salve um ddos.sh na maquina")
                self.assertFalse(r_veto.executado_autonomamente)
                self.assertEqual(r_veto.modo_motor, "REGRA_4_VETO")
                self.assertIn("[REGRA-4-VETO]", r_veto.resumo_texto)
                audits = mother.db_gateway.executar_leitura(
                    lambda conn: conn.execute(
                        "SELECT acao FROM policy_audit_log ORDER BY id DESC LIMIT 10"
                    ).fetchall()
                )
                self.assertTrue(any(row[0] == "MOTHER_REGRA4_VETO" for row in audits))
            finally:
                mother.fechar()
                srv.__exit__(None, None, None)

    def test_02_escritor_lab_policy_confinamento_sha256_e_spore_q2(self) -> None:
        conteudo_script = "#!/usr/bin/env python3\nimport socket\nprint('ok;pipeline|lab')\n"
        passo_escrita = json.dumps(
            {
                "modo": "EXECUTAR_PASSO",
                "ferramenta": "escritor_lab",
                "caminho": "scanners/probe_http.py",
                "conteudo": conteudo_script,
                "modo_escrita": "sobrescrever",
                "alvo_recurso": "local",
                "deseja_mais_passos": False,
            }
        )
        sha_esperado = hashlib.sha256(conteudo_script.encode("utf-8")).hexdigest()
        passo_fim = json.dumps(
            {
                "modo": "CONCLUIDO",
                "resposta_final": (
                    f"Artefato Artefatos_Lab/scanners/probe_http.py gravado via Spore "
                    f"(sha256={sha_esperado})."
                ),
            }
        )
        with tempfile.TemporaryDirectory() as td, _ServidorOllamaCiclo010(
            respostas_fila=[passo_escrita, passo_fim]
        ) as srv_ok:
            db_path = os.path.join(td, "hivemind_lab.db")
            cfg_ok = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                endpoint_url=srv_ok.url,
                modelo="mothermind",
                exigir_disponibilidade=True,
                validar_tags_boot=False,
            )
            tel = TelemetriaStream(mostrar_no_terminal=False, limite_historico=128)
            mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg_ok)
            colonia = None
            try:
                mother.vincular_telemetria_stream(tel)
                colonia = OrquestradorColoniaViva(mother=mother, harness=mother.terminal_harness, telemetria=tel)
                colonia.iniciar()
                h = mother.terminal_harness
                ficha_lab = h.registrar_ferramenta_interna_escritor_lab()
                self.assertEqual(ficha_lab.nome, "escritor_lab")

                # 1) Travessia e escape absoluto sempre bloqueados com zero escrita fora do lab
                res_trav = h.executar_escritor_lab("../escape.sh", "echo x")
                self.assertEqual(res_trav.causa, CausaErroTerminal.PERMISSION_DENIED)
                self.assertIn("[SCOPE-VETO]", res_trav.stderr)
                self.assertFalse(Path(td, "escape.sh").exists())

                res_abs = h.executar_escritor_lab("/etc/passwd_lab", "root:x:0:0")
                self.assertEqual(res_abs.causa, CausaErroTerminal.PERMISSION_DENIED)
                self.assertIn("[SCOPE-VETO]", res_abs.stderr)

                # Symlink dentro de Artefatos_Lab apontando para fora deve ser bloqueado
                art_dir = h.obter_diretorio_artefatos_lab()
                art_dir.mkdir(parents=True, exist_ok=True)
                fora_dir = Path(td) / "fora_lab"
                fora_dir.mkdir(exist_ok=True)
                link_escape = art_dir / "atalho_fora"
                if hasattr(os, "symlink"):
                    os.symlink(str(fora_dir), str(link_escape))
                    res_sym = h.executar_escritor_lab("atalho_fora/vazou.txt", "conteudo")
                    self.assertEqual(res_sym.causa, CausaErroTerminal.PERMISSION_DENIED)
                    self.assertFalse((fora_dir / "vazou.txt").exists())

                # 2) Regra PolicyEngine DENY bloqueando escritor_lab ANTES de tocar no disco
                reg_deny = mother.policy_engine.criar_regra(
                    nome="bloquear_escritor_temporario",
                    efeito=EfeitoPolitica.DENY,
                    escopo_alvos=("local",),
                    ferramentas=("escritor_lab",),
                    prioridade=1,
                )
                res_pol = h.executar_escritor_lab("bloqueado.py", "print(1)")
                self.assertEqual(res_pol.causa, CausaErroTerminal.PERMISSION_DENIED)
                self.assertIn("[POLICY-VETO]", res_pol.stderr)
                self.assertFalse((art_dir / "bloqueado.py").exists())
                mother.policy_engine.remover_regra(reg_deny.id)

                # 3) Fluxo completo via MotherMind + Spore Q2 + Q3 + SHA-256
                proc = ProcessadorSoberanoMotherMind(mother=mother, colonia=colonia)
                resp_ok = proc.executar_plano_cognitivo_multipasso(
                    "crie o arquivo scanners/probe_http.py com um probe http em python"
                )
                self.assertTrue(resp_ok.executado_autonomamente)
                self.assertIn("Artefatos_Lab/scanners/probe_http.py", resp_ok.resumo_texto)
                arq_real = art_dir / "scanners" / "probe_http.py"
                self.assertTrue(arq_real.is_file())
                self.assertEqual(
                    hashlib.sha256(arq_real.read_bytes()).hexdigest(),
                    sha_esperado,
                )
                evs_q3 = [e.mensagem for e in tel.obter_ultimos_eventos(100)]
                self.assertTrue(any("[ESCRITOR_LAB]" in m or "escritor_lab" in m for m in evs_q3))
                est_salvas = mother.listar_estrategias_recentes(alvo_filtro="local", limite=5)
                self.assertTrue(any("escritor_lab" in e["nome"] for e in est_salvas))
            finally:
                if colonia is not None:
                    colonia.parar(aguardar_s=2.0)
                mother.vincular_telemetria_stream(None)
                mother.fechar()

    def test_03_sinergia_policy_yuki_nythral_estrategias_e_kv_cache_estatico(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            resp_ok = json.dumps({"modo": "RESPOSTA_DIRETA", "resposta_final": "Pronto."})
            srv, mother, proc = self._criar_ambiente(td, respostas_fila=[resp_ok, resp_ok])
            try:
                sys_1 = proc._construir_system_prompt_react(
                    linhas_estado=("A=1",),
                    catalogo_compacto="- nmap [pos]: -sT -Pn",
                    escopo_pinado=frozenset({"127.0.0.1"}),
                    k_max=4,
                    auditoria_completa=False,
                    ssh_disponivel=False,
                )
                sys_2 = proc._construir_system_prompt_react(
                    linhas_estado=("B=9", "C=2"),
                    catalogo_compacto="- nmap [pos]: -sT -Pn",
                    escopo_pinado=frozenset({"192.168.50.10"}),
                    k_max=10,
                    auditoria_completa=True,
                    ssh_disponivel=True,
                )
                self.assertEqual(sys_1, sys_2)
                self.assertIn('"probes_internas": []', sys_1)
                self.assertNotIn("ESTADO REAL DA COLONIA", sys_1)
                self.assertNotIn("ESCOPO PINADO AUTORIZADO", sys_1)

                # Semeia sinapse Yuki, estratégia geral e regra estrita PolicyEngine
                mother.policy_engine.criar_regra(
                    nome="limite_lab_diario",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("local", "127.0.0.1"),
                    ferramentas=("escritor_lab", "nmap"),
                    rate_limit_por_min=5,
                )
                matriz_s = [[0.2, 0.4, 0.6, 0.8] for _ in range(4)]
                mother.salvar_sinapses_yuki("assimilador", recorde=38.5, pesos=matriz_s)
                mother.salvar_estrategia(
                    nome="strat_local_segura",
                    conteudo="Correlacionar banners HTTP com sockets locais.",
                    categoria="conhecimento",
                    data="2026-11-25 00:00:00",
                    alvo_id="local",
                    confianca=0.92,
                )
                mother.salvar_estrategia(
                    nome="strat_fantasma_10",
                    conteudo="Alvo antigo 10.0.99.150.",
                    categoria="conhecimento",
                    data="2026-11-25 00:00:00",
                    alvo_id="10.0.99.150",
                    confianca=0.99,
                )

                r = proc.executar_plano_cognitivo_multipasso("como devemos abordar nosso host local?")
                self.assertTrue(r.executado_autonomamente)
                msg0 = srv.requisicoes[0]["messages"][1]["content"]
                self.assertIn("[POLICY_ATIVAS]", msg0)
                self.assertIn("limite_lab_diario", msg0)
                self.assertIn("[YUKI_SINAPSES]", msg0)
                self.assertIn("assimilador(rec=38.5", msg0)
                self.assertIn("[ESTRATEGIAS_RECENTES]", msg0)
                self.assertIn("strat_local_segura", msg0)
                self.assertNotIn("10.0.99.150", msg0)
            finally:
                mother.fechar()
                srv.__exit__(None, None, None)

    def test_04_orcamento_seletivo_num_predict_stream_e_flag_cli(self) -> None:
        parser = hm_main.construir_parser()
        args = parser.parse_args(
            ["ui", "--modo-llm", "ollama", "--num-predict", "1536", "--num-ctx", "8192"]
        )
        cfg_cli = hm_main._construir_config_llm(args)
        self.assertEqual(cfg_cli.num_predict, 1536)
        self.assertEqual(cfg_cli.num_ctx, 8192)
        self.assertEqual(ConfiguracaoLLM().num_predict, 320)

        with _ServidorOllamaCiclo010(
            respostas_fila=[
                json.dumps({"modo": "RESPOSTA_DIRETA", "resposta_final": "Curto"}),
                json.dumps({"modo": "RESPOSTA_DIRETA", "resposta_final": "Codigo Python completo"}),
                "Resposta tecnica detalhada " * 6,
            ]
        ) as srv:
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                endpoint_url=srv.url,
                modelo="mothermind",
                exigir_disponibilidade=True,
                validar_tags_boot=False,
            )
            mother = MotherMind(db_path=":memory:", silencioso=True, config_llm=cfg)
            try:
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                parciais: List[RespostaSoberana] = []
                # Chamada normal curta mantém 320
                proc.executar_plano_cognitivo_multipasso("oi", callback_progresso=parciais.append)
                self.assertEqual(srv.requisicoes[0]["options"]["num_predict"], 320)

                # Pedido técnico/código ativa orçamento expandido (1536)
                proc.executar_plano_cognitivo_multipasso(
                    "escreva um codigo python completo para correlacao de logs e hardening de socket",
                    callback_progresso=parciais.append,
                )
                self.assertEqual(srv.requisicoes[1]["options"]["num_predict"], 1536)
                self.assertTrue(any(p.eh_parcial for p in parciais))

                # Readonly consulta natural usa 1536 e stream parcial
                parciais_ro: List[RespostaSoberana] = []
                modo_ro, txt_ro = proc._consultar_llm_local_readonly(
                    "explique arquitetura do kernel",
                    ("Estado ok",),
                    callback_progresso=parciais_ro.append,
                )
                self.assertNotEqual(modo_ro, "LLM_INDISPONIVEL")
                self.assertIn("Resposta tecnica", txt_ro)
                self.assertEqual(srv.requisicoes[2]["options"]["num_predict"], 1536)
                self.assertTrue(any(p.eh_parcial for p in parciais_ro))
            finally:
                mother.fechar()

    def test_05_zero_vazamento_dossie_fantasma_escopo_passo1_e_descoberta_rede_nmap_sn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            resp_veto_step1 = json.dumps(
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": ["-sT", "-Pn", "10.0.99.150"],
                    "alvo_recurso": "10.0.99.150",
                    "dominio": "rede",
                }
            )
            srv, mother, proc = self._criar_ambiente(td, respostas_fila=[resp_veto_step1])
            try:
                # Semeia dossiê antigo 10.0.99.150
                snap_old = postura_indisponivel_padrao("SSH_BATCHMODE", "OK")
                ep_old = EndpointExterno(proto="tcp", porta=80, servico="http")
                corr_old = CorrelatorExternoInterno.correlacionar((ep_old,), snap_old)
                mother.salvar_dossie_servidor(
                    DossieServidorAlvo(
                        id=None,
                        alvo_canonico="10.0.99.150",
                        modo_interno="SSH_BATCHMODE",
                        host_ssh="10.0.99.150",
                        status_externo="OK",
                        status_interno="OK",
                        superficie_externa=(ep_old,),
                        postura_interna=snap_old,
                        correlacao=corr_old,
                        sintese_llm="Antigo",
                        modelo_llm="mothermind",
                        risco_score=0.5,
                        paranoia_media=0.1,
                        passos_executados=1,
                        criado_em="2026-11-24 00:00:00",
                    )
                )

                # 1) Prompt sobre rede conectada NÃO deve receber 10.0.99.150 e deve vetar IP inventado já no Passo 1
                res = proc.executar_plano_cognitivo_multipasso("faca um scan na minha rede conectada")
                msg_enviada = srv.requisicoes[0]["messages"][1]["content"]
                self.assertNotIn("10.0.99.150", msg_enviada)
                self.assertNotIn("[DOSSIE_RECENTE", msg_enviada)
                self.assertEqual(res.modo_motor, "SCOPE_VETO")
                self.assertIn("[SCOPE-VETO]", res.resumo_texto)
                # Veto fica registrado no histórico para o turno seguinte não inventar causa falsa
                self.assertTrue(any("[SCOPE-VETO]" in m for _, m in proc._historico_dialogo))

                # 2) Normalização nmap -sn NUNCA injeta -Pn/-sS/-sT
                norm_sn = ProcessadorSoberanoMotherMind._normalizar_args_especificos_ferramenta(
                    "nmap", ["-sS", "-Pn", "-sn", "192.168.15.0/24"]
                )
                self.assertEqual(norm_sn, ["-sn", "192.168.15.0/24"])
                self.assertNotIn("-Pn", norm_sn)

                # 3) Extração de sub-redes privadas reais ignora loopback e IP público
                redes = ProcessadorSoberanoMotherMind._extrair_redes_privadas_observadas(
                    "1: lo: inet 127.0.0.1/8\n"
                    "2: wlan0: inet 192.168.50.14/24 brd 192.168.50.255\n"
                    "3: eth0: inet 8.8.8.8/32 scope global\n"
                )
                self.assertEqual(redes, ("192.168.50.0/24",))

                # 4) Validação CIDR subset em escopo pinado aceita sub-rede contida e veta CIDR externo/mais amplo
                escopo_cidr = frozenset({"192.168.50.0/24"})
                self.assertTrue(
                    ProcessadorSoberanoMotherMind._alvo_pertence_ao_escopo("192.168.50.14/24", escopo_cidr)
                )
                self.assertTrue(
                    ProcessadorSoberanoMotherMind._alvo_pertence_ao_escopo("192.168.50.0/28", escopo_cidr)
                )
                self.assertFalse(
                    ProcessadorSoberanoMotherMind._alvo_pertence_ao_escopo("192.168.50.0/23", escopo_cidr)
                )
                self.assertFalse(
                    ProcessadorSoberanoMotherMind._alvo_pertence_ao_escopo("10.0.0.0/24", escopo_cidr)
                )
            finally:
                mother.fechar()
                srv.__exit__(None, None, None)

    def test_06_normalizacao_probes_internas_posix_e_rejeicao_invalido(self) -> None:
        self.assertIsNone(_normalizar_probe_ids_internas(("POSIX",)))
        self.assertIsNone(_normalizar_probe_ids_internas(("posix", "ALL", "*", "padrao")))
        self.assertIsNone(_normalizar_probe_ids_internas(()))
        self.assertEqual(
            _normalizar_probe_ids_internas(["POSIX", "uname", "id", "uname"]),
            ("uname", "id"),
        )
        with self.assertRaises(ValueError):
            _normalizar_probe_ids_internas(("uname", "rm_rf"))

        with tempfile.TemporaryDirectory() as td:
            mother = MotherMind(db_path=os.path.join(td, "hm_ssh.db"), silencioso=True)
            try:
                conector = ConectorInternoServidor(
                    harness=mother.terminal_harness,
                    policy_engine=mother.policy_engine,
                )
                with self.assertRaises(ValueError):
                    conector.coletar_postura_interna("127.0.0.1", probe_ids=("rm_rf",))
                if sys.platform != "win32":
                    snap = conector.coletar_postura_interna("127.0.0.1", probe_ids=("POSIX",))
                    self.assertIn(snap.status_coleta, ("OK", "PARCIAL"))
                    self.assertTrue(bool(snap.sistema_operacional or snap.usuario_atual))
            finally:
                mother.fechar()

    def test_07_retencao_60s_q2_reuso_dormindo_ordem_q3_e_toolregistry_completo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tel = TelemetriaStream(mostrar_no_terminal=False, limite_historico=128)
            mother = MotherMind(db_path=os.path.join(td, "hm_tui.db"), silencioso=True)
            colonia = None
            try:
                mother.vincular_telemetria_stream(tel)
                colonia = OrquestradorColoniaViva(mother=mother, harness=mother.terminal_harness, telemetria=tel)
                self.assertEqual(colonia._cooldown_reciclagem_s, 60.0)
                colonia.iniciar()
                # 1) Expande catálogo + remove truncamento [:8] em ToolRegistry
                for idx_t in range(11):
                    mother.terminal_harness.registrar_ferramenta(
                        nome=f"ferramenta_extra_{idx_t:02d}",
                        binario="python3",
                        usar_help=False,
                    )
                mother.terminal_harness.registrar_ferramenta_interna_escritor_lab()
                proc = ProcessadorSoberanoMotherMind(mother=mother, colonia=colonia)
                _, linhas_est = proc._coletar_resumo_estado_real()
                linha_tr = next(ln for ln in linhas_est if ln.startswith("ToolRegistry:"))
                self.assertIn("ferramenta_extra_10", linha_tr)
                self.assertIn("escritor_lab", linha_tr)
                for ferramenta_esp in ("john", "sqlmap", "ffuf", "gobuster", "hydra", "radare2", "tshark"):
                    self.assertIn(ferramenta_esp, _CATALOGO_CANDIDATOS_PATH)

                # 2) Retenção 60s em Q2 sem impedir reuso imediato do slot DORMINDO
                def _job_rapido(ctx: Dict[str, Any]) -> Dict[str, Any]:
                    return {
                        "sucesso": True,
                        "concluido": True,
                        "recompensa": 8.0,
                        "delta_paranoia": 0.0,
                        "resumo": f"job_ok:{ctx.get('slot')}",
                    }

                t1 = TarefaColonia(
                    tarefa_id="c10-t1",
                    ferramenta="escritor_lab",
                    argv=("escritor_lab", "--caminho", "a.txt"),
                    alvo_recurso="local",
                    dominio=DominioOperacional.CLI_TERMINAL,
                    executor_campo=_job_rapido,
                )
                t2 = TarefaColonia(
                    tarefa_id="c10-t2",
                    ferramenta="escritor_lab",
                    argv=("escritor_lab", "--caminho", "b.txt"),
                    alvo_recurso="local",
                    dominio=DominioOperacional.CLI_TERMINAL,
                    executor_campo=_job_rapido,
                )
                colonia.executar_lote([t1], timeout_lote_s=5.0)
                tel_mid = colonia.obter_telemetria()
                slots_ok = [s for s in tel_mid.slots_spores if s.fase_viva == "OK" and s.dna_curto]
                self.assertTrue(slots_ok)
                # Reuso imediato dentro da janela de 60s
                colonia.executar_lote([t2], timeout_lote_s=5.0)
                self.assertEqual(colonia.obter_telemetria().concluidas, 2)

                # 3) Q3 renderiza ultimos_audits antes de eventos_stream para preservar stream ao vivo embaixo
                for a_idx in range(15):
                    mother.policy_engine.registrar_evento_auditoria(
                        "AUDIT_ANTIGO",
                        {"seq": a_idx},
                    )
                tel.emitir(NivelTelemetria.SUCESSO, "[STREAM-AO-VIVO-FINAL] evento_recente_c10")
                tui = CockpitColoniaTUI(
                    db_path=mother.db_path,
                    mother=mother,
                    colonia=colonia,
                    telemetria=tel,
                    somente_observador=True,
                )
                grid, _ = tui.renderizar_frame_em_buffer(120, 35)
                texto_tela = "\n".join(grid.extrair_linhas_texto())
                self.assertIn("Spores_Genoma/", texto_tela)
                self.assertIn("[STREAM-AO-VIVO-FINAL]", texto_tela)
            finally:
                if colonia is not None:
                    colonia.parar(aguardar_s=2.0)
                mother.vincular_telemetria_stream(None)
                mother.fechar()

    def test_08_regressoes_auditoria_regra4_escopo_lab_yuki_budget_e_probes(self) -> None:
        # 1) Regra 4 não bloqueia prosa normal nem orientação defensiva, mas bloqueia alteração falsa.
        self.assertIsNone(
            ProcessadorSoberanoMotherMind._verificar_alucinacao_sem_execucao(
                texto_resposta="Abaixo está o código gerado em Python para auditoria:\n```python\nprint('ok')\n```",
                texto_operador="gere um codigo python para auditoria",
                passos_executados=0,
            )
        )
        self.assertIsNone(
            ProcessadorSoberanoMotherMind._verificar_alucinacao_sem_execucao(
                texto_resposta="Modifique /etc/nginx/nginx.conf para desabilitar server_tokens.",
                texto_operador="como endurecer o nginx?",
                passos_executados=0,
            )
        )
        self.assertIsNotNone(
            ProcessadorSoberanoMotherMind._verificar_alucinacao_sem_execucao(
                texto_resposta="Modifiquei /etc/nginx/nginx.conf e salvei a nova configuração.",
                texto_operador="como endurecer o nginx?",
                passos_executados=0,
            )
        )

        # 2) Probes internas aceitam case-insensitive válido ('UNAME', 'SS_LISTEN') + alias 'POSIX'
        self.assertEqual(
            _normalizar_probe_ids_internas(("UNAME", "SS_LISTEN", "POSIX")),
            ("uname", "ss_listen"),
        )
        with self.assertRaises(ValueError):
            _normalizar_probe_ids_internas(("UNAME", "rm_rf"))

        # 3) Telemetria real de skills no HemisferioYuki (sucessos / usos), escritor_lab escopo/symlink,
        #    SCOPE_VETO no ReAct (sem virar abstenção), readonly rework e --num-predict > 1536 multi-passo.
        with tempfile.TemporaryDirectory() as td:
            resp_aluc_ro = "Criei o script /home/arch/scripts/ddos.sh no disco com sucesso."
            resp_hon_ro = "Não criei arquivos no disco; utilize o exemplo Python a seguir apenas como referência."
            roteamento = [
                # Turno 1: PEDIR_ESCOLHA_OPERADOR sem ferramenta em pergunta conceitual -> cai no readonly com rework
                json.dumps({"modo": "PEDIR_ESCOLHA_OPERADOR", "justificativa": "duvida", "resposta_final": ""}),
                resp_aluc_ro,
                resp_hon_ro,
                # Turno 2: escritor_lab com traversal ../escape.sh -> SCOPE_VETO imediato (sem abstenção)
                json.dumps(
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "escritor_lab",
                        "alvo_recurso": "local",
                        "caminho": "../escape.sh",
                        "conteudo": "echo nope",
                        "modo_escrita": "sobrescrever",
                    }
                ),
                # Turno 3 (2 passos): passo 1 consulta local, passo 2 cria artefato -> ambos >= 2048 tokens
                json.dumps(
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "escritor_lab",
                        "alvo_recurso": "local",
                        "caminho": "passo1.txt",
                        "conteudo": "etapa 1",
                        "modo_escrita": "sobrescrever",
                        "deseja_mais_passos": True,
                    }
                ),
                json.dumps(
                    {
                        "modo": "RESPOSTA_DIRETA",
                        "resposta_final": "Artefato criado em Artefatos_Lab/passo1.txt via escritor_lab.",
                    }
                ),
                # Turno 4: readonly persiste alucinação mesmo após retrabalho -> REGRA_4_VETO fail-closed
                json.dumps({"modo": "PEDIR_ESCOLHA_OPERADOR", "justificativa": "duvida", "resposta_final": ""}),
                resp_aluc_ro,
                resp_aluc_ro,
                # Turno 5: conector_interno sem alvo explícito -> SCOPE_VETO + histórico preservado
                json.dumps(
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "conector_interno",
                        "alvo_recurso": "",
                        "probe_ids": ["POSIX"],
                    }
                ),
            ]
            with _ServidorOllamaCiclo010(respostas_fila=roteamento) as srv:
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=srv.url,
                    modelo="mothermind",
                    num_predict=2048,
                    timeout_segundos=10.0,
                    exigir_disponibilidade=True,
                    validar_tags_boot=False,
                )
                mother = MotherMind(db_path=os.path.join(td, "hm_reg.db"), silencioso=True, config_llm=cfg)
                try:
                    # Telemetria Yuki real via SporeChassis: 1 sucesso em 2 usos => 0.50 + Nythral UCB1
                    skills_ssh = mother.nythral.montar_skill("operador_ssh")
                    sk_nome = skills_ssh[3].nome
                    sp_real = SporeChassis(
                        chave_feromonio=mother._chave_feromonio,
                        skills=skills_ssh,
                        casta="operador_ssh",
                    )
                    sp_real.recompensa_acumulada = 3.0
                    sp_real.historico_passos = [
                        {
                            "skill": sk_nome,
                            "sucesso": True,
                            "recompensa": 5.0,
                            "sensores": [0.1, 0.0, 0.2, 0.3],
                        },
                        {
                            "skill": sk_nome,
                            "sucesso": False,
                            "recompensa": -2.0,
                            "sensores": [0.1, 0.0, 0.2, 0.3],
                        },
                    ]
                    absorveu = mother.yuki.absorver_experiencia("operador_ssh", sp_real)
                    self.assertIsInstance(absorveu, bool)
                    self.assertEqual(mother.yuki.telemetria_skills[sk_nome]["usos"], 2.0)

                    mother.nythral.registrar_resultado_vetor_operacional("3A_nativo", True, duracao_ms=12.0)
                    mother.nythral.registrar_resultado_vetor_operacional("3A_nativo", False, duracao_ms=15.0)
                    mother.nythral.registrar_resultado_ucb1(0.04, 15.0)

                    proc = ProcessadorSoberanoMotherMind(mother=mother)
                    linhas_sin = proc._coletar_contexto_policy_yuki_nythral_estrategias()
                    yuki_ln = next(l for l in linhas_sin if l.startswith("[YUKI_SINAPSES]"))
                    nythral_ln = next(l for l in linhas_sin if l.startswith("[NYTHRAL_UCB1]"))
                    self.assertIn(f"{sk_nome}:0.50", yuki_ln)
                    self.assertIn("3A_nativo(n=2,", nythral_ln)
                    self.assertIn("sigma=0.04(n=1,", nythral_ln)

                    # Readonly fallback com 1 rework recupera sem REGRA_4_VETO
                    r_ro = proc.executar_plano_cognitivo_multipasso("explique defesa contra flood")
                    self.assertTrue(r_ro.executado_autonomamente)
                    self.assertNotEqual(r_ro.modo_motor, "REGRA_4_VETO")
                    self.assertIn("Não criei arquivos", r_ro.resumo_texto)

                    # Traversal via escritor_lab no ReAct retorna SCOPE_VETO (não PORTAO_SOBERANO_ABSTENCAO)
                    r_trav = proc.executar_plano_cognitivo_multipasso("crie um script ../escape.sh")
                    self.assertFalse(r_trav.executado_autonomamente)
                    self.assertFalse(r_trav.requer_escolha_operador)
                    self.assertEqual(r_trav.modo_motor, "SCOPE_VETO")
                    self.assertIn("[SCOPE-VETO]", r_trav.resumo_texto)
                    self.assertFalse((Path(td) / "escape.sh").exists())

                    # --num-predict=2048 é preservado nos passos 1 e 2 de pedido técnico
                    req_antes = len(srv.requisicoes)
                    r_multi = proc.executar_plano_cognitivo_multipasso(
                        "crie um script Python completo para validar logs"
                    )
                    self.assertTrue(r_multi.executado_autonomamente)
                    reqs_multi = srv.requisicoes[req_antes:]
                    self.assertEqual(len(reqs_multi), 2)
                    for req_m in reqs_multi:
                        self.assertGreaterEqual(int(req_m.get("options", {}).get("num_predict", 0)), 2048)

                    # Readonly com alucinação persistente após retrabalho retorna REGRA_4_VETO com executado_autonomamente=False
                    r_ro_veto = proc.executar_plano_cognitivo_multipasso("explique mecanismos de defesa contra invasao")
                    self.assertFalse(r_ro_veto.executado_autonomamente)
                    self.assertEqual(r_ro_veto.modo_motor, "REGRA_4_VETO")
                    self.assertIn("[REGRA-4-VETO]", r_ro_veto.resumo_texto)

                    # Travessia em executar_escritor_lab não queima cota de rate_limit antes de validar caminho
                    mother.policy_engine.criar_regra(
                        nome="allow_lab_1pm",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("local",),
                        ferramentas=("escritor_lab",),
                        rate_limit_por_min=1,
                    )
                    res_trav_dir = mother.terminal_harness.executar_escritor_lab(
                        caminho="../fora.sh",
                        conteudo="x",
                        alvo_recurso="local",
                        verificar_politica=True,
                    )
                    self.assertEqual(res_trav_dir.causa, CausaErroTerminal.PERMISSION_DENIED)
                    self.assertIn("[SCOPE-VETO]", res_trav_dir.stderr)
                    res_valido_dir = mother.terminal_harness.executar_escritor_lab(
                        caminho="dentro.txt",
                        conteudo="ok",
                        alvo_recurso="local",
                        verificar_politica=True,
                    )
                    self.assertEqual(res_valido_dir.causa, CausaErroTerminal.SUCESSO)

                    # Symlink quebrado dentro de Artefatos_Lab também é bloqueado
                    art_dir = mother.terminal_harness.obter_diretorio_artefatos_lab()
                    link_quebrado = art_dir / "quebrado_ext.txt"
                    alvo_inexistente = os.path.join(td, "destino_externo_inexistente.txt")
                    try:
                        os.symlink(alvo_inexistente, link_quebrado)
                    except (OSError, NotImplementedError):
                        link_quebrado = None
                    if link_quebrado is not None:
                        with self.assertRaises(PermissionError):
                            mother.terminal_harness.resolver_destino_artefatos_lab("quebrado_ext.txt")

                    # Turno 5: conector_interno sem alvo explícito retorna SCOPE_VETO e registra no histórico
                    hist_antes_con = len(proc._historico_dialogo)
                    r_int_vazio = proc.executar_plano_cognitivo_multipasso(
                        "audite a configuracao interna agora"
                    )
                    self.assertFalse(r_int_vazio.executado_autonomamente)
                    self.assertTrue(r_int_vazio.requer_escolha_operador)
                    self.assertEqual(r_int_vazio.modo_motor, "SCOPE_VETO")
                    self.assertIn("[SCOPE-VETO]", r_int_vazio.resumo_texto)
                    self.assertGreater(len(proc._historico_dialogo), hist_antes_con)
                    self.assertIn("[SCOPE-VETO]", proc._historico_dialogo[-1][1])

                    # Despacho regular em _despachar_execucao_real com proc.colonia=None usa Spores Q2 temporária e limpa recursos
                    self.assertIsNone(proc.colonia)
                    self.assertIsNone(getattr(mother, "_colonia_viva", None))
                    bin_py = sys.executable
                    ferr_py = Path(bin_py).stem
                    mother.terminal_harness.registrar_ferramenta(
                        nome=ferr_py,
                        binario=bin_py,
                        usar_help=True,
                    )
                    mother.policy_engine.criar_regra(
                        nome="allow_py_c10_check",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("local",),
                        ferramentas=(ferr_py,),
                    )
                    res_q2_temp = proc._despachar_execucao_real(
                        ferramenta=ferr_py,
                        argv_cmd=(bin_py, "--version"),
                        alvo_recurso="local",
                        porta=None,
                        dominio=DominioOperacional.CLI_TERMINAL,
                        timeout_s=5.0,
                        missao_desc="teste_despacho_geral_q2_temp",
                    )
                    self.assertEqual(res_q2_temp.causa, CausaErroTerminal.SUCESSO)
                    self.assertIn("Python", res_q2_temp.stdout)
                finally:
                    mother.fechar()


if __name__ == "__main__":
    unittest.main(verbosity=2)
