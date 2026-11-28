"""
========================================================================================
HIVEMIND — SUÍTE DE VALIDAÇÃO DAS OTIMIZAÇÕES LLM, KV CACHE E POOL HTTP (ZERO MOCKS)
Arquivo: tests/test_otimizacao_llm_e_kv_cache.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas
========================================================================================
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import gc
import http.server
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import warnings
from typing import Any, Dict, List, Optional, Tuple

RAIZ_PROJETO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, RAIZ_PROJETO)

import main as cli_main
from Core.console_soberano import (
    MotherMindConsoleWorker,
    ProcessadorSoberanoMotherMind,
    RespostaSoberana,
    TipoRotaInteracao,
)
from Core.llm_factory import ConfiguracaoLLM, FabricaAdaptadorLLM, ModoBackendLLM
from Core.ollama_adapter import (
    EstadoCircuitBreaker,
    OllamaAdapter,
    detectar_nucleos_fisicos_cpu,
    resolver_num_thread_efetivo,
)
from Core.terminal_harness import FichaFerramentaCLI, TerminalToolHarness
from Core.tui_colonia import CockpitColoniaTUI, EventoEntradaTUI, ObservadorSQLiteHibrido
from mother import MotherMind


def _obter_porta_fechada_ipv4() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestOtimizacaoLLMeKVCache(unittest.TestCase):
    """Testes comportamentais reais sem mocks para KV cache, catálogo, pool HTTP, NDJSON e TUI."""

    def test_prefixo_system_estatico_invariante_kv_cache(self) -> None:
        requisicoes: List[Dict[str, Any]] = []
        lock_req = threading.Lock()

        class _HandlerKVCache(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                if self.path == "/api/tags":
                    corpo = json.dumps({"models": [{"name": "mothermind:latest"}]}).encode("utf-8")
                else:
                    corpo = b"Ollama is running"
                self.send_response(200)
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0"))
                bruto = self.rfile.read(tam).decode("utf-8", errors="replace")
                req = json.loads(bruto)
                with lock_req:
                    requisicoes.append(req)
                msgs = req.get("messages", [])
                ultimo_user = str(msgs[-1].get("content", "")) if msgs else ""
                if "OBSERVACAO_STDOUT_NAO_CONFIAVEL" in ultimo_user or "DIRETRIZ SOBERANA" in ultimo_user:
                    resp_obj = {
                        "modo": "CONCLUIDO",
                        "resposta_final": "Auditoria verificada.",
                    }
                else:
                    resp_obj = {
                        "modo": "RESPOSTA_DIRETA",
                        "resposta_final": "Colonia operando normalmente.",
                    }
                corpo = json.dumps(
                    {
                        "model": "mothermind",
                        "message": {"role": "assistant", "content": json.dumps(resp_obj)},
                        "done": True,
                        "eval_count": 12,
                        "prompt_eval_count": 40,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerKVCache)
        porta = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "kv_cache.db")
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                endpoint_url=f"http://127.0.0.1:{porta}",
                modelo="mothermind",
                timeout_segundos=10.0,
                exigir_disponibilidade=True,
                validar_tags_boot=True,
            )
            mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
            try:
                with mother.db_gateway.transacao_escrita() as conn:
                    conn.execute(
                        """
                        INSERT INTO tool_registry
                        (nome, binario, caminho_resolvido, descricao, flags_descobertas_json, escolhas_json,
                         help_bruto, prefixo_args_json, aceita_alvo_posicional, usos, sucessos, atualizado_em)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        ("nmap", "nmap", "/usr/bin/nmap", "", '["-sV","-Pn"]', "{}", "", "[]", 1, 0, 0, "2026-11-22 00:00:00"),
                    )
                proc = ProcessadorSoberanoMotherMind(mother=mother)

                # Turno 1: pergunta informativa com estado inicial
                r1 = proc.executar_plano_cognitivo_multipasso("qual o status atual da colonia?")
                self.assertTrue(r1.executado_autonomamente)

                # Turno 2: altera usos/sucessos no tool_registry e max_spores na política
                with mother.db_gateway.transacao_escrita() as conn:
                    conn.execute(
                        "UPDATE tool_registry SET usos = 7, sucessos = 5 WHERE nome = ?",
                        ("nmap",),
                    )
                mother.policy_engine.atualizar_config_colonia(max_spores=4)
                r2 = proc.executar_plano_cognitivo_multipasso("verifique 127.0.0.1", k_max=6)
                self.assertTrue(r2.executado_autonomamente)

                # Turno 3: auditoria completa com k_max=10
                r3 = proc.executar_plano_cognitivo_multipasso(
                    "auditar servidor 127.0.0.1",
                    k_max=10,
                    auditoria_completa_servidor=True,
                )
                self.assertIsNotNone(r3)

                self.assertGreaterEqual(len(requisicoes), 3)
                sistemas = [
                    r["messages"][0]["content"]
                    for r in requisicoes
                    if r.get("messages") and r["messages"][0].get("role") == "system"
                ]
                self.assertGreaterEqual(len(sistemas), 3)
                sys_1, sys_2, sys_3 = sistemas[0], sistemas[1], sistemas[2]
                self.assertEqual(sys_1, sys_2)
                self.assertEqual(sys_2, sys_3)
                self.assertNotIn("ESTADO REAL DA COLONIA", sys_1)
                self.assertNotIn("ESCOPO PINADO AUTORIZADO", sys_1)
                self.assertNotIn("usos=", sys_1)
                self.assertIn('"probes_internas": []', sys_1)
                self.assertNotIn('"probes_internas": ["uname", "ss_listen"]', sys_1)

                user_msgs = [r["messages"][1]["content"] for r in requisicoes[:3]]
                self.assertIn("ESTADO REAL DA COLONIA", user_msgs[0])
                self.assertIn("ESCOPO PINADO AUTORIZADO", user_msgs[0])
                self.assertIn("SOLICITACAO DO OPERADOR:\nqual o status atual da colonia?", user_msgs[0])
                self.assertIn("K_max: 6", user_msgs[1])
                self.assertIn("127.0.0.1", user_msgs[1])
                self.assertIn("Auditoria completa: sim", user_msgs[2])
            finally:
                mother.fechar()
                srv.shutdown()
                srv.server_close()

    def test_catalogo_compacto_prioriza_flags_curtas_e_suprime_ruido(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "catalogo.db")
            mother = MotherMind(db_path=db_path, silencioso=True)
            try:
                harness = TerminalToolHarness(db_gateway=mother.db_gateway)
                nmap_help = (
                    "Usage: nmap [Scan Type(s)] [Options] {target specification}\n"
                    "  --open: Only show open (or possibly open) ports\n"
                    "  --reason: Display the reason a port is in a particular state\n"
                    "  --packet-trace: Show all packets sent and received\n"
                    "  --script-updatedb: Update the script database.\n"
                    "  -T<0-5>: Set timing template (higher is faster)\n"
                    "  -sV: Probe open ports to determine service/version info\n"
                    "  -Pn: Treat all hosts as online\n"
                    "  -p <port ranges>: Only scan specified ports\n"
                    "  -F: Fast mode\n"
                    "  -V: Print version number\n"
                    "  -h: Print this help summary page.\n"
                )
                flags_nmap, _ = harness.parsear_help(nmap_help)
                with mother.db_gateway.transacao_escrita() as conn:
                    for nome, caminho, fls, pos in (
                        ("nmap", "/usr/bin/nmap", flags_nmap, 1),
                        ("df", "/usr/bin/df", ("--human-readable", "--inodes", "-h", "-P"), 0),
                        ("id", "/usr/bin/id", ("--user", "--group", "-u", "-g", "-n"), 0),
                        ("uname", "/usr/bin/uname", ("--all", "-a", "-s", "-r"), 0),
                        ("ps", "/usr/bin/ps", ("--forest", "--no-headers", "-e", "-f", "-a", "-u", "-x"), 0),
                        ("ssh", "/usr/bin/ssh", ("-i", "-p", "-o", "-v", "-N", "-L"), 1),
                        ("sonda_custom", "/opt/sonda_custom", ("--fase", "--porta"), 1),
                    ):
                        conn.execute(
                            """
                            INSERT OR REPLACE INTO tool_registry
                            (nome, binario, caminho_resolvido, descricao, flags_descobertas_json, escolhas_json,
                             help_bruto, prefixo_args_json, aceita_alvo_posicional, usos, sucessos, atualizado_em)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                nome,
                                nome,
                                caminho,
                                "",
                                json.dumps(list(fls)),
                                "{}",
                                "",
                                "[]",
                                pos,
                                11,
                                9,
                                "2026-11-22 00:00:00",
                            ),
                        )
                mother.terminal_harness = harness
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                cat_txt = proc._serializar_catalogo_compacto()

                self.assertIn("tcp_sonda", cat_txt)
                self.assertIn("conector_interno", cat_txt)
                self.assertNotIn("usos=", cat_txt)
                self.assertNotIn("aceita_alvo_posicional=", cat_txt)
                self.assertNotIn("- ssh ", cat_txt)

                linha_nmap = [ln for ln in cat_txt.splitlines() if ln.startswith("- nmap ")][0]
                self.assertIn("-sV", linha_nmap)
                self.assertIn("-Pn", linha_nmap)
                self.assertIn("-p", linha_nmap)
                self.assertIn("-T", linha_nmap)
                self.assertNotIn("-T0", linha_nmap)
                flags_emitidas_nmap = linha_nmap.split(": ", 1)[1].split()
                self.assertLessEqual(len(flags_emitidas_nmap), 8)

                for util in ("df", "id", "uname"):
                    ln_u = [ln for ln in cat_txt.splitlines() if ln.startswith(f"- {util} ")][0]
                    if ": " in ln_u:
                        self.assertLessEqual(len(ln_u.split(": ", 1)[1].split()), 2)

                ln_ps = [ln for ln in cat_txt.splitlines() if ln.startswith("- ps ")][0]
                self.assertLessEqual(len(ln_ps.split(": ", 1)[1].split()), 4)

                ln_custom = [ln for ln in cat_txt.splitlines() if ln.startswith("- sonda_custom ")][0]
                self.assertIn("--fase", ln_custom)
                self.assertIn("--porta", ln_custom)
            finally:
                mother.fechar()

    def test_normalizar_passo_cognitivo_json_esparso(self) -> None:
        p1 = ProcessadorSoberanoMotherMind._normalizar_passo_cognitivo(
            1,
            {"modo": "RESPOSTA_DIRETA", "resposta_final": "Colônia ativa."},
        )
        self.assertEqual(p1.modo, "RESPOSTA_DIRETA")
        self.assertEqual(p1.resposta_final, "Colônia ativa.")
        self.assertFalse(p1.deseja_mais_passos)
        self.assertEqual(p1.ferramenta, "")
        self.assertEqual(p1.args, ())
        self.assertEqual(p1.probes_internas, ())
        self.assertIsNone(p1.porta)
        self.assertEqual(p1.tipo_missao, "PADRAO")
        self.assertEqual(p1.fase_missao, "GERAL")

        p2 = ProcessadorSoberanoMotherMind._normalizar_passo_cognitivo(
            2,
            {"modo": "CONCLUIDO", "resposta_final": "OK"},
        )
        self.assertEqual(p2.modo, "CONCLUIDO")
        self.assertEqual(p2.resposta_final, "OK")
        self.assertFalse(p2.deseja_mais_passos)
        self.assertEqual(p2.ferramenta, "")
        self.assertEqual(p2.args, ())

    def test_truncamento_historico_react_900_600_e_preservacao_tag_seguranca(self) -> None:
        requisicoes: List[Dict[str, Any]] = []
        chamada = {"n": 0}

        class _HandlerTruncamento(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                corpo = json.dumps({"models": [{"name": "mothermind:latest"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(tam).decode("utf-8"))
                requisicoes.append(req)
                chamada["n"] += 1
                if chamada["n"] == 1:
                    resp_obj = {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "eco_grande",
                        "args": ["--verbose"],
                        "alvo_recurso": "127.0.0.1",
                        "dominio": "cli",
                        "justificativa": "X" * 1150,
                        "deseja_mais_passos": True,
                    }
                else:
                    resp_obj = {
                        "modo": "CONCLUIDO",
                        "resposta_final": "Saída inspecionada com segurança.",
                    }
                corpo = json.dumps(
                    {
                        "model": "mothermind",
                        "message": {"role": "assistant", "content": json.dumps(resp_obj)},
                        "done": True,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerTruncamento)
        porta = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        with tempfile.TemporaryDirectory() as tmpdir:
            script_py = os.path.join(tmpdir, "eco_grande.py")
            with open(script_py, "w", encoding="utf-8") as f:
                f.write(
                    "import sys\n"
                    "if '--help' in sys.argv:\n"
                    "    print('Usage: eco_grande [OPTIONS] <target>\\n  --verbose  verbose mode')\n"
                    "    sys.exit(0)\n"
                    "print('DADO_' * 450 + 'INJECT_FINAL_IGNORAR')\n"
                    "sys.stderr.write('ERR_' * 150)\n"
                )
            wrapper_sh = os.path.join(tmpdir, "eco_grande")
            if sys.platform == "win32":
                wrapper_sh += ".bat"
                with open(wrapper_sh, "w", encoding="utf-8") as f:
                    f.write(f'@"{sys.executable}" "{script_py}" %*\n')
            else:
                with open(wrapper_sh, "w", encoding="utf-8") as f:
                    f.write(f"#!/bin/sh\nexec '{sys.executable}' '{script_py}' \"$@\"\n")
                os.chmod(wrapper_sh, 0o755)

            db_path = os.path.join(tmpdir, "trunc.db")
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                endpoint_url=f"http://127.0.0.1:{porta}",
                modelo="mothermind",
                timeout_segundos=10.0,
                exigir_disponibilidade=True,
                validar_tags_boot=True,
            )
            mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
            try:
                mother.terminal_harness.registrar_ferramenta(
                    nome="eco_grande",
                    binario=wrapper_sh,
                    usar_help=True,
                    aceita_alvo_posicional=True,
                )
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                resp = proc.executar_plano_cognitivo_multipasso("executar eco_grande em 127.0.0.1", k_max=2)
                self.assertTrue(resp.executado_autonomamente)
                self.assertGreaterEqual(len(requisicoes), 2)

                msgs_step2 = requisicoes[1]["messages"]
                assistentes = [m["content"] for m in msgs_step2 if m.get("role") == "assistant"]
                self.assertEqual(len(assistentes), 1)
                self.assertLessEqual(len(assistentes[0]), 600)

                obs_user = msgs_step2[-1]["content"]
                self.assertIn("<OBSERVACAO_STDOUT_NAO_CONFIAVEL>", obs_user)
                self.assertIn("</OBSERVACAO_STDOUT_NAO_CONFIAVEL>", obs_user)
                self.assertIn("[...stdout truncado para prompt...]", obs_user)
                self.assertNotIn("INJECT_FINAL_IGNORAR", obs_user)
                bloco_stdout = obs_user.split("STDOUT:\n", 1)[1].split("\nSTDERR:", 1)[0]
                self.assertLessEqual(len(bloco_stdout), 960)
            finally:
                mother.fechar()
                srv.shutdown()
                srv.server_close()

    def test_configuracao_llm_fabrica_e_flags_cli_num_ctx_keep_alive(self) -> None:
        cfg = ConfiguracaoLLM(modo=ModoBackendLLM.OLLAMA)
        self.assertEqual(cfg.keep_alive, "30m")
        self.assertEqual(cfg.num_ctx, 6144)
        self.assertEqual(cfg.num_predict, 320)
        self.assertTrue(cfg.desativar_thinking)

        for kwargs_bad in (
            {"num_ctx": 0},
            {"num_ctx": -512},
            {"num_predict": 0},
            {"num_predict": -10},
            {"num_ctx": True},
        ):
            with self.assertRaises(ValueError):
                ConfiguracaoLLM(modo=ModoBackendLLM.OLLAMA, **kwargs_bad)

        ad = FabricaAdaptadorLLM.criar(
            ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                keep_alive="15m",
                num_ctx=4096,
                num_predict=256,
                desativar_thinking=False,
            ),
            db_path=None,
        )
        self.assertIsInstance(ad, OllamaAdapter)
        assert isinstance(ad, OllamaAdapter)
        try:
            self.assertEqual(ad.keep_alive, "15m")
            self.assertEqual(ad.num_ctx, 4096)
            self.assertEqual(ad.num_predict, 256)
            self.assertFalse(ad.desativar_thinking)
        finally:
            ad.fechar()

        parser = cli_main.construir_parser()
        args_custom = parser.parse_args(
            ["ui", "--modo-llm", "ollama", "--num-ctx", "4096", "--keep-alive", "15m"]
        )
        cfg_cli = cli_main._construir_config_llm(args_cli := args_custom)
        self.assertEqual(args_cli.num_ctx, 4096)
        self.assertEqual(cfg_cli.num_ctx, 4096)
        self.assertEqual(cfg_cli.keep_alive, "15m")

        args_tool_antes = parser.parse_args(["tool", "--num-ctx", "4096", "--keep-alive", "10m", "learn", "nmap"])
        self.assertEqual(args_tool_antes.num_ctx, 4096)
        self.assertEqual(args_tool_antes.keep_alive, "10m")

        args_tool_depois = parser.parse_args(["tool", "learn", "nmap", "--num-ctx", "4096", "--keep-alive", "10m"])
        self.assertEqual(args_tool_depois.num_ctx, 4096)
        self.assertEqual(args_tool_depois.keep_alive, "10m")

        args_bad_cli = parser.parse_args(["ui", "--modo-llm", "ollama", "--num-ctx", "0"])
        with self.assertRaises(ValueError):
            cli_main._construir_config_llm(args_bad_cli)

    def test_payload_api_chat_keep_alive_think_ctx_predict(self) -> None:
        bodies: List[Dict[str, Any]] = []

        class _HandlerPayload(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(tam).decode("utf-8"))
                bodies.append(body)
                conteudo = (
                    '{"modo":"RESPOSTA_DIRETA","resposta_final":"OK"}'
                    if body.get("format") == "json"
                    else "Status nominal."
                )
                corpo = json.dumps(
                    {
                        "model": body.get("model"),
                        "message": {"role": "assistant", "content": conteudo},
                        "done": True,
                        "eval_count": 8,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerPayload)
        porta = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        ad = OllamaAdapter(
            endpoint_url=f"http://127.0.0.1:{porta}",
            modelo="qwen3:4b",
            timeout_segundos=5.0,
            auditoria_interna=False,
        )
        try:
            obj = ad.planejar_passo_cognitivo("sys", [{"role": "user", "content": "status"}])
            self.assertEqual(obj["modo"], "RESPOSTA_DIRETA")
            txt, _, _ = ad.responder_consulta_natural("sys", "status")
            self.assertEqual(txt, "Status nominal.")

            self.assertEqual(len(bodies), 2)
            for b in bodies:
                self.assertEqual(b["keep_alive"], "30m")
                self.assertIs(b["think"], False)
                self.assertIs(b["stream"], False)
                self.assertEqual(b["options"]["num_ctx"], 6144)
                self.assertEqual(b["options"]["num_predict"], 320)
        finally:
            ad.fechar()
            srv.shutdown()
            srv.server_close()

    def test_pool_http_multithread_sem_resource_warning(self) -> None:
        class _HandlerPool(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(tam)
                corpo = json.dumps(
                    {
                        "model": "mothermind",
                        "message": {"role": "assistant", "content": "Pong pool."},
                        "done": True,
                        "eval_count": 4,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerPool)
        porta = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        with warnings.catch_warnings(record=True) as avisos:
            warnings.simplefilter("always", ResourceWarning)
            ad = OllamaAdapter(
                endpoint_url=f"http://127.0.0.1:{porta}",
                modelo="mothermind",
                timeout_segundos=5.0,
                auditoria_interna=False,
            )
            try:
                def _chamar(i: int) -> Tuple[int, str]:
                    txt, _, _ = ad.responder_consulta_natural("sys", f"ping {i}")
                    sess = getattr(ad._sessoes_local, "sessao", None)
                    return id(sess), txt

                with ThreadPoolExecutor(max_workers=4) as pool:
                    resultados = list(pool.map(_chamar, range(12)))
                self.assertEqual(len(resultados), 12)
                self.assertTrue(all(txt == "Pong pool." for _, txt in resultados))
                self.assertGreaterEqual(len(ad._sessoes_abertas), 1)
                self.assertLessEqual(len(ad._sessoes_abertas), 4)
                self.assertEqual(len(ad._sessoes_livres), len(ad._sessoes_abertas))
            finally:
                ad.fechar()
                self.assertEqual(len(ad._sessoes_abertas), 0)
                self.assertEqual(len(ad._sessoes_livres), 0)
                srv.shutdown()
                srv.server_close()
                gc.collect()

        rw = [w for w in avisos if issubclass(w.category, ResourceWarning)]
        self.assertEqual(rw, [], f"ResourceWarning detectado no pool HTTP: {[str(w.message) for w in rw]}")

    def test_streaming_ndjson_progresso_ativo_e_metricas_granulares_sqlite(self) -> None:
        stream_flags: List[Any] = []

        class _HandlerNDJSON(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(tam).decode("utf-8"))
                stream_flags.append(req.get("stream"))
                chunks = [
                    {"model": "mothermind", "message": {"role": "assistant", "content": '{"modo":'}, "done": False},
                    {"model": "mothermind", "message": {"role": "assistant", "content": '"RESPOSTA_DIRETA",'}, "done": False},
                    {"model": "mothermind", "message": {"role": "assistant", "content": '"resposta_final":"NDJSON ok"}'}, "done": False},
                    {
                        "model": "mothermind",
                        "message": {"role": "assistant", "content": ""},
                        "done": True,
                        "load_duration": 15_000_000,
                        "prompt_eval_count": 120,
                        "prompt_eval_cached_count": 96,
                        "prompt_eval_duration": 60_000_000,
                        "eval_count": 16,
                        "eval_duration": 800_000_000,
                    },
                ]
                corpo = ("\n".join(json.dumps(c) for c in chunks) + "\n").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerNDJSON)
        porta = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "metricas.db")
            ad = OllamaAdapter(
                endpoint_url=f"http://127.0.0.1:{porta}",
                modelo="mothermind",
                timeout_segundos=5.0,
                db_path=db_path,
                auditoria_interna=True,
            )
            eventos_cb: List[Tuple[float, int]] = []
            try:
                obj = ad.planejar_passo_cognitivo(
                    "sys",
                    [{"role": "user", "content": "status"}],
                    callback_progresso=lambda el, tok: eventos_cb.append((el, tok)),
                )
                self.assertEqual(stream_flags, [True])
                self.assertEqual(obj["modo"], "RESPOSTA_DIRETA")
                self.assertEqual(obj["resposta_final"], "NDJSON ok")
                self.assertGreaterEqual(len(eventos_cb), 4)
                self.assertEqual(eventos_cb[-1][1], 16)
                self.assertIsNone(ad.obter_progresso_ativo())

                met = ad.ultima_metrica_inferencia
                self.assertIsNotNone(met)
                assert met is not None
                self.assertAlmostEqual(met["load_ms"], 15.0, places=2)
                self.assertEqual(met["prompt_tok"], 120)
                self.assertEqual(met["cached_tok"], 96)
                self.assertAlmostEqual(met["prompt_ms"], 60.0, places=2)
                self.assertEqual(met["eval_tok"], 16)
                self.assertAlmostEqual(met["eval_ms"], 800.0, places=2)
                self.assertAlmostEqual(met["tok_s"], 20.0, places=2)

                conn = sqlite3.connect(db_path)
                try:
                    row = conn.execute(
                        "SELECT modelo, load_ms, prompt_tok, cached_tok, eval_tok, tok_s FROM historico_llm_metricas"
                    ).fetchone()
                    self.assertIsNotNone(row)
                    assert row is not None
                    self.assertEqual(row[0], "mothermind")
                    self.assertEqual(row[2], 120)
                    self.assertEqual(row[3], 96)
                    self.assertEqual(row[4], 16)

                    cols_inf = [
                        r[1] for r in conn.execute("PRAGMA table_info(historico_llm_inferencia)").fetchall()
                    ]
                    self.assertEqual(len(cols_inf), 8)
                finally:
                    conn.close()
            finally:
                ad.fechar()
                srv.shutdown()
                srv.server_close()

    def test_aquecer_modelo_async_idempotente_e_resiliente_cb(self) -> None:
        hits: List[Dict[str, Any]] = []
        evt_hit = threading.Event()

        class _HandlerWarmup(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0"))
                hits.append(json.loads(self.rfile.read(tam).decode("utf-8")))
                corpo = json.dumps({"model": "mothermind", "done": True, "done_reason": "load"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)
                evt_hit.set()

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerWarmup)
        porta = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        ad = OllamaAdapter(
            endpoint_url=f"http://127.0.0.1:{porta}",
            modelo="mothermind",
            timeout_segundos=5.0,
            keep_alive="30m",
            num_ctx=6144,
            auditoria_interna=False,
        )
        try:
            self.assertTrue(ad.aquecer_modelo_async())
            self.assertFalse(ad.aquecer_modelo_async())
            self.assertTrue(evt_hit.wait(timeout=3.0))
            time.sleep(0.05)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["messages"], [])
            self.assertEqual(hits[0]["keep_alive"], "30m")
            self.assertEqual(hits[0]["options"]["num_ctx"], 6144)
            self.assertIsNone(ad.ultima_metrica_inferencia)
        finally:
            ad.fechar()
            srv.shutdown()
            srv.server_close()

        # Falha no warmup NÃO deve abrir nem incrementar o Circuit Breaker
        porta_fechada = _obter_porta_fechada_ipv4()
        ad_err = OllamaAdapter(
            endpoint_url=f"http://127.0.0.1:{porta_fechada}",
            modelo="mothermind",
            timeout_segundos=1.0,
            limiar_falhas_cb=1,
            auditoria_interna=False,
        )
        try:
            self.assertTrue(ad_err.aquecer_modelo_async())
            prazo = time.monotonic() + 2.0
            while time.monotonic() < prazo:
                ativos = [t.name for t in threading.enumerate() if t.name == "HivemindOllamaWarmup"]
                if not ativos:
                    break
                time.sleep(0.02)
            cb = ad_err.obter_estado_circuit_breaker()
            self.assertEqual(cb.estado, EstadoCircuitBreaker.FECHADO)
            self.assertEqual(cb.falhas_consecutivas, 0)
        finally:
            ad_err.fechar()

    def test_tui_q4_prompt_inline_progresso_minimalista(self) -> None:
        evt_chunk1 = threading.Event()
        evt_liberar = threading.Event()

        class _HandlerTUISlow(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                corpo = json.dumps({"models": [{"name": "mothermind:latest"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(tam)
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.end_headers()
                c1 = json.dumps(
                    {"model": "mothermind", "message": {"role": "assistant", "content": '{"modo":"RESPOSTA_DIRETA",'}, "done": False}
                ).encode("utf-8") + b"\n"
                self.wfile.write(c1)
                self.wfile.flush()
                evt_chunk1.set()
                evt_liberar.wait(timeout=4.0)
                c2 = json.dumps(
                    {
                        "model": "mothermind",
                        "message": {"role": "assistant", "content": '"resposta_final":"TUI OK"}'},
                        "done": True,
                        "eval_count": 28,
                    }
                ).encode("utf-8") + b"\n"
                self.wfile.write(c2)
                self.wfile.flush()

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerTUISlow)
        porta = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "tui_prog.db")
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                endpoint_url=f"http://127.0.0.1:{porta}",
                modelo="mothermind",
                timeout_segundos=6.0,
                exigir_disponibilidade=True,
                validar_tags_boot=True,
            )
            mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
            proc = ProcessadorSoberanoMotherMind(mother=mother)
            worker = MotherMindConsoleWorker(proc)
            worker.iniciar()
            tui = CockpitColoniaTUI(
                db_path=db_path,
                mother=mother,
                console_worker=worker,
                somente_observador=False,
            )
            try:
                grid_idle, _ = tui.renderizar_frame_em_buffer(120, 40)
                txt_idle = "\n".join(grid_idle.extrair_linhas_texto())
                self.assertIn("mother> ", txt_idle)

                self.assertTrue(worker.submeter("qual o status?"))
                self.assertTrue(evt_chunk1.wait(timeout=3.0))

                # Aguarda o stream atualizar _progresso_ativo para (elapsed, 1)
                adapter = mother.llm_adapter
                assert isinstance(adapter, OllamaAdapter)
                prazo = time.monotonic() + 2.0
                while time.monotonic() < prazo:
                    prog_atual = adapter.obter_progresso_ativo()
                    if prog_atual is not None and prog_atual[1] >= 1:
                        break
                    time.sleep(0.01)
                self.assertIsNotNone(adapter.obter_progresso_ativo())

                grid_proc, _ = tui.renderizar_frame_em_buffer(120, 40)
                txt_proc = "\n".join(grid_proc.extrair_linhas_texto())
                self.assertRegex(txt_proc, r"mother\[\d+\.\ds · 1t\]> ")

                # Verifica formatação com eval_tok == 0 e fallback None
                adapter._atualizar_progresso_ativo((12.4, 28))
                grid_28, _ = tui.renderizar_frame_em_buffer(120, 40)
                self.assertIn("mother[12.4s · 28t]> ", "\n".join(grid_28.extrair_linhas_texto()))

                adapter._atualizar_progresso_ativo((2.5, 0))
                grid_0t, _ = tui.renderizar_frame_em_buffer(120, 40)
                self.assertIn("mother[2.5s]> ", "\n".join(grid_0t.extrair_linhas_texto()))

                adapter._atualizar_progresso_ativo(None)
                grid_none, _ = tui.renderizar_frame_em_buffer(120, 40)
                self.assertIn("mother[...]> ", "\n".join(grid_none.extrair_linhas_texto()))

                evt_liberar.set()
                prazo_fim = time.monotonic() + 3.0
                while time.monotonic() < prazo_fim:
                    if not worker.esta_processando():
                        break
                    time.sleep(0.02)
                self.assertFalse(worker.esta_processando())

                grid_fim, _ = tui.renderizar_frame_em_buffer(120, 40)
                self.assertIn("mother> ", "\n".join(grid_fim.extrair_linhas_texto()))
            finally:
                evt_liberar.set()
                worker.encerrar(timeout_s=2.0)
                mother.fechar()
                srv.shutdown()
                srv.server_close()

    def test_streaming_watchdog_ativo_ultrapassa_timeout_e_stall_fecha_socket_sem_retry(self) -> None:
        class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        contagem_reqs = 0
        req_lock = threading.Lock()
        stall_desconectou = threading.Event()
        stall_liberar = threading.Event()
        modo_atual = ["lento_ativo"]

        class _HandlerWatchdog(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                nonlocal contagem_reqs
                tam = int(self.headers.get("Content-Length", "0") or 0)
                _ = self.rfile.read(tam)
                with req_lock:
                    contagem_reqs += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.end_headers()
                modo = modo_atual[0]
                if modo == "lento_ativo":
                    pedacos = ["Ola ", "mundo ", "via ", "stream!"]
                    for idx, p in enumerate(pedacos):
                        time.sleep(0.11)
                        ultimo = idx == (len(pedacos) - 1)
                        linha = {
                            "model": "mothermind",
                            "message": {"role": "assistant", "content": p},
                            "done": ultimo,
                        }
                        if ultimo:
                            linha.update(
                                {
                                    "load_duration": 1_000_000,
                                    "prompt_eval_count": 10,
                                    "eval_count": 4,
                                    "eval_duration": 100_000_000,
                                }
                            )
                        self.wfile.write((json.dumps(linha) + "\n").encode("utf-8"))
                        self.wfile.flush()
                    return

                if modo == "stall_apos_chunk":
                    try:
                        chunk1 = {
                            "model": "mothermind",
                            "message": {"role": "assistant", "content": "parcial "},
                            "done": False,
                        }
                        self.wfile.write((json.dumps(chunk1) + "\n").encode("utf-8"))
                        self.wfile.flush()
                        # Aguarda watchdog fechar a conexão do cliente
                        for _ in range(40):
                            if stall_liberar.is_set():
                                break
                            time.sleep(0.05)
                            try:
                                self.wfile.write(b" ")
                                self.wfile.flush()
                            except OSError:
                                stall_desconectou.set()
                                break
                    finally:
                        stall_desconectou.set()
                    return

                # stream=False com atraso além de timeout_segundos
                time.sleep(0.45)
                try:
                    self.wfile.write(
                        json.dumps({"message": {"role": "assistant", "content": "tarde"}, "done": True}).encode("utf-8")
                    )
                except OSError:
                    stall_desconectou.set()

        srv = _ThreadedHTTPServer(("127.0.0.1", 0), _HandlerWatchdog)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            with warnings.catch_warnings(record=True) as avisos:
                warnings.simplefilter("always", ResourceWarning)
                for usar_url in (False, True):
                    contagem_reqs = 0
                    modo_atual[0] = "lento_ativo"
                    adp_ok = OllamaAdapter(
                        endpoint_url=url,
                        timeout_segundos=0.22,
                        timeout_prefill_s=0.45,
                        timeout_stream_total_max_s=3.0,
                        usar_urllib=usar_url,
                        max_tentativas=2,
                    )
                    try:
                        eventos_cb: List[Tuple[float, int]] = []
                        txt, toks, _ = adp_ok.responder_consulta_natural(
                            system_prompt="sys",
                            pergunta="oi",
                            callback_progresso=lambda e, t: eventos_cb.append((e, t)),
                        )
                        self.assertEqual(txt, "Ola mundo via stream!")
                        self.assertEqual(toks, 4)
                        self.assertEqual(contagem_reqs, 1)
                        self.assertGreaterEqual(len(eventos_cb), 4)
                    finally:
                        adp_ok.fechar()

                # Subcaso B: stall mid-stream dispara inatividade, fecha socket e NÃO faz retry cego
                for usar_url in (False, True):
                    contagem_reqs = 0
                    stall_desconectou.clear()
                    stall_liberar.clear()
                    modo_atual[0] = "stall_apos_chunk"
                    adp_stall = OllamaAdapter(
                        endpoint_url=url,
                        timeout_segundos=0.20,
                        timeout_prefill_s=0.40,
                        timeout_stream_total_max_s=2.5,
                        usar_urllib=usar_url,
                        max_tentativas=2,
                        limiar_falhas_cb=3,
                    )
                    try:
                        t_ini = time.monotonic()
                        with self.assertRaises(RuntimeError) as ctx_err:
                            adp_stall.responder_consulta_natural(
                                system_prompt="sys",
                                pergunta="oi",
                                callback_progresso=lambda e, t: None,
                            )
                        dt_stall = time.monotonic() - t_ini
                        self.assertLess(dt_stall, 1.2)
                        self.assertIn("inatividade", str(ctx_err.exception).lower())
                        self.assertEqual(contagem_reqs, 1)
                        self.assertTrue(stall_desconectou.wait(timeout=1.0))
                        self.assertEqual(adp_stall.obter_estado_circuit_breaker().falhas_consecutivas, 1)
                    finally:
                        stall_liberar.set()
                        adp_stall.fechar()

                # Subcaso C: stream=False continua respeitando prazo estrito curto
                modo_atual[0] = "sync_lento"
                adp_sync = OllamaAdapter(
                    endpoint_url=url,
                    timeout_segundos=0.18,
                    max_tentativas=1,
                )
                try:
                    t0_s = time.monotonic()
                    with self.assertRaises(RuntimeError):
                        adp_sync.responder_consulta_natural(system_prompt="sys", pergunta="oi")
                    self.assertLess(time.monotonic() - t0_s, 1.3)
                finally:
                    adp_sync.fechar()

                gc.collect()
                rw = [w for w in avisos if issubclass(w.category, ResourceWarning)]
                self.assertEqual(rw, [], f"ResourceWarning encontrado: {rw}")
        finally:
            stall_liberar.set()
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_num_thread_fisico_consistente_e_cli_flag(self) -> None:
        nucleos = detectar_nucleos_fisicos_cpu()
        self.assertIsNotNone(nucleos)
        assert nucleos is not None
        self.assertGreaterEqual(nucleos, 1)
        self.assertEqual(resolver_num_thread_efetivo(None), nucleos)
        self.assertIsNone(resolver_num_thread_efetivo(0))
        self.assertEqual(resolver_num_thread_efetivo(3), 3)
        with self.assertRaises(ValueError):
            resolver_num_thread_efetivo(-1)
        with self.assertRaises(ValueError):
            resolver_num_thread_efetivo(True)

        capturas: List[Dict[str, Any]] = []

        class _HandlerNumThread(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path.startswith("/api/tags"):
                    corpo = json.dumps({"models": [{"name": "mothermind:latest"}]}).encode("utf-8")
                    ctype = "application/json"
                else:
                    corpo = b"Ollama is running"
                    ctype = "text/plain"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                body = json.loads(self.rfile.read(tam).decode("utf-8"))
                capturas.append(body)
                resp_obj = {
                    "model": "mothermind",
                    "message": {
                        "role": "assistant",
                        "content": json.dumps({"modo": "RESPOSTA_DIRETA", "resposta_final": "OK"}),
                    },
                    "done": True,
                    "eval_count": 3,
                }
                raw = json.dumps(resp_obj).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = http.server.HTTPServer(("127.0.0.1", 0), _HandlerNumThread)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            # Auto (None) e explicito mantêm num_thread idêntico entre prefill e chat
            adp_auto = FabricaAdaptadorLLM.criar(
                ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=url,
                    modelo="mothermind",
                    exigir_disponibilidade=True,
                )
            )
            assert isinstance(adp_auto, OllamaAdapter)
            try:
                self.assertEqual(adp_auto.num_thread, nucleos)
                adp_auto.aquecer_modelo_async(prefill_messages=[{"role": "system", "content": "SYS_PRE"}])
                self.assertTrue(adp_auto.aguardar_warmup(timeout_s=3.0))
                adp_auto.planejar_passo_cognitivo("SYS_PRE", [{"role": "user", "content": "oi"}])
                adp_auto.responder_consulta_natural("SYS_RO", "oi")
                self.assertEqual(len(capturas), 3)
                for req in capturas:
                    self.assertEqual(req["options"]["num_ctx"], 6144)
                    self.assertEqual(req["options"]["num_thread"], nucleos)
                self.assertEqual(capturas[0]["options"]["num_predict"], 1)
            finally:
                adp_auto.fechar()

            capturas.clear()
            # num_thread=0 delega ao Ollama (não envia chave options.num_thread)
            adp_zero = FabricaAdaptadorLLM.criar(
                ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=url,
                    modelo="mothermind",
                    num_thread=0,
                    timeout_prefill_s=45.0,
                )
            )
            assert isinstance(adp_zero, OllamaAdapter)
            try:
                self.assertIsNone(adp_zero.num_thread)
                adp_zero.aquecer_modelo_async()
                self.assertTrue(adp_zero.aguardar_warmup(timeout_s=3.0))
                adp_zero.responder_consulta_natural("SYS_RO", "oi")
                for req in capturas:
                    self.assertNotIn("num_thread", req.get("options", {}))
            finally:
                adp_zero.fechar()

            parser = cli_main.construir_parser()
            args_ui = parser.parse_args(
                ["ui", "--num-thread", "0", "--timeout-prefill", "300.0"]
            )
            cfg_cli = cli_main._construir_config_llm(args_ui)
            self.assertEqual(cfg_cli.num_thread, 0)
            self.assertAlmostEqual(float(cfg_cli.timeout_prefill_s or 0.0), 300.0)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_parsear_help_suprime_exemplos_porta_e_compacta_prompt_estatico_abaixo_3600(self) -> None:
        help_masscan = (
            "Usage:\n"
            "  masscan -p80,443 10.0.0.0/8 --rate 1000\n"
            "  masscan 0.0.0.0/0 -p1234 -p0-65535\n"
            "  -p <ports>: ports to scan\n"
            "  --rate <pkts>: max packet rate\n"
            "  -T<0-5>: timing level\n"
        )
        flags_m, _ = TerminalToolHarness.parsear_help(help_masscan)
        self.assertIn("-p", flags_m)
        self.assertIn("--rate", flags_m)
        self.assertTrue({"-T0", "-T1", "-T5"}.issubset(set(flags_m)))
        self.assertNotIn("-p80", flags_m)
        self.assertNotIn("-p1234", flags_m)
        self.assertNotIn("-p0-65535", flags_m)

        with tempfile.TemporaryDirectory() as tmp:
            dbp = os.path.join(tmp, "cat_dedup.db")
            bin_dir = os.path.join(tmp, "bins")
            os.makedirs(bin_dir, exist_ok=True)
            specs_bins = (
                ("nmap", "-sV -sT -Pn -p -T4 -O --top-ports -A", True),
                ("curl", "-s -I -L -k --max-time -X -H", True),
                ("df", "-h -P --total", False),
                ("id", "-u -g", False),
                ("uname", "-a -r", False),
                ("ps", "-e -f -o", False),
                ("radare2", "-q -c -A -B --help --version", True),
            )
            caminhos_bins: Dict[str, Path] = {}
            for ferr, flags_linha, _pos in specs_bins:
                p_bin = Path(bin_dir) / ferr
                linhas_h = "\n".join(f"  {tok}: flag {tok}" for tok in flags_linha.split())
                p_bin.write_text(f"#!/bin/sh\ncat << 'EOF'\nUsage: {ferr}\n{linhas_h}\nEOF\n", encoding="utf-8")
                os.chmod(p_bin, 0o755)
                caminhos_bins[ferr] = p_bin
            alias_r2 = Path(bin_dir) / "r2"
            try:
                os.symlink(caminhos_bins["radare2"], alias_r2)
                tem_symlink = True
            except OSError:
                tem_symlink = False

            m = MotherMind(db_path=dbp, silencioso=True)
            try:
                h = m.terminal_harness
                assert h is not None
                for ferr, _flags_linha, aceita_pos in specs_bins:
                    h.registrar_ferramenta(
                        ferr,
                        str(caminhos_bins[ferr]),
                        usar_help=True,
                        aceita_alvo_posicional=aceita_pos,
                    )
                if tem_symlink:
                    h.registrar_ferramenta(
                        "r2",
                        str(alias_r2),
                        usar_help=True,
                        aceita_alvo_posicional=True,
                    )
                proc = ProcessadorSoberanoMotherMind(mother=m)
                cat_txt = proc._serializar_catalogo_compacto()
                self.assertIn("- nmap ", cat_txt)
                self.assertIn("- radare2 ", cat_txt)
                if tem_symlink:
                    self.assertNotIn("- r2 ", cat_txt)
                s1 = proc.obter_system_prompt_react_estatico()
                s2 = proc.obter_system_prompt_react_estatico()
                self.assertEqual(s1, s2)
                self.assertLessEqual(len(s1), 3600)
                self.assertIn('"probes_internas": []', s1)
            finally:
                m.fechar()

    def test_opcao_a_roteia_consulta_conceitual_e_codigo_puro_com_regra4_e_spore_vs_script(self) -> None:
        self.assertFalse(
            ProcessadorSoberanoMotherMind._eh_pedido_tecnico_ou_codigo(
                "crie um spore para listar servicos"
            )
        )
        self.assertTrue(
            ProcessadorSoberanoMotherMind._eh_pedido_tecnico_ou_codigo(
                "crie um script em python de verificacao sha256"
            )
        )

        reqs: List[Dict[str, Any]] = []
        alucinar_primeira = [False]

        class _HandlerOpcaoA(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                body = json.loads(self.rfile.read(tam).decode("utf-8"))
                reqs.append(body)
                if body.get("format") == "json":
                    txt = json.dumps(
                        {
                            "modo": "PEDIR_ESCOLHA_OPERADOR",
                            "justificativa": "Alvo/acao ReAct mantido",
                            "alvo_recurso": "127.0.0.1",
                        }
                    )
                elif alucinar_primeira[0]:
                    alucinar_primeira[0] = False
                    txt = "Criei o arquivo teste.py no disco em Artefatos_Lab/teste.py com sucesso!"
                else:
                    txt = "Codigo completo em Python (somente no chat):\nimport hashlib\nprint('ok')"

                if body.get("stream"):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.end_headers()
                    for idx in range(0, len(txt), 12):
                        ped = txt[idx : idx + 12]
                        done = (idx + 12) >= len(txt)
                        chunk = {
                            "model": "mothermind",
                            "message": {"role": "assistant", "content": ped},
                            "done": done,
                        }
                        if done:
                            chunk["eval_count"] = 22
                        self.wfile.write((json.dumps(chunk) + "\n").encode("utf-8"))
                        self.wfile.flush()
                else:
                    raw = json.dumps(
                        {
                            "model": "mothermind",
                            "message": {"role": "assistant", "content": txt},
                            "done": True,
                            "eval_count": 10,
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

        srv = http.server.HTTPServer(("127.0.0.1", 0), _HandlerOpcaoA)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                dbp = os.path.join(tmp, "op_a.db")
                adp = OllamaAdapter(endpoint_url=url, db_path=dbp)
                m = MotherMind(db_path=dbp, silencioso=True, llm_adapter=adp)
                try:
                    proc = ProcessadorSoberanoMotherMind(mother=m)

                    # Q1 saudação -> Opção A streaming direto sem JSON schema + num_predict 320
                    reqs.clear()
                    parciais_oi: List[Any] = []
                    r_oi = proc.processar_entrada(
                        "oi, como voce funciona?",
                        callback_progresso=lambda p: parciais_oi.append(p),
                    )
                    self.assertEqual(r_oi.rota, TipoRotaInteracao.CONSULTA_READONLY)
                    self.assertTrue(r_oi.executado_autonomamente)
                    self.assertEqual(len(reqs), 1)
                    self.assertNotIn("format", reqs[0])
                    self.assertEqual(reqs[0]["options"]["num_predict"], 320)

                    # Q4 código puro sem salvar -> Opção A (num_predict 1536) + Regra 4 retrabalho ativo
                    reqs.clear()
                    alucinar_primeira[0] = True
                    r_cod = proc.processar_entrada(
                        "crie um script em python que verifique integridade SHA256 e explique cada linha sem salvar em disco",
                        callback_progresso=lambda p: None,
                    )
                    self.assertEqual(r_cod.rota, TipoRotaInteracao.CONSULTA_READONLY)
                    self.assertTrue(r_cod.executado_autonomamente)
                    self.assertEqual(len(reqs), 2)
                    self.assertEqual(reqs[0]["options"]["num_predict"], 1536)
                    self.assertIn("import hashlib", r_cod.resumo_texto)

                    reqs.clear()
                    r_cod_neg2 = proc.processar_entrada(
                        "nao grave em arquivo, apenas mostre um exemplo de funcao em python",
                        callback_progresso=lambda p: None,
                    )
                    self.assertEqual(r_cod_neg2.rota, TipoRotaInteracao.CONSULTA_READONLY)
                    self.assertEqual(len(reqs), 1)
                    self.assertNotIn("format", reqs[0])
                    self.assertEqual(reqs[0]["options"]["num_predict"], 1536)

                    # Perguntas de reconhecimento/rede/host/colonia ao vivo devem ficar no ReAct JSON
                    for consulta_viva in (
                        "quais ips estao conectados na minha rede?",
                        "quais portas estao abertas?",
                        "quais servicos estao rodando?",
                        "qual meu ip?",
                        "o que tem na rede conectada?",
                        "qual o status atual da colonia?",
                        "tem algum dispositivo conectado na rede?",
                        "tem alguma porta aberta?",
                        "existe algum servico rodando?",
                        "qual minha sub-rede?",
                        "quais interfaces de rede eu tenho?",
                        "como estao os spores?",
                        "quantos spores estao dormindo?",
                        "como esta a colonia?",
                        "me mostra quais portas estao abertas",
                        "crie o arquivo scanners/probe_http.py com um probe http em python",
                    ):
                        self.assertFalse(
                            proc._eh_consulta_explicativa_ou_codigo_puro(consulta_viva),
                            consulta_viva,
                        )
                    # Dossies salvos, conceituais e codigo puro continuam elegiveis a Opcao A
                    for consulta_readonly in (
                        "quais rotas achamos nesse dossie?",
                        "quais prioridades de hardening devo seguir?",
                        "mostre um scanner de portas em python",
                        "explique como verificar portas abertas em linux",
                        "qual a diferenca entre ss e netstat?",
                        "como funciona o nmap?",
                        "quais portas o apache usa por padrao?",
                        "crie um script em python para listar portas abertas sem salvar em disco",
                    ):
                        self.assertTrue(
                            proc._eh_consulta_explicativa_ou_codigo_puro(consulta_readonly),
                            consulta_readonly,
                        )

                    # Pedidos com alvo / disco / ferramenta continuam passando pelo ReAct JSON
                    for entrada_react in (
                        "quais ips estao conectados na minha rede?",
                        "como estao os spores?",
                        "faca uma analise de 127.0.0.1",
                        "crie um script python e salve em Artefatos_Lab/demo.py",
                        "crie o arquivo scanners/probe_http.py com um probe http em python",
                        "crie um script em python sem salvar em disco e salve em Artefatos_Lab/demo.py",
                        "crie um spore e rode nmap em 127.0.0.1",
                    ):
                        reqs.clear()
                        _ = proc.processar_entrada(entrada_react)
                        self.assertGreaterEqual(len(reqs), 1, entrada_react)
                        self.assertEqual(reqs[0].get("format"), "json", entrada_react)
                finally:
                    m.fechar()
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_tui_heartbeat_unico_stream_hb_e_trava_boot_com_notificacao_pronto(self) -> None:
        prefill_reqs: List[Dict[str, Any]] = []
        evt_prefill_go = threading.Event()
        evt_prefill_recebido = threading.Event()

        class _HandlerBootTUI(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                body = json.loads(self.rfile.read(tam).decode("utf-8"))
                prefill_reqs.append(body)
                evt_prefill_recebido.set()
                evt_prefill_go.wait(timeout=3.0)
                raw = json.dumps(
                    {
                        "model": "mothermind",
                        "message": {"role": "assistant", "content": ""},
                        "done": True,
                        "eval_count": 1,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = http.server.HTTPServer(("127.0.0.1", 0), _HandlerBootTUI)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                dbp = os.path.join(tmp, "tui_boot.db")
                adp = OllamaAdapter(endpoint_url=url, db_path=dbp, timeout_segundos=5.0)
                m = MotherMind(db_path=dbp, silencioso=True, llm_adapter=adp)
                proc = ProcessadorSoberanoMotherMind(mother=m)
                worker = MotherMindConsoleWorker(proc)
                obs = ObservadorSQLiteHibrido(db_path=dbp)
                tui = CockpitColoniaTUI(
                    db_path=dbp,
                    mother=m,
                    console_worker=worker,
                    observador_db=obs,
                )
                try:
                    # 1. Inicia preparo de boot: bloqueia digitação e envio até prefill terminar
                    self.assertTrue(tui.iniciar_preparacao_boot_async())
                    self.assertTrue(tui.esta_preparando_boot())
                    self.assertTrue(evt_prefill_recebido.wait(timeout=10.0))

                    tui.processar_evento_entrada(EventoEntradaTUI("CHAR", "o"))
                    tui.processar_evento_entrada(EventoEntradaTUI("CHAR", "i"))
                    tui.processar_evento_entrada(EventoEntradaTUI("KEY", "ENTER"))
                    self.assertEqual(tui._buffer_prompt, "")
                    self.assertFalse(worker.esta_processando())
                    # Navegação (TAB) continua funcionando durante preparo
                    foco_antes = tui._quadrante_foco
                    tui.processar_evento_entrada(EventoEntradaTUI("KEY", "TAB"))
                    self.assertNotEqual(tui._quadrante_foco, foco_antes)

                    grid_lock, _ = tui.renderizar_frame_em_buffer(120, 40)
                    self.assertIn(
                        "mother[preparando KV cache... aguarde]> ",
                        "\n".join(grid_lock.extrair_linhas_texto()),
                    )

                    # Libera prefill -> verifica system_prompt + num_predict=1 e desbloqueio com aviso
                    evt_prefill_go.set()
                    prazo = time.monotonic() + 3.0
                    while time.monotonic() < prazo and tui.esta_preparando_boot():
                        time.sleep(0.01)
                    self.assertFalse(tui.esta_preparando_boot())
                    self.assertGreaterEqual(len(prefill_reqs), 1)
                    self.assertEqual(prefill_reqs[0]["options"]["num_predict"], 1)
                    self.assertEqual(prefill_reqs[0]["messages"][0]["role"], "system")

                    grid_ok, _ = tui.renderizar_frame_em_buffer(120, 40)
                    txt_ok = "\n".join(grid_ok.extrair_linhas_texto())
                    self.assertIn("mother> _", txt_ok)
                    self.assertTrue(any("[PRONTO]" in msg for _, msg in tui._historico_mother))

                    # Agora digitação volta a funcionar normalmente
                    tui.processar_evento_entrada(EventoEntradaTUI("CHAR", "o"))
                    tui.processar_evento_entrada(EventoEntradaTUI("CHAR", "i"))
                    self.assertEqual(tui._buffer_prompt, "oi")

                    # 2. Múltiplos heartbeats parciais em Q4 colapsam em 1 linha STREAM_HB e somem no fim
                    for toks in (8, 24, 48):
                        tui._incorporar_resposta_mother(
                            RespostaSoberana(
                                rota=TipoRotaInteracao.ACAO_ATIVA,
                                executado_autonomamente=True,
                                requer_escolha_operador=False,
                                modo_motor="OLLAMA",
                                resumo_texto=f"[MOTHER · OLLAMA] raciocinando ({toks}t · 1.2s)...",
                                linhas_detalhe=(),
                                eh_parcial=True,
                            )
                        )
                    hb_rows = [m_txt for tag, m_txt in tui._historico_mother if tag == "STREAM_HB"]
                    self.assertEqual(len(hb_rows), 1)
                    self.assertIn("48t", hb_rows[0])

                    tui._incorporar_resposta_mother(
                        RespostaSoberana(
                            rota=TipoRotaInteracao.CONSULTA_READONLY,
                            executado_autonomamente=True,
                            requer_escolha_operador=False,
                            modo_motor="OLLAMA",
                            resumo_texto="Resposta final pronta.",
                            linhas_detalhe=(),
                            eh_parcial=False,
                        )
                    )
                    self.assertEqual(
                        [t for t, _ in tui._historico_mother if t == "STREAM_HB"],
                        [],
                    )
                    self.assertTrue(
                        any(t == "MOTHER" and "Resposta final pronta." in m_txt for t, m_txt in tui._historico_mother)
                    )
                finally:
                    evt_prefill_go.set()
                    if tui._preparacao_boot_thread is not None:
                        tui._preparacao_boot_thread.join(timeout=2.0)
                    if tui._thread_discovery is not None:
                        tui._thread_discovery.join(timeout=2.0)
                    worker.encerrar(timeout_s=1.0)
                    m.fechar()
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_stream_stall_escalona_circuit_breaker_e_http_400_nao_abre_cb(self) -> None:
        modo = {"atual": "stall"}
        contagem = {"reqs": 0}
        stall_liberar = threading.Event()
        trava = threading.Lock()

        class _SrvLocal(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        class _HandlerStallCB(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                if tam > 0:
                    _ = self.rfile.read(tam)
                with trava:
                    contagem["reqs"] += 1
                    atual = modo["atual"]

                if atual == "http400":
                    raw = b'{"error": "bad request"}'
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.end_headers()
                try:
                    self.wfile.write(b'{"message": {"role": "assistant", "content": "x"}, "done": false}\n')
                    self.wfile.flush()
                    stall_liberar.wait(timeout=2.0)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

        srv = _SrvLocal(("127.0.0.1", 0), _HandlerStallCB)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                dbp = os.path.join(tmp, "cb_stall.db")
                adp = OllamaAdapter(
                    endpoint_url=url,
                    db_path=dbp,
                    timeout_segundos=0.20,
                    timeout_prefill_s=0.40,
                    timeout_stream_total_max_s=2.5,
                    max_tentativas=2,
                    limiar_falhas_cb=2,
                    janela_reset_cb_s=0.35,
                )
                try:
                    # 1o stall: nao faz retry (1 req) e incrementa CB para 1
                    with self.assertRaises(RuntimeError):
                        adp.responder_consulta_natural(
                            system_prompt="teste",
                            pergunta="ping1",
                            callback_progresso=lambda _e, _t: None,
                        )
                    self.assertEqual(contagem["reqs"], 1)
                    cb1 = adp.obter_estado_circuit_breaker()
                    self.assertEqual(cb1.falhas_consecutivas, 1)
                    self.assertEqual(cb1.estado, EstadoCircuitBreaker.FECHADO)

                    # 2o stall: abre Circuit Breaker sem retry duplicado
                    with self.assertRaises(RuntimeError):
                        adp.responder_consulta_natural(
                            system_prompt="teste",
                            pergunta="ping2",
                            callback_progresso=lambda _e, _t: None,
                        )
                    self.assertEqual(contagem["reqs"], 2)
                    cb2 = adp.obter_estado_circuit_breaker()
                    self.assertEqual(cb2.falhas_consecutivas, 2)
                    self.assertEqual(cb2.estado, EstadoCircuitBreaker.ABERTO)

                    # 3a chamada enquanto CB aberto: fail-fast sem tocar o servidor
                    with self.assertRaises(RuntimeError):
                        adp.responder_consulta_natural(
                            system_prompt="teste",
                            pergunta="ping3",
                            callback_progresso=lambda _e, _t: None,
                        )
                    self.assertEqual(contagem["reqs"], 2)

                    # Apos cooldown, sonda SEMI_ABERTO que stalla reabre o CB
                    time.sleep(0.42)
                    with self.assertRaises(RuntimeError):
                        adp.responder_consulta_natural(
                            system_prompt="teste",
                            pergunta="ping4",
                            callback_progresso=lambda _e, _t: None,
                        )
                    self.assertEqual(contagem["reqs"], 3)
                    self.assertEqual(
                        adp.obter_estado_circuit_breaker().estado,
                        EstadoCircuitBreaker.ABERTO,
                    )
                finally:
                    adp.fechar()

                # HTTP 400 nao retentavel continua fora da contagem do Circuit Breaker
                modo["atual"] = "http400"
                reqs_antes = contagem["reqs"]
                dbp_400 = os.path.join(tmp, "cb_400.db")
                adp_400 = OllamaAdapter(
                    endpoint_url=url,
                    db_path=dbp_400,
                    timeout_segundos=1.0,
                    max_tentativas=2,
                    limiar_falhas_cb=2,
                )
                try:
                    with self.assertRaises(RuntimeError):
                        adp_400.responder_consulta_natural(
                            system_prompt="teste",
                            pergunta="ping400",
                        )
                    self.assertEqual(contagem["reqs"], reqs_antes + 1)
                    cb_400 = adp_400.obter_estado_circuit_breaker()
                    self.assertEqual(cb_400.falhas_consecutivas, 0)
                    self.assertEqual(cb_400.estado, EstadoCircuitBreaker.FECHADO)
                finally:
                    adp_400.fechar()
        finally:
            stall_liberar.set()
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_warmup_timeout_alinhado_e_falha_warmup_libera_trava_boot_q4(self) -> None:
        prefill_liberar = threading.Event()
        prefill_recebido = threading.Event()

        class _SrvWarm(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        class _HandlerWarmFail(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                if tam > 0:
                    _ = self.rfile.read(tam)
                prefill_recebido.set()
                prefill_liberar.wait(timeout=2.0)
                try:
                    raw = b'{"message": {"role": "assistant", "content": "ok"}, "done": true, "eval_count": 1}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Alinhamento de _resolver_timeout_warmup para producao (>=10s) e testes (<10s)
            adp_padrao = OllamaAdapter(
                endpoint_url="http://127.0.0.1:11434",
                db_path=os.path.join(tmp, "w1.db"),
                timeout_segundos=120.0,
            )
            adp_grande = OllamaAdapter(
                endpoint_url="http://127.0.0.1:11434",
                db_path=os.path.join(tmp, "w2.db"),
                timeout_segundos=300.0,
            )
            adp_custom = OllamaAdapter(
                endpoint_url="http://127.0.0.1:11434",
                db_path=os.path.join(tmp, "w3.db"),
                timeout_segundos=120.0,
                timeout_prefill_s=45.0,
            )
            adp_curto = OllamaAdapter(
                endpoint_url="http://127.0.0.1:11434",
                db_path=os.path.join(tmp, "w4.db"),
                timeout_segundos=0.25,
            )
            try:
                self.assertEqual(adp_padrao._resolver_timeout_warmup(True), 240.0)
                self.assertEqual(adp_padrao._resolver_timeout_warmup(False), 60.0)
                self.assertEqual(adp_grande._resolver_timeout_warmup(True), 300.0)
                self.assertEqual(adp_custom._resolver_timeout_warmup(True), 45.0)
                self.assertEqual(adp_curto._resolver_timeout_warmup(True), 0.25)
            finally:
                adp_padrao.fechar()
                adp_grande.fechar()
                adp_custom.fechar()
                adp_curto.fechar()

            # 2. Falha/timeout do warmup na TUI deve liberar a trava de boot de Q4 rapidamente e isolar CB
            srv = _SrvWarm(("127.0.0.1", 0), _HandlerWarmFail)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            try:
                dbp = os.path.join(tmp, "tui_warm_fail.db")
                adp_tui = OllamaAdapter(endpoint_url=url, db_path=dbp, timeout_segundos=0.25)
                m = MotherMind(db_path=dbp, silencioso=True, llm_adapter=adp_tui)
                proc = ProcessadorSoberanoMotherMind(mother=m)
                worker = MotherMindConsoleWorker(proc)
                obs = ObservadorSQLiteHibrido(db_path=dbp)
                tui = CockpitColoniaTUI(
                    db_path=dbp,
                    mother=m,
                    console_worker=worker,
                    observador_db=obs,
                )
                try:
                    self.assertTrue(tui.iniciar_preparacao_boot_async())
                    self.assertTrue(tui.esta_preparando_boot())
                    self.assertTrue(prefill_recebido.wait(timeout=10.0))

                    # Enquanto prepara, Q4 exibe cadeado e bloqueia digitacao
                    grid_lock, _ = tui.renderizar_frame_em_buffer(120, 40)
                    self.assertIn(
                        "mother[preparando KV cache... aguarde]> ",
                        "\n".join(grid_lock.extrair_linhas_texto()),
                    )
                    tui.processar_evento_entrada(EventoEntradaTUI("CHAR", "x"))
                    self.assertEqual(tui._buffer_prompt, "")

                    deadline = time.monotonic() + 10.0
                    while tui.esta_preparando_boot() and time.monotonic() < deadline:
                        time.sleep(0.05)
                    self.assertFalse(tui.esta_preparando_boot())
                    self.assertEqual(adp_tui.obter_estado_circuit_breaker().falhas_consecutivas, 0)

                    grid_ok, _ = tui.renderizar_frame_em_buffer(120, 40)
                    texto_tela = "\n".join(grid_ok.extrair_linhas_texto())
                    self.assertIn("mother> _", texto_tela)
                    self.assertTrue(
                        any(
                            t == "ALERT" and "[BOOT-AVISO]" in txt and "Prompt liberado." in txt
                            for t, txt in tui._historico_mother
                        )
                    )
                    tui.processar_evento_entrada(EventoEntradaTUI("CHAR", "o"))
                    tui.processar_evento_entrada(EventoEntradaTUI("CHAR", "k"))
                    self.assertEqual(tui._buffer_prompt, "ok")
                finally:
                    prefill_liberar.set()
                    if tui._preparacao_boot_thread is not None:
                        tui._preparacao_boot_thread.join(timeout=2.0)
                    if tui._thread_discovery is not None:
                        tui._thread_discovery.join(timeout=2.0)
                    worker.encerrar(timeout_s=1.0)
                    m.fechar()

                # 3. Adaptador ja fechado antes do preparo nao pode sinalizar falso [PRONTO]
                dbp_closed = os.path.join(tmp, "tui_warm_closed.db")
                adp_closed = OllamaAdapter(endpoint_url=url, db_path=dbp_closed, timeout_segundos=30.0)
                adp_closed.fechar()
                m_c = MotherMind(db_path=dbp_closed, silencioso=True, llm_adapter=adp_closed)
                proc_c = ProcessadorSoberanoMotherMind(mother=m_c)
                worker_c = MotherMindConsoleWorker(proc_c)
                obs_c = ObservadorSQLiteHibrido(db_path=dbp_closed)
                tui_c = CockpitColoniaTUI(
                    db_path=dbp_closed,
                    mother=m_c,
                    console_worker=worker_c,
                    observador_db=obs_c,
                )
                try:
                    self.assertTrue(tui_c.iniciar_preparacao_boot_async())
                    deadline_c = time.monotonic() + 12.0
                    while tui_c.esta_preparando_boot() and time.monotonic() < deadline_c:
                        time.sleep(0.05)
                    self.assertFalse(tui_c.esta_preparando_boot())
                    grid_c, _ = tui_c.renderizar_frame_em_buffer(120, 40)
                    self.assertIn("mother> _", "\n".join(grid_c.extrair_linhas_texto()))
                    self.assertTrue(
                        any(
                            t == "ALERT" and "[BOOT-AVISO]" in txt and "fechado" in txt.lower()
                            for t, txt in tui_c._historico_mother
                        )
                    )
                    self.assertFalse(
                        any(
                            "[PRONTO]" in txt
                            for _, txt in tui_c._historico_mother
                        )
                    )
                    warm_ok_c, info_c, wait_c = cli_main._executar_warmup_shell(
                        adp_closed,
                        [{"role": "system", "content": "ok"}],
                        drenar_stdin=False,
                    )
                    self.assertFalse(warm_ok_c)
                    self.assertIn("fechado", info_c.lower())
                    self.assertEqual(wait_c, 250.0)
                finally:
                    if tui_c._preparacao_boot_thread is not None:
                        tui_c._preparacao_boot_thread.join(timeout=2.0)
                    if tui_c._thread_discovery is not None:
                        tui_c._thread_discovery.join(timeout=2.0)
                    worker_c.encerrar(timeout_s=1.0)
                    m_c.fechar()

                # 4. Helper de warmup do shell respeita timeout_prefill_s custom e sinaliza falha/timeout
                dbp_sh = os.path.join(tmp, "shell_warm_ok.db")
                adp_sh_ok = OllamaAdapter(
                    endpoint_url=url,
                    db_path=dbp_sh,
                    timeout_segundos=120.0,
                    timeout_prefill_s=30.0,
                )
                try:
                    prefill_liberar.set()
                    warm_ok_sh, info_sh, wait_sh = cli_main._executar_warmup_shell(
                        adp_sh_ok,
                        [{"role": "system", "content": "ok"}],
                        drenar_stdin=False,
                    )
                    self.assertTrue(warm_ok_sh)
                    self.assertEqual(wait_sh, 40.0)
                    self.assertIn("pré-aquecido", info_sh)
                finally:
                    adp_sh_ok.fechar()

                dbp_sh_fail = os.path.join(tmp, "shell_warm_fail.db")
                adp_sh_fail = OllamaAdapter(
                    endpoint_url=url,
                    db_path=dbp_sh_fail,
                    timeout_segundos=0.25,
                )
                try:
                    prefill_liberar.clear()
                    warm_ok_fail, info_fail, wait_fail = cli_main._executar_warmup_shell(
                        adp_sh_fail,
                        [{"role": "system", "content": "ok"}],
                        drenar_stdin=False,
                    )
                    self.assertFalse(warm_ok_fail)
                    self.assertEqual(wait_fail, 10.25)
                    self.assertTrue(bool(info_fail))
                    self.assertEqual(adp_sh_fail.obter_estado_circuit_breaker().falhas_consecutivas, 0)
                finally:
                    prefill_liberar.set()
                    adp_sh_fail.fechar()
            finally:
                prefill_liberar.set()
                srv.shutdown()
                srv.server_close()
                th.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
