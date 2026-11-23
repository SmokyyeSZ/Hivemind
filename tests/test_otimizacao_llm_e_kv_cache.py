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
import re
import socket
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
)
from Core.llm_factory import ConfiguracaoLLM, FabricaAdaptadorLLM, ModoBackendLLM
from Core.ollama_adapter import EstadoCircuitBreaker, OllamaAdapter
from Core.terminal_harness import FichaFerramentaCLI, TerminalToolHarness
from Core.tui_colonia import CockpitColoniaTUI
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


if __name__ == "__main__":
    unittest.main()
