"""
tests/test_adr029_web_ops_ao_vivo.py — Suíte 100% real zero-mocks da ADR-029:
Operações ReAct Ao Vivo, Barramento SSE Tipado, Warmup KV Cache, Deliberação Chow-Simplex,
Aborto Cooperativo Auditado (`[× ABORT]`) e Proteção de Concorrência pós-Aborto.
"""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
import unittest
import urllib.error
import urllib.request

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.console_soberano import (
    ProcessadorSoberanoMotherMind,
    RespostaSoberana,
    ResultadoPreTestes,
    TipoRotaInteracao,
)
from Core.llm_factory import ConfiguracaoLLM
from Core.ollama_adapter import EstadoCircuitBreaker
from Core.web_command_center import criar_servidor_command_center
from Core.web_ops_bridge import BridgeOperacionalWeb, _serializar_pre_testes
from mother import MotherMind
from tests.test_adr028_web_command_center import _popular_banco_real_teste

SHA256_SYSTEM_PROMPT_BASELINE = "2d20aa393ec87176ae63ab3135b63d7a4e444f3f1570c22dd4d65a776dcbd2e4"


class ServidorOllamaLoopbackTeste(ThreadingHTTPServer):
    """Servidor HTTP loopback real compatível com protocolo `/api/tags` e `/api/chat` NDJSON do Ollama."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, modelo: str = "mothermind:latest") -> None:
        self.modelo = modelo
        self.lock = threading.Lock()
        self.chat_payloads: List[Dict[str, Any]] = []
        self.responder_fn: Optional[Callable[[Dict[str, Any], BaseHTTPRequestHandler], None]] = None
        self.req_recebida_evt = threading.Event()
        self.liberar_stream_evt = threading.Event()
        super().__init__(("127.0.0.1", 0), _OllamaLoopbackHandler)
        self.porta = int(self.server_address[1])
        self.url = f"http://127.0.0.1:{self.porta}"
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    def fechar(self) -> None:
        self.liberar_stream_evt.set()
        self.shutdown()
        self.server_close()
        self._thread.join(timeout=2.0)


class _OllamaLoopbackHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ServidorOllamaLoopbackTeste

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return None

    def _enviar_json(self, status: int, obj: Dict[str, Any]) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.wfile.flush()

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            raw = b"Ollama is running"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            return
        if self.path == "/api/tags":
            self._enviar_json(200, {"models": [{"name": self.server.modelo, "model": self.server.modelo}]})
            return
        self._enviar_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        cl = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(cl) if cl > 0 else b"{}"
        payload = json.loads(raw.decode("utf-8"))
        with self.server.lock:
            self.server.chat_payloads.append(payload)
            fn = self.server.responder_fn

        # Warmup prefill (`num_predict == 1` com stream=False) responde imediatamente
        opts = payload.get("options") or {}
        if not payload.get("stream") and opts.get("num_predict") == 1:
            self._enviar_json(
                200,
                {
                    "model": self.server.modelo,
                    "message": {"role": "assistant", "content": "{"},
                    "done": True,
                    "prompt_eval_count": 380,
                    "prompt_eval_cached_count": 0,
                    "prompt_eval_duration": 15_000_000,
                    "eval_count": 1,
                    "eval_duration": 10_000_000,
                    "load_duration": 5_000_000,
                },
            )
            return

        if fn is not None:
            fn(payload, self)
            return

        # Resposta padrão JSON ReAct concluída
        conteudo = json.dumps(
            {
                "modo": "CONCLUIDO",
                "justificativa": "Resposta loopback padrao.",
                "resposta_final": "Operacao concluida no servidor loopback.",
            },
            ensure_ascii=False,
        )
        self._enviar_json(
            200,
            {
                "model": self.server.modelo,
                "message": {"role": "assistant", "content": conteudo},
                "done": True,
                "prompt_eval_count": 320,
                "prompt_eval_cached_count": 280,
                "prompt_eval_duration": 12_000_000,
                "eval_count": 24,
                "eval_duration": 200_000_000,
                "load_duration": 0,
            },
        )


def _enviar_ndjson_stream(handler: BaseHTTPRequestHandler, modelo: str, texto_json: str) -> None:
    partes = [texto_json[i : i + 24] for i in range(0, len(texto_json), 24)] or [texto_json]
    linhas: List[bytes] = []
    for p in partes:
        linhas.append(
            (json.dumps({"model": modelo, "message": {"role": "assistant", "content": p}, "done": False}) + "\n").encode("utf-8")
        )
    linhas.append(
        (
            json.dumps(
                {
                    "model": modelo,
                    "message": {"role": "assistant", "content": ""},
                    "done": True,
                    "prompt_eval_count": 350,
                    "prompt_eval_cached_count": 300,
                    "prompt_eval_duration": 10_000_000,
                    "eval_count": 32,
                    "eval_duration": 250_000_000,
                    "load_duration": 0,
                }
            )
            + "\n"
        ).encode("utf-8")
    )
    corpo = b"".join(linhas)
    handler.send_response(200)
    handler.send_header("Content-Type", "application/x-ndjson")
    handler.send_header("Content-Length", str(len(corpo)))
    handler.send_header("Connection", "close")
    handler.end_headers()
    handler.wfile.write(corpo)
    handler.wfile.flush()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


class _ClienteHTTP:
    def __init__(self, url_base: str) -> None:
        self.url_base = url_base.rstrip("/")
        self.cookie = ""
        self.csrf = ""
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def autenticar(self, boot_token: str) -> None:
        req = urllib.request.Request(f"{self.url_base}/?token={boot_token}", method="GET")
        try:
            with self._opener.open(req, timeout=5.0) as resp:
                hdrs = resp.headers
        except urllib.error.HTTPError as exc:
            hdrs = exc.headers
            status = int(exc.code)
            exc.close()
            if status != 303:
                raise AssertionError(f"Esperado 303 no boot token, recebido {status}")
        sc = str(hdrs.get("Set-Cookie") or "")
        m = re.search(r"(hm_session=[^;]+)", sc)
        if not m:
            raise AssertionError(f"Cookie hm_session ausente em Set-Cookie={sc!r}")
        self.cookie = m.group(1)
        st, sess = self.request("GET", "/api/session")
        if st != 200 or not isinstance(sess, dict):
            raise AssertionError(f"Falha em /api/session: status={st} body={sess}")
        self.csrf = str(sess.get("csrf_token") or "")

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Optional[Any] = None,
        headers_extra: Optional[Dict[str, str]] = None,
        usar_cookie: bool = True,
        usar_csrf: bool = True,
        usar_origin: bool = True,
    ) -> Tuple[int, Any]:
        hdrs: Dict[str, str] = {"Accept": "application/json"}
        if usar_cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        m_up = method.upper()
        if m_up in ("POST", "PUT", "DELETE"):
            if usar_csrf and self.csrf:
                hdrs["X-Hivemind-CSRF"] = self.csrf
            if usar_origin:
                hdrs["Origin"] = self.url_base
        data_b: Optional[bytes] = None
        if body is not None:
            data_b = json.dumps(body, ensure_ascii=False).encode("utf-8")
            hdrs["Content-Type"] = "application/json; charset=utf-8"
        if headers_extra:
            hdrs.update(headers_extra)
        req = urllib.request.Request(f"{self.url_base}{path}", data=data_b, headers=hdrs, method=m_up)
        try:
            with self._opener.open(req, timeout=8.0) as resp:
                status = int(resp.status)
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            raw = exc.read().decode("utf-8", errors="replace")
            exc.close()
        try:
            return status, json.loads(raw)
        except json.JSONDecodeError:
            return status, raw


class _ColetorSSE:
    """Leitor SSE real em socket/HTTP streaming para validação ponta-a-ponta."""

    def __init__(self, host: str, port: int, cookie: str) -> None:
        self._host = host
        self._port = port
        self._cookie = cookie
        self._parar = threading.Event()
        self._lock = threading.Lock()
        self._eventos: List[Tuple[str, Dict[str, Any]]] = []
        self._sock: Optional[socket.socket] = None
        self._conectado = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        if not self._conectado.wait(timeout=4.0):
            raise RuntimeError("Timeout ao conectar cliente SSE de teste.")

    def _loop(self) -> None:
        sock = socket.create_connection((self._host, self._port), timeout=2.0)
        self._sock = sock
        req = (
            f"GET /api/stream HTTP/1.1\r\n"
            f"Host: {self._host}:{self._port}\r\n"
            f"Cookie: {self._cookie}\r\n"
            f"Accept: text/event-stream\r\n\r\n"
        ).encode("utf-8")
        sock.sendall(req)
        sock.settimeout(0.25)
        buf = ""
        headers_ok = False
        ev_atual = "message"
        try:
            while not self._parar.is_set():
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk.decode("utf-8", errors="replace")
                if not headers_ok:
                    idx_h = buf.find("\r\n\r\n")
                    if idx_h == -1:
                        continue
                    buf = buf[idx_h + 4 :]
                    headers_ok = True
                    self._conectado.set()
                while "\n" in buf:
                    linha, buf = buf.split("\n", 1)
                    linha = linha.rstrip("\r")
                    if linha.startswith("event:"):
                        ev_atual = linha[6:].strip()
                    elif linha.startswith("data:"):
                        raw_d = linha[5:].strip()
                        try:
                            parsed = json.loads(raw_d)
                        except json.JSONDecodeError:
                            parsed = {"raw": raw_d}
                        with self._lock:
                            self._eventos.append((ev_atual, parsed))
        finally:
            try:
                sock.close()
            except OSError:
                self._sock = None

    def aguardar_evento(
        self,
        nome: str,
        *,
        predicado: Optional[Callable[[Dict[str, Any]], bool]] = None,
        timeout_s: float = 8.0,
    ) -> Optional[Dict[str, Any]]:
        deadline = time.monotonic() + float(timeout_s)
        while time.monotonic() < deadline:
            with self._lock:
                for ev_n, payload in self._eventos:
                    if ev_n == nome and (predicado is None or predicado(payload)):
                        return payload
            time.sleep(0.03)
        return None

    def snapshot(self) -> List[Tuple[str, Dict[str, Any]]]:
        with self._lock:
            return list(self._eventos)

    def fechar(self) -> None:
        self._parar.set()
        if self._sock is not None:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self._sock.close()
            except OSError:
                pass
        self._thread.join(timeout=2.0)


class TestADR029WebOpsAoVivo(unittest.TestCase):
    """Testes integrados reais da ADR-029 (zero mocks, 0 ResourceWarning)."""

    def _criar_ambiente_vivo(
        self,
        *,
        habilitar_warmup: bool = False,
        descobrir_tools: bool = False,
    ) -> Tuple[tempfile.TemporaryDirectory, ServidorOllamaLoopbackTeste, Any, BridgeOperacionalWeb, _ClienteHTTP]:
        td = tempfile.TemporaryDirectory(prefix="hm_adr029_")
        self.addCleanup(td.cleanup)
        db_path = str(Path(td.name) / "hivemind_test.db")
        logs_dir = Path(td.name) / "logs"
        ollama_srv = ServidorOllamaLoopbackTeste()
        self.addCleanup(ollama_srv.fechar)
        cfg = ConfiguracaoLLM(
            modo="ollama",
            modelo="mothermind:latest",
            endpoint_url=ollama_srv.url,
            timeout_segundos=8.0,
            validar_tags_boot=True,
        )
        mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
        web_srv = criar_servidor_command_center(
            host="127.0.0.1",
            port=0,
            porta_explicita=True,
            db_path=db_path,
            modo_somente_leitura=False,
            logs_dir=logs_dir,
        )
        bridge = BridgeOperacionalWeb(
            mother=mother,
            sse=web_srv.sse,
            db_path=db_path,
            logs_dir=logs_dir,
            possui_mother=True,
            habilitar_warmup=habilitar_warmup,
            descobrir_tools_no_boot=descobrir_tools,
        )
        web_srv.bridge_ops = bridge
        bridge.iniciar()
        t_web = threading.Thread(target=web_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t_web.start()

        def _cleanup_web() -> None:
            web_srv.encerrar()
            t_web.join(timeout=2.5)

        self.addCleanup(_cleanup_web)

        cli = _ClienteHTTP(web_srv.url_base)
        cli.autenticar(web_srv.boot_token)
        return td, ollama_srv, web_srv, bridge, cli

    def test_fail_fast_cli_sem_ollama_e_somente_leitura_retorna_409(self) -> None:
        """Fail-Fast sem Ollama no boot padrão + 409 READ_ONLY_LLM_DISABLED em --somente-leitura."""
        with tempfile.TemporaryDirectory(prefix="hm_adr029_ro_") as td:
            db_path = str(Path(td) / "ro.db")
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE IF NOT EXISTS meta_init (id INTEGER PRIMARY KEY)")
            conn.commit()
            conn.close()

            # Encontra porta TCP seguramente fechada em 127.0.0.1
            s_closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_closed.bind(("127.0.0.1", 0))
            porta_fechada = s_closed.getsockname()[1]
            s_closed.close()

            proc_ff = subprocess.run(
                [
                    sys.executable,
                    str(RAIZ_PROJETO / "main.py"),
                    "web",
                    "--port",
                    "0",
                    "--db",
                    db_path,
                    "--endpoint",
                    f"http://127.0.0.1:{porta_fechada}",
                    "--sem-abrir-navegador",
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(proc_ff.returncode, 0, "Fail-Fast deveria encerrar com erro quando Ollama está offline.")
            self.assertEqual(proc_ff.returncode, 4, f"Esperado FALHA_INFRA_EXTERNA (4), obtido {proc_ff.returncode}: {proc_ff.stderr}")

            # Modo --somente-leitura sobe sem LLM e bloqueia /api/ops/* com 409 Conflict
            srv_ro = criar_servidor_command_center(
                host="127.0.0.1",
                port=0,
                porta_explicita=True,
                db_path=db_path,
                modo_somente_leitura=True,
            )
            t_ro = threading.Thread(target=srv_ro.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t_ro.start()
            try:
                cli = _ClienteHTTP(srv_ro.url_base)
                cli.autenticar(srv_ro.boot_token)

                st_s, sess = cli.request("GET", "/api/session")
                self.assertEqual(st_s, 200)
                self.assertFalse(sess["ops_ativo"])
                self.assertTrue(sess["modo_somente_leitura"])
                self.assertEqual(sess["warmup"]["status"], "desativado_ro")

                st_st, ops_st = cli.request("GET", "/api/ops/state")
                self.assertEqual(st_st, 200)
                self.assertFalse(ops_st["ops_ativo"])
                self.assertTrue(ops_st["modo_somente_leitura"])

                # Proteções de autenticação/CSRF/Host continuam precedendo 409
                st_no_ck, _ = cli.request("POST", "/api/ops/prompt", body={"texto": "/status"}, usar_cookie=False)
                self.assertEqual(st_no_ck, 401)
                st_no_csrf, _ = cli.request("POST", "/api/ops/prompt", body={"texto": "/status"}, usar_csrf=False)
                self.assertEqual(st_no_csrf, 403)
                st_bad_host, _ = cli.request(
                    "POST",
                    "/api/ops/prompt",
                    body={"texto": "/status"},
                    headers_extra={"Host": "evil.attacker:18787"},
                )
                self.assertEqual(st_bad_host, 403)

                for rota_ops, corpo in (
                    ("/api/ops/prompt", {"texto": "/status"}),
                    ("/api/ops/abort", {"motivo": "TESTE"}),
                    ("/api/ops/colony/pause", {}),
                    ("/api/ops/colony/resume", {}),
                ):
                    st_409, body_409 = cli.request("POST", rota_ops, body=corpo)
                    self.assertEqual(st_409, 409, f"Esperado 409 em {rota_ops}, recebido {st_409}: {body_409}")
                    self.assertEqual(body_409.get("codigo"), "READ_ONLY_LLM_DISABLED")
            finally:
                srv_ro.encerrar()
                t_ro.join(timeout=2.0)

    def test_warmup_kv_cache_e_invariante_system_prompt_byte_estatico(self) -> None:
        """Warmup KV Cache assíncrono usa system_prompt byte-idêntico (0 tokens extras) e reporta pronto."""
        sha_atual = hashlib.sha256(
            ProcessadorSoberanoMotherMind._construir_system_prompt_react("").encode("utf-8")
        ).hexdigest()
        self.assertEqual(sha_atual, SHA256_SYSTEM_PROMPT_BASELINE)

        _, ollama_srv, web_srv, bridge, cli = self._criar_ambiente_vivo(
            habilitar_warmup=True,
            descobrir_tools=False,
        )
        sse = _ColetorSSE("127.0.0.1", web_srv.porta_ativa, cli.cookie)
        self.addCleanup(sse.fechar)

        deadline = time.monotonic() + 6.0
        sess_ok: Dict[str, Any] = {}
        while time.monotonic() < deadline:
            st, sess_ok = cli.request("GET", "/api/session")
            self.assertEqual(st, 200)
            if sess_ok.get("warmup", {}).get("status") == "pronto":
                break
            time.sleep(0.05)

        self.assertTrue(sess_ok.get("ops_ativo"))
        self.assertEqual(sess_ok.get("warmup", {}).get("status"), "pronto")

        with ollama_srv.lock:
            prefills = [
                p for p in ollama_srv.chat_payloads
                if not p.get("stream") and (p.get("options") or {}).get("num_predict") == 1
            ]
        self.assertGreaterEqual(len(prefills), 1, "Esperada requisição real de prefill KV Cache no Ollama.")
        sys_enviado = prefills[0]["messages"][0]["content"]
        sys_esperado = bridge._processador.obter_system_prompt_react_estatico()
        self.assertEqual(
            hashlib.sha256(sys_enviado.encode("utf-8")).hexdigest(),
            hashlib.sha256(sys_esperado.encode("utf-8")).hexdigest(),
        )

    def test_fluxo_react_completo_via_sse_com_cards_tipados(self) -> None:
        """Fluxo ponta-a-ponta /api/ops/prompt -> SSE (thought, action, observation, final, telemetry_tick)."""
        # Abre listener TCP local real para o passo tcp_sonda observar porta aberta real
        srv_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_tcp.bind(("127.0.0.1", 0))
        srv_tcp.listen(4)
        porta_tcp = int(srv_tcp.getsockname()[1])
        self.addCleanup(srv_tcp.close)

        _, ollama_srv, web_srv, _, cli = self._criar_ambiente_vivo(habilitar_warmup=False)
        chamadas = {"n": 0}

        def _responder_react(payload: Dict[str, Any], handler: BaseHTTPRequestHandler) -> None:
            chamadas["n"] += 1
            if chamadas["n"] == 1:
                passo1 = json.dumps(
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "tcp_sonda",
                        "args": [],
                        "alvo_recurso": "127.0.0.1",
                        "porta": porta_tcp,
                        "justificativa": "Sondar porta TCP loopback real para comprovar pipeline ReAct SSE.",
                        "deseja_mais_passos": False,
                    },
                    ensure_ascii=False,
                )
                _enviar_ndjson_stream(handler, ollama_srv.modelo, passo1)
            else:
                sintese = json.dumps(
                    {
                        "modo": "CONCLUIDO",
                        "justificativa": "Evidencia real coletada.",
                        "resposta_final": f"Porta 127.0.0.1:{porta_tcp} sondada com sucesso.",
                    },
                    ensure_ascii=False,
                )
                _enviar_ndjson_stream(handler, ollama_srv.modelo, sintese)

        ollama_srv.responder_fn = _responder_react

        sse = _ColetorSSE("127.0.0.1", web_srv.porta_ativa, cli.cookie)
        self.addCleanup(sse.fechar)

        ev_hello = sse.aguardar_evento("hello", timeout_s=3.0)
        self.assertIsNotNone(ev_hello)
        ev_tick = sse.aguardar_evento("telemetry_tick", timeout_s=3.0)
        self.assertIsNotNone(ev_tick)
        self.assertIn("colonia", ev_tick)
        self.assertIn("escudo_rta", ev_tick)

        st, res_p = cli.request(
            "POST",
            "/api/ops/prompt",
            body={"texto": f"execute sonda tcp na porta {porta_tcp} em 127.0.0.1", "postura": "RED"},
        )
        self.assertEqual(st, 202, f"body={res_p}")
        tid = res_p["turno_id"]

        ev_th = sse.aguardar_evento("react_thought", predicado=lambda d: d.get("turno_id") == tid, timeout_s=10.0)
        ev_ac = sse.aguardar_evento("react_action", predicado=lambda d: d.get("turno_id") == tid, timeout_s=10.0)
        ev_ob = sse.aguardar_evento("react_observation", predicado=lambda d: d.get("turno_id") == tid, timeout_s=10.0)
        ev_fn = sse.aguardar_evento("react_final", predicado=lambda d: d.get("turno_id") == tid, timeout_s=10.0)

        self.assertIsNotNone(ev_th, f"Faltou react_thought; eventos={[e[0] for e in sse.snapshot()]}")
        self.assertIsNotNone(ev_ac, f"Faltou react_action; eventos={[e[0] for e in sse.snapshot()]}")
        self.assertIsNotNone(ev_ob, f"Faltou react_observation; eventos={[e[0] for e in sse.snapshot()]}")
        self.assertIsNotNone(ev_fn, f"Faltou react_final; eventos={[e[0] for e in sse.snapshot()]}")

        assert ev_ac is not None and ev_ob is not None and ev_fn is not None
        self.assertEqual(ev_ac["ferramenta"], "tcp_sonda")
        self.assertEqual(ev_ob["rc"], 0)
        self.assertFalse(ev_fn["abortado"])

        st_ops, ops_state = cli.request("GET", "/api/ops/state")
        self.assertEqual(st_ops, 200)
        self.assertIsNotNone(ops_state["cards_react"]["thought"])
        self.assertIsNotNone(ops_state["cards_react"]["action"])
        self.assertIsNotNone(ops_state["cards_react"]["observation"])
        self.assertGreaterEqual(len(ops_state["turnos"]), 1)

    def test_deliberacao_chow_simplex_interativa_via_sse(self) -> None:
        """Retenção do Portão Soberano emite `react_deliberation` e resolve via POST /api/ops/prompt."""
        _, _, web_srv, _, cli = self._criar_ambiente_vivo(habilitar_warmup=False)
        sse = _ColetorSSE("127.0.0.1", web_srv.porta_ativa, cli.cookie)
        self.addCleanup(sse.fechar)

        # Cria política DENY real para forçar abstenção/deliberação Chow-Simplex em tcp_sonda:9999
        st_pol, _ = cli.request(
            "POST",
            "/api/policies",
            body={
                "nome": "vetar_porta_9999_teste",
                "efeito": "DENY",
                "alvos": "127.0.0.1",
                "portas": "9999",
                "ferramentas": "tcp_sonda",
                "prioridade": 500,
                "ativa": True,
                "descricao": "Forca deliberacao Chow-Simplex no teste ADR-029",
            },
        )
        self.assertEqual(st_pol, 201)

        st_p, res_p = cli.request("POST", "/api/ops/prompt", body={"texto": "exec tcp_sonda 127.0.0.1 9999"})
        self.assertEqual(st_p, 202)
        ev_delib = sse.aguardar_evento("react_deliberation", timeout_s=6.0)
        self.assertIsNotNone(ev_delib, f"Esperado react_deliberation; eventos={[e[0] for e in sse.snapshot()]}")
        assert ev_delib is not None
        self.assertGreaterEqual(len(ev_delib["opcoes"]), 1)
        self.assertTrue(ev_delib["opcoes"][0]["recomendada"])

        # Resolve cancelando pela mesma rota /api/ops/prompt
        st_c, res_c = cli.request("POST", "/api/ops/prompt", body={"texto": "cancelar"})
        self.assertEqual(st_c, 202)
        ev_fin = sse.aguardar_evento(
            "react_final",
            predicado=lambda d: d.get("turno_id") == res_c["turno_id"],
            timeout_s=6.0,
        )
        self.assertIsNotNone(ev_fin)

        st_st, state_pos = cli.request("GET", "/api/ops/state")
        self.assertEqual(st_st, 200)
        self.assertIsNone(state_pos["telemetria"]["deliberacao_pendente"])

    def test_aborto_cooperativo_llm_lento_sem_cb_poisoning_e_concorrencia_pos_abort(self) -> None:
        """
        [× ABORT] interrompe inferência NDJSON lenta sem abrir Circuit Breaker, audita WEB_OPERADOR_ABORT
        e garante que POST /api/ops/prompt imediato jamais herda flag de aborto residual.
        """
        _, ollama_srv, web_srv, bridge, cli = self._criar_ambiente_vivo(habilitar_warmup=False)
        estado_llm = {"chamadas": 0}

        def _responder_lento_depois_rapido(payload: Dict[str, Any], handler: BaseHTTPRequestHandler) -> None:
            estado_llm["chamadas"] += 1
            if estado_llm["chamadas"] == 1:
                ollama_srv.req_recebida_evt.set()
                # Envia cabeçalhos HTTP 200 + 1 chunk NDJSON e segura conexão aberta até aborto ou timeout
                handler.send_response(200)
                handler.send_header("Content-Type", "application/x-ndjson")
                handler.send_header("Connection", "close")
                handler.end_headers()
                try:
                    c1 = (
                        json.dumps({"model": ollama_srv.modelo, "message": {"role": "assistant", "content": "{"}, "done": False})
                        + "\n"
                    ).encode("utf-8")
                    handler.wfile.write(c1)
                    handler.wfile.flush()
                    ollama_srv.liberar_stream_evt.wait(timeout=12.0)
                except OSError:
                    return
                return

            # 2ª chamada após o aborto: responde normalmente em NDJSON
            ok_txt = "Resposta limpa apos recuperacao de aborto cooperativo."
            if payload.get("stream"):
                _enviar_ndjson_stream(handler, ollama_srv.modelo, ok_txt)
            else:
                handler.send_response(200)
                raw = json.dumps(
                    {
                        "model": ollama_srv.modelo,
                        "message": {"role": "assistant", "content": ok_txt},
                        "done": True,
                        "eval_count": 10,
                        "eval_duration": 100_000_000,
                    }
                ).encode("utf-8")
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Content-Length", str(len(raw)))
                handler.send_header("Connection", "close")
                handler.end_headers()
                handler.wfile.write(raw)

        ollama_srv.responder_fn = _responder_lento_depois_rapido

        sse = _ColetorSSE("127.0.0.1", web_srv.porta_ativa, cli.cookie)
        self.addCleanup(sse.fechar)

        # Dispara consulta natural que entra no stream lento do Ollama
        st1, r1 = cli.request(
            "POST",
            "/api/ops/prompt",
            body={"texto": "Explique a diferenca entre TCP e UDP?"},
        )
        self.assertEqual(st1, 202)
        self.assertTrue(ollama_srv.req_recebida_evt.wait(timeout=4.0), "Stream lento não chegou ao servidor loopback.")

        t0_ab = time.monotonic()
        st_ab, res_ab = cli.request("POST", "/api/ops/abort", body={"motivo": "TESTE_ABORT_STREAM"})
        dur_ab = time.monotonic() - t0_ab
        self.assertEqual(st_ab, 200, f"res_ab={res_ab}")
        self.assertLess(dur_ab, 2.5, f"Aborto demorou demais: {dur_ab:.2f}s")
        self.assertTrue(res_ab["auditado"])

        # Prompt imediato pós-aborto (0ms de espera): jamais pode retornar ABORTADO_OPERADOR!
        st2, r2 = cli.request(
            "POST",
            "/api/ops/prompt",
            body={"texto": "Explique o que e DNS?"},
        )
        if st2 == 409:
            self.assertEqual(r2.get("codigo"), "ABORT_IN_PROGRESS")
            time.sleep(0.3)
            st2, r2 = cli.request(
                "POST",
                "/api/ops/prompt",
                body={"texto": "Explique o que e DNS?"},
            )
        self.assertEqual(st2, 202, f"Prompt pós-aborto deveria ser aceito: st={st2} body={r2}")

        ev_abort = sse.aguardar_evento("ops_abort", timeout_s=5.0)
        self.assertIsNotNone(ev_abort)
        ev_fin_ab = sse.aguardar_evento(
            "react_final",
            predicado=lambda d: d.get("turno_id") == r1["turno_id"],
            timeout_s=5.0,
        )
        self.assertIsNotNone(ev_fin_ab)
        assert ev_fin_ab is not None
        self.assertEqual(ev_fin_ab["modo_motor"], "ABORTADO_OPERADOR")
        self.assertTrue(ev_fin_ab["abortado"])

        ev_fin_ok = sse.aguardar_evento(
            "react_final",
            predicado=lambda d: d.get("turno_id") == r2["turno_id"],
            timeout_s=6.0,
        )
        self.assertIsNotNone(ev_fin_ok, "Prompt pós-aborto não completou!")
        assert ev_fin_ok is not None
        self.assertNotEqual(ev_fin_ok["modo_motor"], "ABORTADO_OPERADOR")
        self.assertFalse(ev_fin_ok["abortado"])
        self.assertIn("recuperacao de aborto", ev_fin_ok["resumo_texto"])

        # Circuit Breaker do OllamaAdapter deve permanecer FECHADO com 0 falhas!
        cb = bridge._mother.llm_adapter.obter_estado_circuit_breaker()
        self.assertEqual(cb.estado, EstadoCircuitBreaker.FECHADO)
        self.assertEqual(cb.falhas_consecutivas, 0)
        self.assertEqual(cb.total_aberturas, 0)

        # Auditoria WEB_OPERADOR_ABORT gravada em policy_audit_log
        conn = sqlite3.connect(web_srv.db_path)
        try:
            row = conn.execute(
                "SELECT acao, detalhe_json FROM policy_audit_log WHERE acao = 'WEB_OPERADOR_ABORT' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        finally:
            conn.close()
        self.assertIsNotNone(row, "WEB_OPERADOR_ABORT não encontrado em policy_audit_log.")
        assert row is not None
        self.assertIn("TESTE_ABORT_STREAM", str(row[1]))

    def test_aborto_cooperativo_subprocesso_ativo_no_harness_e_conflito_409_durante_desarme(self) -> None:
        """[× ABORT] encerra subprocesso ativo no TerminalToolHarness e limpa _abortando para próxima execução."""
        _, _, web_srv, bridge, cli = self._criar_ambiente_vivo(habilitar_warmup=False)
        harness = bridge._mother.terminal_harness
        self.assertIsNotNone(harness)

        resultado_sub: List[Any] = []
        iniciou_evt = threading.Event()

        def _rodar_longo() -> None:
            iniciou_evt.set()
            res = harness.executar_comando(
                [sys.executable, "-c", "import time; time.sleep(25)"],
                alvo_recurso="local",
                timeout_s=30.0,
            )
            resultado_sub.append(res)

        t_sub = threading.Thread(target=_rodar_longo, daemon=True)
        t_sub.start()
        self.assertTrue(iniciou_evt.wait(timeout=2.0))

        # Aguarda o processo realmente subir no grupo de processos do harness
        deadline_pg = time.monotonic() + 3.0
        while time.monotonic() < deadline_pg:
            with harness._exec_lock:
                if harness._pgids_ativos or harness._jobs_win32_ativos:
                    break
            time.sleep(0.03)

        t0 = time.monotonic()
        st_ab, res_ab = cli.request("POST", "/api/ops/abort", body={"motivo": "ABORT_SUBPROCESSO"})
        dur = time.monotonic() - t0
        self.assertEqual(st_ab, 200, f"res_ab={res_ab}")
        self.assertGreaterEqual(int(res_ab.get("processos_encerrados", 0)), 1)
        self.assertLess(dur, 3.0)

        t_sub.join(timeout=3.0)
        self.assertFalse(t_sub.is_alive(), "Thread de subprocesso não encerrou após [× ABORT].")
        self.assertEqual(len(resultado_sub), 1)
        self.assertFalse(harness._abortando.is_set(), "Flag _abortando do harness não foi limpa após desarme!")

        # Próxima execução real no harness deve funcionar com rc=0
        res_ok = harness.executar_comando(
            [sys.executable, "-c", "print('POS_ABORT_HARNESS_OK')"],
            alvo_recurso="local",
            timeout_s=5.0,
        )
        self.assertEqual(res_ok.returncode, 0)
        self.assertIn("POS_ABORT_HARNESS_OK", res_ok.stdout)

        # Valida proteção 409 ABORT_IN_PROGRESS quando desarme está explicitamente ativo sob concorrência
        with bridge._ops_lock:
            bridge._aborto_em_desarme = True
            bridge._aborto_desarmado_evt.clear()
            bridge._worker._processando.set()
        try:
            st_409, b_409 = cli.request("POST", "/api/ops/prompt", body={"texto": "/status"})
            self.assertEqual(st_409, 409)
            self.assertEqual(b_409.get("codigo"), "ABORT_IN_PROGRESS")
        finally:
            bridge._worker._processando.clear()
            with bridge._ops_lock:
                bridge._concluir_desarme_aborto_locked()

        st_ok, b_ok = cli.request("POST", "/api/ops/prompt", body={"texto": "/status"})
        self.assertEqual(st_ok, 202, f"body={b_ok}")

    def test_colonia_pause_resume_e_sincronia_config_com_auditoria(self) -> None:
        """Pause/Resume da colônia + sincronia runtime após PUT /api/policies/config."""
        _, _, web_srv, bridge, cli = self._criar_ambiente_vivo(habilitar_warmup=False)

        st_p, res_p = cli.request("POST", "/api/ops/colony/pause", body={})
        self.assertEqual(st_p, 200)
        self.assertTrue(res_p["pausado"])
        self.assertTrue(bridge._colonia.obter_telemetria().pausado)

        st_r, res_r = cli.request("POST", "/api/ops/colony/resume", body={})
        self.assertEqual(st_r, 200)
        self.assertFalse(res_r["pausado"])
        self.assertFalse(bridge._colonia.obter_telemetria().pausado)

        st_cfg, res_cfg = cli.request("PUT", "/api/policies/config", body={"max_spores": 7})
        self.assertEqual(st_cfg, 200)
        self.assertEqual(res_cfg["config_colonia"]["max_spores"], 7)
        self.assertEqual(bridge._colonia.obter_telemetria().max_spores, 7)

        conn = sqlite3.connect(web_srv.db_path)
        try:
            acoes = [
                r[0]
                for r in conn.execute(
                    "SELECT acao FROM policy_audit_log WHERE acao IN ('WEB_COLONY_PAUSE', 'WEB_COLONY_RESUME')"
                ).fetchall()
            ]
        finally:
            conn.close()
        self.assertIn("WEB_COLONY_PAUSE", acoes)
        self.assertIn("WEB_COLONY_RESUME", acoes)

    def test_aborto_turno_ativo_mais_turno_enfileirado_e_returncode_none(self) -> None:
        """
        Regressão de bancada:
        1) ResultadoExecucaoTerminal com returncode=None (SIGKILL/TIMEOUT_OR_STALL) serializa sem TypeError;
        2) [× ABORT] com Turno A em execução e Turno B na fila emite react_final(abortado=True) para AMBOS via SSE.
        """
        from Core.terminal_harness import (
            CausaErroTerminal,
            ClassificacaoCausaEpigenetica,
            ResultadoExecucaoTerminal,
        )
        from Core.web_ops_bridge import _serializar_resultado_execucao

        res_none_rc = ResultadoExecucaoTerminal(
            comando=("nmap", "-sV", "127.0.0.1"),
            binario="nmap",
            returncode=None,
            stdout="",
            stderr="killed",
            duracao_ms=1234.5,
            timed_out=True,
            causa=CausaErroTerminal.TIMEOUT_OR_STALL,
            classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
            flags_invalidas_detectadas=(),
            arvore_encerrada_limpa=True,
        )
        ser = _serializar_resultado_execucao(res_none_rc)
        self.assertIsNotNone(ser)
        assert ser is not None
        self.assertEqual(ser["returncode"], -1)
        self.assertEqual(ser["causa"], "TIMEOUT_OR_STALL")

        _, ollama_srv, web_srv, _, cli = self._criar_ambiente_vivo(habilitar_warmup=False)
        estado = {"calls": 0}

        def _responder_bloqueando(payload: Dict[str, Any], handler: BaseHTTPRequestHandler) -> None:
            estado["calls"] += 1
            if estado["calls"] == 1:
                ollama_srv.req_recebida_evt.set()
                handler.send_response(200)
                handler.send_header("Content-Type", "application/x-ndjson")
                handler.send_header("Connection", "close")
                handler.end_headers()
                try:
                    c1 = (
                        json.dumps({"model": ollama_srv.modelo, "message": {"role": "assistant", "content": "x"}, "done": False})
                        + "\n"
                    ).encode("utf-8")
                    handler.wfile.write(c1)
                    handler.wfile.flush()
                    ollama_srv.liberar_stream_evt.wait(timeout=12.0)
                except OSError:
                    return
                return
            _enviar_ndjson_stream(handler, ollama_srv.modelo, "OK apos fila abortada.")

        ollama_srv.responder_fn = _responder_bloqueando

        sse = _ColetorSSE("127.0.0.1", web_srv.porta_ativa, cli.cookie)
        self.addCleanup(sse.fechar)

        # Turno A entra em stream lento
        st_a, r_a = cli.request("POST", "/api/ops/prompt", body={"texto": "Explique o handshake TLS 1.3?"})
        self.assertEqual(st_a, 202)
        self.assertTrue(ollama_srv.req_recebida_evt.wait(timeout=4.0))

        # Turno B fica enfileirado enquanto Turno A executa
        st_b, r_b = cli.request("POST", "/api/ops/prompt", body={"texto": "Explique DNSSEC?"})
        self.assertEqual(st_b, 202)

        st_ab, res_ab = cli.request("POST", "/api/ops/abort", body={"motivo": "ABORT_ATIVO_E_FILA"})
        self.assertEqual(st_ab, 200, f"res_ab={res_ab}")
        self.assertEqual(int(res_ab.get("descartados_fila", 0)), 1)

        # Ambos Turno A e Turno B devem receber react_final(abortado=True) no SSE
        ev_fin_b = sse.aguardar_evento(
            "react_final",
            predicado=lambda d: d.get("turno_id") == r_b["turno_id"],
            timeout_s=5.0,
        )
        self.assertIsNotNone(ev_fin_b, "Turno enfileirado B não recebeu react_final de aborto no SSE!")
        assert ev_fin_b is not None
        self.assertTrue(ev_fin_b["abortado"])
        self.assertEqual(ev_fin_b["modo_motor"], "ABORTADO_OPERADOR")

        ev_fin_a = sse.aguardar_evento(
            "react_final",
            predicado=lambda d: d.get("turno_id") == r_a["turno_id"],
            timeout_s=5.0,
        )
        self.assertIsNotNone(ev_fin_a, "Turno ativo A não recebeu react_final de aborto no SSE!")
        assert ev_fin_a is not None
        self.assertTrue(ev_fin_a["abortado"])
        self.assertEqual(ev_fin_a["modo_motor"], "ABORTADO_OPERADOR")

        # Turno C imediato (/status) funciona limpo
        st_c, r_c = cli.request("POST", "/api/ops/prompt", body={"texto": "/status"})
        if st_c == 409:
            self.assertEqual(r_c.get("codigo"), "ABORT_IN_PROGRESS")
            time.sleep(0.3)
            st_c, r_c = cli.request("POST", "/api/ops/prompt", body={"texto": "/status"})
        self.assertEqual(st_c, 202)
        ev_fin_c = sse.aguardar_evento(
            "react_final",
            predicado=lambda d: d.get("turno_id") == r_c["turno_id"],
            timeout_s=5.0,
        )
        self.assertIsNotNone(ev_fin_c)
        assert ev_fin_c is not None
        self.assertFalse(ev_fin_c["abortado"])
        self.assertIn("[STATUS]", ev_fin_c["resumo_texto"])

    def test_invariantes_adr029_zero_innerhtml_csp_e_tui_congelada(self) -> None:
        """Zero innerHTML em todos os JS (incl. tab_ops.js), zero inline style/script e TUI 0 linhas."""
        assets_dir = RAIZ_PROJETO / "Core" / "web_assets"
        self.assertTrue((assets_dir / "tab_ops.js").is_file())

        padroes_proibidos = [
            re.compile(r"\.innerHTML\b"),
            re.compile(r"\.outerHTML\b"),
            re.compile(r"\binsertAdjacentHTML\s*\("),
            re.compile(r"\bdocument\.write\s*\("),
            re.compile(r"\beval\s*\("),
            re.compile(r"\bnew\s+Function\s*\("),
        ]
        for js_file in sorted(assets_dir.glob("*.js")):
            txt = js_file.read_text(encoding="utf-8")
            for pat in padroes_proibidos:
                self.assertIsNone(
                    pat.search(txt),
                    f"Padrão inseguro '{pat.pattern}' detectado em {js_file.name}",
                )

        html_txt = (assets_dir / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("style=", html_txt)
        self.assertNotIn("<script>", html_txt)
        self.assertIn("btn-global-abort", html_txt)
        self.assertIn("ops-root", html_txt)
        self.assertIn("mini-term-form", html_txt)
        self.assertIn("mini-term-drawer", html_txt)

        # Invariante congelamento TUI: Core/tui_colonia.py com 0 linhas modificadas
        proc_diff = subprocess.run(
            ["git", "diff", "--stat", "Core/tui_colonia.py"],
            cwd=str(RAIZ_PROJETO),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc_diff.returncode, 0)
        self.assertEqual(proc_diff.stdout.strip(), "", f"Core/tui_colonia.py foi modificada: {proc_diff.stdout}")

    def test_hidratacao_superficie_viva_pre_testes_reais_e_preservacao_thought(self) -> None:
        """Valida hidratação real da LIVE ATTACK SURFACE (ativo + RO), ResultadoPreTestes e THOUGHT."""
        # 1) Serialização real de ResultadoPreTestes (nunca mascara falhas T2/T3)
        pre_falho = ResultadoPreTestes(
            t1_policy_ok=True,
            t1_motivo="OK",
            t1_decisao=None,
            t2_binario_ok=False,
            t2_cadastrado_registry=False,
            t2_anti_injection_ok=True,
            t2_motivo="binário ausente",
            t3_colonia_saudavel=True,
            t3_cb_aberto=True,
            t3_motivo="circuit breaker aberto",
            t4_confianca_sprt=0.62,
            t4_divergencia_js=0.41,
            t4_paranoia=0.55,
            t4_hac_ativo=True,
            t4_motivo="HAC ativo",
            ambiguidade_alvo=False,
        )
        pre_ser = _serializar_pre_testes(pre_falho)
        self.assertIsNotNone(pre_ser)
        assert pre_ser is not None
        self.assertFalse(pre_ser["t2_ok"])
        self.assertFalse(pre_ser["t2_binario_ok"])
        self.assertFalse(pre_ser["t3_ok"])
        self.assertTrue(pre_ser["t3_cb_aberto"])
        self.assertTrue(pre_ser["t4_hac_ativo"])

        # 2) Hidratação real de dossiê em banco WAL (modo ativo + modo --somente-leitura)
        td = tempfile.TemporaryDirectory(prefix="hm_adr029_surf_")
        self.addCleanup(td.cleanup)
        base_dir = Path(td.name)
        db_surf = str(base_dir / "hivemind_surface.db")
        logs_dir = base_dir / "logs"
        ids_seed = _popular_banco_real_teste(db_surf)

        # Modo --somente-leitura
        srv_ro = criar_servidor_command_center(
            host="127.0.0.1",
            port=0,
            porta_explicita=True,
            db_path=db_surf,
            modo_somente_leitura=True,
            logs_dir=logs_dir,
        )
        t_ro = threading.Thread(target=srv_ro.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t_ro.start()
        self.addCleanup(lambda: (srv_ro.encerrar(), t_ro.join(timeout=2.5)))
        cli_ro = _ClienteHTTP(srv_ro.url_base)
        cli_ro.autenticar(srv_ro.boot_token)
        st_ro, data_ro = cli_ro.request("GET", "/api/ops/state")
        self.assertEqual(st_ro, 200)
        sup_ro = data_ro["superficie_viva"]
        self.assertEqual(sup_ro["dossie_id"], ids_seed["d2"])
        self.assertEqual(sup_ro["alvo"], "127.0.0.13")
        self.assertEqual(sup_ro["portas_open"], 2)
        self.assertEqual(sup_ro["banners"], 2)
        self.assertGreater(sup_ro["cves"], 0)
        self.assertGreaterEqual(sup_ro["alertas_403"], 1)

        # Modo ativo (BridgeOperacionalWeb) + preservação de justificativa no card THOUGHT
        ollama = ServidorOllamaLoopbackTeste()
        self.addCleanup(ollama.fechar)
        mother = MotherMind(
            db_path=db_surf,
            silencioso=True,
            config_llm=ConfiguracaoLLM(
                modo="ollama",
                endpoint_url=ollama.url,
                modelo="mothermind:latest",
                timeout_segundos=10.0,
                exigir_disponibilidade=True,
                validar_tags_boot=True,
            ),
        )
        srv_at = criar_servidor_command_center(
            host="127.0.0.1",
            port=0,
            porta_explicita=True,
            db_path=db_surf,
            modo_somente_leitura=False,
            logs_dir=logs_dir,
        )
        bridge = BridgeOperacionalWeb(
            mother=mother,
            sse=srv_at.sse,
            db_path=db_surf,
            logs_dir=logs_dir,
            possui_mother=True,
            habilitar_warmup=False,
            descobrir_tools_no_boot=False,
        )
        srv_at.bridge_ops = bridge
        bridge.iniciar()
        t_at = threading.Thread(target=srv_at.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t_at.start()
        self.addCleanup(lambda: (srv_at.encerrar(), t_at.join(timeout=2.5)))

        cli_at = _ClienteHTTP(srv_at.url_base)
        cli_at.autenticar(srv_at.boot_token)
        st_at, data_at = cli_at.request("GET", "/api/ops/state")
        self.assertEqual(st_at, 200)
        sup_at = data_at["superficie_viva"]
        self.assertEqual(sup_at["dossie_id"], ids_seed["d2"])
        self.assertEqual(sup_at["alvo"], "127.0.0.13")
        self.assertEqual(sup_at["portas_open"], 2)
        self.assertEqual(sup_at["banners"], 2)
        self.assertGreater(sup_at["cves"], 0)
        self.assertGreaterEqual(sup_at["alertas_403"], 1)

        # Heartbeat streaming no MESMO passo preserva justificativa; em NOVO passo nunca herda do passo anterior
        with bridge._ops_lock:
            bridge._turno_atual_id = 77
            resp_thought = RespostaSoberana(
                rota=TipoRotaInteracao.ACAO_ATIVA,
                executado_autonomamente=True,
                requer_escolha_operador=False,
                modo_motor="LLM_LOCAL_OLLAMA",
                resumo_texto="[PASSO 1/4] Planejado nmap -> 127.0.0.13",
                linhas_detalhe=(),
                eh_parcial=True,
                metadados_react={
                    "fase": "THOUGHT",
                    "passo": 1,
                    "k_max": 4,
                    "tatica_yuki": "recon_portas_inicial (T1046)",
                    "justificativa": "Mapear portas TCP abertas em 127.0.0.13 antes de enumerar banners.",
                },
            )
            bridge._traduzir_e_publicar_resposta_locked(resp_thought)
            resp_hb_mesmo = RespostaSoberana(
                rota=TipoRotaInteracao.ACAO_ATIVA,
                executado_autonomamente=True,
                requer_escolha_operador=False,
                modo_motor="LLM_LOCAL_OLLAMA",
                resumo_texto="[MOTHER] raciocinando (48t · 3.1s)...",
                linhas_detalhe=(),
                eh_parcial=True,
                metadados_react={
                    "fase": "THOUGHT",
                    "passo": 1,
                    "k_max": 4,
                    "tokens_stream": 48,
                    "elapsed_s": 3.1,
                },
            )
            bridge._traduzir_e_publicar_resposta_locked(resp_hb_mesmo)
            th_card_p1 = dict(bridge._cards_react["thought"] or {})

            resp_hb_p2 = RespostaSoberana(
                rota=TipoRotaInteracao.ACAO_ATIVA,
                executado_autonomamente=True,
                requer_escolha_operador=False,
                modo_motor="LLM_LOCAL_OLLAMA",
                resumo_texto="[MOTHER] raciocinando passo 2 (24t · 1.2s)...",
                linhas_detalhe=(),
                eh_parcial=True,
                metadados_react={
                    "fase": "THOUGHT",
                    "passo": 2,
                    "k_max": 4,
                    "tokens_stream": 24,
                    "elapsed_s": 1.2,
                },
            )
            bridge._traduzir_e_publicar_resposta_locked(resp_hb_p2)
            th_card_p2 = dict(bridge._cards_react["thought"] or {})
            bridge._turno_atual_id = None

        self.assertEqual(
            th_card_p1["justificativa"],
            "Mapear portas TCP abertas em 127.0.0.13 antes de enumerar banners.",
        )
        self.assertEqual(th_card_p1["tatica_yuki"], "recon_portas_inicial (T1046)")
        self.assertEqual(th_card_p1["tokens_stream"], 48)
        self.assertEqual(th_card_p2["passo"], 2)
        self.assertEqual(th_card_p2["justificativa"], "")
        self.assertEqual(th_card_p2["tokens_stream"], 24)


if __name__ == "__main__":
    unittest.main()
