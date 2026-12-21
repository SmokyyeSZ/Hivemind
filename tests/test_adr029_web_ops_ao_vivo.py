"""
tests/test_adr029_web_ops_ao_vivo.py — Suíte 100% real zero-mocks do Command Center Web HMAS:
Operações HMAS Ao Vivo (`MotherMindSoberana` + `ConselhoTenentes` + `ExecutorUnificadoSpore`),
Barramento SSE Tipado, Warmup KV Cache, Escalação Interativa, Aborto Cooperativo Auditado
(`[× ABORT]`), Proteção de Concorrência pós-Aborto (`409 ABORT_IN_PROGRESS`), e `/api/hmas/status`.
"""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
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

from Core.analisador_servidor import garantir_tabela_dossie_servidores_alvo
from Core.memoria_coletiva import MemoriaColetiva
from Core.mother_mind import MotherMindSoberana, _SYSTEM_PROMPT_ARBITRAGEM_MOTHERMIND
from Core.ollama_adapter import EstadoCircuitBreaker, OllamaAdapter
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import (
    CausaErroTerminal,
    ClassificacaoCausaEpigenetica,
    ResultadoExecucaoTerminal,
    TerminalToolHarness,
)
from Core.web_command_center import criar_servidor_command_center
from Core.web_ops_bridge import (
    BridgeOperacionalWeb,
    _serializar_pre_testes,
    _serializar_resultado_execucao,
)
from tests.test_adr028_web_command_center import _popular_banco_real_teste


def _resposta_padrao_hmas_por_schema(
    payload: Dict[str, Any],
    *,
    porta_alvo: int = 8080,
    escalar: bool = False,
) -> str:
    """Gera resposta JSON compatível com o JSON Schema real enviado pelo papel HMAS."""
    fmt = payload.get("format")
    props = fmt.get("properties", {}) if isinstance(fmt, dict) else {}

    if "hipoteses_priorizadas" in props:
        return json.dumps(
            {
                "hipoteses_priorizadas": [
                    {
                        "id": "h1",
                        "descricao": "Sondar endpoint HTTP loopback em 127.0.0.1",
                        "dominio": "web_recon",
                        "origem_conhecimento": "SKILL_VERIFICADA",
                        "ganho_epistemico_esperado": "ALTO",
                        "tatica_ou_skill_ref": "curl_http_loopback",
                    }
                ],
                "lacunas_estudo": [],
                "recomendar_pivoteamento": False,
                "racional": "Skill verificada disponivel para sondagem HTTP loopback.",
            },
            ensure_ascii=False,
        )

    if "planos_execucao" in props:
        return json.dumps(
            {
                "planos_execucao": [
                    {
                        "hipotese_id": "h1",
                        "ferramenta": "curl",
                        "argumentos_estruturados": ["-sS", f"http://127.0.0.1:{porta_alvo}/"],
                        "skill_voyager_ref": "curl_http_loopback",
                        "status_verificacao": "SKILL_VERIFICADA",
                        "criterio_verificacao_campo": "HTTP 200 JSON retornado pelo servico",
                    }
                ],
                "flags_evitar": [],
                "lacunas_sintaxe": [],
                "racional": "Comando curl validado para loopback autorizado.",
            },
            ensure_ascii=False,
        )

    if "avaliacoes" in props:
        return json.dumps(
            {
                "avaliacoes": [
                    {
                        "hipotese_id": "h1",
                        "aprovado_opsec": True,
                        "nivel_risco": "BAIXO",
                        "perfil_sugerido": "NORMAL",
                        "ajustes_cadencia": {
                            "delay_s": 0.0,
                            "max_concorrencia": 2,
                            "timeout_min_s": 15.0,
                        },
                        "motivo_opsec": "Alvo loopback sob regra ALLOW.",
                    }
                ],
                "alerta_global": "",
            },
            ensure_ascii=False,
        )

    if escalar:
        return json.dumps(
            {
                "decisao": "ESCALAR_OPERADOR",
                "acoes_aprovadas": [],
                "conflitos_arbitrados": [],
                "temas_estudo_crag": [],
                "requer_escalacao_envelope": True,
                "justificativa_escalacao": "Porta 9999 fora do envelope operacional corrente.",
                "racional": "Ação solicitada excede o envelope atual e requer aprovação explícita.",
            },
            ensure_ascii=False,
        )

    return json.dumps(
        {
            "decisao": "EXECUTAR",
            "acoes_aprovadas": [
                {
                    "hipotese_id": "h1",
                    "ferramenta": "curl",
                    "argumentos": ["-sS", f"http://127.0.0.1:{porta_alvo}/"],
                    "alvo": "127.0.0.1",
                    "status_verificacao": "SKILL_VERIFICADA",
                    "perfil_opsec": "NORMAL",
                    "delay_s": 0.0,
                    "criterio_evidencia": "HTTP 200 JSON retornado pelo servico",
                }
            ],
            "conflitos_arbitrados": [],
            "temas_estudo_crag": [],
            "requer_escalacao_envelope": False,
            "justificativa_escalacao": "",
            "racional": "Conselho unânime; executando sonda HTTP loopback autorizada.",
        },
        ensure_ascii=False,
    )


class ServidorOllamaLoopbackTeste(ThreadingHTTPServer):
    """Servidor HTTP loopback real compatível com protocolo `/api/tags` e `/api/chat` do Ollama."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, modelo: str = "qwen2.5-coder:3b", *, porta_alvo: int = 8080) -> None:
        self.modelo = modelo
        self.porta_alvo = int(porta_alvo)
        self.forcar_escalacao = False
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

        opts = payload.get("options") or {}
        if not payload.get("stream") and opts.get("num_predict") == 1:
            self._enviar_json(
                200,
                {
                    "model": self.server.modelo,
                    "message": {"role": "assistant", "content": "{"},
                    "done": True,
                    "prompt_eval_count": 320,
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

        conteudo = _resposta_padrao_hmas_por_schema(
            payload,
            porta_alvo=self.server.porta_alvo,
            escalar=self.server.forcar_escalacao,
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
                "eval_count": 28,
                "eval_duration": 200_000_000,
                "load_duration": 0,
            },
        )


class _AlvoHTTPLoopbackTeste(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _AlvoHTTPLoopbackHandler)
        self.porta = int(self.server_address[1])
        self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    def fechar(self) -> None:
        self.shutdown()
        self.server_close()
        self._thread.join(timeout=2.0)


class _AlvoHTTPLoopbackHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return None

    def do_GET(self) -> None:  # noqa: N802
        raw = b'{"status":"ok","service":"hmas-loopback-lab"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)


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
    """Testes integrados reais do Command Center Web HMAS (zero mocks, 0 ResourceWarning)."""

    def _criar_ambiente_vivo(
        self,
        *,
        habilitar_warmup: bool = False,
        descobrir_tools: bool = False,
        porta_alvo: int = 8080,
        db_existente: Optional[str] = None,
    ) -> Tuple[tempfile.TemporaryDirectory, ServidorOllamaLoopbackTeste, Any, BridgeOperacionalWeb, _ClienteHTTP]:
        td = tempfile.TemporaryDirectory(prefix="hm_adr029_hmas_")
        self.addCleanup(td.cleanup)
        db_path = db_existente or str(Path(td.name) / "hivemind_test.db")
        cortex_path = str(Path(td.name) / "hivemind_cortex_test.db")
        logs_dir = Path(td.name) / "logs"

        ollama_srv = ServidorOllamaLoopbackTeste(porta_alvo=porta_alvo)
        self.addCleanup(ollama_srv.fechar)

        gw = GerenciadorSQLiteWAL(db_path)
        self.addCleanup(gw.fechar)
        garantir_tabela_dossie_servidores_alvo(gw)
        pe = PolicyEngine(gw)
        pe.criar_regra(
            nome="allow_loopback_adr029_hmas",
            efeito=EfeitoPolitica.ALLOW,
            escopo_alvos=("127.0.0.1", "local"),
            portas=(int(porta_alvo),),
            ferramentas=("curl", "python3", "ss", "nmap"),
            prioridade=20,
            descricao="Regra ALLOW loopback para testes reais ADR-029 HMAS.",
        )
        pe.criar_regra(
            nome="allow_local_python3_adr029",
            efeito=EfeitoPolitica.ALLOW,
            escopo_alvos=("local",),
            ferramentas=("python3",),
            prioridade=25,
            descricao="Regra ALLOW local para teste real de aborto de subprocesso.",
        )
        mem = MemoriaColetiva(cortex_db_path=cortex_path)
        self.addCleanup(mem.fechar)
        mem.registrar_skill_voyager(
            nome="curl_http_loopback",
            dominio="web_recon",
            descricao="Sonda HTTP loopback com curl",
            criterio_verificacao="HTTP 200 JSON",
            precondicoes=("alvo HTTP acessivel",),
            ferramentas=("curl",),
            verificada_em_campo=True,
            usos=5,
            sucessos=5,
        )
        ad = OllamaAdapter(
            endpoint_url=ollama_srv.url,
            modelo=ollama_srv.modelo,
            timeout_segundos=8.0,
            db_gateway=gw,
            num_ctx=3072,
        )
        self.addCleanup(ad.fechar)
        harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
        mother = MotherMindSoberana(
            db_gateway=gw,
            policy_engine=pe,
            memoria_coletiva=mem,
            terminal_harness=harness,
            ollama_adapter=ad,
            ollama_endpoint=ollama_srv.url,
            modelo=ollama_srv.modelo,
            timeout_padrao_s=8.0,
        )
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
            possui_db_gateway=False,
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

    def test_warmup_kv_cache_e_invariante_system_prompt_hmas(self) -> None:
        """Warmup KV Cache assíncrono usa `_SYSTEM_PROMPT_ARBITRAGEM_MOTHERMIND` e reporta pronto."""
        self.assertFalse((RAIZ_PROJETO / "Core" / "console_soberano.py").exists())
        _, ollama_srv, web_srv, _, cli = self._criar_ambiente_vivo(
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
        self.assertEqual(
            hashlib.sha256(sys_enviado.encode("utf-8")).hexdigest(),
            hashlib.sha256(_SYSTEM_PROMPT_ARBITRAGEM_MOTHERMIND.encode("utf-8")).hexdigest(),
        )

    def test_fluxo_hmas_completo_via_sse_com_cards_tipados(self) -> None:
        """Fluxo ponta-a-ponta HMAS /api/ops/prompt -> MotherMind -> ExecutorUnificadoSpore -> SSE."""
        alvo_http = _AlvoHTTPLoopbackTeste()
        self.addCleanup(alvo_http.fechar)

        _, _, web_srv, _, cli = self._criar_ambiente_vivo(
            habilitar_warmup=False,
            porta_alvo=alvo_http.porta,
        )

        sse = _ColetorSSE("127.0.0.1", web_srv.porta_ativa, cli.cookie)
        self.addCleanup(sse.fechar)

        ev_hello = sse.aguardar_evento("hello", timeout_s=3.0)
        self.assertIsNotNone(ev_hello)
        ev_tick = sse.aguardar_evento("telemetry_tick", timeout_s=3.0)
        self.assertIsNotNone(ev_tick)
        self.assertIn("colonia", ev_tick)
        self.assertIn("escudo_rta", ev_tick)
        self.assertEqual(ev_tick.get("arquitetura"), "HMAS")

        st, res_p = cli.request(
            "POST",
            "/api/ops/prompt",
            body={"texto": f"inspecione http em 127.0.0.1:{alvo_http.porta} com curl", "postura": "RED"},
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
        self.assertEqual(ev_ac["ferramenta"], "curl")
        self.assertEqual(ev_ob["rc"], 0)
        self.assertFalse(ev_fn["abortado"])
        self.assertEqual(ev_fn["modo_motor"], "HMAS_EXECUTAR")

        st_ops, ops_state = cli.request("GET", "/api/ops/state")
        self.assertEqual(st_ops, 200)
        self.assertEqual(ops_state.get("arquitetura"), "HMAS")
        self.assertIsNotNone(ops_state["cards_react"]["thought"])
        self.assertIsNotNone(ops_state["cards_react"]["action"])
        self.assertIsNotNone(ops_state["cards_react"]["observation"])
        self.assertGreaterEqual(len(ops_state["turnos"]), 1)

    def test_escalacao_operador_interativa_via_sse(self) -> None:
        """Retenção da MotherMind (`ESCALAR_OPERADOR`) emite `react_deliberation` e resolve via cancelar."""
        _, ollama_srv, web_srv, _, cli = self._criar_ambiente_vivo(habilitar_warmup=False)
        ollama_srv.forcar_escalacao = True
        sse = _ColetorSSE("127.0.0.1", web_srv.porta_ativa, cli.cookie)
        self.addCleanup(sse.fechar)

        st_p, _ = cli.request("POST", "/api/ops/prompt", body={"texto": "auditar porta 9999 em 127.0.0.1"})
        self.assertEqual(st_p, 202)
        ev_delib = sse.aguardar_evento("react_deliberation", timeout_s=8.0)
        self.assertIsNotNone(ev_delib, f"Esperado react_deliberation; eventos={[e[0] for e in sse.snapshot()]}")
        assert ev_delib is not None
        self.assertGreaterEqual(len(ev_delib["opcoes"]), 1)
        self.assertTrue(ev_delib["opcoes"][0]["recomendada"])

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
        [× ABORT] interrompe inferência lenta sem abrir Circuit Breaker, audita WEB_OPERADOR_ABORT
        e garante que POST /api/ops/prompt imediato jamais herda flag de aborto residual.
        """
        _, ollama_srv, web_srv, bridge, cli = self._criar_ambiente_vivo(habilitar_warmup=False)
        estado_llm = {"chamadas": 0}

        def _responder_lento_depois_rapido(payload: Dict[str, Any], handler: BaseHTTPRequestHandler) -> None:
            estado_llm["chamadas"] += 1
            if estado_llm["chamadas"] == 1:
                ollama_srv.req_recebida_evt.set()
                handler.send_response(200)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Connection", "close")
                handler.end_headers()
                try:
                    handler.wfile.write(b"{")
                    handler.wfile.flush()
                    ollama_srv.liberar_stream_evt.wait(timeout=12.0)
                except OSError:
                    return
                return

            conteudo = _resposta_padrao_hmas_por_schema(payload, porta_alvo=ollama_srv.porta_alvo, escalar=True)
            raw = json.dumps(
                {
                    "model": ollama_srv.modelo,
                    "message": {"role": "assistant", "content": conteudo},
                    "done": True,
                    "eval_count": 18,
                    "eval_duration": 100_000_000,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(raw)))
            handler.send_header("Connection", "close")
            handler.end_headers()
            handler.wfile.write(raw)

        ollama_srv.responder_fn = _responder_lento_depois_rapido

        sse = _ColetorSSE("127.0.0.1", web_srv.porta_ativa, cli.cookie)
        self.addCleanup(sse.fechar)

        st1, r1 = cli.request(
            "POST",
            "/api/ops/prompt",
            body={"texto": "analise superficie desconhecida em 127.0.0.1:8080"},
        )
        self.assertEqual(st1, 202)
        self.assertTrue(ollama_srv.req_recebida_evt.wait(timeout=4.0), "Chamada lenta não chegou ao servidor loopback.")

        t0_ab = time.monotonic()
        st_ab, res_ab = cli.request("POST", "/api/ops/abort", body={"motivo": "TESTE_ABORT_STREAM"})
        dur_ab = time.monotonic() - t0_ab
        self.assertEqual(st_ab, 200, f"res_ab={res_ab}")
        self.assertLess(dur_ab, 2.5, f"Aborto demorou demais: {dur_ab:.2f}s")
        self.assertTrue(res_ab["auditado"])

        # Prompt imediato pós-aborto jamais retorna ABORTADO_OPERADOR
        st2, r2 = cli.request("POST", "/api/ops/prompt", body={"texto": "/status"})
        if st2 == 409:
            self.assertEqual(r2.get("codigo"), "ABORT_IN_PROGRESS")
            time.sleep(0.3)
            st2, r2 = cli.request("POST", "/api/ops/prompt", body={"texto": "/status"})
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
        self.assertIn("[HMAS-STATUS]", ev_fin_ok["resumo_texto"])

        cb = bridge._mother.ollama_adapter.obter_estado_circuit_breaker()
        self.assertEqual(cb.estado, EstadoCircuitBreaker.FECHADO)
        self.assertEqual(cb.falhas_consecutivas, 0)
        self.assertEqual(cb.total_aberturas, 0)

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
        _, _, _, bridge, cli = self._criar_ambiente_vivo(habilitar_warmup=False)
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

        res_ok = harness.executar_comando(
            [sys.executable, "-c", "print('POS_ABORT_HARNESS_OK')"],
            alvo_recurso="local",
            timeout_s=5.0,
        )
        self.assertEqual(res_ok.returncode, 0)
        self.assertIn("POS_ABORT_HARNESS_OK", res_ok.stdout)

        with bridge._ops_lock:
            bridge._aborto_em_desarme = True
            bridge._aborto_desarmado_evt.clear()
            bridge._processando = True
        try:
            st_409, b_409 = cli.request("POST", "/api/ops/prompt", body={"texto": "/status"})
            self.assertEqual(st_409, 409)
            self.assertEqual(b_409.get("codigo"), "ABORT_IN_PROGRESS")
        finally:
            with bridge._ops_lock:
                bridge._processando = False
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
        1) ResultadoExecucaoTerminal com returncode=None serializa sem TypeError;
        2) [× ABORT] com Turno A em execução e Turno B na fila emite react_final(abortado=True) para AMBOS via SSE.
        """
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
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Connection", "close")
                handler.end_headers()
                try:
                    handler.wfile.write(b"{")
                    handler.wfile.flush()
                    ollama_srv.liberar_stream_evt.wait(timeout=12.0)
                except OSError:
                    return
                return
            conteudo = _resposta_padrao_hmas_por_schema(payload, porta_alvo=ollama_srv.porta_alvo, escalar=True)
            raw = json.dumps(
                {"model": ollama_srv.modelo, "message": {"role": "assistant", "content": conteudo}, "done": True}
            ).encode("utf-8")
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(raw)))
            handler.send_header("Connection", "close")
            handler.end_headers()
            handler.wfile.write(raw)

        ollama_srv.responder_fn = _responder_bloqueando

        sse = _ColetorSSE("127.0.0.1", web_srv.porta_ativa, cli.cookie)
        self.addCleanup(sse.fechar)

        st_a, r_a = cli.request("POST", "/api/ops/prompt", body={"texto": "investigar handshake TLS em 127.0.0.1:8080"})
        self.assertEqual(st_a, 202)
        self.assertTrue(ollama_srv.req_recebida_evt.wait(timeout=4.0))

        st_b, r_b = cli.request("POST", "/api/ops/prompt", body={"texto": "investigar DNSSEC em 127.0.0.1:8080"})
        self.assertEqual(st_b, 202)

        st_ab, res_ab = cli.request("POST", "/api/ops/abort", body={"motivo": "ABORT_ATIVO_E_FILA"})
        self.assertEqual(st_ab, 200, f"res_ab={res_ab}")
        self.assertEqual(int(res_ab.get("descartados_fila", 0)), 1)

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
        self.assertIn("[HMAS-STATUS]", ev_fin_c["resumo_texto"])

    def test_invariantes_adr029_zero_innerhtml_csp_e_tui_aposentada(self) -> None:
        """Zero innerHTML em todos os JS (incl. tab_ops.js), zero inline style/script e TUI aposentada."""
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

        self.assertFalse((RAIZ_PROJETO / "Core" / "tui_colonia.py").exists())
        self.assertFalse((RAIZ_PROJETO / "Core" / "console_soberano.py").exists())

    def test_hidratacao_superficie_viva_pre_testes_reais_e_endpoint_hmas_status(self) -> None:
        """Valida hidratação real da LIVE ATTACK SURFACE (ativo + RO), pre_testes e GET /api/hmas/status."""
        pre_falho = {
            "t1_policy_ok": True,
            "t1_motivo": "OK",
            "t2_binario_ok": False,
            "t2_cadastrado_registry": False,
            "t2_anti_injection_ok": True,
            "t2_motivo": "binário ausente",
            "t3_colonia_saudavel": True,
            "t3_cb_aberto": True,
            "t3_motivo": "circuit breaker aberto",
            "t4_confianca_sprt": 0.62,
            "t4_divergencia_js": 0.41,
            "t4_paranoia": 0.55,
            "t4_hac_ativo": True,
            "t4_motivo": "HAC ativo",
            "ambiguidade_alvo": False,
        }
        pre_ser = _serializar_pre_testes(pre_falho)
        self.assertIsNotNone(pre_ser)
        assert pre_ser is not None
        self.assertFalse(pre_ser["t2_ok"])
        self.assertFalse(pre_ser["t2_binario_ok"])
        self.assertFalse(pre_ser["t3_ok"])
        self.assertTrue(pre_ser["t3_cb_aberto"])
        self.assertTrue(pre_ser["t4_hac_ativo"])

        td = tempfile.TemporaryDirectory(prefix="hm_adr029_surf_")
        self.addCleanup(td.cleanup)
        base_dir = Path(td.name)
        db_surf = str(base_dir / "hivemind_surface.db")
        logs_dir = base_dir / "logs"
        ids_seed = _popular_banco_real_teste(db_surf)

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

        st_hm_ro, hm_ro = cli_ro.request("GET", "/api/hmas/status")
        self.assertEqual(st_hm_ro, 200)
        self.assertEqual(hm_ro.get("modo_leitura"), "ro")
        self.assertIn("contagens_coala", hm_ro)

        _, _, _, _, cli_at = self._criar_ambiente_vivo(
            habilitar_warmup=False,
            db_existente=db_surf,
        )
        st_at, data_at = cli_at.request("GET", "/api/ops/state")
        self.assertEqual(st_at, 200)
        sup_at = data_at["superficie_viva"]
        self.assertEqual(sup_at["dossie_id"], ids_seed["d2"])
        self.assertEqual(sup_at["alvo"], "127.0.0.13")
        self.assertEqual(sup_at["portas_open"], 2)
        self.assertEqual(sup_at["banners"], 2)
        self.assertGreater(sup_at["cves"], 0)
        self.assertGreaterEqual(sup_at["alertas_403"], 1)

        st_hm_at, hm_at = cli_at.request("GET", "/api/hmas/status")
        self.assertEqual(st_hm_at, 200)
        self.assertEqual(hm_at.get("modo_leitura"), "ro")
        self.assertIn("vigilia", hm_at)


if __name__ == "__main__":
    unittest.main()
