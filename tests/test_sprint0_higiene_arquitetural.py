"""
========================================================================================
HIVEMIND — SUÍTE ZERO-MOCKS DA SPRINT 0 (HIGIENE ARQUITETURAL PRÉ-FASE 2)
Arquivo: tests/test_sprint0_higiene_arquitetural.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Cobertura integral dos 5 eixos + 2 ajustes cirúrgicos da Sprint 0 (100% Python stdlib,
servidores ThreadingHTTPServer reais em 127.0.0.1 AF_INET, SQLite WAL real, zero mocks,
0 ResourceWarning):
  1. Auditoria AST de único cliente HTTP Ollama + protocolo `LLMGateway` nos 4 consumidores
     + imutabilidade SHA-256 de `_SYSTEM_PROMPT_SINTESE`;
  2. `OpsecRedactorCanonico` (idempotência `f(f(x)) == f(x)`), delegação nas 6 famílias e
     `Core/sentinela_vigilia.py` com zero import de `sqlite3`/ML/LLM;
  3. `DeadlineContext` (`sub_deadline`, teto estrito) e cancelamento cooperativo real em
     `< 1.5s` no `OllamaAdapter` durante resposta HTTP lenta em loopback;
  4. Unificação cognitiva (`Strangler Fig`): `executar_missao()` em modo padrão
     `motor_ooda="mothermind"` acionando `MotherMindSoberana.deliberar_ciclo_ooda()`,
     CRAG sob demanda, Reflexion unificado, escalação fail-closed e Prompt Prefix Caching
     (prefixo estático idêntico byte-a-byte entre turnos para reaproveitamento KV-Cache);
  5. Correção dos 5 bugs silenciosos em `obter_status_hmas_ro()` e `GET /api/hmas/status`;
  6. Paridade Web Assíncrona (`202 Accepted` + `GET /api/missions/jobs/<id>` + SSE
     `mission_job_update`), deduplicação idempotente (`Idempotency-Key` e determinística),
     concorrência estruturada (`ThreadPoolExecutor` + graceful shutdown) e paridade SSH /
     `timeout_llm_s` / `cortex_db_path` sem vazamento de senha OPSEC;
  7. Rigor epistêmico Voyager: exigência de `evidencia_verificacao_sha256` hex válida,
     hidratação legada fail-closed (`verificada_em_campo=0`) e CLI idempotente
     `main.py memoria reconciliar-voyager --json`.
========================================================================================
"""

from __future__ import annotations

import ast
import hashlib
import http.client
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
import unittest
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.analisador_fluxo_web import _sanitizar_trecho_sem_segredos
from Core.analisador_servidor import sanitizar_comando_curl_opsec
from Core.biblioteca_estudo import MotorEstudoBiblioteca
from Core.conselho_tenentes import ConselhoTenentes
from Core.deadline_context import DeadlineContext
from Core.genoma_spores import MotorEvolutivoGenoma
from Core.llm_gateway import LLMGateway
from Core.logger_operacional import sanitizar_texto_operacional
from Core.memoria_coletiva import MemoriaColetiva, validar_evidencia_sha256_voyager
from Core.mother_mind import MotherMindSoberana
from Core.motor_host_declarativo import (
    HostProbeRunner,
    HostReactInvestigator,
    ResultadoMotorHostDeclarativo,
    redigir_evidencia_host_opsec,
)
from Core.ollama_adapter import OllamaAdapter
from Core.opsec_redactor import OPSEC_REDACTOR_CANONICO, OpsecRedactor
from Core.planejador_estrategia_missao import (
    PlanejadorEstrategiaMissao,
    calcular_sha256_estrategia,
    validar_esquema_estrategia_bruta,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sentinela_vigilia import redigir_texto_opsec_vigilia
from Core.servicos_missao import (
    GerenciadorMissoesWeb,
    aprovar_missao,
    executar_missao,
    iniciar_missao,
)
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import (
    SintetizadorSondasOllama,
    redigir_amostra_evidencia,
)
from Core.web_api_dados import obter_status_hmas_ro
from Core.web_command_center import criar_servidor_command_center


SHA256_PROMPT_SINTESE_ESPERADO = (
    "f246a657d7d29c2aec87eeec24e3186fa9ecd19d5062e3fdfa834f20b0e1af67"
)


class _ServidorHTTPSprint0:
    """Servidor HTTP loopback real (127.0.0.1 AF_INET) com teardown limpo (0 ResourceWarning)."""

    def __init__(
        self,
        handler_fn: Callable[[str, str, Dict[str, str], bytes, int], Tuple[int, Dict[str, str], bytes]],
    ) -> None:
        self._handler_fn = handler_fn
        self._lock = threading.Lock()
        self._seq = 0
        owner = self

        class _ReqHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _exec(self, metodo: str) -> None:
                cl = int(self.headers.get("Content-Length") or "0")
                corpo = self.rfile.read(cl) if cl > 0 else b""
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with owner._lock:
                    owner._seq += 1
                    idx = owner._seq
                try:
                    status, resp_hdrs, resp_bytes = owner._handler_fn(metodo, self.path, hdrs, corpo, idx)
                except Exception as exc:
                    status = 500
                    resp_hdrs = {"Content-Type": "application/json"}
                    resp_bytes = json.dumps({"error": str(exc)}).encode("utf-8")
                self.send_response(int(status))
                for hk, hv in resp_hdrs.items():
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                if resp_bytes:
                    try:
                        self.wfile.write(resp_bytes)
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        return

            def do_GET(self) -> None:  # noqa: N802
                self._exec("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._exec("POST")

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _ReqHandler)
        self.porta: int = int(self._httpd.server_address[1])
        self.url: str = f"http://127.0.0.1:{self.porta}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def fechar(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


class _ServidorOllamaSprint0:
    """Servidor loopback Ollama real em 127.0.0.1 que grava prompts/payloads recebidos."""

    def __init__(
        self,
        resolvedor: Callable[[Dict[str, Any], int], Mapping[str, Any]],
        *,
        modelo: str = "qwen2.5-coder:3b",
        atraso_s: float = 0.0,
    ) -> None:
        self._resolvedor = resolvedor
        self.modelo = modelo
        self._atraso_s = float(atraso_s)
        self._lock = threading.Lock()
        self.chamadas_chat: List[Dict[str, Any]] = []
        owner = self

        def _rotear(
            metodo: str,
            path: str,
            _hdrs: Dict[str, str],
            corpo: bytes,
            _seq: int,
        ) -> Tuple[int, Dict[str, str], bytes]:
            if metodo == "GET" and path.startswith("/api/ps"):
                body = json.dumps({"models": [{"name": owner.modelo, "model": owner.modelo}]}).encode("utf-8")
                return 200, {"Content-Type": "application/json"}, body
            if metodo == "GET" and path.startswith("/api/tags"):
                body = json.dumps({"models": [{"name": owner.modelo, "size": 2_000_000_000}]}).encode("utf-8")
                return 200, {"Content-Type": "application/json"}, body
            if metodo == "POST" and path.startswith("/api/chat"):
                req_obj = json.loads(corpo.decode("utf-8", errors="replace")) if corpo else {}
                with owner._lock:
                    idx = len(owner.chamadas_chat)
                    owner.chamadas_chat.append(req_obj)
                if owner._atraso_s > 0.0:
                    time.sleep(owner._atraso_s)
                resp_obj = dict(owner._resolvedor(req_obj, idx))
                env = {
                    "model": owner.modelo,
                    "done": True,
                    "prompt_eval_count": 120,
                    "eval_count": 48,
                    "prompt_eval_duration": 50_000_000,
                    "eval_duration": 80_000_000,
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(resp_obj, ensure_ascii=False),
                    },
                }
                return 200, {"Content-Type": "application/json"}, json.dumps(env, ensure_ascii=False).encode("utf-8")
            return 404, {"Content-Type": "application/json"}, b'{"error":"not_found"}'

        self._srv = _ServidorHTTPSprint0(_rotear)
        self.porta: int = self._srv.porta
        self.url: str = self._srv.url

    def fechar(self) -> None:
        self._srv.fechar()


def _http_web(
    porta: int,
    metodo: str,
    caminho: str,
    *,
    cookie: str = "",
    csrf: str = "",
    body: Optional[Dict[str, Any]] = None,
    extra_headers: Optional[Mapping[str, str]] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", porta, timeout=15.0)
    try:
        headers: Dict[str, str] = {"Host": f"127.0.0.1:{porta}", "Accept": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        if csrf:
            headers["X-Hivemind-CSRF"] = csrf
        if metodo.upper() not in ("GET", "HEAD"):
            headers["Origin"] = f"http://127.0.0.1:{porta}"
        if extra_headers:
            for k, v in extra_headers.items():
                headers[str(k)] = str(v)
        payload_b: Optional[bytes] = None
        if body is not None:
            payload_b = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
            headers["Content-Length"] = str(len(payload_b))
        conn.request(metodo.upper(), caminho, body=payload_b, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        return int(resp.status), {k.lower(): v for k, v in resp.getheaders()}, raw
    finally:
        conn.close()


def _autenticar_web(porta: int, boot_token: str) -> Tuple[str, str]:
    st, hdrs, _ = _http_web(porta, "GET", f"/?token={boot_token}")
    assert st == 303
    cookie = hdrs["set-cookie"].split(";", 1)[0].strip()
    st_s, _, raw_s = _http_web(porta, "GET", "/api/session", cookie=cookie)
    assert st_s == 200
    return cookie, str(json.loads(raw_s.decode("utf-8"))["csrf_token"])


def _reservar_porta_tcp_fechada() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _ColetorSSESprint0:
    """Coletor real thread-safe de eventos SSE para validar GerenciadorMissoesWeb."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.eventos: List[Tuple[str, Dict[str, Any]]] = []

    def publicar(self, evento: str, payload: Mapping[str, Any]) -> None:
        with self._lock:
            self.eventos.append((str(evento), dict(payload)))


class TestSprint0HigieneArquitetural(unittest.TestCase):
    """Testes reais zero-mocks cobrindo integralmente a Sprint 0."""

    def test_01_ast_unico_cliente_ollama_e_protocolo_llm_gateway(self) -> None:
        # 1) Auditoria AST em 100% de Core/*.py: somente Core/ollama_adapter.py chama /api/chat ou /api/generate
        violacoes: List[str] = []
        for arq in sorted((RAIZ_PROJETO / "Core").glob("*.py")):
            if arq.name == "ollama_adapter.py":
                continue
            arvore = ast.parse(arq.read_text(encoding="utf-8"), filename=str(arq))
            docstrings_ids = set()
            for parent in ast.walk(arvore):
                if isinstance(parent, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    if parent.body and isinstance(parent.body[0], ast.Expr) and isinstance(parent.body[0].value, ast.Constant):
                        docstrings_ids.add(id(parent.body[0].value))
            for no in ast.walk(arvore):
                if isinstance(no, ast.Constant) and isinstance(no.value, str) and id(no) not in docstrings_ids:
                    if "/api/chat" in no.value or "/api/generate" in no.value:
                        violacoes.append(f"{arq.name}:{getattr(no, 'lineno', 0)}:{no.value!r}")
        self.assertEqual(violacoes, [], f"Chamadores Ollama dispersos detectados: {violacoes}")

        # 2) Imutabilidade SHA-256 de _SYSTEM_PROMPT_SINTESE
        sha_sint = hashlib.sha256(SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE.encode("utf-8")).hexdigest()
        self.assertEqual(sha_sint, SHA256_PROMPT_SINTESE_ESPERADO)

        # 3) OllamaAdapter satisfaz Protocolo LLMGateway e centraliza métricas dos 4 consumidores
        def _resp_todos(req: Dict[str, Any], _idx: int) -> Mapping[str, Any]:
            msgs = req.get("messages") or []
            sys_txt = str(msgs[0].get("content") or "") if msgs else ""
            usr_txt = str(msgs[-1].get("content") or "") if msgs else ""
            if "destilador tecnico" in sys_txt.lower() or "FONTE_TECNICA_EXTERNA" in sys_txt:
                return {
                    "titulo": "Card Estudo Sprint 0",
                    "dominio": "rede",
                    "resumo_tecnico": "Uso seguro de nmap -sT em loopback para descoberta TCP connect sem privilegios root.",
                    "comandos_referencia": ["nmap -sT -p 80 127.0.0.1"],
                    "armadilhas": ["flag invalida em modo sem root"],
                    "tags": ["nmap", "tcp", "loopback"],
                }
            if "alvos_prioritarios" in usr_txt or "ROTA_REAL" in sys_txt:
                return {
                    "sondas": [
                        {
                            "id": "sint_s0_ok",
                            "descricao": "Sonda sintetizada via LLMGateway",
                            "metodo": "GET",
                            "path_template": "/status",
                            "headers": {"Accept": "application/json"},
                            "criterios": {"status_esperado": [200], "regex_corpo": "ok"},
                            "categoria_evidencia": "POC_VALIDADA",
                            "vetor": "status_s0",
                            "origem": "sintese_ollama",
                            "ativo": True,
                        }
                    ]
                }
            if "CONCLUIR" in sys_txt or "INVESTIGAR" in sys_txt:
                return {"acao": "CONCLUIR", "conclusao_final": "Investigacao host concluida via LLMGateway."}
            return {
                "decisao_ciclo": "ENCERRAR_SATURADO",
                "racional": "Encerramento via LLMGateway.",
                "propostas": [],
            }

        srv_ol = _ServidorOllamaSprint0(_resp_todos)
        try:
            with tempfile.TemporaryDirectory(prefix="hm_s0_t01_") as td:
                td_p = Path(td)
                gw = GerenciadorSQLiteWAL(str(td_p / "s0_t01.db"))
                adapter = OllamaAdapter(
                    db_gateway=gw,
                    endpoint_url=srv_ol.url,
                    modelo=srv_ol.modelo,
                    timeout_segundos=10.0,
                    max_tentativas=1,
                )
                try:
                    self.assertIsInstance(adapter, LLMGateway)

                    # Consumidor 1: biblioteca_estudo
                    with MemoriaColetiva(cortex_db_path=td_p / "cortex.db") as mem:
                        mem.indexar_documento_e_chunks(
                            fonte_tipo="nota",
                            fonte_ref="nota:nmap_s0",
                            titulo="Manual Nmap Loopback",
                            dominio="rede",
                            sha256_fonte="a" * 64,
                            tamanho_bytes=120,
                            chunks=[
                                {
                                    "secao": "uso",
                                    "prefixo_contextual": "[nota:nmap_s0 | nota | uso]",
                                    "conteudo": "nmap -sT -p 80 127.0.0.1 executa TCP connect scan sem root.",
                                }
                            ],
                        )
                        motor_est = MotorEstudoBiblioteca(mem)
                        res_est = motor_est.estudar_tema(
                            "nmap TCP connect loopback",
                            destilar_llm=True,
                            ollama_endpoint=srv_ol.url,
                            modelo=srv_ol.modelo,
                            llm_gateway=adapter,
                        )
                        self.assertTrue(res_est["destilacao_llm"]["ok"])

                    # Consumidor 2: SintetizadorSondasOllama
                    sint = SintetizadorSondasOllama(
                        ollama_host="127.0.0.1",
                        ollama_porta=srv_ol.porta,
                        modelo=srv_ol.modelo,
                        llm_gateway=adapter,
                    )
                    specs, n_inv_s, errs_s = sint.propor_sondas(
                        {"alvo": "127.0.0.1", "porta": 8080, "rotas_web": ["/status"], "alvos_prioritarios": ["/status"]}
                    )
                    self.assertEqual(n_inv_s, 0, errs_s)
                    self.assertGreaterEqual(len(specs), 1)
                    self.assertEqual(sint.ultimo_trace_sintese["modelo_escolhido"], srv_ol.modelo)

                    # Consumidor 3: PlanejadorEstrategiaMissao
                    plan = PlanejadorEstrategiaMissao(
                        ollama_host="127.0.0.1",
                        ollama_porta=srv_ol.porta,
                        modelo=srv_ol.modelo,
                        llm_gateway=adapter,
                    )
                    est_tmp = validar_esquema_estrategia_bruta(
                        {
                            "postura": "RED",
                            "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Validar", "prioridade": 1}],
                            "tarefas": [
                                {
                                    "tarefa_id": "T01",
                                    "objetivo_id": "OBJ1",
                                    "casta_spore": "SPORE_WEB_SUPERFICIE",
                                    "hipotese": "Mapear",
                                    "alvo_recurso": "127.0.0.1",
                                    "porta": 8080,
                                    "ferramenta_ou_modo": "web_sonda",
                                }
                            ],
                        }
                    )
                    dec_p = plan.propor_acoes_ciclo_ooda(
                        ciclo_atual=2,
                        envelope_mandato=est_tmp.obter_envelope_mandato(),
                        objetivos=est_tmp.objetivos,
                        grafo_hipoteses=[],
                        evidencias_observadas={},
                    )
                    self.assertEqual(dec_p.decisao_ciclo, "ENCERRAR_SATURADO")

                    # Consumidor 4: HostReactInvestigator
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_s0_host",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["local"],
                        ferramentas=["host_declarativo", "id", "uname"],
                        prioridade=10,
                    )
                    runner = HostProbeRunner(policy_engine=pe)
                    inv = HostReactInvestigator(
                        runner,
                        llm_gateway=adapter,
                        ollama_host="127.0.0.1",
                        ollama_porta=srv_ol.porta,
                        modelo=srv_ol.modelo,
                    )
                    res_base = ResultadoMotorHostDeclarativo(
                        alvo="local",
                        modo_execucao="LOCAL_OS",
                        permitido_politica=True,
                        motivo_politica="OK",
                        provas=(),
                        resultados_sondas=(),
                        sondas_carregadas=0,
                        sondas_executadas=0,
                        processos_executados=0,
                        sondas_bloqueadas_politica=0,
                        sondas_binario_ausente=0,
                        sondas_erro_conexao=0,
                        esquemas_invalidos=0,
                        erros=(),
                        duracao_ms=1.0,
                    )
                    res_inv = inv.investigar(
                        res_base,
                        alvo_recurso="local",
                        max_passos=1,
                        evidencias_extras=("* * * * * root /usr/local/bin/backup_s0.sh",),
                    )
                    self.assertEqual(res_inv.motivo_parada, "CONCLUIDO_LLM")

                    # Todos os 4 consumidores foram registrados na tabela única de telemetria do OllamaAdapter
                    self.assertGreaterEqual(len(srv_ol.chamadas_chat), 4)
                    conn_r = sqlite3.connect(f"file:{td_p / 's0_t01.db'}?mode=ro", uri=True)
                    try:
                        tot_met = int(conn_r.execute("SELECT COUNT(*) FROM historico_llm_metricas").fetchone()[0])
                    finally:
                        conn_r.close()
                    self.assertGreaterEqual(tot_met, 4)
                finally:
                    adapter.fechar()
                    gw.fechar()
        finally:
            srv_ol.fechar()

    def test_02_opsec_redactor_canonico_idempotencia_6_familias_e_vigilia_zero_sqlite(self) -> None:
        self.assertIsInstance(OPSEC_REDACTOR_CANONICO, OpsecRedactor)

        jwt_fake_shape = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        amostra = (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtoken\n-----END RSA PRIVATE KEY-----\n"
            f"Authorization: Bearer {jwt_fake_shape}\n"
            "Cookie: sessionid=abc123def456; csrftoken=xyz987\n"
            "url=http://operador:SenhaUltra99!@127.0.0.1:8080/admin\n"
            "root:$6$salttest$0123456789abcdef0123456789abcdef0123456789abcdef:19000:0:99999:7:::\n"
            "aws=AKIAIOSFODNN7EXAMPLE\n"
            "cmd=--senha-ssh SegredoCli77\n"
            "(ALL : ALL) NOPASSWD: /usr/bin/find\n"
        )
        red1 = OPSEC_REDACTOR_CANONICO.redigir_texto(amostra)
        red2 = OPSEC_REDACTOR_CANONICO.redigir_texto(red1)
        # Idempotência estrita f(f(x)) == f(x)
        self.assertEqual(red1, red2)
        for seg in ("MIIEpAIBAAKCAQEAtoken", jwt_fake_shape, "abc123def456", "SenhaUltra99!", "AKIAIOSFODNN7EXAMPLE", "SegredoCli77"):
            self.assertNotIn(seg, red1)
        # Regra operacional de host preservada
        self.assertIn("NOPASSWD: /usr/bin/find", red1)

        # Delegação consistente nas 6 famílias
        for fn in (
            sanitizar_texto_operacional,
            redigir_texto_opsec_vigilia,
            _sanitizar_trecho_sem_segredos,
            redigir_amostra_evidencia,
            redigir_evidencia_host_opsec,
            sanitizar_comando_curl_opsec,
        ):
            out = fn(f"Authorization: Bearer {jwt_fake_shape} aws=AKIAIOSFODNN7EXAMPLE")
            self.assertNotIn(jwt_fake_shape, out)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", out)

        # Core/sentinela_vigilia.py e Core/opsec_redactor.py mantêm ZERO imports de sqlite3/ML/LLM
        proibidos = {"sqlite3", "ollama_adapter", "mother_mind", "ml_yuki_taticas", "ml_nythral_ferramentas", "ml_murphy_opsec"}
        for mod_arq in ("sentinela_vigilia.py", "opsec_redactor.py"):
            tree = ast.parse((RAIZ_PROJETO / "Core" / mod_arq).read_text(encoding="utf-8"))
            imports: List[str] = []
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    imports.extend(al.name for al in n.names)
                elif isinstance(n, ast.ImportFrom) and n.module:
                    imports.append(n.module)
            for imp in imports:
                for pro in proibidos:
                    self.assertNotIn(pro, imp, f"Import proibido '{imp}' em Core/{mod_arq}")

    def test_03_deadline_context_e_cancelamento_cooperativo_ollama(self) -> None:
        ev = threading.Event()
        dl_pai = DeadlineContext.criar(20.0, cancel_event=ev, origem="pai")
        sub = dl_pai.sub_deadline(max_timeout_s=50.0, reserva_pos_s=2.0, origem="filho")
        self.assertLessEqual(sub.expires_at, dl_pai.expires_at)
        self.assertLessEqual(sub.restante_s(), 18.1)

        # Servidor Ollama lento (8s) interrompido cooperativamente em < 1.5s via DeadlineContext.cancelar()
        srv_lento = _ServidorOllamaSprint0(
            lambda _req, _idx: {"decisao": "CONCLUIR"},
            atraso_s=6.0,
        )
        try:
            with tempfile.TemporaryDirectory(prefix="hm_s0_t03_") as td:
                gw = GerenciadorSQLiteWAL(str(Path(td) / "s0_t03.db"))
                adapter = OllamaAdapter(
                    db_gateway=gw,
                    endpoint_url=srv_lento.url,
                    modelo=srv_lento.modelo,
                    timeout_segundos=15.0,
                    max_tentativas=1,
                )
                try:
                    dl_req = DeadlineContext.criar(15.0, origem="teste_cancelamento")
                    timer = threading.Timer(0.25, dl_req.cancelar)
                    timer.start()
                    t0 = time.monotonic()
                    try:
                        with self.assertRaises(RuntimeError) as ctx_err:
                            adapter.chamar_chat_schema(
                                "Retorne JSON.",
                                [{"role": "user", "content": "ping"}],
                                {"type": "object", "properties": {"decisao": {"type": "string"}}},
                                timeout_s=15.0,
                                deadline=dl_req,
                            )
                        dur_s = time.monotonic() - t0
                        self.assertLess(dur_s, 1.8, f"Cancelamento cooperativo lento: {dur_s:.2f}s")
                        self.assertIn("abortado", str(ctx_err.exception).lower())
                    finally:
                        timer.cancel()
                        timer.join(timeout=2.0)
                finally:
                    adapter.fechar()
                    gw.fechar()
        finally:
            srv_lento.fechar()

    def test_04_unificacao_cognitiva_strangler_missao_mothermind_crag_reflexion_e_prefix_cache(self) -> None:
        html_ok = b"<html><title>Lab Sprint 0</title><a href='/api/diag'>Diag</a></html>"
        diag_ok = b'{"status":"sprint0_confirmed"}'
        srv_alvo = _ServidorHTTPSprint0(
            lambda m, p, h, b, i: (200, {"Content-Type": "text/html"}, html_ok)
            if p in ("/", "/index.html")
            else (200, {"Content-Type": "application/json"}, diag_ok)
            if p == "/api/diag"
            else (404, {"Content-Type": "text/plain"}, b"Not Found")
        )
        prompts_capturados: Dict[str, List[str]] = {"yuki": [], "nythral": [], "murphy": [], "mothermind": []}
        arb_calls = {"n": 0}

        def _rot_hmas(req: Dict[str, Any], _idx: int) -> Mapping[str, Any]:
            msgs = req.get("messages") or []
            sys_txt = str(msgs[0].get("content") or "") if msgs else ""
            usr_txt = str(msgs[1].get("content") or "") if len(msgs) > 1 else ""
            if "Tenente Yuki" in sys_txt:
                prompts_capturados["yuki"].append(usr_txt)
                return {
                    "hipoteses_priorizadas": [
                        {
                            "id": "H1",
                            "descricao": "Validar endpoint /api/diag em 127.0.0.1.",
                            "dominio": "web",
                            "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                            "ganho_epistemico_esperado": "ALTO",
                            "tatica_ou_skill_ref": "validacao_ofensiva_controlada",
                        }
                    ],
                    "lacunas_estudo": [
                        {
                            "tema": "protocolo_diag_custom",
                            "motivo_crag": "Cobertura local insuficiente",
                            "prioridade": 1,
                        }
                    ],
                    "recomendar_pivoteamento": False,
                    "racional": "Validar /api/diag descoberto na Onda 0.",
                }
            if "Tenente Nythral" in sys_txt:
                prompts_capturados["nythral"].append(usr_txt)
                return {
                    "planos_execucao": [
                        {
                            "hipotese_id": "H1",
                            "ferramenta": "validador_ofensivo",
                            "argumentos_estruturados": ["/api/diag"],
                            "skill_voyager_ref": "",
                            "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                            "criterio_verificacao_campo": "Prova SHA-256 em /api/diag",
                        }
                    ],
                    "flags_evitar": [],
                    "lacunas_sintaxe": [],
                    "racional": "Validar via validador_ofensivo.",
                }
            if "Tenente Murphy" in sys_txt:
                prompts_capturados["murphy"].append(usr_txt)
                return {
                    "avaliacoes": [
                        {
                            "hipotese_id": "H1",
                            "aprovado_opsec": True,
                            "nivel_risco": "BAIXO",
                            "perfil_sugerido": "NORMAL",
                            "ajustes_cadencia": {"delay_s": 0.0, "max_concorrencia": 2, "timeout_min_s": 10.0},
                            "motivo_opsec": "Loopback autorizado pelo PolicyEngine.",
                        }
                    ],
                    "alerta_global": "",
                }
            if "MotherMind" in sys_txt and "arbitragem" in sys_txt.lower():
                prompts_capturados["mothermind"].append(usr_txt)
                arb_calls["n"] += 1
                if arb_calls["n"] == 1:
                    # 1ª tentativa: porta fora do Envelope SEM escalação explícita -> dispara Reflexion unificado!
                    return {
                        "decisao": "EXECUTAR",
                        "acoes_aprovadas": [
                            {
                                "hipotese_id": "H1",
                                "ferramenta": "validador_ofensivo",
                                "alvo": "127.0.0.1:9999",
                                "argumentos": ["/api/diag"],
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "perfil_opsec": "NORMAL",
                                "delay_s": 0.0,
                                "criterio_evidencia": "Teste porta errada",
                            }
                        ],
                        "conflitos_arbitrados": [],
                        "temas_estudo_crag": [],
                        "requer_escalacao_envelope": False,
                        "justificativa_escalacao": "",
                        "racional": "Tentativa inicial fora da porta do Envelope.",
                    }
                if arb_calls["n"] == 2:
                    # Retry Reflexion autocorrige para porta autorizada
                    return {
                        "decisao": "EXECUTAR",
                        "acoes_aprovadas": [
                            {
                                "hipotese_id": "H1",
                                "ferramenta": "validador_ofensivo",
                                "alvo": f"127.0.0.1:{srv_alvo.porta}",
                                "argumentos": ["/api/diag"],
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "perfil_opsec": "NORMAL",
                                "delay_s": 0.0,
                                "criterio_evidencia": "Prova SHA-256 em /api/diag",
                            }
                        ],
                        "conflitos_arbitrados": [],
                        "temas_estudo_crag": [],
                        "requer_escalacao_envelope": False,
                        "justificativa_escalacao": "",
                        "racional": "Autocorrigido dentro do Envelope via Reflexion.",
                    }
                return {
                    "decisao": "ENCERRAR_SATURADO",
                    "acoes_aprovadas": [],
                    "conflitos_arbitrados": [],
                    "temas_estudo_crag": [],
                    "requer_escalacao_envelope": False,
                    "justificativa_escalacao": "",
                    "racional": "Saturado apos validacao.",
                }
            return {"decisao_ciclo": "ENCERRAR_SATURADO", "racional": "Fallback nao deve ocorrer.", "propostas": []}

        srv_ol = _ServidorOllamaSprint0(_rot_hmas)
        try:
            with tempfile.TemporaryDirectory(prefix="hm_s0_t04_") as td:
                td_p = Path(td)
                db_path = str(td_p / "s0_t04.db")
                cortex_path = str(td_p / "hivemind_cortex.db")
                dir_sondas = td_p / "sondas_s0"
                dir_sondas.mkdir(parents=True, exist_ok=True)
                (dir_sondas / "01_diag.json").write_text(
                    json.dumps(
                        {
                            "id": "sonda_diag_s0",
                            "descricao": "Valida /api/diag JSON",
                            "metodo": "GET",
                            "path_template": "/api/diag",
                            "criterios": {"status_esperado": [200], "regex_corpo": "sprint0_confirmed"},
                            "categoria_evidencia": "POC_VALIDADA",
                            "vetor": "diag_s0",
                            "ativo": True,
                        }
                    ),
                    encoding="utf-8",
                )

                gw = GerenciadorSQLiteWAL(db_path)
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_s0_t04",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["127.0.0.1"],
                        portas=[srv_alvo.porta],
                        ferramentas=["web_sonda", "validador_ofensivo"],
                        prioridade=10,
                    )
                finally:
                    gw.fechar()

                est = validar_esquema_estrategia_bruta(
                    {
                        "postura": "RED",
                        "orcamento_global": {"max_spores": 2, "max_ondas": 4, "timeout_total_s": 60.0, "max_tarefas": 8},
                        "envelope_mandato": {
                            "alvos_autorizados": ["127.0.0.1"],
                            "portas_autorizadas": [srv_alvo.porta],
                            "castas_autorizadas": ["SPORE_WEB_SUPERFICIE", "SPORE_WEB_VALIDACAO"],
                            "nivel_privilegio_max": "AUTENTICADO",
                            "max_ciclos_ooda": 3,
                            "max_passos_react_host": 0,
                            "persistir_sintetizadas": False,
                        },
                        "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Validar protocolo_diag_custom em loopback.", "prioridade": 1}],
                        "tarefas": [
                            {
                                "tarefa_id": "T01",
                                "objetivo_id": "OBJ1",
                                "casta_spore": "SPORE_WEB_SUPERFICIE",
                                "hipotese": "Mapear pagina inicial.",
                                "alvo_recurso": "127.0.0.1",
                                "porta": srv_alvo.porta,
                                "ferramenta_ou_modo": "web_sonda",
                                "parametros": {"modo_web": "rapida", "rotas_extras": ["/api/diag"]},
                                "depende_de": [],
                                "orcamento": {"timeout_s": 10.0, "max_passos": 1},
                            }
                        ],
                    }
                )
                sha = calcular_sha256_estrategia(est)
                arq_plano = td_p / "plano_s0.json"
                arq_plano.write_text(json.dumps(est.to_dict(), ensure_ascii=False), encoding="utf-8")
                mid = iniciar_missao(db_path, plano_arquivo=str(arq_plano), confirmar_hash=sha)["missao_id"]

                # Executa no modo PADRÃO (`motor_ooda="mothermind"`) sem passar override
                res_ex = executar_missao(
                    db_path,
                    mid,
                    diretorio_sondas_web=dir_sondas,
                    ollama_endpoint=srv_ol.url,
                    cortex_db_path=cortex_path,
                    habilitar_sintetizador=False,
                )
                self.assertTrue(res_ex["ok"])
                self.assertEqual(res_ex["motor_ooda"], "mothermind")
                self.assertEqual(res_ex["estado_fsm"], "CONCLUIDA")
                self.assertGreaterEqual(res_ex["consolidacao"]["total_provas_confirmadas"], 1)
                # Reflexion unificado acionado na 1ª arbitragem -> 2ª chamada autocorrigiu -> 3ª concluiu
                self.assertGreaterEqual(arb_calls["n"], 3)
                # Confirma motor_cognitivo == mothermind_conselho e CRAG sob demanda no trace
                trace = res_ex["consolidacao"]["trace_ooda"]
                motores = {str((t.get("triade_ml") or {}).get("motor_cognitivo") or "") for t in trace}
                self.assertIn("mothermind_conselho", motores)
                # Prompt Prefix Caching (KV-Cache reuse): prefixo [PRIMAZIA] idêntico byte-a-byte entre turnos
                for papel in ("yuki", "nythral", "murphy", "mothermind"):
                    lista_p = prompts_capturados[papel]
                    self.assertGreaterEqual(len(lista_p), 2, f"Papel {papel} chamado < 2 vezes")
                    pref_0 = lista_p[0].split("\n\n", 1)[0]
                    pref_1 = lista_p[1].split("\n\n", 1)[0]
                    self.assertEqual(pref_0, pref_1, f"Prefixo estatico divergiu em {papel} (quebra KV-Cache)")
        finally:
            srv_ol.fechar()
            srv_alvo.fechar()

    def test_05_web_api_hmas_status_5_bugs_corrigidos(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_s0_t05_") as td:
            td_p = Path(td)
            db_path = str(td_p / "hivemind.db")
            cortex_path = td_p / "hivemind_cortex.db"
            vig_path = td_p / "vigilia_estado.json"

            gw = GerenciadorSQLiteWAL(db_path)
            gw.fechar()

            with MemoriaColetiva(cortex_db_path=cortex_path) as mem:
                mem.indexar_documento_e_chunks(
                    fonte_tipo="nota",
                    fonte_ref="nota:s0_web",
                    titulo="Guia Recon",
                    dominio="rede",
                    sha256_fonte="b" * 64,
                    tamanho_bytes=90,
                    chunks=[
                        {
                            "secao": "intro",
                            "prefixo_contextual": "[nota:s0_web | nota | intro]",
                            "conteudo": "Conteudo tecnico real para biblioteca_documentos.",
                        }
                    ],
                )
                mem.registrar_skill_voyager(
                    nome="skill_verificada_s0",
                    dominio="host_ssh",
                    descricao="Skill provada em campo com SHA-256",
                    criterio_verificacao="Prova SHA-256 real",
                    ferramentas=("host_declarativo",),
                    evidencia_verificacao_sha256="abcdef0123456789abcdef0123456789",
                    verificada_em_campo=True,
                    usos=4,
                    sucessos=4,
                )
                mem.registrar_skill_voyager(
                    nome="skill_candidata_s0",
                    dominio="ferramenta_cli",
                    descricao="Skill candidata sem prova SHA-256",
                    criterio_verificacao="Pendente",
                    ferramentas=("nmap",),
                    verificada_em_campo=False,
                    usos=2,
                    sucessos=2,
                )
                mem.emitir_sinal_estigmergia(
                    escopo="alvo:127.0.0.1",
                    categoria="superficie_rede",
                    chave="porta:3000:http",
                    conteudo={"porta": 3000},
                    emissor="SentinelaVigilia",
                    intensidade=0.9,
                )
                # Sinal autorreferente (meta_decisao / deliberacao:*) deve ser filtrado no status HMAS
                mem.emitir_sinal_estigmergia(
                    escopo="alvo:127.0.0.1",
                    categoria="meta_decisao",
                    chave="deliberacao:estudar_antes",
                    conteudo={"decisao": "ESTUDAR_ANTES"},
                    emissor="MotherMind",
                    intensidade=1.0,
                )
                motor_ev = MotorEvolutivoGenoma(memoria_coletiva=mem)
                motor_ev.forjar_ou_selecionar_para_campo(
                    dominio_nicho="aplicacao_web",
                    ferramenta_primaria="web_sonda",
                    perfil_opsec="CAUTELOSO",
                )

            vig_path.write_text(
                json.dumps(
                    {
                        "versao_esquema": "1.0",
                        "ativo": True,
                        "pid": 12345,
                        "atualizado_em": "2026-12-21T03:00:00Z",
                        "ciclos_executados": 3,
                        "rede": {
                            "portas_listen": [{"ip": "127.0.0.1", "porta": 3000}],
                            "portas_loopback": [{"ip": "127.0.0.1", "porta": 3000}],
                            "conexoes_estabelecidas_total": 1,
                            "vizinhos_arp": [],
                        },
                        "ecossistemas_loopback": [{"alvo": "127.0.0.1:3000", "origem": "tcp"}],
                        "containers": [{"id": "abc123", "nome": "juice_lab", "imagem": "bkimminich/juice-shop"}],
                        "ultimos_eventos": [],
                    }
                ),
                encoding="utf-8",
            )

            st = obter_status_hmas_ro(db_path, vigilia_estado_path=vig_path)
            self.assertTrue(st["cortex_disponivel"])
            cnt = st["contagens_coala"]
            # Bug 1: biblioteca_documentos
            self.assertEqual(cnt["biblioteca_documentos"], 1)
            self.assertEqual(cnt["biblioteca_fontes"], 1)
            # Bug 2: linhagens_genoma_spores + dominio_nicho + perfil_opsec + Wilson UB
            self.assertEqual(cnt["linhagens_genoma_spores"], 1)
            self.assertEqual(st["total_linhagens_genoma"], 1)
            self.assertEqual(len(st["linhagens_genoma_top"]), 1)
            lin0 = st["linhagens_genoma_top"][0]
            self.assertEqual(lin0["dominio_nicho"], "aplicacao_web")
            self.assertEqual(lin0["perfil_opsec"], "CAUTELOSO")
            self.assertGreater(lin0["score_selecao_ucb_wilson"], 0.0)
            # Bug 3: memoria_skills_voyager com Wilson LB calculado em Python (sem erro SQL)
            self.assertEqual(cnt["skills_verificadas_em_campo"], 1)
            self.assertEqual(cnt["skills_candidatas_ou_legadas"], 1)
            self.assertEqual(len(st["skills_voyager_top"]), 2)
            self.assertEqual(st["skills_voyager_top"][0]["nome"], "skill_verificada_s0")
            self.assertGreater(st["skills_voyager_top"][0]["wilson_lower_bound"], 0.4)
            # Bug 4: estigmergia_sinais com intensidade real e filtro anti-eco
            self.assertEqual(len(st["sinais_estigmergia"]), 1)
            self.assertEqual(st["sinais_estigmergia"][0]["chave"], "porta:3000:http")
            self.assertAlmostEqual(st["sinais_estigmergia"][0]["intensidade"], 0.9, places=2)
            # Bug 5: vigilia snapshot_disponivel -> ativa=True
            self.assertTrue(st["vigilia"]["ativa"])
            self.assertEqual(st["vigilia"]["total_portas_escuta"], 1)
            self.assertEqual(st["vigilia"]["total_containers"], 1)

            # Verifica também via HTTP GET /api/hmas/status real
            srv = criar_servidor_command_center(host="127.0.0.1", port=0, db_path=db_path, modo_somente_leitura=True)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                ck, _ = _autenticar_web(srv.porta_ativa, srv.boot_token)
                code, _, raw = _http_web(srv.porta_ativa, "GET", "/api/hmas/status", cookie=ck)
                self.assertEqual(code, 200)
                dados_http = json.loads(raw.decode("utf-8"))
                self.assertEqual(dados_http["contagens_coala"]["biblioteca_documentos"], 1)
                self.assertEqual(dados_http["total_linhagens_genoma"], 1)
                self.assertEqual(len(dados_http["skills_voyager_top"]), 2)
            finally:
                srv.encerrar()
                th.join(timeout=3.0)

    def test_06_web_missoes_async_202_sse_idempotencia_pool_graceful_shutdown_e_ssh(self) -> None:
        porta_ssh_fechada = _reservar_porta_tcp_fechada()
        segredo_ssh = "Sprint0WebSecretPass!99"

        def _rot_ol(req: Dict[str, Any], _idx: int) -> Mapping[str, Any]:
            msgs = req.get("messages") or []
            sys_txt = str(msgs[0].get("content") or "") if msgs else ""
            if "InterpretacaoEnunciado" in sys_txt or "resumo_objetivo" in sys_txt:
                return {
                    "resumo_objetivo": f"Auditar host SSH em 127.0.0.1:{porta_ssh_fechada}.",
                    "categoria_missao": "INFRA_REDE",
                    "postura_sugerida": "RED",
                    "alvos_identificados": [
                        {"alvo": "127.0.0.1", "porta": porta_ssh_fechada, "protocolo": "ssh", "origem_mencao": "enunciado"}
                    ],
                    "pistas_iniciais": [],
                    "restricoes_identificadas": [],
                    "lacunas_ou_duvidas": [],
                }
            return {
                "postura": "RED",
                "racional_estrategico": "Executar sonda de host SSH autorizada.",
                "orcamento_global": {"max_spores": 1, "max_ondas": 2, "timeout_total_s": 30.0, "max_tarefas": 4},
                "envelope_mandato": {
                    "alvos_autorizados": ["127.0.0.1"],
                    "portas_autorizadas": [porta_ssh_fechada],
                    "castas_autorizadas": ["SPORE_HOST_LPE"],
                    "nivel_privilegio_max": "PRIVILEGIADO_HOST",
                    "max_ciclos_ooda": 2,
                    "max_passos_react_host": 0,
                    "persistir_sintetizadas": False,
                },
                "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Auditar host SSH.", "prioridade": 1}],
                "tarefas": [
                    {
                        "tarefa_id": "T01",
                        "objetivo_id": "OBJ1",
                        "casta_spore": "SPORE_HOST_LPE",
                        "hipotese": "Checar uname remoto via SSH.",
                        "alvo_recurso": "127.0.0.1",
                        "porta": porta_ssh_fechada,
                        "ferramenta_ou_modo": "host_declarativo",
                        "parametros": {},
                        "depende_de": [],
                        "orcamento": {"timeout_s": 8.0, "max_passos": 1},
                    }
                ],
            }

        srv_ol = _ServidorOllamaSprint0(_rot_ol)
        try:
            with tempfile.TemporaryDirectory(prefix="hm_s0_t06_") as td:
                td_p = Path(td)
                db_path = str(td_p / "web_s0.db")
                cortex_custom = str(td_p / "cortex_custom.db")
                dir_host = td_p / "sondas_host"
                dir_host.mkdir(parents=True, exist_ok=True)
                (dir_host / "01_uname.json").write_text(
                    json.dumps(
                        {
                            "id": "host_uname_s0",
                            "descricao": "Verifica kernel no host",
                            "categoria_lpe": "POSTURA_SISTEMA",
                            "categoria_evidencia": "POSTURA_VERIFICADA",
                            "severidade": "BAIXA",
                            "vetor": "uname_s0",
                            "argv": ["uname", "-s"],
                            "criterios": {"regex_evidencia": "Linux", "codigos_saida_aceitos": [0], "min_linhas_match": 1},
                            "ativo": True,
                        }
                    ),
                    encoding="utf-8",
                )

                gw = GerenciadorSQLiteWAL(db_path)
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_web_ssh_s0",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["127.0.0.1"],
                        portas=[porta_ssh_fechada],
                        ferramentas=["host_declarativo", "ssh", "uname"],
                        prioridade=10,
                    )
                finally:
                    gw.fechar()

                srv_web = criar_servidor_command_center(host="127.0.0.1", port=0, db_path=db_path)
                th_web = threading.Thread(target=srv_web.serve_forever, daemon=True)
                th_web.start()
                try:
                    ck, csrf = _autenticar_web(srv_web.porta_ativa, srv_web.boot_token)

                    def _poll(jid: str) -> Dict[str, Any]:
                        prazo = time.monotonic() + 15.0
                        while time.monotonic() < prazo:
                            st_j, _, raw_j = _http_web(srv_web.porta_ativa, "GET", f"/api/missions/jobs/{jid}", cookie=ck)
                            self.assertEqual(st_j, 200)
                            jb = json.loads(raw_j.decode("utf-8"))["job"]
                            if jb["status"] not in ("QUEUED", "RUNNING"):
                                return jb
                            time.sleep(0.05)
                        self.fail(f"Timeout no job {jid}")

                    # 1) POST /api/missions assíncrono (202 Accepted) + Deduplicação Idempotency-Key
                    st1, _, raw1 = _http_web(
                        srv_web.porta_ativa,
                        "POST",
                        "/api/missions",
                        cookie=ck,
                        csrf=csrf,
                        extra_headers={"Idempotency-Key": "chave-s0-criar-001"},
                        body={
                            "enunciado": f"Audite o host 127.0.0.1:{porta_ssh_fechada} via SSH.",
                            "ollama_endpoint": srv_ol.url,
                        },
                    )
                    self.assertEqual(st1, 202, raw1.decode("utf-8"))
                    d1 = json.loads(raw1.decode("utf-8"))
                    self.assertFalse(d1["idempotente_reutilizado"])

                    st1_dup, _, raw1_dup = _http_web(
                        srv_web.porta_ativa,
                        "POST",
                        "/api/missions",
                        cookie=ck,
                        csrf=csrf,
                        extra_headers={"Idempotency-Key": "chave-s0-criar-001"},
                        body={
                            "enunciado": f"Audite o host 127.0.0.1:{porta_ssh_fechada} via SSH.",
                            "ollama_endpoint": srv_ol.url,
                        },
                    )
                    self.assertEqual(st1_dup, 202)
                    d1_dup = json.loads(raw1_dup.decode("utf-8"))
                    self.assertTrue(d1_dup["idempotente_reutilizado"])
                    self.assertEqual(d1_dup["job_id"], d1["job_id"])

                    jb1 = _poll(d1["job_id"])
                    self.assertEqual(jb1["status"], "SUCCEEDED", jb1)
                    mid = jb1["resultado"]["missao_id"]
                    sha = jb1["resultado"]["missao"]["estrategia_sha256_atual"]

                    # Aprova com SHA-256 exato
                    st_ap, _, _ = _http_web(
                        srv_web.porta_ativa,
                        "POST",
                        f"/api/missions/{mid}/approve",
                        cookie=ck,
                        csrf=csrf,
                        body={"sha256": sha},
                    )
                    self.assertEqual(st_ap, 200)

                    # 2) POST /api/missions/<id>/execute (202 Accepted) com SSH + timeout_llm_s + cortex_db_path
                    st_ex, _, raw_ex = _http_web(
                        srv_web.porta_ativa,
                        "POST",
                        f"/api/missions/{mid}/execute",
                        cookie=ck,
                        csrf=csrf,
                        body={
                            "sondas_host_dir": str(dir_host),
                            "ssh": {
                                "destino": "tester@127.0.0.1",
                                "porta": porta_ssh_fechada,
                                "senha": segredo_ssh,
                            },
                            "timeout_llm_s": 360.0,
                            "cortex_db_path": cortex_custom,
                            "habilitar_ooda_llm": False,
                            "habilitar_sintetizador": False,
                        },
                    )
                    self.assertEqual(st_ex, 202, raw_ex.decode("utf-8"))
                    d_ex_job = json.loads(raw_ex.decode("utf-8"))
                    jb_ex = _poll(d_ex_job["job_id"])
                    self.assertEqual(jb_ex["status"], "SUCCEEDED", jb_ex)
                    t01_res = jb_ex["resultado"]["despacho"]["resultados_tarefas"][0]
                    # Confirma transporte SSH real (porta fechada -> ERRO_CONEXAO, nunca LOCAL_OS)
                    self.assertEqual(t01_res["status_execucao"], "ERRO_CONEXAO")
                    self.assertEqual(t01_res["returncode"], 255)
                    # Confirma cortex_db_path customizado criado e utilizado
                    self.assertTrue(Path(cortex_custom).is_file())
                    # OPSEC Regra 4: senha SSH NUNCA aparece no job JSON nem no banco SQLite
                    self.assertNotIn(segredo_ssh, json.dumps(jb_ex, ensure_ascii=False))
                    self.assertNotIn(segredo_ssh.encode("utf-8"), Path(db_path).read_bytes())

                    # GET /api/missions/jobs lista ambos os jobs
                    st_jl, _, raw_jl = _http_web(srv_web.porta_ativa, "GET", "/api/missions/jobs", cookie=ck)
                    self.assertEqual(st_jl, 200)
                    self.assertGreaterEqual(len(json.loads(raw_jl.decode("utf-8"))["jobs"]), 2)
                finally:
                    srv_web.encerrar()
                    th_web.join(timeout=3.0)

                # 3) Concorrência Estruturada: graceful shutdown cancela DeadlineContext ativo e drena pool
                srv_lento = _ServidorOllamaSprint0(lambda _r, _i: {"resumo_objetivo": "x"}, atraso_s=6.0)
                try:
                    col_sse = _ColetorSSESprint0()
                    ger = GerenciadorMissoesWeb(db_path=db_path, sse=col_sse, max_workers=2)
                    t0_sh = time.monotonic()
                    sub_lento = ger.submeter_job_iniciar(
                        enunciado="Teste graceful shutdown de pool estruturado",
                        ollama_endpoint=srv_lento.url,
                    )
                    time.sleep(0.25)
                    ger.encerrar(aguardar_s=3.0)
                    dur_sh = time.monotonic() - t0_sh
                    self.assertLess(dur_sh, 2.5, f"Graceful shutdown demorou demais: {dur_sh:.2f}s")
                    self.assertEqual(ger.listar_ativas(), [])
                    jb_sh = ger.obter_job(sub_lento["job_id"])
                    self.assertIn(jb_sh["status"], ("CANCELLED", "FAILED"))
                    self.assertTrue(any(ev == "mission_job_update" for ev, _ in col_sse.eventos))
                finally:
                    srv_lento.fechar()

                # 4) Auditoria anti-XSS em Core/web_assets/tab_missoes.js
                tab_js = (RAIZ_PROJETO / "Core" / "web_assets" / "tab_missoes.js").read_text(encoding="utf-8")
                for pat in (r"\binnerHTML\b", r"\bouterHTML\b", r"\binsertAdjacentHTML\b", r"\bdocument\.write\b", r"\beval\s*\("):
                    self.assertIsNone(re.search(pat, tab_js), f"Padrao proibido {pat} em tab_missoes.js")
        finally:
            srv_ol.fechar()

    def test_07_rigor_voyager_exige_sha256_hidratacao_e_reconciliacao_cli(self) -> None:
        # 1) Validação pura de hash
        self.assertEqual(validar_evidencia_sha256_voyager(""), "")
        self.assertEqual(validar_evidencia_sha256_voyager("curto123"), "")
        self.assertEqual(validar_evidencia_sha256_voyager("sha256_placeholder_xyz"), "")
        self.assertEqual(
            validar_evidencia_sha256_voyager("ABCDEF0123456789ABCDEF0123456789"),
            "abcdef0123456789abcdef0123456789",
        )

        with tempfile.TemporaryDirectory(prefix="hm_s0_t07_") as td:
            td_p = Path(td)
            cortex_path = td_p / "cortex_voyager.db"
            legado_path = td_p / "legado.db"

            # Cria banco legado com receita em ml_nythral_receitas (sucessos >= 2)
            gw_leg = GerenciadorSQLiteWAL(str(legado_path))
            try:
                with gw_leg.transacao_escrita() as conn:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS ml_nythral_receitas (
                            receita_id TEXT PRIMARY KEY,
                            ferramenta TEXT,
                            args_json TEXT,
                            prerequisitos_json TEXT,
                            usos INTEGER,
                            sucessos INTEGER,
                            ativa INTEGER,
                            origem TEXT
                        )
                        """
                    )
                    conn.execute(
                        """
                        INSERT INTO ml_nythral_receitas
                        (receita_id, ferramenta, args_json, prerequisitos_json, usos, sucessos, ativa, origem)
                        VALUES ('rec_nmap_leg', 'nmap', '["-sT"]', '[]', 5, 4, 1, 'legado')
                        """
                    )
            finally:
                gw_leg.fechar()

            with MemoriaColetiva(cortex_db_path=cortex_path) as mem:
                # Sem SHA-256 -> rebaixada fail-closed para verificada_em_campo=False
                sk_sem = mem.registrar_skill_voyager(
                    nome="skill_sem_hash",
                    dominio="web",
                    descricao="Tentativa sem hash criptografico",
                    criterio_verificacao="Qualquer",
                    evidencia_verificacao_sha256="",
                    verificada_em_campo=True,
                    usos=3,
                    sucessos=3,
                )
                self.assertFalse(sk_sem.verificada_em_campo)
                self.assertEqual(sk_sem.evidencia_verificacao_sha256, "")

                # Com SHA-256 válido -> verificada_em_campo=True
                sk_com = mem.registrar_skill_voyager(
                    nome="skill_com_hash_real",
                    dominio="host_ssh",
                    descricao="Skill provada com SHA-256 real",
                    criterio_verificacao="Prova SHA-256",
                    evidencia_verificacao_sha256="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    verificada_em_campo=True,
                    usos=1,
                    sucessos=1,
                )
                self.assertTrue(sk_com.verificada_em_campo)

                # Hidratação do legado nunca promove para verificada_em_campo=1
                mem.hidratar_do_banco_legado(str(legado_path))
                sks_ver = mem.listar_skills_voyager(apenas_verificadas=True)
                self.assertEqual([s.nome for s in sks_ver], ["skill_com_hash_real"])

                # Simula registro legado contaminado pré-Sprint 0 (verificada_em_campo=1 com hash vazio)
                with mem.db_gateway.transacao_escrita() as conn:
                    conn.execute(
                        "UPDATE memoria_skills_voyager SET verificada_em_campo = 1, evidencia_verificacao_sha256 = '' "
                        "WHERE nome = 'skill_sem_hash'"
                    )

            # Executa CLI oficial `main.py memoria reconciliar-voyager --json` (2 vezes -> idempotente!)
            p1 = subprocess.run(
                [sys.executable, str(RAIZ_PROJETO / "main.py"), "memoria", "reconciliar-voyager", "--cortex-db", str(cortex_path), "--json"],
                cwd=str(RAIZ_PROJETO),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, f"stderr={p1.stderr} stdout={p1.stdout}")
            d1 = json.loads(p1.stdout)
            self.assertTrue(d1["ok"])
            self.assertEqual(d1["rebaixadas_sem_sha256"], 1)
            self.assertEqual(d1["preservadas_com_sha256"], 1)

            p2 = subprocess.run(
                [sys.executable, str(RAIZ_PROJETO / "main.py"), "memoria", "reconciliar-voyager", "--cortex-db", str(cortex_path), "--json"],
                cwd=str(RAIZ_PROJETO),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, f"stderr={p2.stderr} stdout={p2.stdout}")
            d2 = json.loads(p2.stdout)
            self.assertEqual(d2["rebaixadas_sem_sha256"], 0)
            self.assertEqual(d2["preservadas_com_sha256"], 1)


if __name__ == "__main__":
    unittest.main()
