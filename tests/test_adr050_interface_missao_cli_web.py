"""
========================================================================================
HIVEMIND — SUÍTE DE TESTES ZERO-MOCKS DA ADR-050
Arquivo: tests/test_adr050_interface_missao_cli_web.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Cobertura real (100% Python stdlib, zero mocks/stubs/monkeypatches):
1. Fluxo CLI ponta a ponta via subprocessos reais de `main.py missao`:
   start (falha externa 401 -> AGUARDANDO_ENUNCIADO_MANUAL) -> fornecer-enunciado (stdin) ->
   revisar -> recusa de SHA-256 errado (RC=3) -> aprovar <sha256> -> executar -> relatorio;
2. Bloqueio de execução sem aprovação (RC=3, 0 requisições ao alvo), proibição de
   `--auto-aprovar`, exigência de `--plano-arquivo` + `--confirmar-hash` e RC=3 em veto
   runtime do `PolicyEngine`;
3. Web Command Center real em `127.0.0.1:0`: `/api/missions/*`, CSRF válido/rejeitado,
   proibição de `auto_aprovar`, eventos SSE reais (`mission_*`), modo `--somente-leitura`
   (`?mode=ro`) e auditoria estática de zero HTML bruto inseguro em `tab_missoes.js`;
4. Invariantes do repositório: 15 colunas de `dossie_servidores_alvo`, tabelas de missões
   e SHA-256 byte-exato de `_SYSTEM_PROMPT_SINTESE`.
========================================================================================
"""

from __future__ import annotations

import hashlib
import http.client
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
import unittest
from typing import Any, Dict, List, Optional, Tuple

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.planejador_estrategia_missao import (  # noqa: E402
    EstrategiaMissao,
    calcular_sha256_estrategia,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine  # noqa: E402
from Core.sqlite_gateway import GerenciadorSQLiteWAL  # noqa: E402
from Core.validacao_controlada import SintetizadorSondasOllama  # noqa: E402
from Core.web_command_center import criar_servidor_command_center  # noqa: E402


def _criar_tabela_dossie_15_colunas(gw: GerenciadorSQLiteWAL) -> None:
    with gw.transacao_escrita() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS dossie_servidores_alvo (
                id                      INTEGER PRIMARY KEY AUTOINCREMENT,
                alvo_canonico           TEXT    NOT NULL,
                modo_interno            TEXT    NOT NULL DEFAULT 'INDISPONIVEL',
                host_ssh                TEXT    NOT NULL DEFAULT '',
                status_externo          TEXT    NOT NULL DEFAULT 'OK',
                status_interno          TEXT    NOT NULL DEFAULT 'INDISPONIVEL',
                superficie_externa_json TEXT    NOT NULL CHECK(json_valid(superficie_externa_json)),
                postura_interna_json    TEXT    NOT NULL CHECK(json_valid(postura_interna_json)),
                correlacao_json         TEXT    NOT NULL CHECK(json_valid(correlacao_json)),
                sintese_llm             TEXT    NOT NULL DEFAULT '',
                modelo_llm              TEXT    NOT NULL DEFAULT 'mothermind',
                risco_score             REAL    NOT NULL DEFAULT 0.0,
                paranoia_media          REAL    NOT NULL DEFAULT 0.0,
                passos_executados       INTEGER NOT NULL DEFAULT 0,
                criado_em               TEXT    NOT NULL
            )
            """
        )


def _criar_sonda_web_prometheus_dir(base_dir: Path) -> Path:
    sondas_dir = base_dir / "sondas_web_adr050"
    sondas_dir.mkdir(parents=True, exist_ok=True)
    receita = {
        "id": "prometheus_metrics_exposicao_adr050",
        "descricao": "Verifica exposicao publica de telemetria Prometheus/OpenMetrics em /metrics.",
        "categoria_evidencia": "IMPACTO_CONFIRMADO",
        "vetor": "telemetria_prometheus_exposta",
        "metodo": "GET",
        "path_template": "/metrics",
        "headers": {"Accept": "text/plain, */*;q=0.5"},
        "criterios": {
            "status_esperado": [200],
            "regex_corpo": r"(?m)^#\s*(?:HELP|TYPE)\s+[a-zA-Z_:][a-zA-Z0-9_:]*",
            "exigir_diferenca_soft404": True,
        },
        "origem": "catalogo_base",
        "ativo": True,
    }
    (sondas_dir / "01_metrics_adr050.json").write_text(
        json.dumps(receita, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return sondas_dir


def _iniciar_servidor_alvo_lab() -> Tuple[ThreadingHTTPServer, threading.Thread, Dict[str, Any]]:
    estado: Dict[str, Any] = {"reqs": []}
    lock = threading.Lock()

    class _HandlerAlvoLabADR050(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            with lock:
                estado["reqs"].append(self.path)
            if self.path == "/enunciado-privado":
                corpo = b"Autenticacao obrigatoria para ler enunciado."
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Bearer realm="ctf-lab"')
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)
                return
            if self.path == "/":
                corpo = (
                    b"<html><head><title>Lab Web ADR050</title></head>"
                    b'<body><h1>Portal Lab</h1><a href="/metrics">Metrics</a></body></html>'
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)
                return
            if self.path == "/robots.txt":
                corpo = b"User-agent: *\nDisallow: /metrics\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)
                return
            if self.path == "/metrics":
                corpo = (
                    b"# HELP process_cpu_seconds_total Total user and system CPU time.\n"
                    b"process_cpu_seconds_total 12.4\n"
                    b"http_requests_total{method=\"GET\"} 42\n"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)
                return
            corpo = b"Not Found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _HandlerAlvoLabADR050)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, th, estado


def _iniciar_servidor_ollama_lab(porta_alvo: int) -> Tuple[ThreadingHTTPServer, threading.Thread, Dict[str, Any]]:
    estado: Dict[str, Any] = {
        "chamadas_generate": 0,
        "chamadas_chat": 0,
        "resposta_chat": {
            "intencao": "AUDITORIA_COMPLETA",
            "alvo": f"http://127.0.0.1:{porta_alvo}",
            "confianca": 0.97,
            "justificativa": "Auditoria ampla de superficie e validacao solicitada.",
        },
    }
    lock = threading.Lock()

    class _HandlerOllamaLabADR050(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _enviar_json(self, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/api/ps":
                self._enviar_json({"models": [{"name": "mothermind:latest"}]})
                return
            if self.path == "/api/tags":
                self._enviar_json({"models": [{"name": "mothermind:latest"}]})
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            cl = int(self.headers.get("Content-Length") or "0")
            bruto = self.rfile.read(cl).decode("utf-8", errors="replace") if cl > 0 else "{}"
            req = json.loads(bruto) if bruto else {}

            if self.path in ("/api/chat", "/api/generate"):
                msgs = req.get("messages") if isinstance(req.get("messages"), list) else []
                txt_msgs = "\n".join(str(m.get("content") or "") for m in msgs if isinstance(m, dict))
                prompt_txt = f"{req.get('system') or ''}\n{req.get('prompt') or ''}\n{txt_msgs}"

                if "Tenente Yuki" in prompt_txt or "hipoteses_priorizadas" in prompt_txt:
                    with lock:
                        estado["chamadas_chat"] += 1
                    resp_obj: Dict[str, Any] = {
                        "hipoteses_priorizadas": [
                            {
                                "id": "H1",
                                "descricao": f"Validar superficie e exposicao em 127.0.0.1:{porta_alvo}",
                                "dominio": "web",
                                "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                                "ganho_epistemico_esperado": "MEDIO",
                                "tatica_ou_skill_ref": "validacao_ofensiva_controlada",
                            }
                        ],
                        "lacunas_estudo": [],
                        "recomendar_pivoteamento": False,
                        "racional": "Superficie e /metrics ja verificados.",
                    }
                elif "Tenente Nythral" in prompt_txt or "planos_execucao" in prompt_txt:
                    with lock:
                        estado["chamadas_chat"] += 1
                    resp_obj = {
                        "planos_execucao": [
                            {
                                "hipotese_id": "H1",
                                "ferramenta": "validador_ofensivo",
                                "argumentos_estruturados": ["/metrics"],
                                "skill_voyager_ref": "",
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "criterio_verificacao_campo": "Prova SHA-256 em /metrics",
                            }
                        ],
                        "flags_evitar": [],
                        "lacunas_sintaxe": [],
                        "racional": "Sem novas receitas pendentes.",
                    }
                elif "Tenente Murphy" in prompt_txt or "ajustes_cadencia" in prompt_txt:
                    with lock:
                        estado["chamadas_chat"] += 1
                    resp_obj = {
                        "avaliacoes": [
                            {
                                "hipotese_id": "H1",
                                "aprovado_opsec": True,
                                "nivel_risco": "BAIXO",
                                "perfil_sugerido": "NORMAL",
                                "ajustes_cadencia": {"delay_s": 0.0, "max_concorrencia": 2, "timeout_min_s": 10.0},
                                "motivo_opsec": "Dentro do Envelope loopback autorizado.",
                            }
                        ],
                        "alerta_global": "",
                    }
                elif "MotherMind" in prompt_txt and "arbitragem" in prompt_txt.lower():
                    with lock:
                        estado["chamadas_chat"] += 1
                    resp_obj = {
                        "decisao": "ENCERRAR_SATURADO",
                        "acoes_aprovadas": [],
                        "conflitos_arbitrados": [],
                        "temas_estudo_crag": [],
                        "requer_escalacao_envelope": False,
                        "justificativa_escalacao": "",
                        "racional": "Objetivo confirmado com prova SHA-256 em /metrics.",
                    }
                elif "casta_spore" in prompt_txt or "orcamento_global" in prompt_txt:
                    with lock:
                        estado["chamadas_generate"] += 1
                    resp_obj = {
                        "postura": "RED",
                        "racional_estrategico": "Onda 0 mapeia superficie web; Onda 1 valida exposicao /metrics com prova SHA-256.",
                        "orcamento_global": {"max_spores": 2, "timeout_total_s": 60.0},
                        "objetivos": [
                            {
                                "objetivo_id": "OBJ1",
                                "descricao": "Confirmar rotas e exposicao de telemetria",
                                "prioridade": 1,
                                "criterio_sucesso": "Prova SHA-256 verificada em /metrics",
                            }
                        ],
                        "tarefas": [
                            {
                                "tarefa_id": "T01",
                                "objetivo_id": "OBJ1",
                                "casta_spore": "SPORE_WEB_SUPERFICIE",
                                "hipotese": "Mapear rotas e robots.txt do servidor web.",
                                "ferramenta_ou_modo": "web_sonda",
                                "alvo_recurso": "127.0.0.1",
                                "porta": porta_alvo,
                                "depende_de": [],
                                "parametros": {"modo_web": "rapida", "usar_tls": False},
                                "orcamento": {"timeout_s": 15.0, "max_passos": 2},
                                "criterio_evidencia": "Rotas HTTP 200 identificadas.",
                            },
                            {
                                "tarefa_id": "T02",
                                "objetivo_id": "OBJ1",
                                "casta_spore": "SPORE_WEB_VALIDACAO",
                                "hipotese": "Validar exposicao de /metrics com prova SHA-256.",
                                "ferramenta_ou_modo": "validador_ofensivo",
                                "alvo_recurso": "127.0.0.1",
                                "porta": porta_alvo,
                                "depende_de": ["T01"],
                                "parametros": {"usar_tls": False, "max_sondas": 2},
                                "orcamento": {"timeout_s": 15.0, "max_passos": 2},
                                "criterio_evidencia": "Prova criptografica SHA-256 confirmada em /metrics.",
                            },
                        ],
                    }
                elif "resumo_objetivo" in prompt_txt or "alvos_identificados" in prompt_txt:
                    with lock:
                        estado["chamadas_generate"] += 1
                    resp_obj = {
                        "resumo_objetivo": f"Mapear superficie web e validar exposicao de /metrics em 127.0.0.1:{porta_alvo}",
                        "categoria_missao": "WEB_APP",
                        "postura_sugerida": "RED",
                        "alvos_identificados": [
                            {
                                "alvo": "127.0.0.1",
                                "porta": porta_alvo,
                                "protocolo": "http",
                                "origem_mencao": "enunciado",
                            }
                        ],
                        "pistas_iniciais": ["/metrics", "robots.txt"],
                        "restricoes_identificadas": ["Atuar exclusivamente em loopback autorizado"],
                        "lacunas_ou_duvidas": [],
                    }
                else:
                    with lock:
                        estado["chamadas_chat"] += 1
                        resp_obj = dict(estado["resposta_chat"])

                conteudo_json = json.dumps(resp_obj, ensure_ascii=False)
                if self.path == "/api/chat":
                    self._enviar_json(
                        {
                            "model": str(req.get("model") or "mothermind:latest"),
                            "message": {"role": "assistant", "content": conteudo_json},
                            "done": True,
                        }
                    )
                else:
                    self._enviar_json(
                        {
                            "model": str(req.get("model") or "mothermind:latest"),
                            "response": conteudo_json,
                            "done": True,
                        }
                    )
                return

            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOllamaLabADR050)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, th, estado


def _rodar_cli(
    args: List[str],
    *,
    stdin_text: Optional[str] = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(RAIZ_PROJETO / "main.py"), *args],
        cwd=str(RAIZ_PROJETO),
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )


def _http_req_web(
    porta: int,
    metodo: str,
    caminho: str,
    *,
    cookie: str = "",
    csrf: str = "",
    body: Optional[Dict[str, Any]] = None,
    origin: Optional[str] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", porta, timeout=15.0)
    try:
        headers: Dict[str, str] = {"Host": f"127.0.0.1:{porta}", "Accept": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        if csrf:
            headers["X-Hivemind-CSRF"] = csrf
        if origin is not None:
            headers["Origin"] = origin
        elif metodo.upper() not in ("GET", "HEAD"):
            headers["Origin"] = f"http://127.0.0.1:{porta}"
        payload_bytes: Optional[bytes] = None
        if body is not None:
            payload_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
            headers["Content-Length"] = str(len(payload_bytes))
        conn.request(metodo.upper(), caminho, body=payload_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return int(resp.status), hdrs, raw
    finally:
        conn.close()


def _autenticar_web(porta: int, boot_token: str) -> Tuple[str, str]:
    st, hdrs, _ = _http_req_web(porta, "GET", f"/?token={boot_token}")
    assert st == 303, f"Esperado 303 no boot token, obtido {st}"
    set_cookie = hdrs.get("set-cookie", "")
    cookie_par = set_cookie.split(";", 1)[0].strip()
    st_s, _, raw_s = _http_req_web(porta, "GET", "/api/session", cookie=cookie_par)
    assert st_s == 200, f"Esperado 200 em /api/session, obtido {st_s}"
    sess = json.loads(raw_s.decode("utf-8"))
    return cookie_par, str(sess["csrf_token"])


class TestADR050InterfaceMissaoCliWeb(unittest.TestCase):
    """Testes reais zero-mocks da Fase 4 — ADR-050 (CLI `main.py missao` + Web + Ponte)."""

    def test_01_fluxo_cli_ponta_a_ponta_falha_externa_handoff_revisao_aprovacao_execucao(self) -> None:
        """
        CLI `main.py missao`:
        start (401 externo -> AGUARDANDO_ENUNCIADO_MANUAL) -> fornecer-enunciado (stdin) ->
        revisar -> recusa SHA-256 errado (RC=3) -> aprovar -> executar -> relatorio (?mode=ro).
        """
        srv_alvo, th_alvo, est_alvo = _iniciar_servidor_alvo_lab()
        porta_alvo = int(srv_alvo.server_address[1])
        srv_ol, th_ol, _ = _iniciar_servidor_ollama_lab(porta_alvo)
        porta_ol = int(srv_ol.server_address[1])

        try:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                db_path = str(base / "missao_cli_e2e.db")
                sondas_web_dir = _criar_sonda_web_prometheus_dir(base)

                gw = GerenciadorSQLiteWAL(db_path)
                try:
                    _criar_tabela_dossie_15_colunas(gw)
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_lab_adr050_cli",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(porta_alvo,),
                        ferramentas=(
                            "leitor_contexto",
                            "web_sonda",
                            "validador_ofensivo",
                        ),
                        prioridade=100,
                    )
                finally:
                    gw.fechar()

                # 1) start contra URL com 401 -> AGUARDANDO_ENUNCIADO_MANUAL (RC=4, JSON limpo em stdout)
                p_start = _rodar_cli(
                    [
                        "missao",
                        "start",
                        "--url",
                        f"http://127.0.0.1:{porta_alvo}/enunciado-privado",
                        "--endpoint",
                        f"http://127.0.0.1:{porta_ol}",
                        "--db",
                        db_path,
                        "--json",
                    ]
                )
                self.assertEqual(p_start.returncode, 4, f"stderr={p_start.stderr} stdout={p_start.stdout}")
                d_start = json.loads(p_start.stdout)
                self.assertFalse(d_start["ok"])
                self.assertEqual(d_start["estado_fsm"], "AGUARDANDO_ENUNCIADO_MANUAL")
                self.assertTrue(d_start["aguardando_enunciado_manual"])
                diag = d_start["diagnostico_leitura"]
                self.assertEqual(diag["origem_falha"], "LIMITACAO_EXTERNA_ALVO")
                self.assertEqual(diag["codigo_falha"], "AUTH_REQUERIDA_EXTERNA")
                self.assertTrue(diag["retomavel_manual"])
                mid = d_start["missao_id"]

                # 2) fornecer-enunciado via stdin multilinha -> REVISAO_OPERADOR
                enunc_stdin = (
                    f"Avalie o servidor web autorizado em 127.0.0.1:{porta_alvo}.\n"
                    "Verifique rotas e exposicao de /metrics sem autenticacao.\n"
                    "---\n"
                    "linha ignorada apos delimitador\n"
                )
                p_man = _rodar_cli(
                    [
                        "missao",
                        "fornecer-enunciado",
                        mid,
                        "--stdin",
                        "--endpoint",
                        f"http://127.0.0.1:{porta_ol}",
                        "--db",
                        db_path,
                        "--json",
                    ],
                    stdin_text=enunc_stdin,
                )
                self.assertEqual(p_man.returncode, 0, f"stderr={p_man.stderr} stdout={p_man.stdout}")
                d_man = json.loads(p_man.stdout)
                self.assertTrue(d_man["ok"])
                self.assertEqual(d_man["estado_fsm"], "REVISAO_OPERADOR")
                sha_atual = d_man["missao"]["estrategia_sha256_atual"]
                self.assertEqual(len(sha_atual), 64)

                # 3) revisar (?mode=ro)
                p_rev = _rodar_cli(["missao", "revisar", mid, "--db", db_path, "--json"])
                self.assertEqual(p_rev.returncode, 0, p_rev.stderr)
                d_rev = json.loads(p_rev.stdout)
                self.assertEqual(d_rev["estrategia_sha256_atual"], sha_atual)
                self.assertEqual(len(d_rev["tarefas_spores"]), 2)
                self.assertIn(sha_atual, d_rev["comando_aprovacao"])

                # 4) aprovar com SHA-256 errado -> RC=3 e permanece em REVISAO_OPERADOR
                p_ap_bad = _rodar_cli(["missao", "aprovar", mid, "0" * 64, "--db", db_path, "--json"])
                self.assertEqual(p_ap_bad.returncode, 3, p_ap_bad.stdout)
                d_ap_bad = json.loads(p_ap_bad.stdout)
                self.assertFalse(d_ap_bad["ok"])

                # 5) aprovar com SHA-256 exato -> DESPACHO_SPORES
                p_ap_ok = _rodar_cli(["missao", "aprovar", mid, sha_atual, "--db", db_path, "--json"])
                self.assertEqual(p_ap_ok.returncode, 0, p_ap_ok.stdout)
                d_ap_ok = json.loads(p_ap_ok.stdout)
                self.assertEqual(d_ap_ok["estado_fsm"], "DESPACHO_SPORES")
                self.assertEqual(d_ap_ok["estrategia_sha256_aprovado"], sha_atual)

                # 6) executar -> CONCLUIDA com prova SHA-256, progresso em stderr e JSON limpo em stdout
                p_ex = _rodar_cli(
                    [
                        "missao",
                        "executar",
                        mid,
                        "--sondas-web-dir",
                        str(sondas_web_dir),
                        "--salvar-dossie",
                        "--db",
                        db_path,
                        "--json",
                    ]
                )
                self.assertEqual(p_ex.returncode, 0, f"stderr={p_ex.stderr} stdout={p_ex.stdout}")
                self.assertIn("[MISSAO]", p_ex.stderr)
                d_ex = json.loads(p_ex.stdout)
                self.assertTrue(d_ex["ok"])
                self.assertEqual(d_ex["estado_fsm"], "CONCLUIDA")
                self.assertGreaterEqual(d_ex["consolidacao"]["total_provas_confirmadas"], 1)
                self.assertIsNotNone(d_ex["consolidacao"]["dossie_id"])
                self.assertIn("/metrics", est_alvo["reqs"])

                # 7) relatorio, status e list (?mode=ro)
                p_rel = _rodar_cli(["missao", "relatorio", mid, "--db", db_path, "--json"])
                self.assertEqual(p_rel.returncode, 0, p_rel.stderr)
                d_rel = json.loads(p_rel.stdout)
                self.assertEqual(d_rel["relatorio"]["status_consolidado"], "PROVAS_CONFIRMADAS")
                self.assertGreaterEqual(d_rel["relatorio"]["total_provas_confirmadas"], 1)

                p_list = _rodar_cli(["missao", "list", "--db", db_path, "--json"])
                self.assertEqual(p_list.returncode, 0, p_list.stderr)
                d_list = json.loads(p_list.stdout)
                self.assertEqual(d_list["total"], 1)
                self.assertEqual(d_list["missoes"][0]["missao_id"], mid)
        finally:
            srv_ol.shutdown()
            srv_ol.server_close()
            th_ol.join(timeout=3.0)
            srv_alvo.shutdown()
            srv_alvo.server_close()
            th_alvo.join(timeout=3.0)

    def test_02_bloqueio_sem_revisao_plano_arquivo_e_veto_policy_rc3(self) -> None:
        """
        Valida:
        - rejeição de `executar` sem aprovação (RC=3, 0 reqs ao alvo);
        - ausência de flag `--auto-aprovar` (RC=2);
        - `--plano-arquivo` sem `--confirmar-hash` rejeitado (RC=3);
        - `--plano-arquivo` + `--confirmar-hash` + revogação runtime de regra -> RC=3 e 0 reqs.
        """
        srv_alvo, th_alvo, est_alvo = _iniciar_servidor_alvo_lab()
        porta_alvo = int(srv_alvo.server_address[1])
        srv_ol, th_ol, _ = _iniciar_servidor_ollama_lab(porta_alvo)
        porta_ol = int(srv_ol.server_address[1])

        try:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                db_path = str(base / "missao_cli_policy.db")
                gw = GerenciadorSQLiteWAL(db_path)
                try:
                    pe = PolicyEngine(gw)
                    regra_web = pe.criar_regra(
                        nome="allow_web_adr050_revogavel",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(porta_alvo,),
                        ferramentas=("web_sonda", "validador_ofensivo"),
                        prioridade=100,
                    )
                    regra_id = regra_web.id
                finally:
                    gw.fechar()

                # 1) Proibição de --auto-aprovar
                p_auto = _rodar_cli(
                    [
                        "missao",
                        "start",
                        "--enunciado",
                        f"Analise 127.0.0.1:{porta_alvo}",
                        "--auto-aprovar",
                        "--db",
                        db_path,
                    ]
                )
                self.assertEqual(p_auto.returncode, 2)

                # 2) Criar missão até REVISAO_OPERADOR e tentar executar SEM aprovar -> RC=3, 0 reqs
                p_st = _rodar_cli(
                    [
                        "missao",
                        "start",
                        "--enunciado",
                        f"Mapeie 127.0.0.1:{porta_alvo}",
                        "--endpoint",
                        f"http://127.0.0.1:{porta_ol}",
                        "--db",
                        db_path,
                        "--json",
                    ]
                )
                self.assertEqual(p_st.returncode, 0, p_st.stdout)
                d_st = json.loads(p_st.stdout)
                mid_nao_aprov = d_st["missao_id"]

                p_ex_blq = _rodar_cli(["missao", "executar", mid_nao_aprov, "--db", db_path, "--json"])
                self.assertEqual(p_ex_blq.returncode, 3, p_ex_blq.stdout)
                self.assertEqual(len(est_alvo["reqs"]), 0)

                # 3) Salvar estratégia em arquivo JSON e testar --plano-arquivo sem --confirmar-hash -> RC=3
                est_obj = EstrategiaMissao.from_dict(d_st["missao"]["estrategia"])
                sha_plano = calcular_sha256_estrategia(est_obj)
                plano_path = base / "estrategia_aprovada.json"
                plano_path.write_text(
                    json.dumps(est_obj.to_dict(), ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )

                p_sem_hash = _rodar_cli(
                    [
                        "missao",
                        "start",
                        "--plano-arquivo",
                        str(plano_path),
                        "--db",
                        db_path,
                        "--json",
                    ]
                )
                self.assertEqual(p_sem_hash.returncode, 3, p_sem_hash.stdout)

                # 4) --plano-arquivo + --confirmar-hash válido -> DESPACHO_SPORES
                p_com_hash = _rodar_cli(
                    [
                        "missao",
                        "start",
                        "--plano-arquivo",
                        str(plano_path),
                        "--confirmar-hash",
                        sha_plano,
                        "--db",
                        db_path,
                        "--json",
                    ]
                )
                self.assertEqual(p_com_hash.returncode, 0, p_com_hash.stdout)
                mid_plano = json.loads(p_com_hash.stdout)["missao_id"]

                # 5) Revoga regra ALLOW e adiciona DENY antes do executar -> RC=3 e 0 reqs ao alvo
                gw2 = GerenciadorSQLiteWAL(db_path)
                try:
                    pe2 = PolicyEngine(gw2)
                    pe2.editar_regra(regra_id, ativa=False)
                    pe2.criar_regra(
                        nome="deny_total_adr050_runtime",
                        efeito=EfeitoPolitica.DENY,
                        escopo_alvos=("127.0.0.1",),
                        portas=(porta_alvo,),
                        ferramentas=("*",),
                        prioridade=999,
                    )
                finally:
                    gw2.fechar()

                p_veto = _rodar_cli(["missao", "executar", mid_plano, "--db", db_path, "--json"])
                self.assertEqual(p_veto.returncode, 3, p_veto.stdout)
                d_veto = json.loads(p_veto.stdout)
                self.assertTrue(d_veto["bloqueado_total_politica"])
                self.assertEqual(len(est_alvo["reqs"]), 0)
        finally:
            srv_ol.shutdown()
            srv_ol.server_close()
            th_ol.join(timeout=3.0)
            srv_alvo.shutdown()
            srv_alvo.server_close()
            th_alvo.join(timeout=3.0)

    def test_03_web_command_center_api_csrf_sse_somente_leitura_e_zero_html_inseguro(self) -> None:
        """
        Valida o Command Center Web real em `127.0.0.1:0`:
        - CSRF rejeitado (403) e `auto_aprovar` rejeitado (400);
        - Fluxo completo `/api/missions/*` + stream SSE real (`mission_*`);
        - Modo `--somente-leitura` (`?mode=ro`);
        - Auditoria estática de zero HTML bruto inseguro em `tab_missoes.js` e `index.html`.
        """
        srv_alvo, th_alvo, _ = _iniciar_servidor_alvo_lab()
        porta_alvo = int(srv_alvo.server_address[1])
        srv_ol, th_ol, _ = _iniciar_servidor_ollama_lab(porta_alvo)
        porta_ol = int(srv_ol.server_address[1])

        srv_web = None
        th_web = None
        srv_ro = None
        th_ro = None
        sse_sock = None
        sse_buf: List[bytes] = []
        th_sse = None

        try:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                db_path = str(base / "missao_web.db")
                sondas_web_dir = _criar_sonda_web_prometheus_dir(base)

                gw = GerenciadorSQLiteWAL(db_path)
                try:
                    _criar_tabela_dossie_15_colunas(gw)
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_web_command_center_adr050",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(porta_alvo,),
                        ferramentas=(
                            "leitor_contexto",
                            "web_sonda",
                            "validador_ofensivo",
                        ),
                        prioridade=100,
                    )
                finally:
                    gw.fechar()

                srv_web = criar_servidor_command_center(
                    host="127.0.0.1",
                    port=0,
                    db_path=db_path,
                    modo_somente_leitura=False,
                )
                porta_web = srv_web.porta_ativa
                th_web = threading.Thread(target=srv_web.serve_forever, daemon=True)
                th_web.start()

                cookie, csrf = _autenticar_web(porta_web, srv_web.boot_token)

                # Asset estático tab_missoes.js servido sob allowlist + CSP
                st_js, hdrs_js, raw_js = _http_req_web(porta_web, "GET", "/assets/tab_missoes.js", cookie=cookie)
                self.assertEqual(st_js, 200)
                self.assertIn("javascript", hdrs_js.get("content-type", ""))
                self.assertIn("default-src 'self'", hdrs_js.get("content-security-policy", ""))
                self.assertIn(b"MissionsTabController", raw_js)

                # CSRF ausente / inválido -> 403
                st_nocsrf, _, _ = _http_req_web(
                    porta_web,
                    "POST",
                    "/api/missions",
                    cookie=cookie,
                    csrf="csrf-invalido",
                    body={"enunciado": "teste"},
                )
                self.assertEqual(st_nocsrf, 403)

                # auto_aprovar -> 400 proibido
                st_auto, _, raw_auto = _http_req_web(
                    porta_web,
                    "POST",
                    "/api/missions",
                    cookie=cookie,
                    csrf=csrf,
                    body={"enunciado": "teste", "auto_aprovar": True},
                )
                self.assertEqual(st_auto, 400)
                self.assertEqual(json.loads(raw_auto.decode("utf-8"))["codigo"], "AUTO_APROVAR_PROIBIDO")

                # Conecta cliente SSE real em paralelo para capturar eventos mission_*
                sse_sock = socket.create_connection(("127.0.0.1", porta_web), timeout=5.0)
                req_sse = (
                    f"GET /api/stream HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{porta_web}\r\n"
                    f"Cookie: {cookie}\r\n"
                    f"Accept: text/event-stream\r\n\r\n"
                ).encode("utf-8")
                sse_sock.sendall(req_sse)
                sse_sock.settimeout(0.4)
                sse_parar = threading.Event()

                def _ler_sse() -> None:
                    while not sse_parar.is_set():
                        try:
                            chunk = sse_sock.recv(4096)
                            if not chunk:
                                break
                            sse_buf.append(chunk)
                        except socket.timeout:
                            continue
                        except OSError:
                            break

                th_sse = threading.Thread(target=_ler_sse, daemon=True)
                th_sse.start()
                time.sleep(0.15)

                def _aguardar_job_web(job_id: str, timeout_s: float = 15.0) -> Dict[str, Any]:
                    prazo_j = time.monotonic() + timeout_s
                    while time.monotonic() < prazo_j:
                        st_j, _, raw_j = _http_req_web(
                            porta_web,
                            "GET",
                            f"/api/missions/jobs/{job_id}",
                            cookie=cookie,
                        )
                        self.assertEqual(st_j, 200, raw_j.decode("utf-8"))
                        jb = json.loads(raw_j.decode("utf-8"))["job"]
                        if jb["status"] not in ("QUEUED", "RUNNING"):
                            return jb
                        time.sleep(0.05)
                    self.fail(f"Timeout aguardando job Web {job_id}")

                # 1) POST /api/missions (padrão assíncrono 202 Accepted; 401 -> AGUARDANDO_ENUNCIADO_MANUAL)
                st_c, _, raw_c = _http_req_web(
                    porta_web,
                    "POST",
                    "/api/missions",
                    cookie=cookie,
                    csrf=csrf,
                    body={
                        "url": f"http://127.0.0.1:{porta_alvo}/enunciado-privado",
                        "ollama_endpoint": f"http://127.0.0.1:{porta_ol}",
                    },
                )
                self.assertEqual(st_c, 202, raw_c.decode("utf-8"))
                d_c_job = json.loads(raw_c.decode("utf-8"))
                self.assertTrue(d_c_job["aceito"])
                jb_c = _aguardar_job_web(d_c_job["job_id"])
                self.assertEqual(jb_c["status"], "SUCCEEDED", jb_c)
                d_c = jb_c["resultado"]
                self.assertEqual(d_c["estado_fsm"], "AGUARDANDO_ENUNCIADO_MANUAL")
                mid = d_c["missao_id"]

                # 2) POST /api/missions/<id>/manual (202 Accepted -> REVISAO_OPERADOR)
                st_m, _, raw_m = _http_req_web(
                    porta_web,
                    "POST",
                    f"/api/missions/{mid}/manual",
                    cookie=cookie,
                    csrf=csrf,
                    body={
                        "enunciado": f"Audite o portal web 127.0.0.1:{porta_alvo} e valide /metrics.",
                        "ollama_endpoint": f"http://127.0.0.1:{porta_ol}",
                    },
                )
                self.assertEqual(st_m, 202, raw_m.decode("utf-8"))
                jb_m = _aguardar_job_web(json.loads(raw_m.decode("utf-8"))["job_id"])
                self.assertEqual(jb_m["status"], "SUCCEEDED", jb_m)
                self.assertEqual(jb_m["resultado"]["estado_fsm"], "REVISAO_OPERADOR")

                # 3) POST /api/missions/<id>/replan (202 Accepted -> versao 2)
                st_rp, _, raw_rp = _http_req_web(
                    porta_web,
                    "POST",
                    f"/api/missions/{mid}/replan",
                    cookie=cookie,
                    csrf=csrf,
                    body={
                        "feedback": "Priorize verificacao rapida de /metrics.",
                        "ollama_endpoint": f"http://127.0.0.1:{porta_ol}",
                    },
                )
                self.assertEqual(st_rp, 202, raw_rp.decode("utf-8"))
                jb_rp = _aguardar_job_web(json.loads(raw_rp.decode("utf-8"))["job_id"])
                self.assertEqual(jb_rp["status"], "SUCCEEDED", jb_rp)
                d_rp = jb_rp["resultado"]
                self.assertEqual(d_rp["missao"]["versao_estrategia"], 2)
                sha_v2 = d_rp["missao"]["estrategia_sha256_atual"]

                # 4) Executar antes de aprovar -> 403
                st_ex0, _, _ = _http_req_web(
                    porta_web,
                    "POST",
                    f"/api/missions/{mid}/execute",
                    cookie=cookie,
                    csrf=csrf,
                    body={"sincrono": True},
                )
                self.assertEqual(st_ex0, 403)

                # 5) Aprovar com SHA errado -> 403; com SHA exato -> 200
                st_ap0, _, _ = _http_req_web(
                    porta_web,
                    "POST",
                    f"/api/missions/{mid}/approve",
                    cookie=cookie,
                    csrf=csrf,
                    body={"sha256": "f" * 64},
                )
                self.assertEqual(st_ap0, 403)

                st_ap1, _, raw_ap1 = _http_req_web(
                    porta_web,
                    "POST",
                    f"/api/missions/{mid}/approve",
                    cookie=cookie,
                    csrf=csrf,
                    body={"sha256": sha_v2},
                )
                self.assertEqual(st_ap1, 200, raw_ap1.decode("utf-8"))
                self.assertEqual(json.loads(raw_ap1.decode("utf-8"))["estado_fsm"], "DESPACHO_SPORES")

                # 6) Executar síncrono + verificar GET /api/missions/<id>/report
                st_ex1, _, raw_ex1 = _http_req_web(
                    porta_web,
                    "POST",
                    f"/api/missions/{mid}/execute",
                    cookie=cookie,
                    csrf=csrf,
                    body={"sincrono": True, "sondas_web_dir": str(sondas_web_dir)},
                )
                self.assertEqual(st_ex1, 200, raw_ex1.decode("utf-8"))
                d_ex1 = json.loads(raw_ex1.decode("utf-8"))
                self.assertEqual(d_ex1["estado_fsm"], "CONCLUIDA")
                self.assertGreaterEqual(d_ex1["consolidacao"]["total_provas_confirmadas"], 1)

                st_rep, _, raw_rep = _http_req_web(porta_web, "GET", f"/api/missions/{mid}/report", cookie=cookie)
                self.assertEqual(st_rep, 200)
                d_rep = json.loads(raw_rep.decode("utf-8"))
                self.assertEqual(d_rep["relatorio"]["status_consolidado"], "PROVAS_CONFIRMADAS")

                # 7) Validar eventos SSE recebidos
                time.sleep(0.25)
                sse_parar.set()
                sse_txt = b"".join(sse_buf).decode("utf-8", errors="replace")
                self.assertIn("event: mission_state_change", sse_txt)
                self.assertIn("event: mission_read_diagnostic", sse_txt)
                self.assertIn("event: mission_strategy_ready", sse_txt)
                self.assertIn("event: mission_spore_update", sse_txt)
                self.assertIn("event: mission_consolidated", sse_txt)
                self.assertIn("event: mission_job_update", sse_txt)

                # 8) Abortar segunda missão via POST /api/missions (opt-in sincrono: true) + /abort
                st_m2, _, raw_m2 = _http_req_web(
                    porta_web,
                    "POST",
                    "/api/missions",
                    cookie=cookie,
                    csrf=csrf,
                    body={"enunciado": "Missao para aborto web", "somente_ingestao": True, "sincrono": True},
                )
                self.assertEqual(st_m2, 201)
                mid2 = json.loads(raw_m2.decode("utf-8"))["missao_id"]
                st_ab, _, raw_ab = _http_req_web(
                    porta_web,
                    "POST",
                    f"/api/missions/{mid2}/abort",
                    cookie=cookie,
                    csrf=csrf,
                    body={"motivo": "Teste de aborto"},
                )
                self.assertEqual(st_ab, 200)
                self.assertEqual(json.loads(raw_ab.decode("utf-8"))["estado_fsm"], "ABORTADA")

                # 9) Servidor --somente-leitura permite GET ?mode=ro e bloqueia POST (403)
                srv_ro = criar_servidor_command_center(
                    host="127.0.0.1",
                    port=0,
                    db_path=db_path,
                    modo_somente_leitura=True,
                )
                th_ro = threading.Thread(target=srv_ro.serve_forever, daemon=True)
                th_ro.start()
                ck_ro, csrf_ro = _autenticar_web(srv_ro.porta_ativa, srv_ro.boot_token)

                st_ro_get, _, raw_ro_get = _http_req_web(srv_ro.porta_ativa, "GET", "/api/missions", cookie=ck_ro)
                self.assertEqual(st_ro_get, 200)
                self.assertGreaterEqual(json.loads(raw_ro_get.decode("utf-8"))["total"], 2)

                st_ro_post, _, _ = _http_req_web(
                    srv_ro.porta_ativa,
                    "POST",
                    "/api/missions",
                    cookie=ck_ro,
                    csrf=csrf_ro,
                    body={"enunciado": "bloqueado em ro"},
                )
                self.assertEqual(st_ro_post, 403)

                # 10) Auditoria estática anti-XSS em tab_missoes.js e index.html
                tab_js = (RAIZ_PROJETO / "Core" / "web_assets" / "tab_missoes.js").read_text(encoding="utf-8")
                for padrao in (
                    re.compile(r"\binnerHTML\b"),
                    re.compile(r"\bouterHTML\b"),
                    re.compile(r"\binsertAdjacentHTML\b"),
                    re.compile(r"\bdocument\.write\b"),
                    re.compile(r"\beval\s*\("),
                ):
                    self.assertIsNone(padrao.search(tab_js), f"Padrão proibido {padrao.pattern} em tab_missoes.js")
                html_txt = (RAIZ_PROJETO / "Core" / "web_assets" / "index.html").read_text(encoding="utf-8")
                self.assertIn('data-tab="tab-missions"', html_txt)
                self.assertNotIn("style=", html_txt)
                self.assertNotIn("<script>", html_txt)
        finally:
            if sse_sock is not None:
                try:
                    sse_sock.close()
                except OSError:
                    sse_sock = None
            if th_sse is not None:
                th_sse.join(timeout=2.0)
            if srv_ro is not None:
                srv_ro.encerrar()
            if th_ro is not None:
                th_ro.join(timeout=3.0)
            if srv_web is not None:
                srv_web.encerrar()
            if th_web is not None:
                th_web.join(timeout=3.0)
            srv_ol.shutdown()
            srv_ol.server_close()
            th_ol.join(timeout=3.0)
            srv_alvo.shutdown()
            srv_alvo.server_close()
            th_alvo.join(timeout=3.0)

    def test_04_invariantes_schema_15_colunas_e_sha256_system_prompt_sintese(self) -> None:
        """Preserva 15 colunas de `dossie_servidores_alvo`, tabelas de missão e SHA-256 de síntese."""
        self.assertFalse((RAIZ_PROJETO / "Core" / "console_soberano.py").exists())
        self.assertFalse((RAIZ_PROJETO / "Core" / "despachante_cirurgico.py").exists())
        sp_sint = SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE
        self.assertEqual(len(sp_sint), 1709)
        self.assertEqual(
            hashlib.sha256(sp_sint.encode("utf-8")).hexdigest(),
            "f246a657d7d29c2aec87eeec24e3186fa9ecd19d5062e3fdfa834f20b0e1af67",
        )

        # 2) Backup limpo de hivemind.db real -> inicialização idempotente -> verifica 15 colunas + tabelas
        db_orig = RAIZ_PROJETO / "hivemind.db"
        self.assertTrue(db_orig.is_file(), "hivemind.db ausente na raiz do repositório.")
        with tempfile.TemporaryDirectory() as tmp:
            db_copia = Path(tmp) / "hivemind_invariante.db"
            conn_src = sqlite3.connect(f"file:{db_orig}?mode=ro", uri=True)
            conn_dst = sqlite3.connect(str(db_copia))
            try:
                conn_src.backup(conn_dst)
            finally:
                conn_dst.close()
                conn_src.close()

            conn_antes = sqlite3.connect(f"file:{db_copia}?mode=ro", uri=True)
            try:
                tabelas_antes = {
                    r[0]
                    for r in conn_antes.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                    ).fetchall()
                }
            finally:
                conn_antes.close()

            gw = GerenciadorSQLiteWAL(str(db_copia))
            try:
                gw.inicializar_tabelas_missoes()
            finally:
                gw.fechar()

            conn_dep = sqlite3.connect(f"file:{db_copia}?mode=ro", uri=True)
            try:
                cols = [r[1] for r in conn_dep.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()]
                self.assertEqual(len(cols), 15)
                tabelas_depois = {
                    r[0]
                    for r in conn_dep.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                    ).fetchall()
                }
                self.assertTrue(tabelas_antes.issubset(tabelas_depois))
                self.assertIn("missoes_estrategicas", tabelas_depois)
                self.assertIn("missao_tarefas_spores", tabelas_depois)
                self.assertEqual(
                    tabelas_depois - tabelas_antes,
                    {"missoes_estrategicas", "missao_tarefas_spores"} - tabelas_antes,
                )
                self.assertEqual(conn_dep.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            finally:
                conn_dep.close()


if __name__ == "__main__":
    unittest.main()
