"""
Suíte TDD Zero-Mocks da ADR-039 — Blocos Genéricos de Exploração Autenticada,
Persistência de Sessão & Controle de Acesso no ProbeRunner (Regra 4 & Regra 5).

Valida, sobre servidores HTTP loopback reais (`ThreadingHTTPServer`) e zero mocks:
1. `body_form` (`application/x-www-form-urlencoded`), `body_raw`, `manter_cookies`,
   variáveis efêmeras (`rand_hex`, `rand_email`, `rand_pass`), extração por caminho JSON /
   regex CSRF / `header:Set-Cookie` e isolamento de cookies entre sondas distintas;
2. `comparar_com_etapa` + `criterio_diferencial` para detecção objetiva de quebra de
   isolamento IDOR/BOLA (confirmando SHA-256 quando vaza recurso alheio e rejeitando 403
   ou eco do recurso próprio);
3. Catálogo declarativo neutro `07`..`10` (`Core/sondas_declarativas/*.json`) com resolução
   dinâmica agnóstica a partir de `contexto_alvo` (fluxo de sessão, IDOR/BOLA, Mass
   Assignment refletido, higiene de entrada e normalização 403);
4. Sintetizador divergente ciente dos novos blocos (`< 2500` chars), assinatura estrutural
   com `usa_autenticacao=True` em `ml_nythral_sondas_padroes` (incluindo migração WAL
   retrocompatível), trace ADR-035 e redação OPSEC estrita (Regra 4) sem vazamento de
   tokens, cookies ou senhas efêmeras;
5. Invariantes obrigatórios: Regra 5 (zero caminhos específicos hardcoded em `Core/*.py`),
   `_construir_system_prompt_react()` byte-estático e `15` colunas em `dossie_servidores_alvo`.
"""

from __future__ import annotations

import ast
import base64
import contextlib
from datetime import datetime
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import threading
import unittest
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from Core.analisador_servidor import (
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    EndpointExterno,
    formatar_dossie_obsidian_md,
    garantir_tabela_dossie_servidores_alvo,
    postura_indisponivel_padrao,
    salvar_dossie_servidor_wal,
)
from Core.introspecao_cognitiva import (
    explicar_dossie,
    formatar_explicacao_terminal,
    obter_status_vivo,
)
from Core.logger_operacional import LoggerOperacionalSessao
from Core.ml_murphy_opsec import MotorMLOpsecMurphy
from Core.ml_nythral_ferramentas import (
    MotorMLFerramentasNythral,
    normalizar_assinatura_estrutural_sonda,
)
from Core.ml_yuki_taticas import MotorMLTaticasYuki
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import (
    DIRETORIO_SONDAS_PADRAO,
    ProbeRunner,
    SessaoHTTPVerificacao,
    SintetizadorSondasOllama,
    ValidadorControlado,
    carregar_catalogo_sondas,
    extrair_assinatura_estrutural_sonda,
    validar_esquema_sonda_declarativa,
)


def _token_sessao_teste(sub: str, uid: int) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    pay = base64.urlsafe_b64encode(
        json.dumps({"sub": sub, "uid": uid}, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")
    return f"{hdr}.{pay}.sig_adr039_{uid}"


@contextlib.contextmanager
def _policy_loopback_estrita(porta: int):
    with tempfile.TemporaryDirectory() as tmpdir:
        gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "policy_adr039.db"))
        try:
            pe = PolicyEngine(gw)
            pe.criar_regra(
                nome=f"allow_loopback_adr039_{int(porta)}",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=("127.0.0.1",),
                portas=(int(porta),),
                ferramentas=("validador_ofensivo",),
            )
            yield pe
        finally:
            gw.fechar()


class _ServidorAppAutenticadaADR039:
    """Servidor HTTP loopback real cobrindo form+CSRF, registro/login REST, IDOR, Mass Assignment e SQL/403."""

    def __init__(
        self,
        *,
        idor_vulneravel: bool = True,
        idor_sempre_proprio: bool = False,
        mass_assignment_vulneravel: bool = True,
        higiene_sql_vulneravel: bool = True,
        normalizacao_403_vulneravel: bool = True,
    ) -> None:
        self.idor_vulneravel = idor_vulneravel
        self.idor_sempre_proprio = idor_sempre_proprio
        self.mass_assignment_vulneravel = mass_assignment_vulneravel
        self.higiene_sql_vulneravel = higiene_sql_vulneravel
        self.normalizacao_403_vulneravel = normalizacao_403_vulneravel

        self.csrf_token_form = "csrf_hm39_segredo_token_001"
        self.cookie_form = "sid_form_secreto_8844"
        self.token_form_opaque = "opaque_tok_adr039_991122"
        self.cookies_recebidos_por_rota: List[Tuple[str, str]] = []
        self.usuarios: Dict[str, Dict[str, Any]] = {}
        self.tokens: Dict[str, Dict[str, Any]] = {}
        self.cestas: Dict[int, Dict[str, Any]] = {
            1: {"id": 1, "UserId": 1, "owner": "admin@alvo.local", "items": ["item-restrito-1"]},
        }
        self._prox_uid = 2
        self._lock = threading.Lock()
        self._srv: Optional[ThreadingHTTPServer] = None
        self._thr: Optional[threading.Thread] = None
        self.porta: int = 0

    def __enter__(self) -> "_ServidorAppAutenticadaADR039":
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return None

            def _resp(
                self,
                status: int,
                ctype: str,
                corpo: bytes,
                extras: Optional[Dict[str, str]] = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(corpo)))
                for k, v in (extras or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(corpo)

            def do_HEAD(self) -> None:
                self.do_GET()

            def do_POST(self) -> None:
                rota = self.path.split("?", 1)[0]
                tam = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(tam).decode("utf-8", errors="replace") if tam > 0 else ""
                ct_in = str(self.headers.get("Content-Type", "") or "").lower()

                if rota == "/auth/form-login":
                    if "application/x-www-form-urlencoded" not in ct_in:
                        self._resp(415, "application/json", b'{"error":"form_required"}')
                        return
                    form = urllib.parse.parse_qs(raw, keep_blank_values=True)
                    csrf_in = (form.get("csrf_token") or [""])[0]
                    email_in = (form.get("email") or [""])[0]
                    pwd_in = (form.get("password") or [""])[0]
                    if csrf_in != outer.csrf_token_form or not email_in or not pwd_in:
                        self._resp(403, "application/json", b'{"error":"csrf_or_creds_invalid"}')
                        return
                    body = json.dumps(
                        {
                            "status": "ok",
                            "authentication": {"token": outer.token_form_opaque, "bid": 2},
                        }
                    ).encode("utf-8")
                    self._resp(
                        200,
                        "application/json",
                        body,
                        extras={"Set-Cookie": f"hm_form_sid={outer.cookie_form}; Path=/; HttpOnly"},
                    )
                    return

                try:
                    data = json.loads(raw) if raw else {}
                except ValueError:
                    data = {}

                if rota == "/api/v1/register":
                    email = str(data.get("email") or data.get("username") or "").strip()
                    pwd = str(data.get("password") or "").strip()
                    if not email or not pwd:
                        self._resp(400, "application/json", b'{"error":"missing_fields"}')
                        return
                    with outer._lock:
                        if email in outer.usuarios:
                            self._resp(400, "application/json", b'{"error":"already_exists"}')
                            return
                        uid = outer._prox_uid
                        outer._prox_uid += 1
                        role = "customer"
                        is_adm = False
                        if outer.mass_assignment_vulneravel:
                            if str(data.get("role") or "").lower() == "admin":
                                role = "admin"
                            if bool(data.get("isAdmin", False)):
                                is_adm = True
                        rec = {
                            "id": uid,
                            "email": email,
                            "password": pwd,
                            "role": role,
                            "isAdmin": is_adm,
                            "bid": uid,
                        }
                        outer.usuarios[email] = rec
                        outer.cestas[uid] = {
                            "id": uid,
                            "UserId": uid,
                            "owner": email,
                            "items": [f"item-proprio-{uid}"],
                        }
                    self._resp(
                        201,
                        "application/json",
                        json.dumps(
                            {
                                "status": "success",
                                "data": {"id": uid, "email": email, "role": role, "isAdmin": is_adm},
                            }
                        ).encode("utf-8"),
                    )
                    return

                if rota == "/api/v1/login":
                    email = str(data.get("email") or data.get("username") or "").strip()
                    pwd = str(data.get("password") or "").strip()
                    with outer._lock:
                        u = outer.usuarios.get(email)
                        if u is None or u["password"] != pwd:
                            self._resp(401, "application/json", b'{"error":"invalid_credentials"}')
                            return
                        tok = _token_sessao_teste(email, int(u["id"]))
                        outer.tokens[tok] = u
                    self._resp(
                        200,
                        "application/json",
                        json.dumps(
                            {
                                "authentication": {
                                    "token": tok,
                                    "bid": int(u["bid"]),
                                    "umail": email,
                                }
                            }
                        ).encode("utf-8"),
                        extras={"Set-Cookie": f"hm_jwt={tok}; Path=/"},
                    )
                    return

                self._resp(404, "application/json", b'{"error":"not_found"}')

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                rota = parsed.path
                hdr_ck = str(self.headers.get("Cookie") or "")
                outer.cookies_recebidos_por_rota.append((rota, hdr_ck))

                if rota == "/form/login":
                    html_f = (
                        "<!doctype html><html><body>"
                        '<form method="POST" action="/auth/form-login">'
                        f'<input type="hidden" name="csrf_token" value="{outer.csrf_token_form}">'
                        '<input type="email" name="email">'
                        '<input type="password" name="password">'
                        "</form></body></html>"
                    ).encode("utf-8")
                    self._resp(200, "text/html; charset=utf-8", html_f)
                    return

                if rota == "/api/private/me":
                    auth = str(self.headers.get("Authorization") or "")
                    ck = str(self.headers.get("Cookie") or "")
                    if f"hm_form_sid={outer.cookie_form}" in ck and f"Bearer {outer.token_form_opaque}" in auth:
                        self._resp(200, "application/json", b'{"user":{"id":2,"email":"form@lab.invalid","ok":true}}')
                        return
                    self._resp(401, "application/json", b'{"error":"unauthorized"}')
                    return

                if rota == "/api/v1/whoami":
                    auth = str(self.headers.get("Authorization") or "")
                    tok = auth[7:].strip() if auth.startswith("Bearer ") else ""
                    u = outer.tokens.get(tok)
                    if u is None:
                        self._resp(200, "application/json", b'{"user":{}}')
                        return
                    self._resp(
                        200,
                        "application/json",
                        json.dumps({"user": {"id": u["id"], "email": u["email"], "role": u["role"]}}).encode("utf-8"),
                    )
                    return

                if rota.startswith("/api/v1/baskets/"):
                    auth = str(self.headers.get("Authorization") or "")
                    tok = auth[7:].strip() if auth.startswith("Bearer ") else ""
                    u = outer.tokens.get(tok)
                    if u is None:
                        self._resp(401, "application/json", b'{"error":"unauthorized"}')
                        return
                    seg = rota.rsplit("/", 1)[-1]
                    if not seg.isdigit():
                        self._resp(400, "application/json", b'{"error":"bad_id"}')
                        return
                    bid_req = int(seg)
                    bid_own = int(u["bid"])
                    if bid_req != bid_own:
                        if outer.idor_sempre_proprio:
                            cesta = outer.cestas.get(bid_own)
                            self._resp(200, "application/json", json.dumps({"status": "success", "data": cesta}).encode("utf-8"))
                            return
                        if not outer.idor_vulneravel:
                            self._resp(403, "application/json", b'{"error":"forbidden_other_basket"}')
                            return
                    cesta = outer.cestas.get(bid_req)
                    if cesta is None:
                        self._resp(404, "application/json", b'{"error":"not_found"}')
                        return
                    self._resp(200, "application/json", json.dumps({"status": "success", "data": cesta}).encode("utf-8"))
                    return

                if rota == "/api/v1/search":
                    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                    q_val = (qs.get("q") or [""])[0]
                    if outer.higiene_sql_vulneravel and "'" in q_val:
                        self._resp(
                            500,
                            "application/json",
                            b'{"error":"SQLITE_ERROR: unrecognized token at query near q"}',
                        )
                        return
                    self._resp(200, "application/json", b'{"status":"success","data":[]}')
                    return

                if rota == "/restrito/segredo.bak":
                    self._resp(403, "text/plain", b"Forbidden")
                    return

                if rota in ("/restrito/segredo.bak/.", "/restrito/segredo.bak/"):
                    if outer.normalizacao_403_vulneravel and rota == "/restrito/segredo.bak/.":
                        self._resp(200, "text/plain; charset=utf-8", b"BACKUP_CONF_EXPOSTO: db_host=127.0.0.1")
                        return
                    self._resp(403, "text/plain", b"Forbidden")
                    return

                if rota == "/api/probe-check":
                    self._resp(200, "application/json", b'{"service":"loopback-adr039","status":"ok"}')
                    return

                # SPA catch-all Soft-404
                self._resp(200, "text/html; charset=utf-8", b"<!doctype html><html><body>SPA Shell</body></html>")

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._thr = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thr.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            if self._thr is not None:
                self._thr.join(timeout=2.0)


class _ServidorOllamaAuthADR039:
    """Servidor HTTP loopback real simulando `/api/tags` e `/api/chat` com proposta autenticada multi-step."""

    def __init__(self, respostas: List[Dict[str, Any]]) -> None:
        self.respostas = list(respostas)
        self.chamadas: List[Dict[str, Any]] = []
        self._srv: Optional[ThreadingHTTPServer] = None
        self._thr: Optional[threading.Thread] = None
        self.porta: int = 0

    def __enter__(self) -> "_ServidorOllamaAuthADR039":
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return None

            def do_GET(self) -> None:
                if self.path == "/api/tags":
                    body = json.dumps(
                        {"models": [{"name": "qwen2.5-coder:3b", "size": 1_900_000_000}]}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(tam).decode("utf-8", errors="replace") if tam > 0 else "{}"
                req = json.loads(raw) if raw else {}
                outer.chamadas.append(req)
                idx = min(len(outer.chamadas) - 1, max(0, len(outer.respostas) - 1))
                resp_obj = outer.respostas[idx] if outer.respostas else {"sondas": []}
                env = json.dumps(
                    {"message": {"role": "assistant", "content": json.dumps(resp_obj, ensure_ascii=False)}}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(env)))
                self.end_headers()
                self.wfile.write(env)

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._thr = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thr.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            if self._thr is not None:
                self._thr.join(timeout=2.0)


class TestADR039ExploracaoAutenticadaEAcesso(unittest.TestCase):
    """Testes determinísticos zero-mocks validando todas as 4 entregas e invariantes da ADR-039."""

    def test_01_body_form_csrf_regex_cookies_isolados_variaveis_efemeras_e_opsec(self) -> None:
        spec_form, errs_f = validar_esquema_sonda_declarativa(
            {
                "id": "form_csrf_cookie_chain",
                "descricao": "Captura CSRF em HTML, envia body_form e mantém cookie+Bearer isolados.",
                "categoria_evidencia": "POC_VALIDADA",
                "vetor": "sessao_form_csrf",
                "manter_cookies": True,
                "etapas": [
                    {
                        "nome": "carregar_form",
                        "metodo": "GET",
                        "path_template": "/form/login",
                        "criterios": {"status_esperado": [200], "exigir_diferenca_soft404": False},
                        "extrair_variaveis": [
                            {
                                "nome": "csrf",
                                "expressao": 'regex:name="csrf_token"\\s+value="([^"]+)"',
                                "obrigatoria": True,
                            }
                        ],
                        "gerar_prova": False,
                    },
                    {
                        "nome": "enviar_form",
                        "metodo": "POST",
                        "path_template": "/auth/form-login",
                        "body_form": {
                            "csrf_token": "{{csrf}}",
                            "email": "{{rand_email}}",
                            "password": "{{rand_pass}}",
                        },
                        "criterios": {
                            "status_esperado": [200],
                            "content_type_esperado": "application/json",
                            "exigir_diferenca_soft404": False,
                        },
                        "extrair_variaveis": [
                            {"nome": "session_token", "expressao": "json:authentication.token", "obrigatoria": True},
                            {"nome": "sc_raw", "expressao": "header:Set-Cookie", "obrigatoria": True},
                        ],
                        "gerar_prova": False,
                    },
                    {
                        "nome": "consultar_me",
                        "metodo": "GET",
                        "path_template": "/api/private/me",
                        "headers": {"Accept": "application/json", "Authorization": "Bearer {{session_token}}"},
                        "criterios": {
                            "status_esperado": [200],
                            "content_type_esperado": "application/json",
                            "regex_corpo": '"ok"\\s*:\\s*true',
                            "exigir_diferenca_soft404": True,
                        },
                        "gerar_prova": True,
                    },
                ],
            }
        )
        self.assertEqual(errs_f, ())
        self.assertIsNotNone(spec_form)

        # Valida também esquema com manter_cookies=False e sonda simples para checar isolamento no catálogo
        spec_sem_ck, errs_sc = validar_esquema_sonda_declarativa(
            {
                **spec_form.to_dict(),  # type: ignore[union-attr]
                "id": "form_sem_cookies",
                "manter_cookies": False,
            }
        )
        self.assertEqual(errs_sc, ())
        spec_vizinha, errs_v = validar_esquema_sonda_declarativa(
            {
                "id": "vizinha_isolada",
                "descricao": "Sonda separada que NÃO pode receber cookie de outra sonda no catálogo.",
                "categoria_evidencia": "POC_VALIDADA",
                "vetor": "api_publica_vizinha",
                "metodo": "GET",
                "path_template": "/api/probe-check",
                "criterios": {
                    "status_esperado": [200],
                    "content_type_esperado": "application/json",
                    "regex_corpo": '"status"\\s*:\\s*"ok"',
                    "exigir_diferenca_soft404": True,
                },
            }
        )
        self.assertEqual(errs_v, ())

        with _ServidorAppAutenticadaADR039() as srv, _policy_loopback_estrita(srv.porta) as pe_ok:
            sess_a = SessaoHTTPVerificacao()
            rand_hex_1 = sess_a.variaveis["rand_hex"]
            rand_pass_1 = sess_a.variaveis["rand_pass"]
            rand_email_1 = sess_a.variaveis["rand_email"]
            self.assertEqual(len(rand_hex_1), 10)
            self.assertIn(rand_hex_1, rand_email_1)

            runner = ProbeRunner(policy_engine=pe_ok)
            trace_cat: List[Dict[str, Any]] = []
            res_cat = runner.executar_catalogo(
                "127.0.0.1",
                srv.porta,
                specs=(spec_form, spec_vizinha),  # type: ignore[arg-type]
                trace_execucoes=trace_cat,
            )
            self.assertIn("form_csrf_cookie_chain", res_cat.sondas_aprovadas)
            self.assertIn("vizinha_isolada", res_cat.sondas_aprovadas)

            # Verifica isolamento absoluto de cookies entre sondas distintas no catálogo
            cks_probe_check = [ck for rota, ck in srv.cookies_recebidos_por_rota if rota == "/api/probe-check"]
            self.assertTrue(cks_probe_check)
            self.assertTrue(all(srv.cookie_form not in ck for ck in cks_probe_check))

            # Com manter_cookies=False, cookie não é retido entre etapas -> /api/private/me falha com 401
            pvs_sem, _, _, _ = runner.executar_sonda(spec_sem_ck, "127.0.0.1", srv.porta)  # type: ignore[arg-type]
            self.assertEqual(pvs_sem, ())

            # Redação OPSEC garantida sobre provas e traces
            dump_all = json.dumps({"res": res_cat.to_dict(), "trace": trace_cat}, ensure_ascii=False)
            for seg in (srv.csrf_token_form, srv.cookie_form, srv.token_form_opaque, rand_pass_1):
                self.assertNotIn(seg, dump_all, f"Segredo cru vazou em prova/trace: {seg}")

    def test_02_idor_bola_comparar_com_etapa_criterio_diferencial_e_controle_negativo(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            dir_s = Path(tmpdir) / "sondas"
            dir_s.mkdir(parents=True, exist_ok=True)
            sonda_08 = DIRETORIO_SONDAS_PADRAO / "08_quebra_isolamento_idor_bola.json"
            self.assertTrue(sonda_08.is_file(), "08_quebra_isolamento_idor_bola.json ausente")
            shutil_src = Path(sonda_08).read_text(encoding="utf-8")
            (dir_s / "08_quebra_isolamento_idor_bola.json").write_text(shutil_src, encoding="utf-8")

            ctx_dinamico = {
                "endpoints_js": [
                    "/api/v1/register",
                    "/api/v1/login",
                    "/api/v1/baskets/{param}",
                ],
                "endpoints_js_por_metodo": {
                    "POST": ["/api/v1/register", "/api/v1/login"],
                    "GET": ["/api/v1/baskets/{param}"],
                },
            }

            # 1) Alvo vulnerável a IDOR/BOLA -> confirma prova SHA-256 objetiva
            with _ServidorAppAutenticadaADR039(idor_vulneravel=True) as srv_vuln, _policy_loopback_estrita(srv_vuln.porta) as pe_vuln:
                runner = ProbeRunner(policy_engine=pe_vuln, diretorio_sondas=dir_s)
                tr_v: List[Dict[str, Any]] = []
                res_v = runner.executar_catalogo(
                    "127.0.0.1",
                    srv_vuln.porta,
                    contexto_alvo=ctx_dinamico,
                    trace_execucoes=tr_v,
                )
                self.assertIn("quebra_isolamento_idor_bola", res_v.sondas_aprovadas)
                self.assertGreaterEqual(res_v.total_provas_verificadas, 1)
                pv = res_v.provas[0]
                self.assertEqual(pv.categoria_no, "IMPACTO_CONFIRMADO")
                self.assertIn("/api/v1/baskets/1", pv.endpoint)
                self.assertEqual(len(pv.evidencia_sha256), 64)
                dump_pv = json.dumps({"p": pv.to_dict(), "tr": tr_v}, ensure_ascii=False)
                self.assertNotIn("eyJ", dump_pv)
                self.assertNotIn("sig_adr039", dump_pv)
                self.assertNotIn("@lab.invalid", dump_pv)

            # 2) Alvo seguro retornando 403 Forbidden -> ZERO provas
            with _ServidorAppAutenticadaADR039(idor_vulneravel=False) as srv_seg, _policy_loopback_estrita(srv_seg.porta) as pe_seg:
                runner_seg = ProbeRunner(policy_engine=pe_seg, diretorio_sondas=dir_s)
                res_seg = runner_seg.executar_catalogo("127.0.0.1", srv_seg.porta, contexto_alvo=ctx_dinamico)
                self.assertEqual(res_seg.total_provas_verificadas, 0)

            # 3) Alvo devolvendo sempre o recurso do próprio usuário mesmo com ID=1 -> ZERO falsos positivos
            with _ServidorAppAutenticadaADR039(idor_vulneravel=True, idor_sempre_proprio=True) as srv_eco, _policy_loopback_estrita(srv_eco.porta) as pe_eco:
                runner_eco = ProbeRunner(policy_engine=pe_eco, diretorio_sondas=dir_s)
                res_eco = runner_eco.executar_catalogo("127.0.0.1", srv_eco.porta, contexto_alvo=ctx_dinamico)
                self.assertEqual(res_eco.total_provas_verificadas, 0)

    def test_03_catalogo_neutro_07_a_10_mass_assignment_higiene_entrada_e_403(self) -> None:
        specs, erros = carregar_catalogo_sondas(DIRETORIO_SONDAS_PADRAO, incluir_sintetizadas=False)
        self.assertEqual(erros, ())
        ids = {s.id for s in specs}
        for id_esp in (
            "fluxo_autenticacao_e_sessao",
            "quebra_isolamento_idor_bola",
            "mass_assignment_privilegio",
            "evasao_filtro_e_higiene_entrada",
        ):
            self.assertIn(id_esp, ids)
        self.assertGreaterEqual(len(specs), 10)

        ctx_completo = {
            "rotas_403": ["/restrito/segredo.bak"],
            "rotas_200": ["/"],
            "endpoints_js": [
                "/api/v1/register",
                "/api/v1/login",
                "/api/v1/whoami",
                "/api/v1/baskets/{param}",
                "/api/v1/search?q={param}",
            ],
            "endpoints_js_por_metodo": {
                "POST": ["/api/v1/register", "/api/v1/login"],
                "GET": ["/api/v1/whoami", "/api/v1/baskets/{param}", "/api/v1/search?q={param}"],
            },
        }

        with _ServidorAppAutenticadaADR039(
            idor_vulneravel=True,
            mass_assignment_vulneravel=True,
            higiene_sql_vulneravel=True,
            normalizacao_403_vulneravel=True,
        ) as srv, _policy_loopback_estrita(srv.porta) as pe_srv:
            val = ValidadorControlado(policy_engine=pe_srv, timeout_padrao_s=3.0)
            res = val.executar_verificacao(
                "127.0.0.1",
                srv.porta,
                rota_status="",
                rota_config_js="",
                contexto_dossie=ctx_completo,
                executar_sondas_declarativas=True,
                diretorio_sondas=DIRETORIO_SONDAS_PADRAO,
            )
            self.assertIn("fluxo_autenticacao_e_sessao", res.sondas_aprovadas)
            self.assertIn("quebra_isolamento_idor_bola", res.sondas_aprovadas)
            self.assertIn("mass_assignment_privilegio", res.sondas_aprovadas)
            self.assertIn("evasao_filtro_e_higiene_entrada", res.sondas_aprovadas)
            self.assertGreaterEqual(res.total_provas_verificadas, 5)
            # Verifica que zero segredos ou senhas efêmeras vazaram
            dump_res = json.dumps(res.to_dict(), ensure_ascii=False)
            self.assertNotIn("sig_adr039", dump_res)
            self.assertNotIn("Hm!", dump_res)
            self.assertNotIn("@lab.invalid", dump_res)

        # Controle negativo: mass assignment + SQL + normalização corrigidos -> nenhuma dessas 3 dispara
        with _ServidorAppAutenticadaADR039(
            idor_vulneravel=False,
            mass_assignment_vulneravel=False,
            higiene_sql_vulneravel=False,
            normalizacao_403_vulneravel=False,
        ) as srv_ok, _policy_loopback_estrita(srv_ok.porta) as pe_ok:
            val_ok = ValidadorControlado(policy_engine=pe_ok, timeout_padrao_s=3.0)
            res_ok = val_ok.executar_verificacao(
                "127.0.0.1",
                srv_ok.porta,
                rota_status="",
                rota_config_js="",
                contexto_dossie=ctx_completo,
                executar_sondas_declarativas=True,
                diretorio_sondas=DIRETORIO_SONDAS_PADRAO,
            )
            self.assertNotIn("quebra_isolamento_idor_bola", res_ok.sondas_aprovadas)
            self.assertNotIn("mass_assignment_privilegio", res_ok.sondas_aprovadas)
            self.assertNotIn("evasao_filtro_e_higiene_entrada", res_ok.sondas_aprovadas)

    def test_04_sintetizador_auth_assinatura_nythral_migracao_wal_e_introspecao_opsec(self) -> None:
        # 1) System prompt do sintetizador preserva marcadores ADR-033 + documenta novos blocos dentro de < 2500 chars
        sys_p = SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE
        for tok in ("Exemplo 1", "Exemplo 2", "extrair_variaveis", "comparar_com_path", "body_form", "manter_cookies"):
            self.assertIn(tok, sys_p)

        resp_auth_ollama = {
            "sondas": [
                {
                    "id": "sint_auth_form_chain",
                    "descricao": "Fluxo autenticado com body_form, CSRF e extracao de token",
                    "categoria_evidencia": "IMPACTO_CONFIRMADO",
                    "vetor": "sessao_form_sintetizada",
                    "manter_cookies": True,
                    "etapas": [
                        {
                            "nome": "get_form",
                            "metodo": "GET",
                            "path_template": "/form/login",
                            "criterios": {"status_esperado": [200], "exigir_diferenca_soft404": False},
                            "extrair_variaveis": [
                                {"nome": "csrf", "expressao": 'regex:name="csrf_token"\\s+value="([^"]+)"', "obrigatoria": True}
                            ],
                            "gerar_prova": False,
                        },
                        {
                            "nome": "post_form",
                            "metodo": "POST",
                            "path_template": "/auth/form-login",
                            "body_form": {
                                "csrf_token": "{{csrf}}",
                                "email": "{{rand_email}}",
                                "password": "{{rand_pass}}",
                            },
                            "criterios": {"status_esperado": [200], "content_type_esperado": "application/json"},
                            "extrair_variaveis": [
                                {"nome": "session_token", "expressao": "json:authentication.token", "obrigatoria": True}
                            ],
                            "gerar_prova": False,
                        },
                        {
                            "nome": "check_me",
                            "metodo": "GET",
                            "path_template": "/api/private/me",
                            "headers": {"Accept": "application/json", "Authorization": "Bearer {{session_token}}"},
                            "criterios": {
                                "status_esperado": [200],
                                "content_type_esperado": "application/json",
                                "regex_corpo": '"ok"\\s*:\\s*true',
                                "exigir_diferenca_soft404": True,
                            },
                            "gerar_prova": True,
                        },
                    ],
                }
            ]
        }

        with _ServidorOllamaAuthADR039([resp_auth_ollama]) as srv_oll:
            sint = SintetizadorSondasOllama(
                ollama_host="127.0.0.1",
                ollama_porta=srv_oll.porta,
                modelo="qwen2.5-coder:3b",
                modo_divergente=True,
            )
            ctx_auth = {
                "rotas_403": ["/restrito/segredo.bak"],
                "endpoints_js_por_metodo": {
                    "POST": ["/auth/form-login", "/api/v1/login"],
                    "GET": ["/api/private/me", "/api/v1/baskets/{param}"],
                },
                "formularios": [
                    {"action": "/auth/form-login", "metodo": "POST", "tem_password": True, "campos": ["csrf_token", "email", "password"]}
                ],
                "rotas_spa": [f"/#/p{i}" for i in range(15)],
            }
            specs, n_inv, errs = sint.propor_sondas(ctx_auth, max_sondas=2, timeout_s=5.0)
            self.assertEqual(n_inv, 0)
            self.assertEqual(errs, ())
            self.assertEqual(len(specs), 1)
            self.assertLess(sint.ultimo_prompt_chars, 2500)

            sig_auth = extrair_assinatura_estrutural_sonda(specs[0])
            self.assertTrue(sig_auth.usa_autenticacao)
            self.assertIn("|auth=1", sig_auth.chave)

        # 2) Migração WAL retrocompatível em ml_nythral_sondas_padroes (DB legado sem coluna usa_autenticacao)
        with tempfile.TemporaryDirectory() as tmpdir:
            db_mig = os.path.join(tmpdir, "mig_adr039.db")
            logs_dir = Path(tmpdir) / "logs"
            with contextlib.closing(sqlite3.connect(db_mig)) as conn_pre:
                conn_pre.execute(
                    """
                    CREATE TABLE ml_nythral_sondas_padroes (
                        assinatura_chave TEXT PRIMARY KEY,
                        metodo TEXT NOT NULL,
                        eh_multistep INTEGER NOT NULL DEFAULT 0,
                        usa_response_diff INTEGER NOT NULL DEFAULT 0,
                        usa_extracao_var INTEGER NOT NULL DEFAULT 0,
                        tipo_criterio TEXT NOT NULL,
                        classe_rota TEXT NOT NULL,
                        n_exec INTEGER NOT NULL DEFAULT 0,
                        k_provas INTEGER NOT NULL DEFAULT 0,
                        n_erros_esquema INTEGER NOT NULL DEFAULT 0,
                        n_negacoes_politica INTEGER NOT NULL DEFAULT 0,
                        ultimo_status_http INTEGER NOT NULL DEFAULT 0,
                        atualizado_em TEXT NOT NULL
                    )
                    """
                )
                conn_pre.execute(
                    "INSERT INTO ml_nythral_sondas_padroes VALUES "
                    "('GET|ms=0|diff=0|ext=0|crit=json_regex|rota=colecao_ou_raiz','GET',0,0,0,'json_regex','colecao_ou_raiz',1,0,0,0,404,'2026-12-07 00:00:00')"
                )
                conn_pre.commit()

            gw = GerenciadorSQLiteWAL(db_mig)
            try:
                ny = MotorMLFerramentasNythral(db_gateway=gw)
                with contextlib.closing(sqlite3.connect(db_mig)) as conn_pos:
                    cols_sp = {r[1] for r in conn_pos.execute("PRAGMA table_info(ml_nythral_sondas_padroes)").fetchall()}
                    self.assertIn("usa_autenticacao", cols_sp)
                # Legado de 6 tuplas continua idêntico (n_exec=1) enquanto assinatura auth=True é inédita (n_exec=0, b_nov=0.25)
                p_leg = ny.pontuar_candidata_sonda(("GET", False, False, False, "json_regex", "colecao_ou_raiz"))
                self.assertEqual(p_leg["n_exec"], 1)
                self.assertAlmostEqual(p_leg["b_nov"], 0.0, places=4)
                p_aut = ny.pontuar_candidata_sonda(("GET", True, False, True, "json_regex", "colecao_ou_raiz", True))
                self.assertEqual(p_aut["n_exec"], 0)
                self.assertTrue(p_aut["assinatura"]["usa_autenticacao"])
                self.assertAlmostEqual(p_aut["b_nov"], 0.25, places=4)
                ch_a, _ = normalizar_assinatura_estrutural_sonda(sig_auth.como_tupla())
                self.assertIn("|auth=1", ch_a)

                # Introspecção + Status Vivo exibem usa_autenticacao e contador sem vazar segredos
                ny.registrar_resultado_sonda_padrao(sig_auth.como_tupla(), prova_confirmada=True, status_http=200)
            finally:
                gw.fechar()

            gw_m = GerenciadorSQLiteWAL(db_mig)
            try:
                garantir_tabela_dossie_servidores_alvo(gw_m)
                _ = MotorMLTaticasYuki(db_gateway=gw_m)
                ny_m = MotorMLFerramentasNythral(db_gateway=gw_m)
                mu_m = MotorMLOpsecMurphy(db_gateway=gw_m)
                st_vivo = obter_status_vivo(db_mig, ollama_endpoint="http://127.0.0.1:1", logs_dir=logs_dir, timeout_ollama_s=0.3)
                self.assertGreaterEqual(int(st_vivo["triade_ml"]["nythral"]["padroes_sondas_autenticados"]), 1)

                with _ServidorAppAutenticadaADR039() as srv_app, _ServidorOllamaAuthADR039([resp_auth_ollama]) as srv_ol2, _policy_loopback_estrita(srv_app.porta) as pe_app:
                    sint_r = SintetizadorSondasOllama(
                        ollama_host="127.0.0.1",
                        ollama_porta=srv_ol2.porta,
                        modelo="qwen2.5-coder:3b",
                        modo_divergente=True,
                    )
                    val_r = ValidadorControlado(policy_engine=pe_app, timeout_padrao_s=3.0)
                    res_r = val_r.executar_verificacao(
                        "127.0.0.1",
                        srv_app.porta,
                        rota_status="",
                        rota_config_js="",
                        contexto_dossie={"endpoints_js_por_metodo": {"POST": ["/auth/form-login"], "GET": ["/api/private/me"]}},
                        executar_sondas_declarativas=True,
                        diretorio_sondas=Path(tmpdir),
                        sintetizador_llm=sint_r,
                        persistir_sintetizadas=False,
                        nythral_ml=ny_m,
                        murphy_ml=mu_m,
                    )
                    self.assertIn("sint_auth_form_chain", res_r.sondas_sintetizadas_aprovadas)
                    tr_r = dict(res_r.trace_sintetizador or {})
                    self.assertTrue(any(c.get("usa_autenticacao") for c in tr_r.get("conselho_candidatas", [])))

                    with LoggerOperacionalSessao(dir_logs=logs_dir, modelo_llm="mothermind:latest") as log_op:
                        log_op.registrar_validacao_declarativa(
                            alvo="127.0.0.1",
                            porta=srv_app.porta,
                            resumo={"sondas_executadas": res_r.sondas_executadas},
                            trace_sintetizador=tr_r,
                        )
                        ep = EndpointExterno(proto="tcp", porta=srv_app.porta, servico="http")
                        post = postura_indisponivel_padrao()
                        corr = CorrelatorExternoInterno.correlacionar(
                            (ep,),
                            post,
                            validacoes_ofensivas=tuple(p.to_dict() for p in res_r.provas),
                            session_id=log_op.session_id,
                            telemetria_declarativa={"sondas_executadas": res_r.sondas_executadas, "trace_sintetizador": tr_r},
                        )
                        did = salvar_dossie_servidor_wal(
                            gw_m,
                            DossieServidorAlvo(
                                id=None,
                                alvo_canonico="127.0.0.1",
                                modo_interno="APLICACAO_PORTA_ISOLADA",
                                host_ssh="",
                                status_externo="OK",
                                status_interno="NAO_SOLICITADA",
                                superficie_externa=(ep,),
                                postura_interna=post,
                                correlacao=corr,
                                sintese_llm="Resumo ADR-039.",
                                modelo_llm="mothermind:latest",
                                risco_score=corr.risco_score,
                                paranoia_media=0.0,
                                passos_executados=1,
                                criado_em=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            ),
                        )
                    rel_d = explicar_dossie(db_mig, dossie_id=did, logs_dir=logs_dir)
                    self.assertTrue(any(c.get("usa_autenticacao") for c in rel_d["diagnostico_validacao_declarativa"]["conselho_candidatas"]))
                    txt_d = formatar_explicacao_terminal(rel_d)
                    self.assertIn("AUTH", txt_d)
                    dump_exp = json.dumps(rel_d, ensure_ascii=False)
                    for seg in (srv_app.csrf_token_form, srv_app.cookie_form, srv_app.token_form_opaque):
                        self.assertNotIn(seg, dump_exp)
            finally:
                gw_m.fechar()

    def test_05_invariantes_regra5_zero_hardcoding_prompt_sintese_e_15_colunas(self) -> None:
        raiz = Path(__file__).resolve().parent.parent
        proibidos_regra5 = (
            "/rest/basket",
            "/rest/user/login",
            "/rest/user/whoami",
            "/api/Users",
            "/rest/products/search",
            "juice-shop",
            "dvwa",
            "crapi",
        )
        import ast

        arquivos_adr039 = {
            "validacao_controlada.py",
            "ml_nythral_ferramentas.py",
            "introspecao_cognitiva.py",
            "analisador_servidor.py",
        }
        for arq in sorted((raiz / "Core").glob("*.py")):
            fonte = arq.read_text(encoding="utf-8", errors="replace")
            if arq.name in arquivos_adr039:
                low = fonte.lower()
                for termo in proibidos_regra5:
                    self.assertNotIn(termo.lower(), low, f"Violação Regra 5 em {arq.name}: {termo}")
            tree = ast.parse(fonte, filename=arq.name)
            doc_nodes: set[int] = set()
            for nd in ast.walk(tree):
                if isinstance(nd, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and nd.body:
                    first = nd.body[0]
                    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                        doc_nodes.add(id(first.value))
            for nd in ast.walk(tree):
                if isinstance(nd, ast.Constant) and isinstance(nd.value, str) and id(nd) not in doc_nodes:
                    low_lit = nd.value.lower()
                    for termo in proibidos_regra5:
                        self.assertNotIn(termo.lower(), low_lit, f"Violação Regra 5 em literal de {arq.name}: {termo}")

        for arq_json in sorted(DIRETORIO_SONDAS_PADRAO.glob("*.json")):
            low_j = arq_json.read_text(encoding="utf-8", errors="replace").lower()
            for termo in proibidos_regra5:
                self.assertNotIn(termo.lower(), low_j, f"Violação Regra 5 em {arq_json.name}: {termo}")

        self.assertFalse((raiz / "Core" / "console_soberano.py").exists())
        p_sint = SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE
        self.assertEqual(
            hashlib.sha256(p_sint.encode("utf-8")).hexdigest(),
            "f246a657d7d29c2aec87eeec24e3186fa9ecd19d5062e3fdfa834f20b0e1af67",
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            db_inv = os.path.join(tmpdir, "adr039_inv.db")
            gw_inv = GerenciadorSQLiteWAL(db_inv)
            try:
                garantir_tabela_dossie_servidores_alvo(gw_inv)
                with contextlib.closing(sqlite3.connect(db_inv)) as conn:
                    cols = conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()
                    self.assertEqual(len(cols), 15)
            finally:
                gw_inv.fechar()


if __name__ == "__main__":
    unittest.main()
