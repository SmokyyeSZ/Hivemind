"""Testes dedicados zero-mocks da ADR-032 — Motor Declarativo HTTP/API, Síntese Ollama & Regra 5.

Cobre as 5 entregas da ADR-032 sobre servidores loopback HTTP reais (100% stdlib, zero mocks):
1. Presença formal da Regra 5 (Arquitetura Evolutiva & Dados-Como-Código) nas regras do projeto
   e integridade do catálogo declarativo `Core/sondas_declarativas/*.json`.
2. Coleta de chunks `<link rel="modulepreload">` (`chunk-*.js`) no crawler SPA e filtro de
   fallback `text/html` no acumulador do `curl` para `.js/.json/.map/.yml`.
3. `ProbeRunner` + `SessaoHTTPVerificacao` (cookies/Bearer/POST/PUT) + *Response Diff*
   (`comparar_com_path`), descarte Soft-404, redação OPSEC Regra 4 e governança `PolicyEngine`.
4. `SintetizadorSondasOllama` via servidor loopback `/api/chat`: validação estrita de esquema,
   rejeição de propostas inválidas, persistência apenas quando há evidência real e calibração
   de recompensa na Yuki e Nythral ML.
5. Promoção de `IMPACTO_VERIFICADO` em `ResultadoCorrelacao` + preservação de invariantes.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import threading
import unittest

from Core.analisador_servidor import (
    CERTEZA_IMPACTO_VERIFICADO,
    CorrelatorExternoInterno,
    EndpointExterno,
    postura_indisponivel_padrao,
)
from Core.analise_web_superficie import MODO_WEB_RAPIDA, analisar_superficie_web_alvo
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.coordenador_triade_ml import CoordenadorTriadeML
from Core.ml_murphy_opsec import MotorMLOpsecMurphy
from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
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
    validar_esquema_sonda_declarativa,
)
from mother import MotherMind


def _jwt_sintetico_teste() -> str:
    h = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    p = base64.urlsafe_b64encode(b'{"sub":"usr1","role":"tester"}').decode("ascii").rstrip("=")
    return f"{h}.{p}.assinatura_teste_123456"


@contextlib.contextmanager
def _policy_loopback_estrita(porta: int, ferramenta: str = "validador_ofensivo"):
    with tempfile.TemporaryDirectory() as tmpdir:
        gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "policy_adr032.db"))
        try:
            pe = PolicyEngine(gw)
            pe.criar_regra(
                nome=f"allow_loopback_adr032_{ferramenta}_{int(porta)}",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=("127.0.0.1",),
                portas=(int(porta),),
                ferramentas=(str(ferramenta),),
            )
            yield pe
        finally:
            gw.fechar()


class _ServidorAppModernaLoopback:
    """Servidor HTTP loopback real simulando SPA + modulepreload + API REST + Prometheus + Sessão."""

    def __init__(self) -> None:
        self.jwt_demo = _jwt_sintetico_teste()
        self.index_html = (
            "<!doctype html><html><head><title>App Moderna ADR-032</title>"
            '<link rel="modulepreload" href="/chunk-LazyBoard.js">'
            "</head><body><app-root></app-root>"
            '<script src="/main.js" type="module"></script>'
            "</body></html>"
        ).encode("utf-8")
        self.main_js = b"const baseApi = '/api/Items'; fetch('/api/Items');\n"
        self.chunk_js = (
            b"const lazyRoutes = [{ path: 'score-board' }, { path: 'vault-status' }];\n"
            b"fetch('/rest/admin/application-version');\n"
        )
        self.metrics_txt = (
            b"# HELP http_requests_total Total de requisicoes HTTP\n"
            b"# TYPE http_requests_total counter\n"
            b'http_requests_total{method="GET"} 42\n'
        )
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def _responder(
                self,
                status: int,
                ctype: str,
                corpo: bytes,
                extras: dict | None = None,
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
                tam = int(self.headers.get("Content-Length", "0") or 0)
                _ = self.rfile.read(tam) if tam > 0 else b""
                if self.path.split("?", 1)[0] == "/api/auth/session":
                    body = json.dumps({"status": "ok", "session": "ativa"}).encode("utf-8")
                    self._responder(
                        200,
                        "application/json",
                        body,
                        extras={"Set-Cookie": "hm_sid=sessao_demo_99; Path=/"},
                    )
                    return
                self._responder(404, "application/json", b'{"erro":"nao_encontrado"}')

            def do_GET(self) -> None:
                rota = self.path.split("?", 1)[0]
                if rota == "/main.js":
                    self._responder(200, "application/javascript; charset=utf-8", outer.main_js)
                elif rota == "/chunk-LazyBoard.js":
                    self._responder(200, "application/javascript; charset=utf-8", outer.chunk_js)
                elif rota == "/metrics":
                    self._responder(200, "text/plain; version=0.0.4", outer.metrics_txt)
                elif rota == "/api/Items":
                    self._responder(200, "application/json", b'{"status":"success","data":[{"id":1,"name":"Juice"}]}')
                elif rota == "/rest/admin/application-version":
                    self._responder(200, "application/json", b'{"version":"17.1.0-demo"}')
                elif rota == "/api/profile/1":
                    ck = str(self.headers.get("Cookie", ""))
                    if "hm_sid=sessao_demo_99" not in ck:
                        self._responder(401, "application/json", b'{"erro":"sem_sessao"}')
                        return
                    corpo_p1 = json.dumps(
                        {"id": 1, "usuario": "alice", "token": outer.jwt_demo}
                    ).encode("utf-8")
                    self._responder(200, "application/json", corpo_p1)
                elif rota == "/api/profile/2":
                    ck = str(self.headers.get("Cookie", ""))
                    if "hm_sid=sessao_demo_99" not in ck:
                        self._responder(401, "application/json", b'{"erro":"sem_sessao"}')
                        return
                    corpo_p2 = json.dumps(
                        {"id": 2, "usuario": "bob", "departamento": "engenharia"}
                    ).encode("utf-8")
                    self._responder(200, "application/json", corpo_p2)
                elif rota == "/":
                    self._responder(
                        200,
                        "text/html; charset=utf-8",
                        outer.index_html,
                        extras={"Set-Cookie": "ui_pref=dark; Path=/"},
                    )
                else:
                    # Catch-all SPA Soft-404
                    self._responder(200, "text/html; charset=utf-8", outer.index_html)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorAppModernaLoopback":
        self._th.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._th.join(timeout=2.0)


class _ServidorOllamaSinteseLoopback:
    """Servidor HTTP loopback real no protocolo `/api/chat` do Ollama para validar síntese JSON."""

    def __init__(self, payload_sondas: dict) -> None:
        self.payload_sondas = payload_sondas
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                _ = self.rfile.read(tam) if tam > 0 else b""
                resp_obj = {
                    "model": "qwen2.5-coder:3b",
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(outer.payload_sondas, ensure_ascii=False),
                    },
                    "done": True,
                }
                raw = json.dumps(resp_obj, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorOllamaSinteseLoopback":
        self._th.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._th.join(timeout=2.0)


class TestADR032MotorDeclarativoERegra5(unittest.TestCase):
    """Cobertura integral zero-mocks das 5 entregas da ADR-032."""

    def test_01_regra5_formalizada_e_catalogo_declarativo_valido(self) -> None:
        raiz = Path(__file__).resolve().parent.parent
        regras_txt = (raiz / ".ufu_project_rules.md").read_text(encoding="utf-8")
        proto_txt = (raiz / "docs" / "pipeline" / "PROTOCOLO.md").read_text(encoding="utf-8")

        for doc_txt in (regras_txt, proto_txt):
            self.assertIn("Regra 5", doc_txt)
            self.assertIn("Dados-Como-Código", doc_txt)
            self.assertIn("Zero Engessamento", doc_txt)
            self.assertIn("Core/sondas_declarativas/*.json", doc_txt)
            self.assertIn("Ollama", doc_txt)

        specs, erros = carregar_catalogo_sondas(DIRETORIO_SONDAS_PADRAO, incluir_sintetizadas=False)
        self.assertEqual(erros, ())
        self.assertGreaterEqual(len(specs), 3)
        ids = {s.id for s in specs}
        self.assertIn("prometheus_metrics_exposicao", ids)
        self.assertIn("api_rest_json_publica", ids)
        self.assertIn("cookies_sessao_inseguros", ids)

    def test_02_modulepreload_chunks_e_filtro_html_curl(self) -> None:
        with _ServidorAppModernaLoopback() as srv:
            with _policy_loopback_estrita(srv.porta, ferramenta="web_sonda") as pe_web:
                resumo = analisar_superficie_web_alvo(
                    "127.0.0.1",
                    porta=srv.porta,
                    usar_tls=False,
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_web,
                    timeout_s=2.0,
                )
                self.assertIn("/chunk-LazyBoard.js", resumo.scripts_js)
                fp = resumo.fluxo_profundo
                self.assertIsInstance(fp, dict)
                rotas_spa = set(fp.get("rotas_spa", ()))
                rotas_js = {e["rota"].split("?", 1)[0] for e in fp.get("endpoints_js", ())}
                self.assertIn("/#/score-board", rotas_spa)
                self.assertIn("/#/vault-status", rotas_spa)
                self.assertIn("/rest/admin/application-version", rotas_js)
                self.assertIn("/api/Items", rotas_js)

        # Filtro anti-fallback HTML no acumulador do curl para .js/.json/.map/.yml
        stdout_spa_html = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/html; charset=UTF-8\r\n"
            "Content-Length: 210\r\n\r\n"
            "<!doctype html><html><head><title>SPA</title></head><body></body></html>"
        )
        for ext_falso in ("/static/app.js", "/config.json", "/main.js.map", "/swagger.yml"):
            mapa_c: dict = {}
            ProcessadorSoberanoMotherMind._acumular_endpoints_externos(
                mapa_c,
                "curl",
                stdout_spa_html,
                porta_hint=3000,
                args_exec=("-s", "-i", f"http://127.0.0.1:3000{ext_falso}"),
            )
            ep_c = mapa_c.get(("tcp", 3000))
            self.assertIsNotNone(ep_c)
            self.assertNotIn(ext_falso, ep_c.rotas_web_descobertas)

        # Retorno application/json real deve continuar sendo registrado normalmente
        stdout_json_real = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n\r\n"
            '{"openapi":"3.0.1"}'
        )
        mapa_ok: dict = {}
        ProcessadorSoberanoMotherMind._acumular_endpoints_externos(
            mapa_ok,
            "curl",
            stdout_json_real,
            porta_hint=3000,
            args_exec=("-s", "-i", "http://127.0.0.1:3000/openapi.json"),
        )
        self.assertIn("/openapi.json", mapa_ok[("tcp", 3000)].rotas_web_descobertas)

    def test_03_probe_runner_sessao_response_diff_soft404_e_opsec(self) -> None:
        with _ServidorAppModernaLoopback() as srv, _policy_loopback_estrita(srv.porta) as pe_ok:
            runner = ProbeRunner(policy_engine=pe_ok, diretorio_sondas=DIRETORIO_SONDAS_PADRAO)
            ctx_app = {
                "endpoints_js": ["/api/Items", "/rest/admin/application-version"],
                "rotas_descobertas": ["/metrics", "/"],
            }
            res_cat = runner.executar_catalogo(
                "127.0.0.1",
                srv.porta,
                contexto_alvo=ctx_app,
            )
            self.assertTrue(res_cat.permitido_politica)
            self.assertGreaterEqual(res_cat.total_provas_verificadas, 3)
            self.assertIn("prometheus_metrics_exposicao", res_cat.sondas_aprovadas)
            self.assertIn("api_rest_json_publica", res_cat.sondas_aprovadas)
            self.assertIn("cookies_sessao_inseguros", res_cat.sondas_aprovadas)

            # Sessão stateful (POST login -> recebe Set-Cookie) + Response Diff (/api/profile/1 vs /2)
            sess = SessaoHTTPVerificacao()
            st_l, _, _, _, _, err_l = sess.requisitar(
                "127.0.0.1",
                srv.porta,
                "POST",
                "/api/auth/session",
                body_json={"acao": "iniciar"},
            )
            self.assertIsNone(err_l)
            self.assertEqual(st_l, 200)
            self.assertEqual(sess.cookies.get("hm_sid"), "sessao_demo_99")

            spec_diff, errs_diff = validar_esquema_sonda_declarativa(
                {
                    "id": "diff_perfil_autenticado",
                    "descricao": "Valida divergencia estrutural entre dois perfis na sessao autenticada.",
                    "categoria_evidencia": "IMPACTO_CONFIRMADO",
                    "vetor": "response_diff_perfil",
                    "metodo": "GET",
                    "path_template": "/api/profile/{id}",
                    "criterios": {
                        "status_esperado": [200],
                        "content_type_esperado": "application/json",
                        "comparar_com_path": "/api/profile/2",
                        "diff_esperado": "DIFERENTE",
                        "exigir_diferenca_soft404": True,
                    },
                }
            )
            self.assertEqual(errs_diff, ())
            self.assertIsNotNone(spec_diff)
            pvs_diff, reqs_diff, _, errs_exec = runner.executar_sonda(
                spec_diff,
                "127.0.0.1",
                srv.porta,
                contexto_alvo={"variaveis": {"id": "1"}},
                sessao=sess,
            )
            self.assertEqual(errs_exec, ())
            self.assertEqual(reqs_diff, 2)
            self.assertEqual(len(pvs_diff), 1)
            self.assertTrue(pvs_diff[0].verificada)
            self.assertEqual(len(pvs_diff[0].evidencia_sha256), 64)
            self.assertIn("diff(A=/api/profile/1", pvs_diff[0].detalhe)
            # Regra 4 OPSEC: JWT bruto na resposta de /api/profile/1 jamais vaza na prova
            self.assertNotIn(srv.jwt_demo, json.dumps(pvs_diff[0].to_dict(), ensure_ascii=False))

            # Sonda contra rota Soft-404 inexistente deve ser descartada (0 provas)
            spec_s404, _ = validar_esquema_sonda_declarativa(
                {
                    "id": "checagem_soft404",
                    "descricao": "Nao deve aprovar catch-all SPA Soft-404.",
                    "metodo": "GET",
                    "path_template": "/rota-que-nao-existe-999",
                    "criterios": {
                        "status_esperado": [200],
                        "content_type_esperado": "text/html",
                        "exigir_diferenca_soft404": True,
                    },
                }
            )
            res_s404 = runner.executar_catalogo("127.0.0.1", srv.porta, specs=(spec_s404,))
            self.assertEqual(res_s404.total_provas_verificadas, 0)

            # PolicyEngine DENY bloqueia antes de qualquer requisição de rede
            with tempfile.TemporaryDirectory() as tmpdir:
                gw_pe = GerenciadorSQLiteWAL(os.path.join(tmpdir, "pe_deny.db"))
                try:
                    pe = PolicyEngine(gw_pe)
                    pe.criar_regra(
                        nome="bloquear_validacao_teste",
                        efeito="DENY",
                        escopo_alvos=("127.0.0.1",),
                        ferramentas=("validador_ofensivo",),
                    )
                    runner_deny = ProbeRunner(policy_engine=pe, diretorio_sondas=DIRETORIO_SONDAS_PADRAO)
                    res_deny = runner_deny.executar_catalogo("127.0.0.1", srv.porta, contexto_alvo=ctx_app)
                    self.assertFalse(res_deny.permitido_politica)
                    self.assertEqual(res_deny.requisicoes_realizadas, 0)
                    self.assertEqual(res_deny.total_provas_verificadas, 0)
                finally:
                    gw_pe.fechar()

    def test_04_sintetizador_ollama_schema_persistencia_e_recompensas_ml(self) -> None:
        # 4a. Validação estrita rejeita métodos proibidos, path traversal e regex inválida
        spec_bad, errs_bad = validar_esquema_sonda_declarativa(
            {
                "id": "x",
                "descricao": "",
                "metodo": "DELETE",
                "path_template": "/../etc/passwd",
                "criterios": {"regex_corpo": "[unclosed("},
            }
        )
        self.assertIsNone(spec_bad)
        self.assertGreaterEqual(len(errs_bad), 4)

        # 4b. Sintetizador consulta servidor Ollama loopback (1 proposta válida + 1 inválida)
        payload_ollama = {
            "sondas": [
                {
                    "id": "versao_aplicacao_rest_json",
                    "descricao": "Verifica exposicao de versao em /rest/admin/application-version.",
                    "categoria_evidencia": "POC_VALIDADA",
                    "vetor": "versao_rest_exposta",
                    "metodo": "GET",
                    "path_template": "/rest/admin/application-version",
                    "headers": {"Accept": "application/json"},
                    "criterios": {
                        "status_esperado": [200],
                        "content_type_esperado": "application/json",
                        "regex_corpo": "\"version\"\\s*:\\s*\"[0-9]",
                        "exigir_diferenca_soft404": True,
                    },
                },
                {
                    "id": "proposta_invalida_delete",
                    "descricao": "Invalida por metodo DELETE",
                    "metodo": "DELETE",
                    "path_template": "/api/Items",
                    "criterios": {"status_esperado": [200]},
                },
            ]
        }
        with _ServidorAppModernaLoopback() as app_srv, _ServidorOllamaSinteseLoopback(payload_ollama) as oll_srv:
            with tempfile.TemporaryDirectory() as tmpdir:
                dir_sondas_tmp = Path(tmpdir) / "sondas_tmp"
                shutil.copytree(DIRETORIO_SONDAS_PADRAO, dir_sondas_tmp)
                sint = SintetizadorSondasOllama(
                    ollama_host="127.0.0.1",
                    ollama_porta=oll_srv.porta,
                    modelo="qwen2.5-coder:3b",
                )
                gw_pol = GerenciadorSQLiteWAL(os.path.join(tmpdir, "policy_sint_adr032.db"))
                try:
                    pe_sint = PolicyEngine(gw_pol)
                    pe_sint.criar_regra(
                        nome=f"allow_loopback_sint_{app_srv.porta}",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(app_srv.porta,),
                        ferramentas=("validador_ofensivo",),
                    )
                    val = ValidadorControlado(policy_engine=pe_sint)
                    res_s = val.executar_verificacao(
                        "127.0.0.1",
                        app_srv.porta,
                        rota_status="",
                        rota_config_js="",
                        contexto_dossie={
                            "endpoints_js": ["/rest/admin/application-version"],
                            "rotas_descobertas": ["/metrics"],
                        },
                        executar_sondas_declarativas=True,
                        diretorio_sondas=dir_sondas_tmp,
                        sintetizador_llm=sint,
                        persistir_sintetizadas=True,
                    )
                finally:
                    gw_pol.fechar()
                self.assertEqual(res_s.esquemas_invalidos, 1)
                self.assertIn("versao_aplicacao_rest_json", res_s.sondas_aprovadas)
                self.assertIn("versao_aplicacao_rest_json", res_s.sondas_sintetizadas_salvas)
                arq_salvo = dir_sondas_tmp / "sintetizadas" / "versao_aplicacao_rest_json.json"
                self.assertTrue(arq_salvo.is_file())
                specs_rec, errs_rec = carregar_catalogo_sondas(dir_sondas_tmp, incluir_sintetizadas=True)
                self.assertEqual(errs_rec, ())
                self.assertIn("versao_aplicacao_rest_json", {s.id for s in specs_rec})

        # 4c. Calibração de recompensas Yuki & Nythral para sondas declarativas vs esquema inválido
        with tempfile.TemporaryDirectory() as tmpdir:
            gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "triade_adr032.db"))
            try:
                holder = type("_Holder", (), {})()
                holder.yuki = type("_Y", (), {"ml_taticas": MotorMLTaticasYuki(db_gateway=gw)})()
                holder.nythral = type("_N", (), {"ml_ferramentas": MotorMLFerramentasNythral(db_gateway=gw)})()
                holder.murphy = type("_M", (), {"ml_opsec": MotorMLOpsecMurphy(db_gateway=gw)})()
                coord = CoordenadorTriadeML(holder)
                est, ctx = coord.construir_estado_e_contexto(
                    alvo_missao="127.0.0.1",
                    mapa_endpoints_ext={},
                    porta_alvo_explicita=3000,
                )
                fb_decl_ok = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="validador_ofensivo",
                    args_usados=("--sonda", "prometheus_metrics_exposicao"),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=55.0,
                    provas_validacao_verificadas=1,
                    provas_declarativas_verificadas=1,
                )
                self.assertGreater(float(fb_decl_ok["r_yuki"]), 0.85)
                self.assertGreater(float(fb_decl_ok["r_nythral"]), 0.80)

                fb_esq_inv = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="validador_ofensivo",
                    args_usados=("--sonda", "invalida"),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=55.0,
                    provas_validacao_verificadas=0,
                    esquemas_invalidos=1,
                )
                self.assertEqual(float(fb_esq_inv["r_yuki"]), -0.22)
                self.assertEqual(float(fb_esq_inv["r_nythral"]), -0.25)
            finally:
                gw.fechar()

    def test_05_promocao_impacto_verificado_e_invariantes_adr032(self) -> None:
        with _ServidorAppModernaLoopback() as srv, _policy_loopback_estrita(srv.porta) as pe_ok:
            runner = ProbeRunner(policy_engine=pe_ok, diretorio_sondas=DIRETORIO_SONDAS_PADRAO)
            res_cat = runner.executar_catalogo(
                "127.0.0.1",
                srv.porta,
                contexto_alvo={"endpoints_js": ["/api/Items"], "rotas_descobertas": ["/metrics"]},
            )
            provas_dicts = tuple(p.to_dict() for p in res_cat.provas)
            self.assertGreaterEqual(len(provas_dicts), 2)

            ep = EndpointExterno(
                proto="tcp",
                porta=srv.porta,
                servico="http",
                achados_seguranca=(
                    "[HTTP-CSP-AUSENTE] CSP ausente",
                    "[WEB-METRICS-ABERTO] /metrics aberto",
                ),
            )
            postura = postura_indisponivel_padrao(
                modo_coleta="APLICACAO_PORTA_ISOLADA",
                status_coleta="NAO_SOLICITADA",
            )
            corr_sem = CorrelatorExternoInterno.correlacionar((ep,), postura)
            corr_com = CorrelatorExternoInterno.correlacionar((ep,), postura, validacoes_ofensivas=provas_dicts)

            self.assertEqual(corr_sem.resumo_certeza()[CERTEZA_IMPACTO_VERIFICADO], 0)
            self.assertGreaterEqual(corr_com.resumo_certeza()[CERTEZA_IMPACTO_VERIFICADO], 2)
            self.assertGreater(corr_com.score_impacto, corr_sem.score_impacto)
            self.assertGreater(corr_com.risco_score, corr_sem.risco_score)
            soma_f = round(min(1.0, max(0.0, sum(f[1] for f in corr_com.fatores_risco))), 4)
            self.assertAlmostEqual(corr_com.risco_score, soma_f, places=4)

        # Invariantes obrigatórias: system prompt byte-estático e 15 colunas em dossie_servidores_alvo
        with tempfile.TemporaryDirectory() as tmpdir:
            db_inv = os.path.join(tmpdir, "invariantes_adr032.db")
            mother = MotherMind(db_path=db_inv, silencioso=True)
            try:
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                prompt_sys = proc._construir_system_prompt_react(catalogo_compacto="")
                self.assertEqual(len(prompt_sys), 1666)
                self.assertEqual(
                    hashlib.sha256(prompt_sys.encode("utf-8")).hexdigest(),
                    "2d20aa393ec87176ae63ab3135b63d7a4e444f3f1570c22dd4d65a776dcbd2e4",
                )
                with contextlib.closing(sqlite3.connect(db_inv)) as conn:
                    cols = conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()
                    self.assertEqual(len(cols), 15)
            finally:
                mother.fechar()


if __name__ == "__main__":
    unittest.main()
