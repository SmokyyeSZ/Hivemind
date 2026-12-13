"""Testes dedicados zero-mocks da ADR-033 — Multi-Step ProbeRunner, Chunks Angular, Few-Shot Ollama & Dossiê Red Team.

Cobre as 4 entregas da ADR-033 sobre servidores loopback HTTP reais (100% stdlib, zero mocks):
1. Extração profunda de rotas SPA (incluindo backticks, `:param`, `routerLink`, filtro de wildcards)
   e métodos HTTP (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`) em bundles JS >256 KiB e chunks `modulepreload`/lazy.
2. Encadeamento multi-step no `ProbeRunner` (`extrair_variaveis` JSON/header/cookie/regex,
   interpolação `{{var}}`, redação OPSEC Regra 4 e receitas neutras `05` e `06`).
3. Síntese few-shot no `SintetizadorSondasOllama` via loopback `/api/chat` com 1 tentativa de
   autocorreção de esquema e deduplicação canônica em `persistir_sonda_sintetizada`.
4. Seção `Relatório Operacional & Reprodução (Red Team / Bug Bounty)` no dossiê Markdown
   (`Cadeia de Execução & Cobertura`, fichas `IMPACTO_VERIFICADO`, comando `curl` redigido OPSEC)
   e preservação de todos os invariantes obrigatórios.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from Core.analisador_servidor import (
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    EndpointExterno,
    formatar_dossie_obsidian_md,
    postura_indisponivel_padrao,
    sanitizar_comando_curl_opsec,
)
from Core.analise_web_superficie import MODO_WEB_RAPIDA, analisar_superficie_web_alvo
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import (
    DIRETORIO_SONDAS_PADRAO,
    ProbeRunner,
    ProvaValidacaoVerificada,
    SessaoHTTPVerificacao,
    SintetizadorSondasOllama,
    calcular_assinatura_canonica_sonda,
    carregar_catalogo_sondas,
    persistir_sonda_sintetizada,
    validar_esquema_sonda_declarativa,
)
from mother import MotherMind


def _jwt_teste_adr033() -> str:
    h = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    p = base64.urlsafe_b64encode(b'{"sub":"auditor42","role":"reviewer"}').decode("ascii").rstrip("=")
    return f"{h}.{p}.sig_demo_adr033_998877"


class _ServidorAngularMultiStepLoopback:
    """Servidor HTTP loopback real simulando SPA Angular (>256 KiB), chunks lazy e API multi-step."""

    def __init__(self) -> None:
        self.jwt_sessao = _jwt_teste_adr033()
        self.index_html = (
            "<!doctype html><html><head><title>App Angular ADR-033</title>"
            '<link rel="modulepreload" href="/chunk-AdminLazy.js">'
            "</head><body><app-root></app-root>"
            '<script src="/main.js" type="module"></script>'
            "</body></html>"
        ).encode("utf-8")
        # Padding > 270 KiB para garantir que não há truncamento em 256 KiB na leitura de bundles JS
        padding_js = "// pad\n" * 40_000
        self.main_js = (
            padding_js
            + "const routes = ["
            + "{path:`administration`,component:AdminCmp},"
            + "{path:`score-board`,component:BoardCmp},"
            + "{path:`address/edit/:addressId`,component:AddrCmp},"
            + "{path:'**',redirectTo:'/'}"
            + "];\n"
            + "const lazy = () => import('./orders.component-A1B2.js');\n"
            + "this.http.post(this.hostServer + `/rest/user/login`, payload);\n"
            + "this.http.put(this.hostServer + `/api/Orders/12`, data);\n"
            + "this.http.delete(`${this.hostServer}/api/Cards/${id}`);\n"
            + "fetch('/support/logs', { method: 'PATCH', body: '{}' });\n"
            + "const pubKey = '/encryptionkeys/jwt.pub';\n"
        ).encode("utf-8")
        self.chunk_admin_js = (
            b"const cfg = { routerLink: '/wallet-status', path: `audit-panel` };\n"
            b"this.http.get('/api/records');\n"
        )
        self.lazy_orders_js = (
            b"const sub = [{ path: `order-history` }];\n"
            b"this.http.post('/api/orders/checkout', {});\n"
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
                body_raw = self.rfile.read(tam) if tam > 0 else b""
                rota = self.path.split("?", 1)[0]
                if rota == "/api/session/init":
                    resp_obj = {
                        "status": "ok",
                        "authentication": {"token": outer.jwt_sessao, "user_id": 77},
                    }
                    self._responder(
                        200,
                        "application/json",
                        json.dumps(resp_obj).encode("utf-8"),
                        extras={
                            "Set-Cookie": "hm_session=cookie_secreto_xyz987; Path=/",
                            "X-Trace-Id": "trace-adr033-ok",
                        },
                    )
                    return
                if rota == "/api/private/echo":
                    auth = str(self.headers.get("Authorization", ""))
                    if auth == f"Bearer {outer.jwt_sessao}":
                        self._responder(
                            200,
                            "application/json",
                            json.dumps({"authenticated": True, "echo": json.loads(body_raw or b"{}")}).encode("utf-8"),
                        )
                        return
                    self._responder(401, "application/json", b'{"error":"unauthorized"}')
                    return
                self._responder(404, "application/json", b'{"error":"not_found"}')

            def do_GET(self) -> None:
                rota = self.path.split("?", 1)[0]
                if rota == "/":
                    self._responder(200, "text/html; charset=utf-8", outer.index_html)
                    return
                if rota == "/main.js":
                    self._responder(200, "application/javascript", outer.main_js)
                    return
                if rota == "/chunk-AdminLazy.js":
                    self._responder(200, "application/javascript", outer.chunk_admin_js)
                    return
                if rota == "/orders.component-A1B2.js":
                    self._responder(200, "application/javascript", outer.lazy_orders_js)
                    return
                if rota == "/api/session/init":
                    resp_obj = {
                        "status": "ok",
                        "authentication": {"token": outer.jwt_sessao},
                    }
                    self._responder(200, "application/json", json.dumps(resp_obj).encode("utf-8"))
                    return
                if rota == "/api/private/profile":
                    auth = str(self.headers.get("Authorization", ""))
                    if auth == f"Bearer {outer.jwt_sessao}":
                        self._responder(
                            200,
                            "application/json",
                            json.dumps({"status": "ok", "profile": {"role": "reviewer", "email": "alice@example.org"}}).encode("utf-8"),
                        )
                        return
                    self._responder(401, "application/json", b'{"error":"unauthorized"}')
                    return
                if rota == "/api/records":
                    self._responder(
                        200,
                        "application/json",
                        json.dumps({"status": "success", "data": [{"id": 7, "name": "alpha"}]}).encode("utf-8"),
                    )
                    return
                if rota == "/api/records/7":
                    self._responder(
                        200,
                        "application/json",
                        json.dumps({"status": "success", "data": {"id": 7, "detail": "item_sete_unico"}}).encode("utf-8"),
                    )
                    return
                if rota == "/api/records/999999":
                    self._responder(404, "application/json", b'{"error":"record_not_found"}')
                    return
                # Catch-all SPA Soft-404
                self._responder(200, "text/html; charset=utf-8", outer.index_html)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._thr = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorAngularMultiStepLoopback":
        self._thr.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thr.join(timeout=3.0)


class _ServidorOllamaRetryLoopback:
    """Servidor loopback `/api/chat` que devolve esquema inválido na 1ª chamada e JSON válido no retry."""

    def __init__(self) -> None:
        self.chamadas: list[dict] = []
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(tam) if tam > 0 else b"{}"
                req_obj = json.loads(raw.decode("utf-8", errors="replace"))
                outer.chamadas.append(req_obj)

                if len(outer.chamadas) == 1:
                    # Resposta propositalmente inválida: método proibido + sem critério concreto além de status
                    conteudo = json.dumps(
                        {
                            "sondas": [
                                {
                                    "id": "sonda_ruim_1",
                                    "descricao": "Proposta com erro de esquema para acionar retry",
                                    "metodo": "TRACE",
                                    "path_template": "/api/records",
                                    "criterios": {"status_esperado": [200]},
                                }
                            ]
                        }
                    )
                else:
                    # Resposta corrigida após receber o erro exato de esquema
                    conteudo = json.dumps(
                        {
                            "sondas": [
                                {
                                    "id": "sonda_corrigida_retry",
                                    "descricao": "Valida colecao /api/records apos autocorrecao de esquema.",
                                    "categoria_evidencia": "POC_VALIDADA",
                                    "vetor": "api_records_publico",
                                    "metodo": "GET",
                                    "path_template": "/api/records",
                                    "headers": {"Accept": "application/json"},
                                    "criterios": {
                                        "status_esperado": [200],
                                        "content_type_esperado": "application/json",
                                        "regex_corpo": '"status"\\s*:\\s*"success"',
                                        "exigir_diferenca_soft404": True,
                                    },
                                }
                            ]
                        }
                    )

                envelope = json.dumps({"message": {"role": "assistant", "content": conteudo}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(envelope)))
                self.end_headers()
                self.wfile.write(envelope)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._thr = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorOllamaRetryLoopback":
        self._thr.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thr.join(timeout=3.0)


class TestADR033MultiStepChunksERelatorioRedTeam(unittest.TestCase):
    """Testes determinísticos zero-mocks validando as 4 entregas e invariantes da ADR-033."""

    def test_01_extracao_profunda_chunks_angular_rotas_spa_e_metodos_http(self) -> None:
        with _ServidorAngularMultiStepLoopback() as srv:
            with tempfile.TemporaryDirectory(prefix="hm_adr033_web_") as tmp_pe:
                gw_pe = GerenciadorSQLiteWAL(os.path.join(tmp_pe, "policy_adr033_web.db"))
                try:
                    pe_web = PolicyEngine(gw_pe)
                    pe_web.criar_regra(
                        nome=f"allow_web_adr033_{srv.porta}",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(srv.porta,),
                        ferramentas=("web_sonda",),
                    )
                    resumo = analisar_superficie_web_alvo(
                        "127.0.0.1",
                        porta=srv.porta,
                        usar_tls=False,
                        modo_web=MODO_WEB_RAPIDA,
                        policy_engine=pe_web,
                        timeout_s=3.0,
                    )
                finally:
                    gw_pe.fechar()
            fp = resumo.fluxo_profundo
            self.assertIsInstance(fp, dict)

            bundles = set(fp.get("bundles_js_analisados", ()))
            self.assertIn("/main.js", bundles)
            self.assertIn("/chunk-AdminLazy.js", bundles)
            self.assertIn("/orders.component-A1B2.js", bundles)

            rotas_spa = set(fp.get("rotas_spa", ()))
            self.assertIn("/#/administration", rotas_spa)
            self.assertIn("/#/score-board", rotas_spa)
            self.assertIn("/#/address/edit/:addressId", rotas_spa)
            self.assertIn("/#/audit-panel", rotas_spa)
            self.assertIn("/#/order-history", rotas_spa)
            self.assertNotIn("/#/**", rotas_spa)

            pares_ep = {
                (e["metodo_inferido"], e["rota"], e["origem_pagina"])
                for e in fp.get("endpoints_js", ())
            }
            self.assertIn(("POST", "/rest/user/login", "/main.js"), pares_ep)
            self.assertIn(("PUT", "/api/Orders/12", "/main.js"), pares_ep)
            self.assertIn(("DELETE", "/api/Cards/{param}", "/main.js"), pares_ep)
            self.assertIn(("PATCH", "/support/logs", "/main.js"), pares_ep)
            self.assertIn(("GET", "/encryptionkeys/jwt.pub", "/main.js"), pares_ep)
            self.assertIn(("GET", "/api/records", "/chunk-AdminLazy.js"), pares_ep)
            self.assertIn(("POST", "/api/orders/checkout", "/orders.component-A1B2.js"), pares_ep)

    def test_02_proberunner_multistep_variaveis_sessao_e_catalogo_neutro(self) -> None:
        with _ServidorAngularMultiStepLoopback() as srv:
            # 1) Fluxo multi-step com extrair_variaveis (JSON + header + cookie) e interpolação {{var}}
            spec_ms, errs_ms = validar_esquema_sonda_declarativa(
                {
                    "id": "multistep_sessao_echo",
                    "descricao": "Inicia sessao, extrai token/header/cookie e valida endpoint autenticado.",
                    "categoria_evidencia": "IMPACTO_CONFIRMADO",
                    "vetor": "sessao_autenticada_multistep",
                    "etapas": [
                        {
                            "nome": "iniciar_sessao",
                            "metodo": "POST",
                            "path_template": "/api/session/init",
                            "headers": {"Accept": "application/json"},
                            "body_json": {"scope": "readonly"},
                            "criterios": {"status_esperado": [200], "exigir_diferenca_soft404": False},
                            "extrair_variaveis": [
                                {"nome": "session_token", "fonte": "json", "expressao": "authentication.token", "obrigatoria": True},
                                {"nome": "trace_id", "fonte": "header", "expressao": "x-trace-id", "obrigatoria": True},
                                {"nome": "sid_cookie", "fonte": "cookie", "expressao": "hm_session", "obrigatoria": True},
                            ],
                            "gerar_prova": False,
                        },
                        {
                            "nome": "validar_echo_autenticado",
                            "metodo": "POST",
                            "path_template": "/api/private/echo",
                            "headers": {
                                "Accept": "application/json",
                                "Authorization": "Bearer {{session_token}}",
                                "X-Client-Trace": "{{trace_id}}",
                            },
                            "body_json": {"trace": "{{trace_id}}"},
                            "criterios": {
                                "status_esperado": [200],
                                "content_type_esperado": "application/json",
                                "regex_corpo": '"authenticated"\\s*:\\s*true',
                                "exigir_diferenca_soft404": True,
                            },
                            "gerar_prova": True,
                        },
                    ],
                }
            )
            self.assertEqual(errs_ms, ())
            self.assertIsNotNone(spec_ms)

            with tempfile.TemporaryDirectory() as tmpdir_pe:
                gw_pe = GerenciadorSQLiteWAL(os.path.join(tmpdir_pe, "policy_adr033.db"))
                try:
                    pe_ok = PolicyEngine(gw_pe)
                    pe_ok.criar_regra(
                        nome=f"allow_loopback_adr033_{srv.porta}",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(srv.porta,),
                        ferramentas=("validador_ofensivo",),
                    )
                    runner = ProbeRunner(policy_engine=pe_ok, diretorio_sondas=DIRETORIO_SONDAS_PADRAO)
                    sess = SessaoHTTPVerificacao()
                    provas, reqs, _, errs_exec = runner.executar_sonda(
                        spec_ms,
                        "127.0.0.1",
                        srv.porta,
                        sessao=sess,
                    )
                    self.assertEqual(errs_exec, ())
                    self.assertEqual(reqs, 2)
                    self.assertEqual(len(provas), 1)
                    pv = provas[0]
                    self.assertTrue(pv.verificada)
                    self.assertEqual(pv.metodo_http, "POST")
                    self.assertEqual(len(pv.etapas_executadas), 2)
                    # Regra 4 OPSEC: nenhum segredo cru pode vazar na prova nem na visão redigida da sessão
                    serializado = json.dumps(pv.to_dict(), ensure_ascii=False)
                    self.assertNotIn(srv.jwt_sessao, serializado)
                    self.assertNotIn("cookie_secreto_xyz987", serializado)
                    vars_red = sess.obter_variaveis_redigidas()
                    self.assertIn("REDIGIDO", vars_red["session_token"])
                    self.assertIn("REDIGIDO", vars_red["sid_cookie"])
                    self.assertEqual(vars_red["trace_id"], "trace-adr033-ok")

                    # 2) Executa receitas neutras do catálogo base (incluindo 05 e 06 multi-step)
                    res_cat = runner.executar_catalogo(
                        "127.0.0.1",
                        srv.porta,
                        contexto_alvo={
                            "endpoints_js": ["/api/records"],
                            "variaveis": {
                                "session_init_endpoint": "/api/session/init",
                                "auth_check_endpoint": "/api/private/profile",
                            },
                        },
                    )
                    self.assertIn("sessao_token_verificacao_autenticada", res_cat.sondas_aprovadas)
                    self.assertIn("comparacao_diferencial_recursos_api", res_cat.sondas_aprovadas)
                    for p_cat in res_cat.provas:
                        dump_p = json.dumps(p_cat.to_dict(), ensure_ascii=False)
                        self.assertNotIn(srv.jwt_sessao, dump_p)
                        self.assertNotIn("alice@example.org", dump_p)
                finally:
                    gw_pe.fechar()

    def test_03_sintetizador_ollama_fewshot_retry_schema_e_deduplicacao_canonica(self) -> None:
        # Verifica presença dos 2 exemplos few-shot no prompt do sintetizador
        self.assertIn("extrair_variaveis", SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE)
        self.assertIn("comparar_com_path", SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE)
        self.assertIn("Exemplo 1", SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE)
        self.assertIn("Exemplo 2", SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE)

        with _ServidorOllamaRetryLoopback() as srv_oll:
            sint = SintetizadorSondasOllama(
                ollama_host="127.0.0.1",
                ollama_porta=srv_oll.porta,
                modelo="qwen2.5-coder:3b",
            )
            specs, n_inv, errs = sint.propor_sondas(
                {
                    "rotas_200": ["/", "/api/records"],
                    "rotas_403": ["/admin"],
                    "endpoints_js_por_metodo": {"GET": ["/api/records"], "POST": ["/rest/user/login"]},
                    "rotas_spa": ["/#/administration", "/#/score-board"],
                },
                ids_existentes=["prometheus_metrics_exposicao"],
                timeout_s=5.0,
            )
            self.assertEqual(len(srv_oll.chamadas), 2)
            self.assertEqual(sint.ultimas_tentativas_autocorrecao, 1)
            self.assertEqual(len(specs), 1)
            self.assertEqual(n_inv, 0)
            self.assertEqual(errs, ())
            self.assertEqual(specs[0].id, "sonda_corrigida_retry")
            # Confirma que a mensagem de erro exata da 1ª tentativa foi enviada no retry
            msgs_retry = srv_oll.chamadas[1].get("messages", [])
            txt_retry = "\n".join(str(m.get("content", "")) for m in msgs_retry)
            self.assertIn("metodo nao permitido", txt_retry)

            # Testa deduplicação canônica em persistir_sonda_sintetizada
            with tempfile.TemporaryDirectory() as tmpdir:
                raiz_tmp = Path(tmpdir)
                p1 = persistir_sonda_sintetizada(specs[0], diretorio=raiz_tmp)
                spec_dup, errs_dup = validar_esquema_sonda_declarativa(
                    {**specs[0].to_dict(), "id": "outro_nome_equivalente"}
                )
                self.assertEqual(errs_dup, ())
                self.assertIsNotNone(spec_dup)
                self.assertEqual(
                    calcular_assinatura_canonica_sonda(specs[0]),
                    calcular_assinatura_canonica_sonda(spec_dup),
                )
                p2 = persistir_sonda_sintetizada(spec_dup, diretorio=raiz_tmp)
                self.assertEqual(p1, p2)
                arquivos_sint = list((raiz_tmp / "sintetizadas").glob("*.json"))
                self.assertEqual(len(arquivos_sint), 1)

    def test_04_relatorio_dossie_redteam_bugbounty_cobertura_curl_e_redacao_opsec(self) -> None:
        jwt_raw = _jwt_teste_adr033()
        cmd_sujo = (
            f'curl -i -sS -X POST -H "Authorization: Bearer {jwt_raw}" '
            f'-H "Cookie: sid=segredo12345; theme=dark" '
            f'-d \'{{"password":"MinhaSenha99!","email":"vitima@empresa.com"}}\' '
            f'"http://127.0.0.1:3000/api/private/echo"'
        )
        cmd_limpo = sanitizar_comando_curl_opsec(cmd_sujo)
        self.assertNotIn(jwt_raw, cmd_limpo)
        self.assertNotIn("segredo12345", cmd_limpo)
        self.assertNotIn("MinhaSenha99!", cmd_limpo)
        self.assertNotIn("vitima@empresa.com", cmd_limpo)
        self.assertIn("[TOKEN_REDIGIDO]", cmd_limpo)
        self.assertIn("[COOKIE_REDIGIDO]", cmd_limpo)

        ep_web = EndpointExterno(
            proto="tcp",
            porta=3000,
            servico="http",
            versao="",
            banner="HTTP/1.1 200 OK",
            origem_ferramenta="operador_web",
            rotas_web_descobertas=("/", "/metrics", "/api/records"),
            superficie_web_resumo={
                "modo_execucao": "COMPLETA",
                "rotas_testadas": 42,
                "rotas_descobertas": [{"caminho": "/metrics", "status_http": 200, "categoria": "metricas_telemetria", "sensivel": True}],
                "fluxo_profundo": {
                    "paginas_analisadas": 15,
                    "bundles_js_analisados": ["/main.js", "/chunk-AdminLazy.js"],
                    "rotas_spa": ["/#/administration", "/#/score-board"],
                    "endpoints_js": [
                        {"rota": "/api/records", "metodo_inferido": "GET", "origem_pagina": "/main.js", "contexto": "http_client"},
                        {"rota": "/rest/user/login", "metodo_inferido": "POST", "origem_pagina": "/main.js", "contexto": "http_client"},
                        {"rota": "/api/Orders/1", "metodo_inferido": "PUT", "origem_pagina": "/main.js", "contexto": "http_client"},
                        {"rota": "/api/Cards/{param}", "metodo_inferido": "DELETE", "origem_pagina": "/main.js", "contexto": "http_client"},
                    ],
                },
            },
        )
        pv1 = ProvaValidacaoVerificada(
            prova_id="decl_aaa111222333",
            categoria_no="IMPACTO_CONFIRMADO",
            vetor="telemetria_prometheus_exposta",
            alvo="127.0.0.1",
            porta=3000,
            endpoint="/metrics",
            canary_redigido="# HELP app_requests_total",
            canary_sha256="a" * 64,
            evidencia_sha256="b" * 64,
            status_http=200,
            verificada=True,
            detalhe="[prometheus_metrics_exposicao] Exposicao de /metrics",
            coletado_em="2026-12-06 18:00:00",
            metodo_http="GET",
            headers_redigidos=(("Accept", "text/plain"),),
        )
        pv2 = ProvaValidacaoVerificada(
            prova_id="decl_ccc444555666",
            categoria_no="POC_VALIDADA",
            vetor="api_recurso_diferencial_publico",
            alvo="127.0.0.1",
            porta=3000,
            endpoint="/api/records/7",
            canary_redigido="diff(A=/api/records/7[200] vs B=/api/records/999999[404])",
            canary_sha256="c" * 64,
            evidencia_sha256="d" * 64,
            status_http=200,
            verificada=True,
            detalhe="[comparacao_diferencial_recursos_api] Multi-step diff",
            coletado_em="2026-12-06 18:00:01",
            metodo_http="GET",
            headers_redigidos=(("Authorization", "Bearer [TOKEN_REDIGIDO]"),),
            etapas_executadas=("1:GET /api/records [200]", "2:GET /api/records/7 [200] vs /api/records/999999 [404]"),
        )
        post = postura_indisponivel_padrao(modo_coleta="APLICACAO_PORTA_ISOLADA", status_coleta="NAO_SOLICITADA")
        corr = CorrelatorExternoInterno.correlacionar(
            (ep_web,),
            post,
            validacoes_ofensivas=(pv1.to_dict(), pv2.to_dict()),
            telemetria_declarativa={
                "sondas_executadas": 6,
                "sondas_aprovadas": ["prometheus_metrics_exposicao", "comparacao_diferencial_recursos_api"],
                "sondas_sintetizadas_salvas": ["sonda_corrigida_retry"],
            },
        )
        dossie = DossieServidorAlvo(
            id=46,
            alvo_canonico="127.0.0.1",
            modo_interno="APLICACAO_PORTA_ISOLADA",
            host_ssh="",
            status_externo="OK",
            status_interno="NAO_SOLICITADA",
            superficie_externa=(ep_web,),
            postura_interna=post,
            correlacao=corr,
            sintese_llm="Resumo teste ADR-033.",
            modelo_llm="LLM_LOCAL_OLLAMA_11434",
            risco_score=corr.risco_score,
            paranoia_media=0.0,
            passos_executados=5,
            criado_em="2026-12-06 18:00:05",
        )
        md = formatar_dossie_obsidian_md(dossie, incluir_grafo_mermaid=True)
        # Seções legadas preservadas
        self.assertIn("## Superfície Web Mapeada (WAHH 2e)", md)
        self.assertIn("## Validação Controlada & Impacto Verificado (Regra 4)", md)
        self.assertIn("## Grafo de Fluxo & Superfície de Ataque (Mermaid)", md)
        self.assertIn("## 3. Alertas de Hardening, Certeza & Fatores de Risco", md)
        self.assertIn("## 5. Síntese Executiva", md)
        # Nova seção Red Team / Bug Bounty
        self.assertIn("## Relatório Operacional & Reprodução (Red Team / Bug Bounty)", md)
        self.assertIn("### Cadeia de Execução & Cobertura", md)
        self.assertIn("**Bundles JS Analisados:** `2`", md)
        self.assertIn("**Rotas SPA Descobertas:** `2`", md)
        self.assertIn("GET=1, POST=1, PUT=1, DELETE=1, PATCH=0", md)
        self.assertIn("**Sondas Declarativas Executadas:** `6`", md)
        self.assertIn("**Receitas Sintetizadas via Ollama Local:** `1`", md)
        self.assertIn("### Fichas de Reprodução (`IMPACTO_VERIFICADO`)", md)
        self.assertIn("#### Achado V01 — `telemetria_prometheus_exposta` em `/metrics`", md)
        self.assertIn('curl -i -sS -X GET -H "Accept: text/plain" "http://127.0.0.1:3000/metrics"', md)
        self.assertIn("**Cadeia Multi-Step Executada:**", md)
        self.assertIn("**Impacto Técnico:**", md)
        self.assertIn("**Recomendação de Remediação:**", md)

    def test_05_invariantes_adr033_regra5_prompt_estatico_e_15_colunas(self) -> None:
        inst = object.__new__(ProcessadorSoberanoMotherMind)
        prompt_react = inst._construir_system_prompt_react()
        self.assertEqual(len(prompt_react), 1666)
        self.assertEqual(
            hashlib.sha256(prompt_react.encode("utf-8")).hexdigest(),
            "2d20aa393ec87176ae63ab3135b63d7a4e444f3f1570c22dd4d65a776dcbd2e4",
        )

        specs, erros = carregar_catalogo_sondas(DIRETORIO_SONDAS_PADRAO, incluir_sintetizadas=False)
        self.assertEqual(erros, ())
        self.assertGreaterEqual(len(specs), 6)
        ids_cat = {s.id for s in specs}
        self.assertIn("sessao_token_verificacao_autenticada", ids_cat)
        self.assertIn("comparacao_diferencial_recursos_api", ids_cat)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_tmp = os.path.join(tmpdir, "adr033_schema.db")
            mother = MotherMind(db_path=db_tmp, silencioso=True)
            try:
                with contextlib.closing(sqlite3.connect(db_tmp)) as conn:
                    cols = conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()
                    self.assertEqual(len(cols), 15)
            finally:
                mother.fechar()


if __name__ == "__main__":
    unittest.main()
