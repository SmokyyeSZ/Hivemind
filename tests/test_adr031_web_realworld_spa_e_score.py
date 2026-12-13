"""Testes dedicados zero-mocks da ADR-031 — Web Real-World & SPA/API Readiness.

Valida as 5 entregas cirúrgicas sobre servidores HTTP loopback reais (100% stdlib):
1. Regex da Murphy (`429=0`, `403=0`, `waf=False` sem falso positivo) e recompensa neutra/negativa
   para `validador_ofensivo` quando `provas_ok=0`.
2. Isolamento de escopo `host:porta` (modo aplicação/container sem `LOCAL_OS`, `nmap -sV -p <porta>`,
   e reconhecimento de portas HTTP comuns como `3000/tcp`).
3. Anti-Soft-404 SPA via 2 sondas inexistentes, validação de `Content-Type` em `.js`,
   compactação/deduplicação de rajadas `ffuf` e histórico ReAct.
4. Descoberta e download dinâmico de bundles `<script src>`, extração de rotas SPA + API REST,
   cabeçalhos customizados (`X-Recruiting`) e inspeção passiva redigida de JWT (`alg=none`/`HS256`).
5. Taxonomia explícita de certeza (`OBSERVACAO`, `EVIDENCIA_PASSIVA`, `IMPACTO_VERIFICADO`),
   score desacoplado sem saturação em `1.0000` e invariantes da ADR-031.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from Core.analisador_fluxo_web import AnalisadorFluxoWebPassivo, inspecionar_jwt_passivo
from Core.analisador_servidor import (
    CERTEZA_EVIDENCIA_PASSIVA,
    CERTEZA_IMPACTO_VERIFICADO,
    CERTEZA_OBSERVACAO,
    CorrelatorExternoInterno,
    EndpointExterno,
    classificar_certeza_achado,
    postura_indisponivel_padrao,
)
from Core.analise_web_superficie import (
    MODO_WEB_RAPIDA,
    analisar_superficie_web_alvo,
    calibrar_baseline_soft404,
)
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.coordenador_triade_ml import CoordenadorTriadeML
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.ml_murphy_opsec import MotorMLOpsecMurphy, extrair_sinais_deteccao_saida
from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
from Core.ml_yuki_taticas import MotorMLTaticasYuki
from mother import MotherMind


def _b64url_json(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _montar_jwt_teste(header: dict, payload: dict, sig: str = "sig_demo_1234567890") -> str:
    return f"{_b64url_json(header)}.{_b64url_json(payload)}.{sig}"


@contextlib.contextmanager
def _policy_loopback_estrita_adr031(porta: int, ferramentas: tuple[str, ...] = ("web_sonda",)):
    """PolicyEngine real em SQLite WAL temporário com regra ALLOW estrita de menor privilégio."""
    with tempfile.TemporaryDirectory(prefix="hm_adr031_pe_") as tmpdir:
        gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "policy_adr031.db"))
        try:
            pe = PolicyEngine(gw)
            pe.criar_regra(
                nome=f"allow_adr031_{int(porta)}",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=("127.0.0.1",),
                portas=(int(porta),),
                ferramentas=tuple(ferramentas),
            )
            yield pe
        finally:
            gw.fechar()


class _ServidorSPATeste:
    """Servidor HTTP loopback real simulando SPA moderna (catch-all HTML + bundle JS + headers)."""

    def __init__(self) -> None:
        self.jwt_hs256 = _montar_jwt_teste(
            {"alg": "HS256", "typ": "JWT"},
            {"email": "demo@example.test", "role": "customer"},
            "dummysigHS256abcdef",
        )
        self.jwt_none = _montar_jwt_teste(
            {"alg": "none", "typ": "JWT"},
            {"sub": "42", "admin": True},
            "",
        )
        self.index_html = (
            "<!doctype html><html><head><title>Demo SPA App</title></head>"
            "<body><app-root></app-root>"
            '<script src="/runtime.js"></script>'
            '<script src="/main.js"></script>'
            '<script src="/missing.js"></script>'
            "</body></html>"
        ).encode("utf-8")
        self.runtime_js = b"/* runtime loader */ window.__appBoot = true;\n"
        self.main_js = (
            "const cfg = { endpoint: '/rest/user/login', users: 'api/Users', ftp: '/ftp' };\n"
            "fetch('/rest/products/search?q=apple');\n"
            "const routes = [{ path: 'score-board' }, { path: 'administration' }];\n"
            "const linkHint = '/#/accounting';\n"
            f"const sampleSession = '{self.jwt_hs256}';\n"
            f"const unsignedDemo = '{self.jwt_none}';\n"
        ).encode("utf-8")
        self.rest_status_json = b'{"status":"ok","next":"/rest/admin/application-configuration"}'

        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                path_clean = self.path.split("?", 1)[0]
                if path_clean == "/main.js":
                    corpo = outer.main_js
                    ctype = "application/javascript; charset=utf-8"
                elif path_clean == "/runtime.js":
                    corpo = outer.runtime_js
                    ctype = "application/javascript; charset=utf-8"
                elif path_clean == "/rest/status":
                    corpo = outer.rest_status_json
                    ctype = "application/json"
                else:
                    # Comportamento real de SPA catch-all: qualquer rota inexistente (incl. /admin e /missing.js)
                    # retorna HTTP 200 text/html com o mesmo index.html
                    corpo = outer.index_html
                    ctype = "text/html; charset=utf-8"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(corpo)))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("X-Recruiting", "/#/jobs")
                self.send_header("X-Powered-By", "Express")
                self.end_headers()
                self.wfile.write(corpo)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorSPATeste":
        self._th.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._th.join(timeout=2.0)


class TestADR031WebRealWorldSPAEScore(unittest.TestCase):
    """Cobertura integral zero-mocks das 5 entregas da ADR-031."""

    def test_01_murphy_regex_zero_kv_e_recompensa_validacao_vazia(self) -> None:
        # 1a. Chaves estruturadas zeradas/falsas NÃO podem disparar falso positivo na Murphy
        sin_zero = extrair_sinais_deteccao_saida(
            stdout="[VALIDACAO-CONTROLADA] alvo=127.0.0.1:3000 provas_ok=0 429=0 403=0 waf=False armadilha=False",
            stderr="",
            causa="SUCESSO",
        )
        self.assertEqual(sin_zero["http_429"], 0)
        self.assertEqual(sin_zero["http_403"], 0)
        self.assertFalse(sin_zero["waf_detectado"])
        self.assertFalse(sin_zero["armadilha_detectada"])

        # 1b. Chaves positivas e códigos HTTP reais DEVEM ser detectados corretamente
        sin_pos = extrair_sinais_deteccao_saida(
            stdout="429=2 403=1 waf=True\nHTTP/1.1 429 Too Many Requests\nadmin [Status: 403, Size: 162]",
            stderr="Server: cloudflare",
            causa="SUCESSO",
        )
        self.assertGreaterEqual(sin_pos["http_429"], 3)
        self.assertGreaterEqual(sin_pos["http_403"], 2)
        self.assertTrue(sin_pos["waf_detectado"])

        # 1c. Números soltos em tamanhos/palavras (ex.: Size: 4032 Words: 429) não disparam 429/403
        sin_ruido = extrair_sinais_deteccao_saida(
            stdout="index [Status: 200, Size: 4032, Words: 429, Lines: 403]",
            stderr="",
            causa="SUCESSO",
        )
        self.assertEqual(sin_ruido["http_429"], 0)
        self.assertEqual(sin_ruido["http_403"], 0)

        # 1d. Recompensa de validador_ofensivo com provas_ok=0 deve ser neutra/levemente negativa
        with tempfile.TemporaryDirectory() as tmpdir:
            gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "triade_vazia.db"))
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
                fb_vazio = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="validador_ofensivo",
                    args_usados=(),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=120.0,
                    novos_banners_ou_rotas=1,  # Mesmo se um chamador passar 1, deve ser zerado sem prova
                    provas_validacao_verificadas=0,
                )
                self.assertLessEqual(float(fb_vazio["r_yuki"]), 0.0)
                self.assertLessEqual(float(fb_vazio["r_nythral"]), 0.0)
                self.assertEqual(int(fb_vazio["detalhes"]["evidencias_novas"]), 0)

                fb_ok = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="validador_ofensivo",
                    args_usados=(),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=120.0,
                    provas_validacao_verificadas=1,
                )
                self.assertGreater(float(fb_ok["r_yuki"]), 0.5)
                self.assertGreater(float(fb_ok["r_nythral"]), 0.5)
            finally:
                gw.fechar()

    def test_02_isolamento_host_porta_nmap_e_portas_http_comuns(self) -> None:
        # 2a. Extração de porta explícita em alvos variados
        self.assertEqual(ProcessadorSoberanoMotherMind._extrair_porta_alvo_explicita("127.0.0.1:3000"), 3000)
        self.assertEqual(ProcessadorSoberanoMotherMind._extrair_porta_alvo_explicita("http://127.0.0.1:8081/app"), 8081)
        self.assertEqual(ProcessadorSoberanoMotherMind._extrair_porta_alvo_explicita("localhost:3001"), 3001)
        self.assertIsNone(ProcessadorSoberanoMotherMind._extrair_porta_alvo_explicita("127.0.0.1"))
        self.assertIsNone(ProcessadorSoberanoMotherMind._extrair_porta_alvo_explicita("admin@10.0.0.5:22"))

        # 2b. Restrição automática do nmap à porta explícita com -sV
        argv_nmap = ProcessadorSoberanoMotherMind._restringir_nmap_porta_explicita(
            ("nmap", "-sT", "-Pn", "-p-", "--top-ports", "1000", "127.0.0.1"),
            3000,
        )
        self.assertIn("-p", argv_nmap)
        self.assertIn("3000", argv_nmap)
        self.assertIn("-sV", argv_nmap)
        self.assertNotIn("-p-", argv_nmap)
        self.assertNotIn("--top-ports", argv_nmap)
        self.assertEqual(argv_nmap[-1], "127.0.0.1")

        # 2c. Contexto ML em modo aplicação isolada (porta 3000): desativa LOCAL_OS e marca HTTP
        with tempfile.TemporaryDirectory() as tmpdir:
            gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "triade_app.db"))
            try:
                holder = type("_Holder", (), {})()
                holder.yuki = type("_Y", (), {"ml_taticas": MotorMLTaticasYuki(db_gateway=gw)})()
                holder.nythral = type("_N", (), {"ml_ferramentas": MotorMLFerramentasNythral(db_gateway=gw)})()
                holder.murphy = type("_M", (), {"ml_opsec": MotorMLOpsecMurphy(db_gateway=gw)})()
                coord = CoordenadorTriadeML(holder)
                est, ctx = coord.construir_estado_e_contexto(
                    alvo_missao="127.0.0.1",
                    mapa_endpoints_ext={},
                    ssh_disponivel=False,
                    acesso_interno_opt_in=False,
                    porta_alvo_explicita=3000,
                )
                self.assertEqual(est.alvo_local, 0.0)
                self.assertFalse(ctx.acesso_interno_disponivel)
                self.assertEqual(est.tem_http, 1.0)
                self.assertEqual(ctx.porta_http_alvo, 3000)
                self.assertIn(3000, ctx.portas_pendentes_enum)
            finally:
                gw.fechar()

        # 2d. Upgrade de serviço IANA genérico (`ppp` em 3000/tcp) para `http` ao mesclar com http_sonda
        ep_nmap = EndpointExterno(proto="tcp", porta=3000, servico="ppp", origem_ferramenta="nmap")
        ep_http = EndpointExterno(
            proto="tcp",
            porta=3000,
            servico="http",
            banner="HTTP/1.1 200 OK | X-Powered-By: Express",
            origem_ferramenta="http_sonda",
        )
        mesclado = ProcessadorSoberanoMotherMind._mesclar_endpoint_externo(ep_nmap, ep_http)
        self.assertEqual(mesclado.servico, "http")

    def test_03_anti_soft404_spa_content_type_js_e_compactacao_react(self) -> None:
        with _ServidorSPATeste() as spa:
            with _policy_loopback_estrita_adr031(spa.porta, ferramentas=("web_sonda", "ffuf")) as pe_spa:
                # 3a. Calibração via 2 sondas inexistentes detecta catch-all HTML 200
                base = calibrar_baseline_soft404(
                    "127.0.0.1",
                    spa.porta,
                    usar_tls=False,
                    timeout_s=2.0,
                    policy_engine=pe_spa,
                    escopo_pinado=frozenset({"127.0.0.1"}),
                )
                self.assertTrue(base.ativo)
                self.assertTrue(base.eh_spa_html)
                self.assertEqual(base.tamanho_bytes, len(spa.index_html))
                self.assertTrue(base.corresponde_soft404(200, "text/html; charset=utf-8", spa.index_html))
                self.assertFalse(base.corresponde_soft404(200, "application/json", spa.rest_status_json))

                # 3b. Calibração automática pré-execução do ffuf injeta -fs <baseline_size>
                argv_ffuf = ("ffuf", "-u", f"http://127.0.0.1:{spa.porta}/FUZZ", "-w", "wl.txt")
                argv_cal, tam_cal, nota_cal = ProcessadorSoberanoMotherMind._calibrar_ffuf_soft404_pre_exec(
                    argv_ffuf,
                    policy_engine=pe_spa,
                    escopo_pinado=frozenset({"127.0.0.1"}),
                )
                self.assertEqual(tam_cal, len(spa.index_html))
                self.assertIn("-fs", argv_cal)
                self.assertIn(str(len(spa.index_html)), argv_cal)
                self.assertIn("SOFT404-CALIBRADO", nota_cal)

                # 3c. Crawler web descarta rotas soft-404 (ex.: /admin, /swagger.json) e /missing.js (text/html)
                resumo = analisar_superficie_web_alvo(
                    "127.0.0.1",
                    porta=spa.porta,
                    usar_tls=False,
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_spa,
                    timeout_s=2.0,
                )
                caminhos_desc = {r.caminho for r in resumo.rotas_descobertas}
                self.assertNotIn("/admin", caminhos_desc)
                self.assertNotIn("/swagger.json", caminhos_desc)
                self.assertNotIn("/missing.js", caminhos_desc)
                self.assertFalse(any("[WEB-ADMIN-EXPOSTO]" in a for a in resumo.achados_web))

        # 3d. Compactação de rajadas repetitivas do ffuf e pós-filtro no acumulador
        linhas_spam = [
            f"rota_{i} [Status: 200, Size: 9984, Words: 474, Lines: 34, Duration: 2ms]"
            for i in range(18)
        ]
        linhas_spam.append("ftp [Status: 200, Size: 2410, Words: 120, Lines: 18, Duration: 3ms]")
        stdout_ffuf = "\n".join(linhas_spam)
        out_comp, _ = ProcessadorSoberanoMotherMind._compactar_saida_ffuf("ffuf", stdout_ffuf, "")
        self.assertIn("rotas omitidas com mesma assinatura Status=200 Size=9984", out_comp)
        self.assertIn("ftp [Status: 200, Size: 2410", out_comp)
        self.assertLess(len(out_comp), len(stdout_ffuf) // 2)

        mapa_eps: dict = {}
        ProcessadorSoberanoMotherMind._acumular_endpoints_externos(
            mapa_eps, "ffuf", stdout_ffuf, porta_hint=3000, args_exec=("-u", "http://127.0.0.1:3000/FUZZ")
        )
        ep_3000 = mapa_eps.get(("tcp", 3000))
        self.assertIsNotNone(ep_3000)
        self.assertEqual(ep_3000.rotas_web_descobertas, ("/ftp",))

        # 3e. Compactação de histórico ReAct preserva mensagens[0] e últimas 6 mensagens
        msgs_longas = [{"role": "user", "content": "INICIO_FIXO"}]
        for k in range(1, 10):
            msgs_longas.append({"role": "assistant", "content": '{"modo":"EXECUTAR_PASSO"}' * 20})
            msgs_longas.append({"role": "user", "content": f"PASSO_{k}\n" + ("X" * 1800)})
        msgs_comp = ProcessadorSoberanoMotherMind._compactar_historico_mensagens_react(msgs_longas, max_chars_total=3000)
        self.assertEqual(msgs_comp[0]["content"], "INICIO_FIXO")
        self.assertEqual(msgs_comp[-6:], msgs_longas[-6:])
        self.assertIn("compactada", msgs_comp[2]["content"])

    def test_04_bundles_js_dinamicos_rotas_spa_headers_custom_e_jwt_passivo(self) -> None:
        with _ServidorSPATeste() as spa:
            with _policy_loopback_estrita_adr031(spa.porta, ferramentas=("web_sonda",)) as pe_spa:
                resumo = analisar_superficie_web_alvo(
                    "127.0.0.1",
                    porta=spa.porta,
                    usar_tls=False,
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_spa,
                    timeout_s=2.0,
                )
            self.assertIn("/main.js", resumo.scripts_js)
            fp = resumo.fluxo_profundo
            self.assertIsInstance(fp, dict)

            # Endpoints REST extraídos dinamicamente do bundle /main.js baixado
            rotas_js = {e["rota"].split("?", 1)[0] for e in fp.get("endpoints_js", ())}
            self.assertIn("/rest/user/login", rotas_js)
            self.assertIn("/rest/products/search", rotas_js)
            self.assertIn("/api/Users", rotas_js)
            self.assertIn("/ftp", rotas_js)

            # Rotas SPA extraídas de /main.js e do cabeçalho X-Recruiting
            rotas_spa = set(fp.get("rotas_spa", ()))
            self.assertIn("/#/score-board", rotas_spa)
            self.assertIn("/#/administration", rotas_spa)
            self.assertIn("/#/accounting", rotas_spa)
            self.assertIn("/#/jobs", rotas_spa)

            # Cabeçalho customizado informativo registrado
            hdrs_info = {h["header"].lower(): h["valor"] for h in fp.get("headers_informativos", ())}
            self.assertEqual(hdrs_info.get("x-recruiting"), "/#/jobs")
            self.assertTrue(any("[WEB-HEADER-INFORMATIVO]" in a and "X-Recruiting" in a for a in resumo.achados_web))

            # Inspeção passiva de JWTs (HS256 sem exp + alg=none) com redação estrita Regra 4
            jwts = fp.get("jwts_inspecionados", ())
            self.assertGreaterEqual(len(jwts), 2)
            algs = {j["alg"] for j in jwts}
            self.assertIn("HS256", algs)
            self.assertIn("none", algs)
            jwt_none_info = next(j for j in jwts if j["alg"] == "none")
            self.assertTrue(jwt_none_info["alg_critico"])
            self.assertTrue(jwt_none_info["sem_exp"])
            self.assertIn("admin", jwt_none_info["claims_expostas"])
            self.assertTrue(any("[WEB-JWT-PASSIVO]" in a for a in resumo.achados_web))

            # Regra 4 OPSEC: tokens brutos NUNCA aparecem na serialização
            serializado = json.dumps(resumo.to_dict(), ensure_ascii=False)
            self.assertNotIn(spa.jwt_hs256, serializado)
            self.assertNotIn(spa.jwt_none, serializado)

        # Valida helper unitário diretamente
        info_hs = inspecionar_jwt_passivo(
            _montar_jwt_teste({"alg": "HS256", "typ": "JWT"}, {"role": "admin", "email": "a@b.test"}),
            origem_pagina="/api/login",
        )
        self.assertIsNotNone(info_hs)
        self.assertTrue(info_hs["alg_fraco"])
        self.assertFalse(info_hs["alg_critico"])
        self.assertIn("role", info_hs["claims_expostas"])

    def test_05_taxonomia_certeza_score_desacoplado_e_invariantes(self) -> None:
        postura_ext = postura_indisponivel_padrao(
            modo_coleta="APLICACAO_PORTA_ISOLADA",
            status_coleta="NAO_SOLICITADA",
        )

        # 5a. Somente alertas passivos de postura (OBSERVACAO) NÃO podem saturar 1.0000 (teto <= 0.45)
        ep_postura = EndpointExterno(
            proto="tcp",
            porta=3000,
            servico="http",
            achados_seguranca=(
                "[HTTP-CSP-AUSENTE] CSP ausente",
                "[HTTP-HSTS-AUSENTE] HSTS ausente",
                "[HTTP-CLICKJACKING-EXPOSTO] XFO ausente",
                "[HTTP-NOSNIFF-AUSENTE] nosniff ausente",
                "[HTTP-CORS-WILDCARD] ACAO *",
                "[HTTP-INFO-EXPOSTA] X-Powered-By: Express",
                "[HTTP-COOKIE-SEM-HTTPONLY] Cookie sem HttpOnly",
                "[HTTP-COOKIE-SEM-SECURE] Cookie sem Secure",
                "[HTTP-COOKIE-SEM-SAMESITE] Cookie sem SameSite",
                "[HTTP-METODO-PERIGOSO] OPTIONS",
                "[WEB-HEADER-INFORMATIVO] X-Recruiting: /#/jobs",
                "[WEB-COMENTARIO-SENSIVEL] comentario dev",
                "[WEB-UPLOAD-DETECTADO] upload form",
            ),
        )
        corr_post = CorrelatorExternoInterno.correlacionar((ep_postura,), postura_ext)
        self.assertLessEqual(corr_post.risco_score, 0.45)
        res_post = corr_post.resumo_certeza()
        self.assertGreater(res_post[CERTEZA_OBSERVACAO], 0)
        self.assertEqual(res_post[CERTEZA_IMPACTO_VERIFICADO], 0)
        soma_f_post = round(min(1.0, max(0.0, sum(f[1] for f in corr_post.fatores_risco))), 4)
        self.assertAlmostEqual(corr_post.risco_score, soma_f_post, places=4)

        # 5b. Evidências passivas sem exposição crítica comprovada ficam estritamente < 0.85 (<= 0.78)
        ep_passivo = EndpointExterno(
            proto="tcp",
            porta=3000,
            servico="http",
            achados_seguranca=(
                *ep_postura.achados_seguranca,
                "[WEB-API-DOCS-EXPOSTA] /openapi.json",
                "[WEB-ADMIN-EXPOSTO] /admin",
                "[WEB-METRICS-ABERTO] /metrics",
                "[WEB-DEBUG-TRACE-EXPOSTO] stack trace",
                "[TLS-PROTOCOLO-OBSOLETO] TLSv1.0",
                "[TLS-CIFRA-FRACA] RC4",
                "[HTTP-CORS-PERMISSIVO-CRITICO] ACAO + ACAC",
                "[WEB-JS-ENDPOINT-OCULTO] GET /rest/user/login",
                "[WEB-JWT-PASSIVO] Token JWT (alg=HS256)",
            ),
        )
        corr_pass = CorrelatorExternoInterno.correlacionar((ep_passivo,), postura_ext)
        self.assertLess(corr_pass.risco_score, 0.85)
        self.assertLessEqual(corr_pass.risco_score, 0.78)
        res_pass = corr_pass.resumo_certeza()
        self.assertGreater(res_pass[CERTEZA_EVIDENCIA_PASSIVA], 0)
        self.assertEqual(res_pass[CERTEZA_IMPACTO_VERIFICADO], 0)
        soma_f_pass = round(min(1.0, max(0.0, sum(f[1] for f in corr_pass.fatores_risco))), 4)
        self.assertAlmostEqual(corr_pass.risco_score, soma_f_pass, places=4)

        # 5c. Com prova ofensiva ativamente verificada (`IMPACTO_VERIFICADO >= 1`), faixa crítica >= 0.85 desbloqueada
        corr_imp = CorrelatorExternoInterno.correlacionar(
            (ep_passivo,),
            postura_ext,
            validacoes_ofensivas=(
                {
                    "vetor": "ssrf_loopback_canary",
                    "endpoint": "/api/diag/fetch",
                    "verificada": True,
                    "evidencia_sha256": "a" * 64,
                },
            ),
        )
        self.assertGreaterEqual(corr_imp.risco_score, 0.85)
        self.assertEqual(corr_imp.resumo_certeza()[CERTEZA_IMPACTO_VERIFICADO], 1)
        self.assertEqual(classificar_certeza_achado("HTTP-CSP-AUSENTE", "[HTTP-CSP-AUSENTE]"), CERTEZA_OBSERVACAO)
        self.assertEqual(classificar_certeza_achado("WEB-JWT-PASSIVO", "[WEB-JWT-PASSIVO]"), CERTEZA_EVIDENCIA_PASSIVA)
        self.assertEqual(classificar_certeza_achado("validacao_ofensiva:0", "[VALIDACAO-VERIFICADA]"), CERTEZA_IMPACTO_VERIFICADO)

        # 5d. Invariantes ADR-031: system prompt byte-estático e exatamente 15 colunas em dossie_servidores_alvo
        with tempfile.TemporaryDirectory() as tmpdir:
            db_inv = os.path.join(tmpdir, "invariantes_adr031.db")
            mother = MotherMind(db_path=db_inv, silencioso=True)
            try:
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                prompt_sys = proc._construir_system_prompt_react(catalogo_compacto="")
                # Verifica SHA-256 do template estático base (sem catálogo variável)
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
