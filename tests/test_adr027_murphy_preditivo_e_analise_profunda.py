"""
========================================================================================
HIVEMIND — TESTES ZERO-MOCKS ADR-027 (MURPHY PREDITIVO + CAMADA DE ANÁLISE PROFUNDA)
Arquivo: tests/test_adr027_murphy_preditivo_e_analise_profunda.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas
========================================================================================
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, List

RAIZ_PROJETO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, RAIZ_PROJETO)

from Core.analisador_fluxo_web import AnalisadorFluxoWebPassivo
from Core.analisador_servidor import (
    AchadoCorrelacao,
    DossieServidorAlvo,
    EndpointExterno,
    PosturaInternaSnapshot,
    ResultadoCorrelacao,
    SocketInterno,
    exportar_dossie_obsidian_md,
    formatar_dossie_obsidian_md,
)
from Core.analise_web_superficie import MODO_WEB_RAPIDA, analisar_superficie_web_alvo
from Core.base_cve_offline import (
    BaseCVEOffline,
    comparar_versoes_semantica,
    extrair_software_versoes_texto,
)
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.coordenador_triade_ml import CoordenadorTriadeML
from Core.grafo_superficie import construir_grafo_superficie
from Core.ml_murphy_opsec import (
    EPISODIOS_WARMUP_MURPHY,
    MotorMLOpsecMurphy,
    construir_contexto_opsec,
)
from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
from Core.ml_yuki_taticas import MotorMLTaticasYuki
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.treinador_labs_ml import calibrar_murphy_em_loopback
from mother import MotherMind


class _HTTPServerDeepTest(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class _ContêinerTriadeReal:
    """Contêiner mínimo real (sem mocks) para exercitar `CoordenadorTriadeML` em SQLite WAL."""

    def __init__(self, gw: GerenciadorSQLiteWAL) -> None:
        self.db_gateway = gw
        self.murphy = MotorMLOpsecMurphy(db_gateway=gw)
        self.yuki_ml = MotorMLTaticasYuki(db_gateway=gw)
        self.nythral_ml = MotorMLFerramentasNythral(db_gateway=gw)
        self.yuki = self
        self.nythral = self
        self.ml_taticas = self.yuki_ml
        self.ml_ferramentas = self.nythral_ml


class TestADR027MurphyPreditivoEAnaliseProfunda(unittest.TestCase):
    """Valida integralmente a ADR-027 sem mocks, sem /tmp fixo e com zero ResourceWarning."""

    def test_01_calibracao_loopback_real_murphy_atinge_preditivo_ativo_brier_e_sha256(self) -> None:
        """Calibração real contra Labs N3/N4 leva Murphy a PREDITIVO_ATIVO com Brier estável e freio C2."""
        with tempfile.TemporaryDirectory(prefix="hm_adr027_t01_") as tmpdir:
            db_path = os.path.join(tmpdir, "murphy_cal_t01.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                ciclos_vistos: List[Dict[str, Any]] = []
                res = calibrar_murphy_em_loopback(
                    gw,
                    alvo_sinais=EPISODIOS_WARMUP_MURPHY,
                    max_ciclos=24,
                    portas_dinamicas=True,
                    callback_ciclo=ciclos_vistos.append,
                )

                self.assertEqual(res["status_inicial"]["modo_ml"], "OBSERVACAO_WARMUP")
                self.assertGreaterEqual(res["ciclos_executados"], EPISODIOS_WARMUP_MURPHY)
                self.assertEqual(len(ciclos_vistos), res["ciclos_executados"])
                self.assertGreater(res["requisicoes_reais_totais"], 100)

                st_f = res["status_final"]
                self.assertEqual(st_f["modo_ml"], "PREDITIVO_ATIVO")
                self.assertTrue(st_f["preditivo_ativo"])
                self.assertGreaterEqual(st_f["episodios_com_sinal"], EPISODIOS_WARMUP_MURPHY)
                self.assertLessEqual(float(st_f["brier_medio"]), 0.45)
                self.assertIsNotNone(st_f["brier_recente"])
                self.assertLessEqual(float(st_f["brier_recente"]), 0.45)
                self.assertTrue(st_f["integridade_sha256_ok"])
                self.assertTrue(st_f["pesos_finitos"])

                self.assertEqual(res["saude_ml"]["status"], "SAUDAVEL")
                self.assertFalse(res["rollback_acionado"])
                self.assertTrue(res["yuki_intocada"])
                self.assertTrue(res["nythral_intocada"])
                self.assertTrue(res["auditoria_limpeza"]["limpo"])

                diag = res["diagnostico_freio_preditivo"]
                self.assertTrue(diag["preditivo_ativo"])
                self.assertTrue(diag["freio_preditivo_acionado"])
                self.assertTrue(diag["baixo_risco_preservado_normal"])
                self.assertTrue(diag["aprovado"])
                self.assertGreater(diag["prob_alto_risco"], diag["prob_baixo_risco"] + 0.20)
                self.assertNotEqual(diag["perfil_alto_risco"], "NORMAL")
                self.assertEqual(diag["perfil_baixo_risco"], "NORMAL")
                self.assertTrue(any("camada2_preditivo=" in m for m in diag["motivos_alto_risco"]))

                # Recarrega do WAL e verifica persistência fiel + idempotência quando já atingiu a meta
                murphy_re = MotorMLOpsecMurphy(db_gateway=gw)
                self.assertEqual(murphy_re.modo_ml_atual(), "PREDITIVO_ATIVO")
                self.assertTrue(murphy_re.verificar_integridade_sha256())
                self.assertEqual(murphy_re.sha256_ultimo[:16], st_f["sha256_prefix"])

                res_idemp = calibrar_murphy_em_loopback(
                    gw,
                    alvo_sinais=EPISODIOS_WARMUP_MURPHY,
                    max_ciclos=5,
                    portas_dinamicas=True,
                )
                self.assertEqual(res_idemp["ciclos_executados"], 0)
                self.assertEqual(res_idemp["status_final"]["modo_ml"], "PREDITIVO_ATIVO")
            finally:
                gw.fechar()

    def test_02_correcao_causal_registrar_feedback_opsec_sem_vazamento_alvo(self) -> None:
        """`registrar_feedback_opsec` monta `ctx_opsec` com estado pré-execução (sem target leakage)."""
        with tempfile.TemporaryDirectory(prefix="hm_adr027_t02_") as tmpdir:
            db_path = os.path.join(tmpdir, "causal_t02.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                holder = _ContêinerTriadeReal(gw)
                coord = CoordenadorTriadeML(holder)

                # Passo 1: alvo limpo ANTES da execução, mas passo sofre 429=5 e WAF=True DEPOIS
                res1 = coord.registrar_feedback_opsec(
                    ferramenta="ffuf",
                    args_usados=("-w", "web_padrao.txt", "-t", "20", "-u", "http://127.0.0.13:8081/FUZZ"),
                    alvo="127.0.0.13",
                    perfil_opsec="NORMAL",
                    http_429=5,
                    http_403=2,
                    waf_detectado=True,
                    rajadas=1,
                    tem_tls_ou_web=True,
                )
                self.assertTrue(res1["atualizado"])
                self.assertEqual(res1["deteccao_real"], 1.0)

                # Passo 2: alvo AGORA tem histórico prévio (waf=True, 429=5), mas execução cadenciada retorna limpa
                res2 = coord.registrar_feedback_opsec(
                    ferramenta="curl",
                    args_usados=("-I", "http://127.0.0.13:8081/"),
                    alvo="127.0.0.13",
                    perfil_opsec="FURTIVO",
                    http_429=0,
                    http_403=0,
                    waf_detectado=False,
                    rajadas=0,
                    tem_tls_ou_web=True,
                )
                self.assertTrue(res2["atualizado"])
                self.assertEqual(res2["deteccao_real"], 0.0)

                # Passo 3: override explícito pré-execução sobrepõe estado acumulado
                res3 = coord.registrar_feedback_opsec(
                    ferramenta="ffuf",
                    args_usados=("-t", "10"),
                    alvo="127.0.0.13",
                    http_429=3,
                    waf_detectado=True,
                    waf_previo_override=False,
                    rate_429_previo_override=0,
                )
                self.assertEqual(res3["deteccao_real"], 1.0)

                rows = gw.executar_leitura(
                    lambda c: c.execute(
                        "SELECT id, contexto_json, deteccao_real FROM ml_murphy_experiencias ORDER BY id ASC"
                    ).fetchall()
                )
                self.assertEqual(len(rows), 3)
                vec1 = json.loads(str(rows[0][1]))
                vec2 = json.loads(str(rows[1][1]))
                vec3 = json.loads(str(rows[2][1]))

                # Índices 7 (waf_observado_alvo) e 8 (rate_429_observado_alvo)
                self.assertEqual(vec1[7], 0.0)
                self.assertEqual(vec1[8], 0.0)
                self.assertEqual(float(rows[0][2]), 1.0)

                self.assertEqual(vec2[7], 1.0)
                self.assertAlmostEqual(vec2[8], 0.5, places=4)
                self.assertEqual(float(rows[1][2]), 0.0)

                self.assertEqual(vec3[7], 0.0)
                self.assertEqual(vec3[8], 0.0)
                self.assertEqual(float(rows[2][2]), 1.0)
            finally:
                gw.fechar()

    def test_03_extrator_fluxo_web_passivo_html_css_js_tokens_redigidos_zero_ruido(self) -> None:
        """Extrai HTML/CSS/JS/forms/comentários/tokens redigidos em RAM com zero requisições extras."""
        token_raw = "hm_lab_n4_demo_readonly_token_9f8e7d6c"
        jwt_raw = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJsYWJfYWRtaW4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        aws_raw = "AKIAIOSFODNN7EXAMPLE"

        html_doc = (
            "<html><head><title>App Profunda</title>"
            "<link rel='stylesheet' href='/static/main.css' />"
            "<style>/* internal css theme for 127.0.0.1:19090 */ "
            "@import '/css/override.css'; .bg { background: url('/assets/bg.png'); }</style>"
            "</head><body>"
            "<!-- DEV NOTE: internal redis bus 127.0.0.1:19090; remove debug endpoint -->"
            "<form method='POST' action='/admin' enctype='multipart/form-data'>"
            "<input type='text' name='operator' placeholder='user' />"
            "<input type='password' name='passcode' />"
            "<input type='hidden' name='csrf_token' value='abc123' />"
            "<input type='file' name='avatar' />"
            "</form>"
            "<script>\n"
            "// DEV NOTE: chamadas internas da SPA\n"
            f"const internal_token = '{token_raw}';\n"
            f"const authHeader = 'Bearer {jwt_raw}';\n"
            f"const awsKey = '{aws_raw}';\n"
            "const fake_key = 'changeme';\n"
            "const docUrl = 'https://docs.local/nao-eh-comentario';\n"
            "fetch('/api/v2/secret?node=1', { method: 'POST' });\n"
            "axios.get('/internal/metrics?scope=all');\n"
            "const ws = new WebSocket('/ws/events');\n"
            "</script>"
            "</body></html>\n"
        )

        reqs_recebidas: List[str] = []

        class _HandlerDeep(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                self.close_connection = True
                caminho = str(self.path or "/")
                reqs_recebidas.append(caminho)
                if caminho == "/":
                    body = html_doc.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                elif caminho == "/robots.txt":
                    body = b"User-agent: *\nDisallow: /admin\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                elif caminho == "/admin":
                    body = b"Auth Required\n"
                    self.send_response(401)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                else:
                    body = b"Not Found\n"
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Connection", "close")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = _HTTPServerDeepTest(("127.0.0.1", 0), _HandlerDeep)
        porta = int(srv.server_address[1])
        t_srv = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        t_srv.start()
        try:
            with tempfile.TemporaryDirectory(prefix="hm_adr027_web_") as tmp_pe:
                gw_pe = GerenciadorSQLiteWAL(os.path.join(tmp_pe, "policy_adr027.db"))
                try:
                    pe = PolicyEngine(gw_pe)
                    pe.criar_regra(
                        nome=f"allow_web_adr027_{porta}",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(porta,),
                        ferramentas=("web_sonda",),
                    )
                    resumo = analisar_superficie_web_alvo(
                        "127.0.0.1",
                        porta,
                        usar_tls=False,
                        modo_web=MODO_WEB_RAPIDA,
                        policy_engine=pe,
                        max_rotas_override=6,
                        profundidade_override=0,
                        timeout_s=2.0,
                    )
                finally:
                    gw_pe.fechar()

            # ZERO requisições extras: nenhum endpoint JS nem recurso CSS foi disparado na rede
            self.assertEqual(len(reqs_recebidas), resumo.rotas_testadas)
            self.assertNotIn("/api/v2/secret?node=1", reqs_recebidas)
            self.assertNotIn("/internal/metrics?scope=all", reqs_recebidas)
            self.assertNotIn("/ws/events", reqs_recebidas)
            self.assertNotIn("/assets/bg.png", reqs_recebidas)

            fp = resumo.fluxo_profundo
            self.assertIsInstance(fp, dict)
            assert fp is not None
            self.assertGreaterEqual(int(fp["paginas_analisadas"]), 1)

            rotas_js = {e["rota"]: e["metodo_inferido"] for e in fp["endpoints_js"]}
            self.assertEqual(rotas_js.get("/api/v2/secret?node=1"), "POST")
            self.assertEqual(rotas_js.get("/internal/metrics?scope=all"), "GET")
            self.assertEqual(rotas_js.get("/ws/events"), "WS")

            nomes_params = {p["nome"] for p in fp["parametros_entrada"]}
            self.assertTrue({"operator", "passcode", "csrf_token", "avatar", "node", "scope"}.issubset(nomes_params))

            self.assertEqual(len(fp["formularios_detalhados"]), 1)
            f0 = fp["formularios_detalhados"][0]
            self.assertTrue(f0["tem_password"])
            self.assertTrue(f0["tem_hidden"])
            self.assertTrue(f0["tem_upload"])

            langs_com = {c["linguagem"] for c in fp["comentarios_dev"]}
            self.assertTrue({"html", "js", "css"}.issubset(langs_com))
            self.assertFalse(any("nao-eh-comentario" in c["trecho"] for c in fp["comentarios_dev"]))

            self.assertTrue(any("/assets/bg.png" in r for r in fp["referencias_css"]))
            self.assertTrue(any("/css/override.css" in r for r in fp["referencias_css"]))
            self.assertTrue(any("127.0.0.1:19090" in r for r in fp["referencias_loopback_ou_internas"]))

            # Política de redação: segredos detectados e NUNCA vazados em texto claro
            tipos_seg = {s["tipo"] for s in fp["segredos_redigidos"]}
            self.assertIn("TOKEN_ATRIBUIDO", tipos_seg)
            self.assertIn("JWT", tipos_seg)
            self.assertIn("AWS_ACCESS_KEY", tipos_seg)
            self.assertTrue(any(s["valor_redigido"] == "hm_l...7d6c" for s in fp["segredos_redigidos"]))
            self.assertFalse(any(s["chave_contexto"] == "fake_key" for s in fp["segredos_redigidos"]))

            serializado = json.dumps(resumo.to_dict(), ensure_ascii=False)
            self.assertNotIn(token_raw, serializado)
            self.assertNotIn(jwt_raw, serializado)
            self.assertNotIn(aws_raw, serializado)
            self.assertTrue(any(a.startswith("[WEB-JS-ENDPOINT-OCULTO]") for a in resumo.achados_web))
            self.assertTrue(any(a.startswith("[WEB-TOKEN-EXPOSTO]") for a in resumo.achados_web))

            # Edge case: entradas vazias e HTML malformado não quebram o extrator
            analisador_edge = AnalisadorFluxoWebPassivo()
            analisador_edge.alimentar_resposta(caminho="/vazio", status_http=200, content_type="text/html", corpo_texto="")
            analisador_edge.alimentar_resposta(caminho="/quebrado", status_http=200, content_type="text/html", corpo_texto="<form><input name='x' <script>/* sem fim")
            rel_edge = analisador_edge.consolidar()
            self.assertEqual(rel_edge.paginas_analisadas, 2)
        finally:
            srv.shutdown()
            srv.server_close()
            t_srv.join(timeout=2.0)

    def test_04_base_cve_offline_matching_multibranch_regra4_e_importacao_local(self) -> None:
        """Valida matching multi-branch, tags de backport distro, zero alucinação (Regra 4) e import JSON local."""
        # Comparador semântico
        self.assertEqual(comparar_versoes_semantica("8.9p1", "9.8p1"), -1)
        self.assertEqual(comparar_versoes_semantica("9.3p2", "9.3p1"), 1)
        self.assertEqual(comparar_versoes_semantica("6.2.16", "6.2.16"), 0)
        self.assertEqual(comparar_versoes_semantica("1.1.1w", "1.1.1t"), 1)

        with tempfile.TemporaryDirectory(prefix="hm_adr027_t04_") as tmpdir:
            db_path = os.path.join(tmpdir, "cve_t04.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                base = BaseCVEOffline(db_gateway=gw)

                # 1) Matches verificáveis nos serviços da bancada
                m_nginx = base.correlacionar_texto("Server: nginx/1.18.0-lab1", porta=8080)
                ids_nginx = {m.cve_id for m in m_nginx}
                self.assertTrue({"CVE-2021-23017", "CVE-2022-41741", "CVE-2022-41742", "CVE-2023-44487"}.issubset(ids_nginx))
                self.assertTrue(all(m.confianca_match == "EXATA_UPSTREAM" for m in m_nginx))

                m_apache = base.correlacionar_texto("Apache/2.4.54-lab2", porta=8000)
                ids_apache = {m.cve_id for m in m_apache}
                self.assertTrue({"CVE-2023-25690", "CVE-2023-27522", "CVE-2024-38476"}.issubset(ids_apache))

                m_ssh_ub = base.correlacionar_texto("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6", porta=2222)
                ids_ssh_ub = {m.cve_id for m in m_ssh_ub}
                self.assertIn("CVE-2024-6387", ids_ssh_ub)
                self.assertIn("CVE-2023-38408", ids_ssh_ub)
                self.assertTrue(all(m.confianca_match == "POTENCIAL_BACKPORT_DISTRO" for m in m_ssh_ub))

                m_ssh_deb = base.correlacionar_texto("OpenSSH 9.2p1 Debian-2+deb12u2", porta=18022)
                self.assertIn("CVE-2024-6387", {m.cve_id for m in m_ssh_deb})
                self.assertTrue(all(m.confianca_match == "POTENCIAL_BACKPORT_DISTRO" for m in m_ssh_deb))

                m_redis = base.correlacionar_texto("+REDIS-LAB-N4-INTERNO redis/6.2.6", porta=19090)
                ids_redis = {m.cve_id for m in m_redis}
                self.assertEqual(ids_redis, {"CVE-2022-24735", "CVE-2024-31449"})

                # Multi-branch: Redis 7.1.0 casa apenas CVE-2024-31449
                m_redis_7 = base.correlacionar_texto("redis_version:7.1.0", porta=6379)
                self.assertEqual({m.cve_id for m in m_redis_7}, {"CVE-2024-31449"})

                # Confirma scores NVD v3.1 calibrados (OpenSSL CVE-2024-5535 = 5.3 MEDIA; Werkzeug CVE-2024-34069 = 7.5 ALTA)
                m_ossl = base.correlacionar_texto("OpenSSL/3.0.14", porta=443)
                by_id_ossl = {m.cve_id: m for m in m_ossl}
                self.assertIn("CVE-2024-5535", by_id_ossl)
                self.assertAlmostEqual(by_id_ossl["CVE-2024-5535"].cvss_v3, 5.3, places=1)
                self.assertEqual(by_id_ossl["CVE-2024-5535"].severidade, "MEDIA")

                m_wkz = base.correlacionar_texto("Werkzeug/3.0.2", porta=5000)
                by_id_wkz = {m.cve_id: m for m in m_wkz}
                self.assertIn("CVE-2024-34069", by_id_wkz)
                self.assertAlmostEqual(by_id_wkz["CVE-2024-34069"].cvss_v3, 7.5, places=1)
                self.assertEqual(by_id_wkz["CVE-2024-34069"].severidade, "ALTA")

                # 2) ZERO falsos positivos em versões corrigidas
                self.assertEqual(base.correlacionar_texto("redis/6.2.16"), ())
                self.assertEqual(base.correlacionar_texto("nginx/1.26.0"), ())
                self.assertEqual(base.correlacionar_texto("SSH-2.0-OpenSSH_9.8p1"), ())

                # 3) Regra 4 estrita: banner customizado, sem versão ou texto vazio -> 0 alucinações
                self.assertEqual(base.correlacionar_texto("Lab-Core-N4/4.0"), ())
                self.assertEqual(base.correlacionar_texto("Server: nginx"), ())
                self.assertEqual(base.correlacionar_texto("+REDIS-LAB-N4-INTERNO"), ())
                self.assertEqual(base.correlacionar_texto(""), ())
                self.assertEqual(extrair_software_versoes_texto("Lab-Core-N4/4.0"), ())

                # 4) Importação air-gapped JSON (formato HIVEMIND + NVD JSON 2.0)
                arq_hm = Path(tmpdir) / "custom_hivemind.json"
                arq_hm.write_text(
                    json.dumps(
                        {
                            "cves": [
                                {
                                    "cve_id": "CVE-2025-90001",
                                    "produto": "acme_proxy",
                                    "aliases": ["acme-proxy", "acme_proxy"],
                                    "faixas": [{"min_inc": "1.0.0", "max_exc": "1.5.0"}],
                                    "cvss_v3": 8.6,
                                    "severidade": "ALTA",
                                    "cwe": "CWE-287",
                                    "resumo": "Bypass de autenticação em Acme-Proxy < 1.5.0.",
                                }
                            ]
                        }
                    ),
                    encoding="utf-8",
                )
                res_imp_hm = base.importar_json_local(arq_hm)
                self.assertEqual(res_imp_hm["importados"], 1)
                self.assertEqual(res_imp_hm["ignorados"], 0)
                m_acme = base.correlacionar_texto("Server: Acme-Proxy/1.2.3", porta=8080)
                self.assertEqual([m.cve_id for m in m_acme], ["CVE-2025-90001"])

                arq_nvd = Path(tmpdir) / "nvd_v2_subset.json"
                arq_nvd.write_text(
                    json.dumps(
                        {
                            "vulnerabilities": [
                                {
                                    "cve": {
                                        "id": "CVE-2025-90002",
                                        "descriptions": [{"lang": "en", "value": "Sample NVD 2.0 entry for caddy."}],
                                        "metrics": {
                                            "cvssMetricV31": [
                                                {"cvssData": {"baseScore": 7.9, "baseSeverity": "HIGH"}}
                                            ]
                                        },
                                        "weaknesses": [{"description": [{"value": "CWE-20"}]}],
                                        "configurations": [
                                            {
                                                "nodes": [
                                                    {
                                                        "cpeMatch": [
                                                            {
                                                                "vulnerable": True,
                                                                "criteria": "cpe:2.3:a:caddyserver:caddy:*:*:*:*:*:*:*:*",
                                                                "versionStartIncluding": "2.0.0",
                                                                "versionEndExcluding": "2.8.0",
                                                            }
                                                        ]
                                                    }
                                                ]
                                            }
                                        ],
                                    }
                                }
                            ]
                        }
                    ),
                    encoding="utf-8",
                )
                res_imp_nvd = base.importar_json_local(arq_nvd)
                self.assertEqual(res_imp_nvd["importados"], 1)
                m_caddy = base.correlacionar_texto("Server: caddy/2.7.5", porta=443)
                self.assertEqual([m.cve_id for m in m_caddy], ["CVE-2025-90002"])

                # 5) Consulta estritamente `?mode=ro` enxerga catálogo persistido sem escrita
                uri_ro = Path(db_path).as_uri() + "?mode=ro"
                conn_ro = sqlite3.connect(uri_ro, uri=True, isolation_level=None)
                try:
                    st_ro = BaseCVEOffline.obter_status_somente_leitura(conn_ro)
                    self.assertTrue(st_ro["tabela_sqlite_presente"])
                    self.assertGreaterEqual(st_ro["total_cves"], 24)
                    self.assertIn("acme_proxy", st_ro["produtos_cobertos"])
                    self.assertIn("caddy", st_ro["produtos_cobertos"])
                finally:
                    conn_ro.close()
            finally:
                gw.fechar()

    def test_05_grafo_superficie_mermaid_e_export_obsidian_dossie_completo(self) -> None:
        """Constrói grafo correlacionado, sanitiza Mermaid contra caracteres hostis e exporta Obsidian MD."""
        with tempfile.TemporaryDirectory(prefix="hm_adr027_t05_") as tmpdir:
            db_path = os.path.join(tmpdir, "grafo_t05.db")
            vault_dir = os.path.join(tmpdir, "Vault_Teste")
            token_raw = "hm_lab_n4_demo_readonly_token_9f8e7d6c"

            analisador_fp = AnalisadorFluxoWebPassivo()
            analisador_fp.alimentar_resposta(
                caminho="/",
                status_http=200,
                content_type="text/html; charset=utf-8",
                corpo_texto=(
                    "<html><head><style>.p{background:url('/static/a.svg')}</style></head><body>"
                    "<!-- DEV NOTE: internal redis 127.0.0.1:19090 -->"
                    "<form method='POST' action='/admin'><input type='text' name='operator'/>"
                    "<input type='password' name='passcode'/><input type='hidden' name='node' value='bus01'/></form>"
                    f"<script>const internal_token = '{token_raw}'; "
                    "fetch('/api/v2/internal-status?node=bus01');</script></body></html>"
                ),
            )
            fp_dict = analisador_fp.consolidar().to_dict()

            dossie = DossieServidorAlvo(
                id=None,
                alvo_canonico="127.0.0.13",
                modo_interno="LOCAL_OS",
                host_ssh="",
                status_externo="CONCLUIDO",
                status_interno="CONCLUIDO",
                superficie_externa=(
                    EndpointExterno(
                        proto="tcp",
                        porta=8081,
                        servico="http",
                        versao="Lab-Core-N4/4.0",
                        banner='Lab-Core-N4/4.0 ["<script>;(alert)"]',
                        origem_ferramenta="nmap",
                        achados_seguranca=("[HTTP-COOKIE-SEM-HTTPONLY] Cookie fraco",),
                        rotas_web_descobertas=("/", "/admin", "/api/v2"),
                        stack_web=("Server: Lab-Core-N4/4.0",),
                        superficie_web_resumo={
                            "alvo": "127.0.0.13",
                            "porta": 8081,
                            "usar_tls": False,
                            "modo_execucao": "COMPLETA",
                            "rotas_testadas": 10,
                            "rotas_descobertas": [
                                {"caminho": "/admin", "status_http": 401, "categoria": "painel_admin", "sensivel": True}
                            ],
                            "rotas_sensiveis_confirmadas": ["/admin"],
                            "formularios": [
                                {"pagina_origem": "/", "action": "/admin", "metodo": "POST", "tem_password": True, "tem_upload": False, "campos": ["operator", "passcode"]}
                            ],
                            "fluxo_profundo": fp_dict,
                        },
                    ),
                    EndpointExterno(
                        proto="tcp",
                        porta=8080,
                        servico="http",
                        versao="nginx/1.18.0-lab1",
                        banner="Server: nginx/1.18.0-lab1",
                        origem_ferramenta="nmap",
                    ),
                ),
                postura_interna=PosturaInternaSnapshot(
                    modo_coleta="LOCAL_OS",
                    status_coleta="CONCLUIDO",
                    sistema_operacional="Arch Linux",
                    kernel="6.12",
                    usuario_atual="pesquisador",
                    uid_ou_priv="uid=1000",
                    sudo_nopasswd=True,
                    regras_sudo_resumo=("NOPASSWD: ALL",),
                    sockets=(
                        SocketInterno(proto="tcp", porta=19090, ip_bind="127.0.0.1", escopo_bind="LOOPBACK", estado="LISTEN", pid=4321, processo="python3"),
                    ),
                    processos_resumo=(),
                    interfaces_resumo=("127.0.0.13/8",),
                    rotas_resumo=(),
                    erros_nao_fatais=(),
                    latencia_total_ms=12.5,
                    configs_e_perms_locais=("[WRITABLE-PRIVESC] /etc/cron.d/lab_job gravável",),
                ),
                correlacao=ResultadoCorrelacao(
                    expostos=(),
                    loopback_ocultos=(
                        AchadoCorrelacao(
                            categoria="LOOPBACK_OCULTO",
                            proto="tcp",
                            porta=19090,
                            servico_externo="+REDIS-LAB-N4-INTERNO redis/6.2.6",
                            processo_interno="python3",
                            pid=4321,
                            ip_bind="127.0.0.1",
                            escopo_bind="LOOPBACK",
                            severidade="MEDIA",
                            motivo="Escuta apenas loopback | banner=+REDIS-LAB-N4-INTERNO redis/6.2.6",
                        ),
                    ),
                    filtrados=(),
                    nat_ou_efemeros=(),
                    alertas_hardening=("[WRITABLE-PRIVESC] /etc/cron.d/lab_job gravável",),
                    fatores_risco=(("writable_privesc", 0.25, "/etc/cron.d/lab_job"),),
                    risco_score=0.88,
                ),
                sintese_llm="Resumo sintetico com referencia falsa a vsftpd 2.3.4 que deve ser ignorada pela Regra 4.",
                modelo_llm="mothermind:latest",
                risco_score=0.88,
                paranoia_media=0.25,
                passos_executados=5,
                criado_em="2026-12-02 03:00:00",
            )

            mother = MotherMind(db_path=db_path)
            try:
                # 15 colunas intactas na tabela dossie_servidores_alvo
                cols_info = mother.db_gateway.executar_leitura(
                    lambda c: c.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()
                )
                self.assertEqual(len(cols_info), 15)

                dos_id = mother.salvar_dossie_servidor(dossie)
                self.assertGreaterEqual(dos_id, 1)

                cves_persistidas = mother.base_cve_offline.listar_cves_dossie(dos_id)
                ids_cves = {c.cve_id for c in cves_persistidas}
                self.assertIn("CVE-2022-24735", ids_cves)
                self.assertIn("CVE-2024-31449", ids_cves)
                self.assertIn("CVE-2021-23017", ids_cves)
                # Regra 4: vsftpd 2.3.4 apenas em sintese_llm e Lab-Core-N4/4.0 nunca geram CVE
                self.assertNotIn("CVE-2011-2523", ids_cves)
                self.assertFalse(any("lab-core" in c.produto.lower() for c in cves_persistidas))

                dos_carregado = mother.obter_dossie_servidor(dos_id)
                self.assertIsNotNone(dos_carregado)

                grafo = construir_grafo_superficie(dos_carregado, cves_offline=cves_persistidas)
                mermaid = grafo.renderizar_mermaid(direcao="LR", max_nos=48)

                self.assertTrue(mermaid.startswith("flowchart LR\n"))
                for sg in ("subgraph Externa", "subgraph Servicos_CVEs", "subgraph Fluxo_Web_JS", "subgraph Interna_Perms"):
                    self.assertIn(sg, mermaid)
                self.assertIn("classDef critica", mermaid)
                self.assertIn("CVE-2022-24735", mermaid)
                self.assertIn("/api/v2/internal-status", mermaid)
                self.assertIn("ref_interna_web", mermaid)

                # Todos os IDs obedecem ^[a-z][a-z0-9_]*$ e caracteres hostis foram escapados
                for nd in grafo.nos:
                    self.assertRegex(nd.no_id, r"^[a-z][a-z0-9_]*$")
                    self.assertNotIn("<", nd.rotulo)
                    self.assertNotIn(">", nd.rotulo)
                    self.assertNotIn('"', nd.rotulo)
                    self.assertNotIn(";", nd.rotulo)
                self.assertNotIn("<script>", mermaid)
                self.assertNotIn(token_raw, mermaid)
                self.assertNotIn("binario - s", mermaid)

                # Transparência de truncamento (Regra 4): max_nos menor que total emite nó explícito de overflow
                mermaid_trunc = grafo.renderizar_mermaid(direcao="LR", max_nos=4)
                self.assertIn("overflow_omissao", mermaid_trunc)
                self.assertIn("omitidos pelo limite max_nos=4", mermaid_trunc)

                # Exportação Obsidian Markdown completa
                md_txt = formatar_dossie_obsidian_md(dos_carregado, cves_offline=cves_persistidas)
                self.assertIn("## 1. Postura Interna do Hospedeiro", md_txt)
                self.assertIn("#### Análise Profunda (Fluxo HTML/CSS/JS, Parâmetros & Tokens Redigidos)", md_txt)
                self.assertIn("## Correlação de Versões & CVEs Offline (Regra 4 — Zero Alucinação)", md_txt)
                self.assertIn("## Grafo de Fluxo & Superfície de Ataque (Mermaid)", md_txt)
                self.assertIn("```mermaid", md_txt)
                self.assertIn("hm_l...7d6c", md_txt)
                self.assertNotIn(token_raw, md_txt)

                arq_md = exportar_dossie_obsidian_md(
                    dos_carregado,
                    pasta_vault=vault_dir,
                    cves_offline=cves_persistidas,
                )
                self.assertTrue(arq_md.is_file())
                conteudo_disco = arq_md.read_text(encoding="utf-8")
                self.assertIn("```mermaid", conteudo_disco)
                self.assertIn("CVE-2022-24735", conteudo_disco)
                self.assertNotIn(token_raw, conteudo_disco)
            finally:
                mother.fechar()

    def test_06_zero_imposto_tokens_llm_tui_congelada_e_cli_cve_grafo(self) -> None:
        """Valida KV Cache byte-estático sem imposto de tokens, TUI congelada e CLIs reais `cve` + `dossie grafo`."""
        with tempfile.TemporaryDirectory(prefix="hm_adr027_t06_") as tmpdir:
            db_path = os.path.join(tmpdir, "cli_t06.db")
            vault_dir = os.path.join(tmpdir, "vault_cli")
            out_grafo = os.path.join(tmpdir, "grafo_out.md")

            mother = MotherMind(db_path=db_path)
            try:
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                sys_prompt = proc._construir_system_prompt_react()
                self.assertLessEqual(len(sys_prompt), 3400)
                self.assertNotIn("murphy", sys_prompt.lower())
                self.assertNotIn("mermaid", sys_prompt.lower())
                self.assertNotIn("cve_catalogo", sys_prompt.lower())

                estado_ml, ctx_ml = mother.coordenador_triade.construir_estado_e_contexto(
                    alvo_missao="127.0.0.13",
                    postura_missao="RED",
                )
                briefing, _ = mother.coordenador_triade.gerar_briefing_compacto(
                    estado_ml,
                    ctx_ml,
                    alvo_missao="127.0.0.13",
                )
                self.assertNotIn("murphy", briefing.lower())
                self.assertNotIn("mermaid", briefing.lower())
                self.assertNotIn("cve", briefing.lower())

                # Salva dossiê real no banco isolado para testar CLIs via subprocess
                dos = DossieServidorAlvo(
                    id=None,
                    alvo_canonico="127.0.0.13",
                    modo_interno="LOCAL_OS",
                    host_ssh="",
                    status_externo="CONCLUIDO",
                    status_interno="CONCLUIDO",
                    superficie_externa=(
                        EndpointExterno(
                            proto="tcp",
                            porta=8081,
                            servico="http",
                            versao="nginx/1.18.0-lab1",
                            banner="Server: nginx/1.18.0-lab1",
                            origem_ferramenta="nmap",
                            superficie_web_resumo={
                                "alvo": "127.0.0.13",
                                "porta": 8081,
                                "usar_tls": False,
                                "modo_execucao": "COMPLETA",
                                "rotas_testadas": 4,
                                "fluxo_profundo": {
                                    "paginas_analisadas": 2,
                                    "endpoints_js": [
                                        {"rota": "/api/v2/internal-status?node=bus01", "metodo_inferido": "GET", "origem_pagina": "/", "contexto": "fetch", "parametros_query": ["node"]}
                                    ],
                                    "parametros_entrada": [],
                                    "formularios_detalhados": [],
                                    "comentarios_dev": [],
                                    "referencias_css": [],
                                    "segredos_redigidos": [],
                                    "referencias_loopback_ou_internas": ["/: 127.0.0.1:19090"],
                                    "achados_profundos": [],
                                },
                            },
                        ),
                    ),
                    postura_interna=PosturaInternaSnapshot(
                        modo_coleta="LOCAL_OS",
                        status_coleta="CONCLUIDO",
                        sistema_operacional="Arch Linux",
                        kernel="6.12",
                        usuario_atual="op",
                        uid_ou_priv="uid=1000",
                        sudo_nopasswd=False,
                        regras_sudo_resumo=(),
                        sockets=(),
                        processos_resumo=(),
                        interfaces_resumo=(),
                        rotas_resumo=(),
                        erros_nao_fatais=(),
                        latencia_total_ms=5.0,
                    ),
                    correlacao=ResultadoCorrelacao(
                        expostos=(),
                        loopback_ocultos=(
                            AchadoCorrelacao(
                                categoria="LOOPBACK_OCULTO",
                                proto="tcp",
                                porta=19090,
                                servico_externo="+REDIS-LAB-N4-INTERNO redis/6.2.6",
                                processo_interno="python3",
                                pid=100,
                                ip_bind="127.0.0.1",
                                escopo_bind="LOOPBACK",
                                severidade="MEDIA",
                                motivo="loopback | banner=+REDIS-LAB-N4-INTERNO redis/6.2.6",
                            ),
                        ),
                        filtrados=(),
                        nat_ou_efemeros=(),
                        alertas_hardening=(),
                        fatores_risco=(),
                        risco_score=0.5,
                    ),
                    sintese_llm="Ok",
                    modelo_llm="mothermind:latest",
                    risco_score=0.5,
                    paranoia_media=0.1,
                    passos_executados=3,
                    criado_em="2026-12-02 03:05:00",
                )
                dos_id = mother.salvar_dossie_servidor(dos)

                # Testa também /cve e /dossie grafo no console soberano
                r_cve_st = proc.processar_entrada("/cve status")
                self.assertTrue(r_cve_st.executado_autonomamente)
                r_cve_m = proc.processar_entrada(f"/cve match {dos_id}")
                self.assertTrue(any("CVE-2022-24735" in ln for ln in r_cve_m.linhas_detalhe))
                r_gr = proc.processar_entrada(f"/dossie grafo {dos_id}")
                self.assertTrue(any("flowchart LR" in ln for ln in r_gr.linhas_detalhe))
            finally:
                mother.fechar()

            def _rodar_cli(*args_cli: str) -> Dict[str, Any]:
                proc_sub = subprocess.run(
                    [sys.executable, os.path.join(RAIZ_PROJETO, "main.py"), *args_cli],
                    cwd=RAIZ_PROJETO,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(
                    proc_sub.returncode,
                    0,
                    f"CLI falhou ({args_cli}): rc={proc_sub.returncode} stderr={proc_sub.stderr}",
                )
                return json.loads(proc_sub.stdout)

            st_j = _rodar_cli("cve", "status", "--db", db_path, "--json")
            self.assertTrue(st_j["air_gap"])
            self.assertGreaterEqual(st_j["total_cves"], 20)

            se_j = _rodar_cli("cve", "search", "redis/6.2.6", "--db", db_path, "--json")
            self.assertGreaterEqual(se_j["total"], 2)
            self.assertIn("CVE-2022-24735", {r["cve_id"] for r in se_j["resultados"]})

            arq_imp = Path(tmpdir) / "cli_import.json"
            arq_imp.write_text(
                json.dumps(
                    [
                        {
                            "cve_id": "CVE-2025-91111",
                            "produto": "haproxy",
                            "aliases": ["haproxy"],
                            "faixas": [{"min_inc": "2.0.0", "max_exc": "2.8.5"}],
                            "cvss_v3": 7.5,
                            "severidade": "ALTA",
                            "resumo": "HTTP smuggling em HAProxy < 2.8.5.",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            im_j = _rodar_cli("cve", "import", str(arq_imp), "--db", db_path, "--json")
            self.assertEqual(im_j["importados"], 1)

            md_j = _rodar_cli("cve", "match-dossie", str(dos_id), "--db", db_path, "--json")
            self.assertEqual(md_j["modo_leitura"], "ro")
            self.assertIn("CVE-2022-24735", {m["cve_id"] for m in md_j["matches"]})
            self.assertIn("CVE-2021-23017", {m["cve_id"] for m in md_j["matches"]})

            gr_j = _rodar_cli("dossie", "grafo", str(dos_id), "--out", out_grafo, "--db", db_path, "--json")
            self.assertEqual(gr_j["modo_leitura"], "ro")
            self.assertIn("flowchart LR", gr_j["mermaid"])
            self.assertTrue(Path(out_grafo).is_file())
            self.assertIn("```mermaid", Path(out_grafo).read_text(encoding="utf-8"))

            for sec in ("deep", "cve", "grafo"):
                sh_j = _rodar_cli("dossie", "show", str(dos_id), "--secao", sec, "--db", db_path, "--json")
                self.assertEqual(sh_j["secao"], sec)
                self.assertGreater(len(sh_j["linhas"]), 0)

            ex_j = _rodar_cli("dossie", "export-md", str(dos_id), "--vault", vault_dir, "--db", db_path, "--json")
            self.assertEqual(ex_j["total_exportados"], 1)
            md_exp = Path(ex_j["arquivos"][0]).read_text(encoding="utf-8")
            self.assertIn("```mermaid", md_exp)
            self.assertIn("CVE-2022-24735", md_exp)

            # Confirma Core/tui_colonia.py congelada (0 linhas modificadas)
            diff_tui = subprocess.run(
                ["git", "diff", "--stat", "Core/tui_colonia.py"],
                cwd=RAIZ_PROJETO,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(diff_tui.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
