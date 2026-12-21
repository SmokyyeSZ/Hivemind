"""Testes dedicados zero-mocks da ADR-034 — Sintetizador Leve (/api/tags), Top-K & Execução Imediata (Regra 5).

Cobre as 4 entregas da ADR-034 sobre servidores loopback HTTP reais (100% stdlib, zero mocks):
1. Roteamento dedicado de modelo leve via `/api/tags`, override `HIVEMIND_MODELO_SINTETIZADOR`,
   fallback seguro e payload enxuto (`format: "json"`, `temperature: 0.1`, `num_predict: 450`, `keep_alive: "10m"`).
2. Seletor determinístico Top-K (`selecionar_alvos_prioritarios_sintese()`) priorizando rotas 403
   com extensões sensíveis, endpoints POST/PUT/DELETE JS e rotas parametrizadas, com prompt total `< 2500` chars.
3. Execução imediata da sonda sintetizada pelo `ProbeRunner` na mesma rodada, persistência deduplicada
   em `sintetizadas/`, registro na Nythral e emissão de fichas sequenciais (`V01`, `V02`, `V03`...) no dossiê.
4. Recompensa positiva calibrada na Yuki/Nythral para provas sintetizadas inéditas, ausência de
   penalidade quando o Ollama local estiver indisponível, e preservação de todos os invariantes.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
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
)
from Core.coordenador_triade_ml import CoordenadorTriadeML
from Core.ml_murphy_opsec import MotorMLOpsecMurphy
from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
from Core.ml_yuki_taticas import MotorMLTaticasYuki
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import (
    DIRETORIO_SONDAS_PADRAO,
    SintetizadorSondasOllama,
    ValidadorControlado,
    carregar_catalogo_sondas,
    selecionar_alvos_prioritarios_sintese,
    selecionar_modelo_leve_ollama,
)


class _ServidorAlvoWebADR034:
    """Servidor HTTP loopback real expondo /metrics, /api/Feedbacks e /rest/admin/application-version."""

    def __init__(self) -> None:
        self.spa_html = b"<!doctype html><html><head><title>App ADR-034</title></head><body>SPA</body></html>"
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def _resp(self, status: int, ctype: str, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                rota = self.path.split("?", 1)[0]
                if rota == "/metrics":
                    self._resp(200, "text/plain; charset=utf-8", b"# HELP http_total Total\n# TYPE http_total counter\nhttp_total 9\n")
                    return
                if rota == "/api/Feedbacks":
                    self._resp(200, "application/json", b'{"status":"success","data":[{"id":1,"comment":"ok"}]}')
                    return
                if rota == "/rest/admin/application-version":
                    self._resp(200, "application/json", b'{"version":"17.1.0","env":"audit"}')
                    return
                if rota == "/ftp/package.json.bak":
                    self._resp(403, "text/plain", b"Forbidden")
                    return
                self._resp(200, "text/html; charset=utf-8", outer.spa_html)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._thr = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorAlvoWebADR034":
        self._thr.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thr.join(timeout=3.0)


class _ServidorOllamaLeveLoopback:
    """Servidor loopback real implementando /api/tags e /api/chat para validar roteamento leve e síntese."""

    def __init__(self) -> None:
        self.tags_reqs = 0
        self.chat_payloads: list[dict] = []
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                if self.path.split("?", 1)[0] == "/api/tags":
                    outer.tags_reqs += 1
                    body = json.dumps(
                        {
                            "models": [
                                {"name": "mothermind:latest", "size": 4_683_088_138},
                                {"name": "qwen3:4b", "size": 2_497_293_931},
                                {"name": "qwen2.5-coder:3b", "size": 1_929_912_626},
                                {"name": "qwen2.5-coder:7b", "size": 4_683_087_561},
                            ]
                        }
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
                raw = self.rfile.read(tam) if tam > 0 else b"{}"
                req_obj = json.loads(raw.decode("utf-8", errors="replace"))
                outer.chat_payloads.append(req_obj)
                proposta = {
                    "sondas": [
                        {
                            "id": "versao_aplicacao_exposta",
                            "descricao": "Valida exposicao publica de versao em /rest/admin/application-version.",
                            "categoria_evidencia": "POC_VALIDADA",
                            "vetor": "api_versao_exposta",
                            "metodo": "GET",
                            "path_template": "/rest/admin/application-version",
                            "headers": {"Accept": "application/json"},
                            "criterios": {
                                "status_esperado": [200],
                                "content_type_esperado": "application/json",
                                "regex_corpo": '"version"\\s*:\\s*"[0-9]+\\.',
                                "exigir_diferenca_soft404": True,
                            },
                        }
                    ]
                }
                env = json.dumps({"message": {"role": "assistant", "content": json.dumps(proposta)}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(env)))
                self.end_headers()
                self.wfile.write(env)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._thr = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorOllamaLeveLoopback":
        self._thr.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thr.join(timeout=3.0)


def _obter_porta_fechada() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestADR034SintetizadorLeveEExecucaoImediata(unittest.TestCase):
    """Testes zero-mocks cobrindo as 4 entregas cirúrgicas e invariantes da ADR-034."""

    def test_01_selecao_modelo_leve_via_api_tags_env_e_parametros_chat(self) -> None:
        with _ServidorOllamaLeveLoopback() as srv_oll:
            mod, orig = selecionar_modelo_leve_ollama(
                "127.0.0.1",
                srv_oll.porta,
                modelo_env="",
                modelo_fallback="mothermind:latest",
            )
            self.assertEqual(mod, "qwen2.5-coder:3b")
            self.assertEqual(orig, "api_tags_leve")
            self.assertGreaterEqual(srv_oll.tags_reqs, 1)

            mod_env, orig_env = selecionar_modelo_leve_ollama(
                "127.0.0.1",
                srv_oll.porta,
                modelo_env="qwen3:4b",
            )
            self.assertEqual(mod_env, "qwen3:4b")
            self.assertEqual(orig_env, "env")

            sint = SintetizadorSondasOllama(
                ollama_host="127.0.0.1",
                ollama_porta=srv_oll.porta,
                modelo="auto",
                modelo_fallback="mothermind:latest",
                keep_alive="10m",
                auto_selecionar_modelo=True,
            )
            specs, n_inv, errs = sint.propor_sondas(
                {"endpoints_js": ["/rest/admin/application-version"]},
                timeout_s=5.0,
            )
            self.assertEqual(n_inv, 0)
            self.assertEqual(errs, ())
            self.assertEqual(len(specs), 1)
            self.assertEqual(sint.modelo, "qwen2.5-coder:3b")
            self.assertEqual(len(srv_oll.chat_payloads), 1)
            pay = srv_oll.chat_payloads[0]
            self.assertEqual(pay["model"], "qwen2.5-coder:3b")
            # Onda 2: Constrained Decoding nativo via JSON Schema (Geng et al., 2025)
            self.assertIsInstance(pay["format"], dict)
            self.assertIn("sondas", pay["format"].get("properties", {}))
            self.assertEqual(pay["keep_alive"], "10m")
            self.assertEqual(pay["options"]["temperature"], 0.1)
            self.assertEqual(pay["options"]["num_predict"], 450)

        # Fallback seguro quando /api/tags estiver indisponível
        porta_off = _obter_porta_fechada()
        mod_fb, orig_fb = selecionar_modelo_leve_ollama(
            "127.0.0.1",
            porta_off,
            modelo_env="",
            modelo_fallback="mothermind:latest",
            timeout_s=1.0,
        )
        self.assertEqual(mod_fb, "mothermind:latest")
        self.assertEqual(orig_fb, "fallback")

    def test_02_seletor_topk_alvos_prioritarios_e_limite_prompt_2500_chars(self) -> None:
        ctx_volumoso = {
            "rotas_403": [
                "/ftp/package.json.bak",
                "/ftp/encrypt.pyc",
                "/config/secrets.yml",
                "/private/folder",
            ],
            "rotas_200": [f"/page_{i}" for i in range(25)] + ["/robots.txt", "/"],
            "endpoints_js_por_metodo": {
                "POST": ["/rest/user/login", "/rest/basket/{param}/checkout"],
                "PUT": ["/rest/continue-code/apply/"],
                "DELETE": ["/api/Cards/{param}"],
                "GET": [
                    "/api/Challenges/?key=nftMintChallenge",
                    "/rest/user/change-password?current=",
                    *[f"/api/public/item_{i}" for i in range(20)],
                ],
            },
            "rotas_spa": [f"/#/route-{i}" for i in range(30)],
        }
        top8 = selecionar_alvos_prioritarios_sintese(ctx_volumoso, k=8)
        self.assertEqual(len(top8), 8)
        rotas_top = [x["rota"] for x in top8]
        # (a) 403 com extensões sensíveis no topo absoluto
        self.assertIn("/ftp/package.json.bak", rotas_top[:3])
        self.assertIn("/ftp/encrypt.pyc", rotas_top[:3])
        self.assertIn("/config/secrets.yml", rotas_top[:3])
        # (b) POST/PUT/DELETE de auth/dados presentes no Top-8
        self.assertIn("/rest/user/login", rotas_top)
        self.assertIn("/rest/basket/{param}/checkout", rotas_top)
        self.assertIn("/api/Cards/{param}", rotas_top)
        # Ruído genérico de páginas simples não polui o Top-8
        self.assertNotIn("/page_0", rotas_top)
        self.assertNotIn("/robots.txt", rotas_top)

        sint = SintetizadorSondasOllama()
        prompt_u = sint.construir_prompt_usuario(
            ctx_volumoso,
            ids_existentes=[f"id_existente_{i}" for i in range(20)],
            top_k=8,
        )
        total_chars = len(SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE) + len(prompt_u)
        self.assertLess(total_chars, 2500)
        self.assertEqual(sint.ultimo_prompt_chars, total_chars)

    def test_03_execucao_imediata_sintetizada_deduplicacao_e_fichas_v01_v02_v03(self) -> None:
        with _ServidorAlvoWebADR034() as srv_app, _ServidorOllamaLeveLoopback() as srv_oll:
            with tempfile.TemporaryDirectory() as tmpdir:
                dir_sondas_tmp = Path(tmpdir) / "sondas"
                dir_sondas_tmp.mkdir(parents=True, exist_ok=True)
                # Copia apenas 2 receitas base (metrics + api_rest_json_publica) para testar catálogo + síntese imediata
                for nome_cat in (
                    "01_prometheus_metrics_exposicao.json",
                    "02_api_rest_json_publica.json",
                ):
                    shutil.copy2(DIRETORIO_SONDAS_PADRAO / nome_cat, dir_sondas_tmp / nome_cat)

                sint = SintetizadorSondasOllama(
                    ollama_host="127.0.0.1",
                    ollama_porta=srv_oll.porta,
                    modelo="auto",
                    keep_alive="10m",
                    auto_selecionar_modelo=True,
                )
                ctx_alvo = {
                    "rotas_403": ["/ftp/package.json.bak"],
                    "rotas_200": ["/metrics"],
                    "endpoints_js": ["/api/Feedbacks"],
                    "endpoints_js_por_metodo": {"GET": ["/api/Feedbacks", "/rest/admin/application-version"]},
                }
                gw_pol = GerenciadorSQLiteWAL(os.path.join(tmpdir, "policy_adr034_03.db"))
                try:
                    pe_ok = PolicyEngine(gw_pol)
                    pe_ok.criar_regra(
                        nome=f"allow_loopback_adr034_{srv_app.porta}",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(srv_app.porta,),
                        ferramentas=("validador_ofensivo",),
                    )
                    val = ValidadorControlado(policy_engine=pe_ok)
                    res1 = val.executar_verificacao(
                        "127.0.0.1",
                        srv_app.porta,
                        rota_status="",
                        rota_config_js="",
                        contexto_dossie=ctx_alvo,
                        executar_sondas_declarativas=True,
                        diretorio_sondas=dir_sondas_tmp,
                        sintetizador_llm=sint,
                        persistir_sintetizadas=True,
                    )
                    self.assertTrue(res1.permitido_politica)
                    self.assertFalse(res1.sintetizador_indisponivel)
                    self.assertEqual(res1.modelo_sintetizador, "qwen2.5-coder:3b")
                    self.assertEqual(res1.sondas_sintetizadas_geradas, 1)
                    self.assertIn("versao_aplicacao_exposta", res1.sondas_sintetizadas_aprovadas)
                    self.assertIn("versao_aplicacao_exposta", res1.sondas_sintetizadas_salvas)
                    self.assertGreaterEqual(res1.total_provas_verificadas, 3)

                    arqs_sint = list((dir_sondas_tmp / "sintetizadas").glob("*.json"))
                    self.assertEqual(len(arqs_sint), 1)

                    # Segunda rodada: receita já está persistida e carregada no catálogo, não duplica arquivo
                    res2 = val.executar_verificacao(
                        "127.0.0.1",
                        srv_app.porta,
                        rota_status="",
                        rota_config_js="",
                        contexto_dossie=ctx_alvo,
                        executar_sondas_declarativas=True,
                        diretorio_sondas=dir_sondas_tmp,
                        sintetizador_llm=sint,
                        persistir_sintetizadas=True,
                    )
                    self.assertEqual(res2.sondas_sintetizadas_salvas, ())
                    self.assertEqual(len(list((dir_sondas_tmp / "sintetizadas").glob("*.json"))), 1)
                finally:
                    gw_pol.fechar()

                # Verifica promoção das 3 provas em fichas sequenciais V01, V02, V03 no relatório Red Team
                ep_web = EndpointExterno(
                    proto="tcp",
                    porta=srv_app.porta,
                    servico="http",
                    rotas_web_descobertas=("/metrics", "/api/Feedbacks", "/rest/admin/application-version"),
                    superficie_web_resumo={
                        "modo_execucao": "COMPLETA",
                        "rotas_testadas": 15,
                        "fluxo_profundo": {
                            "paginas_analisadas": 8,
                            "bundles_js_analisados": ["/main.js"],
                            "rotas_spa": ["/#/administration"],
                            "endpoints_js": [
                                {"rota": "/api/Feedbacks", "metodo_inferido": "GET", "origem_pagina": "/main.js", "contexto": "http_client"},
                                {"rota": "/rest/admin/application-version", "metodo_inferido": "GET", "origem_pagina": "/main.js", "contexto": "http_client"},
                            ],
                        },
                    },
                )
                post = postura_indisponivel_padrao(modo_coleta="APLICACAO_PORTA_ISOLADA", status_coleta="NAO_SOLICITADA")
                corr = CorrelatorExternoInterno.correlacionar(
                    (ep_web,),
                    post,
                    validacoes_ofensivas=tuple(p.to_dict() for p in res1.provas),
                    telemetria_declarativa={
                        "sondas_executadas": res1.sondas_executadas,
                        "sondas_aprovadas": list(res1.sondas_aprovadas),
                        "sondas_sintetizadas_geradas": res1.sondas_sintetizadas_geradas,
                        "sondas_sintetizadas_aprovadas": list(res1.sondas_sintetizadas_aprovadas),
                        "receitas_persistidas": list(res1.sondas_sintetizadas_salvas),
                        "modelo_sintetizador": res1.modelo_sintetizador,
                    },
                )
                dossie = DossieServidorAlvo(
                    id=47,
                    alvo_canonico="127.0.0.1",
                    modo_interno="APLICACAO_PORTA_ISOLADA",
                    host_ssh="",
                    status_externo="OK",
                    status_interno="NAO_SOLICITADA",
                    superficie_externa=(ep_web,),
                    postura_interna=post,
                    correlacao=corr,
                    sintese_llm="Resumo ADR-034.",
                    modelo_llm="LLM_LOCAL_OLLAMA_11434",
                    risco_score=corr.risco_score,
                    paranoia_media=0.0,
                    passos_executados=4,
                    criado_em="2026-12-06 19:40:00",
                )
                md = formatar_dossie_obsidian_md(dossie, incluir_grafo_mermaid=False)
                self.assertIn("geradas=`1`", md)
                self.assertIn("aprovadas_na_rodada=`1`", md)
                self.assertIn("modelo=`qwen2.5-coder:3b`", md)
                self.assertIn("`versao_aplicacao_exposta`", md)
                self.assertIn("#### Achado V01", md)
                self.assertIn("#### Achado V02", md)
                self.assertIn("#### Achado V03", md)

    def test_04_calibracao_recompensa_sintetizada_e_ollama_offline_sem_penalidade(self) -> None:
        r_yuki_base = MotorMLTaticasYuki.calcular_recompensa_tatica(
            sucesso_execucao=True,
            provas_validacao_verificadas=1,
            provas_ineditas_declarativas=1,
            provas_sintetizadas_ineditas=0,
            tatica_id="validacao_ofensiva_controlada",
        )
        r_yuki_sint = MotorMLTaticasYuki.calcular_recompensa_tatica(
            sucesso_execucao=True,
            provas_validacao_verificadas=1,
            provas_ineditas_declarativas=1,
            provas_sintetizadas_ineditas=1,
            tatica_id="validacao_ofensiva_controlada",
        )
        self.assertGreaterEqual(r_yuki_sint, r_yuki_base)
        self.assertGreaterEqual(r_yuki_sint, 0.95)

        r_nyth_base = MotorMLFerramentasNythral.calcular_recompensa_ferramenta(
            rc=0,
            causa="SUCESSO",
            duracao_ms=12000.0,
            evidencias_novas=1,
            provas_declarativas_verificadas=1,
            provas_sintetizadas_ineditas=0,
        )
        r_nyth_sint = MotorMLFerramentasNythral.calcular_recompensa_ferramenta(
            rc=0,
            causa="SUCESSO",
            duracao_ms=12000.0,
            evidencias_novas=1,
            provas_declarativas_verificadas=1,
            provas_sintetizadas_ineditas=1,
        )
        self.assertGreater(r_nyth_sint, r_nyth_base)

        # Ollama indisponível não gera esquemas_invalidos nem penaliza a sessão ML
        porta_off = _obter_porta_fechada()
        with _ServidorAlvoWebADR034() as srv_app:
            with tempfile.TemporaryDirectory() as tmpdir:
                db_ml = os.path.join(tmpdir, "ml_adr034.db")
                gw_ml = GerenciadorSQLiteWAL(db_ml)
                try:
                    coord = CoordenadorTriadeML(
                        yuki_ml=MotorMLTaticasYuki(db_gateway=gw_ml),
                        nythral_ml=MotorMLFerramentasNythral(db_gateway=gw_ml),
                        murphy_ml=MotorMLOpsecMurphy(db_gateway=gw_ml),
                    )
                    sint_off = SintetizadorSondasOllama(
                        ollama_host="127.0.0.1",
                        ollama_porta=porta_off,
                        modelo="qwen2.5-coder:3b",
                    )
                    gw_pol_off = GerenciadorSQLiteWAL(os.path.join(tmpdir, "policy_adr034_04.db"))
                    try:
                        pe_off = PolicyEngine(gw_pol_off)
                        pe_off.criar_regra(
                            nome=f"allow_loopback_adr034_off_{srv_app.porta}",
                            efeito=EfeitoPolitica.ALLOW,
                            escopo_alvos=("127.0.0.1",),
                            portas=(srv_app.porta,),
                            ferramentas=("validador_ofensivo",),
                        )
                        val = ValidadorControlado(policy_engine=pe_off)
                        res_off = val.executar_verificacao(
                            "127.0.0.1",
                            srv_app.porta,
                            rota_status="",
                            rota_config_js="",
                            contexto_dossie={"endpoints_js": ["/api/Feedbacks"]},
                            executar_sondas_declarativas=True,
                            sintetizador_llm=sint_off,
                            persistir_sintetizadas=False,
                        )
                    finally:
                        gw_pol_off.fechar()
                    self.assertTrue(res_off.sintetizador_indisponivel)
                    self.assertEqual(res_off.esquemas_invalidos, 0)
                    self.assertGreaterEqual(res_off.total_provas_verificadas, 2)
                    # Confirma zero regressão/penalidade ao registrar feedback positivo das provas do catálogo
                    est, ctx = coord.construir_estado_e_contexto(
                        alvo_missao="127.0.0.1",
                        mapa_endpoints_ext={},
                        postura_missao="RED",
                        porta_alvo_explicita=srv_app.porta,
                    )
                    fb = coord.registrar_feedback_execucao(
                        estado=est,
                        ctx=ctx,
                        ferramenta="validador_ofensivo",
                        args_usados=("--sonda", "versao_aplicacao_exposta"),
                        rc=0,
                        causa="SUCESSO",
                        duracao_ms=500.0,
                        provas_validacao_verificadas=1,
                        provas_declarativas_verificadas=1,
                        provas_sintetizadas_ineditas=1,
                        esquemas_invalidos=0,
                    )
                    self.assertGreater(float(fb["r_yuki"]), 0.9)
                    self.assertGreater(float(fb["r_nythral"]), 0.9)
                finally:
                    gw_ml.fechar()

    def test_05_invariantes_adr034_prompt_sintese_15_colunas_e_catalogo(self) -> None:
        raiz = Path(__file__).resolve().parent.parent
        self.assertFalse((raiz / "Core" / "console_soberano.py").exists())
        p_sint = SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE
        self.assertEqual(
            hashlib.sha256(p_sint.encode("utf-8")).hexdigest(),
            "f246a657d7d29c2aec87eeec24e3186fa9ecd19d5062e3fdfa834f20b0e1af67",
        )

        specs, erros = carregar_catalogo_sondas(DIRETORIO_SONDAS_PADRAO, incluir_sintetizadas=False)
        self.assertEqual(erros, ())
        self.assertGreaterEqual(len(specs), 6)

        db_prod = raiz / "hivemind.db"
        if db_prod.is_file():
            with contextlib.closing(sqlite3.connect(f"file:{db_prod}?mode=ro", uri=True)) as conn:
                cols = conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()
                self.assertEqual(len(cols), 15)


if __name__ == "__main__":
    unittest.main()
