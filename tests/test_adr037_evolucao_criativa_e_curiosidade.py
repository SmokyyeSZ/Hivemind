"""
Suíte TDD zero-mocks da ADR-037 — Evolução Criativa:
1. Tabela auxiliar persistente `ml_nythral_sondas_padroes` (isolada de `ml_nythral_receitas`),
   assinatura estrutural agnóstica de alvo (Regra 5), taxa Beta-Bernoulli, decaimento do
   bônus de curiosidade `B_nov` (0.25 -> 0.0) e modulação OPSEC da Murphy;
2. Calibração assimétrica na Tríade ML preservando travas de ADR-031/032/034 (`-0.25`/`-0.22`
   para esquema inválido, `-0.65` para negação/falha, `0.0` para hipótese exploratória válida
   sem prova e reforço pleno para prova verificada SHA-256);
3. Geração divergente de 2 hipóteses estruturalmente distintas (`temperature=0.32`, retry `0.1`,
   `num_predict=450` padrão / `680` modo profundo), injeção de memória negativa compacta
   (`ja_falhou` <= 6 itens, orçamento `< 2.500` chars) e deduplicação por assinatura estrutural;
4. Gate Conselho (Nythral + Murphy) antes do `ProbeRunner`: ordenação por `S_cand(s)`,
   modulação de `delay_s`, retenção sob alto risco (`FANTASMA`/`FURTIVO`) e promoção para
   `sintetizadas/` exclusivamente mediante prova verificada SHA-256;
5. Trace enriquecido na introspecção cognitiva ADR-035 com redação OPSEC (Regra 4) e
   preservação integral dos invariantes de prompt estático, 15 colunas e catálogo base.
"""

from __future__ import annotations

import contextlib
from datetime import datetime
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import threading
import unittest
from typing import Any, Dict, List, Optional, Tuple

from Core.coordenador_triade_ml import CoordenadorTriadeML
from Core.analisador_servidor import (
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    EndpointExterno,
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
    BONUS_NOVIDADE_SONDA_NYTHRAL,
    MAX_RECEITAS_AUTO_ATIVAS_POR_FERRAMENTA,
    MotorMLFerramentasNythral,
)
from Core.ml_yuki_taticas import MotorMLTaticasYuki
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import (
    DIRETORIO_SONDAS_PADRAO,
    SintetizadorSondasOllama,
    ValidadorControlado,
    carregar_catalogo_sondas,
    extrair_assinatura_estrutural_sonda,
    extrair_memoria_negativa_probes,
    validar_esquema_sonda_declarativa,
)


class _ServidorAppLabADR037:
    """Servidor HTTP local real em 127.0.0.1 para validação zero-mocks do ProbeRunner."""

    def __init__(self) -> None:
        self.requisicoes: List[Tuple[str, str]] = []
        self._srv: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.porta: int = 0

    def __enter__(self) -> "_ServidorAppLabADR037":
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _responder(self, metodo: str) -> None:
                outer.requisicoes.append((metodo, self.path))
                if metodo == "GET" and self.path == "/api/items":
                    body = json.dumps({"data": [{"id": 7, "name": "item-a"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if metodo == "GET" and self.path == "/api/items/7":
                    body = json.dumps({"id": 7, "detail": "registro-real-7"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if metodo == "GET" and self.path == "/api/items/999999":
                    body = json.dumps({"error": "not_found"}).encode("utf-8")
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if metodo == "GET" and self.path == "/rest/admin/version":
                    body = json.dumps({"version": "2.4.1", "env": "lab"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/rest/restricted"):
                    body = json.dumps({"error": "forbidden"}).encode("utf-8")
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b"<!doctype html><html><body>SPA Shell</body></html>"
                self.send_response(404)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._responder("GET")

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length") or 0)
                if tam > 0:
                    _ = self.rfile.read(tam)
                self._responder("POST")

            def do_HEAD(self) -> None:
                outer.requisicoes.append(("HEAD", self.path))
                self.send_response(404)
                self.end_headers()

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()


class _ServidorOllamaDivergenteADR037:
    """Servidor HTTP local real simulando /api/tags e /api/chat com fila de respostas."""

    def __init__(self, respostas_chat: List[Dict[str, Any]]) -> None:
        self.respostas_chat: List[Dict[str, Any]] = list(respostas_chat)
        self.chat_payloads: List[Dict[str, Any]] = []
        self._srv: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.porta: int = 0

    def __enter__(self) -> "_ServidorOllamaDivergenteADR037":
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/api/tags":
                    body = json.dumps(
                        {
                            "models": [
                                {"name": "mothermind:latest", "size": 5_000_000_000},
                                {"name": "qwen2.5-coder:3b", "size": 1_900_000_000},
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
                if self.path == "/api/chat":
                    tam = int(self.headers.get("Content-Length") or 0)
                    raw = self.rfile.read(tam).decode("utf-8", errors="replace")
                    payload = json.loads(raw) if raw else {}
                    outer.chat_payloads.append(payload)
                    idx = min(len(outer.chat_payloads) - 1, max(0, len(outer.respostas_chat) - 1))
                    resp_obj = outer.respostas_chat[idx] if outer.respostas_chat else {"sondas": []}
                    body = json.dumps(
                        {"message": {"role": "assistant", "content": json.dumps(resp_obj, ensure_ascii=False)}}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()


class TestADR037EvolucaoCriativaECuriosidade(unittest.TestCase):
    """Testes zero-mocks cobrindo as 4 entregas cirúrgicas e invariantes da ADR-037."""

    def test_01_tabela_sondas_padroes_curiosidade_e_decaimento_b_nov(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "nythral_adr037.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                ny = MotorMLFerramentasNythral(db_gateway=gw)
                with contextlib.closing(sqlite3.connect(db_path)) as conn:
                    tabelas = {
                        str(r[0])
                        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                    }
                    self.assertIn("ml_nythral_sondas_padroes", tabelas)
                    self.assertIn("ml_nythral_receitas", tabelas)
                receitas_antes = len(ny.listar_receitas(apenas_ativas=False))

                sig_in = ("GET", False, False, False, "json_regex", "colecao_ou_raiz")
                p0 = ny.pontuar_candidata_sonda(sig_in, prob_det_murphy=0.0)
                self.assertEqual(p0["n_exec"], 0)
                self.assertEqual(p0["k_provas"], 0)
                self.assertAlmostEqual(p0["r_beta"], 0.5, places=4)
                self.assertAlmostEqual(p0["b_nov"], BONUS_NOVIDADE_SONDA_NYTHRAL, places=4)
                self.assertAlmostEqual(p0["b_nov"], 0.25, places=4)
                self.assertAlmostEqual(p0["score_cand"], 0.75, places=4)

                # Modulação OPSEC da Murphy reduz o score proporcionalmente ao risco
                p_risco = ny.pontuar_candidata_sonda(sig_in, prob_det_murphy=0.80)
                self.assertLess(p_risco["score_cand"], p0["score_cand"])

                # Execução válida sem prova (ex.: 404/403): zera B_nov imediatamente sem poluir ml_nythral_receitas
                upd_vazio = ny.registrar_resultado_sonda_padrao(
                    sig_in,
                    prova_confirmada=False,
                    status_http=404,
                )
                self.assertEqual(upd_vazio["n_exec"], 1)
                self.assertEqual(upd_vazio["k_provas"], 0)

                p1 = ny.pontuar_candidata_sonda(sig_in, prob_det_murphy=0.0)
                self.assertEqual(p1["n_exec"], 1)
                self.assertAlmostEqual(p1["b_nov"], 0.0, places=4)
                self.assertAlmostEqual(p1["r_beta"], round(1.0 / 3.0, 4), places=4)
                self.assertAlmostEqual(p1["score_cand"], round(1.0 / 3.0, 4), places=4)

                # Prova confirmada aumenta taxa empírica Beta-Bernoulli
                sig_ms = ("GET", True, True, True, "response_diff", "var_interpolada")
                ny.registrar_resultado_sonda_padrao(sig_ms, prova_confirmada=True, status_http=200)
                p_ms = ny.pontuar_candidata_sonda(sig_ms, prob_det_murphy=0.0)
                self.assertEqual(p_ms["k_provas"], 1)
                self.assertEqual(p_ms["n_exec"], 1)
                self.assertAlmostEqual(p_ms["b_nov"], 0.0, places=4)
                self.assertAlmostEqual(p_ms["r_beta"], round(2.0 / 3.0, 4), places=4)
                self.assertGreater(p_ms["score_cand"], p1["score_cand"])

                # `ml_nythral_receitas` permanece 100% intocada e poda usa dominância de Wilson (Opção B — Onda 2)
                self.assertEqual(len(ny.listar_receitas(apenas_ativas=False)), receitas_antes)
                self.assertIsNone(MAX_RECEITAS_AUTO_ATIVAS_POR_FERRAMENTA)

                # Persistência em SQLite WAL sobrevive a reinicialização
                ny_reload = MotorMLFerramentasNythral(db_gateway=gw)
                p1_rel = ny_reload.pontuar_candidata_sonda(sig_in, prob_det_murphy=0.0)
                self.assertEqual(p1_rel["n_exec"], 1)
                self.assertAlmostEqual(p1_rel["b_nov"], 0.0, places=4)
                p_ms_rel = ny_reload.pontuar_candidata_sonda(sig_ms, prob_det_murphy=0.0)
                self.assertEqual(p_ms_rel["k_provas"], 1)

                # Snapshot WAL preserva padrões de sondas
                snap = ny_reload.exportar_estado_snapshot()
                self.assertIn("sondas_padroes", snap)
                self.assertGreaterEqual(len(snap["sondas_padroes"]), 2)
                ny_reload.resetar()
                self.assertEqual(ny_reload.pontuar_candidata_sonda(sig_in)["n_exec"], 0)
                ny_reload.restaurar_estado_snapshot(snap)
                self.assertEqual(ny_reload.pontuar_candidata_sonda(sig_in)["n_exec"], 1)
                self.assertEqual(ny_reload.pontuar_candidata_sonda(sig_ms)["k_provas"], 1)
            finally:
                gw.fechar()

    def test_02_calibracao_assimetrica_triade_preserva_travas_adr031_e_adr032(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "triade_adr037.db"))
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

                # 1) Esquema inválido mantém punição dura (-0.25 / -0.22), mesmo com flag exploratória
                fb_inv = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="validador_ofensivo",
                    args_usados=("--sonda", "esquema_quebrado"),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=100.0,
                    provas_validacao_verificadas=0,
                    esquemas_invalidos=1,
                    hipotese_exploratoria_valida=True,
                )
                self.assertEqual(float(fb_inv["r_nythral"]), -0.25)
                self.assertEqual(float(fb_inv["r_yuki"]), -0.22)

                # 2) Negação/falha mantém punição severa (-0.65 na Nythral / -0.55 na Yuki)
                fb_neg = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="validador_ofensivo",
                    args_usados=("--sonda", "negada"),
                    rc=1,
                    causa="RUNTIME_ERROR",
                    duracao_ms=50.0,
                    provas_validacao_verificadas=0,
                    hipotese_exploratoria_valida=True,
                )
                self.assertEqual(float(fb_neg["r_nythral"]), -0.65)
                self.assertEqual(float(fb_neg["r_yuki"]), -0.55)

                # 3) Fluxo legado sem prova mantém penalidade leve (ADR-031 <= 0.0)
                fb_leg = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="validador_ofensivo",
                    args_usados=("--sonda", "legado_sem_prova"),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=120.0,
                    provas_validacao_verificadas=0,
                )
                self.assertLessEqual(float(fb_leg["r_nythral"]), 0.0)
                self.assertLessEqual(float(fb_leg["r_yuki"]), 0.0)

                # 4) Hipótese exploratória válida executada limpo sem prova -> 0.0 (neutro, ainda <= 0.0)
                fb_exp = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="validador_ofensivo",
                    args_usados=("--sonda", "exploratoria_403"),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=120.0,
                    provas_validacao_verificadas=0,
                    esquemas_invalidos=0,
                    hipotese_exploratoria_valida=True,
                )
                self.assertEqual(float(fb_exp["r_nythral"]), 0.0)
                self.assertEqual(float(fb_exp["r_yuki"]), 0.0)

                # 5) Prova confirmada inédita mantém reforço positivo completo
                fb_ok = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="validador_ofensivo",
                    args_usados=("--sonda", "sint_confirmada"),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=200.0,
                    provas_validacao_verificadas=1,
                    provas_declarativas_verificadas=1,
                    provas_sintetizadas_ineditas=1,
                    hipotese_exploratoria_valida=True,
                )
                self.assertGreaterEqual(float(fb_ok["r_yuki"]), 0.95)
                self.assertGreater(float(fb_ok["r_nythral"]), 0.90)
            finally:
                gw.fechar()

    def test_03_geracao_divergente_duas_hipoteses_memoria_negativa_e_dedup_estrutural(self) -> None:
        # LLM retorna 3 itens: itens 0 e 1 compartilham a MESMA assinatura estrutural,
        # item 2 é multi-step + response_diff (assinatura estrutural distinta).
        resp_divergente = {
            "sondas": [
                {
                    "id": "hip_a_json_1",
                    "descricao": "Valida versao JSON",
                    "categoria_evidencia": "POC_VALIDADA",
                    "vetor": "api_json_verificado",
                    "metodo": "GET",
                    "path_template": "/rest/admin/version",
                    "headers": {"Accept": "application/json"},
                    "criterios": {
                        "status_esperado": [200],
                        "content_type_esperado": "application/json",
                        "regex_corpo": '"version"',
                        "exigir_diferenca_soft404": True,
                    },
                },
                {
                    "id": "hip_a_json_duplicada_estrutural",
                    "descricao": "Mesma estrutura GET json_regex em rota aninhada",
                    "categoria_evidencia": "POC_VALIDADA",
                    "vetor": "api_json_verificado_2",
                    "metodo": "GET",
                    "path_template": "/rest/admin/config",
                    "headers": {"Accept": "application/json"},
                    "criterios": {
                        "status_esperado": [200],
                        "content_type_esperado": "application/json",
                        "regex_corpo": '"config"',
                        "exigir_diferenca_soft404": True,
                    },
                },
                {
                    "id": "hip_b_multistep_diff",
                    "descricao": "Extrai ID e valida Response Diff",
                    "categoria_evidencia": "POC_VALIDADA",
                    "vetor": "api_diff_verificado",
                    "etapas": [
                        {
                            "nome": "listar",
                            "metodo": "GET",
                            "path_template": "/api/items",
                            "headers": {"Accept": "application/json"},
                            "criterios": {
                                "status_esperado": [200],
                                "content_type_esperado": "application/json",
                            },
                            "extrair_variaveis": [
                                {"nome": "rid", "fonte": "json", "expressao": "data.0.id", "obrigatoria": True}
                            ],
                            "gerar_prova": False,
                        },
                        {
                            "nome": "comparar",
                            "metodo": "GET",
                            "path_template": "/api/items/{{rid}}",
                            "headers": {"Accept": "application/json"},
                            "criterios": {
                                "status_esperado": [200],
                                "content_type_esperado": "application/json",
                                "comparar_com_path": "/api/items/999999",
                                "diff_esperado": "DIFERENTE",
                                "exigir_diferenca_soft404": True,
                            },
                            "gerar_prova": True,
                        },
                    ],
                },
            ]
        }

        jwt_fake_tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SECRETO999"
        probes_previos = [
            {"sonda_id": "s1", "metodo": "GET", "path": "/api/dead1", "status_http": 404, "etapa_ok": False, "confirmada": False, "motivo": "status_inesperado"},
            {"sonda_id": "s2", "metodo": "POST", "path": f"/rest/login?token={jwt_fake_tok}", "status_http": 403, "etapa_ok": False, "confirmada": False, "motivo": "status_inesperado"},
            {"sonda_id": "s3", "metodo": "GET", "path": "/api/ok", "status_http": 200, "etapa_ok": True, "confirmada": True, "motivo": "prova_confirmada"},
            *[
                {"sonda_id": f"x{i}", "metodo": "GET", "path": f"/api/fail_{i}", "status_http": 404, "etapa_ok": False, "confirmada": False, "motivo": "status_inesperado"}
                for i in range(10)
            ],
        ]
        ja_falhou = extrair_memoria_negativa_probes(probes_previos, limite=6)
        self.assertEqual(len(ja_falhou), 6)
        self.assertIn("GET /api/dead1:404", ja_falhou)
        self.assertNotIn(jwt_fake_tok, " ".join(ja_falhou))
        self.assertNotIn("GET /api/ok:200", ja_falhou)

        with _ServidorOllamaDivergenteADR037([resp_divergente]) as srv_oll:
            sint = SintetizadorSondasOllama(
                ollama_host="127.0.0.1",
                ollama_porta=srv_oll.porta,
                modelo="auto",
                auto_selecionar_modelo=True,
                modo_divergente=True,
            )
            ctx_vol = {
                "rotas_403": ["/ftp/backup.bak", "/rest/restricted"],
                "endpoints_js_por_metodo": {
                    "GET": ["/rest/admin/version", "/rest/admin/config", "/api/items"],
                    "POST": ["/rest/user/login", "/api/orders"],
                },
                "rotas_spa": [f"/#/view-{i}" for i in range(20)],
            }
            specs, n_inv, errs = sint.propor_sondas(
                ctx_vol,
                memoria_negativa=ja_falhou,
                max_sondas=2,
                timeout_s=5.0,
            )
            self.assertEqual(n_inv, 0)
            self.assertEqual(errs, ())
            self.assertEqual(len(specs), 2)
            # As 2 hipóteses mantidas possuem assinaturas estruturais distintas
            sig0 = extrair_assinatura_estrutural_sonda(specs[0])
            sig1 = extrair_assinatura_estrutural_sonda(specs[1])
            self.assertNotEqual(sig0.chave, sig1.chave)
            self.assertEqual({s.id for s in specs}, {"hip_a_json_1", "hip_b_multistep_diff"})

            # Verifica contrato de payload divergente + orçamento < 2500 chars
            pay = srv_oll.chat_payloads[0]
            self.assertAlmostEqual(float(pay["options"]["temperature"]), 0.32, places=2)
            self.assertEqual(int(pay["options"]["num_predict"]), 450)
            self.assertLess(sint.ultimo_prompt_chars, 2500)
            msg_user = str(pay["messages"][-1]["content"])
            self.assertIn("ja_falhou", msg_user)
            self.assertIn("GET /api/dead1:404", msg_user)
            self.assertNotIn(jwt_fake_tok, msg_user)
            self.assertGreaterEqual(int(sint.ultimo_trace_sintese.get("duplicatas_estruturais_removidas", 0)), 1)

        # Retry de autocorreção deve rejeitar {{r}} não extraído e voltar temperature para 0.1; modo profundo usa num_predict=680
        resp_invalida = {
            "sondas": [
                {
                    "id": "bad_var_nao_extraida",
                    "descricao": "Usa placeholder {{r}} sem etapa previa",
                    "categoria_evidencia": "POC_VALIDADA",
                    "vetor": "check_invalido",
                    "metodo": "GET",
                    "path_template": "{{r}}",
                    "criterios": {"status_esperado": [403]},
                }
            ]
        }
        with _ServidorOllamaDivergenteADR037([resp_invalida, resp_divergente]) as srv_ret:
            sint_ret = SintetizadorSondasOllama(
                ollama_host="127.0.0.1",
                ollama_porta=srv_ret.porta,
                modelo="qwen2.5-coder:3b",
                modo_divergente=True,
            )
            specs_r, _, _ = sint_ret.propor_sondas(
                {"endpoints_js": ["/rest/admin/version", "/api/items"]},
                modo_profundo=True,
                timeout_s=5.0,
            )
            self.assertEqual(len(srv_ret.chat_payloads), 2)
            self.assertAlmostEqual(float(srv_ret.chat_payloads[0]["options"]["temperature"]), 0.32, places=2)
            self.assertEqual(int(srv_ret.chat_payloads[0]["options"]["num_predict"]), 680)
            self.assertAlmostEqual(float(srv_ret.chat_payloads[1]["options"]["temperature"]), 0.1, places=2)
            self.assertGreaterEqual(len(specs_r), 2)

    def test_04_gate_conselho_nythral_murphy_retencao_e_promocao_exclusiva_sha256(self) -> None:
        resp_duas = {
            "sondas": [
                {
                    "id": "hip_confirmada_multistep",
                    "descricao": "Multi-step diff que confirma prova real",
                    "categoria_evidencia": "POC_VALIDADA",
                    "vetor": "api_diff_verificado",
                    "etapas": [
                        {
                            "nome": "s1",
                            "metodo": "GET",
                            "path_template": "/api/items",
                            "headers": {"Accept": "application/json"},
                            "criterios": {"status_esperado": [200], "content_type_esperado": "application/json"},
                            "extrair_variaveis": [
                                {"nome": "rid", "fonte": "json", "expressao": "data.0.id", "obrigatoria": True}
                            ],
                            "gerar_prova": False,
                        },
                        {
                            "nome": "s2",
                            "metodo": "GET",
                            "path_template": "/api/items/{{rid}}",
                            "headers": {"Accept": "application/json"},
                            "criterios": {
                                "status_esperado": [200],
                                "content_type_esperado": "application/json",
                                "comparar_com_path": "/api/items/999999",
                                "diff_esperado": "DIFERENTE",
                                "exigir_diferenca_soft404": True,
                            },
                            "gerar_prova": True,
                        },
                    ],
                },
                {
                    "id": "hip_exploratoria_403",
                    "descricao": "Hipotese valida contra rota 403 sem prova",
                    "categoria_evidencia": "POC_VALIDADA",
                    "vetor": "rota_restrita_check",
                    "metodo": "POST",
                    "path_template": "/rest/restricted",
                    "headers": {"Accept": "application/json"},
                    "body_json": {"probe": "check"},
                    "criterios": {
                        "status_esperado": [200],
                        "content_type_esperado": "application/json",
                        "exigir_diferenca_soft404": True,
                    },
                },
            ]
        }

        with _ServidorAppLabADR037() as srv_app, _ServidorOllamaDivergenteADR037([resp_duas]) as srv_oll:
            with tempfile.TemporaryDirectory() as tmpdir:
                db_path = os.path.join(tmpdir, "conselho_adr037.db")
                dir_sondas = Path(tmpdir) / "sondas"
                dir_sondas.mkdir(parents=True, exist_ok=True)
                shutil.copy2(
                    DIRETORIO_SONDAS_PADRAO / "01_prometheus_metrics_exposicao.json",
                    dir_sondas / "01_prometheus_metrics_exposicao.json",
                )
                gw = GerenciadorSQLiteWAL(db_path)
                try:
                    ny = MotorMLFerramentasNythral(db_gateway=gw)
                    mp = MotorMLOpsecMurphy(db_gateway=gw)
                    sint = SintetizadorSondasOllama(
                        ollama_host="127.0.0.1",
                        ollama_porta=srv_oll.porta,
                        modelo="qwen2.5-coder:3b",
                        modo_divergente=True,
                    )
                    pe_ok = PolicyEngine(gw)
                    pe_ok.criar_regra(
                        nome=f"allow_loopback_adr037_{srv_app.porta}",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(srv_app.porta,),
                        ferramentas=("validador_ofensivo",),
                    )
                    val = ValidadorControlado(policy_engine=pe_ok, timeout_padrao_s=3.0)
                    ctx = {
                        "endpoints_js_por_metodo": {
                            "GET": ["/api/items", "/rest/admin/version"],
                            "POST": ["/rest/restricted"],
                        },
                        "rotas_403": ["/rest/restricted"],
                    }

                    # Caso A: perfil NORMAL -> ambas rodam; apenas a confirmada SHA-256 persiste em sintetizadas/
                    res_a = val.executar_verificacao(
                        "127.0.0.1",
                        srv_app.porta,
                        rota_status="",
                        rota_config_js="",
                        contexto_dossie=ctx,
                        executar_sondas_declarativas=True,
                        diretorio_sondas=dir_sondas,
                        sintetizador_llm=sint,
                        persistir_sintetizadas=True,
                        nythral_ml=ny,
                        murphy_ml=mp,
                    )
                    self.assertIn("hip_confirmada_multistep", res_a.sondas_sintetizadas_aprovadas)
                    self.assertIn("hip_confirmada_multistep", res_a.sondas_sintetizadas_salvas)
                    self.assertNotIn("hip_exploratoria_403", res_a.sondas_sintetizadas_salvas)
                    arqs_sint = [p.name for p in (dir_sondas / "sintetizadas").glob("*.json")]
                    self.assertEqual(len(arqs_sint), 1)
                    self.assertIn("hip_confirmada_multistep.json", arqs_sint)

                    tr = dict(res_a.trace_sintetizador or {})
                    conselho = tr.get("conselho_candidatas") or []
                    self.assertEqual(len(conselho), 2)
                    self.assertTrue(all("assinatura_estrutural" in c and "b_nov" in c and "decisao_murphy" in c for c in conselho))
                    self.assertTrue(all(float(c.get("prob_det_murphy", 0.0)) > 0.0 for c in conselho))
                    mem_neg = tr.get("memoria_negativa_sessao") or []
                    self.assertTrue(any("/rest/restricted:403" in m for m in mem_neg))

                    # Verifica atualização em ml_nythral_sondas_padroes (B_nov zerou para a 403 e k_provas=1 para confirmada)
                    sp_403, _ = validar_esquema_sonda_declarativa(resp_duas["sondas"][1])
                    self.assertIsNotNone(sp_403)
                    sig_403 = extrair_assinatura_estrutural_sonda(sp_403)  # type: ignore[arg-type]
                    pont_pos_403 = ny.pontuar_candidata_sonda(sig_403.como_tupla())
                    self.assertEqual(pont_pos_403["n_exec"], 1)
                    self.assertEqual(pont_pos_403["k_provas"], 0)
                    self.assertAlmostEqual(pont_pos_403["b_nov"], 0.0, places=4)

                    # Caso B: Murphy elevada a FANTASMA -> retém sonda ruidosa (POST/multistep) antes de ir à rede
                    est_m = mp._obter_estado_sessao_alvo("127.0.0.1")
                    est_m["sinais_429"] = 12
                    est_m["waf_detectado"] = True
                    est_m["paranoia_max"] = 0.92
                    self.assertEqual(mp.obter_perfil_atual_alvo("127.0.0.1"), "FANTASMA")

                    reqs_antes = len(srv_app.requisicoes)
                    # Limpa sintetizadas para forçar nova avaliação das 2 hipóteses sob FANTASMA
                    shutil.rmtree(dir_sondas / "sintetizadas", ignore_errors=True)
                    res_b = val.executar_verificacao(
                        "127.0.0.1",
                        srv_app.porta,
                        rota_status="",
                        rota_config_js="",
                        contexto_dossie=ctx,
                        executar_sondas_declarativas=True,
                        diretorio_sondas=dir_sondas,
                        sintetizador_llm=sint,
                        persistir_sintetizadas=False,
                        nythral_ml=ny,
                        murphy_ml=mp,
                    )
                    tr_b = dict(res_b.trace_sintetizador or {})
                    conselho_b = tr_b.get("conselho_candidatas") or []
                    retidas = [c for c in conselho_b if c.get("retida")]
                    self.assertGreaterEqual(len(retidas), 1)
                    self.assertTrue(all(c.get("decisao_murphy") == "RETIDA_OPSEC" for c in retidas))
                    # Nenhuma requisição POST /rest/restricted foi enviada após elevação para FANTASMA
                    reqs_pos = srv_app.requisicoes[reqs_antes:]
                    self.assertNotIn(("POST", "/rest/restricted"), reqs_pos)
                finally:
                    gw.fechar()

    def test_05_introspecao_adr035_e_redacao_opsec_trace_divergente(self) -> None:
        jwt_raw = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIn0.SIGSECRETAADR037"
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "introspecao_adr037.db")
            logs_dir = Path(tmpdir) / "logs"
            gw_t5 = GerenciadorSQLiteWAL(db_path)
            try:
                garantir_tabela_dossie_servidores_alvo(gw_t5)
                _ = MotorMLTaticasYuki(db_gateway=gw_t5)
                _ = MotorMLFerramentasNythral(db_gateway=gw_t5)
                _ = MotorMLOpsecMurphy(db_gateway=gw_t5)
                log_op = LoggerOperacionalSessao(dir_logs=logs_dir, modelo_llm="mothermind:latest")
                trace_sint = {
                    "modelo_escolhido": "qwen2.5-coder:3b",
                    "origem_modelo": "api_tags_leve",
                    "modo_divergente": True,
                    "temperatura_usada": 0.32,
                    "num_predict_usado": 450,
                    "top_k_alvos": [{"metodo": "GET", "rota": "/api/items", "categoria": "endpoint_rest_js", "prioridade": 80}],
                    "ja_falhou_entrada": [f"GET /secret?token={jwt_raw}:403"],
                    "memoria_negativa_sessao": ["GET /rest/restricted:403", f"POST /auth?email=alice@alvo.local:401"],
                    "duplicatas_estruturais_removidas": 1,
                    "conselho_candidatas": [
                        {
                            "sonda_id": "hip_1",
                            "assinatura_estrutural": "GET|ms=1|diff=1|ext=1|crit=response_diff|rota=var_interpolada",
                            "r_beta": 0.5,
                            "b_nov": 0.25,
                            "prob_det_murphy": 0.12,
                            "score_cand": 0.708,
                            "perfil_murphy": "NORMAL",
                            "delay_s_murphy": 0.0,
                            "decisao_murphy": "PERMITIDA",
                            "retida": False,
                            "confirmada": True,
                            "persistida": True,
                        }
                    ],
                    "resultado_probes": [
                        {
                            "sonda_id": "hip_1",
                            "origem": "sintetizada",
                            "metodo": "GET",
                            "path": "/api/items/7",
                            "status_http": 200,
                            "confirmada": True,
                            "motivo": "prova_confirmada",
                            "assinatura_estrutural": "GET|ms=1|diff=1|ext=1|crit=response_diff|rota=var_interpolada",
                            "b_nov": 0.25,
                            "decisao_murphy": "PERMITIDA",
                        }
                    ],
                    "latencia_ms": 1420.5,
                    "retry_usado": False,
                    "esquemas_invalidos": 0,
                }
                log_op.registrar_validacao_declarativa(
                    alvo="127.0.0.1",
                    porta=3000,
                    resumo={"sondas_executadas": 2, "sondas_sintetizadas_geradas": 2},
                    trace_sintetizador=trace_sint,
                )
                ep = EndpointExterno(proto="tcp", porta=3000, servico="http")
                post = postura_indisponivel_padrao()
                corr = CorrelatorExternoInterno.correlacionar(
                    (ep,),
                    post,
                    session_id=log_op.session_id,
                    telemetria_declarativa={"sondas_executadas": 2, "sondas_sintetizadas_geradas": 2, "trace_sintetizador": trace_sint},
                )
                did = salvar_dossie_servidor_wal(
                    gw_t5,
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
                        sintese_llm="Resumo ADR-037.",
                        modelo_llm="mothermind:latest",
                        risco_score=corr.risco_score,
                        paranoia_media=0.0,
                        passos_executados=1,
                        criado_em=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    )
                )
                log_op.fechar()

                rel = explicar_dossie(db_path, dossie_id=did, logs_dir=logs_dir)
                diag = rel["diagnostico_validacao_declarativa"]
                self.assertTrue(diag["modo_divergente"])
                self.assertEqual(len(diag["conselho_candidatas"]), 1)
                self.assertAlmostEqual(float(diag["conselho_candidatas"][0]["b_nov"]), 0.25, places=4)
                self.assertEqual(diag["conselho_candidatas"][0]["decisao_murphy"], "PERMITIDA")
                self.assertGreaterEqual(len(diag["memoria_negativa_sessao"]), 1)

                dump_json = json.dumps(rel, ensure_ascii=False)
                self.assertNotIn(jwt_raw, dump_json)
                self.assertNotIn("alice@alvo.local", dump_json)

                txt = formatar_explicacao_terminal(rel)
                self.assertIn("Conselho", txt)
                self.assertIn("B_nov=0.25", txt)

                st = obter_status_vivo(db_path, ollama_endpoint="http://127.0.0.1:1", logs_dir=logs_dir, timeout_ollama_s=0.3)
                self.assertIn("padroes_sondas", st["triade_ml"]["nythral"])
            finally:
                gw_t5.fechar()

    def test_06_invariantes_adr037_prompt_sintese_15_colunas_e_catalogo(self) -> None:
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

        with tempfile.TemporaryDirectory() as tmpdir:
            db_tmp = os.path.join(tmpdir, "adr037_inv.db")
            gw_inv = GerenciadorSQLiteWAL(db_tmp)
            try:
                garantir_tabela_dossie_servidores_alvo(gw_inv)
                with contextlib.closing(sqlite3.connect(db_tmp)) as conn:
                    cols = conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()
                    self.assertEqual(len(cols), 15)
            finally:
                gw_inv.fechar()


if __name__ == "__main__":
    unittest.main()
