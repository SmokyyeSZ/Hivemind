"""
Suíte TDD Zero-Mocks da ADR-035 — Introspecção Cognitiva & Rastro de Decisão.

Valida com componentes reais (SQLite WAL, MotherMind, CoordenadorTriadeML,
LoggerOperacionalSessao, ValidadorControlado, ProbeRunner, SintetizadorSondasOllama,
servidores HTTP reais em loopback e CLI `main.py`):
1. Elo exato `dossie_id <-> session_id` dentro de `correlacao_json` preservando 15 colunas
   em `dossie_servidores_alvo` e fallback temporal para dossiês legados;
2. Registro de candidatas descartadas da Nythral (`receita_id`, `score_ucb`, `taxa_sucesso`,
   `motivo_descarte`: `score_ucb_inferior`, `prerequisito_nao_satisfeito`, `cooldown_flag`);
3. Evolução passo-a-passo da Tríade ML (Yuki/Nythral/Murphy) no JSONL e reconstrução da
   linha do tempo em `explicar_dossie`;
4. Trace estruturado do `SintetizadorSondasOllama` + `ProbeRunner` (incluindo status HTTP
   de sondas que não confirmam prova) sob redação OPSEC estrita da Regra 4;
5. Saída válida de `main.py explicar --dossie N --json`, `main.py explicar --ultima --json`,
   `main.py status --vivo --json` e comandos de console `/explicar` e `/status --vivo`;
6. Preservação do SHA-256 byte-estático de `_construir_system_prompt_react()`.
"""

from __future__ import annotations

from contextlib import closing, redirect_stdout
from datetime import datetime
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from typing import Any, Dict, List

import main as cli_main
from Core.analisador_servidor import (
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    EndpointExterno,
    garantir_tabela_dossie_servidores_alvo,
    postura_indisponivel_padrao,
    salvar_dossie_servidor_wal,
)
from Core.coordenador_triade_ml import CoordenadorTriadeML
from Core.introspecao_cognitiva import (
    VERSAO_ESQUEMA_INTROSPECAO,
    executar_comando_introspecao_console,
    explicar_dossie,
    obter_status_vivo,
    resolver_sessao_por_dossie,
)
from Core.logger_operacional import LoggerOperacionalSessao
from Core.ml_murphy_opsec import MotorMLOpsecMurphy
from Core.ml_nythral_ferramentas import ContextoFerramentaML, MotorMLFerramentasNythral
from Core.ml_yuki_taticas import MotorMLTaticasYuki
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import (
    SintetizadorSondasOllama,
    ValidadorControlado,
)


class _HandlerAlvoHTTPReal(BaseHTTPRequestHandler):
    """Servidor HTTP real em loopback para exercitar ProbeRunner com 200 e 403 reais."""

    def log_message(self, format: str, *args: Any) -> None:
        return None

    def do_GET(self) -> None:
        if self.path == "/api/public/info":
            body = json.dumps({"status": "ok", "service": "lab-adr035", "items": [{"id": 1}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/api/private/secret":
            body = b'{"error":"forbidden"}'
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"<!doctype html><html><body>not found</body></html>"
        self.send_response(404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _HandlerOllamaLocalReal(BaseHTTPRequestHandler):
    """Servidor HTTP real compatível com `/api/tags`, `/api/ps` e `/api/chat` em loopback."""

    proposta_resposta: Dict[str, Any] = {}

    def log_message(self, format: str, *args: Any) -> None:
        return None

    def do_GET(self) -> None:
        if self.path == "/api/tags":
            payload = {"models": [{"name": "qwen2.5-coder:3b", "size": 1930000000}]}
        elif self.path == "/api/ps":
            payload = {
                "models": [
                    {
                        "name": "qwen2.5-coder:3b",
                        "size": 1930000000,
                        "expires_at": "2026-12-06T22:00:00Z",
                    }
                ]
            }
        else:
            self.send_response(404)
            self.end_headers()
            return
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        comp = int(self.headers.get("Content-Length", "0") or "0")
        if comp > 0:
            self.rfile.read(comp)
        if self.path != "/api/chat":
            self.send_response(404)
            self.end_headers()
            return
        envelope = {
            "model": "qwen2.5-coder:3b",
            "message": {
                "role": "assistant",
                "content": json.dumps(self.proposta_resposta, ensure_ascii=False),
            },
            "done": True,
        }
        raw = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TestADR035IntrospeccaoCognitiva(unittest.TestCase):
    """Testes integrados zero-mocks da ADR-035."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.base_dir = Path(self._tmpdir.name)
        self.db_path = str(self.base_dir / "hivemind_adr035.db")
        self.logs_dir = self.base_dir / "Logs_Operacionais"
        self.sondas_dir = self.base_dir / "sondas_decl"
        self.sondas_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _criar_dossie_real(
        self,
        gw: GerenciadorSQLiteWAL,
        *,
        alvo: str = "127.0.0.1",
        session_id: str = "",
        telemetria_declarativa: Dict[str, Any] | None = None,
    ) -> int:
        ep = EndpointExterno(
            proto="tcp",
            porta=3000,
            servico="http",
            versao="Node.js",
            banner="HTTP/1.1 200 OK",
            origem_ferramenta="nmap",
            estado_porta="open",
        )
        post = postura_indisponivel_padrao(
            modo_coleta="APLICACAO_PORTA_ISOLADA",
            status_coleta="NAO_SOLICITADA",
            erro="Teste ADR-035",
        )
        corr = CorrelatorExternoInterno.correlacionar(
            (ep,),
            post,
            telemetria_declarativa=telemetria_declarativa,
            session_id=session_id,
        )
        dos = DossieServidorAlvo(
            id=None,
            alvo_canonico=alvo,
            modo_interno=post.modo_coleta,
            host_ssh="",
            status_externo="OK",
            status_interno=post.status_coleta,
            superficie_externa=(ep,),
            postura_interna=post,
            correlacao=corr,
            sintese_llm="Resumo determinístico ADR-035.",
            modelo_llm="mothermind:latest",
            risco_score=corr.risco_score,
            paranoia_media=0.1,
            passos_executados=2,
            criado_em=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        )
        return salvar_dossie_servidor_wal(gw, dos, session_id=session_id)

    def test_01_elo_exato_dossie_session_id_15_colunas_e_fallback_legado(self) -> None:
        """Verifica `session_id` em `correlacao_json`, 15 colunas preservadas e fallback temporal."""
        gw = GerenciadorSQLiteWAL(self.db_path)
        try:
            garantir_tabela_dossie_servidores_alvo(gw)
            with LoggerOperacionalSessao(
                modo="dossie",
                dir_logs=self.logs_dir,
                db_path=self.db_path,
                modelo_llm="mothermind:latest",
            ) as log_op:
                did = self._criar_dossie_real(gw, alvo="127.0.0.1", session_id=log_op.session_id)

            with closing(sqlite3.connect(self.db_path)) as conn:
                cols = conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()
                self.assertEqual(len(cols), 15, "Tabela dossie_servidores_alvo deve manter exatamente 15 colunas.")
                row_corr = conn.execute(
                    "SELECT correlacao_json FROM dossie_servidores_alvo WHERE id = ?",
                    (did,),
                ).fetchone()
                self.assertIsNotNone(row_corr)
                corr_obj = json.loads(str(row_corr[0]))
                self.assertEqual(corr_obj.get("session_id"), log_op.session_id)

            elo = resolver_sessao_por_dossie(self.db_path, did, logs_dir=self.logs_dir)
            self.assertEqual(elo["session_id"], log_op.session_id)
            self.assertEqual(elo["metodo_resolucao"], "elo_exato_correlacao_json")
            self.assertTrue(Path(str(elo["arquivo_jsonl"])).is_file())

            # Dossiê legado sem session_id (simula #1–#47): deve resolver via fallback temporal seguro
            did_legado = self._criar_dossie_real(gw, alvo="127.0.0.1", session_id="")
            elo_fb = resolver_sessao_por_dossie(self.db_path, did_legado, logs_dir=self.logs_dir)
            self.assertEqual(elo_fb["session_id"], log_op.session_id)
            self.assertEqual(elo_fb["metodo_resolucao"], "fallback_janela_temporal")
        finally:
            gw.fechar()

    def test_02_nythral_candidatas_descartadas_e_motivos_deterministico(self) -> None:
        """Valida registro de receitas descartadas na Nythral com `score_ucb`, `taxa_sucesso` e `motivo_descarte`."""
        gw = GerenciadorSQLiteWAL(self.db_path)
        try:
            yuki = MotorMLTaticasYuki(db_gateway=gw)
            nyth = MotorMLFerramentasNythral(db_gateway=gw)
            murphy = MotorMLOpsecMurphy(db_gateway=gw)
            ctx = ContextoFerramentaML(
                alvo_local=1.0,
                tem_http=1.0,
                eh_root=0.0,
                postura_red=1.0,
                portas_conhecidas=1,
                porta_http_alvo=3000,
            )
            # Injeta penalidade empírica real na flag `--version-light` para acionar motivo `cooldown_flag`
            nyth.registrar_execucao_real(
                ferramenta="nmap",
                args_usados=("-sT", "-Pn", "-sV", "--version-light", "-T4", "127.0.0.1"),
                ctx=ctx,
                rc=2,
                causa="CLI_SYNTAX_ERROR",
                duracao_ms=120.0,
                flags_culpadas=("--version-light",),
            )
            vencedora, descartadas = nyth.avaliar_candidatas_receita(
                "nmap", ctx, alvo="127.0.0.1", tatica_alvo="recon_portas_inicial"
            )
            self.assertIsNotNone(vencedora)
            self.assertGreaterEqual(len(descartadas), 2)
            motivos = {d["motivo_descarte"] for d in descartadas}
            self.assertTrue(
                bool(motivos & {"score_ucb_inferior", "prerequisito_nao_satisfeito", "cooldown_flag"}),
                f"Motivos inesperados: {motivos}",
            )
            for item in descartadas:
                self.assertIn("receita_id", item)
                self.assertIn("score_ucb", item)
                self.assertIn("taxa_sucesso", item)
                self.assertIn("motivo_descarte", item)

            coord = CoordenadorTriadeML(yuki_ml=yuki, nythral_ml=nyth, murphy_ml=murphy)
            est, ctx_b = coord.construir_estado_e_contexto(alvo_missao="127.0.0.1", porta_alvo_explicita=3000)
            brief_txt, payload = coord.gerar_briefing_compacto(est, ctx_b, alvo_missao="127.0.0.1", top_k=3)
            self.assertIn("[BRIEFING_TRIADE_ML]", brief_txt)
            self.assertIn("nythral_descartadas", payload)
            self.assertGreater(len(payload["nythral_descartadas"]), 0)
            # Invariante ADR-026 preservada: zero imposto de tokens/chaves da Murphy no briefing LLM
            self.assertNotIn("murphy", payload)
        finally:
            gw.fechar()

    def test_03_evolucao_passo_a_passo_triade_no_jsonl_e_reconstrucao(self) -> None:
        """Verifica gravação passo-a-passo da Tríade (Yuki/Nythral/Murphy) e reconstrução em `explicar_dossie`."""
        gw = GerenciadorSQLiteWAL(self.db_path)
        try:
            garantir_tabela_dossie_servidores_alvo(gw)
            coord = CoordenadorTriadeML(
                yuki_ml=MotorMLTaticasYuki(db_gateway=gw),
                nythral_ml=MotorMLFerramentasNythral(db_gateway=gw),
                murphy_ml=MotorMLOpsecMurphy(db_gateway=gw),
            )
            with LoggerOperacionalSessao(
                modo="dossie",
                dir_logs=self.logs_dir,
                db_path=self.db_path,
                modelo_llm="mothermind:latest",
            ) as log_op:
                est0, ctx0 = coord.construir_estado_e_contexto(alvo_missao="127.0.0.1", porta_alvo_explicita=3000)
                _, pl0 = coord.gerar_briefing_compacto(est0, ctx0, alvo_missao="127.0.0.1", top_k=3)
                coord.registrar_snapshot_triade_passo(log_op, 0, pl0)

                # Passo 1 simulado com eventos reais do logger operacional
                log_op.registrar_chamada_llm(
                    etapa="react_passo_1",
                    modelo="mothermind:latest",
                    metricas={"wall_ms": 1420.0, "prompt_tok": 900, "cached_tok": 800, "eval_tok": 64},
                    payload_resposta_raw={
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "nmap",
                        "args": ["-sV", "-p", "3000"],
                        "justificativa": "Enumerar serviço na porta 3000",
                    },
                )
                dec_m1 = coord.modular_opsec_pre_execucao(
                    ferramenta="nmap",
                    args=("-sV", "-p", "3000"),
                    alvo="127.0.0.1",
                    logger_operacional=log_op,
                )
                log_op.registrar_execucao_ferramenta(
                    ferramenta="nmap",
                    argv=("nmap", "-sV", "-p", "3000", "127.0.0.1"),
                    alvo="127.0.0.1",
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=320.5,
                    stdout="3000/tcp open http",
                )
                coord.registrar_feedback_execucao(
                    estado=est0,
                    ctx=ctx0,
                    ferramenta="nmap",
                    args_usados=("-sV", "-p", "3000"),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=320.5,
                    novas_portas_open=1,
                    logger_operacional=log_op,
                )
                _, pl1 = coord.gerar_briefing_compacto(est0, ctx0, alvo_missao="127.0.0.1", top_k=2)
                coord.registrar_snapshot_triade_passo(log_op, 1, pl1, dec_murphy=dec_m1)

                did = self._criar_dossie_real(gw, alvo="127.0.0.1", session_id=log_op.session_id)

            rel = explicar_dossie(self.db_path, dossie_id=did, logs_dir=self.logs_dir)
            self.assertEqual(rel["versao_esquema"], VERSAO_ESQUEMA_INTROSPECAO)
            self.assertEqual(rel["resumo"]["dossie_id"], did)
            self.assertEqual(rel["resumo"]["session_id"], log_op.session_id)
            self.assertEqual(rel["resumo"]["metodo_resolucao_sessao"], "elo_exato_correlacao_json")
            self.assertGreaterEqual(len(rel["evolucao_triade"]), 2)
            self.assertEqual([e["passo"] for e in rel["evolucao_triade"][:2]], [0, 1])
            self.assertEqual(len(rel["linha_do_tempo"]), 1)
            p1 = rel["linha_do_tempo"][0]
            self.assertEqual(p1["mother"]["ferramenta"], "nmap")
            self.assertIsNotNone(p1.get("murphy"))
            self.assertIn("prob_deteccao", p1["murphy"])
            self.assertIsNotNone(p1.get("aprendizado_ml"))
            self.assertIsNotNone(p1["aprendizado_ml"]["r_yuki"])
        finally:
            gw.fechar()

    def test_04_trace_sintetizador_e_probes_com_redacao_opsec_regra4(self) -> None:
        """Verifica trace estruturado do sintetizador + ProbeRunner (200 e 403) e redação OPSEC Regra 4."""
        srv_alvo = ThreadingHTTPServer(("127.0.0.1", 0), _HandlerAlvoHTTPReal)
        porta_alvo = int(srv_alvo.server_address[1])
        t_alvo = threading.Thread(target=srv_alvo.serve_forever, daemon=True)
        t_alvo.start()

        jwt_falso = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SIGSECRETA999"
        _HandlerOllamaLocalReal.proposta_resposta = {
            "sondas": [
                {
                    "id": "sint_public_info_adr035",
                    "descricao": "Valida JSON publico (contato alice.admin@alvo.local)",
                    "categoria_evidencia": "POC_VALIDADA",
                    "vetor": "api_json_verificado",
                    "metodo": "GET",
                    "path_template": "/api/public/info",
                    "headers": {
                        "Accept": "application/json",
                        "Authorization": f"Bearer {jwt_falso}",
                        "Cookie": "session_id=segredo_cookie_xyz",
                    },
                    "criterios": {
                        "status_esperado": [200],
                        "content_type_esperado": "application/json",
                        "regex_corpo": '"lab-adr035"',
                        "exigir_diferenca_soft404": True,
                    },
                },
                {
                    "id": "sint_private_403_adr035",
                    "descricao": "Verifica rota 403 com password=SenhaUltraSecreta99",
                    "categoria_evidencia": "POC_VALIDADA",
                    "vetor": "api_privada_check",
                    "metodo": "GET",
                    "path_template": "/api/private/secret",
                    "headers": {"Accept": "application/json"},
                    "criterios": {
                        "status_esperado": [200],
                        "content_type_esperado": "application/json",
                        "exigir_diferenca_soft404": True,
                    },
                },
            ]
        }
        srv_ollama = ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOllamaLocalReal)
        porta_ollama = int(srv_ollama.server_address[1])
        t_ollama = threading.Thread(target=srv_ollama.serve_forever, daemon=True)
        t_ollama.start()

        try:
            sint = SintetizadorSondasOllama(
                ollama_host="127.0.0.1",
                ollama_porta=porta_ollama,
                modelo="auto",
                auto_selecionar_modelo=True,
            )
            with tempfile.TemporaryDirectory() as tmpdir_pe:
                gw_pol = GerenciadorSQLiteWAL(os.path.join(tmpdir_pe, "policy_adr035.db"))
                try:
                    pe_ok = PolicyEngine(gw_pol)
                    pe_ok.criar_regra(
                        nome=f"allow_loopback_adr035_{porta_alvo}",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(porta_alvo,),
                        ferramentas=("validador_ofensivo",),
                    )
                    val = ValidadorControlado(policy_engine=pe_ok, timeout_padrao_s=3.0)
                    ctx_dossie = {
                        "rotas_descobertas": ["/api/public/info", "/api/private/secret"],
                        "endpoints_js": [
                            {"metodo": "GET", "rota": "/api/public/info"},
                            {"metodo": "GET", "rota": "/api/private/secret"},
                        ],
                        "achados_web": ["HTTP 403 em /api/private/secret"],
                        "rotas_spa": ["/login"],
                    }
                    res_v = val.executar_verificacao(
                        "127.0.0.1",
                        porta_alvo,
                        rota_status="",
                        rota_config_js="",
                        contexto_dossie=ctx_dossie,
                        executar_sondas_declarativas=True,
                        diretorio_sondas=self.sondas_dir,
                        sintetizador_llm=sint,
                        persistir_sintetizadas=True,
                    )
                finally:
                    gw_pol.fechar()
            self.assertIsNotNone(res_v.trace_sintetizador)
            tr = dict(res_v.trace_sintetizador or {})
            self.assertEqual(tr["modelo_escolhido"], "qwen2.5-coder:3b")
            self.assertGreaterEqual(len(tr["top_k_alvos"]), 2)
            self.assertFalse(tr["retry_usado"])
            self.assertGreaterEqual(float(tr["latencia_ms"]), 0.0)
            self.assertTrue(bool(tr["proposta_raw_redigida"]))

            # Garante que tanto a sonda confirmada (200) quanto a não confirmada (403) constam no trace
            probes = tr["resultado_probes"]
            mapa_probes = {p["sonda_id"]: p for p in probes}
            self.assertIn("sint_public_info_adr035", mapa_probes)
            self.assertEqual(mapa_probes["sint_public_info_adr035"]["status_http"], 200)
            self.assertTrue(mapa_probes["sint_public_info_adr035"]["confirmada"])
            self.assertIn("sint_private_403_adr035", mapa_probes)
            self.assertEqual(mapa_probes["sint_private_403_adr035"]["status_http"], 403)
            self.assertFalse(mapa_probes["sint_private_403_adr035"]["confirmada"])
            self.assertEqual(mapa_probes["sint_private_403_adr035"]["motivo"], "status_inesperado")

            # Auditoria OPSEC Regra 4: ZERO vazamento de segredos crus no trace ou no JSONL
            trace_dump = json.dumps(tr, ensure_ascii=False)
            for segredo_cru in (
                "SIGSECRETA999",
                "segredo_cookie_xyz",
                "SenhaUltraSecreta99",
                "alice.admin@alvo.local",
            ):
                self.assertNotIn(segredo_cru, trace_dump, f"Vazamento OPSEC Regra 4 no trace: {segredo_cru}")

            # Persistir no JSONL e inspecionar via `main.py explicar` e `main.py status --vivo`
            gw_t4 = GerenciadorSQLiteWAL(self.db_path)
            try:
                garantir_tabela_dossie_servidores_alvo(gw_t4)
                _ = MotorMLTaticasYuki(db_gateway=gw_t4)
                _ = MotorMLFerramentasNythral(db_gateway=gw_t4)
                _ = MotorMLOpsecMurphy(db_gateway=gw_t4)
                with LoggerOperacionalSessao(
                    modo="dossie",
                    dir_logs=self.logs_dir,
                    db_path=self.db_path,
                    modelo_llm="mothermind:latest",
                ) as log_op:
                    log_op.registrar_validacao_declarativa(
                        alvo="127.0.0.1",
                        porta=porta_alvo,
                        resumo={
                            "sondas_executadas": res_v.sondas_executadas,
                            "sondas_aprovadas": list(res_v.sondas_aprovadas),
                            "modelo_sintetizador": res_v.modelo_sintetizador,
                        },
                        trace_sintetizador=tr,
                    )
                    did = self._criar_dossie_real(
                        gw_t4,
                        alvo="127.0.0.1",
                        session_id=log_op.session_id,
                        telemetria_declarativa={
                            "sondas_executadas": res_v.sondas_executadas,
                            "sondas_aprovadas": list(res_v.sondas_aprovadas),
                            "sondas_sintetizadas_geradas": res_v.sondas_sintetizadas_geradas,
                            "sondas_sintetizadas_aprovadas": list(res_v.sondas_sintetizadas_aprovadas),
                            "receitas_persistidas": list(res_v.sondas_sintetizadas_salvas),
                            "modelo_sintetizador": res_v.modelo_sintetizador,
                            "esquemas_invalidos": res_v.esquemas_invalidos,
                            "trace_sintetizador": tr,
                        },
                    )
            finally:
                gw_t4.fechar()

            # CLI: main.py explicar --dossie N --json
            buf_exp = io.StringIO()
            with redirect_stdout(buf_exp):
                rc_exp = cli_main.main(
                    [
                        "explicar",
                        "--dossie",
                        str(did),
                        "--db",
                        self.db_path,
                        "--logs-dir",
                        str(self.logs_dir),
                        "--json",
                    ]
                )
            self.assertEqual(rc_exp, 0)
            exp_obj = json.loads(buf_exp.getvalue())
            self.assertEqual(exp_obj["resumo"]["dossie_id"], did)
            diag_v = exp_obj["diagnostico_validacao_declarativa"]
            self.assertEqual(diag_v["modelo_escolhido"], "qwen2.5-coder:3b")
            self.assertGreaterEqual(len(diag_v["resultado_probes"]), 2)
            for segredo_cru in ("SIGSECRETA999", "segredo_cookie_xyz", "SenhaUltraSecreta99"):
                self.assertNotIn(segredo_cru, buf_exp.getvalue())

            # CLI: main.py explicar --ultima --json
            buf_ult = io.StringIO()
            with redirect_stdout(buf_ult):
                rc_ult = cli_main.main(
                    [
                        "explicar",
                        "--ultima",
                        "--db",
                        self.db_path,
                        "--logs-dir",
                        str(self.logs_dir),
                        "--json",
                    ]
                )
            self.assertEqual(rc_ult, 0)
            self.assertEqual(json.loads(buf_ult.getvalue())["resumo"]["dossie_id"], did)

            # CLI: main.py status --vivo --json (usando servidor Ollama real em loopback)
            buf_st = io.StringIO()
            with redirect_stdout(buf_st):
                rc_st = cli_main.main(
                    [
                        "status",
                        "--vivo",
                        "--db",
                        self.db_path,
                        "--logs-dir",
                        str(self.logs_dir),
                        "--endpoint",
                        f"http://127.0.0.1:{porta_ollama}",
                        "--json",
                    ]
                )
            self.assertEqual(rc_st, 0)
            st_obj = json.loads(buf_st.getvalue())
            self.assertEqual(st_obj["modo_leitura"], "ro")
            self.assertTrue(st_obj["banco_wal"]["integridade_ok"])
            self.assertEqual(st_obj["triade_ml"]["status_saude"], "SAUDAVEL")
            self.assertTrue(st_obj["ollama"]["online"])
            self.assertEqual(st_obj["ultimo_dossie"]["id"], did)

            # Slash command helper no console (`/explicar` e `/status --vivo`)
            ok_c1, res_c1, lin_c1 = executar_comando_introspecao_console(
                "explicar",
                ["--dossie", str(did)],
                db_path=self.db_path,
                logs_dir=self.logs_dir,
            )
            self.assertTrue(ok_c1)
            self.assertIn(f"Dossiê #{did}", res_c1)
            self.assertGreater(len(lin_c1), 0)

            ok_c2, res_c2, _ = executar_comando_introspecao_console(
                "status",
                ["--vivo"],
                db_path=self.db_path,
                logs_dir=self.logs_dir,
                ollama_endpoint=f"http://127.0.0.1:{porta_ollama}",
            )
            self.assertTrue(ok_c2)
            self.assertIn("[STATUS-VIVO RO]", res_c2)
        finally:
            srv_alvo.shutdown()
            srv_alvo.server_close()
            srv_ollama.shutdown()
            srv_ollama.server_close()

    def test_05_invariantes_adr035_sintese_e_status_vivo_offline_seguro(self) -> None:
        """Confirma SHA-256 de síntese e degradação limpa sem Ollama."""
        p_sint = SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE
        self.assertEqual(
            hashlib.sha256(p_sint.encode("utf-8")).hexdigest(),
            "f246a657d7d29c2aec87eeec24e3186fa9ecd19d5062e3fdfa834f20b0e1af67",
        )

        gw_off = GerenciadorSQLiteWAL(self.db_path)
        try:
            garantir_tabela_dossie_servidores_alvo(gw_off)
            _ = MotorMLTaticasYuki(db_gateway=gw_off)
            _ = MotorMLFerramentasNythral(db_gateway=gw_off)
            _ = MotorMLOpsecMurphy(db_gateway=gw_off)
        finally:
            gw_off.fechar()
        st_off = obter_status_vivo(
            self.db_path,
            ollama_endpoint="http://127.0.0.1:1",
            logs_dir=self.logs_dir,
            timeout_ollama_s=0.4,
        )
        self.assertFalse(st_off["ollama"]["online"])
        self.assertTrue(st_off["banco_wal"]["integridade_ok"])
        self.assertEqual(st_off["triade_ml"]["status_saude"], "SAUDAVEL")


if __name__ == "__main__":
    unittest.main()
