"""
Suíte TDD Zero-Mocks da ADR-036 — Modo Parceira / Despachante Cirúrgico Ad-Hoc.

Valida com servidores HTTP reais em loopback, SQLite WAL, PolicyEngine real e CLI `main.py`:
1. `preaquecer_modelos_ollama()` consultando `/api/ps`, aquecendo via `/api/chat` (`num_predict=1`)
   e pulando modelos já residentes (0 chamadas extras) + degradação limpa offline;
2. Classificação cognitiva JSON via loopback `/api/chat` nas 4 intenções canônicas
   (`EXPLICAR_DOSSIE`, `INSPECIONAR_WEB_JS`, `EXECUTAR_SONDA_PONTUAL`, `AUDITORIA_COMPLETA`)
   + 1 retry em caso de esquema inválido;
3. Execução cirúrgica `INSPECIONAR_WEB_JS` contra servidor HTTP loopback real em `< 5s`,
   filtrando endpoints de autenticação e redigindo JWT/senhas/e-mails (Regra 4 OPSEC);
4. Execução cirúrgica `EXPLICAR_DOSSIE` (ficha `V01` sem alucinação + `curl` redigido) e
   `EXECUTAR_SONDA_PONTUAL` (`SintetizadorSondasOllama` + `ProbeRunner` + veto `PolicyEngine`)
   via CLI `main.py pedir ... --json`;
5. Fallback seguro quando o Ollama estiver offline + invariantes (SHA-256 ReAct e 15 colunas).
"""

from __future__ import annotations

from contextlib import closing, redirect_stdout
from datetime import datetime
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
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
    postura_indisponivel_padrao,
)
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.despachante_cirurgico import DespachanteCirurgico
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM
from Core.logger_operacional import LoggerOperacionalSessao
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import preaquecer_modelos_ollama
from mother import MotherMind


class _HandlerWebLabADR036(BaseHTTPRequestHandler):
    """Servidor web HTTP real em loopback com HTML SPA, bundle JS e endpoint JSON."""

    def log_message(self, format: str, *args: Any) -> None:
        return None

    def do_GET(self) -> None:
        if self.path in ("/", "/index.html"):
            html = (
                '<!doctype html><html><head><title>Lab ADR-036</title></head>'
                '<body><script type="module" src="/assets/app.js"></script></body></html>'
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Powered-By", "LabADR036")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if self.path == "/assets/app.js":
            jwt_seg = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI5OTkifQ.SEGREDOJWTADR036"
            js_code = (
                f"// dev note admin.lab@interno.local password=SenhaLab36! token={jwt_seg}\n"
                'const routes = [{path: "login"}, {path: "profile"}, {path: "orders"}];\n'
                'function doLogin(h){ return h.post("/rest/user/login", {email: "x"}); }\n'
                'function resetPw(h){ return h.post("/rest/user/reset-password", {}); }\n'
                'function listCatalog(h){ return h.get("/api/products"); }\n'
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(js_code)))
            self.end_headers()
            self.wfile.write(js_code)
            return

        if self.path == "/api/status":
            body = json.dumps({"status": "healthy", "build": "adr036-live"}).encode("utf-8")
            self.send_response(200)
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


def _criar_servidor_ollama_real() -> tuple[ThreadingHTTPServer, Dict[str, Any]]:
    """Cria servidor HTTP real compatível com Ollama (`/api/tags`, `/api/ps`, `/api/chat`)."""
    estado: Dict[str, Any] = {
        "tags_models": [{"name": "qwen2.5-coder:3b", "size": 1930000000}],
        "ps_models": [],
        "respostas_chat": [],
        "chat_reqs": [],
    }

    class _HandlerOllamaReal(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return None

        def do_GET(self) -> None:
            if self.path == "/api/tags":
                payload = {"models": list(estado["tags_models"])}
            elif self.path == "/api/ps":
                payload = {"models": list(estado["ps_models"])}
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
            body_raw = self.rfile.read(comp).decode("utf-8", errors="replace") if comp > 0 else "{}"
            req_obj = json.loads(body_raw)
            estado["chat_reqs"].append(req_obj)
            if estado["respostas_chat"]:
                resp_item = estado["respostas_chat"].pop(0)
            else:
                resp_item = "ok"
            conteudo = resp_item if isinstance(resp_item, str) else json.dumps(resp_item, ensure_ascii=False)
            envelope = {
                "model": str(req_obj.get("model") or "qwen2.5-coder:3b"),
                "message": {"role": "assistant", "content": conteudo},
                "done": True,
            }
            raw = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOllamaReal)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, estado


class TestADR036DespachanteCirurgico(unittest.TestCase):
    """Testes integrados zero-mocks da ADR-036."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.base_dir = Path(self._tmpdir.name)
        self.db_path = str(self.base_dir / "hivemind_adr036.db")
        self.logs_dir = self.base_dir / "Logs_Operacionais"
        self.sondas_dir = self.base_dir / "sondas_decl"
        self.sondas_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_01_preaquecer_modelos_ollama_real_e_pula_ja_carregado(self) -> None:
        """Valida pré-aquecimento via `/api/ps` + `/api/chat`, skip de já residente e offline seguro."""
        srv, est = _criar_servidor_ollama_real()
        porta = int(srv.server_address[1])
        try:
            # 1) Nenhum modelo carregado em /api/ps -> deve disparar 1 warmup com num_predict=1
            res1 = preaquecer_modelos_ollama("127.0.0.1", porta, assincrono=False, timeout_s=5.0)
            self.assertTrue(res1["online"])
            self.assertTrue(res1["disparado"])
            self.assertEqual(res1["aquecidos"], ["qwen2.5-coder:3b"])
            self.assertEqual(len(est["chat_reqs"]), 1)
            self.assertEqual(est["chat_reqs"][0]["options"]["num_predict"], 1)
            self.assertEqual(est["chat_reqs"][0]["keep_alive"], "15m")

            # 2) Modelo já presente em /api/ps -> 0 novas chamadas /api/chat
            est["ps_models"] = [{"name": "qwen2.5-coder:3b", "size": 1930000000}]
            res2 = preaquecer_modelos_ollama("127.0.0.1", porta, assincrono=False, timeout_s=5.0)
            self.assertTrue(res2["online"])
            self.assertFalse(res2["disparado"])
            self.assertEqual(res2["ja_carregados"], ["qwen2.5-coder:3b"])
            self.assertEqual(len(est["chat_reqs"]), 1)

            # 3) Ollama offline -> retorno estruturado sem exceção
            res_off = preaquecer_modelos_ollama("127.0.0.1", 1, assincrono=False, timeout_s=1.0)
            self.assertFalse(res_off["online"])
            self.assertFalse(res_off["disparado"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_02_classificacao_4_intencoes_e_retry_esquema_via_loopback(self) -> None:
        """Valida classificação JSON nas 4 intenções canônicas e autocorreção com 1 retry."""
        srv, est = _criar_servidor_ollama_real()
        porta = int(srv.server_address[1])
        try:
            desp = DespachanteCirurgico(
                db_path=self.db_path,
                logs_dir=self.logs_dir,
                ollama_host="127.0.0.1",
                ollama_porta=porta,
            )

            # 1) Retry de esquema inválido -> corrigido na 2a resposta
            est["respostas_chat"] = [
                {"intencao": "DESCONHECIDA"},
                {"intencao": "EXPLICAR_DOSSIE", "dossie_id": 48, "achado_ref": "v1", "confianca": 0.94},
            ]
            c1 = desp.classificar_ordem("explique o achado V01 do dossie 48")
            self.assertEqual(c1.intencao, "EXPLICAR_DOSSIE")
            self.assertEqual(c1.dossie_id, 48)
            self.assertEqual(c1.achado_ref, "V01")
            self.assertFalse(c1.fallback_aplicado)

            # 2) INSPECIONAR_WEB_JS
            est["respostas_chat"] = [
                {
                    "intencao": "INSPECIONAR_WEB_JS",
                    "alvo": "127.0.0.1:3000",
                    "filtro": "auth",
                    "filtro_termos": ["login", "password", "auth"],
                    "confianca": 0.96,
                }
            ]
            c2 = desp.classificar_ordem("baixe o JS de 127.0.0.1:3000 e filtre rotas de autenticacao")
            self.assertEqual(c2.intencao, "INSPECIONAR_WEB_JS")
            self.assertEqual(c2.alvo, "127.0.0.1:3000")
            self.assertEqual(c2.porta, 3000)
            self.assertIn("login", c2.filtro_termos)

            # 3) EXECUTAR_SONDA_PONTUAL
            est["respostas_chat"] = [
                {
                    "intencao": "EXECUTAR_SONDA_PONTUAL",
                    "alvo": "127.0.0.1:3000",
                    "rota_alvo": "/api/status",
                    "confianca": 0.91,
                }
            ]
            c3 = desp.classificar_ordem("teste apenas a rota /api/status em 127.0.0.1:3000")
            self.assertEqual(c3.intencao, "EXECUTAR_SONDA_PONTUAL")
            self.assertEqual(c3.rota_alvo, "/api/status")

            # 4) AUDITORIA_COMPLETA -> encaminhamento sem execução cirúrgica
            est["respostas_chat"] = [
                {"intencao": "AUDITORIA_COMPLETA", "alvo": "127.0.0.1:3000", "confianca": 0.98}
            ]
            res_aud = desp.processar_ordem("faca uma auditoria completa de portas e servicos em 127.0.0.1:3000")
            self.assertFalse(res_aud.executado_cirurgicamente)
            self.assertEqual(res_aud.intencao, "AUDITORIA_COMPLETA")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_03_execucao_cirurgica_inspecao_web_js_em_menos_5s_e_redacao_opsec(self) -> None:
        """Executa `INSPECIONAR_WEB_JS` real em loopback (< 5s) filtrando auth e redigindo segredos (Regra 4)."""
        srv_web = ThreadingHTTPServer(("127.0.0.1", 0), _HandlerWebLabADR036)
        porta_web = int(srv_web.server_address[1])
        th_web = threading.Thread(target=srv_web.serve_forever, daemon=True)
        th_web.start()

        srv_ol, est_ol = _criar_servidor_ollama_real()
        porta_ol = int(srv_ol.server_address[1])
        try:
            est_ol["respostas_chat"] = [
                {
                    "intencao": "INSPECIONAR_WEB_JS",
                    "alvo": f"127.0.0.1:{porta_web}",
                    "filtro": "auth",
                    "filtro_termos": ["login", "password", "auth"],
                    "confianca": 0.95,
                }
            ]
            gw_pe = GerenciadorSQLiteWAL(str(self.base_dir / "policy_adr036_web.db"))
            try:
                pe_web = PolicyEngine(gw_pe)
                pe_web.criar_regra(
                    nome=f"allow_web_adr036_{porta_web}",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(porta_web,),
                    ferramentas=("web_sonda",),
                )
                desp = DespachanteCirurgico(
                    db_path=self.db_path,
                    logs_dir=self.logs_dir,
                    policy_engine=pe_web,
                    ollama_host="127.0.0.1",
                    ollama_porta=porta_ol,
                )
                res = desp.processar_ordem(f"extraia as rotas de login do JS de 127.0.0.1:{porta_web}")
            finally:
                gw_pe.fechar()
            self.assertTrue(res.executado_cirurgicamente)
            self.assertTrue(res.sucesso)
            self.assertEqual(res.intencao, "INSPECIONAR_WEB_JS")
            self.assertLess(res.duracao_total_ms, 5000.0, f"Inspeção web JS lenta demais: {res.duracao_total_ms}ms")

            rotas_filt = [e["rota"] for e in res.dados["endpoints_filtrados"]]
            self.assertIn("/rest/user/login", rotas_filt)
            self.assertIn("/rest/user/reset-password", rotas_filt)
            self.assertNotIn("/api/products", rotas_filt)
            self.assertIn("/assets/app.js", res.dados["bundles_js"])

            # Auditoria OPSEC Regra 4: ZERO segredos crus no JSON de saída
            dump_out = json.dumps(res.to_dict(), ensure_ascii=False)
            for segredo in ("SEGREDOJWTADR036", "SenhaLab36!", "admin.lab@interno.local"):
                self.assertNotIn(segredo, dump_out, f"Vazamento OPSEC Regra 4: {segredo}")
        finally:
            srv_web.shutdown()
            srv_web.server_close()
            srv_ol.shutdown()
            srv_ol.server_close()

    def test_04_cli_pedir_explicar_v01_sonda_pontual_e_veto_policy(self) -> None:
        """Valida `main.py pedir --json` para `EXPLICAR_DOSSIE` (V01), `EXECUTAR_SONDA_PONTUAL` e veto `PolicyEngine`."""
        srv_web = ThreadingHTTPServer(("127.0.0.1", 0), _HandlerWebLabADR036)
        porta_web = int(srv_web.server_address[1])
        th_web = threading.Thread(target=srv_web.serve_forever, daemon=True)
        th_web.start()

        srv_ol, est_ol = _criar_servidor_ollama_real()
        porta_ol = int(srv_ol.server_address[1])
        try:
            # Persiste dossiê real com ficha verificada V01
            mother = MotherMind(db_path=self.db_path, silencioso=True)
            try:
                with LoggerOperacionalSessao(
                    modo="dossie",
                    dir_logs=self.logs_dir,
                    db_path=self.db_path,
                    modelo_llm="mothermind:latest",
                ) as log_op:
                    mother.logger_operacional = log_op
                    ep = EndpointExterno(
                        proto="tcp",
                        porta=porta_web,
                        servico="http",
                        versao="LabADR036",
                        banner="HTTP/1.1 200 OK",
                        origem_ferramenta="nmap",
                        estado_porta="open",
                    )
                    post = postura_indisponivel_padrao(
                        modo_coleta="APLICACAO_PORTA_ISOLADA",
                        status_coleta="NAO_SOLICITADA",
                    )
                    pv_v01 = {
                        "prova_id": "decl_adr036v01",
                        "categoria_no": "IMPACTO_CONFIRMADO",
                        "vetor": "api_status_publica",
                        "alvo": "127.0.0.1",
                        "porta": porta_web,
                        "endpoint": "/api/status",
                        "metodo_http": "GET",
                        "status_http": 200,
                        "verificada": True,
                        "canary_redigido": '{"status":"healthy"}',
                        "evidencia_sha256": hashlib.sha256(b"adr036-evidencia").hexdigest(),
                        "detalhe": "Endpoint de diagnostico exposto",
                        "coletado_em": "2026-12-06 22:00:00",
                        "headers_redigidos": [["Authorization", "Bearer [TOKEN_REDIGIDO]"]],
                    }
                    corr = CorrelatorExternoInterno.correlacionar(
                        (ep,),
                        post,
                        validacoes_ofensivas=(pv_v01,),
                        session_id=log_op.session_id,
                    )
                    did = mother.salvar_dossie_servidor(
                        DossieServidorAlvo(
                            id=None,
                            alvo_canonico="127.0.0.1",
                            modo_interno=post.modo_coleta,
                            host_ssh="",
                            status_externo="OK",
                            status_interno=post.status_coleta,
                            superficie_externa=(ep,),
                            postura_interna=post,
                            correlacao=corr,
                            sintese_llm="Dossie real para teste ADR-036.",
                            modelo_llm="mothermind:latest",
                            risco_score=corr.risco_score,
                            paranoia_media=0.05,
                            passos_executados=3,
                            criado_em=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        )
                    )
            finally:
                mother.fechar()

            # 1) CLI `main.py pedir` -> EXPLICAR_DOSSIE (achado V01)
            est_ol["respostas_chat"] = [
                {"intencao": "EXPLICAR_DOSSIE", "dossie_id": did, "achado_ref": "V01", "confianca": 0.95},
                "O achado V01 confirmou exposicao em GET /api/status (HTTP 200) com hash SHA-256 validado.",
            ]
            buf_e = io.StringIO()
            with redirect_stdout(buf_e):
                rc_e = cli_main.main(
                    [
                        "pedir",
                        f"explique o achado V01 do dossie {did}",
                        "--db",
                        self.db_path,
                        "--logs-dir",
                        str(self.logs_dir),
                        "--endpoint",
                        f"http://127.0.0.1:{porta_ol}",
                        "--json",
                    ]
                )
            self.assertEqual(rc_e, 0)
            obj_e = json.loads(buf_e.getvalue())
            self.assertTrue(obj_e["executado_cirurgicamente"])
            self.assertEqual(obj_e["intencao"], "EXPLICAR_DOSSIE")
            self.assertEqual(obj_e["dados"]["achado_foco"]["codigo"], "V01")
            self.assertIn("/api/status", obj_e["dados"]["achado_foco"]["curl_redigido"])

            # 2) CLI `main.py pedir` -> EXECUTAR_SONDA_PONTUAL
            est_ol["respostas_chat"] = [
                {
                    "intencao": "EXECUTAR_SONDA_PONTUAL",
                    "alvo": f"127.0.0.1:{porta_web}",
                    "rota_alvo": "/api/status",
                    "confianca": 0.92,
                },
                {
                    "sondas": [
                        {
                            "id": "sonda_pontual_api_status_adr036",
                            "descricao": "Valida JSON em /api/status",
                            "categoria_evidencia": "POC_VALIDADA",
                            "vetor": "api_json_verificado",
                            "metodo": "GET",
                            "path_template": "/api/status",
                            "headers": {"Accept": "application/json"},
                            "criterios": {
                                "status_esperado": [200],
                                "content_type_esperado": "application/json",
                                "regex_corpo": '"adr036-live"',
                                "exigir_diferenca_soft404": True,
                            },
                        }
                    ]
                },
            ]
            buf_s = io.StringIO()
            with redirect_stdout(buf_s):
                rc_s = cli_main.main(
                    [
                        "pedir",
                        f"crie e rode sonda pontual em 127.0.0.1:{porta_web}/api/status",
                        "--db",
                        self.db_path,
                        "--logs-dir",
                        str(self.logs_dir),
                        "--endpoint",
                        f"http://127.0.0.1:{porta_ol}",
                        "--json",
                    ]
                )
            self.assertEqual(rc_s, 0)
            obj_s = json.loads(buf_s.getvalue())
            self.assertTrue(obj_s["executado_cirurgicamente"])
            self.assertEqual(obj_s["intencao"], "EXECUTAR_SONDA_PONTUAL")
            self.assertEqual(obj_s["dados"]["status_http_observado"], 200)
            self.assertGreaterEqual(len(obj_s["dados"]["provas_verificadas"]), 1)
            self.assertIn("curl ", obj_s["dados"]["curl_redigido"])

            # 3) Veto explícito do PolicyEngine (DENY) -> exit code 3 (ALVO_REJEITADO_SEGURANCA)
            gw_pol = GerenciadorSQLiteWAL(self.db_path)
            try:
                pe = PolicyEngine(gw_pol)
                pe.criar_regra(
                    nome="bloquear_web_adr036",
                    efeito=EfeitoPolitica.DENY,
                    escopo_alvos=("127.0.0.1",),
                    ferramentas=("*",),
                    portas=(porta_web,),
                    prioridade=1,
                )
            finally:
                gw_pol.fechar()

            est_ol["respostas_chat"] = [
                {
                    "intencao": "EXECUTAR_SONDA_PONTUAL",
                    "alvo": f"127.0.0.1:{porta_web}",
                    "rota_alvo": "/api/status",
                    "confianca": 0.9,
                }
            ]
            buf_v = io.StringIO()
            with redirect_stdout(buf_v):
                rc_v = cli_main.main(
                    [
                        "pedir",
                        f"teste /api/status em 127.0.0.1:{porta_web}",
                        "--db",
                        self.db_path,
                        "--endpoint",
                        f"http://127.0.0.1:{porta_ol}",
                        "--json",
                    ]
                )
            self.assertEqual(rc_v, 3)
            self.assertTrue(json.loads(buf_v.getvalue())["bloqueado_politica"])
        finally:
            srv_web.shutdown()
            srv_web.server_close()
            srv_ol.shutdown()
            srv_ol.server_close()

    def test_05_fallback_seguro_ollama_offline_e_invariantes_adr036(self) -> None:
        """Valida fallback seguro offline (com e sem alvo) e preservação dos invariantes ADR-036."""
        desp_off = DespachanteCirurgico(
            db_path=self.db_path,
            logs_dir=self.logs_dir,
            ollama_host="127.0.0.1",
            ollama_porta=1,
            timeout_classificacao_s=2.0,
        )
        res_com_alvo = desp_off.processar_ordem("inspecione o JS de 127.0.0.1:3000")
        self.assertFalse(res_com_alvo.executado_cirurgicamente)
        self.assertTrue(res_com_alvo.classificacao.fallback_aplicado)
        self.assertEqual(res_com_alvo.intencao, "AUDITORIA_COMPLETA")
        self.assertEqual(res_com_alvo.classificacao.alvo, "127.0.0.1:3000")

        res_sem_alvo = desp_off.processar_ordem("explique o que e CORS")
        self.assertFalse(res_sem_alvo.executado_cirurgicamente)
        self.assertTrue(res_sem_alvo.classificacao.fallback_aplicado)
        self.assertEqual(res_sem_alvo.intencao, "CONSULTA_GERAL")

        # Invariante 1: SHA-256 byte-estático de _construir_system_prompt_react()
        sp = ProcessadorSoberanoMotherMind._construir_system_prompt_react("RED")
        self.assertEqual(
            hashlib.sha256(sp.encode("utf-8")).hexdigest(),
            "2d20aa393ec87176ae63ab3135b63d7a4e444f3f1570c22dd4d65a776dcbd2e4",
        )

        # Invariante 2: exatamente 15 colunas em dossie_servidores_alvo
        mother = MotherMind(db_path=self.db_path, silencioso=True)
        mother.fechar()
        with closing(sqlite3.connect(self.db_path)) as conn:
            cols = conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()
            self.assertEqual(len(cols), 15)

    def test_06_integracao_console_soberano_modelo_leve_dedicado_e_barra_pedir(self) -> None:
        """Valida roteamento NL automático no console com modelo leve dedicado e `/pedir` explícito."""
        srv_web = ThreadingHTTPServer(("127.0.0.1", 0), _HandlerWebLabADR036)
        threading.Thread(target=srv_web.serve_forever, daemon=True).start()
        porta_web = srv_web.server_address[1]
        srv_ol, est_ol = _criar_servidor_ollama_real()
        porta_ol = srv_ol.server_address[1]
        try:
            # 1) Dual-model (/api/tags anuncia mothermind:latest + qwen2.5-coder:3b):
            # ordem NL no console despacha cirurgicamente via qwen2.5-coder:3b sem tocar mothermind:latest
            est_ol["tags_models"] = [
                {"name": "mothermind:latest", "size": 4900000000},
                {"name": "qwen2.5-coder:3b", "size": 1930000000},
            ]
            est_ol["respostas_chat"] = [
                {
                    "intencao": "INSPECIONAR_WEB_JS",
                    "alvo": f"127.0.0.1:{porta_web}",
                    "porta": porta_web,
                    "filtro": "login",
                    "filtro_termos": ["login", "auth"],
                    "confianca": 0.94,
                }
            ]
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                endpoint_url=f"http://127.0.0.1:{porta_ol}",
                modelo="mothermind:latest",
                timeout_segundos=5.0,
                exigir_disponibilidade=True,
                validar_tags_boot=True,
            )
            mother = MotherMind(db_path=self.db_path, silencioso=True, config_llm=cfg)
            try:
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                resp_nl = proc.processar_entrada(
                    f"baixe o JS de 127.0.0.1:{porta_web} e mostre apenas rotas de login"
                )
                self.assertEqual(resp_nl.modo_motor, "DESPACHO_INSPECIONAR_WEB_JS")
                self.assertTrue(resp_nl.executado_autonomamente)
                self.assertIn("/rest/user/login", "\n".join(resp_nl.linhas_detalhe))
                self.assertEqual(len(est_ol["chat_reqs"]), 1)
                self.assertEqual(est_ol["chat_reqs"][0]["model"], "qwen2.5-coder:3b")

                # 2) Comando explícito `/pedir` funciona mesmo em servidor single-model
                est_ol["tags_models"] = [{"name": "mothermind:latest", "size": 4900000000}]
                est_ol["chat_reqs"].clear()
                est_ol["respostas_chat"] = [
                    {
                        "intencao": "INSPECIONAR_WEB_JS",
                        "alvo": f"127.0.0.1:{porta_web}",
                        "porta": porta_web,
                        "filtro": "reset",
                        "filtro_termos": ["reset", "password"],
                        "confianca": 0.91,
                    }
                ]
                resp_slash = proc.processar_entrada(
                    f"/pedir inspecione JS de 127.0.0.1:{porta_web} rotas de reset-password"
                )
                self.assertEqual(resp_slash.modo_motor, "DESPACHO_INSPECIONAR_WEB_JS")
                self.assertIn("/rest/user/reset-password", "\n".join(resp_slash.linhas_detalhe))
            finally:
                mother.fechar()
        finally:
            srv_web.shutdown()
            srv_web.server_close()
            srv_ol.shutdown()
            srv_ol.server_close()


if __name__ == "__main__":
    unittest.main()
