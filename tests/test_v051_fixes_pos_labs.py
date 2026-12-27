"""
Suíte determinística zero-mocks da v0.5.1 (Correção Cirúrgica dos 4 Gargalos Pós-Labs).

Regras obrigatórias:
- 100% Python stdlib, ZERO mocks (auditado por `test_auditoria_forense_zero_mocks_global.py`);
- Servidores HTTP/TCP loopback reais em `127.0.0.1` (`AF_INET`, Regra 14) com teardown garantido;
- 0 `ResourceWarning` sob `-W error::ResourceWarning`;
- Zero hardcoding específico de alvo/lab (Regra 5).
"""

from __future__ import annotations

import ast
import hashlib
import http.server
import json
import os
import socket
import socketserver
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

RAIZ_PROJETO = Path(__file__).resolve().parent.parent

from Core.analise_web_superficie import analisar_superficie_web_alvo
from Core.conselho_tenentes import TenenteNythral
from Core.despachante_spores_missao import (
    DespachanteSporesMissao,
    ResultadoTarefaSpore,
    STATUS_TAREFA_CONCLUIDA,
    STATUS_TAREFA_FALHA_EXECUCAO,
)
from Core.memoria_coletiva import MemoriaColetiva
from Core.memoria_nemori_amem import (
    AvaliacaoErroPredicaoNemori,
    EpisodioCandidatoNemori,
    PipelineMemoriaNemoriAMEM,
    SYSTEM_PROMPT_DESTILACAO_NEMORI,
    sanitizar_conteudo_memoria_amem,
)
from Core.ml_murphy_opsec import MotorMLOpsecMurphy
from Core.motor_missao_fsm import MotorMissaoFSM
from Core.ollama_adapter import OllamaAdapter
from Core.planejador_estrategia_missao import (
    CastaSporeMissao,
    EnvelopeMandatoMissao,
    NivelPrivilegioMandato,
    OrcamentoGlobalMissao,
    OrcamentoTarefa,
    TarefaSporePlanejada,
    validar_esquema_estrategia_bruta,
)
from Core.policy_engine import PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import (
    SintetizadorSondasOllama,
    ValidadorControlado,
    selecionar_alvos_prioritarios_sintese,
)


class _ThreadingHTTPServerIPv4(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET
    allow_reuse_address = True
    daemon_threads = True


class _ThreadingTCPServerIPv4(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET
    allow_reuse_address = True
    daemon_threads = True


class _ServidorOllamaLoopback:
    """Servidor HTTP loopback real simulando `/api/chat` e `/api/tags` do Ollama."""

    def __init__(self, respostas_chat: Sequence[Mapping[str, Any]]) -> None:
        self._respostas = [dict(r) for r in respostas_chat]
        self.requisicoes: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._idx = 0
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/api/tags":
                    corpo = json.dumps({"models": [{"name": "qwen2.5-coder:3b"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(tam) if tam > 0 else b"{}"
                try:
                    pay = json.loads(raw.decode("utf-8", errors="replace"))
                except ValueError:
                    pay = {}
                with outer._lock:
                    outer.requisicoes.append(pay)
                    idx = min(outer._idx, len(outer._respostas) - 1) if outer._respostas else 0
                    outer._idx += 1
                    resp_obj = outer._respostas[idx] if outer._respostas else {"sondas": []}
                envelope = {
                    "model": str(pay.get("model") or "qwen2.5-coder:3b"),
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(resp_obj, ensure_ascii=False),
                    },
                    "done": True,
                    "prompt_eval_count": 120,
                    "eval_count": 64,
                }
                corpo = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        self._srv = _ThreadingHTTPServerIPv4(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._srv.server_address[1])
        self.endpoint_url: str = f"http://127.0.0.1:{self.porta}"
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorOllamaLoopback":
        self._th.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._th.join(timeout=3.0)


class _ServidorTcpRawProtocolo:
    """Servidor TCP real que responde banner textual não-HTTP (incompatível com HTTP)."""

    def __init__(self) -> None:
        self.conexoes = 0
        self._lock = threading.Lock()
        outer = self

        class _Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                with outer._lock:
                    outer.conexoes += 1
                self.wfile.write(b"CUSTOM-PROTO/2.0 READY\r\n")
                self.wfile.flush()
                try:
                    self.rfile.readline(512)
                    self.wfile.write(b"ERR NOT_HTTP_PROTOCOL\r\n")
                    self.wfile.flush()
                except OSError:
                    return

        self._srv = _ThreadingTCPServerIPv4(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._srv.server_address[1])
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorTcpRawProtocolo":
        self._th.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._th.join(timeout=3.0)


class _ServidorHttpWafE429:
    """Servidor HTTP loopback real com rota limpa 200, rota 403+WAF genérico e 429."""

    def __init__(self) -> None:
        self.reqs = 0
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                outer.reqs += 1
                if self.path == "/":
                    corpo = b"<html><title>Portal</title><a href='/admin'>Admin</a><a href='/status'>Status</a></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                if self.path == "/admin":
                    corpo = b'{"error":"access denied by security policy"}'
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-WAF-Block", "generic-admin-rule")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                if self.path == "/status":
                    corpo = b'{"error":"rate limit exceeded"}'
                    self.send_response(429)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Retry-After", "0.4")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                corpo = b"not found"
                self.send_response(404)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        self._srv = _ThreadingHTTPServerIPv4(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._srv.server_address[1])
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorHttpWafE429":
        self._th.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._th.join(timeout=3.0)


class _ServidorHttpLimpo:
    """Servidor HTTP loopback real totalmente limpo (200/404) para validar y=0 na Murphy."""

    def __init__(self) -> None:
        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path in ("/", "/health"):
                    corpo = b'{"status":"ok"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                corpo = b"not found"
                self.send_response(404)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        self._srv = _ThreadingHTTPServerIPv4(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._srv.server_address[1])
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorHttpLimpo":
        self._th.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._th.join(timeout=3.0)


def _criar_tarefa(casta: CastaSporeMissao, porta: int = 8080) -> TarefaSporePlanejada:
    mapa_f = {
        CastaSporeMissao.SPORE_WEB_SUPERFICIE: "web_sonda",
        CastaSporeMissao.SPORE_WEB_VALIDACAO: "validador_ofensivo",
        CastaSporeMissao.SPORE_CLI_RECON: "nmap",
        CastaSporeMissao.SPORE_HOST_LPE: "host_declarativo",
    }
    return TarefaSporePlanejada(
        tarefa_id="T01",
        objetivo_id="OBJ1",
        casta_spore=casta,
        hipotese="Avaliar servico exposto no alvo autorizado.",
        alvo_recurso="127.0.0.1",
        porta=porta,
        ferramenta_ou_modo=mapa_f[casta],
        parametros={},
        depende_de=(),
        orcamento=OrcamentoTarefa(timeout_s=20.0, max_passos=2),
        criterio_evidencia="Coletar evidencia tecnica verificavel.",
    )


class TestV051FixesPosLabs(unittest.TestCase):
    """Testes zero-mocks cobrindo integralmente os 4 gargalos da v0.5.1."""

    def test_01_envelope_derivar_do_plano_multi_casta_e_preservacao_explicita(self) -> None:
        orc = OrcamentoGlobalMissao(max_spores=3, max_ondas=4, timeout_total_s=600.0, max_tarefas=12)

        # 1) Plano derivado com SPORE_WEB_SUPERFICIE inclui tríade segura de serviço sem SPORE_HOST_LPE
        env_sup = EnvelopeMandatoMissao.derivar_do_plano([_criar_tarefa(CastaSporeMissao.SPORE_WEB_SUPERFICIE, 9001)], orc)
        self.assertEqual(
            set(env_sup.castas_autorizadas),
            {
                CastaSporeMissao.SPORE_WEB_SUPERFICIE,
                CastaSporeMissao.SPORE_WEB_VALIDACAO,
                CastaSporeMissao.SPORE_CLI_RECON,
            },
        )
        self.assertNotIn(CastaSporeMissao.SPORE_HOST_LPE, env_sup.castas_autorizadas)
        self.assertEqual(env_sup.portas_autorizadas, (9001,))
        self.assertEqual(env_sup.nivel_privilegio_max, NivelPrivilegioMandato.PADRAO)

        # 2) Plano derivado com SPORE_WEB_VALIDACAO também destrava superfície e SPORE_CLI_RECON
        env_val = EnvelopeMandatoMissao.derivar_do_plano([_criar_tarefa(CastaSporeMissao.SPORE_WEB_VALIDACAO, 9002)], orc)
        self.assertIn(CastaSporeMissao.SPORE_CLI_RECON, env_val.castas_autorizadas)
        self.assertIn(CastaSporeMissao.SPORE_WEB_SUPERFICIE, env_val.castas_autorizadas)
        self.assertNotIn(CastaSporeMissao.SPORE_HOST_LPE, env_val.castas_autorizadas)

        # 3) Plano estritamente SPORE_HOST_LPE NÃO expande para castas web/rede
        env_host = EnvelopeMandatoMissao.derivar_do_plano([_criar_tarefa(CastaSporeMissao.SPORE_HOST_LPE, 22)], orc)
        self.assertEqual(env_host.castas_autorizadas, (CastaSporeMissao.SPORE_HOST_LPE,))

        # 4) Envelope explícito em JSON (edição humana / testes fail-closed) é preservado exatamente
        bruto = {
            "postura": "BLUE",
            "racional_estrategico": "Envelope explicitamente restrito.",
            "orcamento_global": {"max_spores": 2, "max_ondas": 2, "timeout_total_s": 120, "max_tarefas": 4},
            "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Check", "prioridade": 1}],
            "tarefas": [
                {
                    "tarefa_id": "T01",
                    "objetivo_id": "OBJ1",
                    "casta_spore": "SPORE_WEB_SUPERFICIE",
                    "hipotese": "Verificar raiz.",
                    "alvo_recurso": "127.0.0.1",
                    "porta": 8080,
                    "ferramenta_ou_modo": "web_sonda",
                    "parametros": {},
                    "depende_de": [],
                }
            ],
            "envelope_mandato": {
                "alvos_autorizados": ["127.0.0.1"],
                "portas_autorizadas": [8080],
                "castas_autorizadas": ["SPORE_WEB_SUPERFICIE"],
            },
        }
        est_exp = validar_esquema_estrategia_bruta(bruto)
        self.assertEqual(
            est_exp.obter_envelope_mandato().castas_autorizadas,
            (CastaSporeMissao.SPORE_WEB_SUPERFICIE,),
        )

    def test_02_sintetizador_abstinencia_sem_rotas_e_consumo_endpoints_api_ou_docs(self) -> None:
        # 1) Consumo das chaves `endpoints_api_ou_docs`, `rotas_web` e `alvos_prioritarios`
        alvos = selecionar_alvos_prioritarios_sintese(
            {
                "endpoints_api_ou_docs": ["GET /v1/records", "POST /v1/items"],
                "rotas_web": ["/painel/diag"],
                "alvos_prioritarios": ["/v1/status"],
            }
        )
        rotas_sel = {a["rota"] for a in alvos}
        self.assertIn("/v1/records", rotas_sel)
        self.assertIn("/v1/items", rotas_sel)
        self.assertIn("/painel/diag", rotas_sel)
        self.assertIn("/v1/status", rotas_sel)

        # 2) Abstinência determinística sem rotas observadas -> 0 chamadas HTTP ao Ollama
        with _ServidorOllamaLoopback([{"sondas": []}]) as srv_oll:
            sint = SintetizadorSondasOllama(
                ollama_host="127.0.0.1",
                ollama_porta=srv_oll.porta,
                modelo="qwen2.5-coder:3b",
            )
            specs, n_inv, errs = sint.propor_sondas({"rotas_descobertas": [], "endpoints_api_ou_docs": []})
            self.assertEqual(specs, ())
            self.assertEqual(n_inv, 0)
            self.assertEqual(errs, ())
            self.assertEqual(len(srv_oll.requisicoes), 0)
            self.assertEqual(sint.ultimo_trace_sintese.get("motivo_abstinencia"), "sem_rotas_observadas")

    def test_03_sintetizador_grounding_rejeita_placeholders_e_rotas_inventadas(self) -> None:
        # 1ª resposta: rota inventada/placeholder; 2ª resposta (retry): rota real observada
        resp_inventada = {
            "sondas": [
                {
                    "id": "sonda_alucinada_1",
                    "descricao": "Rota inventada fora do estado observado",
                    "categoria_evidencia": "POC_VALIDADA",
                    "vetor": "api_json",
                    "metodo": "POST",
                    "path_template": "/alvo_prioritario_1",
                    "criterios": {"status_esperado": [200], "regex_corpo": "status"},
                }
            ]
        }
        resp_ancorada = {
            "sondas": [
                {
                    "id": "sonda_ancorada_real",
                    "descricao": "Consulta rota realmente observada",
                    "categoria_evidencia": "POC_VALIDADA",
                    "vetor": "api_json",
                    "metodo": "GET",
                    "path_template": "/v1/records",
                    "criterios": {"status_esperado": [200], "regex_corpo": "records"},
                }
            ]
        }

        with _ServidorOllamaLoopback([resp_inventada, resp_ancorada]) as srv_oll:
            sint = SintetizadorSondasOllama(
                ollama_host="127.0.0.1",
                ollama_porta=srv_oll.porta,
                modelo="qwen2.5-coder:3b",
            )
            specs, n_inv, errs = sint.propor_sondas(
                {"endpoints_api_ou_docs": ["GET /v1/records", "GET /v1/health"]},
                max_sondas=2,
                timeout_s=5.0,
            )
            self.assertEqual(len(srv_oll.requisicoes), 2)
            self.assertEqual(sint.ultimas_tentativas_autocorrecao, 1)
            self.assertEqual(n_inv, 0)
            self.assertEqual(errs, ())
            self.assertEqual(len(specs), 1)
            self.assertEqual(specs[0].path_template, "/v1/records")

            # Verifica schema dinâmico com enum plano (sem anyOf) e diretriz no prompt de usuário
            pay0 = srv_oll.requisicoes[0]
            fmt_path = pay0["format"]["properties"]["sondas"]["items"]["properties"]["path_template"]
            self.assertEqual(fmt_path.get("type"), "string")
            self.assertIn("/v1/records", fmt_path.get("enum", []))
            self.assertNotIn("anyOf", fmt_path)
            user_msg0 = pay0["messages"][1]["content"]
            self.assertIn("EXCLUSIVAMENTE", user_msg0)

            # Invariante SHA-256 de _SYSTEM_PROMPT_SINTESE preservado
            sp_sint = SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE
            self.assertEqual(len(sp_sint), 1709)
            self.assertEqual(
                hashlib.sha256(sp_sint.encode("utf-8")).hexdigest(),
                "f246a657d7d29c2aec87eeec24e3186fa9ecd19d5062e3fdfa834f20b0e1af67",
            )

    def test_04_protocolo_nao_http_retorna_falha_execucao_e_aciona_pivot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, _ServidorTcpRawProtocolo() as srv_tcp:
            db_path = os.path.join(tmp, "proto_raw.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_tcp_raw_test",
                    efeito="ALLOW",
                    escopo_alvos=("127.0.0.1",),
                    portas=(srv_tcp.porta,),
                )
                desp = DespachanteSporesMissao(policy_engine=pe)
                stop_ev = threading.Event()
                env = EnvelopeMandatoMissao(
                    alvos_autorizados=("127.0.0.1",),
                    portas_autorizadas=(srv_tcp.porta,),
                    castas_autorizadas=(
                        CastaSporeMissao.SPORE_WEB_SUPERFICIE,
                        CastaSporeMissao.SPORE_WEB_VALIDACAO,
                        CastaSporeMissao.SPORE_CLI_RECON,
                    ),
                )

                # 1) web_sonda contra TCP raw -> FALHA_EXECUCAO, sucesso=False e interrupção precoce
                t_sup = _criar_tarefa(CastaSporeMissao.SPORE_WEB_SUPERFICIE, srv_tcp.porta)
                res_sup = desp._executar_tarefa_web_superficie(
                    t_sup,
                    {},
                    stop_ev,
                    prazo_global=1e12,
                    delay_ciclo_s=0.0,
                )
                self.assertFalse(res_sup.sucesso)
                self.assertEqual(res_sup.status_execucao, STATUS_TAREFA_FALHA_EXECUCAO)
                self.assertLessEqual(srv_tcp.conexoes, 6)

                # 2) validador_ofensivo contra TCP raw -> incompativel_http, FALHA_EXECUCAO, sucesso=False
                conexoes_antes = srv_tcp.conexoes
                t_val = _criar_tarefa(CastaSporeMissao.SPORE_WEB_VALIDACAO, srv_tcp.porta)
                res_val = desp._executar_tarefa_web_validacao(
                    t_val,
                    {},
                    stop_ev,
                    prazo_global=1e12,
                    envelope_mandato=env,
                    delay_ciclo_s=0.0,
                )
                self.assertFalse(res_val.sucesso)
                self.assertEqual(res_val.status_execucao, STATUS_TAREFA_FALHA_EXECUCAO)
                self.assertIn("incompativel_http", res_val.erro_redigido)
                self.assertLessEqual(srv_tcp.conexoes - conexoes_antes, 8)
            finally:
                gw.fechar()

    def test_05_murphy_grava_observacoes_campo_positivas_e_negativas_no_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "murphy_feedback.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                pe = PolicyEngine(gw)
                murphy = MotorMLOpsecMurphy(gw)
                desp = DespachanteSporesMissao(policy_engine=pe, murphy_ml=murphy)
                ep_antes = murphy.episodios_totais

                # 1) Observação limpa (y=0) em tarefa concluída -> grava em ml_murphy_experiencias
                r_limpo = ResultadoTarefaSpore(
                    tarefa_id="T01",
                    onda=0,
                    casta_spore=CastaSporeMissao.SPORE_WEB_SUPERFICIE.value,
                    ferramenta="web_sonda",
                    alvo_recurso="127.0.0.1",
                    porta=8080,
                    status_execucao=STATUS_TAREFA_CONCLUIDA,
                    sucesso=True,
                    permitido_politica=True,
                    http_403_observados=0,
                    http_429_observados=0,
                    waf_detectado=False,
                )
                desp._alimentar_murphy_resultado(
                    r_limpo,
                    postura="BLUE",
                    sinais_opsec_globais={"waf_detectado": False},
                    perfil_opsec="NORMAL",
                    session_id="MISSAO-TEST-M01",
                )
                self.assertEqual(murphy.episodios_totais, ep_antes + 1)

                # 2) Observação com WAF/429 (y=1) -> grava com deteccao_real=1.0
                r_waf = ResultadoTarefaSpore(
                    tarefa_id="T02",
                    onda=1,
                    casta_spore=CastaSporeMissao.SPORE_WEB_SUPERFICIE.value,
                    ferramenta="web_sonda",
                    alvo_recurso="127.0.0.1",
                    porta=8080,
                    status_execucao=STATUS_TAREFA_CONCLUIDA,
                    sucesso=True,
                    permitido_politica=True,
                    http_403_observados=1,
                    http_429_observados=1,
                    waf_detectado=True,
                )
                desp._alimentar_murphy_resultado(
                    r_waf,
                    postura="BLUE",
                    sinais_opsec_globais={"waf_detectado": True},
                    perfil_opsec="CAUTELOSO",
                    paranoia_campo=0.45,
                    session_id="MISSAO-TEST-M01",
                )
                self.assertEqual(murphy.episodios_totais, ep_antes + 2)

                # 3) Tarefa bloqueada por política NÃO grava observação de campo
                r_bloq = ResultadoTarefaSpore(
                    tarefa_id="T03",
                    onda=1,
                    casta_spore=CastaSporeMissao.SPORE_WEB_SUPERFICIE.value,
                    ferramenta="web_sonda",
                    alvo_recurso="127.0.0.1",
                    porta=8080,
                    status_execucao="BLOQUEADA_POLITICA",
                    sucesso=False,
                    permitido_politica=False,
                )
                desp._alimentar_murphy_resultado(
                    r_bloq,
                    postura="BLUE",
                    sinais_opsec_globais={},
                )
                self.assertEqual(murphy.episodios_totais, ep_antes + 2)

                con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                try:
                    rows = con.execute(
                        "SELECT deteccao_real, perfil_opsec FROM ml_murphy_experiencias ORDER BY id ASC"
                    ).fetchall()
                finally:
                    con.close()
                self.assertEqual(len(rows), 2)
                self.assertEqual(float(rows[0][0]), 0.0)
                self.assertEqual(float(rows[1][0]), 1.0)
                self.assertEqual(rows[1][1], "CAUTELOSO")
            finally:
                gw.fechar()

    def test_06_analise_web_superficie_detecta_waf_generico_e_expoe_http_429(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, _ServidorHttpWafE429() as srv_waf:
            db_path = os.path.join(tmp, "waf_web.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_waf_test",
                    efeito="ALLOW",
                    escopo_alvos=("127.0.0.1",),
                    portas=(srv_waf.porta,),
                )
                resumo = analisar_superficie_web_alvo(
                    "127.0.0.1",
                    srv_waf.porta,
                    rotas_extras=("/admin", "/status"),
                    policy_engine=pe,
                    timeout_s=2.0,
                    max_rotas_override=8,
                )
                self.assertTrue(resumo.waf_detectado)
                self.assertGreaterEqual(resumo.http_403_count, 1)
                self.assertGreaterEqual(resumo.http_429_count, 1)
                self.assertGreaterEqual(resumo.respostas_http_validas, 2)
                d_res = resumo.to_dict()
                self.assertEqual(d_res["http_429_count"], resumo.http_429_count)
                self.assertTrue(d_res["waf_detectado"])
            finally:
                gw.fechar()

    def test_07_nemori_deslexicaliza_ip_porta_em_conteudo_e_contexto_e_bloqueia_contradicao(self) -> None:
        # 1) Deslexicalização determinística de URLs e IP:porta em texto livre
        bruto = "Falha observada em http://localhost:9000 e 127.0.0.1:8080 e 10.10.20.5:3000 durante sonda."
        san = sanitizar_conteudo_memoria_amem(bruto)
        self.assertNotIn("127.0.0.1", san)
        self.assertNotIn("8080", san)
        self.assertNotIn("10.10.20.5", san)
        self.assertNotIn("localhost", san)
        self.assertIn("<alvo_autorizado>", san)
        self.assertIn("<alvo_http>", san)

        # 2) Prompt sem termo ambíguo "erro de predicao" + rejeição pós-LLM de contradição de polaridade
        resp_contraditoria = {
            "conteudo_destilado": (
                "Condicao: Sucesso fora do prior | Causa: Falha na validacao do servico em 127.0.0.1:8080 | "
                "Regra operacional: Revalidar 127.0.0.1:8080."
            ),
            "contexto_tecnico": "O servico em 127.0.0.1:8080 nao foi validado com sucesso apesar da prova.",
            "palavras_chave": ["http", "validacao", "api"],
            "tags": ["http", "validacao"],
            "dominio": "web",
        }
        with tempfile.TemporaryDirectory() as tmp, _ServidorOllamaLoopback([resp_contraditoria]) as srv_oll:
            cortex_db = os.path.join(tmp, "cortex_nemori_v051.db")
            mem = MemoriaColetiva(cortex_db)
            gw_llm = OllamaAdapter(
                endpoint_url=srv_oll.endpoint_url,
                modelo="qwen2.5-coder:3b",
                timeout_segundos=5.0,
                max_tentativas=1,
                usar_urllib=True,
                auditoria_interna=False,
            )
            try:
                pipe = PipelineMemoriaNemoriAMEM(mem, llm_gateway=gw_llm, habilitar_llm=True)
                ep = EpisodioCandidatoNemori(
                    missao_id="MISSAO-V051-N07",
                    episodio_seq=1,
                    ciclos=(1,),
                    dominio="web",
                    classe_alvo="aplicacao_web_http",
                    castas=("SPORE_WEB_VALIDACAO",),
                    ferramentas=("validador_ofensivo",),
                    tarefas_ids=("T01",),
                    hipoteses=("Validar exposicao em 127.0.0.1:8080.",),
                    status_execucoes=("CONCLUIDA",),
                    teve_sucesso=True,
                    ganho_epistemico=True,
                    provas_sha256=("a" * 64,),
                    categorias_provas=("schema_exposto",),
                    waf_detectado=False,
                    http_429=0,
                    http_403=0,
                    armadilha_detectada=False,
                    reparo_cli_executado=False,
                    flags_banidas_aprendidas=(),
                    estudo_crag_executado=False,
                    escalacao_envelope=False,
                    servico_ood=False,
                    yuki_score_previsto=0.20,
                    nythral_score_previsto=0.35,
                    murphy_prob_det_prevista=0.10,
                    crag_estado_previsto="AMBIGUOUS",
                    crag_confianca_prevista=0.40,
                    resumo_observacoes="Validacao em 127.0.0.1:8080 confirmou prova.",
                    apenas_ruido_infraestrutura=False,
                )
                av = AvaliacaoErroPredicaoNemori(
                    e_pred=0.52,
                    e_media_ponderada=0.45,
                    e_max=0.65,
                    e_tatica=0.65,
                    e_ferramenta=0.50,
                    e_opsec=0.10,
                    e_epistemico=0.20,
                    elegivel_destilacao=True,
                    filtrado_ruido_infra=False,
                    motivo_surpresa="SUCESSO_FORA_DO_PRIOR",
                    motivo_decisao="descoberta_fora_prior",
                    prova_inedita=True,
                )
                prompt_u = pipe._montar_prompt_destilacao(ep, av)
                self.assertNotIn("erro de predicao", prompt_u.lower())
                self.assertNotIn("127.0.0.1", prompt_u)
                self.assertIn("desvio_esperado_vs_observado", prompt_u)
                self.assertIn("SUCESSO_COM_PROVA", prompt_u)
                self.assertNotIn("erro de predicao", SYSTEM_PROMPT_DESTILACAO_NEMORI.lower())

                dest, mot_rej = pipe._validar_saida_llm_fail_closed(resp_contraditoria, ep)
                self.assertIsNone(dest)
                self.assertEqual(mot_rej, "contradicao_polaridade_pos_llm")

                det = pipe._destilar_deterministico(ep, av, modo_destilacao="deterministico_fallback")
                self.assertNotIn("127.0.0.1", det["conteudo_destilado"])
                self.assertNotIn("127.0.0.1", det["contexto_tecnico"])
            finally:
                gw_llm.fechar()
                if hasattr(mem, "fechar"):
                    mem.fechar()

    def test_08_ast_invariantes_ports_adapters_e_arquivos_protegidos(self) -> None:
        # 1) Core/memoria_nemori_amem.py mantém 0 imports de sqlite3/http/urllib/subprocess
        nemori_src = (RAIZ_PROJETO / "Core" / "memoria_nemori_amem.py").read_text(encoding="utf-8")
        tree = ast.parse(nemori_src)
        proibidos = {"sqlite3", "http", "urllib", "subprocess"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for al in node.names:
                    self.assertNotIn(al.name.split(".", 1)[0], proibidos)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".", 1)[0], proibidos)

        # 2) SHA-256 exato de _SYSTEM_PROMPT_SINTESE preservado
        sp_sint = SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE
        self.assertEqual(len(sp_sint), 1709)
        self.assertEqual(
            hashlib.sha256(sp_sint.encode("utf-8")).hexdigest(),
            "f246a657d7d29c2aec87eeec24e3186fa9ecd19d5062e3fdfa834f20b0e1af67",
        )

        # 3) Zero diff nos 5 arquivos protegidos (Core/sintetizador_payloads.py autorizado na v0.5.2)
        protegidos = [
            "Core/politica_sintese_adapter.py",
            "Core/policy_engine.py",
            "Core/ttc_adaptativo.py",
            "Core/sqlite_gateway.py",
            "README.md",
        ]
        proc = subprocess.run(
            ["git", "diff", "--stat", "--", *protegidos],
            cwd=str(RAIZ_PROJETO),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "", f"Arquivos protegidos alterados: {proc.stdout}")

    def test_09_e2e_ooda_envelope_multicasta_habilita_transicao_e_fase_b(self) -> None:
        # Estratégia derivada sem envelope_mandato manual deve conter SPORE_CLI_RECON,
        # liberando a oferta de sintetizador_verificacao no TenenteNythral sob governança fail-closed.
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "e2e_multicasta.db")
            gw = GerenciadorSQLiteWAL(db_path)
            adp_ny = OllamaAdapter(
                endpoint_url="http://127.0.0.1:11434",
                modelo="qwen2.5-coder:3b",
                timeout_segundos=2.0,
                max_tentativas=1,
                usar_urllib=True,
                auditoria_interna=False,
            )
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_local_multicasta",
                    efeito="ALLOW",
                    escopo_alvos=("127.0.0.1",),
                    portas=(8099,),
                )
                bruto = {
                    "postura": "RED",
                    "racional_estrategico": "Avaliacao inicial cega de servico em porta autorizada.",
                    "orcamento_global": {"max_spores": 3, "max_ondas": 4, "timeout_total_s": 600, "max_tarefas": 12},
                    "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Avaliar servico", "prioridade": 1}],
                    "tarefas": [
                        {
                            "tarefa_id": "T01",
                            "objetivo_id": "OBJ1",
                            "casta_spore": "SPORE_WEB_SUPERFICIE",
                            "hipotese": "Mapear superficie inicial.",
                            "alvo_recurso": "127.0.0.1",
                            "porta": 8099,
                            "ferramenta_ou_modo": "web_sonda",
                            "parametros": {},
                            "depende_de": [],
                        }
                    ],
                }
                est = validar_esquema_estrategia_bruta(bruto)
                env = est.obter_envelope_mandato()
                self.assertIn(CastaSporeMissao.SPORE_CLI_RECON, env.castas_autorizadas)
                self.assertIn(CastaSporeMissao.SPORE_WEB_VALIDACAO, env.castas_autorizadas)

                # TenenteNythral passa a incluir `sintetizador_verificacao` quando habilitado e no envelope
                ny_ten = TenenteNythral(
                    ollama_adapter=adp_ny,
                    ml_nythral=None,
                    memoria_coletiva=None,
                    terminal_harness=None,
                )
                parecer = ny_ten.sintetizar_parecer_ml(
                    objetivo="Avaliar servico em 127.0.0.1:8099",
                    alvo="127.0.0.1",
                    portas=(8099,),
                    hipoteses_yuki=[
                        {
                            "id": "H1",
                            "tatica": "enum_servicos_banners",
                            "descricao": "Reconhecer servico na porta 8099.",
                            "alvo": "127.0.0.1",
                            "porta": 8099,
                            "confianca": 0.72,
                        }
                    ],
                    castas_autorizadas=tuple(c.value for c in env.castas_autorizadas),
                    habilitar_sintetizador_verificacao=True,
                )
                ferramentas_sug = {
                    str(p.get("ferramenta") or "")
                    for p in parecer.planos_execucao
                    if isinstance(p, Mapping)
                }
                self.assertIn("sintetizador_verificacao", ferramentas_sug)
            finally:
                adp_ny.fechar()
                gw.fechar()


if __name__ == "__main__":
    unittest.main()
