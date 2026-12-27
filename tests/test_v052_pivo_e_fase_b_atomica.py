"""
Suíte determinística zero-mocks da v0.5.2 (Pivô Determinístico na MotherMind &
Tool Calling Atômico na Fase B).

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
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

RAIZ_PROJETO = Path(__file__).resolve().parent.parent

from Core.cofre_artefatos import CofreArtefatosMissao
from Core.deadline_context import DeadlineContext
from Core.despachante_spores_missao import (
    DespachanteSporesMissao,
    STATUS_TAREFA_CONCLUIDA,
    STATUS_TAREFA_FALHA_EXECUCAO,
)
from Core.memoria_coletiva import MemoriaColetiva
from Core.mother_mind import MARGEM_MINIMA_PIVO_OODA_S, MotherMindSoberana
from Core.motor_missao_fsm import MotorMissaoFSM
from Core.ollama_adapter import OllamaAdapter
from Core.planejador_estrategia_missao import (
    CastaSporeMissao,
    EnvelopeMandatoMissao,
    NivelPrivilegioMandato,
    ObjetivoEstrategico,
    OrcamentoTarefa,
    PropostaAcaoOODA,
    calcular_sha256_estrategia,
    validar_esquema_estrategia_bruta,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.politica_sintese_adapter import (
    CamadaPoliticaSintese,
    construir_politica_sintese_padrao,
)
from Core.sintetizador_payloads import (
    ARTEFATO_ARGV_JSON_SCHEMA,
    MAX_CHARS_CODIGO_FONTE_PADRAO,
    NUM_PREDICT_SINTESE_ARGV,
    SinteseValidationError,
    SintetizadorVerificacaoOODA,
    SolicitacaoSintese,
)
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import SintetizadorSondasOllama


class _ThreadingHTTPServerIPv4(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET
    allow_reuse_address = True
    daemon_threads = True


class _ThreadingTCPServerIPv4(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET
    allow_reuse_address = True
    daemon_threads = True


class _ServidorOllamaDinamico:
    """Servidor HTTP loopback real simulando Ollama `/api/chat` e `/api/tags`."""

    def __init__(self, handler_chat: Callable[[Dict[str, Any], int], Mapping[str, Any]]) -> None:
        self._handler_chat = handler_chat
        self.requisicoes: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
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
                    idx = len(outer.requisicoes)
                    outer.requisicoes.append(pay)
                resp_obj = outer._handler_chat(pay, idx)
                envelope = {
                    "model": str(pay.get("model") or "qwen2.5-coder:3b"),
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(dict(resp_obj), ensure_ascii=False),
                    },
                    "done": True,
                    "prompt_eval_count": 100,
                    "eval_count": 48,
                }
                corpo = (json.dumps(envelope, ensure_ascii=False) + "\n").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        self._srv = _ThreadingHTTPServerIPv4(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._srv.server_address[1])
        self.endpoint_url: str = f"http://127.0.0.1:{self.porta}"
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorOllamaDinamico":
        self._th.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._th.join(timeout=3.0)


class _ServidorHttpSimples:
    """Servidor HTTP loopback real retornando marcador verificável."""

    def __init__(self) -> None:
        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/diag/status":
                    corpo = b'{"service":"diag","check":"ATOMICO_OK_V052"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                corpo = b"<html><title>Diag</title><a href='/diag/status'>Status</a></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        self._srv = _ThreadingHTTPServerIPv4(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._srv.server_address[1])
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorHttpSimples":
        self._th.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._th.join(timeout=3.0)


class _ServidorTcpRawBanner:
    """Servidor TCP raw loopback real que responde banner textual não-HTTP."""

    def __init__(self) -> None:
        self.conexoes = 0
        self._lock = threading.Lock()
        outer = self

        class _Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                with outer._lock:
                    outer.conexoes += 1
                try:
                    self.wfile.write(b"RAW-SVC/1.0 READY\r\n")
                    self.wfile.flush()
                    self.rfile.readline(256)
                    self.wfile.write(b"ERR PROTOCOL_NOT_HTTP\r\n")
                    self.wfile.flush()
                except OSError:
                    return

        self._srv = _ThreadingTCPServerIPv4(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._srv.server_address[1])
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorTcpRawBanner":
        self._th.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._th.join(timeout=3.0)


def _handler_hmas_conservador(porta: int) -> Callable[[Dict[str, Any], int], Mapping[str, Any]]:
    """Retorna respostas válidas para os Tenentes e `ESTUDAR_ANTES` conservador para a MotherMind."""

    def _fn(pay: Dict[str, Any], _idx: int) -> Mapping[str, Any]:
        msgs = pay.get("messages") or []
        sys_txt = str(msgs[0].get("content") or "") if msgs else ""
        if "Tenente Yuki" in sys_txt:
            return {
                "hipoteses_priorizadas": [
                    {
                        "id": "H01",
                        "descricao": f"Avaliar servico autorizado na porta {porta}",
                        "dominio": "rede",
                        "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                        "ganho_epistemico_esperado": "ALTO",
                        "tatica_ou_skill_ref": "",
                    }
                ],
                "lacunas_estudo": [],
                "recomendar_pivoteamento": False,
                "racional": "Hipotese inicial do conselho.",
            }
        if "Tenente Nythral" in sys_txt:
            return {
                "planos_execucao": [
                    {
                        "hipotese_id": "H01",
                        "ferramenta": "nmap",
                        "argumentos_estruturados": ["-sT", "-Pn", "-p", str(porta), "127.0.0.1"],
                        "skill_voyager_ref": "",
                        "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                        "criterio_verificacao_campo": f"banner servico porta {porta}",
                    }
                ],
                "flags_evitar": [],
                "lacunas_sintaxe": [],
                "racional": "Plano basico do conselho.",
            }
        if "Tenente Murphy" in sys_txt:
            return {
                "avaliacoes": [
                    {
                        "hipotese_id": "H01",
                        "aprovado_opsec": True,
                        "nivel_risco": "BAIXO",
                        "perfil_sugerido": "NORMAL",
                        "ajustes_cadencia": {"delay_s": 0.0, "max_concorrencia": 1, "timeout_min_s": 15.0},
                        "motivo_opsec": "Escopo autorizado.",
                    }
                ],
                "alerta_global": "",
            }
        return {
            "decisao": "ESTUDAR_ANTES",
            "acoes_aprovadas": [],
            "conflitos_arbitrados": [],
            "temas_estudo_crag": [],
            "requer_escalacao_envelope": False,
            "justificativa_escalacao": "",
            "racional": "Modelo 3B conservador pediu estudo antes.",
        }

    return _fn


def _preparar_fsm_aprovada(gw: GerenciadorSQLiteWAL, pe: PolicyEngine, est: Any, td: Path) -> MotorMissaoFSM:
    fsm = MotorMissaoFSM(db_gateway=gw, policy_engine=pe)
    sha = calcular_sha256_estrategia(est)
    arq = td / f"plano_{fsm.missao_id}.json"
    arq.write_text(json.dumps(est.to_dict(), ensure_ascii=False), encoding="utf-8")
    fsm.aprovar_plano_arquivo_verificado(arq, sha)
    return fsm


class TestV052PivoEFaseBAtomica(unittest.TestCase):
    """Testes determinísticos zero-mocks dos 2 gargalos da v0.5.2."""

    def test_01_veto_saturacao_pivota_para_web_validacao_apos_superficie_sem_provas(self) -> None:
        with tempfile.TemporaryDirectory() as td, _ServidorOllamaDinamico(_handler_hmas_conservador(8085)) as srv_oll:
            db_path = os.path.join(td, "mm_pivo_web.db")
            cortex_path = os.path.join(td, "cortex_pivo_web.db")
            gw = GerenciadorSQLiteWAL(db_path)
            mem = MemoriaColetiva(cortex_path)
            ol = OllamaAdapter(
                endpoint_url=srv_oll.endpoint_url,
                modelo="qwen2.5-coder:3b",
                timeout_segundos=10.0,
                max_tentativas=1,
                usar_urllib=True,
                auditoria_interna=False,
            )
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra("allow_pivo_web", EfeitoPolitica.ALLOW, escopo_alvos=("127.0.0.1",), portas=(8085,))
                mm = MotherMindSoberana(
                    memoria_coletiva=mem,
                    ollama_adapter=ol,
                    policy_engine=pe,
                    db_gateway=gw,
                )
                env = EnvelopeMandatoMissao(
                    alvos_autorizados=("127.0.0.1",),
                    portas_autorizadas=(8085,),
                    castas_autorizadas=(
                        CastaSporeMissao.SPORE_WEB_SUPERFICIE,
                        CastaSporeMissao.SPORE_WEB_VALIDACAO,
                        CastaSporeMissao.SPORE_CLI_RECON,
                    ),
                )
                dec = mm.deliberar_ciclo_ooda(
                    ciclo_atual=2,
                    envelope_mandato=env,
                    objetivos=[ObjetivoEstrategico("OBJ1", "Avaliar servico web em 127.0.0.1:8085", 1)],
                    grafo_hipoteses=[
                        {
                            "hipotese_id": "H-T01",
                            "tarefa_id": "T01",
                            "casta_spore": "SPORE_WEB_SUPERFICIE",
                            "ferramenta_ou_modo": "web_sonda",
                            "estado": "CONFIRMADA",
                            "tentativas": 1,
                            "evidencias_sha256": [],
                        }
                    ],
                    evidencias_observadas={
                        "rotas_web_por_alvo": {"127.0.0.1:8085": ["/", "/api/records"]},
                        "provas_confirmadas": [],
                    },
                    briefing_triade={
                        "total_provas_confirmadas": 0,
                        "ciclos_sem_ganho_consecutivos": 0,
                        "murphy_perfil": "NORMAL",
                    },
                    deadline=DeadlineContext.criar(120.0),
                    permitir_estudo_crag=False,
                )
                self.assertEqual(dec.decisao_ciclo, "PIVOTAR")
                self.assertEqual(len(dec.propostas), 1)
                self.assertEqual(dec.propostas[0].casta_spore, CastaSporeMissao.SPORE_WEB_VALIDACAO)
                self.assertEqual(dec.propostas[0].ferramenta_ou_modo, "validador_ofensivo")
                self.assertIn("/api/records", dec.propostas[0].parametros.get("rotas_extras", []))
                self.assertEqual(dec.propostas[0].parametros.get("nivel_privilegio_requerido"), "PADRAO")
                ok_env, mot_env = env.avaliar_conformidade(
                    alvo_recurso=dec.propostas[0].alvo_recurso,
                    porta=dec.propostas[0].porta,
                    casta_spore=dec.propostas[0].casta_spore,
                    parametros=dec.propostas[0].parametros,
                )
                self.assertTrue(ok_env, f"Pivô web deveria passar Envelope PADRAO: {mot_env}")
                self.assertEqual(mot_env, "DENTRO_ENVELOPE")
                self.assertIn("VETO_SATURACAO_PRECOCE", dec.racional)
                self.assertTrue((dec.decisao_mothermind or {}).get("veto_saturacao_precoce", {}).get("vetado"))
            finally:
                ol.fechar()
                mem.fechar()
                gw.fechar()

    def test_02_veto_saturacao_pivota_para_cli_recon_apos_falha_protocolo_nao_http(self) -> None:
        dl = DeadlineContext.criar(120.0)
        castas_env = {"SPORE_WEB_SUPERFICIE", "SPORE_WEB_VALIDACAO", "SPORE_CLI_RECON"}

        # Passo 1 (Opção B): após falha HTTP, pivota primeiro para `nmap -sT -sV -Pn` (0 custo LLM)
        res_nm = MotherMindSoberana._avaliar_veto_saturacao_e_pivo(
            decisao_original="ESTUDAR_ANTES",
            castas_env_str=castas_env,
            grafo_hipoteses=[
                {
                    "hipotese_id": "H-T01",
                    "casta_spore": "SPORE_WEB_SUPERFICIE",
                    "ferramenta_ou_modo": "web_sonda",
                    "estado": "REFUTADA",
                    "motivo_estado": "FALHA_EXECUCAO",
                    "tentativas": 1,
                    "evidencias_sha256": [],
                }
            ],
            evidencias_observadas={"rotas_web_por_alvo": {}, "provas_confirmadas": []},
            briefing_triade={"total_provas_confirmadas": 0, "ciclos_sem_ganho_consecutivos": 1, "murphy_perfil": "NORMAL"},
            sinais_opsec_campo={},
            alvo_primario="127.0.0.1",
            portas_env=(9104,),
            obj_desc="Avaliar servico na porta 9104",
            sint_autorizado_envelope=True,
            deadline=dl,
            timeout_s=120.0,
            cls_casta=CastaSporeMissao,
            cls_priv=NivelPrivilegioMandato,
            cls_orc=OrcamentoTarefa,
            cls_prop=PropostaAcaoOODA,
        )
        self.assertIsNotNone(res_nm)
        assert res_nm is not None
        prop_nm, meta_nm = res_nm
        self.assertEqual(prop_nm.casta_spore, CastaSporeMissao.SPORE_CLI_RECON)
        self.assertEqual(prop_nm.ferramenta_ou_modo, "nmap")
        self.assertEqual(
            prop_nm.parametros["argv"],
            [
                "nmap",
                "-sT",
                "-sV",
                "-Pn",
                "--version-intensity",
                "2",
                "--host-timeout",
                "25s",
                "-p",
                "9104",
                "127.0.0.1",
            ],
        )
        self.assertLess(25.0, float(prop_nm.orcamento.timeout_s))
        self.assertEqual(meta_nm["motivo"], "incompatibilidade_http_pivo_nmap")

        # Passo 2 (Ciclo seguinte): após `nmap` rodar e ainda haver 0 provas, pivota para `sintetizador_verificacao`
        res_sint = MotherMindSoberana._avaliar_veto_saturacao_e_pivo(
            decisao_original="ENCERRAR_SATURADO",
            castas_env_str=castas_env,
            grafo_hipoteses=[
                {
                    "hipotese_id": "H-T01",
                    "casta_spore": "SPORE_WEB_SUPERFICIE",
                    "ferramenta_ou_modo": "web_sonda",
                    "estado": "REFUTADA",
                    "motivo_estado": "FALHA_EXECUCAO",
                    "tentativas": 1,
                    "evidencias_sha256": [],
                },
                {
                    "hipotese_id": "H-OD0201",
                    "casta_spore": "SPORE_CLI_RECON",
                    "ferramenta_ou_modo": "nmap",
                    "estado": "CONFIRMADA",
                    "motivo_estado": "EVIDENCIA_ESTRUTURAL_NOVA",
                    "tentativas": 1,
                    "evidencias_sha256": [],
                },
            ],
            evidencias_observadas={"rotas_web_por_alvo": {}, "provas_confirmadas": []},
            briefing_triade={"total_provas_confirmadas": 0, "ciclos_sem_ganho_consecutivos": 0, "murphy_perfil": "NORMAL"},
            sinais_opsec_campo={},
            alvo_primario="127.0.0.1",
            portas_env=(9104,),
            obj_desc="Avaliar servico na porta 9104",
            sint_autorizado_envelope=True,
            deadline=dl,
            timeout_s=120.0,
            cls_casta=CastaSporeMissao,
            cls_priv=NivelPrivilegioMandato,
            cls_orc=OrcamentoTarefa,
            cls_prop=PropostaAcaoOODA,
        )
        self.assertIsNotNone(res_sint)
        assert res_sint is not None
        prop_s, meta_s = res_sint
        self.assertEqual(prop_s.casta_spore, CastaSporeMissao.SPORE_CLI_RECON)
        self.assertEqual(prop_s.ferramenta_ou_modo, "sintetizador_verificacao")
        self.assertEqual(meta_s["motivo"], "pos_nmap_sem_provas_pivo_sintetizador_atomico")

    def test_03_veto_respeita_provas_deadline_fantasma_e_limite_saturacao(self) -> None:
        base_kw: Dict[str, Any] = dict(
            decisao_original="ENCERRAR_SATURADO",
            castas_env_str={"SPORE_WEB_SUPERFICIE", "SPORE_WEB_VALIDACAO", "SPORE_CLI_RECON"},
            grafo_hipoteses=[
                {
                    "hipotese_id": "H-T01",
                    "casta_spore": "SPORE_WEB_SUPERFICIE",
                    "ferramenta_ou_modo": "web_sonda",
                    "estado": "CONFIRMADA",
                    "tentativas": 1,
                    "evidencias_sha256": [],
                }
            ],
            evidencias_observadas={"rotas_web_por_alvo": {"127.0.0.1:8080": ["/", "/status"]}, "provas_confirmadas": []},
            briefing_triade={"total_provas_confirmadas": 0, "ciclos_sem_ganho_consecutivos": 0, "murphy_perfil": "NORMAL"},
            sinais_opsec_campo={},
            alvo_primario="127.0.0.1",
            portas_env=(8080,),
            obj_desc="Avaliar servico",
            sint_autorizado_envelope=True,
            deadline=DeadlineContext.criar(120.0),
            timeout_s=120.0,
            cls_casta=CastaSporeMissao,
            cls_priv=NivelPrivilegioMandato,
            cls_orc=OrcamentoTarefa,
            cls_prop=PropostaAcaoOODA,
        )
        # (a) Já existe prova confirmada -> NÃO vetar
        kw_a = dict(base_kw, briefing_triade={"total_provas_confirmadas": 1, "ciclos_sem_ganho_consecutivos": 0, "murphy_perfil": "NORMAL"})
        self.assertIsNone(MotherMindSoberana._avaliar_veto_saturacao_e_pivo(**kw_a))

        # (b) Deadline abaixo da margem mínima -> NÃO vetar
        kw_b = dict(base_kw, deadline=DeadlineContext.criar(max(1.0, MARGEM_MINIMA_PIVO_OODA_S - 10.0)))
        self.assertIsNone(MotherMindSoberana._avaliar_veto_saturacao_e_pivo(**kw_b))

        # (c) Murphy em FANTASMA -> NÃO vetar
        kw_c = dict(base_kw, briefing_triade={"total_provas_confirmadas": 0, "ciclos_sem_ganho_consecutivos": 0, "murphy_perfil": "FANTASMA"})
        self.assertIsNone(MotherMindSoberana._avaliar_veto_saturacao_e_pivo(**kw_c))

        # (d) Limite de ciclos sem ganho atingido (N >= 2) -> NÃO vetar
        kw_d = dict(base_kw, briefing_triade={"total_provas_confirmadas": 0, "ciclos_sem_ganho_consecutivos": 2, "murphy_perfil": "NORMAL"})
        self.assertIsNone(MotherMindSoberana._avaliar_veto_saturacao_e_pivo(**kw_d))

        # (e) Envelope contendo apenas SPORE_HOST_LPE ou sem castas inexploradas -> NÃO vetar
        kw_e1 = dict(base_kw, castas_env_str={"SPORE_HOST_LPE"})
        self.assertIsNone(MotherMindSoberana._avaliar_veto_saturacao_e_pivo(**kw_e1))
        kw_e2 = dict(base_kw, castas_env_str={"SPORE_WEB_SUPERFICIE"})
        self.assertIsNone(MotherMindSoberana._avaliar_veto_saturacao_e_pivo(**kw_e2))

    def test_04_sintetizador_somente_argv_schema_num_predict_e_bloqueio_inline(self) -> None:
        # Verifica constantes e schema atômico GBNF-safe (sem anyOf)
        self.assertEqual(NUM_PREDICT_SINTESE_ARGV, 256)
        self.assertEqual(ARTEFATO_ARGV_JSON_SCHEMA["properties"]["linguagem"]["enum"], ["argv"])
        self.assertEqual(ARTEFATO_ARGV_JSON_SCHEMA["properties"]["codigo_fonte"]["maxLength"], 0)
        self.assertEqual(ARTEFATO_ARGV_JSON_SCHEMA["properties"]["justificativa"]["maxLength"], 120)
        self.assertNotIn("anyOf", json.dumps(ARTEFATO_ARGV_JSON_SCHEMA))

        respostas = [
            # 0) Valido: argv curto com curl
            {
                "linguagem": "argv",
                "codigo_fonte": "",
                "argv_compilacao": [],
                "argv_execucao": ["curl", "-sS", "http://127.0.0.1:8080/diag/status"],
                "padrao_esperado": "ATOMICO_OK",
                "justificativa": "Consulta HTTP curta via curl.",
            },
            # 1) Proibido: linguagem python3 em modo somente_argv
            {
                "linguagem": "python3",
                "codigo_fonte": "print('x')\n",
                "argv_compilacao": [],
                "argv_execucao": ["python3", "{ARQUIVO_TMP}"],
                "padrao_esperado": "x",
                "justificativa": "Script python.",
            },
            # 2) Proibido: script inline python3 -c
            {
                "linguagem": "argv",
                "codigo_fonte": "",
                "argv_compilacao": [],
                "argv_execucao": ["python3", "-c", "import urllib.request; print(1)"],
                "padrao_esperado": "1",
                "justificativa": "Script inline python3.",
            },
            # 3) Proibido: script inline sh -c
            {
                "linguagem": "argv",
                "codigo_fonte": "",
                "argv_compilacao": [],
                "argv_execucao": ["sh", "-c", "curl http://127.0.0.1:8080/"],
                "padrao_esperado": "Diag",
                "justificativa": "Shell inline.",
            },
        ]

        with tempfile.TemporaryDirectory() as td, _ServidorOllamaDinamico(lambda _p, i: respostas[min(i, len(respostas) - 1)]) as srv_oll:
            ol = OllamaAdapter(
                endpoint_url=srv_oll.endpoint_url,
                modelo="qwen2.5-coder:3b",
                timeout_segundos=5.0,
                max_tentativas=1,
                usar_urllib=True,
                auditoria_interna=False,
            )
            try:
                cofre = CofreArtefatosMissao("M-V052-T04", diretorio_cofre=Path(td) / "cofre")
                env = EnvelopeMandatoMissao(
                    alvos_autorizados=("127.0.0.1",),
                    portas_autorizadas=(8080,),
                    castas_autorizadas=(CastaSporeMissao.SPORE_CLI_RECON,),
                )
                sint = SintetizadorVerificacaoOODA(
                    llm_gateway=ol,
                    cofre=cofre,
                    envelope=env,
                    somente_argv=True,
                    ferramentas_cli_disponiveis=("curl", "nmap", "ncat"),
                )
                sol = SolicitacaoSintese(
                    missao_id="M-V052-T04",
                    hipotese_id="H01",
                    alvo="127.0.0.1",
                    porta=8080,
                    objetivo_verificacao="Consultar endpoint de diagnostico.",
                    contexto_observado="porta 8080 aberta",
                )

                art_ok = sint.sintetizar(sol, {"aberta": True})
                self.assertEqual(art_ok.linguagem, "argv")
                self.assertEqual(art_ok.argv_execucao[0], "curl")
                pay0 = srv_oll.requisicoes[0]
                self.assertEqual(pay0["options"]["num_predict"], 256)
                self.assertEqual(pay0["format"]["properties"]["linguagem"]["enum"], ["argv"])
                self.assertEqual(pay0["format"]["properties"]["justificativa"]["maxLength"], 120)

                for _ in range(3):
                    with self.assertRaises(SinteseValidationError):
                        sint.sintetizar(sol, {"aberta": True})
            finally:
                ol.fechar()

    def test_05_sintetizador_modo_padrao_preserva_multilinguagem_com_limite_codigo_fonte(self) -> None:
        resp_curto = {
            "linguagem": "python3",
            "codigo_fonte": "print('OK_CURTO')\n",
            "argv_compilacao": [],
            "argv_execucao": ["python3", "{ARQUIVO_TMP}"],
            "padrao_esperado": "OK_CURTO",
            "justificativa": "Script curto permitido no modo padrao.",
        }
        resp_longo = {
            "linguagem": "python3",
            "codigo_fonte": "x = '" + ("A" * (MAX_CHARS_CODIGO_FONTE_PADRAO + 60)) + "'\nprint(x)\n",
            "argv_compilacao": [],
            "argv_execucao": ["python3", "{ARQUIVO_TMP}"],
            "padrao_esperado": "AAA",
            "justificativa": "Script extenso que deve ser bloqueado.",
        }
        resps = [resp_curto, resp_longo]
        with tempfile.TemporaryDirectory() as td, _ServidorOllamaDinamico(lambda _p, i: resps[min(i, 1)]) as srv_oll:
            ol = OllamaAdapter(
                endpoint_url=srv_oll.endpoint_url,
                modelo="qwen2.5-coder:3b",
                timeout_segundos=5.0,
                max_tentativas=1,
                usar_urllib=True,
                auditoria_interna=False,
            )
            try:
                cofre = CofreArtefatosMissao("M-V052-T05", diretorio_cofre=Path(td) / "cofre")
                env = EnvelopeMandatoMissao(
                    alvos_autorizados=("127.0.0.1",),
                    portas_autorizadas=(8080,),
                    castas_autorizadas=(CastaSporeMissao.SPORE_CLI_RECON,),
                )
                sint = SintetizadorVerificacaoOODA(llm_gateway=ol, cofre=cofre, envelope=env)
                sol = SolicitacaoSintese("M-V052-T05", "H01", "127.0.0.1", 8080, "Validar", "ctx")

                art_ok = sint.sintetizar(sol, {"aberta": True})
                self.assertEqual(art_ok.linguagem, "python3")
                with self.assertRaises(SinteseValidationError):
                    sint.sintetizar(sol, {"aberta": True})
            finally:
                ol.fechar()

    def test_06_fase_b_atomica_e2e_camada1_auto_aprovado_com_politica_real(self) -> None:
        if not shutil.which("curl"):
            self.skipTest("curl indisponivel no ambiente")
        with tempfile.TemporaryDirectory() as td, _ServidorHttpSimples() as srv_http:
            respostas_oll = [
                # 0) Binário RO na whitelist determinística -> Camada 1 AUTO_APROVADO (callback=None)
                {
                    "linguagem": "argv",
                    "codigo_fonte": "",
                    "argv_compilacao": [],
                    "argv_execucao": ["id"],
                    "padrao_esperado": r"uid=\d+",
                    "justificativa": "Verifica contexto local RO.",
                },
                # 1) Cliente CLI HTTP atômico -> Camada 2 HITL aprovado via callback -> prova SHA-256 real
                {
                    "linguagem": "argv",
                    "codigo_fonte": "",
                    "argv_compilacao": [],
                    "argv_execucao": ["curl", "-sS", f"http://127.0.0.1:{srv_http.porta}/diag/status"],
                    "padrao_esperado": "ATOMICO_OK_V052",
                    "justificativa": "Verifica endpoint JSON via curl.",
                },
            ]
            with _ServidorOllamaDinamico(lambda _p, i: respostas_oll[min(i, len(respostas_oll) - 1)]) as srv_oll:
                td_p = Path(td)
                gw = GerenciadorSQLiteWAL(str(td_p / "faseb_atomica.db"))
                ol = OllamaAdapter(
                    endpoint_url=srv_oll.endpoint_url,
                    modelo="qwen2.5-coder:3b",
                    timeout_segundos=10.0,
                    max_tentativas=1,
                    usar_urllib=True,
                    auditoria_interna=False,
                )
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_faseb_atomica",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(srv_http.porta,),
                        ferramentas=("session_pty_local", "sintetizador_verificacao", "id", "curl"),
                    )
                    est = validar_esquema_estrategia_bruta(
                        {
                            "postura": "RED",
                            "racional_estrategico": "Executar verificacao CLI atomica.",
                            "orcamento_global": {"max_spores": 2, "max_ondas": 2, "timeout_total_s": 60, "max_tarefas": 4},
                            "envelope_mandato": {
                                "alvos_autorizados": ["127.0.0.1"],
                                "portas_autorizadas": [srv_http.porta],
                                "castas_autorizadas": ["SPORE_CLI_RECON"],
                            },
                            "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Verificar servico local", "prioridade": 1}],
                            "tarefas": [
                                {
                                    "tarefa_id": "T01",
                                    "objetivo_id": "OBJ1",
                                    "casta_spore": "SPORE_CLI_RECON",
                                    "hipotese": "Verificar contexto e endpoint autorizado.",
                                    "alvo_recurso": "127.0.0.1",
                                    "porta": srv_http.porta,
                                    "ferramenta_ou_modo": "sintetizador_verificacao",
                                    "parametros": {"objetivo_verificacao": "Verificar servico local"},
                                    "depende_de": [],
                                }
                            ],
                        }
                    )

                    # (a) Camada 1 AUTO_APROVADO com callback_aprovacao=None (`id` em somente_argv=True)
                    fsm_c1 = _preparar_fsm_aprovada(gw, pe, est, td_p)
                    pol_c1 = construir_politica_sintese_padrao(
                        policy_engine=pe,
                        envelope=est.obter_envelope_mandato(),
                        callback_aprovacao=None,
                    )
                    desp_c1 = DespachanteSporesMissao(
                        policy_engine=pe,
                        llm_gateway_sintese=ol,
                        diretorio_cofre=td_p / "cofre_c1",
                        habilitar_ooda_llm=True,
                        habilitar_execucao_sintese_controlada=True,
                        politica_sintese_execucao=pol_c1,
                    )
                    res_c1 = desp_c1.despachar(fsm_c1)
                    self.assertEqual(len(res_c1.resultados_tarefas), 1)
                    r_c1 = res_c1.resultados_tarefas[0]
                    self.assertEqual(r_c1.status_execucao, STATUS_TAREFA_CONCLUIDA)
                    self.assertTrue(r_c1.sucesso)
                    self.assertEqual(len(r_c1.provas_confirmadas), 1)
                    self.assertEqual(len(r_c1.provas_confirmadas[0].evidencia_sha256), 64)
                    self.assertEqual(srv_oll.requisicoes[0]["format"]["properties"]["linguagem"]["enum"], ["argv"])
                    self.assertEqual(srv_oll.requisicoes[0]["options"]["num_predict"], 256)
                    self.assertIsNotNone(pol_c1.ultima_decisao)
                    assert pol_c1.ultima_decisao is not None
                    self.assertEqual(pol_c1.ultima_decisao.camada, CamadaPoliticaSintese.AUTO_APROVADO)

                    # (b) Camada 2 HITL com `curl` atômico real contra loopback HTTP -> prova SHA-256 confirmada
                    hitl_log: List[Tuple[str, ...]] = []

                    def _cb_hitl(_art: Any, _sol: Any, _ac: Tuple[str, ...], ae: Tuple[str, ...], _mot: str) -> bool:
                        hitl_log.append(ae)
                        return True

                    fsm_c2 = _preparar_fsm_aprovada(gw, pe, est, td_p)
                    pol_c2 = construir_politica_sintese_padrao(
                        policy_engine=pe,
                        envelope=est.obter_envelope_mandato(),
                        callback_aprovacao=_cb_hitl,
                    )
                    desp_c2 = DespachanteSporesMissao(
                        policy_engine=pe,
                        llm_gateway_sintese=ol,
                        diretorio_cofre=td_p / "cofre_c2",
                        habilitar_ooda_llm=True,
                        habilitar_execucao_sintese_controlada=True,
                        politica_sintese_execucao=pol_c2,
                    )
                    res_c2 = desp_c2.despachar(fsm_c2)
                    r_c2 = res_c2.resultados_tarefas[0]
                    self.assertEqual(r_c2.status_execucao, STATUS_TAREFA_CONCLUIDA)
                    self.assertTrue(r_c2.sucesso)
                    self.assertEqual(len(r_c2.provas_confirmadas), 1)
                    self.assertEqual(len(r_c2.provas_confirmadas[0].evidencia_sha256), 64)
                    self.assertEqual(len(hitl_log), 1)
                    self.assertEqual(hitl_log[0][0], "curl")
                    self.assertIsNotNone(pol_c2.ultima_decisao)
                    assert pol_c2.ultima_decisao is not None
                    self.assertEqual(pol_c2.ultima_decisao.camada, CamadaPoliticaSintese.HITL)
                finally:
                    ol.fechar()
                    gw.fechar()

    def test_07_e2e_ooda_pivo_automatico_sem_parada_precoce_contra_tcp_raw(self) -> None:
        if not shutil.which("nmap"):
            self.skipTest("nmap indisponivel no ambiente")

        with tempfile.TemporaryDirectory() as td, _ServidorTcpRawBanner() as srv_tcp:
            with _ServidorOllamaDinamico(_handler_hmas_conservador(srv_tcp.porta)) as srv_oll:
                td_p = Path(td)
                gw = GerenciadorSQLiteWAL(str(td_p / "e2e_tcp_pivo.db"))
                mem = MemoriaColetiva(str(td_p / "cortex_tcp_pivo.db"))
                ol = OllamaAdapter(
                    endpoint_url=srv_oll.endpoint_url,
                    modelo="qwen2.5-coder:3b",
                    timeout_segundos=10.0,
                    max_tentativas=1,
                    usar_urllib=True,
                    auditoria_interna=False,
                )
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_tcp_pivo_e2e",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(srv_tcp.porta,),
                        ferramentas=("web_sonda", "validador_ofensivo", "nmap"),
                    )
                    mm = MotherMindSoberana(
                        memoria_coletiva=mem,
                        ollama_adapter=ol,
                        policy_engine=pe,
                        db_gateway=gw,
                    )
                    # Envelope derivado (sem envelope_mandato manual) -> tríade multi-casta automática!
                    est = validar_esquema_estrategia_bruta(
                        {
                            "postura": "RED",
                            "racional_estrategico": "Avaliacao inicial cega da porta TCP.",
                            "orcamento_global": {"max_spores": 2, "max_ondas": 3, "timeout_total_s": 120, "max_tarefas": 6},
                            "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Identificar servico TCP", "prioridade": 1}],
                            "tarefas": [
                                {
                                    "tarefa_id": "T01",
                                    "objetivo_id": "OBJ1",
                                    "casta_spore": "SPORE_WEB_SUPERFICIE",
                                    "hipotese": "Testar superficie HTTP inicial.",
                                    "alvo_recurso": "127.0.0.1",
                                    "porta": srv_tcp.porta,
                                    "ferramenta_ou_modo": "web_sonda",
                                    "parametros": {"modo_web": "rapida"},
                                    "depende_de": [],
                                }
                            ],
                        }
                    )
                    fsm = _preparar_fsm_aprovada(gw, pe, est, td_p)
                    desp = DespachanteSporesMissao(
                        policy_engine=pe,
                        mother_mind=mm,
                        habilitar_ooda_llm=True,
                        habilitar_execucao_sintese_controlada=False,
                    )
                    res = desp.despachar(fsm)
                    self.assertGreaterEqual(res.ciclos_ooda_executados, 2)
                    self.assertEqual(res.resultados_tarefas[0].status_execucao, STATUS_TAREFA_FALHA_EXECUCAO)
                    castas_exec = [r.casta_spore for r in res.resultados_tarefas]
                    ferrs_exec = [r.ferramenta for r in res.resultados_tarefas]
                    self.assertIn(CastaSporeMissao.SPORE_CLI_RECON.value, castas_exec)
                    self.assertIn("nmap", ferrs_exec)
                finally:
                    ol.fechar()
                    mem.fechar()
                    gw.fechar()

    def test_08_ast_invariantes_e_arquivos_protegidos_v052(self) -> None:
        # 1) Core/sintetizador_payloads.py: 0 sqlite3, 0 Core.*, 0 except:pass, 0 /tmp, 0 NotImplementedError
        arq_sint = RAIZ_PROJETO / "Core" / "sintetizador_payloads.py"
        arv_sint = ast.parse(arq_sint.read_text(encoding="utf-8"), filename=str(arq_sint))
        for no in ast.walk(arv_sint):
            if isinstance(no, ast.Import):
                for al in no.names:
                    self.assertNotEqual(al.name.split(".", 1)[0], "sqlite3")
                    self.assertFalse(al.name.startswith("Core."))
            elif isinstance(no, ast.ImportFrom) and no.module:
                self.assertNotEqual(no.module.split(".", 1)[0], "sqlite3")
                self.assertFalse(no.module.startswith("Core."))
            elif isinstance(no, ast.ExceptHandler):
                self.assertFalse(len(no.body) == 1 and isinstance(no.body[0], ast.Pass))
            elif isinstance(no, ast.Constant) and isinstance(no.value, str):
                self.assertFalse(no.value == "/tmp" or no.value.startswith("/tmp/"))
            elif isinstance(no, ast.Name):
                self.assertNotEqual(no.id, "NotImplementedError")

        # 2) Core/memoria_nemori_amem.py: 0 sqlite3/http/urllib/subprocess
        arq_mem = RAIZ_PROJETO / "Core" / "memoria_nemori_amem.py"
        arv_mem = ast.parse(arq_mem.read_text(encoding="utf-8"), filename=str(arq_mem))
        for no in ast.walk(arv_mem):
            if isinstance(no, ast.Import):
                for al in no.names:
                    self.assertNotIn(al.name.split(".", 1)[0], {"sqlite3", "http", "urllib", "subprocess"})
            elif isinstance(no, ast.ImportFrom) and no.module:
                self.assertNotIn(no.module.split(".", 1)[0], {"sqlite3", "http", "urllib", "subprocess"})

        # 3) _SYSTEM_PROMPT_SINTESE byte-estático
        sp_sint = SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE
        self.assertEqual(len(sp_sint), 1709)
        self.assertEqual(
            hashlib.sha256(sp_sint.encode("utf-8")).hexdigest(),
            "f246a657d7d29c2aec87eeec24e3186fa9ecd19d5062e3fdfa834f20b0e1af67",
        )

        # 4) 0 diff nos 5 arquivos protegidos da v0.5.2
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


if __name__ == "__main__":
    unittest.main()
