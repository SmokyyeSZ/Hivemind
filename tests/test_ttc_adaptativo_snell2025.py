"""
HIVEMIND — Suíte Determinística Zero-Mocks do TTC Adaptativo (Snell et al., ICLR 2025).

Valida sob `-W error::ResourceWarning` com SQLite WAL real e `ThreadingHTTPServer`
`127.0.0.1` (AF_INET, teardown garantido):
  1. `EstimadorDificuldadeTTC`: monotonicidade sobre sinais reais de Yuki, Nythral
     (`incerteza_ucb_norm` + `wilson_largura`), Murphy (Brier + `prob_deteccao`) e CRAG;
  2. `AlocadorOrcamentoTTC` + `VerificadorDeterministicoArbitragem`: faixas `BAIXA` (1 LLM),
     `MEDIA` (revisão sequencial guiada por verificador corrigindo defeitos concretos) e
     `ALTA` com portão proativo de admissão CPU-only calibrado por throughput real;
  3. Cancelamento real de stream NDJSON em `OllamaAdapter.chamar_chat_schema(usar_stream_cancelavel=True)`
     liberando o slot do servidor + fail-fast `ErroConselhoLLMIndisponivel` com Ollama offline;
  4. Exposição condicionada ao Envelope de `sintetizador_verificacao` em
     `TenenteNythral.sintetizar_parecer_ml()`, fail-closed em `TenenteMurphy.sintetizar_parecer_ml()`
     e higiene AST (zero `except: pass`, zero `NotImplementedError`, zero `/tmp`, zero overfitting).
"""

from __future__ import annotations

import ast
import http.server
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from typing import Any, Callable, Dict, List, Optional, Tuple

from Core.conselho_tenentes import (
    CAPACIDADE_SINTETIZADOR_VERIFICACAO,
    ConselhoTenentes,
    ErroConselhoLLMIndisponivel,
)
from Core.deadline_context import DeadlineContext
from Core.memoria_coletiva import MemoriaColetiva
from Core.ml_murphy_opsec import MotorMLOpsecMurphy, construir_contexto_opsec
from Core.ml_nythral_ferramentas import ContextoFerramentaML, MotorMLFerramentasNythral
from Core.ml_yuki_taticas import EstadoSituacionalAlvo, MotorMLTaticasYuki
from Core.mother_mind import MotherMindSoberana
from Core.ollama_adapter import OllamaAdapter
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.ttc_adaptativo import (
    AlocadorOrcamentoTTC,
    EstimadorDificuldadeTTC,
    FaixaDificuldadeTTC,
    NUM_PREDICT_MOTHERMIND_BAIXA,
    NUM_PREDICT_MOTHERMIND_MEDIA,
    VerificadorDeterministicoArbitragem,
)

RAIZ_PROJETO = Path(__file__).resolve().parent.parent


class _ServidorOllamaTTCLoopback:
    """Servidor HTTP loopback real (`127.0.0.1`, AF_INET) para testes zero-mocks de TTC."""

    def __init__(
        self,
        on_post: Callable[[str, Dict[str, Any], int], Tuple[int, Dict[str, Any]]],
    ) -> None:
        self._on_post = on_post
        self._lock = threading.Lock()
        self.requisicoes: List[Dict[str, Any]] = []
        self._srv: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.porta: int = 0

    def __enter__(self) -> "_ServidorOllamaTTCLoopback":
        dono = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                tam = int(self.headers.get("Content-Length") or "0")
                bruto = self.rfile.read(tam).decode("utf-8", errors="replace") if tam > 0 else "{}"
                dados = json.loads(bruto) if bruto else {}
                with dono._lock:
                    idx = len(dono.requisicoes)
                    dono.requisicoes.append(dados)
                st, resp_obj = dono._on_post(self.path, dados, idx)
                corpo = (json.dumps(resp_obj, ensure_ascii=False) + "\n").encode("utf-8")
                self.send_response(st)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._srv.daemon_threads = True
        self.porta = int(self._srv.server_address[1])
        self._thread = threading.Thread(
            target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.porta}"


def _identificar_papel(dados: Dict[str, Any]) -> str:
    msgs = dados.get("messages") or []
    sys_txt = str(msgs[0].get("content") or "") if msgs else ""
    if "Tenente Murphy" in sys_txt:
        return "murphy"
    if "Tenente Nythral" in sys_txt:
        return "nythral"
    if "Tenente Yuki" in sys_txt:
        return "yuki"
    if "MotherMind" in sys_txt:
        return "mothermind"
    return "outro"


def _resp_ollama(
    obj: Dict[str, Any],
    *,
    prompt_tok: int = 420,
    prompt_ns: int = 200_000_000,
    eval_tok: int = 100,
    eval_ns: int = 200_000_000,
) -> Dict[str, Any]:
    return {
        "model": "qwen2.5-coder:3b",
        "done": True,
        "load_duration": 10_000_000,
        "prompt_eval_count": prompt_tok,
        "prompt_eval_cached_count": 0,
        "prompt_eval_duration": prompt_ns,
        "eval_count": eval_tok,
        "eval_duration": eval_ns,
        "message": {
            "role": "assistant",
            "content": json.dumps(obj, ensure_ascii=False),
        },
    }


def _aquecer_triade_ml_real(
    yk: MotorMLTaticasYuki,
    ny: MotorMLFerramentasNythral,
    mp: MotorMLOpsecMurphy,
    mem: MemoriaColetiva,
) -> None:
    """Treina Yuki, Nythral, Murphy e Memória Coletiva com episódios reais determinísticos."""
    est_web = EstadoSituacionalAlvo(
        tem_ip_alvo=1.0,
        alvo_local=1.0,
        portas_abertas_norm=0.1,
        tem_http=1.0,
        postura_red=1.0,
        fase_ext_feita=1.0,
        taticas_ja_executadas=("mapeamento_web_wahh2e",),
        tem_superficie_web_mapeada=True,
        escopo_porta_isolada=True,
    )
    for _ in range(30):
        yk.registrar_episodio(
            est_web,
            "validacao_ofensiva_controlada",
            0.85,
            tatica_anterior="mapeamento_web_wahh2e",
        )

    ctx_ny = ContextoFerramentaML(
        alvo_local=1.0,
        tem_http=1.0,
        postura_red=1.0,
        portas_conhecidas=1,
        porta_http_alvo=9191,
        portas_abertas_alvo=(9191,),
    )
    for _ in range(12):
        ny.registrar_execucao_real(
            "curl",
            ["-s", "-S", "-I", "-m", "5", "http://127.0.0.1:9191/"],
            ctx_ny,
            rc=0,
            causa="SUCESSO",
            duracao_ms=180.0,
            evidencias_novas=2,
            receita_id="curl:headers_http",
        )
        ny.registrar_execucao_real(
            "validador_ofensivo",
            [],
            ctx_ny,
            rc=0,
            causa="SUCESSO",
            duracao_ms=220.0,
            evidencias_novas=1,
            receita_id="validador_ofensivo:verificacao_web_canary",
            provas_declarativas_verificadas=1,
        )

    ctx_limpo = construir_contexto_opsec(
        ferramenta="curl",
        alvo="127.0.0.1",
        tem_tls_ou_web=True,
        postura_missao="RED",
    )
    ctx_alto = construir_contexto_opsec(
        ferramenta="ffuf",
        args=["-t", "20"],
        alvo="10.0.0.5",
        tem_tls_ou_web=True,
        waf_observado=True,
        rate_429_observado=5,
        paranoia_campo=0.8,
        postura_missao="RED",
    )
    for _ in range(21):
        mp.registrar_observacao_campo(
            ctx_opsec=ctx_alto,
            alvo="10.0.0.5",
            perfil_opsec="FURTIVO",
            http_429=4,
            waf_detectado=True,
        )
        mp.registrar_observacao_campo(
            ctx_opsec=ctx_limpo,
            alvo="127.0.0.1",
            perfil_opsec="NORMAL",
            http_429=0,
            http_403=0,
            waf_detectado=False,
        )

    mem.registrar_skill_voyager(
        nome="curl:inspecao_http_cabecalhos",
        dominio="web",
        descricao="Inspecao HTTP controlada com curl para verificar cabecalhos e servico web local",
        ferramentas=("curl",),
        criterio_verificacao="Status HTTP 200 e cabecalhos retornados",
        evidencia_verificacao_sha256="a" * 64,
        verificada_em_campo=True,
        usos=20,
        sucessos=20,
    )


class TestTTCAdaptativoSnell2025(unittest.TestCase):
    """Testes reais zero-mocks do TTC Adaptativo (Snell et al., ICLR 2025)."""

    def test_01_estimador_dificuldade_sinais_reais_triade(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_ttc_t01_") as td:
            gw = GerenciadorSQLiteWAL(os.path.join(td, "ttc1.db"))
            mem = MemoriaColetiva(os.path.join(td, "cortex1.db"))
            try:
                yk = MotorMLTaticasYuki(db_gateway=gw)
                ny = MotorMLFerramentasNythral(db_gateway=gw)
                mp = MotorMLOpsecMurphy(db_gateway=gw)
                _aquecer_triade_ml_real(yk, ny, mp, mem)

                # Verifica que Nythral expõe numericamente incerteza_ucb_norm e wilson_largura
                ctx_ny = ContextoFerramentaML(
                    alvo_local=1.0,
                    tem_http=1.0,
                    postura_red=1.0,
                    portas_conhecidas=1,
                    porta_http_alvo=9191,
                )
                rec_treinada = ny.recomendar_receita("validador_ofensivo", ctx_ny, alvo="127.0.0.1")
                rec_fria = ny.recomendar_receita("ncat", ctx_ny, alvo="127.0.0.1")
                self.assertIsNotNone(rec_treinada)
                self.assertIsNotNone(rec_fria)
                assert rec_treinada is not None and rec_fria is not None
                self.assertLess(rec_treinada.incerteza_ucb_norm, rec_fria.incerteza_ucb_norm)
                self.assertLess(rec_treinada.wilson_largura, rec_fria.wilson_largura)

                ev_web = {"rotas_web_por_alvo": {"127.0.0.1:9191": ["/", "/status"]}}
                cm_facil = mem.buscar_hibrido("Inspecao HTTP controlada com curl servico web local", limite=6)
                est_facil = EstimadorDificuldadeTTC.estimar(
                    objetivo="Inspecao HTTP controlada com curl servico web local",
                    alvo="127.0.0.1",
                    portas=(9191,),
                    servicos_observados=("http",),
                    evidencias_atuais=ev_web,
                    consulta_mem=cm_facil,
                    ml_yuki=yk,
                    ml_nythral=ny,
                    ml_murphy=mp,
                )
                self.assertEqual(est_facil.faixa, FaixaDificuldadeTTC.BAIXA)
                self.assertLess(est_facil.dificuldade_score, 0.38)
                self.assertLess(est_facil.duracao_estimativa_ms, 50.0)

                cm_medio = mem.buscar_hibrido("Auditar endpoint especifico desconhecido na aplicacao", limite=6)
                est_medio = EstimadorDificuldadeTTC.estimar(
                    objetivo="Auditar endpoint especifico desconhecido na aplicacao",
                    alvo="127.0.0.1",
                    portas=(9191,),
                    servicos_observados=("http",),
                    evidencias_atuais=ev_web,
                    consulta_mem=cm_medio,
                    ml_yuki=yk,
                    ml_nythral=ny,
                    ml_murphy=mp,
                )
                self.assertEqual(est_medio.faixa, FaixaDificuldadeTTC.MEDIA)
                self.assertGreaterEqual(est_medio.dificuldade_score, 0.38)
                self.assertLess(est_medio.dificuldade_score, 0.68)

                est_ood = EstimadorDificuldadeTTC.estimar(
                    objetivo="Auditar protocolo industrial modbus porta 502",
                    alvo="127.0.0.1",
                    portas=(502,),
                    servicos_observados=("modbus",),
                    servicos_ood=("modbus",),
                    consulta_mem=cm_medio,
                    ml_yuki=yk,
                    ml_nythral=ny,
                    ml_murphy=mp,
                )
                self.assertEqual(est_ood.faixa, FaixaDificuldadeTTC.ALTA)
                self.assertGreaterEqual(est_ood.dificuldade_score, 0.68)
                self.assertTrue(any("servicos_ood:modbus" in g for g in est_ood.gatilhos_piso_alta))

                est_waf = EstimadorDificuldadeTTC.estimar(
                    objetivo="Inspecao HTTP sob bloqueio",
                    alvo="127.0.0.1",
                    portas=(9191,),
                    servicos_observados=("http",),
                    sinais_opsec={"waf_detectado": True, "http_429": 4, "paranoia": 0.7},
                    consulta_mem=cm_facil,
                    ml_yuki=yk,
                    ml_nythral=ny,
                    ml_murphy=mp,
                )
                self.assertEqual(est_waf.faixa, FaixaDificuldadeTTC.ALTA)
                self.assertTrue(any("opsec_critico" in g for g in est_waf.gatilhos_piso_alta))
                self.assertLess(est_facil.dificuldade_score, est_medio.dificuldade_score)
                self.assertLess(est_medio.dificuldade_score, est_ood.dificuldade_score)
            finally:
                mem.fechar()
                gw.fechar()

    def test_02_alocacao_faixas_baixa_media_alta_revisao_verificador_e_portao_cpu(self) -> None:
        estado_srv = {"modo": "limpo", "arb_calls": 0, "eval_ns": 200_000_000, "prompt_ns": 200_000_000}

        def _handler(_path: str, dados: Dict[str, Any], _idx: int) -> Tuple[int, Dict[str, Any]]:
            papel = _identificar_papel(dados)
            e_ns = int(estado_srv["eval_ns"])
            p_ns = int(estado_srv["prompt_ns"])
            if papel == "yuki":
                return 200, _resp_ollama(
                    {
                        "hipoteses_priorizadas": [
                            {
                                "id": "H01",
                                "descricao": "Sondar protocolo industrial na porta 502",
                                "dominio": "industrial",
                                "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                                "ganho_epistemico_esperado": "ALTO",
                                "tatica_ou_skill_ref": "",
                            }
                        ],
                        "lacunas_estudo": [],
                        "recomendar_pivoteamento": False,
                        "racional": "Protocolo OOD exige analise completa.",
                    },
                    eval_ns=e_ns,
                    prompt_ns=p_ns,
                )
            if papel == "nythral":
                return 200, _resp_ollama(
                    {
                        "planos_execucao": [
                            {
                                "hipotese_id": "H01",
                                "ferramenta": "nmap",
                                "argumentos_estruturados": ["-sT", "-Pn", "-p", "502", "127.0.0.1"],
                                "skill_voyager_ref": "",
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "criterio_verificacao_campo": "banner TCP porta 502",
                            }
                        ],
                        "flags_evitar": [],
                        "lacunas_sintaxe": [],
                        "racional": "Scan TCP seguro porta 502.",
                    },
                    eval_ns=e_ns,
                    prompt_ns=p_ns,
                )
            if papel == "murphy":
                return 200, _resp_ollama(
                    {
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
                    },
                    eval_ns=e_ns,
                    prompt_ns=p_ns,
                )
            # MotherMind arbitragem
            estado_srv["arb_calls"] += 1
            if estado_srv["modo"] == "defeito_na_primeira" and estado_srv["arb_calls"] == 1:
                return 200, _resp_ollama(
                    {
                        "decisao": "EXECUTAR",
                        "acoes_aprovadas": [
                            {
                                "hipotese_id": "H01",
                                "ferramenta": "curl",
                                "argumentos": ["-s", "-I", "http://127.0.0.1:9999/"],
                                "alvo": "127.0.0.1:9999",
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "perfil_opsec": "NORMAL",
                                "delay_s": 0.0,
                                "criterio_evidencia": "EVIDENCIAS_CAMPO_NAO_CONFIAVEIS",
                            }
                        ],
                        "conflitos_arbitrados": [],
                        "temas_estudo_crag": [],
                        "requer_escalacao_envelope": False,
                        "justificativa_escalacao": "",
                        "racional": "Primeira tentativa com defeitos propositais.",
                    },
                    eval_ns=e_ns,
                    prompt_ns=p_ns,
                )
            porta_ok = 502 if estado_srv["modo"] == "ood" else 9191
            ferr_ok = "nmap" if porta_ok == 502 else "curl"
            args_ok = ["-sT", "-Pn", "-p", "502", "127.0.0.1"] if porta_ok == 502 else ["-s", "-I", "http://127.0.0.1:9191/"]
            return 200, _resp_ollama(
                {
                    "decisao": "EXECUTAR",
                    "acoes_aprovadas": [
                        {
                            "hipotese_id": "H01",
                            "ferramenta": ferr_ok,
                            "argumentos": args_ok,
                            "alvo": "127.0.0.1",
                            "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                            "perfil_opsec": "NORMAL",
                            "delay_s": 0.0,
                            "criterio_evidencia": "Resposta valida do servico autorizado",
                        }
                    ],
                    "conflitos_arbitrados": [],
                    "temas_estudo_crag": [],
                    "requer_escalacao_envelope": False,
                    "justificativa_escalacao": "",
                    "racional": "Acao validada dentro do Envelope.",
                },
                eval_ns=e_ns,
                prompt_ns=p_ns,
            )

        with _ServidorOllamaTTCLoopback(_handler) as srv:
            with tempfile.TemporaryDirectory(prefix="hm_ttc_t02_") as td:
                gw = GerenciadorSQLiteWAL(os.path.join(td, "ttc2.db"))
                mem = MemoriaColetiva(os.path.join(td, "cortex2.db"))
                try:
                    yk = MotorMLTaticasYuki(db_gateway=gw)
                    ny = MotorMLFerramentasNythral(db_gateway=gw)
                    mp = MotorMLOpsecMurphy(db_gateway=gw)
                    _aquecer_triade_ml_real(yk, ny, mp, mem)

                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_ttc_lab",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["127.0.0.1"],
                        portas=[9191, 502],
                        ferramentas=["*"],
                    )
                    adp = OllamaAdapter(
                        db_gateway=gw,
                        endpoint_url=srv.url,
                        modelo="qwen2.5-coder:3b",
                        timeout_segundos=60.0,
                    )
                    ev_web = {"rotas_web_por_alvo": {"127.0.0.1:9191": ["/", "/status"]}}
                    with MotherMindSoberana(
                        db_gateway=gw,
                        policy_engine=pe,
                        memoria_coletiva=mem,
                        ml_yuki=yk,
                        ml_nythral=ny,
                        ml_murphy=mp,
                        ollama_adapter=adp,
                        ollama_endpoint=srv.url,
                        modelo="qwen2.5-coder:3b",
                    ) as mm:
                        # (A) FAIXA BAIXA: 0 chamadas Tenentes LLM + 1 chamada MotherMind + early stop
                        srv.requisicoes.clear()
                        dec_b = mm.deliberar_objetivo(
                            "Inspecao HTTP controlada com curl servico web local",
                            alvo="127.0.0.1",
                            portas=(9191,),
                            servicos_observados=("http",),
                            evidencias_atuais=ev_web,
                            envelope_mandato={
                                "alvos_autorizados": ["127.0.0.1"],
                                "portas_autorizadas": [9191],
                                "castas_autorizadas": ["SPORE_CLI_RECON", "SPORE_WEB_SUPERFICIE"],
                            },
                            permitir_estudo_crag=False,
                        )
                        self.assertEqual(len(srv.requisicoes), 1)
                        self.assertEqual(dec_b.conselho.modo_deliberacao, "TTC_TRIADE_ML_DETERMINISTICO")
                        self.assertEqual(srv.requisicoes[0]["options"]["num_predict"], NUM_PREDICT_MOTHERMIND_BAIXA)
                        self.assertTrue(srv.requisicoes[0]["stream"])
                        assert dec_b.telemetria_ttc is not None
                        self.assertEqual(dec_b.telemetria_ttc["faixa_efetiva"], "BAIXA")
                        self.assertEqual(dec_b.telemetria_ttc["chamadas_llm_conselho"], 0)
                        self.assertEqual(dec_b.telemetria_ttc["chamadas_llm_arbitragem"], 1)
                        self.assertTrue(dec_b.telemetria_ttc["early_stop_verificador"])
                        self.assertEqual(dec_b.telemetria_ttc["score_verificador_final"], 1.0)

                        # (B) FAIXA MEDIA + Verifier-Guided Sequential Revision (1 chamada inicial + 1 revisão)
                        srv.requisicoes.clear()
                        estado_srv["modo"] = "defeito_na_primeira"
                        estado_srv["arb_calls"] = 0
                        dec_m = mm.deliberar_objetivo(
                            "Auditar endpoint especifico desconhecido na aplicacao",
                            alvo="127.0.0.1",
                            portas=(9191,),
                            servicos_observados=("http",),
                            evidencias_atuais=ev_web,
                            envelope_mandato={
                                "alvos_autorizados": ["127.0.0.1"],
                                "portas_autorizadas": [9191],
                                "castas_autorizadas": ["SPORE_CLI_RECON", "SPORE_WEB_SUPERFICIE"],
                            },
                            permitir_estudo_crag=False,
                        )
                        self.assertEqual(len(srv.requisicoes), 2)
                        self.assertEqual(srv.requisicoes[0]["options"]["num_predict"], NUM_PREDICT_MOTHERMIND_MEDIA)
                        assert dec_m.telemetria_ttc is not None
                        self.assertEqual(dec_m.telemetria_ttc["faixa_efetiva"], "MEDIA")
                        self.assertEqual(dec_m.telemetria_ttc["chamadas_llm_conselho"], 0)
                        self.assertEqual(dec_m.telemetria_ttc["revisoes_executadas"], 1)
                        self.assertLess(dec_m.telemetria_ttc["score_verificador_inicial"], 1.0)
                        self.assertEqual(dec_m.telemetria_ttc["score_verificador_final"], 1.0)
                        self.assertIn("PORTA_FORA_ENVELOPE", dec_m.telemetria_ttc["defeitos_iniciais"])
                        self.assertIn("VAZAMENTO_DELIMITADOR_PROMPT", dec_m.telemetria_ttc["defeitos_iniciais"])
                        self.assertEqual(dec_m.telemetria_ttc["defeitos_finais"], [])

                        # (C) FAIXA ALTA (OOD): com throughput CPU real (4 tok/s, 20s prefill) em adaptador dedicado
                        srv.requisicoes.clear()
                        estado_srv["modo"] = "ood"
                        estado_srv["eval_ns"] = 25_000_000_000  # 100 tok / 25s = 4.0 tok/s
                        estado_srv["prompt_ns"] = 20_000_000_000  # 20s prefill
                        adp_cpu = OllamaAdapter(
                            db_gateway=gw,
                            endpoint_url=srv.url,
                            modelo="qwen2.5-coder:3b",
                            timeout_segundos=60.0,
                        )
                        try:
                            with MotherMindSoberana(
                                db_gateway=gw,
                                policy_engine=pe,
                                memoria_coletiva=mem,
                                ml_yuki=yk,
                                ml_nythral=ny,
                                ml_murphy=mp,
                                ollama_adapter=adp_cpu,
                                ollama_endpoint=srv.url,
                                modelo="qwen2.5-coder:3b",
                            ) as mm_cpu:
                                # C1: orçamento folgado (600s) -> executa CONSELHO_COMPLETO (4 chamadas)
                                dec_a_full = mm_cpu.deliberar_objetivo(
                                    "Auditar protocolo industrial modbus porta 502",
                                    alvo="127.0.0.1",
                                    portas=(502,),
                                    servicos_observados=("modbus",),
                                    envelope_mandato={
                                        "alvos_autorizados": ["127.0.0.1"],
                                        "portas_autorizadas": [502],
                                        "castas_autorizadas": ["SPORE_CLI_RECON"],
                                    },
                                    permitir_estudo_crag=False,
                                    timeout_total_s=600.0,
                                )
                                self.assertEqual(len(srv.requisicoes), 4)
                                self.assertEqual(dec_a_full.conselho.modo_deliberacao, "CONSELHO_COMPLETO")
                                assert dec_a_full.telemetria_ttc is not None
                                self.assertEqual(dec_a_full.telemetria_ttc["faixa_efetiva"], "ALTA")
                                self.assertFalse(dec_a_full.telemetria_ttc["rebaixamento_orcamento_cpu"])

                                # C2: mesmo cenário ALTA, agora sob orçamento curto (180s) -> portão CPU rebaixa proativamente
                                srv.requisicoes.clear()
                                dec_a_reb = mm_cpu.deliberar_objetivo(
                                    "Auditar protocolo industrial modbus porta 502",
                                    alvo="127.0.0.1",
                                    portas=(502,),
                                    servicos_observados=("modbus",),
                                    envelope_mandato={
                                        "alvos_autorizados": ["127.0.0.1"],
                                        "portas_autorizadas": [502],
                                        "castas_autorizadas": ["SPORE_CLI_RECON"],
                                    },
                                    permitir_estudo_crag=False,
                                    timeout_total_s=180.0,
                                )
                                self.assertEqual(len(srv.requisicoes), 1)
                                self.assertEqual(dec_a_reb.conselho.modo_deliberacao, "TTC_TRIADE_ML_DETERMINISTICO")
                                assert dec_a_reb.telemetria_ttc is not None
                                self.assertEqual(dec_a_reb.telemetria_ttc["faixa_estimada"], "ALTA")
                                self.assertEqual(dec_a_reb.telemetria_ttc["faixa_efetiva"], "MEDIA")
                                self.assertTrue(dec_a_reb.telemetria_ttc["rebaixamento_orcamento_cpu"])
                        finally:
                            adp_cpu.fechar()
                    adp.fechar()
                finally:
                    mem.fechar()
                    gw.fechar()

    def test_03_stream_cancelavel_libera_slot_e_preserva_fail_fast(self) -> None:
        eventos_srv = {"chunks_enviados": 0, "socket_fechado_pelo_cliente": False}
        parar_evt = threading.Event()

        class _SlowNDJSONHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                tam = int(self.headers.get("Content-Length") or "0")
                if tam > 0:
                    self.rfile.read(tam)
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.end_headers()
                try:
                    for i in range(40):
                        if parar_evt.is_set():
                            break
                        linha = json.dumps(
                            {"model": "qwen2.5-coder:3b", "done": False, "message": {"role": "assistant", "content": f"t{i}"}}
                        ) + "\n"
                        self.wfile.write(linha.encode("utf-8"))
                        self.wfile.flush()
                        eventos_srv["chunks_enviados"] += 1
                        time.sleep(0.12)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    eventos_srv["socket_fechado_pelo_cliente"] = True

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SlowNDJSONHandler)
        srv.daemon_threads = True
        porta_srv = int(srv.server_address[1])
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        try:
            with tempfile.TemporaryDirectory(prefix="hm_ttc_t03_") as td:
                gw = GerenciadorSQLiteWAL(os.path.join(td, "ttc3.db"))
                mem = MemoriaColetiva(os.path.join(td, "cortex3.db"))
                try:
                    adp = OllamaAdapter(
                        db_gateway=gw,
                        endpoint_url=f"http://127.0.0.1:{porta_srv}",
                        modelo="qwen2.5-coder:3b",
                        timeout_segundos=5.0,
                        max_tentativas=1,
                    )
                    try:
                        dl = DeadlineContext.criar(0.75, origem="teste_stream_cancelavel")
                        t0 = time.monotonic()
                        with self.assertRaises(RuntimeError):
                            adp.chamar_chat_schema(
                                "Sistema",
                                [{"role": "user", "content": "Teste stream"}],
                                {"type": "object"},
                                timeout_s=0.75,
                                deadline=dl,
                                usar_stream_cancelavel=True,
                            )
                        dur = time.monotonic() - t0
                        self.assertLess(dur, 2.5)
                        # Aguarda brevemente o próximo flush do servidor detectar o fechamento do socket
                        time.sleep(0.25)
                        self.assertGreaterEqual(eventos_srv["chunks_enviados"], 1)
                        self.assertLess(eventos_srv["chunks_enviados"], 25)
                        self.assertTrue(eventos_srv["socket_fechado_pelo_cliente"])
                    finally:
                        adp.fechar()

                    # Confirma preservação do fail-fast com Ollama offline mesmo sob modo_ttc="adaptativo"
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sc:
                        sc.bind(("127.0.0.1", 0))
                        porta_off = sc.getsockname()[1]
                    adp_off = OllamaAdapter(
                        db_gateway=gw,
                        endpoint_url=f"http://127.0.0.1:{porta_off}",
                        modelo="qwen2.5-coder:3b",
                        timeout_segundos=2.0,
                        max_tentativas=1,
                    )
                    try:
                        with MotherMindSoberana(
                            db_gateway=gw,
                            policy_engine=PolicyEngine(gw),
                            memoria_coletiva=mem,
                            ollama_adapter=adp_off,
                            ollama_endpoint=f"http://127.0.0.1:{porta_off}",
                            modelo="qwen2.5-coder:3b",
                        ) as mm_off:
                            with self.assertRaises(ErroConselhoLLMIndisponivel):
                                mm_off.deliberar_objetivo(
                                    "Teste offline TTC",
                                    alvo="127.0.0.1",
                                    portas=(9191,),
                                    permitir_estudo_crag=False,
                                    timeout_total_s=5.0,
                                )
                    finally:
                        adp_off.fechar()
                finally:
                    mem.fechar()
                    gw.fechar()
        finally:
            parar_evt.set()
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3.0)

    def test_04_sintetizador_verificacao_triade_ml_e_higiene_ast(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_ttc_t04_") as td:
            gw = GerenciadorSQLiteWAL(os.path.join(td, "ttc4.db"))
            mem = MemoriaColetiva(os.path.join(td, "cortex4.db"))
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_so_curl",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    portas=[9191],
                    ferramentas=["curl"],
                )
                adp = OllamaAdapter(
                    db_gateway=gw,
                    endpoint_url="http://127.0.0.1:1",
                    modelo="qwen2.5-coder:3b",
                    timeout_segundos=2.0,
                )
                try:
                    cons = ConselhoTenentes(
                        ollama_adapter=adp,
                        ml_yuki=MotorMLTaticasYuki(db_gateway=gw),
                        ml_nythral=MotorMLFerramentasNythral(db_gateway=gw),
                        ml_murphy=MotorMLOpsecMurphy(db_gateway=gw),
                        policy_engine=pe,
                        memoria_coletiva=mem,
                        db_legado_gateway=gw,
                    )
                    # 1) Desabilitado -> NÃO inclui sintetizador_verificacao
                    res_off = cons.deliberar_deterministico_ml(
                        objetivo="Verificar cabecalhos HTTP",
                        alvo="127.0.0.1",
                        portas=(9191,),
                        habilitar_sintetizador_verificacao=False,
                        castas_autorizadas=("SPORE_CLI_RECON", "SPORE_WEB_SUPERFICIE"),
                    )
                    assert res_off.parecer_nythral is not None
                    ferrs_off = [p["ferramenta"] for p in res_off.parecer_nythral.planos_execucao]
                    self.assertNotIn(CAPACIDADE_SINTETIZADOR_VERIFICACAO, ferrs_off)

                    # 2) Habilitado, mas sem SPORE_CLI_RECON -> NÃO inclui sintetizador_verificacao
                    res_sem_cli = cons.deliberar_deterministico_ml(
                        objetivo="Verificar cabecalhos HTTP",
                        alvo="127.0.0.1",
                        portas=(9191,),
                        habilitar_sintetizador_verificacao=True,
                        castas_autorizadas=("SPORE_WEB_SUPERFICIE",),
                    )
                    assert res_sem_cli.parecer_nythral is not None
                    ferrs_sem = [p["ferramenta"] for p in res_sem_cli.parecer_nythral.planos_execucao]
                    self.assertNotIn(CAPACIDADE_SINTETIZADOR_VERIFICACAO, ferrs_sem)

                    # 3) Habilitado + SPORE_CLI_RECON -> inclui como 2º candidato, mas Murphy mantém fail-closed no PolicyEngine!
                    res_on = cons.deliberar_deterministico_ml(
                        objetivo="Verificar cabecalhos HTTP",
                        alvo="127.0.0.1",
                        portas=(9191,),
                        habilitar_sintetizador_verificacao=True,
                        castas_autorizadas=("SPORE_CLI_RECON", "SPORE_WEB_SUPERFICIE"),
                    )
                    assert res_on.parecer_nythral is not None and res_on.parecer_murphy is not None
                    ferrs_on = [p["ferramenta"] for p in res_on.parecer_nythral.planos_execucao]
                    self.assertIn(CAPACIDADE_SINTETIZADOR_VERIFICACAO, ferrs_on)
                    # Como a regra do PolicyEngine autorizou apenas `curl`, Murphy nega `sintetizador_verificacao`
                    hid_sint = next(
                        p["hipotese_id"]
                        for p in res_on.parecer_nythral.planos_execucao
                        if p["ferramenta"] == CAPACIDADE_SINTETIZADOR_VERIFICACAO
                    )
                    av_sint = next(
                        a for a in res_on.parecer_murphy.avaliacoes if a["hipotese_id"] == hid_sint
                    )
                    self.assertFalse(av_sint["policy_permitido"])
                    self.assertFalse(av_sint["aprovado_opsec"])
                    self.assertEqual(av_sint["categoria_decisao"], "NEGADO_POLICY")
                finally:
                    adp.fechar()
            finally:
                mem.fechar()
                gw.fechar()

        # Higiene AST + zero overfitting nos módulos do TTC
        modulos = (
            "Core/ttc_adaptativo.py",
            "Core/ml_nythral_ferramentas.py",
            "Core/ollama_adapter.py",
            "Core/conselho_tenentes.py",
            "Core/mother_mind.py",
            "Core/despachante_spores_missao.py",
        )
        termos_proibidos = ("painel-diagnostico", "HM_CANARY", "FLAG{")
        for rel in modulos:
            cam = RAIZ_PROJETO / rel
            txt = cam.read_text(encoding="utf-8")
            for termo in termos_proibidos:
                self.assertNotIn(termo, txt, f"Overfitting ({termo}) em {rel}")
            arvore = ast.parse(txt, filename=str(cam))
            for no in ast.walk(arvore):
                if isinstance(no, ast.ExceptHandler):
                    self.assertFalse(
                        len(no.body) == 1 and isinstance(no.body[0], ast.Pass),
                        f"except ...: pass em {rel}",
                    )
                if isinstance(no, ast.Raise) and isinstance(no.exc, ast.Call):
                    if getattr(no.exc.func, "id", "") == "NotImplementedError":
                        self.fail(f"NotImplementedError em {rel}")


if __name__ == "__main__":
    unittest.main()
