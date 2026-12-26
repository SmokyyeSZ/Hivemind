"""
========================================================================================
HIVEMIND — SUÍTE ZERO-MOCKS DAS 3 CORREÇÕES ESTRUTURAIS E2E CPU-ONLY
Arquivo: tests/test_correcoes_estruturais_e2e_cpu.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Validação determinística 100% Python stdlib (zero mocks, SQLite WAL real,
ThreadingHTTPServer IPv4 127.0.0.1 com teardown garantido, -W error::ResourceWarning):
  1. Propagação sanitizada de corpo HTTP na `web_sonda` (`analise_web_superficie` ->
     `DespachanteSporesMissao` -> `QuadroEvidenciasMissao` -> `MontadorContextoHierarquico`),
     filtrando binários, controles ASCII e segredos (OPSEC Regra 4) e preservando
     delimitação de dados não confiáveis + `prompt_chars_arbitragem <= 3000`;
  2. Eficiência CPU-only no Conselho (`num_predict` enxuto por papel), ancoragem
     determinística de alvo/porta/flags ao `EnvelopeMandatoMissao` (`normalizar_argumentos_plano_envelope`)
     e reserva protegida para arbitragem da `MotherMindSoberana` + degradação explícita da
     `TenenteMurphy` em read-timeout de fatia (preservando fail-fast quando Ollama offline);
  3. Ponte de planejamento para a Fase B (`sintetizador_verificacao`): exposta ao Conselho
     somente quando habilitada E autorizada pelo `EnvelopeMandatoMissao`, mantendo
     `DRY_RUN` padrão e bloqueio fora do Envelope;
  4. Auditoria de zero overfitting a alvos específicos e higiene AST.
========================================================================================
"""

from __future__ import annotations

import ast
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.analise_web_superficie import (
    analisar_superficie_web_alvo,
    sanitizar_trecho_corpo_http,
)
from Core.conselho_tenentes import (
    CAPACIDADE_SINTETIZADOR_VERIFICACAO,
    ErroConselhoLLMIndisponivel,
    NUM_PREDICT_TENENTE_MURPHY,
    NUM_PREDICT_TENENTE_NYTHRAL,
    NUM_PREDICT_TENENTE_YUKI,
    normalizar_argumentos_plano_envelope,
)
from Core.deadline_context import DeadlineContext
from Core.despachante_spores_missao import (
    DespachanteSporesMissao,
    QuadroEvidenciasMissao,
)
from Core.memoria_coletiva import MemoriaColetiva
from Core.ml_murphy_opsec import MotorMLOpsecMurphy
from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
from Core.ml_yuki_taticas import MotorMLTaticasYuki
from Core.mother_mind import (
    MontadorContextoHierarquico,
    MotherMindSoberana,
    NUM_PREDICT_ARBITRAGEM_MOTHERMIND,
)
from Core.ollama_adapter import OllamaAdapter
from Core.planejador_estrategia_missao import (
    CastaSporeMissao,
    EnvelopeMandatoMissao,
    ObjetivoEstrategico,
    OrcamentoTarefa,
    TarefaSporePlanejada,
    construir_json_schema_ciclo_ooda,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL


class _ServidorHTTPLoopbackGenerico:
    """Servidor HTTP loopback IPv4 real (127.0.0.1) com teardown determinístico."""

    def __init__(
        self,
        *,
        on_get: Optional[Callable[[str], Tuple[int, str, bytes]]] = None,
        on_post: Optional[Callable[[str, Dict[str, Any]], Tuple[int, Dict[str, Any]]]] = None,
    ) -> None:
        self._on_get = on_get
        self._on_post = on_post
        self._lock = threading.Lock()
        self.requisicoes_post: List[Tuple[str, Dict[str, Any]]] = []
        self._srv: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.porta: int = 0

    def __enter__(self) -> "_ServidorHTTPLoopbackGenerico":
        dono = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if dono._on_get is not None:
                    st, ctype, corpo = dono._on_get(self.path)
                elif self.path.startswith("/api/ps") or self.path.startswith("/api/tags"):
                    st, ctype = 200, "application/json"
                    corpo = json.dumps({"models": [{"name": "qwen2.5-coder:3b"}]}).encode("utf-8")
                else:
                    st, ctype, corpo = 404, "text/plain", b"Not Found"
                self.send_response(st)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(corpo)))
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(corpo)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

            def do_POST(self) -> None:  # noqa: N802
                tam = int(self.headers.get("Content-Length") or "0")
                bruto = self.rfile.read(tam).decode("utf-8", errors="replace") if tam > 0 else "{}"
                dados = json.loads(bruto) if bruto else {}
                with dono._lock:
                    dono.requisicoes_post.append((self.path, dados))
                if dono._on_post is not None:
                    st, resp_obj = dono._on_post(self.path, dados)
                else:
                    st, resp_obj = 200, {"message": {"content": "{}"}}
                corpo = json.dumps(resp_obj, ensure_ascii=False).encode("utf-8")
                self.send_response(st)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.send_header("Connection", "close")
                self.end_headers()
                try:
                    self.wfile.write(corpo)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._srv.daemon_threads = True
        self.porta = int(self._srv.server_address[1])
        self._thread = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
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


def _identificar_papel(dados: Mapping[str, Any]) -> str:
    msgs = dados.get("messages") or []
    sys_txt = str(msgs[0].get("content") or "") if msgs else ""
    if "Voce e o Tenente Murphy" in sys_txt:
        return "murphy"
    if "Voce e o Tenente Nythral" in sys_txt:
        return "nythral"
    if "Voce e o Tenente Yuki" in sys_txt:
        return "yuki"
    if "MotherMind (Nivel 0" in sys_txt:
        return "mothermind"
    return "outro"


def _resp_ollama(obj: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "model": "qwen2.5-coder:3b",
        "done": True,
        "prompt_eval_count": 120,
        "eval_count": 48,
        "prompt_eval_duration": 10_000_000,
        "eval_duration": 10_000_000,
        "message": {"role": "assistant", "content": json.dumps(obj, ensure_ascii=False)},
    }


class TestCorrecoesEstruturaisE2ECPU(unittest.TestCase):
    """Suíte determinística zero-mocks das 3 correções estruturais do benchmark E2E."""

    def test_01_propagacao_sanitizada_corpo_http_web_sonda_e_quadro(self) -> None:
        # Sanitização direta: HTML sem script/tags, binário ignorado, segredo Bearer redigido
        self.assertEqual(sanitizar_trecho_corpo_http("abc\x00def", "application/octet-stream"), "")
        self.assertEqual(sanitizar_trecho_corpo_http("PNGDATA", "image/png"), "")
        html_ok = sanitizar_trecho_corpo_http(
            "<html><head><style>body{color:red}</style></head><body><script>evil()</script><p>Modulo alpha-77</p></body></html>",
            "text/html",
        )
        self.assertIn("Modulo alpha-77", html_ok)
        self.assertNotIn("evil()", html_ok)
        self.assertNotIn("<p>", html_ok)

        def _rotas_http(path: str) -> Tuple[int, str, bytes]:
            if path == "/":
                return (
                    200,
                    "text/html; charset=utf-8",
                    b"<html><head><title>Portal</title></head><body><script>x()</script><p>Servico ativo alpha-77</p></body></html>",
                )
            if path == "/status":
                return (
                    200,
                    "text/plain; charset=utf-8",
                    b"Modulo beta-99\x07\x08 Authorization: Bearer segredo_super_confidencial_998877\n",
                )
            if path == "/logo.bin":
                return 200, "application/octet-stream", b"\x89PNG\r\n\x1a\n\x00\x00\x00IHDR"
            return 404, "text/plain", b"Not Found"

        with _ServidorHTTPLoopbackGenerico(on_get=_rotas_http) as srv_web:
            with tempfile.TemporaryDirectory(prefix="hm_fix1_") as td:
                gw = GerenciadorSQLiteWAL(os.path.join(td, "fix1.db"))
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_web_fix1",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["127.0.0.1"],
                        portas=[srv_web.porta],
                        ferramentas=["*"],
                        prioridade=10,
                    )
                    resumo = analisar_superficie_web_alvo(
                        "127.0.0.1",
                        srv_web.porta,
                        modo_web="RAPIDA",
                        rotas_extras=("/status", "/logo.bin"),
                        policy_engine=pe,
                        timeout_s=3.0,
                    )
                    por_cam = {r.caminho: r for r in resumo.rotas_descobertas}
                    self.assertIn("/status", por_cam)
                    trecho_st = por_cam["/status"].trecho_corpo_sanitizado
                    self.assertIn("Modulo beta-99", trecho_st)
                    self.assertNotIn("segredo_super_confidencial_998877", trecho_st)
                    self.assertNotIn("\x07", trecho_st)
                    self.assertLessEqual(len(trecho_st), 320)
                    if "/logo.bin" in por_cam:
                        self.assertEqual(por_cam["/logo.bin"].trecho_corpo_sanitizado, "")

                    # Propaga até DespachanteSporesMissao -> QuadroEvidenciasMissao -> MontadorContextoHierarquico
                    desp = DespachanteSporesMissao(policy_engine=pe)
                    tarefa = TarefaSporePlanejada(
                        tarefa_id="T01",
                        objetivo_id="OBJ1",
                        casta_spore=CastaSporeMissao.SPORE_WEB_SUPERFICIE,
                        hipotese="Mapear rotas HTTP locais.",
                        alvo_recurso=f"http://127.0.0.1:{srv_web.porta}",
                        porta=srv_web.porta,
                        ferramenta_ou_modo="web_sonda",
                        parametros={"modo_web": "rapida", "rotas_extras": ["/status"]},
                        orcamento=OrcamentoTarefa(timeout_s=10.0, max_passos=1),
                    )
                    res_t = desp._executar_tarefa_web_superficie(
                        tarefa,
                        {},
                        threading.Event(),
                        time.monotonic() + 15.0,
                    )
                    self.assertTrue(any(a["caminho"] == "/status" for a in res_t.amostras_rotas_web))

                    quadro = QuadroEvidenciasMissao("MISSAO-FIX1")
                    ganho = quadro.registrar_resultado_tarefa(res_t)
                    self.assertTrue(ganho)
                    snap = quadro.snapshot()
                    chave_al = f"127.0.0.1:{srv_web.porta}"
                    self.assertIn(chave_al, snap["amostras_rotas_web_por_alvo"])
                    self.assertTrue(
                        any("Modulo beta-99" in a["trecho_nao_confiavel"] for a in snap["amostras_rotas_web_por_alvo"][chave_al])
                    )
                    ctx_down = quadro.obter_contexto_para_tarefa("127.0.0.1", srv_web.porta, ())
                    self.assertTrue(len(ctx_down["amostras_rotas_web"]) >= 1)

                    # Prompt de arbitragem mantém separação de dados não confiáveis e <= 3000 chars
                    from Core.conselho_tenentes import ResultadoConselhoTenentes, construir_system_prompt_hmas
                    sys_p = construir_system_prompt_hmas("mothermind")
                    res_c_vazio = ResultadoConselhoTenentes(
                        modo_deliberacao="CONSELHO_COMPLETO",
                        tenentes_consultados=("yuki", "nythral", "murphy"),
                        parecer_yuki=None,
                        parecer_nythral=None,
                        parecer_murphy=None,
                        latencia_total_ms=10.0,
                        tokens_totais=0,
                    )
                    prompt_arb = MontadorContextoHierarquico.montar_prompt_arbitragem(
                        objetivo="Inspecionar servico HTTP",
                        alvo="127.0.0.1",
                        portas=(srv_web.porta,),
                        postura="RED",
                        envelope_resumo={"alvos": ["127.0.0.1"], "portas": [srv_web.porta]},
                        consulta_memoria=None,
                        res_conselho=res_c_vazio,
                        evidencias_atuais=snap,
                        memoria_negativa=(),
                        sinais_estigmergia=(),
                        contexto_compartilhado_no_system=True,
                        system_prompt_len=len(sys_p),
                    )
                    self.assertIn("<<<DADOS_AMBIENTE_NAO_CONFIAVEIS>>>", prompt_arb)
                    self.assertIn("Modulo beta-99", prompt_arb)
                    self.assertLessEqual(len(sys_p) + len(prompt_arb), 3000)
                finally:
                    gw.fechar()

    def test_02_eficiencia_cpu_ancoragem_envelope_e_degradacao_murphy_preservando_arbitragem(self) -> None:
        # (a) Ancoragem determinística de porta/URL/flags
        args_curl, aj_curl = normalizar_argumentos_plano_envelope(
            "curl",
            ["-s", "-S", "-u", "http://127.0.0.1/status"],
            alvo="127.0.0.1",
            portas=(9191,),
        )
        self.assertEqual(args_curl, ["-s", "-S", "http://127.0.0.1:9191/status"])
        self.assertIn("curl_removido_flag_u_antes_url", aj_curl)
        self.assertIn("url_porta_injetada:9191", aj_curl)

        args_nmap, aj_nmap = normalizar_argumentos_plano_envelope(
            "nmap",
            ["-sT", "-Pn", "-p-", "--max-retries", "1"],
            alvo="127.0.0.1",
            portas=(9191,),
        )
        self.assertEqual(args_nmap, ["-sT", "-Pn", "-p", "9191", "--max-retries", "1", "127.0.0.1"])
        self.assertIn("nmap_portas_alinhadas_envelope:9191", aj_nmap)
        self.assertIn("nmap_alvo_anexado", aj_nmap)

        # (b) num_predict enxuto por papel + Murphy lento em read-timeout não aborta MotherMind
        num_predicts_obs: Dict[str, int] = {}
        murphy_sleep_s = {"valor": 0.0}

        def _handler_ollama(_path: str, dados: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
            papel = _identificar_papel(dados)
            opts = dados.get("options") or {}
            if "num_predict" in opts:
                num_predicts_obs[papel] = int(opts["num_predict"])
            if papel == "yuki":
                return 200, _resp_ollama(
                    {
                        "hipoteses_priorizadas": [
                            {
                                "id": "H01",
                                "descricao": "Inspecionar cabecalhos HTTP na porta autorizada.",
                                "dominio": "web",
                                "origem_conhecimento": "MEMORIA_SEMANTICA",
                                "ganho_epistemico_esperado": "ALTO",
                                "tatica_ou_skill_ref": "",
                            }
                        ],
                        "lacunas_estudo": [],
                        "recomendar_pivoteamento": False,
                        "racional": "Verificar resposta HTTP.",
                    }
                )
            if papel == "nythral":
                return 200, _resp_ollama(
                    {
                        "planos_execucao": [
                            {
                                "hipotese_id": "H01",
                                "ferramenta": "curl",
                                "argumentos_estruturados": ["-s", "-u", "http://127.0.0.1/status"],
                                "skill_voyager_ref": "",
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "criterio_verificacao_campo": "status 200",
                            }
                        ],
                        "flags_evitar": [],
                        "lacunas_sintaxe": [],
                        "racional": "Inspecao HTTP direta.",
                    }
                )
            if papel == "murphy":
                if murphy_sleep_s["valor"] > 0.0:
                    time.sleep(murphy_sleep_s["valor"])
                return 200, _resp_ollama(
                    {
                        "avaliacoes": [
                            {
                                "hipotese_id": "H01",
                                "aprovado_opsec": True,
                                "nivel_risco": "BAIXO",
                                "perfil_sugerido": "NORMAL",
                                "ajustes_cadencia": {"delay_s": 0.0, "max_concorrencia": 1, "timeout_min_s": 15.0},
                                "motivo_opsec": "OK.",
                            }
                        ],
                        "alerta_global": "",
                    }
                )
            if papel == "mothermind":
                return 200, _resp_ollama(
                    {
                        "decisao": "EXECUTAR",
                        "acoes_aprovadas": [
                            {
                                "hipotese_id": "H01",
                                "ferramenta": "curl",
                                "argumentos": ["-s", "http://127.0.0.1:9191/status"],
                                "alvo": "127.0.0.1",
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "perfil_opsec": "NORMAL",
                                "delay_s": 0.0,
                                "criterio_evidencia": "status 200",
                            }
                        ],
                        "conflitos_arbitrados": [],
                        "temas_estudo_crag": [],
                        "requer_escalacao_envelope": False,
                        "justificativa_escalacao": "",
                        "racional": "Executar verificacao.",
                    }
                )
            return 200, _resp_ollama({})

        with _ServidorHTTPLoopbackGenerico(on_post=_handler_ollama) as srv:
            with tempfile.TemporaryDirectory(prefix="hm_fix2_") as td:
                gw = GerenciadorSQLiteWAL(os.path.join(td, "fix2.db"))
                mem = MemoriaColetiva(os.path.join(td, "cortex.db"))
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_9191",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["127.0.0.1"],
                        portas=[9191],
                        ferramentas=["curl"],
                    )
                    adp = OllamaAdapter(db_gateway=gw, endpoint_url=srv.url, modelo="qwen2.5-coder:3b", timeout_segundos=30.0)
                    with MotherMindSoberana(
                        db_gateway=gw,
                        policy_engine=pe,
                        memoria_coletiva=mem,
                        ml_yuki=MotorMLTaticasYuki(db_gateway=gw),
                        ml_nythral=MotorMLFerramentasNythral(db_gateway=gw),
                        ml_murphy=MotorMLOpsecMurphy(db_gateway=gw),
                        ollama_adapter=adp,
                        ollama_endpoint=srv.url,
                        modelo="qwen2.5-coder:3b",
                    ) as mm:
                        dec = mm.deliberar_objetivo(
                            "Inspecionar servico HTTP na porta 9191",
                            alvo="127.0.0.1",
                            portas=(9191,),
                            permitir_estudo_crag=False,
                            forcar_conselho_completo=True,
                            timeout_total_s=60.0,
                        )
                        self.assertEqual(num_predicts_obs["yuki"], NUM_PREDICT_TENENTE_YUKI)
                        self.assertEqual(num_predicts_obs["nythral"], NUM_PREDICT_TENENTE_NYTHRAL)
                        self.assertEqual(num_predicts_obs["murphy"], NUM_PREDICT_TENENTE_MURPHY)
                        self.assertEqual(num_predicts_obs["mothermind"], NUM_PREDICT_ARBITRAGEM_MOTHERMIND)
                        assert dec.conselho.parecer_nythral is not None
                        pl0 = dec.conselho.parecer_nythral.planos_execucao[0]
                        self.assertEqual(pl0["argumentos_estruturados"], ["-s", "http://127.0.0.1:9191/status"])

                        # Simula read-timeout apenas na Murphy (fatia < sleep), preservando margem para MotherMind arbitrar
                        murphy_sleep_s["valor"] = 1.6
                        dl_curto = DeadlineContext.criar(2.2, origem="teste_margem_arbitragem")
                        dec_deg = mm.deliberar_objetivo(
                            "Inspecionar servico HTTP na porta 9191",
                            alvo="127.0.0.1",
                            portas=(9191,),
                            permitir_estudo_crag=False,
                            forcar_conselho_completo=True,
                            deadline=dl_curto,
                        )
                        self.assertEqual(dec_deg.decisao, "EXECUTAR")
                        assert dec_deg.conselho.parecer_murphy is not None
                        self.assertEqual(
                            dec_deg.conselho.parecer_murphy.alerta_global,
                            "TIMEOUT_LLM_MURPHY_DEGRADADO_POLICY_ML",
                        )
                        self.assertTrue(dec_deg.conselho.parecer_murphy.avaliacoes[0].get("sintetizado_guarda_cobertura"))
                        self.assertTrue(dec_deg.conselho.parecer_murphy.avaliacoes[0]["policy_permitido"])
                    adp.fechar()

                    # Confirma fail-fast preservado quando Ollama está offline (porta fechada)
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
                            policy_engine=pe,
                            memoria_coletiva=mem,
                            ollama_adapter=adp_off,
                            ollama_endpoint=f"http://127.0.0.1:{porta_off}",
                            modelo="qwen2.5-coder:3b",
                        ) as mm_off:
                            with self.assertRaises(ErroConselhoLLMIndisponivel):
                                mm_off.deliberar_objetivo(
                                    "Teste offline",
                                    alvo="127.0.0.1",
                                    portas=(9191,),
                                    permitir_estudo_crag=False,
                                    forcar_conselho_completo=True,
                                    timeout_total_s=5.0,
                                )
                    finally:
                        adp_off.fechar()
                finally:
                    mem.fechar()
                    gw.fechar()

    def test_03_ponte_planejamento_fase_b_sintetizador_verificacao_respeitando_envelope(self) -> None:
        prompts_nythral: List[str] = []

        def _handler_sint(_path: str, dados: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
            papel = _identificar_papel(dados)
            msgs = dados.get("messages") or []
            user_txt = str(msgs[-1].get("content") or "") if msgs else ""
            if papel == "yuki":
                return 200, _resp_ollama(
                    {
                        "hipoteses_priorizadas": [
                            {
                                "id": "H01",
                                "descricao": "Executar verificacao controlada e custodiar prova SHA-256.",
                                "dominio": "web",
                                "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                                "ganho_epistemico_esperado": "ALTO",
                                "tatica_ou_skill_ref": "",
                            }
                        ],
                        "lacunas_estudo": [],
                        "recomendar_pivoteamento": False,
                        "racional": "Validar evidencia no alvo autorizado.",
                    }
                )
            if papel == "nythral":
                prompts_nythral.append(user_txt)
                ferr_esc = (
                    CAPACIDADE_SINTETIZADOR_VERIFICACAO
                    if CAPACIDADE_SINTETIZADOR_VERIFICACAO in user_txt
                    else "web_sonda"
                )
                return 200, _resp_ollama(
                    {
                        "planos_execucao": [
                            {
                                "hipotese_id": "H01",
                                "ferramenta": ferr_esc,
                                "argumentos_estruturados": [],
                                "skill_voyager_ref": "",
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "criterio_verificacao_campo": "evidencia verificada SHA-256",
                            }
                        ],
                        "flags_evitar": [],
                        "lacunas_sintaxe": [],
                        "racional": "Selecionar capacidade autorizada.",
                    }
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
                                "motivo_opsec": "Permitido no escopo.",
                            }
                        ],
                        "alerta_global": "",
                    }
                )
            if papel == "mothermind":
                ferr_mm = (
                    CAPACIDADE_SINTETIZADOR_VERIFICACAO
                    if (prompts_nythral and CAPACIDADE_SINTETIZADOR_VERIFICACAO in prompts_nythral[-1])
                    else "web_sonda"
                )
                return 200, _resp_ollama(
                    {
                        "decisao": "EXECUTAR",
                        "acoes_aprovadas": [
                            {
                                "hipotese_id": "H01",
                                "ferramenta": ferr_mm,
                                "argumentos": [],
                                "alvo": "127.0.0.1",
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "perfil_opsec": "NORMAL",
                                "delay_s": 0.0,
                                "criterio_evidencia": "evidencia verificada SHA-256",
                            }
                        ],
                        "conflitos_arbitrados": [],
                        "temas_estudo_crag": [],
                        "requer_escalacao_envelope": False,
                        "justificativa_escalacao": "",
                        "racional": "Executar verificacao controlada.",
                    }
                )
            return 200, _resp_ollama({})

        with _ServidorHTTPLoopbackGenerico(on_post=_handler_sint) as srv:
            with tempfile.TemporaryDirectory(prefix="hm_fix3_") as td:
                gw = GerenciadorSQLiteWAL(os.path.join(td, "fix3.db"))
                mem = MemoriaColetiva(os.path.join(td, "cortex.db"))
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_9191_all",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["127.0.0.1"],
                        portas=[9191],
                        ferramentas=["*"],
                    )
                    adp = OllamaAdapter(db_gateway=gw, endpoint_url=srv.url, modelo="qwen2.5-coder:3b", timeout_segundos=15.0)
                    env_com_cli = EnvelopeMandatoMissao(
                        alvos_autorizados=("127.0.0.1",),
                        portas_autorizadas=(9191,),
                        castas_autorizadas=(CastaSporeMissao.SPORE_WEB_SUPERFICIE, CastaSporeMissao.SPORE_CLI_RECON),
                    )
                    env_so_web = EnvelopeMandatoMissao(
                        alvos_autorizados=("127.0.0.1",),
                        portas_autorizadas=(9191,),
                        castas_autorizadas=(CastaSporeMissao.SPORE_WEB_SUPERFICIE,),
                    )
                    obj = ObjetivoEstrategico(objetivo_id="OBJ1", descricao="Validar servico local.")

                    with MotherMindSoberana(
                        db_gateway=gw,
                        policy_engine=pe,
                        memoria_coletiva=mem,
                        ollama_adapter=adp,
                        ollama_endpoint=srv.url,
                        modelo="qwen2.5-coder:3b",
                    ) as mm:
                        # 1) Default (habilitar_sintetizador_verificacao=False): não expõe no prompt
                        dec_off = mm.deliberar_ciclo_ooda(
                            ciclo_atual=2,
                            envelope_mandato=env_com_cli,
                            objetivos=(obj,),
                            grafo_hipoteses=(),
                            evidencias_observadas={},
                            permitir_estudo_crag=False,
                            habilitar_sintetizador_verificacao=False,
                        )
                        self.assertNotIn(CAPACIDADE_SINTETIZADOR_VERIFICACAO, prompts_nythral[-1])
                        self.assertEqual(dec_off.propostas[0].ferramenta_ou_modo, "web_sonda")

                        # 2) Habilitado, mas Envelope só autoriza SPORE_WEB_SUPERFICIE -> não expõe (respeita Envelope)
                        dec_env_blk = mm.deliberar_ciclo_ooda(
                            ciclo_atual=2,
                            envelope_mandato=env_so_web,
                            objetivos=(obj,),
                            grafo_hipoteses=(),
                            evidencias_observadas={},
                            permitir_estudo_crag=False,
                            habilitar_sintetizador_verificacao=True,
                        )
                        self.assertNotIn(CAPACIDADE_SINTETIZADOR_VERIFICACAO, prompts_nythral[-1])
                        self.assertEqual(dec_env_blk.propostas[0].ferramenta_ou_modo, "web_sonda")

                        # 3) Habilitado + SPORE_CLI_RECON no Envelope -> exposto e projetado corretamente
                        dec_on = mm.deliberar_ciclo_ooda(
                            ciclo_atual=2,
                            envelope_mandato=env_com_cli,
                            objetivos=(obj,),
                            grafo_hipoteses=(),
                            evidencias_observadas={},
                            permitir_estudo_crag=False,
                            habilitar_sintetizador_verificacao=True,
                        )
                        self.assertIn(CAPACIDADE_SINTETIZADOR_VERIFICACAO, prompts_nythral[-1])
                        self.assertEqual(len(dec_on.propostas), 1)
                        prop0 = dec_on.propostas[0]
                        self.assertEqual(prop0.casta_spore, CastaSporeMissao.SPORE_CLI_RECON)
                        self.assertEqual(prop0.ferramenta_ou_modo, CAPACIDADE_SINTETIZADOR_VERIFICACAO)
                        self.assertIn("objetivo_verificacao", prop0.parametros)
                        self.assertNotIn("argv", prop0.parametros)

                    # Schema OODA legado: respeita Envelope quando SPORE_CLI_RECON ausente e documenta quando presente
                    sch_so_web = construir_json_schema_ciclo_ooda(env_so_web, habilitar_sintetizador_verificacao=True)
                    ferr_so_web = sch_so_web["properties"]["propostas"]["items"]["oneOf"][0]["properties"]["ferramenta_ou_modo"]
                    self.assertEqual(ferr_so_web.get("enum"), ["web_sonda"])
                    sch_com_cli = construir_json_schema_ciclo_ooda(env_com_cli, habilitar_sintetizador_verificacao=True)
                    ferr_com_cli = sch_com_cli["properties"]["propostas"]["items"]["oneOf"][0]["properties"]["ferramenta_ou_modo"]
                    self.assertIn(CAPACIDADE_SINTETIZADOR_VERIFICACAO, str(ferr_com_cli.get("description") or ""))
                    adp.fechar()
                finally:
                    mem.fechar()
                    gw.fechar()

    def test_04_zero_overfitting_canario_e_higiene_ast(self) -> None:
        modulos = (
            "Core/analise_web_superficie.py",
            "Core/conselho_tenentes.py",
            "Core/mother_mind.py",
            "Core/despachante_spores_missao.py",
            "Core/planejador_estrategia_missao.py",
            "Core/politica_sintese_adapter.py",
        )
        termos_proibidos = ("painel-diagnostico", "HM_CANARY", "FLAG{")
        for rel in modulos:
            cam = RAIZ_PROJETO / rel
            txt = cam.read_text(encoding="utf-8")
            for termo in termos_proibidos:
                self.assertNotIn(termo, txt, f"Overfitting proibido ({termo}) encontrado em {rel}")
            arvore = ast.parse(txt, filename=str(cam))
            for no in ast.walk(arvore):
                if isinstance(no, ast.ExceptHandler):
                    self.assertFalse(
                        len(no.body) == 1 and isinstance(no.body[0], ast.Pass),
                        f"except ...: pass encontrado em {rel}",
                    )


if __name__ == "__main__":
    unittest.main()
