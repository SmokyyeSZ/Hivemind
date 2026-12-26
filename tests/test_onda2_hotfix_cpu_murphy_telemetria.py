"""
========================================================================================
HIVEMIND — SUÍTE ZERO-MOCKS DO HOTFIX DA ONDA 2
Arquivo: tests/test_onda2_hotfix_cpu_murphy_telemetria.py

Validação determinística (100% stdlib, zero mocks, SQLite WAL real, ThreadingHTTPServer
IPv4 127.0.0.1 com teardown garantido, -W error::ResourceWarning):
  1. Orçamento global de timeout sem sub-teto artificial (`* 0.72` / `/ 2 * 1.25`) +
     anti-retry HTTP em chamadas longas (`>= 15s`);
  2. Grounding de porta explícita no `PolicyEngine` + separação estrutural na
     `TenenteMurphy` (`policy_permitido` determinístico, reversão estrita de falso veto
     de escopo sob `ALLOW` + baixo risco ML + zero sinais adversos, preservação integral
     de vetos reais de risco/cadência e fail-closed sob `DENY`);
  3. Compactação da arbitragem da `MotherMindSoberana` (`prompt_chars_arbitragem <= 3000`,
     4 zonas anti-Lost-in-the-Middle) + higiene de `justificativa_escalacao` (`""` quando
     `requer_escalacao_envelope=False`);
  4. Telemetria nativa Ollama (`load_ms`, `prompt_eval_ms`, `eval_ms`, `prompt_tokens`,
     `cached_tokens`, `eval_tokens`, `tokens_por_segundo`) por Tenente e agregada;
  5. Tool Retrieval híbrido na `TenenteNythral` (`<= 8` ferramentas combinando Yuki +
     LinUCB/Memória Coletiva) + rejeição mecânica de flag malformada (`-p-3000`) e
     incoerência de ferramenta em `skill_voyager_ref`;
  6. `DELIBERACAO_FOCALIZADA` sob `CRAG=CORRECT` + skill verificada (pulando Yuki).
========================================================================================
"""

from __future__ import annotations

import http.server
import json
import os
import tempfile
import threading
import time
import unittest
from typing import Any, Callable, Dict, List, Optional, Tuple

from Core.conselho_tenentes import (
    ConselhoTenentes,
    ErroConselhoLLMIndisponivel,
    MAX_FERRAMENTAS_PROMPT_NYTHRAL,
    _resolver_porta_para_plano,
)
from Core.memoria_coletiva import MemoriaColetiva
from Core.ml_murphy_opsec import MotorMLOpsecMurphy
from Core.ml_nythral_ferramentas import ContextoFerramentaML, MotorMLFerramentasNythral
from Core.ml_yuki_taticas import MotorMLTaticasYuki
from Core.mother_mind import MotherMindSoberana
from Core.ollama_adapter import OllamaAdapter
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import TerminalToolHarness


class _ServidorOllamaHotfixLoopback:
    """Servidor HTTP real em `127.0.0.1` (`AF_INET`) com suporte a métricas nativas Ollama e fechamento abrupto."""

    def __init__(
        self,
        manipulador_post: Callable[[str, Dict[str, Any], int], Tuple[int, Optional[Dict[str, Any]]]],
    ) -> None:
        self._manipulador_post = manipulador_post
        self.requisicoes: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._srv: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.porta: int = 0

    def __enter__(self) -> "_ServidorOllamaHotfixLoopback":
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
                st, resp_obj = dono._manipulador_post(self.path, dados, idx)
                if resp_obj is None:
                    # Simula encerramento abrupto sem corpo (para testar tentativas HTTP)
                    self.connection.close()
                    return
                corpo = json.dumps(resp_obj, ensure_ascii=False).encode("utf-8")
                self.send_response(st)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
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
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.porta}"


class _AdapterRegistradorTimeouts(OllamaAdapter):
    """Subclasse real de OllamaAdapter que apenas registra `(tipo_auditoria, timeout_s)` e delega ao método real."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.timeouts_recebidos: List[Tuple[str, float]] = []

    def chamar_chat_schema(self, *args: Any, **kwargs: Any) -> Dict[str, Any]:
        tipo = str(kwargs.get("tipo_auditoria") or "")
        to = float(kwargs.get("timeout_s") or self.timeout_segundos)
        self.timeouts_recebidos.append((tipo, to))
        return super().chamar_chat_schema(*args, **kwargs)


def _identificar_papel(dados: Dict[str, Any]) -> str:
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


def _resp_ollama(
    obj: Dict[str, Any],
    *,
    load_ns: int = 1_500_000_000,
    prompt_tok: int = 850,
    cached_tok: int = 120,
    prompt_ns: int = 18_500_000_000,
    eval_tok: int = 200,
    eval_ns: int = 20_000_000_000,
) -> Dict[str, Any]:
    return {
        "model": "qwen2.5-coder:3b",
        "done": True,
        "load_duration": load_ns,
        "prompt_eval_count": prompt_tok,
        "prompt_eval_cached_count": cached_tok,
        "prompt_eval_duration": prompt_ns,
        "eval_count": eval_tok,
        "eval_duration": eval_ns,
        "message": {
            "role": "assistant",
            "content": json.dumps(obj, ensure_ascii=False),
        },
    }


def _handler_conselho_padrao(path: str, dados: Dict[str, Any], _idx: int) -> Tuple[int, Optional[Dict[str, Any]]]:
    papel = _identificar_papel(dados)
    if papel == "yuki":
        return 200, _resp_ollama(
            {
                "hipoteses_priorizadas": [
                    {
                        "id": "h1",
                        "descricao": "Identificar versao HTTP na porta 3000 via nmap",
                        "dominio": "web",
                        "origem_conhecimento": "MEMORIA_SEMANTICA",
                        "ganho_epistemico_esperado": "ALTO",
                        "tatica_ou_skill_ref": "nmap_versao",
                    }
                ],
                "lacunas_estudo": [],
                "recomendar_pivoteamento": False,
                "racional": "Verificar banner da porta 3000.",
            }
        )
    if papel == "nythral":
        return 200, _resp_ollama(
            {
                "planos_execucao": [
                    {
                        "hipotese_id": "h1",
                        "ferramenta": "nmap",
                        "argumentos_estruturados": ["-sV", "-p", "3000", "127.0.0.1"],
                        "skill_voyager_ref": "",
                        "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                        "criterio_verificacao_campo": "banner retornado",
                    }
                ],
                "flags_evitar": [],
                "lacunas_sintaxe": [],
                "racional": "Nmap direcionado na porta 3000.",
            }
        )
    if papel == "murphy":
        return 200, _resp_ollama(
            {
                "avaliacoes": [
                    {
                        "hipotese_id": "h1",
                        "aprovado_opsec": True,
                        "nivel_risco": "BAIXO",
                        "perfil_sugerido": "NORMAL",
                        "ajustes_cadencia": {"delay_s": 0.2, "max_concorrencia": 1, "timeout_min_s": 30.0},
                        "motivo_opsec": "Aprovado com cadencia padrao.",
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
                        "hipotese_id": "h1",
                        "ferramenta": "nmap",
                        "argumentos": ["-sV", "-p", "3000", "127.0.0.1"],
                        "alvo": "127.0.0.1",
                        "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                        "perfil_opsec": "NORMAL",
                        "delay_s": 0.2,
                        "criterio_evidencia": "banner porta 3000",
                    }
                ],
                "conflitos_arbitrados": [],
                "temas_estudo_crag": [],
                "requer_escalacao_envelope": False,
                "justificativa_escalacao": "Texto indevido copiado do racional mesmo com requer_escalacao_envelope=false",
                "racional": "Executar verificacao controlada na porta 3000.",
            }
        )
    return 200, _resp_ollama({})


class TestOnda2HotfixCPUMurphyTelemetria(unittest.TestCase):
    """Testes zero-mocks dos 5 itens e 4 recomendações do Hotfix da Onda 2."""

    def test_01_orcamento_timeout_global_sem_subteto_e_sem_retry_longo(self) -> None:
        # Parte A: verifica que MotherMind + Conselho compartilham prazo global de 600s sem corte *0.72 nem /2*1.25
        with _ServidorOllamaHotfixLoopback(_handler_conselho_padrao) as srv:
            with tempfile.TemporaryDirectory(prefix="hm_o2hf_to_") as tmpdir:
                gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "hivemind.db"))
                mem = MemoriaColetiva(os.path.join(tmpdir, "cortex.db"))
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_local_3000",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(3000,),
                        ferramentas=("nmap",),
                    )
                    adp = _AdapterRegistradorTimeouts(
                        endpoint_url=srv.endpoint,
                        modelo="qwen3:4b",
                        timeout_segundos=600.0,
                        db_gateway=gw,
                        num_ctx=3072,
                        desativar_thinking=True,
                    )
                    with MotherMindSoberana(
                        db_gateway=gw,
                        policy_engine=pe,
                        memoria_coletiva=mem,
                        ollama_adapter=adp,
                        ollama_endpoint=srv.endpoint,
                        modelo="qwen3:4b",
                        timeout_padrao_s=600.0,
                    ) as mm:
                        mm.deliberar_objetivo(
                            "Mapear servicos TCP na porta 3000",
                            alvo="127.0.0.1",
                            portas=(3000,),
                            postura="RED",
                            permitir_estudo_crag=False,
                            forcar_conselho_completo=True,
                            timeout_total_s=600.0,
                        )
                    mapa_to = dict(adp.timeouts_recebidos)
                    # Antes do hotfix: Yuki levava ~180s e Nythral podia cair para ~78s.
                    # Agora: prazo global de 600s com reserva de 45s/etapa -> Yuki ~465s, Nythral ~510s, Murphy ~555s, Mother ~600s
                    self.assertGreaterEqual(mapa_to["tenente_yuki"], 440.0)
                    self.assertGreaterEqual(mapa_to["tenente_nythral"], 480.0)
                    self.assertGreaterEqual(mapa_to["tenente_murphy"], 520.0)
                    self.assertGreaterEqual(mapa_to["mothermind_arbitragem"], 550.0)

                    # Mesmo simulando que já se passaram 306s (sobrando 294s globais), Nythral recebe >= 195s (nunca 78s!)
                    adp.timeouts_recebidos.clear()
                    prazo_simulado = time.monotonic() + 294.0
                    mm.conselho.deliberar(
                        objetivo="Mapear porta 3000",
                        alvo="127.0.0.1",
                        portas=(3000,),
                        tenentes_ativos=("nythral", "murphy"),
                        prazo_global_monotonic=prazo_simulado,
                        etapas_pos_conselho=1,
                    )
                    mapa_sim = dict(adp.timeouts_recebidos)
                    self.assertGreaterEqual(mapa_sim["tenente_nythral"], 200.0)
                finally:
                    mem.fechar()
                    gw.fechar()

        # Parte B: chamadas longas (>= 15s) em chamar_chat_schema usam tentativas_override=1 (zero retry HTTP duplicado)
        def _handler_fecha_conexao(_path: str, _dados: Dict[str, Any], _idx: int) -> Tuple[int, Optional[Dict[str, Any]]]:
            return 500, None

        with _ServidorOllamaHotfixLoopback(_handler_fecha_conexao) as srv_err:
            adp_err = OllamaAdapter(
                endpoint_url=srv_err.endpoint,
                modelo="qwen3:4b",
                timeout_segundos=30.0,
                max_tentativas=2,
            )
            with self.assertRaises(RuntimeError):
                adp_err.chamar_chat_schema(
                    "sys",
                    [{"role": "user", "content": "oi"}],
                    {"type": "object", "required": ["ok"], "properties": {"ok": {"type": "boolean"}}},
                    timeout_s=20.0,
                )
            self.assertEqual(len(srv_err.requisicoes), 1)

    def test_02_murphy_porta_explicita_policy_engine_e_separacao_estrutural(self) -> None:
        # Resolução determinística de porta
        self.assertEqual(
            _resolver_porta_para_plano({"argumentos_estruturados": ["-u", "http://127.0.0.1:3000/FUZZ"]}, ()),
            3000,
        )
        self.assertEqual(
            _resolver_porta_para_plano({"argumentos_estruturados": ["-sV", "-p", "8080", "127.0.0.1"]}, (3000,)),
            8080,
        )
        self.assertEqual(
            _resolver_porta_para_plano({"argumentos_estruturados": ["-sT", "127.0.0.1"]}, (3000,)),
            3000,
        )

        # Handler em que o LLM da Murphy:
        # - alucina "Violação de escopo" para h1 (nmap simples)
        # - veta legitimamente h2 por ruído de template -T5 (risco operacional real)
        # - tenta aprovar h3 (curl) mesmo quando PolicyEngine negar (no Cenário B)
        def _handler_murphy(_path: str, _dados: Dict[str, Any], _idx: int) -> Tuple[int, Optional[Dict[str, Any]]]:
            return 200, _resp_ollama(
                {
                    "avaliacoes": [
                        {
                            "hipotese_id": "h1",
                            "aprovado_opsec": False,
                            "nivel_risco": "ALTO",
                            "perfil_sugerido": "FANTASMA",
                            "ajustes_cadencia": {"delay_s": 1.0, "max_concorrencia": 1, "timeout_min_s": 30.0},
                            "motivo_opsec": "Violação de escopo (nmap não pode ser usado para explorar serviços internos)",
                        },
                        {
                            "hipotese_id": "h2",
                            "aprovado_opsec": False,
                            "nivel_risco": "ALTO",
                            "perfil_sugerido": "FURTIVO",
                            "ajustes_cadencia": {"delay_s": 2.0, "max_concorrencia": 1, "timeout_min_s": 45.0},
                            "motivo_opsec": "Template -T5 gera ruido extremo de pacotes e deteccao imediata",
                        },
                        {
                            "hipotese_id": "h3",
                            "aprovado_opsec": True,
                            "nivel_risco": "BAIXO",
                            "perfil_sugerido": "NORMAL",
                            "ajustes_cadencia": {"delay_s": 0.0, "max_concorrencia": 2, "timeout_min_s": 15.0},
                            "motivo_opsec": "Requisicao HTTP simples",
                        },
                    ],
                    "alerta_global": "Revisao concluida.",
                }
            )

        planos = [
            {"hipotese_id": "h1", "ferramenta": "nmap", "argumentos_estruturados": ["-sV", "-p", "3000", "127.0.0.1"]},
            {"hipotese_id": "h2", "ferramenta": "nmap", "argumentos_estruturados": ["-T5", "-p", "3000", "127.0.0.1"]},
            {"hipotese_id": "h3", "ferramenta": "curl", "argumentos_estruturados": ["-s", "http://127.0.0.1:3000/"]},
        ]

        with _ServidorOllamaHotfixLoopback(_handler_murphy) as srv:
            with tempfile.TemporaryDirectory(prefix="hm_o2hf_mp_") as tmpdir:
                # Cenário A: PolicyEngine ALLOW explícito em 127.0.0.1:3000
                gw_a = GerenciadorSQLiteWAL(os.path.join(tmpdir, "a.db"))
                try:
                    pe_a = PolicyEngine(gw_a)
                    pe_a.criar_regra(
                        nome="allow_127_3000",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(3000,),
                        ferramentas=("nmap", "curl"),
                    )
                    adp = OllamaAdapter(endpoint_url=srv.endpoint, modelo="qwen2.5-coder:3b", timeout_segundos=30.0)
                    cons_a = ConselhoTenentes(
                        ollama_adapter=adp,
                        ml_murphy=MotorMLOpsecMurphy(db_gateway=gw_a),
                        policy_engine=pe_a,
                        db_legado_gateway=gw_a,
                    )
                    pm_a = cons_a.murphy.deliberar(
                        alvo="127.0.0.1",
                        portas=(3000,),
                        postura="RED",
                        planos_nythral=planos,
                    )
                    # Confirma que PolicyEngine recebeu porta=3000 (nunca None!)
                    self.assertEqual(pm_a.decisoes_policy_por_hipotese["h1"]["porta"], 3000)
                    self.assertTrue(pm_a.decisoes_policy_por_hipotese["h1"]["permitido"])
                    av_a = {a["hipotese_id"]: a for a in pm_a.avaliacoes}
                    # h1: falso veto de escopo revertido sob ALLOW + P_ML < 0.45 + NORMAL + zero sinais adversos
                    self.assertTrue(av_a["h1"]["policy_permitido"])
                    self.assertTrue(av_a["h1"]["aprovado_opsec"])
                    self.assertTrue(av_a["h1"].get("corrigido_falso_veto_escopo"))
                    # h2: veto legítimo de risco/ruído (-T5) PRESERVADO integralmente!
                    self.assertTrue(av_a["h2"]["policy_permitido"])
                    self.assertFalse(av_a["h2"]["aprovado_opsec"])
                    self.assertEqual(av_a["h2"]["categoria_decisao"], "VETO_RISCO_OPSEC")

                    # Cenário C: sob WAF/429 ativo, mesmo h1 com motivo de escopo NÃO é revertida
                    pm_c = cons_a.murphy.deliberar(
                        alvo="127.0.0.1",
                        portas=(3000,),
                        postura="RED",
                        planos_nythral=planos,
                        sinais_opsec_campo={"waf_detectado": True, "http_429": 4},
                    )
                    av_c = {a["hipotese_id"]: a for a in pm_c.avaliacoes}
                    self.assertFalse(av_c["h1"]["aprovado_opsec"])
                    self.assertFalse(bool(av_c["h1"].get("corrigido_falso_veto_escopo")))
                finally:
                    gw_a.fechar()

                # Cenário B: PolicyEngine ALLOW apenas em 10.64.146.186:22 (fail-closed determinístico mesmo se LLM aprovar h3!)
                gw_b = GerenciadorSQLiteWAL(os.path.join(tmpdir, "b.db"))
                try:
                    pe_b = PolicyEngine(gw_b)
                    pe_b.criar_regra(
                        nome="allow_thm_outro_alvo",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("10.64.146.186",),
                        portas=(22,),
                        ferramentas=("ssh",),
                    )
                    adp_b = OllamaAdapter(endpoint_url=srv.endpoint, modelo="qwen2.5-coder:3b", timeout_segundos=30.0)
                    cons_b = ConselhoTenentes(
                        ollama_adapter=adp_b,
                        ml_murphy=MotorMLOpsecMurphy(db_gateway=gw_b),
                        policy_engine=pe_b,
                        db_legado_gateway=gw_b,
                    )
                    pm_b = cons_b.murphy.deliberar(
                        alvo="127.0.0.1",
                        portas=(3000,),
                        postura="RED",
                        planos_nythral=planos,
                    )
                    av_b = {a["hipotese_id"]: a for a in pm_b.avaliacoes}
                    self.assertFalse(av_b["h3"]["policy_permitido"])
                    self.assertFalse(av_b["h3"]["aprovado_opsec"])
                    self.assertEqual(av_b["h3"]["categoria_decisao"], "NEGADO_POLICY")
                    self.assertIn("FORA_DO_ESCOPO_ALLOW_ATIVO", av_b["h3"]["policy_motivo"])
                finally:
                    gw_b.fechar()

    def test_03_compactacao_arbitragem_3000_chars_e_higiene_justificativa_escalacao(self) -> None:
        just_longa = (
            "Novo servico administrativo detectado na porta 8443 fora do envelope atual; "
            "necessaria ampliacao explicita do mandato SHA-256 pelo operador antes de inspecionar o endpoint TLS "
            "com autenticacao mTLS, conforme evidencia observada no redirecionamento HTTP 302 do alvo autorizado."
        )
        modo_esc = {"ativo": False}

        def _handler_arb(_path: str, dados: Dict[str, Any], _idx: int) -> Tuple[int, Optional[Dict[str, Any]]]:
            papel = _identificar_papel(dados)
            if papel == "mothermind":
                if modo_esc["ativo"]:
                    return 200, _resp_ollama(
                        {
                            "decisao": "ESCALAR_OPERADOR",
                            "acoes_aprovadas": [],
                            "conflitos_arbitrados": [],
                            "temas_estudo_crag": [],
                            "requer_escalacao_envelope": True,
                            "justificativa_escalacao": just_longa,
                            "racional": "Necessaria ampliacao do envelope para porta 8443.",
                        }
                    )
            return _handler_conselho_padrao(_path, dados, _idx)

        with _ServidorOllamaHotfixLoopback(_handler_arb) as srv:
            with tempfile.TemporaryDirectory(prefix="hm_o2hf_arb_") as tmpdir:
                gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "hivemind.db"))
                mem = MemoriaColetiva(os.path.join(tmpdir, "cortex.db"))
                try:
                    # Popula memória e estigmergia volumosas para estressar orçamento de 3000 chars
                    for i in range(6):
                        mem.registrar_card_semantico(
                            titulo=f"Tecnica extensa HTTP porta 3000 variante {i}",
                            dominio="web",
                            subtipo="guia",
                            fonte=f"nota_{i}.md",
                            secao="auditoria",
                            resumo_tecnico=("Descricao tecnica longa sobre auditoria HTTP porta 3000 e SPA. " * 8),
                            comandos=("curl -i http://127.0.0.1:3000",),
                            tags=("http", "3000", "web"),
                        )
                        mem.emitir_sinal_estigmergia(
                            escopo="alvo:127.0.0.1",
                            categoria="descoberta",
                            chave=f"sinal_extenso_{i}",
                            conteudo={"detalhe": "x" * 200},
                            emissor="Teste",
                        )
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_local",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(3000,),
                        ferramentas=("nmap",),
                    )
                    with MotherMindSoberana(
                        db_gateway=gw,
                        policy_engine=pe,
                        memoria_coletiva=mem,
                        ollama_endpoint=srv.endpoint,
                        modelo="qwen2.5-coder:3b",
                        timeout_padrao_s=180.0,
                    ) as mm:
                        dec_sem_esc = mm.deliberar_objetivo(
                            "Mapear servicos TCP e analisar trafego HTTP na porta 3000",
                            alvo="127.0.0.1",
                            portas=(3000,),
                            evidencias_atuais={"rotas": [f"/api/v1/rota_{k}" for k in range(40)]},
                            memoria_negativa=[f"falha_anterior_{k}" for k in range(10)],
                            permitir_estudo_crag=False,
                            forcar_conselho_completo=True,
                        )
                        self.assertLessEqual(dec_sem_esc.prompt_chars_arbitragem, 3000)
                        # Higiene: requer_escalacao_envelope=False -> justificativa_escalacao == ""
                        self.assertFalse(dec_sem_esc.requer_escalacao_envelope)
                        self.assertEqual(dec_sem_esc.justificativa_escalacao, "")

                        # Quando requer_escalacao_envelope=True -> justificativa > 280 chars preservada integralmente
                        modo_esc["ativo"] = True
                        dec_com_esc = mm.deliberar_objetivo(
                            "Investigar porta 8443 fora do envelope",
                            alvo="127.0.0.1",
                            portas=(3000,),
                            permitir_estudo_crag=False,
                            forcar_conselho_completo=True,
                        )
                        self.assertTrue(dec_com_esc.requer_escalacao_envelope)
                        self.assertEqual(dec_com_esc.justificativa_escalacao, just_longa)
                finally:
                    mem.fechar()
                    gw.fechar()

    def test_04_telemetria_ollama_prefill_eval_e_tokens_por_segundo(self) -> None:
        with _ServidorOllamaHotfixLoopback(_handler_conselho_padrao) as srv:
            with tempfile.TemporaryDirectory(prefix="hm_o2hf_tel_") as tmpdir:
                gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "hivemind.db"))
                mem = MemoriaColetiva(os.path.join(tmpdir, "cortex.db"))
                try:
                    pe = PolicyEngine(gw)
                    with MotherMindSoberana(
                        db_gateway=gw,
                        policy_engine=pe,
                        memoria_coletiva=mem,
                        ollama_endpoint=srv.endpoint,
                        modelo="qwen2.5-coder:3b",
                    ) as mm:
                        dec = mm.deliberar_objetivo(
                            "Testar telemetria prefill vs eval",
                            alvo="127.0.0.1",
                            portas=(3000,),
                            permitir_estudo_crag=False,
                            forcar_conselho_completo=True,
                        )
                    d = dec.to_dict()
                    # Cada chamada devolveu load=1500ms, prompt_eval=18500ms, eval=20000ms, eval_tok=200 -> 10.0 tok/s
                    for papel_k in ("parecer_yuki", "parecer_nythral", "parecer_murphy"):
                        p_d = d["conselho"][papel_k]
                        self.assertAlmostEqual(p_d["load_ms"], 1500.0, places=2)
                        self.assertAlmostEqual(p_d["prompt_eval_ms"], 18500.0, places=2)
                        self.assertAlmostEqual(p_d["eval_ms"], 20000.0, places=2)
                        self.assertEqual(p_d["prompt_tokens"], 850)
                        self.assertEqual(p_d["cached_tokens"], 120)
                        self.assertEqual(p_d["eval_tokens"], 200)
                        self.assertAlmostEqual(p_d["tokens_por_segundo"], 10.0, places=2)

                    self.assertAlmostEqual(d["prompt_eval_ms_arbitragem"], 18500.0, places=2)
                    self.assertAlmostEqual(d["eval_ms_arbitragem"], 20000.0, places=2)
                    self.assertAlmostEqual(d["tokens_por_segundo_arbitragem"], 10.0, places=2)
                    # Agregado das 4 etapas (3 tenentes + MotherMind)
                    self.assertAlmostEqual(d["prompt_eval_total_ms"], 74000.0, places=2)
                    self.assertAlmostEqual(d["eval_total_ms"], 80000.0, places=2)
                    self.assertAlmostEqual(d["load_total_ms"], 6000.0, places=2)
                    self.assertAlmostEqual(d["tokens_por_segundo_medio"], 10.0, places=2)
                finally:
                    mem.fechar()
                    gw.fechar()

    def test_05_nythral_tool_retrieval_hibrido_sintaxe_composta_e_coerencia_skill(self) -> None:
        prompts_nythral: List[str] = []

        def _handler_ny(_path: str, dados: Dict[str, Any], _idx: int) -> Tuple[int, Optional[Dict[str, Any]]]:
            msgs = dados.get("messages") or []
            if len(msgs) >= 2:
                prompts_nythral.append(str(msgs[1].get("content") or ""))
            return 200, _resp_ollama(
                {
                    "planos_execucao": [
                        {
                            "hipotese_id": "h1",
                            "ferramenta": "nmap",
                            "argumentos_estruturados": ["-sT", "-p-3000", "127.0.0.1"],
                            "skill_voyager_ref": "receita_nmap:rapido_top1000",
                            "status_verificacao": "SKILL_VERIFICADA",
                            "criterio_verificacao_campo": "porta 3000 aberta",
                        },
                        {
                            "hipotese_id": "h2",
                            "ferramenta": "tshark",
                            "argumentos_estruturados": ["-i", "lo", "-c", "10"],
                            "skill_voyager_ref": "receita_curl:auto_test",
                            "status_verificacao": "SKILL_VERIFICADA",
                            "criterio_verificacao_campo": "pacotes capturados",
                        },
                    ],
                    "flags_evitar": [],
                    "lacunas_sintaxe": [],
                    "racional": "Planos de teste para validacao mecanica.",
                }
            )

        with _ServidorOllamaHotfixLoopback(_handler_ny) as srv:
            with tempfile.TemporaryDirectory(prefix="hm_o2hf_ny_") as tmpdir:
                gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "hivemind.db"))
                mem = MemoriaColetiva(os.path.join(tmpdir, "cortex.db"))
                try:
                    pe = PolicyEngine(gw)
                    harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
                    # Registra 14 ferramentas no tool_registry para testar teto <= 8 com Tool Retrieval híbrido
                    for nm_t, fls in (
                        ("nmap", ["-sT", "-sV", "-Pn", "-p", "-T4"]),
                        ("tshark", ["-i", "-c", "-Y", "-q"]),
                        ("curl", ["-s", "-i", "-m"]),
                        ("ffuf", ["-w", "-u", "-t"]),
                        ("dig", ["+short", "@"]),
                        ("openssl", ["s_client", "-connect"]),
                        ("ss", ["-tulpn"]),
                        ("whois", ["-h"]),
                        ("ferr_extra_1", ["--a"]),
                        ("ferr_extra_2", ["--b"]),
                        ("ferr_extra_3", ["--c"]),
                        ("ferr_extra_4", ["--d"]),
                        ("ferr_extra_5", ["--e"]),
                        ("ferr_extra_6", ["--f"]),
                    ):
                        harness.registrar_ferramenta(
                            nome=nm_t,
                            binario=nm_t,
                            usar_help=False,
                            descricao=f"Ferramenta teste {nm_t}",
                        )
                        with gw.transacao_escrita() as conn:
                            conn.execute(
                                "UPDATE tool_registry SET flags_descobertas_json = ? WHERE nome = ?",
                                (json.dumps(fls), nm_t),
                            )

                    ny_ml = MotorMLFerramentasNythral(db_gateway=gw)
                    ctx_ts = ContextoFerramentaML(alvo_local=1.0, tem_http=1.0, postura_red=1.0)
                    for _ in range(5):
                        ny_ml.registrar_execucao_real(
                            ferramenta="tshark",
                            args_usados=("-i", "lo", "-c", "10"),
                            ctx=ctx_ts,
                            rc=0,
                            causa="SUCESSO",
                            duracao_ms=500.0,
                            evidencias_novas=4,
                        )

                    mem.registrar_skill_voyager(
                        nome="receita_nmap:rapido_top1000",
                        dominio="rede",
                        descricao="Scan nmap rapido",
                        ferramentas=("nmap",),
                        criterio_verificacao="portas",
                        evidencia_verificacao_sha256="a" * 64,
                        verificada_em_campo=True,
                        usos=10,
                        sucessos=10,
                    )
                    mem.registrar_skill_voyager(
                        nome="receita_curl:auto_test",
                        dominio="web",
                        descricao="Requisicao curl",
                        ferramentas=("curl",),
                        criterio_verificacao="status 200",
                        evidencia_verificacao_sha256="b" * 64,
                        verificada_em_campo=True,
                        usos=10,
                        sucessos=10,
                    )

                    adp = OllamaAdapter(endpoint_url=srv.endpoint, modelo="qwen2.5-coder:3b", timeout_segundos=30.0)
                    cons = ConselhoTenentes(
                        ollama_adapter=adp,
                        ml_nythral=ny_ml,
                        memoria_coletiva=mem,
                        terminal_harness=harness,
                        db_legado_gateway=gw,
                    )
                    pn = cons.nythral.deliberar(
                        objetivo="Analisar servico na porta 3000",
                        alvo="127.0.0.1",
                        portas=(3000,),
                        hipoteses_yuki=[{"id": "h1", "descricao": "Usar nmap na porta 3000", "dominio": "web"}],
                    )
                    # Prompt inclui URL explícita com porta 3000 e teto <= 8 ferramentas combinando Yuki (nmap) + LinUCB (tshark)
                    self.assertEqual(len(prompts_nythral), 1)
                    p_ny = prompts_nythral[0]
                    self.assertIn("http://127.0.0.1:3000", p_ny)
                    self.assertIn(f"(TOP {MAX_FERRAMENTAS_PROMPT_NYTHRAL})", p_ny)
                    self.assertIn('"nmap"', p_ny)
                    self.assertIn('"tshark"', p_ny)

                    # Validação mecânica rejeita `-p-3000` (flag composta malformada!) e rebaixa h1
                    val_por_h = {v["hipotese_id"]: v for v in pn.validacao_mecanica_flags}
                    self.assertIn("-p-3000", val_por_h["h1"]["flags_nao_confirmadas"])
                    self.assertEqual(val_por_h["h1"]["status_verificacao_final"], "HIPOTESE_NAO_VERIFICADA")
                    # Validação mecânica detecta incoerência de ferramenta (`receita_curl:auto_test` em plano `tshark`) e rebaixa h2
                    self.assertTrue(val_por_h["h2"]["skill_ferramenta_incompativel"])
                    self.assertEqual(val_por_h["h2"]["status_verificacao_final"], "HIPOTESE_NAO_VERIFICADA")
                finally:
                    mem.fechar()
                    gw.fechar()

    def test_06_deliberacao_focalizada_crag_correct_pula_yuki(self) -> None:
        with _ServidorOllamaHotfixLoopback(_handler_conselho_padrao) as srv:
            with tempfile.TemporaryDirectory(prefix="hm_o2hf_foc_") as tmpdir:
                gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "hivemind.db"))
                mem = MemoriaColetiva(os.path.join(tmpdir, "cortex.db"))
                try:
                    mem.registrar_skill_voyager(
                        nome="receita_nmap:rapido_top1000",
                        dominio="ferramenta_cli",
                        descricao="Scan nmap portas TCP top 1000 com -sT -Pn --top-ports 1000",
                        ferramentas=("nmap",),
                        criterio_verificacao="portas TCP abertas listadas",
                        evidencia_verificacao_sha256="c" * 64,
                        verificada_em_campo=True,
                        usos=20,
                        sucessos=20,
                    )
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_local",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(3000,),
                        ferramentas=("nmap",),
                    )
                    with MotherMindSoberana(
                        db_gateway=gw,
                        policy_engine=pe,
                        memoria_coletiva=mem,
                        ollama_endpoint=srv.endpoint,
                        modelo="qwen2.5-coder:3b",
                    ) as mm:
                        dec = mm.deliberar_objetivo(
                            "nmap portas TCP top 1000",
                            alvo="127.0.0.1",
                            portas=(3000,),
                            postura="RED",
                            permitir_estudo_crag=False,
                            forcar_conselho_completo=False,
                            modo_ttc="legado_conselho",
                        )
                    self.assertEqual(dec.avaliacao_crag["estado"], "CORRECT")
                    self.assertEqual(dec.conselho.modo_deliberacao, "DELIBERACAO_FOCALIZADA")
                    self.assertEqual(dec.conselho.tenentes_consultados, ("nythral", "murphy"))
                    self.assertIsNone(dec.conselho.parecer_yuki)
                    # Apenas 3 chamadas LLM (nythral + murphy + mothermind), nunca 4
                    self.assertEqual(len(srv.requisicoes), 3)
                finally:
                    mem.fechar()
                    gw.fechar()


if __name__ == "__main__":
    unittest.main()
