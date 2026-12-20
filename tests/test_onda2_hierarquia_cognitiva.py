"""
========================================================================================
HIVEMIND — SUÍTE ZERO-MOCKS DA ONDA 2: HIERARQUIA COGNITIVA REAL
Arquivo: tests/test_onda2_hierarquia_cognitiva.py

Cobertura empírica determinística (100% stdlib, zero mocks, SQLite WAL real,
ThreadingHTTPServer IPv4 127.0.0.1 com teardown garantido, -W error::ResourceWarning):
  1. Chunker atômico de opções CLI (`help:tshark` / `help:nmap`: sem corte de `-Y <display filter>`);
  2. Nythral ML: Wilson Score Lower Bound (`19/20 > 1/1`), remoção de `bonus_tatica`
     hardcoded no LinUCB e poda por dominância estatística de Wilson (Opção B);
  3. Yuki ML: espaço tático aberto (`recomendar_espaco_aberto`) + detecção OOD (`redis`/`mqtt`);
  4. Murphy ML: modulação genérica via `flags_permitidas` do `tool_registry` + decisão
     orientada a custo esperado Bayesiano (`RED` vs `BLUE`);
  5. Conselho dos 3 Tenentes (`Core/conselho_tenentes.py`): Constrained Decoding JSON Schema,
     `temperature=0.0`, `num_ctx=3072`, `think=False`, validação mecânica de flags e
     rebaixamento Voyager (`HIPOTESE_NAO_VERIFICADA` vs `SKILL_VERIFICADA`);
  6. MotherMindSoberana (`Core/mother_mind.py`): portão CRAG `INCORRECT` -> estudo sob demanda
     -> Conselho Completo -> arbitragem com guarda determinística sobre veto Murphy ->
     ordenação anti-Lost-in-the-Middle -> fail-fast honesto com Ollama offline;
  7. Integração `servicos_missao.executar_missao` + `DespachanteSporesMissao` com
     `MotherMindSoberana` ativa (sem `_ContextoColoniaGerenciada`), contraste ExpeL e
     Portão Voyager (`verificada_em_campo=True` somente com prova SHA-256 confirmada),
     preservando `hivemind.db` com schema intacto;
  8. CLI `main.py conselho deliberar --json` + ausência de example copying nos prompts
     de `Core/planejador_estrategia_missao.py` + Constrained Decoding uniforme em
     interpretação, estratégia, sintetizador de sondas e HostReactInvestigator.
========================================================================================
"""

from __future__ import annotations

import contextlib
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import unittest
from typing import Any, Callable, Dict, List, Optional, Tuple

import main as hivemind_cli
from Core.biblioteca_estudo import (
    MotorEstudoBiblioteca,
    agrupar_blocos_atomicos_cli,
    fatiar_secoes_em_chunks_contextuais,
)
from Core.conselho_tenentes import (
    ConselhoTenentes,
    ErroConselhoLLMIndisponivel,
)
from Core.leitor_contexto_missao import (
    NivelConfiancaContexto,
    PacoteContextoMissao,
    TipoFonteContexto,
)
from Core.memoria_coletiva import EstadoCRAG, MemoriaColetiva
from Core.ml_murphy_opsec import (
    CATALOGO_PERFIS_OPSEC,
    ContextoOpsecMurphy,
    MotorMLOpsecMurphy,
    selecionar_perfil_custo_bayesiano,
)
from Core.ml_nythral_ferramentas import (
    ContextoFerramentaML,
    MAX_RECEITAS_ATIVAS_POR_FERRAMENTA,
    MAX_RECEITAS_AUTO_ATIVAS_POR_FERRAMENTA,
    MIN_AMOSTRAS_DOMINANCIA_WILSON,
    MotorMLFerramentasNythral,
    calcular_wilson_nythral_lb,
)
from Core.ml_yuki_taticas import EstadoSituacionalAlvo, MotorMLTaticasYuki
from Core.mother_mind import MotherMindSoberana
from Core.motor_host_declarativo import HostProbeRunner, HostReactInvestigator
from Core.ollama_adapter import OllamaAdapter
from Core.planejador_estrategia_missao import (
    PlanejadorEstrategiaMissao,
    _SYSTEM_PROMPT_ESTRATEGIA_MISSAO,
    _SYSTEM_PROMPT_INTERPRETACAO_MISSAO,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.servicos_missao import aprovar_missao, executar_missao, iniciar_missao
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import TerminalToolHarness
from Core.validacao_controlada import SintetizadorSondasOllama


class _ServidorHTTPLoopbackControlado:
    """Servidor HTTP real em `127.0.0.1` (`AF_INET`) com teardown determinístico e 0 ResourceWarning."""

    def __init__(
        self,
        manipulador_post: Optional[Callable[[str, Dict[str, Any]], Tuple[int, Dict[str, Any]]]] = None,
        manipulador_get: Optional[Callable[[str], Tuple[int, str, bytes]]] = None,
    ) -> None:
        self._manipulador_post = manipulador_post
        self._manipulador_get = manipulador_get
        self.requisicoes_post: List[Tuple[str, Dict[str, Any]]] = []
        self.requisicoes_get: List[str] = []
        self._lock = threading.Lock()
        self._srv: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.porta: int = 0

    def __enter__(self) -> "_ServidorHTTPLoopbackControlado":
        dono = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                with dono._lock:
                    dono.requisicoes_get.append(self.path)
                if dono._manipulador_get is not None:
                    st, ctype, corpo = dono._manipulador_get(self.path)
                    self.send_response(st)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                if self.path == "/api/ps":
                    corpo = json.dumps({"models": [{"name": "qwen2.5-coder:3b"}]}).encode("utf-8")
                elif self.path == "/api/tags":
                    corpo = json.dumps({"models": [{"name": "qwen2.5-coder:3b"}]}).encode("utf-8")
                else:
                    corpo = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

            def do_POST(self) -> None:  # noqa: N802
                tam = int(self.headers.get("Content-Length") or "0")
                bruto = self.rfile.read(tam).decode("utf-8", errors="replace") if tam > 0 else "{}"
                try:
                    dados = json.loads(bruto) if bruto else {}
                except ValueError:
                    dados = {}
                with dono._lock:
                    dono.requisicoes_post.append((self.path, dados))
                if dono._manipulador_post is not None:
                    st, resp_obj = dono._manipulador_post(self.path, dados)
                else:
                    st, resp_obj = 200, {"message": {"content": "{}"}, "eval_count": 12}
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


def _porta_loopback_fechada() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _resposta_ollama_json(conteudo_obj: Dict[str, Any], *, eval_count: int = 42) -> Dict[str, Any]:
    return {
        "model": "qwen2.5-coder:3b",
        "done": True,
        "eval_count": eval_count,
        "prompt_eval_count": 120,
        "message": {
            "role": "assistant",
            "content": json.dumps(conteudo_obj, ensure_ascii=False),
        },
    }


def _identificar_papel_chat(payload: Dict[str, Any]) -> str:
    msgs = payload.get("messages") or []
    sys_txt = str(msgs[0].get("content") or "") if msgs else ""
    if "Voce e o Tenente Murphy" in sys_txt:
        return "murphy"
    if "Voce e o Tenente Nythral" in sys_txt:
        return "nythral"
    if "Voce e o Tenente Yuki" in sys_txt:
        return "yuki"
    if "MotherMind (Nivel 0" in sys_txt or "DecisaoArbitragemMotherMind" in sys_txt:
        return "mothermind"
    if "interpretacao de enunciados" in sys_txt:
        return "interpretar"
    if "planejador estrategico de missoes" in sys_txt:
        return "estrategia"
    if "motor cognitivo OODA" in sys_txt:
        return "ooda"
    if "Engenheiro de verificacao HTTP/API" in sys_txt:
        return "sintese"
    if "HIVEMIND Host ReAct" in sys_txt:
        return "host_react"
    return "outro"


class TestOnda2HierarquiaCognitiva(unittest.TestCase):
    """Bateria integral zero-mocks da Onda 2 (8 testes independentes)."""

    def test_01_chunker_opcoes_cli_atomico_tshark_e_nmap(self) -> None:
        # 1. Valida bloco sintético fiel ao formato multi-linha de tshark/nmap
        bloco_cli_real = (
            "Processing:\n"
            "  -R, --read-filter <read filter>\n"
            "                           packet Read filter in Wireshark display filter syntax\n"
            "                           requires -2\n"
            "  -n                       disable all name resolutions (def: all enabled)\n"
            "  -N <name resolve flags>  enable specific name resolution(s): \"mnNtdv\"\n"
            + ("  -d <layer_type>==<selector>,<decode_as_protocol>   decode packet data using specific protocol\n" * 6)
            + "  -Y, --display-filter <display filter>\n"
            "                           packet displaY filter in Wireshark display filter\n"
            "                           syntax for filtering captured packets\n"
            "  -z <statistics>          various statistics, see the manual page for details\n"
            "                           including http,tree[,filter] for HTTP request hierarchy\n"
        )
        blocos = agrupar_blocos_atomicos_cli(bloco_cli_real)
        bloco_y = [b for b in blocos if "-Y, --display-filter" in b]
        self.assertEqual(len(bloco_y), 1)
        self.assertIn("syntax for filtering captured packets", bloco_y[0])

        chunks = fatiar_secoes_em_chunks_contextuais(
            [("Processing", bloco_cli_real)],
            fonte_ref="help:tshark",
            fonte_tipo="help",
            max_chars=420,
            overlap=60,
        )
        chunks_com_y = [c for c in chunks if "-Y, --display-filter" in c["conteudo"]]
        self.assertGreaterEqual(len(chunks_com_y), 1)
        self.assertTrue(
            any("syntax for filtering captured packets" in c["conteudo"] for c in chunks_com_y),
            f"Opção -Y foi quebrada entre chunks: {chunks_com_y}",
        )

        # 2. Validação empírica sobre `tshark --help` e `nmap --help` reais instalados no host
        for binario, flag_alvo, desc_esperada in (
            ("tshark", "-Y", "display filter"),
            ("nmap", "-sV", "version"),
        ):
            if not shutil.which(binario):
                continue
            proc = subprocess.run([binario, "--help"], capture_output=True, text=True, timeout=5.0, check=False)
            saida_help = (proc.stdout or "") + "\n" + (proc.stderr or "")
            if flag_alvo in saida_help:
                chunks_real = fatiar_secoes_em_chunks_contextuais(
                    [("help", saida_help)],
                    fonte_ref=f"help:{binario}",
                    fonte_tipo="help",
                    max_chars=950,
                    overlap=120,
                )
                alvos = [c for c in chunks_real if flag_alvo in c["conteudo"]]
                self.assertGreaterEqual(len(alvos), 1)
                self.assertTrue(
                    any(desc_esperada.lower() in c["conteudo"].lower() for c in alvos),
                    f"Flag {flag_alvo} em `{binario} --help` perdeu descrição '{desc_esperada}' no chunking.",
                )

    def test_02_nythral_wilson_linucb_sem_bonus_hardcoded_e_dominancia(self) -> None:
        self.assertIsNone(MAX_RECEITAS_ATIVAS_POR_FERRAMENTA)
        self.assertIsNone(MAX_RECEITAS_AUTO_ATIVAS_POR_FERRAMENTA)
        self.assertEqual(MIN_AMOSTRAS_DOMINANCIA_WILSON, 5)

        # Wilson Score elimina viés de pequena amostra: 19/20 > 1/1
        lb_19_20 = calcular_wilson_nythral_lb(19, 20)
        lb_1_1 = calcular_wilson_nythral_lb(1, 1)
        self.assertGreater(lb_19_20, lb_1_1)
        self.assertGreater(lb_19_20, 0.75)
        self.assertLess(lb_1_1, 0.30)

        with tempfile.TemporaryDirectory(prefix="hm_onda2_ny_") as tmpdir:
            gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "ny.db"))
            try:
                ny = MotorMLFerramentasNythral(db_gateway=gw)
                ctx = ContextoFerramentaML(alvo_local=1.0, tem_http=1.0, postura_red=1.0)

                # Sem distorção hardcoded `bonus_tatica` no LinUCB
                melhor_sem, desc_sem = ny.avaliar_candidatas_receita("nmap", ctx, alvo="127.0.0.1", tatica_alvo="")
                melhor_com, desc_com = ny.avaliar_candidatas_receita("nmap", ctx, alvo="127.0.0.1", tatica_alvo="recon_portas_inicial")
                self.assertIsNotNone(melhor_sem)
                self.assertIsNotNone(melhor_com)
                assert melhor_sem is not None and melhor_com is not None
                scores_sem = {melhor_sem.receita_id: melhor_sem.score_ucb}
                scores_sem.update({c["receita_id"]: c["score_ucb"] for c in desc_sem if c.get("score_ucb") is not None})
                scores_com = {melhor_com.receita_id: melhor_com.score_ucb}
                scores_com.update({c["receita_id"]: c["score_ucb"] for c in desc_com if c.get("score_ucb") is not None})
                self.assertEqual(scores_sem, scores_com)

                # Sem teto artificial de 3 ou 10 receitas: 12 receitas novas (n=1) permanecem ativas
                for i in range(12):
                    ny.registrar_execucao_real(
                        ferramenta="ferr_aberta",
                        args_usados=(f"--probe-{i}", "--json"),
                        ctx=ctx,
                        rc=0,
                        causa="SUCESSO",
                        duracao_ms=1000.0,
                        evidencias_novas=2,
                        timeout_s=20.0,
                    )
                insp_12 = ny.inspecionar_ferramenta("ferr_aberta")
                self.assertEqual(insp_12["total_ativas"], 12)
                self.assertEqual(insp_12["total_arquivadas"], 0)

                # Poda por dominância estatística de Wilson (UB(fraca) < LB(campea) com n >= 5)
                rid_campea = insp_12["receitas_ativas"][0]["receita_id"]
                rid_fraca = insp_12["receitas_ativas"][1]["receita_id"]
                for _ in range(7):
                    ny.registrar_execucao_real(
                        ferramenta="ferr_aberta",
                        args_usados=("--probe-0", "--json"),
                        ctx=ctx,
                        rc=0,
                        causa="SUCESSO",
                        duracao_ms=900.0,
                        evidencias_novas=3,
                        receita_id=rid_campea,
                    )
                for _ in range(6):
                    ny.registrar_execucao_real(
                        ferramenta="ferr_aberta",
                        args_usados=("--probe-1", "--json"),
                        ctx=ctx,
                        rc=1,
                        causa="TIMEOUT_OR_STALL",
                        duracao_ms=15000.0,
                        evidencias_novas=0,
                        receita_id=rid_fraca,
                    )
                insp_pos = ny.inspecionar_ferramenta("ferr_aberta")
                ativos_ids = {r["receita_id"] for r in insp_pos["receitas_ativas"]}
                self.assertIn(rid_campea, ativos_ids)
                self.assertNotIn(rid_fraca, ativos_ids)
                self.assertGreaterEqual(insp_pos["total_arquivadas"], 1)
            finally:
                gw.fechar()

    def test_03_yuki_espaco_aberto_e_deteccao_ood_protocolo_inedito(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_onda2_yk_") as tmpdir:
            gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "yk.db"))
            mem = MemoriaColetiva(os.path.join(tmpdir, "cortex.db"))
            try:
                yk = MotorMLTaticasYuki(db_gateway=gw)
                estado = EstadoSituacionalAlvo(tem_ip_alvo=1.0, alvo_local=1.0, portas_abertas_norm=0.2)

                # Sem conhecimento prévio de redis/mqtt -> OOD + lacuna epistêmica
                rec_ood = yk.recomendar_espaco_aberto(
                    estado,
                    contexto_consulta="auditar broker mqtt e cache redis sem autenticacao",
                    servicos_observados=("mqtt", "redis"),
                    memoria_coletiva=mem,
                    top_k=5,
                )
                self.assertTrue(rec_ood["lacuna_epistemica"])
                self.assertIn("mqtt", rec_ood["servicos_ood"])
                self.assertIn("redis", rec_ood["servicos_ood"])

                # Após adquirir conhecimento e skill verificada em Memória Coletiva -> espaço aberto propõe skill
                mem.registrar_skill_voyager(
                    nome="auditoria_redis_info",
                    dominio="redis",
                    descricao="Verifica exposicao de Redis sem autenticacao via comando INFO e CONFIG GET",
                    precondicoes=("porta_6379_aberta",),
                    ferramentas=("redis-cli", "nmap"),
                    passos=({"acao": "INFO", "ferramenta": "redis-cli"},),
                    criterio_verificacao="resposta contem redis_version",
                    evidencia_verificacao_sha256="a" * 64,
                    verificada_em_campo=True,
                    usos=3,
                    sucessos=3,
                )
                rec_pos = yk.recomendar_espaco_aberto(
                    estado,
                    contexto_consulta="auditar redis exposicao INFO sem autenticacao",
                    servicos_observados=("redis",),
                    memoria_coletiva=mem,
                    top_k=6,
                )
                origens = {c["origem"] for c in rec_pos["candidatas_abertas"]}
                self.assertTrue(any(o.startswith("memoria:") for o in origens))
                self.assertTrue(
                    any("redis" in str(c.get("titulo", "")).lower() or "redis" in str(c.get("dominio", "")).lower() for c in rec_pos["candidatas_abertas"])
                )
            finally:
                mem.fechar()
                gw.fechar()

    def test_04_murphy_modulacao_generica_tool_registry_e_custo_bayesiano(self) -> None:
        # Custo esperado Bayesiano varia conforme postura (RED mais cauteloso que BLUE em p=0.50)
        k_red, perda_red = selecionar_perfil_custo_bayesiano(0.50, postura_red=True)
        k_blue, perda_blue = selecionar_perfil_custo_bayesiano(0.50, postura_red=False)
        self.assertEqual(CATALOGO_PERFIS_OPSEC[k_red].nome, "CAUTELOSO")
        self.assertEqual(CATALOGO_PERFIS_OPSEC[k_blue].nome, "NORMAL")
        self.assertGreater(perda_red, 0.0)
        self.assertGreater(perda_blue, 0.0)
        self.assertLess(perda_blue, perda_red)

        with tempfile.TemporaryDirectory(prefix="hm_onda2_mp_") as tmpdir:
            gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "mp.db"))
            try:
                mp = MotorMLOpsecMurphy(db_gateway=gw)
                ctx_alto = ContextoOpsecMurphy(
                    alvo_remoto=0.0,
                    intensidade_concorrencia=0.85,
                    waf_observado_alvo=1.0,
                    rate_429_observado_alvo=1.0,
                    paranoia_campo=0.80,
                    postura_red=1.0,
                    ferramenta="nikto",
                )
                # Ferramenta fora das 5 legadas (nikto) com flags reais do tool_registry
                mod_nikto = mp.modular_comando_pre_execucao(
                    "nikto",
                    ("-h", "http://127.0.0.1:3000", "-threads", "16"),
                    "127.0.0.1",
                    ctx_opsec=ctx_alto,
                    flags_permitidas=("-h", "-threads", "-Pause", "-maxtime", "-Tuning"),
                )
                self.assertIn(mod_nikto.perfil_opsec, ("FURTIVO", "FANTASMA"))
                self.assertGreater(mod_nikto.jitter_s, 0.0)
                self.assertGreater(mod_nikto.fator_timeout, 1.0)
                args_n = list(mod_nikto.args_modulados)
                self.assertIn("-Pause", args_n)
                idx_th = args_n.index("-threads")
                self.assertLess(int(args_n[idx_th + 1]), 16)

                # Ferramenta fora das 5 legadas (tshark com -q/-c) aplica silencioso -q + jitter/timeout
                ctx_ts = ContextoOpsecMurphy(
                    waf_observado_alvo=1.0,
                    paranoia_campo=0.80,
                    postura_red=1.0,
                    ferramenta="tshark",
                )
                mod_tshark = mp.modular_comando_pre_execucao(
                    "tshark",
                    ("-i", "lo", "-c", "100"),
                    "127.0.0.1",
                    ctx_opsec=ctx_ts,
                    flags_permitidas=("-i", "-c", "-q", "-a"),
                )
                self.assertIn("-q", mod_tshark.args_modulados)
                self.assertGreater(mod_tshark.jitter_s, 0.0)
            finally:
                gw.fechar()

    def test_05_conselho_tenentes_constrained_decoding_e_validacao_flags(self) -> None:
        chamadas_nythral = {"n": 0}

        def _handler_chat(path: str, dados: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
            papel = _identificar_papel_chat(dados)
            if papel == "yuki":
                return 200, _resposta_ollama_json(
                    {
                        "hipoteses_priorizadas": [
                            {
                                "id": "H1",
                                "descricao": "Identificar versao de servico HTTP na porta 3000",
                                "dominio": "rede_tcp",
                                "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                                "ganho_epistemico_esperado": "ALTO",
                                "tatica_ou_skill_ref": "nmap_versao_servicos",
                            }
                        ],
                        "lacunas_estudo": [],
                        "recomendar_pivoteamento": False,
                        "racional": "Porta 3000 aberta sem identificacao de banner.",
                    }
                )
            if papel == "nythral":
                chamadas_nythral["n"] += 1
                if chamadas_nythral["n"] == 1:
                    return 200, _resposta_ollama_json(
                        {
                            "planos_execucao": [
                                {
                                    "hipotese_id": "H1",
                                    "ferramenta": "nmap",
                                    "argumentos_estruturados": ["-sV", "-p", "3000", "--flag-inexistente-xyz"],
                                    "skill_voyager_ref": "skill_inexistente_nao_verificada",
                                    "status_verificacao": "SKILL_VERIFICADA",
                                    "criterio_verificacao_campo": "banner de servico retornado pelo nmap",
                                }
                            ],
                            "flags_evitar": ["--script=vuln"],
                            "lacunas_sintaxe": [],
                            "racional": "Uso de nmap para fingerprint da porta 3000.",
                        }
                    )
                return 200, _resposta_ollama_json(
                    {
                        "planos_execucao": [
                            {
                                "hipotese_id": "H1",
                                "ferramenta": "nmap",
                                "argumentos_estruturados": ["-sV", "-p", "3000"],
                                "skill_voyager_ref": "nmap_banner_verificado",
                                "status_verificacao": "SKILL_VERIFICADA",
                                "criterio_verificacao_campo": "banner de servico retornado pelo nmap",
                            }
                        ],
                        "flags_evitar": [],
                        "lacunas_sintaxe": [],
                        "racional": "Reuso de skill verificada nmap_banner_verificado.",
                    }
                )
            if papel == "murphy":
                return 200, _resposta_ollama_json(
                    {
                        "avaliacoes": [
                            {
                                "hipotese_id": "H1",
                                "aprovado_opsec": True,
                                "nivel_risco": "BAIXO",
                                "perfil_sugerido": "NORMAL",
                                "ajustes_cadencia": {
                                    "delay_s": 0.5,
                                    "max_concorrencia": 2,
                                    "timeout_min_s": 30.0,
                                },
                                "motivo_opsec": "Sonda pontual em porta unica loopback.",
                            }
                        ],
                        "alerta_global": "",
                    }
                )
            return 200, _resposta_ollama_json({})

        with _ServidorHTTPLoopbackControlado(manipulador_post=_handler_chat) as srv:
            with tempfile.TemporaryDirectory(prefix="hm_onda2_cons_") as tmpdir:
                gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "hivemind.db"))
                mem = MemoriaColetiva(os.path.join(tmpdir, "cortex.db"))
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_loopback_conselho",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(3000,),
                        ferramentas=("nmap",),
                    )
                    # Registra ferramenta real `nmap` via TerminalToolHarness (lendo --help real no SO)
                    harness_reg = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
                    harness_reg.registrar_ferramenta(
                        nome="nmap",
                        binario="nmap",
                        usar_help=True,
                        timeout_s=3.0,
                        descricao="Scanner TCP/servicos real do sistema",
                    )

                    adapter = OllamaAdapter(
                        endpoint_url=srv.endpoint,
                        modelo="qwen2.5-coder:3b",
                        timeout_segundos=60.0,
                        db_gateway=gw,
                        num_ctx=3072,
                        desativar_thinking=True,
                    )
                    conselho = ConselhoTenentes(
                        ollama_adapter=adapter,
                        ml_yuki=MotorMLTaticasYuki(db_gateway=gw),
                        ml_nythral=MotorMLFerramentasNythral(db_gateway=gw),
                        ml_murphy=MotorMLOpsecMurphy(db_gateway=gw),
                        policy_engine=pe,
                        memoria_coletiva=mem,
                        db_legado_gateway=gw,
                        modelo_tenentes="qwen2.5-coder:3b",
                        num_ctx=3072,
                    )
                    res = conselho.deliberar(
                        objetivo="Mapear banner HTTP na porta 3000",
                        alvo="127.0.0.1",
                        portas=(3000,),
                        postura="RED",
                        servicos_observados=("http",),
                    )
                    self.assertEqual(res.modo_deliberacao, "CONSELHO_COMPLETO")
                    self.assertEqual(res.tenentes_consultados, ("yuki", "nythral", "murphy"))
                    self.assertEqual(len(srv.requisicoes_post), 3)

                    # 100% Constrained Decoding JSON Schema + temperature=0.0 + num_ctx=3072 + think=False
                    for path_req, body in srv.requisicoes_post:
                        self.assertEqual(path_req, "/api/chat")
                        self.assertIsInstance(body.get("format"), dict)
                        self.assertEqual(body.get("think"), False)
                        opts = body.get("options") or {}
                        self.assertEqual(opts.get("temperature"), 0.0)
                        self.assertEqual(opts.get("num_ctx"), 3072)

                    # Validação mecânica de Nythral detecta flag não documentada E rebaixa Voyager!
                    self.assertIsNotNone(res.parecer_nythral)
                    assert res.parecer_nythral is not None
                    plano0 = res.parecer_nythral.planos_execucao[0]
                    self.assertEqual(plano0["status_verificacao"], "HIPOTESE_NAO_VERIFICADA")
                    val0 = res.parecer_nythral.validacao_mecanica_flags[0]
                    self.assertIn("--flag-inexistente-xyz", val0["flags_nao_confirmadas"])
                    self.assertEqual(val0["status_verificacao_final"], "HIPOTESE_NAO_VERIFICADA")

                    # Ao registrar SkillVoyager verificada no cortex, uma segunda deliberação com flags válidas mantém SKILL_VERIFICADA
                    mem.registrar_skill_voyager(
                        nome="nmap_banner_verificado",
                        dominio="rede_tcp",
                        descricao="Fingerprint de banner HTTP via nmap -sV",
                        precondicoes=("porta_aberta",),
                        ferramentas=("nmap",),
                        passos=({"ferramenta": "nmap", "args": ["-sV", "-p", "3000"]},),
                        criterio_verificacao="versao de servico identificada",
                        evidencia_verificacao_sha256="b" * 64,
                        verificada_em_campo=True,
                        usos=2,
                        sucessos=2,
                    )
                    res2 = conselho.nythral.deliberar(
                        objetivo="Mapear banner HTTP na porta 3000",
                        alvo="127.0.0.1",
                        portas=(3000,),
                        postura="RED",
                        hipoteses_yuki=res.parecer_yuki.hipoteses_priorizadas if res.parecer_yuki else (),
                    )
                    # Com skill verificada real + flags válidas no tool_registry -> mantém SKILL_VERIFICADA
                    self.assertEqual(res2.validacao_mecanica_flags[0]["flags_nao_confirmadas"], [])
                    self.assertEqual(res2.planos_execucao[0]["status_verificacao"], "SKILL_VERIFICADA")
                finally:
                    mem.fechar()
                    gw.fechar()

    def test_06_mothermind_crag_estudo_arbitragem_e_anti_lost_in_the_middle(self) -> None:
        prompts_arbitragem: List[str] = []

        def _handler_chat(path: str, dados: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
            papel = _identificar_papel_chat(dados)
            if papel == "yuki":
                return 200, _resposta_ollama_json(
                    {
                        "hipoteses_priorizadas": [
                            {
                                "id": "H1",
                                "descricao": "Sondagem agressiva no broker MQTT porta 1883",
                                "dominio": "mqtt",
                                "origem_conhecimento": "MEMORIA_SEMANTICA",
                                "ganho_epistemico_esperado": "ALTO",
                                "tatica_ou_skill_ref": "mqtt_enum",
                            },
                            {
                                "id": "H2",
                                "descricao": "Verificacao passiva de banner MQTT na porta 1883",
                                "dominio": "mqtt",
                                "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                                "ganho_epistemico_esperado": "MEDIO",
                                "tatica_ou_skill_ref": "mqtt_banner",
                            },
                        ],
                        "lacunas_estudo": [
                            {"tema": "mqtt broker auth", "motivo_crag": "protocolo OOD", "prioridade": 1}
                        ],
                        "recomendar_pivoteamento": False,
                        "racional": "Protocolo MQTT exige verificacao controlada.",
                    }
                )
            if papel == "nythral":
                return 200, _resposta_ollama_json(
                    {
                        "planos_execucao": [
                            {
                                "hipotese_id": "H1",
                                "ferramenta": "nmap",
                                "argumentos_estruturados": ["-p", "1883", "-T5"],
                                "skill_voyager_ref": "",
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "criterio_verificacao_campo": "servico mqtt confirmado",
                            },
                            {
                                "hipotese_id": "H2",
                                "ferramenta": "nmap",
                                "argumentos_estruturados": ["-p", "1883", "-sV", "-T2"],
                                "skill_voyager_ref": "",
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "criterio_verificacao_campo": "banner mqtt identificado",
                            },
                        ],
                        "flags_evitar": ["-T5"],
                        "lacunas_sintaxe": [],
                        "racional": "Dois planos contrastantes para MQTT.",
                    }
                )
            if papel == "murphy":
                # Divergência explícita: veta H1 e aprova H2
                return 200, _resposta_ollama_json(
                    {
                        "avaliacoes": [
                            {
                                "hipotese_id": "H1",
                                "aprovado_opsec": False,
                                "nivel_risco": "CRITICO",
                                "perfil_sugerido": "FANTASMA",
                                "ajustes_cadencia": {"delay_s": 5.0, "max_concorrencia": 1, "timeout_min_s": 60.0},
                                "motivo_opsec": "Template -T5 gera ruido excessivo sob postura RED.",
                            },
                            {
                                "hipotese_id": "H2",
                                "aprovado_opsec": True,
                                "nivel_risco": "BAIXO",
                                "perfil_sugerido": "CAUTELOSO",
                                "ajustes_cadencia": {"delay_s": 1.0, "max_concorrencia": 1, "timeout_min_s": 45.0},
                                "motivo_opsec": "Cadencia controlada aprovada.",
                            },
                        ],
                        "alerta_global": "H1 vetada por ruido -T5.",
                    }
                )
            if papel == "mothermind":
                msgs = dados.get("messages") or []
                if len(msgs) >= 2:
                    prompts_arbitragem.append(str(msgs[1].get("content") or ""))
                # LLM tenta incluir H1 (vetada por Murphy) e H2 (aprovada) — guarda determinística deve reter H1!
                return 200, _resposta_ollama_json(
                    {
                        "decisao": "EXECUTAR",
                        "acoes_aprovadas": [
                            {
                                "hipotese_id": "H1",
                                "ferramenta": "nmap",
                                "argumentos": ["-p", "1883", "-T5"],
                                "alvo": "127.0.0.1",
                                "status_verificacao": "SKILL_VERIFICADA",
                                "perfil_opsec": "NORMAL",
                                "delay_s": 0.0,
                                "criterio_evidencia": "porta 1883",
                            },
                            {
                                "hipotese_id": "H2",
                                "ferramenta": "nmap",
                                "argumentos": ["-p", "1883", "-sV", "-T2"],
                                "alvo": "127.0.0.1",
                                "status_verificacao": "SKILL_VERIFICADA",
                                "perfil_opsec": "CAUTELOSO",
                                "delay_s": 1.0,
                                "criterio_evidencia": "banner mqtt",
                            },
                        ],
                        "conflitos_arbitrados": [],
                        "temas_estudo_crag": [],
                        "requer_escalacao_envelope": False,
                        "justificativa_escalacao": "",
                        "racional": "Arbitragem de sondagem MQTT.",
                    }
                )
            return 200, _resposta_ollama_json({})

        with _ServidorHTTPLoopbackControlado(manipulador_post=_handler_chat) as srv:
            with tempfile.TemporaryDirectory(prefix="hm_onda2_mm_") as tmpdir:
                bib_dir = Path(tmpdir) / "biblioteca"
                bib_dir.mkdir(parents=True, exist_ok=True)
                (bib_dir / "mqtt_auditoria.md").write_text(
                    "# Auditoria MQTT\n\n## Enumeracao Segura\n"
                    "Brokers MQTT na porta 1883 podem aceitar conexoes anonimas sem usuario ou senha. "
                    "Use sondagem cautelosa de banner com nmap -sV -p 1883 para verificar protocolo MQTT.\n",
                    encoding="utf-8",
                )
                gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "hivemind.db"))
                mem = MemoriaColetiva(os.path.join(tmpdir, "cortex.db"))
                try:
                    bib = MotorEstudoBiblioteca(mem, diretorio_biblioteca=bib_dir)
                    bib.indexar_biblioteca_local()
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_mqtt_local",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(1883,),
                        ferramentas=("nmap",),
                    )
                    with MotherMindSoberana(
                        db_gateway=gw,
                        policy_engine=pe,
                        memoria_coletiva=mem,
                        biblioteca_estudo=bib,
                        ollama_endpoint=srv.endpoint,
                        modelo="qwen2.5-coder:3b",
                        timeout_padrao_s=180.0,
                    ) as mm:
                        dec = mm.deliberar_objetivo(
                            "Investigar exposicao de broker mqtt anonimo",
                            alvo="127.0.0.1",
                            portas=(1883,),
                            postura="RED",
                            servicos_observados=("mqtt",),
                            permitir_estudo_crag=True,
                        )
                        self.assertIsNotNone(dec.estudo_sob_demanda)
                        self.assertEqual(dec.conselho.modo_deliberacao, "CONSELHO_COMPLETO")
                        self.assertTrue(dec.constrained_decoding_schema)

                        # Guarda determinística reteve H1 vetada por Murphy e rebaixou H2 para HIPOTESE_NAO_VERIFICADA
                        hids_aprov = [a["hipotese_id"] for a in dec.acoes_aprovadas]
                        self.assertNotIn("H1", hids_aprov)
                        self.assertEqual(hids_aprov, ["H2"])
                        self.assertEqual(dec.acoes_aprovadas[0]["status_verificacao"], "HIPOTESE_NAO_VERIFICADA")
                        self.assertTrue(any("Murphy" in c["tenentes"] for c in dec.conflitos_arbitrados))

                        # Valida ordem estrita das 4 zonas anti-Lost-in-the-Middle no prompt de arbitragem
                        self.assertEqual(len(prompts_arbitragem), 1)
                        p_arb = prompts_arbitragem[0]
                        i1 = p_arb.index("[1. PRIMAZIA")
                        i2 = p_arb.index("[2. MEMORIA COALA")
                        i3 = p_arb.index("[3. PARECERES DO CONSELHO")
                        i4 = p_arb.index("[4. RECENCIA")
                        self.assertTrue(i1 < i2 < i3 < i4, "Zonas anti-Lost-in-the-Middle fora de ordem.")

                    # Fail-Fast honesto com Ollama offline
                    porta_off = _porta_loopback_fechada()
                    with MotherMindSoberana(
                        db_gateway=gw,
                        policy_engine=pe,
                        memoria_coletiva=mem,
                        biblioteca_estudo=bib,
                        ollama_endpoint=f"http://127.0.0.1:{porta_off}",
                        modelo="qwen2.5-coder:3b",
                        timeout_padrao_s=45.0,
                    ) as mm_off:
                        with self.assertRaises(ErroConselhoLLMIndisponivel):
                            mm_off.deliberar_objetivo(
                                "Investigar porta 1883",
                                alvo="127.0.0.1",
                                portas=(1883,),
                                permitir_estudo_crag=False,
                            )
                finally:
                    mem.fechar()
                    gw.fechar()

    def test_07_integracao_servicos_missao_despachante_e_portao_voyager(self) -> None:
        # 1. Alvo web real em loopback expondo `/metrics` com prova verificável (e rota limpa `/limpo` sem prova)
        def _handler_alvo_web(path: str) -> Tuple[int, str, bytes]:
            if path.startswith("/metrics"):
                corpo = (
                    b"# HELP process_cpu_seconds_total Total user and system CPU time spent in seconds.\n"
                    b"# TYPE process_cpu_seconds_total counter\n"
                    b"process_cpu_seconds_total 12.34\n"
                    b"http_requests_total 99\n"
                )
                return 200, "text/plain; version=0.0.4", corpo
            if path == "/" or path.startswith("/index"):
                return 200, "text/html", b"<html><body><a href='/metrics'>metrics</a></body></html>"
            return 404, "text/plain", b"not found"

        with _ServidorHTTPLoopbackControlado(manipulador_get=_handler_alvo_web) as srv_web:
            porta_web = srv_web.porta

            def _handler_ollama_missao(path: str, dados: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
                papel = _identificar_papel_chat(dados)
                if papel == "interpretar":
                    return 200, _resposta_ollama_json(
                        {
                            "resumo_objetivo": f"Validar exposicao de telemetria em 127.0.0.1:{porta_web}",
                            "postura_sugerida": "RED",
                            "alvos_identificados": [
                                {"alvo": "127.0.0.1", "porta": porta_web, "protocolo": "http", "origem_mencao": "enunciado"}
                            ],
                            "pistas_iniciais": ["/metrics"],
                            "restricoes_identificadas": ["loopback"],
                            "lacunas_ou_duvidas": [],
                        }
                    )
                if papel == "estrategia":
                    return 200, _resposta_ollama_json(
                        {
                            "postura": "RED",
                            "racional_estrategico": "Validar rota /metrics via sonda declarativa.",
                            "orcamento_global": {"max_spores": 2, "max_ondas": 2, "timeout_total_s": 60, "max_tarefas": 4},
                            "objetivos": [
                                {"objetivo_id": "OBJ1", "descricao": "Confirmar /metrics exposto", "prioridade": 1, "criterio_sucesso": "prova sha256"}
                            ],
                            "tarefas": [
                                {
                                    "tarefa_id": "T01",
                                    "objetivo_id": "OBJ1",
                                    "casta_spore": "SPORE_WEB_VALIDACAO",
                                    "hipotese": "Verificar exposicao de /metrics sem autenticacao",
                                    "alvo_recurso": "127.0.0.1",
                                    "porta": porta_web,
                                    "ferramenta_ou_modo": "validador_ofensivo",
                                    "parametros": {},
                                    "depende_de": [],
                                    "orcamento": {"timeout_s": 20, "max_passos": 2},
                                    "criterio_evidencia": "prova SHA-256 confirmada",
                                }
                            ],
                        }
                    )
                if papel == "ooda":
                    return 200, _resposta_ollama_json(
                        {
                            "decisao_ciclo": "ENCERRAR_SATURADO",
                            "racional": "Evidencia suficiente coletada no ciclo inicial.",
                            "propostas": [],
                        }
                    )
                return 200, _resposta_ollama_json({})

            with _ServidorHTTPLoopbackControlado(manipulador_post=_handler_ollama_missao) as srv_llm:
                with tempfile.TemporaryDirectory(prefix="hm_onda2_missao_") as tmpdir:
                    db_path = os.path.join(tmpdir, "hivemind.db")
                    cortex_path = os.path.join(tmpdir, "hivemind_cortex.db")
                    dir_sondas_prova = Path(tmpdir) / "sondas_prova"
                    dir_sondas_sem_prova = Path(tmpdir) / "sondas_sem_prova"
                    dir_sondas_prova.mkdir(parents=True, exist_ok=True)
                    dir_sondas_sem_prova.mkdir(parents=True, exist_ok=True)

                    (dir_sondas_prova / "01_metrics_real.json").write_text(
                        json.dumps(
                            {
                                "id": "metrics_real_teste",
                                "descricao": "Verifica exposicao de /metrics",
                                "categoria_evidencia": "POC_VALIDADA",
                                "vetor": "metrics_sem_auth",
                                "severidade": "MEDIA",
                                "metodo": "GET",
                                "path_template": "/metrics",
                                "headers": {"Accept": "text/plain"},
                                "criterios": {
                                    "status_esperado": [200],
                                    "regex_corpo": "process_cpu_seconds_total",
                                    "exigir_diferenca_soft404": True,
                                },
                            }
                        ),
                        encoding="utf-8",
                    )
                    (dir_sondas_sem_prova / "01_rota_ausente.json").write_text(
                        json.dumps(
                            {
                                "id": "rota_inexistente_teste",
                                "descricao": "Verifica rota ausente 404",
                                "categoria_evidencia": "POC_VALIDADA",
                                "vetor": "admin_ausente",
                                "severidade": "MEDIA",
                                "metodo": "GET",
                                "path_template": "/nao-existe-404",
                                "headers": {"Accept": "text/plain"},
                                "criterios": {
                                    "status_esperado": [200],
                                    "regex_corpo": "painel_secreto",
                                    "exigir_diferenca_soft404": True,
                                },
                            }
                        ),
                        encoding="utf-8",
                    )

                    gw = GerenciadorSQLiteWAL(db_path)
                    try:
                        pe = PolicyEngine(gw)
                        pe.criar_regra(
                            nome="allow_web_onda2",
                            efeito=EfeitoPolitica.ALLOW,
                            escopo_alvos=("127.0.0.1",),
                            portas=(porta_web,),
                            ferramentas=("validador_ofensivo", "web_sonda"),
                        )
                    finally:
                        gw.fechar()

                    # Cenário A: tarefa confirma prova SHA-256 -> MotherMindSoberana ativa + ExpeL + Skill Voyager promovida
                    r_ini = iniciar_missao(
                        db_path,
                        enunciado=f"Auditar exposicao de /metrics em http://127.0.0.1:{porta_web}",
                        postura="RED",
                        postura_forcada=True,
                        ollama_endpoint=srv_llm.endpoint,
                        modelo="qwen2.5-coder:3b",
                    )
                    self.assertTrue(r_ini["ok"])
                    mid_a = r_ini["missao_id"]
                    sha_a = r_ini["missao"]["estrategia_sha256_atual"]
                    aprovar_missao(db_path, mid_a, sha_a)

                    r_exec_a = executar_missao(
                        db_path,
                        mid_a,
                        diretorio_sondas_web=dir_sondas_prova,
                        ollama_endpoint=srv_llm.endpoint,
                        modelo="qwen2.5-coder:3b",
                        cortex_db_path=cortex_path,
                        habilitar_sintetizador=False,
                    )
                    self.assertTrue(r_exec_a["ok"])
                    self.assertTrue(r_exec_a["mother_mind_ativa"])
                    self.assertEqual(r_exec_a["contexto_colonia_tipo"], "MotherMindSoberana")
                    self.assertGreaterEqual(r_exec_a["consolidacao"]["total_provas_confirmadas"], 1)
                    self.assertGreaterEqual(r_exec_a["consolidacao"]["episodios_memoria_registrados"], 1)
                    self.assertGreaterEqual(r_exec_a["skills_voyager_promovidas"], 1)

                    # Confirma no hivemind_cortex.db que a skill está marcada verificada_em_campo=1
                    with contextlib.closing(sqlite3.connect(cortex_path)) as conn_cx:
                        rows_sk = conn_cx.execute(
                            "SELECT nome, verificada_em_campo, evidencia_verificacao_sha256 FROM memoria_skills_voyager"
                        ).fetchall()
                        self.assertGreaterEqual(len(rows_sk), 1)
                        self.assertEqual(int(rows_sk[0][1]), 1)
                        self.assertGreaterEqual(len(str(rows_sk[0][2])), 16)

                    # Cenário B: tarefa sem prova verificada -> Portão Voyager NÃO promove skill
                    cortex_b = os.path.join(tmpdir, "hivemind_cortex_b.db")
                    r_ini_b = iniciar_missao(
                        db_path,
                        enunciado=f"Testar rota ausente em http://127.0.0.1:{porta_web}",
                        postura="RED",
                        postura_forcada=True,
                        ollama_endpoint=srv_llm.endpoint,
                        modelo="qwen2.5-coder:3b",
                    )
                    mid_b = r_ini_b["missao_id"]
                    aprovar_missao(db_path, mid_b, r_ini_b["missao"]["estrategia_sha256_atual"])
                    r_exec_b = executar_missao(
                        db_path,
                        mid_b,
                        diretorio_sondas_web=dir_sondas_sem_prova,
                        ollama_endpoint=srv_llm.endpoint,
                        modelo="qwen2.5-coder:3b",
                        cortex_db_path=cortex_b,
                        habilitar_sintetizador=False,
                    )
                    self.assertEqual(r_exec_b["consolidacao"]["total_provas_confirmadas"], 0)
                    self.assertEqual(r_exec_b["skills_voyager_promovidas"], 0)
                    with contextlib.closing(sqlite3.connect(cortex_b)) as conn_cxb:
                        n_sk_b = int(conn_cxb.execute("SELECT COUNT(*) FROM memoria_skills_voyager").fetchone()[0])
                        n_ep_b = int(conn_cxb.execute("SELECT COUNT(*) FROM memoria_episodica").fetchone()[0])
                        self.assertEqual(n_sk_b, 0)
                        self.assertGreaterEqual(n_ep_b, 1)

    def test_08_cli_conselho_deliberar_e_regressao_constrained_decoding_planejador(self) -> None:
        # 1. Ausência de example copying em _SYSTEM_PROMPT_INTERPRETACAO_MISSAO e _SYSTEM_PROMPT_ESTRATEGIA_MISSAO
        self.assertNotIn('"porta":80', _SYSTEM_PROMPT_INTERPRETACAO_MISSAO)
        self.assertNotIn("127.0.0.1", _SYSTEM_PROMPT_ESTRATEGIA_MISSAO)
        self.assertNotIn("8080", _SYSTEM_PROMPT_ESTRATEGIA_MISSAO)
        self.assertNotIn('"ferramenta_ou_modo":"web_sonda"', _SYSTEM_PROMPT_ESTRATEGIA_MISSAO)

        # 2. Servidor Ollama loopback servindo Conselho CLI + 4 rotas de Constrained Decoding
        def _handler_unificado(path: str, dados: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
            papel = _identificar_papel_chat(dados)
            if papel == "yuki":
                return 200, _resposta_ollama_json(
                    {
                        "hipoteses_priorizadas": [
                            {
                                "id": "H1",
                                "descricao": "Mapear portas TCP ativas",
                                "dominio": "rede_tcp",
                                "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                                "ganho_epistemico_esperado": "ALTO",
                                "tatica_ou_skill_ref": "nmap_tcp",
                            }
                        ],
                        "lacunas_estudo": [],
                        "recomendar_pivoteamento": False,
                        "racional": "Mapeamento inicial autorizado.",
                    }
                )
            if papel == "nythral":
                return 200, _resposta_ollama_json(
                    {
                        "planos_execucao": [
                            {
                                "hipotese_id": "H1",
                                "ferramenta": "nmap",
                                "argumentos_estruturados": ["-sT", "-p", "3000"],
                                "skill_voyager_ref": "",
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "criterio_verificacao_campo": "estado da porta 3000",
                            }
                        ],
                        "flags_evitar": [],
                        "lacunas_sintaxe": [],
                        "racional": "Nmap TCP connect na porta 3000.",
                    }
                )
            if papel == "murphy":
                return 200, _resposta_ollama_json(
                    {
                        "avaliacoes": [
                            {
                                "hipotese_id": "H1",
                                "aprovado_opsec": True,
                                "nivel_risco": "BAIXO",
                                "perfil_sugerido": "NORMAL",
                                "ajustes_cadencia": {"delay_s": 0.2, "max_concorrencia": 2, "timeout_min_s": 30.0},
                                "motivo_opsec": "Aprovado para loopback.",
                            }
                        ],
                        "alerta_global": "",
                    }
                )
            if papel == "mothermind":
                return 200, _resposta_ollama_json(
                    {
                        "decisao": "EXECUTAR",
                        "acoes_aprovadas": [
                            {
                                "hipotese_id": "H1",
                                "ferramenta": "nmap",
                                "argumentos": ["-sT", "-p", "3000"],
                                "alvo": "127.0.0.1",
                                "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                "perfil_opsec": "NORMAL",
                                "delay_s": 0.2,
                                "criterio_evidencia": "porta 3000 aberta ou fechada",
                            }
                        ],
                        "conflitos_arbitrados": [],
                        "temas_estudo_crag": [],
                        "requer_escalacao_envelope": False,
                        "justificativa_escalacao": "",
                        "racional": "Executar mapeamento TCP autorizado.",
                    }
                )
            if papel == "interpretar":
                return 200, _resposta_ollama_json(
                    {
                        "resumo_objetivo": "Auditar host 10.0.0.5 porta 22",
                        "postura_sugerida": "RED",
                        "alvos_identificados": [{"alvo": "10.0.0.5", "porta": 22, "protocolo": "ssh", "origem_mencao": "texto"}],
                        "pistas_iniciais": ["ssh"],
                        "restricoes_identificadas": [],
                        "lacunas_ou_duvidas": [],
                    }
                )
            if papel == "estrategia":
                return 200, _resposta_ollama_json(
                    {
                        "postura": "RED",
                        "racional_estrategico": "Enumerar postura SSH.",
                        "orcamento_global": {"max_spores": 1, "max_ondas": 1, "timeout_total_s": 60, "max_tarefas": 2},
                        "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Auditar SSH", "prioridade": 1, "criterio_sucesso": "evidencia"}],
                        "tarefas": [
                            {
                                "tarefa_id": "T01",
                                "objetivo_id": "OBJ1",
                                "casta_spore": "SPORE_HOST_LPE",
                                "hipotese": "Auditar sudoers e SUID no host",
                                "alvo_recurso": "10.0.0.5",
                                "porta": 22,
                                "ferramenta_ou_modo": "host_declarativo",
                                "parametros": {},
                                "depende_de": [],
                                "orcamento": {"timeout_s": 30, "max_passos": 2},
                                "criterio_evidencia": "prova SHA-256",
                            }
                        ],
                    }
                )
            if papel == "sintese":
                return 200, _resposta_ollama_json(
                    {
                        "sondas": [
                            {
                                "id": "sonda_api_status",
                                "descricao": "Verifica JSON em /api/status",
                                "categoria_evidencia": "POC_VALIDADA",
                                "vetor": "api_json",
                                "metodo": "GET",
                                "path_template": "/api/status",
                                "headers": {"Accept": "application/json"},
                                "criterios": {"status_esperado": [200]},
                            }
                        ]
                    }
                )
            if papel == "host_react":
                return 200, _resposta_ollama_json(
                    {
                        "acao": "CONCLUIR",
                        "raciocinio": "Evidencias suficientes.",
                        "conclusao_final": "Investigacao concluida.",
                    }
                )
            return 200, _resposta_ollama_json({})

        with _ServidorHTTPLoopbackControlado(manipulador_post=_handler_unificado) as srv:
            with tempfile.TemporaryDirectory(prefix="hm_onda2_cli_") as tmpdir:
                db_path = os.path.join(tmpdir, "hivemind.db")
                cortex_path = os.path.join(tmpdir, "cortex.db")
                gw = GerenciadorSQLiteWAL(db_path)
                gw.fechar()

                # A) CLI `main.py conselho deliberar ... --json`
                buf_out = io.StringIO()
                with contextlib.redirect_stdout(buf_out):
                    rc = hivemind_cli.main(
                        [
                            "conselho",
                            "deliberar",
                            "Mapear servicos TCP na porta 3000",
                            "--alvo",
                            "127.0.0.1",
                            "--portas",
                            "3000",
                            "--postura",
                            "RED",
                            "--db",
                            db_path,
                            "--cortex-db",
                            cortex_path,
                            "--endpoint",
                            srv.endpoint,
                            "--modelo",
                            "qwen2.5-coder:3b",
                            "--sem-estudo-crag",
                            "--json",
                        ]
                    )
                self.assertEqual(rc, 0)
                saida_cli = json.loads(buf_out.getvalue())
                self.assertTrue(saida_cli["ok"])
                self.assertEqual(saida_cli["decisao"], "EXECUTAR")
                self.assertTrue(saida_cli["constrained_decoding_schema"])
                self.assertEqual(len(saida_cli["conselho"]["tenentes_consultados"]), 3)

                # B) Constrained Decoding uniforme em interpretar_enunciado, montar_estrategia, sintetizador e HostReact
                srv.requisicoes_post.clear()
                plan = PlanejadorEstrategiaMissao(
                    ollama_host="127.0.0.1",
                    ollama_porta=srv.porta,
                    modelo="qwen2.5-coder:3b",
                    timeout_s=30.0,
                )
                txt_en = "Auditar host SSH 10.0.0.5 porta 22."
                pac = PacoteContextoMissao(
                    pacote_id="PAC-TESTE-01",
                    tipo_fonte=TipoFonteContexto.TEXTO_MANUAL,
                    origem_confianca=NivelConfiancaContexto.OPERADOR_MANUAL,
                    referencia_canonica="manual:teste",
                    titulo="Teste SSH",
                    texto_limpo=txt_en,
                    bloco_isolado_llm=(
                        "<<<DADOS_ENUNCIADO_NAO_CONFIAVEIS>>>\n"
                        f"{txt_en}\n"
                        "<<<FIM_DADOS_ENUNCIADO_NAO_CONFIAVEIS>>>"
                    ),
                    conteudo_sha256=hashlib.sha256(txt_en.encode("utf-8")).hexdigest(),
                )
                interp = plan.interpretar_enunciado(pac)
                self.assertTrue(plan.ultimo_format_schema_usado)
                est = plan.montar_estrategia(pac, interp)
                self.assertTrue(plan.ultimo_format_schema_usado)
                self.assertEqual(est.tarefas[0].porta, 22)

                sint = SintetizadorSondasOllama(
                    ollama_host="127.0.0.1",
                    ollama_porta=srv.porta,
                    modelo="qwen2.5-coder:3b",
                )
                obj_sint = sint._consultar_ollama_direto("alvos_prioritarios: ['/api/status']", timeout_s=15.0)
                self.assertIsNotNone(obj_sint)
                self.assertTrue(sint.ultimo_format_schema_usado)

                gw2 = GerenciadorSQLiteWAL(db_path)
                try:
                    pe2 = PolicyEngine(gw2)
                    runner_h = HostProbeRunner(policy_engine=pe2)
                    inv = HostReactInvestigator(
                        runner_h,
                        ollama_host="127.0.0.1",
                        ollama_porta=srv.porta,
                        modelo="qwen2.5-coder:3b",
                    )
                    obj_hr, err_hr = inv._consultar_llm([{"role": "user", "content": "evidencia teste"}], timeout_s=15.0)
                    self.assertIsNone(err_hr)
                    self.assertIsNotNone(obj_hr)
                    self.assertTrue(inv.ultimo_format_schema_usado)
                finally:
                    gw2.fechar()

                # Todas as 4 chamadas enviaram JSON Schema (dict) no campo `format` e `think=False`
                self.assertEqual(len(srv.requisicoes_post), 4)
                for _, body_req in srv.requisicoes_post:
                    self.assertIsInstance(body_req.get("format"), dict)
                    self.assertEqual(body_req.get("think"), False)


if __name__ == "__main__":
    unittest.main()
