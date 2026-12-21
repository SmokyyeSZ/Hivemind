"""
tests/test_onda4_unificacao_e_poda.py — Suíte Zero-Mocks da Onda 4 (Unificação HMAS & Poda Controlada).

Valida ponta a ponta (100% Python stdlib, servidores HTTP loopback reais 127.0.0.1, zero mocks,
0 ResourceWarning):
1. Etapa 0: Calibração da MotherMindSoberana (separação entre lacuna de conhecimento CRAG != CORRECT
   vs. reconhecimento inicial sob Evidencias={} com CRAG == CORRECT + Policy ALLOW + Reflexion 1 retry);
2. Etapa 1 (Web): BridgeOperacionalWeb desacoplada de console_soberano/mother operando sobre
   MotherMindSoberana + GET /api/hmas/status + GET /api/overview (bloco hmas) + auditoria abort;
3. Etapa 1 (CLI): main.py com os 10 comandos centrais HMAS + 6 utilitários ativos e aposentadoria
   dos subcomandos legados (pedir, meta, swarm, host-lpe, lab, dossie run);
4. Etapa 2: OrquestradorColoniaViva sem yuki_e_nythral/escudo_simplex operando com GenomaOperacionalSpore
   e TerminalToolHarness;
5. Etapa 2: Símbolos internalizados em Core/ollama_adapter.py, Core/llm_factory.py (fail-closed
   LLAMACPP/EPISTEMICO), Core/terminal_harness.py e Core/treinador_labs_ml.py;
6. Etapa 3: Auditoria AST em 100% do repositório (main.py, Core/, Spores/, tests/) garantindo
   0 imports mortos, isolamento de extras/Pet/ e remoção efetiva dos diretórios/módulos legados;
7. Invariantes finais: Core/sqlite_gateway.py intocada, hivemind.db (integrity ok, 15 colunas,
   policy_rules preservadas), hivemind_cortex.db em WAL, air-gap git remote vazio, tags Git locais
   e preservação dos artefatos raiz não-Python.
"""

from __future__ import annotations

import ast
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Callable, Dict, List, Optional, Tuple

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

import main as cli_main
from Core.analisador_servidor import garantir_tabela_dossie_servidores_alvo
from Core.colonia_viva import (
    DominioOperacional,
    OrquestradorColoniaViva,
    TarefaColonia,
)
from Core.genoma_spores import GerenciadorGenomaSpores
from Core.llm_factory import (
    ConfiguracaoLLM,
    FabricaAdaptadorLLM,
    ModoBackendLLM,
)
from Core.memoria_coletiva import MemoriaColetiva
from Core.mother_mind import (
    MontadorContextoHierarquico,
    MotherMindSoberana,
    _SYSTEM_PROMPT_ARBITRAGEM_MOTHERMIND,
)
from Core.ollama_adapter import (
    BaseLLMAdapter,
    OllamaAdapter,
    RespostaLLMEstruturada,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import (
    RelatorioImpasseRegra4,
    TerminalToolHarness,
)
from Core.treinador_labs_ml import calibrar_murphy_em_loopback
from Core.web_command_center import criar_servidor_command_center
from Core.web_ops_bridge import BridgeOperacionalWeb
from tests.test_adr029_web_ops_ao_vivo import _ClienteHTTP


class _ServidorOllamaOnda4(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        handler_fn: Callable[[Dict[str, Any]], Dict[str, Any]],
        modelo: str = "qwen2.5-coder:3b",
    ) -> None:
        self.modelo = modelo
        self.handler_fn = handler_fn
        self.lock = threading.Lock()
        self.chamadas: List[Dict[str, Any]] = []
        super().__init__(("127.0.0.1", 0), _HandlerOllamaOnda4)
        self.porta = int(self.server_address[1])
        self.url = f"http://127.0.0.1:{self.porta}"
        self._th = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._th.start()

    def fechar(self) -> None:
        self.shutdown()
        self.server_close()
        self._th.join(timeout=2.0)


class _HandlerOllamaOnda4(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _ServidorOllamaOnda4

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return None

    def _enviar_json(self, status: int, obj: Dict[str, Any]) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.wfile.flush()

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            raw = b"Ollama is running"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            return
        if self.path == "/api/tags":
            self._enviar_json(200, {"models": [{"name": self.server.modelo, "model": self.server.modelo}]})
            return
        self._enviar_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        cl = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(cl) if cl > 0 else b"{}"
        payload = json.loads(raw.decode("utf-8"))
        with self.server.lock:
            self.server.chamadas.append(payload)
        resp_obj = self.server.handler_fn(payload)
        conteudo = json.dumps(resp_obj, ensure_ascii=False)
        self._enviar_json(
            200,
            {
                "model": self.server.modelo,
                "message": {"role": "assistant", "content": conteudo},
                "done": True,
                "prompt_eval_count": 260,
                "prompt_eval_cached_count": 180,
                "prompt_eval_duration": 12_000_000,
                "eval_count": 32,
                "eval_duration": 180_000_000,
                "load_duration": 0,
            },
        )


def _modulos_podados_onda4() -> Tuple[str, ...]:
    return (
        "Core.console_soberano",
        "console_soberano",
        "mother",
        "yuki_e_nythral",
        "llm_adapter",
        "Core.tui_colonia",
        "Core.despachante_cirurgico",
        "Core.especialidades_catalogo",
        "Core.skill_registry",
        "Core.skill_registry_loader",
        "Core.context_builder",
        "Core.training_pipeline",
        "Core.ciclo_operacional",
        "Core.intelligence_gatherer",
        "Core.escudo_simplex",
        "Core.driver_mmu_base",
        "Core.payload_builder",
        "Core.vetor_selector",
        "Core.hivemind_resolver",
        "Core.symbol_resolver_base",
        "Core.python_payload_wrapper",
        "Core.python_stub_builder",
        "Spores.motor_aprendizado_cli",
        "Spores.arena_adversarial",
        "Spores.cordyceps_dsu",
        "Spores.spore_tcp_ativo",
        "Skills",
        "Pet",
        "extras.Pet",
    )


class TestOnda4UnificacaoEPoda(unittest.TestCase):
    """Bateria zero-mocks integral da Onda 4."""

    def test_01_etapa0_calibracao_mothermind_crag_correct_evidencias_vazias_e_reflexion(self) -> None:
        # 1) Prompt de arbitragem distingue explicitamente ausência de evidência inicial vs. lacuna CRAG
        self.assertIn("evidencias: {}", _SYSTEM_PROMPT_ARBITRAGEM_MOTHERMIND.lower())
        self.assertIn("CRAG == CORRECT", _SYSTEM_PROMPT_ARBITRAGEM_MOTHERMIND)
        self.assertIn("ESTUDAR_ANTES", _SYSTEM_PROMPT_ARBITRAGEM_MOTHERMIND)

        # 2) Cenário A: CRAG == CORRECT + Evidencias={} + Policy ALLOW -> 1ª resposta conservadora
        #    aciona Reflexion (1 retry) e converge para EXECUTAR sem override hardcoded.
        cont_arb = {"n": 0}

        def _responder_reflexion(payload: Dict[str, Any]) -> Dict[str, Any]:
            props = (payload.get("format") or {}).get("properties", {})
            if "hipoteses_priorizadas" in props:
                return {
                    "hipoteses_priorizadas": [
                        {
                            "id": "h1",
                            "descricao": "Mapear HTTP em 127.0.0.1:3000 para coletar evidencias iniciais",
                            "dominio": "recon_rede",
                            "origem_conhecimento": "SKILL_VERIFICADA",
                            "ganho_epistemico_esperado": "ALTO",
                            "tatica_ou_skill_ref": "nmap_http_3000",
                        }
                    ],
                    "lacunas_estudo": [],
                    "recomendar_pivoteamento": False,
                    "racional": "Skill verificada de nmap disponivel para coleta inicial.",
                }
            if "planos_execucao" in props:
                return {
                    "planos_execucao": [
                        {
                            "hipotese_id": "h1",
                            "ferramenta": "nmap",
                            "argumentos_estruturados": ["-sV", "-p", "3000", "127.0.0.1"],
                            "skill_voyager_ref": "nmap_http_3000",
                            "status_verificacao": "SKILL_VERIFICADA",
                            "criterio_verificacao_campo": "banner HTTP identificado na porta 3000",
                        }
                    ],
                    "flags_evitar": [],
                    "lacunas_sintaxe": [],
                    "racional": "Skill verificada para enumeracao inicial.",
                }
            if "avaliacoes" in props:
                return {
                    "avaliacoes": [
                        {
                            "hipotese_id": "h1",
                            "aprovado_opsec": True,
                            "nivel_risco": "BAIXO",
                            "perfil_sugerido": "NORMAL",
                            "ajustes_cadencia": {
                                "delay_s": 0.0,
                                "max_concorrencia": 2,
                                "timeout_min_s": 15.0,
                            },
                            "motivo_opsec": "Permitido pelo PolicyEngine em loopback.",
                        }
                    ],
                    "alerta_global": "",
                }
            cont_arb["n"] += 1
            if cont_arb["n"] == 1:
                return {
                    "decisao": "ESTUDAR_ANTES",
                    "acoes_aprovadas": [],
                    "conflitos_arbitrados": [],
                    "temas_estudo_crag": ["nmap"],
                    "requer_escalacao_envelope": False,
                    "justificativa_escalacao": "",
                    "racional": "Faltam evidencias de campo iniciais no alvo.",
                }
            return {
                "decisao": "EXECUTAR",
                "acoes_aprovadas": [
                    {
                        "hipotese_id": "h1",
                        "ferramenta": "nmap",
                        "argumentos": ["-sV", "-p", "3000", "127.0.0.1"],
                        "alvo": "127.0.0.1",
                        "status_verificacao": "SKILL_VERIFICADA",
                        "perfil_opsec": "NORMAL",
                        "delay_s": 0.0,
                        "criterio_evidencia": "banner HTTP identificado na porta 3000",
                    }
                ],
                "conflitos_arbitrados": [],
                "temas_estudo_crag": [],
                "requer_escalacao_envelope": False,
                "justificativa_escalacao": "",
                "racional": "CRAG CORRECT e Policy ALLOW confirmados; coletando evidencias iniciais com nmap.",
            }

        srv_ok = _ServidorOllamaOnda4(_responder_reflexion)
        self.addCleanup(srv_ok.fechar)

        with tempfile.TemporaryDirectory(prefix="hm_o4_e0_") as td:
            db_p = str(Path(td) / "hm.db")
            cx_p = str(Path(td) / "cx.db")
            gw = GerenciadorSQLiteWAL(db_p)
            mem = MemoriaColetiva(cortex_db_path=cx_p)
            ad = OllamaAdapter(endpoint_url=srv_ok.url, modelo=srv_ok.modelo, timeout_segundos=8.0, db_gateway=gw)
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_o4_e0",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(3000,),
                    ferramentas=("nmap",),
                    prioridade=10,
                )
                mem.registrar_card_semantico(
                    titulo="Nmap Enumeracao de Servicos HTTP na Porta 3000",
                    dominio="recon_rede",
                    subtipo="manual_ferramenta",
                    fonte="man:nmap",
                    resumo_tecnico=(
                        "Usar nmap -sV -p 3000 para mapear servicos http em 127.0.0.1:3000, "
                        "identificar versao de servidor web e banners TCP iniciais."
                    ),
                    comandos=("nmap -sV -p 3000 127.0.0.1",),
                    tags=("nmap", "http", "servicos", "3000", "mapear"),
                    confianca_fonte=0.95,
                    importancia=0.90,
                    usos_iniciais=6,
                    sucessos_iniciais=6,
                )
                mem.registrar_card_semantico(
                    titulo="Reconhecimento Inicial HTTP com Nmap -sV",
                    dominio="recon_rede",
                    subtipo="tecnica_verificada",
                    fonte="owasp:web_recon",
                    resumo_tecnico=(
                        "Mapear servicos http com nmap -sV -Pn em portas altas como 3000 "
                        "coleta evidencias iniciais de versao e tecnologia antes de sondas web."
                    ),
                    comandos=("nmap -sV -Pn -p 3000 127.0.0.1",),
                    tags=("nmap", "http", "recon", "mapear", "servicos"),
                    confianca_fonte=0.92,
                    importancia=0.88,
                    usos_iniciais=5,
                    sucessos_iniciais=5,
                )
                mem.registrar_skill_voyager(
                    nome="nmap_http_3000",
                    dominio="recon_rede",
                    descricao="Mapear servicos http na porta 3000 com nmap -sV",
                    criterio_verificacao="banner HTTP identificado",
                    precondicoes=("porta TCP 3000",),
                    ferramentas=("nmap",),
                    evidencia_verificacao_sha256="c3d4e5f60718293a4b5c6d7e8f901122",
                    verificada_em_campo=True,
                    usos=8,
                    sucessos=8,
                )
                mm = MotherMindSoberana(
                    db_gateway=gw,
                    policy_engine=pe,
                    memoria_coletiva=mem,
                    ollama_adapter=ad,
                    ollama_endpoint=srv_ok.url,
                    modelo=srv_ok.modelo,
                    timeout_padrao_s=8.0,
                )
                dec = mm.deliberar_objetivo(
                    "mapear servicos http em 127.0.0.1:3000 com nmap",
                    alvo="127.0.0.1",
                    portas=(3000,),
                    evidencias_atuais={},
                    permitir_estudo_crag=False,
                )
                self.assertEqual(dec.avaliacao_crag.get("estado"), "CORRECT")
                self.assertTrue(dec.reflexion_conservadorismo_acionado)
                self.assertEqual(dec.decisao, "EXECUTAR")
                self.assertEqual(cont_arb["n"], 2)
                self.assertGreaterEqual(len(dec.acoes_aprovadas), 1)
                self.assertTrue(dec.to_dict()["reflexion_conservadorismo_acionado"])

                # 3) Cenário B: quando CRAG != CORRECT (córtex vazio), Reflexion NÃO força execução
                cx_vazio = str(Path(td) / "cx_vazio.db")
                mem_v = MemoriaColetiva(cortex_db_path=cx_vazio)
                try:
                    cont_arb["n"] = 0
                    mm_v = MotherMindSoberana(
                        db_gateway=gw,
                        policy_engine=pe,
                        memoria_coletiva=mem_v,
                        ollama_adapter=ad,
                        ollama_endpoint=srv_ok.url,
                        modelo=srv_ok.modelo,
                        timeout_padrao_s=8.0,
                    )
                    dec_v = mm_v.deliberar_objetivo(
                        "investigar protocolo proprietario quantico x99 em 127.0.0.1:3000",
                        alvo="127.0.0.1",
                        portas=(3000,),
                        evidencias_atuais={},
                        permitir_estudo_crag=False,
                    )
                    self.assertNotEqual(dec_v.avaliacao_crag.get("estado"), "CORRECT")
                    self.assertFalse(dec_v.reflexion_conservadorismo_acionado)
                    self.assertEqual(dec_v.decisao, "ESTUDAR_ANTES")
                    self.assertEqual(cont_arb["n"], 1)
                finally:
                    mem_v.fechar()
            finally:
                mem.fechar()
                ad.fechar()
                gw.fechar()

        # Garante que o montador inclui orientação explícita para evidências iniciais vazias
        self.assertTrue(hasattr(MontadorContextoHierarquico, "montar_prompt_arbitragem"))

    def test_02_etapa1_web_ops_bridge_hmas_e_endpoint_api_hmas_status(self) -> None:
        srv_ol = _ServidorOllamaOnda4(
            lambda p: {
                "decisao": "CONCLUIR",
                "racional": "Teste Onda 4 Web HMAS.",
                "acoes_aprovadas": [],
                "requer_escalacao_envelope": False,
                "justificativa_escalacao": "",
                "topicos_estudo": [],
            }
        )
        self.addCleanup(srv_ol.fechar)

        with tempfile.TemporaryDirectory(prefix="hm_o4_web_") as td:
            db_p = str(Path(td) / "web_o4.db")
            cx_p = str(Path(td) / "cx_o4.db")
            logs_d = Path(td) / "logs"

            gw = GerenciadorSQLiteWAL(db_p)
            garantir_tabela_dossie_servidores_alvo(gw)
            pe = PolicyEngine(gw)
            mem = MemoriaColetiva(cortex_db_path=cx_p)
            ad = OllamaAdapter(endpoint_url=srv_ol.url, modelo=srv_ol.modelo, timeout_segundos=6.0, db_gateway=gw)
            harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
            mm = MotherMindSoberana(
                db_gateway=gw,
                policy_engine=pe,
                memoria_coletiva=mem,
                terminal_harness=harness,
                ollama_adapter=ad,
                ollama_endpoint=srv_ol.url,
                modelo=srv_ol.modelo,
                timeout_padrao_s=6.0,
            )
            srv_web = criar_servidor_command_center(
                host="127.0.0.1",
                port=0,
                porta_explicita=True,
                db_path=db_p,
                modo_somente_leitura=False,
                logs_dir=logs_d,
            )
            bridge = BridgeOperacionalWeb(
                mother=mm,
                sse=srv_web.sse,
                db_path=db_p,
                logs_dir=logs_d,
                possui_mother=True,
                possui_db_gateway=True,
                habilitar_warmup=False,
                descobrir_tools_no_boot=False,
            )
            srv_web.bridge_ops = bridge
            bridge.iniciar()
            t_w = threading.Thread(target=srv_web.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t_w.start()
            try:
                cli = _ClienteHTTP(srv_web.url_base)
                cli.autenticar(srv_web.boot_token)

                st_h, hmas = cli.request("GET", "/api/hmas/status")
                self.assertEqual(st_h, 200)
                self.assertEqual(hmas["modo_leitura"], "ro")
                self.assertIn("contagens_coala", hmas)
                self.assertIn("vigilia", hmas)

                st_ov, ov = cli.request("GET", "/api/overview")
                self.assertEqual(st_ov, 200)
                self.assertIn("hmas", ov)
                self.assertTrue(ov["ops_ativo"])
                self.assertEqual(ov["ops_resumo"]["arquitetura"], "HMAS")

                st_p, r_p = cli.request("POST", "/api/ops/prompt", body={"texto": "/status"})
                self.assertEqual(st_p, 202)
                self.assertGreaterEqual(int(r_p["turno_id"]), 1)

                st_ab, r_ab = cli.request("POST", "/api/ops/abort", body={"motivo": "ONDA4_AUDIT"})
                self.assertEqual(st_ab, 200)
                self.assertTrue(r_ab["auditado"])
            finally:
                srv_web.encerrar()
                t_w.join(timeout=2.5)
                mem.fechar()
                ad.fechar()

    def test_03_etapa1_cli_unificada_hmas_e_aposentadoria_subcomandos_legados(self) -> None:
        parser = cli_main.construir_parser()
        sub_action = next(a for a in parser._actions if getattr(a, "choices", None) and isinstance(a.choices, dict))
        nomes_cmds = set(sub_action.choices.keys())

        esperados_hmas = {
            "missao",
            "conselho",
            "estudar",
            "memoria",
            "genoma",
            "vigilia",
            "policy",
            "db",
            "web",
            "studio",
            "status",
        }
        esperados_util = {"explicar", "tool", "ml", "cve", "logs", "dossie"}
        self.assertTrue(esperados_hmas.issubset(nomes_cmds), f"Faltando HMAS: {esperados_hmas - nomes_cmds}")
        self.assertTrue(esperados_util.issubset(nomes_cmds), f"Faltando utilitários: {esperados_util - nomes_cmds}")

        aposentados = {"pedir", "meta", "swarm", "host-lpe", "lab"}
        self.assertEqual(nomes_cmds & aposentados, set(), f"Subcomandos aposentados presentes: {nomes_cmds & aposentados}")

        # `dossie` é estritamente somente leitura (sem `run`)
        p_dossie = sub_action.choices["dossie"]
        sub_dos = next(a for a in p_dossie._actions if getattr(a, "choices", None) and isinstance(a.choices, dict))
        self.assertNotIn("run", sub_dos.choices)
        for ac in ("list", "show", "export-md", "export", "grafo"):
            self.assertIn(ac, sub_dos.choices)

        # Execução real via subprocesso rejeita subcomandos aposentados com exit code 2
        for cmd_dead in (["pedir", "oi"], ["host-lpe", "local"], ["dossie", "run", "127.0.0.1"]):
            proc = subprocess.run(
                [sys.executable, str(RAIZ_PROJETO / "main.py"), *cmd_dead],
                cwd=str(RAIZ_PROJETO),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, f"Comando aposentado {cmd_dead} deveria falhar com rc=2 (rc={proc.returncode})")

    def test_04_etapa2_colonia_viva_sem_yuki_nythral_e_genoma_operacional(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_o4_col_") as td:
            db_p = str(Path(td) / "col.db")
            cx_p = str(Path(td) / "cx_col.db")
            gen_dir = Path(td) / "genomas"

            gw = GerenciadorSQLiteWAL(db_p)
            pe = PolicyEngine(gw)
            pe.criar_regra(
                nome="allow_echo_colonia_o4",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=("local",),
                ferramentas=("echo",),
                prioridade=10,
            )
            mem = MemoriaColetiva(cortex_db_path=cx_p)
            harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
            mm = MotherMindSoberana(
                db_gateway=gw,
                policy_engine=pe,
                memoria_coletiva=mem,
                terminal_harness=harness,
                ollama_endpoint="http://127.0.0.1:1",
                timeout_padrao_s=2.0,
            )
            gen_mgr = GerenciadorGenomaSpores(diretorio_base=gen_dir)
            col = OrquestradorColoniaViva(mm, genoma_mgr=gen_mgr)
            col.iniciar()
            try:
                t_cli = TarefaColonia(
                    tarefa_id="o4-cli-echo",
                    ferramenta="echo",
                    argv=("echo", "HMAS_COLONIA_O4_OK"),
                    alvo_recurso="local",
                    dominio=DominioOperacional.CLI_TERMINAL,
                    timeout_s=5.0,
                )
                resultados = col.executar_lote([t_cli], timeout_lote_s=8.0)
                self.assertEqual(len(resultados), 1)
                self.assertEqual(resultados[0].returncode, 0)
                self.assertIn("HMAS_COLONIA_O4_OK", resultados[0].stdout)
                arqs_gen = list(gen_dir.glob("spore_*.json"))
                self.assertGreaterEqual(len(arqs_gen), 1)
                dados_g = json.loads(arqs_gen[0].read_text(encoding="utf-8"))
                self.assertIn("genoma_operacional", dados_g)
                self.assertEqual(dados_g["genoma_operacional"]["ferramenta_primaria"], "echo")
            finally:
                col.parar(aguardar_s=4.0)
                mm.fechar()
                mem.fechar()
                gw.fechar()

    def test_05_etapa2_ollama_adapter_llm_factory_harness_e_treinador_desacoplados(self) -> None:
        self.assertTrue(issubclass(OllamaAdapter, BaseLLMAdapter))
        resp = RespostaLLMEstruturada(
            decisao="EXECUTAR",
            justificativa="teste",
            confianca_estimada=0.9,
            acoes_recomendadas=["nmap"],
            resposta_raw='{"decisao":"EXECUTAR"}',
            tokens_gerados=10,
            latencia_ms=50,
            erro_ou_fallback=None,
        )
        self.assertEqual(resp.decisao, "EXECUTAR")

        # FabricaAdaptadorLLM fail-closed para backends aposentados
        for modo_dead in (ModoBackendLLM.LLAMACPP, ModoBackendLLM.EPISTEMICO):
            with self.assertRaises(ValueError):
                FabricaAdaptadorLLM.criar(ConfiguracaoLLM(modo=modo_dead, exigir_disponibilidade=False))

        ad_leg = FabricaAdaptadorLLM.criar(ConfiguracaoLLM(modo=ModoBackendLLM.LEGADO, exigir_disponibilidade=False))
        self.assertIsNone(ad_leg)

        rel_imp = RelatorioImpasseRegra4(
            status_epistemico="IMPASSE_REGRA_4",
            ferramenta="nmap",
            causa_raiz="CLI_SYNTAX_ERROR",
            evidencia_terminal="unrecognized option",
            tentativas_executadas=2,
            acao_humana_requerida="Validar flags suportadas no --help",
        )
        self.assertEqual(rel_imp.ferramenta, "nmap")
        self.assertEqual(rel_imp.tentativas_executadas, 2)
        self.assertTrue(callable(calibrar_murphy_em_loopback))

    def test_06_etapa3_auditoria_ast_zero_imports_mortos_e_isolamento_pet(self) -> None:
        # 1) Diretórios e arquivos podados ausentes + Pet isolado em extras/Pet
        for ausente in (
            RAIZ_PROJETO / "Core" / "console_soberano.py",
            RAIZ_PROJETO / "mother.py",
            RAIZ_PROJETO / "yuki_e_nythral.py",
            RAIZ_PROJETO / "llm_adapter.py",
            RAIZ_PROJETO / "Core" / "despachante_cirurgico.py",
            RAIZ_PROJETO / "Core" / "tui_colonia.py",
            RAIZ_PROJETO / "Pet",
            RAIZ_PROJETO / "Skills",
            RAIZ_PROJETO / "scripts",
            RAIZ_PROJETO / "laboratorio",
        ):
            self.assertFalse(ausente.exists(), f"Legado podado ainda existe: {ausente}")
        self.assertTrue((RAIZ_PROJETO / "extras" / "Pet").is_dir())

        # 2) Varredura AST em 100% dos .py do núcleo vivo + tests/
        proibidos = set(_modulos_podados_onda4())
        arqs_py: List[Path] = [RAIZ_PROJETO / "main.py"]
        for pasta in ("Core", "Spores", "tests"):
            arqs_py.extend(sorted((RAIZ_PROJETO / pasta).rglob("*.py")))

        violacoes: List[str] = []
        for arq in arqs_py:
            tree = ast.parse(arq.read_text(encoding="utf-8"), filename=str(arq))
            rel = str(arq.relative_to(RAIZ_PROJETO))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        nm = alias.name
                        if nm in proibidos or any(nm.startswith(p + ".") for p in proibidos):
                            violacoes.append(f"{rel}:{node.lineno} import {nm}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod in proibidos or any(mod.startswith(p + ".") for p in proibidos):
                        violacoes.append(f"{rel}:{node.lineno} from {mod} import ...")
        self.assertEqual(violacoes, [], f"Arestas AST para módulos podados encontradas: {violacoes}")

    def test_07_invariantes_finais_sqlite_gateway_15_colunas_git_tags_e_airgap(self) -> None:
        # 1) Core/sqlite_gateway.py com 0 bytes alterados
        diff_gw = subprocess.run(
            ["git", "diff", "Core/sqlite_gateway.py"],
            cwd=str(RAIZ_PROJETO),
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        self.assertEqual(diff_gw.stdout.strip(), "", "Core/sqlite_gateway.py foi modificada indevidamente.")

        # 2) Air-gap: git remote -v vazio e tags locais preservadas
        rem = subprocess.run(
            ["git", "remote", "-v"],
            cwd=str(RAIZ_PROJETO),
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        self.assertEqual(rem.stdout.strip(), "", "git remote -v deve permanecer vazio (air-gap).")

        tags = subprocess.run(
            ["git", "tag", "-l"],
            cwd=str(RAIZ_PROJETO),
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        lista_tags = {t.strip() for t in tags.stdout.splitlines() if t.strip()}
        self.assertIn("archive/pre-hmas-refactor", lista_tags)
        self.assertIn("checkpoint/pre-onda4-poda", lista_tags)

        # 3) Banco real hivemind.db: integridade ok, 15 colunas e policy_rules preservadas
        db_real = RAIZ_PROJETO / "hivemind.db"
        if db_real.is_file():
            conn = sqlite3.connect(f"file:{db_real}?mode=ro", uri=True)
            try:
                integ = conn.execute("PRAGMA integrity_check").fetchone()[0]
                self.assertEqual(str(integ).lower(), "ok")
                cols = [r[1] for r in conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()]
                self.assertEqual(len(cols), 15)
                regras = conn.execute("SELECT nome, efeito, ativa FROM policy_rules").fetchall()
                self.assertGreaterEqual(len(regras), 1)
            finally:
                conn.close()

        # 4) hivemind_cortex.db em modo WAL
        cx_real = RAIZ_PROJETO / "hivemind_cortex.db"
        if cx_real.is_file():
            conn_c = sqlite3.connect(f"file:{cx_real}?mode=ro", uri=True)
            try:
                jm = conn_c.execute("PRAGMA journal_mode").fetchone()[0]
                self.assertEqual(str(jm).lower(), "wal")
            finally:
                conn_c.close()

        # 5) Arquivos raiz não-Python preservados conforme decisão do operador
        for arq_raiz in (
            "mothermind.Modelfile",
            "dataset_mothermind_chatml.jsonl",
            "vitima_v2.pid",
            "hivemind_missao.db",
        ):
            self.assertTrue((RAIZ_PROJETO / arq_raiz).exists(), f"Artefato raiz preservado ausente: {arq_raiz}")

    def test_08_regressao_projecao_dossie_missao_provas_host_e_web_sem_tracos(self) -> None:
        """Regressão Dossiê #54: projeção em `consolidador_missao.py` e `main.py dossie show` preservam todos os campos."""
        from Core.consolidador_missao import ConsolidadorMissao
        from Core.despachante_spores_missao import (
            ProvaMissaoConsolidada,
            ResultadoDespachoMissao,
            ResultadoTarefaSpore,
            STATUS_TAREFA_CONCLUIDA,
        )
        from Core.motor_missao_fsm import MotorMissaoFSM

        sha1 = "a" * 64
        sha2 = "b" * 64
        sha3 = "c" * 64

        with tempfile.TemporaryDirectory(prefix="hm_o4_dossie_reg_") as td:
            db_p = str(Path(td) / "dossie_reg.db")
            gw = GerenciadorSQLiteWAL(db_p)
            try:
                garantir_tabela_dossie_servidores_alvo(gw)
                fsm = MotorMissaoFSM(
                    db_gateway=gw,
                    policy_engine=PolicyEngine(gw),
                    missao_id="MISSAO-REG-DOSSIE-001",
                )
                p_host_1 = ProvaMissaoConsolidada(
                    prova_id="host-sudo-1",
                    tarefa_id="T01",
                    casta_spore="SPORE_HOST_LPE",
                    origem="HOST",
                    categoria="SUDOERS",
                    severidade="CRITICA",
                    alvo="10.67.170.207",
                    porta=None,
                    endpoint_ou_sonda="host_regras_sudo_nao_interativo",
                    evidencia_sha256=sha1,
                    amostra_redigida="(root) NOPASSWD: /usr/bin/find",
                    verificada=True,
                    coletado_em="2026-12-21 00:01:12",
                )
                p_host_2 = ProvaMissaoConsolidada(
                    prova_id="host-suid-2",
                    tarefa_id="T01",
                    casta_spore="SPORE_HOST_LPE",
                    origem="HOST",
                    categoria="SUID_SGID",
                    severidade="ALTA",
                    alvo="10.67.170.207",
                    porta=None,
                    endpoint_ou_sonda="host_binarios_suid_sgid_anomalos",
                    evidencia_sha256=sha2,
                    amostra_redigida="/usr/local/bin/suid-env",
                    verificada=True,
                    coletado_em="2026-12-21 00:01:01",
                )
                p_web_1 = ProvaMissaoConsolidada(
                    prova_id="web-api-3",
                    tarefa_id="T02",
                    casta_spore="SPORE_WEB_VALIDACAO",
                    origem="WEB",
                    categoria="api_rest_json_publica",
                    severidade="ALTA",
                    alvo="10.67.170.207",
                    porta=3000,
                    endpoint_ou_sonda="/api/public/config",
                    evidencia_sha256=sha3,
                    amostra_redigida="HTTP 200 exposicao JSON publica",
                    verificada=True,
                    coletado_em="2026-12-21 00:02:00",
                )
                t_host = ResultadoTarefaSpore(
                    tarefa_id="T01",
                    onda=1,
                    casta_spore="SPORE_HOST_LPE",
                    ferramenta="host_declarativo",
                    alvo_recurso="10.67.170.207",
                    porta=None,
                    status_execucao=STATUS_TAREFA_CONCLUIDA,
                    sucesso=True,
                    permitido_politica=True,
                    returncode=0,
                    duracao_ms=1200.0,
                    provas_confirmadas=(p_host_1, p_host_2),
                    resumo_redigido="Host declarativo em 10.67.170.207: sondas_executadas=7, provas_confirmadas=2",
                )
                t_web = ResultadoTarefaSpore(
                    tarefa_id="T02",
                    onda=1,
                    casta_spore="SPORE_WEB_VALIDACAO",
                    ferramenta="validador_ofensivo",
                    alvo_recurso="10.67.170.207",
                    porta=3000,
                    status_execucao=STATUS_TAREFA_CONCLUIDA,
                    sucesso=True,
                    permitido_politica=True,
                    returncode=0,
                    duracao_ms=400.0,
                    provas_confirmadas=(p_web_1,),
                    resumo_redigido="Validacao web em 10.67.170.207:3000: sondas_executadas=2, provas_verificadas=1",
                )
                despacho = ResultadoDespachoMissao(
                    missao_id=fsm.missao_id,
                    versao_estrategia=1,
                    estrategia_sha256_aprovado="d" * 64,
                    abortada=False,
                    motivo_aborto="",
                    ondas_executadas=1,
                    resultados_tarefas=(t_host, t_web),
                    provas_confirmadas=(p_host_1, p_host_2, p_web_1),
                    bloqueios_politica=(),
                    falhas_conexao=(),
                    duracao_total_ms=1600.0,
                    snapshot_quadro={},
                )
                did_novo = ConsolidadorMissao._persistir_dossie_15_colunas(
                    fsm,
                    despacho,
                    conclusao_final="Conclusao regressao dossie.",
                    risco_estimado=0.95,
                )
                self.assertIsNotNone(did_novo)

                # Insere também um dossiê pré-fix (formato exato do Dossiê #54 sem chaves canônicas/resumo_host_declarativo)
                with gw.transacao_escrita() as conn:
                    cur_leg = conn.execute(
                        """
                        INSERT INTO dossie_servidores_alvo (
                            alvo_canonico, modo_interno, host_ssh, status_externo, status_interno,
                            superficie_externa_json, postura_interna_json, correlacao_json,
                            sintese_llm, modelo_llm, risco_score, paranoia_media, passos_executados, criado_em
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            "10.67.170.207",
                            "MISSAO_SPORES",
                            "",
                            "OK",
                            "OK",
                            "[]",
                            json.dumps({"provas_host_declarativas": [p_host_1.to_dict()]}, ensure_ascii=False),
                            json.dumps(
                                {
                                    "missao_id": "MISSAO-LEGADO-54",
                                    "validacoes_ofensivas": [],
                                    "trace_ooda": [
                                        {
                                            "ciclo": 1,
                                            "evidencia_resumo": "Host declarativo em 10.67.170.207: sondas_executadas=7, provas_confirmadas=1",
                                        }
                                    ],
                                },
                                ensure_ascii=False,
                            ),
                            "Legado D54.",
                            "qwen2.5-coder:3b",
                            0.95,
                            0.0,
                            1,
                            "2026-12-21 00:05:00",
                        ),
                    )
                    did_leg = int(cur_leg.lastrowid)
            finally:
                gw.fechar()

            # 1) Renderização via CLI real `main.py dossie show <did_novo>`
            proc_novo = subprocess.run(
                [sys.executable, str(RAIZ_PROJETO / "main.py"), "dossie", "show", str(did_novo), "--db", db_p],
                cwd=str(RAIZ_PROJETO),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc_novo.returncode, 0, proc_novo.stderr)
            md_novo = proc_novo.stdout
            self.assertIn("**Motor Declarativo de Host (ADR-041):** `7` sonda(s) executada(s)", md_novo)
            self.assertIn("**Sondas Declarativas Executadas:** `9` | **Aprovadas:** `3`", md_novo)
            for esperado in (
                "host_regras_sudo_nao_interativo",
                "SUDOERS",
                "CRITICA",
                sha1[:16],
                "(root) NOPASSWD: /usr/bin/find",
                "host_binarios_suid_sgid_anomalos",
                "SUID_SGID",
                sha2[:16],
                "/usr/local/bin/suid-env",
                "api_rest_json_publica",
                "/api/public/config",
                sha3[:16],
                "HTTP 200 exposicao JSON publica",
                "#### Achado H01 — `host_regras_sudo_nao_interativo` (`SUDOERS`)",
                "#### Achado V01 — `api_rest_json_publica` em `/api/public/config`",
            ):
                self.assertIn(esperado, md_novo, f"Campo ausente em dossie show novo: {esperado!r}")
            self.assertNotIn("| `-` | `-` |", md_novo)
            self.assertNotIn("| **HOST_LPE_VERIFICADO** | `-` |", md_novo)
            self.assertNotIn("#### Achado H01 — `host_1` (`POSTURA_SISTEMA`)", md_novo)

            # 2) Retrocompatibilidade: dossiê formato Dossiê #54 já salvo no banco também renderiza sem `-`
            proc_leg = subprocess.run(
                [sys.executable, str(RAIZ_PROJETO / "main.py"), "dossie", "show", str(did_leg), "--db", db_p],
                cwd=str(RAIZ_PROJETO),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc_leg.returncode, 0, proc_leg.stderr)
            md_leg = proc_leg.stdout
            self.assertIn("**Motor Declarativo de Host (ADR-041):** `7` sonda(s) executada(s)", md_leg)
            self.assertIn("host_regras_sudo_nao_interativo", md_leg)
            self.assertIn("SUDOERS", md_leg)
            self.assertIn(sha1[:16], md_leg)
            self.assertIn("(root) NOPASSWD: /usr/bin/find", md_leg)
            self.assertNotIn("| `-` | `-` |", md_leg)
            self.assertNotIn("| **HOST_LPE_VERIFICADO** | `-` |", md_leg)


if __name__ == "__main__":
    unittest.main()
