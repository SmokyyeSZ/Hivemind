"""
Suíte Zero-Mocks da Onda 3 — Endurecimento Pré-Campo, Genoma Funcional (Wilson LB/UB),
Executor Unificado Sem Esteira, Aprendizado Real CLI (`tool_learn_memory`) & Estigmergia Passiva.

Executa exclusivamente sobre SQLite WAL real temporário, servidores HTTP/AF_UNIX loopback
reais (`127.0.0.1`, teardown garantido, 0 ResourceWarning) e scripts/binários CLI reais.
Zero mocks, zero stubs, zero monkeypatching.
"""

from __future__ import annotations

import ast
from contextlib import redirect_stdout
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, List

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

import main as cli_main
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.conselho_tenentes import (
    TenenteMurphy,
    TenenteNythral,
    construir_schema_parecer_murphy_dinamico,
    construir_schema_parecer_nythral_dinamico,
    validar_flag_contra_registry,
)
from Core.despachante_spores_missao import (
    DespachanteSporesMissao,
    STATUS_TAREFA_CONCLUIDA,
)
from Core.executor_unificado_spore import (
    ExecutorUnificadoSpore,
    RegistroExecutoresSpore,
    construir_tarefas_de_decisao_mothermind,
    montar_argv_com_genoma,
)
from Core.genoma_spores import (
    GenomaOperacionalSpore,
    GerenciadorGenomaSpores,
    MotorEvolutivoGenoma,
    calcular_fitness_wilson_genoma,
    calcular_score_selecao_ucb_wilson,
)
from Core.memoria_coletiva import (
    MemoriaColetiva,
    eh_sinal_estigmergia_meta_decisao,
)
from Core.ml_murphy_opsec import MotorMLOpsecMurphy
from Core.mother_mind import (
    MontadorContextoHierarquico,
    MotherMindSoberana,
    construir_schema_arbitragem_mothermind_dinamico,
)
from Core.ollama_adapter import OllamaAdapter
from Core.planejador_estrategia_missao import (
    CastaSporeMissao,
    EnvelopeMandatoMissao,
    OrcamentoTarefa,
    TarefaSporePlanejada,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sentinela_vigilia import (
    SentinelaVigilia,
    projetar_sinais_ambientais_vigilia,
)
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import TerminalToolHarness


class _ServidorOllamaLoopbackOnda3:
    """Servidor HTTP loopback real compatível com `/api/chat` e `/api/tags` registrando schemas."""

    def __init__(self, respostas_por_ordem: List[Dict[str, Any]]) -> None:
        self.respostas = list(respostas_por_ordem)
        self.requisicoes: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/api/tags":
                    body = json.dumps({"models": [{"name": "qwen2.5-coder:3b"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(tam).decode("utf-8", errors="replace")
                req = json.loads(raw) if raw else {}
                with parent._lock:
                    idx = len(parent.requisicoes)
                    parent.requisicoes.append(req)
                    resp_obj = (
                        parent.respostas[idx]
                        if idx < len(parent.respostas)
                        else parent.respostas[-1]
                    )
                payload = json.dumps(
                    {
                        "model": str(req.get("model") or "qwen2.5-coder:3b"),
                        "message": {
                            "role": "assistant",
                            "content": json.dumps(resp_obj, ensure_ascii=False),
                        },
                        "done": True,
                        "load_duration": 2_000_000,
                        "prompt_eval_count": 200,
                        "prompt_eval_duration": 40_000_000,
                        "eval_count": 60,
                        "eval_duration": 60_000_000,
                    },
                    ensure_ascii=False,
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self.endpoint = f"http://127.0.0.1:{self.porta}"
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._th.start()

    def fechar(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._th.join(timeout=2.0)


class _ServidorHTTPLoopbackAlvo:
    """Servidor HTTP real em `127.0.0.1` para validar execução CLI e provas verificáveis."""

    def __init__(self) -> None:
        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                corpo = json.dumps(
                    {"servico": "lab_onda3", "status": "ativo", "caminho": self.path}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Lab-Banner", "hivemind-o3-real")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._th.start()

    def fechar(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._th.join(timeout=2.0)


class _ServidorUnixDockerOnda3(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def _codificar_ipv4_hex(ip: str, porta: int) -> str:
    raw = socket.inet_pton(socket.AF_INET, ip)
    val = struct.unpack("=I", raw)[0]
    return f"{val:08X}:{int(porta):04X}"


def _montar_proc_net_tcp(portas: List[int]) -> str:
    linhas = ["  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"]
    for idx, p in enumerate(portas):
        loc = _codificar_ipv4_hex("127.0.0.1", p)
        rem = _codificar_ipv4_hex("0.0.0.0", 0)
        linhas.append(f"  {idx:2d}: {loc} {rem} 0A 00000000:00000000 00:00000000 00000000  1000 0 {20000 + idx}\n")
    return "".join(linhas)


def _criar_script_cli_sonda_real(diretorio: Path, nome: str = "sonda_lab_o3.py") -> Path:
    """Cria uma ferramenta CLI Python real (`argparse`) para testar flags, erro e auto-reparo."""
    arq = diretorio / nome
    arq.write_text(
        "import argparse, json, sys\n"
        "p = argparse.ArgumentParser(prog='sonda_lab_o3', description='Sonda CLI real de laboratorio.')\n"
        "p.add_argument('--host', required=True, help='Host alvo')\n"
        "p.add_argument('--porta', type=int, default=80, help='Porta TCP alvo')\n"
        "p.add_argument('--modo', choices=['rapido', 'profundo'], default='rapido', help='Modo de coleta')\n"
        "args = p.parse_args()\n"
        "print(json.dumps({'ferramenta': 'sonda_lab_o3', 'host': args.host, 'porta': args.porta, 'modo': args.modo}))\n",
        encoding="utf-8",
    )
    return arq


class TestOnda3GenomaECampo(unittest.TestCase):
    """Suíte integral zero-mocks validando Etapa 0 + 4 entregas da Onda 3."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hm_onda3_")
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_etapa0_anti_eco_estigmergico_e_separacao_meta_decisao(self) -> None:
        """Comprova eliminação da câmara de eco (`deliberacao:*` / `meta_decisao`) na percepção."""
        cortex_db = self.tmp_dir / "cortex_eco.db"
        legado_db = self.tmp_dir / "legado_eco.db"
        gw = GerenciadorSQLiteWAL(str(legado_db))
        pe = PolicyEngine(gw)
        pe.criar_regra(
            nome="allow_eco_3000",
            efeito=EfeitoPolitica.ALLOW,
            escopo_alvos=["127.0.0.1"],
            portas=[3000],
            ferramentas=["*"],
        )
        srv = _ServidorOllamaLoopbackOnda3(
            [
                # Yuki
                {
                    "hipoteses_priorizadas": [
                        {
                            "id": "h1",
                            "descricao": "Sondar porta 3000 com nmap",
                            "dominio": "rede_tcp",
                            "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                            "ganho_epistemico_esperado": "ALTO",
                            "tatica_ou_skill_ref": "nmap",
                        }
                    ],
                    "lacunas_estudo": [],
                    "recomendar_pivoteamento": False,
                    "racional": "Validar servico local na porta 3000.",
                },
                # Nythral
                {
                    "planos_execucao": [
                        {
                            "hipotese_id": "h1",
                            "ferramenta": "nmap",
                            "argumentos_estruturados": ["-sT", "-p", "3000", "127.0.0.1"],
                            "skill_voyager_ref": "",
                            "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                            "criterio_verificacao_campo": "Porta 3000 aberta",
                        }
                    ],
                    "flags_evitar": [],
                    "lacunas_sintaxe": [],
                    "racional": "Usar nmap TCP connect na porta 3000.",
                },
                # Murphy
                {
                    "avaliacoes": [
                        {
                            "hipotese_id": "h1",
                            "aprovado_opsec": True,
                            "nivel_risco": "BAIXO",
                            "perfil_sugerido": "NORMAL",
                            "ajustes_cadencia": {"delay_s": 0.0, "max_concorrencia": 2, "timeout_min_s": 30.0},
                            "motivo_opsec": "Permitido pelo PolicyEngine e baixo risco.",
                        }
                    ],
                    "alerta_global": "",
                },
                # MotherMind arbitragem
                {
                    "decisao": "EXECUTAR",
                    "acoes_aprovadas": [
                        {
                            "hipotese_id": "h1",
                            "ferramenta": "nmap",
                            "argumentos": ["-sT", "-p", "3000", "127.0.0.1"],
                            "alvo": "127.0.0.1:3000",
                            "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                            "perfil_opsec": "NORMAL",
                            "delay_s": 0.0,
                            "criterio_evidencia": "Porta 3000 aberta",
                        }
                    ],
                    "conflitos_arbitrados": [],
                    "temas_estudo_crag": [],
                    "requer_escalacao_envelope": False,
                    "justificativa_escalacao": "",
                    "racional": "Executar nmap na porta 3000 sem ancoragem em meta-decisoes anteriores.",
                },
            ]
        )
        try:
            with MemoriaColetiva(cortex_db) as mem:
                # Simula sinal legado problemático que causou câmara de eco na Onda 2
                mem.emitir_sinal_estigmergia(
                    escopo="alvo:127.0.0.1",
                    categoria="descoberta",
                    chave="deliberacao:estudar_antes",
                    conteudo={"decisao": "ESTUDAR_ANTES"},
                    emissor="MotherMind",
                    intensidade=1.0,
                )
                # Sinal ambiental legítimo
                mem.emitir_sinal_estigmergia(
                    escopo="ambiente:local",
                    categoria="servico_local",
                    chave="listen:tcp:127.0.0.1:3000",
                    conteudo={"porta": 3000},
                    emissor="SentinelaVigilia",
                    intensidade=0.90,
                )

                self.assertTrue(eh_sinal_estigmergia_meta_decisao("descoberta", "deliberacao:estudar_antes"))
                self.assertTrue(eh_sinal_estigmergia_meta_decisao("meta_decisao", "qualquer"))
                self.assertFalse(eh_sinal_estigmergia_meta_decisao("servico_local", "listen:tcp:127.0.0.1:3000"))

                # Leitura padrão exclui deliberacao:* e mantém sinal ambiental
                sinais_amb = mem.ler_sinais_estigmergia(limite=10)
                chaves_amb = [s.chave for s in sinais_amb]
                self.assertIn("listen:tcp:127.0.0.1:3000", chaves_amb)
                self.assertNotIn("deliberacao:estudar_antes", chaves_amb)

                # Leitura de auditoria explícita ainda enxerga meta-decisões
                sinais_audit = mem.ler_sinais_estigmergia(limite=10, incluir_meta_decisoes=True)
                self.assertIn("deliberacao:estudar_antes", [s.chave for s in sinais_audit])

                with MotherMindSoberana(
                    db_gateway=gw,
                    policy_engine=pe,
                    memoria_coletiva=mem,
                    ollama_endpoint=srv.endpoint,
                    modelo="qwen2.5-coder:3b",
                    vigilia_estado_path=self.tmp_dir / "nao_existe.json",
                ) as mm:
                    dec = mm.deliberar_objetivo(
                        "Enumerar servico na porta 3000",
                        alvo="127.0.0.1",
                        portas=(3000,),
                        permitir_estudo_crag=False,
                        forcar_conselho_completo=True,
                        timeout_total_s=60.0,
                    )
                    self.assertEqual(dec.decisao, "EXECUTAR")

                # Prompt enviado à arbitragem NÃO pode conter deliberacao:estudar_antes
                req_arb = srv.requisicoes[-1]
                user_arb = next(m["content"] for m in req_arb["messages"] if m["role"] == "user")
                self.assertNotIn("deliberacao:estudar_antes", user_arb)
                self.assertIn("listen:tcp:127.0.0.1:3000", user_arb)

                # A própria nova deliberação foi gravada como meta_decisao (fora da percepção ambiental)
                sinais_pos_amb = mem.ler_sinais_estigmergia(limite=16)
                self.assertFalse(any(s.chave.startswith("deliberacao:") for s in sinais_pos_amb))
                sinais_meta = mem.ler_sinais_estigmergia(categoria="meta_decisao", incluir_meta_decisoes=True)
                self.assertTrue(any(s.chave == "deliberacao:executar" for s in sinais_meta))
        finally:
            srv.fechar()
            gw.fechar()

    def test_02_etapa0_constrained_decoding_dinamico_murphy_mothermind_e_flag_p_traco(self) -> None:
        """Valida schemas dinâmicos (enum + minItems), fechamento determinístico pós-LLM e `-p-`."""
        # 1) Validação direta dos schemas dinâmicos
        sc_mp = construir_schema_parecer_murphy_dinamico(["h1", "h2"])
        self.assertEqual(sc_mp["properties"]["avaliacoes"]["minItems"], 2)
        self.assertEqual(sc_mp["properties"]["avaliacoes"]["items"]["properties"]["hipotese_id"]["enum"], ["h1", "h2"])

        sc_ny = construir_schema_parecer_nythral_dinamico(["h1", "h2"])
        self.assertEqual(sc_ny["properties"]["planos_execucao"]["minItems"], 1)
        self.assertEqual(sc_ny["properties"]["planos_execucao"]["items"]["properties"]["hipotese_id"]["enum"], ["h1", "h2"])

        sc_mm = construir_schema_arbitragem_mothermind_dinamico(["h1", "h2"], ["nmap", "curl"])
        item_mm = sc_mm["properties"]["acoes_aprovadas"]["items"]["properties"]
        self.assertEqual(item_mm["hipotese_id"]["enum"], ["h1", "h2"])
        self.assertEqual(item_mm["ferramenta"]["enum"], ["nmap", "curl"])

        # 2) Validação mecânica de `-p-`, faixas válidas e rejeição de `-p-3000`
        perm_nmap = {"-sT", "-Pn", "-p", "-T", "-sV", "-n"}
        self.assertTrue(validar_flag_contra_registry("-p-", perm_nmap))
        self.assertTrue(validar_flag_contra_registry("-p1-1024", perm_nmap))
        self.assertTrue(validar_flag_contra_registry("-p80,443", perm_nmap))
        self.assertTrue(validar_flag_contra_registry("-pT:80,U:53", perm_nmap))
        self.assertTrue(validar_flag_contra_registry("-T4", perm_nmap))
        self.assertFalse(validar_flag_contra_registry("-p-3000", perm_nmap))
        self.assertFalse(validar_flag_contra_registry("--flag-inexistente", perm_nmap))

        # 3) Defesa em profundidade via loopback:
        #    - Nythral propõe nmap -p- (aceito sem flags_nao_confirmadas);
        #    - Murphy SLM devolve avaliacoes=[] -> guarda determinística cobre h1 e h2;
        #    - MotherMind SLM tenta copiar ID de memória "dossie:48" -> descartado pela guarda!
        gw = GerenciadorSQLiteWAL(str(self.tmp_dir / "leg_cd.db"))
        pe = PolicyEngine(gw)
        pe.criar_regra(
            nome="allow_cd_3000",
            efeito=EfeitoPolitica.ALLOW,
            escopo_alvos=["127.0.0.1"],
            portas=[3000],
            ferramentas=["nmap", "curl"],
        )
        harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
        harness.registrar_ferramenta("nmap", "/usr/bin/nmap", usar_help=False)
        with gw.transacao_escrita() as conn:
            conn.execute(
                "UPDATE tool_registry SET flags_descobertas_json = ? WHERE nome = 'nmap'",
                (json.dumps(["-sT", "-Pn", "-p", "-T", "-sV"]),),
            )
        srv = _ServidorOllamaLoopbackOnda3(
            [
                # Yuki
                {
                    "hipoteses_priorizadas": [
                        {
                            "id": "h1",
                            "descricao": "Varredura completa de portas com nmap -p-",
                            "dominio": "rede_tcp",
                            "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                            "ganho_epistemico_esperado": "ALTO",
                            "tatica_ou_skill_ref": "nmap",
                        },
                        {
                            "id": "h2",
                            "descricao": "Inspecao HTTP em 127.0.0.1:3000",
                            "dominio": "aplicacao_web",
                            "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                            "ganho_epistemico_esperado": "MEDIO",
                            "tatica_ou_skill_ref": "curl",
                        },
                    ],
                    "lacunas_estudo": [],
                    "recomendar_pivoteamento": False,
                    "racional": "Duas hipoteses complementares.",
                },
                # Nythral (usa -p- em h1)
                {
                    "planos_execucao": [
                        {
                            "hipotese_id": "h1",
                            "ferramenta": "nmap",
                            "argumentos_estruturados": ["-sT", "-p-", "127.0.0.1"],
                            "skill_voyager_ref": "",
                            "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                            "criterio_verificacao_campo": "Portas abertas identificadas",
                        },
                        {
                            "hipotese_id": "h2",
                            "ferramenta": "curl",
                            "argumentos_estruturados": ["-I", "http://127.0.0.1:3000"],
                            "skill_voyager_ref": "",
                            "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                            "criterio_verificacao_campo": "Headers HTTP coletados",
                        },
                    ],
                    "flags_evitar": [],
                    "lacunas_sintaxe": [],
                    "racional": "Usar nmap -p- e curl -I.",
                },
                # Murphy devolve lista vazia (simulando falha do qwen3:4b sem minItems)
                {"avaliacoes": [], "alerta_global": ""},
                # MotherMind tenta injetar ID de memória "dossie:48" + ID válido "h1"
                {
                    "decisao": "EXECUTAR",
                    "acoes_aprovadas": [
                        {
                            "hipotese_id": "dossie:48",
                            "ferramenta": "curl",
                            "argumentos": ["http://127.0.0.1:3000/static/app.js"],
                            "alvo": "127.0.0.1:3000",
                            "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                            "perfil_opsec": "NORMAL",
                            "delay_s": 0.0,
                            "criterio_evidencia": "HTTP 200",
                        },
                        {
                            "hipotese_id": "h1",
                            "ferramenta": "nmap",
                            "argumentos": ["-sT", "-p-", "127.0.0.1"],
                            "alvo": "127.0.0.1:3000",
                            "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                            "perfil_opsec": "NORMAL",
                            "delay_s": 0.0,
                            "criterio_evidencia": "Portas abertas",
                        },
                    ],
                    "conflitos_arbitrados": [],
                    "temas_estudo_crag": [],
                    "requer_escalacao_envelope": False,
                    "justificativa_escalacao": "",
                    "racional": "Arbitragem de teste.",
                },
            ]
        )
        try:
            with MemoriaColetiva(self.tmp_dir / "cortex_cd.db") as mem:
                with MotherMindSoberana(
                    db_gateway=gw,
                    policy_engine=pe,
                    memoria_coletiva=mem,
                    terminal_harness=harness,
                    ollama_endpoint=srv.endpoint,
                    modelo="qwen2.5-coder:3b",
                    vigilia_estado_path=self.tmp_dir / "sem_vig.json",
                ) as mm:
                    dec = mm.deliberar_objetivo(
                        "Mapear servicos TCP e HTTP",
                        alvo="127.0.0.1",
                        portas=(3000,),
                        permitir_estudo_crag=False,
                        forcar_conselho_completo=True,
                    )

            # Confirma que os schemas enviados ao /api/chat continham enum e minItems
            req_murphy = srv.requisicoes[2]
            fmt_mp = req_murphy["format"]
            self.assertEqual(fmt_mp["properties"]["avaliacoes"]["minItems"], 2)
            self.assertEqual(fmt_mp["properties"]["avaliacoes"]["items"]["properties"]["hipotese_id"]["enum"], ["h1", "h2"])

            req_mm = srv.requisicoes[3]
            fmt_mm = req_mm["format"]
            self.assertEqual(fmt_mm["properties"]["acoes_aprovadas"]["items"]["properties"]["hipotese_id"]["enum"], ["h1", "h2"])

            # Confirma que -p- passou limpo na validação mecânica da Nythral
            val_h1 = next(v for v in dec.conselho.parecer_nythral.validacao_mecanica_flags if v["hipotese_id"] == "h1")
            self.assertEqual(val_h1["flags_nao_confirmadas"], [])

            # Confirma que Murphy cobriu h1 e h2 deterministicamente mesmo com resposta vazia do SLM
            av_ids = [a["hipotese_id"] for a in dec.conselho.parecer_murphy.avaliacoes]
            self.assertEqual(av_ids, ["h1", "h2"])
            self.assertTrue(all(a.get("sintetizado_guarda_cobertura") for a in dec.conselho.parecer_murphy.avaliacoes))

            # Confirma que "dossie:48" foi descartado e apenas "h1" permaneceu nas ações aprovadas
            self.assertEqual([a["hipotese_id"] for a in dec.acoes_aprovadas], ["h1"])
            self.assertTrue(any("dossie:48" in c.get("divergencia", "") for c in dec.conflitos_arbitrados))
        finally:
            srv.fechar()
            gw.fechar()

    def test_03_genoma_funcional_altera_fenotipo_em_campo(self) -> None:
        """Comprova que mudar o GenomaOperacionalSpore muda objetivamente argv, anticorpos e cadência em campo."""
        script_cli = _criar_script_cli_sonda_real(self.tmp_dir)
        gw = GerenciadorSQLiteWAL(str(self.tmp_dir / "gen_fen.db"))
        pe = PolicyEngine(gw)
        pe.criar_regra(
            nome="allow_sonda_o3",
            efeito=EfeitoPolitica.ALLOW,
            escopo_alvos=["127.0.0.1"],
            portas=[3000],
            ferramentas=["sonda_lab_o3"],
        )
        harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
        harness.registrar_ferramenta(
            nome="sonda_lab_o3",
            binario=sys.executable,
            usar_help=True,
            prefixo_args=(str(script_cli),),
        )
        try:
            with MemoriaColetiva(self.tmp_dir / "cortex_fen.db") as mem:
                exec_unif = ExecutorUnificadoSpore(
                    registro=RegistroExecutoresSpore(),
                    policy_engine=pe,
                    motor_evolutivo=MotorEvolutivoGenoma(memoria_coletiva=mem),
                    memoria_coletiva=mem,
                    fabrica_resultado_cli=DespachanteSporesMissao._fabrica_resultado_cli_unificado,
                )
                envelope = EnvelopeMandatoMissao(
                    alvos_autorizados=("127.0.0.1",),
                    portas_autorizadas=(3000,),
                    castas_autorizadas=(CastaSporeMissao.SPORE_CLI_RECON,),
                )
                tarefa = TarefaSporePlanejada(
                    tarefa_id="T_GEN",
                    objetivo_id="OBJ1",
                    casta_spore=CastaSporeMissao.SPORE_CLI_RECON,
                    hipotese="Validar influencia fenotipica do genoma.",
                    alvo_recurso="127.0.0.1",
                    porta=3000,
                    ferramenta_ou_modo="sonda_lab_o3",
                    parametros={
                        "argv": [
                            sys.executable,
                            str(script_cli),
                            "--host",
                            "127.0.0.1",
                            "--porta",
                            "3000",
                            "--flag-obsoleta",
                        ]
                    },
                    orcamento=OrcamentoTarefa(timeout_s=10.0, max_passos=2),
                    criterio_evidencia="JSON valido da sonda CLI.",
                )

                # Genoma A: modo rapido, sem delay, sem anticorpo -> entra em reparo CLI
                gen_a = GenomaOperacionalSpore(
                    genoma_id="gen_a_fen",
                    linhagem_id="lin_fen",
                    geracao=1,
                    dominio_nicho="rede_tcp",
                    ferramentas_habilitadas=("sonda_lab_o3",),
                    parametros_por_ferramenta={"sonda_lab_o3": ("--modo", "rapido")},
                    delay_entre_acoes_s=0.0,
                    anticorpos_flags_banidas={},
                    aprender_flags_ativo=True,
                )
                # Genoma B: modo profundo, delay real 0.12s, anticorpo já banindo --flag-obsoleta ANTES do spawn
                gen_b = GenomaOperacionalSpore(
                    genoma_id="gen_b_fen",
                    linhagem_id="lin_fen",
                    geracao=2,
                    pai_genoma_id="gen_a_fen",
                    dominio_nicho="rede_tcp",
                    ferramentas_habilitadas=("sonda_lab_o3",),
                    parametros_por_ferramenta={"sonda_lab_o3": ("--modo", "profundo")},
                    delay_entre_acoes_s=0.12,
                    anticorpos_flags_banidas={"sonda_lab_o3": ("--flag-obsoleta",)},
                    aprender_flags_ativo=True,
                )

                stop_ev = threading.Event()
                res_a = exec_unif.executar(
                    tarefa=tarefa,
                    genoma=gen_a,
                    postura="RED",
                    envelope_mandato=envelope,
                    contexto_up={},
                    harness=harness,
                    stop_event=stop_ev,
                    prazo_global=time.monotonic() + 20.0,
                    delay_ciclo_s=0.0,
                    memoria_negativa=(),
                    paranoia_atual=0.0,
                    evoluir_genoma=False,
                )
                res_b = exec_unif.executar(
                    tarefa=tarefa,
                    genoma=gen_b,
                    postura="RED",
                    envelope_mandato=envelope,
                    contexto_up={},
                    harness=harness,
                    stop_event=stop_ev,
                    prazo_global=time.monotonic() + 20.0,
                    delay_ciclo_s=0.0,
                    memoria_negativa=(),
                    paranoia_atual=0.0,
                    evoluir_genoma=False,
                )

                self.assertTrue(res_a.resultado_tarefa.sucesso)
                self.assertTrue(res_b.resultado_tarefa.sucesso)
                # Fenótipo A vs B objetivamente distinto em modo, anticorpo pré-execução e cadência
                out_a = json.loads(res_a.resultado_tarefa.resumo_redigido)
                out_b = json.loads(res_b.resultado_tarefa.resumo_redigido)
                self.assertEqual(out_a["modo"], "rapido")
                self.assertEqual(out_b["modo"], "profundo")
                self.assertIn("--flag-obsoleta", res_b.anticorpos_aplicados)
                self.assertFalse(res_b.reparo_cli_executado)
                self.assertGreaterEqual(res_b.delay_aplicado_s, 0.10)
                self.assertNotEqual(res_a.argv_efetivo, res_b.argv_efetivo)
        finally:
            gw.fechar()

    def test_04_evolucao_wilson_lb_elitismo_e_wilson_ub_anti_cold_start(self) -> None:
        """
        Comprova rigor estatístico:
        1. Wilson Lower Bound (elitismo/ranking): 1/1 (0.2065) NÃO domina 18/20 (0.6990),
           e ruído penaliza proporcionalmente;
        2. Wilson Upper Bound (seleção para despacho — Auer et al., 2002; Wilson, 1927):
           geração filha `gen+1` (n=0, W_UB=1.0) É selecionada para teste em campo; após
           3 falhas reais (0/3), W_UB cai abaixo da elite comprovada e o despacho retorna à elite.
        """
        f_1_1 = calcular_fitness_wilson_genoma(1, 1, ruido_medio=0.0)
        f_18_20 = calcular_fitness_wilson_genoma(18, 20, ruido_medio=0.0)
        f_18_20_ruido = calcular_fitness_wilson_genoma(18, 20, ruido_medio=0.80)
        self.assertLess(f_1_1, 0.25)
        self.assertGreater(f_18_20, 0.65)
        self.assertGreater(f_18_20, f_1_1)
        self.assertLess(f_18_20_ruido, f_18_20)

        ub_0_0 = calcular_score_selecao_ucb_wilson(0, 0, ruido_medio=0.0)
        ub_18_20 = calcular_score_selecao_ucb_wilson(18, 20, ruido_medio=0.0)
        ub_0_3 = calcular_score_selecao_ucb_wilson(0, 3, ruido_medio=0.50)
        self.assertEqual(ub_0_0, 1.0)
        self.assertGreater(ub_0_0, ub_18_20)
        self.assertLess(ub_0_3, ub_18_20)

        with MemoriaColetiva(self.tmp_dir / "cortex_evol.db") as mem:
            motor = MotorEvolutivoGenoma(memoria_coletiva=mem)
            # Persiste linhagem elite comprovada (18/20) e linhagem amostra pequena (1/1)
            elite = GenomaOperacionalSpore(
                genoma_id="gen_elite_18_20",
                linhagem_id="lin_web",
                geracao=1,
                dominio_nicho="aplicacao_web",
                ferramentas_habilitadas=("curl",),
                usos_linhagem=20,
                sucessos_epistemicos=18,
                fitness_wilson=f_18_20,
                score_selecao_ucb_wilson=ub_18_20,
                ruido_medio=0.0,
            )
            peq = GenomaOperacionalSpore(
                genoma_id="gen_peq_1_1",
                linhagem_id="lin_web_b",
                geracao=1,
                dominio_nicho="aplicacao_web",
                ferramentas_habilitadas=("curl",),
                usos_linhagem=1,
                sucessos_epistemicos=1,
                fitness_wilson=f_1_1,
                score_selecao_ucb_wilson=calcular_score_selecao_ucb_wilson(1, 1, 0.0),
                ruido_medio=0.0,
            )
            motor._persistir_linhagem(elite)
            motor._persistir_linhagem(peq)

            # Ranking consolidado / elitismo escolhe 18/20 (Wilson LB)
            top_elite = motor.obter_elite_consolidada("aplicacao_web")
            self.assertIsNotNone(top_elite)
            self.assertEqual(top_elite.genoma_id, "gen_elite_18_20")

            # Mutação dirigida gera gen+1 (geracao=2, n=0, W_UB=1.0) com anticorpo e OPSEC endurecido
            _, filho = motor.registrar_desfecho_e_evoluir(
                elite,
                ferramenta_executada="curl",
                ganho_epistemico_real=True,
                teve_prova_sha256=True,
                ruido_observado=0.60,
                flags_banidas_aprendidas=("--flag-ruim-o3",),
                args_corrigidos=("-s", "-I"),
                skill_voyager_promovida="cli_curl_aplicacao_web",
            )
            self.assertIsNotNone(filho)
            assert filho is not None
            self.assertEqual(filho.geracao, 2)
            self.assertEqual(filho.pai_genoma_id, "gen_elite_18_20")
            self.assertIn("--flag-ruim-o3", filho.anticorpos_flags_banidas.get("curl", ()))
            self.assertIn("cli_curl_aplicacao_web", filho.skills_voyager_herdadas)
            self.assertEqual(filho.perfil_opsec, "CAUTELOSO")
            self.assertEqual(filho.fitness_wilson, 0.0)
            self.assertEqual(filho.score_selecao_ucb_wilson, 1.0)

            # Seleção para despacho (Wilson UB) escolhe o filho recém-mutado (evitando estagnação!)
            sel_campo_1 = motor.selecionar_linhagem_para_campo("aplicacao_web")
            self.assertIsNotNone(sel_campo_1)
            self.assertEqual(sel_campo_1.genoma_id, filho.genoma_id)

            # Mas se gen+1 falhar 3 vezes com ruído em campo (0/3), seu W_UB despenca e o despacho volta à elite!
            cur_f = filho
            for _ in range(3):
                cur_f, _ = motor.registrar_desfecho_e_evoluir(
                    cur_f,
                    ferramenta_executada="curl",
                    ganho_epistemico_real=False,
                    ruido_observado=0.60,
                    mutar_para_proxima_geracao=False,
                )
            self.assertLess(cur_f.score_selecao_ucb_wilson, elite.score_selecao_ucb_wilson)
            sel_campo_2 = motor.selecionar_linhagem_para_campo("aplicacao_web")
            self.assertIsNotNone(sel_campo_2)
            self.assertNotEqual(sel_campo_2.genoma_id, filho.genoma_id)

            # Persistência em Spores_Genoma/spore_<dna8>.json preservando genoma_operacional
            gen_mgr = GerenciadorGenomaSpores(diretorio_base=self.tmp_dir / "spores_gen")
            arq_g = gen_mgr.forjar_arquivo_genoma(
                dna="a1b2c3d4-onda3",
                geracao=filho.geracao,
                casta="batedor",
                alvo="127.0.0.1",
                missao="teste_o3",
                genoma_operacional=filho.to_dict(),
            )
            dados_arq = json.loads(arq_g.read_text(encoding="utf-8"))
            self.assertEqual(dados_arq["genoma_operacional"]["genoma_id"], filho.genoma_id)
            self.assertIn("--flag-ruim-o3", dados_arq["genoma_operacional"]["anticorpos_flags_banidas"]["curl"])

    def test_05_aprendizado_cli_real_tool_learn_memory_e_heranca_gen_mais_1(self) -> None:
        """
        Comprova o ciclo fechado de aprendizado real CLI:
        erro real de flag -> stderr + --help + FTS5 -> tool_learn_memory > 0 ->
        tool_registry.usos > 0 -> promoção Voyager -> herança de anticorpo em gen+1
        (gen+1 filtra a flag ruim ANTES de chamar o subprocesso!).
        """
        script_cli = _criar_script_cli_sonda_real(self.tmp_dir)
        gw = GerenciadorSQLiteWAL(str(self.tmp_dir / "tlm_o3.db"))
        pe = PolicyEngine(gw)
        pe.criar_regra(
            nome="allow_tlm_o3",
            efeito=EfeitoPolitica.ALLOW,
            escopo_alvos=["127.0.0.1"],
            portas=[3000],
            ferramentas=["sonda_lab_o3"],
        )
        harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
        harness.registrar_ferramenta(
            nome="sonda_lab_o3",
            binario=sys.executable,
            usar_help=True,
            prefixo_args=(str(script_cli),),
        )
        try:
            with MemoriaColetiva(self.tmp_dir / "cortex_tlm.db") as mem:
                # Indexa manual na Onda 1 para comprovar consulta FTS5 no reparo
                mem.registrar_card_semantico(
                    titulo="Manual sonda_lab_o3",
                    dominio="ferramenta_cli",
                    subtipo="help",
                    fonte="help:sonda_lab_o3",
                    resumo_tecnico="Opcoes validas: --host, --porta, --modo {rapido,profundo}.",
                    comandos=("sonda_lab_o3 --host 127.0.0.1 --porta 3000 --modo rapido",),
                )
                motor = MotorEvolutivoGenoma(memoria_coletiva=mem)
                exec_unif = ExecutorUnificadoSpore(
                    registro=RegistroExecutoresSpore(),
                    policy_engine=pe,
                    motor_evolutivo=motor,
                    memoria_coletiva=mem,
                    fabrica_resultado_cli=DespachanteSporesMissao._fabrica_resultado_cli_unificado,
                )
                envelope = EnvelopeMandatoMissao(
                    alvos_autorizados=("127.0.0.1",),
                    portas_autorizadas=(3000,),
                    castas_autorizadas=(CastaSporeMissao.SPORE_CLI_RECON,),
                )
                tarefa_err = TarefaSporePlanejada(
                    tarefa_id="T_CLI1",
                    objetivo_id="OBJ1",
                    casta_spore=CastaSporeMissao.SPORE_CLI_RECON,
                    hipotese="Aprender sintaxe real da ferramenta CLI.",
                    alvo_recurso="127.0.0.1",
                    porta=3000,
                    ferramenta_ou_modo="sonda_lab_o3",
                    parametros={
                        "argv": [
                            sys.executable,
                            str(script_cli),
                            "--flag-inexistente-o3",
                            "--host",
                            "127.0.0.1",
                            "--porta",
                            "3000",
                        ]
                    },
                    orcamento=OrcamentoTarefa(timeout_s=10.0, max_passos=3),
                    criterio_evidencia="Retornar JSON estruturado da sonda.",
                )

                # Geração 1: erra na 1ª tentativa, aprende via stderr + --help + FTS5, repara e gera gen+1
                gen1 = motor.forjar_ou_selecionar_para_campo(
                    dominio_nicho="rede_tcp",
                    ferramenta_primaria="sonda_lab_o3",
                    aprender_flags_ativo=True,
                )
                res1 = exec_unif.executar(
                    tarefa=tarefa_err,
                    genoma=gen1,
                    postura="RED",
                    envelope_mandato=envelope,
                    contexto_up={},
                    harness=harness,
                    stop_event=threading.Event(),
                    prazo_global=time.monotonic() + 20.0,
                    delay_ciclo_s=0.0,
                    memoria_negativa=(),
                    paranoia_atual=0.0,
                    evoluir_genoma=True,
                )
                self.assertTrue(res1.resultado_tarefa.sucesso)
                self.assertTrue(res1.reparo_cli_executado)
                self.assertIn("--flag-inexistente-o3", res1.flags_banidas_aprendidas)
                self.assertEqual(len(res1.resultado_tarefa.evidencia_cli_sha256), 64)
                self.assertTrue(bool(res1.skill_voyager_promovida))
                self.assertIsNotNone(res1.genoma_proxima_geracao)
                assert res1.genoma_proxima_geracao is not None
                self.assertEqual(res1.genoma_proxima_geracao.geracao, 2)
                self.assertIn(
                    "--flag-inexistente-o3",
                    res1.genoma_proxima_geracao.anticorpos_flags_banidas.get("sonda_lab_o3", ()),
                )

                # Verifica DB real: tool_learn_memory > 0 e tool_registry.usos > 0, sucessos > 0
                cnt_tlm = int(gw.conexao.execute("SELECT COUNT(*) FROM tool_learn_memory").fetchone()[0])
                usos_tr, suc_tr = gw.conexao.execute(
                    "SELECT usos, sucessos FROM tool_registry WHERE nome = 'sonda_lab_o3'"
                ).fetchone()
                self.assertGreaterEqual(cnt_tlm, 1)
                self.assertGreaterEqual(int(usos_tr), 1)
                self.assertGreaterEqual(int(suc_tr), 1)

                # Verifica promoção real no Portão Voyager e contraste ExpeL
                skills_v = mem.listar_skills_voyager(apenas_verificadas=True, limite=10)
                self.assertTrue(any(sk.nome == res1.skill_voyager_promovida and sk.verificada_em_campo for sk in skills_v))

                # Geração 2 (selecionada automaticamente via Wilson UB!) filtra --flag-inexistente-o3 ANTES do terminal!
                gen2 = motor.forjar_ou_selecionar_para_campo(
                    dominio_nicho="rede_tcp",
                    ferramenta_primaria="sonda_lab_o3",
                    aprender_flags_ativo=True,
                )
                self.assertEqual(gen2.geracao, 2)
                self.assertIn("--flag-inexistente-o3", gen2.anticorpos_flags_banidas.get("sonda_lab_o3", ()))

                res2 = exec_unif.executar(
                    tarefa=tarefa_err,
                    genoma=gen2,
                    postura="RED",
                    envelope_mandato=envelope,
                    contexto_up={},
                    harness=harness,
                    stop_event=threading.Event(),
                    prazo_global=time.monotonic() + 20.0,
                    delay_ciclo_s=0.0,
                    memoria_negativa=(),
                    paranoia_atual=0.0,
                    evoluir_genoma=True,
                )
                self.assertTrue(res2.resultado_tarefa.sucesso)
                self.assertIn("--flag-inexistente-o3", res2.anticorpos_aplicados)
                self.assertFalse(res2.reparo_cli_executado)
        finally:
            gw.fechar()

    def test_06_executor_unificado_sem_esteira_4_castas_pivotagem_e_portao_voyager(self) -> None:
        """
        Audita via AST a remoção do if/elif de 4 castas em `_executor_campo`, testa execução
        real contra HTTP loopback via `curl` (ou CLI local), pivotagem intra-Spore e emissão
        de feromônio `lacuna_conhecimento` em falha persistente.
        """
        # 1) Auditoria AST estrita de `_executor_campo` em Core/despachante_spores_missao.py
        src = (RAIZ_PROJETO / "Core" / "despachante_spores_missao.py").read_text(encoding="utf-8")
        tree = ast.parse(src, filename="Core/despachante_spores_missao.py")
        fn_exec_campo = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "_executor_campo":
                fn_exec_campo = node
                break
        self.assertIsNotNone(fn_exec_campo, "_executor_campo não encontrado.")
        assert fn_exec_campo is not None
        for sub in ast.walk(fn_exec_campo):
            if isinstance(sub, ast.Name) and sub.id == "CastaSporeMissao":
                self.fail("_executor_campo não pode mais rotear via CastaSporeMissao (esteira de 4 castas).")

        # 2) Execução real + pivotagem + emissão de lacuna CRAG
        srv_web = _ServidorHTTPLoopbackAlvo()
        script_ok = _criar_script_cli_sonda_real(self.tmp_dir, "ferr_alt_ok.py")
        gw = GerenciadorSQLiteWAL(str(self.tmp_dir / "unif_o3.db"))
        pe = PolicyEngine(gw)
        pe.criar_regra(
            nome="allow_unif_o3",
            efeito=EfeitoPolitica.ALLOW,
            escopo_alvos=["127.0.0.1"],
            portas=[srv_web.porta],
            ferramentas=["curl", "ferr_inexistente_o3", "ferr_alt_ok"],
        )
        harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
        harness.registrar_ferramenta(
            nome="ferr_alt_ok",
            binario=sys.executable,
            usar_help=True,
            prefixo_args=(str(script_ok),),
        )
        try:
            with MemoriaColetiva(self.tmp_dir / "cortex_unif.db") as mem:
                motor = MotorEvolutivoGenoma(memoria_coletiva=mem)
                exec_unif = ExecutorUnificadoSpore(
                    registro=RegistroExecutoresSpore(),
                    policy_engine=pe,
                    motor_evolutivo=motor,
                    memoria_coletiva=mem,
                    fabrica_resultado_cli=DespachanteSporesMissao._fabrica_resultado_cli_unificado,
                )
                envelope = EnvelopeMandatoMissao(
                    alvos_autorizados=("127.0.0.1",),
                    portas_autorizadas=(srv_web.porta,),
                    castas_autorizadas=(CastaSporeMissao.SPORE_CLI_RECON,),
                )

                # (a) Adaptador direto de DecisaoMotherMind -> TarefaSporePlanejada + execução real via curl
                dec_mm_obj = type(
                    "DecisaoSimples",
                    (),
                    {
                        "acoes_aprovadas": (
                            {
                                "hipotese_id": "h1",
                                "ferramenta": "curl",
                                "argumentos": ["-sS", f"http://127.0.0.1:{srv_web.porta}/status"],
                                "alvo": f"127.0.0.1:{srv_web.porta}",
                                "perfil_opsec": "NORMAL",
                                "delay_s": 0.0,
                                "criterio_evidencia": "JSON lab_onda3",
                            },
                        )
                    },
                )()
                tarefas_mm = construir_tarefas_de_decisao_mothermind(dec_mm_obj)
                self.assertEqual(len(tarefas_mm), 1)
                self.assertEqual(tarefas_mm[0].ferramenta_ou_modo, "curl")

                gen_web = motor.forjar_ou_selecionar_para_campo(
                    dominio_nicho="aplicacao_web",
                    ferramenta_primaria="curl",
                    aprender_flags_ativo=True,
                )
                res_curl = exec_unif.executar(
                    tarefa=tarefas_mm[0],
                    genoma=gen_web,
                    postura="RED",
                    envelope_mandato=envelope,
                    contexto_up={},
                    harness=harness,
                    stop_event=threading.Event(),
                    prazo_global=time.monotonic() + 15.0,
                    delay_ciclo_s=0.0,
                    memoria_negativa=(),
                    paranoia_atual=0.0,
                )
                self.assertTrue(res_curl.resultado_tarefa.sucesso)
                self.assertIn("lab_onda3", res_curl.resultado_tarefa.resumo_redigido)
                self.assertEqual(len(res_curl.resultado_tarefa.evidencia_cli_sha256), 64)
                self.assertTrue(bool(res_curl.skill_voyager_promovida))

                # (b) Falha em ferramenta primária com genoma contendo alternativa -> pivota para ferr_alt_ok
                gen_piv = GenomaOperacionalSpore(
                    genoma_id="gen_piv_o3",
                    linhagem_id="lin_piv",
                    geracao=1,
                    dominio_nicho="rede_tcp",
                    ferramentas_habilitadas=("ferr_inexistente_o3", "ferr_alt_ok"),
                    parametros_por_ferramenta={
                        "ferr_alt_ok": ("--host", "127.0.0.1", "--porta", str(srv_web.porta))
                    },
                    preferencia_ferramentas={"ferr_inexistente_o3": 1.0, "ferr_alt_ok": 0.9},
                    limiar_falhas_pivotagem=2,
                    acionar_estudo_ao_falhar=True,
                    aprender_flags_ativo=False,
                )
                t_fail = TarefaSporePlanejada(
                    tarefa_id="T_PIV",
                    objetivo_id="OBJ1",
                    casta_spore=CastaSporeMissao.SPORE_CLI_RECON,
                    hipotese="Testar pivotagem automatica do genoma.",
                    alvo_recurso="127.0.0.1",
                    porta=srv_web.porta,
                    ferramenta_ou_modo="ferr_inexistente_o3",
                    parametros={"argv": ["ferr_inexistente_o3", "127.0.0.1"]},
                    orcamento=OrcamentoTarefa(timeout_s=10.0, max_passos=2),
                )
                res_piv = exec_unif.executar(
                    tarefa=t_fail,
                    genoma=gen_piv,
                    postura="RED",
                    envelope_mandato=envelope,
                    contexto_up={},
                    harness=harness,
                    stop_event=threading.Event(),
                    prazo_global=time.monotonic() + 15.0,
                    delay_ciclo_s=0.0,
                    memoria_negativa=(),
                    paranoia_atual=0.0,
                )
                self.assertEqual(res_piv.pivotou_para, "ferr_alt_ok")
                self.assertTrue(res_piv.resultado_tarefa.sucesso)

                # (c) Falha sem alternativa -> emite feromônio lacuna_conhecimento na estigmergia
                gen_lac = GenomaOperacionalSpore(
                    genoma_id="gen_lac_o3",
                    linhagem_id="lin_lac",
                    geracao=1,
                    dominio_nicho="protocolo_inedito",
                    ferramentas_habilitadas=("ferr_inexistente_o3",),
                    limiar_falhas_pivotagem=1,
                    acionar_estudo_ao_falhar=True,
                    aprender_flags_ativo=False,
                )
                res_lac = exec_unif.executar(
                    tarefa=t_fail,
                    genoma=gen_lac,
                    postura="RED",
                    envelope_mandato=envelope,
                    contexto_up={},
                    harness=harness,
                    stop_event=threading.Event(),
                    prazo_global=time.monotonic() + 15.0,
                    delay_ciclo_s=0.0,
                    memoria_negativa=(),
                    paranoia_atual=0.0,
                )
                self.assertFalse(res_lac.resultado_tarefa.sucesso)
                self.assertTrue(res_lac.lacuna_crag_emitida)
                sinais_lac = mem.ler_sinais_estigmergia(categoria="lacuna_conhecimento")
                self.assertTrue(any("ferr_inexistente_o3" in s.chave for s in sinais_lac))
        finally:
            srv_web.fechar()
            gw.fechar()

    def test_07_sentinela_vigilia_estigmergia_passiva_zero_sqlite_no_daemon(self) -> None:
        """
        Comprova integração passiva SentinelaVigilia -> estigmergia_sinais (`hivemind_cortex.db`)
        incluindo limpeza após encerramento de porta/container e zero import de `sqlite3` na Sentinela.
        """
        # 1) AST + subprocesso limpo: Core/sentinela_vigilia.py mantém ZERO import de sqlite3
        src_sv = (RAIZ_PROJETO / "Core" / "sentinela_vigilia.py").read_text(encoding="utf-8")
        tree_sv = ast.parse(src_sv, filename="Core/sentinela_vigilia.py")
        for node in ast.walk(tree_sv):
            if isinstance(node, ast.Import):
                self.assertNotIn("sqlite3", [a.name for a in node.names])
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "sqlite3")

        # 2) Sensor real /proc/net/tcp + AF_UNIX Docker -> sincroniza -> fecha porta/container -> limpa
        estado_p = self.tmp_dir / "vig_estado.json"
        log_p = self.tmp_dir / "vig_eventos.jsonl"
        pid_p = self.tmp_dir / "vig.pid"
        proc_tcp = self.tmp_dir / "proc_tcp"
        proc_tcp6 = self.tmp_dir / "proc_tcp6"
        proc_arp = self.tmp_dir / "proc_arp"
        docker_sock = self.tmp_dir / "docker_o3.sock"

        proc_tcp.write_text(_montar_proc_net_tcp([3000]), encoding="utf-8")
        proc_tcp6.write_text(_montar_proc_net_tcp([]), encoding="utf-8")
        proc_arp.write_text("IP address HW type Flags HW address Mask Device\n", encoding="utf-8")

        containers_box: List[Dict[str, Any]] = [
            {
                "Id": "abc1234567890fedcba",
                "Names": ["/juice-shop-o3"],
                "Image": "bkimminich/juice-shop:latest",
                "State": "running",
                "Status": "Up 5 seconds",
                "Created": 1796532000,
                "Ports": [{"IP": "127.0.0.1", "PrivatePort": 3000, "PublicPort": 3000, "Type": "tcp"}],
            }
        ]

        class _DockerHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                body = json.dumps(containers_box, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv_dk = _ServidorUnixDockerOnda3(str(docker_sock), _DockerHandler)
        t_dk = threading.Thread(target=srv_dk.serve_forever, daemon=True)
        t_dk.start()
        try:
            sent = SentinelaVigilia(
                estado_path=estado_p,
                log_path=log_p,
                pid_path=pid_p,
                proc_net_tcp=proc_tcp,
                proc_net_tcp6=proc_tcp6,
                proc_net_arp=proc_arp,
                docker_sock=docker_sock,
                hidratar_estado_anterior=False,
            )
            snap1 = sent.ciclo_unico()
            proj1 = projetar_sinais_ambientais_vigilia(snap1)
            self.assertTrue(any(s["chave"] == "listen:tcp:127.0.0.1:3000" for s in proj1))
            self.assertTrue(any(s["chave"] == "container:juice-shop-o3" for s in proj1))

            with MemoriaColetiva(self.tmp_dir / "cortex_vig.db") as mem:
                res_s1 = mem.sincronizar_estigmergia_vigilia(estado_path=estado_p)
                self.assertTrue(res_s1["sincronizado"])
                self.assertGreaterEqual(res_s1["emitidos"], 2)

                sinais1 = mem.ler_sinais_estigmergia(escopo="ambiente:local")
                chaves1 = {s.chave for s in sinais1}
                self.assertIn("listen:tcp:127.0.0.1:3000", chaves1)
                self.assertIn("container:juice-shop-o3", chaves1)

                # Encerra porta 3000 e container -> novo ciclo -> sincronização remove sinais obsoletos
                proc_tcp.write_text(_montar_proc_net_tcp([]), encoding="utf-8")
                containers_box.clear()
                sent.ciclo_unico()
                res_s2 = mem.sincronizar_estigmergia_vigilia(estado_path=estado_p)
                self.assertTrue(res_s2["sincronizado"])
                self.assertGreaterEqual(res_s2["removidos"], 2)

                sinais2 = mem.ler_sinais_estigmergia(escopo="ambiente:local")
                chaves2 = {s.chave for s in sinais2}
                self.assertNotIn("listen:tcp:127.0.0.1:3000", chaves2)
                self.assertNotIn("container:juice-shop-o3", chaves2)
        finally:
            srv_dk.shutdown()
            srv_dk.server_close()
            t_dk.join(timeout=2.0)

    def test_08_cli_genoma_vigilia_e_invariantes_onda3(self) -> None:
        """Valida CLI `main.py genoma linhagens --json`, `vigilia ciclo --cortex-db` e invariantes globais."""
        cortex_p = self.tmp_dir / "cortex_cli_o3.db"
        estado_p = self.tmp_dir / "vig_cli_o3.json"
        log_p = self.tmp_dir / "vig_cli_o3.jsonl"
        pid_p = self.tmp_dir / "vig_cli_o3.pid"

        with MemoriaColetiva(cortex_p) as mem:
            motor = MotorEvolutivoGenoma(memoria_coletiva=mem)
            g1 = motor.forjar_ou_selecionar_para_campo(
                dominio_nicho="rede_tcp",
                ferramenta_primaria="nmap",
            )
            motor.registrar_desfecho_e_evoluir(
                g1,
                ferramenta_executada="nmap",
                ganho_epistemico_real=True,
                teve_prova_sha256=True,
                flags_banidas_aprendidas=("--invalida-o3",),
            )

        # 1) main.py genoma linhagens --cortex-db ... --json
        buf_g = io.StringIO()
        with redirect_stdout(buf_g):
            rc_g = cli_main.main(
                ["genoma", "linhagens", "--cortex-db", str(cortex_p), "--nicho", "rede_tcp", "--json"]
            )
        self.assertEqual(rc_g, 0)
        obj_g = json.loads(buf_g.getvalue())
        self.assertTrue(obj_g["ok"])
        self.assertGreaterEqual(obj_g["total"], 2)
        self.assertTrue(any(int(l["geracao"]) == 2 for l in obj_g["linhagens"]))
        self.assertTrue(all("fitness_wilson" in l and "score_selecao_ucb_wilson" in l for l in obj_g["linhagens"]))

        # 2) main.py vigilia ciclo --cortex-db ... --json sincroniza em hivemind_cortex.db isolado
        buf_v = io.StringIO()
        with redirect_stdout(buf_v):
            rc_v = cli_main.main(
                [
                    "vigilia",
                    "ciclo",
                    "--estado-path",
                    str(estado_p),
                    "--log-path",
                    str(log_p),
                    "--pid-path",
                    str(pid_p),
                    "--cortex-db",
                    str(cortex_p),
                    "--json",
                ]
            )
        self.assertEqual(rc_v, 0)
        obj_v = json.loads(buf_v.getvalue())
        self.assertIn("estigmergia_sync", obj_v)
        self.assertTrue(obj_v["estigmergia_sync"]["sincronizado"])

        # 3) Invariante SHA-256 do system prompt canônico
        sp = ProcessadorSoberanoMotherMind._construir_system_prompt_react("RED")
        self.assertEqual(
            hashlib.sha256(sp.encode("utf-8")).hexdigest(),
            "2d20aa393ec87176ae63ab3135b63d7a4e444f3f1570c22dd4d65a776dcbd2e4",
        )


if __name__ == "__main__":
    unittest.main()
