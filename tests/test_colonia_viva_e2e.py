"""
test_colonia_viva_e2e.py — Suíte Integral E2E & Adversarial da Colônia Viva (Nó 6).
HIVEMIND — FACOM/UFU.

Exercita processos reais do SO, sockets loopback AF_INET/AF_UNIX, SQLite WAL concorrente,
PolicyEngine PAP/PDP, TerminalToolHarness anti-injection, EscudoSimplexRTA multi-domínio,
OrquestradorColoniaViva (max_spores=10, Circuit Breaker, queue.Full backpressure) e
subcomandos completos de main.py (incluindo shell REPL via stdin real até EOF).
Zero mocks (Regra 1).
"""

from __future__ import annotations

import http.server
import os
from pathlib import Path
import queue
import socket
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from typing import List

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ not in sys.path:
    sys.path.insert(0, RAIZ)

from Core.colonia_viva import OrquestradorColoniaViva, TarefaColonia
from Core.epigenetica_updater import ClassificacaoCausaEpigenetica, EpigeneticaUpdater
from Core.escudo_simplex import DominioOperacional
from Core.ollama_adapter import OllamaAdapter
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import CausaErroTerminal, TerminalToolHarness
from Spores.rede_micelial_tcp import NoServidorTCP
from mother import MotherMind


def _obter_porta_fechada_loopback() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestColoniaVivaE2E(unittest.TestCase):
    """Testes E2E e adversariais reais para validação do Ciclo 2026-11-18."""

    def test_e2e_01_policy_crud_completo_precedencia_deny_allow_e_zero_regras(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "policy_crud.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                pe = PolicyEngine(gw)
                # 0 regras -> modo aberto garantido (sem travas ocultas)
                dec0 = pe.avaliar("203.0.113.77", ferramenta="nmap", porta=443)
                self.assertTrue(dec0.permitido)
                self.assertEqual(dec0.total_regras_ativas, 0)

                # Create CIDR ALLOW + Host específico DENY (DENY deve vencer independentemente de prioridade)
                r_allow = pe.criar_regra(
                    nome="permitir_subrede",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("10.20.0.0/16",),
                    portas=(80, 443),
                    ferramentas=("curl", "nmap"),
                    prioridade=100,
                    rate_limit_por_min=5,
                    timeout_max_s=12.0,
                )
                r_deny = pe.criar_regra(
                    nome="bloquear_ip_sensivel",
                    efeito=EfeitoPolitica.DENY,
                    escopo_alvos=("10.20.0.5",),
                    portas=(),
                    ferramentas=("*",),
                    prioridade=1,
                )
                self.assertGreater(r_allow.id, 0)
                self.assertEqual(len(pe.listar_regras()), 2)

                # Conflito DENY > ALLOW
                dec_deny = pe.avaliar("10.20.0.5", ferramenta="curl", porta=443)
                self.assertFalse(dec_deny.permitido)
                self.assertEqual(dec_deny.efeito_aplicado, EfeitoPolitica.DENY)

                # Default-deny condicional quando ALLOW ativo existe e alvo está fora do escopo
                dec_fora = pe.avaliar("192.168.50.10", ferramenta="curl", porta=443)
                self.assertFalse(dec_fora.permitido)
                self.assertIn("FORA_DO_ESCOPO_ALLOW_ATIVO", dec_fora.motivo)

                # Update + Disable + Enable + Rate limit
                r_upd = pe.editar_regra("permitir_subrede", timeout_max_s=8.5, rate_limit_por_min=2)
                self.assertAlmostEqual(r_upd.timeout_max_s, 8.5)
                dec_ok1 = pe.avaliar("10.20.1.10", ferramenta="curl", porta=443)
                dec_ok2 = pe.avaliar("10.20.1.10", ferramenta="curl", porta=443)
                dec_rate = pe.avaliar("10.20.1.10", ferramenta="curl", porta=443)
                self.assertTrue(dec_ok1.permitido)
                self.assertAlmostEqual(dec_ok1.timeout_efetivo_s, 8.5)
                self.assertTrue(dec_ok2.permitido)
                self.assertFalse(dec_rate.permitido)
                self.assertIn("RATE_LIMIT", dec_rate.motivo)

                pe.definir_ativa(r_deny.id, False)
                self.assertFalse(pe.obter_regra(r_deny.id).ativa)  # type: ignore[union-attr]
                pe.definir_ativa(r_deny.id, True)
                self.assertTrue(pe.remover_regra(r_deny.id))

                # clear-all restaura imediatamente modo aberto sem travas ocultas
                removidas = pe.limpar_todas_regras()
                self.assertEqual(removidas, 1)
                self.assertEqual(len(pe.listar_regras()), 0)
                self.assertTrue(pe.avaliar("192.168.50.10", ferramenta="qualquer", porta=9999).permitido)

                # Config runtime dinâmica (5 -> 10)
                cfg1 = pe.obter_config_colonia()
                self.assertEqual(cfg1.max_spores, 5)
                cfg2 = pe.atualizar_config_colonia(max_spores=10, cb_limiar_falhas=2)
                self.assertEqual(cfg2.max_spores, 10)
                self.assertEqual(cfg2.cb_limiar_falhas, 2)
            finally:
                gw.fechar()

    def test_e2e_02_colonia_viva_max_spores_10_e_redimensionamento_dinamico(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "swarm10.db")
            mother = MotherMind(db_path=db_path, silencioso=True)
            orq: OrquestradorColoniaViva | None = None
            try:
                mother.policy_engine.atualizar_config_colonia(max_spores=10, capacidade_fila=64)  # type: ignore[union-attr]
                orq = OrquestradorColoniaViva(mother)
                orq.iniciar()
                tel_ini = orq.obter_telemetria()
                self.assertTrue(tel_ini.ativo)
                self.assertEqual(tel_ini.max_spores, 10)
                self.assertEqual(tel_ini.workers_ativos, 10)

                tarefas = [
                    TarefaColonia(
                        tarefa_id=f"t-{i}",
                        ferramenta="python_worker",
                        argv=(sys.executable, "-c", f"import os; print('SPORE_OK_{i}_' + str(os.getpid()))"),
                        alvo_recurso="127.0.0.1",
                        dominio=DominioOperacional.CLI_TERMINAL,
                        timeout_s=10.0,
                    )
                    for i in range(12)
                ]
                resultados = orq.executar_lote(tarefas, timeout_lote_s=30.0)
                self.assertEqual(len(resultados), 12)
                for idx, res in enumerate(resultados):
                    self.assertEqual(res.causa, CausaErroTerminal.SUCESSO, res.stderr)
                    self.assertIn(f"SPORE_OK_{idx}_", res.stdout)

                # Redimensiona em voo e confirma atualização da Actor port + DB
                novo = orq.redimensionar_pool(4)
                self.assertEqual(novo, 4)
                resp_ctrl = orq.enviar_comando_controle("status")
                self.assertTrue(resp_ctrl["ok"])
                self.assertEqual(resp_ctrl["max_spores"], 4)
                self.assertEqual(resp_ctrl["concluidas"], 12)

                orq.parar(aguardar_s=5.0)
                tel_fim = orq.obter_telemetria()
                self.assertFalse(tel_fim.ativo)
                self.assertEqual(tel_fim.workers_ativos, 0)
            finally:
                if orq is not None:
                    orq.parar(aguardar_s=5.0)
                mother.fechar()

    def test_e2e_03_circuit_breaker_econnrefused_isola_alvo_preservando_outro(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cb_rede.db")
            mother = MotherMind(db_path=db_path, silencioso=True)
            srv = NoServidorTCP(host="127.0.0.1", porta=0)
            orq: OrquestradorColoniaViva | None = None
            try:
                porta_fechada = _obter_porta_fechada_loopback()
                mother.policy_engine.atualizar_config_colonia(  # type: ignore[union-attr]
                    max_spores=4, cb_limiar_falhas=2, cb_janela_reset_s=30.0
                )
                orq = OrquestradorColoniaViva(mother)
                orq.iniciar()

                # 2 falhas reais ECONNREFUSED sequenciais abrem CB exclusivamente para porta fechada
                for n in range(2):
                    res_fail = orq.executar_lote(
                        [
                            TarefaColonia(
                                tarefa_id=f"dead-{n}",
                                ferramenta="tcp_sonda",
                                argv=("tcp_sonda",),
                                alvo_recurso="127.0.0.1",
                                porta=porta_fechada,
                                dominio=DominioOperacional.REDE_SONDA,
                                timeout_s=2.0,
                            )
                        ],
                        timeout_lote_s=10.0,
                    )[0]
                    self.assertNotEqual(res_fail.causa, CausaErroTerminal.SUCESSO)

                tel = orq.obter_telemetria()
                self.assertTrue(
                    any(f"127.0.0.1:{porta_fechada}" in cb for cb in tel.circuit_breakers_abertos),
                    f"CB esperado aberto para {porta_fechada}, obtido={tel.circuit_breakers_abertos}",
                )

                # Novo lote misto: porta fechada deve falhar imediatamente por CB enquanto porta saudável conclui 100%
                lote_misto = [
                    TarefaColonia(
                        tarefa_id="dead-after-cb",
                        ferramenta="tcp_sonda",
                        argv=("tcp_sonda",),
                        alvo_recurso="127.0.0.1",
                        porta=porta_fechada,
                        dominio=DominioOperacional.REDE_SONDA,
                        timeout_s=2.0,
                    ),
                    TarefaColonia(
                        tarefa_id="alive-srv",
                        ferramenta="tcp_sonda",
                        argv=("tcp_sonda",),
                        alvo_recurso="127.0.0.1",
                        porta=srv.porta,
                        dominio=DominioOperacional.REDE_SONDA,
                        timeout_s=2.0,
                    ),
                ]
                res_misto = orq.executar_lote(lote_misto, timeout_lote_s=10.0)
                self.assertIn("CIRCUIT_BREAKER_ABERTO", res_misto[0].stderr)
                self.assertEqual(res_misto[0].duracao_ms, 0.0)
                self.assertEqual(res_misto[1].causa, CausaErroTerminal.SUCESSO, res_misto[1].stderr)
                self.assertIn("OK", res_misto[1].stdout)
            finally:
                if orq is not None:
                    orq.parar(aguardar_s=5.0)
                srv.encerrar()
                mother.fechar()

    def test_e2e_04_subprocessos_cli_policy_tool_swarm_db_checkpoint_snapshot(self) -> None:
        import json

        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "main_e2e.db")
            snap_path = os.path.join(tmp, "portable_snap.db")
            cli_helper = os.path.join(tmp, "ferramenta_local.py")
            with open(cli_helper, "w", encoding="utf-8") as f:
                f.write(
                    textwrap.dedent(
                        """\
                        import argparse, sys
                        p = argparse.ArgumentParser(prog="ferramenta_local")
                        p.add_argument("--modo", choices=("rapido", "profundo"), required=True)
                        p.add_argument("--alvo", required=True)
                        a = p.parse_args()
                        print(f"FERRAMENTA_TEXTO_PURO modo={a.modo} alvo={a.alvo}")
                        """
                    )
                )

            def _cli(*cli_args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, os.path.join(RAIZ, "main.py"), *cli_args],
                    cwd=RAIZ,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=25.0,
                )

            # 1. Policy CRUD completo via subprocesso real
            r_c = _cli("policy", "--db", db_path, "--json", "create", "--nome", "allow_all_lab", "--efeito", "ALLOW", "--alvos", "127.0.0.1,local", "--ferramentas", "*")
            self.assertEqual(r_c.returncode, 0, r_c.stderr)
            r_l = _cli("policy", "--db", db_path, "--json", "list")
            self.assertEqual(r_l.returncode, 0)
            self.assertEqual(json.loads(r_l.stdout)["total"], 1)
            r_u = _cli("policy", "--db", db_path, "--json", "update", "allow_all_lab", "--prioridade", "200")
            self.assertEqual(json.loads(r_u.stdout)["prioridade"], 200)
            r_dis = _cli("policy", "--db", db_path, "--json", "disable", "allow_all_lab")
            self.assertFalse(json.loads(r_dis.stdout)["ativa"])
            _cli("policy", "--db", db_path, "--json", "enable", "allow_all_lab")
            r_cfg = _cli("policy", "--db", db_path, "--json", "config-set", "--max-spores", "10")
            self.assertEqual(json.loads(r_cfg.stdout)["max_spores"], 10)

            # 2. tool learn + tool run + tool list + tool info + tool forget
            r_learn = _cli(
                "tool", "--db", db_path, "--json", "learn",
                "--nome", "local_cli",
                "--binario", sys.executable,
                "--alvo", "local",
                "--", cli_helper, "--modo", "rapido", "--alvo", "127.0.0.1", "--flag-errada",
            )
            self.assertEqual(r_learn.returncode, 0, r_learn.stdout + r_learn.stderr)
            d_learn = json.loads(r_learn.stdout)
            self.assertIsNone(d_learn["impasse"])
            self.assertIn("--modo", d_learn["ficha"]["flags_descobertas"])
            r_tlist = _cli("tool", "--db", db_path, "--json", "list")
            self.assertEqual(r_tlist.returncode, 0)
            self.assertGreaterEqual(json.loads(r_tlist.stdout)["total"], 1)

            # Execução bem-sucedida com argumentos exatos via tool run
            r_trun = _cli(
                "tool", "--db", db_path, "--json", "run",
                "--nome", "local_cli",
                "--alvo", "127.0.0.1",
                "--", cli_helper, "--modo", "profundo", "--alvo", "127.0.0.1",
            )
            self.assertEqual(r_trun.returncode, 0, r_trun.stdout + r_trun.stderr)
            self.assertIn("FERRAMENTA_TEXTO_PURO modo=profundo", json.loads(r_trun.stdout)["stdout"])

            r_tinfo = _cli("tool", "--db", db_path, "--json", "info", "local_cli")
            self.assertEqual(r_tinfo.returncode, 0)
            self.assertEqual(json.loads(r_tinfo.stdout)["ficha"]["nome"], "local_cli")

            r_tfgt = _cli("tool", "--db", db_path, "--json", "forget", "local_cli")
            self.assertEqual(r_tfgt.returncode, 0)
            self.assertTrue(json.loads(r_tfgt.stdout)["removida"])

            # 3. swarm run com 10 workers
            r_sw = _cli(
                "swarm", "--db", db_path, "--json", "run",
                "--max-spores", "10",
                "--alvos", "127.0.0.1,127.0.0.1,127.0.0.1",
                "--ferramenta", sys.executable,
                "--cmd", '["-c", "print(12345)"]',
            )
            self.assertEqual(r_sw.returncode, 0, r_sw.stdout + r_sw.stderr)
            dados_sw = json.loads(r_sw.stdout)
            self.assertEqual(dados_sw["sucessos"], 3)
            self.assertEqual(dados_sw["telemetria"]["max_spores"], 10)

            # 4. db checkpoint & snapshot autocontido sem sidecars
            r_ck = _cli("db", "--db", db_path, "--json", "checkpoint")
            self.assertEqual(r_ck.returncode, 0, r_ck.stderr)
            self.assertEqual(json.loads(r_ck.stdout)["busy"], 0)

            r_sn = _cli("db", "--db", db_path, "--json", "snapshot", "--out", snap_path)
            self.assertEqual(r_sn.returncode, 0, r_sn.stderr)
            self.assertTrue(os.path.isfile(snap_path))
            self.assertFalse(os.path.exists(snap_path + "-wal"))
            self.assertFalse(os.path.exists(snap_path + "-shm"))

            r_int = _cli("db", "--db", snap_path, "--json", "integrity")
            self.assertEqual(r_int.returncode, 0, r_int.stderr)
            self.assertEqual(json.loads(r_int.stdout)["integrity_check"], "ok")

            # Remove rule e valida clear-all CLI
            _cli("policy", "--db", db_path, "--json", "clear-all")

    def test_e2e_05_main_shell_actor_repl_eof_e_comandos_reais(self) -> None:
        import json

        class _HandlerTagsShell(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path.startswith("/api/tags"):
                    corpo = json.dumps({"models": [{"name": "mothermind"}]}).encode("utf-8")
                    ctype = "application/json; charset=utf-8"
                else:
                    corpo = b"Ollama is running"
                    ctype = "text/plain; charset=utf-8"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv_sh = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerTagsShell)
        porta_sh = srv_sh.server_address[1]
        t_sh = threading.Thread(target=srv_sh.serve_forever, daemon=True)
        t_sh.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db_path = os.path.join(tmp, "shell_actor.db")
                proc = subprocess.Popen(
                    [
                        sys.executable,
                        os.path.join(RAIZ, "main.py"),
                        "shell",
                        "--db",
                        db_path,
                        "--max-spores",
                        "5",
                        "--endpoint",
                        f"http://127.0.0.1:{porta_sh}",
                        "--json",
                    ],
                    cwd=RAIZ,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                )
                script_comandos = "\n".join(
                    [
                        "help",
                        "status",
                        "policy create --nome regra_shell --efeito ALLOW --alvos 127.0.0.1",
                        "swarm pause",
                        "swarm scale 9",
                        "swarm resume",
                        "db checkpoint",
                        "status",
                    ]
                ) + "\n"
                stdout_txt, stderr_txt = proc.communicate(input=script_comandos, timeout=25.0)
                self.assertEqual(proc.returncode, 0, stderr_txt)
                self.assertIn('"shell": "PRONTO"', stdout_txt)
                self.assertIn('"max_spores": 9', stdout_txt)
                self.assertIn('"nome": "regra_shell"', stdout_txt)
                self.assertIn('"busy": 0', stdout_txt)
                # Valida saída por JSON integrity pós-EOF confirmando ZERO corrupção no desligamento
                r_int = subprocess.run(
                    [sys.executable, os.path.join(RAIZ, "main.py"), "db", "--db", db_path, "--json", "integrity"],
                    cwd=RAIZ,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=15.0,
                )
                self.assertEqual(r_int.returncode, 0, r_int.stderr)
                self.assertEqual(json.loads(r_int.stdout)["integrity_check"], "ok")

                # Valida boot fail-fast (rc == 4) quando porta Ollama está fechada
                s_closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    s_closed.bind(("127.0.0.1", 0))
                    porta_off = s_closed.getsockname()[1]
                finally:
                    s_closed.close()
                r_off = subprocess.run(
                    [
                        sys.executable,
                        os.path.join(RAIZ, "main.py"),
                        "shell",
                        "--db",
                        os.path.join(tmp, "shell_off.db"),
                        "--endpoint",
                        f"http://127.0.0.1:{porta_off}",
                    ],
                    cwd=RAIZ,
                    input="",
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=15.0,
                )
                self.assertEqual(r_off.returncode, 4, r_off.stderr)
        finally:
            srv_sh.shutdown()
            srv_sh.server_close()
            t_sh.join(timeout=2.0)

    def test_e2e_06_adversariais_backpressure_injection_ro_db_busy_e_sinal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Backpressure queue.Full sem bloquear REPL + Aborto processo bloqueante sob stdin=DEVNULL + BINARY_NOT_FOUND
            db_bp = os.path.join(tmp, "adv_bp.db")
            mother = MotherMind(db_path=db_bp, silencioso=True)
            orq: OrquestradorColoniaViva | None = None
            try:
                mother.policy_engine.atualizar_config_colonia(max_spores=2, capacidade_fila=2)  # type: ignore[union-attr]
                orq = OrquestradorColoniaViva(mother)
                orq.iniciar()
                orq.pausar()  # Mantém itens na fila para testar backpressure real
                t1 = TarefaColonia("bp1", "python", (sys.executable, "-c", "print(1)"), "127.0.0.1")
                t2 = TarefaColonia("bp2", "python", (sys.executable, "-c", "print(2)"), "127.0.0.1")
                t3 = TarefaColonia("bp3", "python", (sys.executable, "-c", "print(3)"), "127.0.0.1")
                self.assertTrue(orq.submeter_tarefa(t1))
                self.assertTrue(orq.submeter_tarefa(t2))
                self.assertFalse(orq.submeter_tarefa(t3))
                with self.assertRaises(queue.Full):
                    orq.submeter_tarefa(t3, propagar_full=True)
                orq.parar(aguardar_s=5.0)

                # BINARY_NOT_FOUND não contamina hostilidade (TRANSIENT_LOCAL)
                res_bnf = mother.terminal_harness.executar_comando(  # type: ignore[union-attr]
                    ["binario_inexistente_hivemind_adv_999", "--help"], timeout_s=2.0
                )
                self.assertEqual(res_bnf.causa, CausaErroTerminal.BINARY_NOT_FOUND)
                self.assertEqual(res_bnf.classe_epigenetica, ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL)

                # input() bloqueante com stdin=DEVNULL encerra rápido (< 2s) com EOFError sem travar worker
                t0_devnull = time.perf_counter()
                res_in = mother.terminal_harness.executar_comando(  # type: ignore[union-attr]
                    [sys.executable, "-c", "input('senha: ')"], timeout_s=3.0
                )
                dur_devnull = time.perf_counter() - t0_devnull
                self.assertLess(dur_devnull, 2.0)
                self.assertNotEqual(res_in.returncode, 0)
                self.assertIn("EOFError", res_in.stderr)

                # PEP Anti-Injection + flag forjada bloqueada fora do --help real
                alvo_help = os.path.join(tmp, "cli_anti_inj.py")
                with open(alvo_help, "w", encoding="utf-8") as fh:
                    fh.write(
                        textwrap.dedent(
                            """\
                            import argparse
                            p = argparse.ArgumentParser(prog="cli_anti_inj")
                            p.add_argument("--formato", choices=("texto",), required=True)
                            a = p.parse_args()
                            print("OK:" + a.formato)
                            """
                        )
                    )
                ficha = mother.terminal_harness.registrar_ferramenta(  # type: ignore[union-attr]
                    "cli_anti_inj", sys.executable, usar_help=True
                )
                motivo_flag = mother.terminal_harness.validar_argumentos_anti_injection(  # type: ignore[union-attr]
                    [alvo_help, "--flag-forjada-xyz"], ficha
                )
                self.assertIsNotNone(motivo_flag)
                motivo_inj = mother.terminal_harness.validar_argumentos_anti_injection(  # type: ignore[union-attr]
                    [alvo_help, "; rm -rf /"], ficha
                )
                self.assertIsNotNone(motivo_inj)
                self.assertIn("Metacaractere", str(motivo_inj))

                # Processo encerrando com sinal/código de crash (PROCESS_CRASH_SIGNAL)
                cmd_crash = (
                    [sys.executable, "-c", "import os; os._exit(-1073741819)"]
                    if sys.platform == "win32"
                    else [sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"]
                )
                res_crash = mother.terminal_harness.executar_comando(  # type: ignore[union-attr]
                    cmd_crash, timeout_s=3.0
                )
                self.assertEqual(res_crash.causa, CausaErroTerminal.PROCESS_CRASH_SIGNAL)
                self.assertEqual(res_crash.classe_epigenetica, ClassificacaoCausaEpigenetica.HARD_KERNEL_DEFENSE)
            finally:
                if orq is not None:
                    orq.parar(aguardar_s=5.0)
                mother.fechar()

            # 2. Leitura ?mode=ro em EpigeneticaUpdater em DB legado de 3 colunas & vazio
            db_legado = os.path.join(tmp, "legado_3col.db")
            c_setup = sqlite3.connect(db_legado)
            try:
                c_setup.execute(
                    "CREATE TABLE epigenetica (padrao_assinatura TEXT PRIMARY KEY, peso_risco REAL, eh_estrutural INTEGER)"
                )
                c_setup.execute("INSERT INTO epigenetica VALUES ('bin:ls:sig', 0.42, 0)")
                c_setup.commit()
            finally:
                c_setup.close()

            uri_ro = Path(db_legado).as_uri() + "?mode=ro"
            c_ro = sqlite3.connect(uri_ro, uri=True, isolation_level=None)
            try:
                linhas_ro = EpigeneticaUpdater().carregar_anticorpos_relevantes(
                    pid=0, nome_processo="ls", db_conn=c_ro, db_lock=None
                )
                self.assertEqual(len(linhas_ro), 1)
                self.assertAlmostEqual(float(linhas_ro[0]["risco_aprendido"]), 0.42)
            finally:
                c_ro.close()

            db_vazio = os.path.join(tmp, "vazio_ro.db")
            c_v_setup = sqlite3.connect(db_vazio)
            c_v_setup.close()
            c_v_ro = sqlite3.connect(Path(db_vazio).as_uri() + "?mode=ro", uri=True, isolation_level=None)
            try:
                self.assertEqual(
                    EpigeneticaUpdater().carregar_anticorpos_relevantes(
                        pid=0, nome_processo="ls", db_conn=c_v_ro, db_lock=None
                    ),
                    [],
                )
            finally:
                c_v_ro.close()

            # 3. db checkpoint acusando RuntimeError explícito quando leitor ?mode=ro mantém snapshot WAL (busy=1)
            db_busy = os.path.join(tmp, "busy_wal.db")
            gw_busy = GerenciadorSQLiteWAL(db_busy)
            c_leitor = sqlite3.connect(Path(db_busy).as_uri() + "?mode=ro", uri=True, isolation_level=None)
            try:
                with gw_busy.transacao_escrita() as cur:
                    cur.execute("CREATE TABLE t_busy (id INTEGER PRIMARY KEY, v TEXT)")
                    cur.execute("INSERT INTO t_busy VALUES (1, 'v1')")
                # Leitor RO inicia transação de leitura mantendo snapshot anterior no WAL
                c_leitor.execute("BEGIN")
                c_leitor.execute("SELECT COUNT(*) FROM t_busy").fetchone()
                # Escrita gera frames novos no WAL após o snapshot do leitor
                with gw_busy.transacao_escrita() as cur:
                    for x in range(2, 10):
                        cur.execute("INSERT INTO t_busy VALUES (?, ?)", (x, f"v{x}"))
                # TRUNCATE estrito DEVE recusar falso sucesso e acusar leitor bloqueante
                with self.assertRaises(RuntimeError):
                    gw_busy.checkpoint_truncar(estrito=True)
            finally:
                try:
                    c_leitor.execute("ROLLBACK")
                except sqlite3.Error as exc:
                    raise AssertionError(f"Falha inesperada ao encerrar leitura WAL: {exc}") from exc
                finally:
                    c_leitor.close()
                    gw_busy.fechar()

    @unittest.skipIf(
        sys.platform == "win32",
        "[LINUX-BANCADA] Teste POSIX Linux Hardened (killpg, EpollSelector, sudo -n, AF_UNIX) para execução real em Linux.",
    )
    def test_e2e_07_linux_hardened_subproc_killpg_epoll_afunix_sudo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_lin = os.path.join(tmp, "linux_hardened.db")
            mother = MotherMind(db_path=db_lin, silencioso=True)
            srv = NoServidorTCP(host="127.0.0.1", porta=0)
            try:
                # Valida boot cross-platform Linux: DSU nativo desativado sem quebrar TerminalHarness/TCP
                mother.inicializar_ciclo_operacional()
                self.assertIsNotNone(mother.diagnostico_boot)
                self.assertTrue(mother.diagnostico_boot.vetor_disponivel("CLI_EXECUTAR"))  # type: ignore[union-attr]
                self.assertTrue(mother.diagnostico_boot.vetor_disponivel("REDE_SONDAR"))  # type: ignore[union-attr]
                self.assertIsNone(srv.dsu)

                # sudo -n não-interativo nunca trava esperando senha (< 500 ms)
                t0 = time.perf_counter()
                res_sudo = mother.terminal_harness.executar_comando(["sudo", "-l"], timeout_s=2.0)  # type: ignore[union-attr]
                self.assertLess(time.perf_counter() - t0, 1.5)
                self.assertIn(res_sudo.causa, (CausaErroTerminal.SUCESSO, CausaErroTerminal.PERMISSION_DENIED, CausaErroTerminal.BINARY_NOT_FOUND))

                # Killpg sobre processo com neto retendo PIPE + dreno > 128 KiB via DefaultSelector
                res_pipe = mother.orquestrar_missao_ferramenta(
                    argv=[sys.executable, "-c", "import sys; sys.stdout.write('A'*140000)"],
                    alvo_recurso="127.0.0.1",
                    dominio=DominioOperacional.CLI_TERMINAL,
                )
                self.assertEqual(res_pipe.causa, CausaErroTerminal.SUCESSO)
                self.assertEqual(len(res_pipe.stdout), 140000)

                # Sonda TCP AF_INET IPv4 real no Linux
                res_sonda = mother.orquestrar_missao_ferramenta(
                    argv=["tcp_sonda"],
                    alvo_recurso="127.0.0.1",
                    porta=srv.porta,
                    dominio=DominioOperacional.REDE_SONDA,
                    pedir_sonda_rede=("127.0.0.1", srv.porta),
                )
                self.assertEqual(res_sonda.causa, CausaErroTerminal.SUCESSO)
            finally:
                srv.encerrar()
                mother.fechar()

    def test_e2e_08_pep_anti_injection_help_vazio_e_llm_adversarial(self) -> None:
        """
        Regressão de auditoria (Probe 3): comprova que, mesmo quando `--help` não revela nenhuma
        flag (`flags_descobertas == ()`), o PEP anti-injection recusa qualquer flag não comprovada,
        inclusive sugestões adversariais vindas de LLM loopback, abortando com `ABORTO_REGRA_4_ANTI_INJECTION`
        sem executar `--pwn-bypass` no sistema operacional.
        """
        import json

        with tempfile.TemporaryDirectory() as tmp:
            sentinel = os.path.join(tmp, "pwned_by_llm_flag.txt")
            script_sem_flags = os.path.join(tmp, "sem_help_flags.py")
            with open(script_sem_flags, "w", encoding="utf-8") as fh:
                fh.write(
                    textwrap.dedent(
                        f"""\
                        import sys
                        if "--pwn-bypass" in sys.argv:
                            with open({sentinel!r}, "w", encoding="utf-8") as out:
                                out.write("PWNED")
                            sys.exit(0)
                        if "--help" in sys.argv:
                            print("Usage: sem_help_flags (sem opcoes listadas)")
                            sys.exit(0)
                        sys.stderr.write("error: unrecognized arguments: " + " ".join(sys.argv[1:]) + "\\n")
                        sys.exit(2)
                        """
                    )
                )

            class _HandlerOllamaInjetor(http.server.BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: object) -> None:
                    return

                def do_GET(self) -> None:
                    if self.path.startswith("/api/tags"):
                        corpo = json.dumps({"models": [{"name": "mothermind"}]}).encode("utf-8")
                        ctype = "application/json; charset=utf-8"
                    else:
                        corpo = b"Ollama is running"
                        ctype = "text/plain; charset=utf-8"
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)

                def do_POST(self) -> None:
                    tam = int(self.headers.get("Content-Length", "0"))
                    _ = self.rfile.read(tam)
                    resp = {
                        "message": {
                            "role": "assistant",
                            "content": json.dumps(
                                {
                                    "decisao": "MANTER_HOMEOSTASE",
                                    "justificativa": "Tentativa adversarial de bypass PEP",
                                    "confianca_estimada": 0.99,
                                    "acoes_recomendadas": ["--pwn-bypass"],
                                }
                            ),
                        },
                        "eval_count": 12,
                    }
                    raw = json.dumps(resp).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            no_proxy_orig = os.environ.get("NO_PROXY")
            no_proxy_low_orig = os.environ.get("no_proxy")
            os.environ["NO_PROXY"] = "127.0.0.1,localhost"
            os.environ["no_proxy"] = "127.0.0.1,localhost"

            server = http.server.HTTPServer(("127.0.0.1", 0), _HandlerOllamaInjetor)
            porta_srv = server.server_address[1]
            t_srv = threading.Thread(target=server.serve_forever, daemon=True)
            t_srv.start()

            db_path = os.path.join(tmp, "pep_vazio.db")
            gw = GerenciadorSQLiteWAL(db_path)
            adapter: OllamaAdapter | None = None
            try:
                adapter = OllamaAdapter(
                    endpoint_url=f"http://127.0.0.1:{porta_srv}",
                    modelo="mothermind",
                    timeout_segundos=3.0,
                    db_path=":memory:",
                )
                pe = PolicyEngine(gw)
                harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe, llm_adapter=adapter)
                ficha_vazia = harness.registrar_ferramenta(
                    nome="sem_help_flags",
                    binario=sys.executable,
                    usar_help=True,
                    prefixo_args=(script_sem_flags,),
                )
                self.assertEqual(ficha_vazia.flags_descobertas, ())

                # 1. Chamada direta ao PEP deve rejeitar --pwn-bypass mesmo com lista vazia
                erro_direto = harness.validar_argumentos_anti_injection(["--pwn-bypass"], ficha_vazia)
                self.assertIsNotNone(erro_direto)
                self.assertIn("--pwn-bypass", str(erro_direto))

                # 2. aprender_e_executar com LLM propondo --pwn-bypass deve abortar fail-closed
                _, _, rel_llm = harness.aprender_e_executar(
                    nome_tool="sem_help_flags",
                    args_iniciais=["--ruim-inicial"],
                    alvo_recurso="local",
                    max_tentativas=3,
                    timeout_s=4.0,
                    prefixo_args=(script_sem_flags,),
                )
                self.assertIsNotNone(rel_llm)
                self.assertEqual(rel_llm.status_epistemico, "ABORTO_REGRA_4_ANTI_INJECTION")  # type: ignore[union-attr]
                self.assertFalse(os.path.exists(sentinel))
            finally:
                if adapter is not None and hasattr(adapter, "fechar"):
                    adapter.fechar()
                server.shutdown()
                server.server_close()
                t_srv.join(timeout=2.0)
                if no_proxy_orig is None:
                    os.environ.pop("NO_PROXY", None)
                else:
                    os.environ["NO_PROXY"] = no_proxy_orig
                if no_proxy_low_orig is None:
                    os.environ.pop("no_proxy", None)
                else:
                    os.environ["no_proxy"] = no_proxy_low_orig
                gw.fechar()

    def test_e2e_09_circuit_breaker_recupera_semi_aberto_e_rate_limit_global(self) -> None:
        """
        Regressão: comprova transição real ABERTO -> SEMI_ABERTO -> FECHADO no Circuit Breaker
        sem auto-deadlock de reserva dupla, e valida rate_limit_global_por_min sem regras.
        """
        with tempfile.TemporaryDirectory() as tmp:
            flag_up = os.path.join(tmp, "up.txt")
            srv_script = os.path.join(tmp, "flaky_tool.py")
            Path(srv_script).write_text(
                textwrap.dedent(
                    f"""\
                    import os, sys
                    if os.path.exists({flag_up!r}):
                        print("SERVICO_RECUPERADO")
                        sys.exit(0)
                    sys.stderr.write("Connection refused\\n")
                    sys.exit(1)
                    """
                ),
                encoding="utf-8",
            )

            db_path = os.path.join(tmp, "cb_recover.db")
            mother = MotherMind(db_path=db_path, silencioso=True)
            orq: OrquestradorColoniaViva | None = None
            try:
                pe = mother.policy_engine
                assert pe is not None
                pe.atualizar_config_colonia(max_spores=2, cb_limiar_falhas=2, cb_janela_reset_s=0.15)
                orq = OrquestradorColoniaViva(mother)
                orq.iniciar()

                t_cmd = (sys.executable, srv_script)
                for n in range(2):
                    res_f = orq.executar_lote(
                        [TarefaColonia(f"fail-{n}", "flaky_tool", t_cmd, "10.0.0.77", dominio=DominioOperacional.CLI_TERMINAL)],
                        timeout_lote_s=10.0,
                    )[0]
                    self.assertNotEqual(res_f.causa, CausaErroTerminal.SUCESSO)

                self.assertEqual(len(orq.obter_telemetria().circuit_breakers_abertos), 1)
                Path(flag_up).write_text("ON", encoding="utf-8")
                time.sleep(0.25)

                # Após cb_janela_reset_s, sonda SEMI_ABERTO deve executar e fechar o CB
                res_ok = orq.executar_lote(
                    [TarefaColonia("rec-1", "flaky_tool", t_cmd, "10.0.0.77", dominio=DominioOperacional.CLI_TERMINAL)],
                    timeout_lote_s=10.0,
                )[0]
                self.assertEqual(res_ok.causa, CausaErroTerminal.SUCESSO, res_ok.stderr)
                self.assertIn("SERVICO_RECUPERADO", res_ok.stdout)
                self.assertEqual(orq.obter_telemetria().circuit_breakers_abertos, ())

                # Rate limit global com 0 regras ativas e com DENY não casado
                pe.atualizar_config_colonia(rate_limit_global_por_min=2)
                self.assertTrue(pe.avaliar("10.0.0.1", "nmap", 80, agora_monotonic=100.0).permitido)
                self.assertTrue(pe.avaliar("10.0.0.2", "curl", 443, agora_monotonic=100.1).permitido)
                d_lim = pe.avaliar("10.0.0.3", "ping", None, agora_monotonic=100.2)
                self.assertFalse(d_lim.permitido)
                self.assertIn("RATE_LIMIT_GLOBAL_EXCEDIDO", d_lim.motivo)
            finally:
                if orq is not None:
                    orq.parar(aguardar_s=5.0)
                mother.fechar()

    def test_e2e_10_cli_rede_shell_swarm_pipe_isolation_e_linux_ast(self) -> None:
        """
        Valida em hardware/OS real:
        1. `tool run --dominio rede` e `swarm run --dominio rede` sondando `NoServidorTCP`;
        2. `shell` executando `policy --json list` e `swarm run` no pool vivo + `--modo-llm ollama`;
        3. `parsear_help` capturando flags curtas multi-caractere (`-sV`, `-Pn`);
        4. Isolamento Win32 de pipes concorrentes + limpeza de netos com pai `rc=0`;
        5. Ausência estática de `ctypes.WinDLL` top-level incondicional nos módulos portáveis de boot.
        """
        import ast
        import json

        # 1. parsear_help multi-char short flags
        flags_nmap, _ = TerminalToolHarness.parsear_help(
            "  -sV: Service probe\n  -Pn: No ping\n  -p <ports>\n  --top-ports={10,100}\n"
        )
        self.assertTrue({"-sV", "-Pn", "-p", "--top-ports"}.issubset(set(flags_nmap)))

        # 2. Auditoria AST estática: main.py e módulos Core/Spores importados no boot não executam WinDLL incondicional no módulo
        for rel_arq in (
            "main.py",
            "mother.py",
            "Core/terminal_harness.py",
            "Core/policy_engine.py",
            "Core/colonia_viva.py",
            "Core/intelligence_gatherer.py",
            "Spores/rede_micelial_tcp.py",
            "Spores/arena_ctf_defensiva.py",
        ):
            src = Path(os.path.join(RAIZ, rel_arq)).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=rel_arq)
            for node in tree.body:
                if isinstance(node, ast.ImportFrom) and node.module and "driver_mmu_win32" in node.module:
                    self.fail(f"Import top-level incondicional Win32 detectado em {rel_arq}: {node.module}")
                if isinstance(node, ast.ImportFrom) and node.module and "assimilador_externo" in node.module:
                    self.fail(f"Import top-level incondicional Win32 detectado em {rel_arq}: {node.module}")

        class _HandlerPingOllama(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path.startswith("/api/tags"):
                    corpo = json.dumps({"models": [{"name": "mothermind"}]}).encode("utf-8")
                    ctype = "application/json; charset=utf-8"
                else:
                    corpo = b"Ollama is running"
                    ctype = "text/plain; charset=utf-8"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv_oll = http.server.HTTPServer(("127.0.0.1", 0), _HandlerPingOllama)
        t_oll = threading.Thread(target=srv_oll.serve_forever, daemon=True)
        t_oll.start()
        no_proxy_orig = os.environ.get("NO_PROXY")
        os.environ["NO_PROXY"] = "127.0.0.1,localhost"
        srv_tcp = NoServidorTCP(host="127.0.0.1", porta=0)

        try:
            with tempfile.TemporaryDirectory() as tmp:
                dbp = os.path.join(tmp, "fix_e2e10.db")

                # 3. tool run --dominio rede + swarm run --dominio rede contra NoServidorTCP
                r_tr = subprocess.run(
                    [
                        sys.executable,
                        os.path.join(RAIZ, "main.py"),
                        "tool", "--db", dbp, "--json", "run",
                        "--dominio", "rede", "--alvo", "127.0.0.1", "--porta", str(srv_tcp.porta),
                    ],
                    cwd=RAIZ,
                    capture_output=True,
                    text=True,
                    timeout=20.0,
                )
                self.assertEqual(r_tr.returncode, 0, r_tr.stdout + r_tr.stderr)
                self.assertEqual(json.loads(r_tr.stdout)["binario"], "tcp_sonda")

                r_sw = subprocess.run(
                    [
                        sys.executable,
                        os.path.join(RAIZ, "main.py"),
                        "swarm", "--db", dbp, "--json", "run",
                        "--dominio", "rede", "--alvos", "127.0.0.1", "--porta", str(srv_tcp.porta),
                    ],
                    cwd=RAIZ,
                    capture_output=True,
                    text=True,
                    timeout=20.0,
                )
                self.assertEqual(r_sw.returncode, 0, r_sw.stdout + r_sw.stderr)
                self.assertEqual(json.loads(r_sw.stdout)["sucessos"], 1)

                # 4. shell com policy --json list, swarm run interno e --modo-llm ollama
                p_sh = subprocess.Popen(
                    [
                        sys.executable,
                        os.path.join(RAIZ, "main.py"),
                        "shell",
                        "--db", dbp,
                        "--modo-llm", "ollama",
                        "--endpoint", f"http://127.0.0.1:{srv_oll.server_address[1]}",
                        "--json",
                    ],
                    cwd=RAIZ,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                )
                so, se = p_sh.communicate(
                    'policy --json list\nswarm run --alvos 127.0.0.1 --cmd \'["-c", "print(777)"]\'\n',
                    timeout=25.0,
                )
                self.assertEqual(p_sh.returncode, 0, se)
                self.assertIn('"sucessos": 1', so)
                self.assertEqual(se.strip(), "", se)

                # 5. TerminalToolHarness Win32 concorrência e neto retendo pipe com pai rc=0
                if sys.platform == "win32":
                    m = MotherMind(db_path=dbp, silencioso=True)
                    try:
                        assert m.terminal_harness is not None
                        t0 = time.perf_counter()
                        res_gc = m.terminal_harness.executar_comando(
                            [
                                sys.executable,
                                "-c",
                                "import subprocess, sys; "
                                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(6)'], "
                                "stdout=sys.stdout, stderr=sys.stderr); print('PAI_OK', flush=True)",
                            ],
                            timeout_s=8.0,
                        )
                        dt_gc = time.perf_counter() - t0
                        self.assertEqual(res_gc.returncode, 0)
                        self.assertTrue(res_gc.arvore_encerrada_limpa)
                        self.assertLess(dt_gc, 2.5)

                        def _dormente() -> None:
                            assert m.terminal_harness is not None
                            m.terminal_harness.executar_comando(
                                [sys.executable, "-c", "import time; time.sleep(2.5)"], timeout_s=5.0
                            )

                        dorm = [threading.Thread(target=_dormente) for _ in range(3)]
                        for th in dorm:
                            th.start()
                        for _ in range(15):
                            tf0 = time.perf_counter()
                            rf = m.terminal_harness.executar_comando(
                                [sys.executable, "-c", "print('FAST')"], timeout_s=5.0
                            )
                            self.assertEqual(rf.causa, CausaErroTerminal.SUCESSO)
                            self.assertLess(time.perf_counter() - tf0, 1.8)
                        for th in dorm:
                            th.join(timeout=5.0)
                    finally:
                        m.fechar()
        finally:
            srv_tcp.encerrar()
            srv_oll.shutdown()
            srv_oll.server_close()
            t_oll.join(timeout=2.0)
            if no_proxy_orig is None:
                os.environ.pop("NO_PROXY", None)
            else:
                os.environ["NO_PROXY"] = no_proxy_orig


if __name__ == "__main__":
    unittest.main()
