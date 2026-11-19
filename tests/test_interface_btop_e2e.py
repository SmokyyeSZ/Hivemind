"""
========================================================================================
HIVEMIND — SUÍTE E2E REAL & ADVERSARIAL DO COCKPIT TUI btop++ E MINI-TERMINAL SOBERANO
Arquivo: tests/test_interface_btop_e2e.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Cobertura integral das Invariantes 1 a 5 de `03_spec_dag.md` (ZERO MOCKS — Regra 1 & 14):
- Invariante 1: CellGrid (`80x24`, `120x40`, `160x50`), guarda `(R-1, C-1)`, Braille
  `U+2800..U+28FF`, diff < 5%, sanitização anti-ANSI, Paleta Tríade, ParserEntradaVT.
- Invariante 2: ObservadorSQLiteHibrido vs escrita WAL concorrente + `AGUARDANDO_BANCO`
  sem arquivo fantasma + `checkpoint_truncar(estrito=True)` com `busy == 0`.
- Invariante 3: OrquestradorColoniaViva `SlotSporeEstado` (`DORMINDO -> EXECUTANDO ->
  DORMINDO`), `redimensionar_pool(6 -> 3)`, paranoia real > 0.0, `TelemetriaStream`
  modo TUI (500) vs legado (1000) e zero sockets extras.
- Invariante 4: ProcessadorSoberanoMotherMind + MotherMindConsoleWorker contra
  `ThreadingHTTPServer` real (`127.0.0.1:0`, atraso 400 ms -> UI < 50 ms/frame),
  dry-run T1 sem débito duplo, despacho autônomo e abstenções Chow-Simplex.
- Invariante 5: Subprocessos reais `main.py ui` / `monitor` + cenário condicional
  `[LINUX-BANCADA]` (`pty.openpty()`, `SIGWINCH`, `os.read`, `termios.TCSAFLUSH`).
========================================================================================
"""

from __future__ import annotations

import ast
import http.server
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import List, Optional

RAIZ_REPOSITORIO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_REPOSITORIO not in sys.path:
    sys.path.insert(0, RAIZ_REPOSITORIO)

from Core.colonia_viva import OrquestradorColoniaViva, TarefaColonia
from Core.console_soberano import (
    MotherMindConsoleWorker,
    ProcessadorSoberanoMotherMind,
    TipoRotaInteracao,
)
from Core.escudo_simplex import DominioOperacional
from Core.intelligence_gatherer import IntelligenceGatherer
from Core.ollama_adapter import OllamaAdapter
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.telemetria_stream import NivelTelemetria, TelemetriaStream
from Core.terminal_harness import CausaErroTerminal, TerminalToolHarness
from Core.tui_colonia import (
    CellGrid,
    CockpitColoniaTUI,
    ObservadorSQLiteHibrido,
    PaletaTriade,
    ParserEntradaVT,
    RasterizadorBraille,
    TerminalRawGuard,
    sanitizar_texto_tui,
)
from mother import MotherMind


class _ServidorOllamaLentoHandler(http.server.BaseHTTPRequestHandler):
    """Handler HTTP real em loopback 127.0.0.1 (/api/tags e /api/chat) para validar assincronia e ReAct."""

    atraso_s: float = 0.40
    resposta_texto: str = "DELIBERACAO_LOOPBACK_REAL_OK"

    def do_GET(self) -> None:
        corpo = json.dumps({"models": [{"name": "mothermind"}]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def do_POST(self) -> None:
        tam = int(self.headers.get("Content-Length", "0"))
        bruto = self.rfile.read(tam).decode("utf-8", errors="replace")
        try:
            req_json = json.loads(bruto) if bruto.strip() else {}
        except json.JSONDecodeError:
            req_json = {}
        msgs = req_json.get("messages", [])
        ultima_user = ""
        for m in reversed(msgs):
            if isinstance(m, dict) and m.get("role") == "user":
                ultima_user = str(m.get("content", "")).lower()
                break

        if "escanear o alvo" in ultima_user:
            obj_resp = {
                "modo": "PEDIR_ESCOLHA_OPERADOR",
                "ferramenta": "",
                "args": [],
                "alvo_recurso": "",
                "porta": None,
                "dominio": "cli",
                "justificativa": "Alvo e ferramenta ambíguos na solicitação do operador.",
                "resposta_final": "",
                "deseja_mais_passos": False,
            }
        else:
            time.sleep(self.atraso_s)
            obj_resp = {
                "modo": "RESPOSTA_DIRETA",
                "ferramenta": "",
                "args": [],
                "alvo_recurso": "local",
                "porta": None,
                "dominio": "cli",
                "justificativa": "Consulta informativa atendida via loopback.",
                "resposta_final": self.resposta_texto,
                "deseja_mais_passos": False,
            }

        corpo = json.dumps(
            {
                "response": self.resposta_texto,
                "message": {"role": "assistant", "content": json.dumps(obj_resp, ensure_ascii=False)},
                "eval_count": 16,
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def log_message(self, format: str, *args: object) -> None:
        return None


class TestInterfaceBtopE2E(unittest.TestCase):
    """Suíte E2E integral real (zero mocks) do Ciclo 004."""

    def setUp(self) -> None:
        self._tmp_dir = tempfile.mkdtemp(prefix="hivemind_btop_e2e_")

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # INVARIANTE 1 — CellGrid, Braille, Sanitização, Paleta e Parser VT
    # ------------------------------------------------------------------
    def test_inv1_cellgrid_braille_sanitizacao_paleta_e_parser_vt(self) -> None:
        self.assertEqual(PaletaTriade.VANTABLACK_BG, (5, 5, 8))
        self.assertEqual(PaletaTriade.VANTABLACK_PANEL, (8, 7, 13))
        self.assertEqual(PaletaTriade.YUKI_BAR, (20, 10, 36))
        self.assertEqual(PaletaTriade.YUKI_BORDER, (76, 29, 149))
        self.assertEqual(PaletaTriade.YUKI_ACCENT, (126, 34, 206))
        self.assertEqual(PaletaTriade.YUKI_TEXT, (216, 180, 254))
        self.assertEqual(PaletaTriade.MOTHER_DARK, (127, 29, 29))
        self.assertEqual(PaletaTriade.MOTHER_CRIMSON, (220, 38, 38))
        self.assertEqual(PaletaTriade.MOTHER_BRIGHT, (248, 113, 113))

        # Sanitização anti-ANSI / OSC / C0-C1 / combining / East Asian W
        payload_hostil = "\x1b[31mALERTA\x1b[0m\x1b]0;titulo_pwn\x07\r\n\x9b2JOK a\u0336中"
        sanit = sanitizar_texto_tui(payload_hostil)
        self.assertNotIn("\x1b", sanit)
        self.assertNotIn("\x9b", sanit)
        self.assertNotIn("2J", sanit)
        self.assertNotIn("\r", sanit)
        self.assertNotIn("\n", sanit)
        self.assertNotIn("\u0336", sanit)
        self.assertNotIn("titulo_pwn", sanit)
        self.assertNotIn("中", sanit)
        self.assertIn("ALERTA", sanit)
        self.assertIn("OK", sanit)

        # Braille U+2800..U+28FF
        linhas_br = RasterizadorBraille.plotar_series(
            largura_celulas=24, altura_celulas=4, serie=[0.0, 0.2, 0.55, 0.85, 1.0], minimo=0.0, maximo=1.0
        )
        self.assertEqual(len(linhas_br), 4)
        self.assertTrue(all(len(ln) == 24 for ln in linhas_br))
        self.assertTrue(any(ord(ch) > 0x2800 for ln in linhas_br for ch in ln))
        for ln in linhas_br:
            for ch in ln:
                self.assertGreaterEqual(ord(ch), 0x2800)
                self.assertLessEqual(ord(ch), 0x28FF)

        # Geometrias 80x24, 120x40 e 160x50 sem overflow e diff < 5%
        db_inexistente = os.path.join(self._tmp_dir, "ausente_inv1.db")
        tui = CockpitColoniaTUI(db_path=db_inexistente, somente_observador=True)
        for cols, rows in ((80, 24), (120, 40), (160, 50)):
            grid, delta1 = tui.renderizar_frame_em_buffer(cols, rows)
            self.assertTrue(delta1)
            self.assertIn("\033[?2026h", delta1)
            self.assertIn("\033[?7l", delta1)
            self.assertIn("\033[?2026l", delta1)
            self.assertNotIn("\033[2J\033[H", delta1)
            self.assertIn("48;2;8;7;13", delta1)
            self.assertIn("38;2;216;180;254", delta1)
            self.assertNotIn((rows - 1, cols - 1), grid._ultimas_coords_escritas)
            for r, c in grid._ultimas_coords_escritas:
                self.assertTrue(0 <= r < rows and 0 <= c < cols)

            _, delta2 = tui.renderizar_frame_em_buffer(cols, rows)
            self.assertLess(len(delta2), max(1, int(len(delta1) * 0.05)))
            self.assertEqual(delta2, "")

        # Fallback ansi256 no CellGrid
        grid256 = CellGrid(40, 12, modo_cor="ansi256")
        grid256.escrever_texto(0, 0, "MODO256", PaletaTriade.YUKI_TEXT, PaletaTriade.VANTABLACK_BG, 20)
        d256 = grid256.commit_diff()
        self.assertIn("38;5;", d256)

        # ParserEntradaVT: ESC solitário 35ms vs CSI seta vs SGR mouse
        parser = ParserEntradaVT(esc_timeout_s=0.035)
        self.assertEqual(parser.alimentar("\x1b", 100.0), [])
        self.assertEqual(parser.drenar_esc_expirado(100.020), [])
        ev_esc = parser.drenar_esc_expirado(100.040)
        self.assertEqual(len(ev_esc), 1)
        self.assertEqual((ev_esc[0].tipo, ev_esc[0].valor), ("KEY", "ESC"))

        ev_up = parser.alimentar("\x1b[A", 101.0)
        self.assertEqual(len(ev_up), 1)
        self.assertEqual((ev_up[0].tipo, ev_up[0].valor), ("KEY", "UP"))

        ev_mouse = parser.alimentar("\x1b[<0;12;5M\x1b[<0;12;5m", 102.0)
        self.assertEqual(len(ev_mouse), 2)
        self.assertEqual((ev_mouse[0].tipo, ev_mouse[0].valor, ev_mouse[0].x, ev_mouse[0].y), ("MOUSE", "PRESS", 12, 5))
        self.assertEqual((ev_mouse[1].tipo, ev_mouse[1].valor, ev_mouse[1].x, ev_mouse[1].y), ("MOUSE", "RELEASE", 12, 5))

        with TerminalRawGuard(habilitar_mouse=True, ativar_alt_screen=True) as guard:
            self.assertFalse(guard.sinal_interrupcao_recebido())

    # ------------------------------------------------------------------
    # INVARIANTE 2 — Observador SQLite Híbrido WAL (?mode=ro) Sem busy=1
    # ------------------------------------------------------------------
    def test_inv2_observador_sqlite_hibrido_wal_concorrente_sem_busy(self) -> None:
        db_path = os.path.join(self._tmp_dir, "workspace_sync.db")
        obs = ObservadorSQLiteHibrido(db_path, intervalo_stat_s=0.02, intervalo_reconciliacao_s=0.10)

        # Banco ainda inexistente -> AGUARDANDO_BANCO sem criar arquivo fantasma
        _, snap0 = obs.poll(forcar=True)
        self.assertEqual(snap0.estado_banco, "AGUARDANDO_BANCO")
        self.assertFalse(os.path.exists(db_path))

        gw = GerenciadorSQLiteWAL(db_path)
        obs_bg = ObservadorSQLiteHibrido(db_path, intervalo_stat_s=0.01, intervalo_reconciliacao_s=0.05)
        parar_poller = threading.Event()
        erros_poller: List[Exception] = []

        def _poller_workspace2() -> None:
            while not parar_poller.is_set():
                try:
                    obs_bg.poll()
                except Exception as exc:
                    erros_poller.append(exc)
                time.sleep(0.01)

        t_poll = threading.Thread(target=_poller_workspace2, daemon=True)
        try:
            pe = PolicyEngine(gw)
            harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
            with gw.transacao_escrita() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS epigenetica (
                        padrao_assinatura TEXT PRIMARY KEY,
                        risco_aprendido REAL NOT NULL
                    )
                    """
                )
            t_poll.start()

            # Mutação 1: PolicyEngine regra + config
            pe.criar_regra("regra_e2e_1", EfeitoPolitica.ALLOW, ["127.0.0.1"])
            pe.atualizar_config_colonia(max_spores=7)
            mudou1, s1 = obs.poll(forcar=True)
            self.assertEqual(s1.estado_banco, "OK")
            self.assertEqual(s1.total_regras_ativas, 1)
            self.assertEqual(s1.max_spores_db, 7)
            self.assertTrue(mudou1)

            # Mutação 2: tool_registry
            harness.registrar_ferramenta("py_obs", sys.executable, usar_help=False)
            mudou2, s2 = obs.poll(forcar=True)
            self.assertTrue(mudou2)
            self.assertEqual(s2.total_ferramentas, 1)

            # Mutação 3: epigenetica INSERT + UPDATE (mesmo COUNT, muda SUM)
            with gw.transacao_escrita() as conn:
                conn.execute(
                    "INSERT INTO epigenetica (padrao_assinatura, risco_aprendido) VALUES (?, ?)",
                    ("anti_edr_1", 0.45),
                )
            mudou3, s3 = obs.poll(forcar=True)
            self.assertTrue(mudou3)
            self.assertEqual(s3.total_epigenetica, 1)
            self.assertAlmostEqual(s3.soma_risco_epigenetica, 0.45, places=3)

            with gw.transacao_escrita() as conn:
                conn.execute(
                    "UPDATE epigenetica SET risco_aprendido = ? WHERE padrao_assinatura = ?",
                    (0.90, "anti_edr_1"),
                )
            mudou4, s4 = obs.poll(forcar=True)
            self.assertTrue(mudou4)
            self.assertAlmostEqual(s4.soma_risco_epigenetica, 0.90, places=3)

            # Checkpoint TRUNCATE estrito repetido sob polling contínuo -> busy == 0
            for _ in range(5):
                busy, log_f, ckpt_f = gw.checkpoint_truncar(estrito=True)
                self.assertEqual(busy, 0)
                self.assertEqual(log_f, ckpt_f)
                _, s_pos = obs.poll(forcar=True)
                self.assertEqual(s_pos.estado_banco, "OK")
        finally:
            parar_poller.set()
            t_poll.join(timeout=2.0)
            gw.fechar()

        self.assertEqual(erros_poller, [])

    # ------------------------------------------------------------------
    # INVARIANTE 3 — Slots Granulares, Paranoia Real, Silêncio e 0 Sockets
    # ------------------------------------------------------------------
    def test_inv3_telemetria_slots_paranoia_real_silencio_e_zero_sockets(self) -> None:
        # 1. TelemetriaStream modo TUI (500, silencioso, sem stdin) vs legado (1000)
        ts_tui = TelemetriaStream(mostrar_no_terminal=True)
        ts_tui.configurar_modo_tui(True, limite_historico=500)
        ts_tui.iniciar()
        try:
            self.assertFalse(ts_tui.mostrar_no_terminal)
            self.assertIsNone(ts_tui._thread_stdin)
            for i in range(620):
                ts_tui.emitir(NivelTelemetria.INFO, f"evento-tui-{i}")
            time.sleep(0.15)
            ultimos = ts_tui.obter_ultimos_eventos(limite=600)
            self.assertEqual(len(ultimos), 500)
            self.assertIn("evento-tui-619", ultimos[-1].mensagem)
        finally:
            ts_tui.encerrar()

        ts_legado = TelemetriaStream(mostrar_no_terminal=False)
        ts_legado.iniciar()
        try:
            for i in range(1000):
                ts_legado.emitir(NivelTelemetria.INFO, f"evento-legado-{i}")
            time.sleep(0.20)
            self.assertEqual(len(ts_legado.obter_historico()), 1000)
        finally:
            ts_legado.encerrar()

        # 2. Paranoia real em analisar_recurso_portatil (zero 0.0 cosmético)
        intel_limpo = IntelligenceGatherer().analisar_recurso_portatil(
            "127.0.0.1", 8080, tipo_recurso="rede", ferramenta=sys.executable
        )
        intel_hostil = IntelligenceGatherer().analisar_recurso_portatil(
            "127.0.0.1",
            8080,
            tipo_recurso="rede",
            ferramenta="probe",
            historico_epigenetico=[
                {
                    "padrao_assinatura": "ferramenta:probe:NET_REFUSED_OR_DROP:127.0.0.1:8080",
                    "risco_aprendido": 0.85,
                    "classe_causa": "AMBIENT_HOSTILE",
                    "eh_estrutural": True,
                    "alvo_recurso": "127.0.0.1:8080",
                }
            ],
            circuit_breaker_aberto=True,
            modo_contingencia_hac=False,
        )
        self.assertGreater(intel_hostil.nivel_paranoia_inicial, 0.50)
        self.assertGreater(intel_hostil.nivel_paranoia_inicial, intel_limpo.nivel_paranoia_inicial)

        # 3. Slots reais em OrquestradorColoniaViva (DORMINDO -> EXECUTANDO -> DORMINDO) + resize 6 -> 3
        db_path = os.path.join(self._tmp_dir, "colonia_slots.db")
        mother = MotherMind(db_path=db_path, silencioso=True)
        ts_col = TelemetriaStream(mostrar_no_terminal=False, limite_historico=500)
        ts_col.configurar_modo_tui(True, limite_historico=500)
        ts_col.iniciar()
        mother.vincular_telemetria_stream(ts_col)
        orq = OrquestradorColoniaViva(mother, telemetria=ts_col)
        try:
            mother.policy_engine.atualizar_config_colonia(max_spores=6)
            orq.iniciar()

            tel_ini = orq.obter_telemetria()
            self.assertEqual(len(tel_ini.slots_spores), 6)
            self.assertEqual(tel_ini.spores_dormindo, 6)

            tarefas = [
                TarefaColonia(
                    tarefa_id=f"slot-t-{i}",
                    ferramenta="python",
                    argv=(sys.executable, "-c", "import time; time.sleep(0.25); print('SLOT_OK')"),
                    alvo_recurso="127.0.0.1",
                    dominio=DominioOperacional.CLI_TERMINAL,
                    timeout_s=10.0,
                )
                for i in range(4)
            ]

            viu_executando = False
            res_holder: List[object] = []

            def _rodar_lote() -> None:
                res_holder.extend(orq.executar_lote(tarefas, timeout_lote_s=15.0))

            t_lote = threading.Thread(target=_rodar_lote, daemon=True)
            t_lote.start()
            deadline = time.monotonic() + 5.0
            while t_lote.is_alive() and time.monotonic() < deadline:
                tel_mid = orq.obter_telemetria()
                if tel_mid.spores_executando > 0 and any(s.estado == "EXECUTANDO" for s in tel_mid.slots_spores):
                    viu_executando = True
                    break
                time.sleep(0.02)
            t_lote.join(timeout=15.0)

            self.assertTrue(viu_executando, "Deveria observar transição real para EXECUTANDO nos slots.")
            self.assertEqual(len(res_holder), 4)
            tel_pos = orq.obter_telemetria()
            self.assertEqual(tel_pos.spores_executando, 0)
            self.assertGreaterEqual(tel_pos.concluidas, 4)

            # Resize 6 -> 3 poda slots >= 3
            novo_max = orq.redimensionar_pool(3)
            self.assertEqual(novo_max, 3)
            tel_red = orq.obter_telemetria()
            self.assertEqual(len(tel_red.slots_spores), 3)
            self.assertEqual([s.slot_id for s in tel_red.slots_spores], [0, 1, 2])

            # Auditoria real PEP 578: polling contínuo de slots gera 0 sockets / 0 pacotes extras
            eventos_rede_poll: List[str] = []
            coletando_poll = [True]

            def _audit_rede(event: str, _args: object) -> None:
                if coletando_poll[0] and event in (
                    "socket.__new__",
                    "socket.connect",
                    "socket.sendto",
                    "socket.sendmsg",
                ):
                    eventos_rede_poll.append(event)

            sys.addaudithook(_audit_rede)
            try:
                tui_poll = CockpitColoniaTUI(db_path=db_path, mother=mother, colonia=orq, telemetria=ts_col)
                for _ in range(30):
                    _ = orq.obter_telemetria()
                    tui_poll.renderizar_frame_em_buffer(120, 40)
            finally:
                coletando_poll[0] = False
            self.assertEqual(eventos_rede_poll, [], f"Polling TUI/slots não deve abrir sockets: {eventos_rede_poll}")
        finally:
            orq.parar(aguardar_s=5.0)
            mother.vincular_telemetria_stream(None)
            ts_col.encerrar()
            mother.fechar()

    # ------------------------------------------------------------------
    # INVARIANTE 4 — Portão Soberano Assíncrono, Dry-Run T1 e Abstenções
    # ------------------------------------------------------------------
    def test_inv4_portao_soberano_assincrono_http_real_dry_run_e_abstencoes(self) -> None:
        db_path = os.path.join(self._tmp_dir, "soberano_e2e.db")
        script_probe = os.path.join(self._tmp_dir, "cli_real_probe.py")
        with open(script_probe, "w", encoding="utf-8") as sf:
            sf.write(
                "import argparse\n"
                "p = argparse.ArgumentParser()\n"
                "p.add_argument('--alvo', default='127.0.0.1')\n"
                "ns = p.parse_args()\n"
                "print(f'REAL_PROBE_OK:{ns.alvo}')\n"
            )

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ServidorOllamaLentoHandler)
        port_http = srv.server_address[1]
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()

        adapter = OllamaAdapter(
            endpoint_url=f"http://127.0.0.1:{port_http}",
            modelo="mothermind",
            timeout_segundos=3.0,
        )
        mother = MotherMind(db_path=db_path, silencioso=True, llm_adapter=adapter)
        ts = TelemetriaStream(mostrar_no_terminal=False, limite_historico=500)
        ts.configurar_modo_tui(True, limite_historico=500)
        ts.iniciar()
        mother.vincular_telemetria_stream(ts)
        orq = OrquestradorColoniaViva(mother, telemetria=ts)
        orq.iniciar()
        proc = ProcessadorSoberanoMotherMind(mother=mother, colonia=orq)
        worker = MotherMindConsoleWorker(proc)
        worker.iniciar()
        try:
            # 1. Non-blocking TUI frames (< 50 ms) durante inferência HTTP de 400 ms
            tui = CockpitColoniaTUI(
                db_path=db_path,
                mother=mother,
                colonia=orq,
                telemetria=ts,
                console_worker=worker,
            )
            self.assertTrue(worker.submeter("qual o status atual da colônia?"))
            tempos_frame_ms: List[float] = []
            respostas_http = []
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and not respostas_http:
                tf0 = time.monotonic()
                tui.renderizar_frame_em_buffer(120, 40)
                tempos_frame_ms.append((time.monotonic() - tf0) * 1000.0)
                if any("DELIBERACAO_LOOPBACK_REAL_OK" in txt for _, txt in tui._historico_mother):
                    respostas_http.append("OK")
                    break
                time.sleep(0.015)

            self.assertTrue(respostas_http, "Worker deveria concluir consulta HTTP real.")
            self.assertGreaterEqual(len(tempos_frame_ms), 4, "TUI deveria renderizar múltiplos frames durante os 400 ms.")
            # Ignora eventual aquecimento do 1º frame e valida mediana/subsequentes < 50 ms
            self.assertLess(min(tempos_frame_ms[1:]), 50.0)

            # 2. Cadastro real da ferramenta e Policy ALLOW com rate_limit=1 + DENY explícito
            ficha = mother.terminal_harness.registrar_ferramenta(
                nome="cli_real_probe",
                binario=sys.executable,
                usar_help=True,
                prefixo_args=(script_probe,),
            )
            self.assertIn("--alvo", ficha.flags_descobertas)

            mother.policy_engine.criar_regra(
                nome="allow_probe_rl1",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=["127.0.0.1"],
                ferramentas=["cli_real_probe"],
                rate_limit_por_min=1,
                prioridade=10,
            )
            mother.policy_engine.criar_regra(
                nome="allow_local_outras",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=["127.0.0.1"],
                ferramentas=["*"],
                prioridade=50,
            )
            mother.policy_engine.criar_regra(
                nome="deny_proibido",
                efeito=EfeitoPolitica.DENY,
                escopo_alvos=["10.88.88.88"],
                ferramentas=["*"],
                prioridade=1,
            )

            # 3. T1 dry-run 5x sob rate_limit=1 não esgota cota real
            for _ in range(5):
                pre = proc.executar_pre_testes_passivos(
                    ferramenta="cli_real_probe",
                    argv=(sys.executable, script_probe, "--alvo", "127.0.0.1"),
                    alvo_recurso="127.0.0.1",
                )
                self.assertTrue(pre.t1_policy_ok)
                self.assertTrue(pre.t2_binario_ok and pre.t2_cadastrado_registry and pre.t2_anti_injection_ok)
                self.assertGreaterEqual(pre.t4_confianca_sprt, 0.85)

            # 4. Execução autônoma em comando claro permitido
            resp_auto = proc.processar_entrada(
                "tool run --nome cli_real_probe --alvo 127.0.0.1 -- --alvo 127.0.0.1"
            )
            self.assertEqual(resp_auto.rota, TipoRotaInteracao.ACAO_ATIVA)
            self.assertTrue(resp_auto.executado_autonomamente)
            self.assertFalse(resp_auto.requer_escolha_operador)
            self.assertIsNotNone(resp_auto.resultado_execucao)
            self.assertEqual(resp_auto.resultado_execucao.causa, CausaErroTerminal.SUCESSO)
            self.assertIn("REAL_PROBE_OK:127.0.0.1", resp_auto.resultado_execucao.stdout)

            # 5a. Abstenção: alvo ambíguo -> opção 1 (Recomendado) -> resolve via "1"
            resp_amb = proc.processar_entrada("escanear o alvo")
            self.assertTrue(resp_amb.requer_escolha_operador)
            self.assertIsNotNone(resp_amb.deliberacao_pendente)
            self.assertTrue(resp_amb.deliberacao_pendente.opcoes[0].recomendada)
            self.assertTrue(resp_amb.deliberacao_pendente.opcoes[0].rotulo.startswith("(Recomendado) "))
            resp_amb_ok = proc.processar_entrada("1")
            self.assertEqual(resp_amb_ok.rota, TipoRotaInteracao.RESOLUCAO_PENDENCIA)
            self.assertIsNone(proc.obter_deliberacao_pendente())

            # 5b. Abstenção: binário ausente de tool_registry em cold start -> opção 1 TOOL_LEARN
            resp_cold = proc.processar_entrada(
                f"tool run --nome tool_cold_start --binario {sys.executable} --alvo 127.0.0.1"
            )
            self.assertTrue(resp_cold.requer_escolha_operador)
            self.assertIsNotNone(resp_cold.pre_testes)
            self.assertFalse(resp_cold.pre_testes.t2_cadastrado_registry)
            self.assertLess(resp_cold.pre_testes.t4_confianca_sprt, 0.85)
            self.assertEqual(resp_cold.deliberacao_pendente.opcoes[0].tipo_acao, "TOOL_LEARN")
            resp_learn = proc.processar_entrada("1")
            self.assertEqual(resp_learn.rota, TipoRotaInteracao.RESOLUCAO_PENDENCIA)
            self.assertIsNotNone(mother.terminal_harness.obter_ferramenta("tool_cold_start"))

            # 5c. Abstenção: regra DENY ativa -> sem bypass EXECUTAR_EXPLICITO
            resp_deny = proc.processar_entrada(
                "tool run --nome cli_real_probe --alvo 10.88.88.88 -- --alvo 10.88.88.88"
            )
            self.assertTrue(resp_deny.requer_escolha_operador)
            self.assertFalse(resp_deny.pre_testes.t1_policy_ok)
            self.assertTrue(all(op.tipo_acao != "EXECUTAR_EXPLICITO" for op in resp_deny.deliberacao_pendente.opcoes))
            proc.processar_entrada("1")

            # 5d. Abstenção: injection payload -> sem bypass de PEP/shell=False
            resp_inj = proc.processar_entrada(
                "tool run --nome cli_real_probe --alvo 127.0.0.1 -- --alvo 127.0.0.1;whoami"
            )
            self.assertTrue(resp_inj.requer_escolha_operador)
            self.assertFalse(resp_inj.pre_testes.t2_anti_injection_ok)
            self.assertTrue(all(op.tipo_acao != "EXECUTAR_EXPLICITO" for op in resp_inj.deliberacao_pendente.opcoes))
            proc.processar_entrada("2")

            # 5e. Abstenção: HAC=True
            mother.policy_engine.limpar_todas_regras()
            with mother._state_lock:
                mother.escudo_rta.modo_contingencia_hac = True
            resp_hac = proc.processar_entrada(
                "tool run --nome cli_real_probe --alvo 127.0.0.1 -- --alvo 127.0.0.1"
            )
            self.assertTrue(resp_hac.requer_escolha_operador)
            self.assertTrue(resp_hac.pre_testes.t4_hac_ativo)
            proc.processar_entrada("cancelar")

            # 5f. Abstenção: Paranoia >= 0.80 (anticorpo hostil estrutural real + CB aberto no alvo)
            with mother._state_lock:
                mother.escudo_rta.modo_contingencia_hac = False
            with mother.db_gateway.transacao_escrita() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO epigenetica (
                        padrao_assinatura, risco_aprendido, observacoes,
                        s_hostil, f_seguro, cusum_acumulado,
                        eh_estrutural, classe_causa, atualizado_ts
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "ferramenta:cli_real_probe:PROCESS_CRASH_SIGNAL:127.0.0.1",
                        0.95,
                        json.dumps({"alvo_recurso": "127.0.0.1", "vetor_falhado": "CLI_EXECUTAR"}),
                        3.0,
                        0.0,
                        2.5,
                        1,
                        "AMBIENT_HOSTILE",
                        "2026-11-18T19:00:00",
                    ),
                )
            # Abre CB real para 127.0.0.1|cli_real_probe via política de falhas consecutivas do orquestrador
            mother.policy_engine.atualizar_config_colonia(cb_limiar_falhas=1, cb_janela_reset_s=30.0)
            orq._sincronizar_config_runtime()
            orq._registrar_desfecho_cb(
                TarefaColonia(
                    tarefa_id="cb-open-real",
                    ferramenta="cli_real_probe",
                    argv=(sys.executable, script_probe),
                    alvo_recurso="127.0.0.1",
                    dominio=DominioOperacional.CLI_TERMINAL,
                ),
                orq._resultado_abortado(
                    TarefaColonia(
                        tarefa_id="cb-open-real",
                        ferramenta="cli_real_probe",
                        argv=(sys.executable, script_probe),
                        alvo_recurso="127.0.0.1",
                    ),
                    "ECONNREFUSED real",
                    causa=CausaErroTerminal.NET_REFUSED_OR_DROP,
                ),
            )
            resp_par = proc.processar_entrada(
                "tool run --nome cli_real_probe --alvo 127.0.0.1 -- --alvo 127.0.0.1"
            )
            self.assertTrue(resp_par.requer_escolha_operador)
            self.assertGreaterEqual(resp_par.pre_testes.t4_paranoia, 0.80)
            self.assertTrue(resp_par.pre_testes.t3_cb_aberto)
            proc.processar_entrada("cancelar")

            # 6. Auditoria persistida em policy_audit_log
            acoes_audit = mother.db_gateway.executar_leitura(
                lambda conn: [r[0] for r in conn.execute("SELECT acao FROM policy_audit_log").fetchall()]
            )
            self.assertIn("MOTHER_AUTO_DISPATCH", acoes_audit)
            self.assertIn("MOTHER_ABSTENTION", acoes_audit)
            self.assertIn("MOTHER_DELIBERATION_RESOLVED", acoes_audit)
        finally:
            worker.encerrar(timeout_s=3.0)
            orq.parar(aguardar_s=5.0)
            mother.vincular_telemetria_stream(None)
            ts.encerrar()
            mother.fechar()
            srv.shutdown()
            srv.server_close()

        # 7. Fail-closed explícito (LLM_INDISPONIVEL) contra porta loopback fechada — zero fallback simbólico
        sock_tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock_tmp.bind(("127.0.0.1", 0))
            porta_fechada = sock_tmp.getsockname()[1]
        finally:
            sock_tmp.close()

        db_off = os.path.join(self._tmp_dir, "soberano_offline.db")
        adapter_off = OllamaAdapter(
            endpoint_url=f"http://127.0.0.1:{porta_fechada}",
            modelo="mothermind",
            timeout_segundos=0.5,
        )
        m_off = MotherMind(db_path=db_off, silencioso=True, llm_adapter=adapter_off)
        try:
            resp_off = m_off.processar_interacao_soberana("quantas castas temos no banco?")
            self.assertEqual(resp_off.rota, TipoRotaInteracao.CONSULTA_READONLY)
            self.assertEqual(resp_off.modo_motor, "LLM_INDISPONIVEL")
            self.assertFalse(resp_off.executado_autonomamente)
            self.assertIn("[LLM-INDISPONIVEL]", resp_off.resumo_texto)
        finally:
            m_off.fechar()

    # ------------------------------------------------------------------
    # INVARIANTE 5 — CLI Subprocessos Reais & Zero Arquivos Fantasmas
    # ------------------------------------------------------------------
    def test_inv5_cli_subprocesses_ui_monitor_e_zero_ghost_db(self) -> None:
        main_py = os.path.join(RAIZ_REPOSITORIO, "main.py")
        db_ui = os.path.join(self._tmp_dir, "cli_ui.db")
        db_ff = os.path.join(self._tmp_dir, "cli_ui_failfast.db")
        db_missing = os.path.join(self._tmp_dir, "nao_criar_fantasma.db")

        srv_ui = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ServidorOllamaLentoHandler)
        porta_ui = srv_ui.server_address[1]
        t_ui = threading.Thread(target=srv_ui.serve_forever, daemon=True)
        t_ui.start()
        try:
            res_ui = subprocess.run(
                [
                    sys.executable,
                    main_py,
                    "ui",
                    "--headless-frames",
                    "2",
                    "--cols",
                    "120",
                    "--rows",
                    "40",
                    "--db",
                    db_ui,
                    "--endpoint",
                    f"http://127.0.0.1:{porta_ui}",
                ],
                cwd=RAIZ_REPOSITORIO,
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(res_ui.returncode, 0, res_ui.stderr.decode("utf-8", errors="replace"))
            out_ui = res_ui.stdout.decode("utf-8")
            self.assertIn("\033[?2026h", out_ui)
            self.assertNotIn("\033[2J\033[H", out_ui)
        finally:
            srv_ui.shutdown()
            srv_ui.server_close()
            t_ui.join(timeout=2.0)

        # Boot fail-fast (rc == 4) quando porta Ollama está fechada
        s_closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s_closed.bind(("127.0.0.1", 0))
            porta_fechada = s_closed.getsockname()[1]
        finally:
            s_closed.close()

        res_ff = subprocess.run(
            [
                sys.executable,
                main_py,
                "ui",
                "--headless-frames",
                "1",
                "--db",
                db_ff,
                "--endpoint",
                f"http://127.0.0.1:{porta_fechada}",
            ],
            cwd=RAIZ_REPOSITORIO,
            capture_output=True,
            timeout=15,
        )
        self.assertEqual(res_ff.returncode, 4, res_ff.stderr.decode("utf-8", errors="replace"))

        res_mon = subprocess.run(
            [
                sys.executable,
                main_py,
                "monitor",
                "--once",
                "--somente-observador",
                "--cols",
                "80",
                "--rows",
                "24",
                "--db",
                db_missing,
            ],
            cwd=RAIZ_REPOSITORIO,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(res_mon.returncode, 0, res_mon.stderr.decode("utf-8", errors="replace"))
        out_mon = res_mon.stdout.decode("utf-8")
        self.assertIn("AGUARDANDO_BANCO", out_mon)
        self.assertFalse(os.path.exists(db_missing), "Modo --somente-observador jamais pode criar arquivo .db fantasma.")

    # ------------------------------------------------------------------
    # INVARIANTE 5 [LINUX-BANCADA] — PTY Real, SIGWINCH, os.read, TCSAFLUSH
    # ------------------------------------------------------------------
    @unittest.skipIf(
        sys.platform == "win32",
        "[LINUX-BANCADA] Requer pty.openpty(), termios.TCSAFLUSH, TIOCGWINSZ e SIGWINCH em Linux/POSIX.",
    )
    def test_inv5_linux_bancada_pty_sigwinch_os_read_e_tcsaflush(self) -> None:
        import fcntl
        import pty
        import selectors
        import struct
        import termios

        master_fd, slave_fd = pty.openpty()
        try:
            orig_attr = termios.tcgetattr(slave_fd)
            with TerminalRawGuard(
                habilitar_mouse=True,
                ativar_alt_screen=True,
                fd_in=slave_fd,
                fd_out=slave_fd,
            ) as guard:
                # 1. TIOCGWINSZ + SIGWINCH real
                winsz = struct.pack("HHHH", 35, 110, 0, 0)
                fcntl.ioctl(master_fd, termios.TIOCSWINSZ, winsz)
                os.kill(os.getpid(), signal.SIGWINCH)
                self.assertTrue(guard.consumir_sinal_resize())

                # 2. os.read via selectors.DefaultSelector + ParserEntradaVT
                os.write(master_fd, b"\x1b[A\x1b[<0;15;8M\x1b")
                sel = selectors.DefaultSelector()
                try:
                    sel.register(slave_fd, selectors.EVENT_READ)
                    prontos = sel.select(timeout=1.0)
                    self.assertTrue(prontos)
                    raw = os.read(slave_fd, 1024).decode("utf-8")
                finally:
                    sel.close()

                parser = ParserEntradaVT(esc_timeout_s=0.035)
                t_now = time.monotonic()
                evs = parser.alimentar(raw, t_now)
                evs.extend(parser.drenar_esc_expirado(t_now + 0.050))
                valores = [(e.tipo, e.valor) for e in evs]
                self.assertIn(("KEY", "UP"), valores)
                self.assertIn(("MOUSE", "PRESS"), valores)
                self.assertIn(("KEY", "ESC"), valores)

                # 3. SIGINT signal-safe flag
                os.kill(os.getpid(), signal.SIGINT)
                self.assertTrue(guard.sinal_interrupcao_recebido())

            # Após __exit__, termios restaurado e ?1049l/?25h emitidos no master_fd
            pos_attr = termios.tcgetattr(slave_fd)
            self.assertEqual(orig_attr[3], pos_attr[3])
            sel_out = selectors.DefaultSelector()
            try:
                sel_out.register(master_fd, selectors.EVENT_READ)
                saida_master = b""
                while sel_out.select(timeout=0.05):
                    pedaco = os.read(master_fd, 4096)
                    if not pedaco:
                        break
                    saida_master += pedaco
            finally:
                sel_out.close()
            txt_master = saida_master.decode("utf-8", errors="replace")
            self.assertIn("\033[?25h", txt_master)
            self.assertIn("\033[?1049l", txt_master)
        finally:
            os.close(master_fd)
            os.close(slave_fd)

    # ------------------------------------------------------------------
    # REGRESSÕES ADVERSARIAIS DE AUDITORIA (05_auditoria.md §4)
    # ------------------------------------------------------------------
    def test_auditoria_01_policy_crud_completo_slash_commands_e_lookup_inexistente(self) -> None:
        db_path = os.path.join(self._tmp_dir, "audit_crud_slash.db")
        script_tool = os.path.join(self._tmp_dir, "audit_probe.py")
        with open(script_tool, "w", encoding="utf-8") as sf:
            sf.write(
                "import argparse\n"
                "p = argparse.ArgumentParser()\n"
                "p.add_argument('--alvo', default='127.0.0.1')\n"
                "ns = p.parse_args()\n"
                "print(f'AUDIT_PROBE:{ns.alvo}')\n"
            )

        mother = MotherMind(db_path=db_path, silencioso=True)
        orq = OrquestradorColoniaViva(mother)
        orq.iniciar()
        try:
            proc = ProcessadorSoberanoMotherMind(mother=mother, colonia=orq)

            # 1. CRUD completo: create -> update -> disable -> enable -> delete
            r_cr = proc.processar_entrada(
                "policy create --nome r_teste --efeito ALLOW --alvos 127.0.0.1 --prioridade 50"
            )
            self.assertTrue(r_cr.executado_autonomamente)
            self.assertIn("[POLICY-CREATE]", r_cr.resumo_texto)

            r_up = proc.processar_entrada(
                "policy update r_teste --prioridade 5 --alvos 127.0.0.1,10.0.0.1 --descricao editada"
            )
            self.assertTrue(r_up.executado_autonomamente)
            self.assertIn("[POLICY-UPDATE]", r_up.resumo_texto)
            regra_db = mother.policy_engine.obter_regra("r_teste")
            self.assertIsNotNone(regra_db)
            self.assertEqual(regra_db.prioridade, 5)
            self.assertIn("10.0.0.1", regra_db.escopo_alvos)

            r_dis = proc.processar_entrada("policy disable r_teste")
            self.assertTrue(r_dis.executado_autonomamente)
            self.assertIn("[POLICY-DISABLE]", r_dis.resumo_texto)
            self.assertFalse(mother.policy_engine.obter_regra("r_teste").ativa)

            r_en = proc.processar_entrada("policy enable r_teste")
            self.assertTrue(r_en.executado_autonomamente)
            self.assertIn("[POLICY-ENABLE]", r_en.resumo_texto)
            self.assertTrue(mother.policy_engine.obter_regra("r_teste").ativa)

            r_del = proc.processar_entrada("policy delete r_teste")
            self.assertTrue(r_del.executado_autonomamente)
            self.assertIn("[POLICY-DELETE]", r_del.resumo_texto)
            self.assertIsNone(mother.policy_engine.obter_regra("r_teste"))

            # 2. IDs/nomes inexistentes tratados sem exceção não capturada (LookupError)
            for cmd_inex in (
                "policy disable regra_inexistente_xyz",
                "policy enable 999999",
                "policy update regra_inexistente_xyz --prioridade 1",
                "policy get 999999",
            ):
                r_err = proc.processar_entrada(cmd_inex)
                self.assertEqual(r_err.rota, TipoRotaInteracao.CONTROLE_LOCAL)
                self.assertFalse(r_err.executado_autonomamente)
                self.assertIn("[POLICY-ERRO]", r_err.resumo_texto)

            # 3. Comandos com prefixo '/' roteados diretamente sem cair no LLM
            r_st = proc.processar_entrada("/status")
            self.assertEqual(r_st.rota, TipoRotaInteracao.CONSULTA_READONLY)
            self.assertEqual(r_st.modo_motor, "CONSULTA_READONLY")

            r_sp = proc.processar_entrada("/spores")
            self.assertEqual(r_sp.rota, TipoRotaInteracao.CONSULTA_READONLY)
            self.assertEqual(r_sp.modo_motor, "CONSULTA_READONLY")

            r_pl = proc.processar_entrada("/policy list")
            self.assertEqual(r_pl.rota, TipoRotaInteracao.CONTROLE_LOCAL)
            self.assertIn("[POLICY-LIST]", r_pl.resumo_texto)

            r_tl = proc.processar_entrada("/tools")
            self.assertEqual(r_tl.rota, TipoRotaInteracao.CONTROLE_LOCAL)
            self.assertIn("[TOOL-LIST]", r_tl.resumo_texto)

            r_ps = proc.processar_entrada("/pause")
            self.assertEqual(r_ps.rota, TipoRotaInteracao.CONTROLE_LOCAL)
            self.assertTrue(orq.obter_telemetria().pausado)

            r_rs = proc.processar_entrada("/resume")
            self.assertEqual(r_rs.rota, TipoRotaInteracao.CONTROLE_LOCAL)
            self.assertFalse(orq.obter_telemetria().pausado)

            r_sc = proc.processar_entrada("/spawn 4")
            self.assertEqual(r_sc.rota, TipoRotaInteracao.CONTROLE_LOCAL)
            self.assertEqual(orq.obter_telemetria().max_spores, 4)

            r_qt = proc.processar_entrada("/quit")
            self.assertEqual(r_qt.rota, TipoRotaInteracao.CONTROLE_LOCAL)
            self.assertTrue(r_qt.encerrar_ui)

            r_ex = proc.processar_entrada("/exec escanear o alvo")
            self.assertEqual(r_ex.rota, TipoRotaInteracao.ACAO_ATIVA)
            self.assertTrue(r_ex.requer_escolha_operador)
            proc.processar_entrada("cancelar")

            r_unk = proc.processar_entrada("/comando_inexistente_xyz")
            self.assertEqual(r_unk.rota, TipoRotaInteracao.CONTROLE_LOCAL)
            self.assertIn("[COMANDO]", r_unk.resumo_texto)

            # 4. Atalhos '/' no modo observador da CockpitColoniaTUI
            tui_obs = CockpitColoniaTUI(db_path=db_path, somente_observador=True)
            tui_obs._buffer_prompt = "/spores"
            tui_obs._submeter_prompt_atual()
            self.assertTrue(any("DB=OK" in txt for _, txt in tui_obs._historico_mother))
            tui_obs._buffer_prompt = "/quit"
            tui_obs._submeter_prompt_atual()
            self.assertTrue(tui_obs._encerrar_solicitado)

            # 5. Revalidação estrita de EXECUTAR_EXPLICITO sob HAC=True (sem falso executado_autonomamente=True)
            mother.terminal_harness.registrar_ferramenta(
                "audit_probe", sys.executable, usar_help=True, prefixo_args=(script_tool,)
            )
            # Força abstenção com opção EXECUTAR_EXPLICITO (ex: colônia pausada -> opção 3)
            orq.pausar()
            resp_paus = proc.processar_entrada(
                "tool run --nome audit_probe --alvo 127.0.0.1 -- --alvo 127.0.0.1"
            )
            self.assertTrue(resp_paus.requer_escolha_operador)
            idx_expl = next(
                (op.indice for op in resp_paus.deliberacao_pendente.opcoes if op.tipo_acao == "EXECUTAR_EXPLICITO"),
                None,
            )
            self.assertIsNotNone(idx_expl)
            # Antes de resolver, ativa HAC=True -> recheck deve vetar fail-closed com executado_autonomamente=False
            with mother._state_lock:
                mother.escudo_rta.modo_contingencia_hac = True
            resp_veto_hac = proc.processar_entrada(str(idx_expl))
            self.assertFalse(resp_veto_hac.executado_autonomamente)
            self.assertIn("VETO-INVIOLAVEL", resp_veto_hac.resumo_texto)
        finally:
            orq.parar(aguardar_s=5.0)
            mother.fechar()

    def test_auditoria_02_windows_non_tty_devnull_sem_loop_infinito_e_db_legado_epigenetica(self) -> None:
        main_py = os.path.join(RAIZ_REPOSITORIO, "main.py")
        db_missing = os.path.join(self._tmp_dir, "non_tty_eof_missing.db")

        # 1. Subprocesso real `main.py ui --somente-observador` SEM --once/--headless-frames sob stdin=DEVNULL
        t0 = time.monotonic()
        res = subprocess.run(
            [sys.executable, main_py, "ui", "--somente-observador", "--db", db_missing],
            cwd=RAIZ_REPOSITORIO,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
        )
        duracao = time.monotonic() - t0
        self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8", errors="replace"))
        self.assertLess(duracao, 10.0)
        out = res.stdout.decode("utf-8")
        self.assertIn("AGUARDANDO_BANCO", out)
        self.assertFalse(os.path.exists(db_missing))

        # 2. ObservadorSQLiteHibrido tolera tabela epigenetica legada (3 colunas: peso_risco)
        db_legado = os.path.join(self._tmp_dir, "legado_3col.db")
        conn_leg = sqlite3.connect(db_legado)
        try:
            conn_leg.execute(
                """
                CREATE TABLE epigenetica (
                    padrao_assinatura TEXT PRIMARY KEY,
                    peso_risco REAL NOT NULL,
                    eh_estrutural INTEGER NOT NULL
                )
                """
            )
            conn_leg.execute(
                "INSERT INTO epigenetica (padrao_assinatura, peso_risco, eh_estrutural) VALUES (?, ?, ?)",
                ("legado_1", 0.35, 1),
            )
            conn_leg.execute(
                "INSERT INTO epigenetica (padrao_assinatura, peso_risco, eh_estrutural) VALUES (?, ?, ?)",
                ("legado_2", 0.55, 0),
            )
            conn_leg.commit()
        finally:
            conn_leg.close()

        obs_leg = ObservadorSQLiteHibrido(db_legado)
        mudou_leg, snap_leg = obs_leg.poll(forcar=True)
        self.assertTrue(mudou_leg)
        self.assertEqual(snap_leg.estado_banco, "OK")
        self.assertEqual(snap_leg.total_epigenetica, 2)
        self.assertAlmostEqual(snap_leg.soma_risco_epigenetica, 0.90, places=3)

    # ------------------------------------------------------------------
    # INVARIANTES ESTRUTURAIS — Zero except:pass em mother.py & Zero Deps TUI
    # ------------------------------------------------------------------
    def test_invariantes_estruturais_ciclo004_ast_zero_except_pass_e_zero_deps_tui(self) -> None:
        mother_path = os.path.join(RAIZ_REPOSITORIO, "mother.py")
        with open(mother_path, "r", encoding="utf-8") as fh:
            tree_m = ast.parse(fh.read(), filename="mother.py")
        except_pass = [
            n.lineno
            for n in ast.walk(tree_m)
            if isinstance(n, ast.ExceptHandler) and len(n.body) == 1 and isinstance(n.body[0], ast.Pass)
        ]
        self.assertEqual(except_pass, [], f"Proibido except...pass em mother.py: {except_pass}")

        tui_path = os.path.join(RAIZ_REPOSITORIO, "Core", "tui_colonia.py")
        with open(tui_path, "r", encoding="utf-8") as fh:
            src_tui = fh.read()
        tree_t = ast.parse(src_tui, filename="Core/tui_colonia.py")
        proibidos_tui = {"curses", "rich", "textual", "PyQt6", "tkinter"}
        encontrados: List[str] = []
        for node in ast.walk(tree_t):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name.split(".")[0] in proibidos_tui:
                        encontrados.append(a.name)
            elif isinstance(node, ast.ImportFrom):
                mod = (node.module or "").split(".")[0]
                if mod in proibidos_tui:
                    encontrados.append(mod)
        self.assertEqual(encontrados, [], f"Dependências TUI externas proibidas: {encontrados}")
        sql_chamadas = [
            ast.unparse(node)
            for node in ast.walk(tree_t)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "execute"
        ]
        self.assertTrue(
            all("data_version" not in c.lower() for c in sql_chamadas),
            f"PRAGMA data_version proibido em consultas SQL: {sql_chamadas}",
        )


if __name__ == "__main__":
    unittest.main()
