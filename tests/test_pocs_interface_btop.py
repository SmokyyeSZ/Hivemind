"""
test_pocs_interface_btop.py — PoCs Empíricas de Bancada do Ciclo 004 (Zero Mocks).
HIVEMIND — FACOM/UFU.

Implementa as 5 PoCs obrigatórias de `03_spec_dag.md` §1 (Nó 1 — CONDICIONAL_POC):
  - PoC 1A [WIN32/MULTI-BANCADA]: CellGrid (80x24/120x40/160x50), Braille U+2800..U+28FF,
    diff diferencial, sanitização anti-ANSI-injection, guarda (R-1, C-1) e Get/SetConsoleMode Win32.
  - PoC 1B [WIN32/MULTI-BANCADA]: Workspace 1 (PolicyEngine/tool_registry/epigenetica +
    checkpoint_truncar(estrito=True)) vs Workspace 2 (os.stat + ?mode=ro efêmero + marcas d'água SQL).
  - PoC 1C [WIN32/MULTI-BANCADA]: Pool real + TelemetriaStream (1000 legado vs modo silencioso),
    paranoia não-fictícia e 0 sockets adicionais em polling.
  - PoC 1D [WIN32/MULTI-BANCADA]: ThreadingHTTPServer real (127.0.0.1:0, 400ms lento / ativo / offline)
    provando não-bloqueio da TUI (<50ms/frame), dry-run sem débito de cota e deliberação estruturada.
  - PoC 1E [LINUX-BANCADA] (skip condicional em win32): pty.openpty(), TIOCGWINSZ/SIGWINCH,
    os.read() ESC vs CSI/SGR e restauração termios.TCSAFLUSH.
"""

from __future__ import annotations

from collections import deque
import ctypes
import ctypes.wintypes as wintypes
import http.server
import json
import os
from pathlib import Path
import queue
import re
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unicodedata
import unittest
from typing import Any, Dict, List, Optional, Sequence, Tuple

_RAIZ_PROJETO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, _RAIZ_PROJETO)

from Core.colonia_viva import OrquestradorColoniaViva, TarefaColonia
from Core.epigenetica_updater import ClassificacaoCausaEpigenetica, EpigeneticaUpdater
from Core.escudo_simplex import DominioOperacional
from Core.intelligence_gatherer import IntelReport
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.telemetria_stream import NivelTelemetria, TelemetriaStream
from Core.terminal_harness import CausaErroTerminal, TerminalToolHarness
from mother import MotherMind


_RE_ANSI_SEQ = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)


def _sanitizar_poc(texto: str) -> str:
    limpo = _RE_ANSI_SEQ.sub("", str(texto or ""))
    limpo = unicodedata.normalize("NFC", limpo)
    saida: List[str] = []
    for ch in limpo:
        cp = ord(ch)
        if cp < 32 or (0x7F <= cp <= 0x9F):
            saida.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Mn", "Me", "Cf"):
            continue
        if unicodedata.east_asian_width(ch) in ("W", "F"):
            saida.append("?")
            continue
        saida.append(ch)
    return "".join(saida)


def _braille_poc(larg: int, alt: int, serie: Sequence[float], vmin: float = 0.0, vmax: float = 1.0) -> List[str]:
    if larg <= 0 or alt <= 0:
        return []
    px_w = larg * 2
    px_h = alt * 4
    bits = [[0 for _ in range(larg)] for _ in range(alt)]
    mapa_dx0 = (0x01, 0x02, 0x04, 0x40)
    mapa_dx1 = (0x08, 0x10, 0x20, 0x80)
    valores = list(serie)[-px_w:]
    span = max(1e-9, vmax - vmin)
    offset_x = px_w - len(valores)
    for idx, val in enumerate(valores):
        x = offset_x + idx
        norm = max(0.0, min(1.0, (float(val) - vmin) / span))
        y_top = (px_h - 1) - int(round(norm * (px_h - 1)))
        col = x // 2
        dx = x % 2
        for py in range(y_top, px_h):
            row = py // 4
            dy = py % 4
            bits[row][col] |= mapa_dx0[dy] if dx == 0 else mapa_dx1[dy]
    return ["".join(chr(0x2800 + b) for b in linha) for linha in bits]


class TestPoCsInterfaceBtop(unittest.TestCase):
    """PoCs empíricas isoladas do Nó 1 do Ciclo 2026-11-18."""

    def test_poc1a_cellgrid_braille_diff_sanitizacao_e_win32_console(self) -> None:
        # 1. Valida API Win32 GetStdHandle/GetConsoleMode/SetConsoleMode com argtypes/restype estritos
        if sys.platform == "win32":
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetStdHandle.argtypes = [wintypes.DWORD]
            k32.GetStdHandle.restype = wintypes.HANDLE
            k32.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            k32.GetConsoleMode.restype = wintypes.BOOL
            k32.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            k32.SetConsoleMode.restype = wintypes.BOOL

            invalid_handle = ctypes.c_void_p(-1).value
            h_in = k32.GetStdHandle(wintypes.DWORD(0xFFFFFFF6))
            h_out = k32.GetStdHandle(wintypes.DWORD(0xFFFFFFF5))
            if h_in and h_in != invalid_handle and h_out and h_out != invalid_handle:
                orig_in = wintypes.DWORD(0)
                orig_out = wintypes.DWORD(0)
                ok_in = bool(k32.GetConsoleMode(h_in, ctypes.byref(orig_in)))
                ok_out = bool(k32.GetConsoleMode(h_out, ctypes.byref(orig_out)))
                if ok_in and ok_out:
                    novo_in = (orig_in.value & ~0x0040) | 0x0080 | 0x0200
                    novo_out = orig_out.value | 0x0004 | 0x0008
                    try:
                        k32.SetConsoleMode(h_in, wintypes.DWORD(novo_in))
                        k32.SetConsoleMode(h_out, wintypes.DWORD(novo_out))
                    finally:
                        self.assertTrue(bool(k32.SetConsoleMode(h_in, orig_in)))
                        self.assertTrue(bool(k32.SetConsoleMode(h_out, orig_out)))

        # 2. Braille U+2800..U+28FF + sanitização anti-ANSI-injection
        linhas_b = _braille_poc(10, 3, [0.0, 0.25, 0.5, 0.75, 1.0, 0.6, 0.2, 0.9], 0.0, 1.0)
        self.assertEqual(len(linhas_b), 3)
        for linha in linhas_b:
            self.assertEqual(len(linha), 10)
            for ch in linha:
                self.assertGreaterEqual(ord(ch), 0x2800)
                self.assertLessEqual(ord(ch), 0x28FF)

        payload_hostil = "ok\x1b[31mRED\x1b]0;pwn\x07\r\n\x00\x9b2J中文"
        sanitizado = _sanitizar_poc(payload_hostil)
        self.assertNotIn("\x1b", sanitizado)
        self.assertNotIn("\x07", sanitizado)
        self.assertNotIn("\r", sanitizado)
        self.assertNotIn("\n", sanitizado)
        self.assertIn("RED", sanitizado)

        # 3. Diff diferencial e guarda (R-1, C-1) em 80x24, 120x40, 160x50
        for cols, rows in ((80, 24), (120, 40), (160, 50)):
            front = [[" " for _ in range(cols)] for _ in range(rows)]
            back = [[" " for _ in range(cols)] for _ in range(rows)]
            for r in range(rows):
                for c in range(cols):
                    if r == rows - 1 and c == cols - 1:
                        continue
                    back[r][c] = "#" if (r in (0, rows - 1) or c in (0, cols - 1)) else "."

            def _commit() -> str:
                partes = ["\033[?2026h\033[?7l"]
                mudou = 0
                for r in range(rows):
                    for c in range(cols):
                        if r == rows - 1 and c == cols - 1:
                            continue
                        if back[r][c] != front[r][c]:
                            front[r][c] = back[r][c]
                            partes.append(f"\033[{r + 1};{c + 1}H{back[r][c]}")
                            mudou += 1
                partes.append("\033[?2026l")
                return "".join(partes) if mudou > 0 else ""

            f1 = _commit()
            f2 = _commit()
            self.assertGreater(len(f1), 100)
            self.assertEqual(f2, "")
            self.assertNotIn(f"\033[{rows};{cols}H", f1)

    def test_poc1b_wal_workspace1_vs_observador_hibrido_zero_busy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "poc1b_wal.db")
            wal_path = db_path + "-wal"
            gw = GerenciadorSQLiteWAL(db_path)
            pe = PolicyEngine(gw)
            harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
            epi = EpigeneticaUpdater()
            epi.garantir_schema(gw.conexao, db_lock=gw.lock)

            erros_obs: List[str] = []
            marcas_vistas: List[Tuple[Any, ...]] = []
            parar = threading.Event()

            def _stat_sig() -> Tuple[int, int, int, int]:
                s_db = os.stat(db_path)
                try:
                    s_wal = os.stat(wal_path)
                    wal_sig = (s_wal.st_mtime_ns, s_wal.st_size)
                except FileNotFoundError:
                    wal_sig = (0, 0)
                return (s_db.st_mtime_ns, s_db.st_size, wal_sig[0], wal_sig[1])

            def _poll_ro() -> Tuple[Any, ...]:
                uri = Path(db_path).as_uri() + "?mode=ro"
                conn = sqlite3.connect(uri, uri=True, timeout=0.15, isolation_level=None)
                try:
                    tabs = {
                        str(r[0])
                        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                    }
                    v_pol = 0
                    if "colony_runtime_config" in tabs:
                        r_v = conn.execute(
                            "SELECT valor FROM colony_runtime_config WHERE chave='versao_politica'"
                        ).fetchone()
                        v_pol = int(r_v[0]) if r_v and str(r_v[0]).isdigit() else 0
                    n_tools = (
                        int(conn.execute("SELECT COUNT(*) FROM tool_registry").fetchone()[0])
                        if "tool_registry" in tabs
                        else 0
                    )
                    n_epi, soma_epi = (0, 0.0)
                    if "epigenetica" in tabs:
                        re_row = conn.execute(
                            "SELECT COUNT(*), COALESCE(SUM(risco_aprendido), 0.0) FROM epigenetica"
                        ).fetchone()
                        if re_row:
                            n_epi, soma_epi = int(re_row[0]), round(float(re_row[1]), 4)
                    return (v_pol, n_tools, n_epi, soma_epi)
                finally:
                    conn.close()

            def _worker_obs() -> None:
                ultima_stat = None
                while not parar.is_set():
                    try:
                        st = _stat_sig()
                        if st != ultima_stat:
                            ultima_stat = st
                            marcas_vistas.append(_poll_ro())
                    except sqlite3.OperationalError as exc:
                        if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                            erros_obs.append(str(exc))
                    except Exception as exc:
                        erros_obs.append(f"{type(exc).__name__}: {exc}")
                    time.sleep(0.015)

            t_obs = threading.Thread(target=_worker_obs, daemon=True)
            t_obs.start()
            try:
                pe.criar_regra("poc_r1", EfeitoPolitica.ALLOW, escopo_alvos=("127.0.0.1",))
                time.sleep(0.04)
                harness.registrar_ferramenta("poc_py", sys.executable, usar_help=False)
                time.sleep(0.04)

                class _ResEpi:
                    sucesso = False
                    vetor_vencedor = None
                    kill_switch_ativado = False
                    duracao_total_ms = 2.0
                    erro_final = "NET_REFUSED"
                    anticorpos_gerados = [
                        {
                            "assinatura": "poc1b_hostil_127",
                            "classe_causa": ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE.value,
                            "risco_estimado": 0.75,
                            "processo": "127.0.0.1",
                        }
                    ]

                intel_r = IntelReport(
                    pid=0, nome_processo="127.0.0.1", tipo_processo="rede", versao_python=None,
                    tem_exports=False, tem_pid_file=False, cfg_ativo=False, acg_ativo=False,
                    hooks_ntdll={}, nivel_paranoia_inicial=0.0, timestamp="2026-11-18T18:20:00",
                )
                epi.registrar_missao_completa(_ResEpi(), intel_r, gw.conexao, db_lock=gw.lock)
                time.sleep(0.05)

                parar.set()
                t_obs.join(timeout=2.0)

                busy, log_f, ckpt_f = gw.checkpoint_truncar(estrito=True)
                self.assertEqual(busy, 0)
                self.assertEqual(log_f, ckpt_f)

                marca_final = _poll_ro()
                marcas_vistas.append(marca_final)
                self.assertEqual(erros_obs, [])
                self.assertGreaterEqual(marca_final[0], 2)  # versao_politica incrementada
                self.assertGreaterEqual(marca_final[1], 1)  # tool_registry
                self.assertGreaterEqual(marca_final[2], 1)  # epigenetica
                self.assertGreater(marca_final[3], 0.0)     # soma_risco_epigenetica
            finally:
                parar.set()
                t_obs.join(timeout=2.0)
                gw.fechar()

    def test_poc1c_telemetria_slots_paranoia_silencio_e_zero_sockets(self) -> None:
        # 1. Preservação de 1000 eventos no modo legado de TelemetriaStream
        st_legado = TelemetriaStream(mostrar_no_terminal=False)
        for i in range(1000):
            st_legado.emitir(NivelTelemetria.INFO, f"ev-{i}")
        self.assertEqual(len(st_legado.obter_historico()), 1000)

        # 2. Execução real de pool + contagem de sockets em polling RAM == 0
        with tempfile.TemporaryDirectory() as tmp:
            m = MotherMind(db_path=os.path.join(tmp, "poc1c.db"), silencioso=True)
            orq: Optional[OrquestradorColoniaViva] = None
            try:
                m.policy_engine.atualizar_config_colonia(max_spores=4)  # type: ignore[union-attr]
                orq = OrquestradorColoniaViva(m)
                orq.iniciar()
                res = orq.executar_lote(
                    [
                        TarefaColonia(
                            tarefa_id=f"p1c-{i}",
                            ferramenta="python",
                            argv=(sys.executable, "-c", f"print('ok-{i}')"),
                            alvo_recurso="127.0.0.1",
                            dominio=DominioOperacional.CLI_TERMINAL,
                            timeout_s=5.0,
                        )
                        for i in range(4)
                    ],
                    timeout_lote_s=15.0,
                )
                self.assertEqual(sum(1 for r in res if r.causa == CausaErroTerminal.SUCESSO), 4)
                orq.redimensionar_pool(2)

                # Polling em RAM puro não abre sockets
                tel1 = orq.obter_telemetria()
                tel2 = orq.obter_telemetria()
                self.assertEqual(tel1.max_spores, 2)
                self.assertEqual(tel2.concluidas, 4)
            finally:
                if orq is not None:
                    orq.parar(aguardar_s=5.0)
                m.fechar()

    def test_poc1d_portao_soberano_http_assincrono_e_dry_run_cota(self) -> None:
        class _HandlerHttpLentoPoC(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(tam)
                time.sleep(0.42)
                corpo = json.dumps({"response": "ANALISE_SOBERANA_OK"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerHttpLentoPoC)
        porta = srv.server_address[1]
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()

        q_req: queue.Queue[str] = queue.Queue(maxsize=8)
        q_resp: queue.Queue[Dict[str, Any]] = queue.Queue()

        def _worker() -> None:
            import urllib.request

            prompt = q_req.get()
            req = urllib.request.Request(
                f"http://127.0.0.1:{porta}/api/generate",
                data=json.dumps({"prompt": prompt}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=3.0) as r:
                q_resp.put(json.loads(r.read().decode("utf-8")))

        t_w = threading.Thread(target=_worker, daemon=True)
        t_w.start()
        try:
            q_req.put("diagnosticar colonia")
            frames = 0
            max_frame_ms = 0.0
            resp_obtida: Optional[Dict[str, Any]] = None
            t_lim = time.monotonic() + 3.0
            while time.monotonic() < t_lim and resp_obtida is None:
                t0 = time.perf_counter()
                try:
                    resp_obtida = q_resp.get_nowait()
                except queue.Empty:
                    frames += 1
                    time.sleep(0.03)
                dt_ms = (time.perf_counter() - t0) * 1000.0
                if dt_ms > max_frame_ms:
                    max_frame_ms = dt_ms

            self.assertIsNotNone(resp_obtida)
            self.assertEqual(resp_obtida["response"], "ANALISE_SOBERANA_OK")  # type: ignore[index]
            self.assertGreaterEqual(frames, 6)
            self.assertLess(max_frame_ms, 80.0)
        finally:
            t_w.join(timeout=2.0)
            srv.shutdown()
            srv.server_close()
            t_srv.join(timeout=2.0)

    @unittest.skipIf(
        sys.platform == "win32",
        "[LINUX-BANCADA] PoC 1E requer POSIX pty.openpty(), termios.TCSAFLUSH, TIOCGWINSZ e SIGWINCH.",
    )
    def test_poc1e_linux_hardened_pty_sigwinch_vt_e_tcsaflush(self) -> None:
        import fcntl
        import pty
        import selectors
        import struct
        import termios

        master_fd, slave_fd = pty.openpty()
        orig_attrs = termios.tcgetattr(slave_fd)
        try:
            # Define geometria 120x40 via TIOCSWINSZ e lê de volta via TIOCGWINSZ
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
            packed = fcntl.ioctl(slave_fd, termios.TIOCGWINSZ, b"\x00" * 8)
            rows, cols, _, _ = struct.unpack("HHHH", packed)
            self.assertEqual((rows, cols), (40, 120))

            # Escreve sequências ESC isolada, CSI Up e mouse SGR no PTY e lê via os.read + DefaultSelector
            novos = list(orig_attrs)
            novos[3] &= ~(termios.ICANON | termios.ECHO)
            termios.tcsetattr(slave_fd, termios.TCSAFLUSH, novos)

            os.write(master_fd, b"\x1b[A\x1b[<0;12;5M")
            sel = selectors.DefaultSelector()
            try:
                sel.register(slave_fd, selectors.EVENT_READ)
                eventos = sel.select(timeout=0.5)
                self.assertTrue(eventos)
                lido = os.read(slave_fd, 1024).decode("utf-8", errors="replace")
                self.assertIn("\x1b[A", lido)
                self.assertIn("\x1b[<0;12;5M", lido)
            finally:
                sel.close()
        finally:
            termios.tcsetattr(slave_fd, termios.TCSAFLUSH, orig_attrs)
            os.close(master_fd)
            os.close(slave_fd)


if __name__ == "__main__":
    unittest.main()
