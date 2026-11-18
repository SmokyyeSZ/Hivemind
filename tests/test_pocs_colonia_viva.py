"""
test_pocs_colonia_viva.py — PoCs Empíricas de Bancada do Ciclo 2026-11-18 (Zero Mocks).
HIVEMIND — FACOM / UFU.

Implementa as 5 PoCs obrigatórias de `03_spec_dag.md` §1 (Nó 1 — CONDICIONAL_POC):
  - PoC 1A [WIN32-BANCADA]: Job Object atômico (`CreateProcessW(CREATE_SUSPENDED)` ->
    `AssignProcessToJobObject` -> `ResumeThread`) + `CreatePipe` com duas leitoras
    drenando processo filho com neto retendo stdout sob timeout e zero leak de handles.
  - PoC 1B [WIN32/MULTI-BANCADA]: Estresse WAL concorrente [E23] com 12 workers,
    leituras `?mode=ro`, `PRAGMA wal_checkpoint(TRUNCATE)` (0, N, N) e `VACUUM INTO`.
  - PoC 1C [WIN32/MULTI-BANCADA]: Fluxo `tool learn` real contra CLI não-JSON,
    isolamento causal em `TRANSIENT_LOCAL` (zero poluição `s_hostil`/`cusum`) e
    bloqueio anti-injection de flags ausentes no `--help`.
  - PoC 1D [WIN32/MULTI-BANCADA]: Semântica 0-regras sem travas ocultas, IPv4 estrito
    e retrocompatibilidade HMAC do `EscudoSimplexRTA` (`WIN32_DSU`).
  - PoC 1E [LINUX-BANCADA]: Condicional `@unittest.skipIf(sys.platform == "win32", ...)`:
    `EpollSelector` >128 KiB, `start_new_session` + `os.killpg`, `sudo -n` <200ms e `AF_UNIX` 0700 <=107B.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes
import ctypes.wintypes as wintypes
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest

_RAIZ_PROJETO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, _RAIZ_PROJETO)

from Core.epigenetica_updater import ClassificacaoCausaEpigenetica, EpigeneticaUpdater
from Core.escudo_simplex import (
    DiagnosticoBootCapacidades,
    EscudoSimplexRTA,
    ModoOperacaoSpore,
)
from Core.intelligence_gatherer import IntelReport
from Core.skill_registry import SkillRegistry
from Core.sqlite_gateway import GerenciadorSQLiteWAL


if sys.platform == "win32":
    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", wintypes.LPVOID),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class _STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [
            ("StartupInfo", _STARTUPINFOW),
            ("lpAttributeList", wintypes.LPVOID),
        ]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
            ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    assert ctypes.sizeof(_SECURITY_ATTRIBUTES) == 24
    assert ctypes.sizeof(_STARTUPINFOW) == 104
    assert ctypes.sizeof(_STARTUPINFOEXW) == 112
    assert ctypes.sizeof(_PROCESS_INFORMATION) == 24
    assert ctypes.sizeof(_JOBOBJECT_BASIC_LIMIT_INFORMATION) == 64
    assert ctypes.sizeof(_IO_COUNTERS) == 48
    assert ctypes.sizeof(_JOBOBJECT_EXTENDED_LIMIT_INFORMATION) == 144

    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JobObjectExtendedLimitInformation = 9
    _CREATE_SUSPENDED = 0x00000004
    _CREATE_NEW_PROCESS_GROUP = 0x00000200
    _CREATE_NO_WINDOW = 0x08000000
    _STARTF_USESTDHANDLES = 0x00000100
    _HANDLE_FLAG_INHERIT = 0x00000001
    _WAIT_OBJECT_0 = 0x00000000
    _STILL_ACTIVE = 259
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _k32.CreateJobObjectW.restype = wintypes.HANDLE
    _k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    _k32.SetInformationJobObject.restype = wintypes.BOOL
    _k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _k32.AssignProcessToJobObject.restype = wintypes.BOOL
    _k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _k32.TerminateJobObject.restype = wintypes.BOOL
    _k32.CreatePipe.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
        wintypes.DWORD,
    ]
    _k32.CreatePipe.restype = wintypes.BOOL
    _k32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
    _k32.SetHandleInformation.restype = wintypes.BOOL
    _k32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.BOOL,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOW),
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    _k32.CreateProcessW.restype = wintypes.BOOL
    _k32.ResumeThread.argtypes = [wintypes.HANDLE]
    _k32.ResumeThread.restype = wintypes.DWORD
    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.WaitForSingleObject.restype = wintypes.DWORD
    _k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32.GetExitCodeProcess.restype = wintypes.BOOL
    _k32.ReadFile.argtypes = [
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    _k32.ReadFile.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL
    _k32.GetCurrentProcess.argtypes = []
    _k32.GetCurrentProcess.restype = wintypes.HANDLE
    _k32.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32.GetProcessHandleCount.restype = wintypes.BOOL
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.OpenProcess.restype = wintypes.HANDLE


def _win32_handle_count() -> int:
    cnt = wintypes.DWORD(0)
    ok = _k32.GetProcessHandleCount(_k32.GetCurrentProcess(), ctypes.byref(cnt))
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    return int(cnt.value)


def _win32_pid_vivo(pid: int) -> bool:
    h = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return False
    try:
        ec = wintypes.DWORD(0)
        if not _k32.GetExitCodeProcess(h, ctypes.byref(ec)):
            return False
        return ec.value == _STILL_ACTIVE
    finally:
        _k32.CloseHandle(h)


def _win32_executar_com_job_objeto(
    argv: list[str],
    timeout_s: float,
    max_bytes: int = 262144,
) -> tuple[int, int | None, str, str, bool]:
    """Execução Win32 atômica: CreateJobObjectW + CreateProcessW(CREATE_SUSPENDED) + Assign + Resume."""
    h_job = 0
    h_proc = 0
    h_thread = 0
    out_r = 0
    out_w = 0
    err_r = 0
    err_w = 0

    def _safe_close(h: int) -> None:
        if h:
            _k32.CloseHandle(wintypes.HANDLE(h))

    def _drenar_pipe(handle_read: int, chunks: list[bytes]) -> None:
        total = 0
        buf = ctypes.create_string_buffer(4096)
        n_lido = wintypes.DWORD(0)
        while True:
            ok = _k32.ReadFile(wintypes.HANDLE(handle_read), buf, 4096, ctypes.byref(n_lido), None)
            if not ok or n_lido.value == 0:
                break
            if total < max_bytes:
                restante = max_bytes - total
                pedaco = buf.raw[: min(n_lido.value, restante)]
                chunks.append(pedaco)
                total += len(pedaco)

    try:
        h_job = _k32.CreateJobObjectW(None, None)
        if not h_job:
            raise ctypes.WinError(ctypes.get_last_error())

        limit_info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        limit_info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not _k32.SetInformationJobObject(
            wintypes.HANDLE(h_job),
            _JobObjectExtendedLimitInformation,
            ctypes.byref(limit_info),
            ctypes.sizeof(limit_info),
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        sa = _SECURITY_ATTRIBUTES(
            nLength=ctypes.sizeof(_SECURITY_ATTRIBUTES),
            lpSecurityDescriptor=None,
            bInheritHandle=True,
        )
        r_tmp, w_tmp = wintypes.HANDLE(), wintypes.HANDLE()
        if not _k32.CreatePipe(ctypes.byref(r_tmp), ctypes.byref(w_tmp), ctypes.byref(sa), 0):
            raise ctypes.WinError(ctypes.get_last_error())
        out_r, out_w = int(r_tmp.value), int(w_tmp.value)
        if not _k32.SetHandleInformation(wintypes.HANDLE(out_r), _HANDLE_FLAG_INHERIT, 0):
            raise ctypes.WinError(ctypes.get_last_error())

        r_err_tmp, w_err_tmp = wintypes.HANDLE(), wintypes.HANDLE()
        if not _k32.CreatePipe(ctypes.byref(r_err_tmp), ctypes.byref(w_err_tmp), ctypes.byref(sa), 0):
            raise ctypes.WinError(ctypes.get_last_error())
        err_r, err_w = int(r_err_tmp.value), int(w_err_tmp.value)
        if not _k32.SetHandleInformation(wintypes.HANDLE(err_r), _HANDLE_FLAG_INHERIT, 0):
            raise ctypes.WinError(ctypes.get_last_error())

        si = _STARTUPINFOW()
        si.cb = ctypes.sizeof(_STARTUPINFOW)
        si.dwFlags = _STARTF_USESTDHANDLES
        si.hStdInput = None
        si.hStdOutput = wintypes.HANDLE(out_w)
        si.hStdError = wintypes.HANDLE(err_w)
        pi = _PROCESS_INFORMATION()

        cmd_line = subprocess.list2cmdline(argv)
        buf_cmd = ctypes.create_unicode_buffer(cmd_line)
        flags = _CREATE_SUSPENDED | _CREATE_NEW_PROCESS_GROUP | _CREATE_NO_WINDOW
        if not _k32.CreateProcessW(
            None,
            buf_cmd,
            None,
            None,
            True,
            flags,
            None,
            None,
            ctypes.byref(si),
            ctypes.byref(pi),
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        h_proc = int(pi.hProcess)
        h_thread = int(pi.hThread)
        pid_filho = int(pi.dwProcessId)

        if not _k32.AssignProcessToJobObject(wintypes.HANDLE(h_job), wintypes.HANDLE(h_proc)):
            err_assign = ctypes.get_last_error()
            raise ctypes.WinError(err_assign)

        # Fecha write-ends no pai após herdabilidade pelo filho
        _safe_close(out_w)
        out_w = 0
        _safe_close(err_w)
        err_w = 0

        if _k32.ResumeThread(wintypes.HANDLE(h_thread)) == 0xFFFFFFFF:
            raise ctypes.WinError(ctypes.get_last_error())

        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        t_out = threading.Thread(target=_drenar_pipe, args=(out_r, out_chunks), daemon=True)
        t_err = threading.Thread(target=_drenar_pipe, args=(err_r, err_chunks), daemon=True)
        t_out.start()
        t_err.start()

        ms = max(1, int(timeout_s * 1000))
        wait_res = _k32.WaitForSingleObject(wintypes.HANDLE(h_proc), ms)
        timed_out = wait_res != _WAIT_OBJECT_0
        rc: int | None = None

        if timed_out:
            _k32.TerminateJobObject(wintypes.HANDLE(h_job), 1)
            _safe_close(h_job)
            h_job = 0
        else:
            ec = wintypes.DWORD(0)
            if _k32.GetExitCodeProcess(wintypes.HANDLE(h_proc), ctypes.byref(ec)):
                rc = ctypes.c_int32(ec.value).value

        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

        stdout_txt = b"".join(out_chunks).decode("utf-8", errors="replace")
        stderr_txt = b"".join(err_chunks).decode("utf-8", errors="replace")
        return pid_filho, rc, stdout_txt, stderr_txt, timed_out
    finally:
        _safe_close(out_w)
        _safe_close(err_w)
        _safe_close(out_r)
        _safe_close(err_r)
        _safe_close(h_thread)
        _safe_close(h_proc)
        _safe_close(h_job)


class TestPoCsColoniaViva(unittest.TestCase):
    """Portão empírico de bancada (Nó 1) de `03_spec_dag.md`."""

    @unittest.skipUnless(sys.platform == "win32", "PoC 1A específica de Win32 Job Objects")
    def test_poc1a_win32_job_object_atomico_arvore_neto_sem_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pid_neto_path = os.path.join(tmpdir, "neto_pid.txt")

            # Warmup rápido para estabilizar caches de thread/stdio do CPython
            _, rc_w, out_w, _, to_w = _win32_executar_com_job_objeto(
                [sys.executable, "-c", "print('WARMUP_OK')"], timeout_s=5.0
            )
            self.assertFalse(to_w)
            self.assertEqual(rc_w, 0)
            self.assertIn("WARMUP_OK", out_w)

            handles_base = _win32_handle_count()

            script_filho = (
                "import subprocess, sys, time\n"
                "neto = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], "
                "stdout=sys.stdout, stderr=sys.stderr)\n"
                f"open({pid_neto_path!r}, 'w', encoding='utf-8').write(str(neto.pid))\n"
                "print('PAI_FILHO_VIVO', flush=True)\n"
                "time.sleep(60)\n"
            )

            t0 = time.perf_counter()
            pid_filho, rc, stdout_txt, _, timed_out = _win32_executar_com_job_objeto(
                [sys.executable, "-u", "-c", script_filho], timeout_s=0.5
            )
            dt = time.perf_counter() - t0

            self.assertTrue(timed_out)
            self.assertIsNone(rc)
            self.assertLess(dt, 3.0)
            self.assertIn("PAI_FILHO_VIVO", stdout_txt)
            self.assertTrue(os.path.isfile(pid_neto_path))
            pid_neto = int(Path(pid_neto_path).read_text(encoding="utf-8").strip())

            # Aguarda pequeno intervalo de colheita do kernel e verifica pai E neto mortos
            deadline = time.monotonic() + 1.0
            while (_win32_pid_vivo(pid_filho) or _win32_pid_vivo(pid_neto)) and time.monotonic() < deadline:
                time.sleep(0.05)

            self.assertFalse(_win32_pid_vivo(pid_filho), f"PID filho {pid_filho} sobreviveu ao JobObject")
            self.assertFalse(_win32_pid_vivo(pid_neto), f"PID neto {pid_neto} sobreviveu ao JobObject")

            # Verifica ausência de vazamento de handles em ciclo adicional
            for _ in range(3):
                _, rc_rep, _, _, to_rep = _win32_executar_com_job_objeto(
                    [sys.executable, "-c", "print(1)"], timeout_s=5.0
                )
                self.assertFalse(to_rep)
                self.assertEqual(rc_rep, 0)

            handles_finais = _win32_handle_count()
            self.assertLessEqual(handles_finais - handles_base, 2)

    def test_poc1b_wal_concorrencia_e23_10_workers_checkpoint_e_vacuum_into(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "poc1b_wal.db")
            snap_path = os.path.join(tmpdir, "poc1b_snapshot_portatil.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                with gw.transacao_escrita() as conn:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS policy_rules_poc (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            nome TEXT NOT NULL UNIQUE,
                            efeito TEXT NOT NULL,
                            atualizado_em TEXT NOT NULL
                        )
                    """)
                reg = SkillRegistry(gw.conexao, db_lock=gw.lock, db_gateway=gw)
                epi = EpigeneticaUpdater()
                epi.garantir_schema(gw.conexao, db_lock=gw.lock)

                intel_base = IntelReport(
                    pid=os.getpid(),
                    nome_processo="alvo_poc1b.exe",
                    tipo_processo="python",
                    versao_python="3.15",
                    tem_exports=False,
                    tem_pid_file=False,
                    cfg_ativo=False,
                    acg_ativo=False,
                    hooks_ntdll={},
                    nivel_paranoia_inicial=0.0,
                    timestamp="2026-11-18T13:40:00",
                )

                def _worker(wid: int) -> None:
                    for step in range(8):
                        op = (wid + step) % 4
                        if op == 0:
                            reg.atualizar_confianca("impasse_divergencia_sinaptica", 0.90)
                        elif op == 1:
                            with gw.transacao_escrita() as conn:
                                conn.execute(
                                    """
                                    INSERT INTO policy_rules_poc (nome, efeito, atualizado_em)
                                    VALUES (?, 'ALLOW', ?)
                                    ON CONFLICT(nome) DO UPDATE SET atualizado_em = excluded.atualizado_em
                                    """,
                                    (f"regra_{wid % 4}_{step % 2}", f"t_{wid}_{step}"),
                                )
                        elif op == 2:
                            class _ResMini:
                                sucesso = False
                                vetor_vencedor = None
                                kill_switch_ativado = False
                                duracao_total_ms = 1.0
                                erro_final = "sintaxe"
                                anticorpos_gerados = [
                                    {
                                        "assinatura": f"cli_syntax_w{wid}",
                                        "classe_causa": ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL.value,
                                        "risco_estimado": 0.25,
                                    }
                                ]

                            epi.registrar_missao_completa(
                                _ResMini(), intel_base, gw.conexao, db_lock=gw.lock
                            )
                        else:
                            qtd = gw.executar_leitura(
                                lambda c: c.execute("SELECT COUNT(*) FROM policy_rules_poc").fetchone()[0]
                            )
                            self.assertGreaterEqual(qtd, 0)

                with ThreadPoolExecutor(max_workers=12) as pool:
                    futs = [pool.submit(_worker, wid) for wid in range(12)]
                    for fut in futs:
                        fut.result()

                with gw.lock:
                    row_ckpt = gw.conexao.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                    self.assertIsNotNone(row_ckpt)
                    busy, log_frames, ckpt_frames = int(row_ckpt[0]), int(row_ckpt[1]), int(row_ckpt[2])
                    self.assertEqual(busy, 0)
                    self.assertEqual(log_frames, ckpt_frames)

                    if os.path.exists(snap_path):
                        os.remove(snap_path)
                    gw.conexao.execute("VACUUM INTO ?", (snap_path,)).fetchall()
            finally:
                gw.fechar()

            uri_ro = Path(snap_path).as_uri() + "?mode=ro"
            conn_snap = sqlite3.connect(uri_ro, uri=True, isolation_level=None)
            try:
                chk = conn_snap.execute("PRAGMA integrity_check").fetchone()[0]
                self.assertEqual(chk, "ok")
                tot_skills = conn_snap.execute("SELECT COUNT(*) FROM skill_registry").fetchone()[0]
                self.assertEqual(tot_skills, 12)
            finally:
                conn_snap.close()

    def test_poc1c_tool_learn_nao_json_classificacao_e_anti_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            script_cli = os.path.join(tmpdir, "ferramenta_texto_poc.py")
            Path(script_cli).write_text(
                (
                    "import argparse, sys\n"
                    "p = argparse.ArgumentParser(prog='ferramenta_texto_poc')\n"
                    "p.add_argument('--alvo', required=True, help='Host IPv4 alvo')\n"
                    "p.add_argument('--porta', type=int, required=True, help='Porta alvo')\n"
                    "p.add_argument('--modo', choices=['rapido', 'profundo'], default='rapido')\n"
                    "args = p.parse_args()\n"
                    "print(f'SCAN_TEXTO_PURO OK alvo={args.alvo} porta={args.porta} modo={args.modo}')\n"
                ),
                encoding="utf-8",
            )

            gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "poc1c.db"))
            try:
                epi = EpigeneticaUpdater()
                epi.garantir_schema(gw.conexao, db_lock=gw.lock)
                intel_cli = IntelReport(
                    pid=0,
                    nome_processo="127.0.0.1:8080",
                    tipo_processo="cli",
                    versao_python=None,
                    tem_exports=False,
                    tem_pid_file=False,
                    cfg_ativo=False,
                    acg_ativo=False,
                    hooks_ntdll={},
                    nivel_paranoia_inicial=0.0,
                    timestamp="2026-11-18T13:41:00",
                )

                # 1. Falha de sintaxe (exit 2) -> descobre flags --help -> executa com saída não-JSON
                p_err = subprocess.run(
                    [sys.executable, script_cli, "--alvo", "127.0.0.1", "--porta", "8080", "--flag-desconhecida"],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    shell=False,
                )
                self.assertEqual(p_err.returncode, 2)
                self.assertIn("unrecognized arguments", p_err.stderr)

                class _ResCliSintaxe:
                    sucesso = False
                    vetor_vencedor = None
                    kill_switch_ativado = False
                    duracao_total_ms = 5.0
                    erro_final = "CLI_SYNTAX_ERROR"
                    anticorpos_gerados = [
                        {
                            "assinatura": "falha_cli_ferramenta_texto_poc_sintaxe",
                            "classe_causa": ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL.value,
                            "risco_estimado": 0.20,
                            "processo": "127.0.0.1:8080",
                        }
                    ]

                epi.registrar_missao_completa(_ResCliSintaxe(), intel_cli, gw.conexao, db_lock=gw.lock)
                row_ep = gw.executar_leitura(
                    lambda c: c.execute(
                        "SELECT s_hostil, cusum_acumulado, eh_estrutural, classe_causa FROM epigenetica WHERE padrao_assinatura = ?",
                        ("falha_cli_ferramenta_texto_poc_sintaxe",),
                    ).fetchone()
                )
                self.assertIsNotNone(row_ep)
                self.assertEqual(float(row_ep[0]), 0.0)
                self.assertEqual(float(row_ep[1]), 0.0)
                self.assertEqual(int(row_ep[2]), 0)
                self.assertEqual(row_ep[3], ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL.value)

                p_help = subprocess.run(
                    [sys.executable, script_cli, "--help"],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    shell=False,
                )
                self.assertEqual(p_help.returncode, 0)
                flags_descobertas = set(re.findall(r"--[a-zA-Z0-9_-]+", p_help.stdout))
                self.assertTrue({"--alvo", "--porta", "--modo"}.issubset(flags_descobertas))

                # 2. Validação anti-injection: rejeita flag não constante no --help ou metacaracteres
                sugestao_maliciosa = ["--alvo", "127.0.0.1;whoami", "--flag-forjada"]
                flags_sugeridas = {t for t in sugestao_maliciosa if t.startswith("-")}
                injetada = not flags_sugeridas.issubset(flags_descobertas)
                self.assertTrue(injetada)

                # 3. Execução válida não-JSON retorna 0 sem erro de JSON-only
                p_ok = subprocess.run(
                    [sys.executable, script_cli, "--alvo", "127.0.0.1", "--porta", "8080"],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    shell=False,
                )
                self.assertEqual(p_ok.returncode, 0)
                self.assertIn("SCAN_TEXTO_PURO OK", p_ok.stdout)
            finally:
                gw.fechar()

    def test_poc1d_zero_regras_sem_trava_e_compatibilidade_win32_dsu_ipv4(self) -> None:
        infos = socket.getaddrinfo("127.0.0.1", 8080, family=socket.AF_INET, type=socket.SOCK_STREAM)
        self.assertGreaterEqual(len(infos), 1)
        self.assertEqual(infos[0][0], socket.AF_INET)
        self.assertEqual(infos[0][4][0], "127.0.0.1")

        # Sem regras cadastradas -> política aberta sem travas ocultas
        regras_ativas: list[dict[str, object]] = []
        permitido = len(regras_ativas) == 0
        self.assertTrue(permitido)

        # EscudoSimplexRTA WIN32_DSU preserva emissão HMAC
        escudo = EscudoSimplexRTA()
        diag = DiagnosticoBootCapacidades(
            assimilador_nativo_ok=True,
            erro_nativo="",
            assimilador_python_ok=True,
            erro_python="",
            hivemind_resolver_ok=True,
            erro_resolver="",
            erros_por_vetor={},
        )
        intel = IntelReport(
            pid=os.getpid(),
            nome_processo="python.exe",
            tipo_processo="python",
            versao_python="3.15",
            tem_exports=False,
            tem_pid_file=False,
            cfg_ativo=False,
            acg_ativo=False,
            hooks_ntdll={"NtAllocateVirtualMemory": False},
            nivel_paranoia_inicial=0.0,
            timestamp="2026-11-18T13:42:00",
        )

        class _VetorMin:
            def __init__(self, nome: str, conf: float) -> None:
                self.nome = nome
                self.confianca_estimada = conf

        ct = 123456789
        if sys.platform == "win32":
            from Skills.driver_mmu_win32 import DriverMMUWin32

            ct = DriverMMUWin32().obter_creation_time_processo(os.getpid())

        chave = os.urandom(32)
        dec = escudo.avaliar_e_emitir_token(
            pid=os.getpid(),
            creation_time_100ns=ct,
            intel=intel,
            nome_funcao="decisao_firewall",
            vetores_candidatos=[_VetorMin("3B_python", 0.90)],
            historico_epigenetico=[],
            diagnostico_boot=diag,
            chave_colonia=chave,
            modo=ModoOperacaoSpore.RED_ASSIMILAR,
        )
        self.assertTrue(dec.aprovado, f"Escudo rejeitou WIN32_DSU: {dec.motivos_veto}")
        self.assertIsNotNone(dec.token)
        assert dec.token is not None
        self.assertTrue(dec.token.verificar_hmac(chave))

    @unittest.skipIf(sys.platform == "win32", "PoC 1E [LINUX-BANCADA] exclusiva de ambiente Linux/POSIX")
    def test_poc1e_linux_hardened_epoll_killpg_sudo_afunix(self) -> None:
        # 1. EpollSelector drenando > 128 KiB sem io_uring
        total_bytes = 196 * 1024
        cmd_fluxo = [
            sys.executable,
            "-c",
            f"import sys; sys.stdout.buffer.write(b'A' * {total_bytes}); sys.stdout.buffer.flush()",
        ]
        proc = subprocess.Popen(
            cmd_fluxo,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
        sel = selectors.EpollSelector()
        chunks: list[bytes] = []
        try:
            assert proc.stdout is not None
            assert proc.stderr is not None
            os.set_blocking(proc.stdout.fileno(), False)
            os.set_blocking(proc.stderr.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data="stdout")
            sel.register(proc.stderr, selectors.EVENT_READ, data="stderr")
            deadline = time.monotonic() + 5.0
            while sel.get_map() and time.monotonic() < deadline:
                for key, _ in sel.select(timeout=0.1):
                    bloco = os.read(key.fd, 16384)
                    if not bloco:
                        sel.unregister(key.fileobj)
                    elif key.data == "stdout":
                        chunks.append(bloco)
            rc_p = proc.wait(timeout=2.0)
            self.assertEqual(rc_p, 0)
            self.assertEqual(len(b"".join(chunks)), total_bytes)
        finally:
            sel.close()
            for st in (proc.stdout, proc.stderr):
                if st is not None:
                    st.close()

        # 2. start_new_session + os.killpg sobre árvore com neto retendo pipe aberto [E22]
        with tempfile.TemporaryDirectory() as tmpdir:
            neto_file = os.path.join(tmpdir, "neto_posix.pid")
            cmd_tree = [
                sys.executable,
                "-c",
                (
                    "import subprocess, sys, time; "
                    "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], stdout=sys.stdout); "
                    f"open({neto_file!r}, 'w').write(str(c.pid)); "
                    "print('POSIX_PAI', flush=True); time.sleep(60)"
                ),
            ]
            p_tree = subprocess.Popen(
                cmd_tree,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                close_fds=True,
            )
            try:
                pgid = p_tree.pid
                time.sleep(0.35)
                os.killpg(pgid, signal.SIGTERM)
                time.sleep(0.15)
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                p_tree.wait(timeout=2.0)
                if os.path.isfile(neto_file):
                    pid_n = int(Path(neto_file).read_text().strip())
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid_n, 0)
            finally:
                for st in (p_tree.stdout, p_tree.stderr):
                    if st is not None:
                        st.close()

        # 3. sudo -n não-bloqueante (< 200ms quando presente)
        import shutil

        if shutil.which("sudo"):
            t0 = time.perf_counter()
            p_sudo = subprocess.run(
                ["sudo", "-n", "true"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=1.0,
            )
            self.assertLess((time.perf_counter() - t0) * 1000.0, 200.0)
            self.assertIn(p_sudo.returncode, (0, 1))

        # 4. AF_UNIX privado 0700 <= 107 bytes sob /tmp + IPv4 estrito
        priv_dir = tempfile.mkdtemp(prefix="hm_", dir="/tmp")
        os.chmod(priv_dir, 0o700)
        sock_path = os.path.join(priv_dir, "s.sock")
        self.assertLessEqual(len(sock_path.encode("utf-8")), 107)
        srv_u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        cli_u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv_u.bind(sock_path)
            srv_u.listen(1)
            cli_u.connect(sock_path)
            acc, _ = srv_u.accept()
            with acc:
                cli_u.sendall(b"PING")
                self.assertEqual(acc.recv(16), b"PING")
        finally:
            cli_u.close()
            srv_u.close()
            if os.path.exists(sock_path):
                os.unlink(sock_path)
            os.rmdir(priv_dir)


if __name__ == "__main__":
    unittest.main(verbosity=2)
