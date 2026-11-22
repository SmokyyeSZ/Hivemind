"""
test_pocs_unificacao_bancada.py — PoCs Empíricas de Bancada (Nó 1 — Zero Mocks).
HIVEMIND — FACOM/UFU.

Validação empírica em hardware/runtime real (Python 3.15.0 AMD64 / SQLite 3.53.4 / Win32 x64):
- PoC 1: CPython 3.15.0 PEP 788 sem `import threading` prévio e sob `Py_FinalizeEx` (`Py_IsFinalizing() == 1`),
  preservando o shellcode legado de 81 bytes (`3` call rax).
- PoC 2: Subprocesso x64 nativo com >= 4 threads (`CreateThread`) invocando continuamente função
  em `PAGE_EXECUTE_READ` durante ciclos consecutivos de `assimilar_nativo` -> `desassimilar_nativo`,
  com quiescência por thread (`THREADENTRY32` + `GetThreadContext` `RIP` + `grace_ms`), zero `0xC0000005`,
  `2` páginas `MEM_FREE` e preservação da ordem AST (`aplicar_patch_atomico < liberar_pagina_remota`).
- PoC 3: Estresse concorrente SQLite WAL (`ThreadPoolExecutor(max_workers=12)`) em modo disco WAL e
  `:memory:` serializado, medindo latência p95/p99 e comprovando zero `SQLITE_BUSY` / checkpoint starvation.
- PoC 4: Calibração empírica do Escudo Simplex-RTA + SPRT Log-Odds + Espaço Bicameral Comum sobre
  os cenários reais do repositório (`vitima_sem_simbolos.exe`, `vitima_laboratorio_v2.py`, ACG, CFG,
  hooks 24B, `ACCESS_DENIED`, delírio sináptico e fallback LLM).
"""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
import ctypes
import ctypes.wintypes as wintypes
import inspect
import os
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest

_RAIZ_PROJETO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, _RAIZ_PROJETO)

from Core.epigenetica_updater import EpigeneticaUpdater
from Core.escudo_simplex import (
    AdaptadorEspacoBicameral,
    DiagnosticoBootCapacidades,
    EscudoSimplexRTA,
    ModoOperacaoSpore,
)
from Core.intelligence_gatherer import DiagnosticoStub, IntelligenceGatherer, IntelReport
from Core.python_shellcode_builder import PythonShellcodeBuilder
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.vetor_selector import VetorSelector
from llm_adapter import LlamaCppAdapter
from yuki_e_nythral import HemisferioNythral, HemisferioYuki

if sys.platform == "win32":
    from Core.python_process_detector import PythonProcessDetector
    from Skills.assimilador_nativo import AssimiladorNativo
    from Skills.assimilador_python import AssimiladorPython
    from Skills.driver_mmu_win32 import (
        DriverMMUWin32,
        MEMORY_BASIC_INFORMATION,
        MEM_FREE,
        kernel32,
    )


@unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
class TestPoCsUnificacaoBancada(unittest.TestCase):
    """Suite de PoCs de bancada executáveis contra processos, threads e SQLite reais."""

    def test_poc1_cpython_315_pep788_sem_threading_e_finalizacao(self) -> None:
        """
        PoC 1:
        (a) Preserva `construir_shellcode()` em exatos 81 bytes com 3 `call rax`;
        (b) `construir_shellcode_pep788()` <= 256 bytes;
        (c) `AssimiladorPython` assimila processo Python 3.15.0 vivo SEM `import threading`;
        (d) Durante `Py_FinalizeEx` (`Py_IsFinalizing() == 1` no `__del__`), PEP 788 retorna
            código de saída != 0 (2) sem travar nem emitir `Fatal Python error`.
        """
        builder = PythonShellcodeBuilder()
        sc81 = builder.construir_shellcode(
            0x1111111122222222,
            0x3333333344444444,
            0x5555555566666666,
            0x7777777788888888,
            0x99999999AAAAAAAA,
        )
        self.assertEqual(len(sc81), 81)
        self.assertEqual(sc81.count(b"\xff\xd0"), 3)

        sc788 = builder.construir_shellcode_pep788(
            0x1111111122222222,
            0x2222222233333333,
            0x3333333344444444,
            0x4444444455555555,
            0x5555555566666666,
            0x6666666677777777,
        )
        self.assertLessEqual(len(sc788), 256)

        # (c) Alvo vivo SEM import threading
        codigo_vivo = (
            "import time\n"
            "def decisao_firewall():\n"
            "    return 'BLOQUEADO'\n"
            "print('READY', flush=True)\n"
            "while True:\n"
            "    print('VAL:' + decisao_firewall(), flush=True)\n"
            "    time.sleep(0.2)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-u", "-c", codigo_vivo],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdout is not None
            self.assertEqual(proc.stdout.readline().strip(), "READY")
            assim = AssimiladorPython()
            res = assim.assimilar_python(
                pid=proc.pid,
                nome_funcao="decisao_firewall",
                valor_original="BLOQUEADO",
                valor_assimilado="ASSIMILADO_POC1",
            )
            self.assertTrue(res.sucesso, f"Falha na assimilação 3B sem threading: {res.erro}")
            saidas = [proc.stdout.readline().strip() for _ in range(5)]
            self.assertTrue(
                any("VAL:ASSIMILADO_POC1" in s for s in saidas),
                f"Alvo não emitiu ASSIMILADO_POC1. Saídas: {saidas}",
            )
        finally:
            proc.terminate()
            _, err_v = proc.communicate(timeout=4)
            self.assertNotIn("Fatal Python error", err_v)

        # (d) Finalização real (`Py_FinalizeEx` com `Py_IsFinalizing() == 1` no __del__)
        codigo_fin = (
            "import ctypes, sys\n"
            "_k32 = ctypes.WinDLL('kernel32')\n"
            "_fin = ctypes.pythonapi.Py_IsFinalizing\n"
            "_fin.restype = ctypes.c_int\n"
            "class DestruidorFinal:\n"
            "    def __del__(self):\n"
            "        sys.stderr.write(f'IN_DEL:{_fin()}\\n')\n"
            "        sys.stderr.flush()\n"
            "        _k32.Sleep(1800)\n"
            "g = DestruidorFinal()\n"
            "print('READY', flush=True)\n"
            "_k32.Sleep(400)\n"
        )
        proc_fin = subprocess.Popen(
            [sys.executable, "-u", "-c", codigo_fin],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc_fin.stdout is not None and proc_fin.stderr is not None
            self.assertEqual(proc_fin.stdout.readline().strip(), "READY")
            det = PythonProcessDetector()
            info = det.detectar(proc_fin.pid)
            self.assertTrue(info.suporta_pep788, "Python 3.15.0 deve exportar símbolos PEP 788")

            linha_del = proc_fin.stderr.readline().strip()
            self.assertEqual(linha_del, "IN_DEL:1")

            drv = DriverMMUWin32()
            h_proc = drv.obter_handle_processo(proc_fin.pid)
            try:
                addr_sp = drv.alocar_pagina_remota(h_proc, 8192)
                addr_data = addr_sp + 4096
                payload = builder.montar_shadow_page(
                    shellcode=b"",
                    codigo_python="x = 1",
                    shadow_page_base=addr_sp,
                    addr_gilstate_ensure=info.addr_gilstate_ensure,
                    addr_pyrun_simplestring=info.addr_pyrun_simplestring,
                    addr_gilstate_release=info.addr_gilstate_release,
                    data_page_base=addr_data,
                    addr_view_from_main=info.addr_interpreter_view_from_main,
                    addr_tstate_ensure_from_view=info.addr_threadstate_ensure_from_view,
                    addr_tstate_release=info.addr_threadstate_release,
                    addr_view_close=info.addr_interpreter_view_close,
                    usar_pep788=True,
                )
                drv.escrever_memoria(h_proc, addr_sp, payload.shadow_page_bytes[: payload.shellcode_size])
                buf_data = bytearray(4096)
                cb = b"x = 1\x00"
                buf_data[0x100 : 0x100 + len(cb)] = cb
                drv.escrever_memoria(h_proc, addr_data, bytes(buf_data))
                drv.aplicar_wx(h_proc, addr_sp, max(128, payload.shellcode_size))

                h_th = drv.executar_remoto(h_proc, addr_sp, 0)
                try:
                    ok_wait = drv.aguardar_execucao(h_th, 1200)
                    self.assertTrue(ok_wait, "PEP 788 não pode travar durante Py_FinalizeEx")
                    ec = wintypes.DWORD()
                    kernel32.GetExitCodeThread(wintypes.HANDLE(h_th), ctypes.byref(ec))
                    self.assertNotEqual(ec.value, 0, "Em finalização, shellcode PEP 788 deve retornar != 0")
                    self.assertIn(ec.value, (1, 2))
                finally:
                    drv.fechar_handle(h_th)
                    drv.liberar_pagina_remota(h_proc, addr_sp)
            finally:
                drv.fechar_handle(h_proc)
        finally:
            _, err_fin = proc_fin.communicate(timeout=5)
            self.assertEqual(proc_fin.returncode, 0)
            self.assertNotIn("Fatal Python error", err_fin)

    def test_poc2_quiescencia_dsu_multithread_x64_e_ast_ordem(self) -> None:
        """
        PoC 2:
        Subprocesso nativo x64 com 4 threads OS (`CreateThread`) invocando continuamente função
        em `PAGE_EXECUTE_READ` e dereferenciando o ponteiro de string retornado durante 6 ciclos
        consecutivos de `assimilar_nativo` -> `desassimilar_nativo` com quiescência pré-`VirtualFreeEx`.
        """
        script_mt = textwrap.dedent("""
            import ctypes, ctypes.wintypes as wt, os, sys
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
            k32.VirtualAlloc.restype = ctypes.c_void_p
            k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, ctypes.POINTER(wt.DWORD)]
            k32.VirtualProtect.restype = wt.BOOL
            k32.CreateThread.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
            k32.CreateThread.restype = wt.HANDLE
            k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
            k32.WaitForSingleObject.restype = wt.DWORD

            pid_file = sys.argv[1]
            data_ptr = k32.VirtualAlloc(None, 4096, 0x3000, 0x04)
            ctypes.memmove(data_ptr, b"BLOQUEADO\\x00", 10)
            stop_flag = data_ptr + 0x100
            counters = data_ptr + 0x110

            fn_ptr = k32.VirtualAlloc(None, 4096, 0x3000, 0x04)
            fn_code = (
                b"\\x55\\x48\\x89\\xe5\\x48\\x83\\xec\\x20"
                + b"\\x48\\xb8" + data_ptr.to_bytes(8, "little")
                + b"\\x48\\x83\\xc4\\x20\\x5d\\xc3"
            )
            ctypes.memmove(fn_ptr, fn_code, len(fn_code))
            old = wt.DWORD()
            assert k32.VirtualProtect(ctypes.c_void_p(fn_ptr), 4096, 0x20, ctypes.byref(old))

            worker_ptr = k32.VirtualAlloc(None, 4096, 0x3000, 0x04)
            w = bytearray()
            w += b"\\x53\\x56\\x48\\x83\\xec\\x28\\x48\\x89\\xcb"
            w += b"\\x48\\xbe" + stop_flag.to_bytes(8, "little")
            loop_off = len(w)
            w += b"\\x8b\\x06\\x85\\xc0"
            jnz_pos = len(w)
            w += b"\\x75\\x00"
            w += b"\\x48\\xb8" + fn_ptr.to_bytes(8, "little") + b"\\xff\\xd0"
            w += b"\\x0f\\xb6\\x10"
            w += b"\\xf0\\x48\\xff\\x03"
            jmp_off = len(w)
            w += b"\\xeb" + (loop_off - (jmp_off + 2)).to_bytes(1, "little", signed=True)
            done_off = len(w)
            w[jnz_pos + 1] = done_off - (jnz_pos + 2)
            w += b"\\x48\\x83\\xc4\\x28\\x5e\\x5b\\x31\\xc0\\xc3"
            ctypes.memmove(worker_ptr, bytes(w), len(w))
            assert k32.VirtualProtect(ctypes.c_void_p(worker_ptr), 4096, 0x20, ctypes.byref(old))

            threads = []
            for i in range(4):
                tid = wt.DWORD()
                ht = k32.CreateThread(None, 0, ctypes.c_void_p(worker_ptr), ctypes.c_void_p(counters + i * 8), 0, ctypes.byref(tid))
                assert ht
                threads.append(ht)

            with open(pid_file, "w", encoding="utf-8") as f:
                f.write(f"PID={os.getpid()}\\nADDR={hex(fn_ptr)}\\n")
            print("READY", flush=True)
            sys.stdin.readline()
            ctypes.c_uint32.from_address(stop_flag).value = 1
            for ht in threads:
                k32.WaitForSingleObject(ht, 5000)
                k32.CloseHandle(ht)
            total = sum(ctypes.c_uint64.from_address(counters + i * 8).value for i in range(4))
            print(f"TOTAL={total}", flush=True)
        """)

        with tempfile.TemporaryDirectory() as tmpdir:
            pid_file = os.path.join(tmpdir, "poc2_mt.pid")
            proc = subprocess.Popen(
                [sys.executable, "-u", "-c", script_mt, pid_file],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdout is not None and proc.stdin is not None
                self.assertEqual(proc.stdout.readline().strip(), "READY")
                drv = DriverMMUWin32()
                assim = AssimiladorNativo(driver=drv)

                for ciclo_idx in range(1, 7):
                    res_a = assim.assimilar_nativo(
                        pid=proc.pid,
                        nome_funcao="decisao_firewall",
                        string_assimilada=f"ASSIM_POC2_{ciclo_idx}",
                        usar_pid_file=True,
                        caminho_pid_file=pid_file,
                    )
                    self.assertTrue(res_a.sucesso, f"Falha assim ciclo {ciclo_idx}: {res_a.erro}")
                    reg = assim.obter_hook_ativo(proc.pid, "decisao_firewall")
                    self.assertIsNotNone(reg)
                    assert reg is not None

                    time.sleep(0.03)
                    res_d = assim.desassimilar_nativo(proc.pid, "decisao_firewall")
                    self.assertTrue(res_d.sucesso, f"Falha unhook ciclo {ciclo_idx}: {res_d.erro}")
                    self.assertEqual(res_d.paginas_liberadas, 2)
                    self.assertIsNotNone(res_d.quiescencia)
                    assert res_d.quiescencia is not None
                    self.assertTrue(res_d.quiescencia.quiescente)
                    self.assertGreaterEqual(res_d.quiescencia.threads_verificadas, 4)
                    self.assertEqual(res_d.quiescencia.threads_nao_inspecionadas, 0)

                    h_proc = drv.obter_handle_processo(proc.pid)
                    try:
                        for end_pag in (reg.endereco_shadow_page, reg.endereco_string_remota):
                            mbi = MEMORY_BASIC_INFORMATION()
                            ret = kernel32.VirtualQueryEx(
                                wintypes.HANDLE(h_proc),
                                ctypes.c_void_p(end_pag),
                                ctypes.byref(mbi),
                                ctypes.sizeof(mbi),
                            )
                            self.assertGreater(ret, 0)
                            self.assertEqual(mbi.State, MEM_FREE)
                    finally:
                        drv.fechar_handle(h_proc)

                proc.stdin.write("STOP\n")
                proc.stdin.flush()
                out, err = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 0, f"Crash no alvo multithread! stderr={err}")
                linha_total = [l for l in out.splitlines() if l.startswith("TOTAL=")]
                self.assertTrue(linha_total, f"TOTAL ausente em stdout: {out}")
                total_chamadas = int(linha_total[0].split("=", 1)[1])
                self.assertGreater(total_chamadas, 1_000_000)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate()

        # Ordem AST exigida por test_dsu_reversivel_e_cfg.py
        src_des = textwrap.dedent(inspect.getsource(AssimiladorNativo.desassimilar_nativo))
        arvore = ast.parse(src_des)
        linhas_patch = [
            no.lineno
            for no in ast.walk(arvore)
            if isinstance(no, ast.Call)
            and isinstance(no.func, ast.Attribute)
            and no.func.attr == "aplicar_patch_atomico"
        ]
        linhas_liberar = [
            no.lineno
            for no in ast.walk(arvore)
            if isinstance(no, ast.Call)
            and isinstance(no.func, ast.Attribute)
            and no.func.attr == "liberar_pagina_remota"
        ]
        self.assertLess(max(linhas_patch), min(linhas_liberar))

    def test_poc3_sqlite_wal_concorrente_disco_e_memoria(self) -> None:
        """
        PoC 3:
        Estresse com ThreadPoolExecutor(max_workers=12) em modo disco WAL e `:memory:` serializado,
        comprovando zero `SQLITE_BUSY`/`SQLITE_BUSY_SNAPSHOT`, zero checkpoint starvation e latências p95/p99.
        """
        def _executar_carga(db_path: str) -> dict:
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                updater = EpigeneticaUpdater()
                updater.garantir_schema(gw.conexao, db_lock=gw.lock)

                lat_w = []
                lat_r = []
                erros = []
                m_lock = threading.Lock()

                def _worker(tid: int) -> None:
                    for it in range(45):
                        t0 = time.perf_counter()
                        try:
                            if it % 3 == 0:
                                with gw.transacao_escrita() as conn:
                                    conn.execute(
                                        """
                                        INSERT INTO epigenetica (padrao_assinatura, risco_aprendido, observacoes)
                                        VALUES (?, ?, '{}')
                                        ON CONFLICT(padrao_assinatura) DO UPDATE SET
                                            risco_aprendido = excluded.risco_aprendido
                                        """,
                                        (f"POC3_SIG_{tid}_{it % 8}", 0.55),
                                    )
                                dt = (time.perf_counter() - t0) * 1000.0
                                with m_lock:
                                    lat_w.append(dt)
                            else:
                                cnt = gw.executar_leitura(
                                    lambda c: c.execute("SELECT COUNT(*) FROM epigenetica").fetchone()[0]
                                )
                                self.assertGreaterEqual(cnt, 0)
                                dt = (time.perf_counter() - t0) * 1000.0
                                with m_lock:
                                    lat_r.append(dt)
                        except Exception as exc:
                            with m_lock:
                                erros.append(f"{type(exc).__name__}: {exc}")

                with ThreadPoolExecutor(max_workers=12) as pool:
                    futs = [pool.submit(_worker, i) for i in range(12)]
                    for f in futs:
                        f.result()

                ckpt = gw.checkpoint_passivo()
                lat_w.sort()
                lat_r.sort()
                return {
                    "erros": erros,
                    "ops_w": len(lat_w),
                    "ops_r": len(lat_r),
                    "p95_w": lat_w[int(0.95 * (len(lat_w) - 1))],
                    "p99_w": lat_w[int(0.99 * (len(lat_w) - 1))],
                    "p95_r": lat_r[int(0.95 * (len(lat_r) - 1))],
                    "p99_r": lat_r[int(0.99 * (len(lat_r) - 1))],
                    "ckpt": ckpt,
                }
            finally:
                gw.fechar()

        res_mem = _executar_carga(":memory:")
        self.assertEqual(res_mem["erros"], [])
        self.assertEqual(res_mem["ops_w"] + res_mem["ops_r"], 12 * 45)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_disco = os.path.join(tmpdir, "poc3_wal.db")
            res_wal = _executar_carga(db_disco)
            self.assertEqual(res_wal["erros"], [])
            self.assertEqual(res_wal["ops_w"] + res_wal["ops_r"], 12 * 45)
            self.assertEqual(res_wal["ckpt"][0], 0, f"Checkpoint starvation detectado: {res_wal['ckpt']}")
            wal_path = db_disco + "-wal"
            wal_pos_close = os.path.getsize(wal_path) if os.path.exists(wal_path) else 0
            self.assertEqual(wal_pos_close, 0)
            print(
                f"\n[POC3-WAL] MEM p95_w={res_mem['p95_w']:.2f}ms p99_w={res_mem['p99_w']:.2f}ms | "
                f"DISCO p95_w={res_wal['p95_w']:.2f}ms p99_w={res_wal['p99_w']:.2f}ms "
                f"p95_r={res_wal['p95_r']:.2f}ms ckpt={res_wal['ckpt']}"
            )

    def test_poc4_calibracao_escudo_sprt_e_espaco_bicameral(self) -> None:
        """
        PoC 4:
        Valida calibração empírica de EscudoSimplexRTA + AdaptadorEspacoBicameral sobre
        cenários reais (vitima_sem_simbolos.exe, vitima_laboratorio_v2.py, ACG=1, CFG=1,
        hook 24B ntdll, ACCESS_DENIED e delírio sináptico de Yuki).
        """
        escudo = EscudoSimplexRTA()
        selector = VetorSelector()
        nythral = HemisferioNythral()
        yuki = HemisferioYuki()
        boot_ok = DiagnosticoBootCapacidades(True, "", True, "", True, "", {})
        chave = os.urandom(32)
        drv = DriverMMUWin32()
        ct_self = drv.obter_creation_time_processo(os.getpid())

        # 1. Alvo limpo real: vitima_sem_simbolos.exe (3C_aob = 0.75) -> P >= 0.85 sem liveness collapse
        bin_stripped = os.path.join(_RAIZ_PROJETO, "laboratorio", "vitima_sem_simbolos.exe")
        with tempfile.TemporaryDirectory() as tmpdir:
            proc_nat = subprocess.Popen([bin_stripped], cwd=tmpdir, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                time.sleep(0.5)
                intel_nat = IntelligenceGatherer().analisar_alvo(proc_nat.pid)
                ct_nat = drv.obter_creation_time_processo(proc_nat.pid)
                cands_nat = selector.selecionar_vetores(intel_nat, consultar_llm=False)
                dec_nat = escudo.avaliar_e_emitir_token(
                    pid=proc_nat.pid,
                    creation_time_100ns=ct_nat,
                    intel=intel_nat,
                    nome_funcao="decisao_firewall",
                    vetores_candidatos=cands_nat,
                    historico_epigenetico=[],
                    diagnostico_boot=boot_ok,
                    chave_colonia=chave,
                    yuki=yuki,
                    nythral=nythral,
                )
                self.assertTrue(dec_nat.aprovado, f"Liveness collapse em vitima_sem_simbolos: {dec_nat}")
                self.assertGreaterEqual(dec_nat.probabilidade_posterior, 0.85)
            finally:
                proc_nat.terminate()
                proc_nat.communicate(timeout=3)

        # 2. Alvo Python real: vitima_laboratorio_v2.py (3B_python = 0.90) -> P >= 0.85
        caminho_v2 = os.path.join(_RAIZ_PROJETO, "laboratorio", "vitima_laboratorio_v2.py")
        self.assertTrue(os.path.exists(caminho_v2), f"Alvo ausente: {caminho_v2}")
        with tempfile.TemporaryDirectory() as tmpdir_py:
            proc_py = subprocess.Popen(
                [sys.executable, "-u", caminho_v2],
                cwd=tmpdir_py,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                time.sleep(0.6)
                intel_py = IntelligenceGatherer().analisar_alvo(proc_py.pid)
                ct_py = drv.obter_creation_time_processo(proc_py.pid)
                cands_py = selector.selecionar_vetores(intel_py, consultar_llm=False)
                dec_py = escudo.avaliar_e_emitir_token(
                    pid=proc_py.pid,
                    creation_time_100ns=ct_py,
                    intel=intel_py,
                    nome_funcao="decisao_firewall",
                    vetores_candidatos=cands_py,
                    historico_epigenetico=[],
                    diagnostico_boot=boot_ok,
                    chave_colonia=chave,
                    yuki=yuki,
                    nythral=nythral,
                )
                self.assertTrue(dec_py.aprovado)
                self.assertGreaterEqual(dec_py.probabilidade_posterior, 0.85)
            finally:
                proc_py.terminate()
                proc_py.communicate(timeout=3)

        # 3. ACG=1 -> VETOED_FAIL_CLOSED
        intel_acg = IntelReport(
            pid=os.getpid(), nome_processo="acg_alvo.exe", tipo_processo="nativo",
            versao_python=None, tem_exports=True, tem_pid_file=False,
            cfg_ativo=True, acg_ativo=True, hooks_ntdll=dict(intel_py.hooks_ntdll),
            nivel_paranoia_inicial=0.40, timestamp="2026-11-17T20:00:00",
        )
        dec_acg = escudo.avaliar_e_emitir_token(
            pid=os.getpid(), creation_time_100ns=ct_self, intel=intel_acg,
            nome_funcao="f", vetores_candidatos=selector.selecionar_vetores(intel_acg, consultar_llm=False),
            historico_epigenetico=[], diagnostico_boot=boot_ok, chave_colonia=chave,
        )
        self.assertFalse(dec_acg.aprovado)
        self.assertEqual(dec_acg.estado_rta, "VETOED_FAIL_CLOSED")

        # 4. Hook 24B detectado em ntdll -> VETOED_FAIL_CLOSED
        hooks_com_anomalia = dict(intel_py.hooks_ntdll)
        hooks_com_anomalia["NtAllocateVirtualMemory"] = True
        intel_hook = IntelReport(
            pid=os.getpid(), nome_processo="edr_alvo.exe", tipo_processo="nativo",
            versao_python=None, tem_exports=True, tem_pid_file=False,
            cfg_ativo=False, acg_ativo=False, hooks_ntdll=hooks_com_anomalia,
            nivel_paranoia_inicial=0.15, timestamp="2026-11-17T20:00:00",
            diagnosticos_stubs={
                "NtAllocateVirtualMemory": DiagnosticoStub(
                    "NtAllocateVirtualMemory", "ntdll.dll", 0x7FF800001000,
                    b"\xe9" + b"\x00" * 23, True, 0x18, 0, "Hook inline JMP"
                )
            },
        )
        dec_hook = escudo.avaliar_e_emitir_token(
            pid=os.getpid(), creation_time_100ns=ct_self, intel=intel_hook,
            nome_funcao="f", vetores_candidatos=selector.selecionar_vetores(intel_hook, consultar_llm=False),
            historico_epigenetico=[], diagnostico_boot=boot_ok, chave_colonia=chave,
        )
        self.assertFalse(dec_hook.aprovado)
        self.assertLess(dec_hook.probabilidade_posterior, 0.85)

        # 5. Conflito D_JS + Fallback LLM (u=1.0)
        resp_fb = LlamaCppAdapter("inexistente_poc4.gguf").inferir_impasse({"a": 1})
        op_fb = AdaptadorEspacoBicameral.projetar_llm(resp_fb)
        self.assertEqual(op_fb.incerteza, 1.0)

        # 6. Delírio sináptico Yuki -> MODO_CONTINGENCIA_HAC pré-despacho
        yuki_del = HemisferioYuki()
        yuki_del.recorde_recompensa["assimilador"] = -25.0
        yuki_del.cerebros_mestre["assimilador"] = [
            [0.1, 0.1, 0.1, 0.1],
            [0.1, 0.1, 0.1, 0.1],
            [0.1, 0.1, 0.1, 0.1],
            [4.9, 4.9, 4.9, 4.9],
        ]
        dec_del = escudo.avaliar_e_emitir_token(
            pid=os.getpid(), creation_time_100ns=ct_self, intel=intel_py,
            nome_funcao="decisao_firewall", vetores_candidatos=cands_py,
            historico_epigenetico=[], diagnostico_boot=boot_ok, chave_colonia=chave,
            yuki=yuki_del, nythral=nythral,
        )
        self.assertFalse(dec_del.aprovado)
        self.assertEqual(dec_del.estado_rta, "MODO_CONTINGENCIA_HAC")
        print(
            f"\n[POC4-SPRT] vitima_sem_simbolos L={dec_nat.log_odds_sprt:+.3f} P={dec_nat.probabilidade_posterior:.4f} | "
            f"vitima_v2 L={dec_py.log_odds_sprt:+.3f} P={dec_py.probabilidade_posterior:.4f} | "
            f"ACG={dec_acg.estado_rta} | Hook24B={dec_hook.probabilidade_posterior:.4f} | Delirio={dec_del.estado_rta}"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
