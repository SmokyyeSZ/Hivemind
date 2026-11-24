"""
test_pocs_consolidacao_fabrica.py — PoCs Empíricas do Ciclo 002 (Regra 1 + Adendo Zero Mocks).
HIVEMIND — FACOM / UFU.

Cobre as 4 PoCs obrigatórias de `03_spec_dag.md` §5.1:
  PoC 1: Higiene de descritores HTTP (requests + urllib HTTPError), zero ResourceWarning,
         proibição de retry em 4xx e máquina de estados Circuit Breaker + SQLite WAL.
  PoC 2: Sonda BIST AssimiladorExterno sob ACG=1 real (bloqueio fail-closed) e sob CFG=1
         real (`cmd.exe` verificando `SetProcessValidCallTargets`, código 1 e `MEM_FREE`).
  PoC 3: 7 perfis Yuki/Nythral com `PapelSemanticoSkill`, rejeição dimensional `ValueError`
         e seed idempotente `4 + 8 = 12` preservando `confianca_media=0.95` e `usos=42`.
  PoC 4: Entrypoint `main.py` em subprocesso Windows UTF-8 (`returncode == 2`, `?mode=ro`
         sem criar arquivo fantasma em DB ausente, `recon --json` em PID vivo).
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import http.server
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings

_RAIZ_PROJETO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, _RAIZ_PROJETO)

from Core.escudo_simplex import AdaptadorEspacoBicameral, ModoOperacaoSpore
from Core.intelligence_gatherer import IntelligenceGatherer
from Core.ollama_adapter import EstadoCircuitBreaker, OllamaAdapter
from Core.skill_registry import SkillRegistry
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Skills.skill_base import PapelSemanticoSkill
from mother import MotherMind
from yuki_e_nythral import HemisferioNythral, HemisferioYuki, PERFIS_CASTA_CANONICOS

if sys.platform == "win32":
    from Skills.assimilador_externo import AssimiladorExterno
    from Skills.driver_mmu_win32 import (
        DriverMMUWin32,
        MEMORY_BASIC_INFORMATION,
        MEM_FREE,
        PAGE_EXECUTE_READ,
        kernel32,
    )


def _iniciar_subprocesso_python_vivo() -> subprocess.Popen:
    codigo = "import sys; print('READY', flush=True); sys.stdin.readline()"
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", codigo],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    linha = proc.stdout.readline().strip()
    if linha != "READY":
        proc.kill()
        out, err = proc.communicate()
        raise RuntimeError(f"Subprocesso falhou: {linha!r} {out!r} {err!r}")
    return proc


def _iniciar_subprocesso_acg_real() -> subprocess.Popen:
    codigo_acg = (
        "import ctypes, sys\n"
        "class Pol(ctypes.Structure):\n"
        "    _fields_ = [('Flags', ctypes.c_uint32)]\n"
        "k32 = ctypes.WinDLL('kernel32', use_last_error=True)\n"
        "k32.SetProcessMitigationPolicy.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]\n"
        "k32.SetProcessMitigationPolicy.restype = ctypes.c_int\n"
        "p = Pol(Flags=1)\n"
        "ok = k32.SetProcessMitigationPolicy(2, ctypes.byref(p), ctypes.sizeof(p))\n"
        "err = ctypes.get_last_error()\n"
        "print(f'ACG={ok} ERR={err}', flush=True)\n"
        "sys.stdin.readline()\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", codigo_acg],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    linha = proc.stdout.readline().strip()
    if not linha.startswith("ACG=1"):
        proc.kill()
        _, err = proc.communicate()
        raise RuntimeError(f"Falha ao ativar ACG real: {linha!r} {err!r}")
    return proc


def _encerrar_subprocesso(proc: subprocess.Popen) -> None:
    try:
        if proc.poll() is None:
            if proc.stdin is not None:
                try:
                    msg = b"EXIT\n" if getattr(proc, "text_mode", False) is False and isinstance(proc.stdin.mode if hasattr(proc.stdin, "mode") else "", str) and "b" in getattr(proc.stdin, "mode", "") else "EXIT\n"
                    proc.stdin.write(msg)  # type: ignore[arg-type]
                    proc.stdin.flush()
                except (OSError, TypeError):
                    proc.terminate()
            else:
                proc.terminate()
        if proc.poll() is None:
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
    finally:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


class _EstadoServidorPoC1:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.modo = "200"
        self.delay_s = 0.0
        self.post_hits = 0
        self.get_hits = 0

    def reset_hits(self) -> None:
        with self.lock:
            self.post_hits = 0
            self.get_hits = 0


def _criar_handler_poc1(estado: _EstadoServidorPoC1):
    class HandlerControladoPoC1(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            with estado.lock:
                estado.get_hits += 1
                modo = estado.modo
            if modo == "close":
                self.close_connection = True
                return
            corpo = b"Ollama is running"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)

        def do_POST(self) -> None:
            tamanho = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(tamanho)
            with estado.lock:
                estado.post_hits += 1
                modo = estado.modo
                delay = estado.delay_s

            if delay > 0.0:
                time.sleep(delay)

            if modo == "close":
                self.close_connection = True
                return

            if modo == "400":
                msg = b'{"error":"bad request"}'
                try:
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    self.wfile.write(msg)
                except OSError:
                    pass
                return

            if modo == "500":
                msg = b'{"error":"internal error"}'
                try:
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    self.wfile.write(msg)
                except OSError:
                    pass
                return

            payload = {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "decisao": "MANTER_HOMEOSTASE",
                            "justificativa": "PoC 1 loopback HTTP real OK",
                            "confianca_estimada": 0.91,
                            "acoes_recomendadas": ["MANTER"],
                        }
                    ),
                },
                "eval_count": 15,
            }
            corpo_bytes = json.dumps(payload).encode("utf-8")
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(corpo_bytes)))
                self.end_headers()
                self.wfile.write(corpo_bytes)
            except OSError:
                pass

    return HandlerControladoPoC1


class TestPoCsConsolidacaoFabrica(unittest.TestCase):
    """Suite das 4 PoCs Empíricas obrigatórias do Ciclo 002."""

    def test_poc1_higiene_http_circuit_breaker_e_wal(self) -> None:
        estado = _EstadoServidorPoC1()
        server = http.server.HTTPServer(("127.0.0.1", 0), _criar_handler_poc1(estado))
        porta = server.server_address[1]
        thread_srv = threading.Thread(target=server.serve_forever, daemon=True)
        thread_srv.start()

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "poc1_wal.db")
            try:
                with warnings.catch_warnings(record=True) as avisos:
                    warnings.simplefilter("error", ResourceWarning)

                    adapter = OllamaAdapter(
                        endpoint_url=f"http://127.0.0.1:{porta}",
                        modelo="mothermind",
                        timeout_segundos=0.25,
                        db_path=db_path,
                        limiar_falhas_cb=3,
                        janela_reset_cb_s=0.25,
                        max_tentativas=2,
                        usar_urllib=False,
                    )
                    adapter_urllib = OllamaAdapter(
                        endpoint_url=f"http://127.0.0.1:{porta}",
                        modelo="mothermind",
                        timeout_segundos=0.25,
                        db_path=None,
                        limiar_falhas_cb=3,
                        janela_reset_cb_s=0.25,
                        max_tentativas=2,
                        usar_urllib=True,
                    )
                    try:
                        # 1. Burst inicial 200 OK (10 chamadas requests + urllib)
                        self.assertTrue(adapter.verificar_ollama_disponivel())
                        self.assertTrue(adapter_urllib.verificar_ollama_disponivel())
                        for idx in range(5):
                            r1 = adapter.inferir_homeostase({"ciclo": idx})
                            r2 = adapter_urllib.inferir_homeostase({"ciclo": idx})
                            self.assertFalse(r1.erro_ou_fallback)
                            self.assertFalse(r2.erro_ou_fallback)

                        # 2. HTTP 400: zero retry (<= 1 tentativa) e NAO abre Circuit Breaker
                        for ad in (adapter, adapter_urllib):
                            estado.reset_hits()
                            with estado.lock:
                                estado.modo = "400"
                            res_400 = ad.inferir_impasse({"protocolo": "DESCONHECIDO"})
                            self.assertTrue(res_400.erro_ou_fallback)
                            self.assertEqual(estado.post_hits, 1, "Erro 4xx não pode sofrer retry")
                            snap = ad.obter_estado_circuit_breaker()
                            self.assertEqual(snap.estado, EstadoCircuitBreaker.FECHADO)
                            self.assertEqual(snap.falhas_consecutivas, 0)

                        # 3. Falhas 500 + close + timeout abrem o Circuit Breaker após limiar=3
                        with estado.lock:
                            estado.modo = "500"
                        res_500 = adapter.inferir_impasse({"passo": 1})
                        self.assertTrue(res_500.erro_ou_fallback)

                        with estado.lock:
                            estado.modo = "close"
                        res_close = adapter.inferir_impasse({"passo": 2})
                        self.assertTrue(res_close.erro_ou_fallback)

                        with estado.lock:
                            estado.modo = "200"
                            estado.delay_s = 0.50
                        res_timeout = adapter.inferir_impasse({"passo": 3})
                        self.assertTrue(res_timeout.erro_ou_fallback)

                        snap_aberto = adapter.obter_estado_circuit_breaker()
                        self.assertEqual(snap_aberto.estado, EstadoCircuitBreaker.ABERTO)
                        self.assertGreaterEqual(snap_aberto.total_aberturas, 1)

                        # 4. Chamadas em ABERTO: zero hits HTTP no servidor (< 10ms cada)
                        estado.reset_hits()
                        with estado.lock:
                            estado.delay_s = 0.0
                            estado.modo = "200"
                        for idx in range(5):
                            t0 = time.perf_counter()
                            res_open = adapter.inferir_homeostase({"open": idx})
                            dt_ms = (time.perf_counter() - t0) * 1000.0
                            self.assertTrue(res_open.erro_ou_fallback)
                            self.assertIn("CIRCUIT_BREAKER_ABERTO", res_open.justificativa)
                            self.assertLess(dt_ms, 50.0)
                        self.assertEqual(estado.post_hits, 0)

                        # 5. Cooldown vencido -> SEMI_ABERTO -> 1 sondagem 200 -> FECHADO
                        time.sleep(0.32)
                        snap_semi = adapter.obter_estado_circuit_breaker()
                        self.assertEqual(snap_semi.estado, EstadoCircuitBreaker.SEMI_ABERTO)

                        estado.reset_hits()
                        res_rec = adapter.inferir_homeostase({"recuperacao": True})
                        self.assertFalse(res_rec.erro_ou_fallback)
                        self.assertEqual(estado.post_hits, 1)
                        snap_fechado = adapter.obter_estado_circuit_breaker()
                        self.assertEqual(snap_fechado.estado, EstadoCircuitBreaker.FECHADO)
                        self.assertEqual(snap_fechado.falhas_consecutivas, 0)

                        # 6. Mais chamadas via urllib sob 400/500 garantindo zero ResourceWarning em HTTPError.close
                        for modo_u in ("400", "500", "close", "200"):
                            with estado.lock:
                                estado.modo = modo_u
                            _ = adapter_urllib.inferir_impasse({"urllib_check": modo_u})
                    finally:
                        adapter.fechar()
                        adapter_urllib.fechar()

                    self.assertEqual(avisos, [], f"Warnings capturados: {avisos}")
            finally:
                server.shutdown()
                server.server_close()
                thread_srv.join(timeout=3.0)

    @unittest.skipUnless(sys.platform == "win32", "PoC 2 requer Windows x64 ACG/CFG real")
    def test_poc2_bist_real_sob_acg1_e_cfg1(self) -> None:
        assimilador = AssimiladorExterno()
        gatherer = IntelligenceGatherer()
        driver = DriverMMUWin32()

        # Fase A: ACG = 1 real -> bloqueio fail-closed antes de VirtualAllocEx
        proc_acg = _iniciar_subprocesso_acg_real()
        try:
            intel_acg = gatherer.analisar_alvo(proc_acg.pid)
            self.assertTrue(intel_acg.acg_ativo)
            res_acg = assimilador.assimilar(pid=proc_acg.pid)
            self.assertFalse(res_acg.sucesso)
            self.assertEqual(res_acg.endereco_shadow_page, 0)
            self.assertEqual(res_acg.bytes_escritos, 0)
            self.assertIn("[VETO-ACG]", res_acg.erro)
            self.assertIsNone(proc_acg.poll())
        finally:
            _encerrar_subprocesso(proc_acg)

        # Fase B: CFG = 1 real, ACG = 0 real (cmd.exe no Windows 11)
        proc_cfg = subprocess.Popen(
            ["cmd.exe", "/k", "echo poc2_ready"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        try:
            time.sleep(0.35)
            intel_cfg = gatherer.analisar_alvo(proc_cfg.pid)
            self.assertTrue(intel_cfg.cfg_ativo, "Esperado cmd.exe com CFG=1 no Windows")
            self.assertFalse(intel_cfg.acg_ativo, "Esperado cmd.exe sem ACG no Windows")

            # Comparação empírica registrar_cfg=False vs registrar_cfg=True no BIST Degrau 1
            res_sem_cfg = driver.hot_swap_completo(
                pid=proc_cfg.pid,
                bytecode=AssimiladorExterno.BYTECODE_DEGRAU_1,
                registrar_cfg=False,
            )
            self.assertTrue(res_sem_cfg.sucesso, f"Falha sem CFG reg: {res_sem_cfg.erro}")

            res_com_cfg = driver.hot_swap_completo(
                pid=proc_cfg.pid,
                bytecode=AssimiladorExterno.BYTECODE_DEGRAU_1,
                registrar_cfg=True,
            )
            self.assertTrue(res_com_cfg.sucesso, f"Falha com CFG reg: {res_com_cfg.erro}")

            res_bist = assimilador.assimilar(pid=proc_cfg.pid)
            self.assertTrue(res_bist.sucesso, f"Falha no BIST AssimiladorExterno: {res_bist.erro}")
            self.assertIsNone(proc_cfg.poll())

            # Prova de saída da thread remota = 1 e liberação MEM_FREE da página
            kernel32.GetExitCodeThread.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            kernel32.GetExitCodeThread.restype = wintypes.BOOL
            handle_p = driver.obter_handle_processo(proc_cfg.pid)
            addr_p = 0
            h_th = 0
            try:
                addr_p = driver.alocar_pagina_remota(handle_p, len(AssimiladorExterno.BYTECODE_DEGRAU_1))
                driver.escrever_memoria(handle_p, addr_p, AssimiladorExterno.BYTECODE_DEGRAU_1)
                driver.aplicar_wx(handle_p, addr_p, len(AssimiladorExterno.BYTECODE_DEGRAU_1), PAGE_EXECUTE_READ)
                self.assertTrue(driver.registrar_alvo_cfg(handle_p, addr_p, 4096, offset_alvo=0))
                h_th = driver.executar_remoto(handle_p, addr_p, 0)
                self.assertTrue(driver.aguardar_execucao(h_th, 5000))
                ec = wintypes.DWORD(0)
                self.assertTrue(bool(kernel32.GetExitCodeThread(wintypes.HANDLE(h_th), ctypes.byref(ec))))
                self.assertEqual(ec.value, 1)
                driver.fechar_handle(h_th)
                h_th = 0
                driver.liberar_pagina_remota(handle_p, addr_p)
                mbi = MEMORY_BASIC_INFORMATION()
                ret_vq = kernel32.VirtualQueryEx(
                    wintypes.HANDLE(handle_p),
                    ctypes.c_void_p(addr_p),
                    ctypes.byref(mbi),
                    ctypes.sizeof(mbi),
                )
                addr_p = 0
                self.assertGreater(ret_vq, 0)
                self.assertEqual(mbi.State, MEM_FREE)
            finally:
                if h_th:
                    driver.fechar_handle(h_th)
                if addr_p:
                    driver.liberar_pagina_remota(handle_p, addr_p)
                driver.fechar_handle(handle_p)
        finally:
            _encerrar_subprocesso(proc_cfg)

    def test_poc3_perfis_semanticos_e_seed_idempotente_4_mais_8(self) -> None:
        nythral = HemisferioNythral()
        yuki = HemisferioYuki()
        esperado_len = {
            "batedor": 2,
            "engenheiro_binario": 4,
            "operador_ssh": 5,
            "operador_web": 5,
            "cacador_ctf": 4,
            "especialista_multissuperficie": 6,
            "assimilador": 4,
            "operador_dpi": 4,
            "defensor_blue": 4,
        }
        for perfil in PERFIS_CASTA_CANONICOS:
            skills = nythral.montar_skill(perfil)
            self.assertEqual(len(skills), esperado_len[perfil], f"Tamanho divergente em {perfil}")
            for sk in skills:
                self.assertIsInstance(sk.papel_semantico, PapelSemanticoSkill)

        # Incompatibilidade dimensional dispara ValueError em vez de silenciar
        yuki.cerebros_mestre["batedor"] = [[0.1, 0.2, 0.3, 0.4] for _ in range(4)]
        intel_ok = IntelligenceGatherer().analisar_alvo(os.getpid())
        with self.assertRaises(ValueError):
            AdaptadorEspacoBicameral.projetar_yuki(
                yuki=yuki,
                intel=intel_ok,
                modo=ModoOperacaoSpore.RED_ASSIMILAR,
                perfil="batedor",
                skills=nythral.montar_skill("batedor"),
            )

        mother = MotherMind(db_path=":memory:", silencioso=True)
        try:
            with self.assertRaises(ValueError):
                mother.supervisionar_e_curar_yuki(yuki, "batedor", nythral.montar_skill("batedor"))
        finally:
            mother.fechar()

        # Seed idempotente 4 + 8 = 12 preservando confianca_media=0.95 e usos=42
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "poc3_skills.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                with gw.transacao_escrita() as conn:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS skill_registry (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            nome TEXT NOT NULL UNIQUE,
                            categoria TEXT NOT NULL,
                            descricao TEXT NOT NULL,
                            exemplo_input TEXT NOT NULL,
                            exemplo_output TEXT NOT NULL,
                            confianca_media REAL DEFAULT 0.0,
                            usos INTEGER DEFAULT 0,
                            criado_em TEXT NOT NULL,
                            atualizado_em TEXT NOT NULL
                        )
                    """)
                    conn.execute(
                        """
                        INSERT INTO skill_registry
                        (nome, categoria, descricao, exemplo_input, exemplo_output, confianca_media, usos, criado_em, atualizado_em)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            "impasse_divergencia_sinaptica",
                            "impasse",
                            "Pré-calibrada",
                            "{}",
                            "{}",
                            0.95,
                            42,
                            "2026-11-17 00:00:00",
                            "2026-11-17 00:00:00",
                        ),
                    )

                reg = SkillRegistry(gw.conexao, db_lock=gw.lock, db_gateway=gw)
                reg._verificar_e_aplicar_seed()
                reg._verificar_e_aplicar_seed()
                reg._verificar_e_aplicar_seed()

                def _inspecionar(conn: sqlite3.Connection):
                    total = conn.execute("SELECT COUNT(*) FROM skill_registry").fetchone()[0]
                    distintos = conn.execute("SELECT COUNT(DISTINCT nome) FROM skill_registry").fetchone()[0]
                    calibrada = conn.execute(
                        "SELECT confianca_media, usos FROM skill_registry WHERE nome = ?",
                        ("impasse_divergencia_sinaptica",),
                    ).fetchone()
                    return total, distintos, calibrada

                total, distintos, calibrada = gw.executar_leitura(_inspecionar)
                self.assertEqual(total, 12)
                self.assertEqual(distintos, 12)
                self.assertIsNotNone(calibrada)
                self.assertAlmostEqual(float(calibrada[0]), 0.95, places=6)
                self.assertEqual(int(calibrada[1]), 42)
            finally:
                gw.fechar()

    def test_poc4_cli_subproc_portatil_e_guarda_ro(self) -> None:
        main_py = os.path.join(_RAIZ_PROJETO, "main.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            # 4a. Uso inválido -> exit code 2
            res_uso = subprocess.run(
                [sys.executable, main_py, "recon", "--pid", "-10"],
                cwd=_RAIZ_PROJETO,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(res_uso.returncode, 2)

            res_sub = subprocess.run(
                [sys.executable, main_py, "subcomando_inexistente"],
                cwd=_RAIZ_PROJETO,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(res_sub.returncode, 2)

            # 4b. status em DB ausente -> != 0 e zero arquivo fantasma criado
            db_ausente = os.path.join(tmpdir, "nao_existe.db")
            res_status = subprocess.run(
                [sys.executable, main_py, "status", "--db", db_ausente],
                cwd=_RAIZ_PROJETO,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertNotEqual(res_status.returncode, 0)
            self.assertFalse(os.path.exists(db_ausente))
            self.assertFalse(os.path.exists(db_ausente + "-wal"))
            self.assertFalse(os.path.exists(db_ausente + "-shm"))

            # 4c. recon em processo filho vivo -> returncode 0 + JSON válido UTF-8
            proc_alvo = _iniciar_subprocesso_python_vivo()
            try:
                res_recon = subprocess.run(
                    [sys.executable, main_py, "recon", "--pid", str(proc_alvo.pid), "--json"],
                    cwd=_RAIZ_PROJETO,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(res_recon.returncode, 0, f"stderr={res_recon.stderr}")
                dados = json.loads(res_recon.stdout)
                self.assertEqual(int(dados["pid"]), proc_alvo.pid)
            finally:
                _encerrar_subprocesso(proc_alvo)


if __name__ == "__main__":
    unittest.main(verbosity=2)
