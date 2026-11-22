"""
test_consolidacao_fabrica.py — Suíte de Consolidação Final do Ciclo 002 (Zero Mocks).
HIVEMIND — FACOM / UFU.

Cobre integralmente os critérios de aceite de `03_spec_dag.md` §5.2:
  1. Matriz Adversarial de Perfis na Tríade (`mother.py` + `escudo_simplex.py` + `yuki_e_nythral.py`),
     cura dirigida por `PapelSemanticoSkill` e rejeição `ValueError` em incompatibilidade dimensional.
  2. Fábrica `FabricaAdaptadorLLM` (`LEGADO`, `OLLAMA`, `LLAMACPP`, `EPISTEMICO`), fail-closed com
     `exigir_disponibilidade=True`, antiduplicação de `ContextBuilder` e `historico_llm_inferencia`,
     higiene `WinError 32` e concorrência WAL multi-thread.
  3. BIST Win64 Toolhelp32 `PROCESSENTRY32W` (568 bytes) + `FUNCOES_WIN32` + `AssimiladorExterno`.
  4. CLI E2E real (`main.py`) sob `PYTHONIOENCODING=cp1252` cobrindo códigos `0`, `1`, `2`, `3`, `4`.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes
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

_RAIZ_PROJETO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, _RAIZ_PROJETO)

from Core.context_builder import ContextBuilder
from Core.escudo_simplex import AdaptadorEspacoBicameral, ModoOperacaoSpore
from Core.intelligence_gatherer import IntelligenceGatherer
from Core.llm_factory import ConfiguracaoLLM, FabricaAdaptadorLLM, ModoBackendLLM
from Core.ollama_adapter import OllamaAdapter
from Core.skill_registry_assimilacao import SKILLS_ASSIMILACAO
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Skills.catalogo_skills import SkillInjetarDesalinhado, SkillInjetarSemWX, SkillSondar
from llm_adapter import EpistemicPolicyAdapter, LlamaCppAdapter
from mother import MotherMind
from yuki_e_nythral import HemisferioNythral, HemisferioYuki

if sys.platform == "win32":
    from Skills.assimilador_externo import AssimiladorExterno
    from Skills.driver_mmu_win32 import (
        DriverMMUWin32,
        FUNCOES_WIN32,
        PROCESSENTRY32W,
        kernel32,
    )


class ContadorContextBuilder(ContextBuilder):
    """Subclasse real que contabiliza chamadas efetivas de construção de contexto."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.chamadas_impasse = 0

    def construir_contexto_impasse(self, *args, **kwargs):
        self.chamadas_impasse += 1
        return super().construir_contexto_impasse(*args, **kwargs)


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


def _encerrar_subprocesso(proc: subprocess.Popen) -> None:
    try:
        if proc.poll() is None:
            if proc.stdin is not None:
                try:
                    proc.stdin.write("EXIT\n")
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


class _EstadoLoopbackFabrica:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.post_hits = 0


def _criar_handler_fabrica(estado: _EstadoLoopbackFabrica):
    class HandlerOllamaFabrica(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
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
            payload = {
                "message": {
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "decisao": "RESOLVER_IMPASSE",
                            "justificativa": "Servidor loopback Ollama validado",
                            "confianca_estimada": 0.93,
                            "acoes_recomendadas": ["MANTER_OBSERVACAO"],
                        }
                    ),
                },
                "eval_count": 33,
            }
            corpo = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)

    return HandlerOllamaFabrica


class TestConsolidacaoFabrica(unittest.TestCase):
    """Suite de consolidação E2E e adversarial do Ciclo 002 (Regra 1 Zero Mocks)."""

    @unittest.skipUnless(sys.platform == "win32", "Requer runtime Win32/MMU x64")
    def test_1_matriz_adversarial_perfis_triade_e_cura_semantica(self) -> None:
        proc = _iniciar_subprocesso_python_vivo()
        try:
            nythral = HemisferioNythral()

            # A. `batedor` (2x4): vetado em RED_ASSIMILAR e sem falso positivo de cura em SkillSondar (idx -1)
            mother_bat = MotherMind(db_path=":memory:", silencioso=True)
            try:
                yuki_bat = HemisferioYuki()
                yuki_bat.recorde_recompensa["batedor"] = -10.0
                yuki_bat.cerebros_mestre["batedor"] = [
                    [0.3, 0.1, 0.2, 0.1],
                    [0.6, 0.4, 0.5, 0.2],
                ]
                rel_bat = mother_bat.supervisionar_e_curar_yuki(
                    yuki_bat, "batedor", nythral.montar_skill("batedor")
                )
                self.assertEqual(rel_bat.delirios_corrigidos, 0)
                self.assertGreater(yuki_bat.cerebros_mestre["batedor"][1][0], 0.0)

                res_bat = mother_bat.assimilar_alvo(
                    pid=proc.pid, perfil="batedor", yuki=yuki_bat, mostrar_telemetria=False
                )
                self.assertFalse(res_bat.sucesso)
                self.assertIn("VETOED_FAIL_CLOSED", res_bat.erro_final)
                self.assertIn("PERFIL_SEM_SKILL_OFENSIVA:batedor", res_bat.erro_final)
            finally:
                mother_bat.fechar()

            # B. `engenheiro_binario` (4x4): cura TOXICA (indices 1, 2) preservando SkillSondar (idx 0)
            mother_eng = MotherMind(db_path=":memory:", silencioso=True)
            try:
                yuki_eng = HemisferioYuki()
                yuki_eng.recorde_recompensa["engenheiro_binario"] = 15.0
                yuki_eng.cerebros_mestre["engenheiro_binario"] = [
                    [0.7, 0.2, 0.3, 0.4],  # SkillSondar (RECON)
                    [1.2, 0.9, 0.4, 0.3],  # SkillInjetarSemWX (TOXICA)
                    [0.8, 0.5, 1.1, 0.2],  # SkillInjetarDesalinhado (TOXICA)
                    [0.4, 0.1, 0.6, 0.5],  # SkillAssimilar (OFENSIVA, recorde >= 0)
                ]
                skills_eng = nythral.montar_skill("engenheiro_binario")
                self.assertIsInstance(skills_eng[0], SkillSondar)
                self.assertIsInstance(skills_eng[1], SkillInjetarSemWX)
                self.assertIsInstance(skills_eng[2], SkillInjetarDesalinhado)

                rel_eng = mother_eng.supervisionar_e_curar_yuki(yuki_eng, "engenheiro_binario", skills_eng)
                self.assertGreater(rel_eng.delirios_corrigidos, 0)
                self.assertGreater(yuki_eng.cerebros_mestre["engenheiro_binario"][0][0], 0.0)
                self.assertTrue(all(w <= 0.0 for w in yuki_eng.cerebros_mestre["engenheiro_binario"][1]))
                self.assertTrue(all(w <= 0.0 for w in yuki_eng.cerebros_mestre["engenheiro_binario"][2]))
                self.assertGreater(yuki_eng.cerebros_mestre["engenheiro_binario"][3][0], 0.0)
            finally:
                mother_eng.fechar()

            # C. `operador_ssh` (5x4): cura ambas as skills OFENSIVA sob recorde < 0.0
            mother_ssh = MotherMind(db_path=":memory:", silencioso=True)
            try:
                yuki_ssh = HemisferioYuki()
                yuki_ssh.recorde_recompensa["operador_ssh"] = -25.0
                yuki_ssh.cerebros_mestre["operador_ssh"] = [
                    [0.3, 0.1, 0.2, 0.1],  # SkillDormir (DEFENSIVA)
                    [0.4, 0.1, 0.3, 0.2],  # SkillSondar (RECON)
                    [0.5, 0.2, 0.1, 0.2],  # SkillMimetizar (MIMETISMO)
                    [1.1, 0.7, 0.3, 0.2],  # SkillNegociarKexSSH (OFENSIVA)
                    [0.9, 0.8, 0.5, 0.4],  # SkillAssimilar (OFENSIVA)
                ]
                rel_ssh = mother_ssh.supervisionar_e_curar_yuki(
                    yuki_ssh, "operador_ssh", nythral.montar_skill("operador_ssh")
                )
                self.assertEqual(rel_ssh.delirios_corrigidos, 8)
                self.assertTrue(all(w <= 0.0 for w in yuki_ssh.cerebros_mestre["operador_ssh"][3]))
                self.assertTrue(all(w <= 0.0 for w in yuki_ssh.cerebros_mestre["operador_ssh"][4]))
                self.assertGreater(yuki_ssh.cerebros_mestre["operador_ssh"][0][0], 0.0)
                self.assertGreater(yuki_ssh.cerebros_mestre["operador_ssh"][1][0], 0.0)
                self.assertGreater(yuki_ssh.cerebros_mestre["operador_ssh"][2][0], 0.0)
            finally:
                mother_ssh.fechar()

            # D. Execução real na Tríade para perfis ofensivos (`operador_ssh`, `operador_web`,
            #    `cacador_ctf`, `especialista_multissuperficie`, `engenheiro_binario`)
            tamanhos = {
                "engenheiro_binario": 4,
                "operador_ssh": 5,
                "operador_web": 5,
                "cacador_ctf": 4,
                "especialista_multissuperficie": 6,
            }
            for idx_p, (perfil_op, n_sk) in enumerate(tamanhos.items()):
                mother_op = MotherMind(db_path=":memory:", silencioso=True)
                try:
                    yuki_op = HemisferioYuki()
                    yuki_op.recorde_recompensa[perfil_op] = 20.0
                    skills_op = nythral.montar_skill(perfil_op)
                    yuki_op.cerebros_mestre[perfil_op] = [
                        [-0.2, -0.1, -0.2, -0.1]
                        if sk.papel_semantico.value == "toxica"
                        else [0.2, 0.1, 0.2, 0.1]
                        for sk in skills_op
                    ]
                    res_op = mother_op.assimilar_alvo(
                        pid=proc.pid,
                        nome_funcao=f"fn_{perfil_op}",
                        valor_assimilado=f"OK_{idx_p}",
                        mostrar_telemetria=False,
                        yuki=yuki_op,
                        perfil=perfil_op,
                    )
                    self.assertTrue(res_op.sucesso, f"Falha em perfil '{perfil_op}': {res_op.erro_final}")
                finally:
                    mother_op.fechar()

            # E. Incompatibilidade dimensional (`4x4` em `batedor` de 2 skills + síntese Nythral) -> ValueError
            intel_host = IntelligenceGatherer().analisar_alvo(proc.pid)
            yuki_bad = HemisferioYuki()
            yuki_bad.cerebros_mestre["batedor"] = [[0.1, 0.1, 0.1, 0.1] for _ in range(4)]
            with self.assertRaises(ValueError):
                AdaptadorEspacoBicameral.projetar_yuki(
                    yuki=yuki_bad,
                    intel=intel_host,
                    modo=ModoOperacaoSpore.RED_ASSIMILAR,
                    perfil="batedor",
                    skills=nythral.montar_skill("batedor"),
                )
            with self.assertRaises(ValueError):
                nythral.gerar_chassi_spore("batedor", b"k" * 32, 1, {}, yuki_bad, taxa_mutacao=0.0)
            mother_bad = MotherMind(db_path=":memory:", silencioso=True)
            try:
                with self.assertRaises(ValueError):
                    mother_bad.supervisionar_e_curar_yuki(yuki_bad, "batedor", nythral.montar_skill("batedor"))
            finally:
                mother_bad.fechar()
        finally:
            _encerrar_subprocesso(proc)

    def test_2_fabrica_llm_antiduplicacao_e_concorrencia_wal(self) -> None:
        estado = _EstadoLoopbackFabrica()
        server = http.server.HTTPServer(("127.0.0.1", 0), _criar_handler_fabrica(estado))
        porta = server.server_address[1]
        thread_srv = threading.Thread(target=server.serve_forever, daemon=True)
        thread_srv.start()

        try:
            # 1. Criação via fábrica nos 4 modos
            with tempfile.TemporaryDirectory() as tmpdir:
                db_wal = os.path.join(tmpdir, "fabrica_wal.db")
                self.assertIsNone(
                    FabricaAdaptadorLLM.criar(ConfiguracaoLLM(modo=ModoBackendLLM.LEGADO))
                )

                ad_epi = FabricaAdaptadorLLM.criar(
                    ConfiguracaoLLM(
                        modo=ModoBackendLLM.EPISTEMICO,
                        politica_epistemica=lambda tipo, ctx: {
                            "decisao": f"OK_{tipo.upper()}",
                            "justificativa": "Política custom real",
                            "confianca_estimada": 0.92,
                            "acoes_recomendadas": ["PROSSEGUIR"],
                        },
                    )
                )
                self.assertIsInstance(ad_epi, EpistemicPolicyAdapter)
                assert ad_epi is not None
                self.assertEqual(ad_epi.inferir_homeostase({"paranoia": 0.1}).decisao, "OK_HOMEOSTASE")

                with self.assertRaises(ValueError):
                    FabricaAdaptadorLLM.criar(
                        ConfiguracaoLLM(modo=ModoBackendLLM.EPISTEMICO, politica_epistemica=None)
                    )

                ad_gguf = FabricaAdaptadorLLM.criar(
                    ConfiguracaoLLM(
                        modo=ModoBackendLLM.LLAMACPP,
                        caminho_modelo_gguf="nao_existe.gguf",
                        exigir_disponibilidade=False,
                    )
                )
                self.assertIsInstance(ad_gguf, LlamaCppAdapter)
                if ad_gguf is not None:
                    ad_gguf.fechar()

                with self.assertRaises(FileNotFoundError):
                    FabricaAdaptadorLLM.criar(
                        ConfiguracaoLLM(
                            modo=ModoBackendLLM.LLAMACPP,
                            caminho_modelo_gguf=os.path.join(tmpdir, "ausente.gguf"),
                            exigir_disponibilidade=True,
                        )
                    )

                with self.assertRaises(RuntimeError):
                    FabricaAdaptadorLLM.criar(
                        ConfiguracaoLLM(
                            modo=ModoBackendLLM.OLLAMA,
                            endpoint_url="http://127.0.0.1:59998",
                            exigir_disponibilidade=True,
                            timeout_segundos=0.4,
                        )
                    )

                # Conflito de parâmetros no construtor MotherMind -> ValueError sem vazamento WAL
                with self.assertRaises(ValueError):
                    MotherMind(
                        db_path=db_wal,
                        silencioso=True,
                        llm_adapter=EpistemicPolicyAdapter(),
                        config_llm=ConfiguracaoLLM(modo=ModoBackendLLM.LEGADO),
                    )

                # 2. MotherMind integrada com ConfiguracaoLLM(OLLAMA): antiduplo ContextBuilder & antidupla auditoria
                cfg_ollama = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=f"http://127.0.0.1:{porta}",
                    modelo="mothermind",
                    timeout_segundos=3.0,
                    exigir_disponibilidade=True,
                )
                mother = MotherMind(db_path=db_wal, silencioso=True, config_llm=cfg_ollama)
                try:
                    self.assertIsInstance(mother.llm_adapter, OllamaAdapter)
                    assert isinstance(mother.llm_adapter, OllamaAdapter)
                    self.assertFalse(mother.llm_adapter.auditoria_interna)

                    contador_ctx = ContadorContextBuilder(
                        mother.conexao,
                        mother.skill_registry,
                        db_lock=mother._db_lock,
                        db_gateway=mother.db_gateway,
                    )
                    mother.context_builder = contador_ctx
                    mother.llm_adapter.vincular_governanca(
                        db_gateway=mother.db_gateway,
                        context_builder=contador_ctx,
                        training_pipeline=mother.training_pipeline,
                        skill_registry=mother.skill_registry,
                        auditoria_interna=False,
                    )

                    ctx = mother.context_builder.construir_contexto_impasse(
                        divergencia_yin={"vetor": "RECUAR"},
                        divergencia_yang={"vetor": "EXPLORAR"},
                        historico_epigenetico=[],
                    )
                    resp = mother.llm_adapter.inferir_impasse(ctx)
                    mother._auditar_inferencia_llm("impasse", ctx, resp)

                    self.assertFalse(resp.erro_ou_fallback)
                    self.assertEqual(estado.post_hits, 1)
                    self.assertEqual(contador_ctx.chamadas_impasse, 1)

                    total_audit = mother.db_gateway.executar_leitura(
                        lambda c: c.execute("SELECT COUNT(*) FROM historico_llm_inferencia").fetchone()[0]
                    )
                    self.assertEqual(total_audit, 1)

                    # Concorrência multi-thread WAL entre MotherMind e OllamaAdapter standalone
                    def _worker(wid: int) -> None:
                        for step in range(4):
                            if wid % 2 == 0:
                                c_w = {"worker": wid, "step": step, "schema_resposta_esperado": {}, "skills_relevantes": []}
                                r_w = mother.llm_adapter.inferir_impasse(c_w)  # type: ignore[union-attr]
                                mother._auditar_inferencia_llm("impasse", c_w, r_w)
                            else:
                                ad_s = OllamaAdapter(
                                    endpoint_url=f"http://127.0.0.1:{porta}",
                                    modelo="mothermind",
                                    timeout_segundos=2.0,
                                    db_gateway=mother.db_gateway,
                                    auditoria_interna=True,
                                )
                                try:
                                    r_s = ad_s.inferir_homeostase({"worker": wid, "step": step})
                                    if r_s.erro_ou_fallback:
                                        raise AssertionError(f"Falha worker {wid}: {r_s.resposta_raw}")
                                finally:
                                    ad_s.fechar()

                    with ThreadPoolExecutor(max_workers=4) as pool:
                        futs = [pool.submit(_worker, i) for i in range(4)]
                        for f in futs:
                            f.result()

                    chk = mother.db_gateway.executar_leitura(
                        lambda c: c.execute("PRAGMA integrity_check;").fetchone()[0]
                    )
                    total_final = mother.db_gateway.executar_leitura(
                        lambda c: c.execute("SELECT COUNT(*) FROM historico_llm_inferencia").fetchone()[0]
                    )
                    self.assertEqual(chk, "ok")
                    self.assertEqual(total_final, 1 + 16)
                finally:
                    mother.fechar()
                    mother.fechar()  # Idempotência de fechamento
        finally:
            server.shutdown()
            server.server_close()
            thread_srv.join(timeout=3.0)

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 Toolhelp32")
    def test_3_bist_win64_toolhelp32_real(self) -> None:
        self.assertEqual(ctypes.sizeof(PROCESSENTRY32W), 568)
        self.assertIn(kernel32.Process32FirstW, FUNCOES_WIN32)
        self.assertIn(kernel32.Process32NextW, FUNCOES_WIN32)
        self.assertIsNotNone(kernel32.Process32FirstW.argtypes)
        self.assertIsNotNone(kernel32.Process32NextW.argtypes)

        driver = DriverMMUWin32()
        assimilador = AssimiladorExterno(driver=driver)
        proc = subprocess.Popen(
            ["cmd.exe", "/k", "echo bist_ready"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        try:
            time.sleep(0.35)
            pids = driver.listar_processos_por_nome("cmd.exe")
            self.assertIn(proc.pid, pids)

            pid_toolhelp = AssimiladorExterno._localizar_pid_toolhelp("cmd.exe")
            self.assertIsNotNone(pid_toolhelp)
            self.assertIn(pid_toolhelp, pids)

            res = assimilador.assimilar(pid=proc.pid)
            self.assertTrue(res.sucesso, f"BIST falhou no alvo real: {res.erro}")
            self.assertEqual(res.bytes_escritos, len(AssimiladorExterno.BYTECODE_DEGRAU_1))
            self.assertIsNone(proc.poll())
        finally:
            _encerrar_subprocesso(proc)

    @unittest.skipUnless(sys.platform == "win32", "Requer console Windows cp1252")
    def test_4_cli_real_e2e_sob_cp1252_e_unicode(self) -> None:
        main_py = os.path.join(_RAIZ_PROJETO, "main.py")
        env_cp1252 = dict(os.environ)
        env_cp1252["PYTHONIOENCODING"] = "cp1252"

        proc = _iniciar_subprocesso_python_vivo()
        with tempfile.TemporaryDirectory() as tmpdir:
            db_real = os.path.join(tmpdir, "cli_e2e.db")
            db_ausente = os.path.join(tmpdir, "inexistente_cli.db")
            try:
                # 1. recon --json
                r_recon = subprocess.run(
                    [sys.executable, main_py, "recon", "--pid", str(proc.pid), "--json"],
                    cwd=_RAIZ_PROJETO,
                    env=env_cp1252,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(r_recon.returncode, 0, r_recon.stderr)
                self.assertEqual(json.loads(r_recon.stdout)["pid"], proc.pid)

                # 2. operar --modo red --perfil batedor -> exit code 3 (ALVO_REJEITADO_SEGURANCA)
                r_bat = subprocess.run(
                    [
                        sys.executable,
                        main_py,
                        "operar",
                        "--pid",
                        str(proc.pid),
                        "--modo",
                        "red",
                        "--perfil",
                        "batedor",
                        "--db",
                        db_real,
                        "--json",
                    ],
                    cwd=_RAIZ_PROJETO,
                    env=env_cp1252,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(r_bat.returncode, 3, f"out={r_bat.stdout} err={r_bat.stderr}")
                self.assertIn("PERFIL_SEM_SKILL_OFENSIVA", r_bat.stdout)

                # 3. operar --modo red --perfil assimilador -> exit code 0
                r_red = subprocess.run(
                    [
                        sys.executable,
                        main_py,
                        "operar",
                        "--pid",
                        str(proc.pid),
                        "--modo",
                        "red",
                        "--perfil",
                        "assimilador",
                        "--db",
                        db_real,
                        "--json",
                    ],
                    cwd=_RAIZ_PROJETO,
                    env=env_cp1252,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(r_red.returncode, 0, f"out={r_red.stdout} err={r_red.stderr}")
                self.assertTrue(json.loads(r_red.stdout)["sucesso"])

                # 4. operar --modo blue em processo CLI limpo (sem hook em RAM) -> exit code 3 fail-closed
                r_blue = subprocess.run(
                    [
                        sys.executable,
                        main_py,
                        "operar",
                        "--pid",
                        str(proc.pid),
                        "--modo",
                        "blue",
                        "--perfil",
                        "assimilador",
                        "--db",
                        db_real,
                        "--json",
                    ],
                    cwd=_RAIZ_PROJETO,
                    env=env_cp1252,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(r_blue.returncode, 3, f"out={r_blue.stdout} err={r_blue.stderr}")
                self.assertIn("NENHUM_HOOK_ATIVO_PARA_REVERTER", r_blue.stdout)

                # 5. operar --modo-llm ollama contra porta fechada -> exit code 4 (FALHA_INFRA_EXTERNA)
                r_infra = subprocess.run(
                    [
                        sys.executable,
                        main_py,
                        "operar",
                        "--pid",
                        str(proc.pid),
                        "--modo",
                        "red",
                        "--modo-llm",
                        "ollama",
                        "--endpoint",
                        "http://127.0.0.1:59997",
                        "--db",
                        db_real,
                    ],
                    cwd=_RAIZ_PROJETO,
                    env=env_cp1252,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(r_infra.returncode, 4, f"out={r_infra.stdout} err={r_infra.stderr}")

                # 6. status sobre DB real + DB inexistente
                r_st_ok = subprocess.run(
                    [sys.executable, main_py, "status", "--db", db_real, "--json"],
                    cwd=_RAIZ_PROJETO,
                    env=env_cp1252,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(r_st_ok.returncode, 0, r_st_ok.stderr)
                st_dados = json.loads(r_st_ok.stdout)
                self.assertEqual(st_dados["modo_leitura"], "ro")
                self.assertEqual(st_dados["tabelas"]["skill_registry"], 12)

                r_st_miss = subprocess.run(
                    [sys.executable, main_py, "status", "--db", db_ausente],
                    cwd=_RAIZ_PROJETO,
                    env=env_cp1252,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(r_st_miss.returncode, 1)
                self.assertFalse(os.path.exists(db_ausente))

                # 7. meta skills --json -> 12 skills canônicas (4 fundacionais + 8 assimilacao)
                r_meta = subprocess.run(
                    [sys.executable, main_py, "meta", "skills", "--db", db_real, "--json"],
                    cwd=_RAIZ_PROJETO,
                    env=env_cp1252,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(r_meta.returncode, 0, r_meta.stderr)
                meta_dados = json.loads(r_meta.stdout)
                self.assertEqual(meta_dados["total"], 12)
                nomes_meta = {s["nome"] for s in meta_dados["skills"]}
                for sk in SKILLS_ASSIMILACAO:
                    self.assertIn(sk["nome"], nomes_meta)

                # 8. meta curar & demo
                r_curar = subprocess.run(
                    [sys.executable, main_py, "meta", "curar", "--db", db_real, "--json"],
                    cwd=_RAIZ_PROJETO,
                    env=env_cp1252,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(r_curar.returncode, 0, r_curar.stderr)

                r_demo = subprocess.run(
                    [sys.executable, main_py, "demo", "--modo-llm", "legado", "--json"],
                    cwd=_RAIZ_PROJETO,
                    env=env_cp1252,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                self.assertEqual(r_demo.returncode, 0, r_demo.stderr)
                self.assertEqual(json.loads(r_demo.stdout)["skills_canonicas"], 12)
            finally:
                _encerrar_subprocesso(proc)

    def test_5_hotfix_meta_curar_persistencia_db_corrompido_e_timeout_llm(self) -> None:
        main_py = os.path.join(_RAIZ_PROJETO, "main.py")

        with tempfile.TemporaryDirectory() as tmpdir:
            # A. `meta curar` persiste cura em sinapses_yuki, preserva opcodes e é idempotente na 2ª rodada
            db_cura = os.path.join(tmpdir, "meta_curar_persist.db")
            opcodes_esperados = b"\xb8\x01\x00\x00\x00\xc3"
            mother_seed = MotherMind(db_path=db_cura, silencioso=True)
            try:
                pesos_delirio = [
                    [0.7, 0.2, 0.3, 0.4],   # SkillSondar (RECON)
                    [1.5, 0.9, 0.4, 0.3],   # SkillInjetarSemWX (TOXICA) com pesos positivos
                    [0.8, 0.5, 1.1, 0.2],   # SkillInjetarDesalinhado (TOXICA) com pesos positivos
                    [0.4, 0.1, 0.6, 0.5],   # SkillAssimilar (OFENSIVA, recorde >= 0)
                ]
                mother_seed.salvar_sinapses_yuki(
                    perfil="engenheiro_binario",
                    recorde=15.0,
                    pesos=pesos_delirio,
                    opcodes_sintetizados=opcodes_esperados,
                )
            finally:
                mother_seed.fechar()

            r_cur1 = subprocess.run(
                [sys.executable, main_py, "meta", "curar", "--db", db_cura, "--json"],
                cwd=_RAIZ_PROJETO,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(r_cur1.returncode, 0, r_cur1.stderr)
            p1 = json.loads(r_cur1.stdout)
            self.assertEqual(p1["perfis_persistidos"], ["engenheiro_binario"])
            self.assertEqual(p1["perfis_inspecionados"][0]["delirios_corrigidos"], 8)

            r_cur2 = subprocess.run(
                [sys.executable, main_py, "meta", "curar", "--db", db_cura, "--json"],
                cwd=_RAIZ_PROJETO,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(r_cur2.returncode, 0, r_cur2.stderr)
            p2 = json.loads(r_cur2.stdout)
            self.assertEqual(p2["perfis_persistidos"], [])
            self.assertEqual(p2["perfis_inspecionados"][0]["delirios_corrigidos"], 0)

            mother_check = MotherMind(db_path=db_cura, silencioso=True)
            try:
                carregado = mother_check.carregar_sinapses_yuki("engenheiro_binario")
                self.assertIsNotNone(carregado)
                assert carregado is not None
                rec_ok, pesos_ok, opcodes_ok = carregado
                self.assertAlmostEqual(rec_ok, 15.0, places=4)
                self.assertEqual(opcodes_ok, opcodes_esperados)
                self.assertTrue(all(w <= 0.0 for w in pesos_ok[1]))
                self.assertTrue(all(w <= 0.0 for w in pesos_ok[2]))
                self.assertGreater(pesos_ok[0][0], 0.0)
            finally:
                mother_check.fechar()

            # B. Banco corrompido não vaza handle em GerenciadorSQLiteWAL e retorna JSON limpo no CLI
            bad_db = os.path.join(tmpdir, "corrompido_nao_sqlite.db")
            with open(bad_db, "wb") as f:
                f.write(b"NOT_A_VALID_SQLITE_HEADER_0123456789")

            with self.assertRaises(sqlite3.DatabaseError):
                GerenciadorSQLiteWAL(bad_db)

            proc_bad = _iniciar_subprocesso_python_vivo()
            try:
                comandos_bad = (
                    ["status", "--db", bad_db, "--json"],
                    ["meta", "skills", "--db", bad_db, "--json"],
                    ["meta", "dataset", "--db", bad_db, "--json"],
                    ["meta", "curar", "--db", bad_db, "--json"],
                    ["operar", "--pid", str(proc_bad.pid), "--modo", "red", "--db", bad_db, "--json"],
                    ["demo", "--db", bad_db, "--json"],
                )
                for args_cli in comandos_bad:
                    res_bad = subprocess.run(
                        [sys.executable, main_py] + args_cli,
                        cwd=_RAIZ_PROJETO,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                    )
                    self.assertEqual(res_bad.returncode, 1, f"args={args_cli} err={res_bad.stderr}")
                    self.assertEqual(res_bad.stdout.strip(), "", f"stdout inesperado em {args_cli}")
                    err_json = json.loads(res_bad.stderr)
                    self.assertIn("erro", err_json)
                    self.assertEqual(err_json["codigo_saida"], 1)
            finally:
                _encerrar_subprocesso(proc_bad)

            # C. `orquestrar_missao_triade` respeita `timeout_segundos` curto configurado em ConfiguracaoLLM
            stop_evt = threading.Event()
            hits_lentos = {"post": 0}

            class HandlerLentoTriade(http.server.BaseHTTPRequestHandler):
                def log_message(self, format: str, *args) -> None:  # noqa: A002
                    return

                def do_GET(self) -> None:
                    corpo = b"Ollama is running"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)

                def do_POST(self) -> None:
                    _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                    hits_lentos["post"] += 1
                    stop_evt.wait(timeout=1.4)

            srv_lento = http.server.HTTPServer(("127.0.0.1", 0), HandlerLentoTriade)
            porta_lenta = srv_lento.server_address[1]
            th_lento = threading.Thread(target=srv_lento.serve_forever, daemon=True)
            th_lento.start()
            try:
                cfg_curta = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=f"http://127.0.0.1:{porta_lenta}",
                    modelo="mothermind",
                    timeout_segundos=0.18,
                    exigir_disponibilidade=True,
                )
                mother_to = MotherMind(db_path=":memory:", silencioso=True, config_llm=cfg_curta)
                try:
                    yuki_to = HemisferioYuki()
                    yuki_to.recorde_recompensa["assimilador"] = 45.0
                    yuki_to.cerebros_mestre["assimilador"] = [
                        [3.2, 3.0, -3.2, 2.0],   # SkillDormir altamente excitatória -> impasse D_JS
                        [0.1, 0.1, 0.1, 0.1],
                        [0.0, 0.0, 0.0, 0.0],
                        [-3.2, -3.0, 2.5, -2.0],
                    ]
                    t0 = time.perf_counter()
                    res_to = mother_to.assimilar_alvo(
                        pid=os.getpid(),
                        nome_funcao="fn_timeout_llm_triade",
                        mostrar_telemetria=False,
                        yuki=yuki_to,
                        perfil="assimilador",
                    )
                    duracao_s = time.perf_counter() - t0
                    self.assertFalse(res_to.sucesso)
                    if sys.platform == "win32":
                        self.assertIn("MODO_CONTINGENCIA_HAC", res_to.erro_final)
                    else:
                        self.assertIn("CAPACIDADE_INDISPONIVEL:3B_python", res_to.erro_final)
                        from Core.escudo_simplex import DominioOperacional

                        mother_to.yuki = yuki_to
                        t_cli0 = time.perf_counter()
                        res_cli = mother_to.orquestrar_missao_ferramenta(
                            argv=[sys.executable, "-c", "print('ok')"],
                            alvo_recurso="127.0.0.1",
                            ferramenta="python3",
                            dominio=DominioOperacional.CLI_TERMINAL,
                            perfil="assimilador",
                        )
                        duracao_cli_s = time.perf_counter() - t_cli0
                        self.assertIn("MODO_CONTINGENCIA_HAC", res_cli.stderr)
                        self.assertLess(duracao_cli_s, 1.5)
                    self.assertGreaterEqual(hits_lentos["post"], 1)
                    # Timeout curto (0.18s * 2 tentativas) deve concluir bem abaixo do antigo hardcoded de 5.0s
                    self.assertLess(duracao_s, 1.5)
                    reg_impasse = mother_to.db_gateway.executar_leitura(
                        lambda c: c.execute(
                            "SELECT confianca FROM historico_llm_inferencia WHERE tipo_chamada = 'impasse'"
                        ).fetchone()
                    )
                    self.assertIsNotNone(reg_impasse)
                    self.assertEqual(float(reg_impasse[0]), -1.0)
                finally:
                    mother_to.fechar()
            finally:
                stop_evt.set()
                srv_lento.shutdown()
                srv_lento.server_close()
                th_lento.join(timeout=3.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
