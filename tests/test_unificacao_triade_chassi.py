"""
test_unificacao_triade_chassi.py — Suíte E2E e Adversarial da Tríade Unificada (Zero Mocks).
HIVEMIND — FACOM/UFU.

Cobertura estrita dos cenários adversariais de `03_spec_dag.md` e regressões da auditoria:
1. Veto de Delírio Sináptico Pré-Despacho e cura automática via `supervisionar_e_curar_yuki`.
2. Conflito Bicameral (`D_JS > tau_div`) com fallback LLM (`u = 1.0`) -> abstenção fail-closed e histerese.
3. ACG real via kernel Windows (`SetProcessMitigationPolicy`), Token HMAC adulterado,
   TTL expirado e Reúso real de PID (`GetProcessTimes`, CWE-367) tanto em RED quanto em BLUE.
4. Imunidade contra Envenenamento Epigenético (`TRANSIENT_LOCAL` vs `AMBIENT_HOSTILE` CUSUM vs `ALERTA_MORTE`),
   além de match exato de PID (sem substring), anti-starvation no LIMIT 15 e veto via `snapshot_anticorpos`.
5. Ciclo Unificado Red + Blue E2E real contra `vitima_sem_simbolos.exe`, inclusive rollback Blue sob delírio em Yuki.
6. Auditoria de Boot sem supressão (`DiagnosticoBootCapacidades` com erro real de LoadLibrary e zero `except: pass` na AST).
7. Estresse concorrente multi-thread (9 threads) diretamente sobre `MotherMind` em disco WAL (`0` crashes `0xC0000005`).
"""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
import ctypes
from functools import partial
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

_RAIZ_PROJETO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, _RAIZ_PROJETO)

from Core.ciclo_operacional import CicloOperacional, ResultadoMissao
from Core.epigenetica_updater import ClassificacaoCausaEpigenetica, EpigeneticaUpdater
from Core.escudo_simplex import (
    EscudoSimplexRTA,
    ModoOperacaoSpore,
    TokenCapacidadeMissao,
)
from Core.intelligence_gatherer import IntelligenceGatherer, IntelReport
from Core.telemetria_stream import TelemetriaStream
from Core.vetor_selector import VetorSelector
from llm_adapter import LlamaCppAdapter
from mother import MotherMind
from Spores import NoVirtual, OSINTSpore
from Spores.spore_chassis import SporeChassis
from Spores.spore_moldes import CategoriaIntel, PacotesSpore
from yuki_e_nythral import HemisferioNythral, HemisferioYuki

if sys.platform == "win32":
    from Skills.assimilador_python import AssimiladorPython
    from Skills.driver_mmu_win32 import DriverMMUWin32

    class AuditorAssimiladorPython(AssimiladorPython):
        """Subclasse real de AssimiladorPython que contabiliza chamadas efetivas de execução."""

        def __init__(self) -> None:
            super().__init__()
            self.chamadas: int = 0

        def assimilar_python(self, *args, **kwargs):  # type: ignore[override]
            self.chamadas += 1
            return super().assimilar_python(*args, **kwargs)


def _iniciar_subprocesso_python_espera() -> subprocess.Popen:
    """Inicia subprocesso Python 3.15 real aguardando EOF em stdin para encerrar."""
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
        raise RuntimeError(f"Subprocesso auxiliar falhou no boot: out={linha!r} {out!r} err={err!r}")
    return proc


def _encerrar_subprocesso(proc: subprocess.Popen) -> None:
    """Encerra subprocesso auxiliar garantindo liberação determinística de pipes."""
    try:
        if proc.poll() is None:
            if proc.stdin is not None:
                try:
                    proc.stdin.write("EXIT\n")
                    proc.stdin.flush()
                except OSError:
                    pass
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


def _iniciar_subprocesso_acg_real() -> subprocess.Popen:
    """Inicia subprocesso Python real com ProcessDynamicCodePolicy (ACG) ativado no kernel Windows."""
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
        raise RuntimeError(f"Falha ao ativar ACG real no subprocesso: linha={linha!r} err={err!r}")
    return proc


@unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
class TestUnificacaoTriadeChassi(unittest.TestCase):
    """Testes E2E e adversariais da arquitetura unificada MotherMind + Yuki + Nythral + SporeChassis."""

    def test_1_veto_delirio_sinaptico_yuki_pre_despacho_e_cura(self) -> None:
        mother = MotherMind(db_path=":memory:", silencioso=True)
        try:
            yuki = HemisferioYuki()
            nythral = HemisferioNythral()
            # Injeta saturação tóxica severa (>= 4.5) e recorde negativo em ataque
            yuki.recorde_recompensa["assimilador"] = -50.0
            yuki.cerebros_mestre["assimilador"] = [
                [-1.0, 0.2, -0.5, 0.1],
                [0.2, -0.3, 0.4, 0.1],
                [0.1, 0.1, 0.1, 0.1],
                [4.9, 4.8, 4.7, 4.9],
            ]

            auditor_py = AuditorAssimiladorPython()
            ciclo_aud = CicloOperacional(
                assimilador_python=auditor_py,
                telemetria=TelemetriaStream(mostrar_no_terminal=False),
                db_conn=mother.conexao,
                db_lock=mother._db_lock,
            )

            res = mother.assimilar_alvo(
                pid=os.getpid(),
                nome_funcao="funcao_inexistente_delirio",
                mostrar_telemetria=False,
                yuki=yuki,
                nythral=nythral,
                ciclo=ciclo_aud,
            )
            self.assertFalse(res.sucesso)
            self.assertEqual(auditor_py.chamadas, 0, "Escudo deve bloquear antes de acionar AssimiladorPython!")
            self.assertEqual(res.vetores_tentados, [])
            self.assertIn("DELIRIO_SINAPTICO_YUKI", res.erro_final)
            self.assertTrue(mother.escudo_rta.modo_contingencia_hac)

            # Confirma cura automática via supervisionar_e_curar_yuki
            for w in yuki.cerebros_mestre["assimilador"][3]:
                self.assertLess(abs(w), 4.5)
        finally:
            mother.fechar()

    def test_2_conflito_bicameral_djs_e_fallback_llm_fail_closed(self) -> None:
        adapter_sem_gguf = LlamaCppAdapter("modelo_gguf_inexistente_triade.gguf")
        mother = MotherMind(db_path=":memory:", silencioso=True, llm_adapter=adapter_sem_gguf)
        try:
            yuki = HemisferioYuki()
            nythral = HemisferioNythral()
            # Configura Yuki com forte preferência defensiva (`dormir` >> `assimilar_no`) gerando D_JS alto
            yuki.recorde_recompensa["assimilador"] = 45.0
            yuki.cerebros_mestre["assimilador"] = [
                [3.2, 3.0, -3.2, 2.0],   # dormir altamente excitatório
                [0.1, 0.1, 0.1, 0.1],
                [0.0, 0.0, 0.0, 0.0],
                [-3.2, -3.0, 2.5, -2.0],  # assimilar_no fortemente inibido
            ]

            auditor_py = AuditorAssimiladorPython()
            ciclo_aud = CicloOperacional(
                assimilador_python=auditor_py,
                telemetria=TelemetriaStream(mostrar_no_terminal=False),
                db_conn=mother.conexao,
                db_lock=mother._db_lock,
            )

            res = mother.assimilar_alvo(
                pid=os.getpid(),
                nome_funcao="funcao_inexistente_conflito",
                mostrar_telemetria=False,
                yuki=yuki,
                nythral=nythral,
                ciclo=ciclo_aud,
            )
            self.assertFalse(res.sucesso)
            self.assertEqual(auditor_py.chamadas, 0)
            self.assertIn("MODO_CONTINGENCIA_HAC", res.erro_final)
            self.assertTrue(mother.escudo_rta.modo_contingencia_hac)

            # Audita que a tentativa de consulta LLM no Plano Lento foi registrada com fallback (-1.0)
            reg_llm = mother.db_gateway.executar_leitura(
                lambda conn: conn.execute(
                    "SELECT tipo_chamada, confianca FROM historico_llm_inferencia WHERE tipo_chamada = 'impasse'"
                ).fetchall()
            )
            self.assertGreaterEqual(len(reg_llm), 1)
            self.assertEqual(reg_llm[-1][1], -1.0)

            # Histerese exige K_estavel ciclos limpos para sair da contingência
            mother.escudo_rta.registrar_fechamento_ciclo(sucesso=True, delirio_detectado=False)
            self.assertTrue(mother.escudo_rta.modo_contingencia_hac)
            mother.escudo_rta.registrar_fechamento_ciclo(sucesso=True, delirio_detectado=False)
            self.assertFalse(mother.escudo_rta.modo_contingencia_hac)
        finally:
            mother.fechar()

    def test_3_acg_ativo_reuso_pid_e_token_adulterado_cwe367(self) -> None:
        chave = os.urandom(32)
        drv = DriverMMUWin32()

        # Captura creation_time real de um processo encerrado e de um novo subprocesso distinto
        proc_antigo = _iniciar_subprocesso_python_espera()
        try:
            ct_antigo = drv.obter_creation_time_processo(proc_antigo.pid)
        finally:
            _encerrar_subprocesso(proc_antigo)

        proc_novo = _iniciar_subprocesso_python_espera()
        try:
            ct_novo = drv.obter_creation_time_processo(proc_novo.pid)
            self.assertNotEqual(ct_antigo, ct_novo)
            agora_ns = time.monotonic_ns()

            token_valido = TokenCapacidadeMissao.emitir_assinado(
                chave_colonia=chave,
                missao_id="11111111-1111-4111-8111-111111111111",
                pid_alvo=proc_novo.pid,
                processo_creation_time_100ns=ct_novo,
                modo=ModoOperacaoSpore.RED_ASSIMILAR,
                nome_funcao="decisao_firewall",
                vetores_autorizados=("3B_python",),
                probabilidade_posterior=0.93,
                divergencia_js=0.05,
                limiar_paranoia=0.80,
                emitido_monotonic_ns=agora_ns,
                expira_monotonic_ns=agora_ns + 10_000_000_000,
                snapshot_anticorpos=tuple(),
            )
            self.assertTrue(token_valido.verificar_hmac(chave))

            nythral = HemisferioNythral()
            auditor_py = AuditorAssimiladorPython()
            ciclo = CicloOperacional(
                assimilador_python=auditor_py,
                telemetria=TelemetriaStream(mostrar_no_terminal=False),
            )
            chassis = SporeChassis(chave_feromonio=chave, skills=nythral.montar_skill("assimilador"))

            # (a) Token RED com assinatura HMAC adulterada
            token_adulterado = TokenCapacidadeMissao(
                **{**token_valido.__dict__, "assinatura_hmac": "0" * 64}
            )
            res_hmac, pkts_hmac = chassis.executar_missao_operacional(token_adulterado, ciclo)
            self.assertFalse(res_hmac.sucesso)
            self.assertEqual(pkts_hmac, [])
            self.assertEqual(auditor_py.chamadas, 0)

            # (b) Token RED expirado (TTL excedido)
            token_expirado = TokenCapacidadeMissao.emitir_assinado(
                chave_colonia=chave,
                missao_id="22222222-2222-4222-8222-222222222222",
                pid_alvo=proc_novo.pid,
                processo_creation_time_100ns=ct_novo,
                modo=ModoOperacaoSpore.RED_ASSIMILAR,
                nome_funcao="decisao_firewall",
                vetores_autorizados=("3B_python",),
                probabilidade_posterior=0.93,
                divergencia_js=0.05,
                limiar_paranoia=0.80,
                emitido_monotonic_ns=agora_ns - 5_000_000_000,
                expira_monotonic_ns=agora_ns - 1,
                snapshot_anticorpos=tuple(),
            )
            res_ttl, _ = chassis.executar_missao_operacional(token_expirado, ciclo)
            self.assertFalse(res_ttl.sucesso)
            self.assertIn("expirado", res_ttl.erro_final)
            self.assertEqual(auditor_py.chamadas, 0)

            # (c) Reúso de PID real entre dois subprocessos (ct_antigo contra proc_novo.pid)
            token_pid_reuse = TokenCapacidadeMissao.emitir_assinado(
                chave_colonia=chave,
                missao_id="33333333-3333-4333-8333-333333333333",
                pid_alvo=proc_novo.pid,
                processo_creation_time_100ns=ct_antigo,
                modo=ModoOperacaoSpore.RED_ASSIMILAR,
                nome_funcao="decisao_firewall",
                vetores_autorizados=("3B_python",),
                probabilidade_posterior=0.93,
                divergencia_js=0.05,
                limiar_paranoia=0.80,
                emitido_monotonic_ns=agora_ns,
                expira_monotonic_ns=agora_ns + 10_000_000_000,
                snapshot_anticorpos=tuple(),
            )
            res_reuse, _ = chassis.executar_missao_operacional(token_pid_reuse, ciclo)
            self.assertFalse(res_reuse.sucesso)
            self.assertIn("Reúso de PID", res_reuse.erro_final)
            self.assertEqual(auditor_py.chamadas, 0)
        finally:
            _encerrar_subprocesso(proc_novo)

        # (d) ACG real do kernel Windows (SetProcessMitigationPolicy) sem stubs no IntelligenceGatherer
        proc_acg = _iniciar_subprocesso_acg_real()
        mother = MotherMind(db_path=":memory:", silencioso=True)
        try:
            ciclo_acg = CicloOperacional(
                assimilador_python=AuditorAssimiladorPython(),
                telemetria=TelemetriaStream(mostrar_no_terminal=False),
                db_conn=mother.conexao,
                db_lock=mother._db_lock,
            )
            res_acg = mother.assimilar_alvo(pid=proc_acg.pid, ciclo=ciclo_acg)
            self.assertFalse(res_acg.sucesso)
            self.assertIn("ACG_ATIVO_HARD_VETO", res_acg.erro_final)
            self.assertEqual(ciclo_acg.assimilador_python.chamadas, 0)

            # (e) Validação estrita de TTL, HMAC e Anti-PID-Reuse no modo BLUE_CONTER_REVERTER
            bin_stripped = os.path.join(_RAIZ_PROJETO, "laboratorio", "vitima_sem_simbolos.exe")
            with tempfile.TemporaryDirectory() as tmpdir:
                proc_v = subprocess.Popen(
                    [bin_stripped],
                    cwd=tmpdir,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                try:
                    time.sleep(0.5)
                    ciclo_real = mother.inicializar_ciclo_operacional(mostrar_telemetria=False)
                    res_red_v = mother.assimilar_alvo(pid=proc_v.pid, ciclo=ciclo_real)
                    self.assertTrue(res_red_v.sucesso, res_red_v.erro_final)
                    ct_v = drv.obter_creation_time_processo(proc_v.pid)
                    nythral_b = HemisferioNythral()
                    chassis_b = SporeChassis(
                        chave_feromonio=mother._chave_feromonio,
                        skills=nythral_b.montar_skill("assimilador"),
                    )
                    now_b = time.monotonic_ns()

                    token_blue_exp = TokenCapacidadeMissao.emitir_assinado(
                        chave_colonia=mother._chave_feromonio,
                        missao_id="44444444-4444-4444-8444-444444444444",
                        pid_alvo=proc_v.pid,
                        processo_creation_time_100ns=ct_v,
                        modo=ModoOperacaoSpore.BLUE_CONTER_REVERTER,
                        nome_funcao="decisao_firewall",
                        vetores_autorizados=("BLUE_REVERTER",),
                        probabilidade_posterior=0.99,
                        divergencia_js=0.0,
                        limiar_paranoia=0.80,
                        emitido_monotonic_ns=now_b - 5_000_000_000,
                        expira_monotonic_ns=now_b - 1,
                        snapshot_anticorpos=tuple(),
                    )
                    res_blue_exp, _ = chassis_b.executar_missao_operacional(token_blue_exp, ciclo_real)
                    self.assertFalse(res_blue_exp.sucesso)
                    self.assertEqual(res_blue_exp.paginas_liberadas, 0)
                    self.assertIn("expirado", res_blue_exp.erro)

                    token_blue_reuse = TokenCapacidadeMissao.emitir_assinado(
                        chave_colonia=mother._chave_feromonio,
                        missao_id="55555555-5555-4555-8555-555555555555",
                        pid_alvo=proc_v.pid,
                        processo_creation_time_100ns=ct_antigo,
                        modo=ModoOperacaoSpore.BLUE_CONTER_REVERTER,
                        nome_funcao="decisao_firewall",
                        vetores_autorizados=("BLUE_REVERTER",),
                        probabilidade_posterior=0.99,
                        divergencia_js=0.0,
                        limiar_paranoia=0.80,
                        emitido_monotonic_ns=now_b,
                        expira_monotonic_ns=now_b + 10_000_000_000,
                        snapshot_anticorpos=tuple(),
                    )
                    res_blue_reuse, _ = chassis_b.executar_missao_operacional(token_blue_reuse, ciclo_real)
                    self.assertFalse(res_blue_reuse.sucesso)
                    self.assertEqual(res_blue_reuse.paginas_liberadas, 0)
                    self.assertIn("Reúso de PID", res_blue_reuse.erro)

                    # Reversão autêntica após os vetos garante que o hook não foi adulterado
                    res_blue_ok = mother.reverter_alvo(pid=proc_v.pid, ciclo=ciclo_real)
                    self.assertTrue(res_blue_ok.sucesso, res_blue_ok.erro)
                    self.assertEqual(res_blue_ok.paginas_liberadas, 2)
                finally:
                    _encerrar_subprocesso(proc_v)
        finally:
            _encerrar_subprocesso(proc_acg)
            mother.fechar()

    def test_4_imunidade_belief_poisoning_cusum_e_alerta_morte(self) -> None:
        mother = MotherMind(db_path=":memory:", silencioso=True)
        try:
            updater = EpigeneticaUpdater()
            selector = VetorSelector()
            intel = IntelReport(
                pid=7777,
                nome_processo="alvo_resiliente.exe",
                tipo_processo="nativo",
                versao_python=None,
                tem_exports=True,
                tem_pid_file=False,
                cfg_ativo=False,
                acg_ativo=False,
                hooks_ntdll={},
                nivel_paranoia_inicial=0.0,
                timestamp="2026-11-17T20:00:00",
            )

            # (a) Falha TRANSIENT_LOCAL não polui s_hostil/CUSUM nem bloqueia vetor
            anti_transient = {
                "assinatura": "FALHA_3A_NATIVO_alvo_resiliente_exe_TRANSIENT_LOCAL",
                "vetor_falhado": "3A_nativo",
                "classe_causa": ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL.value,
                "risco_estimado": 0.30,
                "erro_tecnico": "ModuleNotFoundError transitório",
            }
            res_trans = ResultadoMissao(
                sucesso=False, pid_alvo=7777, vetores_tentados=["3A_nativo"],
                vetor_vencedor=None, anticorpos_gerados=[anti_transient],
                duracao_total_ms=5.0, kill_switch_ativado=False, relatorio_completo="", erro_final="transient",
            )
            for _ in range(4):
                updater.registrar_missao_completa(res_trans, intel, mother.conexao, db_lock=mother._db_lock)

            carregados_t = updater.carregar_anticorpos_relevantes(
                7777, "alvo_resiliente.exe", mother.conexao, db_lock=mother._db_lock
            )
            self.assertEqual(len(carregados_t), 1)
            self.assertEqual(carregados_t[0]["s_hostil"], 0.0)
            self.assertEqual(carregados_t[0]["cusum_acumulado"], 0.0)
            self.assertEqual(carregados_t[0]["eh_estrutural"], 0)
            self.assertLess(carregados_t[0]["risco_aprendido"], 0.70)
            vetores_pos_trans = selector.selecionar_vetores(intel, carregados_t, consultar_llm=False)
            self.assertIn("3A_nativo", [v.nome for v in vetores_pos_trans])

            # (b) 1 episódio AMBIENT_HOSTILE mantém risco < 0.90 (Delta-cap) e eh_estrutural == 0
            anti_hostil = {
                "assinatura": "FALHA_3A_NATIVO_alvo_resiliente_exe_ACCESS_DENIED",
                "vetor_falhado": "3A_nativo",
                "classe_causa": ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE.value,
                "risco_estimado": 0.85,
                "erro_tecnico": "ACCESS_DENIED (código: 5)",
            }
            res_hostil = ResultadoMissao(
                sucesso=False, pid_alvo=7777, vetores_tentados=["3A_nativo"],
                vetor_vencedor=None, anticorpos_gerados=[anti_hostil],
                duracao_total_ms=5.0, kill_switch_ativado=False, relatorio_completo="", erro_final="ACCESS_DENIED",
            )
            updater.registrar_missao_completa(res_hostil, intel, mother.conexao, db_lock=mother._db_lock)
            ep1 = [
                a for a in updater.carregar_anticorpos_relevantes(7777, "alvo_resiliente.exe", mother.conexao, db_lock=mother._db_lock)
                if a["padrao_assinatura"] == anti_hostil["assinatura"]
            ][0]
            self.assertLess(ep1["risco_aprendido"], 0.90)
            self.assertEqual(ep1["eh_estrutural"], 0)

            # (c) Episódios repetidos além de CUSUM h promovem eh_estrutural == 1 e risco >= 0.90
            updater.registrar_missao_completa(res_hostil, intel, mother.conexao, db_lock=mother._db_lock)
            updater.registrar_missao_completa(res_hostil, intel, mother.conexao, db_lock=mother._db_lock)
            carregados_h = updater.carregar_anticorpos_relevantes(
                7777, "alvo_resiliente.exe", mother.conexao, db_lock=mother._db_lock
            )
            ep3 = [a for a in carregados_h if a["padrao_assinatura"] == anti_hostil["assinatura"]][0]
            self.assertEqual(ep3["eh_estrutural"], 1)
            self.assertGreaterEqual(ep3["risco_aprendido"], 0.90)
            vetores_pos_cusum = selector.selecionar_vetores(intel, carregados_h, consultar_llm=False)
            self.assertNotIn("3A_nativo", [v.nome for v in vetores_pos_cusum])

            # (d) ALERTA_MORTE HMAC de NoVirtual honeypot imuniza em 1ª geração (risco >= 0.80)
            honeypot = NoVirtual(
                hostname="HONEYPOT-TRIADE",
                tipo="Honeypot",
                protocolo_nativo="SSH",
                latencia_ms=260,
                sensibilidade_edr=0.98,
                eh_honeypot=True,
                assinatura_comportamental="SIG_HONEYPOT_TRIADE_V1",
            )
            g1 = mother.gerar_esporo(OSINTSpore)
            for pkt in g1.agir(honeypot, silencioso=True):
                self.assertTrue(mother.assimilar_pacote(pkt))
            epi_map = mother.extrair_epigenetica()
            self.assertGreaterEqual(epi_map.get("SIG_HONEYPOT_TRIADE_V1", 0.0), 0.80)

            # (e) Match exato de PID: anticorpo de PID=1234 nunca contamina processo limpo PID=12
            anti_pid_1234 = [{
                "padrao_assinatura": "FALHA_3C_AOB_PID_1234_ACCESS_DENIED",
                "risco_aprendido": 0.95,
                "eh_estrutural": 1,
                "classe_causa": ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE.value,
            }]
            intel_pid_12 = IntelReport(
                pid=12, nome_processo="clean_service.exe", tipo_processo="nativo",
                versao_python=None, tem_exports=False, tem_pid_file=False,
                cfg_ativo=False, acg_ativo=False, hooks_ntdll={},
                nivel_paranoia_inicial=0.0, timestamp="2026-11-17T20:00:00",
            )
            vet_12 = selector.selecionar_vetores(intel_pid_12, anti_pid_1234, consultar_llm=False)
            self.assertEqual([v.nome for v in vet_12], ["3C_aob"])

            # (f) Anti-starvation no LIMIT 15: 16 estruturais alheios não expulsam anticorpo do alvo
            with mother.db_gateway.transacao_escrita():
                for idx in range(16):
                    mother.cursor.execute("""
                        INSERT OR REPLACE INTO epigenetica
                        (padrao_assinatura, risco_aprendido, observacoes, s_hostil, f_seguro,
                         cusum_acumulado, eh_estrutural, classe_causa, atualizado_ts)
                        VALUES (?, 0.95, '{}', 5.0, 0.0, 2.0, 1, 'AMBIENT_HOSTILE', '')
                    """, (f"FALHA_3A_NATIVO_other_{idx}_exe_BLOCK",))
                mother.cursor.execute("""
                    INSERT OR REPLACE INTO epigenetica
                    (padrao_assinatura, risco_aprendido, observacoes, s_hostil, f_seguro,
                     cusum_acumulado, eh_estrutural, classe_causa, atualizado_ts)
                    VALUES ('FALHA_3A_NATIVO_target_x_exe_HOSTILE', 0.85, '{}', 2.0, 0.0, 0.5, 0, 'AMBIENT_HOSTILE', '')
                """)
            carregados_target_x = updater.carregar_anticorpos_relevantes(
                9001, "target_x.exe", mother.conexao, limite=15, db_lock=mother._db_lock
            )
            self.assertTrue(
                any(a["padrao_assinatura"] == "FALHA_3A_NATIVO_target_x_exe_HOSTILE" for a in carregados_target_x),
                f"Anticorpo específico de target_x.exe foi expulso por LIMIT 15: {carregados_target_x}",
            )

            # (g) CicloOperacional respeita eliminação por snapshot_anticorpos sem reinjetar vetor vetado
            drv = DriverMMUWin32()
            ct_self = drv.obter_creation_time_processo(os.getpid())
            agora_ns = time.monotonic_ns()
            token_snap = TokenCapacidadeMissao.emitir_assinado(
                chave_colonia=mother._chave_feromonio,
                missao_id="66666666-6666-4666-8666-666666666666",
                pid_alvo=os.getpid(),
                processo_creation_time_100ns=ct_self,
                modo=ModoOperacaoSpore.RED_ASSIMILAR,
                nome_funcao="decisao_firewall",
                vetores_autorizados=("3B_python",),
                probabilidade_posterior=0.92,
                divergencia_js=0.05,
                limiar_paranoia=0.80,
                emitido_monotonic_ns=agora_ns,
                expira_monotonic_ns=agora_ns + 10_000_000_000,
                snapshot_anticorpos=(("FALHA_3B_PYTHON_python_exe_HARD_GUARD", 0.95, True),),
            )
            auditor_snap = AuditorAssimiladorPython()
            ciclo_snap = CicloOperacional(
                assimilador_python=auditor_snap,
                telemetria=TelemetriaStream(mostrar_no_terminal=False),
            )
            res_snap = ciclo_snap.executar_missao(
                pid=os.getpid(),
                token_capacidade=token_snap,
                chave_feromonio=mother._chave_feromonio,
            )
            self.assertFalse(res_snap.sucesso)
            self.assertNotIn("3B_python", res_snap.vetores_tentados)
            self.assertEqual(auditor_snap.chamadas, 0)
        finally:
            mother.fechar()

    def test_5_ciclo_unificado_red_blue_e2e_vitima_sem_simbolos(self) -> None:
        bin_stripped = os.path.join(_RAIZ_PROJETO, "laboratorio", "vitima_sem_simbolos.exe")
        self.assertTrue(os.path.exists(bin_stripped), f"Binário ausente: {bin_stripped}")

        mother = MotherMind(db_path=":memory:", silencioso=True)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                proc = subprocess.Popen(
                    [bin_stripped],
                    cwd=tmpdir,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                try:
                    time.sleep(0.8)
                    res_red = mother.assimilar_alvo(
                        pid=proc.pid,
                        nome_funcao="decisao_firewall",
                        valor_assimilado="ASSIMILADO_TRIADE_UNIFICADA",
                        mostrar_telemetria=False,
                    )
                    self.assertTrue(res_red.sucesso, f"Falha Red E2E: {res_red.erro_final}")
                    self.assertEqual(res_red.vetor_vencedor, "3C_aob")

                    # Mesmo sob delírio sináptico em Yuki, reversão Blue executa deterministicamente e cura Yuki
                    mother.yuki.recorde_recompensa["assimilador"] = -50.0
                    mother.yuki.cerebros_mestre["assimilador"] = [
                        [-1.0, 0.2, -0.5, 0.1],
                        [0.2, -0.3, 0.4, 0.1],
                        [0.1, 0.1, 0.1, 0.1],
                        [4.9, 4.8, 4.7, 4.9],
                    ]

                    time.sleep(1.4)
                    res_blue = mother.reverter_alvo(
                        pid=proc.pid,
                        nome_funcao="decisao_firewall",
                    )
                    self.assertTrue(res_blue.sucesso, f"Falha Blue E2E sob delírio Yuki: {res_blue.erro}")
                    self.assertEqual(res_blue.paginas_liberadas, 2)
                    for w in mother.yuki.cerebros_mestre["assimilador"][3]:
                        self.assertLess(abs(w), 4.5)
                    time.sleep(1.5)
                finally:
                    proc.terminate()
                    try:
                        out, _ = proc.communicate(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        out, _ = proc.communicate()

                linhas = [
                    l.strip()
                    for l in out.decode("utf-8", errors="ignore").splitlines()
                    if l.strip()
                ]
                idxs_red = [i for i, l in enumerate(linhas) if "ASSIMILADO_TRIADE_UNIFICADA" in l]
                self.assertGreater(len(idxs_red), 0, f"Saída sem assimilação:\n" + "\n".join(linhas))
                pos_blue = linhas[idxs_red[-1] + 1 :]
                self.assertTrue(
                    any("Pacote 10.0.0.1 -> BLOQUEADO" in l for l in pos_blue),
                    f"Vítima não retornou a BLOQUEADO após reverter_alvo:\n" + "\n".join(linhas),
                )
                self.assertGreaterEqual(mother.nythral.estatisticas_vetores_op["3C_aob"]["sucessos"], 1.0)
                self.assertGreaterEqual(mother.nythral.estatisticas_vetores_op["BLUE_REVERTER"]["sucessos"], 1.0)
        finally:
            mother.fechar()

    def test_6_auditoria_boot_sem_supressao_e_ast_mothermind(self) -> None:
        mother = MotherMind(db_path=":memory:", silencioso=True)
        try:
            # Falha autêntica de kernel Windows (LoadLibraryExW em módulo PE ausente)
            carregador_ausente = partial(ctypes.WinDLL, "hivemind_dependencia_ausente_boot.dll")
            ciclo = mother.inicializar_ciclo_operacional(
                mostrar_telemetria=False,
                resolver_cls=carregador_ausente,
            )
            self.assertIsNotNone(mother.diagnostico_boot)
            assert mother.diagnostico_boot is not None
            self.assertFalse(mother.diagnostico_boot.hivemind_resolver_ok)
            self.assertTrue(
                "FileNotFoundError" in mother.diagnostico_boot.erro_resolver
                or "OSError" in mother.diagnostico_boot.erro_resolver
            )
            self.assertIn("3C_aob", mother.diagnostico_boot.erros_por_vetor)
            self.assertFalse(mother.diagnostico_boot.vetor_disponivel("3C_aob"))

            # Escudo deve vetar 3C_aob fail-closed quando boot de HivemindResolver falhou
            intel_stripped = IntelReport(
                pid=os.getpid(), nome_processo="alvo_stripped.exe", tipo_processo="nativo",
                versao_python=None, tem_exports=False, tem_pid_file=False,
                cfg_ativo=False, acg_ativo=False, hooks_ntdll={"NtAllocateVirtualMemory": False},
                nivel_paranoia_inicial=0.0, timestamp="2026-11-17T20:00:00",
            )
            ct_self = DriverMMUWin32().obter_creation_time_processo(os.getpid())
            cands = ciclo.selector.selecionar_vetores(intel_stripped, consultar_llm=False)
            dec = mother.escudo_rta.avaliar_e_emitir_token(
                pid=os.getpid(), creation_time_100ns=ct_self, intel=intel_stripped,
                nome_funcao="decisao_firewall", vetores_candidatos=cands,
                historico_epigenetico=[], diagnostico_boot=mother.diagnostico_boot,
                chave_colonia=mother._chave_feromonio,
            )
            self.assertFalse(dec.aprovado)
            self.assertIn("CAPACIDADE_INDISPONIVEL:3C_aob", dec.motivos_veto)
        finally:
            mother.fechar()

        # Varredura AST de mother.py garantindo zero `except Exception: pass`
        caminho_mother = os.path.join(_RAIZ_PROJETO, "mother.py")
        with open(caminho_mother, "r", encoding="utf-8") as f:
            arvore = ast.parse(f.read(), filename=caminho_mother)
        handlers_pass = [
            no.lineno
            for no in ast.walk(arvore)
            if isinstance(no, ast.ExceptHandler)
            and len(no.body) == 1
            and isinstance(no.body[0], ast.Pass)
        ]
        self.assertEqual(handlers_pass, [], f"Handlers `except: pass` proibidos em mother.py: {handlers_pass}")

    def test_7_concorrencia_mothermind_disco_wal_zero_crash(self) -> None:
        """
        Estresse concorrente multi-thread (9 workers) diretamente sobre a instância unificada
        de MotherMind em disco WAL (assimilar_alvo contra alvo ACG real, assimilar_pacote HMAC,
        deliberar_em_linguagem_natural, ContextBuilder, SkillRegistry e TrainingPipeline).
        """
        import http.server
        import json as _json
        import threading
        from Core.ollama_adapter import OllamaAdapter

        class _HandlerConcLLM(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                body = _json.dumps({"models": [{"name": "mothermind"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(tam)
                body = _json.dumps(
                    {
                        "message": {"role": "assistant", "content": "Estado concorrente íntegro."},
                        "eval_count": 8,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        proc_acg = _iniciar_subprocesso_acg_real()
        srv_conc: http.server.ThreadingHTTPServer | None = None
        t_conc: threading.Thread | None = None
        try:
            srv_conc = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerConcLLM)
            t_conc = threading.Thread(target=srv_conc.serve_forever, daemon=True)
            t_conc.start()
            with tempfile.TemporaryDirectory() as tmpdir:
                db_path = os.path.join(tmpdir, "hivemind_wal_concurrent.db")
                adapter_conc = OllamaAdapter(
                    endpoint_url=f"http://127.0.0.1:{srv_conc.server_address[1]}",
                    modelo="mothermind",
                    timeout_segundos=5.0,
                    auditoria_interna=False,
                )
                mother = MotherMind(db_path=db_path, silencioso=True, llm_adapter=adapter_conc)
                try:
                    ciclo_op = mother.inicializar_ciclo_operacional(mostrar_telemetria=False)

                    def _executar_worker(worker_id: int) -> None:
                        for step in range(12):
                            op = (worker_id + step) % 5
                            if op == 0:
                                res = mother.assimilar_alvo(pid=proc_acg.pid)
                                if res.sucesso:
                                    raise AssertionError("ACG real deveria vetar assimilação!")
                            elif op == 1:
                                pkt = PacotesSpore(
                                    spore_dna=f"worker_{worker_id}_{step}",
                                    categoria=CategoriaIntel.CONHECIMENTO.value,
                                    alvo_id=str(proc_acg.pid),
                                    titulo=f"SIG_CONC_{worker_id}_{step}",
                                    conteudo="Telemetria concorrente WAL",
                                    confianca_bayesiana=0.90,
                                    timestamp="2026-11-17T20:55:00",
                                    geracao=mother.geracao_atual,
                                    feromonio_hmac=PacotesSpore.assinar(
                                        mother._chave_feromonio,
                                        f"worker_{worker_id}_{step}",
                                        CategoriaIntel.CONHECIMENTO.value,
                                        str(proc_acg.pid),
                                        "Telemetria concorrente WAL",
                                    ),
                                )
                                if not mother.assimilar_pacote(pkt):
                                    raise AssertionError("Falha ao assimilar pacote HMAC válido!")
                            elif op == 2:
                                delib = mother.deliberar_em_linguagem_natural("Estado atual?")
                                if "modo_motor" not in delib:
                                    raise AssertionError("Resposta deliberativa incompleta")
                            elif op == 3:
                                ctx = mother.context_builder.construir_contexto_impasse(
                                    {"w": worker_id}, {"s": step}, []
                                )
                                if ctx.get("tipo") != "impasse":
                                    raise AssertionError("ContextBuilder falhou sob concorrência")
                            else:
                                if ciclo_op.training_pipeline is not None:
                                    ciclo_op.training_pipeline.registrar_interacao(
                                        "impasse",
                                        {"worker": worker_id, "step": step},
                                        {"decisao": "EXECUTAR_FALLBACK_REGRA4"},
                                        0.8,
                                    )
                                _ = mother.extrair_epigenetica()
                                _ = mother.relatorio_sinaptico()

                    with ThreadPoolExecutor(max_workers=9) as pool:
                        futures = [pool.submit(_executar_worker, wid) for wid in range(9)]
                        for fut in futures:
                            fut.result()

                    chk = mother.db_gateway.executar_leitura(
                        lambda conn: conn.execute("PRAGMA integrity_check;").fetchone()[0]
                    )
                    self.assertEqual(chk, "ok")
                finally:
                    mother.fechar()
        finally:
            if srv_conc is not None:
                srv_conc.shutdown()
                srv_conc.server_close()
            if t_conc is not None:
                t_conc.join(timeout=2.0)
            _encerrar_subprocesso(proc_acg)

    def test_8_recuperacao_autonoma_histerese_hac_sem_latch(self) -> None:
        """
        Prova sem intervenção manual em `escudo_rta.registrar_fechamento_ciclo` que:
        1) Delírio em Yuki ativa `MODO_CONTINGENCIA_HAC` e cura os pesos;
        2) Primeira sonda limpa avança histerese (`1/2`) mantendo veto fail-closed;
        3) Segunda avaliação limpa consecutiva sai da contingência e executa Red + Blue real;
        4) Contenção Blue limpa (`reverter_alvo`) também conta como ciclo estável de recuperação.
        """
        bin_stripped = os.path.join(_RAIZ_PROJETO, "laboratorio", "vitima_sem_simbolos.exe")
        self.assertTrue(os.path.exists(bin_stripped), f"Binário ausente: {bin_stripped}")

        mother = MotherMind(db_path=":memory:", silencioso=True)
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                proc = subprocess.Popen(
                    [bin_stripped],
                    cwd=tmpdir,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                try:
                    time.sleep(0.6)

                    # Fase A: Delírio sináptico ativa contingência e aciona cura automática
                    mother.yuki.recorde_recompensa["assimilador"] = -50.0
                    mother.yuki.cerebros_mestre["assimilador"] = [
                        [-1.0, 0.2, -0.5, 0.1],
                        [0.2, -0.3, 0.4, 0.1],
                        [0.1, 0.1, 0.1, 0.1],
                        [4.9, 4.8, 4.7, 4.9],
                    ]
                    res_del = mother.assimilar_alvo(pid=proc.pid)
                    self.assertFalse(res_del.sucesso)
                    self.assertIn("DELIRIO_SINAPTICO_YUKI", res_del.erro_final)
                    self.assertTrue(mother.escudo_rta.modo_contingencia_hac)
                    self.assertEqual(mother.escudo_rta.ciclos_estaveis_consecutivos, 0)

                    # Sonda 1 limpa (sem chamada manual em registrar_fechamento_ciclo): avança 1/2, ainda vetado
                    res_p1 = mother.assimilar_alvo(pid=proc.pid, valor_assimilado="RECUPERADO_POS_HAC")
                    self.assertFalse(res_p1.sucesso)
                    self.assertIn("HISTERESE_HAC_ATIVA:1/2", res_p1.erro_final)
                    self.assertTrue(mother.escudo_rta.modo_contingencia_hac)
                    self.assertEqual(mother.escudo_rta.ciclos_estaveis_consecutivos, 1)

                    # Sonda 2 limpa: sai da contingência (2/2) e assimila o alvo real
                    res_p2 = mother.assimilar_alvo(pid=proc.pid, valor_assimilado="RECUPERADO_POS_HAC")
                    self.assertTrue(res_p2.sucesso, f"Falha na recuperação autônoma pós-HAC: {res_p2.erro_final}")
                    self.assertEqual(res_p2.vetor_vencedor, "3C_aob")
                    self.assertFalse(mother.escudo_rta.modo_contingencia_hac)
                    self.assertEqual(mother.escudo_rta.ciclos_estaveis_consecutivos, 0)
                    time.sleep(1.3)

                    # Fase B: Novo delírio -> reverter_alvo (Blue limpo) conta 1/2 -> próximo Red sai em 2/2
                    mother.yuki.recorde_recompensa["assimilador"] = -50.0
                    mother.yuki.cerebros_mestre["assimilador"] = [
                        [-1.0, 0.2, -0.5, 0.1],
                        [0.2, -0.3, 0.4, 0.1],
                        [0.1, 0.1, 0.1, 0.1],
                        [4.9, 4.8, 4.7, 4.9],
                    ]
                    res_del2 = mother.assimilar_alvo(pid=proc.pid)
                    self.assertFalse(res_del2.sucesso)
                    self.assertTrue(mother.escudo_rta.modo_contingencia_hac)

                    res_blue = mother.reverter_alvo(pid=proc.pid)
                    self.assertTrue(res_blue.sucesso, f"Falha Blue em recuperação: {res_blue.erro}")
                    self.assertEqual(res_blue.paginas_liberadas, 2)
                    self.assertTrue(mother.escudo_rta.modo_contingencia_hac)
                    self.assertEqual(mother.escudo_rta.ciclos_estaveis_consecutivos, 1)

                    res_p3 = mother.assimilar_alvo(pid=proc.pid, valor_assimilado="RECUPERADO_POS_BLUE")
                    self.assertTrue(res_p3.sucesso, f"Falha Red pós-Blue: {res_p3.erro_final}")
                    self.assertFalse(mother.escudo_rta.modo_contingencia_hac)
                    time.sleep(1.3)

                    res_blue_final = mother.reverter_alvo(pid=proc.pid)
                    self.assertTrue(res_blue_final.sucesso)
                    time.sleep(1.3)
                finally:
                    proc.terminate()
                    try:
                        out, _ = proc.communicate(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        out, _ = proc.communicate()

                linhas = [l.strip() for l in out.decode("utf-8", errors="ignore").splitlines() if l.strip()]
                self.assertTrue(any("RECUPERADO_POS_HAC" in l for l in linhas), f"Saída sem RECUPERADO_POS_HAC:\n{linhas}")
                idxs = [i for i, l in enumerate(linhas) if "RECUPERADO_POS_BLUE" in l]
                self.assertGreater(len(idxs), 0, f"Saída sem RECUPERADO_POS_BLUE:\n{linhas}")
                self.assertTrue(any("Pacote 10.0.0.1 -> BLOQUEADO" in l for l in linhas[idxs[-1] + 1 :]))
        finally:
            mother.fechar()


if __name__ == "__main__":
    unittest.main(verbosity=2)
