"""
test_human_on_the_loop_e_epigenetica.py — Validação Empírica de Controle Human-on-the-Loop
(STATUS / OVERRIDE / ABORT) e Persistência Epigenética Enriquecida (24 Bytes).
HIVEMIND — FACOM/UFU.

Cobertura em Hardware, Subprocessos e SQLite Real (Regra 1, Regra 5, Regra 14 — Zero Mocks):
1. Sinal STATUS: emissão de snapshot de telemetria sem interromper a assimilação real.
2. Sinal OVERRIDE: reordenação dinâmica da fila de vetores forçando 3C_aob na 1ª tentativa.
3. Drenagem de múltiplos sinais consecutivos (STATUS seguido de ABORT) na mesma janela.
4. Inicialização idempotente de schema SQLite (garantir_schema) em conexão virgem (:memory:).
5. Enriquecimento de anticorpos e TrainingPipeline com DiagnosticoStub de 24 bytes (SSN e offset_anomalia).
6. Auditoria estática via AST garantindo ausência absoluta de mocks em produção e testes.
"""

import ast
import json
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
from Core.epigenetica_updater import EpigeneticaUpdater
from Core.intelligence_gatherer import DiagnosticoStub, IntelReport
from Core.telemetria_stream import NivelTelemetria, TelemetriaStream
from Core.training_pipeline import TrainingPipeline


@unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
class TestHumanOnTheLoopEEpigenetica(unittest.TestCase):
    """Validação empírica de comandos Human-on-the-Loop e memória epigenética de 24 bytes."""

    def test_sinal_status_emite_snapshot_telemetria_sem_interromper_missao(self) -> None:
        """
        Teste 1: Injeta sinal 'STATUS' antes da execução contra vitima_sem_simbolos.exe e comprova
        que o snapshot [STATUS] é emitido na TelemetriaStream e a missão prossegue até o sucesso.
        """
        bin_stripped = os.path.join(_RAIZ_PROJETO, "laboratorio", "vitima_sem_simbolos.exe")
        self.assertTrue(os.path.exists(bin_stripped), f"Binário ausente: {bin_stripped}")

        telemetria = TelemetriaStream(mostrar_no_terminal=False)
        ciclo = CicloOperacional(telemetria=telemetria)

        with tempfile.TemporaryDirectory() as tmpdir:
            proc = subprocess.Popen(
                [bin_stripped],
                cwd=tmpdir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                time.sleep(0.8)
                telemetria.injetar_sinal_operador("STATUS")
                res = ciclo.executar_missao(
                    proc.pid,
                    valor_assimilado="ASSIMILADO_APOS_STATUS",
                )
                self.assertTrue(res.sucesso, f"Missão deveria suceder após STATUS: {res.erro_final}")
                self.assertFalse(res.kill_switch_ativado)

                historico = telemetria.obter_historico()
                eventos_status = [e for e in historico if "[STATUS]" in e.mensagem]
                self.assertEqual(len(eventos_status), 1)
                ev = eventos_status[0]
                self.assertEqual(ev.nivel, NivelTelemetria.INFO)
                self.assertEqual(ev.dados.get("pid"), proc.pid)
                self.assertIn("paranoia_atual", ev.dados)
                self.assertIn("vetores_restantes", ev.dados)
                self.assertIn("3C_aob", ev.dados["vetores_restantes"])
            finally:
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()

    def test_sinal_override_forca_vetor_3c_aob_em_processo_real(self) -> None:
        """
        Teste 2: Lança vitima_sem_simbolos.exe com arquivo .pid parcial (que faria o VetorSelector
        escolher ['3A_nativo', '3C_aob']), injeta 'OVERRIDE 3C' e comprova que 3C_aob é executado
        diretamente na primeira tentativa sem passar pela falha de 3A_nativo.
        """
        bin_stripped = os.path.join(_RAIZ_PROJETO, "laboratorio", "vitima_sem_simbolos.exe")
        self.assertTrue(os.path.exists(bin_stripped), f"Binário ausente: {bin_stripped}")

        telemetria = TelemetriaStream(mostrar_no_terminal=False)
        ciclo = CicloOperacional(telemetria=telemetria)

        with tempfile.TemporaryDirectory() as tmpdir:
            proc = subprocess.Popen(
                [bin_stripped],
                cwd=tmpdir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            caminho_pid_temp = os.path.join(_RAIZ_PROJETO, "laboratorio", f"{proc.pid}.pid")
            try:
                with open(caminho_pid_temp, "w", encoding="utf-8") as pf:
                    pf.write(f"PID={proc.pid}\n")

                time.sleep(0.8)
                telemetria.injetar_sinal_operador("OVERRIDE 3C")
                res = ciclo.executar_missao(
                    proc.pid,
                    valor_assimilado="ASSIMILADO_OVERRIDE_3C",
                )
                self.assertTrue(res.sucesso, f"Falha na missão com OVERRIDE 3C: {res.erro_final}")
                self.assertEqual(res.vetores_tentados, ["3C_aob"])
                self.assertEqual(res.vetor_vencedor, "3C_aob")

                historico = telemetria.obter_historico()
                eventos_override = [
                    e for e in historico
                    if e.nivel == NivelTelemetria.VETOR and "[OVERRIDE]" in e.mensagem
                ]
                self.assertEqual(len(eventos_override), 1)
                self.assertEqual(eventos_override[0].dados.get("override"), "3C_aob")
            finally:
                if os.path.exists(caminho_pid_temp):
                    try:
                        os.remove(caminho_pid_temp)
                    except OSError:
                        pass
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()

    def test_multiplos_sinais_status_seguido_de_abort_drenados_antes_da_execucao(self) -> None:
        """
        Teste 3: Enfileira consecutivamente 'STATUS' e 'ABORT' e comprova que ambos são drenados
        na mesma janela antes de qualquer vetor ser despachado.
        """
        telemetria = TelemetriaStream(mostrar_no_terminal=False)
        ciclo = CicloOperacional(telemetria=telemetria)

        telemetria.injetar_sinal_operador("STATUS")
        telemetria.injetar_sinal_operador("ABORT")

        res = ciclo.executar_missao(os.getpid())
        self.assertFalse(res.sucesso)
        self.assertTrue(res.kill_switch_ativado)
        self.assertEqual(res.vetores_tentados, [])
        self.assertIn("ABORT", res.erro_final)

        historico = telemetria.obter_historico()
        self.assertTrue(any("[STATUS]" in e.mensagem for e in historico))
        self.assertTrue(any(e.nivel == NivelTelemetria.ABORT for e in historico))

    def test_epigenetica_updater_garantir_schema_em_conexao_sqlite_virgem(self) -> None:
        """
        Teste 4: Abre sqlite3.connect(':memory:') sem criar tabelas manualmente e comprova que
        EpigeneticaUpdater cria automaticamente a tabela epigenetica e persiste anticorpos.
        """
        conn = sqlite3.connect(":memory:")
        try:
            updater = EpigeneticaUpdater()
            inicial = updater.carregar_anticorpos_relevantes(4242, "alvo_teste.exe", conn)
            self.assertEqual(inicial, [])

            intel = IntelReport(
                pid=4242,
                nome_processo="alvo_teste.exe",
                tipo_processo="nativo",
                versao_python=None,
                tem_exports=False,
                tem_pid_file=False,
                cfg_ativo=True,
                acg_ativo=False,
                hooks_ntdll={"NtAllocateVirtualMemory": False},
                nivel_paranoia_inicial=0.15,
                timestamp="2026-11-14T17:00:00",
            )
            anticorpo = {
                "assinatura": "FALHA_3A_NATIVO_alvo_teste_exe_CFG_RESTRICTION",
                "vetor_falhado": "3A_nativo",
                "risco_estimado": 0.80,
                "erro_tecnico": "CFG restriction",
            }
            resultado = ResultadoMissao(
                sucesso=False,
                pid_alvo=4242,
                vetores_tentados=["3A_nativo"],
                vetor_vencedor=None,
                anticorpos_gerados=[anticorpo],
                duracao_total_ms=12.5,
                kill_switch_ativado=False,
                relatorio_completo="Falha 3A",
                erro_final="CFG restriction",
            )

            updater.registrar_missao_completa(resultado, intel, conn)
            carregados = updater.carregar_anticorpos_relevantes(4242, "alvo_teste.exe", conn)
            self.assertEqual(len(carregados), 1)
            self.assertEqual(
                carregados[0]["padrao_assinatura"],
                "FALHA_3A_NATIVO_alvo_teste_exe_CFG_RESTRICTION",
            )
            self.assertAlmostEqual(carregados[0]["risco_aprendido"], 0.80)
        finally:
            conn.close()

    def test_anticorpo_e_training_pipeline_persistem_diagnosticos_stubs_24b(self) -> None:
        """
        Teste 5: Comprova que CicloOperacional._gerar_anticorpo e EpigeneticaUpdater.registrar_missao_completa
        preservam os metadados de 24 bytes (SSN, offset_anomalia=18 e motivo) tanto no anticorpo
        quanto no contexto JSON do TrainingPipeline.
        """
        conn = sqlite3.connect(":memory:")
        try:
            pipeline = TrainingPipeline(conn)
            updater = EpigeneticaUpdater()
            ciclo = CicloOperacional(
                training_pipeline=pipeline,
                epigenetica_updater=updater,
                db_conn=conn,
            )

            diag_hook = DiagnosticoStub(
                nome_funcao="NtProtectVirtualMemory",
                modulo="ntdll.dll",
                endereco=0x7FF800002000,
                bytes_lidos=b"\x4c\x8b\xd1\xb8\x50\x00\x00\x00\xf6\x04\x25\x08\x03\xfe\x7f\x01\x75\x03\xe9\x11\x22\xcd\x2e\xc3",
                hook_detectado=True,
                ssn=0x50,
                offset_anomalia=18,
                motivo="Anomalia profunda no corpo do stub Nt* no offset 18 (syscall 0F 05 C3 ausente ou adulterado)",
            )
            intel = IntelReport(
                pid=9999,
                nome_processo="alvo_edr.exe",
                tipo_processo="nativo",
                versao_python=None,
                tem_exports=True,
                tem_pid_file=False,
                cfg_ativo=False,
                acg_ativo=False,
                hooks_ntdll={"NtProtectVirtualMemory": True},
                nivel_paranoia_inicial=0.10,
                timestamp="2026-11-14T17:00:00",
                diagnosticos_stubs={"NtProtectVirtualMemory": diag_hook},
            )

            anticorpo = ciclo._gerar_anticorpo(
                "3A_nativo",
                intel,
                "Hook detectado em syscall NtProtectVirtualMemory",
            )
            self.assertIn("_NTDLL_HOOK", anticorpo["assinatura"])
            self.assertGreaterEqual(anticorpo["risco_estimado"], 0.75)

            anomalias = anticorpo["protecoes_ativas"]["anomalias_stubs"]
            self.assertIn("NtProtectVirtualMemory", anomalias)
            self.assertEqual(anomalias["NtProtectVirtualMemory"]["ssn"], 0x50)
            self.assertEqual(anomalias["NtProtectVirtualMemory"]["offset_anomalia"], 18)

            resultado = ResultadoMissao(
                sucesso=False,
                pid_alvo=9999,
                vetores_tentados=["3A_nativo"],
                vetor_vencedor=None,
                anticorpos_gerados=[anticorpo],
                duracao_total_ms=15.0,
                kill_switch_ativado=False,
                relatorio_completo="Falha por hook profundo",
                erro_final="Hook detectado em syscall NtProtectVirtualMemory",
            )
            updater.registrar_missao_completa(
                resultado=resultado,
                intel=intel,
                db_conn=conn,
                training_pipeline=pipeline,
            )

            cur = conn.cursor()
            row = cur.execute("SELECT contexto_json FROM dataset_treinamento LIMIT 1").fetchone()
            self.assertIsNotNone(row)
            ctx_gravado = json.loads(row[0])
            self.assertIn("diagnosticos_stubs", ctx_gravado)
            stub_ctx = ctx_gravado["diagnosticos_stubs"]["NtProtectVirtualMemory"]
            self.assertTrue(stub_ctx["hook_detectado"])
            self.assertEqual(stub_ctx["ssn"], 0x50)
            self.assertEqual(stub_ctx["offset_anomalia"], 18)
        finally:
            conn.close()

    def test_auditoria_ast_ausencia_mocks_em_ciclo_e_epigenetica(self) -> None:
        """
        Teste 6: Audita via AST os arquivos Core/ciclo_operacional.py, Core/epigenetica_updater.py
        e tests/test_human_on_the_loop_e_epigenetica.py comprovando zero uso de mocks.
        """
        arquivos = [
            os.path.join(_RAIZ_PROJETO, "Core", "ciclo_operacional.py"),
            os.path.join(_RAIZ_PROJETO, "Core", "epigenetica_updater.py"),
            os.path.abspath(__file__),
        ]
        termos_proibidos = {"mock", "MagicMock", "AsyncMock", "patch"}

        for caminho in arquivos:
            with open(caminho, "r", encoding="utf-8") as f:
                codigo = f.read()
            arvore = ast.parse(codigo, filename=caminho)

            for no in ast.walk(arvore):
                if isinstance(no, ast.Import):
                    for alias in no.names:
                        for proibido in termos_proibidos:
                            self.assertNotIn(proibido.lower(), alias.name.lower())
                elif isinstance(no, ast.ImportFrom):
                    modulo = no.module or ""
                    for proibido in termos_proibidos:
                        self.assertNotIn(proibido.lower(), modulo.lower())
                    for alias in no.names:
                        self.assertNotIn(alias.name, termos_proibidos)
                elif isinstance(no, ast.Name):
                    self.assertNotIn(no.id, termos_proibidos)


if __name__ == "__main__":
    unittest.main()
