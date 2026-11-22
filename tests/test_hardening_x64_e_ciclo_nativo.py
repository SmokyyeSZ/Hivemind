"""
Testes de Hardening x86_64 e Ciclo Operacional Nativo — Projeto HIVEMIND (FACOM/UFU).

Cobertura determinística (Zero Mocks — Regra 1 e Regra 14):
1. VirtualQueryEx contornando bloqueio nos primeiros ±4 MB e alocando dentro de ±2 GB.
2. Decodificação e relocação de FF 15 / FF 25 / 0F 80..8F e promoção automática de Jcc rel8 / JMP rel8.
3. Segurança de fronteira pós-RET (0xC3 / 0xC2) com e sem padding (0xCC / 0x90).
4. Reconhecimento multi-formato de arquivos .pid pelo IntelligenceGatherer.
5. Upgrade dinâmico de SymbolResolverBase para HivemindResolver na cascata 3A -> 3C.
6. Teste E2E real do CicloOperacional contra vitima_sem_simbolos.exe (GCC -s, sem .pid).
"""

import ctypes
from ctypes import wintypes
import os
import subprocess
import sys
import tempfile
import time
import unittest

_RAIZ_PROJETO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, _RAIZ_PROJETO)

from Core.ciclo_operacional import CicloOperacional
from Core.intelligence_gatherer import IntelligenceGatherer
from Core.payload_builder import (
    InstructionLengthDecoder,
    RIPRelativeRelocator,
    TrampolineBuilder,
)

if sys.platform == "win32":
    from Core.hivemind_resolver import HivemindResolver
    from Core.native_resolver_win32 import NativeResolverWin32
    from Skills.assimilador_nativo import AssimiladorNativo
    from Skills.driver_mmu_win32 import (
        ALLOCATION_GRANULARITY,
        DriverMMUWin32,
        MAX_REL32_DISTANCE,
        MEM_COMMIT,
        MEM_RELEASE,
        MEM_RESERVE,
        PAGE_READWRITE,
        kernel32,
    )


@unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
class TestHardeningX64ECicloNativo(unittest.TestCase):
    """Validação de prontidão para o mundo real (ASLR, relocação x64 e cascata 3A->3C)."""

    def test_alocacao_remota_virtualqueryex_contorna_bloqueio_4mb(self) -> None:
        """
        Reserva um bloco contínuo de 8 MB e posiciona hint_addr no centro (bloqueando ±4 MB).
        Verifica que alocar_pagina_remota usa VirtualQueryEx para encontrar página livre < 2 GB.
        """
        mmu = DriverMMUWin32()
        pid = os.getpid()
        handle = mmu.obter_handle_processo(pid)
        bloco_bloqueio = 0
        pagina_alocada = 0

        try:
            tamanho_bloqueio = 8 * 1024 * 1024  # 8 MB
            bloco_bloqueio = kernel32.VirtualAllocEx(
                wintypes.HANDLE(handle),
                None,
                tamanho_bloqueio,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
            self.assertTrue(bloco_bloqueio, "Falha ao reservar bloco de 8 MB para o teste")

            # Posiciona o hint_addr exatamente no meio do bloco ocupado de 8 MB (±4 MB ocupados)
            hint_addr = (int(bloco_bloqueio) + (4 * 1024 * 1024)) & ~(ALLOCATION_GRANULARITY - 1)

            pagina_alocada = mmu.alocar_pagina_remota(handle, 4096, hint_addr=hint_addr)
            self.assertGreater(pagina_alocada, 0)

            distancia = abs(pagina_alocada - hint_addr)
            self.assertLess(
                distancia,
                MAX_REL32_DISTANCE,
                f"Página alocada fora do envelope de ±2 GB: distância={hex(distancia)}",
            )
            self.assertGreaterEqual(
                distancia,
                4 * 1024 * 1024,
                "A página alocada deveria estar fora do bloco ocupado de ±4 MB",
            )
        finally:
            if pagina_alocada:
                mmu.liberar_pagina_remota(handle, pagina_alocada)
            if bloco_bloqueio:
                kernel32.VirtualFreeEx(
                    wintypes.HANDLE(handle),
                    ctypes.c_void_p(bloco_bloqueio),
                    0,
                    MEM_RELEASE,
                )
            mmu.fechar_handle(handle)

    def test_relocacao_ff15_ff25_e_promocao_jcc_rel8(self) -> None:
        """
        Verifica decodificação e relocação exata de:
        - FF 15 <disp32> (CALL QWORD PTR [RIP+disp32], 6 bytes)
        - FF 25 <disp32> (JMP QWORD PTR [RIP+disp32], 6 bytes)
        - 74 <disp8> (JE rel8, 2 bytes) promovido para 0F 84 <disp32> (6 bytes)
        - EB <disp8> (JMP rel8, 2 bytes) promovido para E9 <disp32> (5 bytes)
        """
        decoder = InstructionLengthDecoder()
        relocator = RIPRelativeRelocator()

        # 1. FF 15 00 10 00 00 (CALL [RIP+0x1000]) + FF 25 00 20 00 00 (JMP [RIP+0x2000])
        prologue_ff = bytes.fromhex("ff1500100000" "ff2500200000")
        self.assertEqual(decoder.decodificar_tamanho(prologue_ff, 0), 6)
        self.assertEqual(decoder.decodificar_tamanho(prologue_ff, 6), 6)

        orig_addr = 0x140001000
        tramp_addr = 0x140051000
        relocado_ff = relocator.relocar_prologue(prologue_ff, orig_addr, tramp_addr)
        self.assertEqual(len(relocado_ff), 12)

        # Valida endereço alvo preservado para FF 15
        target_call_orig = (orig_addr + 6) + 0x1000
        disp_call_novo = int.from_bytes(relocado_ff[2:6], "little", signed=True)
        target_call_tramp = (tramp_addr + 6) + disp_call_novo
        self.assertEqual(target_call_tramp, target_call_orig)

        # Valida endereço alvo preservado para FF 25
        target_jmp_orig = (orig_addr + 12) + 0x2000
        disp_jmp_novo = int.from_bytes(relocado_ff[8:12], "little", signed=True)
        target_jmp_tramp = (tramp_addr + 12) + disp_jmp_novo
        self.assertEqual(target_jmp_tramp, target_jmp_orig)

        # 2. Promoção de JE rel8 (74 20) + JMP rel8 (EB 30)
        prologue_curto = bytes.fromhex("7420" "eb30")
        self.assertEqual(decoder.decodificar_tamanho(prologue_curto, 0), 2)
        self.assertEqual(decoder.decodificar_tamanho(prologue_curto, 2), 2)

        relocado_curto = relocator.relocar_prologue(prologue_curto, orig_addr, tramp_addr)
        # 74 20 (2B) -> 0F 84 <disp32> (6B); EB 30 (2B) -> E9 <disp32> (5B) => total 11B
        self.assertEqual(len(relocado_curto), 11)
        self.assertEqual(relocado_curto[0:2], b"\x0f\x84")
        self.assertEqual(relocado_curto[6:7], b"\xe9")

        # Verifica preservação exata dos alvos após expansão de tamanho no buffer de saída
        target_je_orig = (orig_addr + 2) + 0x20
        disp_je_novo = int.from_bytes(relocado_curto[2:6], "little", signed=True)
        target_je_tramp = (tramp_addr + 6) + disp_je_novo
        self.assertEqual(target_je_tramp, target_je_orig)

        target_eb_orig = (orig_addr + 4) + 0x30
        disp_eb_novo = int.from_bytes(relocado_curto[7:11], "little", signed=True)
        target_eb_tramp = (tramp_addr + 6 + 5) + disp_eb_novo
        self.assertEqual(target_eb_tramp, target_eb_orig)

    def test_fronteira_funcao_curta_ret_com_e_sem_padding(self) -> None:
        """
        Verifica que ler_prologue_seguro:
        - Aceita função curta (XOR EAX, EAX; RET = 3 bytes) seguida por padding 0xCC/0x90.
        - Rejeita com ValueError função curta seguida por código real de outra função (55 48 89 E5).
        """
        builder = TrampolineBuilder()

        # Caso 1: 31 C0 (XOR EAX, EAX - 2B) + C3 (RET - 1B) + CC CC (padding INT3 - 2B)
        bytes_com_padding = bytes.fromhex("31c0" "c3" "cccc" "9090")
        coletado = builder.ler_prologue_seguro(bytes_com_padding, minimo=5)
        self.assertEqual(len(coletado), 5)
        self.assertEqual(coletado, bytes.fromhex("31c0c3cccc"))

        # Caso 2: 31 C0 (2B) + C3 (1B) + 55 48 89 E5 (início de função adjacente sem padding)
        bytes_sem_padding = bytes.fromhex("31c0" "c3" "554889e5")
        with self.assertRaises(ValueError):
            builder.ler_prologue_seguro(bytes_sem_padding, minimo=5)

    def test_intelligence_gatherer_pid_file_multiformato(self) -> None:
        """
        Verifica que _localizar_arquivo_pid reconhece tanto arquivos .pid com número puro
        quanto formato chave=valor ('PID=1234\\nADDR=0x...').
        """
        gatherer = IntelligenceGatherer()
        pid_falso = 987654
        nome_pid = f"{pid_falso}.pid"

        try:
            # Formato 1: Chave=Valor (padrão vitima_nativa.c)
            with open(nome_pid, "w", encoding="utf-8") as f:
                f.write(f"PID={pid_falso}\nADDR=0x7ff600001000\n")

            achou, caminho = gatherer._localizar_arquivo_pid(pid_falso)
            self.assertTrue(achou, "Deveria detectar PID em formato PID=<num>\\nADDR=<hex>")
            self.assertTrue(caminho.endswith(nome_pid))

            # Formato 2: Apenas número
            with open(nome_pid, "w", encoding="utf-8") as f:
                f.write(f"{pid_falso}\n")

            achou_num, caminho_num = gatherer._localizar_arquivo_pid(pid_falso)
            self.assertTrue(achou_num, "Deveria detectar PID em formato numérico simples")
            self.assertTrue(caminho_num.endswith(nome_pid))
        finally:
            if os.path.exists(nome_pid):
                os.remove(nome_pid)

    def test_ciclo_operacional_cascata_3a_para_3c_upgrade_resolver(self) -> None:
        """
        Verifica que quando o AssimiladorNativo é inicializado apenas com NativeResolverWin32
        (sem AOBScanner), o fallback de 3A_nativo para 3C_aob promove o resolver para
        HivemindResolver e conclui a assimilação via AOB em processo real sem símbolos.
        """
        raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        bin_stripped = os.path.join(raiz, "laboratorio", "vitima_sem_simbolos.exe")
        self.assertTrue(
            os.path.exists(bin_stripped),
            f"Binário stripped não encontrado em {bin_stripped}",
        )

        # Inicializa AssimiladorNativo restrito ao NativeResolverWin32 (sem AOBScanner)
        assimilador_restrito = AssimiladorNativo(
            driver=DriverMMUWin32(),
            resolver=NativeResolverWin32(),
            builder=TrampolineBuilder(),
        )
        ciclo = CicloOperacional(assimilador_nativo=assimilador_restrito)

        with tempfile.TemporaryDirectory() as tmpdir:
            proc = subprocess.Popen(
                [bin_stripped],
                cwd=tmpdir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            pid_file_incompleto = f"{proc.pid}.pid"
            try:
                time.sleep(0.8)
                # Cria .pid sem ADDR= para acionar tentativa 3A_nativo que falha e cai para 3C_aob
                with open(pid_file_incompleto, "w", encoding="utf-8") as pf:
                    pf.write(f"PID={proc.pid}\n")

                relatorio = ciclo.executar_missao(
                    proc.pid,
                    valor_assimilado="ASSIMILADO_HIVEMIND_3A",
                )

                self.assertTrue(
                    relatorio.sucesso,
                    f"Ciclo deveria ter sucesso via fallback 3C_aob. Erro final: {relatorio.erro_final}",
                )
                self.assertEqual(relatorio.vetor_vencedor, "3C_aob")
                self.assertEqual(relatorio.vetores_tentados, ["3A_nativo", "3C_aob"])
                self.assertIsInstance(assimilador_restrito.resolver, HivemindResolver)
            finally:
                if os.path.exists(pid_file_incompleto):
                    os.remove(pid_file_incompleto)
                proc.terminate()
                try:
                    proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()

    def test_ciclo_operacional_e2e_vitima_sem_simbolos_real(self) -> None:
        """
        Teste End-to-End completo: lança vitima_sem_simbolos.exe (compilado com -s, sem .pid),
        executa CicloOperacional padrão e valida na stdout real do processo a transição
        para 'ASSIMILADO_HIVEMIND_3A'.
        """
        raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        bin_stripped = os.path.join(raiz, "laboratorio", "vitima_sem_simbolos.exe")
        self.assertTrue(os.path.exists(bin_stripped))

        ciclo = CicloOperacional()
        with tempfile.TemporaryDirectory() as tmpdir:
            proc = subprocess.Popen(
                [bin_stripped],
                cwd=tmpdir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                time.sleep(0.8)
                relatorio = ciclo.executar_missao(
                    proc.pid,
                    valor_assimilado="ASSIMILADO_HIVEMIND_3A",
                )
                self.assertTrue(relatorio.sucesso, f"Falha E2E: {relatorio.erro_final}")

                # Aguarda pelo menos um ciclo de print da vítima após o hot-swap
                time.sleep(1.6)
            finally:
                proc.terminate()
                try:
                    out, _ = proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    out, _ = proc.communicate()

            texto_saida = out.decode("utf-8", errors="ignore")
            self.assertIn(
                "ASSIMILADO_HIVEMIND_3A",
                texto_saida,
                f"Stdout da vítima não refletiu o hot-swap real. Saída capturada:\n{texto_saida}",
            )


if __name__ == "__main__":
    unittest.main()
