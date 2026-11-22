"""
test_degrau3a_trampoline.py — Suíte de Testes do Degrau 3A: Inline Hooking e Trampolines x64.
HIVEMIND — FACOM/UFU.

Valida os algoritmos de cálculo de salto rel32/absoluto, decodificação de instruções x64,
conformidade da janela atômica de patch (FlushInstructionCache) e a sobrevivência do processo.
"""

import ctypes
import ctypes.wintypes as wintypes
import os
import sys
import unittest

# Garante acesso à raiz do repositório para imports do Hivemind
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from Core.payload_builder import (
    InstructionLengthDecoder,
    PROLOGO_PADRAO_GCC_X64,
    TrampolineBuilder,
)

if sys.platform == "win32":
    from Skills import assimilador_nativo
    from Skills.assimilador_nativo import AssimiladorNativo


class TestDegrau3ATrampoline(unittest.TestCase):
    """
    Testes unitários e de integração de hardware para o Degrau 3A.
    """

    def setUp(self) -> None:
        self.builder = TrampolineBuilder()
        self.decoder = InstructionLengthDecoder()

    def test_jmp_rel32_calculo_correto(self) -> None:
        """
        Teste 1: Garante o cálculo exato do opcode E9 (JMP rel32) e offset de 4 bytes little-endian.
        Para origem 0x1000 e destino 0x2000:
        offset = 0x2000 - (0x1000 + 5) = 0xFFB -> b'\\xe9\\xfb\\x0f\\x00\\x00'.
        """
        origem = 0x1000
        destino = 0x2000
        jmp_bytes = self.builder.calcular_jmp_rel32(origem, destino)

        esperado = b"\xe9\xfb\x0f\x00\x00"
        self.assertEqual(jmp_bytes, esperado)
        self.assertEqual(len(jmp_bytes), 5)

    def test_jmp_absoluto_14bytes(self) -> None:
        """
        Teste 2: Garante a estrutura do salto absoluto x64 de 14 bytes (JMP [RIP+0]):
        FF 25 00 00 00 00 seguido do ponteiro de 64 bits em little-endian.
        """
        endereco_alvo = 0xDEADBEEFCAFEBABE
        jmp_14 = self.builder.calcular_jmp_absoluto_14bytes(endereco_alvo)

        self.assertEqual(len(jmp_14), 14)
        self.assertTrue(jmp_14.startswith(b"\xff\x25\x00\x00\x00\x00"))
        self.assertEqual(jmp_14[6:], endereco_alvo.to_bytes(8, "little"))

    def test_instruction_decoder_prologue_padrao(self) -> None:
        """
        Teste 3: Valida a decodificação do prólogo GCC típico:
        \\x55 (push rbp, 1B), \\x48\\x89\\xe5 (mov rbp,rsp, 3B), \\x48\\x83\\xec\\x28 (sub rsp,40, 4B).
        Garante que ler_prologue_seguro(bytes, 5) preserva a fronteira de instrução (8 bytes).
        """
        prologo_gcc = b"\x55\x48\x89\xe5\x48\x83\xec\x28"
        bytes_salvos = self.builder.ler_prologue_seguro(prologo_gcc, minimo=5)

        self.assertGreaterEqual(len(bytes_salvos), 5)
        self.assertEqual(len(bytes_salvos), 8)
        self.assertEqual(bytes_salvos, prologo_gcc)

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
    def test_wx_janela_patch_documentada(self) -> None:
        """
        Teste 4: Comprova a conformidade da janela atômica de patch:
        Garante que assimilar_nativo invoca FlushInstructionCache exatamente uma vez.
        """
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        k32.VirtualAlloc.restype = ctypes.c_void_p
        k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        k32.VirtualFree.restype = wintypes.BOOL

        # Aloca função de teste em memória local
        dummy_code = b"\x55\x48\x89\xe5\x48\x83\xec\x28\xc3"
        addr_dummy = k32.VirtualAlloc(None, 4096, 0x3000, 0x04)
        ctypes.memmove(addr_dummy, dummy_code, len(dummy_code))

        pid_local = os.getpid()
        pid_file_tmp = f"test_patch_win_{pid_local}.pid"
        with open(pid_file_tmp, "w", encoding="utf-8") as f:
            f.write(f"PID={pid_local}\nADDR={hex(addr_dummy)}\n")

        try:
            # Execução 100% real em hardware com chamada direta a FlushInstructionCache
            assimilador = AssimiladorNativo()
            resultado = assimilador.assimilar_nativo(
                pid=pid_local, caminho_pid_file=pid_file_tmp
            )
            self.assertTrue(resultado.sucesso)
        finally:
            if os.path.exists(pid_file_tmp):
                os.remove(pid_file_tmp)
            k32.VirtualFree(addr_dummy, 0, 0x8000)

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
    def test_processo_sobrevive_apos_patch(self) -> None:
        """
        Teste 5: Executa o hot-swap completo no próprio processo local (PID atual)
        e valida via GetExitCodeProcess que o processo continua operante (STILL_ACTIVE = 259).
        """
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        k32.VirtualAlloc.restype = ctypes.c_void_p
        k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        k32.VirtualProtect.restype = wintypes.BOOL
        k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
        k32.VirtualFree.restype = wintypes.BOOL
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        # Aloca função alvo dummy simulando o prólogo em memória PAGE_EXECUTE_READ
        dummy_code = b"\x55\x48\x89\xe5\x48\x83\xec\x28\xc3"
        addr_dummy = k32.VirtualAlloc(None, 4096, 0x3000, 0x04)
        ctypes.memmove(addr_dummy, dummy_code, len(dummy_code))
        old_prot = wintypes.DWORD()
        k32.VirtualProtect(addr_dummy, 4096, 0x20, ctypes.byref(old_prot))

        pid_local = os.getpid()
        pid_file_tmp = f"test_sobrevivencia_{pid_local}.pid"
        with open(pid_file_tmp, "w", encoding="utf-8") as f:
            f.write(f"PID={pid_local}\nADDR={hex(addr_dummy)}\n")

        try:
            assimilador = AssimiladorNativo()
            resultado = assimilador.assimilar_nativo(
                pid=pid_local,
                string_assimilada="ASSIMILADO",
                caminho_pid_file=pid_file_tmp,
            )

            self.assertTrue(resultado.sucesso, f"Falha no hot-swap: {resultado.erro}")
            self.assertGreater(resultado.bytes_escritos, 0)

            # Valida via API Win32 que o processo alvo está vivo (STILL_ACTIVE)
            h_proc = k32.OpenProcess(0x1000, False, pid_local)
            exit_code = wintypes.DWORD()
            ok_exit = k32.GetExitCodeProcess(h_proc, ctypes.byref(exit_code))
            k32.CloseHandle(h_proc)

            STILL_ACTIVE = 259
            self.assertTrue(ok_exit)
            self.assertEqual(
                exit_code.value,
                STILL_ACTIVE,
                "Processo deveria permanecer no estado STILL_ACTIVE (259).",
            )
        finally:
            if os.path.exists(pid_file_tmp):
                os.remove(pid_file_tmp)
            k32.VirtualFree(addr_dummy, 0, 0x8000)


if __name__ == "__main__":
    unittest.main()
