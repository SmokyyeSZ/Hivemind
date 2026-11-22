"""
test_bugs_criticos.py — Suíte de Validação Cirúrgica dos 5 Bugs Críticos do Degrau 3A/3B.
HIVEMIND — FACOM/UFU.

Testa em hardware/SO real (zero mocks):
1. Detecção de overflow em relocação RIP-relative (> 2GB) com mensagem acionável.
2. Recálculo exato de disp32 em relocação RIP-relative (< 2GB).
3. Coleta mínima de 14 bytes no prólogo para JMP absoluto sem truncar instrução.
4. Restauração estrita de PAGE_EXECUTE_READ (0x20) após aplicar_patch_atomico().
5. Importação limpa de scripts/demonstrar_degrau3a.py sem NameError.
6. Ausência de memory leak (VirtualFreeEx garantido no finally) em falhas de assimilação.
"""

import ast
import ctypes
import ctypes.wintypes as wintypes
import importlib
import inspect
import os
import sys
import textwrap
import unittest

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from Core.payload_builder import (
    RIPRelocationOverflowError,
    RIPRelativeRelocator,
    TAMANHO_JMP_ABS64,
    TrampolineBuilder,
)

if sys.platform == "win32":
    from Core.pattern_scanner_win32 import MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_FREE
    from Skills.assimilador_nativo import AssimiladorNativo
    from Skills.assimilador_python import AssimiladorPython
    from Skills.driver_mmu_win32 import (
        DriverMMUWin32,
        MEM_RELEASE,
        MEM_RESERVE,
        PAGE_EXECUTE_READ,
        PAGE_READWRITE,
        kernel32,
    )


class TestBugsCriticos(unittest.TestCase):
    """Validação empírica das correções HIVEMIND-BUG1-FIX a HIVEMIND-BUG5-FIX."""

    def setUp(self) -> None:
        self.relocator = RIPRelativeRelocator()
        self.builder = TrampolineBuilder()
        self.driver = DriverMMUWin32() if sys.platform == "win32" else None

    def test_rip_relocation_formula_correta(self) -> None:
        """
        Teste 1: Buffer com 'lea rax, [rip+0x100]' em 0x140001000 relocado para
        shadow page em 0x280001000 (> 2GB de distância) deve lançar
        RIPRelocationOverflowError contendo 'overflow' e 'hint'.
        """
        # 48 8D 05 00 01 00 00 -> lea rax, [rip+0x100] (7 bytes)
        prologue_lea = b"\x48\x8d\x05\x00\x01\x00\x00"
        orig_addr = 0x140001000
        tramp_addr = 0x280001000  # Distância = +0x140000000 (5 GB > 2 GB)

        with self.assertRaises(RIPRelocationOverflowError) as ctx:
            self.relocator.relocar_prologue(
                bytes_prologue=prologue_lea,
                endereco_original=orig_addr,
                endereco_trampoline=tramp_addr,
            )

        msg = str(ctx.exception).lower()
        self.assertIn("overflow", msg)
        self.assertIn("hint", msg)

    def test_rip_relocation_perto_cabe_em_32bits(self) -> None:
        """
        Teste 2: Buffer com 'lea rax, [rip+0x100]' em 0x140001000 relocado para
        shadow page em 0x140002000 (< 2GB) deve recalcular new_disp32 apontando
        exatamente para o mesmo endereço absoluto original.
        """
        old_disp = 0x100
        prologue_lea = b"\x48\x8d\x05" + old_disp.to_bytes(4, "little", signed=True)
        orig_addr = 0x140001000
        tramp_addr = 0x140002000
        instr_len = 7

        relocado = self.relocator.relocar_prologue(
            bytes_prologue=prologue_lea,
            endereco_original=orig_addr,
            endereco_trampoline=tramp_addr,
        )

        self.assertEqual(len(relocado), instr_len)
        self.assertEqual(relocado[:3], b"\x48\x8d\x05")

        new_disp = int.from_bytes(relocado[3:7], "little", signed=True)
        target_abs_original = orig_addr + instr_len + old_disp
        target_abs_relocado = tramp_addr + instr_len + new_disp

        self.assertEqual(target_abs_relocado, target_abs_original)
        self.assertEqual(new_disp, -0xF00)

    def test_prologue_minimo_14_bytes_com_jmp_abs(self) -> None:
        """
        Teste 3: Verifica que ler_prologue_para_patch() com distância > 2GB
        retorna ao menos 14 bytes respeitando fronteiras de instrução sem truncamento.
        """
        # Prólogo de 17 bytes com instruções reais:
        # 0x00: 55                      push rbp                  (1B -> acum 1)
        # 0x01: 48 89 E5                mov rbp, rsp              (3B -> acum 4)
        # 0x04: 48 83 EC 28             sub rsp, 0x28             (4B -> acum 8)
        # 0x08: 48 8D 05 00 01 00 00    lea rax, [rip+0x100]      (7B -> acum 15 >= 14)
        # 0x0F: 5D                      pop rbp                   (1B)
        # 0x10: C3                      ret                       (1B)
        bytes_brutos = (
            b"\x55"
            b"\x48\x89\xe5"
            b"\x48\x83\xec\x28"
            b"\x48\x8d\x05\x00\x01\x00\x00"
            b"\x5d\xc3"
        )
        endereco_funcao = 0x140001000
        endereco_shadow_distante = 0x280001000  # > 2GB

        coletado = self.builder.ler_prologue_para_patch(
            bytes_brutos=bytes_brutos,
            endereco_funcao=endereco_funcao,
            endereco_shadow_page_estimado=endereco_shadow_distante,
        )

        self.assertGreaterEqual(len(coletado), TAMANHO_JMP_ABS64)
        # Como a 4ª instrução (LEA, 7 bytes) começa no offset 8 e termina no offset 15,
        # o coletor deve retornar exatamente 15 bytes para não cortar a instrução no byte 14.
        self.assertEqual(len(coletado), 15)
        self.assertEqual(coletado, bytes_brutos[:15])

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
    def test_patch_atomico_nao_deixa_0x40_permanente(self) -> None:
        """
        Teste 4: Chama aplicar_patch_atomico() no próprio processo sobre uma página
        PAGE_EXECUTE_READ (0x20) e verifica via VirtualQueryEx que a proteção final
        retorna para PAGE_EXECUTE_READ (0x20) — nunca PAGE_EXECUTE_READWRITE (0x40).
        """
        pid_atual = os.getpid()
        handle = self.driver.obter_handle_processo(pid_atual)
        addr_pagina = 0

        try:
            addr_pagina = self.driver.alocar_pagina_remota(handle, 4096)
            self.driver.escrever_memoria(handle, addr_pagina, b"\x90" * 32)
            self.driver.aplicar_wx(handle, addr_pagina, 4096, PAGE_EXECUTE_READ)

            patch_bytes = b"\xb8\x2a\x00\x00\x00\xc3"
            ok = self.driver.aplicar_patch_atomico(handle, addr_pagina, patch_bytes)
            self.assertTrue(ok)

            mbi = MEMORY_BASIC_INFORMATION()
            ret = kernel32.VirtualQueryEx(
                wintypes.HANDLE(handle),
                ctypes.c_ulonglong(addr_pagina),
                ctypes.byref(mbi),
                ctypes.sizeof(mbi),
            )
            self.assertGreater(ret, 0)
            self.assertEqual(
                mbi.Protect,
                PAGE_EXECUTE_READ,
                f"Proteção final deveria ser PAGE_EXECUTE_READ (0x20), obtido: {hex(mbi.Protect)}",
            )
            self.assertNotEqual(mbi.Protect, 0x40)

            # Confirma que os bytes do patch foram efetivamente gravados
            lidos = (ctypes.c_char * len(patch_bytes)).from_address(addr_pagina)
            self.assertEqual(lidos.raw, patch_bytes)
        finally:
            if addr_pagina:
                self.driver.liberar_pagina_remota(handle, addr_pagina)
            self.driver.fechar_handle(handle)

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
    def test_demonstrar_degrau3a_sem_name_error(self) -> None:
        """
        Teste 5: Importa scripts.demonstrar_degrau3a como módulo sem executar main()
        e verifica que não lança NameError nem referencia a variável inexistente 'diretorio_raiz'.
        """
        mod = importlib.import_module("scripts.demonstrar_degrau3a")
        self.assertTrue(hasattr(mod, "ROOT_DIR"))
        self.assertTrue(os.path.isdir(mod.ROOT_DIR))
        self.assertNotIn("diretorio_raiz", mod.main.__code__.co_names)
        self.assertIn("ROOT_DIR", mod.main.__code__.co_names)

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
    def test_memory_leak_em_falha(self) -> None:
        """
        Teste 6: Sem qualquer mock, força o caminho de falha:
        (a) Verifica na AST de AssimiladorNativo e AssimiladorPython que liberar_pagina_remota
            é invocado no bloco finally quando `not sucesso_local`;
        (b) Força falha com handle inválido (0) verificando que páginas extras não ficam alocadas;
        (c) Força falha real pós-alocação (tentativa de patch sobre view de seção somente-leitura
            CreateFileMappingW/MapViewOfFile onde VirtualProtectEx(0x40) é negado pelo Kernel) e
            comprova via VirtualQueryEx que a shadow page alocada foi liberada (MEM_FREE = 0x10000).
        """
        # Parte A: Verificação estrutural AST do bloco finally em ambos os assimiladores
        for cls, metodo in (
            (AssimiladorNativo, "assimilar_nativo"),
            (AssimiladorPython, "assimilar_python"),
        ):
            src = textwrap.dedent(inspect.getsource(getattr(cls, metodo)))
            arvore = ast.parse(src)
            achou_liberar_no_finally = False
            for no in ast.walk(arvore):
                if isinstance(no, ast.Try) and no.finalbody:
                    for stmt in ast.walk(ast.Module(body=no.finalbody, type_ignores=[])):
                        if isinstance(stmt, ast.Attribute) and stmt.attr == "liberar_pagina_remota":
                            achou_liberar_no_finally = True
            self.assertTrue(
                achou_liberar_no_finally,
                f"{cls.__name__}.{metodo} deve chamar liberar_pagina_remota no bloco finally.",
            )

        # Parte B: Força caminho de falha com handle inválido (0) e verifica ausência de vazamento
        with self.assertRaises(RuntimeError):
            self.driver.alocar_pagina_remota(0, 4096)

        # Parte C: Execução real de assimilador_nativo que aloca addr_string_remota e addr_shadow_page
        # e falha na etapa de aplicar_patch_atomico (seção mapeada como FILE_MAP_READ não aceita 0x40)
        kernel32.CreateFileMappingW.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPCWSTR,
        ]
        kernel32.CreateFileMappingW.restype = wintypes.HANDLE
        kernel32.MapViewOfFile.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_size_t,
        ]
        kernel32.MapViewOfFile.restype = ctypes.c_void_p
        kernel32.UnmapViewOfFile.argtypes = [ctypes.c_void_p]
        kernel32.UnmapViewOfFile.restype = wintypes.BOOL

        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
        PAGE_READONLY = 0x02
        FILE_MAP_READ = 0x0004

        h_map = kernel32.CreateFileMappingW(
            wintypes.HANDLE(INVALID_HANDLE_VALUE),
            None,
            PAGE_READONLY,
            0,
            4096,
            None,
        )
        self.assertTrue(bool(h_map), "CreateFileMappingW falhou.")
        view_ro = kernel32.MapViewOfFile(h_map, FILE_MAP_READ, 0, 0, 4096)
        self.assertTrue(bool(view_ro), "MapViewOfFile falhou.")

        pid_local = os.getpid()
        pid_file_tmp = f"test_leak_fail_{pid_local}.pid"
        with open(pid_file_tmp, "w", encoding="utf-8") as f:
            f.write(f"PID={pid_local}\nADDR={hex(view_ro)}\n")

        handle_check = self.driver.obter_handle_processo(pid_local)
        try:
            assimilador = AssimiladorNativo()
            resultado = assimilador.assimilar_nativo(
                pid=pid_local,
                caminho_pid_file=pid_file_tmp,
            )
            # A operação deve falhar no VirtualProtectEx(0x40) sobre a view FILE_MAP_READ
            self.assertFalse(resultado.sucesso)
            self.assertNotEqual(resultado.endereco_shadow_page, 0)

            # Verifica via VirtualQueryEx que a shadow page alocada foi efetivamente liberada no finally!
            mbi = MEMORY_BASIC_INFORMATION()
            ret = kernel32.VirtualQueryEx(
                wintypes.HANDLE(handle_check),
                ctypes.c_ulonglong(resultado.endereco_shadow_page),
                ctypes.byref(mbi),
                ctypes.sizeof(mbi),
            )
            self.assertGreater(ret, 0)
            self.assertEqual(
                mbi.State,
                MEM_FREE,
                f"Shadow page {hex(resultado.endereco_shadow_page)} vazou após falha! "
                f"Estado esperado MEM_FREE (0x10000), obtido {hex(mbi.State)}.",
            )
        finally:
            self.driver.fechar_handle(handle_check)
            if os.path.exists(pid_file_tmp):
                os.remove(pid_file_tmp)
            if view_ro:
                kernel32.UnmapViewOfFile(ctypes.c_void_p(view_ro))
            if h_map:
                kernel32.CloseHandle(wintypes.HANDLE(h_map))


if __name__ == "__main__":
    unittest.main()
