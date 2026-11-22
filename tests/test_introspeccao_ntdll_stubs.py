"""
test_introspeccao_ntdll_stubs.py — Validação Empírica de Introspecção de Stubs de 24 Bytes.
HIVEMIND — FACOM/UFU.

Cobertura em Hardware e SO Real (Regra 1, Regra 5, Regra 14 — Zero Mocks):
1. Leitura real de 24 bytes dos 5 stubs Nt* da ntdll.dll no processo atual e extração de SSNs distintos.
2. Ausência de falsos positivos nos import thunks legítimos (48 FF 25 <disp32>) da kernel32.dll.
3. Detecção de inline hooks de entrada (E9 rel32 e FF 25 00 00 00 00 abs64) em página executável real.
4. Detecção de modificação profunda no meio do stub (offset 18: substituição de syscall; ret 0F 05 C3).
5. Detecção de corrupção nos bytes superiores do SSN no offset 6.
6. Auditoria estática via AST garantindo ausência absoluta de mocks e fechamento de handles em finally.
"""

import ast
import os
import sys
import unittest

_RAIZ_PROJETO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, _RAIZ_PROJETO)

from Core.intelligence_gatherer import (
    TAMANHO_STUB_NTDLL,
    DiagnosticoStub,
    IntelligenceGatherer,
)

if sys.platform == "win32":
    from Skills.driver_mmu_win32 import (
        DriverMMUWin32,
        PAGE_EXECUTE_READ,
        kernel32,
    )


@unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
class TestIntrospeccaoNtdllStubs(unittest.TestCase):
    """Testes em memória real do Windows NT x64 para introspecção de stubs de 24 bytes."""

    def setUp(self) -> None:
        # HIVEMIND-NTDLL-INTROSPECTION: Instanciação real sem mocks
        self.gatherer = IntelligenceGatherer()
        self.driver = DriverMMUWin32()

    def test_stubs_ntdll_reais_processo_atual_24_bytes_e_ssn_validos(self) -> None:
        """
        Teste 1: Lê os 5 stubs Nt* reais da ntdll.dll no processo atual (24 bytes cada)
        e comprova prólogo 4C 8B D1 B8, SSN válido em [0, 0x1FFF] e unicidade dos 5 SSNs.
        """
        report = self.gatherer.analisar_alvo(os.getpid())
        funcoes_nt = [
            "NtAllocateVirtualMemory",
            "NtProtectVirtualMemory",
            "NtWriteVirtualMemory",
            "NtCreateThreadEx",
            "NtQueryVirtualMemory",
        ]

        ssns_extraidos = []
        for nome_fn in funcoes_nt:
            self.assertIn(nome_fn, report.diagnosticos_stubs)
            diag = report.diagnosticos_stubs[nome_fn]
            self.assertIsInstance(diag, DiagnosticoStub)
            self.assertEqual(diag.modulo, "ntdll.dll")
            self.assertGreater(diag.endereco, 0)
            self.assertEqual(len(diag.bytes_lidos), TAMANHO_STUB_NTDLL)
            self.assertEqual(len(diag.bytes_lidos), 24)

            if not diag.hook_detectado:
                self.assertEqual(diag.bytes_lidos[0:4], b"\x4c\x8b\xd1\xb8")
                self.assertIsNotNone(diag.ssn)
                assert diag.ssn is not None
                self.assertGreaterEqual(diag.ssn, 0)
                self.assertLessEqual(diag.ssn, 0x1FFF)
                self.assertIsNone(diag.offset_anomalia)
                self.assertEqual(diag.motivo, "Integro")
                ssns_extraidos.append(diag.ssn)

        # Em processo não-hookado, todos os 5 SSNs devem ter sido extraídos e ser distintos
        self.assertEqual(len(ssns_extraidos), 5)
        self.assertEqual(len(set(ssns_extraidos)), 5)

    def test_kernel32_import_thunks_nao_geram_falso_positivo(self) -> None:
        """
        Teste 2: Comprova que VirtualAllocEx, WriteProcessMemory e CreateRemoteThread
        na kernel32.dll (iniciados por import thunk 48 FF 25 <disp32>) não geram falso positivo.
        """
        report = self.gatherer.analisar_alvo(os.getpid())
        funcoes_k32 = [
            "VirtualAllocEx",
            "WriteProcessMemory",
            "CreateRemoteThread",
        ]

        for nome_fn in funcoes_k32:
            self.assertIn(nome_fn, report.diagnosticos_stubs)
            diag = report.diagnosticos_stubs[nome_fn]
            self.assertEqual(diag.modulo, "kernel32.dll")
            self.assertEqual(len(diag.bytes_lidos), 24)
            self.assertFalse(
                diag.hook_detectado,
                f"Falso positivo em {nome_fn}: {diag.motivo} (bytes={diag.bytes_lidos.hex()})",
            )
            self.assertIsNone(diag.offset_anomalia)
            self.assertEqual(diag.motivo, "Integro")
            self.assertFalse(report.hooks_ntdll[nome_fn])

    def test_deteccao_hook_entrada_e9_e_ff25_em_pagina_executavel_real(self) -> None:
        """
        Teste 3: Clona os 24 bytes reais de NtAllocateVirtualMemory em uma página executável (W^X)
        alocada no processo atual e verifica detecção de JMP rel32 (E9) e JMP abs64 (FF 25 00 00 00 00).
        """
        pid_local = os.getpid()
        report = self.gatherer.analisar_alvo(pid_local)
        diag_orig = report.diagnosticos_stubs["NtAllocateVirtualMemory"]
        stub_limpo = diag_orig.bytes_lidos
        self.assertEqual(len(stub_limpo), 24)

        handle = self.driver.obter_handle_processo(pid_local)
        addr_pag = 0
        try:
            addr_pag = self.driver.alocar_pagina_remota(handle, 4096)
            self.driver.escrever_memoria(handle, addr_pag, stub_limpo)
            self.driver.aplicar_wx(handle, addr_pag, 4096, PAGE_EXECUTE_READ)

            # 1. Verifica que o clone limpo em memória real é reconhecido como íntegro
            diag_clone = self.gatherer.inspecionar_memoria_stub(
                pid_local, addr_pag, "NtAllocateVirtualMemory", "ntdll.dll"
            )
            self.assertFalse(diag_clone.hook_detectado)
            self.assertEqual(diag_clone.ssn, diag_orig.ssn)
            self.assertIsNone(diag_clone.offset_anomalia)
            self.assertEqual(diag_clone.motivo, "Integro")

            # 2. Aplica inline hook JMP rel32 de 5 bytes (E9 00 10 00 00) via patch atômico
            self.driver.aplicar_patch_atomico(handle, addr_pag, b"\xe9\x00\x10\x00\x00")
            diag_e9 = self.gatherer.inspecionar_memoria_stub(
                pid_local, addr_pag, "NtAllocateVirtualMemory", "ntdll.dll"
            )
            self.assertTrue(diag_e9.hook_detectado)
            self.assertEqual(diag_e9.offset_anomalia, 0)
            self.assertIn("0xE9", diag_e9.motivo)

            # 3. Aplica inline hook JMP abs64 de 14 bytes (FF 25 00 00 00 00 + addr64)
            hook_14b = b"\xff\x25\x00\x00\x00\x00\x11\x22\x33\x44\x55\x66\x77\x88"
            self.driver.aplicar_patch_atomico(handle, addr_pag, hook_14b)
            diag_ff25 = self.gatherer.inspecionar_memoria_stub(
                pid_local, addr_pag, "NtAllocateVirtualMemory", "ntdll.dll"
            )
            self.assertTrue(diag_ff25.hook_detectado)
            self.assertEqual(diag_ff25.offset_anomalia, 0)
            self.assertIn("FF 25", diag_ff25.motivo)
        finally:
            if addr_pag:
                try:
                    self.driver.liberar_pagina_remota(handle, addr_pag)
                except Exception:
                    pass
            kernel32.CloseHandle(handle)

    def test_deteccao_hook_profundo_mid_stub_offset_18_syscall_adulterado(self) -> None:
        """
        Teste 4: Grava em página executável real um stub NtProtectVirtualMemory onde os primeiros
        18 bytes (0..17) estão intactos, mas syscall; ret (0F 05 C3) no offset 18 foi adulterado.
        """
        pid_local = os.getpid()
        handle = self.driver.obter_handle_processo(pid_local)
        addr_pag = 0

        # Stub de 24 bytes: offsets 0..17 canônicos (SSN = 0x0050), offset 18..20 adulterado com E9 11 22
        stub_adulterado_offset_18 = (
            b"\x4c\x8b\xd1"                          # 00..02: mov r10, rcx
            b"\xb8\x50\x00\x00\x00"                  # 03..07: mov eax, 0x50
            b"\xf6\x04\x25\x08\x03\xfe\x7f\x01"      # 08..15: test byte ptr [0x7FFE0308], 1
            b"\x75\x03"                              # 16..17: jne +3
            b"\xe9\x11\x22"                          # 18..20: ADULTERADO (esperado 0F 05 C3)
            b"\xcd\x2e\xc3"                          # 21..23: int 2eh; ret
        )
        self.assertEqual(len(stub_adulterado_offset_18), 24)

        try:
            addr_pag = self.driver.alocar_pagina_remota(handle, 4096)
            self.driver.escrever_memoria(handle, addr_pag, stub_adulterado_offset_18)
            self.driver.aplicar_wx(handle, addr_pag, 4096, PAGE_EXECUTE_READ)

            diag = self.gatherer.inspecionar_memoria_stub(
                pid_local, addr_pag, "NtProtectVirtualMemory", "ntdll.dll"
            )
            self.assertTrue(diag.hook_detectado)
            self.assertEqual(diag.ssn, 0x50)
            self.assertEqual(diag.offset_anomalia, 18)
            self.assertIn("offset 18", diag.motivo)
        finally:
            if addr_pag:
                try:
                    self.driver.liberar_pagina_remota(handle, addr_pag)
                except Exception:
                    pass
            kernel32.CloseHandle(handle)

    def test_deteccao_ssn_corrompido_offset_6(self) -> None:
        """
        Teste 5: Comprova que a corrupção nos bytes superiores do SSN (offset 6..7 != 00 00)
        em um stub NtWriteVirtualMemory é detectada com offset_anomalia == 6.
        """
        stub_ssn_corrompido = (
            b"\x4c\x8b\xd1"                          # 00..02: mov r10, rcx
            b"\xb8\x3a\x00\xff\xff"                  # 03..07: bytes 6..7 corrompidos (FF FF)
            b"\xf6\x04\x25\x08\x03\xfe\x7f\x01"      # 08..15: test byte ptr [0x7FFE0308], 1
            b"\x75\x03"                              # 16..17: jne +3
            b"\x0f\x05\xc3"                          # 18..20: syscall; ret
            b"\xcd\x2e\xc3"                          # 21..23: int 2eh; ret
        )
        diag = self.gatherer.analisar_bytes_stub(
            nome_funcao="NtWriteVirtualMemory",
            raw=stub_ssn_corrompido,
            endereco=0x7FF800001000,
            modulo="ntdll.dll",
        )
        self.assertTrue(diag.hook_detectado)
        self.assertIsNone(diag.ssn)
        self.assertEqual(diag.offset_anomalia, 6)
        self.assertIn("offset 6", diag.motivo)

    def test_auditoria_ast_ausencia_mocks_e_fechamento_handles(self) -> None:
        """
        Teste 6: Audita via AST os arquivos Core/intelligence_gatherer.py e
        tests/test_introspeccao_ntdll_stubs.py comprovando zero uso de mocks e
        fechamento determinístico de handles com CloseHandle em blocos finally.
        """
        arquivos = [
            os.path.join(_RAIZ_PROJETO, "Core", "intelligence_gatherer.py"),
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

        # Verifica que em Core/intelligence_gatherer.py há chamadas CloseHandle em blocos finally
        caminho_ig = arquivos[0]
        with open(caminho_ig, "r", encoding="utf-8") as f:
            arvore_ig = ast.parse(f.read(), filename=caminho_ig)

        close_em_finally = 0
        for no in ast.walk(arvore_ig):
            if isinstance(no, ast.Try) and no.finalbody:
                for stmt_fin in no.finalbody:
                    for sub in ast.walk(stmt_fin):
                        if isinstance(sub, ast.Attribute) and sub.attr == "CloseHandle":
                            close_em_finally += 1

        self.assertGreaterEqual(close_em_finally, 4)


if __name__ == "__main__":
    unittest.main()
