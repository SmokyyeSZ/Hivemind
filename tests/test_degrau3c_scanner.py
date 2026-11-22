"""
test_degrau3c_scanner.py — Suíte de Testes do Degrau 3C: Pattern Scanner AOB Win32 x64.
HIVEMIND — FACOM/UFU.
"""

import ctypes
import os
import sys
import unittest

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

if sys.platform == "win32":
    from Core.pattern_scanner_win32 import (
        IDAPatternParser,
        MEMORY_BASIC_INFORMATION,
        PatternMatcher,
        PatternScannerWin32,
    )


@unittest.skipUnless(sys.platform == "win32", "Requer Core.pattern_scanner_win32 e Win32 MMU")
class TestDegrau3CScanner(unittest.TestCase):
    """Testes unitários e de fumaça em hardware para o PatternScannerWin32."""

    def setUp(self) -> None:
        self.parser = IDAPatternParser()
        self.matcher = PatternMatcher()

    def test_parser_padrao_ida_completo(self) -> None:
        """Teste 1: Converte string IDA completa com wildcard para list[Optional[int]]."""
        resultado = self.parser.parse("55 48 89 E5 ?? C3")
        self.assertEqual(resultado, [0x55, 0x48, 0x89, 0xE5, None, 0xC3])

    def test_parser_wildcard_simples_e_duplo(self) -> None:
        """Teste 2: Tanto '?' quanto '??' são convertidos para None."""
        resultado = self.parser.parse("?? 48 ?")
        self.assertEqual(resultado, [None, 0x48, None])

    def test_anchor_finder(self) -> None:
        """Teste 3: encontrar_ancora() ignora wildcards iniciais e retorna (1, 0x48)."""
        padrao = [None, 0x48, None, 0x89]
        self.assertEqual(self.parser.encontrar_ancora(padrao), (1, 0x48))

    def test_pattern_match_com_wildcards(self) -> None:
        """Teste 4: match_em_offset() valida match com wildcards no offset 0 e falha no offset 1."""
        buffer = b"\x55\x48\x89\xe5\xaa\xbb\xc3"
        padrao = [0x55, 0x48, 0x89, 0xE5, None, None, 0xC3]
        self.assertTrue(self.matcher.match_em_offset(buffer, 0, padrao))
        self.assertFalse(self.matcher.match_em_offset(buffer, 1, padrao))

    def test_varredura_buffer_encontra_padrao(self) -> None:
        """Teste 5: varrer_buffer() localiza assinatura com wildcards no offset 1337."""
        padrao_str = "55 48 89 E5 48 8D 05 ?? ?? ?? ?? 5D C3"
        padrao = self.parser.parse(padrao_str)
        ancora_pos, ancora_byte = self.parser.encontrar_ancora(padrao)

        buffer = bytearray(4096)
        assinatura_real = b"\x55\x48\x89\xe5\x48\x8d\x05\x12\x34\x00\x00\x5d\xc3"
        offset_esperado = 1337
        buffer[offset_esperado : offset_esperado + len(assinatura_real)] = assinatura_real

        base_addr = 0x7FF600001000
        encontrados = self.matcher.varrer_buffer(
            bytes(buffer), padrao, ancora_pos, ancora_byte, base_addr=base_addr
        )
        self.assertEqual(encontrados, [base_addr + offset_esperado])

    def test_varredura_sem_match_retorna_vazio(self) -> None:
        """Teste 6: Buffer zerado sem ocorrência retorna lista vazia."""
        padrao = self.parser.parse("55 48 89 E5")
        ancora_pos, ancora_byte = self.parser.encontrar_ancora(padrao)

        encontrados = self.matcher.varrer_buffer(
            bytes(4096), padrao, ancora_pos, ancora_byte, base_addr=0x10000000
        )
        self.assertEqual(encontrados, [])

    def test_memory_basic_information_sizeof(self) -> None:
        """Teste 7: Garante sizeof(MEMORY_BASIC_INFORMATION) == 48 bytes em Windows x64."""
        self.assertEqual(ctypes.sizeof(MEMORY_BASIC_INFORMATION), 48)

    def test_scanner_no_proprio_processo(self) -> None:
        """Teste 8: Smoke test no próprio processo validando VirtualQueryEx, compile() e varredura sem crash."""
        codigo_fonte = "def func_smoke_degrau3c(x):\n    return x + 42\n"
        code_obj = compile(codigo_fonte, "<smoke_degrau3c>", "exec")
        ns: dict[str, object] = {}
        exec(code_obj, ns)
        fn = ns["func_smoke_degrau3c"]
        addr_aproximado_obj = id(code_obj)

        self.assertEqual(fn(8), 50)
        self.assertGreater(addr_aproximado_obj, 0)

        scanner = PatternScannerWin32()
        pid_atual = os.getpid()
        with scanner._abrir_processo(pid_atual) as h_proc:
            regioes = scanner._enumerar_regioes_executaveis(h_proc)

        self.assertGreater(len(regioes), 0, "Deve haver regiões executáveis no processo Python atual.")
        for base_addr, region_size in regioes:
            self.assertGreater(base_addr, 0)
            self.assertGreater(region_size, 0)



if __name__ == "__main__":
    unittest.main()
