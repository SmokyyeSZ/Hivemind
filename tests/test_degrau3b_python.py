"""
test_degrau3b_python.py — Suíte de Testes Unitários para Assimilação Python (Degrau 3B).
HIVEMIND — FACOM/UFU.

Valida a integridade do gerador de shellcode x86_64, a codificação de instruções movabs,
a sintaxe do código Python de mutação via reflexão, a topologia da Shadow Page de 4096 bytes
e a resolução real de símbolos da Python C API no interpretador do processo corrente.
"""

import os
import sys
import unittest

# Garante acesso aos módulos Core e Skills
diretorio_raiz = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if diretorio_raiz not in sys.path:
    sys.path.insert(0, diretorio_raiz)

if sys.platform == "win32":
    from Core.python_process_detector import PythonProcessDetector, PythonProcessInfo

from Core.python_shellcode_builder import PythonShellcodeBuilder, PythonInjectionPayload
from Core.python_code_patcher import PythonCodePatcher


class TestDegrau3BPython(unittest.TestCase):
    """
    Casos de teste rigorosos para validação dos componentes do Degrau 3B.
    """

    def setUp(self):
        self.builder = PythonShellcodeBuilder()
        self.patcher = PythonCodePatcher()
        self.detector = PythonProcessDetector() if sys.platform == "win32" else None

    def test_shellcode_bytes_corretos(self):
        """
        Teste 1: Verifica que construir_shellcode() com endereços canônicos de 64 bits produz exatamente
        81 bytes, inicia com 'sub rsp, 40', encerra com 'ret' (0xC3) e contém exatamente
        3 chamadas 'call rax' (\\xff\\xd0).
        """
        # HIVEMIND-ZERO-MOCK-PURGE
        addr_ensure = 0x1111111122222222
        addr_pyrun = 0x3333333344444444
        addr_release = 0x5555555566666666
        addr_code = 0x7777777788888888
        addr_gstate = 0x99999999AAAAAAAA

        sc = self.builder.construir_shellcode(
            addr_gilstate_ensure=addr_ensure,
            addr_pyrun_simplestring=addr_pyrun,
            addr_gilstate_release=addr_release,
            addr_code_string=addr_code,
            addr_gstate=addr_gstate,
        )

        # 1. Tamanho total exato
        self.assertEqual(len(sc), 81, f"Tamanho esperado de 81 bytes, obtido {len(sc)}")

        # 2. Prólogo: sub rsp, 40 (0x28)
        self.assertEqual(sc[:4], b"\x48\x83\xec\x28", "Prólogo x64 deve ser 'sub rsp, 40'")

        # 3. Epílogo: ret (0xC3)
        self.assertEqual(sc[-1:], b"\xc3", "Instrução final deve ser 'ret' (0xC3)")

        # 4. Três invocações 'call rax' (PyGILState_Ensure, PyRun_SimpleString, PyGILState_Release)
        self.assertEqual(sc.count(b"\xff\xd0"), 3, "Shellcode deve conter exatamente 3 instruções 'call rax'")

    def test_movabs_rax_encoding(self):
        """
        Teste 2: Verifica que construir_movabs_rax() codifica corretamente um imediato de
        64 bits em formato little-endian com prefixo REX.W 0x48 0xB8.
        """
        # HIVEMIND-ZERO-MOCK-PURGE
        imediato_64bits = 0xDEADBEEFCAFEBABE
        bytes_esperados = b"\x48\xb8" + (imediato_64bits).to_bytes(8, "little")

        resultado = self.builder.construir_movabs_rax(imediato_64bits)

        self.assertEqual(len(resultado), 10, "Instrução movabs rax, imm64 deve possuir exatamente 10 bytes")
        self.assertEqual(resultado, bytes_esperados, "Codificação de movabs rax incorreta")

    def test_codigo_python_valido(self):
        """
        Teste 3: Verifica que construir_codigo_assimilacao() gera código Python sintaticamente
        válido que é aprovado por validar_codigo_python() via compile().
        """
        codigo = self.patcher.construir_codigo_assimilacao(
            nome_funcao="decisao_firewall",
            valor_original="BLOQUEADO",
            valor_assimilado="ASSIMILADO",
        )

        self.assertIsInstance(codigo, str)
        self.assertIn("decisao_firewall", codigo)
        self.assertIn("ASSIMILADO", codigo)
        self.assertIn("BLOQUEADO", codigo)
        self.assertIn("co_consts", codigo)

        valido = self.patcher.validar_codigo_python(codigo)
        self.assertTrue(valido, "Código de assimilação deve ser sintaticamente válido no interpretador Python")

    def test_shadow_page_layout(self):
        """
        Teste 4: Verifica que montar_shadow_page() gera uma página de exatamente 4096 bytes
        respeitando os offsets canônicos (0x000 = shellcode, 0x100 = código Python, 0x900 = gstate zerado).
        """
        shadow_base = 0x00007FF700000000
        addr_ensure = 0x7FFDF8B99788
        addr_pyrun = 0x7FFDF8D29E78
        addr_release = 0x7FFDF8B997E4

        codigo_teste = "import gc; x = 42"
        payload = self.builder.montar_shadow_page(
            shellcode=b"",
            codigo_python=codigo_teste,
            shadow_page_base=shadow_base,
            addr_gilstate_ensure=addr_ensure,
            addr_pyrun_simplestring=addr_pyrun,
            addr_gilstate_release=addr_release,
        )

        self.assertIsInstance(payload, PythonInjectionPayload)
        self.assertEqual(len(payload.shadow_page_bytes), 4096, "Shadow page deve ter exatamente 4096 bytes")
        self.assertEqual(payload.shellcode_size, 81)
        self.assertEqual(payload.code_string_offset, 0x100)
        self.assertEqual(payload.gstate_offset, 0x900)

        # Verifica código Python em 0x100
        codigo_esperado_bytes = codigo_teste.encode("utf-8")
        inicio_codigo = payload.shadow_page_bytes[0x100 : 0x100 + len(codigo_esperado_bytes)]
        self.assertEqual(inicio_codigo, codigo_esperado_bytes)

        # Verifica terminação nula após o código
        self.assertEqual(payload.shadow_page_bytes[0x100 + len(codigo_esperado_bytes)], 0)

        # Verifica 4 bytes zeros no gstate_storage em 0x900
        self.assertEqual(payload.shadow_page_bytes[0x900 : 0x904], b"\x00\x00\x00\x00")

        # Verifica se o shellcode inicial contém a sequência movabs rax com o endereço de ensure
        bytes_ensure = b"\x48\xb8" + addr_ensure.to_bytes(8, "little")
        self.assertIn(bytes_ensure, payload.shadow_page_bytes[:81])

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e PE Export Table Win32")
    def test_python_process_detector_proprio_processo(self):
        """
        Teste 5: Executa PythonProcessDetector.detectar(os.getpid()) no processo atual do teste,
        provando que a enumeração de módulos e a resolução da PE Export Table identificam a DLL
        e localizam PyGILState_Ensure, PyRun_SimpleString e PyGILState_Release sem mocks.
        """
        pid_atual = os.getpid()
        info = self.detector.detectar(pid_atual)

        self.assertIsInstance(info, PythonProcessInfo)
        self.assertEqual(info.pid, pid_atual)
        self.assertTrue(
            "python" in info.dll_name.lower() and info.dll_name.lower().endswith(".dll"),
            f"Nome da DLL deve conter 'python' e terminar em '.dll', obtido: {info.dll_name}",
        )
        self.assertGreater(info.dll_base, 0, "Endereço base da DLL deve ser maior que zero")
        self.assertGreater(info.addr_gilstate_ensure, 0, "PyGILState_Ensure deve ser resolvido (> 0)")
        self.assertGreater(info.addr_pyrun_simplestring, 0, "PyRun_SimpleString deve ser resolvido (> 0)")
        self.assertGreater(info.addr_gilstate_release, 0, "PyGILState_Release deve ser resolvido (> 0)")

        print(f"\n[EVIDÊNCIA TESTE 5] Detecção no próprio processo (PID {pid_atual}):")
        print(f"  DLL: {info.dll_name} (versão {info.python_version}) | Base: {hex(info.dll_base)}")
        print(f"  PyGILState_Ensure:  {hex(info.addr_gilstate_ensure)}")
        print(f"  PyRun_SimpleString: {hex(info.addr_pyrun_simplestring)}")
        print(f"  PyGILState_Release: {hex(info.addr_gilstate_release)}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
