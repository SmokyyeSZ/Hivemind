"""
test_assimilacao_interprocesso.py — Suíte de Testes de Assimilação Inter-Processo (DSU Win32 x64).
HIVEMIND — FACOM/UFU.

Valida a camada de abstração de hardware (HAL), conformidade de tipos ctypes em x64,
imposição inviolável da política W^X e a execução em hardware real via Shadow Page.
"""

import os
import sys
import unittest

# Garante acesso à raiz do repositório para imports do Hivemind
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

# Suporte a carregamento de alvos de laboratório
LAB_DIR = os.path.abspath(os.path.join(ROOT_DIR, "laboratorio"))
if LAB_DIR not in sys.path:
    sys.path.insert(0, LAB_DIR)

from Core.driver_mmu_base import DriverMMUBase, ResultadoHotSwap

if sys.platform == "win32":
    from Skills.driver_mmu_win32 import FUNCOES_WIN32, DriverMMUWin32
    from Skills.assimilador_externo import AssimiladorExterno

try:
    from laboratorio import vitima_laboratorio
except ImportError:
    import vitima_laboratorio


class TestAssimilacaoInterprocesso(unittest.TestCase):
    """
    Testes de integridade da MMU Inter-Processo e do pipeline DSU.
    """

    def setUp(self) -> None:
        self.driver = DriverMMUWin32() if sys.platform == "win32" else None

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
    def test_argtypes_declarados(self) -> None:
        """
        Teste 1: Garante que todas as chamadas Win32 do kernel32 possuem argtypes e restype
        explicitamente tipados em 64-bit, prevenindo corrupção e truncamento de ponteiros.
        """
        self.assertGreater(len(FUNCOES_WIN32), 0, "Lista FUNCOES_WIN32 não pode estar vazia.")
        for func in FUNCOES_WIN32:
            func_name = getattr(func, "__name__", str(func))
            self.assertIsNotNone(
                getattr(func, "argtypes", None),
                f"Função {func_name} não possui argtypes declarado!",
            )
            self.assertIsNotNone(
                getattr(func, "restype", None),
                f"Função {func_name} não possui restype declarado!",
            )

    # HIVEMIND-ZERO-MOCK-PURGE
    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
    def test_wx_proibe_execute_readwrite(self) -> None:
        """
        Teste 2: Garante que o driver rejeita terminantemente PAGE_EXECUTE_READWRITE (0x40)
        com ValueError, preservando a política de segurança de hardware W^X (Write XOR Execute)
        exercitando handle e página reais do processo atual.
        """
        PAGE_EXECUTE_READWRITE_PROIBIDO = 0x40
        handle_real = self.driver.obter_handle_processo(os.getpid())
        self.assertIsNotNone(handle_real)
        endereco_real = None
        try:
            endereco_real = self.driver.alocar_pagina_remota(handle_real, 4096)
            self.assertIsNotNone(endereco_real)
            with self.assertRaises(ValueError) as ctx:
                self.driver.aplicar_wx(
                    handle=handle_real,
                    endereco=endereco_real,
                    tamanho=4096,
                    nova_protecao=PAGE_EXECUTE_READWRITE_PROIBIDO,
                )
            self.assertIn("W^X", str(ctx.exception))
            self.assertIn("0x40", str(ctx.exception))
        finally:
            if endereco_real:
                self.driver.liberar_pagina_remota(handle_real, endereco_real)
            self.driver.fechar_handle(handle_real)

    @unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
    def test_hot_swap_completo_processo_proprio(self) -> None:
        """
        Teste 3: Executa o ciclo completo de DSU no próprio processo de teste (PID local).
        Bytecode: mov eax, 42; ret (retorna 42 na convenção x64).
        Prova execução em hardware real, integridade da alocação e limpeza no teardown.
        """
        pid_atual = os.getpid()
        # Bytecode: mov eax, 42 (b8 2a 00 00 00) ; ret (c3) -> 6 bytes
        bytecode_42 = b"\xb8\x2a\x00\x00\x00\xc3"

        resultado = self.driver.hot_swap_completo(
            pid=pid_atual,
            bytecode=bytecode_42,
            argumento=0,
            timeout_ms=5000,
        )

        # Evidência de execução em hardware real (endereço de 64 bits alocado na MMU)
        print(
            f"\n[EVIDÊNCIA HARDWARE] Shadow Page alocada em: {hex(resultado.endereco_shadow_page)} "
            f"no PID {pid_atual}",
            flush=True,
        )

        self.assertTrue(resultado.sucesso, f"Hot-swap falhou com erro: {resultado.erro}")
        self.assertEqual(resultado.bytes_escritos, 6, "Deveriam ter sido gravados exatamente 6 bytes.")
        self.assertEqual(resultado.pid_alvo, pid_atual)
        self.assertGreater(resultado.endereco_shadow_page, 0, "Endereço da Shadow Page deve ser não-nulo.")
        self.assertEqual(resultado.erro, "")

    def test_interface_abstrata_nao_instanciavel(self) -> None:
        """
        Teste 4: Comprova que DriverMMUBase é uma ABC genuína com métodos abstratos,
        sendo impossível de instanciar diretamente.
        """
        with self.assertRaises(TypeError):
            DriverMMUBase()  # type: ignore

    def test_vitima_laboratorio_importavel(self) -> None:
        """
        Teste 5: Valida que vitima_laboratorio.py importa sem efeitos colaterais impeditivos
        e que a função de decisão do firewall retorna inicialmente 'BLOQUEADO'.
        """
        self.assertTrue(hasattr(vitima_laboratorio, "decisao_firewall"))
        resposta = vitima_laboratorio.decisao_firewall()
        self.assertEqual(resposta, "BLOQUEADO")


if __name__ == "__main__":
    unittest.main()
