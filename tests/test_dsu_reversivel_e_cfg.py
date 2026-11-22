"""
test_dsu_reversivel_e_cfg.py — Testes Reais de Control Flow Guard (CFG) e Rollback DSU Transacional.
HIVEMIND — FACOM/UFU.

Cobertura em Hardware/SO Real (Regra 1 e Regra 14):
1. Layout de 16 bytes de CFG_CALL_TARGET_INFO em x64 e validação de alinhamento de 16 bytes.
2. Invocação real de kernelbase.SetProcessValidCallTargets no processo local.
3. Assimilação seguida de desassimilação atômica restaurando 100% dos opcodes originais e liberando páginas.
4. Tratamento determinístico de desassimilação quando não há hook ativo registrado.
5. CicloOperacional E2E real: assimilação -> execução -> reverter_missao -> retorno ao estado original.
6. Auditoria estática via AST da ordem de rollback (unhook antes de VirtualFreeEx) e ausência de simulações.
"""

import ast
import ctypes
import ctypes.wintypes as wintypes
import inspect
import os
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

_RAIZ_PROJETO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, _RAIZ_PROJETO)

from Core.ciclo_operacional import CicloOperacional
from Core.intelligence_gatherer import IntelligenceGatherer

if sys.platform == "win32":
    from Skills.assimilador_nativo import AssimiladorNativo
    from Skills.driver_mmu_win32 import (
        CFG_CALL_TARGET_INFO,
        CFGRegistrationError,
        DriverMMUWin32,
        MEMORY_BASIC_INFORMATION,
        MEM_FREE,
        PAGE_EXECUTE_READ,
        kernel32,
        kernelbase,
    )


@unittest.skipUnless(sys.platform == "win32", "Requer Windows x64 e Win32 MMU")
class TestDSUReversivelECFG(unittest.TestCase):
    """Validação empírica de SetProcessValidCallTargets e desassimilação transacional DSU."""

    def setUp(self) -> None:
        self.driver = DriverMMUWin32()

    def test_cfg_call_target_info_layout_64bits_e_validacao_alinhamento(self) -> None:
        """
        Teste 1: Comprova sizeof(CFG_CALL_TARGET_INFO) == 16 bytes em x64,
        tipagem explícita de SetProcessValidCallTargets e rejeição de offset desalinhado.
        """
        self.assertEqual(ctypes.sizeof(CFG_CALL_TARGET_INFO), 16)
        self.assertIsNotNone(kernelbase.SetProcessValidCallTargets.argtypes)
        self.assertIsNotNone(kernelbase.SetProcessValidCallTargets.restype)

        with self.assertRaises(ValueError) as ctx:
            self.driver.registrar_alvo_cfg(
                handle=1,
                endereco_base_regiao=0x10000,
                tamanho_regiao=4096,
                offset_alvo=7,
            )
        self.assertIn("16 bytes", str(ctx.exception))

    def test_registrar_alvo_cfg_chamada_real_kernelbase(self) -> None:
        """
        Teste 2: Abre handle do processo atual, aloca página executável real (W^X) e
        invoca kernelbase.SetProcessValidCallTargets verificando o comportamento real do kernel.
        """
        pid_local = os.getpid()
        handle = self.driver.obter_handle_processo(pid_local)
        addr_pag = 0

        try:
            addr_pag = self.driver.alocar_pagina_remota(handle, 4096)
            self.driver.escrever_memoria(handle, addr_pag, b"\xc3")
            self.driver.aplicar_wx(handle, addr_pag, 4096, PAGE_EXECUTE_READ)

            gatherer = IntelligenceGatherer()
            cfg_ativo = gatherer._verificar_cfg_ativo(wintypes.HANDLE(handle))

            if not cfg_ativo:
                with self.assertRaises(CFGRegistrationError) as ctx:
                    self.driver.registrar_alvo_cfg(handle, addr_pag, 4096, offset_alvo=0)
                self.assertIn("Código Win32:", str(ctx.exception))
            else:
                ok = self.driver.registrar_alvo_cfg(handle, addr_pag, 4096, offset_alvo=0)
                self.assertTrue(ok)
        finally:
            if addr_pag:
                self.driver.liberar_pagina_remota(handle, addr_pag)
            self.driver.fechar_handle(handle)

    def test_assimilacao_e_desassimilacao_restaura_opcodes_e_libera_paginas(self) -> None:
        """
        Teste 3: Instala inline hook real em página executável no processo local,
        verifica gravação do JMP, executa desassimilar_nativo() e comprova restauração
        integral dos 19 bytes originais e liberação (MEM_FREE) das 2 páginas remotas.
        """
        pid_local = os.getpid()
        handle = self.driver.obter_handle_processo(pid_local)
        addr_alvo = 0
        pid_file_tmp = f"test_dsu_rollback_{pid_local}.pid"

        # Prólogo canônico de 19 bytes:
        # 55 (1B) | 48 89 E5 (3B) | 48 83 EC 28 (4B) -> 8 bytes iniciais nas fronteiras
        # B8 64 00 00 00 (5B) | 48 83 C4 28 (4B) | 5D (1B) | C3 (1B)
        prologo_original = bytes.fromhex("554889e54883ec28b8640000004883c4285dc3")
        self.assertEqual(len(prologo_original), 19)

        try:
            addr_alvo = self.driver.alocar_pagina_remota(handle, 4096)
            self.driver.escrever_memoria(handle, addr_alvo, prologo_original)
            self.driver.aplicar_wx(handle, addr_alvo, 4096, PAGE_EXECUTE_READ)

            with open(pid_file_tmp, "w", encoding="utf-8") as pf:
                pf.write(f"PID={pid_local}\nADDR={hex(addr_alvo)}\n")

            assimilador = AssimiladorNativo(driver=self.driver)
            res_hook = assimilador.assimilar_nativo(
                pid=pid_local,
                nome_funcao="decisao_firewall",
                string_assimilada="ASSIMILADO_DSU",
                usar_pid_file=True,
                caminho_pid_file=pid_file_tmp,
            )
            self.assertTrue(res_hook.sucesso, f"Falha no hook inicial: {res_hook.erro}")

            reg = assimilador.obter_hook_ativo(pid_local, "decisao_firewall")
            self.assertIsNotNone(reg)
            assert reg is not None

            # Verifica que o JMP foi efetivamente gravado nos primeiros bytes da função
            bytes_durante_hook = (ctypes.c_char * 19).from_address(addr_alvo).raw
            self.assertTrue(
                bytes_durante_hook.startswith(b"\xe9") or bytes_durante_hook.startswith(b"\xff\x25"),
                f"Bytes patcheados não iniciam com JMP válido: {bytes_durante_hook.hex()}",
            )
            self.assertNotEqual(bytes_durante_hook, prologo_original)

            # Executa o rollback transacional DSU
            res_unhook = assimilador.desassimilar_nativo(pid_local, "decisao_firewall")
            self.assertTrue(res_unhook.sucesso, f"Falha no unhook: {res_unhook.erro}")
            self.assertEqual(res_unhook.bytes_restaurados, 8)
            self.assertEqual(res_unhook.paginas_liberadas, 2)
            self.assertIsNone(assimilador.obter_hook_ativo(pid_local, "decisao_firewall"))

            # Comprova restauração exata byte a byte dos 19 bytes originais
            bytes_apos_unhook = (ctypes.c_char * 19).from_address(addr_alvo).raw
            self.assertEqual(bytes_apos_unhook, prologo_original)

            # Comprova via VirtualQueryEx que tanto a shadow page quanto a página de string estão MEM_FREE
            for nome_pag, end_pag in (
                ("shadow_page", reg.endereco_shadow_page),
                ("string_remota", reg.endereco_string_remota),
            ):
                mbi = MEMORY_BASIC_INFORMATION()
                ret = kernel32.VirtualQueryEx(
                    wintypes.HANDLE(handle),
                    ctypes.c_void_p(end_pag),
                    ctypes.byref(mbi),
                    ctypes.sizeof(mbi),
                )
                self.assertGreater(ret, 0)
                self.assertEqual(
                    mbi.State,
                    MEM_FREE,
                    f"Página {nome_pag} ({hex(end_pag)}) não foi liberada: State={hex(mbi.State)}",
                )
        finally:
            if os.path.exists(pid_file_tmp):
                os.remove(pid_file_tmp)
            if addr_alvo:
                self.driver.liberar_pagina_remota(handle, addr_alvo)
            self.driver.fechar_handle(handle)

    def test_desassimilar_sem_hook_ativo_retorna_erro_limpo(self) -> None:
        """
        Teste 4: Verifica que chamar desassimilar_nativo para função sem hook ativo
        retorna ResultadoDesassimilacao(sucesso=False) sem corromper estado.
        """
        assimilador = AssimiladorNativo(driver=self.driver)
        res = assimilador.desassimilar_nativo(os.getpid(), "funcao_inexistente")
        self.assertFalse(res.sucesso)
        self.assertEqual(res.bytes_restaurados, 0)
        self.assertEqual(res.paginas_liberadas, 0)
        self.assertIn("Nenhum hook ativo", res.erro)

    def test_ciclo_operacional_reverter_missao_e2e_vitima_sem_simbolos_real(self) -> None:
        """
        Teste 5: Teste E2E real em 3 fases contra vitima_sem_simbolos.exe:
        Fase 1: Assimila o processo e valida emissão de 'ASSIMILADO_REVERSIVEL'.
        Fase 2: Executa ciclo.reverter_missao() com 2 páginas liberadas.
        Fase 3: Valida que o processo alvo sobrevive e volta a emitir 'Pacote 10.0.0.1 -> BLOQUEADO'.
        """
        bin_stripped = os.path.join(_RAIZ_PROJETO, "laboratorio", "vitima_sem_simbolos.exe")
        self.assertTrue(os.path.exists(bin_stripped), f"Binário ausente: {bin_stripped}")

        ciclo = CicloOperacional()
        with tempfile.TemporaryDirectory() as tmpdir:
            proc = subprocess.Popen(
                [bin_stripped],
                cwd=tmpdir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                # Fase 1: Assimilação ativa
                time.sleep(0.8)
                res_missao = ciclo.executar_missao(
                    proc.pid,
                    valor_assimilado="ASSIMILADO_REVERSIVEL",
                )
                self.assertTrue(res_missao.sucesso, f"Falha na missão inicial: {res_missao.erro_final}")

                # Aguarda emissões da vítima enquanto assimilada
                time.sleep(1.4)

                # Fase 2: Reversão transacional DSU em tempo de execução
                res_rev = ciclo.reverter_missao(proc.pid, "decisao_firewall")
                self.assertTrue(res_rev.sucesso, f"Falha ao reverter missão: {res_rev.erro}")
                self.assertEqual(res_rev.paginas_liberadas, 2)

                # Fase 3: Aguarda emissões pós-reversão com função original restaurada
                time.sleep(1.6)
            finally:
                proc.terminate()
                try:
                    out, _ = proc.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    out, _ = proc.communicate()

            linhas = [
                linha.strip()
                for linha in out.decode("utf-8", errors="ignore").splitlines()
                if linha.strip()
            ]
            indices_assimilado = [
                idx for idx, l in enumerate(linhas) if "ASSIMILADO_REVERSIVEL" in l
            ]
            self.assertGreater(
                len(indices_assimilado),
                0,
                f"Nenhuma linha 'ASSIMILADO_REVERSIVEL' capturada. Saída:\n" + "\n".join(linhas),
            )

            ultimo_idx_assimilado = indices_assimilado[-1]
            linhas_pos_reversao = linhas[ultimo_idx_assimilado + 1 :]
            voltou_bloqueado = any("Pacote 10.0.0.1 -> BLOQUEADO" in l for l in linhas_pos_reversao)
            self.assertTrue(
                voltou_bloqueado,
                f"Vítima não voltou a imprimir 'BLOQUEADO' após reverter_missao. Linhas:\n"
                + "\n".join(linhas),
            )

    def test_auditoria_ast_ordem_rollback_e_ausencia_mocks(self) -> None:
        """
        Teste 6: Audita via AST que:
        (a) Em AssimiladorNativo.desassimilar_nativo, aplicar_patch_atomico precede liberar_pagina_remota;
        (b) Nenhum módulo auditado importa ou instancia objetos de simulação proibidos pela Regra 1.
        """
        src_desassimilar = textwrap.dedent(
            inspect.getsource(AssimiladorNativo.desassimilar_nativo)
        )
        arvore_des = ast.parse(src_desassimilar)

        linhas_patch_atomico = []
        linhas_liberar_pagina = []
        for no in ast.walk(arvore_des):
            if isinstance(no, ast.Call) and isinstance(no.func, ast.Attribute):
                if no.func.attr == "aplicar_patch_atomico":
                    linhas_patch_atomico.append(no.lineno)
                elif no.func.attr == "liberar_pagina_remota":
                    linhas_liberar_pagina.append(no.lineno)

        self.assertGreater(len(linhas_patch_atomico), 0, "aplicar_patch_atomico deve ser chamado")
        self.assertGreater(len(linhas_liberar_pagina), 0, "liberar_pagina_remota deve ser chamado")
        self.assertLess(
            max(linhas_patch_atomico),
            min(linhas_liberar_pagina),
            "Invariante DSU violada: aplicar_patch_atomico deve preceder liberar_pagina_remota!",
        )

        # Verifica ausência de imports/uso de bibliotecas de simulação nos módulos e neste teste
        arquivos_auditar = [
            os.path.abspath(__file__),
            os.path.join(_RAIZ_PROJETO, "Skills", "assimilador_nativo.py"),
            os.path.join(_RAIZ_PROJETO, "Skills", "driver_mmu_win32.py"),
            os.path.join(_RAIZ_PROJETO, "Core", "ciclo_operacional.py"),
        ]
        termos_proibidos = {"mock", "MagicMock", "AsyncMock", "patch"}

        for caminho in arquivos_auditar:
            with open(caminho, "r", encoding="utf-8") as f:
                arvore_arq = ast.parse(f.read(), filename=caminho)
            for no in ast.walk(arvore_arq):
                if isinstance(no, ast.Import):
                    for alias in no.names:
                        for termo in termos_proibidos:
                            self.assertNotIn(termo, alias.name, f"Import proibido em {caminho}")
                elif isinstance(no, ast.ImportFrom):
                    modulo_from = no.module or ""
                    for termo in termos_proibidos:
                        self.assertNotIn(termo, modulo_from, f"ImportFrom proibido em {caminho}")
                    for alias in no.names:
                        self.assertNotIn(alias.name, termos_proibidos, f"Simulador importado em {caminho}")


if __name__ == "__main__":
    unittest.main()
