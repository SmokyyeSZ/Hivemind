"""
assimilador_nativo.py — Orquestrador de Hot-Swap Nativo e Inline Hooking Inter-Processo (Degrau 3A).
HIVEMIND — FACOM/UFU.

Implementa o fluxo completo de inline hooking com trampoline em processos x64 nativos:
1. Resolução do endereço da função alvo via PE Export Table ou PID File de laboratório.
2. Leitura e decodificação do prólogo original sem fragmentação de instruções.
3. Alocação de página isolada para a string constante de retorno (PAGE_READONLY).
4. Alocação e transição W^X da Shadow Page contendo o Hook e o Trampoline.
5. Execução da Janela de Patch Atômica com restauração imediata de permissão e Flush do cache da CPU.
6. Validação da sobrevivência contínua do processo alvo em execução.
"""

from contextlib import nullcontext
import ctypes
import ctypes.wintypes as wintypes
from dataclasses import dataclass
import logging
import os
import sys
import threading
from typing import Any, Optional

try:
    from Core.driver_mmu_base import DriverMMUBase, ResultadoHotSwap
except ImportError:
    from driver_mmu_base import DriverMMUBase, ResultadoHotSwap

try:
    from Core.symbol_resolver_base import (
        SimboloResolvido,
        SymbolNotFoundError,
        SymbolResolverBase,
    )
    from Core.native_resolver_win32 import NativeResolverWin32
    from Core.payload_builder import TrampolineBuilder
except ImportError:
    from symbol_resolver_base import (
        SimboloResolvido,
        SymbolNotFoundError,
        SymbolResolverBase,
    )
    from native_resolver_win32 import NativeResolverWin32
    from payload_builder import TrampolineBuilder

try:
    from Skills.driver_mmu_win32 import DriverMMUWin32, RelatorioQuiescencia
except ImportError:
    from driver_mmu_win32 import DriverMMUWin32, RelatorioQuiescencia

logger = logging.getLogger("Hivemind.AssimiladorNativo")

# Constantes de proteção e alocação de memória (winnt.h)
MEM_COMMIT             = 0x1000
MEM_RESERVE            = 0x2000
PAGE_READONLY          = 0x02
PAGE_READWRITE         = 0x04
PAGE_EXECUTE_READ      = 0x20
PAGE_EXECUTE_READWRITE = 0x40  # Usado exclusivamente na janela atômica de patch

kernel32: Any = None
if sys.platform == "win32":
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    # ========================================================================
    # Declarações Win32 x64 Obrigatórias
    # ========================================================================

    kernel32.VirtualAllocEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_size_t,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    kernel32.VirtualAllocEx.restype = ctypes.c_void_p

    kernel32.WriteProcessMemory.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.WriteProcessMemory.restype = wintypes.BOOL

    kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL

    kernel32.VirtualProtectEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_size_t,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.VirtualProtectEx.restype = wintypes.BOOL

    kernel32.FlushInstructionCache.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_size_t,
    ]
    kernel32.FlushInstructionCache.restype = wintypes.BOOL

    kernel32.GetExitCodeProcess.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL


# HIVEMIND-DSU-ROLLBACK: Estruturas imutáveis para rastreamento e reversão atômica de inline hooks
@dataclass(frozen=True)
class RegistroHookAtivo:
    """Metadados transacionais de um inline hook ativo para reversão determinística (DSU Rollback)."""
    pid_alvo: int
    nome_modulo: str
    nome_funcao: str
    endereco_funcao: int
    bytes_originais: bytes
    bytes_patch: bytes
    endereco_shadow_page: int
    endereco_string_remota: int
    cfg_registrado: bool = False
    processo_creation_time_100ns: int = 0


@dataclass(frozen=True)
class ResultadoDesassimilacao:
    """Telemetria real da operação de reversão atômica (unhook) e liberação de páginas."""
    sucesso: bool
    pid_alvo: int
    nome_funcao: str
    endereco_funcao: int
    bytes_restaurados: int
    paginas_liberadas: int
    erro: str = ""
    quiescencia: Optional[RelatorioQuiescencia] = None


class AssimiladorNativo:
    """
    Orquestrador Soberano de Hot-Swap Nativo Inter-Processo (Degrau 3A).
    """

    def __init__(
        self,
        driver: Optional[DriverMMUBase] = None,
        resolver: Optional[SymbolResolverBase] = None,
        builder: Optional[TrampolineBuilder] = None,
    ) -> None:
        self.driver = driver or DriverMMUWin32()
        self.resolver = resolver or NativeResolverWin32()
        self.builder = builder or TrampolineBuilder()
        self._hooks_ativos: dict[tuple[int, str], RegistroHookAtivo] = {}
        self._hooks_lock = threading.RLock()

    def assimilar_nativo(
        self,
        pid: int,
        nome_modulo: str = "vitima_nativa.exe",
        nome_funcao: str = "decisao_firewall",
        string_assimilada: str = "ASSIMILADO",
        usar_pid_file: bool = True,
        caminho_pid_file: str = "vitima_nativa.pid",
        registrar_cfg: bool = False,
    ) -> ResultadoHotSwap:
        """
        Executa a assimilação e o hot-swap completo da função alvo no processo nativo.
        Garante a janela atômica de patch, aplicação de W^X nas novas páginas e
        sincronização do cache de instrução via FlushInstructionCache.
        """
        handle_proc: int = 0
        addr_string_remota: int = 0
        addr_shadow_page: int = 0
        bytes_patcheados: int = 0
        sucesso_local: bool = False  # HIVEMIND-BUG5-FIX

        try:
            if sys.platform != "win32" or kernel32 is None:
                raise RuntimeError("AssimiladorNativo requer plataforma Windows x64 (win32).")

            # 1. Resolução do endereço virtual da função alvo
            simbolo: Optional[SimboloResolvido] = None
            if usar_pid_file and os.path.exists(caminho_pid_file):
                try:
                    simbolo = self.resolver.resolver_por_arquivo_pid(caminho_pid_file)
                except Exception as e:
                    logger.debug("Falha ao resolver por arquivo pid (%s), tentando PE export...", e)

            if simbolo is None:
                simbolo = self.resolver.resolver_por_nome(pid, nome_modulo, nome_funcao)

            addr_func = simbolo.endereco_virtual

            # 2. Obtenção do handle do processo alvo
            handle_proc = self.driver.obter_handle_processo(pid)

            # 3. Leitura do prólogo bruto original (32 bytes)
            prologo_bruto = (ctypes.c_char * 32)()
            bytes_lidos = ctypes.c_size_t()
            ok_read = kernel32.ReadProcessMemory(
                wintypes.HANDLE(handle_proc),
                ctypes.c_void_p(addr_func),
                prologo_bruto,
                32,
                ctypes.byref(bytes_lidos),
            )
            if not ok_read:
                erro = ctypes.get_last_error()
                raise RuntimeError(
                    f"ReadProcessMemory falhou ao ler prólogo em {hex(addr_func)}. Código Win32: {erro}"
                )

            # 4. Alocação de página isolada para a string constante de retorno (PAGE_READONLY)
            dados_string = string_assimilada.encode("utf-8") + b"\x00"
            addr_string_remota = self.driver.alocar_pagina_remota(handle_proc, 4096, hint_addr=addr_func)
            self.driver.escrever_memoria(handle_proc, addr_string_remota, dados_string)

            # Transiciona a página de string para PAGE_READONLY estrito
            old_prot = wintypes.DWORD()
            kernel32.VirtualProtectEx(
                wintypes.HANDLE(handle_proc),
                ctypes.c_void_p(addr_string_remota),
                4096,
                PAGE_READONLY,
                ctypes.byref(old_prot),
            )

            # 5. Alocação da Shadow Page remota (Hook + Trampoline) sob W^X com hint próximo à função alvo
            # HIVEMIND-BUG3-FIX: Uso de hint_addr=addr_func para minimizar distância (< 2GB)
            addr_shadow_page = self.driver.alocar_pagina_remota(handle_proc, 4096, hint_addr=addr_func)

            # 6. Decodificação segura de fronteiras de instrução baseada na distância real até a shadow page
            # HIVEMIND-BUG2-FIX: Coleta de 5 ou 14+ bytes conforme distância real entre função e shadow page
            bytes_prologue_salvos = self.builder.ler_prologue_para_patch(
                bytes_brutos=prologo_bruto.raw,
                endereco_funcao=addr_func,
                endereco_shadow_page_estimado=addr_shadow_page,
            )
            n_bytes_salvos = len(bytes_prologue_salvos)

            # Constrói o conjunto completo de trampoline (com relocação RIP-relative)
            payload = self.builder.construir_trampoline_completo(
                bytes_prologue=bytes_prologue_salvos,
                endereco_retorno_original=addr_func + n_bytes_salvos,
                shadow_page_base=addr_shadow_page,
                endereco_retorno_string=addr_string_remota,
            )

            # Grava o código na shadow page e aplica W^X (PAGE_EXECUTE_READ)
            self.driver.escrever_memoria(handle_proc, addr_shadow_page, payload.shadow_page_code)
            self.driver.aplicar_wx(handle_proc, addr_shadow_page, len(payload.shadow_page_code))

            # HIVEMIND-CFG-SUPPORT: Registra o início da shadow page como alvo válido de CFG se solicitado
            cfg_ok = False
            if registrar_cfg and hasattr(self.driver, "registrar_alvo_cfg"):
                cfg_ok = self.driver.registrar_alvo_cfg(
                    handle_proc, addr_shadow_page, 4096, offset_alvo=0
                )

            # 7. Preparação do JMP patch com verificação estrita de cobertura e preenchimento NOP
            jmp_patch = payload.jmp_patch_bytes
            # HIVEMIND-BUG2-FIX: Garante que o JMP nunca ultrapasse os bytes salvos do prólogo
            if len(jmp_patch) > len(bytes_prologue_salvos):
                raise RuntimeError(
                    f"Tamanho do JMP patch ({len(jmp_patch)} bytes) excede o prólogo salvo "
                    f"({len(bytes_prologue_salvos)} bytes) em {hex(addr_func)}. "
                    f"Abortando escrita para evitar corrupção de código adjacente."
                )
            if len(jmp_patch) < n_bytes_salvos:
                nops = b"\x90" * (n_bytes_salvos - len(jmp_patch))
                patch_final = jmp_patch + nops
            else:
                patch_final = jmp_patch

            # =========================================================================
            # HIVEMIND-BUG1-FIX: JANELA DE PATCH ATÔMICA VIA DRIVER MMU
            # Abre RWX temporário sobre código existente, grava o patch, restaura
            # proteção original no bloco finally e executa FlushInstructionCache.
            # =========================================================================
            ctx_janela = (
                self.driver.janela_exclusiva_patch_remoto(pid, addr_func, len(patch_final))
                if hasattr(self.driver, "janela_exclusiva_patch_remoto")
                else nullcontext()
            )
            with ctx_janela:
                self.driver.aplicar_patch_atomico(handle_proc, addr_func, patch_final)
            bytes_patcheados = len(patch_final)

            # 8. Verificação de sobrevivência contínua do processo alvo
            exit_code = wintypes.DWORD(0)
            ok_exit = kernel32.GetExitCodeProcess(
                wintypes.HANDLE(handle_proc), ctypes.byref(exit_code)
            )
            STILL_ACTIVE = 259
            if ok_exit and exit_code.value != STILL_ACTIVE:
                raise RuntimeError(
                    f"Processo alvo encerrou inesperadamente após patch com exit code {exit_code.value}."
                )

            sucesso_local = True  # HIVEMIND-BUG5-FIX
            ct_100ns = 0
            if sys.platform == "win32" and hasattr(self.driver, "obter_creation_time_processo"):
                ct_100ns = int(self.driver.obter_creation_time_processo(pid))
            with self._hooks_lock:
                self._hooks_ativos[(pid, nome_funcao)] = RegistroHookAtivo(
                    pid_alvo=pid,
                    nome_modulo=nome_modulo,
                    nome_funcao=nome_funcao,
                    endereco_funcao=addr_func,
                    bytes_originais=bytes_prologue_salvos,
                    bytes_patch=patch_final,
                    endereco_shadow_page=addr_shadow_page,
                    endereco_string_remota=addr_string_remota,
                    cfg_registrado=cfg_ok,
                    processo_creation_time_100ns=ct_100ns,
                )
            return ResultadoHotSwap(
                sucesso=True,
                pid_alvo=pid,
                endereco_shadow_page=addr_shadow_page,
                bytes_escritos=bytes_patcheados,
                erro="",
            )

        except Exception as exc:
            logger.error("Erro durante hot-swap nativo no PID %d: %s", pid, exc)
            return ResultadoHotSwap(
                sucesso=False,
                pid_alvo=pid,
                endereco_shadow_page=addr_shadow_page,
                bytes_escritos=bytes_patcheados,
                erro=str(exc),
            )
        # HIVEMIND-BUG5-FIX: Garantia de liberação de todas as páginas remotas em falha
        finally:
            # Liberar addr_string_remota se foi alocado e houve falha
            # NOTA: Em caso de SUCESSO, addr_string_remota e addr_shadow_page NÃO devem
            # ser liberadas, pois o hook está ativo e o processo alvo referencia ambas
            # a cada chamada da função hookada. Liberar após sucesso causaria Use-After-Free.
            if not sucesso_local and addr_string_remota and handle_proc:
                try:
                    self.driver.liberar_pagina_remota(handle_proc, addr_string_remota)
                except Exception as e:
                    logger.debug("Falha ao liberar página de string remota: %s", e)
            # Liberar addr_shadow_page se foi alocado (mas não se foi o sucesso —
            # a shadow page precisa permanecer caso a função continue sendo chamada)
            # NOTA: Em caso de SUCESSO, NÃO liberar addr_shadow_page — o hook
            # está ativo e o processo alvo ainda vai executar código nela.
            if not sucesso_local and addr_shadow_page and handle_proc:
                try:
                    self.driver.liberar_pagina_remota(handle_proc, addr_shadow_page)
                except Exception as e:
                    logger.debug("Falha ao liberar shadow page remota: %s", e)
            if handle_proc:
                try:
                    self.driver.fechar_handle(handle_proc)
                except Exception as exc_fh:
                    logger.debug("Falha ao fechar handle na assimilação nativa: %s", exc_fh)

    def obter_hook_ativo(
        self, pid: int, nome_funcao: str = "decisao_firewall"
    ) -> Optional[RegistroHookAtivo]:
        """Retorna os metadados do hook ativo para (pid, nome_funcao), ou None se inexistente."""
        with self._hooks_lock:
            return self._hooks_ativos.get((pid, nome_funcao))

    # HIVEMIND-DSU-ROLLBACK: Reversão transacional atômica de inline hook e liberação segura de páginas
    def desassimilar_nativo(
        self,
        pid: int,
        nome_funcao: str = "decisao_firewall",
        creation_time_esperado_100ns: Optional[int] = None,
    ) -> ResultadoDesassimilacao:
        """
        Reverte atomicamente o inline hook instalado em (pid, nome_funcao):
        1. Revalida anti-PID-reuse (`GetProcessTimes`) antes de escrever na memória remota.
        2. Restaura os bytes originais do prólogo na função alvo via aplicar_patch_atomico
           (com FlushInstructionCache) ANTES de aguardar quiescência e liberar memória remota.
        3. Libera a shadow page e a página de string remota via VirtualFreeEx (MEM_RELEASE).
        4. Valida a sobrevivência contínua do processo alvo (STILL_ACTIVE = 259).
        """
        chave = (pid, nome_funcao)
        with self._hooks_lock:
            registro = self._hooks_ativos.get(chave)
        if registro is None:
            return ResultadoDesassimilacao(
                sucesso=False,
                pid_alvo=pid,
                nome_funcao=nome_funcao,
                endereco_funcao=0,
                bytes_restaurados=0,
                paginas_liberadas=0,
                erro=f"Nenhum hook ativo registrado para PID {pid} e função '{nome_funcao}'.",
            )

        handle_proc: int = 0
        bytes_restaurados: int = 0
        paginas_liberadas: int = 0

        try:
            if sys.platform != "win32" or kernel32 is None:
                raise RuntimeError("AssimiladorNativo requer plataforma Windows x64 (win32).")

            if sys.platform == "win32" and hasattr(self.driver, "obter_creation_time_processo"):
                ct_atual = int(self.driver.obter_creation_time_processo(pid))
                if registro.processo_creation_time_100ns > 0 and ct_atual != registro.processo_creation_time_100ns:
                    raise RuntimeError(
                        f"Reúso de PID detectado antes do rollback DSU no PID {pid} "
                        f"(registrado={registro.processo_creation_time_100ns}, atual={ct_atual})."
                    )
                if creation_time_esperado_100ns is not None and creation_time_esperado_100ns > 0:
                    if ct_atual != creation_time_esperado_100ns:
                        raise RuntimeError(
                            f"Token/creation_time divergente antes do rollback DSU no PID {pid} "
                            f"(esperado={creation_time_esperado_100ns}, atual={ct_atual})."
                        )

            handle_proc = self.driver.obter_handle_processo(pid)

            # Passo 1 (CRÍTICO): Restaurar prólogo original sob exclusão de RIP no prólogo
            # ANTES de aguardar quiescência na shadow page e liberar páginas
            ctx_janela = (
                self.driver.janela_exclusiva_patch_remoto(
                    pid, registro.endereco_funcao, len(registro.bytes_originais)
                )
                if hasattr(self.driver, "janela_exclusiva_patch_remoto")
                else nullcontext()
            )
            with ctx_janela:
                self.driver.aplicar_patch_atomico(
                    handle_proc,
                    registro.endereco_funcao,
                    registro.bytes_originais,
                )
            bytes_restaurados = len(registro.bytes_originais)

            # Passo 1.5 (QUIESCÊNCIA DSU): Drena/valida ausência de RIPs na shadow page e leitores da string
            rel_quiescencia: Optional[RelatorioQuiescencia] = None
            if hasattr(self.driver, "aguardar_quiescencia_regiao") and registro.endereco_shadow_page:
                rel_quiescencia = self.driver.aguardar_quiescencia_regiao(
                    pid=pid,
                    endereco_base=registro.endereco_shadow_page,
                    tamanho=4096,
                )
                if not rel_quiescencia.quiescente:
                    return ResultadoDesassimilacao(
                        sucesso=False,
                        pid_alvo=pid,
                        nome_funcao=nome_funcao,
                        endereco_funcao=registro.endereco_funcao,
                        bytes_restaurados=bytes_restaurados,
                        paginas_liberadas=0,
                        erro=f"Quiescência DSU não atingida antes de VirtualFreeEx: {rel_quiescencia.observacao}",
                        quiescencia=rel_quiescencia,
                    )

            # Passo 2: Liberar shadow page e página de string após quiescência confirmada
            if registro.endereco_shadow_page:
                if self.driver.liberar_pagina_remota(handle_proc, registro.endereco_shadow_page):
                    paginas_liberadas += 1
            if registro.endereco_string_remota:
                if self.driver.liberar_pagina_remota(handle_proc, registro.endereco_string_remota):
                    paginas_liberadas += 1

            # Passo 3: Validar sobrevivência do processo alvo
            exit_code = wintypes.DWORD(0)
            ok_exit = kernel32.GetExitCodeProcess(
                wintypes.HANDLE(handle_proc), ctypes.byref(exit_code)
            )
            STILL_ACTIVE = 259
            if ok_exit and exit_code.value != STILL_ACTIVE:
                raise RuntimeError(
                    f"Processo alvo PID {pid} encerrou após desassimilação com exit code {exit_code.value}."
                )

            with self._hooks_lock:
                self._hooks_ativos.pop(chave, None)
            return ResultadoDesassimilacao(
                sucesso=True,
                pid_alvo=pid,
                nome_funcao=nome_funcao,
                endereco_funcao=registro.endereco_funcao,
                bytes_restaurados=bytes_restaurados,
                paginas_liberadas=paginas_liberadas,
                erro="",
                quiescencia=rel_quiescencia,
            )
        except Exception as exc:
            logger.error("Erro durante desassimilação nativa no PID %d: %s", pid, exc)
            return ResultadoDesassimilacao(
                sucesso=False,
                pid_alvo=pid,
                nome_funcao=nome_funcao,
                endereco_funcao=registro.endereco_funcao,
                bytes_restaurados=bytes_restaurados,
                paginas_liberadas=paginas_liberadas,
                erro=str(exc),
            )
        finally:
            if handle_proc:
                try:
                    self.driver.fechar_handle(handle_proc)
                except Exception as exc_fh:
                    logger.debug("Falha ao fechar handle na desassimilação nativa: %s", exc_fh)
