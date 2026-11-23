"""
driver_mmu_win32.py — Driver de Gerenciamento de Memória Inter-Processo Win32 x64.
HIVEMIND — FACOM/UFU.

Implementação de baixo nível para Windows x64 utilizando ctypes e a API nativa do kernel32.
Garante compatibilidade total de ponteiros de 64 bits (sem truncamento) e estrita conformidade W^X.

Referências Canônicas de Implementação:
- Microsoft Docs: OpenProcess, VirtualAllocEx, WriteProcessMemory, VirtualProtectEx,
  CreateRemoteThread, WaitForSingleObject, VirtualFreeEx, CloseHandle.
- Elastic Security (Hosseini, 2017): 'Ten Process Injection Techniques' (Process Injection via CRT).
- MITRE ATT&CK T1055.002: Process Injection: Portable Executable Injection.
- Kyle Halladay: 'X64 Function Hooking by Example' (Fundamentos de ABI x64 e chamadas inter-processo).
"""

from contextlib import contextmanager
import ctypes
import ctypes.wintypes as wintypes
from dataclasses import dataclass
import os
import sys
import time
from typing import Any, Iterator, List, Tuple

try:
    from Core.driver_mmu_base import DriverMMUBase
except ImportError:
    from driver_mmu_base import DriverMMUBase

kernel32: Any = None
kernelbase: Any = None
if sys.platform == "win32":
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernelbase = ctypes.WinDLL("kernelbase", use_last_error=True)

# Constante oficial winnt.h para Control Flow Guard
# HIVEMIND-CFG-SUPPORT: Bitmap de alvos válidos para SetProcessValidCallTargets
CFG_CALL_TARGET_VALID = 0x00000001


class CFGRegistrationError(RuntimeError):
    """
    Lançado quando o kernel Windows NT recusa o registro de um alvo no bitmap CFG
    via SetProcessValidCallTargets (ex: processo alvo compilado sem CFG ativo ou política restrita).
    """
    pass


class CFG_CALL_TARGET_INFO(ctypes.Structure):
    """
    Espelho x64 de CFG_CALL_TARGET_INFO (winnt.h):
      ULONG_PTR Offset; (8 bytes)
      ULONG_PTR Flags;  (8 bytes)
    Total: 16 bytes.
    """
    _fields_ = [
        ("Offset", ctypes.c_size_t),
        ("Flags", ctypes.c_size_t),
    ]


if sys.platform == "win32":
    assert ctypes.sizeof(CFG_CALL_TARGET_INFO) == 16, "CFG_CALL_TARGET_INFO deve ter exatamente 16 bytes em x64"

# PROCESS_ALL_ACCESS para Windows x64 (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xFFFF)
PROCESS_ALL_ACCESS = 0x001F0FFF
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

# Constantes de inspeção de threads/processos e contexto AMD64 para quiescência DSU
TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPTHREAD = 0x00000004
THREAD_SUSPEND_RESUME = 0x0002
THREAD_GET_CONTEXT = 0x0008
THREAD_QUERY_INFORMATION = 0x0040
ERROR_INVALID_PARAMETER = 87
CONTEXT_AMD64 = 0x00100000
CONTEXT_CONTROL = 0x00000001
CONTEXT_FLAGS_CONTROL = CONTEXT_AMD64 | CONTEXT_CONTROL
CONTEXT_SIZE_AMD64 = 1232
CONTEXT_OFFSET_FLAGS = 0x30
CONTEXT_OFFSET_RSP = 0x98
CONTEXT_OFFSET_RIP = 0xF8


class FILETIME(ctypes.Structure):
    """Espelho Win32 de FILETIME (8 bytes)."""
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]


if sys.platform == "win32":
    assert ctypes.sizeof(FILETIME) == 8, "FILETIME deve ter exatamente 8 bytes"


class THREADENTRY32(ctypes.Structure):
    """Espelho exato de THREADENTRY32 (tlhelp32.h, 28 bytes em x64)."""
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", wintypes.LONG),
        ("tpDeltaPri", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
    ]


if sys.platform == "win32":
    assert ctypes.sizeof(THREADENTRY32) == 28, "THREADENTRY32 deve ter exatamente 28 bytes"


class PROCESSENTRY32W(ctypes.Structure):
    """Espelho exato de PROCESSENTRY32W (tlhelp32.h, 568 bytes em Windows x64)."""

    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


if sys.platform == "win32":
    assert ctypes.sizeof(PROCESSENTRY32W) == 568, "PROCESSENTRY32W deve ter exatamente 568 bytes em x64"


@dataclass(frozen=True)
class RelatorioQuiescencia:
    """Telemetria real de drenagem/quiescência de threads em região remota antes de VirtualFreeEx."""
    quiescente: bool
    threads_verificadas: int
    threads_em_regiao: int
    iteracoes: int
    tempo_espera_ms: float
    observacao: str = ""
    threads_nao_inspecionadas: int = 0

# Constantes de gerenciamento de memória virtual (winnt.h)
MEM_COMMIT        = 0x1000
MEM_RESERVE       = 0x2000
MEM_RELEASE       = 0x8000
PAGE_READWRITE    = 0x04
PAGE_EXECUTE_READ = 0x20
# PAGE_EXECUTE_READWRITE = 0x40  <- PROIBIDO pela política W^X, declarado apenas para rejeição

# Constantes adicionais para busca determinística de páginas livres via VirtualQueryEx
# HIVEMIND-HARDENING-MMU: Alocação guiada por VirtualQueryEx em granularidade de 64 KB
MEM_FREE               = 0x10000
ALLOCATION_GRANULARITY = 0x10000       # 64 KB (dwAllocationGranularity no Windows x64)
MAX_REL32_DISTANCE     = 0x7FFF0000    # Limite seguro < 2 GB para deslocamentos rel32
MIN_USER_ADDR          = 0x0000000000010000
MAX_USER_ADDR          = 0x00007FFFFFFEFFFF


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    """Espelho exato de MEMORY_BASIC_INFORMATION no Windows x64 (48 bytes)."""

    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong),
        ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wintypes.DWORD),
        ("_padding1", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("_padding2", wintypes.DWORD),
    ]


if sys.platform == "win32":
    assert ctypes.sizeof(MEMORY_BASIC_INFORMATION) == 48, "MEMORY_BASIC_INFORMATION deve ter 48 bytes em x64"

# Constantes de sincronização
WAIT_OBJECT_0 = 0x00000000

# ============================================================================
# Declaração Obrigatória de Assinaturas Win32 x64 (Prevenção de Truncamento)
# ============================================================================

class _VoidPtrCompat(ctypes.c_void_p):
    """Aceita int, c_void_p e c_ulonglong em chamadas Win32 de 64 bits."""

    @classmethod
    def from_param(cls, obj: object) -> object:
        if isinstance(obj, (ctypes.c_void_p, ctypes.c_ulonglong)):
            return cls(obj.value or 0)
        if isinstance(obj, int):
            return cls(obj)
        return super().from_param(obj)


if sys.platform == "win32" and kernel32 is not None and kernelbase is not None:
    # --- OpenProcess ---
    kernel32.OpenProcess.argtypes = [
        wintypes.DWORD,   # dwDesiredAccess
        wintypes.BOOL,    # bInheritHandle
        wintypes.DWORD,   # dwProcessId
    ]
    kernel32.OpenProcess.restype = wintypes.HANDLE

    # --- VirtualAllocEx ---
    kernel32.VirtualAllocEx.argtypes = [
        wintypes.HANDLE,  # hProcess
        ctypes.c_void_p,  # lpAddress (NULL = sistema escolhe endereço)
        ctypes.c_size_t,  # dwSize
        wintypes.DWORD,   # flAllocationType
        wintypes.DWORD,   # flProtect
    ]
    kernel32.VirtualAllocEx.restype = ctypes.c_void_p  # Ponteiro nativo de 64 bits

    # --- WriteProcessMemory ---
    kernel32.WriteProcessMemory.argtypes = [
        wintypes.HANDLE,                  # hProcess
        ctypes.c_void_p,                  # lpBaseAddress
        ctypes.c_void_p,                  # lpBuffer
        ctypes.c_size_t,                  # nSize
        ctypes.POINTER(ctypes.c_size_t),  # lpNumberOfBytesWritten
    ]
    kernel32.WriteProcessMemory.restype = wintypes.BOOL

    # --- VirtualProtectEx ---
    kernel32.VirtualProtectEx.argtypes = [
        wintypes.HANDLE,                 # hProcess
        ctypes.c_void_p,                 # lpAddress
        ctypes.c_size_t,                 # dwSize
        wintypes.DWORD,                  # flNewProtect
        ctypes.POINTER(wintypes.DWORD),  # lpflOldProtect
    ]
    kernel32.VirtualProtectEx.restype = wintypes.BOOL

    # --- CreateRemoteThread ---
    kernel32.CreateRemoteThread.argtypes = [
        wintypes.HANDLE,                 # hProcess
        ctypes.c_void_p,                 # lpThreadAttributes (NULL)
        ctypes.c_size_t,                 # dwStackSize (0 = padrão do executável)
        ctypes.c_void_p,                 # lpStartAddress (endereço na shadow page)
        ctypes.c_void_p,                 # lpParameter (argumento da thread)
        wintypes.DWORD,                  # dwCreationFlags (0 = executa imediatamente)
        ctypes.POINTER(wintypes.DWORD),  # lpThreadId (ponteiro de retorno do ID)
    ]
    kernel32.CreateRemoteThread.restype = wintypes.HANDLE

    # --- WaitForSingleObject ---
    kernel32.WaitForSingleObject.argtypes = [
        wintypes.HANDLE,  # hHandle
        wintypes.DWORD,   # dwMilliseconds (INFINITE = 0xFFFFFFFF)
    ]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD

    # --- VirtualFreeEx ---
    kernel32.VirtualFreeEx.argtypes = [
        wintypes.HANDLE,  # hProcess
        ctypes.c_void_p,  # lpAddress
        ctypes.c_size_t,  # dwSize (0 para MEM_RELEASE)
        wintypes.DWORD,   # dwFreeType
    ]
    kernel32.VirtualFreeEx.restype = wintypes.BOOL

    # --- CloseHandle ---
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype  = wintypes.BOOL

    # --- FlushInstructionCache ---
    kernel32.FlushInstructionCache.argtypes = [
        wintypes.HANDLE,  # hProcess
        ctypes.c_void_p,  # lpBaseAddress
        ctypes.c_size_t,  # dwSize
    ]
    kernel32.FlushInstructionCache.restype = wintypes.BOOL

    # --- VirtualQueryEx ---
    kernel32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE,     # hProcess
        _VoidPtrCompat,      # lpAddress
        ctypes.c_void_p,     # lpBuffer (PMEMORY_BASIC_INFORMATION)
        ctypes.c_size_t,     # dwLength
    ]
    kernel32.VirtualQueryEx.restype = ctypes.c_size_t

    # --- SetProcessValidCallTargets (kernelbase.dll) ---
    kernelbase.SetProcessValidCallTargets.argtypes = [
        wintypes.HANDLE,                       # hProcess
        _VoidPtrCompat,                        # VirtualAddress (base da região)
        ctypes.c_size_t,                       # RegionSize
        wintypes.ULONG,                        # NumberOfOffsets
        ctypes.POINTER(CFG_CALL_TARGET_INFO),  # OffsetInformation
    ]
    kernelbase.SetProcessValidCallTargets.restype = wintypes.BOOL

    # --- GetProcessTimes ---
    kernel32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,              # hProcess
        ctypes.POINTER(FILETIME),     # lpCreationTime
        ctypes.POINTER(FILETIME),     # lpExitTime
        ctypes.POINTER(FILETIME),     # lpKernelTime
        ctypes.POINTER(FILETIME),     # lpUserTime
    ]
    kernel32.GetProcessTimes.restype = wintypes.BOOL

    # --- CreateToolhelp32Snapshot / Thread32First / Thread32Next ---
    kernel32.CreateToolhelp32Snapshot.argtypes = [
        wintypes.DWORD,  # dwFlags
        wintypes.DWORD,  # th32ProcessID
    ]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE

    kernel32.Thread32First.argtypes = [
        wintypes.HANDLE,                  # hSnapshot
        ctypes.POINTER(THREADENTRY32),    # lpte
    ]
    kernel32.Thread32First.restype = wintypes.BOOL

    kernel32.Thread32Next.argtypes = [
        wintypes.HANDLE,                  # hSnapshot
        ctypes.POINTER(THREADENTRY32),    # lpte
    ]
    kernel32.Thread32Next.restype = wintypes.BOOL

    kernel32.Process32FirstW.argtypes = [
        wintypes.HANDLE,                   # hSnapshot
        ctypes.POINTER(PROCESSENTRY32W),   # lppe
    ]
    kernel32.Process32FirstW.restype = wintypes.BOOL

    kernel32.Process32NextW.argtypes = [
        wintypes.HANDLE,                   # hSnapshot
        ctypes.POINTER(PROCESSENTRY32W),   # lppe
    ]
    kernel32.Process32NextW.restype = wintypes.BOOL

    # --- OpenThread / SuspendThread / ResumeThread / GetThreadContext / GetCurrentThreadId ---
    kernel32.OpenThread.argtypes = [
        wintypes.DWORD,  # dwDesiredAccess
        wintypes.BOOL,   # bInheritHandle
        wintypes.DWORD,  # dwThreadId
    ]
    kernel32.OpenThread.restype = wintypes.HANDLE

    kernel32.SuspendThread.argtypes = [wintypes.HANDLE]
    kernel32.SuspendThread.restype = wintypes.DWORD

    kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
    kernel32.ResumeThread.restype = wintypes.DWORD

    kernel32.GetThreadContext.argtypes = [
        wintypes.HANDLE,  # hThread
        ctypes.c_void_p,  # lpContext (alinhado a 16 bytes em x64)
    ]
    kernel32.GetThreadContext.restype = wintypes.BOOL

    kernel32.GetCurrentThreadId.argtypes = []
    kernel32.GetCurrentThreadId.restype = wintypes.DWORD

    # Lista canônica de funções exportadas para inspeção forense e testes de conformidade
    FUNCOES_WIN32: List[object] = [
        kernel32.OpenProcess,
        kernel32.VirtualAllocEx,
        kernel32.WriteProcessMemory,
        kernel32.VirtualProtectEx,
        kernel32.CreateRemoteThread,
        kernel32.WaitForSingleObject,
        kernel32.VirtualFreeEx,
        kernel32.CloseHandle,
        kernel32.FlushInstructionCache,
        kernel32.VirtualQueryEx,
        kernelbase.SetProcessValidCallTargets,
        kernel32.GetProcessTimes,
        kernel32.CreateToolhelp32Snapshot,
        kernel32.Thread32First,
        kernel32.Thread32Next,
        kernel32.Process32FirstW,
        kernel32.Process32NextW,
        kernel32.OpenThread,
        kernel32.SuspendThread,
        kernel32.ResumeThread,
        kernel32.GetThreadContext,
        kernel32.GetCurrentThreadId,
    ]
else:
    FUNCOES_WIN32 = []


class DriverMMUWin32(DriverMMUBase):
    """
    Implementação concreta do Driver de Memória Virtual para o Kernel Windows NT x64.
    Executa injeção segura inter-processo garantindo transições de página W^X estritas.
    """

    def __init__(self) -> None:
        if sys.platform != "win32" or kernel32 is None or kernelbase is None:
            raise RuntimeError("DriverMMUWin32 requer plataforma Windows x64 (win32).")

    def obter_handle_processo(self, pid: int) -> int:
        """
        Abre o processo alvo via OpenProcess solicitando PROCESS_ALL_ACCESS.
        Retorna o handle como int ou dispara RuntimeError com o código de erro Win32.
        """
        handle = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
        if not handle:
            erro = ctypes.get_last_error()
            raise RuntimeError(f"OpenProcess falhou para o PID {pid}. Código Win32: {erro}")
        return int(handle)

    def _encontrar_candidatos_livres_proximos(
        self,
        handle: int,
        hint_addr: int,
        tamanho: int,
        max_candidatos: int = 64,
    ) -> List[int]:
        """
        Varre a VAD (Virtual Address Descriptors) via VirtualQueryEx em torno de hint_addr
        (acima e abaixo, limitado a ±MAX_REL32_DISTANCE) procurando regiões MEM_FREE
        alinhadas em 64 KB (ALLOCATION_GRANULARITY) capazes de acomodar 'tamanho'.
        """
        tamanho_req = max(tamanho, ALLOCATION_GRANULARITY)
        mbi = MEMORY_BASIC_INFORMATION()
        mbi_size = ctypes.sizeof(MEMORY_BASIC_INFORMATION)
        candidatos: List[int] = []

        limite_inf = max(MIN_USER_ADDR, hint_addr - MAX_REL32_DISTANCE)
        limite_sup = min(MAX_USER_ADDR, hint_addr + MAX_REL32_DISTANCE)

        # 1. Busca ascendente a partir de hint_addr
        cursor = hint_addr & ~(ALLOCATION_GRANULARITY - 1)
        while cursor < limite_sup and len(candidatos) < max_candidatos:
            ret = kernel32.VirtualQueryEx(
                wintypes.HANDLE(handle),
                ctypes.c_void_p(cursor),
                ctypes.byref(mbi),
                mbi_size,
            )
            if not ret or mbi.RegionSize == 0:
                break

            reg_base = int(mbi.BaseAddress or 0)
            reg_size = int(mbi.RegionSize)
            reg_end = reg_base + reg_size

            if mbi.State == MEM_FREE and reg_size >= tamanho_req:
                # Primeiro endereço alinhado em 64 KB dentro da região livre
                alinhado = (reg_base + (ALLOCATION_GRANULARITY - 1)) & ~(ALLOCATION_GRANULARITY - 1)
                if alinhado + tamanho <= reg_end and abs(alinhado - hint_addr) <= MAX_REL32_DISTANCE:
                    candidatos.append(alinhado)

            proximo = reg_end
            if proximo <= cursor:
                cursor += ALLOCATION_GRANULARITY
            else:
                cursor = proximo

        # 2. Busca descendente abaixo de hint_addr (passo por blocos de 64 KB / regiões)
        cursor_down = (hint_addr & ~(ALLOCATION_GRANULARITY - 1)) - ALLOCATION_GRANULARITY
        visitados_base = set()
        while cursor_down >= limite_inf and len(candidatos) < max_candidatos:
            ret = kernel32.VirtualQueryEx(
                wintypes.HANDLE(handle),
                ctypes.c_void_p(cursor_down),
                ctypes.byref(mbi),
                mbi_size,
            )
            if not ret or mbi.RegionSize == 0:
                break

            reg_base = int(mbi.BaseAddress or 0)
            reg_size = int(mbi.RegionSize)
            reg_end = reg_base + reg_size

            if reg_base in visitados_base:
                cursor_down = reg_base - ALLOCATION_GRANULARITY
                continue
            visitados_base.add(reg_base)

            if mbi.State == MEM_FREE and reg_size >= tamanho_req:
                # Escolhe o endereço alinhado em 64 KB mais próximo de hint_addr dentro da região livre
                ultimo_alinhado = (reg_end - tamanho_req) & ~(ALLOCATION_GRANULARITY - 1)
                primeiro_alinhado = (reg_base + (ALLOCATION_GRANULARITY - 1)) & ~(ALLOCATION_GRANULARITY - 1)
                for cand in (ultimo_alinhado, primeiro_alinhado):
                    if cand >= primeiro_alinhado and cand + tamanho <= reg_end:
                        if abs(cand - hint_addr) <= MAX_REL32_DISTANCE:
                            candidatos.append(cand)

            cursor_down = reg_base - ALLOCATION_GRANULARITY

        # Ordena os candidatos pela menor distância absoluta ao hint_addr
        candidatos_unicos = sorted(set(candidatos), key=lambda addr: abs(addr - hint_addr))
        return candidatos_unicos

    # HIVEMIND-BUG3-FIX: Suporte a hint_addr no VirtualAllocEx com varredura determinística via VirtualQueryEx (< 2GB)
    def alocar_pagina_remota(self, handle: int, tamanho: int, hint_addr: int = 0) -> int:
        """
        Aloca página remota com permissão PAGE_READWRITE (0x04).
        Bit NX ativo: impossível executar código nesta etapa.
        Quando hint_addr é fornecido, tenta offsets rápidos de 64KB e, caso ocupados,
        varre determinísticamente a VAD via VirtualQueryEx dentro do envelope de ±2GB.
        """
        endereco = None
        if hint_addr:
            base_64k = hint_addr & ~(ALLOCATION_GRANULARITY - 1)
            candidatos_rapidos = [base_64k] + [
                base_64k + delta
                for delta in (
                    0x10000, -0x10000,
                    0x20000, -0x20000,
                    0x40000, -0x40000,
                    0x80000, -0x80000,
                    0x100000, -0x100000,
                )
                if base_64k + delta >= MIN_USER_ADDR
            ]
            for cand in candidatos_rapidos:
                endereco = kernel32.VirtualAllocEx(
                    wintypes.HANDLE(handle),
                    ctypes.c_void_p(cand),
                    tamanho,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
                if endereco:
                    break

            # Fallback determinístico via VirtualQueryEx dentro de ±2GB (evita falha quando os primeiros ±1MB estão ocupados)
            if not endereco:
                candidatos_vqe = self._encontrar_candidatos_livres_proximos(handle, hint_addr, tamanho)
                for cand in candidatos_vqe:
                    endereco = kernel32.VirtualAllocEx(
                        wintypes.HANDLE(handle),
                        ctypes.c_void_p(cand),
                        tamanho,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_READWRITE,
                    )
                    if endereco:
                        break

        if not endereco:
            endereco = kernel32.VirtualAllocEx(
                wintypes.HANDLE(handle),
                None,
                tamanho,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        if not endereco:
            erro = ctypes.get_last_error()
            raise RuntimeError(f"VirtualAllocEx falhou ao alocar {tamanho} bytes. Código Win32: {erro}")
        return int(endereco)

    def escrever_memoria(self, handle: int, endereco: int, dados: bytes) -> int:
        """
        Grava o payload x86_64 na página alocada via WriteProcessMemory.
        """
        bytes_escritos = ctypes.c_size_t(0)
        buffer_dados = (ctypes.c_char * len(dados)).from_buffer_copy(dados)
        sucesso = kernel32.WriteProcessMemory(
            wintypes.HANDLE(handle),
            ctypes.c_void_p(endereco),
            buffer_dados,
            len(dados),
            ctypes.byref(bytes_escritos),
        )
        if not sucesso:
            erro = ctypes.get_last_error()
            raise RuntimeError(f"WriteProcessMemory falhou no endereço {hex(endereco)}. Código Win32: {erro}")
        return int(bytes_escritos.value)

    def aplicar_wx(
        self, handle: int, endereco: int, tamanho: int, nova_protecao: int = PAGE_EXECUTE_READ
    ) -> bool:
        """
        Aplica a transição W^X na tabela de páginas remota via VirtualProtectEx.
        Remove permissão de escrita e concede execução: PAGE_EXECUTE_READ (0x20).
        Rejeita categoricamente PAGE_EXECUTE_READWRITE (0x40) com ValueError.
        """
        if nova_protecao == 0x40:  # Checagem explícita de rejeição à violação W^X
            raise ValueError("Violação de política W^X: PAGE_EXECUTE_READWRITE (0x40) é estritamente proibido.")
        if nova_protecao != PAGE_EXECUTE_READ:
            raise ValueError(
                f"Proteção inválida para transição W^X de execução: {hex(nova_protecao)}. "
                f"Esperado PAGE_EXECUTE_READ ({hex(PAGE_EXECUTE_READ)})."
            )

        old_protect = wintypes.DWORD(0)
        sucesso = kernel32.VirtualProtectEx(
            wintypes.HANDLE(handle),
            ctypes.c_void_p(endereco),
            tamanho,
            nova_protecao,
            ctypes.byref(old_protect),
        )
        if not sucesso:
            erro = ctypes.get_last_error()
            raise RuntimeError(f"VirtualProtectEx falhou no endereço {hex(endereco)}. Código Win32: {erro}")
        return True

    # HIVEMIND-BUG1-FIX: Separação entre W^X em nova página vs janela atômica
    def aplicar_patch_atomico(
        self,
        handle: int,
        endereco: int,
        dados: bytes,
    ) -> bool:
        """
        Abre janela atômica PAGE_EXECUTE_READWRITE apenas para gravação de patch,
        restaura proteção original IMEDIATAMENTE após write, flush CPU cache.

        NOTA TÉCNICA (Frida, Kyle Halladay, Microsoft Detours):
        Abrir temporariamente RWX sobre código EXISTENTE durante uma escrita
        atômica é a prática canônica de inline hooking. A invariante W^X
        não é violada porque: (a) a janela dura microssegundos, (b) a proteção
        original é restaurada antes do retorno, (c) nenhuma página nova é criada
        com permissão permanente de escrita+execução.
        """
        old_prot = wintypes.DWORD(0)
        # Passo 1: RWX temporário
        ok = kernel32.VirtualProtectEx(
            wintypes.HANDLE(handle),
            ctypes.c_void_p(endereco),
            len(dados),
            0x40,  # PAGE_EXECUTE_READWRITE — janela atômica
            ctypes.byref(old_prot),
        )
        if not ok:
            raise RuntimeError(
                f"VirtualProtectEx RWX falhou em {hex(endereco)}. "
                f"Win32: {ctypes.get_last_error()}"
            )
        written = ctypes.c_size_t(0)
        ok_write = False
        try:
            # Passo 2: Gravar patch
            buf = (ctypes.c_char * len(dados)).from_buffer_copy(dados)
            ok_write = bool(
                kernel32.WriteProcessMemory(
                    wintypes.HANDLE(handle),
                    ctypes.c_void_p(endereco),
                    buf,
                    len(dados),
                    ctypes.byref(written),
                )
            )
        finally:
            # Passo 3: Restaurar proteção SEMPRE — mesmo se write falhou
            dummy = wintypes.DWORD(0)
            kernel32.VirtualProtectEx(
                wintypes.HANDLE(handle),
                ctypes.c_void_p(endereco),
                len(dados),
                old_prot.value,  # restaura PAGE_EXECUTE_READ
                ctypes.byref(dummy),
            )
            # Passo 4: Flush CPU instruction cache
            kernel32.FlushInstructionCache(
                wintypes.HANDLE(handle),
                ctypes.c_void_p(endereco),
                len(dados),
            )
        if not ok_write:
            raise RuntimeError(
                f"WriteProcessMemory do patch falhou em {hex(endereco)}. "
                f"Win32: {ctypes.get_last_error()}"
            )
        return int(written.value) == len(dados)

    def executar_remoto(self, handle: int, endereco: int, argumento: int = 0) -> int:
        """
        Cria uma thread remota no processo alvo apontando RIP para a shadow page.
        Retorna o handle da thread criada.
        """
        thread_id = wintypes.DWORD(0)
        arg_ptr = ctypes.c_void_p(argumento) if argumento else None
        h_thread = kernel32.CreateRemoteThread(
            wintypes.HANDLE(handle),
            None,
            0,
            ctypes.c_void_p(endereco),
            arg_ptr,
            0,
            ctypes.byref(thread_id),
        )
        if not h_thread:
            erro = ctypes.get_last_error()
            raise RuntimeError(f"CreateRemoteThread falhou no endereço {hex(endereco)}. Código Win32: {erro}")
        return int(h_thread)

    def aguardar_execucao(self, thread_handle: int, timeout_ms: int = 5000) -> bool:
        """
        Aguarda o término da thread remota via WaitForSingleObject.
        """
        resultado = kernel32.WaitForSingleObject(wintypes.HANDLE(thread_handle), timeout_ms)
        return resultado == WAIT_OBJECT_0

    def liberar_pagina_remota(self, handle: int, endereco: int) -> bool:
        """
        Desaloca a shadow page remota via VirtualFreeEx com MEM_RELEASE.
        """
        sucesso = kernel32.VirtualFreeEx(
            wintypes.HANDLE(handle),
            ctypes.c_void_p(endereco),
            0,
            MEM_RELEASE,
        )
        if not sucesso:
            erro = ctypes.get_last_error()
            raise RuntimeError(f"VirtualFreeEx falhou no endereço {hex(endereco)}. Código Win32: {erro}")
        return True

    def fechar_handle(self, handle: int) -> None:
        """
        Fecha o handle de recurso Win32 via CloseHandle.
        """
        if handle:
            sucesso = kernel32.CloseHandle(wintypes.HANDLE(handle))
            if not sucesso:
                erro = ctypes.get_last_error()
                raise RuntimeError(f"CloseHandle falhou para handle {handle}. Código Win32: {erro}")

    # HIVEMIND-CFG-SUPPORT: Registro real de target válido no bitmap CFG via kernelbase.SetProcessValidCallTargets
    def registrar_alvo_cfg(
        self,
        handle: int,
        endereco_base_regiao: int,
        tamanho_regiao: int,
        offset_alvo: int = 0,
    ) -> bool:
        """
        Invoca kernelbase.SetProcessValidCallTargets para autorizar o endereço
        (endereco_base_regiao + offset_alvo) no bitmap CFG do processo alvo.
        Requer que offset_alvo seja alinhado em 16 bytes (requisito de hardware/kernel CFG x64).
        Lança ValueError se desalinhado e CFGRegistrationError se o kernel recusar a operação.
        """
        if offset_alvo < 0 or (offset_alvo & 0xF) != 0:
            raise ValueError(
                f"Offset CFG inválido ({hex(offset_alvo)}): o bitmap CFG x64 exige alinhamento de 16 bytes."
            )
        if tamanho_regiao <= 0 or (tamanho_regiao & 0xFFF) != 0:
            tamanho_regiao = (max(tamanho_regiao, 1) + 0xFFF) & ~0xFFF

        target_info = CFG_CALL_TARGET_INFO(
            Offset=offset_alvo,
            Flags=CFG_CALL_TARGET_VALID,
        )
        ok = kernelbase.SetProcessValidCallTargets(
            wintypes.HANDLE(handle),
            ctypes.c_void_p(endereco_base_regiao),
            ctypes.c_size_t(tamanho_regiao),
            wintypes.ULONG(1),
            ctypes.byref(target_info),
        )
        if not ok:
            erro = ctypes.get_last_error()
            raise CFGRegistrationError(
                f"SetProcessValidCallTargets falhou em base={hex(endereco_base_regiao)} "
                f"offset={hex(offset_alvo)} (tamanho={tamanho_regiao}). Código Win32: {erro}"
            )
        return True

    def obter_creation_time_processo(self, pid: int) -> int:
        """
        Captura o timestamp monotônico de criação do processo (FILETIME 64-bit, unidade 100ns)
        via GetProcessTimes com PROCESS_QUERY_LIMITED_INFORMATION para detecção anti-PID-reuse.
        """
        if pid <= 0:
            raise ValueError(f"PID inválido para GetProcessTimes: {pid}")
        h_proc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h_proc:
            erro = ctypes.get_last_error()
            raise RuntimeError(
                f"OpenProcess(QUERY_LIMITED) falhou para o PID {pid}. Código Win32: {erro}"
            )
        try:
            ft_creation = FILETIME()
            ft_exit = FILETIME()
            ft_kernel = FILETIME()
            ft_user = FILETIME()
            ok = kernel32.GetProcessTimes(
                wintypes.HANDLE(h_proc),
                ctypes.byref(ft_creation),
                ctypes.byref(ft_exit),
                ctypes.byref(ft_kernel),
                ctypes.byref(ft_user),
            )
            if not ok:
                erro = ctypes.get_last_error()
                raise RuntimeError(f"GetProcessTimes falhou para o PID {pid}. Código Win32: {erro}")
            return (int(ft_creation.dwHighDateTime) << 32) | int(ft_creation.dwLowDateTime)
        finally:
            self.fechar_handle(int(h_proc))

    def _listar_tids_externos(self, pid: int) -> List[int]:
        """Enumera TIDs pertencentes ao `pid`, omitindo a própria thread chamadora se mesmo PID."""
        self_pid = os.getpid()
        self_tid = int(kernel32.GetCurrentThreadId()) if pid == self_pid else 0
        invalid_handle = ctypes.c_void_p(-1).value

        h_snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
        if not h_snap or h_snap == invalid_handle:
            erro = ctypes.get_last_error()
            raise RuntimeError(f"CreateToolhelp32Snapshot falhou para PID {pid}. Código Win32: {erro}")

        tids: List[int] = []
        try:
            entry = THREADENTRY32()
            entry.dwSize = ctypes.sizeof(THREADENTRY32)
            tem_prox = bool(kernel32.Thread32First(wintypes.HANDLE(h_snap), ctypes.byref(entry)))
            while tem_prox:
                if int(entry.th32OwnerProcessID) == pid:
                    tid = int(entry.th32ThreadID)
                    if not (pid == self_pid and tid == self_tid):
                        tids.append(tid)
                entry.dwSize = ctypes.sizeof(THREADENTRY32)
                tem_prox = bool(kernel32.Thread32Next(wintypes.HANDLE(h_snap), ctypes.byref(entry)))
        finally:
            kernel32.CloseHandle(wintypes.HANDLE(h_snap))
        return tids

    def _liberar_handles_suspensos(self, handles: List[int]) -> None:
        """Retoma e fecha handles de threads suspensas em ordem determinística."""
        for h_thread in handles:
            try:
                kernel32.ResumeThread(wintypes.HANDLE(h_thread))
            finally:
                kernel32.CloseHandle(wintypes.HANDLE(h_thread))

    @contextmanager
    def janela_exclusiva_patch_remoto(
        self,
        pid: int,
        endereco_inicio: int,
        tamanho: int,
        timeout_ms: int = 250,
    ) -> Iterator[None]:
        """
        Sincroniza cross-modifying code (Intel SDM Vol. 3A §8.1.3) para processos remotos
        (`pid != os.getpid()`): suspende brevemente as threads do processo alvo apenas quando
        nenhuma delas possui `RIP` dentro de `[endereco_inicio, endereco_inicio + tamanho)`,
        executando a escrita do patch sem risco de *torn fetch* ou *mid-prologue RIP*.
        Em auto-patch local (`pid == os.getpid()`), cede imediatamente sem suspender threads Python.
        """
        if pid <= 0 or pid == os.getpid() or endereco_inicio <= 0 or tamanho <= 0:
            yield
            return

        deadline = time.perf_counter() + (max(1, timeout_ms) / 1000.0)
        raw_ctx = (ctypes.c_ubyte * (CONTEXT_SIZE_AMD64 + 16))()
        aligned_ctx = (ctypes.addressof(raw_ctx) + 15) & ~15
        limite_sup = endereco_inicio + tamanho

        handles_ativos: List[int] = []
        try:
            while True:
                tids_vistos: set[int] = set()
                conflito = False
                pausa_atual: List[Tuple[int, int]] = []

                try:
                    # Duas passagens para capturar threads recém-criadas antes do corte
                    for _ in range(2):
                        tids = self._listar_tids_externos(pid)
                        novos = [t for t in tids if t not in tids_vistos]
                        if not novos:
                            break
                        for tid in novos:
                            tids_vistos.add(tid)
                            h_thread = kernel32.OpenThread(
                                THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                                False,
                                tid,
                            )
                            if not h_thread:
                                if ctypes.get_last_error() != ERROR_INVALID_PARAMETER:
                                    conflito = True
                                continue
                            prev_susp = kernel32.SuspendThread(wintypes.HANDLE(h_thread))
                            if prev_susp == 0xFFFFFFFF:
                                kernel32.CloseHandle(wintypes.HANDLE(h_thread))
                                conflito = True
                                continue
                            pausa_atual.append((tid, int(h_thread)))

                    if not conflito:
                        for _, h_thread in pausa_atual:
                            ctypes.memset(aligned_ctx, 0, CONTEXT_SIZE_AMD64)
                            ctypes.c_uint32.from_address(
                                aligned_ctx + CONTEXT_OFFSET_FLAGS
                            ).value = CONTEXT_FLAGS_CONTROL
                            ok_ctx = kernel32.GetThreadContext(
                                wintypes.HANDLE(h_thread),
                                ctypes.c_void_p(aligned_ctx),
                            )
                            if not ok_ctx:
                                conflito = True
                                break
                            rip = int(
                                ctypes.c_uint64.from_address(
                                    aligned_ctx + CONTEXT_OFFSET_RIP
                                ).value
                            )
                            if endereco_inicio <= rip < limite_sup:
                                conflito = True
                                break

                    if not conflito:
                        handles_ativos = [h for _, h in pausa_atual]
                        pausa_atual.clear()
                        break
                finally:
                    if pausa_atual:
                        self._liberar_handles_suspensos([h for _, h in pausa_atual])

                if time.perf_counter() >= deadline:
                    raise RuntimeError(
                        f"Timeout ({timeout_ms}ms) aguardando threads saírem do prólogo "
                        f"[{hex(endereco_inicio)}, {hex(limite_sup)}) no PID {pid}."
                    )
                time.sleep(0.0005)

            yield
        finally:
            if handles_ativos:
                self._liberar_handles_suspensos(handles_ativos)

    def aguardar_quiescencia_regiao(
        self,
        pid: int,
        endereco_base: int,
        tamanho: int = 4096,
        timeout_ms: int = 250,
        grace_ms: int = 20,
    ) -> RelatorioQuiescencia:
        """
        Drena/verifica quiescência de todas as threads externas do PID alvo antes de
        liberar páginas executáveis remotas via VirtualFreeEx:
        - Enumera threads via CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        - Nunca suspende todas as threads simultaneamente (inspeção individual de microssegundos);
        - Pula GetCurrentThreadId() quando pid == os.getpid() prevenindo self-deadlock;
        - Garante ResumeThread + CloseHandle em blocos try/finally por thread;
        - Aplica grace_ms após confirmar nenhuma RIP na região para drenar leitores em trânsito.
        """
        if pid <= 0 or endereco_base <= 0 or tamanho <= 0:
            raise ValueError(
                f"Parâmetros inválidos para quiescência: pid={pid}, base={hex(endereco_base)}, tam={tamanho}"
            )

        t_inicio = time.perf_counter()
        deadline = t_inicio + (max(1, timeout_ms) / 1000.0)
        raw_ctx = (ctypes.c_ubyte * (CONTEXT_SIZE_AMD64 + 16))()
        aligned_ctx = (ctypes.addressof(raw_ctx) + 15) & ~15
        limite_sup = endereco_base + tamanho

        iteracoes = 0
        threads_verificadas = 0
        threads_em_regiao = 0
        threads_nao_inspecionadas = 0

        while True:
            iteracoes += 1
            threads_verificadas = 0
            threads_em_regiao = 0
            threads_nao_inspecionadas = 0

            for tid in self._listar_tids_externos(pid):
                h_thread = kernel32.OpenThread(
                    THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                    False,
                    tid,
                )
                if not h_thread:
                    err_open = ctypes.get_last_error()
                    if err_open != ERROR_INVALID_PARAMETER:
                        threads_nao_inspecionadas += 1
                    continue
                try:
                    prev_susp = kernel32.SuspendThread(wintypes.HANDLE(h_thread))
                    if prev_susp == 0xFFFFFFFF:
                        threads_nao_inspecionadas += 1
                    else:
                        try:
                            ctypes.memset(aligned_ctx, 0, CONTEXT_SIZE_AMD64)
                            ctypes.c_uint32.from_address(
                                aligned_ctx + CONTEXT_OFFSET_FLAGS
                            ).value = CONTEXT_FLAGS_CONTROL
                            ok_ctx = kernel32.GetThreadContext(
                                wintypes.HANDLE(h_thread),
                                ctypes.c_void_p(aligned_ctx),
                            )
                            if ok_ctx:
                                threads_verificadas += 1
                                rip = int(
                                    ctypes.c_uint64.from_address(
                                        aligned_ctx + CONTEXT_OFFSET_RIP
                                    ).value
                                )
                                if endereco_base <= rip < limite_sup:
                                    threads_em_regiao += 1
                            else:
                                threads_nao_inspecionadas += 1
                        finally:
                            kernel32.ResumeThread(wintypes.HANDLE(h_thread))
                finally:
                    kernel32.CloseHandle(wintypes.HANDLE(h_thread))

            if threads_em_regiao == 0 and threads_nao_inspecionadas == 0:
                break

            if time.perf_counter() >= deadline:
                elapsed_ms = (time.perf_counter() - t_inicio) * 1000.0
                return RelatorioQuiescencia(
                    quiescente=False,
                    threads_verificadas=threads_verificadas,
                    threads_em_regiao=threads_em_regiao,
                    iteracoes=iteracoes,
                    tempo_espera_ms=round(elapsed_ms, 3),
                    observacao=(
                        f"Timeout ({timeout_ms}ms) atingido com {threads_em_regiao} thread(s) "
                        f"executando em [{hex(endereco_base)}, {hex(limite_sup)}) "
                        f"e {threads_nao_inspecionadas} thread(s) não inspecionada(s)."
                    ),
                    threads_nao_inspecionadas=threads_nao_inspecionadas,
                )
            time.sleep(0.002)

        if grace_ms > 0:
            time.sleep(grace_ms / 1000.0)

        elapsed_ms = (time.perf_counter() - t_inicio) * 1000.0
        return RelatorioQuiescencia(
            quiescente=True,
            threads_verificadas=threads_verificadas,
            threads_em_regiao=0,
            iteracoes=iteracoes,
            tempo_espera_ms=round(elapsed_ms, 3),
            observacao="Quiescência confirmada sem threads na região.",
            threads_nao_inspecionadas=0,
        )

    def listar_processos_por_nome(self, nome_executavel: str) -> List[int]:
        """
        Enumera PIDs vivos via Toolhelp32 Snapshot (`PROCESSENTRY32W`, 568 bytes em x64)
        comparando `szExeFile.lower() == nome_executavel.strip().lower()`.
        """
        alvo_norm = nome_executavel.strip().lower()
        if not alvo_norm:
            return []

        invalid_handle = ctypes.c_void_p(-1).value
        h_snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if not h_snap or h_snap == invalid_handle:
            erro = ctypes.get_last_error()
            raise RuntimeError(
                f"CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) falhou. Código Win32: {erro}"
            )

        pids: List[int] = []
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            tem_prox = bool(kernel32.Process32FirstW(wintypes.HANDLE(h_snap), ctypes.byref(entry)))
            while tem_prox:
                exe_nome = str(entry.szExeFile).strip().lower()
                if exe_nome == alvo_norm:
                    pids.append(int(entry.th32ProcessID))
                entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
                tem_prox = bool(
                    kernel32.Process32NextW(wintypes.HANDLE(h_snap), ctypes.byref(entry))
                )
        finally:
            kernel32.CloseHandle(wintypes.HANDLE(h_snap))

        return sorted(set(pids))

    def localizar_pid_por_nome(self, nome_executavel: str) -> Optional[int]:
        """Retorna o primeiro PID válido retornado por `listar_processos_por_nome` ou `None`."""
        pids = self.listar_processos_por_nome(nome_executavel)
        return pids[0] if pids else None

