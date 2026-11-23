"""
python_process_detector.py — Detector e Enumerador de Processos CPython x64 via PE Parsing.
HIVEMIND — FACOM/UFU.

Identifica processos alvo rodando interpretadores CPython no Windows x64, localiza
o módulo python3XX.dll carregado em memória e resolve os símbolos essenciais da C API
(PyGILState_Ensure, PyRun_SimpleString, PyGILState_Release e primitivas PEP 788
PyInterpreterView_FromMain, PyThreadState_EnsureFromView, PyThreadState_Release,
PyInterpreterView_Close e Py_IsFinalizing) inspecionando a PE Export Table via
ReadProcessMemory remota sem depender de GetProcAddress local.
"""

import ctypes
import ctypes.wintypes as wintypes
from dataclasses import dataclass
import logging
import os
import re
import sys
from typing import Optional

try:
    from Core.native_resolver_win32 import NativeResolverWin32, psapi, kernel32
    from Core.symbol_resolver_base import SymbolNotFoundError
except ImportError:
    from native_resolver_win32 import NativeResolverWin32, psapi, kernel32
    from symbol_resolver_base import SymbolNotFoundError

logger = logging.getLogger("Hivemind.PythonProcessDetector")

AVISO_PYTHON_3_12_PLUS = (
    "Em CPython 3.12–3.15+, PyEval_InitThreads foi depreciada (3.9) e removida/no-op (3.13+); "
    "em regime estável, threads criadas via CreateRemoteThread operam normalmente sem import "
    "prévio de 'threading' no alvo. Porém, durante Py_FinalizeEx (Py_IsFinalizing() != 0), "
    "PyGILState_Ensure pode travar aguardando o GIL, enquanto a API PEP 788 (Python 3.15+: "
    "PyInterpreterView_FromMain + PyThreadState_EnsureFromView) retorna NULL de forma segura."
)


@dataclass(frozen=True)
class PythonProcessInfo:
    pid: int
    dll_name: str          # ex: "python313.dll" ou "python315.dll"
    dll_base: int          # Endereço virtual base da DLL no processo alvo
    python_version: str    # ex: "3.13" ou "3.15" (extraído do nome da DLL)
    addr_gilstate_ensure: int
    addr_pyrun_simplestring: int
    addr_gilstate_release: int
    addr_interpreter_view_from_main: int = 0
    addr_threadstate_ensure_from_view: int = 0
    addr_threadstate_release: int = 0
    addr_interpreter_view_close: int = 0
    addr_py_is_finalizing: int = 0

    @property
    def suporta_pep788(self) -> bool:
        """True quando todos os 4 exports requeridos da PEP 788 estão presentes na DLL alvo."""
        return (
            self.addr_interpreter_view_from_main > 0
            and self.addr_threadstate_ensure_from_view > 0
            and self.addr_threadstate_release > 0
            and self.addr_interpreter_view_close > 0
        )


class PythonProcessNotFoundError(Exception):
    """Lançado quando o processo alvo não executa um interpretador CPython."""
    pass


class PythonSymbolsNotFoundError(Exception):
    """Lançado quando a DLL Python alvo não exporta os símbolos requeridos da C API."""
    pass


class PythonProcessDetector:
    """
    Detector de runtime CPython e resolvedor de primitivas da C API em processos Windows x64.
    """

    def __init__(self, resolver: Optional[NativeResolverWin32] = None):
        self.resolver = resolver or NativeResolverWin32()

    def _resolver_opcional(self, pid: int, dll_name: str, simbolo: str) -> int:
        try:
            return self.resolver.resolver_por_nome(pid, dll_name, simbolo).endereco_virtual
        except SymbolNotFoundError:
            return 0

    def detectar(self, pid: int) -> PythonProcessInfo:
        """
        Enumera módulos carregados no PID alvo, detecta python3XX.dll e resolve
        PyGILState_Ensure, PyRun_SimpleString, PyGILState_Release e exports PEP 788
        opcionais via PE Export Table.
        """
        if sys.platform != "win32" or kernel32 is None or psapi is None:
            raise RuntimeError("PythonProcessDetector requer plataforma Windows x64 (win32).")
        h_process = kernel32.OpenProcess(0x0400 | 0x0010, False, pid)  # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
        if not h_process:
            erro = ctypes.get_last_error()
            raise RuntimeError(f"OpenProcess falhou para o PID {pid}. Código Win32: {erro}")

        try:
            h_mods = (wintypes.HMODULE * 1024)()
            cb_needed = wintypes.DWORD()
            ok = psapi.EnumProcessModules(
                h_process, h_mods, ctypes.sizeof(h_mods), ctypes.byref(cb_needed)
            )
            if not ok:
                erro = ctypes.get_last_error()
                raise RuntimeError(f"EnumProcessModules falhou para o PID {pid}. Código Win32: {erro}")

            total_mods = cb_needed.value // ctypes.sizeof(wintypes.HMODULE)
            dll_candidata: Optional[str] = None
            base_candidata: Optional[int] = None
            versao_candidata: Optional[str] = None

            # Varre todos os módulos procurando python3XX.dll
            for i in range(total_mods):
                buf = ctypes.create_string_buffer(260)
                psapi.GetModuleFileNameExA(h_process, h_mods[i], buf, 260)
                caminho = buf.value.decode("latin1", errors="ignore")
                nome_base = os.path.basename(caminho)

                # Busca padrão python3XX.dll (com dígitos de versão, excluindo o stub python3.dll genérico)
                match = re.match(r"^python3(\d+)\.dll$", nome_base, re.IGNORECASE)
                if match:
                    dll_candidata = nome_base
                    base_candidata = int(h_mods[i]) if h_mods[i] else 0
                    num_versao = match.group(1)
                    versao_candidata = f"3.{num_versao}"
                    break

            # Se não encontrou python3XX.dll específico, verifica se há python3.dll
            if not dll_candidata:
                for i in range(total_mods):
                    buf = ctypes.create_string_buffer(260)
                    psapi.GetModuleFileNameExA(h_process, h_mods[i], buf, 260)
                    caminho = buf.value.decode("latin1", errors="ignore")
                    nome_base = os.path.basename(caminho)
                    if nome_base.lower() == "python3.dll":
                        dll_candidata = nome_base
                        base_candidata = int(h_mods[i]) if h_mods[i] else 0
                        versao_candidata = "3.x"
                        break

            if not dll_candidata or base_candidata is None or versao_candidata is None:
                raise PythonProcessNotFoundError(
                    f"Processo PID {pid} não hospeda interpretador CPython (nenhum módulo python3XX.dll detectado)."
                )

            # Resolve os três símbolos canônicos da Python C API
            try:
                simb_ensure = self.resolver.resolver_por_nome(pid, dll_candidata, "PyGILState_Ensure")
                simb_pyrun = self.resolver.resolver_por_nome(pid, dll_candidata, "PyRun_SimpleString")
                simb_release = self.resolver.resolver_por_nome(pid, dll_candidata, "PyGILState_Release")
            except SymbolNotFoundError as e:
                raise PythonSymbolsNotFoundError(
                    f"Módulo '{dll_candidata}' no PID {pid} não exporta símbolos requeridos: {e}"
                )

            # Resolve símbolos PEP 788 opcionais (CPython 3.15+)
            addr_vfm = self._resolver_opcional(pid, dll_candidata, "PyInterpreterView_FromMain")
            addr_efv = self._resolver_opcional(pid, dll_candidata, "PyThreadState_EnsureFromView")
            addr_tsr = self._resolver_opcional(pid, dll_candidata, "PyThreadState_Release")
            addr_vwc = self._resolver_opcional(pid, dll_candidata, "PyInterpreterView_Close")
            addr_fin = self._resolver_opcional(pid, dll_candidata, "Py_IsFinalizing")

            return PythonProcessInfo(
                pid=pid,
                dll_name=dll_candidata,
                dll_base=base_candidata,
                python_version=versao_candidata,
                addr_gilstate_ensure=simb_ensure.endereco_virtual,
                addr_pyrun_simplestring=simb_pyrun.endereco_virtual,
                addr_gilstate_release=simb_release.endereco_virtual,
                addr_interpreter_view_from_main=addr_vfm,
                addr_threadstate_ensure_from_view=addr_efv,
                addr_threadstate_release=addr_tsr,
                addr_interpreter_view_close=addr_vwc,
                addr_py_is_finalizing=addr_fin,
            )

        finally:
            kernel32.CloseHandle(h_process)
