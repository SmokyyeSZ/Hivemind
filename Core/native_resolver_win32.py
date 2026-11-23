"""
native_resolver_win32.py — Resolvedor Nativo de Símbolos Win32 via PE Export Table e PID File.
HIVEMIND — FACOM/UFU.

Implementa a resolução de funções exportadas em processos x64 remotos realizando o parsing
direto da tabela de exportação PE (Portable Executable) na memória do alvo via ReadProcessMemory,
emulando a arquitetura interna do Frida (gum_module_find_export_by_name) sem injeção de agentes.
"""

import ctypes
import ctypes.wintypes as wintypes
import os
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from Core.symbol_resolver_base import (
        SimboloResolvido,
        SymbolNotFoundError,
        SymbolResolverBase,
    )
except ImportError:
    from symbol_resolver_base import (
        SimboloResolvido,
        SymbolNotFoundError,
        SymbolResolverBase,
    )

# HIVEMIND-PE-FORWARDER-AOB-SCOPE
MAX_FORWARD_DEPTH = 8
APISET_HOST_CANDIDATES: Tuple[str, ...] = (
    "kernelbase.dll",
    "ntdll.dll",
    "ucrtbase.dll",
    "sechost.dll",
    "advapi32.dll",
)

# Direitos de acesso a processos para leitura e consulta
PROCESS_VM_READ           = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_ALL_ACCESS        = 0x001F0FFF

kernel32: Any = None
psapi: Any = None

if sys.platform == "win32":
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)

    # ========================================================================
    # Declarações Obrigatórias de Assinaturas Win32 x64 (Tipagem Estrita)
    # ========================================================================

    # --- OpenProcess ---
    kernel32.OpenProcess.argtypes = [
        wintypes.DWORD,   # dwDesiredAccess
        wintypes.BOOL,    # bInheritHandle
        wintypes.DWORD,   # dwProcessId
    ]
    kernel32.OpenProcess.restype = wintypes.HANDLE

    # --- CloseHandle ---
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    # --- ReadProcessMemory ---
    kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,                  # hProcess
        ctypes.c_void_p,                  # lpBaseAddress
        ctypes.c_void_p,                  # lpBuffer
        ctypes.c_size_t,                  # nSize
        ctypes.POINTER(ctypes.c_size_t),  # lpNumberOfBytesRead
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL

    # --- FlushInstructionCache ---
    kernel32.FlushInstructionCache.argtypes = [
        wintypes.HANDLE,  # hProcess
        ctypes.c_void_p,  # lpBaseAddress
        ctypes.c_size_t,  # dwSize
    ]
    kernel32.FlushInstructionCache.restype = wintypes.BOOL

    # --- EnumProcessModules ---
    psapi.EnumProcessModules.argtypes = [
        wintypes.HANDLE,                   # hProcess
        ctypes.POINTER(wintypes.HMODULE),  # lphModule
        wintypes.DWORD,                    # cb
        ctypes.POINTER(wintypes.DWORD),    # lpcbNeeded
    ]
    psapi.EnumProcessModules.restype = wintypes.BOOL

    # --- GetModuleFileNameExA ---
    psapi.GetModuleFileNameExA.argtypes = [
        wintypes.HANDLE,   # hProcess
        wintypes.HMODULE,  # hModule
        ctypes.c_char_p,   # lpFilename
        wintypes.DWORD,    # nSize
    ]
    psapi.GetModuleFileNameExA.restype = wintypes.DWORD


class NativeResolverWin32(SymbolResolverBase):
    """
    Resolvedor de símbolos para processos Windows x64.
    Suporta resolução direta via arquivo .pid de laboratório e parsing remoto da PE Export Table.
    """

    def __init__(self) -> None:
        if sys.platform != "win32" or kernel32 is None or psapi is None:
            raise RuntimeError("NativeResolverWin32 requer plataforma Windows x64 (win32).")

    def resolver_por_arquivo_pid(
        self, caminho_pid_file: str = "vitima_nativa.pid"
    ) -> SimboloResolvido:
        """
        Lê PID e endereço virtual gravados pelo processo laboratorial.
        Formato esperado no arquivo:
          PID=<pid>
          ADDR=<hex_addr>
        """
        if not os.path.exists(caminho_pid_file):
            raise SymbolNotFoundError(
                f"Arquivo de controle de laboratório não localizado: {caminho_pid_file}"
            )

        pid: Optional[int] = None
        addr: Optional[int] = None

        with open(caminho_pid_file, "r", encoding="utf-8") as f:
            for linha in f:
                linha = linha.strip()
                if not linha:
                    continue
                if linha.startswith("PID="):
                    pid = int(linha.split("=", 1)[1].strip())
                elif linha.startswith("ADDR="):
                    addr_str = linha.split("=", 1)[1].strip()
                    addr = int(addr_str, 16)

        if pid is None or addr is None:
            raise SymbolNotFoundError(
                f"Arquivo {caminho_pid_file} contém formato inválido. Esperado PID=... e ADDR=..."
            )

        return SimboloResolvido(
            nome_funcao="decisao_firewall",
            pid_alvo=pid,
            endereco_virtual=addr,
            tamanho_modulo=0,
            mecanismo="pid_file",
        )

    # HIVEMIND-PE-FORWARDER-AOB-SCOPE
    def _construir_catalogo_modulos(
        self, h_process: int, pid: int
    ) -> List[Tuple[int, str, str]]:
        """Enumera módulos do processo alvo retornando lista de (base, nome_base, caminho_completo)."""
        if sys.platform != "win32" or kernel32 is None or psapi is None:
            raise RuntimeError("NativeResolverWin32 requer plataforma Windows x64 (win32).")
        h_mods = (wintypes.HMODULE * 1024)()
        cb_needed = wintypes.DWORD()
        ok = psapi.EnumProcessModules(
            h_process, h_mods, ctypes.sizeof(h_mods), ctypes.byref(cb_needed)
        )
        if not ok:
            erro = ctypes.get_last_error()
            raise RuntimeError(f"EnumProcessModules falhou no PID {pid}. Código Win32: {erro}")

        total_mods = cb_needed.value // ctypes.sizeof(wintypes.HMODULE)
        catalogo: List[Tuple[int, str, str]] = []
        for i in range(total_mods):
            mod = h_mods[i]
            buf = ctypes.create_string_buffer(260)
            psapi.GetModuleFileNameExA(h_process, mod, buf, 260)
            caminho_mod = buf.value.decode("latin1", errors="ignore")
            nome_base = os.path.basename(caminho_mod).lower()
            catalogo.append((int(mod), nome_base, caminho_mod))
        return catalogo

    def _localizar_modulo_no_catalogo(
        self, catalogo: List[Tuple[int, str, str]], nome_modulo: str
    ) -> Optional[Tuple[int, str]]:
        """Busca módulo por nome exato ou substring."""
        nome_alvo = nome_modulo.strip().lower()
        # 1. Busca por nome base exato
        for base, nome_base, caminho_completo in catalogo:
            if nome_base == nome_alvo:
                return base, caminho_completo
        # 2. Busca com extensão .dll se ausente
        if not nome_alvo.endswith((".dll", ".exe")):
            nome_com_dll = f"{nome_alvo}.dll"
            for base, nome_base, caminho_completo in catalogo:
                if nome_base == nome_com_dll:
                    return base, caminho_completo
        # 3. Busca por substring no caminho completo
        for base, nome_base, caminho_completo in catalogo:
            if nome_alvo in nome_base or nome_alvo in caminho_completo.lower():
                return base, caminho_completo
        return None

    def _resolver_simbolo_interno(
        self,
        h_process: int,
        pid: int,
        catalogo_modulos: List[Tuple[int, str, str]],
        nome_modulo: str,
        nome_funcao: str,
        nome_funcao_original: str,
        profundidade: int,
        visitados: Set[Tuple[str, str]],
        cadeia_forward: List[str],
    ) -> SimboloResolvido:
        """Resolução recursiva com tratamento completo de ordinais, forwards e ApiSet."""
        if profundidade > MAX_FORWARD_DEPTH:
            raise SymbolNotFoundError(
                f"Excesso de profundidade de forward (> {MAX_FORWARD_DEPTH}) resolvendo "
                f"'{nome_modulo}!{nome_funcao}' no PID {pid}. Cadeia: {cadeia_forward}"
            )

        chave_visita = (nome_modulo.strip().lower(), nome_funcao.strip().lower())
        if chave_visita in visitados:
            raise SymbolNotFoundError(
                f"Ciclo de forward detectado para '{nome_modulo}!{nome_funcao}' no PID {pid}. "
                f"Cadeia: {cadeia_forward}"
            )
        visitados.add(chave_visita)

        res_mod = self._localizar_modulo_no_catalogo(catalogo_modulos, nome_modulo)
        if res_mod is None:
            raise SymbolNotFoundError(
                f"Módulo '{nome_modulo}' não encontrado no processo PID {pid}."
            )
        modulo_base, modulo_nome_completo = res_mod

        # 2. Lê IMAGE_DOS_HEADER (64 bytes)
        dos_hdr = (ctypes.c_char * 64)()
        lidos = ctypes.c_size_t()
        ok = kernel32.ReadProcessMemory(
            h_process, ctypes.c_void_p(modulo_base), dos_hdr, 64, ctypes.byref(lidos)
        )
        if not ok or dos_hdr[0:2] != b"MZ":
            raise SymbolNotFoundError(f"Cabeçalho DOS inválido no módulo {nome_modulo}.")

        e_lfanew = int.from_bytes(dos_hdr[0x3C:0x40], "little")

        # 3. Lê IMAGE_NT_HEADERS64 (assinatura PE + FileHeader + OptionalHeader)
        nt_hdr = (ctypes.c_char * 256)()
        ok = kernel32.ReadProcessMemory(
            h_process,
            ctypes.c_void_p(modulo_base + e_lfanew),
            nt_hdr,
            256,
            ctypes.byref(lidos),
        )
        if not ok or nt_hdr[0:4] != b"PE\x00\x00":
            raise SymbolNotFoundError(f"Cabeçalho PE inválido no módulo {nome_modulo}.")

        # Em PE32+ (x64):
        # nt_hdr[80:84] = SizeOfImage (OptionalHeader offset 56 -> 24 + 56 = 80)
        # nt_hdr[136:140] = DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress (24 + 112 = 136)
        # nt_hdr[140:144] = DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size
        size_of_image = int.from_bytes(nt_hdr[80:84], "little")
        export_rva = int.from_bytes(nt_hdr[136:140], "little")
        export_size = int.from_bytes(nt_hdr[140:144], "little")
        tamanho_modulo = size_of_image if size_of_image > 0 else export_size

        if export_rva == 0 or export_size == 0:
            raise SymbolNotFoundError(
                f"Módulo '{nome_modulo}' não possui IMAGE_EXPORT_DIRECTORY (sem exports)."
            )

        # 4. Lê IMAGE_EXPORT_DIRECTORY (40 bytes)
        exp_dir = (ctypes.c_char * 40)()
        ok = kernel32.ReadProcessMemory(
            h_process,
            ctypes.c_void_p(modulo_base + export_rva),
            exp_dir,
            40,
            ctypes.byref(lidos),
        )
        if not ok:
            raise SymbolNotFoundError("Falha ao ler IMAGE_EXPORT_DIRECTORY remoto.")

        export_base = int.from_bytes(exp_dir[16:20], "little")
        num_functions = int.from_bytes(exp_dir[20:24], "little")
        num_names = int.from_bytes(exp_dir[24:28], "little")
        rva_functions = int.from_bytes(exp_dir[28:32], "little")
        rva_names = int.from_bytes(exp_dir[32:36], "little")
        rva_ordinals = int.from_bytes(exp_dir[36:40], "little")

        if num_functions <= 0 or num_functions > 1_000_000 or num_names > 1_000_000:
            raise SymbolNotFoundError(
                f"Tabela de exportação fora dos limites seguros em '{nome_modulo}' "
                f"(functions={num_functions}, names={num_names})."
            )

        funcs_raw = (ctypes.c_char * (num_functions * 4))()
        ok = kernel32.ReadProcessMemory(
            h_process,
            ctypes.c_void_p(modulo_base + rva_functions),
            funcs_raw,
            num_functions * 4,
            ctypes.byref(lidos),
        )
        if not ok:
            raise SymbolNotFoundError(f"Falha ao ler AddressOfFunctions remoto em '{nome_modulo}'.")

        func_rva: Optional[int] = None

        # 5. Busca por ordinal (#<numero>) ou por nome
        nome_funcao_atual = nome_funcao.strip()
        if nome_funcao_atual.startswith("#") and nome_funcao_atual[1:].isdigit():
            ordinal_num = int(nome_funcao_atual[1:])
            ordinal_idx = ordinal_num - export_base
            if not (0 <= ordinal_idx < num_functions):
                raise SymbolNotFoundError(
                    f"Ordinal {ordinal_num} fora dos limites ({export_base}..{export_base + num_functions - 1}) "
                    f"em '{nome_modulo}' (PID {pid})."
                )
            func_rva = int.from_bytes(
                funcs_raw[ordinal_idx * 4 : (ordinal_idx + 1) * 4], "little"
            )
        else:
            if num_names == 0:
                raise SymbolNotFoundError(
                    f"Módulo '{nome_modulo}' não possui nomes exportados (AddressOfNames vazio)."
                )
            names_raw = (ctypes.c_char * (num_names * 4))()
            ok = kernel32.ReadProcessMemory(
                h_process,
                ctypes.c_void_p(modulo_base + rva_names),
                names_raw,
                num_names * 4,
                ctypes.byref(lidos),
            )
            if not ok:
                raise SymbolNotFoundError(f"Falha ao ler AddressOfNames remoto em '{nome_modulo}'.")

            ords_raw = (ctypes.c_char * (num_names * 2))()
            ok = kernel32.ReadProcessMemory(
                h_process,
                ctypes.c_void_p(modulo_base + rva_ordinals),
                ords_raw,
                num_names * 2,
                ctypes.byref(lidos),
            )
            if not ok:
                raise SymbolNotFoundError(f"Falha ao ler AddressOfNameOrdinals remoto em '{nome_modulo}'.")

            for idx in range(num_names):
                name_rva = int.from_bytes(names_raw[idx * 4 : (idx + 1) * 4], "little")
                s_buf = (ctypes.c_char * 128)()
                ok_nome = kernel32.ReadProcessMemory(
                    h_process,
                    ctypes.c_void_p(modulo_base + name_rva),
                    s_buf,
                    128,
                    ctypes.byref(lidos),
                )
                if not ok_nome:
                    continue
                nome_lido = s_buf.value.split(b"\x00")[0].decode("latin1", errors="ignore")

                if nome_lido == nome_funcao_atual:
                    ordinal = int.from_bytes(ords_raw[idx * 2 : (idx + 1) * 2], "little")
                    if not (0 <= ordinal < num_functions):
                        raise SymbolNotFoundError(
                            f"Ordinal {ordinal} inválido para símbolo '{nome_funcao}' em '{nome_modulo}'."
                        )
                    func_rva = int.from_bytes(
                        funcs_raw[ordinal * 4 : (ordinal + 1) * 4], "little"
                    )
                    break

        if func_rva is None or func_rva == 0:
            raise SymbolNotFoundError(
                f"Símbolo '{nome_funcao}' não encontrado nos exports de '{nome_modulo}' (PID {pid})."
            )

        # 6. Detecção Matemática de Forwarded Export
        # export_rva <= func_rva < export_rva + export_size
        if export_rva <= func_rva < (export_rva + export_size):
            s_fwd = (ctypes.c_char * 128)()
            ok_fwd = kernel32.ReadProcessMemory(
                h_process,
                ctypes.c_void_p(modulo_base + func_rva),
                s_fwd,
                128,
                ctypes.byref(lidos),
            )
            if not ok_fwd:
                raise SymbolNotFoundError(
                    f"Falha ao ler forwarded export em '{nome_modulo}!{nome_funcao}'."
                )
            forward_str = s_fwd.value.split(b"\x00")[0].decode("latin1", errors="ignore").strip()
            if "." not in forward_str:
                raise SymbolNotFoundError(
                    f"Forwarded export string inválida '{forward_str}' em '{nome_modulo}!{nome_funcao}'."
                )

            mod_alvo_raw, sim_alvo_raw = forward_str.rsplit(".", 1)
            mod_alvo_raw = mod_alvo_raw.strip()
            sim_alvo_raw = sim_alvo_raw.strip()
            if not mod_alvo_raw or not sim_alvo_raw:
                raise SymbolNotFoundError(
                    f"Forwarded export string malformada '{forward_str}' em '{nome_modulo}!{nome_funcao}'."
                )

            cadeia_forward.append(forward_str)

            # Caso 6A: Resolução de Contratos Virtuais ApiSet (api-ms-win-* ou ext-ms-win-*)
            if mod_alvo_raw.lower().startswith(("api-ms-win-", "ext-ms-win-")):
                modulo_atual_base = os.path.basename(modulo_nome_completo).lower()
                hosts_tentados: List[str] = []
                for cand in APISET_HOST_CANDIDATES:
                    if modulo_atual_base == cand.lower():
                        continue
                    hosts_tentados.append(cand)
                    try:
                        sim_resolvido = self._resolver_simbolo_interno(
                            h_process=h_process,
                            pid=pid,
                            catalogo_modulos=catalogo_modulos,
                            nome_modulo=cand,
                            nome_funcao=sim_alvo_raw,
                            nome_funcao_original=nome_funcao_original,
                            profundidade=profundidade + 1,
                            visitados=set(visitados),
                            cadeia_forward=cadeia_forward,
                        )
                        return SimboloResolvido(
                            nome_funcao=nome_funcao_original,
                            pid_alvo=pid,
                            endereco_virtual=sim_resolvido.endereco_virtual,
                            tamanho_modulo=sim_resolvido.tamanho_modulo,
                            mecanismo="pe_export",
                        )
                    except SymbolNotFoundError:
                        continue

                raise SymbolNotFoundError(
                    f"Contrato ApiSet '{forward_str}' (originado em '{nome_modulo}!{nome_funcao}') "
                    f"não pôde ser resolvido em nenhum dos hosts candidatos {hosts_tentados} (PID {pid})."
                )

            # Caso 6B: Forward direto para DLL real (<modulo>.<simbolo>)
            mod_alvo_norm = mod_alvo_raw
            if not mod_alvo_norm.lower().endswith((".dll", ".exe")):
                mod_alvo_norm = f"{mod_alvo_norm}.dll"

            sim_resolvido = self._resolver_simbolo_interno(
                h_process=h_process,
                pid=pid,
                catalogo_modulos=catalogo_modulos,
                nome_modulo=mod_alvo_norm,
                nome_funcao=sim_alvo_raw,
                nome_funcao_original=nome_funcao_original,
                profundidade=profundidade + 1,
                visitados=set(visitados),
                cadeia_forward=cadeia_forward,
            )
            return SimboloResolvido(
                nome_funcao=nome_funcao_original,
                pid_alvo=pid,
                endereco_virtual=sim_resolvido.endereco_virtual,
                tamanho_modulo=sim_resolvido.tamanho_modulo,
                mecanismo="pe_export",
            )

        # 7. Export regular (func_rva aponta para código executável)
        va_absoluto = modulo_base + func_rva
        return SimboloResolvido(
            nome_funcao=nome_funcao_original,
            pid_alvo=pid,
            endereco_virtual=va_absoluto,
            tamanho_modulo=tamanho_modulo,
            mecanismo="pe_export",
        )

    def resolver_por_nome(
        self, pid: int, nome_modulo: str, nome_funcao: str
    ) -> SimboloResolvido:
        """
        Realiza o parsing da PE Export Table do processo remoto via ReadProcessMemory,
        idêntico à mecânica do Frida/GumInterceptor, com suporte recursivo a forwarded
        exports, ordinais e Windows ApiSet Schema.
        """
        if sys.platform != "win32" or kernel32 is None or psapi is None:
            raise RuntimeError("NativeResolverWin32 requer plataforma Windows x64 (win32).")
        h_process = kernel32.OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
        )
        if not h_process:
            erro = ctypes.get_last_error()
            raise RuntimeError(f"OpenProcess falhou para o PID {pid}. Código Win32: {erro}")

        try:
            catalogo = self._construir_catalogo_modulos(h_process, pid)
            cadeia: List[str] = []
            visitados: Set[Tuple[str, str]] = set()
            return self._resolver_simbolo_interno(
                h_process=h_process,
                pid=pid,
                catalogo_modulos=catalogo,
                nome_modulo=nome_modulo,
                nome_funcao=nome_funcao,
                nome_funcao_original=nome_funcao,
                profundidade=0,
                visitados=visitados,
                cadeia_forward=cadeia,
            )
        finally:
            kernel32.CloseHandle(h_process)

    def ler_cadeia_forward(
        self, pid: int, nome_modulo: str, nome_funcao: str
    ) -> List[str]:
        """
        Método diagnóstico público que rastreia e retorna a cadeia completa de resolução:
        [ "modulo_origem!simbolo", "forward_str_1", ..., "modulo_destino!simbolo_final" ].
        """
        if sys.platform != "win32" or kernel32 is None or psapi is None:
            raise RuntimeError("NativeResolverWin32 requer plataforma Windows x64 (win32).")
        h_process = kernel32.OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid
        )
        if not h_process:
            erro = ctypes.get_last_error()
            raise RuntimeError(f"OpenProcess falhou para o PID {pid}. Código Win32: {erro}")

        try:
            catalogo = self._construir_catalogo_modulos(h_process, pid)
            cadeia_forward: List[str] = []
            visitados: Set[Tuple[str, str]] = set()
            simbolo_final = self._resolver_simbolo_interno(
                h_process=h_process,
                pid=pid,
                catalogo_modulos=catalogo,
                nome_modulo=nome_modulo,
                nome_funcao=nome_funcao,
                nome_funcao_original=nome_funcao,
                profundidade=0,
                visitados=visitados,
                cadeia_forward=cadeia_forward,
            )
            # Monta lista diagnóstica completa
            resultado = [f"{nome_modulo}!{nome_funcao}"]
            resultado.extend(cadeia_forward)
            # Se houve forward, localiza onde o endereço final reside para enriquecer o diagnóstico
            if cadeia_forward:
                mod_final_nome = "desconhecido"
                for base, nome_base, _ in catalogo:
                    if base <= simbolo_final.endereco_virtual < base + simbolo_final.tamanho_modulo:
                        mod_final_nome = nome_base
                        break
                resultado.append(f"{mod_final_nome}!{simbolo_final.nome_funcao}")
            return resultado
        finally:
            kernel32.CloseHandle(h_process)
