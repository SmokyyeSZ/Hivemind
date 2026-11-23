"""
pattern_scanner_win32.py — Resolvedor de Símbolos por Assinatura AOB (IDA-style) em Win32 x64.
HIVEMIND — FACOM/UFU (Degrau 3C).

Implementa varredura de regiões executáveis de memória via VirtualQueryEx e ReadProcessMemory
em chunks de 64 KB com overlap explícito e pré-filtragem por byte âncora.
"""

from contextlib import contextmanager
import ctypes
import ctypes.wintypes as wintypes
from dataclasses import dataclass
import logging
import os
import sys
import time
from typing import Any, Iterator, Optional, Tuple

from Core.symbol_resolver_base import (
    SimboloResolvido,
    SymbolNotFoundError,
    SymbolResolverBase,
)

logger = logging.getLogger(__name__)

# --- Constantes de Estado, Proteção e Acesso Win32 (winnt.h) ---
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_FREE = 0x10000

PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80

EXECUTE_PROTECTIONS = {
    PAGE_EXECUTE,
    PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY,
}

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400

CHUNK_SIZE = 0x10000       # 64 KB por leitura inter-processo
MAX_PATTERN_LEN = 256      # Tamanho máximo suportado de assinatura AOB


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    """
    Espelho exato da estrutura MEMORY_BASIC_INFORMATION do Windows x64 (48 bytes).
    Usa c_ulonglong para campos ponteiro de 64 bits e padding DWORD explícito.
    """

    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong),        # 8 bytes (offset 0)
        ("AllocationBase", ctypes.c_ulonglong),     # 8 bytes (offset 8)
        ("AllocationProtect", wintypes.DWORD),      # 4 bytes (offset 16)
        ("_padding1", wintypes.DWORD),              # 4 bytes (offset 20 - alinhamento)
        ("RegionSize", ctypes.c_size_t),            # 8 bytes (offset 24)
        ("State", wintypes.DWORD),                  # 4 bytes (offset 32)
        ("Protect", wintypes.DWORD),                # 4 bytes (offset 36)
        ("Type", wintypes.DWORD),                   # 4 bytes (offset 40)
        ("_padding2", wintypes.DWORD),              # 4 bytes (offset 44 - alinhamento)
    ]


def _verificar_layout_mbi() -> None:
    """Valida em runtime que MEMORY_BASIC_INFORMATION tem exatamente 48 bytes em x64."""
    tamanho = ctypes.sizeof(MEMORY_BASIC_INFORMATION)
    if tamanho != 48:
        raise RuntimeError(
            f"Layout inválido de MEMORY_BASIC_INFORMATION em x64: sizeof={tamanho} bytes "
            f"(esperado 48 bytes). Verifique alinhamento de PVOID/SIZE_T e campos de padding."
        )


if sys.platform == "win32":
    _verificar_layout_mbi()
    assert ctypes.sizeof(MEMORY_BASIC_INFORMATION) == 48


class SYSTEM_INFO(ctypes.Structure):
    """Espelho x64 da estrutura SYSTEM_INFO (sysinfoapi.h)."""

    _fields_ = [
        ("wProcessorArchitecture", wintypes.WORD),
        ("wReserved", wintypes.WORD),
        ("dwPageSize", wintypes.DWORD),
        ("lpMinimumApplicationAddress", ctypes.c_ulonglong),
        ("lpMaximumApplicationAddress", ctypes.c_ulonglong),
        ("dwActiveProcessorMask", ctypes.c_ulonglong),
        ("dwNumberOfProcessors", wintypes.DWORD),
        ("dwProcessorType", wintypes.DWORD),
        ("dwAllocationGranularity", wintypes.DWORD),
        ("wProcessorLevel", wintypes.WORD),
        ("wProcessorRevision", wintypes.WORD),
    ]


# --- Declaração Explícita das APIs Win32 ---
kernel32: Any = None
psapi: Any = None

if sys.platform == "win32":
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)

    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE

    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,
        ctypes.c_ulonglong,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL

    kernel32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_ulonglong,
        ctypes.POINTER(MEMORY_BASIC_INFORMATION),
        ctypes.c_size_t,
    ]
    kernel32.VirtualQueryEx.restype = ctypes.c_size_t

    kernel32.GetSystemInfo.argtypes = [ctypes.POINTER(SYSTEM_INFO)]
    kernel32.GetSystemInfo.restype = None

    # HIVEMIND-PE-FORWARDER-AOB-SCOPE: Tipagem estrita 64-bit para EnumProcessModules e GetModuleFileNameExA
    psapi.EnumProcessModules.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.HMODULE),
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    psapi.EnumProcessModules.restype = wintypes.BOOL

    psapi.GetModuleFileNameExA.argtypes = [
        wintypes.HANDLE,
        wintypes.HMODULE,
        ctypes.c_char_p,
        wintypes.DWORD,
    ]
    psapi.GetModuleFileNameExA.restype = wintypes.DWORD


class AmbiguousPatternError(Exception):
    """
    Lançada quando o padrão AOB encontra múltiplas ocorrências na memória executável.
    Inclui a lista completa de endereços virtuais encontrados para diagnóstico.
    """

    def __init__(self, enderecos: list[int], padrao_ida: str = "") -> None:
        self.enderecos = list(enderecos)
        self.padrao_ida = padrao_ida
        lista_hex = ", ".join(hex(addr) for addr in self.enderecos)
        detalhe_padrao = f" para o padrão '{padrao_ida}'" if padrao_ida else ""
        super().__init__(
            f"Padrão ambíguo{detalhe_padrao}: {len(self.enderecos)} ocorrências "
            f"encontradas em [{lista_hex}]. Refine a assinatura para unicidade."
        )


class IDAPatternParser:
    """
    Converte strings de assinatura IDA-style em listas de bytes esperados e wildcards.
    Exemplo: "55 48 89 E5 ?? C3" -> [0x55, 0x48, 0x89, 0xE5, None, 0xC3].
    """

    def parse(self, pattern_str: str) -> list[Optional[int]]:
        """
        Faz o parsing de uma string hexadecimal IDA-style com suporte a '?' e '??'.
        Lança ValueError se o padrão for vazio, exceder MAX_PATTERN_LEN ou contiver token inválido.
        """
        if not isinstance(pattern_str, str) or not pattern_str.strip():
            raise ValueError("Padrão IDA não pode ser vazio.")

        tokens = pattern_str.strip().split()
        if len(tokens) > MAX_PATTERN_LEN:
            raise ValueError(
                f"Padrão IDA excede o limite de {MAX_PATTERN_LEN} bytes "
                f"(recebido: {len(tokens)} tokens)."
            )

        resultado: list[Optional[int]] = []
        for token in tokens:
            if token in ("?", "??"):
                resultado.append(None)
                continue

            if len(token) not in (1, 2):
                raise ValueError(
                    f"Token IDA inválido '{token}': esperado byte hex (2 dígitos) ou '?'/'??'."
                )
            try:
                valor = int(token, 16)
            except ValueError as exc:
                raise ValueError(
                    f"Token hexadecimal inválido no padrão IDA: '{token}'."
                ) from exc

            if not (0 <= valor <= 0xFF):
                raise ValueError(f"Byte fora da faixa 0x00..0xFF: '{token}'.")
            resultado.append(valor)

        return resultado

    def encontrar_ancora(
        self, pattern: list[Optional[int]]
    ) -> tuple[int, int]:
        """
        Retorna (posicao_ancora, byte_ancora) para o primeiro byte literal (não-None).
        Lança ValueError se o padrão estiver vazio ou for composto apenas por wildcards.
        """
        if not pattern:
            raise ValueError("Não é possível localizar âncora em padrão vazio.")

        for indice, byte_val in enumerate(pattern):
            if byte_val is not None:
                return indice, byte_val

        raise ValueError(
            "Padrão inválido: composto exclusivamente por wildcards (nenhum byte âncora)."
        )


class PatternMatcher:
    """
    Executa correspondência de padrões AOB em buffers de bytes usando pré-filtro por âncora.
    """

    def match_em_offset(
        self,
        buffer: bytes,
        offset: int,
        pattern: list[Optional[int]],
    ) -> bool:
        """
        Retorna True se o padrão completo coincide com buffer[offset:offset+len(pattern)].
        Wildcards (None) aceitam qualquer valor de byte na respectiva posição.
        """
        pat_len = len(pattern)
        if pat_len == 0 or offset < 0 or offset + pat_len > len(buffer):
            return False

        for idx, esperado in enumerate(pattern):
            if esperado is not None and buffer[offset + idx] != esperado:
                return False
        return True

    def varrer_buffer(
        self,
        buffer: bytes,
        pattern: list[Optional[int]],
        ancora_pos: int,
        ancora_byte: int,
        base_addr: int,
        overlap_offset: int = 0,
    ) -> list[int]:
        """
        Encontra todas as ocorrências do padrão em 'buffer' usando 'bytes.find' na âncora.
        - base_addr: endereço virtual correspondente a buffer[0] no processo alvo.
        - overlap_offset: quantidade de bytes de sobreposição do chunk anterior no início de buffer.
          Ocorrências inteiramente contidas nos primeiros 'overlap_offset' bytes são ignoradas
          para evitar duplicatas, preservando ocorrências que cruzam a fronteira.
        """
        pat_len = len(pattern)
        buf_len = len(buffer)
        if pat_len == 0 or buf_len < pat_len:
            return []
        if not (0 <= ancora_pos < pat_len):
            raise ValueError(
                f"Posição de âncora inválida ({ancora_pos}) para padrão de tamanho {pat_len}."
            )

        # Início mínimo: pelo menos 1 byte da ocorrência precisa estar após overlap_offset
        min_start = max(0, overlap_offset - pat_len + 1) if overlap_offset > 0 else 0
        max_start = buf_len - pat_len
        if min_start > max_start:
            return []

        restricoes = [
            (idx, val) for idx, val in enumerate(pattern) if val is not None
        ]

        resultados: list[int] = []
        search_pos = min_start + ancora_pos
        end_anchor_pos = max_start + ancora_pos + 1

        while search_pos < end_anchor_pos:
            found_anchor = buffer.find(ancora_byte, search_pos, end_anchor_pos)
            if found_anchor == -1:
                break

            offset = found_anchor - ancora_pos
            if all(buffer[offset + idx] == esperado for idx, esperado in restricoes):
                resultados.append(base_addr + offset)

            search_pos = found_anchor + 1

        return resultados


@dataclass(frozen=True)
class TelemetriaScan:
    """Métricas reais coletadas durante uma varredura inter-processo."""

    pid: int
    regioes_varridas: int
    bytes_lidos: int
    tempo_segundos: float
    padrao_ida: str
    enderecos_encontrados: tuple[int, ...]


class PatternScannerWin32(SymbolResolverBase):
    """
    Resolvedor de símbolos via varredura de assinatura de bytes (IDA-style AOB)
    em regiões executáveis de processos Windows x64.
    """

    def __init__(
        self,
        parser: Optional[IDAPatternParser] = None,
        matcher: Optional[PatternMatcher] = None,
    ) -> None:
        if sys.platform != "win32" or kernel32 is None or psapi is None:
            raise RuntimeError("PatternScannerWin32 requer plataforma Windows x64 (win32).")
        self.parser = parser or IDAPatternParser()
        self.matcher = matcher or PatternMatcher()
        self.ultima_telemetria: Optional[TelemetriaScan] = None

    @contextmanager
    def _abrir_processo(self, pid: int) -> Iterator[int]:
        """Gerenciador RAII para handle Win32 com permissões mínimas de leitura/consulta."""
        if sys.platform != "win32" or kernel32 is None:
            raise RuntimeError("PatternScannerWin32 requer plataforma Windows x64 (win32).")
        h_proc = kernel32.OpenProcess(
            PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
            False,
            pid,
        )
        if not h_proc:
            err = ctypes.get_last_error()
            raise SymbolNotFoundError(
                f"Não foi possível abrir processo PID {pid} via OpenProcess "
                f"(WinError {err})."
            )
        try:
            yield h_proc
        finally:
            kernel32.CloseHandle(h_proc)

    # HIVEMIND-PE-FORWARDER-AOB-SCOPE
    def _obter_intervalo_modulo(
        self, h_proc: int, modulo_hint: str
    ) -> Optional[Tuple[int, int]]:
        """
        Localiza o módulo em h_proc via EnumProcessModules + GetModuleFileNameExA
        e lê size_of_image (nt_hdr[80:84]), retornando (modulo_base, size_of_image).
        """
        if not modulo_hint or not modulo_hint.strip():
            return None

        h_mods = (wintypes.HMODULE * 1024)()
        cb_needed = wintypes.DWORD()
        ok = psapi.EnumProcessModules(
            h_proc, h_mods, ctypes.sizeof(h_mods), ctypes.byref(cb_needed)
        )
        if not ok:
            return None

        total_mods = cb_needed.value // ctypes.sizeof(wintypes.HMODULE)
        nome_alvo = modulo_hint.strip().lower()
        modulo_base: Optional[int] = None

        for i in range(total_mods):
            mod = h_mods[i]
            buf = ctypes.create_string_buffer(260)
            psapi.GetModuleFileNameExA(h_proc, mod, buf, 260)
            caminho_mod = buf.value.decode("latin1", errors="ignore")
            nome_base = os.path.basename(caminho_mod).lower()

            if (
                nome_base == nome_alvo
                or (not nome_alvo.endswith((".dll", ".exe")) and nome_base == f"{nome_alvo}.dll")
                or nome_alvo in nome_base
                or nome_alvo in caminho_mod.lower()
            ):
                modulo_base = int(mod)
                break

        if modulo_base is None:
            return None

        # Lê IMAGE_DOS_HEADER (64 bytes)
        dos_hdr = (ctypes.c_char * 64)()
        lidos = ctypes.c_size_t()
        ok = kernel32.ReadProcessMemory(
            h_proc, ctypes.c_ulonglong(modulo_base), dos_hdr, 64, ctypes.byref(lidos)
        )
        if not ok or dos_hdr[0:2] != b"MZ":
            return None

        e_lfanew = int.from_bytes(dos_hdr[0x3C:0x40], "little")

        # Lê IMAGE_NT_HEADERS64 (256 bytes)
        nt_hdr = (ctypes.c_char * 256)()
        ok = kernel32.ReadProcessMemory(
            h_proc,
            ctypes.c_ulonglong(modulo_base + e_lfanew),
            nt_hdr,
            256,
            ctypes.byref(lidos),
        )
        if not ok or nt_hdr[0:4] != b"PE\x00\x00":
            return None

        size_of_image = int.from_bytes(nt_hdr[80:84], "little")
        if size_of_image > 0:
            return modulo_base, size_of_image
        return None

    def _enumerar_regioes_executaveis(
        self,
        h_proc: int,
        intervalo_modulo: Optional[Tuple[int, int]] = None,
    ) -> list[tuple[int, int]]:
        """
        Percorre o espaço de endereçamento user-mode x64 via VirtualQueryEx e
        retorna lista de (BaseAddress, RegionSize) para regiões MEM_COMMIT executáveis.
        Se intervalo_modulo estiver presente, filtra regiões pertencentes a [mod_base, mod_base + mod_size).
        """
        if sys.platform != "win32" or kernel32 is None:
            raise RuntimeError("PatternScannerWin32 requer plataforma Windows x64 (win32).")
        _verificar_layout_mbi()

        sys_info = SYSTEM_INFO()
        kernel32.GetSystemInfo(ctypes.byref(sys_info))
        addr = int(sys_info.lpMinimumApplicationAddress)
        max_addr = int(sys_info.lpMaximumApplicationAddress) or 0x7FFFFFFFFFFF

        regioes: list[tuple[int, int]] = []
        mbi = MEMORY_BASIC_INFORMATION()
        mbi_size = ctypes.sizeof(MEMORY_BASIC_INFORMATION)

        mod_base = 0
        mod_end = 0
        if intervalo_modulo is not None:
            mod_base, mod_size = intervalo_modulo
            mod_end = mod_base + mod_size

        while addr < max_addr:
            ret = kernel32.VirtualQueryEx(h_proc, addr, ctypes.byref(mbi), mbi_size)
            if ret == 0:
                break

            base_reg = int(mbi.BaseAddress)
            tam_reg = int(mbi.RegionSize)
            if (
                mbi.State == MEM_COMMIT
                and mbi.Protect in EXECUTE_PROTECTIONS
                and tam_reg > 0
            ):
                if intervalo_modulo is not None:
                    if (mod_base <= base_reg < mod_end) or (int(mbi.AllocationBase) == mod_base):
                        regioes.append((base_reg, tam_reg))
                else:
                    regioes.append((base_reg, tam_reg))

            proximo = base_reg + tam_reg
            if proximo <= addr:
                break
            addr = proximo

        return regioes

    def _varrer_regiao_interna(
        self,
        h_proc: int,
        base_addr: int,
        region_size: int,
        pattern: list[Optional[int]],
        ancora_pos: int,
        ancora_byte: int,
    ) -> tuple[list[int], int]:
        """
        Varre uma única região de memória em chunks de CHUNK_SIZE com overlap
        de len(pattern) bytes e retorna (enderecos_encontrados, bytes_lidos).
        """
        pat_len = len(pattern)
        if pat_len == 0 or region_size < pat_len:
            return [], 0

        encontrados: list[int] = []
        bytes_lidos_total = 0
        overlap_tail = b""
        cursor = base_addr
        region_end = base_addr + region_size
        bytes_read = ctypes.c_size_t(0)

        while cursor < region_end:
            to_read = min(CHUNK_SIZE, region_end - cursor)
            buf = ctypes.create_string_buffer(to_read)
            ok = kernel32.ReadProcessMemory(
                h_proc,
                cursor,
                buf,
                to_read,
                ctypes.byref(bytes_read),
            )
            lido = int(bytes_read.value)
            if not ok or lido == 0:
                overlap_tail = b""
                cursor += to_read
                continue

            bytes_lidos_total += lido
            chunk_atual = buf.raw[:lido]

            overlap_len = len(overlap_tail)
            combined = overlap_tail + chunk_atual if overlap_len > 0 else chunk_atual
            buffer_base_addr = cursor - overlap_len

            hits = self.matcher.varrer_buffer(
                buffer=combined,
                pattern=pattern,
                ancora_pos=ancora_pos,
                ancora_byte=ancora_byte,
                base_addr=buffer_base_addr,
                overlap_offset=overlap_len,
            )
            encontrados.extend(hits)

            overlap_tail = combined[-pat_len:] if len(combined) >= pat_len else combined
            cursor += lido

        return encontrados, bytes_lidos_total

    def _varrer_regiao(
        self,
        h_proc: int,
        base_addr: int,
        region_size: int,
        pattern: list[Optional[int]],
        ancora_pos: int,
        ancora_byte: int,
    ) -> list[int]:
        """
        Lê a região em chunks de CHUNK_SIZE com overlap de len(pattern) bytes
        e retorna todos os endereços onde o padrão foi encontrado.
        """
        encontrados, _ = self._varrer_regiao_interna(
            h_proc=h_proc,
            base_addr=base_addr,
            region_size=region_size,
            pattern=pattern,
            ancora_pos=ancora_pos,
            ancora_byte=ancora_byte,
        )
        return encontrados

    # HIVEMIND-PE-FORWARDER-AOB-SCOPE
    def resolver_por_assinatura(
        self,
        pid: int,
        padrao_ida: str,
        nome_funcao: str = "func_desconhecida",
        modulo_hint: str = "",
        escopo_estrito_modulo: bool = False,
    ) -> SimboloResolvido:
        """
        Localiza a função no processo PID varrendo regiões executáveis com o padrão IDA.
        Se modulo_hint for fornecido, restringe ou prioriza as regiões executáveis do módulo.
        Retorna SimboloResolvido com mecanismo='pattern_scan'.
        Lança SymbolNotFoundError se nenhuma ocorrência for encontrada.
        Lança AmbiguousPatternError se mais de uma ocorrência for encontrada.
        """
        pattern = self.parser.parse(padrao_ida)
        ancora_pos, ancora_byte = self.parser.encontrar_ancora(pattern)

        inicio = time.perf_counter()
        ocorrencias_com_regiao: list[tuple[int, int]] = []
        total_bytes_lidos = 0
        total_regioes = 0

        with self._abrir_processo(pid) as h_proc:
            intervalo: Optional[Tuple[int, int]] = None
            if modulo_hint.strip():
                intervalo = self._obter_intervalo_modulo(h_proc, modulo_hint)
                if intervalo is None and escopo_estrito_modulo:
                    raise SymbolNotFoundError(
                        f"Módulo '{modulo_hint}' não localizado no PID {pid} para varredura restrita."
                    )

            if intervalo is not None:
                # 1. Varrer primeiro as regiões executáveis do módulo alvo
                regioes_mod = self._enumerar_regioes_executaveis(h_proc, intervalo_modulo=intervalo)
                total_regioes = len(regioes_mod)
                for base_reg, tam_reg in regioes_mod:
                    hits, lidos = self._varrer_regiao_interna(
                        h_proc=h_proc,
                        base_addr=base_reg,
                        region_size=tam_reg,
                        pattern=pattern,
                        ancora_pos=ancora_pos,
                        ancora_byte=ancora_byte,
                    )
                    total_bytes_lidos += lidos
                    for addr in hits:
                        ocorrencias_com_regiao.append((addr, tam_reg))

                # Se encontrou ocorrências no módulo ou se escopo é estrito, finaliza a busca aqui
                if len(ocorrencias_com_regiao) >= 1 or escopo_estrito_modulo:
                    pass
                else:
                    # Fallback: varre o restante das regiões executáveis do processo
                    todas_regioes = self._enumerar_regioes_executaveis(h_proc)
                    regioes_restantes = [
                        r for r in todas_regioes if r not in regioes_mod
                    ]
                    total_regioes += len(regioes_restantes)
                    for base_reg, tam_reg in regioes_restantes:
                        hits, lidos = self._varrer_regiao_interna(
                            h_proc=h_proc,
                            base_addr=base_reg,
                            region_size=tam_reg,
                            pattern=pattern,
                            ancora_pos=ancora_pos,
                            ancora_byte=ancora_byte,
                        )
                        total_bytes_lidos += lidos
                        for addr in hits:
                            ocorrencias_com_regiao.append((addr, tam_reg))
            else:
                # Varredura completa em todas as regiões executáveis do processo
                regioes = self._enumerar_regioes_executaveis(h_proc)
                total_regioes = len(regioes)
                for base_reg, tam_reg in regioes:
                    hits, lidos = self._varrer_regiao_interna(
                        h_proc=h_proc,
                        base_addr=base_reg,
                        region_size=tam_reg,
                        pattern=pattern,
                        ancora_pos=ancora_pos,
                        ancora_byte=ancora_byte,
                    )
                    total_bytes_lidos += lidos
                    for addr in hits:
                        ocorrencias_com_regiao.append((addr, tam_reg))

        elapsed = time.perf_counter() - inicio
        enderecos = [addr for addr, _ in ocorrencias_com_regiao]

        self.ultima_telemetria = TelemetriaScan(
            pid=pid,
            regioes_varridas=total_regioes,
            bytes_lidos=total_bytes_lidos,
            tempo_segundos=elapsed,
            padrao_ida=padrao_ida,
            enderecos_encontrados=tuple(enderecos),
        )

        logger.info(
            "PatternScannerWin32: PID=%d (%s) | regiões_varridas=%d | bytes_lidos=%d (%.2f MB) | tempo=%.4fs | ocorrências=%d",
            pid,
            modulo_hint or "escopo=processo",
            total_regioes,
            total_bytes_lidos,
            total_bytes_lidos / (1024 * 1024),
            elapsed,
            len(enderecos),
        )

        if len(enderecos) == 0:
            raise SymbolNotFoundError(
                f"Assinatura '{padrao_ida}' para '{nome_funcao}' não encontrada no PID {pid} "
                f"({total_regioes} regiões executáveis, {total_bytes_lidos} bytes varridos)."
            )

        if len(enderecos) > 1:
            raise AmbiguousPatternError(enderecos, padrao_ida=padrao_ida)

        endereco_unico, tam_regiao = ocorrencias_com_regiao[0]
        return SimboloResolvido(
            nome_funcao=nome_funcao,
            pid_alvo=pid,
            endereco_virtual=endereco_unico,
            tamanho_modulo=tam_regiao,
            mecanismo="pattern_scan",
        )

    def resolver_por_nome(
        self, pid: int, nome_modulo: str, nome_funcao: str
    ) -> SimboloResolvido:
        """
        Implementação obrigatória de SymbolResolverBase.
        Sem catálogo de assinaturas embutido: lança SymbolNotFoundError
        instruindo o uso de resolver_por_assinatura() ou HivemindResolver.
        """
        raise SymbolNotFoundError(
            f"PatternScannerWin32 não resolve '{nome_funcao}' em '{nome_modulo}' apenas por nome "
            f"sem assinatura AOB. Utilize resolver_por_assinatura(pid, padrao_ida, nome_funcao) "
            f"ou HivemindResolver."
        )

    def resolver_por_arquivo_pid(
        self, caminho_pid_file: str
    ) -> SimboloResolvido:
        """
        Não aplicável ao PatternScannerWin32; varreduras AOB não consomem arquivos .pid.
        """
        raise NotImplementedError(
            "PatternScannerWin32 não suporta resolução via arquivo .pid; "
            "utilize PidFileResolver/NativeResolverWin32 ou HivemindResolver."
        )



