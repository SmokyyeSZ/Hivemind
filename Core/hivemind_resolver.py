"""
hivemind_resolver.py — Orquestrador em Cascata dos Mecanismos de Resolução de Símbolos.
HIVEMIND — FACOM/UFU (Degrau 3C).

Unifica a tríade de SymbolResolverBase (.pid -> PE Export Table -> Pattern Scan AOB)
permitindo que AssimiladorNativo localize alvos com ou sem tabela de exportação.
"""

from dataclasses import dataclass, field
import logging
from typing import Optional

from Core.native_resolver_win32 import NativeResolverWin32
from Core.pattern_scanner_win32 import (
    AmbiguousPatternError,
    PatternScannerWin32,
)
from Core.symbol_resolver_base import (
    SimboloResolvido,
    SymbolNotFoundError,
    SymbolResolverBase,
)

logger = logging.getLogger(__name__)

# Assinatura observada em vitima_sem_simbolos.exe compilado com MSVC x64 (/Od /Oy-):
# 0x00: 48 8D 05 ?? ?? ?? ??   lea rax, [rip+disp32]  ("BLOQUEADO")
# 0x07: C3                     ret
# 0x08: CC CC CC CC CC CC CC CC alinhamento 16B entre funções
# 0x10: 48 83 EC 38 FF 15 ?? ?? ?? ?? 89 44 24 20  início de main() (GetCurrentProcessId)
PADRAO_DECISAO_FIREWALL_MSVC_X64 = (
    "48 8D 05 ?? ?? ?? ?? C3 "
    "CC CC CC CC CC CC CC CC "
    "48 83 EC 38 FF 15 ?? ?? ?? ?? 89 44 24 20"
)

# Assinatura canônica em vitima_sem_simbolos.exe compilado com GCC MinGW x64 (-O0 -fno-omit-frame-pointer):
# 55                      push rbp
# 48 89 E5                mov rbp, rsp
# 48 8D 05 ?? ?? ?? ??    lea rax, [rip+disp32]
# 5D                      pop rbp
# C3                      ret
PADRAO_DECISAO_FIREWALL_GCC_X64 = "55 48 89 E5 48 8D 05 ?? ?? ?? ?? 5D C3"


@dataclass
class CatalogoAssinaturas:
    """
    Mapeia nomes de função para padrões IDA-style conhecidos e variantes por compilador.
    Extensível em runtime pelo operador via registrar().
    """

    _catalogo: dict[str, str] = field(default_factory=dict)
    _variantes: dict[str, list[str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Registra somente se catálogo não tiver sido fornecido explicitamente populado
        if not self._catalogo:
            # Padrão ajustado após inspeção binária real da compilação MSVC x64 neste ambiente,
            # mantendo a assinatura GCC x64 -O0 como variante automática para alvos MinGW.
            self.registrar("decisao_firewall", PADRAO_DECISAO_FIREWALL_MSVC_X64)
            self.registrar_variante("decisao_firewall", PADRAO_DECISAO_FIREWALL_GCC_X64)
            self.registrar("decisao_firewall_gcc", PADRAO_DECISAO_FIREWALL_GCC_X64)

            # Pontos de partida comuns de prólogos x64 (devem ser refinados por alvo antes do uso)
            self.registrar("prologo_gcc_x64_o0", "55 48 89 E5 48 83 EC ??")
            self.registrar("prologo_msvc_x64_frame", "48 89 4C 24 08 48 83 EC ??")

    def registrar(self, nome_funcao: str, padrao_ida: str) -> None:
        """Define a assinatura AOB primária para 'nome_funcao'."""
        self._catalogo[nome_funcao] = padrao_ida
        lista = self._variantes.setdefault(nome_funcao, [])
        if padrao_ida in lista:
            lista.remove(padrao_ida)
        lista.insert(0, padrao_ida)

    def registrar_variante(self, nome_funcao: str, padrao_ida: str) -> None:
        """Adiciona uma assinatura alternativa (ex: outro compilador/flags) para 'nome_funcao'."""
        if nome_funcao not in self._catalogo:
            self._catalogo[nome_funcao] = padrao_ida
        lista = self._variantes.setdefault(nome_funcao, [])
        if padrao_ida not in lista:
            lista.append(padrao_ida)

    def buscar(self, nome_funcao: str) -> Optional[str]:
        """Retorna a assinatura primária registrada para 'nome_funcao', ou None."""
        return self._catalogo.get(nome_funcao)

    def buscar_candidatos(self, nome_funcao: str) -> list[str]:
        """Retorna todas as assinaturas cadastradas para 'nome_funcao' em ordem de prioridade."""
        candidatos = list(self._variantes.get(nome_funcao, []))
        primario = self._catalogo.get(nome_funcao)
        if primario and primario not in candidatos:
            candidatos.insert(0, primario)
        return candidatos


class HivemindResolver(SymbolResolverBase):
    """
    Resolvedor mestre do HIVEMIND que tenta em cascata:
    1. Arquivo .pid (quando invocado explicitamente via resolver_por_arquivo_pid)
    2. PE Export Table (NativeResolverWin32)
    3. Pattern Scanner AOB (PatternScannerWin32 com CatalogoAssinaturas)
    """

    def __init__(
        self,
        native: Optional[NativeResolverWin32] = None,
        scanner: Optional[PatternScannerWin32] = None,
        catalogo: Optional[CatalogoAssinaturas] = None,
    ) -> None:
        self.native = native or NativeResolverWin32()
        self.scanner = scanner or PatternScannerWin32()
        self.catalogo = catalogo or CatalogoAssinaturas()

    def resolver_por_nome(
        self,
        pid: int,
        nome_modulo: str,
        nome_funcao: str,
        padrao_ida: Optional[str] = None,
    ) -> SimboloResolvido:
        """
        Cascata de resolução:
        1. Tenta NativeResolverWin32.resolver_por_nome() (tabela PE de exportação).
        2. Se SymbolNotFoundError: tenta PatternScannerWin32 com 'padrao_ida'
           fornecido ou padrões obtidos no CatalogoAssinaturas.
        3. Se ainda não encontrou: lança SymbolNotFoundError detalhando os mecanismos tentados.
        Nota: AmbiguousPatternError é propagada imediatamente sem silenciamento.
        """
        mecanismos_tentados: list[str] = []

        # Etapa 1: Tabela de Exportação PE
        try:
            simbolo = self.native.resolver_por_nome(pid, nome_modulo, nome_funcao)
            logger.info(
                "HivemindResolver: '%s' resolvido em %s (PID %d) via mecanismo='%s' @ 0x%X",
                nome_funcao,
                nome_modulo,
                pid,
                simbolo.mecanismo,
                simbolo.endereco_virtual,
            )
            return simbolo
        except SymbolNotFoundError as exc_native:
            mecanismos_tentados.append(f"pe_export ({exc_native})")
            logger.info(
                "HivemindResolver: pe_export indisponível para '%s' em %s (%s); iniciando pattern_scan...",
                nome_funcao,
                nome_modulo,
                exc_native,
            )

        # Etapa 2: Pattern Scan com assinatura explícita ou catálogo
        candidatos = (
            [padrao_ida]
            if padrao_ida is not None
            else self.catalogo.buscar_candidatos(nome_funcao)
        )
        if not candidatos:
            mecanismos_tentados.append(
                f"pattern_scan (nenhuma assinatura registrada para '{nome_funcao}')"
            )
            raise SymbolNotFoundError(
                f"Falha na cascata de resolução para '{nome_funcao}' em '{nome_modulo}' (PID {pid}). "
                f"Mecanismos tentados: {'; '.join(mecanismos_tentados)}."
            )

        for assinatura in candidatos:
            try:
                simbolo = self.scanner.resolver_por_assinatura(
                    pid=pid,
                    padrao_ida=assinatura,
                    nome_funcao=nome_funcao,
                    modulo_hint=nome_modulo,
                )
                logger.info(
                    "HivemindResolver: '%s' resolvido em %s (PID %d) via mecanismo='%s' @ 0x%X",
                    nome_funcao,
                    nome_modulo,
                    pid,
                    simbolo.mecanismo,
                    simbolo.endereco_virtual,
                )
                return simbolo
            except AmbiguousPatternError:
                raise
            except SymbolNotFoundError as exc_scan:
                mecanismos_tentados.append(f"pattern_scan[{assinatura}] ({exc_scan})")

        raise SymbolNotFoundError(
            f"Falha na cascata de resolução para '{nome_funcao}' em '{nome_modulo}' (PID {pid}). "
            f"Mecanismos tentados: {'; '.join(mecanismos_tentados)}."
        )

    def resolver_por_arquivo_pid(
        self, caminho_pid_file: str
    ) -> SimboloResolvido:
        """
        Delega resolução cooperativa via arquivo .pid ao NativeResolverWin32.
        """
        simbolo = self.native.resolver_por_arquivo_pid(caminho_pid_file)
        logger.info(
            "HivemindResolver: '%s' resolvido via mecanismo='%s' (%s) @ 0x%X",
            simbolo.nome_funcao,
            simbolo.mecanismo,
            caminho_pid_file,
            simbolo.endereco_virtual,
        )
        return simbolo
