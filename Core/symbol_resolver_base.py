"""
symbol_resolver_base.py — Interface Abstrata para Resolução de Símbolos em Processos Remotos.
HIVEMIND — FACOM/UFU.

Contrato abstrato para localização de endereços de funções no espaço de memória de processos alvos.
Desacopla a camada de hooking do mecanismo específico de resolução (PE export parsing, pid_file ou pattern scanning).
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass


class SymbolNotFoundError(Exception):
    """Lançada quando um símbolo ou função alvo não pode ser resolvido no processo."""
    pass


@dataclass(frozen=True)
class SimboloResolvido:
    nome_funcao: str
    pid_alvo: int
    endereco_virtual: int    # endereço absoluto no espaço de endereçamento do alvo
    tamanho_modulo: int      # tamanho da imagem do módulo onde a função reside
    mecanismo: str           # 'pe_export' | 'pid_file' | 'pattern_scan'


class SymbolResolverBase(ABC):
    """
    Interface abstrata do resolvedor de símbolos inter-processo.
    """

    @abstractmethod
    def resolver_por_nome(
        self, pid: int, nome_modulo: str, nome_funcao: str
    ) -> SimboloResolvido:
        """
        Localiza o endereço virtual de uma função pelo nome na tabela de exportação do módulo.
        Lança SymbolNotFoundError se não encontrar.
        """
        ...

    @abstractmethod
    def resolver_por_arquivo_pid(
        self, caminho_pid_file: str
    ) -> SimboloResolvido:
        """
        Lê endereço virtual e PID diretamente do arquivo .pid gerado pelo processo do laboratório.
        Mecanismo determinístico para cenários controlados de bancada.
        """
        ...
