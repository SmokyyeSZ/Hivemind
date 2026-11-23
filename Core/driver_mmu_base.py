"""
driver_mmu_base.py — Camada de Abstração de Hardware (HAL) para Gerenciamento de Memória Inter-Processo.
HIVEMIND — FACOM/UFU.

Contrato abstrato OS-agnóstico para operações de injeção, transição de páginas W^X
e atualização dinâmica de software (DSU) em processos externos.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
import logging

logger = logging.getLogger("Hivemind.DriverMMUBase")


@dataclass(frozen=True)
class ResultadoHotSwap:
    sucesso: bool
    pid_alvo: int
    endereco_shadow_page: int   # endereço alocado no espaço do alvo
    bytes_escritos: int
    erro: str = ""              # vazio se sucesso=True


class DriverMMUBase(ABC):
    """
    Interface abstrata do Driver de Gerenciamento de Memória (MMU).
    Define o protocolo de operações de baixo nível independente do sistema operacional hospedeiro.
    """

    @abstractmethod
    def obter_handle_processo(self, pid: int) -> int:
        """
        Obtém handle de acesso total ao processo alvo pelo PID.
        Retorna o handle (int) ou lança RuntimeError se acesso negado.
        """
        ...

    @abstractmethod
    def alocar_pagina_remota(
        self, handle: int, tamanho: int, hint_addr: int = 0
    ) -> int:
        """
        Aloca uma página com PAGE_READWRITE no espaço do processo alvo.
        Retorna o endereço base da página alocada (int 64-bit).
        Lança RuntimeError se a alocação falhar.
        """
        ...

    @abstractmethod
    def escrever_memoria(
        self, handle: int, endereco: int, dados: bytes
    ) -> int:
        """
        Escreve 'dados' no endereço remoto.
        Retorna o número de bytes efetivamente escritos.
        Lança RuntimeError se a escrita falhar.
        """
        ...

    @abstractmethod
    def aplicar_wx(
        self, handle: int, endereco: int, tamanho: int, nova_protecao: int = 0x20
    ) -> bool:
        """
        Transiciona a página de PAGE_READWRITE para PAGE_EXECUTE_READ.
        PAGE_EXECUTE_READWRITE (0x40) é terminantemente proibido — lança ValueError se tentado.
        Retorna True se a transição for bem-sucedida.
        """
        ...

    @abstractmethod
    def executar_remoto(
        self, handle: int, endereco: int, argumento: int = 0
    ) -> int:
        """
        Aciona execução do código na shadow page criando uma thread remota.
        Retorna o handle da thread criada.
        """
        ...

    @abstractmethod
    def aguardar_execucao(
        self, thread_handle: int, timeout_ms: int = 5000
    ) -> bool:
        """
        Aguarda a thread remota encerrar sua execução.
        Retorna True se completou dentro do timeout especificado.
        """
        ...

    @abstractmethod
    def liberar_pagina_remota(
        self, handle: int, endereco: int
    ) -> bool:
        """
        Libera a página alocada no espaço do processo alvo.
        Retorna True se bem-sucedido.
        """
        ...

    @abstractmethod
    def fechar_handle(self, handle: int) -> None:
        """
        Fecha o handle de recurso (processo ou thread). Sempre chamado no cleanup.
        """
        ...

    # HIVEMIND-CFG-SUPPORT: Contrato para registro de alvo válido no bitmap de Control Flow Guard
    def registrar_alvo_cfg(
        self,
        handle: int,
        endereco_base_regiao: int,
        tamanho_regiao: int,
        offset_alvo: int = 0,
    ) -> bool:
        """
        Registra 'endereco_base_regiao + offset_alvo' como destino de chamada indireta válido
        no bitmap de Control Flow Guard (CFG) do processo alvo.
        """
        raise NotImplementedError("registrar_alvo_cfg não implementado neste driver MMU.")

    def hot_swap_completo(
        self,
        pid: int,
        bytecode: bytes,
        argumento: int = 0,
        timeout_ms: int = 5000,
        registrar_cfg: bool = False,
    ) -> ResultadoHotSwap:
        """
        Fluxo completo de hot-swap com garantia de limpeza via try/finally.
        Implementado na classe base — subclasses não devem sobrescrever.
        Fluxo: obter_handle → alocar → escrever → aplicar_wx →
               [registrar_alvo_cfg opcional] → executar → aguardar → liberar → fechar_handle.
        Em qualquer falha intermediária: liberar_pagina_remota e
        fechar_handle são chamados no bloco finally.
        """
        handle_proc: int = 0
        endereco_remoto: int = 0
        thread_handle: int = 0
        bytes_escritos: int = 0

        try:
            handle_proc = self.obter_handle_processo(pid)
            tamanho = len(bytecode)
            endereco_remoto = self.alocar_pagina_remota(handle_proc, tamanho)
            bytes_escritos = self.escrever_memoria(handle_proc, endereco_remoto, bytecode)
            self.aplicar_wx(handle_proc, endereco_remoto, tamanho)
            if registrar_cfg:
                self.registrar_alvo_cfg(handle_proc, endereco_remoto, tamanho, offset_alvo=0)
            thread_handle = self.executar_remoto(handle_proc, endereco_remoto, argumento)
            completou = self.aguardar_execucao(thread_handle, timeout_ms)
            if not completou:
                raise TimeoutError(f"Execução remota no PID {pid} expirou após {timeout_ms}ms.")

            return ResultadoHotSwap(
                sucesso=True,
                pid_alvo=pid,
                endereco_shadow_page=endereco_remoto,
                bytes_escritos=bytes_escritos,
                erro="",
            )
        except Exception as exc:
            return ResultadoHotSwap(
                sucesso=False,
                pid_alvo=pid,
                endereco_shadow_page=endereco_remoto,
                bytes_escritos=bytes_escritos,
                erro=str(exc),
            )
        finally:
            if thread_handle:
                try:
                    self.fechar_handle(thread_handle)
                except Exception as exc_close:
                    logger.debug("Falha ao fechar handle de thread no cleanup MMU: %s", exc_close)
            if handle_proc and endereco_remoto:
                try:
                    self.liberar_pagina_remota(handle_proc, endereco_remoto)
                except Exception as exc_free:
                    logger.debug("Falha ao liberar página remota no cleanup MMU: %s", exc_free)
            if handle_proc:
                try:
                    self.fechar_handle(handle_proc)
                except Exception as exc_proc:
                    logger.debug("Falha ao fechar handle do processo no cleanup MMU: %s", exc_proc)
