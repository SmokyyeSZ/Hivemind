"""
telemetria_stream.py — Fila Thread-Safe de Telemetria e Canal Human-on-the-Loop.
HIVEMIND — FACOM/UFU.

Gerencia transmissão assíncrona não bloqueante de eventos do ciclo operacional
para o operador e captura de comandos/sinais (ABORT, OVERRIDE, STATUS).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from itertools import islice
import json
import logging
import queue
import sys
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Union

logger = logging.getLogger("Hivemind.TelemetriaStream")


class NivelTelemetria(Enum):
    INFO    = "INFO"
    VETOR   = "VETOR"
    EXEC    = "EXEC"
    SUCESSO = "SUCESSO"
    FALHA   = "FALHA"
    AVISO   = "AVISO"
    EPIGEN  = "EPIGEN"
    MOTHER  = "MOTHER"
    ABORT   = "ABORT"


# Cores ANSI opcionais para console
CORES_ANSI = {
    NivelTelemetria.INFO:    "\033[37m",       # Branco
    NivelTelemetria.VETOR:   "\033[36m",       # Ciano
    NivelTelemetria.EXEC:    "\033[33m",       # Amarelo
    NivelTelemetria.SUCESSO: "\033[32m",       # Verde
    NivelTelemetria.FALHA:   "\033[31m",       # Vermelho
    NivelTelemetria.AVISO:   "\033[93m",       # Amarelo claro
    NivelTelemetria.EPIGEN:  "\033[35m",       # Roxo / Magenta
    NivelTelemetria.MOTHER:  "\033[95m",       # Magenta claro
    NivelTelemetria.ABORT:   "\033[91;1m",     # Vermelho brilhante
}
RESET_ANSI = "\033[0m"


@dataclass(frozen=True)
class EventoTelemetria:
    timestamp: str
    nivel: NivelTelemetria
    mensagem: str
    dados: Dict[str, Any] = field(default_factory=dict)


class TelemetriaStream:
    """
    Fila thread-safe ilimitada que garante latência zero para o ciclo operacional.
    Consumidores rodam em threads daemon dedicadas.
    """

    def __init__(
        self,
        mostrar_no_terminal: bool = True,
        arquivo_log: Optional[str] = None,
        limite_historico: Optional[int] = None,
    ) -> None:
        self.mostrar_no_terminal = mostrar_no_terminal
        self.arquivo_log = arquivo_log
        self._modo_tui: bool = False

        # Fila de saída (eventos para o operador)
        self._fila_eventos: queue.Queue[EventoTelemetria] = queue.Queue(maxsize=0)
        # Fila de entrada (sinais do operador para o ciclo)
        self._fila_sinais: queue.Queue[str] = queue.Queue(maxsize=0)

        if limite_historico is not None:
            self._historico_eventos: Union[List[EventoTelemetria], Deque[EventoTelemetria]] = deque(
                maxlen=max(1, int(limite_historico))
            )
        else:
            self._historico_eventos = []
        self._lock_historico = threading.Lock()

        self._ativo = False
        self._thread_exibicao: Optional[threading.Thread] = None
        self._thread_stdin: Optional[threading.Thread] = None

    def configurar_modo_tui(self, ativo: bool, limite_historico: int = 500) -> None:
        """Habilita/desabilita modo silencioso TUI (sem print em stdout, sem _worker_stdin, ring buffer)."""
        with self._lock_historico:
            self._modo_tui = bool(ativo)
            if self._modo_tui:
                self.mostrar_no_terminal = False
                lim = max(50, int(limite_historico))
                atuais = list(self._historico_eventos)
                self._historico_eventos = deque(atuais[-lim:], maxlen=lim)

    def obter_ultimos_eventos(self, limite: int = 100) -> List[EventoTelemetria]:
        """Retorna cópia não-destrutiva dos últimos `limite` eventos em O(min(N, limite))."""
        lim = max(0, int(limite))
        if lim == 0:
            return []
        with self._lock_historico:
            total = len(self._historico_eventos)
            inicio = max(0, total - lim)
            return list(islice(self._historico_eventos, inicio, total))

    def emitir(
        self,
        nivel: NivelTelemetria,
        mensagem: str,
        dados: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        Enfileira o evento de telemetria sem bloquear o chamador.
        Thread-safe, latência sub-milissegundo.
        """
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        evento = EventoTelemetria(
            timestamp=ts,
            nivel=nivel,
            mensagem=mensagem,
            dados=dados or {},
        )

        with self._lock_historico:
            self._historico_eventos.append(evento)

        self._fila_eventos.put(evento)

    def aguardar_sinal_operador(self, timeout_ms: int = 100) -> Optional[str]:
        """
        Verifica se há sinal pendente do operador (ex: 'ABORT', 'OVERRIDE 3A', 'STATUS').
        Não bloqueia além do timeout.
        """
        try:
            timeout_s = max(0.0, timeout_ms / 1000.0)
            return self._fila_sinais.get(timeout=timeout_s)
        except queue.Empty:
            return None

    def injetar_sinal_operador(self, comando: str) -> None:
        """Permite injeção programática de comandos do operador (útil para testes e automação)."""
        self._fila_sinais.put(comando.strip().upper())

    def iniciar(self) -> None:
        """Inicia os workers em segundo plano."""
        if self._ativo:
            return

        self._ativo = True
        self._thread_exibicao = threading.Thread(
            target=self._worker_exibicao,
            daemon=True,
            name="TelemetriaExibicao",
        )
        self._thread_exibicao.start()

        # Só inicializa leitor de stdin se for terminal interativo fora do modo TUI
        if (
            not self._modo_tui
            and self.mostrar_no_terminal
            and sys.stdin
            and hasattr(sys.stdin, "isatty")
            and sys.stdin.isatty()
        ):
            self._thread_stdin = threading.Thread(
                target=self._worker_stdin,
                daemon=True,
                name="TelemetriaStdin",
            )
            self._thread_stdin.start()

    def _worker_exibicao(self) -> None:
        """Consome a fila e renderiza no terminal/arquivo sem bloquear os produtores."""
        while self._ativo or not self._fila_eventos.empty():
            try:
                evento = self._fila_eventos.get(timeout=0.05)
            except queue.Empty:
                continue

            cor = CORES_ANSI.get(evento.nivel, "")
            linha_formatada = (
                f"[{evento.timestamp}] [{evento.nivel.value:<7}] {evento.mensagem}"
            )

            if self.mostrar_no_terminal and not self._modo_tui:
                print(f"{cor}{linha_formatada}{RESET_ANSI}", flush=True)

            if self.arquivo_log:
                try:
                    with open(self.arquivo_log, "a", encoding="utf-8") as f:
                        f.write(linha_formatada + "\n")
                except Exception as exc_log:
                    logger.debug("Falha ao gravar arquivo de telemetria %s: %s", self.arquivo_log, exc_log)

            self._fila_eventos.task_done()

    def _worker_stdin(self) -> None:
        """Lê comandos digitados pelo operador no console."""
        while self._ativo:
            try:
                linha = sys.stdin.readline()
                if not linha:
                    break
                cmd = linha.strip()
                if cmd:
                    self.injetar_sinal_operador(cmd)
            except Exception as exc_stdin:
                logger.debug("Canal stdin de telemetria encerrado: %s", exc_stdin)
                break

    def encerrar(self) -> None:
        """Finaliza graciosamente as threads."""
        self._ativo = False
        if self._thread_exibicao and self._thread_exibicao.is_alive():
            self._thread_exibicao.join(timeout=0.5)

    def obter_historico(self) -> List[EventoTelemetria]:
        with self._lock_historico:
            return list(self._historico_eventos)

    def exportar_log_missao(self, caminho: str) -> None:
        """Serializa o histórico completo da missão em JSON estruturado."""
        with self._lock_historico:
            dados = [
                {
                    "timestamp": e.timestamp,
                    "nivel": e.nivel.value,
                    "mensagem": e.mensagem,
                    "dados": e.dados,
                }
                for e in self._historico_eventos
            ]
        with open(caminho, "w", encoding="utf-8") as f:
            json.dump(dados, f, indent=2, ensure_ascii=False, default=str)
