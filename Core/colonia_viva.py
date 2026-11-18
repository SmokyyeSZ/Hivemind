"""
colonia_viva.py — Orquestrador Contínuo da Colônia Viva (SEDA / Actor Loop).
HIVEMIND — FACOM/UFU.

Coordena um pool dinâmico de Spores limitado por `max_spores` (configurável em tempo
real pelo `PolicyEngine`), fila limitada com *backpressure* explícito, porta de controle
Actor via `queue.SimpleQueue`, *Circuit Breaker* por par `(alvo_recurso, ferramenta)` e
encerramento determinístico de trabalhadores e árvores de processos filhas.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import logging
import queue
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from Core.epigenetica_updater import ClassificacaoCausaEpigenetica
    from Core.escudo_simplex import DominioOperacional
    from Core.terminal_harness import (
        CausaErroTerminal,
        ResultadoExecucaoTerminal,
        TerminalToolHarness,
    )
except ImportError:
    from epigenetica_updater import ClassificacaoCausaEpigenetica  # type: ignore
    from escudo_simplex import DominioOperacional  # type: ignore
    from terminal_harness import (  # type: ignore
        CausaErroTerminal,
        ResultadoExecucaoTerminal,
        TerminalToolHarness,
    )

logger = logging.getLogger("Hivemind.ColoniaViva")

_CAUSAS_QUE_DISPARAM_CB = frozenset(
    {
        CausaErroTerminal.NET_REFUSED_OR_DROP,
        CausaErroTerminal.TIMEOUT_OR_STALL,
        CausaErroTerminal.PROCESS_CRASH_SIGNAL,
        CausaErroTerminal.HTTP_4XX_5XX,
        CausaErroTerminal.RUNTIME_ERROR,
    }
)


class EstadoColonia(str, Enum):
    """Estados do ciclo de vida do `OrquestradorColoniaViva`."""

    PARADA = "PARADA"
    EXECUTANDO = "EXECUTANDO"
    PAUSADA = "PAUSADA"
    ENCERRANDO = "ENCERRANDO"


@dataclass(frozen=True)
class TarefaColonia:
    """Unidade imutável de trabalho submetida ao pool de Spores da Colônia Viva."""

    tarefa_id: str
    ferramenta: str
    argv: Tuple[str, ...]
    alvo_recurso: str
    porta: Optional[int] = None
    dominio: DominioOperacional = DominioOperacional.CLI_TERMINAL
    timeout_s: Optional[float] = None
    aprender_flags: bool = False
    criado_monotonic_ns: int = field(default_factory=time.monotonic_ns)


@dataclass(frozen=True)
class TelemetriaColonia:
    """Instantâneo observável do estado operacional da Colônia Viva."""

    ativo: bool
    pausado: bool
    max_spores: int
    workers_ativos: int
    fila_pendente: int
    capacidade_fila: int
    concluidas: int
    falhas: int
    circuit_breakers_abertos: Tuple[str, ...]
    latencia_media_ms: float


@dataclass
class _EstadoCircuitBreaker:
    estado: str = "FECHADO"  # FECHADO | ABERTO | SEMI_ABERTO
    falhas_consecutivas: int = 0
    aberto_em_monotonic: float = 0.0
    half_open_em_progresso: bool = False


@dataclass
class _EnvelopeTarefa:
    tarefa: TarefaColonia
    evento_fim: threading.Event
    eh_sonda_half_open: bool = False
    resultado: Optional[ResultadoExecucaoTerminal] = None
    erro: Optional[BaseException] = None


class OrquestradorColoniaViva:
    """
    Orquestrador SEDA / Actor Loop da Colônia Viva multiplataforma.
    Desacopla admissão limitada (`capacidade_fila`), coordenação (`SimpleQueue`) e
    execução isolada (`max_spores`) sem manter locks em torno de I/O ou SQLite WAL.
    """

    def __init__(
        self,
        mother: Any,
        harness: Optional[TerminalToolHarness] = None,
    ) -> None:
        self._mother = mother
        self._harness: Optional[TerminalToolHarness] = harness or getattr(
            mother, "terminal_harness", None
        )
        if self._harness is None:
            self._harness = TerminalToolHarness(
                db_gateway=getattr(mother, "db_gateway", None),
                policy_engine=getattr(mother, "policy_engine", None),
                llm_adapter=getattr(mother, "llm_adapter", None),
            )

        cfg = (
            mother.policy_engine.obter_config_colonia()
            if getattr(mother, "policy_engine", None) is not None
            else None
        )
        self._max_spores: int = max(1, int(cfg.max_spores)) if cfg is not None else 5
        self._capacidade_fila: int = max(1, int(cfg.capacidade_fila)) if cfg is not None else 64
        self._default_timeout_s: float = float(cfg.default_timeout_s) if cfg is not None else 15.0
        self._cb_limiar_falhas: int = max(1, int(cfg.cb_limiar_falhas)) if cfg is not None else 3
        self._cb_janela_reset_s: float = max(0.1, float(cfg.cb_janela_reset_s)) if cfg is not None else 30.0

        self._lock = threading.RLock()
        self._estado: EstadoColonia = EstadoColonia.PARADA
        self._stop_event = threading.Event()
        self._resume_event = threading.Event()
        self._resume_event.set()

        self._task_queue: queue.Queue[_EnvelopeTarefa] = queue.Queue(
            maxsize=self._capacidade_fila
        )
        self._ctrl_queue: queue.SimpleQueue[
            Tuple[str, Dict[str, Any], Optional[Tuple[threading.Event, List[Dict[str, Any]]]]]
        ] = queue.SimpleQueue()

        self._workers: List[Tuple[int, threading.Thread]] = []
        self._next_worker_slot: int = 0
        self._workers_ocupados: int = 0
        self._actor_thread: Optional[threading.Thread] = None

        self._concluidas: int = 0
        self._falhas: int = 0
        self._soma_latencia_ms: float = 0.0
        self._envelopes_em_curso: Dict[str, _EnvelopeTarefa] = {}
        self._circuit_breakers: Dict[str, _EstadoCircuitBreaker] = {}

    @staticmethod
    def _chave_cb(tarefa: TarefaColonia) -> str:
        alvo = (tarefa.alvo_recurso or "local").strip()
        if tarefa.porta is not None:
            return f"{alvo}:{int(tarefa.porta)}|{tarefa.ferramenta}"
        return f"{alvo}|{tarefa.ferramenta}"

    @staticmethod
    def _resultado_abortado(
        tarefa: TarefaColonia,
        motivo: str,
        causa: CausaErroTerminal = CausaErroTerminal.NET_REFUSED_OR_DROP,
        classe: ClassificacaoCausaEpigenetica = ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
    ) -> ResultadoExecucaoTerminal:
        return ResultadoExecucaoTerminal(
            comando=tarefa.argv,
            binario=tarefa.ferramenta or (tarefa.argv[0] if tarefa.argv else ""),
            returncode=-1,
            stdout="",
            stderr=motivo,
            duracao_ms=0.0,
            timed_out=False,
            causa=causa,
            classe_epigenetica=classe,
            flags_invalidas_detectadas=(),
            arvore_encerrada_limpa=True,
        )

    def _sincronizar_config_runtime(self) -> None:
        pe = getattr(self._mother, "policy_engine", None)
        if pe is None:
            return
        cfg = pe.obter_config_colonia()
        with self._lock:
            self._default_timeout_s = max(0.1, float(cfg.default_timeout_s))
            self._cb_limiar_falhas = max(1, int(cfg.cb_limiar_falhas))
            self._cb_janela_reset_s = max(0.1, float(cfg.cb_janela_reset_s))
            if cfg.max_spores != self._max_spores:
                self._max_spores = max(1, int(cfg.max_spores))
                if self._estado in (EstadoColonia.EXECUTANDO, EstadoColonia.PAUSADA):
                    self._ajustar_workers_locked()

    def _ajustar_workers_locked(self) -> None:
        vivos = [(slot, t) for slot, t in self._workers if t.is_alive()]
        self._workers = vivos
        ativos_slots = {slot for slot, _ in vivos}
        for slot in range(self._max_spores):
            if slot not in ativos_slots:
                t = threading.Thread(
                    target=self._worker_loop,
                    args=(slot,),
                    name=f"HivemindSpore-{slot}",
                    daemon=True,
                )
                self._workers.append((slot, t))
                t.start()

    def iniciar(self) -> None:
        """Inicia o pool de workers (`max_spores`) e o loop Actor de controle."""
        self._sincronizar_config_runtime()
        if self._harness is not None and hasattr(self._harness, "limpar_sinal_aborto"):
            self._harness.limpar_sinal_aborto()
        with self._lock:
            if self._estado in (EstadoColonia.EXECUTANDO, EstadoColonia.PAUSADA):
                return
            self._stop_event.clear()
            self._resume_event.set()
            self._estado = EstadoColonia.EXECUTANDO
            self._ajustar_workers_locked()
            if self._actor_thread is None or not self._actor_thread.is_alive():
                self._actor_thread = threading.Thread(
                    target=self._actor_loop,
                    name="HivemindActorLoop",
                    daemon=True,
                )
                self._actor_thread.start()

        lock_mother = getattr(self._mother, "_state_lock", None)
        if lock_mother is not None:
            with lock_mother:
                self._mother._colonia_viva = self

    def pausar(self) -> None:
        """Suspende admissão de novas execuções nos workers sem perder o pool."""
        with self._lock:
            if self._estado == EstadoColonia.EXECUTANDO:
                self._estado = EstadoColonia.PAUSADA
                self._resume_event.clear()

    def retomar(self) -> None:
        """Retoma a execução contínua da fila no pool após pausa."""
        with self._lock:
            if self._estado == EstadoColonia.PAUSADA:
                self._estado = EstadoColonia.EXECUTANDO
                self._resume_event.set()

    def redimensionar_pool(self, novo_max_spores: int) -> int:
        """Altera dinamicamente `max_spores` em runtime e sincroniza no `PolicyEngine`."""
        novo = int(novo_max_spores)
        if novo < 1:
            raise ValueError(f"max_spores deve ser >= 1 (recebido {novo_max_spores}).")
        pe = getattr(self._mother, "policy_engine", None)
        if pe is not None:
            pe.atualizar_config_colonia(max_spores=novo)
        with self._lock:
            self._max_spores = novo
            if self._estado in (EstadoColonia.EXECUTANDO, EstadoColonia.PAUSADA):
                self._ajustar_workers_locked()
            return self._max_spores

    def _permitir_cb_e_reservar(
        self, tarefa: TarefaColonia, ja_reservado_half_open: bool = False
    ) -> Tuple[bool, str, bool]:
        """Avalia e reserva slot no Circuit Breaker retornando `(permitido, motivo, reservou_sonda)`."""
        if ja_reservado_half_open:
            return True, "", True
        chave = self._chave_cb(tarefa)
        agora = time.monotonic()
        with self._lock:
            cb = self._circuit_breakers.get(chave)
            if cb is None:
                return True, "", False
            if cb.estado == "FECHADO":
                return True, "", False
            if cb.estado == "ABERTO":
                if (agora - cb.aberto_em_monotonic) >= self._cb_janela_reset_s:
                    cb.estado = "SEMI_ABERTO"
                    cb.half_open_em_progresso = True
                    return True, "", True
                return False, f"CIRCUIT_BREAKER_ABERTO:{chave}", False
            if cb.estado == "SEMI_ABERTO":
                if cb.half_open_em_progresso:
                    return False, f"CIRCUIT_BREAKER_ABERTO:{chave} (sonda SEMI_ABERTO em curso)", False
                cb.half_open_em_progresso = True
                return True, "", True
            return True, "", False

    def _liberar_reserva_cb(self, env: _EnvelopeTarefa) -> None:
        """Libera reserva de sonda SEMI_ABERTO se o envelope for descartado antes do desfecho."""
        if not env.eh_sonda_half_open:
            return
        chave = self._chave_cb(env.tarefa)
        with self._lock:
            cb = self._circuit_breakers.get(chave)
            if cb is not None and cb.estado == "SEMI_ABERTO":
                cb.half_open_em_progresso = False
        env.eh_sonda_half_open = False

    def _registrar_desfecho_cb(self, tarefa: TarefaColonia, res: ResultadoExecucaoTerminal) -> None:
        chave = self._chave_cb(tarefa)
        agora = time.monotonic()
        with self._lock:
            cb = self._circuit_breakers.setdefault(chave, _EstadoCircuitBreaker())
            if res.causa == CausaErroTerminal.SUCESSO:
                cb.estado = "FECHADO"
                cb.falhas_consecutivas = 0
                cb.half_open_em_progresso = False
                return
            if res.causa in _CAUSAS_QUE_DISPARAM_CB:
                cb.falhas_consecutivas += 1
                cb.half_open_em_progresso = False
                if cb.estado == "SEMI_ABERTO" or cb.falhas_consecutivas >= self._cb_limiar_falhas:
                    cb.estado = "ABERTO"
                    cb.aberto_em_monotonic = agora
            else:
                cb.half_open_em_progresso = False

    def _executar_envelope(self, env: _EnvelopeTarefa) -> None:
        tarefa = env.tarefa
        permitido_cb, motivo_cb, reservou_ho = self._permitir_cb_e_reservar(
            tarefa, ja_reservado_half_open=env.eh_sonda_half_open
        )
        if not permitido_cb:
            res_cb = self._resultado_abortado(
                tarefa,
                motivo_cb,
                causa=CausaErroTerminal.NET_REFUSED_OR_DROP,
                classe=ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE,
            )
            with self._lock:
                self._falhas += 1
                self._envelopes_em_curso.pop(tarefa.tarefa_id, None)
            env.resultado = res_cb
            env.evento_fim.set()
            return
        if reservou_ho:
            env.eh_sonda_half_open = True

        pedir_sonda: Optional[Tuple[str, int]] = None
        if (
            tarefa.dominio == DominioOperacional.REDE_SONDA
            and tarefa.porta is not None
            and (not tarefa.argv or tarefa.argv[0] in ("tcp_sonda", "probe"))
        ):
            pedir_sonda = (tarefa.alvo_recurso, int(tarefa.porta))

        timeout_eff = tarefa.timeout_s if (tarefa.timeout_s is not None and tarefa.timeout_s > 0.0) else self._default_timeout_s

        with self._lock:
            self._workers_ocupados += 1
        desfecho_registrado = False
        try:
            res = self._mother.orquestrar_missao_ferramenta(
                argv=tarefa.argv,
                alvo_recurso=tarefa.alvo_recurso,
                ferramenta=tarefa.ferramenta,
                porta=tarefa.porta,
                dominio=tarefa.dominio,
                timeout_s=timeout_eff,
                aprender_flags=tarefa.aprender_flags,
                circuit_breaker_aberto=False,
                pedir_sonda_rede=pedir_sonda,
                harness=self._harness,
            )
            self._registrar_desfecho_cb(tarefa, res)
            desfecho_registrado = True
            with self._lock:
                self._concluidas += 1
                if res.causa != CausaErroTerminal.SUCESSO:
                    self._falhas += 1
                self._soma_latencia_ms += float(res.duracao_ms)
            env.resultado = res
        except Exception as exc:
            logger.error("[COLONIA] Falha inesperada na tarefa %s: %s", tarefa.tarefa_id, exc)
            res_err = self._resultado_abortado(
                tarefa,
                f"{type(exc).__name__}: {exc}",
                causa=CausaErroTerminal.RUNTIME_ERROR,
            )
            self._registrar_desfecho_cb(tarefa, res_err)
            desfecho_registrado = True
            with self._lock:
                self._falhas += 1
            env.erro = exc
            env.resultado = res_err
        finally:
            if not desfecho_registrado:
                self._liberar_reserva_cb(env)
            with self._lock:
                self._workers_ocupados = max(0, self._workers_ocupados - 1)
                self._envelopes_em_curso.pop(tarefa.tarefa_id, None)
            env.evento_fim.set()

    def _worker_loop(self, slot: int) -> None:
        while not self._stop_event.is_set():
            with self._lock:
                if slot >= self._max_spores or self._estado in (
                    EstadoColonia.PARADA,
                    EstadoColonia.ENCERRANDO,
                ):
                    break
            if not self._resume_event.wait(timeout=0.05):
                continue
            if self._stop_event.is_set():
                break
            try:
                env = self._task_queue.get(timeout=0.05)
            except queue.Empty:
                continue
            try:
                if self._stop_event.is_set():
                    self._liberar_reserva_cb(env)
                    env.resultado = self._resultado_abortado(
                        env.tarefa,
                        "COLONIA_ENCERRANDO: tarefa cancelada antes da execução.",
                        causa=CausaErroTerminal.TIMEOUT_OR_STALL,
                    )
                    env.evento_fim.set()
                    with self._lock:
                        self._envelopes_em_curso.pop(env.tarefa.tarefa_id, None)
                    continue
                self._executar_envelope(env)
            finally:
                self._task_queue.task_done()

    def _processar_comando_controle(self, comando: str, params: Dict[str, Any]) -> Dict[str, Any]:
        cmd = comando.strip().lower()
        if cmd == "pausar":
            self.pausar()
            return {"ok": True, "estado": self._estado.value}
        if cmd == "retomar":
            self.retomar()
            return {"ok": True, "estado": self._estado.value}
        if cmd == "redimensionar":
            novo = self.redimensionar_pool(int(params["max_spores"]))
            return {"ok": True, "max_spores": novo}
        if cmd == "status":
            tel = self.obter_telemetria()
            return {
                "ok": True,
                "estado": self._estado.value,
                "ativo": tel.ativo,
                "pausado": tel.pausado,
                "max_spores": tel.max_spores,
                "workers_ativos": tel.workers_ativos,
                "fila_pendente": tel.fila_pendente,
                "capacidade_fila": tel.capacidade_fila,
                "concluidas": tel.concluidas,
                "falhas": tel.falhas,
                "circuit_breakers_abertos": list(tel.circuit_breakers_abertos),
                "latencia_media_ms": tel.latencia_media_ms,
            }
        if cmd == "parar":
            # Signal shutdown from Actor without deadlocking self-join
            with self._lock:
                self._estado = EstadoColonia.ENCERRANDO
                self._stop_event.set()
                self._resume_event.set()
            if self._harness is not None:
                self._harness.abortar_execucoes_ativas()
            return {"ok": True, "estado": EstadoColonia.ENCERRANDO.value}
        return {"ok": False, "erro": f"Comando de controle desconhecido: {comando}"}

    def _actor_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                cmd, params, ack = self._ctrl_queue.get(timeout=0.05)
            except queue.Empty:
                continue
            try:
                resp = self._processar_comando_controle(cmd, params)
            except Exception as exc:
                resp = {"ok": False, "erro": f"{type(exc).__name__}: {exc}"}
            if ack is not None:
                evt, box = ack
                box.append(resp)
                evt.set()
            if cmd.strip().lower() == "parar":
                break

    def enviar_comando_controle(self, comando: str, **params: Any) -> Dict[str, Any]:
        """Porta exclusiva Actor via `queue.SimpleQueue` para controlar a colônia."""
        if self._actor_thread is not None and self._actor_thread.is_alive():
            if comando.strip().lower() == "parar":
                self.parar(aguardar_s=float(params.get("aguardar_s", 5.0)))
                return {"ok": True, "estado": self._estado.value}
            evt = threading.Event()
            box: List[Dict[str, Any]] = []
            self._ctrl_queue.put((comando, params, (evt, box)))
            if evt.wait(timeout=5.0) and box:
                return box[0]
            return {"ok": False, "erro": f"Timeout no Actor loop para '{comando}'."}
        return self._processar_comando_controle(comando, params)

    def _enfileirar_envelope(
        self,
        tarefa: TarefaColonia,
        propagar_full: bool = False,
    ) -> Tuple[bool, Optional[_EnvelopeTarefa]]:
        with self._lock:
            if self._estado in (EstadoColonia.PARADA, EstadoColonia.ENCERRANDO):
                if propagar_full:
                    raise RuntimeError(f"Colônia em estado '{self._estado.value}' não aceita tarefas.")
                return False, None

        permitido_cb, motivo_cb, eh_sonda_ho = self._permitir_cb_e_reservar(tarefa)
        if not permitido_cb:
            with self._lock:
                self._falhas += 1
            env_cb = _EnvelopeTarefa(
                tarefa=tarefa,
                evento_fim=threading.Event(),
                resultado=self._resultado_abortado(
                    tarefa,
                    motivo_cb,
                    causa=CausaErroTerminal.NET_REFUSED_OR_DROP,
                    classe=ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE,
                ),
            )
            env_cb.evento_fim.set()
            return False, env_cb

        env = _EnvelopeTarefa(
            tarefa=tarefa,
            evento_fim=threading.Event(),
            eh_sonda_half_open=eh_sonda_ho,
        )
        with self._lock:
            self._envelopes_em_curso[tarefa.tarefa_id] = env
        try:
            self._task_queue.put_nowait(env)
            return True, env
        except queue.Full:
            self._liberar_reserva_cb(env)
            with self._lock:
                self._envelopes_em_curso.pop(tarefa.tarefa_id, None)
            if propagar_full:
                raise
            return False, None

    def submeter_tarefa(
        self,
        tarefa: TarefaColonia,
        propagar_full: bool = False,
    ) -> bool:
        """Submete uma tarefa sem bloquear indefinidamente (backpressure `queue.Full` / `False`)."""
        with self._lock:
            auto_iniciar = self._estado == EstadoColonia.PARADA
        if auto_iniciar:
            self.iniciar()
        ok, _ = self._enfileirar_envelope(tarefa, propagar_full=propagar_full)
        return ok

    def executar_lote(
        self,
        tarefas: Sequence[TarefaColonia],
        timeout_lote_s: float = 60.0,
    ) -> List[ResultadoExecucaoTerminal]:
        """Executa um lote de tarefas no pool bounded `max_spores` e retorna resultados na ordem."""
        if not tarefas:
            return []
        self._sincronizar_config_runtime()
        if self._estado == EstadoColonia.PARADA:
            self.iniciar()

        prazo = time.monotonic() + max(0.5, float(timeout_lote_s))
        envelopes: List[Tuple[TarefaColonia, Optional[_EnvelopeTarefa]]] = []
        for t in tarefas:
            ok, env = self._enfileirar_envelope(t, propagar_full=False)
            if not ok and env is None:
                # Se a fila momentaneamente encheu, aguarda liberação curta até o deadline do lote
                submetido = False
                while time.monotonic() < prazo:
                    ok2, env2 = self._enfileirar_envelope(t, propagar_full=False)
                    if ok2 or env2 is not None:
                        envelopes.append((t, env2))
                        submetido = True
                        break
                    time.sleep(0.01)
                if not submetido:
                    env_full = _EnvelopeTarefa(
                        tarefa=t,
                        evento_fim=threading.Event(),
                        resultado=self._resultado_abortado(
                            t,
                            "FILA_COLONIA_SATURADA: limite de backpressure excedido no lote.",
                            causa=CausaErroTerminal.TIMEOUT_OR_STALL,
                        ),
                    )
                    env_full.evento_fim.set()
                    envelopes.append((t, env_full))
            else:
                envelopes.append((t, env))

        resultados: List[ResultadoExecucaoTerminal] = []
        for t, env in envelopes:
            if env is None:
                resultados.append(
                    self._resultado_abortado(t, "FALHA_SUBMISSAO_LOTE", CausaErroTerminal.RUNTIME_ERROR)
                )
                continue
            restante = max(0.0, prazo - time.monotonic())
            concluiu = env.evento_fim.wait(timeout=restante)
            if not concluiu or env.resultado is None:
                resultados.append(
                    self._resultado_abortado(
                        t,
                        "TIMEOUT_OR_STALL: lote atingiu prazo máximo.",
                        causa=CausaErroTerminal.TIMEOUT_OR_STALL,
                    )
                )
            else:
                resultados.append(env.resultado)
        return resultados

    def parar(self, aguardar_s: float = 5.0) -> None:
        """Encerra ordenadamente pool, actor loop e subprocessos ativos sem vazamento de threads."""
        with self._lock:
            if self._estado == EstadoColonia.PARADA and not any(t.is_alive() for _, t in self._workers):
                return
            self._estado = EstadoColonia.ENCERRANDO
            self._stop_event.set()
            self._resume_event.set()
            workers_snap = [t for _, t in self._workers]
            actor_snap = self._actor_thread
            pendentes_snap = list(self._envelopes_em_curso.values())

        if self._harness is not None:
            self._harness.abortar_execucoes_ativas()

        # Drena fila residual para destravar quem aguarde eventos
        while True:
            try:
                env_q = self._task_queue.get_nowait()
            except queue.Empty:
                break
            try:
                self._liberar_reserva_cb(env_q)
                if env_q.resultado is None:
                    env_q.resultado = self._resultado_abortado(
                        env_q.tarefa,
                        "COLONIA_PARADA: tarefa abortada no desligamento.",
                        causa=CausaErroTerminal.TIMEOUT_OR_STALL,
                    )
                env_q.evento_fim.set()
            finally:
                self._task_queue.task_done()

        deadline = time.monotonic() + max(0.2, float(aguardar_s))
        for t in workers_snap:
            restante = max(0.05, deadline - time.monotonic())
            t.join(timeout=restante)
        if actor_snap is not None and actor_snap is not threading.current_thread():
            restante_a = max(0.05, deadline - time.monotonic())
            actor_snap.join(timeout=restante_a)

        for env in pendentes_snap:
            if not env.evento_fim.is_set():
                if env.resultado is None:
                    env.resultado = self._resultado_abortado(
                        env.tarefa,
                        "COLONIA_PARADA: execução encerrada no desligamento.",
                        causa=CausaErroTerminal.TIMEOUT_OR_STALL,
                    )
                env.evento_fim.set()

        with self._lock:
            self._workers = [(s, t) for s, t in self._workers if t.is_alive()]
            self._envelopes_em_curso.clear()
            self._actor_thread = None
            self._estado = EstadoColonia.PARADA

        if self._harness is not None and hasattr(self._harness, "limpar_sinal_aborto"):
            self._harness.limpar_sinal_aborto()

        lock_mother = getattr(self._mother, "_state_lock", None)
        if lock_mother is not None:
            with lock_mother:
                if getattr(self._mother, "_colonia_viva", None) is self:
                    self._mother._colonia_viva = None

    def obter_telemetria(self) -> TelemetriaColonia:
        """Retorna telemetria thread-safe do pool, fila, latência média e circuit breakers abertos."""
        agora = time.monotonic()
        with self._lock:
            workers_vivos = sum(1 for _, t in self._workers if t.is_alive())
            abertos = tuple(
                chave
                for chave, cb in self._circuit_breakers.items()
                if cb.estado == "ABERTO" and (agora - cb.aberto_em_monotonic) < self._cb_janela_reset_s
            )
            lat_med = (
                round(self._soma_latencia_ms / float(self._concluidas), 3)
                if self._concluidas > 0
                else 0.0
            )
            return TelemetriaColonia(
                ativo=self._estado in (EstadoColonia.EXECUTANDO, EstadoColonia.PAUSADA),
                pausado=(self._estado == EstadoColonia.PAUSADA),
                max_spores=self._max_spores,
                workers_ativos=workers_vivos,
                fila_pendente=self._task_queue.qsize(),
                capacidade_fila=self._capacidade_fila,
                concluidas=self._concluidas,
                falhas=self._falhas,
                circuit_breakers_abertos=abertos,
                latencia_media_ms=lat_med,
            )
