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
import os
from pathlib import Path
import queue
import shutil
import sqlite3
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import urllib.parse
import urllib.request
import weakref

try:
    from Core.epigenetica_updater import ClassificacaoCausaEpigenetica
    from Core.escudo_simplex import DominioOperacional
    from Core.genoma_spores import GerenciadorGenomaSpores
    from Core.telemetria_stream import NivelTelemetria, TelemetriaStream
    from Core.terminal_harness import (
        CausaErroTerminal,
        ResultadoExecucaoTerminal,
        TerminalToolHarness,
    )
    from Spores.spore_moldes import resolver_peso_chassi
    from yuki_e_nythral import (
        HemisferioNythral,
        HemisferioYuki,
        PERFIS_CASTA_CANONICOS,
    )
except ImportError:
    from epigenetica_updater import ClassificacaoCausaEpigenetica  # type: ignore
    from escudo_simplex import DominioOperacional  # type: ignore
    from genoma_spores import GerenciadorGenomaSpores  # type: ignore
    from telemetria_stream import NivelTelemetria, TelemetriaStream  # type: ignore
    from terminal_harness import (  # type: ignore
        CausaErroTerminal,
        ResultadoExecucaoTerminal,
        TerminalToolHarness,
    )
    from spore_moldes import resolver_peso_chassi  # type: ignore
    from yuki_e_nythral import (  # type: ignore
        HemisferioNythral,
        HemisferioYuki,
        PERFIS_CASTA_CANONICOS,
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
    casta: Optional[str] = None
    peso_chassi: Optional[str] = None
    postura: str = "RED"
    missao_desc: str = ""
    executor_campo: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None
    genoma_operacional: Optional[Dict[str, Any]] = None


@dataclass(frozen=True)
class SlotSporeEstado:
    """Instantâneo imutável do ciclo de vida de um slot individual da Colônia Viva."""

    slot_id: int
    estado: str  # "DORMINDO" | "EXECUTANDO" | "PAUSADO" | "BLOQUEADO_POLICY" | "ERRO" | "ENCERRADO"
    tarefa_id: str = ""
    ferramenta: str = ""
    alvo_recurso: str = ""
    inicio_monotonic_ns: int = 0
    ultima_latencia_ms: float = 0.0
    confianca_sprt: float = 0.0
    paranoia: float = 0.0
    estado_hac: str = "NORMAL"
    ultimo_codigo_saida: Optional[int] = None
    ultimo_resumo: str = ""
    fase_viva: str = "OCIOSO"  # "OCIOSO" | "FORJA" | "CAMPO" | "OK" | "MORTO"
    dna_curto: str = ""
    casta: str = ""
    peso_chassi: str = ""
    postura: str = "RED"
    arquivo_genoma: str = ""
    energia: float = 1.0
    ruido: float = 0.0
    micro_decisao: str = ""
    concluido_monotonic_ns: int = 0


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
    slots_spores: Tuple[SlotSporeEstado, ...] = ()
    spores_executando: int = 0
    spores_dormindo: int = 0
    spores_pausados: int = 0
    paranoia_colonia: float = 0.0
    confianca_media_sprt: float = 0.0
    modo_contingencia_hac: bool = False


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
    extra_campo: Dict[str, Any] = field(default_factory=dict)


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
        telemetria: Optional[TelemetriaStream] = None,
        genoma_mgr: Optional[GerenciadorGenomaSpores] = None,
        cooldown_reciclagem_s: float = 60.0,
    ) -> None:
        self._mother = mother
        self._telemetria: Optional[TelemetriaStream] = telemetria or getattr(
            mother, "telemetria_stream", None
        )
        self._temp_genoma_dir: Optional[str] = None
        self._temp_genoma_finalizer: Optional[weakref.finalize] = None
        mgr_existente = genoma_mgr or getattr(mother, "genoma_spores_mgr", None)
        if mgr_existente is not None:
            self._genoma_mgr: GerenciadorGenomaSpores = mgr_existente
        else:
            db_path_m = str(getattr(mother, "db_path", "") or "").strip()
            eh_uri_m = db_path_m.startswith("file:")
            eh_memoria_m = (
                not db_path_m
                or db_path_m == ":memory:"
                or db_path_m.startswith("file::memory:")
                or (eh_uri_m and "mode=memory" in db_path_m)
            )
            caminho_db_m = ""
            if not eh_memoria_m:
                if eh_uri_m:
                    parsed_m = urllib.parse.urlparse(db_path_m)
                    if parsed_m.netloc in ("", "localhost") and parsed_m.path not in ("", ":memory:"):
                        caminho_db_m = urllib.request.url2pathname(parsed_m.path)
                else:
                    caminho_db_m = db_path_m
            if caminho_db_m:
                base_gen = Path(caminho_db_m).resolve().parent / "Spores_Genoma"
                self._genoma_mgr = GerenciadorGenomaSpores(diretorio_base=base_gen)
            else:
                tmp_gen = tempfile.mkdtemp(prefix="hm_genoma_")
                self._temp_genoma_dir = tmp_gen
                self._temp_genoma_finalizer = weakref.finalize(
                    self, shutil.rmtree, tmp_gen, True
                )
                self._genoma_mgr = GerenciadorGenomaSpores(diretorio_base=tmp_gen)
        self._cooldown_reciclagem_s: float = max(0.01, float(cooldown_reciclagem_s))
        self._fallback_yuki: Optional[HemisferioYuki] = None
        self._fallback_nythral: Optional[HemisferioNythral] = None
        self._fallback_chave: bytes = os.urandom(32)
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
        self._slots_estado: Dict[int, SlotSporeEstado] = {}

        self._concluidas: int = 0
        self._falhas: int = 0
        self._soma_latencia_ms: float = 0.0
        self._envelopes_em_curso: Dict[str, _EnvelopeTarefa] = {}
        self._circuit_breakers: Dict[str, _EstadoCircuitBreaker] = {}

    def _emitir_telemetria(
        self,
        nivel: NivelTelemetria,
        mensagem: str,
        dados: Optional[Dict[str, Any]] = None,
    ) -> None:
        stream = self._telemetria or getattr(self._mother, "telemetria_stream", None)
        if stream is not None:
            stream.emitir(nivel, mensagem, dados or {})

    def _podar_slots_mortos_locked(self) -> None:
        vivos_slots = {slot for slot, t in self._workers if t.is_alive()}
        for slot_id in list(self._slots_estado.keys()):
            if slot_id >= self._max_spores and slot_id not in vivos_slots:
                self._slots_estado.pop(slot_id, None)

    def _reciclar_slots_expirados_locked(self, agora_ns: Optional[int] = None) -> None:
        agora = agora_ns if agora_ns is not None else time.monotonic_ns()
        cd_ns = int(max(0.01, float(self._cooldown_reciclagem_s)) * 1_000_000_000)
        est_idle = "PAUSADO" if self._estado == EstadoColonia.PAUSADA else "DORMINDO"
        for slot_id, st in list(self._slots_estado.items()):
            if (
                st.estado in ("DORMINDO", "PAUSADO", "ERRO", "BLOQUEADO_POLICY")
                and st.concluido_monotonic_ns > 0
                and (agora - st.concluido_monotonic_ns) >= cd_ns
            ):
                self._slots_estado[slot_id] = SlotSporeEstado(
                    slot_id=slot_id,
                    estado=est_idle,
                    fase_viva="OCIOSO",
                )

    @staticmethod
    def _resolver_casta_e_peso(tarefa: TarefaColonia) -> Tuple[str, str, str]:
        postura = "BLUE" if str(tarefa.postura or "RED").strip().upper() == "BLUE" else "RED"
        casta_req = str(tarefa.casta or "").strip().lower()
        if casta_req and casta_req in PERFIS_CASTA_CANONICOS:
            casta = casta_req
        elif postura == "BLUE":
            casta = "defensor_blue"
        else:
            ferr = str(tarefa.ferramenta or "").strip().lower()
            if ferr in ("ssh", "conector_interno", "operador_ssh"):
                casta = "operador_ssh"
            elif ferr in ("curl", "web_sonda", "http_sonda", "tls_sonda", "operador_web"):
                casta = "operador_web"
            elif ferr in ("nmap", "tcp_sonda", "ping", "dig", "whois", "ss"):
                casta = "batedor"
            elif tarefa.dominio == DominioOperacional.WIN32_DSU:
                casta = "assimilador"
            else:
                casta = "batedor"
        peso = resolver_peso_chassi(tarefa.peso_chassi or casta)
        return casta, peso, postura

    def _obter_motores_sintese(self) -> Tuple[HemisferioYuki, HemisferioNythral, bytes, int, Dict[str, float]]:
        epi: Dict[str, float] = {}
        extrair_fn = getattr(self._mother, "extrair_epigenetica", None)
        if callable(extrair_fn):
            try:
                bruto_epi = extrair_fn()
                if isinstance(bruto_epi, dict):
                    for k, v in bruto_epi.items():
                        if isinstance(v, (int, float)):
                            epi[str(k)] = float(v)
            except (sqlite3.Error, RuntimeError, ValueError) as exc:
                logger.warning("[COLONIA] Falha ao extrair epigenética do banco: %s", exc)

        lock_m = getattr(self._mother, "_state_lock", None)

        def _extrair() -> Tuple[HemisferioYuki, HemisferioNythral, bytes, int, Dict[str, float]]:
            yuki = getattr(self._mother, "yuki", None)
            nythral = getattr(self._mother, "nythral", None)
            if yuki is None:
                if self._fallback_yuki is None:
                    self._fallback_yuki = HemisferioYuki()
                yuki = self._fallback_yuki
            if nythral is None:
                if self._fallback_nythral is None:
                    self._fallback_nythral = HemisferioNythral()
                nythral = self._fallback_nythral
            chave = getattr(self._mother, "_chave_feromonio", None) or self._fallback_chave
            geracao = int(getattr(self._mother, "geracao_atual", 1) or 1)
            if not epi:
                mem_raw = getattr(self._mother, "memoria", None) or {}
                if isinstance(mem_raw, dict):
                    for k, v in mem_raw.items():
                        if isinstance(v, (int, float)):
                            epi[str(k)] = float(v)
            return yuki, nythral, chave, geracao, epi

        if lock_m is not None:
            with lock_m:
                return _extrair()
        return _extrair()

    def _limpar_campos_transiente_slot(self, st: SlotSporeEstado, novo_estado: str) -> SlotSporeEstado:
        return SlotSporeEstado(
            slot_id=st.slot_id,
            estado=novo_estado,
            tarefa_id=st.tarefa_id,
            ferramenta=st.ferramenta,
            alvo_recurso=st.alvo_recurso,
            inicio_monotonic_ns=st.inicio_monotonic_ns,
            ultima_latencia_ms=st.ultima_latencia_ms,
            confianca_sprt=st.confianca_sprt,
            paranoia=st.paranoia,
            estado_hac=st.estado_hac,
            ultimo_codigo_saida=st.ultimo_codigo_saida,
            ultimo_resumo=st.ultimo_resumo,
            fase_viva=st.fase_viva,
            dna_curto=st.dna_curto,
            casta=st.casta,
            peso_chassi=st.peso_chassi,
            postura=st.postura,
            arquivo_genoma=st.arquivo_genoma,
            energia=st.energia,
            ruido=st.ruido,
            micro_decisao=st.micro_decisao,
            concluido_monotonic_ns=st.concluido_monotonic_ns,
        )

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
        self._podar_slots_mortos_locked()
        estado_inicial_slot = "PAUSADO" if self._estado == EstadoColonia.PAUSADA else "DORMINDO"
        for slot in range(self._max_spores):
            if slot not in ativos_slots:
                self._slots_estado[slot] = SlotSporeEstado(slot_id=slot, estado=estado_inicial_slot)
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
                for sid, st in list(self._slots_estado.items()):
                    if st.estado == "DORMINDO":
                        self._slots_estado[sid] = self._limpar_campos_transiente_slot(st, "PAUSADO")
        self._emitir_telemetria(NivelTelemetria.AVISO, "[COLONIA] Pool pausado pelo operador.")

    def retomar(self) -> None:
        """Retoma a execução contínua da fila no pool após pausa."""
        with self._lock:
            if self._estado == EstadoColonia.PAUSADA:
                self._estado = EstadoColonia.EXECUTANDO
                self._resume_event.set()
                for sid, st in list(self._slots_estado.items()):
                    if st.estado == "PAUSADO":
                        self._slots_estado[sid] = self._limpar_campos_transiente_slot(st, "DORMINDO")
        self._emitir_telemetria(NivelTelemetria.INFO, "[COLONIA] Pool retomado.")

    def redimensionar_pool(self, novo_max_spores: int) -> int:
        """Altera dinamicamente `max_spores` em runtime e sincroniza no `PolicyEngine`."""
        novo = int(novo_max_spores)
        if novo < 1:
            raise ValueError(f"max_spores deve ser >= 1 (recebido {novo_max_spores}).")
        pe = getattr(self._mother, "policy_engine", None)
        if pe is not None:
            pe.atualizar_config_colonia(max_spores=novo)
        excedentes: List[threading.Thread] = []
        with self._lock:
            self._max_spores = novo
            if self._estado in (EstadoColonia.EXECUTANDO, EstadoColonia.PAUSADA):
                self._ajustar_workers_locked()
                excedentes = [t for s, t in self._workers if s >= self._max_spores and t.is_alive()]
        for t in excedentes:
            t.join(timeout=0.30)
        with self._lock:
            self._workers = [(s, t) for s, t in self._workers if t.is_alive()]
            self._podar_slots_mortos_locked()
            atual_max = self._max_spores
        self._emitir_telemetria(
            NivelTelemetria.INFO,
            f"[COLONIA] Pool redimensionado para max_spores={atual_max}.",
            {"max_spores": atual_max},
        )
        return atual_max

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

    def _executar_envelope(self, env: _EnvelopeTarefa, slot: Optional[int] = None) -> None:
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
                if slot is not None:
                    self._slots_estado[slot] = SlotSporeEstado(
                        slot_id=slot,
                        estado="PAUSADO" if self._estado == EstadoColonia.PAUSADA else "DORMINDO",
                        tarefa_id=tarefa.tarefa_id,
                        ferramenta=tarefa.ferramenta,
                        alvo_recurso=tarefa.alvo_recurso,
                        ultima_latencia_ms=0.0,
                        paranoia=0.30,
                        ultimo_codigo_saida=-1,
                        ultimo_resumo=motivo_cb[:120],
                    )
            self._emitir_telemetria(
                NivelTelemetria.AVISO,
                f"[SPORE-{slot if slot is not None else '?'}] {motivo_cb}",
                {"tarefa_id": tarefa.tarefa_id, "alvo": tarefa.alvo_recurso},
            )
            env.resultado = res_cb
            env.evento_fim.set()
            return
        if reservou_ho:
            env.eh_sonda_half_open = True

        pedir_sonda: Optional[Tuple[str, int]] = None
        if (
            tarefa.dominio == DominioOperacional.REDE_SONDA
            and (not tarefa.argv or tarefa.argv[0] in ("tcp_sonda", "probe"))
        ):
            porta_sonda_eff = tarefa.porta
            if porta_sonda_eff is None and len(tarefa.argv) >= 2:
                ult_tok = str(tarefa.argv[-1] or "").strip()
                if ult_tok.isdigit() and 1 <= int(ult_tok) <= 65535:
                    porta_sonda_eff = int(ult_tok)
                elif ":" in ult_tok and ult_tok.rsplit(":", 1)[1].isdigit():
                    p_colon = int(ult_tok.rsplit(":", 1)[1])
                    if 1 <= p_colon <= 65535:
                        porta_sonda_eff = p_colon
            if porta_sonda_eff is not None:
                pedir_sonda = (tarefa.alvo_recurso, int(porta_sonda_eff))

        timeout_eff = tarefa.timeout_s if (tarefa.timeout_s is not None and tarefa.timeout_s > 0.0) else self._default_timeout_s
        inicio_ns = time.monotonic_ns()
        casta = "batedor"
        peso_chassi = "LEVE"
        postura = "RED"
        desfecho_registrado = False
        ocupado_incrementado = False
        try:
            casta, peso_chassi, postura = self._resolver_casta_e_peso(tarefa)
            with self._lock:
                self._workers_ocupados += 1
                ocupado_incrementado = True
                if slot is not None:
                    prev_st = self._slots_estado.get(slot)
                    self._slots_estado[slot] = SlotSporeEstado(
                        slot_id=slot,
                        estado="EXECUTANDO",
                        tarefa_id=tarefa.tarefa_id,
                        ferramenta=tarefa.ferramenta,
                        alvo_recurso=tarefa.alvo_recurso,
                        inicio_monotonic_ns=inicio_ns,
                        ultima_latencia_ms=prev_st.ultima_latencia_ms if prev_st else 0.0,
                        confianca_sprt=prev_st.confianca_sprt if prev_st else 0.0,
                        paranoia=prev_st.paranoia if prev_st else 0.0,
                        estado_hac=prev_st.estado_hac if prev_st else "NORMAL",
                        ultimo_codigo_saida=None,
                        ultimo_resumo=f"forjando {casta} ({peso_chassi}) -> {tarefa.alvo_recurso}",
                        fase_viva="FORJA",
                        dna_curto="",
                        casta=casta,
                        peso_chassi=peso_chassi,
                        postura=postura,
                        arquivo_genoma="",
                        energia=1.0,
                        ruido=0.0,
                        micro_decisao="forjando",
                        concluido_monotonic_ns=0,
                    )
            self._emitir_telemetria(
                NivelTelemetria.EXEC,
                f"[FORJA] [SPORE-{slot if slot is not None else '?'}] {casta}/{peso_chassi} ({postura}) -> {tarefa.alvo_recurso}",
                {"slot": slot, "tarefa_id": tarefa.tarefa_id, "ferramenta": tarefa.ferramenta, "casta": casta, "peso": peso_chassi},
            )
            yuki, nythral, chave_fer, geracao_snap, epi_snap = self._obter_motores_sintese()
            missao_rotulo = tarefa.missao_desc or f"{tarefa.ferramenta}@{tarefa.alvo_recurso}"
            chassis = nythral.sintentizar_spore(
                perfil=casta,
                chave_feromonio=chave_fer,
                geracao=geracao_snap,
                epigenetica=epi_snap,
                yuki=yuki,
                taxa_mutacao=0.02,
                postura=postura,
                alvo=tarefa.alvo_recurso,
                missao=missao_rotulo,
                genoma_mgr=self._genoma_mgr,
            )
            arq_genoma_str = str(chassis.arquivo_genoma or "")
            with self._lock:
                if slot is not None:
                    cur_s = self._slots_estado.get(slot)
                    if cur_s is not None and cur_s.estado == "EXECUTANDO":
                        self._slots_estado[slot] = SlotSporeEstado(
                            slot_id=slot,
                            estado="EXECUTANDO",
                            tarefa_id=tarefa.tarefa_id,
                            ferramenta=tarefa.ferramenta,
                            alvo_recurso=tarefa.alvo_recurso,
                            inicio_monotonic_ns=inicio_ns,
                            ultima_latencia_ms=cur_s.ultima_latencia_ms,
                            confianca_sprt=chassis.estado.confianca,
                            paranoia=chassis.estado.paranoia,
                            estado_hac=cur_s.estado_hac,
                            ultimo_codigo_saida=None,
                            ultimo_resumo=f"{casta} ({chassis.dna}) -> {tarefa.alvo_recurso}",
                            fase_viva="CAMPO",
                            dna_curto=chassis.dna,
                            casta=casta,
                            peso_chassi=peso_chassi,
                            postura=postura,
                            arquivo_genoma=arq_genoma_str,
                            energia=chassis.estado.energia,
                            ruido=chassis.estado.ruido,
                            micro_decisao="campo",
                            concluido_monotonic_ns=0,
                        )
            self._emitir_telemetria(
                NivelTelemetria.EXEC,
                f"[GENOMA] Spores_Genoma/{os.path.basename(arq_genoma_str) if arq_genoma_str else chassis.dna} ({casta}/{peso_chassi})",
                {"slot": slot, "dna": chassis.dna, "casta": casta, "arquivo_genoma": arq_genoma_str},
            )

            def _on_micro_step(step_dict: Dict[str, Any]) -> None:
                sk_n = str(step_dict.get("skill", "") or "")
                dir_n = str(step_dict.get("diretiva", "") or "")
                mic_lbl = f"{sk_n}:{dir_n}"[:40] if (sk_n or dir_n) else "campo"
                with self._lock:
                    if slot is not None:
                        st_v = self._slots_estado.get(slot)
                        if st_v is not None and st_v.estado == "EXECUTANDO":
                            self._slots_estado[slot] = SlotSporeEstado(
                                slot_id=slot,
                                estado="EXECUTANDO",
                                tarefa_id=st_v.tarefa_id,
                                ferramenta=st_v.ferramenta,
                                alvo_recurso=st_v.alvo_recurso,
                                inicio_monotonic_ns=st_v.inicio_monotonic_ns,
                                ultima_latencia_ms=st_v.ultima_latencia_ms,
                                confianca_sprt=float(step_dict.get("confianca", st_v.confianca_sprt)),
                                paranoia=float(step_dict.get("paranoia", st_v.paranoia)),
                                estado_hac=st_v.estado_hac,
                                ultimo_codigo_saida=st_v.ultimo_codigo_saida,
                                ultimo_resumo=str(step_dict.get("resumo") or st_v.ultimo_resumo)[:120],
                                fase_viva="CAMPO",
                                dna_curto=st_v.dna_curto,
                                casta=st_v.casta,
                                peso_chassi=st_v.peso_chassi,
                                postura=st_v.postura,
                                arquivo_genoma=st_v.arquivo_genoma,
                                energia=float(step_dict.get("energia", st_v.energia)),
                                ruido=float(step_dict.get("ruido", st_v.ruido)),
                                micro_decisao=mic_lbl,
                                concluido_monotonic_ns=0,
                            )
                if int(step_dict.get("passo", 1) or 1) == 1 or not bool(step_dict.get("sucesso", True)):
                    self._emitir_telemetria(
                        NivelTelemetria.EXEC,
                        f"[MICRO] [{chassis.dna}] {mic_lbl} | En={float(step_dict.get('energia', 1.0)):.2f} Par={float(step_dict.get('paranoia', 0.0)):.2f}",
                        {"slot": slot, "dna": chassis.dna, "passo": step_dict.get("passo")},
                    )

            resultados_box: List[ResultadoExecucaoTerminal] = []
            payload_box: Dict[str, Any] = {}
            chave_epi = f"{tarefa.alvo_recurso}:{int(tarefa.porta)}" if tarefa.porta is not None else tarefa.alvo_recurso

            if tarefa.executor_campo is not None:
                exec_fn = tarefa.executor_campo

                def _etapa_custom(ctx: Dict[str, Any]) -> Dict[str, Any]:
                    ctx_comp = {
                        **ctx,
                        "tarefa": tarefa,
                        "chassis": chassis,
                        "dna": chassis.dna,
                        "casta": casta,
                        "peso_chassi": peso_chassi,
                        "postura": postura,
                        "slot": slot,
                        "colonia": self,
                        "arquivo_genoma": arq_genoma_str,
                        "genoma_operacional": tarefa.genoma_operacional,
                    }
                    out = exec_fn(ctx_comp)
                    if isinstance(out.get("payload"), dict):
                        payload_box.update(out["payload"])
                    if isinstance(out.get("resultado_terminal"), ResultadoExecucaoTerminal):
                        resultados_box.append(out["resultado_terminal"])
                    return out

                ciclo_info = chassis.executar_ciclo_autonomo_campo(
                    alvo=tarefa.alvo_recurso,
                    missao=missao_rotulo,
                    executor_etapa=_etapa_custom,
                    sensores_iniciais=None,
                    on_micro_step=_on_micro_step,
                    evento_parada=self._stop_event,
                    max_passos=max(1, int(chassis.spec_chassi.max_retries) + 1),
                    exploracao=0.05,
                )
                # Persiste Genoma Operacional fenotípico no arquivo Spores_Genoma/spore_<dna8>.json (Onda 3)
                gen_op_final = payload_box.get("genoma_operacional") or tarefa.genoma_operacional
                if isinstance(gen_op_final, dict) and arq_genoma_str and self._genoma_mgr is not None:
                    try:
                        self._genoma_mgr.finalizar_genoma(
                            arq_genoma_str,
                            status_ciclo=str(ciclo_info.get("status_ciclo", "CONCLUIDO")),
                            estado_cognitivo=chassis.estado,
                            recompensa=float(ciclo_info.get("recompensa", 0.0)),
                            delta_sinaptico=ciclo_info.get("delta_sinaptico"),
                            resumo=str(ciclo_info.get("status_ciclo", "CONCLUIDO")),
                            pesos_neurais=chassis.cerebro.pesos,
                            genoma_operacional=gen_op_final,
                        )
                    except Exception as exc_go:
                        logger.debug("[COLONIA] Persistência de genoma_operacional ignorada: %s", exc_go)
                dur_total_ms = round((time.monotonic_ns() - inicio_ns) / 1_000_000.0, 2)
                if resultados_box:
                    res = resultados_box[-1]
                else:
                    ok_c = ciclo_info.get("status_ciclo") == "CONCLUIDO"
                    res = ResultadoExecucaoTerminal(
                        comando=tarefa.argv or (casta, tarefa.alvo_recurso),
                        binario=tarefa.ferramenta or casta,
                        returncode=0 if ok_c else 1,
                        stdout=str(payload_box.get("resumo_stdout", ciclo_info.get("resumo", ""))),
                        stderr="" if ok_c else str(payload_box.get("erro", ciclo_info.get("status_ciclo", "RECUO"))),
                        duracao_ms=dur_total_ms,
                        timed_out=False,
                        causa=CausaErroTerminal.SUCESSO if ok_c else CausaErroTerminal.RUNTIME_ERROR,
                        classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                        flags_invalidas_detectadas=(),
                        arvore_encerrada_limpa=True,
                    )
            else:
                def _etapa_cli(ctx: Dict[str, Any]) -> Dict[str, Any]:
                    res_cli = self._mother.orquestrar_missao_ferramenta(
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
                    resultados_box.append(res_cli)
                    ok_cli = res_cli.causa == CausaErroTerminal.SUCESSO
                    dec_pos = (
                        self._mother.obter_telemetria_escudo(chave_epi)
                        if hasattr(self._mother, "obter_telemetria_escudo")
                        else None
                    )
                    p_seg = float(getattr(dec_pos, "probabilidade_posterior", 0.85 if ok_cli else 0.35)) if dec_pos is not None else (0.85 if ok_cli else 0.35)
                    par_v = float(getattr(dec_pos, "paranoia", 0.0)) if dec_pos is not None else 0.0
                    return {
                        "sucesso": ok_cli,
                        "concluido": True,
                        "recompensa": 12.0 if ok_cli else -6.0,
                        "delta_paranoia": par_v - chassis.estado.paranoia,
                        "prob_seguro": p_seg,
                        "prob_armadilha": max(0.0, min(1.0, 1.0 - p_seg)),
                        "resumo": f"{tarefa.ferramenta} rc={res_cli.returncode} ({res_cli.duracao_ms:.0f}ms)",
                    }

                ciclo_info = chassis.executar_ciclo_autonomo_campo(
                    alvo=tarefa.alvo_recurso,
                    missao=missao_rotulo,
                    executor_etapa=_etapa_cli,
                    sensores_iniciais=None,
                    on_micro_step=_on_micro_step,
                    evento_parada=self._stop_event,
                    max_passos=1,
                    exploracao=0.05,
                )
                if resultados_box:
                    res = resultados_box[-1]
                else:
                    res = self._resultado_abortado(
                        tarefa,
                        f"SPORE_{ciclo_info.get('status_ciclo', 'RECUO')}: ciclo interrompido antes do despacho CLI.",
                        causa=CausaErroTerminal.PERMISSION_DENIED,
                        classe=ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE,
                    )

            # Realimenta HemisferioYuki com pesos refinados pelo MicroCerebroSpore no campo
            lock_m = getattr(self._mother, "_state_lock", None)
            if lock_m is not None:
                with lock_m:
                    bateu_rec = yuki.absorver_experiencia(casta, chassis)
                    if bateu_rec and hasattr(self._mother, "salvar_sinapses_yuki"):
                        opcodes_atuais = getattr(yuki, "ultimo_binario_sintetizado", None)
                        if opcodes_atuais is None and hasattr(self._mother, "carregar_sinapses_yuki"):
                            prev_sin = self._mother.carregar_sinapses_yuki(casta)
                            if prev_sin is not None and len(prev_sin) >= 3:
                                opcodes_atuais = prev_sin[2]
                        self._mother.salvar_sinapses_yuki(
                            perfil=casta,
                            recorde=float(yuki.recorde_recompensa.get(casta, chassis.recompensa_acumulada)),
                            pesos=[linha[:] for linha in chassis.cerebro.pesos],
                            opcodes_sintetizados=opcodes_atuais,
                        )
            else:
                yuki.absorver_experiencia(casta, chassis)

            env.extra_campo.update(payload_box)
            env.extra_campo["spore_ciclo"] = {
                "dna": chassis.dna,
                "casta": casta,
                "peso_chassi": peso_chassi,
                "postura": postura,
                "arquivo_genoma": arq_genoma_str,
                "delta_sinaptico": ciclo_info.get("delta_sinaptico", 0.0),
                "recompensa": ciclo_info.get("recompensa", 0.0),
                "status_ciclo": ciclo_info.get("status_ciclo", "CONCLUIDO"),
            }

            self._registrar_desfecho_cb(tarefa, res)
            desfecho_registrado = True

            dec_esc = (
                self._mother.obter_telemetria_escudo(chave_epi)
                if hasattr(self._mother, "obter_telemetria_escudo")
                else None
            )
            conf_sprt = float(getattr(dec_esc, "probabilidade_posterior", chassis.estado.confianca)) if dec_esc is not None else float(chassis.estado.confianca)
            par_slot = max(
                float(getattr(dec_esc, "paranoia", 0.0)) if dec_esc is not None else 0.0,
                float(chassis.estado.paranoia),
            )
            hac_str = "HAC" if (dec_esc is not None and bool(getattr(dec_esc, "modo_contingencia_hac", False))) else "NORMAL"
            err_up = (res.stderr or "").upper()
            if res.causa == CausaErroTerminal.SUCESSO:
                if tarefa.ferramenta == "escritor_lab":
                    linhas_lab = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
                    det_lab = " ".join(linhas_lab[1:3])[:90] if len(linhas_lab) > 1 else f"OK ({res.duracao_ms:.1f}ms)"
                    resumo_txt = f"[ESCRITOR_LAB] {det_lab}"
                else:
                    resumo_txt = f"OK ({res.duracao_ms:.1f}ms)"
                nivel_ev = NivelTelemetria.SUCESSO
                fase_fim = "OK"
            elif "POLITICA_NEGADA" in err_up or "VETOED_FAIL_CLOSED" in err_up:
                resumo_txt = f"BLOQUEADO_POLICY: {(res.stderr or '')[:90]}"
                nivel_ev = NivelTelemetria.ABORT
                fase_fim = "MORTO"
            else:
                resumo_txt = f"{res.causa.value}: {(res.stderr or '')[:90]}"
                nivel_ev = NivelTelemetria.FALHA
                fase_fim = "MORTO"

            concl_ns = time.monotonic_ns()
            with self._lock:
                self._concluidas += 1
                if res.causa != CausaErroTerminal.SUCESSO:
                    self._falhas += 1
                self._soma_latencia_ms += float(res.duracao_ms)
                if slot is not None:
                    estado_pos = "PAUSADO" if self._estado == EstadoColonia.PAUSADA else "DORMINDO"
                    cur_slot = self._slots_estado.get(slot)
                    self._slots_estado[slot] = SlotSporeEstado(
                        slot_id=slot,
                        estado=estado_pos,
                        tarefa_id=tarefa.tarefa_id,
                        ferramenta=tarefa.ferramenta,
                        alvo_recurso=tarefa.alvo_recurso,
                        inicio_monotonic_ns=inicio_ns,
                        ultima_latencia_ms=round(float(res.duracao_ms), 2),
                        confianca_sprt=round(conf_sprt, 4),
                        paranoia=round(par_slot, 3),
                        estado_hac=hac_str,
                        ultimo_codigo_saida=res.returncode,
                        ultimo_resumo=resumo_txt,
                        fase_viva=fase_fim,
                        dna_curto=chassis.dna,
                        casta=casta,
                        peso_chassi=peso_chassi,
                        postura=postura,
                        arquivo_genoma=arq_genoma_str,
                        energia=round(float(chassis.estado.energia), 3),
                        ruido=round(float(chassis.estado.ruido), 3),
                        micro_decisao=cur_slot.micro_decisao if cur_slot else "fim",
                        concluido_monotonic_ns=concl_ns,
                    )
            self._emitir_telemetria(
                nivel_ev,
                f"[SPORE-{slot if slot is not None else '?'}] [{chassis.dna}] {tarefa.ferramenta} ({tarefa.alvo_recurso}) -> {resumo_txt}",
                {"slot": slot, "dna": chassis.dna, "causa": res.causa.value, "rc": res.returncode},
            )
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
                if slot is not None:
                    prev_err = self._slots_estado.get(slot)
                    self._slots_estado[slot] = SlotSporeEstado(
                        slot_id=slot,
                        estado="ERRO",
                        tarefa_id=tarefa.tarefa_id,
                        ferramenta=tarefa.ferramenta,
                        alvo_recurso=tarefa.alvo_recurso,
                        inicio_monotonic_ns=inicio_ns,
                        ultimo_codigo_saida=-1,
                        ultimo_resumo=f"{type(exc).__name__}: {exc}"[:120],
                        fase_viva="MORTO",
                        dna_curto=prev_err.dna_curto if prev_err else "",
                        casta=casta,
                        peso_chassi=peso_chassi,
                        postura=postura,
                        arquivo_genoma=prev_err.arquivo_genoma if prev_err else "",
                        concluido_monotonic_ns=time.monotonic_ns(),
                    )
            self._emitir_telemetria(
                NivelTelemetria.FALHA,
                f"[SPORE-{slot if slot is not None else '?'}] ERRO: {type(exc).__name__}: {exc}",
                {"slot": slot, "tarefa_id": tarefa.tarefa_id},
            )
            env.erro = exc
            env.resultado = res_err
        finally:
            if not desfecho_registrado:
                self._liberar_reserva_cb(env)
            with self._lock:
                if ocupado_incrementado:
                    self._workers_ocupados = max(0, self._workers_ocupados - 1)
                self._envelopes_em_curso.pop(tarefa.tarefa_id, None)
            env.evento_fim.set()

    def _worker_loop(self, slot: int) -> None:
        try:
            while not self._stop_event.is_set():
                with self._lock:
                    if slot >= self._max_spores or self._estado in (
                        EstadoColonia.PARADA,
                        EstadoColonia.ENCERRANDO,
                    ):
                        break
                    cur_st = self._slots_estado.get(slot)
                    if self._estado == EstadoColonia.PAUSADA:
                        if cur_st is None or cur_st.estado != "PAUSADO":
                            self._slots_estado[slot] = SlotSporeEstado(
                                slot_id=slot,
                                estado="PAUSADO",
                                tarefa_id=cur_st.tarefa_id if cur_st else "",
                                ferramenta=cur_st.ferramenta if cur_st else "",
                                alvo_recurso=cur_st.alvo_recurso if cur_st else "",
                                ultima_latencia_ms=cur_st.ultima_latencia_ms if cur_st else 0.0,
                                confianca_sprt=cur_st.confianca_sprt if cur_st else 0.0,
                                paranoia=cur_st.paranoia if cur_st else 0.0,
                                estado_hac=cur_st.estado_hac if cur_st else "NORMAL",
                                ultimo_codigo_saida=cur_st.ultimo_codigo_saida if cur_st else None,
                                ultimo_resumo=cur_st.ultimo_resumo if cur_st else "",
                            )
                    elif cur_st is None:
                        self._slots_estado[slot] = SlotSporeEstado(slot_id=slot, estado="DORMINDO")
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
                    self._executar_envelope(env, slot=slot)
                finally:
                    self._task_queue.task_done()
        finally:
            with self._lock:
                if slot >= self._max_spores:
                    self._slots_estado.pop(slot, None)
                else:
                    prev_st = self._slots_estado.get(slot)
                    self._slots_estado[slot] = SlotSporeEstado(
                        slot_id=slot,
                        estado="ENCERRADO",
                        tarefa_id=prev_st.tarefa_id if prev_st else "",
                        ferramenta=prev_st.ferramenta if prev_st else "",
                        alvo_recurso=prev_st.alvo_recurso if prev_st else "",
                        ultima_latencia_ms=prev_st.ultima_latencia_ms if prev_st else 0.0,
                        confianca_sprt=prev_st.confianca_sprt if prev_st else 0.0,
                        paranoia=prev_st.paranoia if prev_st else 0.0,
                        estado_hac=prev_st.estado_hac if prev_st else "NORMAL",
                        ultimo_codigo_saida=prev_st.ultimo_codigo_saida if prev_st else None,
                        ultimo_resumo=prev_st.ultimo_resumo if prev_st else "",
                    )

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
            with self._lock:
                self._reciclar_slots_expirados_locked()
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

    def executar_lote_campo(
        self,
        tarefas: Sequence[TarefaColonia],
        timeout_lote_s: float = 60.0,
        stop_event: Optional[threading.Event] = None,
    ) -> List[Tuple[ResultadoExecucaoTerminal, Dict[str, Any]]]:
        """
        Executa um lote de tarefas de campo pelo pool bounded `max_spores` da Colônia Viva
        com suporte a cancelamento cooperativo (`stop_event`), retornando
        `(ResultadoExecucaoTerminal, extra_campo)` na ordem das tarefas submetidas (ADR-049).
        """
        if not tarefas:
            return []
        self._sincronizar_config_runtime()
        if self._estado == EstadoColonia.PARADA:
            self.iniciar()

        prazo = time.monotonic() + max(0.5, float(timeout_lote_s))
        envelopes: List[Tuple[TarefaColonia, Optional[_EnvelopeTarefa]]] = []
        for t in tarefas:
            if stop_event is not None and stop_event.is_set():
                env_ab = _EnvelopeTarefa(
                    tarefa=t,
                    evento_fim=threading.Event(),
                    resultado=self._resultado_abortado(
                        t,
                        "ABORTADO_OPERADOR: cancelamento cooperativo antes do enfileiramento.",
                        causa=CausaErroTerminal.TIMEOUT_OR_STALL,
                    ),
                )
                env_ab.evento_fim.set()
                envelopes.append((t, env_ab))
                continue

            ok, env = self._enfileirar_envelope(t, propagar_full=False)
            if not ok and env is None:
                submetido = False
                while time.monotonic() < prazo:
                    if stop_event is not None and stop_event.is_set():
                        break
                    ok2, env2 = self._enfileirar_envelope(t, propagar_full=False)
                    if ok2 or env2 is not None:
                        envelopes.append((t, env2))
                        submetido = True
                        break
                    time.sleep(0.01)
                if not submetido:
                    motivo_rej = (
                        "ABORTADO_OPERADOR: cancelamento cooperativo na fila."
                        if (stop_event is not None and stop_event.is_set())
                        else "FILA_COLONIA_SATURADA: limite de backpressure excedido no lote."
                    )
                    env_full = _EnvelopeTarefa(
                        tarefa=t,
                        evento_fim=threading.Event(),
                        resultado=self._resultado_abortado(
                            t,
                            motivo_rej,
                            causa=CausaErroTerminal.TIMEOUT_OR_STALL,
                        ),
                    )
                    env_full.evento_fim.set()
                    envelopes.append((t, env_full))
            else:
                envelopes.append((t, env))

        saida: List[Tuple[ResultadoExecucaoTerminal, Dict[str, Any]]] = []
        aborto_propagado = False
        for t, env in envelopes:
            if env is None:
                saida.append(
                    (
                        self._resultado_abortado(t, "FALHA_SUBMISSAO_LOTE", CausaErroTerminal.RUNTIME_ERROR),
                        {},
                    )
                )
                continue
            while not env.evento_fim.is_set():
                if stop_event is not None and stop_event.is_set():
                    if not aborto_propagado and self._harness is not None:
                        aborto_propagado = True
                        self._harness.abortar_execucoes_ativas()
                    break
                if self._stop_event.is_set():
                    break
                restante = prazo - time.monotonic()
                if restante <= 0.0:
                    break
                env.evento_fim.wait(timeout=min(0.05, max(0.01, restante)))

            if env.evento_fim.is_set() and env.resultado is not None:
                saida.append((env.resultado, dict(env.extra_campo)))
            elif stop_event is not None and stop_event.is_set():
                saida.append(
                    (
                        self._resultado_abortado(
                            t,
                            "ABORTADO_OPERADOR: cancelamento cooperativo em curso.",
                            causa=CausaErroTerminal.TIMEOUT_OR_STALL,
                        ),
                        dict(env.extra_campo),
                    )
                )
            else:
                saida.append(
                    (
                        self._resultado_abortado(
                            t,
                            "TIMEOUT_OR_STALL: onda atingiu prazo máximo.",
                            causa=CausaErroTerminal.TIMEOUT_OR_STALL,
                        ),
                        dict(env.extra_campo),
                    )
                )
        return saida

    def executar_tarefa_campo(
        self,
        tarefa: TarefaColonia,
        timeout_s: float = 60.0,
    ) -> Tuple[ResultadoExecucaoTerminal, Dict[str, Any]]:
        """
        Submete uma única tarefa de campo (`operador_web`, `operador_ssh`, `defensor_blue`, etc.)
        pelo pool de Spores da Colônia Viva e retorna `(ResultadoExecucaoTerminal, extra_campo)`.
        """
        self._sincronizar_config_runtime()
        if self._estado == EstadoColonia.PARADA:
            self.iniciar()

        if threading.current_thread().name.startswith("HivemindSpore-"):
            env_dir = _EnvelopeTarefa(tarefa=tarefa, evento_fim=threading.Event())
            self._executar_envelope(env_dir, slot=None)
            res_dir = env_dir.resultado or self._resultado_abortado(tarefa, "EXECUCAO_DIRETA_VAZIA")
            return res_dir, dict(env_dir.extra_campo)

        prazo = time.monotonic() + max(0.5, float(timeout_s))
        ok, env = self._enfileirar_envelope(tarefa, propagar_full=False)
        if not ok and env is None:
            while time.monotonic() < prazo:
                ok, env = self._enfileirar_envelope(tarefa, propagar_full=False)
                if ok or env is not None:
                    break
                time.sleep(0.01)
        if env is None:
            return (
                self._resultado_abortado(
                    tarefa,
                    "FILA_COLONIA_SATURADA: tarefa de campo rejeitada.",
                    causa=CausaErroTerminal.TIMEOUT_OR_STALL,
                ),
                {},
            )
        restante = max(0.05, prazo - time.monotonic())
        if not env.evento_fim.wait(timeout=restante) or env.resultado is None:
            return (
                self._resultado_abortado(
                    tarefa,
                    "TIMEOUT_OR_STALL: tarefa de campo atingiu prazo máximo.",
                    causa=CausaErroTerminal.TIMEOUT_OR_STALL,
                ),
                dict(env.extra_campo),
            )
        return env.resultado, dict(env.extra_campo)

    def parar(self, aguardar_s: float = 5.0) -> None:
        """Encerra ordenadamente pool, actor loop e subprocessos ativos sem vazamento de threads."""
        with self._lock:
            if self._estado == EstadoColonia.PARADA and not any(t.is_alive() for _, t in self._workers):
                if self._temp_genoma_finalizer is not None and self._temp_genoma_finalizer.alive:
                    self._temp_genoma_finalizer()
                    self._temp_genoma_dir = None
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

        if self._temp_genoma_finalizer is not None and self._temp_genoma_finalizer.alive:
            self._temp_genoma_finalizer()
            self._temp_genoma_dir = None

    def obter_telemetria(self) -> TelemetriaColonia:
        """Retorna telemetria thread-safe do pool, slots, fila, paranoia real e circuit breakers abertos."""
        agora = time.monotonic()
        escudo = getattr(self._mother, "escudo_rta", None)
        hac_ativo = bool(getattr(escudo, "modo_contingencia_hac", False)) if escudo is not None else False
        agora_ns = time.monotonic_ns()
        with self._lock:
            self._podar_slots_mortos_locked()
            self._reciclar_slots_expirados_locked(agora_ns=agora_ns)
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
            slots_ord = tuple(self._slots_estado[k] for k in sorted(self._slots_estado.keys()))
            spores_exec = sum(1 for s in slots_ord if s.estado == "EXECUTANDO")
            spores_dorm = sum(1 for s in slots_ord if s.estado == "DORMINDO")
            spores_paus = sum(1 for s in slots_ord if s.estado == "PAUSADO")
            paranoia_col = max((s.paranoia for s in slots_ord), default=0.0)
            esc_global = (
                self._mother.obter_telemetria_escudo()
                if hasattr(self._mother, "obter_telemetria_escudo")
                else None
            )
            if esc_global is not None and (spores_exec > 0 or getattr(esc_global, "estado_rta", "") == "CAMPO_ATIVO"):
                paranoia_col = max(paranoia_col, float(getattr(esc_global, "paranoia", 0.0)))
            if abertos:
                paranoia_col = max(paranoia_col, 0.30)
            if hac_ativo:
                paranoia_col = max(paranoia_col, 0.25)
            confs = [s.confianca_sprt for s in slots_ord if s.confianca_sprt > 0.0]
            if confs:
                conf_med = round(sum(confs) / float(len(confs)), 4)
            elif esc_global is not None:
                conf_med = round(float(getattr(esc_global, "probabilidade_posterior", 0.0)), 4)
            else:
                conf_med = 0.0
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
                slots_spores=slots_ord,
                spores_executando=spores_exec,
                spores_dormindo=spores_dorm,
                spores_pausados=spores_paus,
                paranoia_colonia=round(min(0.95, paranoia_col), 3),
                confianca_media_sprt=conf_med,
                modo_contingencia_hac=hac_ativo,
            )
