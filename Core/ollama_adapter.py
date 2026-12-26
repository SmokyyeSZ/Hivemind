"""
========================================================================================
HIVEMIND — ADAPTADOR LLM REST LOCAL (OLLAMA)
Arquivo: Core/ollama_adapter.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. REST Local Loopback: Conecta-se a http://127.0.0.1:11434 (IPv4 explícito) sem violar o air-gap.
2. Não Bloqueante: Chamadas HTTP são despachadas em threading.Thread com retorno via queue.Queue.
3. Tratamento Resiliente: Timeout (default 60s) ou recusa de conexão ativam fallback determinístico
   com confianca = -1.0, auditando em historico_llm_inferencia quando db_path estiver configurado.
4. Preservação: Herda BaseLLMAdapter de llm_adapter.py sem alterar arquivos existentes.
========================================================================================
"""

from __future__ import annotations

import abc
import hashlib
import json
import logging
import os
import queue
import re
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import weakref
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from Core.deadline_context import DeadlineContext
except ImportError:
    from deadline_context import DeadlineContext  # type: ignore

logger = logging.getLogger("Hivemind.OllamaAdapter")

try:
    import requests
    TEM_REQUESTS = True
except ImportError:
    # HIVEMIND-AUDIT-FIX-007
    logger.warning(
        "[%s] Dependência 'requests' indisponível. Operando em modo degradado com urllib.",
        __name__,
    )
    TEM_REQUESTS = False
    requests = None  # type: ignore


@dataclass(frozen=True)
class RespostaLLMEstruturada:
    """Saída normalizada de inferência estruturada local."""

    decisao: str
    justificativa: str
    confianca_estimada: float
    acoes_recomendadas: List[str] = field(default_factory=list)
    resposta_raw: str = ""
    tokens_gerados: int = 0
    latencia_ms: int = 0
    erro_ou_fallback: bool = False


class BaseLLMAdapter(abc.ABC):
    """Interface abstrata para adaptadores de inferência local air-gapped."""

    @abc.abstractmethod
    def inferir_impasse(
        self,
        contexto_impasse: Dict[str, Any],
        timeout_segundos: float = 30.0,
    ) -> RespostaLLMEstruturada:
        """Submete o relatório do impasse para deliberação estruturada."""

    @abc.abstractmethod
    def inferir_homeostase(
        self,
        estado_enxame: Dict[str, Any],
        timeout_segundos: float = 30.0,
    ) -> RespostaLLMEstruturada:
        """Infere ajustes homeostáticos com base no estado operacional."""

    @abc.abstractmethod
    def enriquecer_evidencias_bayesianas(
        self,
        alvo_contexto: Dict[str, Any],
        evidencias_disponiveis: List[str],
        timeout_segundos: float = 30.0,
    ) -> RespostaLLMEstruturada:
        """Seleciona e classifica evidências contextuais relevantes."""

    @abc.abstractmethod
    def sintetizar_estrategia(
        self,
        contexto_campanha: Dict[str, Any],
        timeout_segundos: float = 30.0,
    ) -> RespostaLLMEstruturada:
        """Sintetiza novas táticas estruturadas."""

    def fechar(self) -> None:
        """Libera recursos nativos, conexões e sessões associadas ao adaptador LLM."""
        return None

    def __enter__(self) -> BaseLLMAdapter:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.fechar()

    @staticmethod
    def sanitizar_contexto_llm(dados: Dict[str, Any]) -> Dict[str, Any]:
        """Higieniza segredos, tokens, senhas e payloads binários antes da serialização ao LLM."""
        copia = json.loads(json.dumps(dados, default=str))

        def _higienizar_rec(obj: Any) -> Any:
            if isinstance(obj, dict):
                limpo = {}
                for k, v in obj.items():
                    k_lower = str(k).lower()
                    if any(
                        termo in k_lower
                        for termo in (
                            "chave",
                            "feromonio",
                            "token",
                            "secret",
                            "hmac",
                            "senha",
                            "password",
                            "passwd",
                            "passphrase",
                            "askpass",
                        )
                    ):
                        limpo[k] = "[SANITIZED_CRYPTOGRAPHIC_KEY]"
                    elif any(termo in k_lower for termo in ("opcodes_hex", "bytecode", "shellcode")):
                        limpo[k] = "[SANITIZED_BINARY_PAYLOAD]"
                    else:
                        limpo[k] = _higienizar_rec(v)
                return limpo
            if isinstance(obj, list):
                return [_higienizar_rec(elem) for elem in obj]
            return obj

        return _higienizar_rec(copia)


try:
    from Core.sqlite_gateway import GerenciadorSQLiteWAL, ModoBancoSQLite
except ImportError:
    try:
        from sqlite_gateway import GerenciadorSQLiteWAL, ModoBancoSQLite
    except ImportError:
        GerenciadorSQLiteWAL = None  # type: ignore
        ModoBancoSQLite = None  # type: ignore

ContextBuilder = Any  # Compatibilidade de assinatura sem acoplamento a módulo legado
SkillRegistry = Any
TrainingPipeline = Any


class EstadoCircuitBreaker(str, Enum):
    """Estados canônicos do disjuntor (Circuit Breaker) de inferência Ollama."""

    FECHADO = "FECHADO"
    ABERTO = "ABERTO"
    SEMI_ABERTO = "SEMI_ABERTO"


@dataclass(frozen=True)
class TelemetriaCircuitBreaker:
    """Snapshot auditável do estado atual do Circuit Breaker HTTP."""

    estado: EstadoCircuitBreaker
    falhas_consecutivas: int
    total_aberturas: int
    ultimo_erro: str
    restante_cooldown_s: float


@dataclass(frozen=True)
class ProntidaoBootOllama:
    """Diagnóstico auditável do handshake real `GET /api/tags` no boot."""

    disponivel: bool
    endpoint_url: str
    modelo_requisitado: str
    modelo_ativo: str
    modelos_instalados: Tuple[str, ...]
    substituicao_automatica: bool
    mensagem_diagnostico: str
    latencia_ms: int


_PREFERENCIA_MODELOS_BOOT: Tuple[str, ...] = (
    "mothermind",
    "qwen2.5-coder",
    "qwen",
    "llama",
    "deepseek",
    "mistral",
)


def _encerrar_gateway_finalizer(gw: Any) -> None:
    if gw is not None:
        try:
            gw.fechar()
        except Exception as exc:
            logger.debug("Finalizer do gateway SQLite ignorou erro no fechamento: %s", exc)


def _encerrar_sessoes_finalizer(sessoes: List[Any], lock: threading.Lock) -> None:
    with lock:
        pendentes = list(sessoes)
        sessoes.clear()
    for sess in pendentes:
        if sess is not None and hasattr(sess, "close"):
            try:
                sess.close()
            except Exception as exc:
                logger.debug("Finalizer HTTP ignorou erro ao fechar Session: %s", exc)


def detectar_nucleos_fisicos_cpu() -> Optional[int]:
    """
    Detecta de forma não-invasiva a quantidade de núcleos físicos de CPU no host.
    No Linux consulta `/sys/devices/system/cpu/cpu*/topology` (fallback `/proc/cpuinfo`);
    evita `os.cpu_count()` bruto em sistemas SMT quando topologia física estiver disponível.
    """
    try:
        sys_cpu = Path("/sys/devices/system/cpu")
        if sys_cpu.is_dir():
            pares_fisicos = set()
            for entrada in sys_cpu.iterdir():
                if not re.fullmatch(r"cpu\d+", entrada.name):
                    continue
                online_path = entrada / "online"
                if online_path.is_file():
                    try:
                        if online_path.read_text(encoding="utf-8", errors="ignore").strip() == "0":
                            continue
                    except OSError as exc:
                        logger.debug("[CPU-TOPO] Leitura de %s ignorada: %s", online_path, exc)
                core_id_path = entrada / "topology" / "core_id"
                if not core_id_path.is_file():
                    continue
                core_id = core_id_path.read_text(encoding="utf-8", errors="ignore").strip()
                pkg_path = entrada / "topology" / "physical_package_id"
                pkg_id = (
                    pkg_path.read_text(encoding="utf-8", errors="ignore").strip()
                    if pkg_path.is_file()
                    else "0"
                )
                if core_id:
                    pares_fisicos.add((pkg_id or "0", core_id))
            if pares_fisicos:
                return max(1, len(pares_fisicos))
    except OSError as exc:
        logger.debug("[CPU-TOPO] Falha ao inspecionar sysfs CPU: %s", exc)

    try:
        proc_cpuinfo = Path("/proc/cpuinfo")
        if proc_cpuinfo.is_file():
            texto = proc_cpuinfo.read_text(encoding="utf-8", errors="ignore")
            pares_proc = set()
            cores_por_pkg = 0
            pkg_atual = "0"
            core_atual = ""
            for linha in texto.splitlines():
                ls = linha.strip()
                if not ls:
                    if core_atual:
                        pares_proc.add((pkg_atual, core_atual))
                    pkg_atual = "0"
                    core_atual = ""
                    continue
                if ":" not in ls:
                    continue
                chave, valor = (p.strip() for p in ls.split(":", 1))
                ch_low = chave.lower()
                if ch_low == "physical id":
                    pkg_atual = valor or "0"
                elif ch_low == "core id":
                    core_atual = valor
                elif ch_low == "cpu cores" and valor.isdigit():
                    cores_por_pkg = max(cores_por_pkg, int(valor))
            if core_atual:
                pares_proc.add((pkg_atual, core_atual))
            if pares_proc:
                return max(1, len(pares_proc))
            if cores_por_pkg > 0:
                return cores_por_pkg
    except OSError as exc:
        logger.debug("[CPU-TOPO] Falha ao ler /proc/cpuinfo: %s", exc)

    logicos = os.cpu_count()
    if logicos is not None and logicos >= 1:
        return max(1, logicos // 2) if logicos >= 2 else int(logicos)
    return None


def resolver_num_thread_efetivo(num_thread: Optional[int]) -> Optional[int]:
    """
    Normaliza `num_thread`:
    - `None` -> autodetecção de núcleos físicos (`detectar_nucleos_fisicos_cpu()`);
    - `0` -> retorna `None` (delega escolha de threads ao daemon Ollama);
    - `N > 0` -> força `N`.
    """
    if num_thread is None:
        return detectar_nucleos_fisicos_cpu()
    if isinstance(num_thread, bool):
        raise ValueError(f"num_thread deve ser inteiro >= 0 (recebido: {num_thread!r}).")
    val = int(num_thread)
    if val < 0:
        raise ValueError(f"num_thread deve ser inteiro >= 0 (recebido: {num_thread!r}).")
    if val == 0:
        return None
    return val


class OllamaAdapter(BaseLLMAdapter):
    """
    Adaptador de inferência REST local para o daemon Ollama (http://127.0.0.1:11434).
    Implementa a interface BaseLLMAdapter com Circuit Breaker determinístico,
    política HTTP anti-retry 4xx, zero vazamento de descritores/sockets e suporte WAL.
    """

    SYSTEM_PROMPT_ESTRUTURADO = (
        "Você é o núcleo analítico de deliberação do projeto HIVEMIND (UFU/FACOM). "
        "Sua resposta deve ser EXCLUSIVAMENTE um objeto JSON válido, sem texto introdutório, "
        "sem blocos markdown e sem explicações externas. "
        "Campos obrigatórios: 'decisao', 'justificativa', 'confianca_estimada', 'acoes_recomendadas'."
    )

    def __init__(
        self,
        endpoint_url: str = "http://127.0.0.1:11434",
        modelo: str = "mothermind",  # HIVEMIND-MOTHER-PATCH-v1: Modelo soberano padrão mothermind
        timeout_segundos: float = 120.0,
        db_path: Optional[str] = None,
        context_builder: Optional[ContextBuilder] = None,  # HIVEMIND-MOTHER-PATCH-v2: Injeção de ContextBuilder
        training_pipeline: Optional[TrainingPipeline] = None,  # HIVEMIND-MOTHER-PATCH-v2: Injeção de TrainingPipeline
        skill_registry: Optional[SkillRegistry] = None,  # HIVEMIND-MOTHER-PATCH-v2: Injeção de SkillRegistry
        db_gateway: Optional[Any] = None,
        auditoria_interna: bool = True,
        limiar_falhas_cb: int = 3,
        janela_reset_cb_s: float = 30.0,
        max_tentativas: int = 2,
        usar_urllib: bool = False,
        keep_alive: str = "30m",
        num_ctx: Optional[int] = 6144,
        num_predict: Optional[int] = 320,
        desativar_thinking: bool = True,
        num_thread: Optional[int] = None,
        timeout_prefill_s: Optional[float] = None,
        timeout_stream_total_max_s: Optional[float] = None,
    ) -> None:
        if num_ctx is not None and (isinstance(num_ctx, bool) or int(num_ctx) <= 0):
            raise ValueError(f"num_ctx deve ser inteiro > 0 (recebido: {num_ctx!r}).")
        if num_predict is not None and (isinstance(num_predict, bool) or int(num_predict) <= 0):
            raise ValueError(f"num_predict deve ser inteiro > 0 (recebido: {num_predict!r}).")
        if timeout_prefill_s is not None and (
            isinstance(timeout_prefill_s, bool) or float(timeout_prefill_s) <= 0.0
        ):
            raise ValueError(
                f"timeout_prefill_s deve ser float > 0 (recebido: {timeout_prefill_s!r})."
            )
        if timeout_stream_total_max_s is not None and (
            isinstance(timeout_stream_total_max_s, bool) or float(timeout_stream_total_max_s) <= 0.0
        ):
            raise ValueError(
                "timeout_stream_total_max_s deve ser float > 0 "
                f"(recebido: {timeout_stream_total_max_s!r})."
            )

        self.endpoint_url = endpoint_url.rstrip("/")
        self.modelo = modelo
        self.timeout_segundos = max(0.05, float(timeout_segundos))
        self.db_path = db_path
        self.context_builder = context_builder
        self.training_pipeline = training_pipeline
        self.skill_registry = skill_registry
        self.db_gateway = db_gateway
        self.auditoria_interna = bool(auditoria_interna)
        self.limiar_falhas_cb = max(1, int(limiar_falhas_cb))
        self.janela_reset_cb_s = max(0.01, float(janela_reset_cb_s))
        self.max_tentativas = max(1, int(max_tentativas))
        self.usar_urllib = bool(usar_urllib)
        self.keep_alive = str(keep_alive or "30m").strip() or "30m"
        self.num_ctx: Optional[int] = int(num_ctx) if num_ctx is not None else None
        self.num_predict: Optional[int] = int(num_predict) if num_predict is not None else None
        self.desativar_thinking: bool = bool(desativar_thinking)
        self.num_thread_configurado: Optional[int] = (
            None if num_thread is None else int(num_thread)
        )
        self.num_thread: Optional[int] = resolver_num_thread_efetivo(num_thread)
        self.timeout_prefill_s: Optional[float] = (
            float(timeout_prefill_s) if timeout_prefill_s is not None else None
        )
        self.timeout_stream_total_max_s: Optional[float] = (
            float(timeout_stream_total_max_s) if timeout_stream_total_max_s is not None else None
        )

        self.lock = threading.Lock()
        self._cb_lock = threading.RLock()
        self._semi_aberto_lock = threading.RLock()
        self._cb_estado = EstadoCircuitBreaker.FECHADO
        self._cb_falhas_consecutivas = 0
        self._cb_total_aberturas = 0
        self._cb_ts_abertura = 0.0
        self._cb_ultimo_erro = ""
        self._gateway_interno: Optional[Any] = None
        self._gateway_finalizer: Optional[weakref.finalize] = None
        self.ultimo_diagnostico_boot: Optional[ProntidaoBootOllama] = None

        self._sessoes_local = threading.local()
        self._sessoes_livres: List[Any] = []
        self._sessoes_abertas: List[Any] = []
        self._fechado: bool = False
        self._warmup_iniciado: bool = False
        self._warmup_em_andamento: bool = False
        self._warmup_sucesso: Optional[bool] = None
        self._warmup_concluido_evt = threading.Event()
        self._progresso_lock = threading.Lock()
        self._progresso_ativo: Optional[Tuple[float, int]] = None
        self._aborto_ativo = threading.Event()
        self._respostas_ativas_lock = threading.Lock()
        self._respostas_ativas: Dict[int, Any] = {}
        self.ultima_metrica_inferencia: Optional[Dict[str, Any]] = None
        self._tok_s_ema: float = 0.0
        self._prefill_ms_ema: float = 0.0
        self._amostras_throughput: int = 0
        self._sessoes_finalizer: Optional[weakref.finalize] = weakref.finalize(
            self, _encerrar_sessoes_finalizer, self._sessoes_abertas, self.lock
        )

    @staticmethod
    def _eh_loopback(url: str) -> bool:
        host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
        return host in {"127.0.0.1", "localhost", "::1"}

    def vincular_governanca(
        self,
        db_gateway: Optional[Any],
        context_builder: Optional[Any] = None,
        training_pipeline: Optional[Any] = None,
        skill_registry: Optional[Any] = None,
        auditoria_interna: bool = False,
    ) -> None:
        """Vincula a infraestrutura WAL/Meta-Córtex da MotherMind evitando dupla auditoria."""
        with self.lock:
            if db_gateway is not None:
                self.db_gateway = db_gateway
            if context_builder is not None:
                self.context_builder = context_builder
            if training_pipeline is not None:
                self.training_pipeline = training_pipeline
            if skill_registry is not None:
                self.skill_registry = skill_registry
            self.auditoria_interna = bool(auditoria_interna)

    def fechar(self) -> None:
        """Libera gateway SQLite interno e fecha todas as sessões HTTP do pool sem vazamentos."""
        with self.lock:
            self._fechado = True
            gw = self._gateway_interno
            self._gateway_interno = None
            if self._gateway_finalizer is not None:
                self._gateway_finalizer.detach()
                self._gateway_finalizer = None
            self._sessoes_livres.clear()
            sessoes = list(self._sessoes_abertas)
            self._sessoes_abertas.clear()
            if self._sessoes_finalizer is not None:
                self._sessoes_finalizer.detach()
                self._sessoes_finalizer = None
            try:
                self._sessoes_local.sessao = None
            except AttributeError as exc:
                logger.debug("Sessão thread-local ausente ao fechar: %s", exc)
        for sess in sessoes:
            if sess is not None and hasattr(sess, "close"):
                try:
                    sess.close()
                except Exception as exc:
                    logger.debug("Erro ao fechar Session HTTP do pool: %s", exc)
        if gw is not None:
            gw.fechar()

    def _adquirir_sessao_requests(self, loopback: bool) -> Tuple[Optional[Any], bool]:
        """Adquire uma `requests.Session` livre do pool (ou cria uma nova) para uso exclusivo."""
        if not TEM_REQUESTS or requests is None:
            return None, False
        with self.lock:
            if self._fechado:
                return None, False
            if self._sessoes_livres:
                sessao = self._sessoes_livres.pop()
                if loopback:
                    sessao.trust_env = False
                self._sessoes_local.sessao = sessao
                return sessao, True
            nova_sessao = requests.Session()
            if loopback:
                nova_sessao.trust_env = False
            self._sessoes_abertas.append(nova_sessao)
            self._sessoes_local.sessao = nova_sessao
            return nova_sessao, True

    def _devolver_sessao_requests(self, sessao: Any, reutilizar: bool) -> None:
        if sessao is None:
            return
        fechar_agora = False
        with self.lock:
            if self._fechado or not reutilizar or sessao not in self._sessoes_abertas:
                if sessao in self._sessoes_abertas:
                    self._sessoes_abertas.remove(sessao)
                if sessao in self._sessoes_livres:
                    self._sessoes_livres.remove(sessao)
                fechar_agora = True
            elif sessao not in self._sessoes_livres:
                self._sessoes_livres.append(sessao)
        if fechar_agora and hasattr(sessao, "close"):
            try:
                sessao.close()
            except Exception as exc:
                logger.debug("Erro ao fechar Session HTTP descartada: %s", exc)

    def _construir_payload_chat(
        self,
        messages: Sequence[Dict[str, str]],
        stream: bool = False,
        fmt: Optional[Any] = None,
        options_extra: Optional[Dict[str, Any]] = None,
        modelo_override: Optional[str] = None,
        think_override: Optional[bool] = None,
        keep_alive_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        modelo_eff = str(modelo_override or "").strip() or self.modelo
        payload: Dict[str, Any] = {
            "model": modelo_eff,
            "messages": [dict(m) for m in messages],
            "stream": bool(stream),
        }
        ka_eff = str(keep_alive_override).strip() if keep_alive_override is not None else self.keep_alive
        if ka_eff:
            payload["keep_alive"] = ka_eff
        desativar_think = self.desativar_thinking if think_override is None else (not bool(think_override))
        if desativar_think:
            payload["think"] = False
        if fmt is not None:
            payload["format"] = dict(fmt) if isinstance(fmt, Mapping) else fmt
        opts: Dict[str, Any] = {}
        if self.num_ctx is not None:
            opts["num_ctx"] = int(self.num_ctx)
        if self.num_predict is not None:
            opts["num_predict"] = int(self.num_predict)
        if self.num_thread is not None:
            opts["num_thread"] = int(self.num_thread)
        if options_extra:
            opts.update(options_extra)
        if opts:
            payload["options"] = opts
        return payload

    def _atualizar_progresso_ativo(self, valor: Optional[Tuple[float, int]]) -> None:
        with self._progresso_lock:
            self._progresso_ativo = valor

    def obter_progresso_ativo(self) -> Optional[Tuple[float, int]]:
        """Retorna `(elapsed_s, eval_tokens)` da inferência ativa ou `None` quando ocioso."""
        with self._progresso_lock:
            return self._progresso_ativo

    def _registrar_resposta_ativa(self, resp: Any) -> None:
        if resp is None:
            return
        with self._respostas_ativas_lock:
            self._respostas_ativas[id(resp)] = resp
        if self._aborto_ativo.is_set():
            self._desbloquear_resposta_ativa(resp)

    def _remover_resposta_ativa(self, resp: Any) -> None:
        if resp is None:
            return
        with self._respostas_ativas_lock:
            self._respostas_ativas.pop(id(resp), None)

    def solicitar_aborto_inferencia(self) -> int:
        """Ativa aborto cooperativo e desbloqueia respostas HTTP ativas sem envenenar o Circuit Breaker."""
        self._aborto_ativo.set()
        with self._respostas_ativas_lock:
            ativas = list(self._respostas_ativas.values())
        desbloqueadas = 0
        for resp in ativas:
            self._desbloquear_resposta_ativa(resp)
            desbloqueadas += 1
        return desbloqueadas

    def limpar_aborto_inferencia(self) -> None:
        """Limpa o sinal de aborto cooperativo para o próximo turno de inferência."""
        self._aborto_ativo.clear()

    def solicitar_aborto(self) -> None:
        """Alias do protocolo `LLMGateway` para ativação de aborto cooperativo."""
        self.solicitar_aborto_inferencia()

    def resetar_aborto(self) -> None:
        """Alias do protocolo `LLMGateway` para limpar sinal de aborto cooperativo."""
        self.limpar_aborto_inferencia()

    def _get_json_ollama(self, caminho: str, *, timeout_s: float = 2.0) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
        """Executa GET JSON leve (`/api/ps` ou `/api/tags`) respeitando loopback e zero vazamento de socket."""
        url = f"{self.endpoint_url}/{str(caminho).lstrip('/')}"
        loopback = self._eh_loopback(url)
        to = max(0.2, float(timeout_s))
        try:
            if TEM_REQUESTS and requests is not None and not self.usar_urllib:
                with requests.Session() as sessao:
                    if loopback:
                        sessao.trust_env = False
                    with sessao.get(url, timeout=to, headers={"Accept": "application/json"}) as resp:
                        if resp.status_code != 200:
                            return False, None, f"HTTP {resp.status_code} em {caminho}"
                        dados = resp.json()
                        return isinstance(dados, dict), (dados if isinstance(dados, dict) else None), None
            req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json"})
            opener = (
                urllib.request.build_opener(urllib.request.ProxyHandler({}))
                if loopback
                else urllib.request.build_opener()
            )
            try:
                with opener.open(req, timeout=to) as resp:
                    status = int(getattr(resp, "status", 200))
                    if status != 200:
                        return False, None, f"HTTP {status} em {caminho}"
                    raw = resp.read().decode("utf-8", errors="replace")
                    dados = json.loads(raw) if raw else {}
                    return isinstance(dados, dict), (dados if isinstance(dados, dict) else None), None
            except urllib.error.HTTPError as exc:
                try:
                    return False, None, f"HTTP {getattr(exc, 'code', 500)} em {caminho}"
                finally:
                    if hasattr(exc, "close"):
                        exc.close()
        except Exception as exc:
            return False, None, f"{type(exc).__name__}: {exc}"

    def listar_modelos_carregados(self, *, timeout_s: float = 2.0) -> Tuple[bool, List[str], Optional[str]]:
        """Consulta `GET /api/ps` retornando `(online, nomes_carregados, erro)`."""
        ok, dados, erro = self._get_json_ollama("/api/ps", timeout_s=timeout_s)
        if not ok or not isinstance(dados, dict):
            return False, [], erro or "Resposta inválida em /api/ps"
        nomes: List[str] = []
        for item in (dados.get("models") or []):
            if isinstance(item, Mapping):
                nm = str(item.get("name") or item.get("model") or "").strip()
                if nm and nm not in nomes:
                    nomes.append(nm)
        return True, nomes, None

    def listar_modelos_instalados(self, *, timeout_s: float = 2.0) -> Tuple[bool, List[str], Optional[str]]:
        """Consulta `GET /api/tags` retornando `(online, nomes_instalados, erro)`."""
        ok, dados, erro = self._get_json_ollama("/api/tags", timeout_s=timeout_s)
        if not ok or not isinstance(dados, dict):
            return False, [], erro or "Resposta inválida em /api/tags"
        nomes: List[str] = []
        for item in (dados.get("models") or []):
            if isinstance(item, Mapping):
                nm = str(item.get("name") or item.get("model") or "").strip()
                if nm and nm not in nomes:
                    nomes.append(nm)
        return True, nomes, None

    def preaquecer_modelo(
        self,
        *,
        modelo_override: Optional[str] = None,
        keep_alive: str = "15m",
        timeout_s: float = 45.0,
        deadline: Optional[DeadlineContext] = None,
    ) -> Dict[str, Any]:
        """Pré-aquece o modelo via `POST /api/chat` (`num_predict=1`) sob `OllamaAdapter` sem afetar CB."""
        t0 = time.perf_counter()
        mod_eff = str(modelo_override or "").strip() or self.modelo
        to_eff = (
            deadline.timeout_efetivo_s(timeout_s, piso_s=0.5)
            if deadline is not None
            else max(0.5, float(timeout_s))
        )
        if to_eff <= 0.0:
            return {
                "ok": False,
                "modelo": mod_eff,
                "erro": "DEADLINE_EXPIRADO_OU_CANCELADO",
                "duracao_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        payload = {
            "model": mod_eff,
            "stream": False,
            "keep_alive": str(keep_alive or self.keep_alive or "15m"),
            "messages": [{"role": "user", "content": "ok"}],
            "options": {"num_predict": 1, "temperature": 0.0},
        }
        dados, _, lat_ms, erro, _ = self._executar_requisicao_unica_threaded(
            payload,
            to_eff,
            registrar_metricas=False,
            deadline=deadline,
        )
        ok = (erro is None) and (dados is not None)
        return {
            "ok": ok,
            "modelo": mod_eff,
            "erro": str(erro or ""),
            "latencia_ms": int(lat_ms),
            "duracao_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def aborto_inferencia_ativo(self) -> bool:
        """Indica se há um aborto cooperativo armado no adaptador."""
        return self._aborto_ativo.is_set()

    def esta_em_warmup(self) -> bool:
        """Indica se o pré-carregamento / prefill de boot ainda está em andamento."""
        with self.lock:
            return self._warmup_em_andamento

    def aguardar_warmup(self, timeout_s: Optional[float] = None) -> bool:
        """Aguarda a conclusão do warmup/prefill de boot iniciado por `aquecer_modelo_async`."""
        with self.lock:
            if not self._warmup_iniciado:
                return True
        return self._warmup_concluido_evt.wait(timeout=timeout_s)

    def _resolver_timeout_warmup(self, tem_prefill: bool) -> float:
        """
        Alinha timeout de warmup com o prefill do chat:
        - com prefill e timeout_prefill_s explícito: usa timeout_prefill_s;
        - com prefill e timeout_segundos >= 10.0: usa max(timeout_segundos, 240.0);
        - com prefill e timeout_segundos < 10.0 (testes curtos): mantém timeout_segundos sem inflar;
        - sem prefill (`messages=[]`): mantém min(timeout_segundos, 60.0).
        """
        to_base = float(self.timeout_segundos)
        if not tem_prefill:
            return min(to_base, 60.0)
        if self.timeout_prefill_s is not None:
            return float(self.timeout_prefill_s)
        if to_base >= 10.0:
            return max(to_base, 240.0)
        return to_base

    def aquecer_modelo_async(
        self,
        prefill_messages: Optional[Sequence[Dict[str, str]]] = None,
        callback_conclusao: Optional[Callable[[bool, str], None]] = None,
    ) -> bool:
        """
        Dispara pré-carregamento assíncrono idempotente (`messages=[]` por padrão ou
        `prefill_messages` com `num_predict=1` para pré-popular KV cache do prefixo estático)
        em daemon thread sem impactar o Circuit Breaker.
        """
        with self.lock:
            if self._fechado or self._warmup_iniciado:
                return False
            self._warmup_iniciado = True
            self._warmup_em_andamento = True
            self._warmup_sucesso = None
            self._warmup_concluido_evt.clear()

        msgs_prefill = [dict(m) for m in prefill_messages] if prefill_messages else []

        def _worker_warmup() -> None:
            payload_warmup: Dict[str, Any] = {
                "model": self.modelo,
                "messages": msgs_prefill,
                "stream": False,
            }
            if self.keep_alive:
                payload_warmup["keep_alive"] = self.keep_alive
            if msgs_prefill and self.desativar_thinking:
                payload_warmup["think"] = False
            opts_warm: Dict[str, Any] = {}
            if self.num_ctx is not None:
                opts_warm["num_ctx"] = int(self.num_ctx)
            if self.num_thread is not None:
                opts_warm["num_thread"] = int(self.num_thread)
            if msgs_prefill:
                opts_warm["num_predict"] = 1
            if opts_warm:
                payload_warmup["options"] = opts_warm
            timeout_warm = self._resolver_timeout_warmup(bool(msgs_prefill))
            ok_warm = False
            msg_warm = ""
            try:
                dados, _, lat_ms, erro, _ = self._executar_requisicao_unica_threaded(
                    payload_warmup,
                    timeout_warm,
                    registrar_metricas=False,
                )
                if erro:
                    msg_warm = f"Aquecimento/prefill não concluído ({self.modelo}): {erro}"
                    logger.debug("[OLLAMA-WARMUP] %s", msg_warm)
                elif dados is not None:
                    ok_warm = True
                    msg_warm = (
                        f"Modelo '{self.modelo}' pré-aquecido"
                        + (" + KV cache do prompt ReAct populado" if msgs_prefill else "")
                        + f" em {lat_ms}ms."
                    )
                    logger.debug("[OLLAMA-WARMUP] %s", msg_warm)
                else:
                    msg_warm = f"Aquecimento retornou resposta vazia ({self.modelo})."
            except Exception as exc:
                msg_warm = f"Exceção no warmup assíncrono ({self.modelo}): {exc}"
                logger.debug("[OLLAMA-WARMUP] %s", msg_warm)
            finally:
                with self.lock:
                    self._warmup_em_andamento = False
                    self._warmup_sucesso = ok_warm
                self._warmup_concluido_evt.set()
                if callback_conclusao is not None:
                    try:
                        callback_conclusao(ok_warm, msg_warm)
                    except Exception as cb_exc:
                        logger.debug("[OLLAMA-WARMUP] Callback de conclusão ignorou erro: %s", cb_exc)

        t_warm = threading.Thread(
            target=_worker_warmup,
            name="HivemindOllamaWarmup",
            daemon=True,
        )
        t_warm.start()
        return True

    def _atualizar_estado_cb_bloqueado(self) -> None:
        if self._cb_estado == EstadoCircuitBreaker.ABERTO:
            decorrido = time.monotonic() - self._cb_ts_abertura
            if decorrido >= self.janela_reset_cb_s:
                self._cb_estado = EstadoCircuitBreaker.SEMI_ABERTO

    def obter_estado_circuit_breaker(self) -> TelemetriaCircuitBreaker:
        """Retorna snapshot atual do Circuit Breaker com cooldown restante calculado."""
        with self._cb_lock:
            self._atualizar_estado_cb_bloqueado()
            restante = 0.0
            if self._cb_estado == EstadoCircuitBreaker.ABERTO:
                restante = max(0.0, self.janela_reset_cb_s - (time.monotonic() - self._cb_ts_abertura))
            return TelemetriaCircuitBreaker(
                estado=self._cb_estado,
                falhas_consecutivas=self._cb_falhas_consecutivas,
                total_aberturas=self._cb_total_aberturas,
                ultimo_erro=self._cb_ultimo_erro,
                restante_cooldown_s=round(restante, 3),
            )

    def _registrar_resultado_cb(
        self,
        sucesso: bool,
        erro: Optional[str],
        retentavel: bool,
        contar_falha_cb: Optional[bool] = None,
    ) -> None:
        with self._cb_lock:
            if sucesso:
                self._cb_estado = EstadoCircuitBreaker.FECHADO
                self._cb_falhas_consecutivas = 0
                self._cb_ultimo_erro = ""
                return

            self._cb_ultimo_erro = str(erro or "")
            deve_contar = bool(retentavel) if contar_falha_cb is None else bool(contar_falha_cb)
            if not deve_contar:
                if self._cb_estado == EstadoCircuitBreaker.SEMI_ABERTO:
                    self._cb_estado = EstadoCircuitBreaker.FECHADO
                    self._cb_falhas_consecutivas = 0
                return

            if self._cb_estado == EstadoCircuitBreaker.SEMI_ABERTO:
                self._cb_estado = EstadoCircuitBreaker.ABERTO
                self._cb_ts_abertura = time.monotonic()
                self._cb_total_aberturas += 1
                self._cb_falhas_consecutivas = max(
                    self._cb_falhas_consecutivas + 1, self.limiar_falhas_cb
                )
            else:
                self._cb_falhas_consecutivas += 1
                if self._cb_falhas_consecutivas >= self.limiar_falhas_cb:
                    self._cb_estado = EstadoCircuitBreaker.ABERTO
                    self._cb_ts_abertura = time.monotonic()
                    self._cb_total_aberturas += 1

    def verificar_ollama_disponivel(self) -> bool:
        """Verifica se o daemon Ollama está ouvindo em loopback (timeout de 2 segundos)."""
        url = f"{self.endpoint_url}/"
        loopback = self._eh_loopback(url)
        try:
            if TEM_REQUESTS and requests is not None and not self.usar_urllib:
                with requests.Session() as sessao:
                    if loopback:
                        sessao.trust_env = False
                    with sessao.get(url, timeout=2.0) as resp:
                        return resp.status_code == 200
            else:
                req = urllib.request.Request(url, method="GET")
                opener = (
                    urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    if loopback
                    else urllib.request.build_opener()
                )
                try:
                    with opener.open(req, timeout=2.0) as resp:
                        return getattr(resp, "status", 200) == 200
                except urllib.error.HTTPError as exc:
                    if hasattr(exc, "close"):
                        exc.close()
                    return False
        except Exception:
            return False

    @staticmethod
    def _selecionar_modelo_instalado(
        modelo_req: str, modelos: Sequence[str]
    ) -> Tuple[str, bool, str]:
        """Casa o modelo solicitado ou escolhe o melhor compatível segundo `_PREFERENCIA_MODELOS_BOOT`."""
        req = str(modelo_req or "").strip()
        req_low = req.lower()
        req_base = req_low.split(":", 1)[0]

        for nome in modelos:
            n_low = nome.lower()
            if n_low == req_low or n_low == f"{req_low}:latest":
                return nome, False, f"Modelo '{nome}' ativo e verificado em /api/tags."

        if ":" not in req_low:
            for nome in modelos:
                if nome.lower().split(":", 1)[0] == req_base:
                    return nome, False, f"Modelo '{nome}' casado por base '{req}' em /api/tags."

        for pref in _PREFERENCIA_MODELOS_BOOT:
            for nome in modelos:
                n_low = nome.lower()
                if n_low == pref or n_low.startswith(f"{pref}:") or n_low.startswith(pref):
                    return (
                        nome,
                        True,
                        f"Modelo '{req}' ausente no Ollama; autoselecionado '{nome}' entre {len(modelos)} instalado(s).",
                    )

        escolhido = modelos[0]
        return (
            escolhido,
            True,
            f"Modelo '{req}' ausente no Ollama; autoselecionado '{escolhido}' (1º disponível em /api/tags).",
        )

    def verificar_prontidao_boot(self, timeout_s: float = 1.8) -> ProntidaoBootOllama:
        """
        Handshake real de boot em `GET {endpoint_url}/api/tags` (IPv4 sem proxy em loopback).
        Exige lista `models` não-vazia e realiza autoseleção com aviso se modelo solicitado faltar.
        """
        url = f"{self.endpoint_url}/api/tags"
        loopback = self._eh_loopback(url)
        to = max(0.2, float(timeout_s))
        t0 = time.perf_counter()
        dados_json: Optional[Dict[str, Any]] = None
        erro_txt = ""

        try:
            if TEM_REQUESTS and requests is not None and not self.usar_urllib:
                with requests.Session() as sessao:
                    if loopback:
                        sessao.trust_env = False
                    to_req: Any = (min(0.75, to), to) if loopback else to
                    with sessao.get(url, timeout=to_req) as resp:
                        if resp.status_code != 200:
                            erro_txt = f"HTTP {resp.status_code} ao consultar {url}"
                        else:
                            dados_json = resp.json()
            else:
                req = urllib.request.Request(url, method="GET")
                opener = (
                    urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    if loopback
                    else urllib.request.build_opener()
                )
                try:
                    with opener.open(req, timeout=to) as resp:
                        status = int(getattr(resp, "status", 200))
                        corpo = resp.read().decode("utf-8", errors="replace")
                        if status != 200:
                            erro_txt = f"HTTP {status} ao consultar {url}"
                        else:
                            dados_json = json.loads(corpo) if corpo.strip() else None
                except urllib.error.HTTPError as exc:
                    erro_txt = f"HTTP {getattr(exc, 'code', 500)} ao consultar {url}"
                    if hasattr(exc, "close"):
                        exc.close()
        except (urllib.error.URLError, OSError, ValueError, TimeoutError) as exc:
            erro_txt = f"Falha de conexão/parse em {url}: {exc}"
        except Exception as exc:
            erro_txt = f"Erro inesperado ao sondar {url}: {exc}"

        lat_ms = int((time.perf_counter() - t0) * 1000)
        if erro_txt or not isinstance(dados_json, dict) or not isinstance(dados_json.get("models"), list):
            msg = erro_txt or f"Resposta JSON inválida em {url} (campo 'models' ausente)."
            diag = ProntidaoBootOllama(
                disponivel=False,
                endpoint_url=self.endpoint_url,
                modelo_requisitado=self.modelo,
                modelo_ativo="",
                modelos_instalados=(),
                substituicao_automatica=False,
                mensagem_diagnostico=msg,
                latencia_ms=lat_ms,
            )
            self.ultimo_diagnostico_boot = diag
            return diag

        modelos_nomes: List[str] = []
        for item in dados_json.get("models", []):
            if isinstance(item, dict):
                nm = str(item.get("name") or item.get("model") or "").strip()
                if nm and nm not in modelos_nomes:
                    modelos_nomes.append(nm)

        if not modelos_nomes:
            diag_vazio = ProntidaoBootOllama(
                disponivel=False,
                endpoint_url=self.endpoint_url,
                modelo_requisitado=self.modelo,
                modelo_ativo="",
                modelos_instalados=(),
                substituicao_automatica=False,
                mensagem_diagnostico=(
                    f"Ollama respondeu em {self.endpoint_url}, mas nenhum modelo está instalado "
                    "(models=[]). Execute 'ollama pull qwen2.5-coder:7b' ou 'ollama create mothermind -f mothermind.Modelfile'."
                ),
                latencia_ms=lat_ms,
            )
            self.ultimo_diagnostico_boot = diag_vazio
            return diag_vazio

        req_orig = self.modelo
        escolhido, substituiu, msg_sel = self._selecionar_modelo_instalado(req_orig, modelos_nomes)
        self.modelo = escolhido
        if substituiu:
            logger.warning("[OLLAMA-BOOT] %s", msg_sel)
        diag_ok = ProntidaoBootOllama(
            disponivel=True,
            endpoint_url=self.endpoint_url,
            modelo_requisitado=req_orig,
            modelo_ativo=escolhido,
            modelos_instalados=tuple(modelos_nomes),
            substituicao_automatica=substituiu,
            mensagem_diagnostico=msg_sel,
            latencia_ms=lat_ms,
        )
        self.ultimo_diagnostico_boot = diag_ok
        return diag_ok

    def _garantir_e_inserir_auditoria(
        self,
        conn: sqlite3.Connection,
        agora: str,
        tipo: str,
        contexto_hash: str,
        resposta_raw: str,
        confianca: float,
        tokens: int,
        latencia_ms: int,
    ) -> None:
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS historico_llm_inferencia (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp       TEXT    NOT NULL,
                tipo_chamada    TEXT    NOT NULL,
                contexto_hash   TEXT    NOT NULL,
                resposta_raw    TEXT    NOT NULL,
                confianca       REAL,
                tokens_gerados  INTEGER,
                latencia_ms     INTEGER
            )
        """)
        cur.execute(
            """
            INSERT INTO historico_llm_inferencia
            (timestamp, tipo_chamada, contexto_hash, resposta_raw, confianca, tokens_gerados, latencia_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (agora, tipo, contexto_hash, resposta_raw, confianca, tokens, latencia_ms),
        )

    def _auditar_em_sqlite(
        self,
        tipo: str,
        contexto_hash: str,
        resposta_raw: str,
        confianca: float,
        tokens: int,
        latencia_ms: int,
    ) -> None:
        """Grava auditoria via GerenciadorSQLiteWAL somente quando `auditoria_interna=True`."""
        if not self.auditoria_interna:
            return
        if self.db_gateway is None and not self.db_path:
            return

        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            if self.db_gateway is not None:
                with self.db_gateway.transacao_escrita() as conn:
                    self._garantir_e_inserir_auditoria(
                        conn, agora, tipo, contexto_hash, resposta_raw, confianca, tokens, latencia_ms
                    )
                return

            assert self.db_path is not None
            if self.db_path == ":memory:" and GerenciadorSQLiteWAL is not None:
                with self.lock:
                    if self._gateway_interno is None:
                        self._gateway_interno = GerenciadorSQLiteWAL(":memory:")
                        self._gateway_finalizer = weakref.finalize(
                            self, _encerrar_gateway_finalizer, self._gateway_interno
                        )
                    gw_mem = self._gateway_interno
                with gw_mem.transacao_escrita() as conn:
                    self._garantir_e_inserir_auditoria(
                        conn, agora, tipo, contexto_hash, resposta_raw, confianca, tokens, latencia_ms
                    )
                return

            if GerenciadorSQLiteWAL is not None:
                gw_disco = GerenciadorSQLiteWAL(self.db_path)
                try:
                    with gw_disco.transacao_escrita() as conn:
                        self._garantir_e_inserir_auditoria(
                            conn, agora, tipo, contexto_hash, resposta_raw, confianca, tokens, latencia_ms
                        )
                finally:
                    gw_disco.fechar()
                return

            conn = sqlite3.connect(self.db_path)
            try:
                self._garantir_e_inserir_auditoria(
                    conn, agora, tipo, contexto_hash, resposta_raw, confianca, tokens, latencia_ms
                )
                conn.commit()
            finally:
                conn.close()
        except Exception as e:
            logger.warning(f"[OLLAMA-AUDIT] Falha ao auditar em SQLite: {e}")

    def _garantir_e_inserir_metrica(
        self,
        conn: sqlite3.Connection,
        metrica: Dict[str, Any],
    ) -> None:
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS historico_llm_metricas (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp       TEXT    NOT NULL,
                modelo          TEXT    NOT NULL,
                load_ms         REAL    NOT NULL,
                prompt_tok      INTEGER NOT NULL,
                cached_tok      INTEGER NOT NULL,
                prompt_ms       REAL    NOT NULL,
                eval_tok        INTEGER NOT NULL,
                eval_ms         REAL    NOT NULL,
                tok_s           REAL    NOT NULL,
                wall_ms         INTEGER NOT NULL
            )
        """)
        cur.execute(
            """
            INSERT INTO historico_llm_metricas
            (timestamp, modelo, load_ms, prompt_tok, cached_tok, prompt_ms, eval_tok, eval_ms, tok_s, wall_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(metrica["timestamp"]),
                str(metrica["modelo"]),
                float(metrica["load_ms"]),
                int(metrica["prompt_tok"]),
                int(metrica["cached_tok"]),
                float(metrica["prompt_ms"]),
                int(metrica["eval_tok"]),
                float(metrica["eval_ms"]),
                float(metrica["tok_s"]),
                int(metrica["wall_ms"]),
            ),
        )

    def _auditar_metrica_sqlite(self, metrica: Dict[str, Any]) -> None:
        if self.db_gateway is None and not self.db_path:
            return
        try:
            if self.db_gateway is not None:
                with self.db_gateway.transacao_escrita() as conn:
                    self._garantir_e_inserir_metrica(conn, metrica)
                return

            assert self.db_path is not None
            if self.db_path == ":memory:" and GerenciadorSQLiteWAL is not None:
                with self.lock:
                    if self._gateway_interno is None:
                        self._gateway_interno = GerenciadorSQLiteWAL(":memory:")
                        self._gateway_finalizer = weakref.finalize(
                            self, _encerrar_gateway_finalizer, self._gateway_interno
                        )
                    gw_mem = self._gateway_interno
                with gw_mem.transacao_escrita() as conn:
                    self._garantir_e_inserir_metrica(conn, metrica)
                return

            if GerenciadorSQLiteWAL is not None:
                gw_disco = GerenciadorSQLiteWAL(self.db_path)
                try:
                    with gw_disco.transacao_escrita() as conn:
                        self._garantir_e_inserir_metrica(conn, metrica)
                finally:
                    gw_disco.fechar()
                return

            conn = sqlite3.connect(self.db_path)
            try:
                self._garantir_e_inserir_metrica(conn, metrica)
                conn.commit()
            finally:
                conn.close()
        except Exception as exc:
            logger.debug("[OLLAMA-METRICS] Falha não-fatal ao gravar métrica SQLite: %s", exc)

    def _extrair_e_registrar_metricas(self, dados: Dict[str, Any], wall_ms: int) -> Dict[str, Any]:
        load_ms = round(float(dados.get("load_duration", 0) or 0) / 1e6, 2)
        prompt_tok = int(dados.get("prompt_eval_count", 0) or 0)
        cached_tok = int(dados.get("prompt_eval_cached_count", 0) or 0)
        prompt_ms = round(float(dados.get("prompt_eval_duration", 0) or 0) / 1e6, 2)
        eval_tok = int(dados.get("eval_count", 0) or 0)
        eval_ms = round(float(dados.get("eval_duration", 0) or 0) / 1e6, 2)
        tok_s = round((eval_tok / (eval_ms / 1000.0)), 2) if eval_ms > 0 else 0.0
        metrica: Dict[str, Any] = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "modelo": str(dados.get("model") or self.modelo),
            "load_ms": load_ms,
            "prompt_tok": prompt_tok,
            "cached_tok": cached_tok,
            "prompt_ms": prompt_ms,
            "eval_tok": eval_tok,
            "eval_ms": eval_ms,
            "tok_s": tok_s,
            "wall_ms": int(wall_ms),
        }
        with self.lock:
            self.ultima_metrica_inferencia = dict(metrica)
            if tok_s > 0.0:
                if self._amostras_throughput <= 0:
                    self._tok_s_ema = float(tok_s)
                    self._prefill_ms_ema = float(prompt_ms)
                else:
                    alpha_ema = 0.35
                    self._tok_s_ema = (1.0 - alpha_ema) * self._tok_s_ema + alpha_ema * float(tok_s)
                    self._prefill_ms_ema = (1.0 - alpha_ema) * self._prefill_ms_ema + alpha_ema * float(prompt_ms)
                self._amostras_throughput += 1
        logger.info(
            "[OLLAMA-METRICS] model=%s load_ms=%.2f prompt_tok=%d cached_tok=%d "
            "prompt_ms=%.2f eval_tok=%d eval_ms=%.2f tok_s=%.2f wall_ms=%d",
            metrica["modelo"],
            load_ms,
            prompt_tok,
            cached_tok,
            prompt_ms,
            eval_tok,
            eval_ms,
            tok_s,
            int(wall_ms),
        )
        self._auditar_metrica_sqlite(metrica)
        return metrica

    def obter_estimativa_throughput_cpu(self) -> Dict[str, float]:
        """
        Retorna EMA em memória de `tok_s` e `prefill_ms` observados na sessão.
        Quando ainda não houve inferência nesta instância (`amostras == 0`) e há `db_gateway`,
        consulta em modo leitura as últimas 3 amostras reais de `historico_llm_metricas` para
        o mesmo modelo (calibrando o portão CPU-only do TTC sem assumir valores fixos).
        """
        with self.lock:
            if self._amostras_throughput > 0:
                return {
                    "tok_s_ema": round(float(self._tok_s_ema), 3),
                    "prefill_ms_ema": round(float(self._prefill_ms_ema), 2),
                    "amostras": float(self._amostras_throughput),
                }
        if self.db_gateway is not None and callable(getattr(self.db_gateway, "executar_leitura", None)):
            try:
                def _ler_tp(conn: sqlite3.Connection) -> List[Tuple[Any, Any]]:
                    tab = conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name='historico_llm_metricas'"
                    ).fetchone()
                    if tab is None:
                        return []
                    return conn.execute(
                        """
                        SELECT tok_s, prompt_ms FROM historico_llm_metricas
                        WHERE modelo = ? AND tok_s > 0
                        ORDER BY id DESC LIMIT 3
                        """,
                        (str(self.modelo),),
                    ).fetchall()

                rows = self.db_gateway.executar_leitura(_ler_tp)
                if rows:
                    tok_med = sum(float(r[0]) for r in rows) / float(len(rows))
                    pre_med = sum(float(r[1] or 0.0) for r in rows) / float(len(rows))
                    return {
                        "tok_s_ema": round(tok_med, 3),
                        "prefill_ms_ema": round(pre_med, 2),
                        "amostras": float(len(rows)),
                    }
            except Exception as exc_tp:
                logger.debug("[OLLAMA-METRICS] Leitura historica de throughput ignorada: %s", exc_tp)
        return {"tok_s_ema": 0.0, "prefill_ms_ema": 0.0, "amostras": 0.0}

    @staticmethod
    def _extrair_socket_resposta(resp: Any) -> Optional[socket.socket]:
        if resp is None:
            return None
        candidatos: List[Any] = []
        raw = getattr(resp, "raw", None)
        if raw is not None:
            conn = getattr(raw, "_connection", None)
            if conn is not None:
                candidatos.append(getattr(conn, "sock", None))
            fp_inner = getattr(raw, "_fp", None)
            if fp_inner is not None:
                candidatos.append(
                    getattr(getattr(getattr(fp_inner, "fp", None), "raw", None), "_sock", None)
                )
        fp_urllib = getattr(resp, "fp", None)
        if fp_urllib is not None:
            candidatos.append(getattr(getattr(fp_urllib, "raw", None), "_sock", None))
        for cand in candidatos:
            sock_interna = getattr(cand, "socket", cand)
            if isinstance(sock_interna, socket.socket):
                return sock_interna
        return None

    @classmethod
    def _desbloquear_resposta_ativa(cls, resp: Any) -> None:
        if resp is None:
            return
        sock_obj = cls._extrair_socket_resposta(resp)
        if sock_obj is not None:
            try:
                sock_obj.shutdown(socket.SHUT_RDWR)
            except OSError as exc:
                logger.debug("[OLLAMA-STREAM] shutdown do socket ativo ignorado: %s", exc)
            return
        if hasattr(resp, "close"):
            try:
                resp.close()
            except Exception as exc:
                logger.debug("[OLLAMA-STREAM] Fechamento de resposta ativa ignorado: %s", exc)

    def _ler_stream_ndjson(
        self,
        linhas_iter: Any,
        t0: float,
        callback_progresso: Optional[Callable[[float, int], None]],
        on_chunk: Optional[Callable[[int], None]] = None,
    ) -> Dict[str, Any]:
        partes_conteudo: List[str] = []
        raw_linhas: List[str] = []
        ultimo_chunk: Optional[Dict[str, Any]] = None
        eval_tokens_parciais = 0

        for linha in linhas_iter:
            if self._aborto_ativo.is_set():
                break
            if linha is None:
                continue
            s = (
                linha if isinstance(linha, str) else linha.decode("utf-8", errors="replace")
            ).strip()
            if not s:
                continue
            raw_linhas.append(s)
            try:
                chunk = json.loads(s)
            except json.JSONDecodeError as exc:
                logger.debug("[OLLAMA-STREAM] Linha parcial não-JSON isolado: %s", exc)
                continue
            if not isinstance(chunk, dict):
                continue
            ultimo_chunk = chunk
            msg_c = chunk.get("message")
            if isinstance(msg_c, dict):
                pedaco = str(msg_c.get("content") or "")
                if pedaco:
                    partes_conteudo.append(pedaco)
                    eval_tokens_parciais += 1
            elif chunk.get("response"):
                partes_conteudo.append(str(chunk.get("response")))
                eval_tokens_parciais += 1
            if chunk.get("done") is True and chunk.get("eval_count"):
                eval_tokens_parciais = int(chunk.get("eval_count") or eval_tokens_parciais)
            if on_chunk is not None:
                try:
                    on_chunk(eval_tokens_parciais)
                except Exception as chk_exc:
                    logger.debug("[OLLAMA-STREAM] Callback on_chunk ignorou erro: %s", chk_exc)
            elapsed_s = max(0.0, time.perf_counter() - t0)
            self._atualizar_progresso_ativo((elapsed_s, eval_tokens_parciais))
            if callback_progresso is not None:
                try:
                    callback_progresso(elapsed_s, eval_tokens_parciais)
                except Exception as cb_exc:
                    logger.debug("[OLLAMA-STREAM] Callback de progresso ignorou erro: %s", cb_exc)

        if ultimo_chunk is None:
            bruto = "\n".join(raw_linhas).strip()
            if not bruto:
                return {}
            parsed_full = json.loads(bruto)
            return parsed_full if isinstance(parsed_full, dict) else {}

        dados = dict(ultimo_chunk)
        conteudo_completo = "".join(partes_conteudo)
        if isinstance(dados.get("message"), dict):
            msg_final = dict(dados["message"])
            if conteudo_completo or "content" not in msg_final:
                msg_final["content"] = conteudo_completo
            dados["message"] = msg_final
        else:
            dados["message"] = {"role": "assistant", "content": conteudo_completo}
        return dados

    def _executar_requisicao_unica_threaded(
        self,
        payload: Dict[str, Any],
        timeout: float,
        callback_progresso: Optional[Callable[[float, int], None]] = None,
        registrar_metricas: bool = True,
        deadline: Optional[DeadlineContext] = None,
        api_path: str = "/api/chat",
    ) -> Tuple[Optional[Dict[str, Any]], int, int, Optional[str], bool]:
        """Executa 1 tentativa POST no Ollama usando pool thread-local e watchdog de stream NDJSON."""
        dados, tokens, latencia, erro, retentavel, _ = self._executar_requisicao_unica_detalhada(
            payload,
            timeout,
            callback_progresso=callback_progresso,
            registrar_metricas=registrar_metricas,
            deadline=deadline,
            api_path=api_path,
        )
        return dados, tokens, latencia, erro, retentavel

    def _executar_requisicao_unica_detalhada(
        self,
        payload: Dict[str, Any],
        timeout: float,
        callback_progresso: Optional[Callable[[float, int], None]] = None,
        registrar_metricas: bool = True,
        deadline: Optional[DeadlineContext] = None,
        api_path: str = "/api/chat",
    ) -> Tuple[Optional[Dict[str, Any]], int, int, Optional[str], bool, bool]:
        """
        Executa 1 tentativa POST (`/api/chat` ou `/api/generate`) retornando
        `(dados, tokens, latencia_ms, erro, retentavel, contar_cb)`.
        Respeita cancelamento cooperativo tanto via `_aborto_ativo` quanto via `deadline.cancel_event`.
        """
        def _cancelado_agora() -> bool:
            return self._aborto_ativo.is_set() or (deadline is not None and deadline.cancelado())

        if _cancelado_agora():
            return None, 0, 1, "ABORTADO_PELO_OPERADOR", False, False
        if deadline is not None and deadline.expirado():
            return None, 0, 1, f"Deadline expirado antes da chamada Ollama ({deadline.origem})", False, False

        timeout_eff = (
            deadline.timeout_efetivo_s(timeout, piso_s=0.1)
            if deadline is not None
            else max(0.1, float(timeout))
        )
        if timeout_eff <= 0.0:
            mot_zero = "ABORTADO_PELO_OPERADOR" if _cancelado_agora() else "Deadline expirado na chamada Ollama"
            return None, 0, 1, mot_zero, False, False

        resultado_q: queue.Queue = queue.Queue()
        caminho_norm = "/" + str(api_path or "/api/chat").lstrip("/")
        url = f"{self.endpoint_url}{caminho_norm}"
        loopback = self._eh_loopback(url)
        eh_stream = bool(payload.get("stream"))
        timed_out_evt = threading.Event()
        concluido_evt = threading.Event()

        modo_watchdog = bool(
            eh_stream
            and (
                float(timeout_eff) >= 10.0
                or self.timeout_prefill_s is not None
                or self.timeout_stream_total_max_s is not None
            )
        )
        inatividade_s = float(timeout_eff)
        prefill_s = (
            float(self.timeout_prefill_s)
            if self.timeout_prefill_s is not None
            else (max(inatividade_s, 240.0) if modo_watchdog else inatividade_s)
        )
        total_max_s = (
            float(self.timeout_stream_total_max_s)
            if self.timeout_stream_total_max_s is not None
            else (max(inatividade_s * 8.0, 900.0) if modo_watchdog else inatividade_s)
        )
        if deadline is not None:
            rest_dl = max(0.1, deadline.restante_s(respeitar_cancelamento=False))
            total_max_s = min(total_max_s, rest_dl)
            prefill_s = min(prefill_s, rest_dl)
        timeout_http_requests: Any = (
            (min(inatividade_s, 15.0), min(prefill_s, total_max_s)) if modo_watchdog else timeout_eff
        )
        timeout_http_urllib: float = min(prefill_s, total_max_s) if modo_watchdog else timeout_eff

        stream_lock = threading.Lock()
        t_inicio_mono = time.monotonic()
        estado_stream: Dict[str, Any] = {
            "resp": None,
            "primeiro_chunk": False,
            "ultimo_evento": t_inicio_mono,
            "eval_tokens": 0,
            "socket_ajustado": False,
        }

        def _on_chunk_stream(eval_tokens: int) -> None:
            agora_chk = time.monotonic()
            resp_ref: Any = None
            ajustar_sock = False
            with stream_lock:
                estado_stream["primeiro_chunk"] = True
                estado_stream["ultimo_evento"] = agora_chk
                estado_stream["eval_tokens"] = int(eval_tokens)
                if modo_watchdog and not estado_stream["socket_ajustado"]:
                    estado_stream["socket_ajustado"] = True
                    ajustar_sock = True
                    resp_ref = estado_stream["resp"]
            if ajustar_sock and resp_ref is not None:
                sock_obj = self._extrair_socket_resposta(resp_ref)
                if sock_obj is not None:
                    try:
                        sock_obj.settimeout(max(0.05, min(inatividade_s, total_max_s)))
                    except OSError as exc:
                        logger.debug("[OLLAMA-STREAM] Ajuste de settimeout ignorado: %s", exc)

        def _worker() -> None:
            t0 = time.perf_counter()
            if eh_stream:
                self._atualizar_progresso_ativo((0.0, 0))
            try:
                if TEM_REQUESTS and requests is not None and not self.usar_urllib:
                    sessao_pool, do_pool = self._adquirir_sessao_requests(loopback)
                    if do_pool and sessao_pool is not None:
                        try:
                            with sessao_pool.post(
                                url,
                                json=payload,
                                timeout=timeout_http_requests,
                                stream=eh_stream,
                            ) as resp:
                                with stream_lock:
                                    estado_stream["resp"] = resp
                                self._registrar_resposta_ativa(resp)
                                try:
                                    status = int(resp.status_code)
                                    if status == 200:
                                        if eh_stream:
                                            data = self._ler_stream_ndjson(
                                                resp.iter_lines(chunk_size=1, decode_unicode=True),
                                                t0,
                                                callback_progresso,
                                                on_chunk=_on_chunk_stream,
                                            )
                                        else:
                                            data = resp.json()
                                        t_total = int((time.perf_counter() - t0) * 1000)
                                        resultado_q.put((data, t_total, None, False))
                                    else:
                                        t_total = int((time.perf_counter() - t0) * 1000)
                                        nao_retentavel = 400 <= status < 500 and status != 429
                                        texto_err = resp.text
                                        resultado_q.put(
                                            (None, t_total, f"HTTP Status {status}: {texto_err}", not nao_retentavel)
                                        )
                                finally:
                                    self._remover_resposta_ativa(resp)
                        finally:
                            with stream_lock:
                                estado_stream["resp"] = None
                            self._devolver_sessao_requests(
                                sessao_pool,
                                reutilizar=(not timed_out_evt.is_set() and not self._aborto_ativo.is_set()),
                            )
                    else:
                        with requests.Session() as sessao_efemera:
                            if loopback:
                                sessao_efemera.trust_env = False
                            try:
                                with sessao_efemera.post(
                                    url,
                                    json=payload,
                                    timeout=timeout_http_requests,
                                    stream=eh_stream,
                                ) as resp:
                                    with stream_lock:
                                        estado_stream["resp"] = resp
                                    self._registrar_resposta_ativa(resp)
                                    try:
                                        status = int(resp.status_code)
                                        if status == 200:
                                            if eh_stream:
                                                data = self._ler_stream_ndjson(
                                                    resp.iter_lines(chunk_size=1, decode_unicode=True),
                                                    t0,
                                                    callback_progresso,
                                                    on_chunk=_on_chunk_stream,
                                                )
                                            else:
                                                data = resp.json()
                                            t_total = int((time.perf_counter() - t0) * 1000)
                                            resultado_q.put((data, t_total, None, False))
                                        else:
                                            t_total = int((time.perf_counter() - t0) * 1000)
                                            nao_retentavel = 400 <= status < 500 and status != 429
                                            texto_err = resp.text
                                            resultado_q.put(
                                                (None, t_total, f"HTTP Status {status}: {texto_err}", not nao_retentavel)
                                            )
                                    finally:
                                        self._remover_resposta_ativa(resp)
                            finally:
                                with stream_lock:
                                    estado_stream["resp"] = None
                else:
                    corpo_bytes = json.dumps(payload).encode("utf-8")
                    req = urllib.request.Request(
                        url,
                        data=corpo_bytes,
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    opener = (
                        urllib.request.build_opener(urllib.request.ProxyHandler({}))
                        if loopback
                        else urllib.request.build_opener()
                    )
                    try:
                        with opener.open(req, timeout=timeout_http_urllib) as resp:
                            with stream_lock:
                                estado_stream["resp"] = resp
                            self._registrar_resposta_ativa(resp)
                            try:
                                status = int(getattr(resp, "status", 200))
                                if status == 200:
                                    if eh_stream:
                                        data = self._ler_stream_ndjson(
                                            resp,
                                            t0,
                                            callback_progresso,
                                            on_chunk=_on_chunk_stream,
                                        )
                                    else:
                                        data = json.loads(resp.read().decode("utf-8"))
                                    t_total = int((time.perf_counter() - t0) * 1000)
                                    resultado_q.put((data, t_total, None, False))
                                else:
                                    t_total = int((time.perf_counter() - t0) * 1000)
                                    nao_retentavel = 400 <= status < 500 and status != 429
                                    resultado_q.put(
                                        (None, t_total, f"HTTP Status {status}", not nao_retentavel)
                                    )
                            finally:
                                self._remover_resposta_ativa(resp)
                                with stream_lock:
                                    estado_stream["resp"] = None
                    except urllib.error.HTTPError as exc:
                        try:
                            t_total = int((time.perf_counter() - t0) * 1000)
                            status = int(getattr(exc, "code", 500))
                            nao_retentavel = 400 <= status < 500 and status != 429
                            try:
                                corpo_err = exc.read().decode("utf-8", errors="replace")
                            except Exception as read_err:
                                corpo_err = str(read_err)
                            resultado_q.put(
                                (None, t_total, f"HTTP Status {status}: {corpo_err}", not nao_retentavel)
                            )
                        finally:
                            if hasattr(exc, "close"):
                                exc.close()
            except (TimeoutError, socket.timeout) as exc_to:
                t_total = int((time.perf_counter() - t0) * 1000)
                resultado_q.put((None, t_total, f"Timeout na chamada Ollama após {timeout_eff:.2f}s: {exc_to}", True))
            except Exception as exc:
                t_total = int((time.perf_counter() - t0) * 1000)
                msg_ex = str(exc)
                if "timed out" in msg_ex.lower() and "timeout" not in msg_ex.lower():
                    msg_ex = f"Timeout na chamada Ollama após {timeout_eff:.2f}s: {msg_ex}"
                resultado_q.put((None, t_total, msg_ex, True))
            finally:
                if eh_stream:
                    self._atualizar_progresso_ativo(None)
                concluido_evt.set()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()

        motivo_timeout: Optional[str] = None
        if modo_watchdog:
            while not concluido_evt.is_set():
                if _cancelado_agora():
                    break
                agora_w = time.monotonic()
                with stream_lock:
                    primeiro_chunk = bool(estado_stream["primeiro_chunk"])
                    ultimo_evento = float(estado_stream["ultimo_evento"])
                restante_total = (t_inicio_mono + total_max_s) - agora_w
                if deadline is not None:
                    restante_total = min(restante_total, deadline.expires_at - agora_w)
                limite_fase = (
                    (ultimo_evento + inatividade_s)
                    if primeiro_chunk
                    else (t_inicio_mono + prefill_s)
                )
                restante_fase = limite_fase - agora_w
                restante = min(restante_total, restante_fase)
                if restante <= 0.0:
                    if restante_total <= 0.0:
                        motivo_timeout = (
                            f"Timeout global máximo do stream Ollama ({total_max_s:.1f}s)"
                        )
                    elif primeiro_chunk:
                        motivo_timeout = (
                            f"Timeout por inatividade no stream Ollama ({inatividade_s:.1f}s sem novos chunks)"
                        )
                    else:
                        motivo_timeout = (
                            f"Timeout durante prefill do stream Ollama ({prefill_s:.1f}s até primeiro chunk)"
                        )
                    break
                passo_wait = (
                    min(restante, 0.05 if inatividade_s < 5.0 else 0.15)
                    if (not primeiro_chunk and inatividade_s < prefill_s)
                    else min(restante, 0.15)
                )
                concluido_evt.wait(timeout=max(0.005, passo_wait))
        else:
            deadline_nw = t_inicio_mono + float(timeout_eff) + 1.0
            if deadline is not None:
                deadline_nw = min(deadline_nw, deadline.expires_at + 0.05)
            while not concluido_evt.is_set():
                if _cancelado_agora():
                    break
                rest_nw = deadline_nw - time.monotonic()
                if rest_nw <= 0.0:
                    motivo_timeout = "Timeout na thread de inferência Ollama"
                    break
                concluido_evt.wait(timeout=min(0.15, max(0.005, rest_nw)))

        if _cancelado_agora():
            timed_out_evt.set()
            with stream_lock:
                resp_ativa = estado_stream["resp"]
            self._desbloquear_resposta_ativa(resp_ativa)
            t.join(timeout=0.5)
            if eh_stream:
                self._atualizar_progresso_ativo(None)
            decorrido_ms = int((time.monotonic() - t_inicio_mono) * 1000)
            return None, 0, max(1, decorrido_ms), "ABORTADO_PELO_OPERADOR", False, False

        if motivo_timeout is not None:
            timed_out_evt.set()
            with stream_lock:
                resp_ativa = estado_stream["resp"]
                teve_progresso_stream = bool(estado_stream["primeiro_chunk"])
            self._desbloquear_resposta_ativa(resp_ativa)
            t.join(timeout=0.5)
            if eh_stream:
                self._atualizar_progresso_ativo(None)
            decorrido_ms = int((time.monotonic() - t_inicio_mono) * 1000)
            retentavel_timeout = not (
                eh_stream and (modo_watchdog or teve_progresso_stream)
            )
            return None, 0, max(1, decorrido_ms), motivo_timeout, retentavel_timeout, True

        t.join(timeout=0.5)

        if _cancelado_agora():
            decorrido_ms = int((time.monotonic() - t_inicio_mono) * 1000)
            return None, 0, max(1, decorrido_ms), "ABORTADO_PELO_OPERADOR", False, False

        try:
            dados, latencia, erro, retentavel = resultado_q.get_nowait()
            contar_cb = bool(retentavel) if erro else False
            tokens = 0
            if dados and isinstance(dados, dict):
                tokens = dados.get("eval_count", 0) or dados.get("prompt_eval_count", 0)
                if registrar_metricas and not erro:
                    self._extrair_e_registrar_metricas(dados, latencia)
            if erro and eh_stream:
                with stream_lock:
                    teve_prog = bool(estado_stream["primeiro_chunk"])
                if modo_watchdog or teve_prog:
                    low_err = erro.lower()
                    if (
                        "timed out" in low_err
                        or "timeout" in low_err
                        or "incompleto" in low_err
                        or "incomplete" in low_err
                    ):
                        retentavel = False
                        contar_cb = True
            return dados, tokens, latencia, erro, retentavel, contar_cb
        except queue.Empty:
            return None, 0, int(timeout * 1000), "Fila de resultado vazia", True, True

    def _executar_tentativas(
        self,
        payload: Dict[str, Any],
        timeout: float,
        tentativas: int,
        callback_progresso: Optional[Callable[[float, int], None]] = None,
        deadline: Optional[DeadlineContext] = None,
        api_path: str = "/api/chat",
    ) -> Tuple[Optional[Dict[str, Any]], int, int, Optional[str], bool, bool]:
        ultimo_resultado: Tuple[Optional[Dict[str, Any]], int, int, Optional[str], bool, bool] = (
            None,
            0,
            0,
            "Sem tentativas executadas",
            True,
            True,
        )
        eh_stream = bool(payload.get("stream"))
        total = max(1, tentativas)
        for idx in range(1, total + 1):
            if self._aborto_ativo.is_set() or (deadline is not None and deadline.cancelado()):
                return None, 0, 1, "ABORTADO_PELO_OPERADOR", False, False
            if deadline is not None and deadline.expirado():
                return None, 0, 1, f"Deadline expirado antes da tentativa {idx} ({deadline.origem})", False, False
            dados, tokens, latencia, erro, retentavel, contar_cb = self._executar_requisicao_unica_detalhada(
                payload,
                timeout,
                callback_progresso=callback_progresso,
                deadline=deadline,
                api_path=api_path,
            )
            ultimo_resultado = (dados, tokens, latencia, erro, retentavel, contar_cb)
            if not erro and dados is not None:
                return ultimo_resultado
            if self._aborto_ativo.is_set() or (deadline is not None and deadline.cancelado()) or erro == "ABORTADO_PELO_OPERADOR":
                return ultimo_resultado
            if not retentavel:
                return ultimo_resultado
            if erro and (
                (eh_stream and float(timeout) >= 10.0) or float(timeout) >= 15.0
            ) and ("timeout" in erro.lower() or "timed out" in erro.lower()):
                return ultimo_resultado
            if idx < total:
                if deadline is not None:
                    if deadline.aguardar(min(0.05 * idx, 0.2)):
                        break
                else:
                    time.sleep(min(0.05 * idx, 0.2))
        return ultimo_resultado

    def _executar_requisicao_threaded(
        self,
        payload: Dict[str, Any],
        timeout: float,
        callback_progresso: Optional[Callable[[float, int], None]] = None,
        tentativas_override: Optional[int] = None,
        deadline: Optional[DeadlineContext] = None,
        api_path: str = "/api/chat",
    ) -> Tuple[Optional[Dict[str, Any]], int, int, Optional[str]]:
        """
        Executa POST no Ollama protegido por Circuit Breaker, `DeadlineContext` e política anti-retry para 4xx.
        """
        max_tent_eff = (
            max(1, int(tentativas_override))
            if tentativas_override is not None
            else self.max_tentativas
        )
        with self._cb_lock:
            self._atualizar_estado_cb_bloqueado()
            if self._cb_estado == EstadoCircuitBreaker.ABERTO:
                return None, 0, 0, f"CIRCUIT_BREAKER_ABERTO: {self._cb_ultimo_erro}"
            em_sondagem = self._cb_estado == EstadoCircuitBreaker.SEMI_ABERTO

        if em_sondagem:
            with self._semi_aberto_lock:
                with self._cb_lock:
                    self._atualizar_estado_cb_bloqueado()
                    if self._cb_estado == EstadoCircuitBreaker.ABERTO:
                        return None, 0, 0, f"CIRCUIT_BREAKER_ABERTO: {self._cb_ultimo_erro}"
                    sondagem_agora = self._cb_estado == EstadoCircuitBreaker.SEMI_ABERTO
                tentativas = 1 if sondagem_agora else max_tent_eff
                dados, tokens, latencia, erro, retentavel, contar_cb = self._executar_tentativas(
                    payload,
                    timeout,
                    tentativas,
                    callback_progresso=callback_progresso,
                    deadline=deadline,
                    api_path=api_path,
                )
                sucesso = (erro is None) and (dados is not None)
                self._registrar_resultado_cb(sucesso, erro, retentavel, contar_falha_cb=contar_cb)
                return dados, tokens, latencia, erro

        dados, tokens, latencia, erro, retentavel, contar_cb = self._executar_tentativas(
            payload,
            timeout,
            max_tent_eff,
            callback_progresso=callback_progresso,
            deadline=deadline,
            api_path=api_path,
        )
        sucesso = (erro is None) and (dados is not None)
        self._registrar_resultado_cb(sucesso, erro, retentavel, contar_falha_cb=contar_cb)
        return dados, tokens, latencia, erro

    def _processar_chamada_estruturada(
        self,
        tipo: str,
        contexto: Dict[str, Any],
        timeout: float,
    ) -> RespostaLLMEstruturada:
        contexto_limpo = self.sanitizar_contexto_llm(contexto)
        json_entrada = json.dumps(contexto_limpo, ensure_ascii=False)
        ctx_hash = hashlib.sha256(json_entrada.encode("utf-8")).hexdigest()

        payload = self._construir_payload_chat(
            messages=[
                {"role": "system", "content": f"{self.SYSTEM_PROMPT_ESTRUTURADO} Tarefa: {tipo}"},
                {"role": "user", "content": f"Contexto de entrada:\n{json_entrada}"},
            ],
            stream=False,
            options_extra={"temperature": 0.1},
        )

        dados, tokens, latencia, erro = self._executar_requisicao_threaded(payload, timeout)

        if erro or not dados:
            logger.warning(f"[OLLAMA] Erro na requisição estruturada ({tipo}): {erro}")
            erro_str = str(erro or "Resposta vazia")
            prefixo = "CIRCUIT_BREAKER_ABERTO: " if "CIRCUIT_BREAKER_ABERTO" in erro_str else ""
            resposta_fallback = RespostaLLMEstruturada(
                decisao="FALLBACK_DETERMINISTICO",
                justificativa=f"{prefixo}Ollama indisponível ou falha de rede: {erro_str}",
                confianca_estimada=-1.0,
                acoes_recomendadas=["ATIVAR_MODO_LEGADO"],
                resposta_raw=erro_str,
                tokens_gerados=0,
                latencia_ms=latencia,
                erro_ou_fallback=True,
            )
            self._auditar_em_sqlite(tipo, ctx_hash, erro_str, -1.0, 0, latencia)
            return resposta_fallback

        conteudo_raw = dados.get("message", {}).get("content", "").strip()

        # Parse seguro de JSON balanceado (evita captura gulosa entre objetos múltiplos)
        parsed = self._extrair_objeto_json(conteudo_raw)
        if parsed is not None:
            try:
                resp_sucesso = RespostaLLMEstruturada(
                    decisao=str(parsed.get("decisao", "INDEFINIDO")),
                    justificativa=str(parsed.get("justificativa", "Sem justificativa fornecida")),
                    confianca_estimada=float(parsed.get("confianca_estimada", 0.85)),
                    acoes_recomendadas=list(parsed.get("acoes_recomendadas", [])),
                    resposta_raw=conteudo_raw,
                    tokens_gerados=tokens,
                    latencia_ms=latencia,
                    erro_ou_fallback=False,
                )
                self._auditar_em_sqlite(
                    tipo, ctx_hash, conteudo_raw, resp_sucesso.confianca_estimada, tokens, latencia
                )
                return resp_sucesso
            except (TypeError, ValueError) as exc:
                logger.warning(f"[OLLAMA] Campos inválidos no JSON retornado: {exc}")

        # Fallback de formatação
        resp_invalida = RespostaLLMEstruturada(
            decisao="FALLBACK_DETERMINISTICO",
            justificativa="Resposta do Ollama não seguiu a estrutura JSON requisitada.",
            confianca_estimada=-1.0,
            acoes_recomendadas=["ATIVAR_MODO_LEGADO"],
            resposta_raw=conteudo_raw,
            tokens_gerados=tokens,
            latencia_ms=latencia,
            erro_ou_fallback=True,
        )
        self._auditar_em_sqlite(tipo, ctx_hash, conteudo_raw, -1.0, tokens, latencia)
        return resp_invalida

    # HIVEMIND-MOTHER-PATCH-v2: Pipeline de Treinamento e Calibração de Confiança
    def _pos_processar_e_treinar(
        self,
        tipo: str,
        contexto_enviado: Dict[str, Any],
        resposta: RespostaLLMEstruturada,
    ) -> None:
        """Registra a interação no training_pipeline e atualiza SkillRegistry se disponíveis."""
        if self.training_pipeline and not resposta.erro_ou_fallback:
            try:
                dict_resp = {
                    "decisao": resposta.decisao,
                    "justificativa": resposta.justificativa,
                    "confianca_estimada": resposta.confianca_estimada,
                    "acoes_recomendadas": resposta.acoes_recomendadas,
                }
                self.training_pipeline.registrar_interacao(
                    tipo_chamada=tipo,
                    contexto=contexto_enviado,
                    resposta=dict_resp,
                    confianca=resposta.confianca_estimada,
                )
            except Exception as e:
                logger.warning(f"[OLLAMA-TRAIN] Falha ao registrar interação no pipeline: {e}")

        if self.skill_registry and not resposta.erro_ou_fallback and resposta.confianca_estimada > 0.0:
            try:
                # HIVEMIND-AUDIT-FIX-006: Calibração direcionada pela skill aplicada exata
                nome_skill = contexto_enviado.get("skill_aplicada")
                if nome_skill:
                    self.skill_registry.atualizar_confianca(nome_skill, resposta.confianca_estimada)
                else:
                    skills_cat = self.skill_registry.buscar_por_categoria(tipo, limite=1)
                    if skills_cat:
                        self.skill_registry.atualizar_confianca(
                            skills_cat[0]["nome"], resposta.confianca_estimada
                        )
            except Exception as e:
                logger.warning(f"[OLLAMA-SKILL] Falha ao atualizar confiança de skill: {e}")

    @staticmethod
    def _contexto_ja_construido(contexto: Any) -> bool:
        return (
            isinstance(contexto, dict)
            and "schema_resposta_esperado" in contexto
            and "skills_relevantes" in contexto
        )

    # HIVEMIND-MOTHER-PATCH-v2: Métodos de Inferência com Enriquecimento e Treinamento
    def inferir_impasse(
        self, contexto_impasse: Dict[str, Any], timeout_segundos: Optional[float] = None
    ) -> RespostaLLMEstruturada:
        ctx_final = contexto_impasse
        if self.context_builder and not self._contexto_ja_construido(contexto_impasse):
            try:
                ctx_final = self.context_builder.construir_contexto_impasse(
                    divergencia_yin=contexto_impasse.get("divergencia_yin", contexto_impasse),
                    divergencia_yang=contexto_impasse.get("divergencia_yang", {}),
                    historico_epigenetico=contexto_impasse.get("historico_epigenetico", []),
                )
            except Exception as e:
                logger.warning(f"[OLLAMA-CTX] Falha ao construir contexto de impasse: {e}")
        to = self.timeout_segundos if timeout_segundos is None else float(timeout_segundos)
        resp = self._processar_chamada_estruturada("impasse", ctx_final, to)
        self._pos_processar_e_treinar("impasse", ctx_final, resp)
        return resp

    def inferir_homeostase(
        self, estado_enxame: Dict[str, Any], timeout_segundos: Optional[float] = None
    ) -> RespostaLLMEstruturada:
        ctx_final = estado_enxame
        if self.context_builder and not self._contexto_ja_construido(estado_enxame):
            try:
                ctx_final = self.context_builder.construir_contexto_homeostase(
                    estado_enxame=estado_enxame,
                    metricas_sinapticas=estado_enxame.get("metricas", {}),
                )
            except Exception as e:
                logger.warning(f"[OLLAMA-CTX] Falha ao construir contexto de homeostase: {e}")
        to = self.timeout_segundos if timeout_segundos is None else float(timeout_segundos)
        resp = self._processar_chamada_estruturada("homeostase", ctx_final, to)
        self._pos_processar_e_treinar("homeostase", ctx_final, resp)
        return resp

    def enriquecer_evidencias_bayesianas(
        self,
        alvo_contexto: Dict[str, Any],
        evidencias_disponiveis: List[str],
        timeout_segundos: Optional[float] = None,
    ) -> RespostaLLMEstruturada:
        if self._contexto_ja_construido(alvo_contexto):
            ctx_final = dict(alvo_contexto)
        else:
            ctx_final = {"alvo": alvo_contexto, "candidatas": evidencias_disponiveis}
            if self.context_builder:
                try:
                    ctx_final = self.context_builder.construir_contexto_bayesiano(
                        hipotese=str(alvo_contexto.get("hipotese", "ASSIMILACAO_ALVO")),
                        evidencias_brutas=[{"evidencia": e} for e in evidencias_disponiveis],
                    )
                except Exception as e:
                    logger.warning(f"[OLLAMA-CTX] Falha ao construir contexto bayesiano: {e}")
        to = self.timeout_segundos if timeout_segundos is None else float(timeout_segundos)
        resp = self._processar_chamada_estruturada("bayesiano", ctx_final, to)
        self._pos_processar_e_treinar("bayesiano", ctx_final, resp)
        return resp

    def sintetizar_estrategia(
        self, contexto_campanha: Dict[str, Any], timeout_segundos: Optional[float] = None
    ) -> RespostaLLMEstruturada:
        ctx_final = contexto_campanha
        if self.context_builder and not self._contexto_ja_construido(contexto_campanha):
            try:
                ctx_final = self.context_builder.construir_contexto_estrategia(
                    objetivo_campanha=str(contexto_campanha.get("objetivo", "COLONIZACAO_DISCRETA")),
                    surface_map=contexto_campanha.get("surface_map", contexto_campanha),
                )
            except Exception as e:
                logger.warning(f"[OLLAMA-CTX] Falha ao construir contexto de estratégia: {e}")
        to = self.timeout_segundos if timeout_segundos is None else float(timeout_segundos)
        resp = self._processar_chamada_estruturada("estrategia", ctx_final, to)
        self._pos_processar_e_treinar("estrategia", ctx_final, resp)
        return resp

    def pet_chat(
        self,
        historico_mensagens: List[Dict[str, str]],
        system_prompt: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> Tuple[str, int, int, Optional[str]]:
        """
        Conversação interativa em linguagem natural para o Pet Terminal.
        Retorna (texto_resposta, tokens_gerados, latencia_ms, erro).
        """
        mensagens: List[Dict[str, str]] = []
        if system_prompt:
            mensagens.append({"role": "system", "content": system_prompt})
        mensagens.extend(historico_mensagens)

        payload = self._construir_payload_chat(
            messages=mensagens,
            stream=False,
        )
        to = self.timeout_segundos if timeout is None else float(timeout)
        dados, tokens, latencia, erro = self._executar_requisicao_threaded(payload, to)

        if erro or not dados:
            return "", 0, latencia, erro

        texto = dados.get("message", {}).get("content", "").strip()
        return texto, tokens, latencia, None

    @staticmethod
    def _extrair_objeto_json(conteudo: str) -> Optional[Dict[str, Any]]:
        txt = str(conteudo or "").strip()
        if not txt:
            return None
        try:
            obj = json.loads(txt)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError as exc:
            logger.debug("Parse JSON direto falhou, tentando decodificação balanceada: %s", exc)
        decoder = json.JSONDecoder()
        pos = 0
        while True:
            idx = txt.find("{", pos)
            if idx < 0:
                return None
            try:
                obj, _ = decoder.raw_decode(txt, idx)
                if isinstance(obj, dict):
                    return obj
                pos = idx + 1
            except json.JSONDecodeError as exc_dec:
                logger.debug("Descartando candidato JSON em offset %d: %s", idx, exc_dec)
                pos = idx + 1

    def planejar_passo_cognitivo(
        self,
        system_prompt: str,
        mensagens: Sequence[Dict[str, str]],
        timeout_s: Optional[float] = None,
        callback_progresso: Optional[Callable[[float, int], None]] = None,
        num_predict_override: Optional[int] = None,
        temperature_override: Optional[float] = None,
        deadline: Optional[DeadlineContext] = None,
    ) -> Dict[str, Any]:
        """
        Invoca `POST /api/chat` com `format='json'`, `temperature=0.1` e
        sobrescrita explícita de `messages[0]` (`role='system'`), superando o prompt de 4 chaves
        do `mothermind.Modelfile`. Usa `stream=True` NDJSON apenas quando `callback_progresso` é
        informado. Realiza no máximo 1 tentativa de reparo em JSON malformado;
        falha explicitamente com `RuntimeError` em erro HTTP/CB/parse (zero fallback simbólico).
        """
        to_base = self.timeout_segundos if timeout_s is None else max(0.2, float(timeout_s))
        to = deadline.timeout_efetivo_s(to_base, piso_s=0.2) if deadline is not None else to_base
        if to <= 0.0:
            raise RuntimeError("Deadline expirado ou operação cancelada antes de planejar_passo_cognitivo.")
        msgs_norm: List[Dict[str, str]] = [{"role": "system", "content": str(system_prompt)}]
        for m in mensagens:
            role = str(m.get("role", "user")).strip() or "user"
            content = str(m.get("content", ""))
            msgs_norm.append({"role": role, "content": content})

        ctx_hash = hashlib.sha256(
            json.dumps(msgs_norm, ensure_ascii=False).encode("utf-8")
        ).hexdigest()

        opts_extra: Dict[str, Any] = {
            "temperature": 0.1 if temperature_override is None else float(temperature_override)
        }
        if num_predict_override is not None:
            if isinstance(num_predict_override, bool) or int(num_predict_override) <= 0:
                raise ValueError(f"num_predict_override deve ser inteiro > 0 (recebido: {num_predict_override!r}).")
            opts_extra["num_predict"] = int(num_predict_override)

        usar_stream = callback_progresso is not None
        ultimo_raw = ""
        for tentativa_parse in range(2):
            msgs_envio = list(msgs_norm)
            if tentativa_parse == 1:
                msgs_envio.append(
                    {
                        "role": "assistant",
                        "content": ultimo_raw[:800],
                    }
                )
                msgs_envio.append(
                    {
                        "role": "user",
                        "content": (
                            "Sua saída anterior não era um objeto JSON RFC 8259 válido. "
                            "Responda EXCLUSIVAMENTE com um único objeto JSON válido aderente ao schema do sistema."
                        ),
                    }
                )
            payload = self._construir_payload_chat(
                messages=msgs_envio,
                stream=usar_stream,
                fmt="json",
                options_extra=opts_extra,
            )
            dados, tokens, latencia, erro = self._executar_requisicao_threaded(
                payload, to, callback_progresso=callback_progresso, deadline=deadline
            )
            if erro or not dados:
                erro_str = str(erro or "Resposta HTTP vazia do Ollama")
                self._auditar_em_sqlite("planejamento_cognitivo", ctx_hash, erro_str, -1.0, 0, latencia)
                raise RuntimeError(f"Falha HTTP/CB em planejar_passo_cognitivo ({self.endpoint_url}): {erro_str}")

            conteudo_raw = str(dados.get("message", {}).get("content", "") or "").strip()
            ultimo_raw = conteudo_raw
            parsed = self._extrair_objeto_json(conteudo_raw)
            if parsed is not None:
                self._auditar_em_sqlite(
                    "planejamento_cognitivo", ctx_hash, conteudo_raw[:4096], 0.9, tokens, latencia
                )
                return parsed

        self._auditar_em_sqlite("planejamento_cognitivo", ctx_hash, ultimo_raw[:4096], -1.0, 0, 0)
        raise RuntimeError(
            f"JSON cognitivo inválido retornado por '{self.modelo}' após 1 tentativa de reparo: {ultimo_raw[:200]!r}"
        )

    def chamar_chat_schema(
        self,
        system_prompt: str,
        mensagens: Sequence[Dict[str, str]],
        json_schema: Mapping[str, Any],
        *,
        modelo_override: Optional[str] = None,
        timeout_s: Optional[float] = None,
        deadline: Optional[DeadlineContext] = None,
        num_ctx_override: Optional[int] = None,
        num_predict_override: Optional[int] = None,
        temperature: float = 0.0,
        think: bool = False,
        keep_alive_override: Optional[str] = None,
        fallback_generate: bool = False,
        tipo_auditoria: str = "hierarquia_cognitiva",
        callback_progresso: Optional[Callable[[float, int], None]] = None,
        usar_stream_cancelavel: bool = False,
    ) -> Dict[str, Any]:
        """
        Invoca `POST /api/chat` com Constrained Decoding nativo via JSON Schema no campo
        `format` (JSONSchemaBench — Geng et al., 2025), `temperature=0.0` padrão e `think=False`.

        Em caso de servidor Ollama antigo que retorne HTTP 400/422/500 ao objeto schema, degrada
        explicitamente para `format="json"` mantendo validação estrita posterior. Se
        `fallback_generate=True` e `/api/chat` responder 404/405, tenta `POST /api/generate`.
        Respeita `DeadlineContext` e cancelamento cooperativo.
        """
        if deadline is not None and deadline.encerrado():
            mot_enc = "ABORTADO_PELO_OPERADOR" if deadline.cancelado() else f"Deadline expirado ({deadline.origem})"
            raise RuntimeError(f"Falha HTTP/CB em chamar_chat_schema ({self.endpoint_url}): {mot_enc}")
        to_base = self.timeout_segundos if timeout_s is None else max(0.5, float(timeout_s))
        to = deadline.timeout_efetivo_s(to_base, piso_s=0.2) if deadline is not None else to_base
        modelo_eff = str(modelo_override or "").strip() or self.modelo
        msgs_norm: List[Dict[str, str]] = [{"role": "system", "content": str(system_prompt)}]
        for m in mensagens:
            role = str(m.get("role", "user")).strip() or "user"
            content = str(m.get("content", ""))
            msgs_norm.append({"role": role, "content": content})

        ctx_hash = hashlib.sha256(
            json.dumps({"modelo": modelo_eff, "msgs": msgs_norm}, ensure_ascii=False).encode("utf-8")
        ).hexdigest()

        opts_extra: Dict[str, Any] = {
            "temperature": max(0.0, min(1.0, float(temperature))),
        }
        if num_ctx_override is not None:
            if isinstance(num_ctx_override, bool) or int(num_ctx_override) <= 0:
                raise ValueError(f"num_ctx_override inválido: {num_ctx_override!r}")
            opts_extra["num_ctx"] = int(num_ctx_override)
        if num_predict_override is not None:
            if isinstance(num_predict_override, bool) or int(num_predict_override) <= 0:
                raise ValueError(f"num_predict_override inválido: {num_predict_override!r}")
            opts_extra["num_predict"] = int(num_predict_override)

        usar_stream = bool(callback_progresso is not None or usar_stream_cancelavel)
        eh_schema_dict = isinstance(json_schema, Mapping) and bool(json_schema)
        usou_schema = eh_schema_dict
        fmt_ativo: Any = dict(json_schema) if eh_schema_dict else "json"
        ultimo_raw = ""
        prazo_chamada = min(time.monotonic() + to, deadline.expires_at) if deadline is not None else (time.monotonic() + to)
        tent_http = 1 if to >= 15.0 else None

        load_ms_acum = 0.0
        prompt_tok_acum = 0
        cached_tok_acum = 0
        prompt_ms_acum = 0.0
        eval_tok_acum = 0
        eval_ms_acum = 0.0
        tokens_acum = 0
        latencia_acum = 0

        chaves_obrigatorias = tuple(
            str(k) for k in ((json_schema.get("required") or ()) if isinstance(json_schema, Mapping) else ())
            if str(k).strip()
        )
        re_http_schema_rej = re.compile(r"HTTP(?:\s+Status)?\s+(?:400|422|500)\b", re.IGNORECASE)
        re_http_chat_nao_suportado = re.compile(r"HTTP(?:\s+Status)?\s+(?:404|405)\b", re.IGNORECASE)

        for tentativa_parse in range(2):
            if deadline is not None and deadline.encerrado():
                mot_dl = "ABORTADO_PELO_OPERADOR" if deadline.cancelado() else f"Deadline expirado ({deadline.origem})"
                raise RuntimeError(
                    f"Falha HTTP/CB em chamar_chat_schema ({self.endpoint_url}, modelo={modelo_eff}): {mot_dl}"
                )
            restante_tent = max(0.3, prazo_chamada - time.monotonic())
            dl_tent = (
                deadline.sub_deadline(max_timeout_s=restante_tent, origem="ollama_schema_fatia")
                if deadline is not None
                else None
            )
            msgs_envio = list(msgs_norm)
            opts_tent = dict(opts_extra)
            if tentativa_parse == 1:
                if "num_predict" in opts_tent:
                    opts_tent["num_predict"] = min(1024, max(int(opts_tent["num_predict"]) + 200, int(opts_tent["num_predict"] * 1.4)))
                msgs_envio.append({"role": "assistant", "content": ultimo_raw[:600]})
                msgs_envio.append(
                    {
                        "role": "user",
                        "content": (
                            "Sua saída anterior foi truncada ou não continha todas as chaves obrigatórias "
                            f"({list(chaves_obrigatorias)}). Responda EXCLUSIVAMENTE um único objeto JSON COMPACTO "
                            "(1 linha, sem indentação, sem markdown) contendo todas as chaves obrigatórias."
                        ),
                    }
                )
            payload = self._construir_payload_chat(
                messages=msgs_envio,
                stream=usar_stream,
                fmt=fmt_ativo,
                options_extra=opts_tent,
                modelo_override=modelo_eff,
                think_override=bool(think),
                keep_alive_override=keep_alive_override,
            )
            dados, tokens, latencia, erro = self._executar_requisicao_threaded(
                payload,
                restante_tent,
                callback_progresso=callback_progresso,
                tentativas_override=tent_http,
                deadline=dl_tent,
            )
            # Fallback controlado quando o endpoint rejeita objeto JSON Schema com HTTP 400/422/500
            if (erro or not dados) and usou_schema and erro and re_http_schema_rej.search(str(erro)):
                usou_schema = False
                fmt_ativo = "json"
                restante_fb = max(0.3, prazo_chamada - time.monotonic())
                payload_fb = self._construir_payload_chat(
                    messages=msgs_envio,
                    stream=usar_stream,
                    fmt="json",
                    options_extra=opts_tent,
                    modelo_override=modelo_eff,
                    think_override=bool(think),
                    keep_alive_override=keep_alive_override,
                )
                dados, tokens, latencia, erro = self._executar_requisicao_threaded(
                    payload_fb,
                    restante_fb,
                    callback_progresso=callback_progresso,
                    tentativas_override=tent_http,
                    deadline=deadline,
                )

            # Fallback controlado para /api/generate apenas quando habilitado e /api/chat responder 404/405
            usou_generate = False
            if (erro or not dados) and fallback_generate and erro and re_http_chat_nao_suportado.search(str(erro)):
                usou_schema = False
                usou_generate = True
                restante_gen = max(0.3, prazo_chamada - time.monotonic())
                prompt_usr = "\n\n".join(
                    str(m.get("content") or "") for m in msgs_envio[1:] if str(m.get("content") or "").strip()
                )
                payload_gen: Dict[str, Any] = {
                    "model": modelo_eff,
                    "stream": False,
                    "format": "json",
                    "system": str(system_prompt),
                    "prompt": prompt_usr,
                    "options": opts_tent,
                }
                ka_gen = str(keep_alive_override).strip() if keep_alive_override is not None else self.keep_alive
                if ka_gen:
                    payload_gen["keep_alive"] = ka_gen
                dados, tokens, latencia, erro = self._executar_requisicao_threaded(
                    payload_gen,
                    restante_gen,
                    callback_progresso=None,
                    tentativas_override=1,
                    deadline=deadline,
                    api_path="/api/generate",
                )

            if erro or not dados:
                erro_str = str(erro or "Resposta HTTP vazia do Ollama")
                self._auditar_em_sqlite(tipo_auditoria, ctx_hash, erro_str, -1.0, 0, latencia)
                raise RuntimeError(
                    f"Falha HTTP/CB em chamar_chat_schema ({self.endpoint_url}, modelo={modelo_eff}): {erro_str}"
                )

            # Extrai telemetria nativa do Ollama (prefill vs. geração) diretamente da resposta
            load_ms_acum += float(dados.get("load_duration", 0) or 0) / 1e6
            prompt_tok_acum += int(dados.get("prompt_eval_count", 0) or 0)
            cached_tok_acum += int(dados.get("prompt_eval_cached_count", 0) or 0)
            prompt_ms_acum += float(dados.get("prompt_eval_duration", 0) or 0) / 1e6
            eval_tok_acum += int(dados.get("eval_count", 0) or 0)
            eval_ms_acum += float(dados.get("eval_duration", 0) or 0) / 1e6
            tokens_acum += int(tokens or 0)
            latencia_acum += int(latencia or 0)

            conteudo_raw = (
                str(dados.get("response", "") or "").strip()
                if usou_generate
                else str(dados.get("message", {}).get("content", "") or "").strip()
            )
            ultimo_raw = conteudo_raw
            parsed: Optional[Dict[str, Any]] = None
            try:
                obj_direto = json.loads(conteudo_raw)
                if isinstance(obj_direto, dict):
                    parsed = obj_direto
            except ValueError:
                parsed = None
            if parsed is None:
                # Extrai apenas objeto raiz completo (primeiro '{' ao último '}'), jamais sub-objeto interno truncado
                i_ini = conteudo_raw.find("{")
                i_fim = conteudo_raw.rfind("}")
                if i_ini != -1 and i_fim > i_ini:
                    try:
                        obj_raiz = json.loads(conteudo_raw[i_ini : i_fim + 1])
                        if isinstance(obj_raiz, dict):
                            parsed = obj_raiz
                    except ValueError:
                        parsed = None
            if parsed is not None and chaves_obrigatorias:
                faltantes = [k for k in chaves_obrigatorias if k not in parsed]
                if faltantes:
                    logger.debug(
                        "[OLLAMA-SCHEMA] Resposta JSON raiz sem chaves obrigatórias %s (tentativa %d).",
                        faltantes,
                        tentativa_parse + 1,
                    )
                    parsed = None
            if parsed is not None:
                self._auditar_em_sqlite(
                    tipo_auditoria, ctx_hash, conteudo_raw[:4096], 0.92, tokens_acum, latencia_acum
                )
                tok_s_agg = (
                    round(eval_tok_acum / (eval_ms_acum / 1000.0), 2)
                    if eval_ms_acum > 0.0
                    else 0.0
                )
                return {
                    "dados": parsed,
                    "modelo": modelo_eff,
                    "constrained_decoding_schema": usou_schema,
                    "tokens": int(tokens_acum),
                    "latencia_ms": int(latencia_acum),
                    "load_ms": round(load_ms_acum, 2),
                    "prompt_tokens": int(prompt_tok_acum),
                    "cached_tokens": int(cached_tok_acum),
                    "prompt_eval_ms": round(prompt_ms_acum, 2),
                    "eval_tokens": int(eval_tok_acum),
                    "eval_ms": round(eval_ms_acum, 2),
                    "tokens_por_segundo": tok_s_agg,
                    "num_ctx": int(opts_tent.get("num_ctx", self.num_ctx or 0)),
                    "raw": conteudo_raw,
                }

        self._auditar_em_sqlite(tipo_auditoria, ctx_hash, ultimo_raw[:4096], -1.0, 0, 0)
        raise RuntimeError(
            f"JSON estruturado inválido retornado por '{modelo_eff}' após 1 tentativa de reparo: {ultimo_raw[:200]!r}"
        )

    def chamar_chat_json(
        self,
        system_prompt: str,
        mensagens: Sequence[Dict[str, str]],
        *,
        modelo_override: Optional[str] = None,
        timeout_s: Optional[float] = None,
        deadline: Optional[DeadlineContext] = None,
        num_ctx_override: Optional[int] = None,
        num_predict_override: Optional[int] = None,
        temperature: float = 0.1,
        think: bool = False,
        keep_alive_override: Optional[str] = None,
        fallback_generate: bool = False,
        tipo_auditoria: str = "json_estruturado",
        callback_progresso: Optional[Callable[[float, int], None]] = None,
    ) -> Dict[str, Any]:
        """Invoca `POST /api/chat` com `format='json'` sob `LLMGateway`, Circuit Breaker e `DeadlineContext`."""
        return self.chamar_chat_schema(
            system_prompt=system_prompt,
            mensagens=mensagens,
            json_schema={},
            modelo_override=modelo_override,
            timeout_s=timeout_s,
            deadline=deadline,
            num_ctx_override=num_ctx_override,
            num_predict_override=num_predict_override,
            temperature=temperature,
            think=think,
            keep_alive_override=keep_alive_override,
            fallback_generate=fallback_generate,
            tipo_auditoria=tipo_auditoria,
            callback_progresso=callback_progresso,
        )

    def responder_consulta_natural(
        self,
        system_prompt: str,
        pergunta: str,
        contexto_estado: str = "",
        timeout_s: Optional[float] = None,
        callback_progresso: Optional[Callable[[float, int], None]] = None,
        num_predict_override: Optional[int] = None,
        temperature_override: Optional[float] = None,
    ) -> Tuple[str, int, int]:
        """
        Consulta natural ativa via `POST /api/chat` sobrescrevendo o `SYSTEM` do Modelfile.
        Lança `RuntimeError` explícito em erro HTTP/CB/vazio (proibido fallback simbólico).
        """
        to = self.timeout_segundos if timeout_s is None else max(0.2, float(timeout_s))
        corpo_user = (
            f"{contexto_estado}\n\nPergunta do operador: {pergunta}".strip()
            if contexto_estado.strip()
            else str(pergunta)
        )
        opts_extra: Dict[str, Any] = {
            "temperature": 0.2 if temperature_override is None else float(temperature_override)
        }
        if num_predict_override is not None:
            if isinstance(num_predict_override, bool) or int(num_predict_override) <= 0:
                raise ValueError(f"num_predict_override deve ser inteiro > 0 (recebido: {num_predict_override!r}).")
            opts_extra["num_predict"] = int(num_predict_override)
        usar_stream = callback_progresso is not None
        payload = self._construir_payload_chat(
            messages=[
                {"role": "system", "content": str(system_prompt)},
                {"role": "user", "content": corpo_user},
            ],
            stream=usar_stream,
            options_extra=opts_extra,
        )
        ctx_hash = hashlib.sha256(corpo_user.encode("utf-8")).hexdigest()
        dados, tokens, latencia, erro = self._executar_requisicao_threaded(
            payload, to, callback_progresso=callback_progresso
        )
        if erro or not dados:
            erro_str = str(erro or "Resposta vazia do Ollama")
            self._auditar_em_sqlite("consulta_natural", ctx_hash, erro_str, -1.0, 0, latencia)
            raise RuntimeError(f"Falha HTTP/CB em responder_consulta_natural ({self.endpoint_url}): {erro_str}")

        conteudo = str(dados.get("message", {}).get("content", "") or "").strip()
        if not conteudo:
            self._auditar_em_sqlite("consulta_natural", ctx_hash, "EMPTY_CONTENT", -1.0, tokens, latencia)
            raise RuntimeError(f"Modelo '{self.modelo}' retornou conteúdo vazio em /api/chat.")

        # Se um Modelfile ainda devolver JSON estruturado, extrai campo legível sem mascarar
        parsed = self._extrair_objeto_json(conteudo)
        if parsed is not None:
            legivel = str(
                parsed.get("resposta_final")
                or parsed.get("response")
                or parsed.get("justificativa")
                or parsed.get("decisao")
                or conteudo
            ).strip()
            if legivel:
                conteudo = legivel

        self._auditar_em_sqlite("consulta_natural", ctx_hash, conteudo[:4096], 0.9, tokens, latencia)
        return conteudo, tokens, latencia
