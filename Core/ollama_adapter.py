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

import hashlib
import json
import logging
import os
import queue
import re
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import weakref
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

# Garante acesso à raiz do repositório para importação de llm_adapter
RAIZ_REPOSITORIO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_REPOSITORIO not in sys.path:
    sys.path.insert(0, RAIZ_REPOSITORIO)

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

from llm_adapter import BaseLLMAdapter, RespostaLLMEstruturada

try:
    from Core.sqlite_gateway import GerenciadorSQLiteWAL, ModoBancoSQLite
except ImportError:
    try:
        from sqlite_gateway import GerenciadorSQLiteWAL, ModoBancoSQLite
    except ImportError:
        GerenciadorSQLiteWAL = None  # type: ignore
        ModoBancoSQLite = None  # type: ignore

try:
    from Core.context_builder import ContextBuilder
    from Core.skill_registry import SkillRegistry
    from Core.training_pipeline import TrainingPipeline
except ImportError:
    # HIVEMIND-AUDIT-FIX-007
    logger.warning(
        "[%s] Dependência 'Core.context_builder/skill_registry/training_pipeline' indisponível. "
        "Operando em modo degradado — funcionalidade reduzida.",
        __name__,
    )
    ContextBuilder = object  # type: ignore
    SkillRegistry = object  # type: ignore
    TrainingPipeline = object  # type: ignore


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
    ) -> None:
        if num_ctx is not None and (isinstance(num_ctx, bool) or int(num_ctx) <= 0):
            raise ValueError(f"num_ctx deve ser inteiro > 0 (recebido: {num_ctx!r}).")
        if num_predict is not None and (isinstance(num_predict, bool) or int(num_predict) <= 0):
            raise ValueError(f"num_predict deve ser inteiro > 0 (recebido: {num_predict!r}).")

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
        self._progresso_lock = threading.Lock()
        self._progresso_ativo: Optional[Tuple[float, int]] = None
        self.ultima_metrica_inferencia: Optional[Dict[str, Any]] = None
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
        fmt: Optional[str] = None,
        options_extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "model": self.modelo,
            "messages": [dict(m) for m in messages],
            "stream": bool(stream),
        }
        if self.keep_alive:
            payload["keep_alive"] = self.keep_alive
        if self.desativar_thinking:
            payload["think"] = False
        if fmt is not None:
            payload["format"] = fmt
        opts: Dict[str, Any] = {}
        if self.num_ctx is not None:
            opts["num_ctx"] = int(self.num_ctx)
        if self.num_predict is not None:
            opts["num_predict"] = int(self.num_predict)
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

    def aquecer_modelo_async(self) -> bool:
        """
        Dispara pré-carregamento assíncrono idempotente (`messages=[]`) em daemon thread
        para absorver `load_duration` inicial sem impactar o Circuit Breaker.
        """
        with self.lock:
            if self._fechado or self._warmup_iniciado:
                return False
            self._warmup_iniciado = True

        def _worker_warmup() -> None:
            payload_warmup: Dict[str, Any] = {
                "model": self.modelo,
                "messages": [],
                "stream": False,
            }
            if self.keep_alive:
                payload_warmup["keep_alive"] = self.keep_alive
            if self.num_ctx is not None:
                payload_warmup["options"] = {"num_ctx": int(self.num_ctx)}
            try:
                dados, _, lat_ms, erro, _ = self._executar_requisicao_unica_threaded(
                    payload_warmup,
                    min(self.timeout_segundos, 60.0),
                    registrar_metricas=False,
                )
                if erro:
                    logger.debug("[OLLAMA-WARMUP] Aquecimento não concluído (%s): %s", self.modelo, erro)
                elif dados is not None:
                    logger.debug("[OLLAMA-WARMUP] Modelo '%s' pré-aquecido em %dms.", self.modelo, lat_ms)
            except Exception as exc:
                logger.debug("[OLLAMA-WARMUP] Exceção ignorada no warmup assíncrono: %s", exc)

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

    def _registrar_resultado_cb(self, sucesso: bool, erro: Optional[str], retentavel: bool) -> None:
        with self._cb_lock:
            if sucesso:
                self._cb_estado = EstadoCircuitBreaker.FECHADO
                self._cb_falhas_consecutivas = 0
                self._cb_ultimo_erro = ""
                return

            self._cb_ultimo_erro = str(erro or "")
            if not retentavel:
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

    def _ler_stream_ndjson(
        self,
        linhas_iter: Any,
        t0: float,
        callback_progresso: Optional[Callable[[float, int], None]],
    ) -> Dict[str, Any]:
        partes_conteudo: List[str] = []
        raw_linhas: List[str] = []
        ultimo_chunk: Optional[Dict[str, Any]] = None
        eval_tokens_parciais = 0

        for linha in linhas_iter:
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
    ) -> Tuple[Optional[Dict[str, Any]], int, int, Optional[str], bool]:
        """Executa 1 tentativa POST /api/chat usando pool thread-local e suporte a stream NDJSON."""
        resultado_q: queue.Queue = queue.Queue()
        url = f"{self.endpoint_url}/api/chat"
        loopback = self._eh_loopback(url)
        eh_stream = bool(payload.get("stream"))
        timed_out_evt = threading.Event()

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
                                url, json=payload, timeout=timeout, stream=eh_stream
                            ) as resp:
                                status = int(resp.status_code)
                                if status == 200:
                                    if eh_stream:
                                        data = self._ler_stream_ndjson(
                                            resp.iter_lines(chunk_size=1, decode_unicode=True),
                                            t0,
                                            callback_progresso,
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
                            self._devolver_sessao_requests(
                                sessao_pool, reutilizar=(not timed_out_evt.is_set())
                            )
                    else:
                        with requests.Session() as sessao_efemera:
                            if loopback:
                                sessao_efemera.trust_env = False
                            with sessao_efemera.post(
                                url, json=payload, timeout=timeout, stream=eh_stream
                            ) as resp:
                                status = int(resp.status_code)
                                if status == 200:
                                    if eh_stream:
                                        data = self._ler_stream_ndjson(
                                            resp.iter_lines(chunk_size=1, decode_unicode=True),
                                            t0,
                                            callback_progresso,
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
                        with opener.open(req, timeout=timeout) as resp:
                            status = int(getattr(resp, "status", 200))
                            if status == 200:
                                if eh_stream:
                                    data = self._ler_stream_ndjson(resp, t0, callback_progresso)
                                else:
                                    data = json.loads(resp.read().decode("utf-8"))
                                t_total = int((time.perf_counter() - t0) * 1000)
                                resultado_q.put((data, t_total, None, False))
                            else:
                                t_total = int((time.perf_counter() - t0) * 1000)
                                nao_retentavel = 400 <= status < 500 and status != 429
                                resultado_q.put((None, t_total, f"HTTP Status {status}", not nao_retentavel))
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
            except Exception as exc:
                t_total = int((time.perf_counter() - t0) * 1000)
                resultado_q.put((None, t_total, str(exc), True))
            finally:
                if eh_stream:
                    self._atualizar_progresso_ativo(None)

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        t.join(timeout=timeout + 1.0)

        if t.is_alive():
            timed_out_evt.set()
            if eh_stream:
                self._atualizar_progresso_ativo(None)
            return None, 0, int(timeout * 1000), "Timeout na thread de inferência Ollama", True

        try:
            dados, latencia, erro, retentavel = resultado_q.get_nowait()
            tokens = 0
            if dados and isinstance(dados, dict):
                tokens = dados.get("eval_count", 0) or dados.get("prompt_eval_count", 0)
                if registrar_metricas and not erro:
                    self._extrair_e_registrar_metricas(dados, latencia)
            return dados, tokens, latencia, erro, retentavel
        except queue.Empty:
            return None, 0, int(timeout * 1000), "Fila de resultado vazia", True

    def _executar_tentativas(
        self,
        payload: Dict[str, Any],
        timeout: float,
        tentativas: int,
        callback_progresso: Optional[Callable[[float, int], None]] = None,
    ) -> Tuple[Optional[Dict[str, Any]], int, int, Optional[str], bool]:
        ultimo_resultado: Tuple[Optional[Dict[str, Any]], int, int, Optional[str], bool] = (
            None,
            0,
            0,
            "Sem tentativas executadas",
            True,
        )
        total = max(1, tentativas)
        for idx in range(1, total + 1):
            dados, tokens, latencia, erro, retentavel = self._executar_requisicao_unica_threaded(
                payload, timeout, callback_progresso=callback_progresso
            )
            ultimo_resultado = (dados, tokens, latencia, erro, retentavel)
            if not erro and dados is not None:
                return ultimo_resultado
            if not retentavel:
                return ultimo_resultado
            if idx < total:
                time.sleep(min(0.05 * idx, 0.2))
        return ultimo_resultado

    def _executar_requisicao_threaded(
        self,
        payload: Dict[str, Any],
        timeout: float,
        callback_progresso: Optional[Callable[[float, int], None]] = None,
    ) -> Tuple[Optional[Dict[str, Any]], int, int, Optional[str]]:
        """
        Executa POST /api/chat protegido por Circuit Breaker e política anti-retry para 4xx.
        """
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
                tentativas = 1 if sondagem_agora else self.max_tentativas
                dados, tokens, latencia, erro, retentavel = self._executar_tentativas(
                    payload, timeout, tentativas, callback_progresso=callback_progresso
                )
                sucesso = (erro is None) and (dados is not None)
                self._registrar_resultado_cb(sucesso, erro, retentavel)
                return dados, tokens, latencia, erro

        dados, tokens, latencia, erro, retentavel = self._executar_tentativas(
            payload, timeout, self.max_tentativas, callback_progresso=callback_progresso
        )
        sucesso = (erro is None) and (dados is not None)
        self._registrar_resultado_cb(sucesso, erro, retentavel)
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
    ) -> Dict[str, Any]:
        """
        Invoca `POST /api/chat` com `format='json'`, `temperature=0.1` e
        sobrescrita explícita de `messages[0]` (`role='system'`), superando o prompt de 4 chaves
        do `mothermind.Modelfile`. Usa `stream=True` NDJSON apenas quando `callback_progresso` é
        informado. Realiza no máximo 1 tentativa de reparo em JSON malformado;
        falha explicitamente com `RuntimeError` em erro HTTP/CB/parse (zero fallback simbólico).
        """
        to = self.timeout_segundos if timeout_s is None else max(0.2, float(timeout_s))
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
                payload, to, callback_progresso=callback_progresso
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
