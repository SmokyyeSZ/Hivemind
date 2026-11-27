"""
========================================================================================
HIVEMIND — FÁBRICA CANÔNICA DE ADAPTADORES LLM LOCAL (AIR-GAPPED)
Arquivo: Core/llm_factory.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. Resolução Fail-Closed: Nenhum backend indisponível é silenciado ou mascarado
   quando `exigir_disponibilidade=True`.
2. Modo LEGADO Explicito: Retorna `None` para preservar operação offline determinística.
3. Antidupla Auditoria na MotherMind: `criar_para_mothermind` acopla gateway WAL e
   força `auditoria_interna_ollama=False`, mantendo registro único em MotherMind.
========================================================================================
"""

from __future__ import annotations

import os
import sys
import urllib.parse
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, Optional

RAIZ_REPOSITORIO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_REPOSITORIO not in sys.path:
    sys.path.insert(0, RAIZ_REPOSITORIO)

from llm_adapter import BaseLLMAdapter, EpistemicPolicyAdapter, LlamaCppAdapter

try:
    from Core.ollama_adapter import OllamaAdapter
    from Core.sqlite_gateway import GerenciadorSQLiteWAL
except ImportError:
    from ollama_adapter import OllamaAdapter  # type: ignore
    from sqlite_gateway import GerenciadorSQLiteWAL  # type: ignore


class ModoBackendLLM(str, Enum):
    """Modos suportados para construção explícita de adaptador LLM."""

    LEGADO = "legado"
    OLLAMA = "ollama"
    LLAMACPP = "llamacpp"
    EPISTEMICO = "epistemico"


@dataclass(frozen=True)
class ConfiguracaoLLM:
    """Configuração imutável do adaptador LLM local solicitada para execução."""

    modo: ModoBackendLLM = ModoBackendLLM.LEGADO
    endpoint_url: str = "http://127.0.0.1:11434"
    modelo: str = "mothermind"
    caminho_modelo_gguf: Optional[str] = None
    timeout_segundos: float = 120.0
    limiar_falhas_cb: int = 3
    janela_reset_cb_s: float = 30.0
    politica_epistemica: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None
    exigir_disponibilidade: bool = False
    validar_tags_boot: bool = False
    keep_alive: str = "30m"
    num_ctx: Optional[int] = 6144
    num_predict: Optional[int] = 320
    desativar_thinking: bool = True
    num_thread: Optional[int] = None
    timeout_prefill_s: Optional[float] = None
    timeout_stream_total_max_s: Optional[float] = None
    modelo_planejador: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.modo, ModoBackendLLM):
            try:
                modo_norm = ModoBackendLLM(str(self.modo).strip().lower())
            except ValueError as exc:
                raise ValueError(f"Modo LLM desconhecido: {self.modo!r}") from exc
            object.__setattr__(self, "modo", modo_norm)
        if self.num_ctx is not None:
            if isinstance(self.num_ctx, bool) or int(self.num_ctx) <= 0:
                raise ValueError(f"num_ctx deve ser inteiro > 0 (recebido: {self.num_ctx!r}).")
            object.__setattr__(self, "num_ctx", int(self.num_ctx))
        if self.num_predict is not None:
            if isinstance(self.num_predict, bool) or int(self.num_predict) <= 0:
                raise ValueError(f"num_predict deve ser inteiro > 0 (recebido: {self.num_predict!r}).")
            object.__setattr__(self, "num_predict", int(self.num_predict))
        if self.num_thread is not None:
            if isinstance(self.num_thread, bool) or int(self.num_thread) < 0:
                raise ValueError(
                    f"num_thread deve ser inteiro >= 0 (recebido: {self.num_thread!r})."
                )
            object.__setattr__(self, "num_thread", int(self.num_thread))
        if self.timeout_prefill_s is not None:
            if isinstance(self.timeout_prefill_s, bool) or float(self.timeout_prefill_s) <= 0.0:
                raise ValueError(
                    f"timeout_prefill_s deve ser > 0 (recebido: {self.timeout_prefill_s!r})."
                )
            object.__setattr__(self, "timeout_prefill_s", float(self.timeout_prefill_s))
        if self.timeout_stream_total_max_s is not None:
            if (
                isinstance(self.timeout_stream_total_max_s, bool)
                or float(self.timeout_stream_total_max_s) <= 0.0
            ):
                raise ValueError(
                    "timeout_stream_total_max_s deve ser > 0 "
                    f"(recebido: {self.timeout_stream_total_max_s!r})."
                )
            object.__setattr__(
                self, "timeout_stream_total_max_s", float(self.timeout_stream_total_max_s)
            )
        keep_norm = str(self.keep_alive or "").strip() or "30m"
        object.__setattr__(self, "keep_alive", keep_norm)
        object.__setattr__(self, "desativar_thinking", bool(self.desativar_thinking))
        mod_plan = str(self.modelo_planejador or "").strip() or None
        object.__setattr__(self, "modelo_planejador", mod_plan)


def _normalizar_tag_modelo(nome: Optional[str]) -> str:
    s = str(nome or "").strip()
    if not s:
        return ""
    return s if ":" in s else f"{s}:latest"


def aviso_dual_model_ollama(
    modelo_principal: str,
    modelo_planejador: Optional[str],
) -> Optional[str]:
    """
    Emite aviso operacional obrigatório quando Dual-Model está ativo (--modelo-planejador
    diferente de --modelo), orientando configurar OLLAMA_MAX_LOADED_MODELS=2 para evitar
    thrashing de carga/descarga na RAM.
    """
    if not modelo_planejador:
        return None
    if _normalizar_tag_modelo(modelo_principal) == _normalizar_tag_modelo(modelo_planejador):
        return None
    return (
        f"[DUAL-MODEL] Planejador='{modelo_planejador}' + Córtex='{modelo_principal}' ativos. "
        "Configure OLLAMA_MAX_LOADED_MODELS=2 no serviço Ollama para manter ambos em RAM "
        "e evitar thrashing de carga/descarga entre passos ReAct e síntese."
    )


class FabricaAdaptadorLLM:
    """Fábrica tipada e fail-closed para backends LLM suportados no HIVEMIND."""

    @classmethod
    def _normalizar_modo(cls, modo: Any) -> ModoBackendLLM:
        if isinstance(modo, ModoBackendLLM):
            return modo
        if isinstance(modo, str):
            try:
                return ModoBackendLLM(modo.strip().lower())
            except ValueError as exc:
                raise ValueError(f"Modo LLM desconhecido: {modo!r}") from exc
        raise ValueError(f"Modo LLM desconhecido: {modo!r}")

    @classmethod
    def _validar_endpoint_http(cls, endpoint_url: str) -> str:
        url = str(endpoint_url or "").strip()
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise ValueError(
                f"Endpoint HTTP(S) inválido para Ollama: {endpoint_url!r}"
            )
        return url.rstrip("/")

    @classmethod
    def criar(
        cls,
        config: ConfiguracaoLLM,
        db_path: Optional[str] = "hivemind.db",
        db_gateway: Optional[GerenciadorSQLiteWAL] = None,
        context_builder: Optional[Any] = None,
        training_pipeline: Optional[Any] = None,
        skill_registry: Optional[Any] = None,
        auditoria_interna_ollama: bool = True,
    ) -> Optional[BaseLLMAdapter]:
        """
        Instancia o adaptador LLM conforme `ConfiguracaoLLM` sem suprimir indisponibilidades.
        """
        if not isinstance(config, ConfiguracaoLLM):
            raise TypeError("config deve ser uma instância de ConfiguracaoLLM.")

        modo = cls._normalizar_modo(config.modo)

        if modo == ModoBackendLLM.LEGADO:
            return None

        if modo == ModoBackendLLM.OLLAMA:
            endpoint_valido = cls._validar_endpoint_http(config.endpoint_url)
            modelo_valido = str(config.modelo or "").strip()
            if not modelo_valido:
                raise ValueError("Modo OLLAMA exige nome de modelo não-vazio.")

            adapter = OllamaAdapter(
                endpoint_url=endpoint_valido,
                modelo=modelo_valido,
                timeout_segundos=config.timeout_segundos,
                db_path=db_path,
                context_builder=context_builder,
                training_pipeline=training_pipeline,
                skill_registry=skill_registry,
                db_gateway=db_gateway,
                auditoria_interna=auditoria_interna_ollama,
                limiar_falhas_cb=config.limiar_falhas_cb,
                janela_reset_cb_s=config.janela_reset_cb_s,
                keep_alive=config.keep_alive,
                num_ctx=config.num_ctx,
                num_predict=config.num_predict,
                desativar_thinking=config.desativar_thinking,
                num_thread=config.num_thread,
                timeout_prefill_s=config.timeout_prefill_s,
                timeout_stream_total_max_s=config.timeout_stream_total_max_s,
            )
            if config.exigir_disponibilidade:
                if config.validar_tags_boot:
                    pront = adapter.verificar_prontidao_boot()
                    if not pront.disponivel:
                        adapter.fechar()
                        raise RuntimeError(
                            f"Motor LLM Ollama indisponível/sem modelo em '{endpoint_valido}': "
                            f"{pront.mensagem_diagnostico}"
                        )
                elif not adapter.verificar_ollama_disponivel():
                    adapter.fechar()
                    raise RuntimeError(
                        f"Daemon Ollama indisponível em '{endpoint_valido}' (exigir_disponibilidade=True)."
                    )
            return adapter

        if modo == ModoBackendLLM.LLAMACPP:
            caminho_gguf = str(config.caminho_modelo_gguf or "").strip()
            if not caminho_gguf:
                raise ValueError("Modo LLAMACPP exige caminho_modelo_gguf não-vazio.")
            if config.exigir_disponibilidade and not os.path.isfile(caminho_gguf):
                raise FileNotFoundError(
                    f"Modelo GGUF não encontrado em '{caminho_gguf}' (exigir_disponibilidade=True)."
                )
            adapter_gguf = LlamaCppAdapter(caminho_modelo_gguf=caminho_gguf)
            backend_pronto = (adapter_gguf._modelo_nativo is not None) or bool(
                adapter_gguf.executavel_llama and os.path.isfile(adapter_gguf.executavel_llama)
            )
            if config.exigir_disponibilidade and not backend_pronto:
                adapter_gguf.fechar()
                raise RuntimeError(
                    "Backend llama.cpp (binding llama_cpp ou CLI executável) indisponível "
                    "com exigir_disponibilidade=True."
                )
            return adapter_gguf

        if modo == ModoBackendLLM.EPISTEMICO:
            if not callable(config.politica_epistemica):
                raise ValueError(
                    "Modo EPISTEMICO exige politica_epistemica chamável válida."
                )
            return EpistemicPolicyAdapter(politica_epistemica=config.politica_epistemica)

        raise ValueError(f"Modo LLM desconhecido: {modo!r}")

    @classmethod
    def criar_para_mothermind(
        cls,
        config: ConfiguracaoLLM,
        db_gateway: Optional[GerenciadorSQLiteWAL],
        context_builder: Optional[Any],
        training_pipeline: Optional[Any],
        skill_registry: Optional[Any],
        db_path: Optional[str] = None,
    ) -> Optional[BaseLLMAdapter]:
        """
        Constrói adaptador integrado ao núcleo da `MotherMind`, forçando auditoria
        centralizada (`auditoria_interna_ollama=False`) para evitar dupla gravação.
        """
        return cls.criar(
            config=config,
            db_path=db_path,
            db_gateway=db_gateway,
            context_builder=context_builder,
            training_pipeline=training_pipeline,
            skill_registry=skill_registry,
            auditoria_interna_ollama=False,
        )

    @classmethod
    def criar_planejador_dual_model(
        cls,
        config: ConfiguracaoLLM,
        db_gateway: Optional[GerenciadorSQLiteWAL] = None,
        context_builder: Optional[Any] = None,
        training_pipeline: Optional[Any] = None,
        skill_registry: Optional[Any] = None,
    ) -> Optional[BaseLLMAdapter]:
        """
        Constrói o adaptador secundário leve (`--modelo-planejador`) quando configurado
        e distinto do modelo principal, reservando o modelo principal 7B para síntese e código.
        """
        if config.modo != ModoBackendLLM.OLLAMA or not config.modelo_planejador:
            return None
        if _normalizar_tag_modelo(config.modelo) == _normalizar_tag_modelo(config.modelo_planejador):
            return None
        cfg_plan = ConfiguracaoLLM(
            modo=ModoBackendLLM.OLLAMA,
            endpoint_url=config.endpoint_url,
            modelo=config.modelo_planejador,
            timeout_segundos=config.timeout_segundos,
            limiar_falhas_cb=config.limiar_falhas_cb,
            janela_reset_cb_s=config.janela_reset_cb_s,
            exigir_disponibilidade=config.exigir_disponibilidade,
            validar_tags_boot=config.validar_tags_boot,
            keep_alive=config.keep_alive,
            num_ctx=config.num_ctx,
            num_predict=min(256, int(config.num_predict or 256)),
            desativar_thinking=config.desativar_thinking,
            num_thread=config.num_thread,
            timeout_prefill_s=config.timeout_prefill_s,
            timeout_stream_total_max_s=config.timeout_stream_total_max_s,
        )
        return cls.criar(
            config=cfg_plan,
            db_path=None,
            db_gateway=db_gateway,
            context_builder=context_builder,
            training_pipeline=training_pipeline,
            skill_registry=skill_registry,
            auditoria_interna_ollama=False,
        )
