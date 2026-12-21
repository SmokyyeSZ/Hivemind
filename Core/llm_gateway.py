"""
========================================================================================
HIVEMIND — PORTA CANÔNICA DE INFERÊNCIA LLM (`LLMGateway` — Sprint 0 Eixo 2)
Arquivo: Core/llm_gateway.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Responsabilidades:
- Definir o protocolo explícito (`typing.Protocol`) para qualquer adaptador LLM local
  da colônia (Ports & Adapters), garantindo que todos os consumidores (`MotherMind`,
  `ConselhoTenentes`, `MotorEstudoBiblioteca`, `HostReactInvestigator`,
  `PlanejadorEstrategiaMissao`, `SintetizadorSondasOllama`) dependam apenas da porta
  abstrata e da implementação canônica `OllamaAdapter` (Circuit Breaker, cancelamento
  cooperativo via `DeadlineContext` e métricas unificadas em `historico_llm_metricas`);
- 100% Python stdlib, zero `NotImplementedError` (Regra 9).
========================================================================================
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple, runtime_checkable

try:
    from Core.deadline_context import DeadlineContext
except ImportError:
    from deadline_context import DeadlineContext  # type: ignore


@runtime_checkable
class LLMGateway(Protocol):
    """Porta canônica de inferência estruturada local (Ports & Adapters)."""

    endpoint_url: str
    modelo: str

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
    ) -> Dict[str, Any]: ...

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
    ) -> Dict[str, Any]: ...

    def preaquecer_modelo(
        self,
        *,
        modelo_override: Optional[str] = None,
        keep_alive: str = "15m",
        timeout_s: float = 45.0,
        deadline: Optional[DeadlineContext] = None,
    ) -> Dict[str, Any]: ...

    def listar_modelos_carregados(
        self,
        *,
        timeout_s: float = 2.0,
    ) -> Tuple[bool, List[str], Optional[str]]: ...

    def listar_modelos_instalados(
        self,
        *,
        timeout_s: float = 2.0,
    ) -> Tuple[bool, List[str], Optional[str]]: ...

    def solicitar_aborto(self) -> None: ...

    def resetar_aborto(self) -> None: ...

    def fechar(self) -> None: ...


__all__ = ["LLMGateway"]
