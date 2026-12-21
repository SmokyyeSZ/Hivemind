"""
========================================================================================
HIVEMIND — CONTEXTO ÚNICO DE DEADLINE E CANCELAMENTO COOPERATIVO (Sprint 0 — Eixo 3)
Arquivo: Core/deadline_context.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Responsabilidades:
- Substituir tetos de timeout conflitantes e isolados (`300s` vs. `600s` vs. `240s` vs.
  `120s` vs. `90s`) por um único objeto imutável `DeadlineContext(expires_at, cancel_event)`
  propagado de ponta a ponta (CLI/Web -> Serviços -> MotherMind -> ConselhoTenentes ->
  LLMGateway/OllamaAdapter -> ExecutorUnificadoSpore);
- Unificar o cancelamento cooperativo: um único `threading.Event` compartilhado entre
  o contexto raiz e todos os sub-deadlines interrompe imediatamente esperas de cadência,
  loops OODA e chamadas HTTP em andamento no Ollama;
- 100% Python stdlib, zero dependências internas (`sqlite3`, ML, LLM), adequado para
  execução CPU-only em Linux Hardened.
========================================================================================
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import threading
import time
from typing import Optional

# Orçamento padrão CPU-only unificado (Sprint 0 — Eixo 3):
# acomoda ciclos completos MotherMind + ConselhoTenentes (180–260s/ciclo em CPU)
# sem cortes prematuros, mantendo override explícito do operador.
TIMEOUT_MISSAO_CPU_PADRAO_S: float = 600.0
TIMEOUT_ETAPA_LLM_MIN_S: float = 1.0


class ErroDeadlineExpirado(TimeoutError):
    """Levantada quando o prazo monotônico do `DeadlineContext` expirou."""


class ErroOperacaoCancelada(RuntimeError):
    """Levantada quando o `cancel_event` do `DeadlineContext` foi acionado."""


def _validar_timeout_positivo(valor: float, nome: str = "timeout_s") -> float:
    if isinstance(valor, bool) or not isinstance(valor, (int, float)):
        raise ValueError(f"{nome} deve ser numérico positivo (recebido: {valor!r}).")
    f = float(valor)
    if not math.isfinite(f) or f <= 0.0:
        raise ValueError(f"{nome} deve ser finito e > 0 (recebido: {valor!r}).")
    return f


@dataclass(frozen=True)
class DeadlineContext:
    """
    Contexto propagável de prazo absoluto (`time.monotonic()`) e cancelamento cooperativo.

    Invariantes:
    - `sub_deadline()` jamais ultrapassa `self.expires_at`;
    - Todo `sub_deadline()` compartilha exatamente a mesma instância de `cancel_event`;
    - Leituras de tempo usam estritamente `time.monotonic()` (imune a salto de relógio).
    """

    expires_at: float
    cancel_event: threading.Event
    origem: str = "global"
    orcamento_inicial_s: float = 0.0

    @classmethod
    def criar(
        cls,
        timeout_s: float,
        *,
        cancel_event: Optional[threading.Event] = None,
        origem: str = "global",
    ) -> "DeadlineContext":
        to = _validar_timeout_positivo(timeout_s, "timeout_s")
        ev = cancel_event if cancel_event is not None else threading.Event()
        return cls(
            expires_at=time.monotonic() + to,
            cancel_event=ev,
            origem=str(origem or "global").strip() or "global",
            orcamento_inicial_s=to,
        )

    @classmethod
    def de_prazo_monotonic(
        cls,
        expires_at: float,
        *,
        cancel_event: Optional[threading.Event] = None,
        origem: str = "global",
        orcamento_inicial_s: Optional[float] = None,
    ) -> "DeadlineContext":
        if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
            raise ValueError(f"expires_at inválido: {expires_at!r}")
        exp_f = float(expires_at)
        if not math.isfinite(exp_f):
            raise ValueError(f"expires_at não finito: {expires_at!r}")
        ev = cancel_event if cancel_event is not None else threading.Event()
        orc_ini = (
            float(orcamento_inicial_s)
            if orcamento_inicial_s is not None and not isinstance(orcamento_inicial_s, bool)
            else max(0.0, exp_f - time.monotonic())
        )
        return cls(
            expires_at=exp_f,
            cancel_event=ev,
            origem=str(origem or "global").strip() or "global",
            orcamento_inicial_s=max(0.0, orc_ini),
        )

    def cancelado(self) -> bool:
        return self.cancel_event.is_set()

    def expirado(self) -> bool:
        return time.monotonic() >= self.expires_at

    def encerrado(self) -> bool:
        return self.cancelado() or self.expirado()

    def restante_s(
        self,
        piso: float = 0.0,
        *,
        respeitar_cancelamento: bool = True,
    ) -> float:
        """Retorna segundos restantes até `expires_at` (ou `0.0` se cancelado)."""
        if respeitar_cancelamento and self.cancel_event.is_set():
            return 0.0
        rest = self.expires_at - time.monotonic()
        if rest <= 0.0:
            return max(0.0, float(piso)) if piso > 0.0 else 0.0
        return max(float(piso), rest)

    def verificar_ativo(self, contexto: str = "") -> None:
        """Falha imediatamente se cancelado ou com prazo esgotado."""
        ctx_s = f" [{contexto}]" if contexto else ""
        if self.cancel_event.is_set():
            raise ErroOperacaoCancelada(f"Operação cancelada cooperativamente{ctx_s} (origem={self.origem}).")
        if time.monotonic() >= self.expires_at:
            raise ErroDeadlineExpirado(f"Deadline expirado{ctx_s} (origem={self.origem}).")

    def sub_deadline(
        self,
        max_timeout_s: Optional[float] = None,
        *,
        reserva_pos_s: float = 0.0,
        piso_s: float = TIMEOUT_ETAPA_LLM_MIN_S,
        origem: str = "",
    ) -> "DeadlineContext":
        """
        Deriva um `DeadlineContext` filho limitado pelo prazo pai (`<= self.expires_at`)
        e compartilhando exatamente o mesmo `cancel_event`.
        """
        agora = time.monotonic()
        rest_pai = max(0.0, self.expires_at - agora)
        reserva = max(0.0, float(reserva_pos_s or 0.0))
        if rest_pai <= 0.0:
            novo_exp = self.expires_at
        else:
            piso_eff = max(0.05, min(float(piso_s), rest_pai))
            disponivel = max(piso_eff, rest_pai - reserva)
            if max_timeout_s is not None:
                cap = _validar_timeout_positivo(max_timeout_s, "max_timeout_s")
                disponivel = min(disponivel, cap)
            novo_exp = min(self.expires_at, agora + disponivel)

        return DeadlineContext(
            expires_at=novo_exp,
            cancel_event=self.cancel_event,
            origem=str(origem or self.origem).strip() or self.origem,
            orcamento_inicial_s=max(0.0, novo_exp - agora),
        )

    def timeout_efetivo_s(
        self,
        timeout_solicitado_s: Optional[float] = None,
        *,
        piso_s: float = 0.1,
    ) -> float:
        """Calcula timeout efetivo de uma chamada limitada pelo `DeadlineContext`."""
        if self.cancel_event.is_set():
            return 0.0
        rest = self.expires_at - time.monotonic()
        if rest <= 0.0:
            return 0.0
        if timeout_solicitado_s is None:
            return max(float(piso_s), rest)
        sol = _validar_timeout_positivo(timeout_solicitado_s, "timeout_solicitado_s")
        return max(min(float(piso_s), rest), min(sol, rest))

    def aguardar(self, segundos: float) -> bool:
        """
        Aguarda até `min(segundos, restante_s)` de forma cancelável.
        Retorna `True` se interrompido por cancelamento ou expiração de deadline.
        """
        espera = max(0.0, float(segundos))
        if self.encerrado():
            return True
        if espera <= 0.0:
            return self.encerrado()
        rest = max(0.0, self.expires_at - time.monotonic())
        if rest <= 0.0:
            return True
        self.cancel_event.wait(timeout=min(espera, rest))
        return self.encerrado()

    def cancelar(self) -> None:
        """Dispara cancelamento cooperativo em toda a árvore que compartilha este `cancel_event`."""
        self.cancel_event.set()


__all__ = [
    "DeadlineContext",
    "ErroDeadlineExpirado",
    "ErroOperacaoCancelada",
    "TIMEOUT_ETAPA_LLM_MIN_S",
    "TIMEOUT_MISSAO_CPU_PADRAO_S",
]
