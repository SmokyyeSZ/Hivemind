from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
import math
from typing import Dict, List, Optional
from uuid import uuid4

from .spore_moldes import CategoriaIntel, EstadoCognitivo, NoVirtual, PacotesSpore


class SporeBase(ABC):
    """
    Molde genético abstrato de todos os Spores da colônia:
    - Identidade única por DNA (UUIDv4)
    - Inferência Bayesiana recursiva (ação ativa somente com P >= 85%)
    - Herança epigenética de ameaças catalogadas por gerações anteriores
    - Kill Switch com sanitização anti-forense da memória RAM local
    """

    LIMIAR_BAYESIANO_ACAO: float = 0.85
    LIMIAR_PARANOIA_KILL: float = 0.80

    def __init__(
        self,
        chave_feromonio: bytes,
        geracao: int = 1,
        epigenetica: Optional[Dict[str, float]] = None,
    ) -> None:
        self.dna: str = str(uuid4())
        self.geracao: int = geracao
        self.estado = EstadoCognitivo()
        self.vivo: bool = True
        self._chave_feromonio: Optional[bytes] = chave_feromonio
        self.memoria_local: List[str] = []
        self.epigenetica: Dict[str, float] = dict(epigenetica or {})

    def atualizar_crenca_bayesiana(
        self,
        prob_evidencia_se_seguro: float,
        prob_evidencia_se_armadilha: float,
    ) -> float:
        """
        Aplica o Teorema de Bayes P(H | E):
          H  = O nó hospedeiro é seguro para operação furtiva
         ~H  = O nó é hostil / monitorado / Honeypot
        """
        p_seg = float(prob_evidencia_se_seguro)
        p_arm = float(prob_evidencia_se_armadilha)
        if not (math.isfinite(p_seg) and math.isfinite(p_arm)):
            raise ValueError(
                f"Probabilidades Bayesianas devem ser finitas "
                f"(seguro={prob_evidencia_se_seguro!r}, armadilha={prob_evidencia_se_armadilha!r})."
            )
        prior = self.estado.confianca
        numerador = p_seg * prior
        denominador = numerador + (p_arm * (1.0 - prior))
        if denominador > 0:
            self.estado.confianca = numerador / denominador
        self.estado.clamp()
        return self.estado.confianca

    def emitir_pacote(
        self,
        categoria: CategoriaIntel,
        alvo_id: str,
        titulo: str,
        conteudo: str,
    ) -> Optional[PacotesSpore]:
        if not self.vivo or self._chave_feromonio is None:
            return None

        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        hmac_hex = PacotesSpore.assinar(
            self._chave_feromonio,
            self.dna,
            categoria.value,
            alvo_id,
            conteudo,
        )
        return PacotesSpore(
            spore_dna=self.dna,
            geracao=self.geracao,
            categoria=categoria.value,
            alvo_id=alvo_id,
            titulo=titulo,
            conteudo=conteudo,
            confianca_bayesiana=self.estado.confianca,
            timestamp=agora,
            feromonio_hmac=hmac_hex,
        )

    def kill_switch(self, alvo: NoVirtual, motivo: str, silencioso: bool = False) -> Optional[PacotesSpore]:
        """
        Emite um último pulso volátil de alerta e destrói chaves e memória interna
        para impedir extração da chave da colônia em caso de captura forense.
        """
        if not silencioso:
            print(
                f"  [KILL-SWITCH] Spore {self.dna[:8]} (G{self.geracao}) detectou ameaça crítica em "
                f"'{alvo.hostname}' (Paranoia={self.estado.paranoia:.2f})! Autodestruindo..."
            )

        pulso_final = self.emitir_pacote(
            CategoriaIntel.ALERTA_MORTE,
            alvo.hostname,
            alvo.assinatura_comportamental,
            f"Armadilha detectada ({motivo}). Evitar assinatura {alvo.assinatura_comportamental}.",
        )

        self._chave_feromonio = None
        self.memoria_local.clear()
        self.epigenetica.clear()
        try:
            ruido_bruto = float(self.estado.ruido)
        except (TypeError, ValueError):
            ruido_bruto = 0.0
        ruido_preservado = (
            max(0.0, min(1.0, round(ruido_bruto, 4)))
            if math.isfinite(ruido_bruto)
            else 0.0
        )
        self.estado = EstadoCognitivo(energia=0.0, paranoia=1.0, confianca=0.0, ruido=ruido_preservado)
        self.vivo = False
        return pulso_final

    def registrar_ruido(self, delta_ruido: float) -> float:
        """Incrementa e limita o ruído operacional acumulado do Spore."""
        delta_r = float(delta_ruido)
        if not math.isfinite(delta_r):
            raise ValueError(f"delta_ruido deve ser finito (recebido {delta_ruido!r}).")
        self.estado.ruido = float(self.estado.ruido) + delta_r
        self.estado.clamp()
        return self.estado.ruido

    def atualizar_estado_cognitivo(
        self,
        *,
        delta_energia: float = 0.0,
        delta_paranoia: float = 0.0,
        delta_ruido: float = 0.0,
        prob_seguro: Optional[float] = None,
        prob_armadilha: Optional[float] = None,
    ) -> EstadoCognitivo:
        """Atualiza energia, paranoia, ruído e opcionalmente a crença Bayesiana."""
        d_energia = float(delta_energia)
        d_paranoia = float(delta_paranoia)
        d_ruido = float(delta_ruido)
        if not (
            math.isfinite(d_energia)
            and math.isfinite(d_paranoia)
            and math.isfinite(d_ruido)
        ):
            raise ValueError(
                "Deltas cognitivos devem ser números finitos "
                f"(energia={delta_energia!r}, paranoia={delta_paranoia!r}, ruido={delta_ruido!r})."
            )
        p_seg: Optional[float] = None
        p_arm: Optional[float] = None
        if prob_seguro is not None and prob_armadilha is not None:
            p_seg = float(prob_seguro)
            p_arm = float(prob_armadilha)
            if not (math.isfinite(p_seg) and math.isfinite(p_arm)):
                raise ValueError(
                    "Probabilidades Bayesianas devem ser números finitos "
                    f"(prob_seguro={prob_seguro!r}, prob_armadilha={prob_armadilha!r})."
                )

        self.estado.energia = float(self.estado.energia) + d_energia
        self.estado.paranoia = float(self.estado.paranoia) + d_paranoia
        self.estado.ruido = float(self.estado.ruido) + d_ruido
        if p_seg is not None and p_arm is not None:
            self.atualizar_crenca_bayesiana(p_seg, p_arm)
        else:
            self.estado.clamp()
        return self.estado

    def inspecionar_epigenetica(self, alvo: NoVirtual, silencioso: bool = False) -> bool:
        """Consulta anticorpos herdados da MotherMind antes de interagir com o alvo."""
        self.estado.confianca = 0.50
        risco_conhecido = self.epigenetica.get(alvo.assinatura_comportamental, 0.0)
        if risco_conhecido >= 0.80:
            self.atualizar_crenca_bayesiana(
                prob_evidencia_se_seguro=0.05,
                prob_evidencia_se_armadilha=0.95,
            )
            if not silencioso:
                print(
                    f"  [EPIGENÉTICA] Spore {self.dna[:8]} (G{self.geracao}) reconheceu anticorpo contra "
                    f"'{alvo.hostname}' ({alvo.assinatura_comportamental} | P(Seguro)={self.estado.confianca:.2%})! "
                    f"Abortando contato sem gerar ruído."
                )
            return False
        return True

    @abstractmethod
    def agir(self, alvo: NoVirtual) -> List[PacotesSpore]:
        pass

