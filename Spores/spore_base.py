from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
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
        prior = self.estado.confianca
        numerador = prob_evidencia_se_seguro * prior
        denominador = numerador + (prob_evidencia_se_armadilha * (1.0 - prior))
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
        self.estado = EstadoCognitivo(energia=0.0, paranoia=1.0, confianca=0.0)
        self.vivo = False
        return pulso_final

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

