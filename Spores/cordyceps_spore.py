from __future__ import annotations

from typing import List

from .spore_base import SporeBase
from .spore_moldes import CategoriaIntel, NoVirtual, PacotesSpore


class CordycepsAssimilationSpore(SporeBase):
    """
    Casta de Assimilação Bioinspirada (Ophiocordyceps):
    Mimetiza o protocolo nativo do nó virtual e só realiza a conversão em
    Relé Micelial quando a confiança Bayesiana atinge ou supera 85% (P >= 0.85).
    """

    def agir(self, alvo: NoVirtual, silencioso: bool = False) -> List[PacotesSpore]:
        pacotes: List[PacotesSpore] = []
        if not self.vivo or not self.inspecionar_epigenetica(alvo, silencioso=silencioso):
            return pacotes

        if not silencioso:
            print(
                f"  [CORDYCEPS] Spore {self.dna[:8]} (G{self.geracao}) iniciando aproximação furtiva em "
                f"'{alvo.hostname}' mimetizando tráfego [{alvo.protocolo_nativo}]..."
            )

        for ciclo in range(1, 4):
            if alvo.eh_honeypot:
                self.estado.paranoia += 0.80
                self.estado.clamp()
                alerta = self.kill_switch(
                    alvo,
                    "Assinatura de processo armadilha detectada",
                    silencioso=silencioso,
                )
                if alerta:
                    pacotes.append(alerta)
                return pacotes

            self.estado.energia -= 0.12
            conf = self.atualizar_crenca_bayesiana(
                prob_evidencia_se_seguro=0.82,
                prob_evidencia_se_armadilha=0.20 + (alvo.sensibilidade_edr * 0.15),
            )
            if not silencioso:
                print(
                    f"    ↳ Ciclo {ciclo}: Mimetismo {alvo.protocolo_nativo} aceito | "
                    f"Confiança Bayesiana P(H|E) = {conf:.2%}"
                )

            if conf >= self.LIMIAR_BAYESIANO_ACAO:
                break

        if self.estado.confianca < self.LIMIAR_BAYESIANO_ACAO:
            if not silencioso:
                print(
                    f"    [DORMÊNCIA] Confiança ({self.estado.confianca:.2%}) abaixo de 85%. "
                    f"Spore permanece oculto sem arriscar assimilação."
                )
            return pacotes

        alvo.grau_assimilacao = 1.0
        if not silencioso:
            print(
                f"    [ASSIMILADO] Confiança {self.estado.confianca:.2%} >= 85%! "
                f"'{alvo.hostname}' ({alvo.tipo}) convertido silenciosamente em Relé Micelial (100%)."
            )

        pkt = self.emitir_pacote(
            CategoriaIntel.ASSIMILACAO,
            alvo.hostname,
            f"Rele_Micelial_{alvo.tipo}",
            f"Hospedeiro assimilado via mimetismo {alvo.protocolo_nativo} sem disparar EDR.",
        )
        if pkt:
            pacotes.append(pkt)
        return pacotes

