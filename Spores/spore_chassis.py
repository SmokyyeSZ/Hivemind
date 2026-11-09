from typing import Dict, List, Optional

from Skills.skill_base import SkillBase
from .cerebro_neural import MicroCerebroSpore
from .spore_base import SporeBase
from .spore_moldes import CategoriaIntel, NoVirtual, PacotesSpore

class SporeChassis(SporeBase):
    def __init__(self, chave_feromonio: bytes, skills: List[SkillBase], geracao: int = 1,
                epigenetica: Optional[Dict[str, float]] = None,
                pesos_herdados: Optional[List[List[float]]] = None,) -> None:
        super().__init__(chave_feromonio, geracao, epigenetica)
        self.skills = skills
        self.cerebro = MicroCerebroSpore(num_sensores=4, num_skills=len(skills))
        self.recompensa_acumulada: float = 0.0
        self.historico_passos: List[Dict[str, object]] = []

        if pesos_herdados is not None:
            self.cerebro.pesos = [linha[:] for linha in pesos_herdados]

    def ler_sensores(self, alvo: NoVirtual) -> List[float]:
        alerta_latencia = (
            1.5 if (alvo.latencia_ms > 150 or alvo.protocolo_nativo == "DESCONHECIDO") else -0.5
        )
        return [
            self.estado.energia * 0.5,
            self.estado.paranoia - 0.40,
            (self.estado.confianca - 0.75) * 5.0,
            alerta_latencia
        ]

    def agir(self, alvo: NoVirtual, exploracao: float = 0.15, silencioso: bool = False) -> List[PacotesSpore]:
        pacotes: List[PacotesSpore] = []
        if not self.vivo or not self.inspecionar_epigenetica(alvo, silencioso=silencioso):
            return pacotes

        for passo in range(1, 5):
            if not self.vivo or self.estado.energia <= 0.05 or alvo.grau_assimilacao >= 1.0:
                break

            sensores = self.ler_sensores(alvo)
            idx_skill = self.cerebro.decidir_skill(sensores, exploracao=exploracao)
            skill = self.skills[idx_skill]

            resultado = skill.executar(alvo, self.estado)
            self.recompensa_acumulada += resultado.recompensa
            self.cerebro.aprender(sensores, idx_skill, resultado.recompensa)
            self.historico_passos.append({
                "skill": skill.nome,
                "sucesso": resultado.sucesso,
                "recompensa": resultado.recompensa,
                "sensores": sensores[:],
            })

            if not silencioso:
                print(
                    f" [Passo {passo}] Skill={skill.nome:<20}|"
                    f"Recompensa={resultado.recompensa:>+5.1f}| {resultado.descricao}"
                )

            if self.estado.paranoia >= self.LIMIAR_PARANOIA_KILL:
                self.cerebro.limpar_ram()
                alerta = self.kill_switch(alvo, resultado.descricao, silencioso=silencioso)
                # Só cataloga a assinatura como anticorpo epigenético letal se o nó apresentar
                # indicadores reais de armadilha/EDR hostil (evita falso positivo por ruído interno)
                if alerta and (alvo.eh_honeypot or alvo.sensibilidade_edr >= 0.80):
                    pacotes.append(alerta)
                return pacotes

            if alvo.grau_assimilacao >= 1.0:
                pkt = self.emitir_pacote( CategoriaIntel.ASSIMILACAO, alvo.hostname, f"Chassis_Assimilou_{alvo.tipo}", resultado.descricao,)
                if pkt:
                    pacotes.append(pkt)
                break
        return pacotes