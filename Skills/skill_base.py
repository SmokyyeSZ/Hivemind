from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

from Spores.spore_moldes import EstadoCognitivo, NoVirtual, PacotesSpore

@dataclass
class ResultadoSkill:
    sucesso: bool
    recompensa: float
    descricao: str
    pacote: Optional[PacotesSpore]=None

class SkillBase(ABC):
    nome: str="skill_generica"
    custo_energia: float=0.05
    nivel_ruido: float=0.0

    @abstractmethod
    def executar(self, alvo:NoVirtual, estado:EstadoCognitivo) -> ResultadoSkill:
        pass