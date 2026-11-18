from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from Spores.spore_moldes import EstadoCognitivo, NoVirtual, PacotesSpore


class PapelSemanticoSkill(str, Enum):
    """Classificação semântica canônica do papel tático de uma Skill no enxame."""

    DEFENSIVA = "defensiva"
    RECON = "recon"
    MIMETISMO = "mimetismo"
    OFENSIVA = "ofensiva"
    TOXICA = "toxica"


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
    papel_semantico: PapelSemanticoSkill = PapelSemanticoSkill.DEFENSIVA

    @abstractmethod
    def executar(self, alvo:NoVirtual, estado:EstadoCognitivo) -> ResultadoSkill:
        pass
