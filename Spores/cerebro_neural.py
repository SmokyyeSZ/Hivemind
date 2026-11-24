import math
import random
from typing import List


class MicroCerebroSpore:
    """
    Micro-Rede Neural Reflexiva do Spore:
    - Opera com ativação não-linear tanh(W · x) sobre sensores centrados em zero;
    - Aprende em campo via regra Hebbiana / REINFORCE com Momentum Sináptico (beta)
      e trava contra falso reforço por duplo negativo;
    - Possui sanitização forense instantânea da memória RAM (limpar_ram).
    """

    def __init__(self, num_sensores: int, num_skills: int) -> None:
        self.num_sensores = num_sensores
        self.num_skills = num_skills

        self.pesos: List[List[float]] = [
            [random.uniform(-0.2, 0.2) for _ in range(num_sensores)]
            for _ in range(num_skills)
        ]
        self.velocidade: List[List[float]] = [
            [0.0 for _ in range(num_sensores)]
            for _ in range(num_skills)
        ]

    def calcular_ativacoes(self, sensores: List[float]) -> List[float]:
        """Retorna o vetor de ativações tanh(W · x) para todas as skills da mochila."""
        ativacoes: List[float] = []
        for s in range(self.num_skills):
            soma = 0.0
            for i in range(self.num_sensores):
                soma += sensores[i] * self.pesos[s][i]
            ativacoes.append(math.tanh(soma))
        return ativacoes

    def decidir_skill(self, sensores: List[float], exploracao: float = 0.15) -> int:
        if self.num_skills <= 0:
            raise ValueError("MicroCerebroSpore requer num_skills >= 1 para decidir skill.")
        if random.random() < exploracao:
            return random.randint(0, self.num_skills - 1)

        ativacoes = self.calcular_ativacoes(sensores)
        melhor_skill = 0
        maior_ativacao = ativacoes[0]
        for s in range(1, self.num_skills):
            if ativacoes[s] > maior_ativacao:
                maior_ativacao = ativacoes[s]
                melhor_skill = s

        return melhor_skill

    def aprender(
        self,
        sensores: List[float],
        skill_usada: int,
        recompensa: float,
        taxa: float = 0.05,
        momentum: float = 0.25,
    ) -> None:
        for i in range(self.num_sensores):
            # Impede falso reforço por duplo negativo: uma falha (recompensa < 0) quando um sensor
            # está abaixo do limiar (sensores[i] < 0) não deve excitar o neurônio para sensores > 0.
            if recompensa < 0.0 and sensores[i] < 0.0:
                continue
            gradiente = taxa * recompensa * sensores[i]
            self.velocidade[skill_usada][i] = (
                momentum * self.velocidade[skill_usada][i] + gradiente
            )
            self.pesos[skill_usada][i] += self.velocidade[skill_usada][i]
            self.pesos[skill_usada][i] = max(-5.0, min(5.0, self.pesos[skill_usada][i]))

    def limpar_ram(self) -> None:
        for s in range(self.num_skills):
            for i in range(self.num_sensores):
                self.pesos[s][i] = 0.0
                self.velocidade[s][i] = 0.0