from __future__ import annotations

import hashlib
import hmac
import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Optional, Tuple


class CategoriaIntel(Enum):
    """Categorias estritas aceitas pela barreira de governança da MotherMind."""
    RECON = "recon"
    CONHECIMENTO = "conhecimento"
    ASSIMILACAO = "assimilacao"
    ALERTA_MORTE = "alerta_morte"


PESO_CHASSI_LEVE: str = "LEVE"
PESO_CHASSI_MEDIO: str = "MEDIO"
PESO_CHASSI_PESADO: str = "PESADO"
PESOS_CHASSI_VALIDOS: Tuple[str, ...] = (
    PESO_CHASSI_LEVE,
    PESO_CHASSI_MEDIO,
    PESO_CHASSI_PESADO,
)


@dataclass(frozen=True)
class PerfilChassiSpec:
    """Especificação física/operacional de uma classe de chassi (LEVE/MEDIO/PESADO)."""

    peso: str
    fator_ruido_base: float
    orcamento_energia: float
    limiar_paranoia_recuo: float
    limiar_paranoia_kill: float
    delay_min_s: float
    delay_max_s: float
    max_retries: int
    custo_energia_passo: float = 0.08


PERFIS_CHASSI_POR_PESO: Dict[str, PerfilChassiSpec] = {
    PESO_CHASSI_LEVE: PerfilChassiSpec(
        peso=PESO_CHASSI_LEVE,
        fator_ruido_base=0.04,
        orcamento_energia=0.70,
        limiar_paranoia_recuo=0.55,
        limiar_paranoia_kill=0.78,
        delay_min_s=0.05,
        delay_max_s=0.25,
        max_retries=1,
        custo_energia_passo=0.12,
    ),
    PESO_CHASSI_MEDIO: PerfilChassiSpec(
        peso=PESO_CHASSI_MEDIO,
        fator_ruido_base=0.10,
        orcamento_energia=0.90,
        limiar_paranoia_recuo=0.68,
        limiar_paranoia_kill=0.85,
        delay_min_s=0.10,
        delay_max_s=0.60,
        max_retries=2,
        custo_energia_passo=0.08,
    ),
    PESO_CHASSI_PESADO: PerfilChassiSpec(
        peso=PESO_CHASSI_PESADO,
        fator_ruido_base=0.18,
        orcamento_energia=1.00,
        limiar_paranoia_recuo=0.75,
        limiar_paranoia_kill=0.92,
        delay_min_s=0.15,
        delay_max_s=1.00,
        max_retries=3,
        custo_energia_passo=0.05,
    ),
}

CASTA_PARA_PESO_CHASSI: Dict[str, str] = {
    "batedor": PESO_CHASSI_LEVE,
    "operador_web": PESO_CHASSI_MEDIO,
    "operador_ssh": PESO_CHASSI_MEDIO,
    "defensor_blue": PESO_CHASSI_MEDIO,
    "assimilador": PESO_CHASSI_MEDIO,
    "operador_dpi": PESO_CHASSI_MEDIO,
    "especialista_multissuperficie": PESO_CHASSI_PESADO,
    "cacador_ctf": PESO_CHASSI_PESADO,
    "engenheiro_binario": PESO_CHASSI_PESADO,
}


def resolver_peso_chassi(casta_ou_peso: Optional[str]) -> str:
    """Resolve uma casta ou identificador de peso para LEVE/MEDIO/PESADO."""
    if not casta_ou_peso:
        return PESO_CHASSI_MEDIO
    cand = str(casta_ou_peso).strip()
    if not cand:
        return PESO_CHASSI_MEDIO
    upper = cand.upper()
    if upper in PESOS_CHASSI_VALIDOS:
        return upper
    return CASTA_PARA_PESO_CHASSI.get(cand.lower(), PESO_CHASSI_MEDIO)


def obter_spec_chassi(casta_ou_peso: Optional[str]) -> PerfilChassiSpec:
    """Retorna a especificação de chassi correspondente à casta ou peso informado."""
    return PERFIS_CHASSI_POR_PESO[resolver_peso_chassi(casta_ou_peso)]


@dataclass
class EstadoCognitivo:
    """Estados internos ('emocionais') do Spore para tomada de decisão autônoma."""
    energia: float = 1.0      # 1.0 (cheio) -> 0.0 (exaurido)
    paranoia: float = 0.10    # 0.0 (calmo) -> 1.0 (detecção iminente)
    confianca: float = 0.50   # P(Seguro | Evidências) via Teorema de Bayes
    ruido: float = 0.0        # 0.0 (silencioso) -> 1.0 (ruído operacional acumulado)

    def clamp(self) -> None:
        valores = (
            ("energia", float(self.energia)),
            ("paranoia", float(self.paranoia)),
            ("confianca", float(self.confianca)),
            ("ruido", float(self.ruido)),
        )
        for nome, val in valores:
            if not math.isfinite(val):
                raise ValueError(
                    f"EstadoCognitivo.{nome} deve ser um número finito (recebido {val!r})."
                )
        self.energia = max(0.0, min(1.0, round(valores[0][1], 4)))
        self.paranoia = max(0.0, min(1.0, round(valores[1][1], 4)))
        self.confianca = max(0.01, min(0.99, round(valores[2][1], 4)))
        self.ruido = max(0.0, min(1.0, round(valores[3][1], 4)))

    def to_dict(self) -> Dict[str, float]:
        return {
            "energia": float(self.energia),
            "paranoia": float(self.paranoia),
            "confianca": float(self.confianca),
            "ruido": float(self.ruido),
        }


@dataclass(frozen=True)
class PacotesSpore:
    """
    Pacote de telemetria imutável assinado com Feromônio Criptográfico (HMAC-SHA256).
    Impede que agentes capturados ou analistas adversários injetem dados falsos (C2 Poisoning).
    """
    spore_dna: str
    geracao: int
    categoria: str
    alvo_id: str
    titulo: str
    conteudo: str
    confianca_bayesiana: float
    timestamp: str
    feromonio_hmac: str

    @staticmethod
    def assinar(
        chave_colonia: bytes,
        spore_dna: str,
        categoria: str,
        alvo_id: str,
        conteudo: str,
    ) -> str:
        mensagem = f"{spore_dna}|{categoria}|{alvo_id}|{conteudo}".encode("utf-8")
        return hmac.new(chave_colonia, mensagem, hashlib.sha256).hexdigest()


# Alias singular por conveniência
PacoteSpore = PacotesSpore


@dataclass
class NoVirtual:
    """Representa um equipamento/serviço em ambiente isolado de laboratório."""
    hostname: str
    tipo: str                      # Ex: "Firewall", "WebGateway", "Honeypot"
    protocolo_nativo: str          # Protocolo legítimo do nó (alvo de mimetismo)
    latencia_ms: int               # Latência observada na sondagem
    sensibilidade_edr: float       # 0.0 a 1.0: rigor do monitoramento defensivo
    eh_honeypot: bool = False
    grau_assimilacao: float = 0.0  # 0.0 (original) -> 1.0 (relé micelial da colônia)
    assinatura_comportamental: str = "PADRAO_CORP"
    host_tcp: str = "127.0.0.1"
    porta_tcp: int | None = None
    porta_servico_logica: int = 443
    tipo_servico: str = "FIREWALL"
    ssh_hostkey_fp: str = ""
    web_csrf_nonce: str = ""
    ultimo_erro_protocolo: str = ""
    requisito_skill_ausente: str = ""
    ultimo_retorno_cpu: int | None = None
    endereco_mmu_hex: str | None = None
    opcodes_sintetizados: bytes | None = None
    ctf_rota_oculta: str = ""
    ctf_ticket_extraido: str = ""
    ctf_challenge_nonce: str = ""
    ctf_tier_detectado: int = 1
    flag_ctf_capturada: str = ""
    vulnerabilidades_detectadas: list[str] = field(default_factory=list)
