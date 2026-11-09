from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from enum import Enum


class CategoriaIntel(Enum):
    """Categorias estritas aceitas pela barreira de governança da MotherMind."""
    RECON = "recon"
    CONHECIMENTO = "conhecimento"
    ASSIMILACAO = "assimilacao"
    ALERTA_MORTE = "alerta_morte"


@dataclass
class EstadoCognitivo:
    """Estados internos ('emocionais') do Spore para tomada de decisão autônoma."""
    energia: float = 1.0      # 1.0 (cheio) -> 0.0 (exaurido)
    paranoia: float = 0.10    # 0.0 (calmo) -> 1.0 (detecção iminente)
    confianca: float = 0.50   # P(Seguro | Evidências) via Teorema de Bayes

    def clamp(self) -> None:
        self.energia = max(0.0, min(1.0, round(self.energia, 4)))
        self.paranoia = max(0.0, min(1.0, round(self.paranoia, 4)))
        self.confianca = max(0.01, min(0.99, round(self.confianca, 4)))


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
