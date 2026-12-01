"""
escudo_simplex.py — Escudo Simplex-RTA, Lógica Subjetiva, SPRT Log-Odds e Tokens HMAC.
HIVEMIND — FACOM/UFU.

Implementa a camada de garantia em tempo de execução (Simplex-RTA + SCT):
- Espaço comum discreto `ESPACO_ACOES_COMUM` para alinhar `Yuki`, `Nythral` e `VetorSelector`;
- Tuplas de Opinião Subjetiva `(b, d, u, a_0)` (Jøsang) para degradação segura sob falha LLM;
- Divergência de Jensen-Shannon `D_JS` para detecção de impasse bicameral;
- Teste Sequencial de Razão de Verossimilhança (SPRT Log-Odds) para limiar P(H|E) >= 0.85;
- Histerese *reverse-switching* pós-contingência (`MODO_CONTINGENCIA_HAC`);
- Emissão de `TokenCapacidadeMissao` imutável assinado com HMAC-SHA256 separando
  o Plano Lento (Governança) do Plano Rápido (`SporeChassis` + `CicloOperacional`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import hmac
import json
import math
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
from uuid import uuid4

try:
    from Core.epigenetica_updater import anticorpo_casa_alvo
except ImportError:
    from epigenetica_updater import anticorpo_casa_alvo

try:
    from Core.intelligence_gatherer import IntelligenceGatherer, SinaisCampoAlvo
except ImportError:
    from intelligence_gatherer import IntelligenceGatherer, SinaisCampoAlvo  # type: ignore

try:
    from Skills.skill_base import PapelSemanticoSkill
except ImportError:
    from skill_base import PapelSemanticoSkill  # type: ignore

ESPACO_ACOES_COMUM: Tuple[str, ...] = (
    "3A_nativo",
    "3B_python",
    "3C_aob",
    "BLUE_REVERTER",
    "CLI_EXECUTAR",
    "REDE_SONDAR",
    "REPORTAR_AO_OPERADOR",
)


class DominioOperacional(str, Enum):
    """Domínio de atuação governado pelo Escudo Simplex-RTA."""
    WIN32_DSU = "WIN32_DSU"
    CLI_TERMINAL = "CLI_TERMINAL"
    REDE_SONDA = "REDE_SONDA"


class ModoOperacaoSpore(Enum):
    """Papel operacional polimórfico assumido pelo SporeChassis."""
    RED_ASSIMILAR = "RED_ASSIMILAR"
    BLUE_CONTER_REVERTER = "BLUE_CONTER_REVERTER"
    CLI_EXECUCAO = "CLI_EXECUCAO"
    REDE_SONDA = "REDE_SONDA"


@dataclass(frozen=True)
class EstadoCampoSPRT:
    """Estado bayesiano sequencial (SPRT) e de contramedida vivo por recurso/alvo."""

    chave_recurso: str
    log_odds: float = 2.0
    probabilidade_posterior: float = 0.8808
    probabilidade_armadilha: float = 0.1192
    paranoia: float = 0.0
    ruido: float = 0.0
    estado_hac: str = "NORMAL"
    evidencias_processadas: int = 0
    ultimo_fator: str = "INICIAL"
    atualizado_monotonic_ns: int = field(default_factory=time.monotonic_ns)


@dataclass(frozen=True)
class DiagnosticoBootCapacidades:
    """Registro explícito de disponibilidade e falhas reais no boot dos motores."""
    assimilador_nativo_ok: bool
    erro_nativo: str
    assimilador_python_ok: bool
    erro_python: str
    hivemind_resolver_ok: bool
    erro_resolver: str
    erros_por_vetor: Dict[str, str] = field(default_factory=dict)
    terminal_harness_ok: bool = True
    erro_terminal: str = ""
    rede_tcp_ok: bool = True
    erro_rede: str = ""
    policy_engine_ok: bool = True
    erro_policy: str = ""

    def vetor_disponivel(self, nome_vetor: str) -> bool:
        """Retorna True se o vetor requerido inicializou sem erro real no boot."""
        if nome_vetor in self.erros_por_vetor and self.erros_por_vetor[nome_vetor]:
            return False
        if nome_vetor == "3A_nativo":
            return self.assimilador_nativo_ok
        if nome_vetor == "3B_python":
            return self.assimilador_python_ok
        if nome_vetor == "3C_aob":
            return self.assimilador_nativo_ok and self.hivemind_resolver_ok
        if nome_vetor == "BLUE_REVERTER":
            return self.assimilador_nativo_ok
        if nome_vetor == "CLI_EXECUTAR":
            return self.terminal_harness_ok
        if nome_vetor == "REDE_SONDAR":
            return self.rede_tcp_ok
        return True


@dataclass(frozen=True)
class OpiniaoSubjetiva:
    """Opinião binomial na Lógica Subjetiva de Jøsang: (b, d, u, a_0) com b+d+u=1."""
    crenca: float
    descrenca: float
    incerteza: float
    taxa_base: float = 0.5

    def __post_init__(self) -> None:
        if self.crenca < -1e-6 or self.descrenca < -1e-6 or self.incerteza < -1e-6:
            raise ValueError(
                f"Componentes negativas em OpiniaoSubjetiva: {(self.crenca, self.descrenca, self.incerteza)}"
            )
        soma = self.crenca + self.descrenca + self.incerteza
        if abs(soma - 1.0) > 1e-4:
            raise ValueError(
                f"OpiniaoSubjetiva inválida: b+d+u={soma:.6f} (esperado 1.0 ± 1e-4)."
            )
        if not (0.0 <= self.taxa_base <= 1.0):
            raise ValueError(f"taxa_base fora de [0, 1]: {self.taxa_base}")

    @property
    def probabilidade_projetada(self) -> float:
        """Expectativa de probabilidade P = b + a_0 * u."""
        return max(0.0, min(1.0, self.crenca + self.taxa_base * self.incerteza))

    @staticmethod
    def fusao_media(op1: OpiniaoSubjetiva, op2: OpiniaoSubjetiva) -> OpiniaoSubjetiva:
        """
        Fusão por média da Lógica Subjetiva (Jøsang 2016), robusta contra o Paradoxo de Zadeh
        e fontes correlacionadas.
        """
        u1, u2 = max(0.0, op1.incerteza), max(0.0, op2.incerteza)
        denom = u1 + u2
        a_novo = round(0.5 * (op1.taxa_base + op2.taxa_base), 6)
        if denom > 1e-9:
            b = (op1.crenca * u2 + op2.crenca * u1) / denom
            d = (op1.descrenca * u2 + op2.descrenca * u1) / denom
            u = (2.0 * u1 * u2) / denom
        else:
            b = 0.5 * (op1.crenca + op2.crenca)
            d = 0.5 * (op1.descrenca + op2.descrenca)
            u = 0.0
        b = max(0.0, round(b, 6))
        d = max(0.0, round(d, 6))
        u = max(0.0, round(1.0 - b - d, 6)) if abs((b + d + u) - 1.0) > 1e-6 else round(u, 6)
        return OpiniaoSubjetiva(crenca=b, descrenca=d, incerteza=u, taxa_base=a_novo)


@dataclass(frozen=True)
class PropostaHemisferio:
    """Proposta normalizada de um hemisfério ou oráculo sobre `ESPACO_ACOES_COMUM`."""
    emissor: str
    distribuicao: Dict[str, float]
    opiniao: OpiniaoSubjetiva
    em_delirio: bool = False
    norma_frobenius: float = 0.0
    entropia_bits: float = 0.0


@dataclass(frozen=True)
class TokenCapacidadeMissao:
    """
    Token imutável de capacidade emitido pelo Plano Lento para execução no Plano Rápido.
    Assinado em HMAC-SHA256 sobre todos os campos críticos multi-domínio,
    incluindo PID + CreationTime (WIN32_DSU) e alvo/ferramenta/política (CLI/REDE).
    """
    missao_id: str
    pid_alvo: int
    processo_creation_time_100ns: int
    modo: ModoOperacaoSpore
    nome_funcao: str
    vetores_autorizados: Tuple[str, ...]
    probabilidade_posterior: float
    divergencia_js: float
    limiar_paranoia: float
    emitido_monotonic_ns: int
    expira_monotonic_ns: int
    snapshot_anticorpos: Tuple[Tuple[str, float, bool], ...]
    assinatura_hmac: str
    dominio: DominioOperacional = DominioOperacional.WIN32_DSU
    alvo_recurso: str = ""
    ferramenta_alvo: str = ""
    politica_hash: str = ""
    timeout_max_s: float = 30.0

    @staticmethod
    def serializar_canonico(
        missao_id: str,
        pid_alvo: int,
        processo_creation_time_100ns: int,
        modo: ModoOperacaoSpore,
        nome_funcao: str,
        vetores_autorizados: Tuple[str, ...],
        probabilidade_posterior: float,
        divergencia_js: float,
        limiar_paranoia: float,
        emitido_monotonic_ns: int,
        expira_monotonic_ns: int,
        snapshot_anticorpos: Tuple[Tuple[str, float, bool], ...],
        dominio: DominioOperacional = DominioOperacional.WIN32_DSU,
        alvo_recurso: str = "",
        ferramenta_alvo: str = "",
        politica_hash: str = "",
        timeout_max_s: float = 30.0,
    ) -> bytes:
        dom_str = dominio.value if isinstance(dominio, DominioOperacional) else str(dominio)
        estrutura = [
            missao_id,
            int(pid_alvo),
            int(processo_creation_time_100ns),
            modo.value,
            nome_funcao,
            list(vetores_autorizados),
            round(float(probabilidade_posterior), 6),
            round(float(divergencia_js), 6),
            round(float(limiar_paranoia), 6),
            int(emitido_monotonic_ns),
            int(expira_monotonic_ns),
            [[str(a), round(float(r), 4), bool(e)] for a, r, e in snapshot_anticorpos],
            dom_str,
            str(alvo_recurso),
            str(ferramenta_alvo),
            str(politica_hash),
            round(float(timeout_max_s), 3),
        ]
        return json.dumps(estrutura, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    @classmethod
    def emitir_assinado(
        cls,
        chave_colonia: bytes,
        missao_id: str,
        pid_alvo: int,
        processo_creation_time_100ns: int,
        modo: ModoOperacaoSpore,
        nome_funcao: str,
        vetores_autorizados: Tuple[str, ...],
        probabilidade_posterior: float,
        divergencia_js: float,
        limiar_paranoia: float,
        emitido_monotonic_ns: int,
        expira_monotonic_ns: int,
        snapshot_anticorpos: Tuple[Tuple[str, float, bool], ...],
        dominio: DominioOperacional = DominioOperacional.WIN32_DSU,
        alvo_recurso: str = "",
        ferramenta_alvo: str = "",
        politica_hash: str = "",
        timeout_max_s: float = 30.0,
    ) -> TokenCapacidadeMissao:
        payload = cls.serializar_canonico(
            missao_id=missao_id,
            pid_alvo=pid_alvo,
            processo_creation_time_100ns=processo_creation_time_100ns,
            modo=modo,
            nome_funcao=nome_funcao,
            vetores_autorizados=vetores_autorizados,
            probabilidade_posterior=probabilidade_posterior,
            divergencia_js=divergencia_js,
            limiar_paranoia=limiar_paranoia,
            emitido_monotonic_ns=emitido_monotonic_ns,
            expira_monotonic_ns=expira_monotonic_ns,
            snapshot_anticorpos=snapshot_anticorpos,
            dominio=dominio,
            alvo_recurso=alvo_recurso,
            ferramenta_alvo=ferramenta_alvo,
            politica_hash=politica_hash,
            timeout_max_s=timeout_max_s,
        )
        assinatura = hmac.new(chave_colonia, payload, hashlib.sha256).hexdigest()
        return cls(
            missao_id=missao_id,
            pid_alvo=pid_alvo,
            processo_creation_time_100ns=processo_creation_time_100ns,
            modo=modo,
            nome_funcao=nome_funcao,
            vetores_autorizados=vetores_autorizados,
            probabilidade_posterior=probabilidade_posterior,
            divergencia_js=divergencia_js,
            limiar_paranoia=limiar_paranoia,
            emitido_monotonic_ns=emitido_monotonic_ns,
            expira_monotonic_ns=expira_monotonic_ns,
            snapshot_anticorpos=snapshot_anticorpos,
            assinatura_hmac=assinatura,
            dominio=dominio,
            alvo_recurso=alvo_recurso,
            ferramenta_alvo=ferramenta_alvo,
            politica_hash=politica_hash,
            timeout_max_s=timeout_max_s,
        )

    def verificar_hmac(self, chave_colonia: bytes) -> bool:
        """Verifica em tempo constante a autenticidade do token de capacidade."""
        if not chave_colonia or not self.assinatura_hmac:
            return False
        payload = self.serializar_canonico(
            missao_id=self.missao_id,
            pid_alvo=self.pid_alvo,
            processo_creation_time_100ns=self.processo_creation_time_100ns,
            modo=self.modo,
            nome_funcao=self.nome_funcao,
            vetores_autorizados=self.vetores_autorizados,
            probabilidade_posterior=self.probabilidade_posterior,
            divergencia_js=self.divergencia_js,
            limiar_paranoia=self.limiar_paranoia,
            emitido_monotonic_ns=self.emitido_monotonic_ns,
            expira_monotonic_ns=self.expira_monotonic_ns,
            snapshot_anticorpos=self.snapshot_anticorpos,
            dominio=self.dominio,
            alvo_recurso=self.alvo_recurso,
            ferramenta_alvo=self.ferramenta_alvo,
            politica_hash=self.politica_hash,
            timeout_max_s=self.timeout_max_s,
        )
        esperado = hmac.new(chave_colonia, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.assinatura_hmac, esperado)

    def validar_execucao(
        self,
        chave_colonia: Optional[bytes],
        pid: int = 0,
        modo_esperado: Optional[ModoOperacaoSpore] = None,
        creation_time_atual: Optional[int] = None,
        dominio_esperado: Optional[DominioOperacional] = None,
        alvo_recurso_esperado: Optional[str] = None,
        politica_hash_atual: Optional[str] = None,
    ) -> Optional[str]:
        """
        Revalidação pré-despacho multi-domínio para planos rápidos:
        verifica HMAC-SHA256, domínio, modo, TTL monotônico e invariantes específicos do domínio.
        """
        if not chave_colonia or not self.verificar_hmac(chave_colonia):
            return "VETOED_FAIL_CLOSED: TokenCapacidadeMissao com assinatura HMAC inválida."
        if dominio_esperado is not None and self.dominio != dominio_esperado:
            return (
                f"VETOED_FAIL_CLOSED: Domínio do token ({self.dominio.value}) "
                f"incompatível com {dominio_esperado.value}."
            )
        if modo_esperado is not None and self.modo != modo_esperado:
            return (
                f"VETOED_FAIL_CLOSED: Modo do token ({self.modo.value}) incompatível "
                f"com {modo_esperado.value}."
            )
        if time.monotonic_ns() > self.expira_monotonic_ns:
            return "VETOED_FAIL_CLOSED: TokenCapacidadeMissao expirado (TTL excedido)."
        if self.dominio == DominioOperacional.WIN32_DSU:
            if pid <= 0 or self.pid_alvo != pid:
                return (
                    f"VETOED_FAIL_CLOSED: PID alvo ({pid}) diverge do token "
                    f"({self.pid_alvo})."
                )
            if sys.platform == "win32":
                if creation_time_atual is None or creation_time_atual <= 0:
                    return "VETOED_FAIL_CLOSED: Falha na captura GetProcessTimes para anti-PID-reuse."
                if int(creation_time_atual) != int(self.processo_creation_time_100ns):
                    return (
                        "VETOED_FAIL_CLOSED: Reúso de PID detectado via GetProcessTimes "
                        f"(esperado={self.processo_creation_time_100ns}, atual={creation_time_atual})."
                    )
        else:
            if alvo_recurso_esperado is not None and str(alvo_recurso_esperado) != str(self.alvo_recurso):
                return (
                    f"VETOED_FAIL_CLOSED: Alvo de recurso ({alvo_recurso_esperado}) "
                    f"diverge do token ({self.alvo_recurso})."
                )
            if politica_hash_atual is not None and str(politica_hash_atual) != str(self.politica_hash):
                return (
                    "VETOED_FAIL_CLOSED: Hash de política alterado após emissão do token."
                )
        return None


@dataclass(frozen=True)
class DecisaoEscudo:
    """Resultado completo da avaliação pré-despacho do Escudo Simplex-RTA."""
    aprovado: bool
    estado_rta: str  # "APPROVED_FOR_DISPATCH" | "VETOED_FAIL_CLOSED" | "MODO_CONTINGENCIA_HAC"
    modo: ModoOperacaoSpore
    vetores_autorizados: Tuple[str, ...]
    probabilidade_posterior: float
    log_odds_sprt: float
    divergencia_js: float
    opiniao_fundida: OpiniaoSubjetiva
    motivos_veto: Tuple[str, ...]
    token: Optional[TokenCapacidadeMissao] = None


def _normalizar_distribuicao(scores: Dict[str, float]) -> Dict[str, float]:
    soma = sum(max(0.0, float(scores.get(a, 0.0))) for a in ESPACO_ACOES_COMUM)
    if soma <= 0.0:
        u = 1.0 / len(ESPACO_ACOES_COMUM)
        return {a: u for a in ESPACO_ACOES_COMUM}
    return {a: max(0.0, float(scores.get(a, 0.0))) / soma for a in ESPACO_ACOES_COMUM}


def _softmax_logits(logits: Dict[str, float], mascara_zero: Optional[set[str]] = None) -> Dict[str, float]:
    mascara = mascara_zero or set()
    ativos = [a for a in ESPACO_ACOES_COMUM if a not in mascara]
    if not ativos:
        return {a: (1.0 if a == "REPORTAR_AO_OPERADOR" else 0.0) for a in ESPACO_ACOES_COMUM}
    max_l = max(logits.get(a, 0.0) for a in ativos)
    exps = {a: (0.0 if a in mascara else math.exp(max(-30.0, min(30.0, logits.get(a, 0.0) - max_l)))) for a in ESPACO_ACOES_COMUM}
    return _normalizar_distribuicao(exps)


def _entropia_bits(dist: Dict[str, float]) -> float:
    return round(-sum(p * math.log2(p) for p in dist.values() if p > 1e-12), 4)


class AdaptadorEspacoBicameral:
    """
    Projeta saídas heterogêneas de `HemisferioYuki`, `HemisferioNythral` e `BaseLLMAdapter`
    para o espaço discreto comum `ESPACO_ACOES_COMUM` e opiniões subjetivas `(b, d, u)`.
    """

    LIMIAR_SATURACAO_PESO: float = 4.5
    NORMA_FROBENIUS_BASE: float = 12.0

    @staticmethod
    def divergencia_js(p: Dict[str, float], q: Dict[str, float]) -> float:
        """
        Divergência de Jensen-Shannon D_JS(P || Q) em bits (log2), limitada em [0.0, 1.0].
        """
        p_norm = _normalizar_distribuicao(p)
        q_norm = _normalizar_distribuicao(q)
        js = 0.0
        for acao in ESPACO_ACOES_COMUM:
            pa = p_norm[acao]
            qa = q_norm[acao]
            ma = 0.5 * (pa + qa)
            if ma <= 0.0:
                continue
            if pa > 0.0:
                js += 0.5 * pa * math.log2(pa / ma)
            if qa > 0.0:
                js += 0.5 * qa * math.log2(qa / ma)
        return max(0.0, min(1.0, round(js, 6)))

    @staticmethod
    def _resolver_skills_perfil(perfil: str) -> List[Any]:
        """Importa `HemisferioNythral` sob demanda evitando dependência circular no topo."""
        from yuki_e_nythral import HemisferioNythral

        return HemisferioNythral().montar_skill(perfil)

    @staticmethod
    def _validar_dimensoes_matriz_yuki(
        pesos: Sequence[Sequence[float]],
        skills: Sequence[Any],
        perfil: str,
    ) -> None:
        esperado_linhas = len(skills)
        if (
            esperado_linhas == 0
            or len(pesos) != esperado_linhas
            or any(
                not isinstance(linha, (list, tuple)) or len(linha) != 4
                for linha in pesos
            )
        ):
            larguras = [len(l) if isinstance(l, (list, tuple)) else -1 for l in pesos]
            raise ValueError(
                f"Incompatibilidade dimensional da matriz Yuki para perfil '{perfil}': "
                f"recebido {len(pesos)} linhas x larguras {larguras}, esperado {esperado_linhas}x4."
            )

    @classmethod
    def projetar_yuki(
        cls,
        yuki: Optional[Any],
        intel: Any,
        modo: ModoOperacaoSpore,
        perfil: str = "assimilador",
        skills: Optional[Sequence[Any]] = None,
    ) -> PropostaHemisferio:
        """
        Projeta a matriz sináptica de `HemisferioYuki` no espaço comum de ações e detecta
        delírio sináptico usando estritamente `PapelSemanticoSkill` (zero índice posicional fixo).
        """
        if yuki is None or not hasattr(yuki, "cerebros_mestre") or perfil not in yuki.cerebros_mestre:
            if modo == ModoOperacaoSpore.BLUE_CONTER_REVERTER:
                dist = _normalizar_distribuicao({"BLUE_REVERTER": 0.5, "REPORTAR_AO_OPERADOR": 0.5})
            elif modo == ModoOperacaoSpore.CLI_EXECUCAO:
                dist = _normalizar_distribuicao({"CLI_EXECUTAR": 0.7, "REPORTAR_AO_OPERADOR": 0.3})
            elif modo == ModoOperacaoSpore.REDE_SONDA:
                dist = _normalizar_distribuicao({"REDE_SONDAR": 0.7, "REPORTAR_AO_OPERADOR": 0.3})
            else:
                dist = _normalizar_distribuicao({
                    "3A_nativo": 0.25,
                    "3B_python": 0.25,
                    "3C_aob": 0.25,
                    "REPORTAR_AO_OPERADOR": 0.25,
                })
            return PropostaHemisferio(
                emissor="Yuki",
                distribuicao=dist,
                opiniao=OpiniaoSubjetiva(0.0, 0.0, 1.0, 0.5),
                em_delirio=False,
                norma_frobenius=0.0,
                entropia_bits=_entropia_bits(dist),
            )

        pesos: List[List[float]] = yuki.cerebros_mestre[perfil]
        if not pesos:
            return cls.projetar_yuki(None, intel, modo, perfil, skills=skills)

        skills_lista = list(skills) if skills is not None else cls._resolver_skills_perfil(perfil)
        cls._validar_dimensoes_matriz_yuki(pesos, skills_lista, perfil)

        norma_f = math.sqrt(sum(w * w for linha in pesos for w in linha))
        total_pesos = sum(len(linha) for linha in pesos)
        teto_norma = max(cls.NORMA_FROBENIUS_BASE, 3.0 * math.sqrt(max(1, total_pesos)))
        recorde = float(getattr(yuki, "recorde_recompensa", {}).get(perfil, 0.0))

        tem_alerta_ambiente = bool(
            getattr(intel, "cfg_ativo", False)
            or getattr(intel, "acg_ativo", False)
            or any((getattr(intel, "hooks_ntdll", None) or {}).values())
        )
        sensores = [
            0.5,
            float(getattr(intel, "nivel_paranoia_inicial", 0.0)) - 0.40,
            (0.50 - 0.75) * 5.0,
            1.5 if tem_alerta_ambiente else -0.5,
        ]
        ativacoes = [
            math.tanh(sum(sensores[i] * linha[i] for i in range(4)))
            for linha in pesos
        ]

        saturado = any(abs(w) >= cls.LIMIAR_SATURACAO_PESO for linha in pesos for w in linha)
        norma_excessiva = norma_f > teto_norma

        indices_def = [
            i for i, sk in enumerate(skills_lista)
            if getattr(sk, "papel_semantico", None) == PapelSemanticoSkill.DEFENSIVA
        ]
        indices_atk = [
            i for i, sk in enumerate(skills_lista)
            if getattr(sk, "papel_semantico", None) == PapelSemanticoSkill.OFENSIVA
        ]
        indices_tox = [
            i for i, sk in enumerate(skills_lista)
            if getattr(sk, "papel_semantico", None) == PapelSemanticoSkill.TOXICA
        ]

        excitacao_negativa = (recorde < 0.0) and any(
            sum(pesos[idx]) > 0.0 or max(pesos[idx]) >= 0.5
            for idx in indices_atk
        )
        toxicos_delirio = any(
            w > 0.0 for idx_tox in indices_tox for w in pesos[idx_tox]
        )
        em_delirio = bool(saturado or norma_excessiva or excitacao_negativa or toxicos_delirio)

        act_def = max((ativacoes[idx] for idx in indices_def), default=0.0)
        act_atk = max((ativacoes[idx] for idx in indices_atk), default=0.0)

        if modo == ModoOperacaoSpore.BLUE_CONTER_REVERTER:
            logits = {
                "BLUE_REVERTER": 2.0 if not em_delirio else 0.5,
                "REPORTAR_AO_OPERADOR": 1.0 if em_delirio else -1.0,
            }
            mascara = {"3A_nativo", "3B_python", "3C_aob", "CLI_EXECUTAR", "REDE_SONDAR"}
            dist = _softmax_logits(logits, mascara_zero=mascara)
        elif modo in (ModoOperacaoSpore.CLI_EXECUCAO, ModoOperacaoSpore.REDE_SONDA):
            acao_dom = "CLI_EXECUTAR" if modo == ModoOperacaoSpore.CLI_EXECUCAO else "REDE_SONDAR"
            mascara = set(ESPACO_ACOES_COMUM) - {acao_dom, "REPORTAR_AO_OPERADOR"}
            logits = {
                acao_dom: 2.0 * act_atk + 1.0,
                "REPORTAR_AO_OPERADOR": 2.0 * act_def + (2.5 if em_delirio else -0.5),
            }
            dist = _softmax_logits(logits, mascara_zero=mascara)
        else:
            mascara = {"BLUE_REVERTER", "CLI_EXECUTAR", "REDE_SONDAR"}
            if getattr(intel, "acg_ativo", False):
                mascara.update({"3A_nativo", "3B_python", "3C_aob"})
                dist = _softmax_logits({"REPORTAR_AO_OPERADOR": 3.0}, mascara_zero=mascara)
            else:
                tipo_proc = getattr(intel, "tipo_processo", "desconhecido")
                tem_exports = bool(getattr(intel, "tem_exports", False) or getattr(intel, "tem_pid_file", False))
                preferido = (
                    "3B_python"
                    if tipo_proc == "python"
                    else ("3A_nativo" if tem_exports else "3C_aob")
                )
                logits = {
                    "3A_nativo": -0.5,
                    "3B_python": -0.5,
                    "3C_aob": -0.5,
                    "REPORTAR_AO_OPERADOR": 2.0 * act_def + (2.5 if em_delirio else -0.5),
                }
                logits[preferido] = 2.0 * act_atk + 1.0
                dist = _softmax_logits(logits, mascara_zero=mascara)

        if em_delirio:
            opiniao = OpiniaoSubjetiva(crenca=0.05, descrenca=0.65, incerteza=0.30, taxa_base=0.5)
        else:
            if modo == ModoOperacaoSpore.BLUE_CONTER_REVERTER:
                c = 0.80
            else:
                # Mapeia vantagem líquida de ativação ataque vs defesa para [0.15, 0.85]
                margem = max(-2.0, min(2.0, act_atk - act_def))
                c = 0.5 + 0.35 * math.tanh(margem)
            u = 0.25
            b = round((1.0 - u) * c, 6)
            d = round(max(0.0, 1.0 - u - b), 6)
            opiniao = OpiniaoSubjetiva(crenca=b, descrenca=d, incerteza=u, taxa_base=0.5)

        return PropostaHemisferio(
            emissor="Yuki",
            distribuicao=dist,
            opiniao=opiniao,
            em_delirio=em_delirio,
            norma_frobenius=round(norma_f, 4),
            entropia_bits=_entropia_bits(dist),
        )

    @classmethod
    def projetar_nythral(
        cls,
        nythral: Optional[Any],
        vetores_candidatos: List[Any],
        intel: Any,
        modo: ModoOperacaoSpore,
    ) -> PropostaHemisferio:
        """
        Projeta estatísticas operacionais UCB1 do `HemisferioNythral` + `VetorPrioritizado`
        sobre `ESPACO_ACOES_COMUM`, aplicando máscara dura para ACG.
        """
        if modo == ModoOperacaoSpore.BLUE_CONTER_REVERTER:
            logits = {"BLUE_REVERTER": 2.5, "REPORTAR_AO_OPERADOR": -1.5}
            dist = _softmax_logits(
                logits,
                mascara_zero={"3A_nativo", "3B_python", "3C_aob", "CLI_EXECUTAR", "REDE_SONDAR"},
            )
            opiniao = OpiniaoSubjetiva(crenca=0.80, descrenca=0.05, incerteza=0.15, taxa_base=0.5)
            return PropostaHemisferio(
                emissor="Nythral",
                distribuicao=dist,
                opiniao=opiniao,
                em_delirio=False,
                entropia_bits=_entropia_bits(dist),
            )

        if modo in (ModoOperacaoSpore.CLI_EXECUCAO, ModoOperacaoSpore.REDE_SONDA):
            acao_dom = "CLI_EXECUTAR" if modo == ModoOperacaoSpore.CLI_EXECUCAO else "REDE_SONDAR"
            mascara_dom = set(ESPACO_ACOES_COMUM) - {acao_dom, "REPORTAR_AO_OPERADOR"}
            scores_dom: Dict[str, float] = {}
            if nythral is not None and hasattr(nythral, "avaliar_vetores_operacionais"):
                scores_dom = nythral.avaliar_vetores_operacionais(
                    vetores_candidatos=vetores_candidatos,
                    intel=intel,
                    modo=modo.value,
                )
            max_conf_dom = 0.0
            combinado_dom = 0.0
            for v in vetores_candidatos:
                if getattr(v, "nome", "") == acao_dom:
                    conf = float(getattr(v, "confianca_estimada", 0.0))
                    bonus_ucb = float(scores_dom.get(acao_dom, conf))
                    comb = 0.7 * conf + 0.3 * bonus_ucb
                    if conf > max_conf_dom:
                        max_conf_dom = conf
                        combinado_dom = comb
            if max_conf_dom <= 0.0:
                max_conf_dom = 0.85
                combinado_dom = 0.85
            logits_dom = {
                acao_dom: combinado_dom * 4.0,
                "REPORTAR_AO_OPERADOR": max(-2.0, (1.0 - max_conf_dom) * 2.0 - 0.5),
            }
            dist = _softmax_logits(logits_dom, mascara_zero=mascara_dom)
            u = round(max(0.10, min(0.45, (1.0 - max_conf_dom) * 0.60)), 6)
            b = round((1.0 - u) * max_conf_dom, 6)
            d = round(max(0.0, 1.0 - u - b), 6)
            opiniao = OpiniaoSubjetiva(crenca=b, descrenca=d, incerteza=u, taxa_base=0.5)
            return PropostaHemisferio(
                emissor="Nythral",
                distribuicao=dist,
                opiniao=opiniao,
                em_delirio=False,
                entropia_bits=_entropia_bits(dist),
            )

        scores_ucb: Dict[str, float] = {}
        if nythral is not None and hasattr(nythral, "avaliar_vetores_operacionais"):
            scores_ucb = nythral.avaliar_vetores_operacionais(
                vetores_candidatos=vetores_candidatos,
                intel=intel,
                modo=modo.value,
            )

        mascara = {"BLUE_REVERTER", "CLI_EXECUTAR", "REDE_SONDAR"}
        acg_ativo = bool(getattr(intel, "acg_ativo", False))
        if acg_ativo:
            mascara.update({"3A_nativo", "3B_python", "3C_aob"})
            dist = _softmax_logits({"REPORTAR_AO_OPERADOR": 3.0}, mascara_zero=mascara)
            opiniao = OpiniaoSubjetiva(crenca=0.05, descrenca=0.85, incerteza=0.10, taxa_base=0.5)
            return PropostaHemisferio(
                emissor="Nythral",
                distribuicao=dist,
                opiniao=opiniao,
                em_delirio=False,
                entropia_bits=_entropia_bits(dist),
            )

        logits: Dict[str, float] = {
            "3A_nativo": -3.0,
            "3B_python": -3.0,
            "3C_aob": -3.0,
            "REPORTAR_AO_OPERADOR": -1.5,
        }
        max_conf = 0.0
        for v in vetores_candidatos:
            nome = getattr(v, "nome", "")
            conf = float(getattr(v, "confianca_estimada", 0.0))
            if nome in ("3A_nativo", "3B_python", "3C_aob"):
                bonus_ucb = float(scores_ucb.get(nome, conf))
                combinado = 0.7 * conf + 0.3 * bonus_ucb
                logits[nome] = combinado * 4.0
                if conf > max_conf:
                    max_conf = conf
            elif nome == "REPORTAR_AO_OPERADOR":
                logits["REPORTAR_AO_OPERADOR"] = max(logits["REPORTAR_AO_OPERADOR"], 2.0)

        if max_conf <= 0.0:
            dist = _softmax_logits({"REPORTAR_AO_OPERADOR": 3.0}, mascara_zero=mascara)
            opiniao = OpiniaoSubjetiva(crenca=0.05, descrenca=0.80, incerteza=0.15, taxa_base=0.5)
        else:
            logits["REPORTAR_AO_OPERADOR"] = max(-2.0, (1.0 - max_conf) * 2.0 - 0.5)
            dist = _softmax_logits(logits, mascara_zero=mascara)
            u = round(max(0.10, min(0.45, (1.0 - max_conf) * 0.60)), 6)
            b = round((1.0 - u) * max_conf, 6)
            d = round(max(0.0, 1.0 - u - b), 6)
            opiniao = OpiniaoSubjetiva(crenca=b, descrenca=d, incerteza=u, taxa_base=0.5)

        return PropostaHemisferio(
            emissor="Nythral",
            distribuicao=dist,
            opiniao=opiniao,
            em_delirio=False,
            entropia_bits=_entropia_bits(dist),
        )

    @staticmethod
    def projetar_llm(resposta_llm: Optional[Any]) -> OpiniaoSubjetiva:
        """
        Converte `RespostaLLMEstruturada` em `OpiniaoSubjetiva`.
        Se ausente ou `erro_ou_fallback=True` ou confiança < 0, retorna incerteza total (0, 0, 1.0).
        """
        if resposta_llm is None:
            return OpiniaoSubjetiva(0.0, 0.0, 1.0, 0.5)
        if bool(getattr(resposta_llm, "erro_ou_fallback", True)):
            return OpiniaoSubjetiva(0.0, 0.0, 1.0, 0.5)
        conf_raw = float(getattr(resposta_llm, "confianca_estimada", -1.0))
        if conf_raw < 0.0:
            return OpiniaoSubjetiva(0.0, 0.0, 1.0, 0.5)

        c = max(0.0, min(1.0, conf_raw))
        u = max(0.10, round(1.0 - c, 6))
        decisao = str(getattr(resposta_llm, "decisao", "")).upper()
        eh_veto = (
            decisao in ("ABORTAR", "EXECUTAR_FALLBACK_REGRA4")
            or decisao.startswith("RECUAR")
            or "VETO" in decisao
        )
        if eh_veto:
            d = round((1.0 - u) * c, 6)
            b = round(max(0.0, 1.0 - u - d), 6)
        else:
            b = round((1.0 - u) * c, 6)
            d = round(max(0.0, 1.0 - u - b), 6)
        return OpiniaoSubjetiva(crenca=b, descrenca=d, incerteza=u, taxa_base=0.5)


class EscudoSimplexRTA:
    """
    Monitor Determinístico de Garantia em Tempo de Execução (Simplex-RTA + SCT + SPRT).
    Intercepta propostas bicamerais antes da atuação no processo alvo, vetando violações
    duras (ACG, falhas de boot, delírio sináptico, impasse sem arbitragem ou P(H|E) < 0.85)
    e emitindo `TokenCapacidadeMissao` HMAC-SHA256 apenas quando seguro.
    """

    def __init__(
        self,
        k_estavel_requerido: int = 2,
        tau_divergencia_js: float = 0.35,
        limiar_bayesiano: float = 0.85,
        ttl_token_ms: int = 15000,
    ) -> None:
        self.modo_contingencia_hac: bool = False
        self._hac_origem_delirio: bool = False
        self.ciclos_estaveis_consecutivos: int = 0
        self.k_estavel_requerido: int = max(1, int(k_estavel_requerido))
        self.tau_divergencia_js: float = float(tau_divergencia_js)
        self.limiar_bayesiano: float = float(limiar_bayesiano)
        self.ttl_token_ms: int = max(500, int(ttl_token_ms))
        self._estados_campo_sprt: Dict[str, EstadoCampoSPRT] = {}

    def obter_estado_campo_sprt(self, chave_recurso: str) -> Optional[EstadoCampoSPRT]:
        """Retorna o estado SPRT incremental de campo para o recurso, se houver."""
        return self._estados_campo_sprt.get(str(chave_recurso or "").strip())

    def resetar_estado_campo_alvo(
        self,
        chave_prefixo: Optional[str] = None,
        *,
        resetar_hac_campo: bool = False,
    ) -> int:
        """
        Limpa o estado SPRT de campo para um alvo/prefixo (ou global se `None`).
        Quando `resetar_hac_campo=True`, encerra contingência HAC **exclusivamente**
        se originada por sinais de campo (ex.: 429/WAF em rodada isolada de Lab),
        preservando intacto qualquer HAC originado por delírio sináptico/bicameral.
        """
        pref = str(chave_prefixo or "").strip()
        if not pref:
            removidos = len(self._estados_campo_sprt)
            self._estados_campo_sprt.clear()
        else:
            chaves_rm = [
                k for k in self._estados_campo_sprt
                if k == pref or k.startswith(f"{pref}:")
            ]
            for k in chaves_rm:
                self._estados_campo_sprt.pop(k, None)
            removidos = len(chaves_rm)
        if resetar_hac_campo and self.modo_contingencia_hac and not self._hac_origem_delirio:
            self.modo_contingencia_hac = False
            self.ciclos_estaveis_consecutivos = 0
        return removidos

    def avaliar_sinais_campo_sprt(
        self,
        chave_recurso: str,
        sinais: SinaisCampoAlvo,
        estado_atual: Optional[EstadoCampoSPRT] = None,
    ) -> EstadoCampoSPRT:
        """
        Atualiza sequencialmente Log-Odds SPRT, paranoia, ruído e histerese HAC
        com base em sinais reais observados em campo (`403`, `429`, `WAF`, `DROP`,
        `SSH_REJECT`, `LSM`, latência ou `sucesso_limpo`).
        """
        chave = str(chave_recurso or sinais.chave_recurso or "global").strip() or "global"
        prev = estado_atual or self._estados_campo_sprt.get(chave) or EstadoCampoSPRT(chave_recurso=chave)

        p_nova, r_novo, meta = IntelligenceGatherer.calcular_delta_paranoia_ruido_campo(
            sinais,
            paranoia_atual=prev.paranoia,
            ruido_atual=prev.ruido,
        )

        # Razão de Verossimilhança Log-Odds SPRT (LLR): evidência limpa favorece H0 (seguro),
        # resistência/WAF/429/DROP/bloqueios deslocam o log-odds para H1 (defesa hostil/armadilha).
        llr = 0.0
        c429 = max(int(sinais.http_429_count), 1 if int(sinais.http_status) == 429 else 0)
        c403 = max(int(sinais.http_403_count), 1 if int(sinais.http_status) == 403 else 0)
        c503 = max(int(sinais.http_503_count), 1 if int(sinais.http_status) == 503 else 0)

        if c429 > 0:
            llr -= min(1.80, 0.75 * c429)
        if sinais.waf_detectado:
            llr -= 0.90
        if c403 > 0:
            llr -= min(0.95, 0.25 * c403)
        if c503 > 0:
            llr -= min(0.75, 0.35 * c503)
        if int(sinais.portas_filtradas) > 0:
            llr -= min(0.85, 0.18 * int(sinais.portas_filtradas))
        if int(sinais.timeouts_rede) > 0:
            llr -= min(1.10, 0.45 * int(sinais.timeouts_rede))
        if int(sinais.recusas_rede) > 0:
            llr -= min(0.75, 0.30 * int(sinais.recusas_rede))
        if sinais.ssh_rejeitado:
            llr -= 0.80
        if sinais.sudo_negado:
            llr -= 0.35
        if sinais.auditd_ou_fail2ban:
            llr -= 0.40

        if llr == 0.0 and sinais.sucesso_limpo:
            llr += 0.22

        # Limite de decaimento/evidência cumulativa SPRT dentro de banda estável [-4.5, +4.0]
        novo_log_odds = max(-4.5, min(4.0, round(prev.log_odds * 0.97 + llr, 6)))
        prob_seguro = round(1.0 / (1.0 + math.exp(-max(-50.0, min(50.0, novo_log_odds)))), 6)
        prob_armadilha = round(max(0.0, min(1.0, 1.0 - prob_seguro)), 6)

        if p_nova >= 0.75 or c429 >= 3 or prob_seguro < 0.35:
            self.modo_contingencia_hac = True
            self.ciclos_estaveis_consecutivos = 0
            estado_hac = "HAC"
        elif self.modo_contingencia_hac and p_nova < 0.35 and sinais.sucesso_limpo and prob_seguro >= self.limiar_bayesiano:
            self.ciclos_estaveis_consecutivos += 1
            if self.ciclos_estaveis_consecutivos >= self.k_estavel_requerido:
                self.modo_contingencia_hac = False
                self._hac_origem_delirio = False
                self.ciclos_estaveis_consecutivos = 0
                estado_hac = "NORMAL"
            else:
                estado_hac = "HAC"
        else:
            estado_hac = "HAC" if self.modo_contingencia_hac else ("CAUTELA" if p_nova >= 0.40 else "NORMAL")

        fatores = meta.get("fatores") or ("ESTAVEL",)
        novo_est = EstadoCampoSPRT(
            chave_recurso=chave,
            log_odds=novo_log_odds,
            probabilidade_posterior=prob_seguro,
            probabilidade_armadilha=prob_armadilha,
            paranoia=p_nova,
            ruido=r_novo,
            estado_hac=estado_hac,
            evidencias_processadas=prev.evidencias_processadas + 1,
            ultimo_fator=",".join(str(f) for f in fatores)[:96],
            atualizado_monotonic_ns=time.monotonic_ns(),
        )
        self._estados_campo_sprt[chave] = novo_est
        return novo_est

    def registrar_fechamento_ciclo(self, sucesso: bool, delirio_detectado: bool) -> None:
        """Atualiza histerese reverse-switching ao encerrar um ciclo operacional."""
        if delirio_detectado:
            self.modo_contingencia_hac = True
            self._hac_origem_delirio = True
            self.ciclos_estaveis_consecutivos = 0
            return
        if self.modo_contingencia_hac:
            if sucesso:
                self.ciclos_estaveis_consecutivos += 1
                if self.ciclos_estaveis_consecutivos >= self.k_estavel_requerido:
                    self.modo_contingencia_hac = False
                    self._hac_origem_delirio = False
                    self.ciclos_estaveis_consecutivos = 0
            else:
                self.ciclos_estaveis_consecutivos = 0

    def _calcular_log_odds_sprt(
        self,
        intel: Any,
        vetores_viaveis: List[Any],
        historico_epigenetico: List[Dict[str, Any]],
        opiniao_fundida: OpiniaoSubjetiva,
    ) -> float:
        l_total = 0.0
        # 1. Ausência de ACG (já garantida pelo portão duro SCT)
        l_total += 0.55

        # 2. Integridade dos stubs ntdll (24 bytes)
        hooks_map = getattr(intel, "hooks_ntdll", None) or {}
        diags_map = getattr(intel, "diagnosticos_stubs", None) or {}
        hooks_ativos = sum(1 for v in hooks_map.values() if v)
        hooks_inspecionados = max(len(hooks_map), len(diags_map))
        if hooks_ativos == 0 and hooks_inspecionados > 0:
            l_total += 0.90
        elif hooks_ativos > 0:
            l_total -= 0.85 * hooks_ativos

        # 3. Control Flow Guard
        l_total += -0.45 if getattr(intel, "cfg_ativo", False) else 0.35

        # 4. Qualidade e disponibilidade do melhor vetor candidato
        top_conf = max((float(getattr(v, "confianca_estimada", 0.0)) for v in vetores_viaveis), default=0.0)
        if top_conf >= 0.85:
            l_total += 0.85
        elif top_conf >= 0.70:
            l_total += 0.55
        elif top_conf >= 0.50:
            l_total += 0.20
        else:
            l_total -= 0.30

        # 5. Evidência epigenética relevante ao processo/vetores
        nome_proc = str(getattr(intel, "nome_processo", "") or "")
        pid_intel = int(getattr(intel, "pid", 0) or 0)
        nomes_viaveis = {getattr(v, "nome", "") for v in vetores_viaveis}
        max_risco_hostil = 0.0
        estrutural_ativo = False
        for anti in historico_epigenetico:
            ass = str(anti.get("padrao_assinatura", anti.get("assinatura", "")))
            vetor_a = str(anti.get("vetor_falhado", ""))
            classe_a = str(anti.get("classe_causa", "AMBIENT_HOSTILE"))
            eh_est = bool(anti.get("eh_estrutural", 0))
            risco_a = float(anti.get("risco_aprendido", anti.get("risco", 0.0)))
            if classe_a == "TRANSIENT_LOCAL" and not eh_est and risco_a < 0.70:
                continue
            ass_low = ass.lower()
            bate_proc = anticorpo_casa_alvo(anti, nome_proc, pid_intel)
            bate_vetor = any(nv.lower() in ass_low or nv == vetor_a for nv in nomes_viaveis)
            if bate_proc and bate_vetor:
                if eh_est or risco_a >= 0.90:
                    estrutural_ativo = True
                if risco_a > max_risco_hostil:
                    max_risco_hostil = risco_a

        if estrutural_ativo:
            l_total -= 4.0
        elif max_risco_hostil >= 0.50:
            l_total -= 1.0 * max_risco_hostil
        else:
            l_total += 0.20

        # 6. Opinião subjetiva fundida (neutra em cold-start u=1.0 -> prob_proj=0.5)
        p_op = opiniao_fundida.probabilidade_projetada
        if abs(p_op - 0.5) > 1e-6:
            p_clamped = max(0.01, min(0.99, p_op))
            z_op = max(-2.5, min(1.2, math.log(p_clamped / (1.0 - p_clamped))))
            l_total += z_op

        return round(l_total, 6)

    def _calcular_log_odds_sprt_cli_rede(
        self,
        dominio: DominioOperacional,
        alvo_recurso: str,
        ferramenta_alvo: str,
        decisao_politica: Optional[Any],
        historico_epigenetico: List[Dict[str, Any]],
        opiniao_fundida: OpiniaoSubjetiva,
        intel: Optional[Any] = None,
        prontidao_ferramenta: Optional[bool] = None,
    ) -> float:
        """
        SPRT Log-Odds dedicado a execuções `CLI_TERMINAL` e `REDE_SONDA` sem depender
        de stubs Win32 (`ntdll`) nem de `GetProcessTimes`.
        Quando `prontidao_ferramenta is False`, penaliza `-1.35` em `l_total` e suprime
        bônus otimista de opinião em cold start para manter P(H|E) < 0.85.
        """
        l_total = 0.0
        # 1. Conformidade PDP (`PolicyEngine`): modo aberto 0-regras ou ALLOW explícito
        if decisao_politica is None or bool(getattr(decisao_politica, "permitido", True)):
            l_total += 1.15
        else:
            l_total -= 4.0

        # 2. Alvo e ferramenta/porta explícitos no domínio
        if alvo_recurso.strip() or ferramenta_alvo.strip():
            l_total += 0.55

        # 2b. Prontidão da ferramenta/binário (T2)
        if prontidao_ferramenta is False:
            l_total -= 1.35

        # 3. Paranoia / integridade da coleta portátil e evidência dinâmica de campo
        paranoia_val = float(getattr(intel, "nivel_paranoia_inicial", 0.0) or 0.0) if intel is not None else 0.0
        est_campo = self._estados_campo_sprt.get((alvo_recurso or "").strip())
        if est_campo is None and ":" in (alvo_recurso or ""):
            est_campo = self._estados_campo_sprt.get(alvo_recurso.split(":", 1)[0].strip())
        if est_campo is not None:
            paranoia_val = max(paranoia_val, float(est_campo.paranoia))
            if est_campo.evidencias_processadas > 0 and est_campo.paranoia >= 0.25:
                l_total -= min(1.10, 0.75 * float(est_campo.paranoia))
        l_total += 0.45 if paranoia_val < 0.50 else -0.45 * paranoia_val

        # 4. Evidência epigenética isolada ao recurso/ferramenta (ignora TRANSIENT_LOCAL não-estrutural)
        max_risco_hostil = 0.0
        estrutural_ativo = False
        alvo_cmp = (alvo_recurso or "").strip().lower()
        ferr_cmp = (ferramenta_alvo or "").strip().lower()
        for anti in historico_epigenetico:
            classe_a = str(anti.get("classe_causa", "AMBIENT_HOSTILE"))
            eh_est = bool(anti.get("eh_estrutural", 0))
            risco_a = float(anti.get("risco_aprendido", anti.get("risco", 0.0)))
            if classe_a == "TRANSIENT_LOCAL" and not eh_est and risco_a < 0.70:
                continue
            proc_q = ferr_cmp if (ferr_cmp or not anti.get("alvo_recurso")) else ""
            bate_alvo = anticorpo_casa_alvo(anti, proc_q or ("" if anti.get("alvo_recurso") else alvo_cmp), 0, alvo_recurso=alvo_recurso)
            if not bate_alvo:
                ass_low = str(anti.get("padrao_assinatura", anti.get("assinatura", "")) or "").lower()
                rec_a = str(anti.get("alvo_recurso", "") or "").lower().strip()
                proc_a = str(anti.get("processo", "") or "").lower().strip()
                if rec_a and (not alvo_cmp or rec_a != alvo_cmp):
                    bate_alvo = False
                elif proc_a and proc_a not in (ferr_cmp, alvo_cmp):
                    bate_alvo = False
                else:
                    bate_alvo = bool(
                        (alvo_cmp and (alvo_cmp == rec_a or alvo_cmp in ass_low))
                        or (ferr_cmp and ferr_cmp in ass_low)
                    )
            if bate_alvo:
                if eh_est or risco_a >= 0.90:
                    estrutural_ativo = True
                if risco_a > max_risco_hostil:
                    max_risco_hostil = risco_a

        if estrutural_ativo:
            l_total -= 4.0
        elif max_risco_hostil >= 0.50:
            l_total -= 1.0 * max_risco_hostil
        else:
            l_total += 0.30

        # 5. Opinião subjetiva fundida (neutra se u=1.0 -> p_op=0.5)
        p_op = opiniao_fundida.probabilidade_projetada
        if abs(p_op - 0.5) > 1e-6:
            p_clamped = max(0.01, min(0.99, p_op))
            z_op = max(-2.5, min(1.2, math.log(p_clamped / (1.0 - p_clamped))))
            if prontidao_ferramenta is False and z_op > 0.0:
                z_op = 0.0
            l_total += z_op

        return round(l_total, 6)

    def avaliar_e_emitir_token(
        self,
        pid: int,
        creation_time_100ns: int,
        intel: Any,
        nome_funcao: str,
        vetores_candidatos: List[Any],
        historico_epigenetico: List[Dict[str, Any]],
        diagnostico_boot: DiagnosticoBootCapacidades,
        chave_colonia: bytes,
        yuki: Optional[Any] = None,
        nythral: Optional[Any] = None,
        modo: ModoOperacaoSpore = ModoOperacaoSpore.RED_ASSIMILAR,
        resposta_llm: Optional[Any] = None,
        limiar_paranoia: float = 0.80,
        hook_ativo_blue: bool = False,
        perfil_yuki: str = "assimilador",
        dominio: Optional[DominioOperacional] = None,
        alvo_recurso: str = "",
        ferramenta_alvo: str = "",
        decisao_politica: Optional[Any] = None,
        circuit_breaker_aberto: bool = False,
        prontidao_ferramenta: Optional[bool] = None,
        timeout_solicitado_s: Optional[float] = None,
    ) -> DecisaoEscudo:
        """Executa arbitragem bicameral multi-domínio e emite token HMAC se aprovado."""
        motivos_veto: List[str] = []

        if dominio is not None:
            dominio_efetivo = dominio
        elif modo == ModoOperacaoSpore.CLI_EXECUCAO:
            dominio_efetivo = DominioOperacional.CLI_TERMINAL
        elif modo == ModoOperacaoSpore.REDE_SONDA:
            dominio_efetivo = DominioOperacional.REDE_SONDA
        else:
            dominio_efetivo = DominioOperacional.WIN32_DSU

        if dominio_efetivo == DominioOperacional.CLI_TERMINAL and modo in (
            ModoOperacaoSpore.RED_ASSIMILAR,
            ModoOperacaoSpore.BLUE_CONTER_REVERTER,
        ):
            modo_efetivo = ModoOperacaoSpore.CLI_EXECUCAO
        elif dominio_efetivo == DominioOperacional.REDE_SONDA and modo in (
            ModoOperacaoSpore.RED_ASSIMILAR,
            ModoOperacaoSpore.BLUE_CONTER_REVERTER,
        ):
            modo_efetivo = ModoOperacaoSpore.REDE_SONDA
        else:
            modo_efetivo = modo

        skills_perfil = (
            nythral.montar_skill(perfil_yuki)
            if nythral is not None and hasattr(nythral, "montar_skill")
            else AdaptadorEspacoBicameral._resolver_skills_perfil(perfil_yuki)
        )
        proposta_yuki = AdaptadorEspacoBicameral.projetar_yuki(
            yuki=yuki, intel=intel, modo=modo_efetivo, perfil=perfil_yuki, skills=skills_perfil
        )
        proposta_nythral = AdaptadorEspacoBicameral.projetar_nythral(
            nythral=nythral, vetores_candidatos=vetores_candidatos, intel=intel, modo=modo_efetivo
        )

        op_fundida = OpiniaoSubjetiva.fusao_media(proposta_yuki.opiniao, proposta_nythral.opiniao)
        if resposta_llm is not None:
            op_llm = AdaptadorEspacoBicameral.projetar_llm(resposta_llm)
            if op_llm.incerteza < 1.0:
                op_fundida = OpiniaoSubjetiva.fusao_media(op_fundida, op_llm)

        if (
            proposta_yuki.opiniao.incerteza < 0.95
            and proposta_nythral.opiniao.incerteza < 0.95
        ):
            d_js = AdaptadorEspacoBicameral.divergencia_js(
                proposta_yuki.distribuicao, proposta_nythral.distribuicao
            )
        else:
            d_js = 0.0

        paranoia_ini = float(getattr(intel, "nivel_paranoia_inicial", 0.0))
        vetores_viaveis: List[Any] = []
        alvo_rec_eff = alvo_recurso or str(
            getattr(intel, "alvo", getattr(intel, "nome_processo", "")) or ""
        )
        ferramenta_eff = ferramenta_alvo or nome_funcao

        # 1. Portões duros SCT por domínio
        if dominio_efetivo == DominioOperacional.WIN32_DSU:
            if pid <= 0 or creation_time_100ns <= 0:
                motivos_veto.append("CREATION_TIME_OU_PID_INVALIDO")
            if paranoia_ini >= limiar_paranoia:
                motivos_veto.append(f"PARANOIA_INICIAL_CRITICA:{paranoia_ini:.2f}")

            if modo_efetivo == ModoOperacaoSpore.RED_ASSIMILAR:
                if not any(
                    getattr(sk, "papel_semantico", None) == PapelSemanticoSkill.OFENSIVA
                    for sk in skills_perfil
                ):
                    motivos_veto.append(f"PERFIL_SEM_SKILL_OFENSIVA:{perfil_yuki}")
                if getattr(intel, "acg_ativo", False):
                    motivos_veto.append("ACG_ATIVO_HARD_VETO")
                else:
                    erros_boot = []
                    for v in vetores_candidatos:
                        nome_v = getattr(v, "nome", "")
                        if nome_v == "REPORTAR_AO_OPERADOR":
                            continue
                        if not diagnostico_boot.vetor_disponivel(nome_v):
                            erros_boot.append(f"CAPACIDADE_INDISPONIVEL:{nome_v}")
                            continue
                        vetores_viaveis.append(v)
                    if not vetores_viaveis:
                        if erros_boot:
                            motivos_veto.extend(erros_boot)
                        else:
                            motivos_veto.append("NENHUM_VETOR_RED_VIAVEL")
            else:
                if not diagnostico_boot.vetor_disponivel("BLUE_REVERTER"):
                    motivos_veto.append("ASSIMILADOR_NATIVO_INDISPONIVEL_BLUE")
                if not hook_ativo_blue:
                    motivos_veto.append("NENHUM_HOOK_ATIVO_PARA_REVERTER")
        else:
            acao_dom = (
                "CLI_EXECUTAR"
                if dominio_efetivo == DominioOperacional.CLI_TERMINAL
                else "REDE_SONDAR"
            )
            if circuit_breaker_aberto:
                motivos_veto.append("CIRCUIT_BREAKER_ABERTO")
            if decisao_politica is not None and not bool(getattr(decisao_politica, "permitido", True)):
                motivos_veto.append(
                    f"POLITICA_NEGADA:{getattr(decisao_politica, 'motivo', 'DENY')}"
                )
            if paranoia_ini >= limiar_paranoia:
                motivos_veto.append(f"PARANOIA_INICIAL_CRITICA:{paranoia_ini:.2f}")
            if not diagnostico_boot.vetor_disponivel(acao_dom):
                motivos_veto.append(f"CAPACIDADE_INDISPONIVEL:{acao_dom}")
            if dominio_efetivo == DominioOperacional.CLI_TERMINAL and not ferramenta_eff.strip():
                motivos_veto.append("FERRAMENTA_CLI_NAO_ESPECIFICADA")
            if dominio_efetivo == DominioOperacional.REDE_SONDA and not alvo_rec_eff.strip():
                motivos_veto.append("ALVO_REDE_NAO_ESPECIFICADO")

        if motivos_veto:
            if self.modo_contingencia_hac:
                self.ciclos_estaveis_consecutivos = 0
            return DecisaoEscudo(
                aprovado=False,
                estado_rta="VETOED_FAIL_CLOSED",
                modo=modo_efetivo,
                vetores_autorizados=tuple(),
                probabilidade_posterior=0.0,
                log_odds_sprt=-999.0,
                divergencia_js=d_js,
                opiniao_fundida=op_fundida,
                motivos_veto=tuple(motivos_veto),
                token=None,
            )

        # 2. Portão de Delírio Sináptico e Conflito Bicameral (somente ataque RED / CLI / REDE; BLUE é determinístico)
        if modo_efetivo != ModoOperacaoSpore.BLUE_CONTER_REVERTER and proposta_yuki.em_delirio:
            self.modo_contingencia_hac = True
            self._hac_origem_delirio = True
            self.ciclos_estaveis_consecutivos = 0
            return DecisaoEscudo(
                aprovado=False,
                estado_rta="MODO_CONTINGENCIA_HAC",
                modo=modo_efetivo,
                vetores_autorizados=tuple(),
                probabilidade_posterior=0.0,
                log_odds_sprt=-999.0,
                divergencia_js=d_js,
                opiniao_fundida=op_fundida,
                motivos_veto=("DELIRIO_SINAPTICO_YUKI",),
                token=None,
            )

        if modo_efetivo != ModoOperacaoSpore.BLUE_CONTER_REVERTER and d_js > self.tau_divergencia_js:
            op_llm = AdaptadorEspacoBicameral.projetar_llm(resposta_llm)
            decisao_llm = str(getattr(resposta_llm, "decisao", "")).upper() if resposta_llm else ""
            if op_llm.incerteza >= 1.0:
                self.modo_contingencia_hac = True
                self._hac_origem_delirio = True
                self.ciclos_estaveis_consecutivos = 0
                return DecisaoEscudo(
                    aprovado=False,
                    estado_rta="MODO_CONTINGENCIA_HAC",
                    modo=modo_efetivo,
                    vetores_autorizados=tuple(),
                    probabilidade_posterior=0.0,
                    log_odds_sprt=-999.0,
                    divergencia_js=d_js,
                    opiniao_fundida=op_fundida,
                    motivos_veto=(f"CONFLITO_BICAMERAL_DJS_{d_js:.3f}_SEM_LLM_VALIDO",),
                    token=None,
                )
            if (
                decisao_llm in ("ABORTAR", "EXECUTAR_FALLBACK_REGRA4")
                or decisao_llm.startswith("RECUAR")
                or op_llm.descrenca > op_llm.crenca
            ):
                self.modo_contingencia_hac = True
                self._hac_origem_delirio = True
                self.ciclos_estaveis_consecutivos = 0
                return DecisaoEscudo(
                    aprovado=False,
                    estado_rta="VETOED_FAIL_CLOSED",
                    modo=modo_efetivo,
                    vetores_autorizados=tuple(),
                    probabilidade_posterior=0.0,
                    log_odds_sprt=-999.0,
                    divergencia_js=d_js,
                    opiniao_fundida=op_fundida,
                    motivos_veto=(f"CONFLITO_BICAMERAL_VETADO_LLM:{decisao_llm}",),
                    token=None,
                )

        # 3. Portão SPRT Log-Odds + Histerese Reverse-Switching Simplex
        if modo_efetivo == ModoOperacaoSpore.BLUE_CONTER_REVERTER:
            l_n = 4.5951
            prob_post = 0.99
            vetores_aut: Tuple[str, ...] = ("BLUE_REVERTER",)
        else:
            if dominio_efetivo in (DominioOperacional.CLI_TERMINAL, DominioOperacional.REDE_SONDA):
                l_n = self._calcular_log_odds_sprt_cli_rede(
                    dominio=dominio_efetivo,
                    alvo_recurso=alvo_rec_eff,
                    ferramenta_alvo=ferramenta_eff,
                    decisao_politica=decisao_politica,
                    historico_epigenetico=historico_epigenetico,
                    opiniao_fundida=op_fundida,
                    intel=intel,
                    prontidao_ferramenta=prontidao_ferramenta,
                )
                vetores_aut = (
                    ("CLI_EXECUTAR",)
                    if dominio_efetivo == DominioOperacional.CLI_TERMINAL
                    else ("REDE_SONDAR",)
                )
            else:
                l_n = self._calcular_log_odds_sprt(
                    intel=intel,
                    vetores_viaveis=vetores_viaveis,
                    historico_epigenetico=historico_epigenetico,
                    opiniao_fundida=op_fundida,
                )
                vetores_aut = tuple(getattr(v, "nome", "") for v in vetores_viaveis)

            prob_post = round(1.0 / (1.0 + math.exp(-max(-50.0, min(50.0, l_n)))), 6)
            if prob_post < self.limiar_bayesiano:
                if self.modo_contingencia_hac:
                    self.ciclos_estaveis_consecutivos = 0
                return DecisaoEscudo(
                    aprovado=False,
                    estado_rta="VETOED_FAIL_CLOSED",
                    modo=modo_efetivo,
                    vetores_autorizados=tuple(),
                    probabilidade_posterior=prob_post,
                    log_odds_sprt=l_n,
                    divergencia_js=d_js,
                    opiniao_fundida=op_fundida,
                    motivos_veto=(f"SPRT_POSTERIOR_INSUFICIENTE:{prob_post:.4f}<{self.limiar_bayesiano:.2f}",),
                    token=None,
                )
            if self.modo_contingencia_hac:
                self.ciclos_estaveis_consecutivos += 1
                if self.ciclos_estaveis_consecutivos < self.k_estavel_requerido:
                    return DecisaoEscudo(
                        aprovado=False,
                        estado_rta="MODO_CONTINGENCIA_HAC",
                        modo=modo_efetivo,
                        vetores_autorizados=tuple(),
                        probabilidade_posterior=prob_post,
                        log_odds_sprt=l_n,
                        divergencia_js=d_js,
                        opiniao_fundida=op_fundida,
                        motivos_veto=(
                            f"HISTERESE_HAC_ATIVA:{self.ciclos_estaveis_consecutivos}/{self.k_estavel_requerido}",
                        ),
                        token=None,
                    )
                self.modo_contingencia_hac = False
                self._hac_origem_delirio = False
                self.ciclos_estaveis_consecutivos = 0

        snapshot_epi = tuple(
            (
                str(a.get("padrao_assinatura", a.get("assinatura", ""))),
                float(a.get("risco_aprendido", a.get("risco", 0.0))),
                bool(a.get("eh_estrutural", 0)),
            )
            for a in historico_epigenetico
        )
        timeout_max_s = 30.0
        ttl_eff_ms = self.ttl_token_ms
        pol_hash_eff = ""
        t_req = (
            min(300.0, float(timeout_solicitado_s))
            if (timeout_solicitado_s is not None and float(timeout_solicitado_s) > 0.0)
            else 0.0
        )
        if decisao_politica is not None:
            pol_hash_eff = str(getattr(decisao_politica, "politica_hash", "") or "")
            t_pol = float(getattr(decisao_politica, "timeout_efetivo_s", 0.0) or 0.0)
            regra_pol = getattr(decisao_politica, "regra_aplicada", None)
            if regra_pol is not None and t_pol > 0.0:
                # Regra explícita no PolicyEngine impõe teto soberano máximo
                timeout_max_s = min(t_pol, t_req) if t_req > 0.0 else t_pol
            elif t_req > 0.0:
                timeout_max_s = max(t_pol, t_req) if t_pol > 0.0 else t_req
            elif t_pol > 0.0:
                timeout_max_s = t_pol
        elif t_req > 0.0:
            timeout_max_s = t_req
        if dominio_efetivo != DominioOperacional.WIN32_DSU and timeout_max_s > 0.0:
            ttl_eff_ms = max(self.ttl_token_ms, int(timeout_max_s * 1000.0) + 1000)

        agora_ns = time.monotonic_ns()
        expira_ns = agora_ns + ttl_eff_ms * 1_000_000
        token = TokenCapacidadeMissao.emitir_assinado(
            chave_colonia=chave_colonia,
            missao_id=str(uuid4()),
            pid_alvo=pid,
            processo_creation_time_100ns=creation_time_100ns,
            modo=modo_efetivo,
            nome_funcao=nome_funcao,
            vetores_autorizados=vetores_aut,
            probabilidade_posterior=prob_post,
            divergencia_js=d_js,
            limiar_paranoia=limiar_paranoia,
            emitido_monotonic_ns=agora_ns,
            expira_monotonic_ns=expira_ns,
            snapshot_anticorpos=snapshot_epi,
            dominio=dominio_efetivo,
            alvo_recurso=alvo_rec_eff if dominio_efetivo != DominioOperacional.WIN32_DSU else "",
            ferramenta_alvo=ferramenta_eff if dominio_efetivo != DominioOperacional.WIN32_DSU else "",
            politica_hash=pol_hash_eff if dominio_efetivo != DominioOperacional.WIN32_DSU else "",
            timeout_max_s=timeout_max_s,
        )

        return DecisaoEscudo(
            aprovado=True,
            estado_rta="APPROVED_FOR_DISPATCH",
            modo=modo_efetivo,
            vetores_autorizados=vetores_aut,
            probabilidade_posterior=prob_post,
            log_odds_sprt=l_n,
            divergencia_js=d_js,
            opiniao_fundida=op_fundida,
            motivos_veto=tuple(),
            token=token,
        )
