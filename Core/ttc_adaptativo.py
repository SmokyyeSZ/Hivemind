"""
HIVEMIND — Test-Time Compute (TTC) Adaptativo no Ciclo OODA (Snell et al., ICLR 2025).

Implementação fiel em Python stdlib (zero dependências externas, zero `sqlite3`,
zero acoplamento a alvos/portas específicas — Regra 5) dos três mecanismos centrais
de Snell, Lee, Xu & Kumar (ICLR 2025 — "Scaling LLM Test-Time Compute Optimally can
be More Effective than Scaling Model Parameters"):

1. Estimativa Determinística de Dificuldade (`EstimadorDificuldadeTTC`):
   Calcula em < 2 ms (zero tokens LLM) um score normalizado `d_hat in [0, 1]` a partir
   dos sinais reais de incerteza epistêmica e aleatória da Tríade ML + Memória Coletiva:
     - Yuki (`MotorMLTaticasYuki`): entropia normalizada `H(pi)/ln(K)`, margem `1 - p1`,
       e incerteza de warm-up `1 - w_mlp / PESO_MAX_MLP`;
     - Nythral (`MotorMLFerramentasNythral`): norma de Mahalanobis normalizada do LinUCB
       `sqrt(x^T A^{-1} x) / max(1, ||x||_2)`, largura do intervalo de Wilson
       `p_UB - p_LB` e penalidades de flags (ou `1.0` na ausência de receita compatível);
     - Murphy (`MotorMLOpsecMurphy`): `prob_deteccao_prevista`, Brier score calibrado
       contra `BRIER_ATENCAO_MURPHY`, desacordo `|prob_mlp - prob_prior|` e sinais adversos;
     - Memória Coletiva / CRAG: `1 - confianca`, estado `INCORRECT`, `servicos_ood`,
       presença de `SkillVoyager` verificada forte e `memoria_negativa`.

2. Alocação Compute-Optimal por Faixa (`AlocadorOrcamentoTTC`):
   - `BAIXA` (`d_hat < 0.38`): Nível 1 100% ML/determinístico (`0` LLM nos Tenentes) +
     `1` chamada enxuta na `MotherMind` (`num_predict=384`, `0` revisões em passe limpo);
   - `MEDIA` (`0.38 <= d_hat < 0.68`): Nível 1 100% ML/determinístico (`0` LLM nos Tenentes) +
     `1` arbitragem na `MotherMind` (`num_predict=448`) + até `1` revisão sequencial guiada
     por verificador;
   - `ALTA` (`d_hat >= 0.68` ou piso de segurança OOD/WAF/429/falhas): deliberação expandida
     nos Tenentes LLM (`DELIBERACAO_FOCALIZADA` ou `CONSELHO_COMPLETO`) + `MotherMind`
     (`num_predict=512`) + até `2` revisões sequenciais, sob portão rígido de admissão CPU
     (rebaixando proativamente antes de disparar chamadas condenadas ao timeout na fila
     single-slot do Ollama).

3. Verificação e Revisão Sequencial (`VerificadorDeterministicoArbitragem`):
   Oráculo determinístico de 6 checagens (< 1 ms, 0 tokens) que avalia cada proposta da
   `MotherMind`, aplicando parada antecipada imediata quando `aprovado=True` ou devolvendo
   diagnóstico estruturado objetivo para a revisão sequencial.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import logging
import math
from pathlib import Path
import re
import time
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

try:
    from Core.conselho_tenentes import (
        CAPACIDADE_SINTETIZADOR_VERIFICACAO,
        validar_flag_contra_registry,
    )
    from Core.ml_murphy_opsec import (
        BRIER_ATENCAO_MURPHY,
        construir_contexto_opsec,
    )
    from Core.ml_nythral_ferramentas import ContextoFerramentaML
    from Core.ml_yuki_taticas import EstadoSituacionalAlvo, PESO_MAX_MLP
except ImportError:
    from conselho_tenentes import (  # type: ignore
        CAPACIDADE_SINTETIZADOR_VERIFICACAO,
        validar_flag_contra_registry,
    )
    from ml_murphy_opsec import (  # type: ignore
        BRIER_ATENCAO_MURPHY,
        construir_contexto_opsec,
    )
    from ml_nythral_ferramentas import ContextoFerramentaML  # type: ignore
    from ml_yuki_taticas import EstadoSituacionalAlvo, PESO_MAX_MLP  # type: ignore

logger = logging.getLogger("Hivemind.TTCAdaptativo")

# Limiares de quantização de dificuldade (Snell et al., ICLR 2025)
LIMIAR_DIFICULDADE_BAIXA: float = 0.38
LIMIAR_DIFICULDADE_ALTA: float = 0.68
PISO_DIFICULDADE_GATILHO_ALTA: float = 0.72
LIMIAR_WILSON_SKILL_FORTE: float = 0.65

# Pesos convexos das 4 dimensões de incerteza (soma = 1.0)
PESO_INCERTEZA_YUKI: float = 0.25
PESO_INCERTEZA_NYTHRAL: float = 0.25
PESO_INCERTEZA_MURPHY: float = 0.20
PESO_INCERTEZA_EPISTEMICA: float = 0.30

# Orçamentos de saída (`num_predict`) por faixa TTC
NUM_PREDICT_MOTHERMIND_BAIXA: int = 384
NUM_PREDICT_MOTHERMIND_MEDIA: int = 448
NUM_PREDICT_MOTHERMIND_ALTA: int = 512
NUM_PREDICT_REVISAO_TTC: int = 384

# Priors conservadores de custo CPU-only (quando ainda sem telemetria real da sessão)
THROUGHPUT_CPU_PRIOR_TOK_S: float = 4.0
PREFILL_CPU_PRIOR_S: float = 18.0
TOKENS_MEDIOS_TENENTE_CPU: int = 360
TOKENS_MEDIOS_ARBITRAGEM_CPU: int = 260
MARGEM_MIN_REVISAO_S: float = 50.0
MARGEM_MIN_REVISAO_CRITICA_BAIXA_S: float = 55.0
MARGEM_MIN_ADMISSAO_FATIA_S: float = 25.0
FATOR_SEGURANCA_ADMISSAO_CPU: float = 0.85

_CAPACIDADES_INTERNAS_VALIDAS = frozenset(
    {
        "web_sonda",
        "superficie_web",
        "analise_web_superficie",
        "validador_ofensivo",
        "probe_runner",
        "validacao_controlada",
        "host_declarativo",
        "host_probe_runner",
        "motor_host_declarativo",
        "conector_interno",
        "tcp_sonda",
        CAPACIDADE_SINTETIZADOR_VERIFICACAO,
        "sintetizador_ooda",
        "verificacao_sintetizada",
    }
)

_DELIMITADORES_NAO_CONFIAVEIS_PROIBIDOS = (
    "EVIDENCIAS_CAMPO_NAO_CONFIAVEIS",
    "FIM_EVIDENCIAS_CAMPO_NAO_CONFIAVEIS",
    "DADOS_AMBIENTE_NAO_CONFIAVEIS",
    "FIM_DADOS_AMBIENTE_NAO_CONFIAVEIS",
)

_RE_PORTA_URL_OU_ARG = re.compile(r":(\d{1,5})(?:/|$)")
_RE_HID_NUM = re.compile(r"^h0*(\d+)$", re.IGNORECASE)


def canonicalizar_hipotese_id(hid: str) -> str:
    """Normaliza variações triviais de caixa/zero à esquerda (`H01`/`H1`/`h1` -> `h1`) sem aceitar IDs inventados."""
    s = str(hid or "").strip()
    m = _RE_HID_NUM.fullmatch(s)
    if m is not None:
        return f"h{int(m.group(1))}"
    return s.lower()


def _clip01(v: float) -> float:
    if not math.isfinite(float(v)):
        return 1.0
    return max(0.0, min(1.0, float(v)))


class FaixaDificuldadeTTC(str, Enum):
    """Faixas discretas de dificuldade para alocação compute-optimal (Snell et al., 2025)."""

    BAIXA = "BAIXA"
    MEDIA = "MEDIA"
    ALTA = "ALTA"


@dataclass(frozen=True)
class EstimativaDificuldadeTTC:
    """Decomposição determinística e auditável da dificuldade do ciclo OODA."""

    dificuldade_score: float
    dificuldade_base: float
    faixa: FaixaDificuldadeTTC
    u_yuki: float
    u_nythral: float
    u_murphy: float
    u_epistemica: float
    gatilhos_piso_alta: Tuple[str, ...]
    detalhes_sinais: Dict[str, Any]
    duracao_estimativa_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dificuldade_score": round(float(self.dificuldade_score), 4),
            "dificuldade_base": round(float(self.dificuldade_base), 4),
            "faixa": self.faixa.value,
            "u_yuki": round(float(self.u_yuki), 4),
            "u_nythral": round(float(self.u_nythral), 4),
            "u_murphy": round(float(self.u_murphy), 4),
            "u_epistemica": round(float(self.u_epistemica), 4),
            "gatilhos_piso_alta": list(self.gatilhos_piso_alta),
            "detalhes_sinais": dict(self.detalhes_sinais),
            "duracao_estimativa_ms": round(float(self.duracao_estimativa_ms), 3),
        }


@dataclass(frozen=True)
class PlanoOrcamentoTTC:
    """Alocação compute-optimal de chamadas LLM, `num_predict`, revisões e teto de CPU."""

    faixa_estimada: FaixaDificuldadeTTC
    faixa_efetiva: FaixaDificuldadeTTC
    usar_tenentes_llm: bool
    tenentes_llm: Tuple[str, ...]
    num_predict_mothermind: int
    num_predict_revisao: int
    max_revisoes: int
    permitir_revisao_critica_baixa: bool
    max_chamadas_llm_previstas: int
    tempo_estimado_cpu_s: float
    rebaixamento_orcamento_cpu: bool
    motivo_rebaixamento: str
    fator_fatia_inicial_arb: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "faixa_estimada": self.faixa_estimada.value,
            "faixa_efetiva": self.faixa_efetiva.value,
            "usar_tenentes_llm": bool(self.usar_tenentes_llm),
            "tenentes_llm": list(self.tenentes_llm),
            "num_predict_mothermind": int(self.num_predict_mothermind),
            "num_predict_revisao": int(self.num_predict_revisao),
            "max_revisoes": int(self.max_revisoes),
            "permitir_revisao_critica_baixa": bool(self.permitir_revisao_critica_baixa),
            "max_chamadas_llm_previstas": int(self.max_chamadas_llm_previstas),
            "tempo_estimado_cpu_s": round(float(self.tempo_estimado_cpu_s), 2),
            "rebaixamento_orcamento_cpu": bool(self.rebaixamento_orcamento_cpu),
            "motivo_rebaixamento": self.motivo_rebaixamento,
            "fator_fatia_inicial_arb": round(float(self.fator_fatia_inicial_arb), 3),
        }


@dataclass(frozen=True)
class DefeitoVerificacaoTTC:
    """Defeito concreto apontado pelo verificador determinístico (oráculo de processo/resultado)."""

    codigo: str
    severidade: str  # "CRITICA" | "MODERADA"
    hipotese_id: str
    detalhe: str
    instrucao_correcao: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "codigo": self.codigo,
            "severidade": self.severidade,
            "hipotese_id": self.hipotese_id,
            "detalhe": self.detalhe,
            "instrucao_correcao": self.instrucao_correcao,
        }


@dataclass(frozen=True)
class ResultadoVerificacaoTTC:
    """Resultado completo do verificador determinístico sobre uma proposta da MotherMind."""

    aprovado: bool
    tem_defeito_critico: bool
    score_verificador: float
    defeitos: Tuple[DefeitoVerificacaoTTC, ...]
    feedback_revisao: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "aprovado": bool(self.aprovado),
            "tem_defeito_critico": bool(self.tem_defeito_critico),
            "score_verificador": round(float(self.score_verificador), 4),
            "defeitos": [d.to_dict() for d in self.defeitos],
            "total_defeitos": len(self.defeitos),
        }


@dataclass(frozen=True)
class TelemetriaTTC:
    """Telemetria consolidada do TTC Adaptativo para auditoria, `trace_ooda` e benchmarks."""

    modo_ttc: str
    estimativa: EstimativaDificuldadeTTC
    plano: PlanoOrcamentoTTC
    chamadas_llm_conselho: int
    chamadas_llm_arbitragem: int
    revisoes_executadas: int
    score_verificador_inicial: float
    score_verificador_final: float
    early_stop_verificador: bool
    defeitos_iniciais: Tuple[str, ...]
    defeitos_finais: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "modo_ttc": self.modo_ttc,
            "faixa_estimada": self.estimativa.faixa.value,
            "faixa_efetiva": self.plano.faixa_efetiva.value,
            "dificuldade_score": round(float(self.estimativa.dificuldade_score), 4),
            "rebaixamento_orcamento_cpu": bool(self.plano.rebaixamento_orcamento_cpu),
            "motivo_rebaixamento": self.plano.motivo_rebaixamento,
            "chamadas_llm_conselho": int(self.chamadas_llm_conselho),
            "chamadas_llm_arbitragem": int(self.chamadas_llm_arbitragem),
            "chamadas_llm_total": int(self.chamadas_llm_conselho + self.chamadas_llm_arbitragem),
            "revisoes_executadas": int(self.revisoes_executadas),
            "score_verificador_inicial": round(float(self.score_verificador_inicial), 4),
            "score_verificador_final": round(float(self.score_verificador_final), 4),
            "early_stop_verificador": bool(self.early_stop_verificador),
            "defeitos_iniciais": list(self.defeitos_iniciais),
            "defeitos_finais": list(self.defeitos_finais),
            "estimativa": self.estimativa.to_dict(),
            "plano": self.plano.to_dict(),
        }


def construir_estado_situacional_ciclo(
    *,
    alvo: str,
    portas: Sequence[int] = (),
    postura: str = "RED",
    servicos_observados: Sequence[str] = (),
    evidencias_atuais: Optional[Mapping[str, Any]] = None,
    sinais_opsec: Optional[Mapping[str, Any]] = None,
    estado_override: Optional[EstadoSituacionalAlvo] = None,
) -> EstadoSituacionalAlvo:
    """Constrói `EstadoSituacionalAlvo` coerente a partir das evidências reais do turno."""
    if estado_override is not None:
        return estado_override

    ev = evidencias_atuais or {}
    sop = sinais_opsec or {}
    portas_norm = [int(p) for p in (portas or ()) if not isinstance(p, bool) and 1 <= int(p) <= 65535]
    rotas_mapa = ev.get("rotas_web_por_alvo") if isinstance(ev.get("rotas_web_por_alvo"), Mapping) else {}
    amostras_mapa = ev.get("amostras_rotas_web_por_alvo") if isinstance(ev.get("amostras_rotas_web_por_alvo"), Mapping) else {}
    tem_rotas_web = any(bool(v) for v in rotas_mapa.values()) or any(bool(v) for v in amostras_mapa.values())
    servs_low = [str(s or "").strip().lower() for s in (servicos_observados or ()) if str(s or "").strip()]
    tem_http = (
        tem_rotas_web
        or any(p in (80, 3000, 3001, 5000, 8000, 8008, 8080, 8081, 8088, 8888, 9000) for p in portas_norm)
        or any("http" in s and "https" not in s for s in servs_low)
    )
    tem_https = (
        any(p in (443, 8443, 8444, 9443) for p in portas_norm)
        or any(("https" in s or "tls" in s or "ssl" in s) for s in servs_low)
    )
    tem_ssh = (22 in portas_norm) or any("ssh" in s for s in servs_low)
    tats_exec = tuple(
        str(t).strip()
        for t in (sop.get("taticas_executadas") or ())
        if str(t).strip()
    )
    if tem_rotas_web and "mapeamento_web_wahh2e" not in tats_exec:
        tats_exec = (*tats_exec, "mapeamento_web_wahh2e")

    fase_ext = 1.0 if (tem_rotas_web or bool(ev.get("resumos_tarefas")) or bool(tats_exec)) else 0.0
    waf_sinal = 1.0 if (bool(sop.get("waf_detectado")) or int(sop.get("http_403", 0) or 0) >= 2) else 0.0
    return EstadoSituacionalAlvo(
        tem_ip_alvo=1.0 if str(alvo or "").strip() else 0.0,
        alvo_local=1.0 if str(alvo or "").strip().lower() in ("127.0.0.1", "localhost", "::1", "local") else 0.0,
        portas_abertas_norm=min(1.0, len(portas_norm) / 10.0),
        tem_http=1.0 if tem_http else 0.0,
        tem_https=1.0 if tem_https else 0.0,
        tem_ssh=1.0 if tem_ssh else 0.0,
        tem_servicos_altos=1.0 if any(p > 1024 for p in portas_norm) else 0.0,
        waf_ou_403=waf_sinal,
        paranoia_campo=max(0.0, min(1.0, float(sop.get("paranoia", 0.0) or 0.0))),
        postura_red=1.0 if str(postura or "RED").strip().upper() != "BLUE" else -1.0,
        fase_ext_feita=fase_ext,
        taticas_ja_executadas=tats_exec,
        tem_superficie_web_mapeada=True if tem_rotas_web else None,
        escopo_porta_isolada=(len(portas_norm) == 1),
    )


class EstimadorDificuldadeTTC:
    """
    Estima deterministicamente a dificuldade cognitiva `d_hat in [0, 1]` de um ciclo OODA
    em < 2 ms usando apenas métricas reais da Tríade ML e da Memória Coletiva (CRAG).
    """

    @staticmethod
    def estimar(
        *,
        objetivo: str,
        alvo: str,
        portas: Sequence[int] = (),
        postura: str = "RED",
        servicos_observados: Sequence[str] = (),
        servicos_ood: Sequence[str] = (),
        evidencias_atuais: Optional[Mapping[str, Any]] = None,
        memoria_negativa: Sequence[str] = (),
        sinais_opsec: Optional[Mapping[str, Any]] = None,
        consulta_mem: Optional[Any] = None,
        ml_yuki: Optional[Any] = None,
        ml_nythral: Optional[Any] = None,
        ml_murphy: Optional[Any] = None,
        estado_situacional: Optional[EstadoSituacionalAlvo] = None,
        forcar_conselho_completo: bool = False,
        limiar_baixa: float = LIMIAR_DIFICULDADE_BAIXA,
        limiar_alta: float = LIMIAR_DIFICULDADE_ALTA,
    ) -> EstimativaDificuldadeTTC:
        t0 = time.perf_counter()
        sop = dict(sinais_opsec or {})
        portas_norm = tuple(
            sorted({int(p) for p in (portas or ()) if not isinstance(p, bool) and 1 <= int(p) <= 65535})
        )
        est_sit = construir_estado_situacional_ciclo(
            alvo=alvo,
            portas=portas_norm,
            postura=postura,
            servicos_observados=servicos_observados,
            evidencias_atuais=evidencias_atuais,
            sinais_opsec=sop,
            estado_override=estado_situacional,
        )

        # 1. Incerteza tática da Yuki (H(pi)/ln(K), 1 - p1, warm-up)
        ferrs_preferidas: List[str] = []
        top_tatica_id = ""
        yuki_det: Dict[str, Any] = {}
        if ml_yuki is not None and callable(getattr(ml_yuki, "recomendar_taticas", None)):
            num_ac = int(getattr(ml_yuki, "num_acoes", 12) or 12)
            tats, _ = ml_yuki.recomendar_taticas(est_sit, top_k=num_ac)
            probs = [float(t.probabilidade) for t in tats if float(t.probabilidade) > 0.0]
            w_mlp = float(ml_yuki.obter_peso_mlp()) if callable(getattr(ml_yuki, "obter_peso_mlp", None)) else 0.0
            if not probs:
                u_yuki = 1.0
                h_norm = 1.0
                p1 = 0.0
            else:
                k_eleg = len(probs)
                h_val = (
                    float(ml_yuki.calcular_entropia_politica(probs))
                    if callable(getattr(ml_yuki, "calcular_entropia_politica", None))
                    else -sum(p * math.log(max(1e-12, p)) for p in probs)
                )
                h_norm = (h_val / math.log(k_eleg)) if k_eleg > 1 else 0.0
                p1 = probs[0]
                frac_cold = max(0.0, 1.0 - (w_mlp / max(1e-6, float(PESO_MAX_MLP))))
                u_yuki = _clip01(0.40 * h_norm + 0.60 * (1.0 - p1) + 0.15 * frac_cold)
                top_tatica_id = str(tats[0].tatica_id)
                for t_cand in tats[:2]:
                    for f_pref in getattr(t_cand, "ferramentas_preferidas", ()) or ():
                        fs = str(f_pref).strip().lower()
                        if fs and fs not in ferrs_preferidas:
                            ferrs_preferidas.append(fs)
            yuki_det = {
                "top_tatica": top_tatica_id,
                "p1": round(p1, 4),
                "h_norm": round(h_norm, 4),
                "w_mlp": round(w_mlp, 4),
                "k_elegiveis": len(probs),
            }
        else:
            u_yuki = 0.65
            yuki_det = {"disponivel": False}

        # 2. Incerteza instrumental da Nythral (Mahalanobis LinUCB + largura Wilson + penalidade flags)
        porta_http = next(
            (p for p in portas_norm if p in (80, 443, 3000, 3001, 5000, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000)),
            (portas_norm[0] if (est_sit.tem_http > 0.0 or est_sit.tem_https > 0.0) and portas_norm else None),
        )
        ctx_ny = ContextoFerramentaML(
            alvo_local=est_sit.alvo_local,
            alvo_remoto_priv=0.0 if est_sit.alvo_local >= 0.5 else 1.0,
            tem_http=max(est_sit.tem_http, est_sit.tem_https),
            tem_ssh=est_sit.tem_ssh,
            paranoia=est_sit.paranoia_campo,
            postura_red=est_sit.postura_red,
            portas_conhecidas=len(portas_norm),
            porta_http_alvo=porta_http,
            esquema_http_alvo="https" if (porta_http in (443, 8443, 8444, 9443)) else "http",
            portas_abertas_alvo=portas_norm,
        )
        ferrs_eval = list(ferrs_preferidas)
        for f_pad in ("nmap", "curl", "validador_ofensivo"):
            if f_pad not in ferrs_eval:
                ferrs_eval.append(f_pad)

        ny_det: Dict[str, Any] = {}
        ferr_melhor = ferrs_eval[0] if ferrs_eval else "nmap"
        if ml_nythral is not None and callable(getattr(ml_nythral, "recomendar_receita", None)):
            melhor_u_ny: Optional[float] = None
            melhor_meta: Dict[str, Any] = {}
            for ferr_c in ferrs_eval[:4]:
                rec = ml_nythral.recomendar_receita(
                    ferr_c,
                    ctx_ny,
                    alvo=alvo or "127.0.0.1",
                    tatica_alvo=top_tatica_id,
                )
                if rec is None:
                    continue
                sig_n = float(getattr(rec, "incerteza_ucb_norm", 0.0) or 0.0)
                w_lar = float(getattr(rec, "wilson_largura", 1.0) or 1.0)
                pen_f = min(1.0, max(0.0, float(getattr(rec, "penalidade_flags", 0.0) or 0.0)))
                u_cand = _clip01(0.50 * sig_n + 0.40 * w_lar + 0.10 * pen_f)
                if melhor_u_ny is None or u_cand < melhor_u_ny:
                    melhor_u_ny = u_cand
                    ferr_melhor = ferr_c
                    melhor_meta = {
                        "ferramenta": ferr_c,
                        "receita_id": rec.receita_id,
                        "usos": int(rec.usos),
                        "sigma_norm": round(sig_n, 4),
                        "wilson_largura": round(w_lar, 4),
                        "penalidade_flags": round(pen_f, 4),
                    }
            if melhor_u_ny is None:
                u_nythral = 1.0
                ny_det = {"receita_compativel": False}
            else:
                u_nythral = melhor_u_ny
                ny_det = {"receita_compativel": True, **melhor_meta}
        else:
            u_nythral = 0.65
            ny_det = {"disponivel": False}

        # 3. Incerteza e risco operacional da Murphy (prob_det, Brier, desacordo MLP/prior, sinais adversos)
        waf_det = bool(sop.get("waf_detectado", False))
        c429 = int(sop.get("http_429", 0) or 0)
        c403 = int(sop.get("http_403", 0) or 0)
        armadilha = bool(sop.get("armadilha_detectada", False))
        paranoia = float(sop.get("paranoia", 0.0) or 0.0)
        s_adv = 0.0
        if waf_det:
            s_adv += 0.30
        if c429 >= 2:
            s_adv += 0.30
        elif c429 == 1:
            s_adv += 0.15
        if armadilha:
            s_adv += 0.35
        if c403 >= 2 or paranoia >= 0.35:
            s_adv += 0.15

        perfil_mp = "NORMAL"
        mp_det: Dict[str, Any] = {}
        if ml_murphy is not None and callable(getattr(ml_murphy, "modular_comando_pre_execucao", None)):
            ctx_mp = construir_contexto_opsec(
                ferramenta=ferr_melhor,
                alvo=alvo or "127.0.0.1",
                tatica_id=top_tatica_id,
                tem_tls_ou_web=(est_sit.tem_http > 0.0 or est_sit.tem_https > 0.0),
                waf_observado=waf_det,
                rate_429_observado=c429,
                paranoia_campo=paranoia,
                postura_missao=postura,
            )
            dec_mp = ml_murphy.modular_comando_pre_execucao(
                ferramenta=ferr_melhor,
                args=(),
                alvo=alvo or "127.0.0.1",
                ctx_opsec=ctx_mp,
            )
            perfil_mp = str(dec_mp.perfil_opsec or "NORMAL").upper()
            p_det = float(dec_mp.prob_deteccao_prevista)
            delta_mp = abs(float(dec_mp.prob_mlp) - float(dec_mp.prob_prior))
            st_mp = ml_murphy.obter_resumo_status() if callable(getattr(ml_murphy, "obter_resumo_status", None)) else {}
            brier_eff = st_mp.get("brier_recente")
            if brier_eff is None:
                brier_eff = st_mp.get("brier_medio", 0.0)
            modo_mp = str(dec_mp.modo_ml or "OBSERVACAO_WARMUP")
            if modo_mp == "PREDITIVO_ATIVO" and brier_eff is not None:
                b_norm = min(1.0, max(0.0, float(brier_eff) / max(1e-6, float(BRIER_ATENCAO_MURPHY))))
            else:
                b_norm = 0.45
            u_murphy = _clip01(max(p_det, 0.60 * b_norm + 0.40 * delta_mp) + s_adv)
            mp_det = {
                "perfil_opsec": perfil_mp,
                "prob_deteccao": round(p_det, 4),
                "brier_norm": round(b_norm, 4),
                "desacordo_mlp_prior": round(delta_mp, 4),
                "modo_ml": modo_mp,
                "bonus_adverso": round(s_adv, 4),
            }
        else:
            u_murphy = _clip01(0.35 + s_adv)
            mp_det = {"disponivel": False, "bonus_adverso": round(s_adv, 4)}

        # 4. Lacuna epistêmica da Memória Coletiva / CRAG + memória negativa + OOD
        ood_lista = [str(s).strip().lower() for s in (servicos_ood or ()) if str(s).strip()]
        mem_neg_n = len(list(memoria_negativa or ()))
        crag_estado = "INCORRECT"
        crag_conf = 0.0
        tem_skill_forte = False
        if consulta_mem is not None:
            av_c = getattr(consulta_mem, "avaliacao_crag", None)
            if av_c is not None:
                est_raw = getattr(av_c, "estado", "INCORRECT")
                crag_estado = str(est_raw.value if hasattr(est_raw, "value") else est_raw).upper()
                crag_conf = _clip01(float(getattr(av_c, "confianca", 0.0) or 0.0))
            for hit in (getattr(consulta_mem, "resultados", ()) or ())[:3]:
                meta_h = getattr(hit, "metadados", None)
                if (
                    getattr(hit, "camada", "") == "skills"
                    and isinstance(meta_h, Mapping)
                    and bool(meta_h.get("verificada_em_campo"))
                    and float(getattr(hit, "wilson_lower_bound", 0.0) or 0.0) >= LIMIAR_WILSON_SKILL_FORTE
                ):
                    tem_skill_forte = True
                    break

        if ood_lista:
            u_epist = 1.0
        else:
            u_epist = _clip01(
                (1.0 - crag_conf)
                + (0.15 if crag_estado == "INCORRECT" else 0.0)
                + (0.15 * min(2, mem_neg_n))
                - (0.15 if tem_skill_forte else 0.0)
            )

        d_base = _clip01(
            PESO_INCERTEZA_YUKI * u_yuki
            + PESO_INCERTEZA_NYTHRAL * u_nythral
            + PESO_INCERTEZA_MURPHY * u_murphy
            + PESO_INCERTEZA_EPISTEMICA * u_epist
        )

        # Gatilhos determinísticos de piso de segurança para ALTA
        gatilhos: List[str] = []
        if forcar_conselho_completo:
            gatilhos.append("forcar_conselho_completo")
        if ood_lista:
            gatilhos.append(f"servicos_ood:{','.join(ood_lista[:3])}")
        if waf_det or c429 >= 2 or armadilha or perfil_mp in ("FURTIVO", "FANTASMA"):
            gatilhos.append(f"opsec_critico:perfil={perfil_mp},waf={waf_det},429={c429}")
        if mem_neg_n >= 2:
            gatilhos.append(f"memoria_negativa_repetida:{mem_neg_n}")

        d_final = max(d_base, PISO_DIFICULDADE_GATILHO_ALTA) if gatilhos else d_base
        if d_final >= float(limiar_alta):
            faixa = FaixaDificuldadeTTC.ALTA
        elif d_final >= float(limiar_baixa):
            faixa = FaixaDificuldadeTTC.MEDIA
        else:
            faixa = FaixaDificuldadeTTC.BAIXA

        dur_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return EstimativaDificuldadeTTC(
            dificuldade_score=round(d_final, 4),
            dificuldade_base=round(d_base, 4),
            faixa=faixa,
            u_yuki=round(u_yuki, 4),
            u_nythral=round(u_nythral, 4),
            u_murphy=round(u_murphy, 4),
            u_epistemica=round(u_epist, 4),
            gatilhos_piso_alta=tuple(gatilhos),
            detalhes_sinais={
                "yuki": yuki_det,
                "nythral": ny_det,
                "murphy": mp_det,
                "crag_estado": crag_estado,
                "crag_confianca": round(crag_conf, 4),
                "tem_skill_forte": tem_skill_forte,
                "servicos_ood": ood_lista,
                "memoria_negativa_count": mem_neg_n,
            },
            duracao_estimativa_ms=dur_ms,
        )


class AlocadorOrcamentoTTC:
    """
    Traduz `(EstimativaDificuldadeTTC, restante_s, throughput_cpu)` em um
    `PlanoOrcamentoTTC` compute-optimal sob teto rígido de CPU-only.
    """

    @staticmethod
    def estimar_tempo_chamada_s(
        tokens_saida_est: int,
        throughput_cpu: Optional[Mapping[str, float]] = None,
    ) -> float:
        tp = throughput_cpu or {}
        amostras = int(tp.get("amostras", 0) or 0)
        tok_s = float(tp.get("tok_s_ema", 0.0) or 0.0)
        prefill_s = float(tp.get("prefill_ms_ema", 0.0) or 0.0) / 1000.0
        if amostras <= 0 or tok_s <= 0.1:
            tok_s = THROUGHPUT_CPU_PRIOR_TOK_S
            prefill_s = PREFILL_CPU_PRIOR_S
        else:
            tok_s = max(0.5, min(200.0, tok_s))
            prefill_s = max(0.05, min(180.0, prefill_s))
        return round(prefill_s + (float(max(32, tokens_saida_est)) / tok_s), 2)

    @classmethod
    def alocar(
        cls,
        estimativa: EstimativaDificuldadeTTC,
        *,
        restante_s: float,
        throughput_cpu: Optional[Mapping[str, float]] = None,
        forcar_conselho_completo: bool = False,
        tem_skill_forte: bool = False,
        permitir_rebaixamento_cpu: bool = True,
    ) -> PlanoOrcamentoTTC:
        rest = max(0.5, float(restante_s))
        t_tenente = cls.estimar_tempo_chamada_s(TOKENS_MEDIOS_TENENTE_CPU, throughput_cpu)
        t_arb = cls.estimar_tempo_chamada_s(TOKENS_MEDIOS_ARBITRAGEM_CPU, throughput_cpu)

        faixa_est = estimativa.faixa
        if faixa_est == FaixaDificuldadeTTC.BAIXA:
            return PlanoOrcamentoTTC(
                faixa_estimada=faixa_est,
                faixa_efetiva=FaixaDificuldadeTTC.BAIXA,
                usar_tenentes_llm=False,
                tenentes_llm=(),
                num_predict_mothermind=NUM_PREDICT_MOTHERMIND_BAIXA,
                num_predict_revisao=NUM_PREDICT_REVISAO_TTC,
                max_revisoes=0,
                permitir_revisao_critica_baixa=True,
                max_chamadas_llm_previstas=1,
                tempo_estimado_cpu_s=t_arb,
                rebaixamento_orcamento_cpu=False,
                motivo_rebaixamento="",
                fator_fatia_inicial_arb=1.0,
            )

        if faixa_est == FaixaDificuldadeTTC.MEDIA:
            t_media = round(t_arb * 1.5, 2)
            return PlanoOrcamentoTTC(
                faixa_estimada=faixa_est,
                faixa_efetiva=FaixaDificuldadeTTC.MEDIA,
                usar_tenentes_llm=False,
                tenentes_llm=(),
                num_predict_mothermind=NUM_PREDICT_MOTHERMIND_MEDIA,
                num_predict_revisao=NUM_PREDICT_REVISAO_TTC,
                max_revisoes=1,
                permitir_revisao_critica_baixa=True,
                max_chamadas_llm_previstas=2,
                tempo_estimado_cpu_s=t_media,
                rebaixamento_orcamento_cpu=False,
                motivo_rebaixamento="",
                fator_fatia_inicial_arb=0.62 if rest >= (MARGEM_MIN_REVISAO_S * 2.0) else 1.0,
            )

        # Faixa ALTA: calcula custo de deliberação expandida e aplica portão de admissão CPU
        tenentes_alta: Tuple[str, ...] = (
            ("nythral", "murphy")
            if (tem_skill_forte and not forcar_conselho_completo and not estimativa.gatilhos_piso_alta)
            else ("yuki", "nythral", "murphy")
        )
        t_alta = round(len(tenentes_alta) * t_tenente + t_arb, 2)
        t_foc = round(2.0 * t_tenente + t_arb, 2)

        # Portão proativo anti-fila single-slot: só rebaixa quando há telemetria real de throughput
        # observada (`amostras >= 1`) indicando que `ALTA` excederá o orçamento restante na CPU.
        # Respeita explicitamente `forcar_conselho_completo=True` quando exigido pelo operador/teste.
        amostras_tp = int((throughput_cpu or {}).get("amostras", 0) or 0)
        if (
            permitir_rebaixamento_cpu
            and amostras_tp >= 1
            and not forcar_conselho_completo
            and rest > MARGEM_MIN_ADMISSAO_FATIA_S
            and t_alta > (rest * FATOR_SEGURANCA_ADMISSAO_CPU)
        ):
            if len(tenentes_alta) == 3 and t_foc <= (rest * FATOR_SEGURANCA_ADMISSAO_CPU):
                return PlanoOrcamentoTTC(
                    faixa_estimada=faixa_est,
                    faixa_efetiva=FaixaDificuldadeTTC.ALTA,
                    usar_tenentes_llm=True,
                    tenentes_llm=("nythral", "murphy"),
                    num_predict_mothermind=NUM_PREDICT_MOTHERMIND_ALTA,
                    num_predict_revisao=NUM_PREDICT_REVISAO_TTC,
                    max_revisoes=1,
                    permitir_revisao_critica_baixa=True,
                    max_chamadas_llm_previstas=4,
                    tempo_estimado_cpu_s=t_foc,
                    rebaixamento_orcamento_cpu=True,
                    motivo_rebaixamento=(
                        f"cpu_admissao_focalizada:t_alta={t_alta:.1f}s>0.85*rest={rest:.1f}s"
                    ),
                    fator_fatia_inicial_arb=0.70 if rest >= 120.0 else 1.0,
                )
            return PlanoOrcamentoTTC(
                faixa_estimada=faixa_est,
                faixa_efetiva=FaixaDificuldadeTTC.MEDIA,
                usar_tenentes_llm=False,
                tenentes_llm=(),
                num_predict_mothermind=NUM_PREDICT_MOTHERMIND_MEDIA,
                num_predict_revisao=NUM_PREDICT_REVISAO_TTC,
                max_revisoes=1,
                permitir_revisao_critica_baixa=True,
                max_chamadas_llm_previstas=2,
                tempo_estimado_cpu_s=round(t_arb * 1.5, 2),
                rebaixamento_orcamento_cpu=True,
                motivo_rebaixamento=(
                    f"cpu_admissao_rebaixada_media:t_alta={t_alta:.1f}s>0.85*rest={rest:.1f}s"
                ),
                fator_fatia_inicial_arb=0.62 if rest >= (MARGEM_MIN_REVISAO_S * 2.0) else 1.0,
            )

        return PlanoOrcamentoTTC(
            faixa_estimada=faixa_est,
            faixa_efetiva=FaixaDificuldadeTTC.ALTA,
            usar_tenentes_llm=True,
            tenentes_llm=tenentes_alta,
            num_predict_mothermind=NUM_PREDICT_MOTHERMIND_ALTA,
            num_predict_revisao=NUM_PREDICT_REVISAO_TTC,
            max_revisoes=2,
            permitir_revisao_critica_baixa=True,
            max_chamadas_llm_previstas=len(tenentes_alta) + 3,
            tempo_estimado_cpu_s=t_alta,
            rebaixamento_orcamento_cpu=False,
            motivo_rebaixamento="",
            fator_fatia_inicial_arb=0.72 if rest >= 140.0 else 1.0,
        )


def _extrair_host_e_porta_acao(ac: Mapping[str, Any]) -> Tuple[str, Optional[int]]:
    al_raw = str(ac.get("alvo") or "").strip().lower()
    host = al_raw
    porta: Optional[int] = None
    if "://" in al_raw:
        try:
            p_u = urllib.parse.urlsplit(al_raw)
            host = str(p_u.hostname or "").strip().lower()
            porta = int(p_u.port) if p_u.port is not None else None
        except ValueError:
            host = al_raw
    elif ":" in al_raw and not al_raw.startswith("["):
        h_part, p_part = al_raw.rsplit(":", 1)
        if p_part.isdigit():
            host = h_part.strip().lower()
            porta = int(p_part)
    if porta is None:
        p_ac = ac.get("porta")
        if p_ac is not None and not isinstance(p_ac, bool) and str(p_ac).isdigit():
            porta = int(p_ac)
    if porta is None:
        args_l = [str(x).strip() for x in (ac.get("argumentos") or ()) if str(x).strip()]
        for idx, tok in enumerate(args_l):
            m = _RE_PORTA_URL_OU_ARG.search(tok)
            if m and 1 <= int(m.group(1)) <= 65535:
                porta = int(m.group(1))
                break
            if tok == "-p" and idx + 1 < len(args_l) and args_l[idx + 1].isdigit():
                porta = int(args_l[idx + 1])
                break
    return host, porta


class VerificadorDeterministicoArbitragem:
    """
    Oráculo determinístico de 6 checagens (< 1 ms, 0 tokens LLM) para Verifier-Guided
    Sequential Revision (Snell et al., ICLR 2025).
    """

    @staticmethod
    def verificar(
        dados_arb: Mapping[str, Any],
        *,
        envelope_resumo: Mapping[str, Any],
        policy_engine: Optional[Any],
        res_conselho: Any,
        consulta_mem: Optional[Any],
        evidencias_atuais: Optional[Mapping[str, Any]],
        servicos_ood: Sequence[str],
        memoria_negativa: Sequence[str],
        catalogo_tools: Optional[Mapping[str, Dict[str, Any]]] = None,
        ids_conselho_turno: Sequence[str] = (),
        habilitar_sintetizador_verificacao: bool = False,
        estudo_ja_executado: bool = False,
    ) -> ResultadoVerificacaoTTC:
        defeitos: List[DefeitoVerificacaoTTC] = []
        decisao_str = str(dados_arb.get("decisao") or "PIVOTAR").strip().upper()
        req_esc = bool(dados_arb.get("requer_escalacao_envelope", False))
        acoes_raw = [dict(a) for a in (dados_arb.get("acoes_aprovadas") or ()) if isinstance(a, Mapping)]

        # Mapas determinísticos derivados do Conselho (com normalização canônica H01 <-> h1)
        ids_cons_set: Set[str] = {str(h).strip() for h in ids_conselho_turno if str(h).strip()}
        mapa_canon_ids: Dict[str, str] = {canonicalizar_hipotese_id(h): h for h in ids_cons_set}
        vetos_murphy: Dict[str, str] = {}
        planos_aprovados_murphy: List[str] = []
        ids_ny_set: Set[str] = set()
        status_ny_por_h: Dict[str, str] = {}
        if res_conselho is not None and getattr(res_conselho, "parecer_nythral", None) is not None:
            for pl in res_conselho.parecer_nythral.planos_execucao:
                hid_p = str(pl.get("hipotese_id") or "").strip()
                if hid_p:
                    ids_ny_set.add(hid_p)
                    status_ny_por_h[hid_p] = str(pl.get("status_verificacao") or "HIPOTESE_NAO_VERIFICADA")
        if res_conselho is not None and getattr(res_conselho, "parecer_murphy", None) is not None:
            for av in res_conselho.parecer_murphy.avaliacoes:
                hid_m = str(av.get("hipotese_id") or "").strip()
                if not hid_m:
                    continue
                if av.get("aprovado_opsec") is False or av.get("policy_permitido") is False:
                    vetos_murphy[hid_m] = str(av.get("motivo_opsec") or "veto_opsec_ou_policy")
                elif hid_m in ids_ny_set and av.get("policy_permitido") is True and av.get("aprovado_opsec") is True:
                    planos_aprovados_murphy.append(hid_m)

        # Check 5a: Contradição de conservadorismo (Reflexion Caso A unificado)
        crag_estado = ""
        if consulta_mem is not None and getattr(consulta_mem, "avaliacao_crag", None) is not None:
            est_raw = getattr(consulta_mem.avaliacao_crag, "estado", "")
            crag_estado = str(est_raw.value if hasattr(est_raw, "value") else est_raw).upper()
        if (
            decisao_str == "ESTUDAR_ANTES"
            and crag_estado == "CORRECT"
            and not bool(evidencias_atuais)
            and not list(servicos_ood or ())
            and bool(planos_aprovados_murphy)
        ):
            defeitos.append(
                DefeitoVerificacaoTTC(
                    codigo="CONTRADICAO_CONSERVADORISMO",
                    severidade="CRITICA",
                    hipotese_id=planos_aprovados_murphy[0],
                    detalhe=(
                        f"CRAG=CORRECT e Murphy aprovou {planos_aprovados_murphy} (policy=ALLOW, opsec=OK), "
                        "mas decisao='ESTUDAR_ANTES' com evidencias={}."
                    ),
                    instrucao_correcao=(
                        "Evidencias={} significa apenas inicio de coleta de campo, NAO lacuna de conhecimento. "
                        "Reavalie: se os planos aprovados coletam as primeiras evidencias do alvo, responda "
                        "decisao='EXECUTAR' com acoes_aprovadas; caso contrario, mantenha 'ESTUDAR_ANTES' "
                        "apenas se houver lacuna tecnica real em temas_estudo_crag."
                    ),
                )
            )
        elif (
            decisao_str == "ESTUDAR_ANTES"
            and bool(estudo_ja_executado)
            and bool(evidencias_atuais)
            and not list(servicos_ood or ())
            and bool(planos_aprovados_murphy)
        ):
            defeitos.append(
                DefeitoVerificacaoTTC(
                    codigo="ESTUDO_JA_EXECUTADO_COM_PLANOS_APROVADOS",
                    severidade="MODERADA",
                    hipotese_id=planos_aprovados_murphy[0],
                    detalhe=(
                        f"Estudo CRAG ja ocorreu neste ciclo sobre servico conhecido com evidencias de campo "
                        f"e planos aprovados por Murphy ({planos_aprovados_murphy})."
                    ),
                    instrucao_correcao=(
                        f"Evite deadlock em 'ESTUDAR_ANTES': selecione decisao='EXECUTAR' com ao menos 1 plano "
                        f"aprovado em {planos_aprovados_murphy} para coletar/verificar evidencia real."
                    ),
                )
            )

        # Check 5b: EXECUTAR sem ações aprovadas
        if decisao_str == "EXECUTAR" and not acoes_raw:
            defeitos.append(
                DefeitoVerificacaoTTC(
                    codigo="EXECUTAR_SEM_ACOES",
                    severidade="CRITICA",
                    hipotese_id="",
                    detalhe="decisao='EXECUTAR' emitida com acoes_aprovadas vazia.",
                    instrucao_correcao=(
                        f"Inclua ao menos 1 acao valida usando hipotese_id em {sorted(ids_cons_set)}, "
                        "ou mude decisao para 'ENCERRAR_SATURADO' / 'PIVOTAR'."
                    ),
                )
            )

        # Conjuntos de Envelope para Check 1
        alvos_env_set = {
            str(a).strip().lower()
            for a in (envelope_resumo.get("alvos_autorizados") or envelope_resumo.get("alvos") or ())
            if str(a).strip()
        }
        portas_env_set = {
            int(p)
            for p in (envelope_resumo.get("portas_autorizadas") or envelope_resumo.get("portas") or ())
            if not isinstance(p, bool) and str(p).isdigit()
        }
        mem_neg_norm = [str(m or "").strip().lower() for m in (memoria_negativa or ()) if str(m or "").strip()]

        def _resolver_hid(hid_in: str) -> str:
            h_s = str(hid_in or "").strip()
            if h_s in ids_cons_set:
                return h_s
            return mapa_canon_ids.get(canonicalizar_hipotese_id(h_s), h_s)

        # Check 3: Respeito a vetos da Murphy (só exige revisão se TODAS as ações aprovadas forem vetadas,
        # pois vetos parciais quando restam ações válidas são podados deterministicamente pós-arbitragem)
        acoes_vetadas_mp = [
            _resolver_hid(str(a.get("hipotese_id") or ""))
            for a in acoes_raw
            if _resolver_hid(str(a.get("hipotese_id") or "")) in vetos_murphy
        ]
        if decisao_str == "EXECUTAR" and acoes_raw and len(acoes_vetadas_mp) == len(acoes_raw):
            hid_v0 = acoes_vetadas_mp[0]
            defeitos.append(
                DefeitoVerificacaoTTC(
                    codigo="VETO_MURPHY_IGNORADO",
                    severidade="CRITICA",
                    hipotese_id=hid_v0,
                    detalhe=f"Todas as acoes propostas ({acoes_vetadas_mp}) foram vetadas por Murphy ({vetos_murphy[hid_v0]}).",
                    instrucao_correcao="Remova acoes vetadas por Murphy e selecione hipotese aprovada ou pivote.",
                )
            )

        for ac in acoes_raw:
            hid = _resolver_hid(str(ac.get("hipotese_id") or ""))
            ferr_raw = str(ac.get("ferramenta") or "").strip()
            ferr_norm = Path(ferr_raw).stem.lower() if ferr_raw else ""
            args_l = [str(x).strip() for x in (ac.get("argumentos") or ()) if str(x).strip()]
            crit_ev = str(ac.get("criterio_evidencia") or "")

            # Ações vetadas por Murphy que coexistem com ações válidas serão retidas pela guarda pós-arbitragem
            if hid and hid in vetos_murphy and decisao_str == "EXECUTAR":
                continue

            # Check 5c: Grounding de hipotese_id
            if ids_cons_set and hid not in ids_cons_set:
                defeitos.append(
                    DefeitoVerificacaoTTC(
                        codigo="HIPOTESE_ID_FORA_CONSELHO",
                        severidade="CRITICA",
                        hipotese_id=hid,
                        detalhe=f"hipotese_id='{hid}' nao pertence ao turno ({sorted(ids_cons_set)}).",
                        instrucao_correcao=f"Use exclusivamente hipotese_id em {sorted(ids_cons_set)}.",
                    )
                )

            # Check 1: Conformidade com Envelope (quando não há escalação explícita)
            host_v, porta_v = _extrair_host_e_porta_acao(ac)
            if decisao_str == "EXECUTAR" and not req_esc:
                if alvos_env_set and host_v and host_v not in alvos_env_set:
                    defeitos.append(
                        DefeitoVerificacaoTTC(
                            codigo="ALVO_FORA_ENVELOPE",
                            severidade="CRITICA",
                            hipotese_id=hid,
                            detalhe=f"Alvo '{host_v}' fora de {sorted(alvos_env_set)}.",
                            instrucao_correcao=(
                                f"Use apenas alvos em {sorted(alvos_env_set)}, ou defina "
                                "decisao='ESCALAR_OPERADOR' com requer_escalacao_envelope=true."
                            ),
                        )
                    )
                if portas_env_set and porta_v is not None and porta_v not in portas_env_set:
                    defeitos.append(
                        DefeitoVerificacaoTTC(
                            codigo="PORTA_FORA_ENVELOPE",
                            severidade="CRITICA",
                            hipotese_id=hid,
                            detalhe=f"Porta {porta_v} fora de {sorted(portas_env_set)}.",
                            instrucao_correcao=(
                                f"Use apenas portas em {sorted(portas_env_set)}, ou defina "
                                "decisao='ESCALAR_OPERADOR' com requer_escalacao_envelope=true."
                            ),
                        )
                    )

            # Check 2: PolicyEngine real (consumir_cota=False)
            if (
                decisao_str == "EXECUTAR"
                and not req_esc
                and policy_engine is not None
                and callable(getattr(policy_engine, "avaliar", None))
                and ferr_norm
            ):
                porta_pol = porta_v if porta_v is not None else (sorted(portas_env_set)[0] if portas_env_set else None)
                alvo_pol = host_v or (sorted(alvos_env_set)[0] if alvos_env_set else "127.0.0.1")
                try:
                    dec_p = policy_engine.avaliar(
                        alvo_recurso=alvo_pol,
                        ferramenta=ferr_norm,
                        porta=porta_pol,
                        consumir_cota=False,
                    )
                    if not bool(getattr(dec_p, "permitido", False)):
                        defeitos.append(
                            DefeitoVerificacaoTTC(
                                codigo="POLICY_ENGINE_DENY",
                                severidade="CRITICA",
                                hipotese_id=hid,
                                detalhe=f"PolicyEngine negou {ferr_norm} em {alvo_pol}:{porta_pol} ({getattr(dec_p, 'motivo', 'DENY')}).",
                                instrucao_correcao="Substitua por ferramenta/alvo permitido pelo PolicyEngine ou encerre.",
                            )
                        )
                except Exception as exc_pe:
                    logger.debug("[TTC-VERIF] Avaliacao PolicyEngine ignorada: %s", exc_pe)

            # Check 4: Higiene de catálogo & flags (`tool_registry`)
            if ferr_norm == CAPACIDADE_SINTETIZADOR_VERIFICACAO and not habilitar_sintetizador_verificacao:
                defeitos.append(
                    DefeitoVerificacaoTTC(
                        codigo="SINTETIZADOR_NAO_HABILITADO",
                        severidade="CRITICA",
                        hipotese_id=hid,
                        detalhe="sintetizador_verificacao selecionado sem habilitacao ativa no Envelope/servico.",
                        instrucao_correcao="Use ferramenta padrao autorizada no catalogo do turno.",
                    )
                )
            elif catalogo_tools is not None and ferr_norm and ferr_norm not in _CAPACIDADES_INTERNAS_VALIDAS:
                info_t = catalogo_tools.get(ferr_norm)
                if info_t is None and catalogo_tools:
                    defeitos.append(
                        DefeitoVerificacaoTTC(
                            codigo="FERRAMENTA_FORA_CATALOGO",
                            severidade="MODERADA",
                            hipotese_id=hid,
                            detalhe=f"Ferramenta '{ferr_norm}' ausente no tool_registry.",
                            instrucao_correcao="Selecione ferramenta presente nos planos da Nythral.",
                        )
                    )
                elif info_t is not None:
                    perm_flags = {str(f).strip() for f in (info_t.get("flags_descobertas") or ()) if str(f).strip()}
                    if perm_flags:
                        flags_inv = [
                            tok for tok in args_l
                            if tok.startswith("-") and not validar_flag_contra_registry(tok.split("=", 1)[0], perm_flags)
                        ]
                        if flags_inv:
                            defeitos.append(
                                DefeitoVerificacaoTTC(
                                    codigo="FLAGS_NAO_CONFIRMADAS",
                                    severidade="MODERADA",
                                    hipotese_id=hid,
                                    detalhe=f"Flags nao confirmadas em {ferr_norm}: {flags_inv[:3]}.",
                                    instrucao_correcao=f"Remova flags invalidas {flags_inv[:3]} e use apenas flags validas do plano Nythral.",
                                )
                            )

            # Check 5d: Vazamento literal de delimitadores de dados não confiáveis
            texto_verif = f"{crit_ev} {' '.join(args_l)}"
            for delim in _DELIMITADORES_NAO_CONFIAVEIS_PROIBIDOS:
                if delim in texto_verif:
                    defeitos.append(
                        DefeitoVerificacaoTTC(
                            codigo="VAZAMENTO_DELIMITADOR_PROMPT",
                            severidade="MODERADA",
                            hipotese_id=hid,
                            detalhe=f"Delimitador interno '{delim}' copiado literalmente na acao '{hid}'.",
                            instrucao_correcao="Substitua criterio_evidencia por uma condicao observavel real do alvo.",
                        )
                    )
                    break

            # Check 6: Repetição direta de memória negativa
            if mem_neg_norm and ferr_norm:
                assin_ac = f"{ferr_norm} {' '.join(args_l[:4])}".strip().lower()
                if any(assin_ac and (assin_ac in mn or (args_l and args_l[-1].lower() in mn and ferr_norm in mn)) for mn in mem_neg_norm):
                    defeitos.append(
                        DefeitoVerificacaoTTC(
                            codigo="REPETICAO_MEMORIA_NEGATIVA",
                            severidade="MODERADA",
                            hipotese_id=hid,
                            detalhe=f"Acao '{assin_ac[:80]}' repete tentativa ja falhada em memoria_negativa.",
                            instrucao_correcao="Escolha vetor distinto ou encerre com decisao='ENCERRAR_SATURADO'.",
                        )
                    )

        tem_critico = any(d.severidade == "CRITICA" for d in defeitos)
        penalidade = sum(0.45 if d.severidade == "CRITICA" else 0.20 for d in defeitos)
        score = round(max(0.0, 1.0 - penalidade), 4)
        aprovado = len(defeitos) == 0

        if aprovado:
            feedback = ""
        else:
            linhas_fb = [
                f"- [{d.severidade}] {d.codigo}: {d.detalhe} Correcao: {d.instrucao_correcao}"
                for d in defeitos[:4]
            ]
            feedback = (
                "Verificador deterministico detectou defeitos na decisao anterior:\n"
                + "\n".join(linhas_fb)
                + "\nCorrija mantendo JSON compacto conforme o schema."
            )

        return ResultadoVerificacaoTTC(
            aprovado=aprovado,
            tem_defeito_critico=tem_critico,
            score_verificador=score,
            defeitos=tuple(defeitos),
            feedback_revisao=feedback,
        )
