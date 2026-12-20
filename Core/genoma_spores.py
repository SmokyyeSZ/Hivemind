"""
Gerenciador atômico de genomas de Spores em disco (Ciclo 009).

Persiste cada Spore sintetizado em `<repo>/Spores_Genoma/spore_<dna8>.json`
com escrita atômica no próprio diretório de destino (`NamedTemporaryFile` +
`flush` + `os.fsync` + `os.chmod(0o600)` + `os.replace`), respeito estrito a
`umask 0077` (`0o700`/`0o600`), rotação limitada de histórico e zero
literais de `/tmp`.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from Spores.spore_moldes import resolver_peso_chassi

try:
    from Core.logger_operacional import (
        sanitizar_estrutura_operacional,
        sanitizar_texto_operacional,
    )
    from Core.memoria_coletiva import (
        Z_WILSON_95,
        calcular_wilson_lower_bound,
        calcular_wilson_upper_bound,
    )
except ImportError:
    from logger_operacional import (  # type: ignore
        sanitizar_estrutura_operacional,
        sanitizar_texto_operacional,
    )
    from memoria_coletiva import (  # type: ignore
        Z_WILSON_95,
        calcular_wilson_lower_bound,
        calcular_wilson_upper_bound,
    )

logger = logging.getLogger("Hivemind.GenomaSpores")

STATUS_CICLO_VALIDOS = frozenset(
    {"FORJANDO", "EM_CAMPO", "CONCLUIDO", "RECUO", "KILL_SWITCH"}
)
STATUS_CICLO_TERMINAIS = frozenset({"CONCLUIDO", "RECUO", "KILL_SWITCH"})
_MAX_MICRO_DECISOES = 250

LAMBDA_PENALIDADE_RUIDO_GENOMA: float = 0.30
ALPHA_EMA_RUIDO_GENOMA: float = 0.25
LIMIAR_USOS_EXPLORACAO_NOVA_GERACAO: int = 3
ORDEM_PERFIS_OPSEC_GENOMA: Tuple[str, ...] = ("NORMAL", "CAUTELOSO", "FURTIVO", "FANTASMA")
_INDICE_PERFIL_OPSEC: Dict[str, int] = {p: i for i, p in enumerate(ORDEM_PERFIS_OPSEC_GENOMA)}
_RE_ALVO_CONCRETO_ARG = re.compile(
    r"^(?:https?://|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$|localhost(?::\d+)?$|\[?[0-9a-fA-F:]+:[0-9a-fA-F:]+\]?$)",
    re.IGNORECASE,
)


def calcular_fitness_wilson_genoma(
    sucessos_epistemicos: int,
    usos_linhagem: int,
    ruido_medio: float = 0.0,
    z: float = Z_WILSON_95,
) -> float:
    """
    Fitness consolidado da linhagem baseado em Wilson Score Lower Bound (Wilson, 1927)
    ajustado pela penalidade de ruído operacional:
        Fitness(L) = max(0.0, W_LB(s_epi, n_exec) * (1 - 0.30 * ruido_medio))

    Utilizado para ranking consolidado, elitismo de nicho e auditoria (`main.py genoma linhagens`).
    Evita que `1/1` (`0.2065`) domine `18/20` (`0.6990`).
    """
    w_lb = calcular_wilson_lower_bound(sucessos_epistemicos, usos_linhagem, z=z)
    r_clamped = max(0.0, min(1.0, float(ruido_medio or 0.0)))
    return round(max(0.0, w_lb * (1.0 - LAMBDA_PENALIDADE_RUIDO_GENOMA * r_clamped)), 6)


def calcular_score_selecao_ucb_wilson(
    sucessos_epistemicos: int,
    usos_linhagem: int,
    ruido_medio: float = 0.0,
    z: float = Z_WILSON_95,
) -> float:
    """
    Score otimista sob incerteza para seleção de despacho em campo (Auer et al., 2002;
    Wilson, 1927): usa Wilson Score Upper Bound ajustado por ruído:
        Score_Sel(L) = max(0.0, W_UB(s_epi, n_exec) * (1 - 0.30 * ruido_medio))

    Para uma geração recém-mutada `gen+1` (`usos_linhagem = 0`, `ruido_medio = 0.0`),
    `W_UB(0, 0) = 1.0`, impedindo estagnação/cold-start evolutivo; se a mutação falhar
    em campo (`0/3`), `W_UB` cai abaixo da elite comprovada e o despacho retorna à elite.
    """
    w_ub = calcular_wilson_upper_bound(sucessos_epistemicos, usos_linhagem, z=z)
    r_clamped = max(0.0, min(1.0, float(ruido_medio or 0.0)))
    return round(max(0.0, w_ub * (1.0 - LAMBDA_PENALIDADE_RUIDO_GENOMA * r_clamped)), 6)


def _sanitizar_parametros_genericos_ferramenta(args: Sequence[str]) -> Tuple[str, ...]:
    """
    Preserva apenas flags e valores técnicos agnósticos de alvo (Regra 5) nos parâmetros
    herdados pelo genoma, removendo IPs/URLs concretas para garantir transferência limpa.
    """
    limpos: List[str] = []
    for tok in args:
        s = sanitizar_texto_operacional(str(tok or "")).strip()
        if not s:
            continue
        if _RE_ALVO_CONCRETO_ARG.match(s):
            continue
        limpos.append(s[:120])
    return tuple(limpos[:16])


def inferir_nicho_operacional(
    *,
    ferramenta: str = "",
    casta: str = "",
    porta: Optional[int] = None,
    servicos: Sequence[str] = (),
) -> str:
    """Classifica o nicho evolutivo agnóstico de alvo para seleção e mutação de linhagens."""
    f = str(ferramenta or "").strip().lower()
    c = str(casta or "").strip().upper()
    svs = " ".join(str(s).lower() for s in servicos)
    p = int(porta) if (porta is not None and not isinstance(porta, bool)) else None

    if f in ("host_declarativo", "ssh", "ss", "id", "sudo") or c == "SPORE_HOST_LPE" or p == 22 or "ssh" in svs:
        return "host_ssh"
    if (
        f in ("web_sonda", "validador_ofensivo", "curl", "ffuf", "gobuster", "nikto", "whatweb", "wfuzz")
        or c in ("SPORE_WEB_SUPERFICIE", "SPORE_WEB_VALIDACAO")
        or p in (80, 443, 3000, 5000, 8000, 8080, 8443)
        or any(k in svs for k in ("http", "web", "spa", "rest", "graphql"))
    ):
        return "aplicacao_web"
    if f in ("dig", "whois", "openssl") or p in (53, 853) or any(k in svs for k in ("dns", "tls", "ssl")):
        return "dns_tls"
    if f in ("nmap", "tshark", "tcpdump", "nc", "ncat", "masscan", "ping", "traceroute") or c == "SPORE_CLI_RECON":
        return "rede_tcp"
    if f:
        seg = re.sub(r"[^a-z0-9_]+", "_", f).strip("_")[:32]
        return f"ferramenta_{seg}" if seg else "geral"
    return "geral"


@dataclass(frozen=True)
class GenomaOperacionalSpore:
    """
    Genoma Operacional Fenotipicamente Ativo (Onda 3 — Algoritmos Evolutivos, Holland 1975):
    substitui a matriz cosmética `2x4` no Control Plane, governando efetivamente ferramentas,
    parâmetros CLI, cadência OPSEC, anticorpos de flags/rotas, pivotagem e estudo CRAG.
    """

    genoma_id: str
    linhagem_id: str
    geracao: int = 1
    pai_genoma_id: str = ""
    dominio_nicho: str = "geral"
    # Capacidades & ferramentas (Nythral + Voyager)
    skills_voyager_herdadas: Tuple[str, ...] = ()
    ferramentas_habilitadas: Tuple[str, ...] = ()
    parametros_por_ferramenta: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    preferencia_ferramentas: Dict[str, float] = field(default_factory=dict)
    # Cadência & OPSEC (Murphy)
    perfil_opsec: str = "NORMAL"
    delay_entre_acoes_s: float = 0.0
    timeout_ferramenta_s: float = 30.0
    max_tentativas_reparo_cli: int = 3
    limiar_paranoia_recuo: float = 0.70
    # Anticorpos operacionais (tool_learn_memory & memória negativa)
    anticorpos_flags_banidas: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    anticorpos_rotas_refutadas: Tuple[str, ...] = ()
    # Adaptação em campo (pivotagem & estudo CRAG)
    limiar_falhas_pivotagem: int = 2
    acionar_estudo_ao_falhar: bool = True
    aprender_flags_ativo: bool = True
    # Métricas evolutivas (Wilson LB para elitismo + Wilson UB para despacho anti-cold-start)
    usos_linhagem: int = 0
    sucessos_epistemicos: int = 0
    fitness_wilson: float = 0.0
    score_selecao_ucb_wilson: float = 1.0
    ruido_medio: float = 0.0
    mutacoes_aplicadas: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "genoma_id": self.genoma_id,
            "linhagem_id": self.linhagem_id,
            "geracao": int(self.geracao),
            "pai_genoma_id": self.pai_genoma_id,
            "dominio_nicho": self.dominio_nicho,
            "skills_voyager_herdadas": list(self.skills_voyager_herdadas),
            "ferramentas_habilitadas": list(self.ferramentas_habilitadas),
            "parametros_por_ferramenta": {
                str(k): list(v) for k, v in self.parametros_por_ferramenta.items()
            },
            "preferencia_ferramentas": {
                str(k): round(float(v), 4) for k, v in self.preferencia_ferramentas.items()
            },
            "perfil_opsec": self.perfil_opsec,
            "delay_entre_acoes_s": round(float(self.delay_entre_acoes_s), 3),
            "timeout_ferramenta_s": round(float(self.timeout_ferramenta_s), 2),
            "max_tentativas_reparo_cli": int(self.max_tentativas_reparo_cli),
            "limiar_paranoia_recuo": round(float(self.limiar_paranoia_recuo), 3),
            "anticorpos_flags_banidas": {
                str(k): list(v) for k, v in self.anticorpos_flags_banidas.items()
            },
            "anticorpos_rotas_refutadas": list(self.anticorpos_rotas_refutadas),
            "limiar_falhas_pivotagem": int(self.limiar_falhas_pivotagem),
            "acionar_estudo_ao_falhar": bool(self.acionar_estudo_ao_falhar),
            "aprender_flags_ativo": bool(self.aprender_flags_ativo),
            "usos_linhagem": int(self.usos_linhagem),
            "sucessos_epistemicos": int(self.sucessos_epistemicos),
            "fitness_wilson": round(float(self.fitness_wilson), 6),
            "score_selecao_ucb_wilson": round(float(self.score_selecao_ucb_wilson), 6),
            "ruido_medio": round(float(self.ruido_medio), 6),
            "mutacoes_aplicadas": list(self.mutacoes_aplicadas),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "GenomaOperacionalSpore":
        usos = max(0, int(raw.get("usos_linhagem", 0) or 0))
        suc = max(0, min(usos, int(raw.get("sucessos_epistemicos", 0) or 0)))
        ruido = max(0.0, min(1.0, float(raw.get("ruido_medio", 0.0) or 0.0)))
        fit_lb = calcular_fitness_wilson_genoma(suc, usos, ruido)
        sc_ub = calcular_score_selecao_ucb_wilson(suc, usos, ruido)
        perf_raw = str(raw.get("perfil_opsec") or "NORMAL").strip().upper()
        perf = perf_raw if perf_raw in _INDICE_PERFIL_OPSEC else "NORMAL"
        params_map = {
            str(k).strip().lower(): tuple(str(x) for x in (v or ()) if str(x).strip())
            for k, v in (raw.get("parametros_por_ferramenta") or {}).items()
            if str(k).strip()
        }
        anti_map = {
            str(k).strip().lower(): tuple(dict.fromkeys(str(x).strip() for x in (v or ()) if str(x).strip()))
            for k, v in (raw.get("anticorpos_flags_banidas") or {}).items()
            if str(k).strip()
        }
        pref_map = {
            str(k).strip().lower(): max(0.05, min(2.0, float(v)))
            for k, v in (raw.get("preferencia_ferramentas") or {}).items()
            if str(k).strip()
        }
        return cls(
            genoma_id=str(raw.get("genoma_id") or "").strip() or f"gen_{hashlib.sha256(str(time.time_ns()).encode()).hexdigest()[:12]}",
            linhagem_id=str(raw.get("linhagem_id") or "").strip() or "linhagem_geral",
            geracao=max(1, int(raw.get("geracao", 1) or 1)),
            pai_genoma_id=str(raw.get("pai_genoma_id") or "").strip(),
            dominio_nicho=str(raw.get("dominio_nicho") or "geral").strip().lower() or "geral",
            skills_voyager_herdadas=tuple(dict.fromkeys(str(x).strip() for x in (raw.get("skills_voyager_herdadas") or ()) if str(x).strip())),
            ferramentas_habilitadas=tuple(dict.fromkeys(str(x).strip().lower() for x in (raw.get("ferramentas_habilitadas") or ()) if str(x).strip())),
            parametros_por_ferramenta=params_map,
            preferencia_ferramentas=pref_map,
            perfil_opsec=perf,
            delay_entre_acoes_s=max(0.0, min(30.0, float(raw.get("delay_entre_acoes_s", 0.0) or 0.0))),
            timeout_ferramenta_s=max(1.0, min(600.0, float(raw.get("timeout_ferramenta_s", 30.0) or 30.0))),
            max_tentativas_reparo_cli=max(1, min(4, int(raw.get("max_tentativas_reparo_cli", 3) or 3))),
            limiar_paranoia_recuo=max(0.35, min(0.95, float(raw.get("limiar_paranoia_recuo", 0.70) or 0.70))),
            anticorpos_flags_banidas=anti_map,
            anticorpos_rotas_refutadas=tuple(dict.fromkeys(str(x).strip() for x in (raw.get("anticorpos_rotas_refutadas") or ()) if str(x).strip()))[:32],
            limiar_falhas_pivotagem=max(1, min(4, int(raw.get("limiar_falhas_pivotagem", 2) or 2))),
            acionar_estudo_ao_falhar=bool(raw.get("acionar_estudo_ao_falhar", True)),
            aprender_flags_ativo=bool(raw.get("aprender_flags_ativo", True)),
            usos_linhagem=usos,
            sucessos_epistemicos=suc,
            fitness_wilson=fit_lb,
            score_selecao_ucb_wilson=sc_ub,
            ruido_medio=ruido,
            mutacoes_aplicadas=tuple(str(x) for x in (raw.get("mutacoes_aplicadas") or ()) if str(x).strip())[:16],
        )


class MotorEvolutivoGenoma:
    """
    Motor de seleção, herança e mutação dirigida de `GenomaOperacionalSpore` (Onda 3):
    - Ranking consolidado / elitismo / auditoria: **Wilson Lower Bound** ajustado por ruído;
    - Seleção para despacho em campo: **Wilson Upper Bound** ajustado por ruído (com
      prioridade de exploração para gerações recém-mutadas `usos < 3`), prevenindo
      estagnação evolutiva por cold-start (Auer et al., 2002; Wilson, 1927).
    """

    def __init__(
        self,
        *,
        memoria_coletiva: Optional[Any] = None,
        genoma_mgr: Optional["GerenciadorGenomaSpores"] = None,
    ) -> None:
        self.memoria_coletiva = memoria_coletiva
        self.genoma_mgr = genoma_mgr
        self._lock = threading.RLock()
        self._cache_memoria: Dict[str, GenomaOperacionalSpore] = {}

    @staticmethod
    def _gerar_genoma_id(linhagem_id: str, geracao: int, semente: str = "") -> str:
        raw = f"{linhagem_id}|g{geracao}|{semente}|{time.monotonic_ns()}"
        return f"gen_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:14]}"

    def _persistir_linhagem(self, genoma: GenomaOperacionalSpore, *, ativo: bool = True) -> None:
        self._cache_memoria[genoma.genoma_id] = genoma
        if self.memoria_coletiva is not None and callable(
            getattr(self.memoria_coletiva, "salvar_linhagem_genoma", None)
        ):
            self.memoria_coletiva.salvar_linhagem_genoma(
                genoma_id=genoma.genoma_id,
                linhagem_id=genoma.linhagem_id,
                dominio_nicho=genoma.dominio_nicho,
                geracao=genoma.geracao,
                pai_genoma_id=genoma.pai_genoma_id,
                genoma_dict=genoma.to_dict(),
                usos_linhagem=genoma.usos_linhagem,
                sucessos_epistemicos=genoma.sucessos_epistemicos,
                fitness_wilson=genoma.fitness_wilson,
                ruido_medio=genoma.ruido_medio,
                ativo=ativo,
            )

    def listar_linhagens(
        self,
        *,
        dominio_nicho: Optional[str] = None,
        apenas_ativas: bool = True,
        limite: int = 32,
    ) -> List[GenomaOperacionalSpore]:
        """Retorna linhagens ordenadas por fitness consolidado (Wilson Lower Bound)."""
        with self._lock:
            if self.memoria_coletiva is not None and callable(
                getattr(self.memoria_coletiva, "listar_linhagens_genoma", None)
            ):
                brutos = self.memoria_coletiva.listar_linhagens_genoma(
                    dominio_nicho=dominio_nicho,
                    apenas_ativas=apenas_ativas,
                    limite=limite,
                )
                return [GenomaOperacionalSpore.from_dict(b) for b in brutos]
            itens = list(self._cache_memoria.values())
            if dominio_nicho:
                n_norm = str(dominio_nicho).strip().lower()
                itens = [g for g in itens if g.dominio_nicho == n_norm]
            itens.sort(key=lambda g: (-g.fitness_wilson, -g.geracao, g.genoma_id))
            return itens[: max(1, int(limite))]

    def obter_elite_consolidada(self, dominio_nicho: str) -> Optional[GenomaOperacionalSpore]:
        """Retorna a linhagem elite consolidada do nicho segundo Wilson Lower Bound."""
        cands = self.listar_linhagens(dominio_nicho=dominio_nicho, apenas_ativas=True, limite=32)
        if not cands:
            return None
        cands.sort(key=lambda g: (-g.fitness_wilson, -g.sucessos_epistemicos, -g.geracao, g.genoma_id))
        return cands[0]

    def selecionar_linhagem_para_campo(
        self,
        dominio_nicho: str,
    ) -> Optional[GenomaOperacionalSpore]:
        """
        Seleciona a linhagem a ser despachada em campo usando **Wilson Upper Bound**
        ajustado por ruído (Auer et al., 2002; Wilson, 1927), dando chance efetiva a
        gerações recém-mutadas (`gen+1`, `usos < 3`) sem sacrificar convergência para a elite.
        """
        cands = self.listar_linhagens(dominio_nicho=dominio_nicho, apenas_ativas=True, limite=32)
        if not cands:
            return None
        cands.sort(
            key=lambda g: (
                -g.score_selecao_ucb_wilson,
                -(1 if g.usos_linhagem < LIMIAR_USOS_EXPLORACAO_NOVA_GERACAO else 0),
                -g.geracao,
                -g.fitness_wilson,
                g.genoma_id,
            )
        )
        return cands[0]

    def forjar_ou_selecionar_para_campo(
        self,
        *,
        dominio_nicho: str,
        ferramenta_primaria: str,
        ferramentas_candidatas: Sequence[str] = (),
        skills_voyager: Sequence[str] = (),
        perfil_opsec: str = "NORMAL",
        delay_s: float = 0.0,
        timeout_s: float = 30.0,
        anticorpos_flags: Optional[Mapping[str, Sequence[str]]] = None,
        rotas_refutadas: Sequence[str] = (),
        parametros_iniciais: Optional[Mapping[str, Sequence[str]]] = None,
        aprender_flags_ativo: bool = True,
    ) -> GenomaOperacionalSpore:
        """
        Seleciona a melhor linhagem para despacho via Wilson Upper Bound (ou forja Gen 1
        se o nicho for inédito), fundindo pisos OPSEC da Murphy, skills Voyager verificadas
        e anticorpos recém-descobertos em `tool_learn_memory`.
        """
        nicho = str(dominio_nicho or "geral").strip().lower() or "geral"
        ferr_p = str(ferramenta_primaria or "").strip().lower()
        perf_req = str(perfil_opsec or "NORMAL").strip().upper()
        if perf_req not in _INDICE_PERFIL_OPSEC:
            perf_req = "NORMAL"

        with self._lock:
            base = self.selecionar_linhagem_para_campo(nicho)
            if base is None:
                linhagem_id = f"lin_{nicho}_{hashlib.sha256(f'{nicho}:{ferr_p}'.encode()).hexdigest()[:8]}"
                ferrs_ini = tuple(
                    dict.fromkeys(
                        f for f in (ferr_p, *(str(x).strip().lower() for x in ferramentas_candidatas)) if f
                    )
                )
                params_ini = {
                    str(k).strip().lower(): _sanitizar_parametros_genericos_ferramenta(v)
                    for k, v in (parametros_iniciais or {}).items()
                    if str(k).strip()
                }
                anti_ini = {
                    str(k).strip().lower(): tuple(dict.fromkeys(str(f).strip() for f in v if str(f).strip()))
                    for k, v in (anticorpos_flags or {}).items()
                    if str(k).strip()
                }
                pref_ini = {f: (1.0 if i == 0 else max(0.3, 0.85 - 0.1 * i)) for i, f in enumerate(ferrs_ini)}
                base = GenomaOperacionalSpore(
                    genoma_id=self._gerar_genoma_id(linhagem_id, 1, ferr_p),
                    linhagem_id=linhagem_id,
                    geracao=1,
                    pai_genoma_id="",
                    dominio_nicho=nicho,
                    skills_voyager_herdadas=tuple(dict.fromkeys(str(s).strip() for s in skills_voyager if str(s).strip())),
                    ferramentas_habilitadas=ferrs_ini,
                    parametros_por_ferramenta=params_ini,
                    preferencia_ferramentas=pref_ini,
                    perfil_opsec=perf_req,
                    delay_entre_acoes_s=max(0.0, min(30.0, float(delay_s))),
                    timeout_ferramenta_s=max(1.0, min(600.0, float(timeout_s))),
                    anticorpos_flags_banidas=anti_ini,
                    anticorpos_rotas_refutadas=tuple(dict.fromkeys(str(r).strip() for r in rotas_refutadas if str(r).strip()))[:32],
                    aprender_flags_ativo=bool(aprender_flags_ativo),
                    usos_linhagem=0,
                    sucessos_epistemicos=0,
                    fitness_wilson=0.0,
                    score_selecao_ucb_wilson=1.0,
                    ruido_medio=0.0,
                )
                self._persistir_linhagem(base)
                return base

            # Funde contexto vivo da rodada preservando herança e nunca afrouxando piso OPSEC
            ferrs_merged = tuple(
                dict.fromkeys(
                    [f for f in (ferr_p, *base.ferramentas_habilitadas, *(str(x).strip().lower() for x in ferramentas_candidatas)) if f]
                )
            )
            skills_merged = tuple(
                dict.fromkeys(
                    [*base.skills_voyager_herdadas, *(str(s).strip() for s in skills_voyager if str(s).strip())]
                )
            )
            anti_merged: Dict[str, Tuple[str, ...]] = {
                k: tuple(v) for k, v in base.anticorpos_flags_banidas.items()
            }
            for k, v in (anticorpos_flags or {}).items():
                kl = str(k).strip().lower()
                if kl:
                    anti_merged[kl] = tuple(
                        dict.fromkeys([*anti_merged.get(kl, ()), *(str(f).strip() for f in v if str(f).strip())])
                    )
            params_merged: Dict[str, Tuple[str, ...]] = {
                k: tuple(v) for k, v in base.parametros_por_ferramenta.items()
            }
            for k, v in (parametros_iniciais or {}).items():
                kl = str(k).strip().lower()
                if kl and kl not in params_merged:
                    params_merged[kl] = _sanitizar_parametros_genericos_ferramenta(v)

            rotas_merged = tuple(
                dict.fromkeys([*base.anticorpos_rotas_refutadas, *(str(r).strip() for r in rotas_refutadas if str(r).strip())])
            )[:32]
            idx_opsec = max(_INDICE_PERFIL_OPSEC.get(base.perfil_opsec, 0), _INDICE_PERFIL_OPSEC.get(perf_req, 0))
            perfil_eff = ORDEM_PERFIS_OPSEC_GENOMA[idx_opsec]
            delay_eff = max(float(base.delay_entre_acoes_s), max(0.0, min(30.0, float(delay_s))))
            to_eff = min(float(base.timeout_ferramenta_s), max(1.0, min(600.0, float(timeout_s))))

            return replace(
                base,
                skills_voyager_herdadas=skills_merged,
                ferramentas_habilitadas=ferrs_merged,
                parametros_por_ferramenta=params_merged,
                perfil_opsec=perfil_eff,
                delay_entre_acoes_s=round(delay_eff, 3),
                timeout_ferramenta_s=round(to_eff, 2),
                anticorpos_flags_banidas=anti_merged,
                anticorpos_rotas_refutadas=rotas_merged,
                aprender_flags_ativo=bool(base.aprender_flags_ativo and aprender_flags_ativo),
            )

    def registrar_desfecho_e_evoluir(
        self,
        genoma: GenomaOperacionalSpore,
        *,
        ferramenta_executada: str,
        ganho_epistemico_real: bool,
        teve_prova_sha256: bool = False,
        ruido_observado: float = 0.0,
        flags_banidas_aprendidas: Sequence[str] = (),
        args_corrigidos: Sequence[str] = (),
        rotas_refutadas_novas: Sequence[str] = (),
        skill_voyager_promovida: str = "",
        ferramenta_alternativa_sugerida: str = "",
        bloqueado_politica: bool = False,
        mutar_para_proxima_geracao: bool = True,
    ) -> Tuple[GenomaOperacionalSpore, Optional[GenomaOperacionalSpore]]:
        """
        Atualiza fitness empírico (Wilson LB + Wilson UB) da geração executada e, quando
        há evidência acionável (novo anticorpo CLI, pressão OPSEC, nova skill verificada
        ou saturação), sintetiza a geração `gen+1` via mutação dirigida.
        Bloqueios de `PolicyEngine` jamais contaminam fitness ou mutação.
        """
        if bloqueado_politica:
            return genoma, None

        ferr = str(ferramenta_executada or "").strip().lower()
        ruido_obs = max(0.0, min(1.0, float(ruido_observado or 0.0)))

        with self._lock:
            # Recarrega contadores mais recentes do banco para evitar perda sob concorrência
            atual_db = None
            if self.memoria_coletiva is not None and callable(
                getattr(self.memoria_coletiva, "obter_linhagem_genoma", None)
            ):
                raw_db = self.memoria_coletiva.obter_linhagem_genoma(genoma.genoma_id)
                if raw_db is not None:
                    atual_db = GenomaOperacionalSpore.from_dict(raw_db)
            ref = atual_db if atual_db is not None else genoma

            novos_usos = int(ref.usos_linhagem) + 1
            novos_suc = int(ref.sucessos_epistemicos) + (1 if ganho_epistemico_real else 0)
            novo_ruido = (
                ruido_obs
                if ref.usos_linhagem == 0
                else ((1.0 - ALPHA_EMA_RUIDO_GENOMA) * float(ref.ruido_medio) + ALPHA_EMA_RUIDO_GENOMA * ruido_obs)
            )
            novo_ruido = round(max(0.0, min(1.0, novo_ruido)), 6)
            novo_fit_lb = calcular_fitness_wilson_genoma(novos_suc, novos_usos, novo_ruido)
            novo_sc_ub = calcular_score_selecao_ucb_wilson(novos_suc, novos_usos, novo_ruido)

            atualizado = replace(
                ref,
                usos_linhagem=novos_usos,
                sucessos_epistemicos=novos_suc,
                fitness_wilson=novo_fit_lb,
                score_selecao_ucb_wilson=novo_sc_ub,
                ruido_medio=novo_ruido,
            )
            self._persistir_linhagem(atualizado)

            if not mutar_para_proxima_geracao:
                return atualizado, None

            # Avalia mutações dirigidas baseadas estritamente em evidência empírica de campo
            mutacoes: List[str] = []
            anti_novo: Dict[str, Tuple[str, ...]] = {
                k: tuple(v) for k, v in atualizado.anticorpos_flags_banidas.items()
            }
            params_novo: Dict[str, Tuple[str, ...]] = {
                k: tuple(v) for k, v in atualizado.parametros_por_ferramenta.items()
            }
            pref_novo: Dict[str, float] = dict(atualizado.preferencia_ferramentas)
            ferrs_novo = list(atualizado.ferramentas_habilitadas)
            skills_novo = list(atualizado.skills_voyager_herdadas)
            rotas_novo = list(atualizado.anticorpos_rotas_refutadas)
            perfil_novo = atualizado.perfil_opsec
            delay_novo = float(atualizado.delay_entre_acoes_s)
            lim_piv_novo = int(atualizado.limiar_falhas_pivotagem)
            estudo_novo = bool(atualizado.acionar_estudo_ao_falhar)

            # 1) Anticorpos CLI + parâmetros corrigidos em tool_learn_memory
            flags_ban_limpas = [str(f).strip() for f in flags_banidas_aprendidas if str(f).strip()]
            if ferr and flags_ban_limpas:
                anteriores = set(anti_novo.get(ferr, ()))
                novas_flags = [f for f in flags_ban_limpas if f not in anteriores]
                if novas_flags:
                    anti_novo[ferr] = tuple(dict.fromkeys([*anti_novo.get(ferr, ()), *novas_flags]))
                    mutacoes.append(f"anticorpo_cli:{ferr}:{','.join(novas_flags[:4])}")
                    # Remove flags banidas de parametros_por_ferramenta[ferr]
                    if ferr in params_novo:
                        ban_set = set(anti_novo[ferr])
                        params_novo[ferr] = tuple(
                            t for t in params_novo[ferr] if t.split("=", 1)[0] not in ban_set
                        )
            args_corr_gen = _sanitizar_parametros_genericos_ferramenta(args_corrigidos)
            if ferr and args_corr_gen:
                ban_set_f = set(anti_novo.get(ferr, ()))
                args_corr_filtrados = tuple(
                    t for t in args_corr_gen if t.split("=", 1)[0] not in ban_set_f
                )
                if args_corr_filtrados and params_novo.get(ferr) != args_corr_filtrados:
                    params_novo[ferr] = args_corr_filtrados
                    mutacoes.append(f"parametros_corrigidos:{ferr}")

            # 2) Novas rotas refutadas
            rotas_novas_limpas = [str(r).strip() for r in rotas_refutadas_novas if str(r).strip() and str(r).strip() not in rotas_novo]
            if rotas_novas_limpas:
                rotas_novo.extend(rotas_novas_limpas[:8])
                rotas_novo = rotas_novo[-32:]
                mutacoes.append(f"rotas_refutadas:+{len(rotas_novas_limpas)}")

            # 3) Pressão OPSEC real (ruído/WAF/429/403)
            if ruido_obs >= 0.45:
                idx_p = _INDICE_PERFIL_OPSEC.get(perfil_novo, 0)
                if idx_p < len(ORDEM_PERFIS_OPSEC_GENOMA) - 1:
                    perfil_novo = ORDEM_PERFIS_OPSEC_GENOMA[idx_p + 1]
                delay_novo = round(min(15.0, max(delay_novo * 1.5, delay_novo + 0.5)), 3)
                lim_piv_novo = max(1, lim_piv_novo - 1)
                mutacoes.append(f"opsec_endurecido:{perfil_novo}:d={delay_novo}s")

            # 4) Prova SHA-256 confirmada -> herança elitista de skill Voyager
            sk_prom = str(skill_voyager_promovida or "").strip()
            if teve_prova_sha256 and sk_prom and sk_prom not in skills_novo:
                skills_novo.append(sk_prom)
                if ferr:
                    pref_novo[ferr] = round(min(2.0, float(pref_novo.get(ferr, 1.0)) * 1.15), 4)
                mutacoes.append(f"heranca_skill_voyager:{sk_prom[:48]}")

            # 5) Saturação / ausência de ganho epistêmico -> rotação de preferência + estudo CRAG
            if not ganho_epistemico_real:
                if ferr:
                    pref_novo[ferr] = round(max(0.10, float(pref_novo.get(ferr, 1.0)) * 0.80), 4)
                alt_f = str(ferramenta_alternativa_sugerida or "").strip().lower()
                if alt_f and alt_f != ferr:
                    if alt_f not in ferrs_novo:
                        ferrs_novo.append(alt_f)
                    pref_novo[alt_f] = round(min(2.0, max(float(pref_novo.get(alt_f, 0.85)), 1.05)), 4)
                    mutacoes.append(f"pivot_preferencia:{ferr}->{alt_f}")
                estudo_novo = True
                if not mutacoes:
                    mutacoes.append(f"recalibracao_sem_ganho:{ferr or 'nicho'}")

            if not mutacoes:
                return atualizado, None

            nova_ger = int(atualizado.geracao) + 1
            filho = GenomaOperacionalSpore(
                genoma_id=self._gerar_genoma_id(atualizado.linhagem_id, nova_ger, ";".join(mutacoes)),
                linhagem_id=atualizado.linhagem_id,
                geracao=nova_ger,
                pai_genoma_id=atualizado.genoma_id,
                dominio_nicho=atualizado.dominio_nicho,
                skills_voyager_herdadas=tuple(dict.fromkeys(skills_novo)),
                ferramentas_habilitadas=tuple(dict.fromkeys(ferrs_novo)),
                parametros_por_ferramenta=params_novo,
                preferencia_ferramentas=pref_novo,
                perfil_opsec=perfil_novo,
                delay_entre_acoes_s=delay_novo,
                timeout_ferramenta_s=atualizado.timeout_ferramenta_s,
                max_tentativas_reparo_cli=atualizado.max_tentativas_reparo_cli,
                limiar_paranoia_recuo=atualizado.limiar_paranoia_recuo,
                anticorpos_flags_banidas=anti_novo,
                anticorpos_rotas_refutadas=tuple(rotas_novo),
                limiar_falhas_pivotagem=lim_piv_novo,
                acionar_estudo_ao_falhar=estudo_novo,
                aprender_flags_ativo=atualizado.aprender_flags_ativo,
                # Geração filha nasce com n=0 -> Wilson LB=0.0, Wilson UB=1.0 (selecionável para teste em campo!)
                usos_linhagem=0,
                sucessos_epistemicos=0,
                fitness_wilson=0.0,
                score_selecao_ucb_wilson=1.0,
                ruido_medio=0.0,
                mutacoes_aplicadas=tuple(mutacoes[:12]),
            )
            self._persistir_linhagem(filho)
            return atualizado, filho


def _agora_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sanitizar_dna(dna: str) -> str:
    limpo = "".join(ch for ch in str(dna or "").strip() if ch.isalnum() or ch in ("-", "_"))
    if not limpo:
        raise ValueError("DNA do Spore inválido ou vazio para persistência em disco.")
    return limpo


def _validar_float_finito(valor: Any, nome: str = "valor") -> float:
    num = float(valor)
    if not math.isfinite(num):
        raise ValueError(f"Valor numérico não finito para {nome}: {valor!r}")
    return num


def _serializar_estado_cognitivo(estado_cognitivo: Any) -> Dict[str, float]:
    if estado_cognitivo is None:
        return {
            "energia": 1.0,
            "paranoia": 0.10,
            "confianca": 0.50,
            "ruido": 0.0,
        }
    if hasattr(estado_cognitivo, "to_dict") and callable(estado_cognitivo.to_dict):
        bruto = dict(estado_cognitivo.to_dict())
        return {
            "energia": round(_validar_float_finito(bruto.get("energia", 1.0), "estado.energia"), 4),
            "paranoia": round(_validar_float_finito(bruto.get("paranoia", 0.10), "estado.paranoia"), 4),
            "confianca": round(_validar_float_finito(bruto.get("confianca", 0.50), "estado.confianca"), 4),
            "ruido": round(_validar_float_finito(bruto.get("ruido", 0.0), "estado.ruido"), 4),
        }
    if isinstance(estado_cognitivo, Mapping):
        return {
            "energia": round(_validar_float_finito(estado_cognitivo.get("energia", 1.0), "estado.energia"), 4),
            "paranoia": round(_validar_float_finito(estado_cognitivo.get("paranoia", 0.10), "estado.paranoia"), 4),
            "confianca": round(_validar_float_finito(estado_cognitivo.get("confianca", 0.50), "estado.confianca"), 4),
            "ruido": round(_validar_float_finito(estado_cognitivo.get("ruido", 0.0), "estado.ruido"), 4),
        }
    return {
        "energia": round(_validar_float_finito(getattr(estado_cognitivo, "energia", 1.0), "estado.energia"), 4),
        "paranoia": round(_validar_float_finito(getattr(estado_cognitivo, "paranoia", 0.10), "estado.paranoia"), 4),
        "confianca": round(_validar_float_finito(getattr(estado_cognitivo, "confianca", 0.50), "estado.confianca"), 4),
        "ruido": round(_validar_float_finito(getattr(estado_cognitivo, "ruido", 0.0), "estado.ruido"), 4),
    }


def _serializar_matriz_pesos(
    matriz: Optional[Sequence[Sequence[float]]],
) -> Optional[List[List[float]]]:
    if matriz is None:
        return None
    return [
        [round(_validar_float_finito(w, "pesos_neurais"), 6) for w in linha]
        for linha in matriz
    ]


class GerenciadorGenomaSpores:
    """Controla ciclo de vida e persistência atômica dos genomas em disco."""

    def __init__(
        self,
        diretorio_base: Optional[Union[str, Path]] = None,
        max_arquivos_historico: int = 200,
    ) -> None:
        if diretorio_base is None:
            raiz_repo = Path(__file__).resolve().parent.parent
            self.diretorio_base: Path = (raiz_repo / "Spores_Genoma").resolve()
        else:
            self.diretorio_base = Path(diretorio_base).resolve()

        self.max_arquivos_historico: int = max(1, int(max_arquivos_historico))
        self._lock = threading.RLock()
        self._garantir_diretorio_seguro(self.diretorio_base)

    @staticmethod
    def _garantir_diretorio_seguro(diretorio: Path) -> None:
        diretorio.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(diretorio, 0o700)

    def _garantir_dentro_base(self, caminho: Path) -> Path:
        base = self.diretorio_base.resolve()
        resolved = caminho.resolve()
        try:
            resolved.relative_to(base)
        except ValueError as exc:
            raise ValueError(
                f"Caminho de genoma fora do diretório base permitido ({base}): {caminho}"
            ) from exc
        if resolved == base:
            raise ValueError(
                f"Caminho de genoma inválido (aponta para o diretório base): {caminho}"
            )
        return resolved

    def _resolver_caminho(self, caminho_ou_dna: Union[str, Path]) -> Path:
        base = self.diretorio_base.resolve()
        if isinstance(caminho_ou_dna, Path):
            if not str(caminho_ou_dna).strip():
                raise ValueError("Caminho de genoma vazio.")
            cand = (
                caminho_ou_dna
                if caminho_ou_dna.is_absolute()
                else (base / caminho_ou_dna)
            )
            return self._garantir_dentro_base(cand)

        bruto = str(caminho_ou_dna or "").strip()
        if not bruto:
            raise ValueError("Identificador ou caminho de genoma vazio.")

        if "/" in bruto or "\\" in bruto:
            cand = Path(bruto.replace("\\", "/"))
            alvo = cand if cand.is_absolute() else (base / cand)
            return self._garantir_dentro_base(alvo)

        if bruto.startswith("spore_") and bruto.endswith(".json"):
            nome_seguro = Path(bruto).name
            return self._garantir_dentro_base(base / nome_seguro)

        dna_curto = _sanitizar_dna(bruto)[:8]
        return self._garantir_dentro_base(base / f"spore_{dna_curto}.json")

    def _gravar_json_atomico(self, destino: Path, payload: Mapping[str, Any]) -> Path:
        destino = self._garantir_dentro_base(destino)
        self._garantir_diretorio_seguro(destino.parent)
        dados_bytes = (
            json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        ).encode("utf-8")
        tmp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                prefix=f".{destino.stem}_",
                suffix=".tmp",
                dir=str(destino.parent),
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                tmp_file.write(dados_bytes)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())

            if os.name == "posix":
                os.chmod(tmp_path, 0o600)

            ultimo_erro: Optional[OSError] = None
            for tentativa in range(5):
                try:
                    os.replace(tmp_path, destino)
                    ultimo_erro = None
                    break
                except PermissionError as exc:
                    ultimo_erro = exc
                    if os.name != "nt" or tentativa == 4:
                        raise
                    time.sleep(0.01 * (tentativa + 1))

            if ultimo_erro is not None:
                raise ultimo_erro

            if os.name == "posix":
                os.chmod(destino, 0o600)
            return destino
        except Exception:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError as exc_unlink:
                    logger.debug(
                        "Falha ao remover temporário de genoma %s: %s",
                        tmp_path,
                        exc_unlink,
                    )
            raise

    def _rotacionar_historico_se_necessario(
        self, protegido: Optional[Path] = None
    ) -> int:
        arquivos = [
            p
            for p in self.diretorio_base.glob("spore_*.json")
            if p.is_file() and not p.name.startswith(".")
        ]
        excesso = len(arquivos) - self.max_arquivos_historico
        if excesso <= 0:
            return 0

        prot_resolved = protegido.resolve() if protegido is not None else None
        candidatos: List[tuple[int, str, Path]] = []
        removidos = 0
        for arq in arquivos:
            if prot_resolved is not None and arq.resolve() == prot_resolved:
                continue
            try:
                st = arq.stat()
                with open(arq, "r", encoding="utf-8") as f:
                    dados = json.load(f)
                if not isinstance(dados, dict):
                    raise ValueError(f"Genoma não é um objeto JSON em {arq}")
                status = str(dados.get("status_ciclo", "")).upper()
                if status in STATUS_CICLO_TERMINAIS:
                    candidatos.append((st.st_mtime_ns, arq.name, arq))
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                logger.warning(
                    "Genoma corrompido detectado na rotação (%s); removendo: %s",
                    arq,
                    exc,
                )
                try:
                    arq.unlink(missing_ok=True)
                    removidos += 1
                except OSError as exc_corrompido:
                    logger.warning(
                        "Falha ao remover genoma corrompido %s: %s",
                        arq,
                        exc_corrompido,
                    )

        candidatos.sort(key=lambda item: (item[0], item[1]))
        for _, _, arq_antigo in candidatos:
            if removidos >= excesso:
                break
            try:
                arq_antigo.unlink(missing_ok=True)
                removidos += 1
            except OSError as exc_del:
                logger.debug(
                    "Falha ao rotacionar genoma antigo %s: %s", arq_antigo, exc_del
                )
        return removidos

    def forjar_arquivo_genoma(
        self,
        dna: str,
        geracao: int = 1,
        casta: str = "batedor",
        peso_chassi: Optional[str] = None,
        postura: str = "RED",
        alvo: str = "",
        missao: str = "",
        pesos_neurais: Optional[Sequence[Sequence[float]]] = None,
        epigenetica: Optional[Mapping[str, float]] = None,
        estado_cognitivo: Any = None,
        status_ciclo: str = "FORJANDO",
        genoma_operacional: Optional[Mapping[str, Any]] = None,
    ) -> Path:
        status_eff = str(status_ciclo or "FORJANDO").strip().upper()
        if status_eff not in STATUS_CICLO_VALIDOS:
            raise ValueError(f"status_ciclo inválido: {status_ciclo!r}")

        dna_limpo = _sanitizar_dna(dna)
        dna_curto = dna_limpo[:8]
        peso_eff = resolver_peso_chassi(peso_chassi or casta)
        postura_eff = str(postura or "RED").strip().upper() or "RED"
        agora = _agora_utc_iso()

        with self._lock:
            destino = self._garantir_dentro_base(
                self.diretorio_base / f"spore_{dna_curto}.json"
            )
            payload: Dict[str, Any] = {
                "dna": str(dna),
                "dna_curto": dna_curto,
                "geracao": int(geracao),
                "casta": str(casta),
                "peso_chassi": peso_eff,
                "postura": postura_eff,
                "alvo": str(alvo or ""),
                "missao": str(missao or ""),
                "pesos_neurais": _serializar_matriz_pesos(pesos_neurais) or [],
                "anticorpos_epigeneticos": {
                    str(k): _validar_float_finito(v, f"epigenetica[{k!r}]")
                    for k, v in (epigenetica or {}).items()
                },
                "estado_cognitivo": _serializar_estado_cognitivo(estado_cognitivo),
                "status_ciclo": status_eff,
                "caminho_arquivo": str(destino),
                "criado_em_utc": agora,
                "atualizado_em_utc": agora,
                "recompensa_final": None,
                "delta_sinaptico": None,
                "resumo_final": None,
                "historico_micro_decisoes": [],
                "metadados": {},
            }
            if genoma_operacional is not None:
                payload["genoma_operacional"] = sanitizar_estrutura_operacional(
                    dict(genoma_operacional)
                )
            self._gravar_json_atomico(destino, payload)
            self._rotacionar_historico_se_necessario(protegido=destino)
            return destino

    def carregar_genoma(self, caminho_ou_dna: Union[str, Path]) -> Dict[str, Any]:
        with self._lock:
            destino = self._resolver_caminho(caminho_ou_dna)
            with open(destino, "r", encoding="utf-8") as f:
                dados = json.load(f)
            if not isinstance(dados, dict):
                raise ValueError(f"Conteúdo de genoma inválido em {destino}")
            return dict(dados)

    def atualizar_genoma_vivo(
        self,
        caminho_ou_dna: Union[str, Path],
        *,
        status_ciclo: str,
        estado_cognitivo: Any,
        micro_decisao: Optional[Mapping[str, Any]] = None,
        metadados: Optional[Mapping[str, Any]] = None,
        pesos_neurais: Optional[Sequence[Sequence[float]]] = None,
    ) -> Path:
        status_eff = str(status_ciclo or "").strip().upper()
        if status_eff not in STATUS_CICLO_VALIDOS:
            raise ValueError(f"status_ciclo inválido: {status_ciclo!r}")

        with self._lock:
            destino = self._resolver_caminho(caminho_ou_dna)
            payload = self.carregar_genoma(destino)
            payload["status_ciclo"] = status_eff
            payload["estado_cognitivo"] = _serializar_estado_cognitivo(estado_cognitivo)
            payload["atualizado_em_utc"] = _agora_utc_iso()
            if pesos_neurais is not None:
                payload["pesos_neurais"] = _serializar_matriz_pesos(pesos_neurais) or []
            if micro_decisao is not None:
                historico = list(payload.get("historico_micro_decisoes") or [])
                historico.append(dict(micro_decisao))
                payload["historico_micro_decisoes"] = historico[-_MAX_MICRO_DECISOES:]
            if metadados:
                meta_atual = dict(payload.get("metadados") or {})
                meta_atual.update(dict(metadados))
                payload["metadados"] = meta_atual
            return self._gravar_json_atomico(destino, payload)

    def finalizar_genoma(
        self,
        caminho_ou_dna: Union[str, Path],
        *,
        status_ciclo: str,
        estado_cognitivo: Any,
        recompensa: float,
        delta_sinaptico: Optional[Sequence[Sequence[float]]] = None,
        resumo: Optional[str] = None,
        pesos_neurais: Optional[Sequence[Sequence[float]]] = None,
        genoma_operacional: Optional[Mapping[str, Any]] = None,
    ) -> Path:
        status_eff = str(status_ciclo or "").strip().upper()
        if status_eff not in STATUS_CICLO_VALIDOS:
            raise ValueError(f"status_ciclo inválido: {status_ciclo!r}")

        with self._lock:
            destino = self._resolver_caminho(caminho_ou_dna)
            payload = self.carregar_genoma(destino)
            payload["status_ciclo"] = status_eff
            payload["estado_cognitivo"] = _serializar_estado_cognitivo(estado_cognitivo)
            payload["recompensa_final"] = round(
                _validar_float_finito(recompensa, "recompensa"), 4
            )
            payload["atualizado_em_utc"] = _agora_utc_iso()
            if delta_sinaptico is not None:
                payload["delta_sinaptico"] = _serializar_matriz_pesos(delta_sinaptico)
            if resumo is not None:
                payload["resumo_final"] = str(resumo)
            if pesos_neurais is not None:
                payload["pesos_neurais"] = _serializar_matriz_pesos(pesos_neurais) or []
            if genoma_operacional is not None:
                payload["genoma_operacional"] = sanitizar_estrutura_operacional(
                    dict(genoma_operacional)
                )
            self._gravar_json_atomico(destino, payload)
            self._rotacionar_historico_se_necessario(protegido=destino)
            return destino

    def listar_genomas(self, apenas_ativos: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            arquivos = [
                p
                for p in self.diretorio_base.glob("spore_*.json")
                if p.is_file() and not p.name.startswith(".")
            ]
            arquivos.sort(key=lambda p: p.stat().st_mtime_ns, reverse=True)
            resultado: List[Dict[str, Any]] = []
            for arq in arquivos:
                try:
                    with open(arq, "r", encoding="utf-8") as f:
                        dados = json.load(f)
                    if not isinstance(dados, dict):
                        continue
                    status = str(dados.get("status_ciclo", "")).upper()
                    if apenas_ativos and status in STATUS_CICLO_TERMINAIS:
                        continue
                    resultado.append(dados)
                except (OSError, json.JSONDecodeError, ValueError) as exc:
                    logger.debug("Falha ao listar genoma %s: %s", arq, exc)
            return resultado
