"""
Nythral ML — Motor Online Especialista em Ferramentas & Receitas de Argumentos.

Implementa Contextual Multi-Armed Bandit (LinUCB) com atualização exata de
Sherman-Morrison O(d^2) em Python puro, persistência transacional em SQLite WAL,
memória empírica de penalidade de flags e promoção dinâmica de receitas descobertas
com teto rígido de 10 receitas ativas por ferramenta (arquivando automaticamente as
de menor recompensa para evitar fragmentação do LinUCB).

Conformidade:
- 100% agnóstico a ferramentas novas cadastradas no ToolRegistry;
- Zero mocks, zero dependências externas obrigatórias (PEP 668 Windows/Linux);
- Latência de seleção/atualização < 1 ms na CPU;
- Complementa a MotherMind (LLM ativo obrigatório) sem jamais substituir o LLM.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

logger = logging.getLogger("Hivemind.NythralML")

DIM_CONTEXTO_NYTHRAL: int = 10
# Onda 2 (Opção B): tetos fixos artificiais (10 / 3) removidos em favor da poda por
# dominância estatística de Wilson (Even-Dar et al., 2006 / Wilson, 1927):
# arquiva-se `a` somente quando `usos >= 5` e `p_UB(a) < p_LB(a*)`.
MAX_RECEITAS_ATIVAS_POR_FERRAMENTA: Optional[int] = None
MAX_RECEITAS_AUTO_ATIVAS_POR_FERRAMENTA: Optional[int] = None
MIN_AMOSTRAS_DOMINANCIA_WILSON: int = 5
Z_WILSON_DOMINANCIA: float = 1.96
AMOSTRAS_MIN_PRIOR_NYTHRAL: float = 5.0
PRIOR_RECOMPENSA_SEED_NYTHRAL: float = 0.30
PRIOR_RECOMPENSA_AUTO_NYTHRAL: float = 0.15
TIMEOUT_TETO_AUTO_PADRAO_S: float = 35.0
TIMEOUT_TETO_AUTO_FULLSCAN_S: float = 65.0
ALPHA_LINUCB_PADRAO: float = 0.35
BONUS_NOVIDADE_SONDA_NYTHRAL: float = 0.25
LAMBDA_OPSEC_SONDA_PADRAO: float = 0.35
FATOR_DECAIMENTO_NOVIDADE_ERRO_ESQUEMA: float = 0.50
PENALIDADE_UNITARIA_ERRO_ESQUEMA_SONDA: float = 0.12
PENALIDADE_MAX_ERRO_ESQUEMA_SONDA: float = 0.45
_FLAGS_BASE_NAO_PENALIZAR_TIMEOUT = frozenset({"-sT", "-Pn", "-n", "-v", "-i", "-sS"})
_FLAGS_BASE_NAO_PENALIZAR_COLATERAL = frozenset({"-sT", "-Pn", "-T4", "-T3", "-sS"})

_RE_IPV4_LIT = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?$")
_RE_URL_LIT = re.compile(r"^https?://", re.IGNORECASE)


@dataclass(frozen=True)
class ContextoFerramentaML:
    """Vetor contextual normalizado x in R^10 para seleção de receita no Nythral ML."""

    alvo_local: float = 0.0
    alvo_remoto_priv: float = 0.0
    rtt_alto: float = 0.0
    fw_filtrado: float = 0.0
    tem_http: float = 0.0
    tem_ssh: float = 0.0
    eh_root: float = 0.0
    paranoia: float = 0.0
    postura_red: float = 1.0
    tem_wordlist: bool = True
    caminho_wordlist: str = ""
    rate_limit_policy: int = 0
    timeout_max_policy: float = 0.0
    portas_conhecidas: int = 0
    porta_http_alvo: Optional[int] = None
    esquema_http_alvo: str = "http"
    acesso_interno_disponivel: bool = False
    portas_abertas_alvo: Tuple[int, ...] = ()
    portas_pendentes_enum: Tuple[int, ...] = ()

    def como_vetor(self) -> List[float]:
        return [
            1.0,
            max(0.0, min(1.0, float(self.alvo_local))),
            max(0.0, min(1.0, float(self.alvo_remoto_priv))),
            max(0.0, min(1.0, float(self.rtt_alto))),
            max(0.0, min(1.0, float(self.fw_filtrado))),
            max(0.0, min(1.0, float(self.tem_http))),
            max(0.0, min(1.0, float(self.tem_ssh))),
            max(0.0, min(1.0, float(self.eh_root))),
            max(0.0, min(1.0, float(self.paranoia))),
            max(0.0, min(1.0, float(self.postura_red))),
        ]

    def tag_contexto(self) -> str:
        partes: List[str] = []
        if self.eh_root >= 0.5:
            partes.append("root")
        else:
            partes.append("nonroot")
        if self.fw_filtrado >= 0.5:
            partes.append("fw")
        if self.alvo_local >= 0.5:
            partes.append("local")
        return "|".join(partes)


@dataclass
class ReceitaFerramentaML:
    """Braço contextual LinUCB representando uma receita parametrizada de ferramenta."""

    receita_id: str
    ferramenta: str
    args_template: Tuple[str, ...]
    timeout_sugerido_s: float
    prerequisitos: Tuple[str, ...]
    A_inv: List[List[float]]
    b_vec: List[float]
    usos: int = 0
    sucessos: int = 0
    yield_medio: float = 0.0
    latencia_media_ms: float = 0.0
    recompensa_media: float = 0.0
    ativa: bool = True
    origem: str = "seed"
    atualizado_em: str = ""

    @property
    def wilson_lower_bound(self) -> float:
        return calcular_wilson_nythral_lb(self.sucessos, self.usos, z=Z_WILSON_DOMINANCIA)

    @property
    def wilson_upper_bound(self) -> float:
        return calcular_wilson_nythral_ub(self.sucessos, self.usos, z=Z_WILSON_DOMINANCIA)

    @property
    def taxa_sucesso_bruta(self) -> float:
        return (self.sucessos / self.usos) if self.usos > 0 else 0.5

    @property
    def taxa_sucesso(self) -> float:
        """
        Estimativa conservadora de confiabilidade via Wilson Score Lower Bound (Wilson, 1927)
        para eliminar viés de pequenas amostras (1/1 -> 0.2065 vs 19/20 -> 0.7639).
        """
        if self.usos <= 0:
            return 0.5
        return self.wilson_lower_bound

    @property
    def recompensa_suavizada(self) -> float:
        return calcular_recompensa_suavizada(self.recompensa_media, self.usos, self.origem)

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "receita_id": self.receita_id,
            "ferramenta": self.ferramenta,
            "args_template": list(self.args_template),
            "timeout_sugerido_s": round(float(self.timeout_sugerido_s), 2),
            "prerequisitos": list(self.prerequisitos),
            "usos": int(self.usos),
            "sucessos": int(self.sucessos),
            "taxa_sucesso": round(self.taxa_sucesso, 4),
            "taxa_sucesso_bruta": round(self.taxa_sucesso_bruta, 4),
            "wilson_lower_bound": round(self.wilson_lower_bound, 4),
            "wilson_upper_bound": round(self.wilson_upper_bound, 4),
            "yield_medio": round(float(self.yield_medio), 4),
            "latencia_media_ms": round(float(self.latencia_media_ms), 2),
            "recompensa_media": round(float(self.recompensa_media), 4),
            "recompensa_suavizada": round(self.recompensa_suavizada, 4),
            "ativa": bool(self.ativa),
            "origem": self.origem,
            "atualizado_em": self.atualizado_em,
        }


@dataclass(frozen=True)
class RecomendacaoFerramentaNythral:
    """Recomendação contextual selecionada pelo Nythral ML para uma ferramenta."""

    ferramenta: str
    receita_id: str
    args_resolvidos: Tuple[str, ...]
    timeout_sugerido_s: float
    score_ucb: float
    taxa_sucesso: float
    yield_medio: float
    usos: int
    penalidade_flags: float
    motivo: str
    incerteza_ucb_norm: float = 0.0
    wilson_largura: float = 1.0


def normalizar_assinatura_estrutural_sonda(assinatura: Any) -> Tuple[str, Dict[str, Any]]:
    """
    Normaliza uma assinatura estrutural agnóstica de alvo (ADR-037 / ADR-039 / Regra 5):
    `(metodo, eh_multistep, usa_response_diff, usa_extracao_var, tipo_criterio, classe_rota, usa_autenticacao)`.
    Retorna `(assinatura_chave, campos_dict)`.
    """
    metodo = "GET"
    eh_multistep = False
    usa_response_diff = False
    usa_extracao_var = False
    tipo_criterio = "status_only"
    classe_rota = "colecao_ou_raiz"
    usa_autenticacao = False

    if hasattr(assinatura, "como_tupla") and callable(assinatura.como_tupla):
        assinatura = assinatura.como_tupla()

    if isinstance(assinatura, str):
        partes = [p.strip() for p in assinatura.split("|") if p.strip()]
        if partes:
            metodo = partes[0].upper()
        for tok in partes[1:]:
            if tok.startswith("ms="):
                eh_multistep = tok[3:] in ("1", "true", "True")
            elif tok.startswith("diff="):
                usa_response_diff = tok[5:] in ("1", "true", "True")
            elif tok.startswith("ext="):
                usa_extracao_var = tok[4:] in ("1", "true", "True")
            elif tok.startswith("crit="):
                tipo_criterio = tok[5:].strip().lower() or "status_only"
            elif tok.startswith("rota="):
                classe_rota = tok[5:].strip().lower() or "colecao_ou_raiz"
            elif tok.startswith("auth="):
                usa_autenticacao = tok[5:] in ("1", "true", "True")
    elif isinstance(assinatura, Mapping):
        metodo = str(assinatura.get("metodo", "GET") or "GET").strip().upper()
        eh_multistep = bool(assinatura.get("eh_multistep", False))
        usa_response_diff = bool(assinatura.get("usa_response_diff", False))
        usa_extracao_var = bool(assinatura.get("usa_extracao_var", False))
        tipo_criterio = str(assinatura.get("tipo_criterio", "status_only") or "status_only").strip().lower()
        classe_rota = str(assinatura.get("classe_rota", "colecao_ou_raiz") or "colecao_ou_raiz").strip().lower()
        usa_autenticacao = bool(assinatura.get("usa_autenticacao", False))
    elif isinstance(assinatura, (tuple, list)) and len(assinatura) >= 6:
        metodo = str(assinatura[0] or "GET").strip().upper()
        eh_multistep = bool(assinatura[1])
        usa_response_diff = bool(assinatura[2])
        usa_extracao_var = bool(assinatura[3])
        tipo_criterio = str(assinatura[4] or "status_only").strip().lower()
        classe_rota = str(assinatura[5] or "colecao_ou_raiz").strip().lower()
        usa_autenticacao = bool(assinatura[6]) if len(assinatura) >= 7 else False

    if metodo not in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "HOST"):
        metodo = "GET"
    tipo_criterio = re.sub(r"[^a-z0-9_+-]+", "_", tipo_criterio).strip("_")[:40] or "status_only"
    classe_rota = re.sub(r"[^a-z0-9_+-]+", "_", classe_rota).strip("_")[:40] or "colecao_ou_raiz"
    chave = (
        f"{metodo}|ms={1 if eh_multistep else 0}|diff={1 if usa_response_diff else 0}"
        f"|ext={1 if usa_extracao_var else 0}|crit={tipo_criterio}|rota={classe_rota}"
    )
    if usa_autenticacao:
        chave = f"{chave}|auth=1"
    campos = {
        "metodo": metodo,
        "eh_multistep": eh_multistep,
        "usa_response_diff": usa_response_diff,
        "usa_extracao_var": usa_extracao_var,
        "tipo_criterio": tipo_criterio,
        "classe_rota": classe_rota,
        "usa_autenticacao": usa_autenticacao,
    }
    return chave, campos


def _identidade(d: int, escala: float = 1.0) -> List[List[float]]:
    return [[escala if i == j else 0.0 for j in range(d)] for i in range(d)]


def _matvec(M: Sequence[Sequence[float]], x: Sequence[float]) -> List[float]:
    return [sum(linha[j] * x[j] for j in range(len(x))) for linha in M]


def _dot(a: Sequence[float], b: Sequence[float]) -> float:
    return sum(a[i] * b[i] for i in range(len(a)))


def calcular_wilson_nythral_lb(
    sucessos: int,
    usos: int,
    z: float = Z_WILSON_DOMINANCIA,
) -> float:
    """Limite inferior do intervalo de Wilson (1927) em [0, 1]."""
    n = max(0, int(usos))
    if n == 0:
        return 0.0
    k = max(0, min(n, int(sucessos)))
    p = float(k) / float(n)
    zf = max(0.0, float(z))
    z2 = zf * zf
    nf = float(n)
    denom = 1.0 + z2 / nf
    centro = p + z2 / (2.0 * nf)
    margem = zf * math.sqrt(max(0.0, (p * (1.0 - p) + z2 / (4.0 * nf)) / nf))
    return round(max(0.0, min(1.0, (centro - margem) / denom)), 6)


def calcular_wilson_nythral_ub(
    sucessos: int,
    usos: int,
    z: float = Z_WILSON_DOMINANCIA,
) -> float:
    """Limite superior do intervalo de Wilson (1927) em [0, 1]."""
    n = max(0, int(usos))
    if n == 0:
        return 1.0
    k = max(0, min(n, int(sucessos)))
    p = float(k) / float(n)
    zf = max(0.0, float(z))
    z2 = zf * zf
    nf = float(n)
    denom = 1.0 + z2 / nf
    centro = p + z2 / (2.0 * nf)
    margem = zf * math.sqrt(max(0.0, (p * (1.0 - p) + z2 / (4.0 * nf)) / nf))
    return round(max(0.0, min(1.0, (centro + margem) / denom)), 6)


def calcular_recompensa_suavizada(
    recompensa_media: float,
    usos: int,
    origem: str = "seed",
) -> float:
    """
    Suavização Bayesiana empírica para evitar que receitas `auto_*` com 1-2 usos
    superem receitas consolidadas no ranking.
    """
    u = max(0, int(usos))
    prior_r = PRIOR_RECOMPENSA_SEED_NYTHRAL if str(origem or "").lower() == "seed" else PRIOR_RECOMPENSA_AUTO_NYTHRAL
    return round(
        (float(u) * float(recompensa_media) + AMOSTRAS_MIN_PRIOR_NYTHRAL * prior_r)
        / (float(u) + AMOSTRAS_MIN_PRIOR_NYTHRAL),
        4,
    )


def _teto_timeout_receita(origem: str, args_template: Sequence[str]) -> float:
    """Contém a escalada de timeout em receitas promovidas automaticamente."""
    if str(origem or "").lower() == "seed":
        return 180.0
    tpl = {str(t).strip() for t in args_template}
    if "-p-" in tpl or "-p1-65535" in tpl or "-p0-65535" in tpl:
        return TIMEOUT_TETO_AUTO_FULLSCAN_S
    return TIMEOUT_TETO_AUTO_PADRAO_S


def _eh_sonda_porta_efemera_unica(ferramenta: str, args_template: Sequence[str]) -> bool:
    """Identifica varreduras pontuais de uma única porta efêmera (`nmap -p 34951 ...`) que não devem virar receita permanente."""
    if Path(str(ferramenta or "")).stem.lower() != "nmap":
        return False
    args_s = [str(a).strip() for a in args_template]
    if "-p-" in args_s or "--top-ports" in args_s:
        return False
    for idx, tok in enumerate(args_s):
        if tok == "-p" and idx + 1 < len(args_s) and args_s[idx + 1].isdigit():
            if int(args_s[idx + 1]) >= 1024:
                return True
        if tok.startswith("-p") and len(tok) > 2 and tok[2:].isdigit():
            if int(tok[2:]) >= 1024:
                return True
    return False


def _assinatura_canonica_receita(ferramenta: str, args_template: Sequence[str]) -> Tuple[str, ...]:
    """Gera assinatura canônica invariante à ordem de flags simples para consolidar receitas `auto_*` redundantes."""
    nome = Path(str(ferramenta or "")).stem.lower()
    args_s = [str(a).strip() for a in args_template if str(a).strip()]
    if nome != "nmap":
        return tuple(args_s)
    pares: List[str] = []
    i = 0
    flags_com_valor = {"-p", "--top-ports", "--max-retries", "--min-rate", "--max-rate", "--host-timeout", "--script"}
    while i < len(args_s):
        tok = args_s[i]
        if tok in flags_com_valor and i + 1 < len(args_s):
            val = args_s[i + 1]
            if tok == "-p" and re.fullmatch(r"\d+(?:,\d+)*", val):
                pares.append("-p:{portas}")
            else:
                pares.append(f"{tok}:{val}")
            i += 2
            continue
        if tok.startswith("-p") and len(tok) > 2 and tok != "-p-" and re.fullmatch(r"-p\d+(?:,\d+)*", tok):
            pares.append("-p:{portas}")
            i += 1
            continue
        pares.append(tok)
        i += 1
    return tuple(sorted(pares))


_FERRAMENTAS_FLAG_W_WORDLIST = frozenset({
    "ffuf",
    "gobuster",
    "feroxbuster",
    "wfuzz",
    "dirsearch",
    "hydra",
})
_FLAGS_VALOR_NCAT = frozenset({
    "-w", "-i", "-d", "-m", "-p", "-s", "-o", "-x", "-e", "-c",
    "--wait", "--idle-timeout", "--delay", "--max-conns",
    "--source-port", "--source", "--output", "--proxy",
})


def _parece_caminho_wordlist(valor: str) -> bool:
    v = str(valor or "").strip().lower()
    if not v or v.isdigit():
        return False
    return (
        "/" in v
        or "\\" in v
        or "wordlist" in v
        or v.endswith((".txt", ".lst", ".dic", ".wordlist"))
    )


def _normalizar_template_args(ferramenta: str, args: Sequence[str]) -> Tuple[str, ...]:
    """Generaliza argumentos concretos (IPs, URLs, caminhos de wordlist) em template reutilizável."""
    nome = Path(str(ferramenta or "")).stem.lower()
    out: List[str] = []
    args_s = [str(a).strip() for a in args if str(a).strip()]
    idx = 0
    ffuf_ja_tem_url = False
    while idx < len(args_s):
        tok = args_s[idx]
        if tok == "--wordlist" and idx + 1 < len(args_s):
            out.extend([tok, "{wordlist}"])
            idx += 2
            continue
        if tok == "-w" and idx + 1 < len(args_s):
            nxt_w = args_s[idx + 1]
            if nome in _FERRAMENTAS_FLAG_W_WORDLIST or _parece_caminho_wordlist(nxt_w):
                out.extend([tok, "{wordlist}"])
                idx += 2
                continue
        if tok.startswith("--wordlist="):
            out.append("--wordlist={wordlist}")
            idx += 1
            continue
        if nome in ("tcp_sonda", "probe"):
            if re.fullmatch(r"\d{1,5}", tok) or (":" in tok and tok.rsplit(":", 1)[1].isdigit()):
                idx += 1
                continue
        if nome in ("ncat", "nc") and re.fullmatch(r"\d{1,5}(?:-\d{1,5})?", tok):
            ant_nc = args_s[idx - 1] if idx > 0 else ""
            if ant_nc not in _FLAGS_VALOR_NCAT:
                idx += 1
                continue
        if _RE_URL_LIT.match(tok):
            url_norm = "http://{alvo}/FUZZ" if "FUZZ" in tok else "http://{alvo}/"
            if nome == "ffuf":
                ant_ff = args_s[idx - 1] if idx > 0 else ""
                if ant_ff in ("-u", "--url"):
                    ffuf_ja_tem_url = True
                    out.append(url_norm)
                elif ffuf_ja_tem_url:
                    idx += 1
                    continue
                else:
                    out.append(url_norm)
            else:
                out.append(url_norm)
            idx += 1
            continue
        if _RE_IPV4_LIT.match(tok) or tok in ("localhost", "127.0.0.1", "::1"):
            idx += 1
            continue
        if nome == "nmap" and tok == "-p" and idx + 1 < len(args_s) and "-sV" in args_s:
            prox_p = args_s[idx + 1]
            if re.fullmatch(r"\d+(?:,\d+)*", prox_p):
                idx += 2
                continue
        if nome == "nmap" and tok.startswith("-p") and len(tok) > 2 and tok != "-p-":
            if "-sV" in args_s and re.fullmatch(r"-p\d+(?:,\d+)*", tok):
                idx += 1
                continue
            out.append(tok)
            idx += 1
            continue
        out.append(tok)
        idx += 1
    return tuple(out)


def _receitas_seed_iniciais() -> Tuple[Tuple[str, str, Tuple[str, ...], float, Tuple[str, ...], List[float]], ...]:
    """
    Receitas iniciais práticas (com priors suaves em b_vec) cobrindo o conjunto
    mais frequente de ferramentas, permanecendo 100% extensível a qualquer CLI nova.
    Formato: (receita_id, ferramenta, args_template, timeout_s, prerequisitos, b_prior)
    Vetor x: [bias, local, rem_priv, rtt_alto, fw_filt, tem_http, tem_ssh, eh_root, paranoia, red]
    """
    return (
        (
            "nmap:rapido_top1000",
            "nmap",
            ("-sT", "-Pn", "-T4", "--top-ports", "1000"),
            30.0,
            (),
            [0.35, 0.15, 0.25, -0.10, -0.05, 0.0, 0.0, -0.10, -0.15, 0.15],
        ),
        (
            "nmap:full_evasivo_filtrado",
            "nmap",
            ("-sT", "-Pn", "-p-", "--max-retries", "1", "--min-rate", "500"),
            90.0,
            (),
            [0.10, 0.05, 0.20, -0.15, 0.70, 0.0, 0.0, -0.05, -0.10, 0.25],
        ),
        (
            "nmap:versao_servicos",
            "nmap",
            ("-sT", "-Pn", "-sV", "--version-light", "-T4"),
            45.0,
            (),
            [0.20, 0.10, 0.20, -0.05, 0.10, 0.15, 0.15, 0.0, -0.10, 0.20],
        ),
        (
            "nmap:descoberta_cidr",
            "nmap",
            ("-sn",),
            25.0,
            ("requer_cidr",),
            [0.10, 0.0, 0.15, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.10],
        ),
        (
            "nmap:syn_root_rapido",
            "nmap",
            ("-sS", "-Pn", "-T4", "--top-ports", "1000"),
            30.0,
            ("requer_root",),
            [0.25, 0.10, 0.20, 0.0, 0.10, 0.0, 0.0, 0.65, -0.10, 0.20],
        ),
        (
            "curl:headers_http",
            "curl",
            ("-s", "-S", "-I", "-m", "5", "http://{alvo}/"),
            15.0,
            (),
            [0.30, 0.10, 0.15, -0.05, 0.0, 0.60, 0.0, 0.0, 0.0, 0.15],
        ),
        (
            "curl:robots_e_corpo",
            "curl",
            ("-s", "-S", "-i", "-m", "5", "http://{alvo}/robots.txt"),
            15.0,
            (),
            [0.15, 0.05, 0.10, 0.0, 0.0, 0.45, 0.0, 0.0, 0.0, 0.20],
        ),
        (
            "ffuf:dir_wordlist_local",
            "ffuf",
            ("-w", "{wordlist}", "-u", "http://{alvo}/FUZZ", "-mc", "200,204,301,302,307,401,403", "-t", "10"),
            45.0,
            ("requer_wordlist",),
            [0.15, 0.05, 0.15, -0.15, 0.0, 0.55, 0.0, 0.0, -0.25, 0.25],
        ),
        (
            "gobuster:dir_wordlist_local",
            "gobuster",
            ("dir", "-w", "{wordlist}", "-u", "http://{alvo}", "-q", "-t", "10"),
            45.0,
            ("requer_wordlist",),
            [0.12, 0.05, 0.12, -0.15, 0.0, 0.48, 0.0, 0.0, -0.25, 0.20],
        ),
        (
            "ss:sockets_listen",
            "ss",
            ("-tulpn",),
            10.0,
            (),
            [0.35, 0.60, 0.0, 0.0, 0.10, 0.0, 0.0, 0.0, 0.0, 0.0],
        ),
        (
            "ip:addr_v4",
            "ip",
            ("-4", "addr"),
            10.0,
            (),
            [0.35, 0.60, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        ),
        (
            "ncat:banner_tcp",
            "ncat",
            ("-v", "-z", "-w", "2"),
            12.0,
            (),
            [0.20, 0.10, 0.15, -0.10, 0.20, 0.05, 0.10, 0.0, 0.0, 0.15],
        ),
        (
            "conector_interno:postura_padrao",
            "conector_interno",
            (),
            60.0,
            ("requer_acesso_interno",),
            [0.35, 0.45, 0.15, 0.0, 0.30, 0.0, 0.45, 0.0, 0.0, 0.10],
        ),
        (
            "tcp_sonda:probe_porta",
            "tcp_sonda",
            (),
            15.0,
            ("requer_porta_conhecida",),
            [0.25, 0.10, 0.20, 0.0, 0.25, 0.10, 0.10, 0.0, 0.0, 0.10],
        ),
        (
            "validador_ofensivo:verificacao_web_canary",
            "validador_ofensivo",
            (),
            12.0,
            ("requer_http",),
            [0.32, 0.15, 0.15, -0.05, 0.0, 0.65, 0.0, 0.0, -0.10, 0.30],
        ),
        (
            "curl:validacao_endpoint_js",
            "curl",
            ("-s", "-S", "-i", "-m", "5", "http://{alvo}/static/app.js"),
            15.0,
            ("requer_http",),
            [0.20, 0.10, 0.12, -0.05, 0.0, 0.55, 0.0, 0.0, -0.05, 0.20],
        ),
    )


class MotorMLFerramentasNythral:
    """
    Motor Contextual LinUCB (Sherman-Morrison O(d^2)) do Hemisfério Nythral para
    aprender as melhores combinações de flags, timeouts e receitas por ferramenta.
    """

    def __init__(
        self,
        db_gateway: Optional[Any] = None,
        alpha: float = ALPHA_LINUCB_PADRAO,
        max_receitas_por_ferramenta: Optional[int] = MAX_RECEITAS_ATIVAS_POR_FERRAMENTA,
        max_receitas_auto_por_ferramenta: Optional[int] = MAX_RECEITAS_AUTO_ATIVAS_POR_FERRAMENTA,
        min_amostras_dominancia_wilson: int = MIN_AMOSTRAS_DOMINANCIA_WILSON,
    ) -> None:
        self.db_gateway = db_gateway
        self.alpha = max(0.05, float(alpha))
        # Mantido como metadado opcional (None por padrão na Onda 2 — poda regida por dominância de Wilson)
        self.max_receitas_por_ferramenta: Optional[int] = (
            max(2, int(max_receitas_por_ferramenta)) if max_receitas_por_ferramenta is not None else None
        )
        self.max_receitas_auto_por_ferramenta: Optional[int] = (
            max(1, int(max_receitas_auto_por_ferramenta)) if max_receitas_auto_por_ferramenta is not None else None
        )
        self.min_amostras_dominancia_wilson = max(2, int(min_amostras_dominancia_wilson))
        self._lock = threading.RLock()
        self._receitas: Dict[str, ReceitaFerramentaML] = {}
        self._penalidades_flag: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        self._sondas_padroes: Dict[str, Dict[str, Any]] = {}

        if self.db_gateway is not None:
            self._garantir_tabelas()
            self._carregar_do_banco()
        self._garantir_seeds()

    def _garantir_tabelas(self) -> None:
        if self.db_gateway is None:
            return
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ml_nythral_receitas (
                    receita_id          TEXT PRIMARY KEY,
                    ferramenta          TEXT NOT NULL,
                    args_json           TEXT NOT NULL,
                    timeout_sugerido_s  REAL NOT NULL,
                    prerequisitos_json  TEXT NOT NULL,
                    a_inv_json          TEXT NOT NULL,
                    b_vec_json          TEXT NOT NULL,
                    usos                INTEGER NOT NULL DEFAULT 0,
                    sucessos            INTEGER NOT NULL DEFAULT 0,
                    yield_medio         REAL NOT NULL DEFAULT 0.0,
                    latencia_media_ms   REAL NOT NULL DEFAULT 0.0,
                    recompensa_media    REAL NOT NULL DEFAULT 0.0,
                    ativa               INTEGER NOT NULL DEFAULT 1,
                    origem              TEXT NOT NULL DEFAULT 'seed',
                    atualizado_em       TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ml_nythral_flag_penalidades (
                    ferramenta      TEXT NOT NULL,
                    flag            TEXT NOT NULL,
                    contexto_tag    TEXT NOT NULL,
                    falhas          INTEGER NOT NULL DEFAULT 0,
                    sucessos        INTEGER NOT NULL DEFAULT 0,
                    penalidade      REAL NOT NULL DEFAULT 0.0,
                    ultima_causa    TEXT NOT NULL DEFAULT '',
                    atualizado_em   TEXT NOT NULL,
                    PRIMARY KEY (ferramenta, flag, contexto_tag)
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_ml_nythral_ferr_ativa "
                "ON ml_nythral_receitas(ferramenta, ativa)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ml_nythral_sondas_padroes (
                    assinatura_chave    TEXT PRIMARY KEY,
                    metodo              TEXT NOT NULL,
                    eh_multistep        INTEGER NOT NULL DEFAULT 0,
                    usa_response_diff   INTEGER NOT NULL DEFAULT 0,
                    usa_extracao_var    INTEGER NOT NULL DEFAULT 0,
                    tipo_criterio       TEXT NOT NULL,
                    classe_rota         TEXT NOT NULL,
                    usa_autenticacao    INTEGER NOT NULL DEFAULT 0,
                    n_exec              INTEGER NOT NULL DEFAULT 0,
                    k_provas            INTEGER NOT NULL DEFAULT 0,
                    n_erros_esquema     INTEGER NOT NULL DEFAULT 0,
                    n_negacoes_politica INTEGER NOT NULL DEFAULT 0,
                    ultimo_status_http  INTEGER NOT NULL DEFAULT 0,
                    atualizado_em       TEXT NOT NULL
                )
                """
            )
            cols_sp = {
                str(r[1])
                for r in conn.execute("PRAGMA table_info(ml_nythral_sondas_padroes)").fetchall()
            }
            if "usa_autenticacao" not in cols_sp:
                conn.execute(
                    "ALTER TABLE ml_nythral_sondas_padroes "
                    "ADD COLUMN usa_autenticacao INTEGER NOT NULL DEFAULT 0"
                )

    def _carregar_do_banco(self) -> None:
        if self.db_gateway is None:
            return

        def _ler(conn: sqlite3.Connection) -> Tuple[List[Tuple[Any, ...]], List[Tuple[Any, ...]], List[Tuple[Any, ...]]]:
            r_rows = conn.execute(
                """
                SELECT receita_id, ferramenta, args_json, timeout_sugerido_s, prerequisitos_json,
                       a_inv_json, b_vec_json, usos, sucessos, yield_medio, latencia_media_ms,
                       recompensa_media, ativa, origem, atualizado_em
                FROM ml_nythral_receitas
                """
            ).fetchall()
            p_rows = conn.execute(
                """
                SELECT ferramenta, flag, contexto_tag, falhas, sucessos, penalidade, ultima_causa, atualizado_em
                FROM ml_nythral_flag_penalidades
                """
            ).fetchall()
            tabs_exist = {
                str(r[0])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "ml_nythral_sondas_padroes" in tabs_exist:
                cols_sp_r = {
                    str(c[1])
                    for c in conn.execute("PRAGMA table_info(ml_nythral_sondas_padroes)").fetchall()
                }
                col_auth_expr = "usa_autenticacao" if "usa_autenticacao" in cols_sp_r else "0 AS usa_autenticacao"
                s_rows = conn.execute(
                    f"""
                    SELECT assinatura_chave, metodo, eh_multistep, usa_response_diff, usa_extracao_var,
                           tipo_criterio, classe_rota, {col_auth_expr}, n_exec, k_provas, n_erros_esquema,
                           n_negacoes_politica, ultimo_status_http, atualizado_em
                    FROM ml_nythral_sondas_padroes
                    """
                ).fetchall()
            else:
                s_rows = []
            return r_rows, p_rows, s_rows

        r_rows, p_rows, s_rows = self.db_gateway.executar_leitura(_ler)
        with self._lock:
            self._receitas.clear()
            for r in r_rows:
                try:
                    a_inv = json.loads(str(r[5]))
                    b_vec = json.loads(str(r[6]))
                    if len(a_inv) != DIM_CONTEXTO_NYTHRAL or len(b_vec) != DIM_CONTEXTO_NYTHRAL:
                        a_inv = _identidade(DIM_CONTEXTO_NYTHRAL)
                        b_vec = [0.0] * DIM_CONTEXTO_NYTHRAL
                    rec = ReceitaFerramentaML(
                        receita_id=str(r[0]),
                        ferramenta=str(r[1]).lower(),
                        args_template=tuple(str(x) for x in json.loads(str(r[2] or "[]"))),
                        timeout_sugerido_s=float(r[3] or 15.0),
                        prerequisitos=tuple(str(x) for x in json.loads(str(r[4] or "[]"))),
                        A_inv=[[float(v) for v in row] for row in a_inv],
                        b_vec=[float(v) for v in b_vec],
                        usos=int(r[7] or 0),
                        sucessos=int(r[8] or 0),
                        yield_medio=float(r[9] or 0.0),
                        latencia_media_ms=float(r[10] or 0.0),
                        recompensa_media=float(r[11] or 0.0),
                        ativa=bool(int(r[12]) if r[12] is not None else 1),
                        origem=str(r[13] or "seed"),
                        atualizado_em=str(r[14] or ""),
                    )
                    self._receitas[rec.receita_id] = rec
                except (json.JSONDecodeError, ValueError, TypeError) as exc:
                    logger.debug("[NYTHRAL-ML] Receita corrompida ignorada (%s): %s", r[0], exc)

            self._penalidades_flag.clear()
            for p in p_rows:
                chave = (str(p[0]).lower(), str(p[1]), str(p[2]))
                self._penalidades_flag[chave] = {
                    "falhas": int(p[3] or 0),
                    "sucessos": int(p[4] or 0),
                    "penalidade": float(p[5] or 0.0),
                    "ultima_causa": str(p[6] or ""),
                    "atualizado_em": str(p[7] or ""),
                }

            self._sondas_padroes.clear()
            for sp in s_rows:
                chave_s = str(sp[0] or "").strip()
                if not chave_s:
                    continue
                self._sondas_padroes[chave_s] = {
                    "assinatura_chave": chave_s,
                    "metodo": str(sp[1] or "GET").upper(),
                    "eh_multistep": bool(int(sp[2] or 0)),
                    "usa_response_diff": bool(int(sp[3] or 0)),
                    "usa_extracao_var": bool(int(sp[4] or 0)),
                    "tipo_criterio": str(sp[5] or "status_only"),
                    "classe_rota": str(sp[6] or "colecao_ou_raiz"),
                    "usa_autenticacao": bool(int(sp[7] or 0)),
                    "n_exec": max(0, int(sp[8] or 0)),
                    "k_provas": max(0, int(sp[9] or 0)),
                    "n_erros_esquema": max(0, int(sp[10] or 0)),
                    "n_negacoes_politica": max(0, int(sp[11] or 0)),
                    "ultimo_status_http": int(sp[12] or 0),
                    "atualizado_em": str(sp[13] or ""),
                }

    def _garantir_seeds(self) -> None:
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        novas: List[ReceitaFerramentaML] = []
        with self._lock:
            for rid, ferr, args_t, to_s, prereqs, b_prior in _receitas_seed_iniciais():
                if rid not in self._receitas:
                    rec = ReceitaFerramentaML(
                        receita_id=rid,
                        ferramenta=ferr.lower(),
                        args_template=args_t,
                        timeout_sugerido_s=float(to_s),
                        prerequisitos=prereqs,
                        A_inv=_identidade(DIM_CONTEXTO_NYTHRAL, 1.0),
                        b_vec=[float(v) for v in b_prior],
                        usos=0,
                        sucessos=0,
                        yield_medio=0.0,
                        latencia_media_ms=0.0,
                        recompensa_media=round(float(b_prior[0]), 4),
                        ativa=True,
                        origem="seed",
                        atualizado_em=agora,
                    )
                    self._receitas[rid] = rec
                    novas.append(rec)
                else:
                    rec_ex = self._receitas[rid]
                    alterada = False
                    if rec_ex.origem == "seed" and prereqs and tuple(rec_ex.prerequisitos) != tuple(prereqs):
                        rec_ex.prerequisitos = tuple(prereqs)
                        alterada = True
                    if rec_ex.origem == "seed" and "-sS" in rec_ex.args_template and tuple(rec_ex.args_template) != tuple(args_t):
                        rec_ex.args_template = tuple(args_t)
                        alterada = True
                    if alterada:
                        rec_ex.atualizado_em = agora
                        novas.append(rec_ex)
        if novas and self.db_gateway is not None:
            for rec in novas:
                self._persistir_receita(rec)

    def _persistir_receita(self, rec: ReceitaFerramentaML) -> None:
        if self.db_gateway is None:
            return
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ml_nythral_receitas (
                    receita_id, ferramenta, args_json, timeout_sugerido_s, prerequisitos_json,
                    a_inv_json, b_vec_json, usos, sucessos, yield_medio, latencia_media_ms,
                    recompensa_media, ativa, origem, atualizado_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.receita_id,
                    rec.ferramenta,
                    json.dumps(list(rec.args_template), ensure_ascii=False),
                    float(rec.timeout_sugerido_s),
                    json.dumps(list(rec.prerequisitos), ensure_ascii=False),
                    json.dumps(rec.A_inv, separators=(",", ":")),
                    json.dumps(rec.b_vec, separators=(",", ":")),
                    int(rec.usos),
                    int(rec.sucessos),
                    float(rec.yield_medio),
                    float(rec.latencia_media_ms),
                    float(rec.recompensa_media),
                    1 if rec.ativa else 0,
                    rec.origem,
                    rec.atualizado_em or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )

    def _persistir_penalidade(self, ferramenta: str, flag: str, ctx_tag: str, meta: Mapping[str, Any]) -> None:
        if self.db_gateway is None:
            return
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ml_nythral_flag_penalidades (
                    ferramenta, flag, contexto_tag, falhas, sucessos, penalidade, ultima_causa, atualizado_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ferramenta.lower(),
                    flag,
                    ctx_tag,
                    int(meta.get("falhas", 0)),
                    int(meta.get("sucessos", 0)),
                    float(meta.get("penalidade", 0.0)),
                    str(meta.get("ultima_causa", "")),
                    str(meta.get("atualizado_em", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))),
                ),
            )

    def _persistir_sonda_padrao(self, chave: str, meta: Mapping[str, Any]) -> None:
        if self.db_gateway is None:
            return
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO ml_nythral_sondas_padroes (
                    assinatura_chave, metodo, eh_multistep, usa_response_diff, usa_extracao_var,
                    tipo_criterio, classe_rota, usa_autenticacao, n_exec, k_provas, n_erros_esquema,
                    n_negacoes_politica, ultimo_status_http, atualizado_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(chave),
                    str(meta.get("metodo", "GET")).upper(),
                    1 if meta.get("eh_multistep") else 0,
                    1 if meta.get("usa_response_diff") else 0,
                    1 if meta.get("usa_extracao_var") else 0,
                    str(meta.get("tipo_criterio", "status_only")),
                    str(meta.get("classe_rota", "colecao_ou_raiz")),
                    1 if meta.get("usa_autenticacao") else 0,
                    max(0, int(meta.get("n_exec", 0) or 0)),
                    max(0, int(meta.get("k_provas", 0) or 0)),
                    max(0, int(meta.get("n_erros_esquema", 0) or 0)),
                    max(0, int(meta.get("n_negacoes_politica", 0) or 0)),
                    int(meta.get("ultimo_status_http", 0) or 0),
                    str(meta.get("atualizado_em") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
                ),
            )

    @staticmethod
    def calcular_metricas_sonda_padrao(
        n_exec: int,
        k_provas: int,
        *,
        n_erros_esquema: int = 0,
        prob_det_murphy: float = 0.0,
        lambda_opsec: float = LAMBDA_OPSEC_SONDA_PADRAO,
    ) -> Dict[str, float]:
        """
        Calcula de forma unificada e determinística `r_beta`, `b_nov`, `penalidade_opsec`,
        `penalidade_esquema` e `score_cand` para assinaturas estruturais (ADR-037 / ADR-040):
        - `n_exec == 0` e `n_erros_esquema == 0`: `b_nov = BONUS_NOVIDADE_SONDA_NYTHRAL` (0.25);
        - `n_exec == 0` e `n_erros_esquema == 1`: `b_nov = 0.25 * 0.50` (0.125);
        - `n_exec > 0` ou `n_erros_esquema >= 2`: `b_nov = 0.0` (elimina anomalia de bônus máximo
          com `n_exec == 0` em padrões recorrentemente inválidos);
        - `penalidade_esquema = min(0.45, 0.12 * n_erros_esquema)` aplicada monotonicamente ao score.
        """
        n_ex = max(0, int(n_exec or 0))
        k_pr = max(0, int(k_provas or 0))
        n_err = max(0, int(n_erros_esquema or 0))

        p_raw = float(prob_det_murphy or 0.0)
        p_det = max(0.0, min(1.0, p_raw)) if math.isfinite(p_raw) else 1.0
        lam_raw = float(lambda_opsec if lambda_opsec is not None else LAMBDA_OPSEC_SONDA_PADRAO)
        lam = max(0.0, lam_raw) if math.isfinite(lam_raw) else LAMBDA_OPSEC_SONDA_PADRAO

        r_beta = (float(k_pr) + 1.0) / (float(n_ex) + 2.0)
        if n_ex > 0 or n_err >= 2:
            b_nov = 0.0
        elif n_err == 1:
            b_nov = BONUS_NOVIDADE_SONDA_NYTHRAL * FATOR_DECAIMENTO_NOVIDADE_ERRO_ESQUEMA
        else:
            b_nov = BONUS_NOVIDADE_SONDA_NYTHRAL

        pen_opsec = lam * p_det
        pen_esquema = min(
            PENALIDADE_MAX_ERRO_ESQUEMA_SONDA,
            PENALIDADE_UNITARIA_ERRO_ESQUEMA_SONDA * float(n_err),
        )
        score_bruto = r_beta + b_nov - pen_opsec - pen_esquema
        score_cand = max(-1.0, min(1.5, score_bruto)) if math.isfinite(score_bruto) else -1.0
        return {
            "r_beta": round(r_beta, 4),
            "b_nov": round(b_nov, 4),
            "prob_det_murphy": round(p_det, 4),
            "penalidade_opsec": round(pen_opsec, 4),
            "penalidade_esquema": round(pen_esquema, 4),
            "score_cand": round(score_cand, 4),
        }

    def pontuar_candidata_sonda(
        self,
        assinatura: Any,
        prob_det_murphy: float = 0.0,
        *,
        lambda_opsec: float = LAMBDA_OPSEC_SONDA_PADRAO,
    ) -> Dict[str, Any]:
        """
        Pontua uma sonda declarativa candidata por assinatura estrutural (ADR-037 / ADR-040 / Regra 5):
        - Taxa empírica Beta-Bernoulli: `R_beta = (k_provas + 1) / (n_exec + 2)`
        - Bônus de curiosidade estrutural com decaimento por erro de esquema (`0.25` -> `0.125` -> `0.0`)
        - Modulação de furtividade da Murphy (`- lambda_opsec * prob_det_murphy`) e penalidade monotônica
          de esquema (`- min(0.45, 0.12 * n_erros_esquema)`).
        """
        chave, campos = normalizar_assinatura_estrutural_sonda(assinatura)
        with self._lock:
            meta = self._sondas_padroes.get(chave)
            n_exec = int(meta.get("n_exec", 0) or 0) if meta is not None else 0
            k_provas = int(meta.get("k_provas", 0) or 0) if meta is not None else 0
            n_err_esq = int(meta.get("n_erros_esquema", 0) or 0) if meta is not None else 0
            n_neg_pol = int(meta.get("n_negacoes_politica", 0) or 0) if meta is not None else 0

        metricas = self.calcular_metricas_sonda_padrao(
            n_exec=n_exec,
            k_provas=k_provas,
            n_erros_esquema=n_err_esq,
            prob_det_murphy=prob_det_murphy,
            lambda_opsec=lambda_opsec,
        )
        return {
            "assinatura_chave": chave,
            "assinatura": dict(campos),
            "n_exec": n_exec,
            "k_provas": k_provas,
            "n_erros_esquema": n_err_esq,
            "n_negacoes_politica": n_neg_pol,
            **metricas,
        }

    def registrar_resultado_sonda_padrao(
        self,
        assinatura: Any,
        *,
        prova_confirmada: bool = False,
        erro_esquema: bool = False,
        negacao_politica: bool = False,
        status_http: int = 0,
    ) -> Dict[str, Any]:
        """
        Atualiza estatísticas empíricas da assinatura estrutural em `ml_nythral_sondas_padroes`:
        - Execução válida sem prova (`prova_confirmada=False`): incrementa `n_exec` sem punição extra,
          zerando explicitamente `B_nov` para evitar insistência infinita no mesmo padrão.
        - Prova confirmada SHA-256 (`prova_confirmada=True`): incrementa `n_exec` e `k_provas`.
        - Erro de esquema: incrementa `n_erros_esquema`, reduzindo `b_nov` no 1º erro e zerando `b_nov`
          a partir de `2` erros com penalidade monotônica no `score_cand` mesmo com `n_exec == 0`.
        - Negação de política: contabiliza em coluna própria e incrementa `n_exec` sem inflar `k_provas`.
        """
        chave, campos = normalizar_assinatura_estrutural_sonda(assinatura)
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            meta = self._sondas_padroes.get(chave)
            if meta is None:
                meta = {
                    "assinatura_chave": chave,
                    **campos,
                    "n_exec": 0,
                    "k_provas": 0,
                    "n_erros_esquema": 0,
                    "n_negacoes_politica": 0,
                    "ultimo_status_http": 0,
                    "atualizado_em": agora,
                }
                self._sondas_padroes[chave] = meta
            if erro_esquema:
                meta["n_erros_esquema"] = int(meta.get("n_erros_esquema", 0)) + 1
            elif negacao_politica:
                meta["n_negacoes_politica"] = int(meta.get("n_negacoes_politica", 0)) + 1
                meta["n_exec"] = int(meta.get("n_exec", 0)) + 1
            else:
                meta["n_exec"] = int(meta.get("n_exec", 0)) + 1
                if prova_confirmada:
                    meta["k_provas"] = int(meta.get("k_provas", 0)) + 1
            if int(status_http or 0) > 0:
                meta["ultimo_status_http"] = int(status_http)
            meta["atualizado_em"] = agora
            self._persistir_sonda_padrao(chave, meta)
            metricas = self.calcular_metricas_sonda_padrao(
                n_exec=int(meta["n_exec"]),
                k_provas=int(meta["k_provas"]),
                n_erros_esquema=int(meta["n_erros_esquema"]),
            )
            return {
                **dict(meta),
                **metricas,
            }

    def listar_padroes_sondas(self) -> List[Dict[str, Any]]:
        """Lista assinaturas estruturais registradas em `ml_nythral_sondas_padroes` com métricas consistentes."""
        with self._lock:
            itens = []
            for meta in self._sondas_padroes.values():
                metricas = self.calcular_metricas_sonda_padrao(
                    n_exec=int(meta.get("n_exec", 0) or 0),
                    k_provas=int(meta.get("k_provas", 0) or 0),
                    n_erros_esquema=int(meta.get("n_erros_esquema", 0) or 0),
                )
                itens.append({**dict(meta), **metricas})
        itens.sort(
            key=lambda d: (
                -float(d["score_cand"]),
                -float(d["r_beta"]),
                -int(d["k_provas"]),
                int(d.get("n_erros_esquema", 0) or 0),
                str(d["assinatura_chave"]),
            )
        )
        return itens

    listar_sondas_padrao = listar_padroes_sondas

    def _calcular_penalidade_flags(
        self,
        ferramenta: str,
        args_template: Sequence[str],
        ctx: ContextoFerramentaML,
        *,
        meia_vida_dias: float = 7.0,
    ) -> float:
        ferr_low = ferramenta.lower()
        tag = ctx.tag_contexto()
        agora_dt = datetime.now()
        soma = 0.0
        for tok in args_template:
            if not str(tok).startswith("-"):
                continue
            fl = str(tok).split("=", 1)[0]
            meta = self._penalidades_flag.get((ferr_low, fl, tag)) or self._penalidades_flag.get((ferr_low, fl, "*"))
            if meta is not None:
                pen_base = float(meta.get("penalidade", 0.0))
                if pen_base > 0.0 and meia_vida_dias > 0.0:
                    ts_txt = str(meta.get("atualizado_em", "") or "").strip()
                    if ts_txt:
                        try:
                            dt_reg = datetime.strptime(ts_txt[:19], "%Y-%m-%d %H:%M:%S")
                            idade_dias = max(0.0, (agora_dt - dt_reg).total_seconds() / 86400.0)
                            fator_decay = 0.5 ** (idade_dias / float(meia_vida_dias))
                            pen_base *= fator_decay
                        except ValueError as exc_dt:
                            logger.debug("[NYTHRAL-ML] Timestamp de penalidade ignorado (%s): %s", ts_txt, exc_dt)
                soma += pen_base
        return min(1.5, round(soma, 6))

    @staticmethod
    def _prerequisitos_satisfeitos(
        prereqs: Sequence[str],
        ctx: ContextoFerramentaML,
        alvo: str = "",
    ) -> bool:
        for req in prereqs:
            if req == "requer_wordlist" and not ctx.tem_wordlist:
                return False
            if req == "requer_root" and ctx.eh_root < 0.5:
                return False
            if req == "requer_cidr" and "/" not in str(alvo or ""):
                return False
            if req == "requer_acesso_interno" and not (
                bool(getattr(ctx, "acesso_interno_disponivel", False)) or ctx.alvo_local >= 0.5
            ):
                return False
            if req == "requer_http" and ctx.tem_http < 0.5:
                return False
            if (
                req == "requer_porta_conhecida"
                and int(ctx.portas_conhecidas) <= 0
                and ctx.tem_http < 0.5
                and ctx.tem_ssh < 0.5
            ):
                return False
        return True

    @staticmethod
    def _resolver_args_template(
        args_template: Sequence[str],
        alvo: str,
        ctx: ContextoFerramentaML,
    ) -> Tuple[str, ...]:
        from urllib.parse import urlsplit

        alvo_raw = str(alvo or "127.0.0.1").strip() or "127.0.0.1"
        _wl_repo = Path(__file__).resolve().parent.parent / "Artefatos_Lab" / "wordlists" / "web_padrao.txt"
        wl_padrao = str(_wl_repo) if _wl_repo.is_file() else "Artefatos_Lab/wordlists/web_padrao.txt"
        wl_s = str(ctx.caminho_wordlist or wl_padrao).strip()
        esquema = str(getattr(ctx, "esquema_http_alvo", "http") or "http").strip().lower()
        if esquema not in ("http", "https"):
            esquema = "http"
        porta_web = getattr(ctx, "porta_http_alvo", None)

        if "://" in alvo_raw:
            limpo_url = re.sub(r"^(?:https?://)+", lambda m: m.group(0).split("://", 1)[0] + "://", alvo_raw, flags=re.IGNORECASE)
            parsed = urlsplit(limpo_url)
            if parsed.hostname:
                alvo_s = parsed.hostname
                if parsed.scheme in ("http", "https") and porta_web is None:
                    esquema = parsed.scheme
                if parsed.port is not None and porta_web is None:
                    porta_web = int(parsed.port)
            else:
                alvo_s = re.sub(r"^(?:https?://)+", "", alvo_raw, flags=re.IGNORECASE).split("/", 1)[0].split(":", 1)[0] or "127.0.0.1"
        elif "/" in alvo_raw and not re.search(r"/\d{1,2}$", alvo_raw):
            host_parte = alvo_raw.split("/", 1)[0]
            if ":" in host_parte and host_parte.count(":") == 1 and host_parte.split(":", 1)[1].isdigit():
                alvo_s, porta_txt = host_parte.split(":", 1)
                if porta_web is None:
                    porta_web = int(porta_txt)
            else:
                alvo_s = host_parte or "127.0.0.1"
        elif alvo_raw.count(":") == 1 and alvo_raw.split(":", 1)[1].isdigit():
            alvo_s, porta_txt = alvo_raw.split(":", 1)
            if porta_web is None:
                porta_web = int(porta_txt)
        else:
            alvo_s = alvo_raw

        if porta_web is not None and int(porta_web) not in (80, 443):
            alvo_http = f"{alvo_s}:{int(porta_web)}"
        else:
            alvo_http = alvo_s
        out: List[str] = []
        for tok in args_template:
            s = str(tok)
            if "http://{alvo}" in s:
                s = s.replace("http://{alvo}", f"{esquema}://{alvo_http}")
            s = s.replace("{alvo}", alvo_s).replace("{wordlist}", wl_s)
            out.append(s)
        if esquema == "https" and any(a.startswith("https://") for a in out) and "-k" not in out:
            if any(a in ("-I", "-i", "-sS") for a in out):
                out.insert(0, "-k")
        if ctx.rate_limit_policy > 0 and "--min-rate" in out:
            idx_r = out.index("--min-rate")
            if idx_r + 1 < len(out):
                out[idx_r] = "--max-rate"
                out[idx_r + 1] = str(min(500, max(10, int(ctx.rate_limit_policy))))
        # Para receitas de enumeração de versão (-sV) sem seletor explícito de portas, foca nas portas abertas conhecidas
        portas_abertas = getattr(ctx, "portas_abertas_alvo", ()) or ()
        if (
            portas_abertas
            and "-sV" in out
            and not any(a == "-p" or a == "-p-" or a.startswith("-p") or a == "--top-ports" or a.startswith("--top-ports=") for a in out)
        ):
            lista_p = ",".join(str(int(p)) for p in portas_abertas[:12])
            idx_sv = out.index("-sV")
            out[idx_sv:idx_sv] = ["-p", lista_p]
        return tuple(out)

    @staticmethod
    def _ajustar_timeout_por_politica(timeout_s: float, ctx: ContextoFerramentaML) -> float:
        t_val = max(2.0, float(timeout_s))
        if ctx.timeout_max_policy > 0.0:
            t_val = min(t_val, float(ctx.timeout_max_policy))
        return round(t_val, 2)

    def avaliar_candidatas_receita(
        self,
        ferramenta: str,
        ctx: ContextoFerramentaML,
        alvo: str = "",
        flags_permitidas: Optional[Sequence[str]] = None,
        tatica_alvo: str = "",
        max_descartadas: int = 8,
    ) -> Tuple[Optional[RecomendacaoFerramentaNythral], List[Dict[str, Any]]]:
        """
        Avalia todas as receitas ativas da ferramenta via LinUCB contextual + penalidades,
        retornando `(vencedora, candidatas_descartadas)` com `motivo_descarte` auditável (ADR-035).
        """
        ferr_low = Path(str(ferramenta or "")).stem.lower()
        if not ferr_low:
            return None, []
        x = ctx.como_vetor()
        permitidas_set = set(flags_permitidas) if flags_permitidas else None
        tatica_norm = str(tatica_alvo or "").strip().lower()

        melhor: Optional[RecomendacaoFerramentaNythral] = None
        avaliadas: List[Tuple[RecomendacaoFerramentaNythral, ReceitaFerramentaML, float, float]] = []
        filtradas_pre: List[Dict[str, Any]] = []
        with self._lock:
            candidatas = [
                r for r in self._receitas.values()
                if r.ativa and r.ferramenta == ferr_low
            ]
            for rec in candidatas:
                if not self._prerequisitos_satisfeitos(rec.prerequisitos, ctx, alvo=alvo):
                    filtradas_pre.append(
                        {
                            "ferramenta": ferr_low,
                            "receita_id": rec.receita_id,
                            "score_ucb": None,
                            "taxa_sucesso": round(rec.taxa_sucesso, 4),
                            "usos": int(rec.usos),
                            "penalidade_flags": 0.0,
                            "timeout_s": round(float(rec.timeout_sugerido_s), 2),
                            "motivo_descarte": "prerequisito_nao_satisfeito",
                            "prerequisitos": list(rec.prerequisitos),
                        }
                    )
                    continue
                if permitidas_set is not None:
                    incompativel = False
                    for tok in rec.args_template:
                        if tok.startswith("-"):
                            fl_base = tok.split("=", 1)[0]
                            if fl_base not in permitidas_set and not (len(fl_base) > 2 and fl_base[:2] in permitidas_set):
                                incompativel = True
                                break
                    if incompativel:
                        filtradas_pre.append(
                            {
                                "ferramenta": ferr_low,
                                "receita_id": rec.receita_id,
                                "score_ucb": None,
                                "taxa_sucesso": round(rec.taxa_sucesso, 4),
                                "usos": int(rec.usos),
                                "penalidade_flags": 0.0,
                                "timeout_s": round(float(rec.timeout_sugerido_s), 2),
                                "motivo_descarte": "flag_nao_permitida",
                            }
                        )
                        continue
                theta = _matvec(rec.A_inv, rec.b_vec)
                media = _dot(theta, x)
                a_inv_x = _matvec(rec.A_inv, x)
                incerteza = math.sqrt(max(0.0, _dot(x, a_inv_x)))
                norma_x = math.sqrt(max(1.0, _dot(x, x)))
                incerteza_norm = min(1.0, max(0.0, incerteza / norma_x))
                wilson_larg = max(0.0, min(1.0, float(rec.wilson_upper_bound) - float(rec.wilson_lower_bound)))
                pen = self._calcular_penalidade_flags(ferr_low, rec.args_template, ctx)
                to_cap = min(rec.timeout_sugerido_s, _teto_timeout_receita(rec.origem, rec.args_template))
                to_res = self._ajustar_timeout_por_politica(to_cap, ctx)
                if rec.origem != "seed":
                    fator_conf = float(rec.usos) / (float(rec.usos) + AMOSTRAS_MIN_PRIOR_NYTHRAL)
                    media_eff = fator_conf * media + (1.0 - fator_conf) * PRIOR_RECOMPENSA_AUTO_NYTHRAL
                    incerteza_eff = incerteza * (0.35 + 0.65 * fator_conf)
                    pen_to_auto = (
                        0.08 * max(0.0, (to_res - 30.0) / 30.0)
                        if tatica_norm != "recon_portas_ocultas_full"
                        else 0.0
                    )
                else:
                    media_eff = media
                    incerteza_eff = incerteza
                    pen_to_auto = 0.0
                # Forma canônica do LinUCB (Li et al., WWW 2010) sem offsets hardcoded `bonus_tatica`
                score = media_eff + self.alpha * incerteza_eff - pen - pen_to_auto
                args_res = self._resolver_args_template(rec.args_template, alvo=alvo, ctx=ctx)
                cand = RecomendacaoFerramentaNythral(
                    ferramenta=ferr_low,
                    receita_id=rec.receita_id,
                    args_resolvidos=args_res,
                    timeout_sugerido_s=to_res,
                    score_ucb=round(score, 4),
                    taxa_sucesso=round(rec.taxa_sucesso, 4),
                    yield_medio=round(rec.yield_medio, 4),
                    usos=rec.usos,
                    penalidade_flags=round(pen, 4),
                    motivo=f"LinUCB(mu={media_eff:+.2f},ucb={self.alpha * incerteza_eff:.2f},pen={pen:.2f})",
                    incerteza_ucb_norm=round(incerteza_norm, 4),
                    wilson_largura=round(wilson_larg, 4),
                )
                avaliadas.append((cand, rec, pen, pen_to_auto))
                if melhor is None or cand.score_ucb > melhor.score_ucb:
                    melhor = cand

        descartadas: List[Dict[str, Any]] = []
        melhor_id = melhor.receita_id if melhor is not None else ""
        melhor_score = float(melhor.score_ucb) if melhor is not None else 0.0
        for cand, rec, pen, pen_to_auto in avaliadas:
            if cand.receita_id == melhor_id:
                continue
            if pen >= 0.25 and (cand.score_ucb + pen) >= melhor_score:
                motivo_d = "cooldown_flag"
            elif (pen_to_auto > 0.0 and (cand.score_ucb + pen_to_auto) >= melhor_score) or (
                rec.usos > 0 and rec.latencia_media_ms > (float(rec.timeout_sugerido_s) * 750.0)
            ):
                motivo_d = "timeout_historico"
            else:
                motivo_d = "score_ucb_inferior"
            descartadas.append(
                {
                    "ferramenta": ferr_low,
                    "receita_id": cand.receita_id,
                    "score_ucb": cand.score_ucb,
                    "taxa_sucesso": cand.taxa_sucesso,
                    "usos": int(cand.usos),
                    "penalidade_flags": cand.penalidade_flags,
                    "timeout_s": cand.timeout_sugerido_s,
                    "motivo_descarte": motivo_d,
                }
            )
        descartadas.sort(
            key=lambda d: (float(d["score_ucb"]) if d["score_ucb"] is not None else -999.0, str(d["receita_id"])),
            reverse=True,
        )
        descartadas.extend(filtradas_pre)
        lim = max(1, int(max_descartadas))
        return melhor, descartadas[:lim]

    def recomendar_receita(
        self,
        ferramenta: str,
        ctx: ContextoFerramentaML,
        alvo: str = "",
        flags_permitidas: Optional[Sequence[str]] = None,
        tatica_alvo: str = "",
    ) -> Optional[RecomendacaoFerramentaNythral]:
        """Seleciona a melhor receita ativa da ferramenta via LinUCB contextual + penalidades."""
        melhor, _ = self.avaliar_candidatas_receita(
            ferramenta=ferramenta,
            ctx=ctx,
            alvo=alvo,
            flags_permitidas=flags_permitidas,
            tatica_alvo=tatica_alvo,
        )
        return melhor

    @staticmethod
    def calcular_recompensa_ferramenta(
        rc: Optional[int],
        causa: str,
        duracao_ms: float,
        evidencias_novas: int = 0,
        timeout_s: float = 30.0,
        redundante: bool = False,
        opsec_cadencia_reduzida: bool = False,
        validacao_sem_provas: bool = False,
        esquemas_invalidos: int = 0,
        provas_declarativas_verificadas: int = 0,
        provas_sintetizadas_ineditas: int = 0,
        hipotese_exploratoria_valida: bool = False,
        http_erro_404: bool = False,
    ) -> float:
        """Calcula recompensa empírica R_nythral em [-1.0, +1.0]."""
        causa_u = str(causa or "").upper()
        if causa_u == "CLI_SYNTAX_ERROR":
            return -0.85
        if causa_u == "TIMEOUT_OR_STALL":
            if opsec_cadencia_reduzida:
                return 0.0 if evidencias_novas == 0 else 0.15
            return -0.55 if evidencias_novas == 0 else -0.10
        if causa_u != "SUCESSO" or (rc is not None and int(rc) != 0):
            return -0.65
        n_esq_inv = max(0, int(esquemas_invalidos))
        if validacao_sem_provas:
            if n_esq_inv > 0:
                return -0.25
            if redundante:
                return -0.20
            return 0.0 if hipotese_exploratoria_valida else -0.10
        if http_erro_404 and int(evidencias_novas) <= 0:
            return -0.20 if redundante else -0.15
        if redundante and int(evidencias_novas) <= 0:
            return -0.15
        base = 0.35
        yield_bonus = 0.45 * min(1.0, max(0, int(evidencias_novas)) / 3.0)
        decl_bonus = 0.15 if int(provas_declarativas_verificadas) > 0 else 0.0
        sint_bonus = 0.12 if int(provas_sintetizadas_ineditas) > 0 else 0.0
        pen_esq = 0.05 * min(2, n_esq_inv)
        denom_ms = max(1000.0, float(timeout_s) * 1000.0)
        speed_bonus = 0.20 * max(0.0, 1.0 - (max(0.0, float(duracao_ms)) / denom_ms))
        return round(max(-1.0, min(1.0, base + yield_bonus + decl_bonus + sint_bonus + speed_bonus - pen_esq)), 4)

    def _aplicar_teto_receitas_ativas(self, ferramenta: str) -> List[str]:
        """
        Consolida receitas `auto_*` redundantes, limita `auto_*` ativas por ferramenta
        (`max_receitas_auto_por_ferramenta`), contém timeouts e aplica o teto global
        de receitas ativas por ferramenta (`MAX_RECEITAS_ATIVAS_POR_FERRAMENTA = 10`).
        """
        ferr_low = ferramenta.lower()
        arquivadas: List[str] = []
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            ativas = [
                r for r in self._receitas.values()
                if r.ativa and r.ferramenta == ferr_low
            ]
            # 1) Consolida receitas auto_* com mesma assinatura canônica ou porta efêmera única
            por_assinatura: Dict[Tuple[str, ...], List[ReceitaFerramentaML]] = {}
            assinaturas_seed = {
                _assinatura_canonica_receita(ferr_low, r.args_template)
                for r in ativas
                if r.origem == "seed"
            }
            for r in ativas:
                if r.origem == "seed":
                    continue
                teto_to = _teto_timeout_receita(r.origem, r.args_template)
                if r.timeout_sugerido_s > teto_to:
                    r.timeout_sugerido_s = round(teto_to, 2)
                    r.atualizado_em = agora
                    self._persistir_receita(r)
                ass = _assinatura_canonica_receita(ferr_low, r.args_template)
                if _eh_sonda_porta_efemera_unica(ferr_low, r.args_template) or ass in assinaturas_seed:
                    r.ativa = False
                    r.atualizado_em = agora
                    arquivadas.append(r.receita_id)
                    self._persistir_receita(r)
                    continue
                por_assinatura.setdefault(ass, []).append(r)

            for grupo in por_assinatura.values():
                if len(grupo) <= 1:
                    continue
                grupo.sort(
                    key=lambda r: (
                        float(r.recompensa_suavizada),
                        int(r.usos),
                        -float(r.timeout_sugerido_s),
                        r.receita_id,
                    ),
                    reverse=True,
                )
                for dup in grupo[1:]:
                    dup.ativa = False
                    dup.atualizado_em = agora
                    arquivadas.append(dup.receita_id)
                    self._persistir_receita(dup)

            # 2) Poda por Dominância Estatística de Wilson (Even-Dar et al., 2006 / Wilson, 1927):
            # Remove tetos artificiais fixos (3 / 10). Uma receita `a` com `n_a >= min_amostras`
            # só é arquivada quando seu limite superior de Wilson fica estritamente abaixo do
            # limite inferior de Wilson da melhor receita ativa (`p_UB(a) < p_LB(a*)`), preservando
            # receitas inéditas (n < 5) e receitas especializadas não-dominadas.
            ativas = [
                r for r in self._receitas.values()
                if r.ativa and r.ferramenta == ferr_low
            ]
            min_n = self.min_amostras_dominancia_wilson
            qualificadas = [r for r in ativas if int(r.usos) >= min_n]
            if len(qualificadas) >= 2:
                campea = max(
                    qualificadas,
                    key=lambda r: (
                        float(r.wilson_lower_bound),
                        float(r.recompensa_suavizada),
                        int(r.usos),
                        r.receita_id,
                    ),
                )
                lb_campea = float(campea.wilson_lower_bound)
                for cand in qualificadas:
                    if cand.receita_id == campea.receita_id:
                        continue
                    if float(cand.wilson_upper_bound) < lb_campea:
                        cand.ativa = False
                        cand.atualizado_em = agora
                        arquivadas.append(cand.receita_id)
                        self._persistir_receita(cand)
        return arquivadas

    def consolidar_receitas_auto(self, ferramenta: Optional[str] = None) -> List[str]:
        """Executa poda e consolidação de receitas `auto_*` redundantes para uma ou todas as ferramentas."""
        with self._lock:
            ferrs = (
                [Path(str(ferramenta)).stem.lower()]
                if ferramenta
                else sorted({r.ferramenta for r in self._receitas.values() if r.ativa})
            )
            arquivadas_tot: List[str] = []
            for f_nome in ferrs:
                arquivadas_tot.extend(self._aplicar_teto_receitas_ativas(f_nome))
            return arquivadas_tot

    def _atualizar_sherman_morrison(
        self,
        rec: ReceitaFerramentaML,
        x: List[float],
        recompensa: float,
        sucesso: bool,
        evidencias_novas: int,
        duracao_ms: float,
    ) -> None:
        v = _matvec(rec.A_inv, x)
        denom = 1.0 + max(0.0, _dot(x, v))
        d = len(x)
        for i in range(d):
            vi_over = v[i] / denom
            linha_i = rec.A_inv[i]
            for j in range(d):
                linha_i[j] -= vi_over * v[j]
            rec.b_vec[i] += recompensa * x[i]

        rec.usos += 1
        if sucesso:
            rec.sucessos += 1
        n = float(rec.usos)
        rec.yield_medio = rec.yield_medio + (float(evidencias_novas) - rec.yield_medio) / n
        rec.latencia_media_ms = rec.latencia_media_ms + (float(duracao_ms) - rec.latencia_media_ms) / n
        rec.recompensa_media = rec.recompensa_media + (float(recompensa) - rec.recompensa_media) / n
        if sucesso and duracao_ms > 0.0:
            # Adapta timeout sugerido suavemente respeitando teto específico para receitas auto_*
            teto_to = _teto_timeout_receita(rec.origem, rec.args_template)
            alvo_to = max(10.0, min(teto_to, (float(duracao_ms) / 1000.0) * 2.2 + 8.0))
            rec.timeout_sugerido_s = round(min(teto_to, 0.8 * rec.timeout_sugerido_s + 0.2 * alvo_to), 2)
        elif rec.origem != "seed":
            teto_to = _teto_timeout_receita(rec.origem, rec.args_template)
            if rec.timeout_sugerido_s > teto_to:
                rec.timeout_sugerido_s = round(teto_to, 2)
        rec.atualizado_em = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def registrar_execucao_real(
        self,
        ferramenta: str,
        args_usados: Sequence[str],
        ctx: ContextoFerramentaML,
        rc: Optional[int],
        causa: str,
        duracao_ms: float,
        evidencias_novas: int = 0,
        receita_id: Optional[str] = None,
        timeout_s: float = 30.0,
        origem_promocao: str = "descoberta_llm",
        redundante: bool = False,
        flags_culpadas: Sequence[str] = (),
        opsec_cadencia_reduzida: bool = False,
        validacao_sem_provas: bool = False,
        esquemas_invalidos: int = 0,
        provas_declarativas_verificadas: int = 0,
        provas_sintetizadas_ineditas: int = 0,
        hipotese_exploratoria_valida: bool = False,
        http_erro_404: bool = False,
    ) -> Dict[str, Any]:
        """
        Atualiza LinUCB via Sherman-Morrison + penalidades de flag e promove receitas
        inéditas bem-sucedidas com respeito estrito ao teto de 10 receitas ativas/ferramenta.
        """
        ferr_low = Path(str(ferramenta or "")).stem.lower()
        if not ferr_low:
            return {"recompensa": 0.0, "receita_id": "", "promovida": False, "arquivadas": []}

        template = _normalizar_template_args(ferr_low, args_usados)
        recompensa = self.calcular_recompensa_ferramenta(
            rc=rc,
            causa=causa,
            duracao_ms=duracao_ms,
            evidencias_novas=evidencias_novas,
            timeout_s=timeout_s,
            redundante=redundante,
            opsec_cadencia_reduzida=opsec_cadencia_reduzida,
            validacao_sem_provas=validacao_sem_provas,
            esquemas_invalidos=esquemas_invalidos,
            provas_declarativas_verificadas=provas_declarativas_verificadas,
            provas_sintetizadas_ineditas=provas_sintetizadas_ineditas,
            hipotese_exploratoria_valida=hipotese_exploratoria_valida,
            http_erro_404=http_erro_404,
        )
        sucesso = (str(causa or "").upper() == "SUCESSO") and (rc is None or int(rc) == 0)
        x = ctx.como_vetor()
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        promovida = False
        arquivadas: List[str] = []

        with self._lock:
            rec_alvo: Optional[ReceitaFerramentaML] = None
            ass_tpl = _assinatura_canonica_receita(ferr_low, template)
            if receita_id and receita_id in self._receitas:
                rec_alvo = self._receitas[receita_id]
            else:
                for cand in self._receitas.values():
                    if cand.ferramenta == ferr_low and cand.args_template == template:
                        rec_alvo = cand
                        break
                if rec_alvo is None:
                    for cand in self._receitas.values():
                        if cand.ferramenta == ferr_low and cand.ativa and _assinatura_canonica_receita(ferr_low, cand.args_template) == ass_tpl:
                            rec_alvo = cand
                            break

            if (
                rec_alvo is None
                and sucesso
                and evidencias_novas > 0
                and not _eh_sonda_porta_efemera_unica(ferr_low, template)
            ):
                digest = hashlib.sha256(
                    f"{ferr_low}|{' '.join(template)}".encode("utf-8")
                ).hexdigest()[:8]
                novo_id = f"{ferr_low}:auto_{digest}"
                prereqs_auto: List[str] = []
                if "{wordlist}" in template:
                    prereqs_auto.append("requer_wordlist")
                if "-sS" in template:
                    prereqs_auto.append("requer_root")
                if ferr_low in ("tcp_sonda", "probe"):
                    prereqs_auto.append("requer_porta_conhecida")
                teto_auto = _teto_timeout_receita(origem_promocao, template)
                if duracao_ms > 0.0:
                    to_ini = min(teto_auto, max(12.0, (float(duracao_ms) / 1000.0) * 2.0 + 10.0))
                    to_ini = min(to_ini, max(12.0, float(timeout_s)))
                else:
                    to_ini = max(12.0, min(teto_auto, float(timeout_s)))
                rec_alvo = ReceitaFerramentaML(
                    receita_id=novo_id,
                    ferramenta=ferr_low,
                    args_template=template,
                    timeout_sugerido_s=round(to_ini, 2),
                    prerequisitos=tuple(prereqs_auto),
                    A_inv=_identidade(DIM_CONTEXTO_NYTHRAL, 1.0),
                    b_vec=[0.0] * DIM_CONTEXTO_NYTHRAL,
                    ativa=True,
                    origem=origem_promocao,
                    atualizado_em=agora,
                )
                self._receitas[novo_id] = rec_alvo
                promovida = True

            if rec_alvo is not None:
                if not rec_alvo.ativa and sucesso and evidencias_novas > 0:
                    rec_alvo.ativa = True
                self._atualizar_sherman_morrison(
                    rec_alvo, x, recompensa, sucesso, evidencias_novas, duracao_ms
                )
                self._persistir_receita(rec_alvo)
                arquivadas = self._aplicar_teto_receitas_ativas(ferr_low)

            # Atualiza tabela empírica de penalidade de flags (cirúrgica: evita punição colateral)
            ctx_tag = ctx.tag_contexto()
            causa_u = str(causa or "").upper()
            flags_usadas = sorted(
                {str(tok).split("=", 1)[0] for tok in template if str(tok).startswith("-")}
            )
            culpadas_norm = sorted(
                {str(tok).split("=", 1)[0] for tok in (flags_culpadas or ()) if str(tok).startswith("-")}
            )
            if not sucesso and culpadas_norm:
                flags_alvo_pen = culpadas_norm
            else:
                flags_alvo_pen = flags_usadas

            for fl in flags_alvo_pen:
                if not sucesso:
                    if causa_u == "TIMEOUT_OR_STALL" and opsec_cadencia_reduzida:
                        continue
                    if causa_u == "TIMEOUT_OR_STALL" and fl in _FLAGS_BASE_NAO_PENALIZAR_TIMEOUT:
                        continue
                    if (
                        not culpadas_norm
                        and causa_u in ("CLI_SYNTAX_ERROR", "RUNTIME_ERROR")
                        and fl in _FLAGS_BASE_NAO_PENALIZAR_COLATERAL
                    ):
                        continue
                chave_p = (ferr_low, fl, ctx_tag)
                meta = self._penalidades_flag.setdefault(
                    chave_p,
                    {
                        "falhas": 0,
                        "sucessos": 0,
                        "penalidade": 0.0,
                        "ultima_causa": "",
                        "atualizado_em": agora,
                    },
                )
                if not sucesso and causa_u in ("CLI_SYNTAX_ERROR", "RUNTIME_ERROR", "TIMEOUT_OR_STALL", "PERMISSION_DENIED"):
                    delta_pen = 0.40 if causa_u in ("CLI_SYNTAX_ERROR", "PERMISSION_DENIED") else 0.15
                    meta["falhas"] = int(meta["falhas"]) + 1
                    meta["penalidade"] = round(min(1.2, float(meta["penalidade"]) + delta_pen), 4)
                    meta["ultima_causa"] = causa_u
                elif sucesso:
                    meta["sucessos"] = int(meta["sucessos"]) + 1
                    meta["penalidade"] = round(max(0.0, float(meta["penalidade"]) * 0.70 - 0.05), 4)
                meta["atualizado_em"] = agora
                self._persistir_penalidade(ferr_low, fl, ctx_tag, meta)

        return {
            "recompensa": recompensa,
            "receita_id": rec_alvo.receita_id if rec_alvo is not None else "",
            "promovida": promovida,
            "arquivadas": arquivadas,
        }

    def listar_receitas(
        self,
        ferramenta: Optional[str] = None,
        apenas_ativas: bool = True,
    ) -> List[Dict[str, Any]]:
        ferr_filtro = Path(str(ferramenta)).stem.lower() if ferramenta else None
        with self._lock:
            itens = [
                r.to_summary_dict()
                for r in self._receitas.values()
                if (not apenas_ativas or r.ativa)
                and (ferr_filtro is None or r.ferramenta == ferr_filtro)
            ]
        itens.sort(
            key=lambda d: (
                d["ferramenta"],
                -float(d.get("recompensa_suavizada", d["recompensa_media"])),
                -d["usos"],
                d["receita_id"],
            )
        )
        return itens

    def inspecionar_ferramenta(self, ferramenta: str) -> Dict[str, Any]:
        ferr_low = Path(str(ferramenta or "")).stem.lower()
        with self._lock:
            ativas = self.listar_receitas(ferr_low, apenas_ativas=True)
            arquivadas = [
                r.to_summary_dict()
                for r in self._receitas.values()
                if (not r.ativa) and r.ferramenta == ferr_low
            ]
            penalidades = [
                {"flag": fl, "contexto": tag, **meta}
                for (f_k, fl, tag), meta in sorted(self._penalidades_flag.items())
                if f_k == ferr_low and float(meta.get("penalidade", 0.0)) > 0.0
            ]
        return {
            "ferramenta": ferr_low,
            "politica_poda": "dominancia_wilson",
            "min_amostras_dominancia_wilson": self.min_amostras_dominancia_wilson,
            "teto_receitas_ativas": self.max_receitas_por_ferramenta,
            "total_ativas": len(ativas),
            "total_arquivadas": len(arquivadas),
            "receitas_ativas": ativas,
            "receitas_arquivadas": arquivadas,
            "penalidades_flags": penalidades,
        }

    def obter_resumo_status(self) -> Dict[str, Any]:
        with self._lock:
            ativas = [r for r in self._receitas.values() if r.ativa]
            arquivadas = [r for r in self._receitas.values() if not r.ativa]
            total_usos = sum(r.usos for r in self._receitas.values())
            total_suc = sum(r.sucessos for r in self._receitas.values())
            ferramentas = sorted({r.ferramenta for r in ativas})
            pen_ativas = sum(
                1 for meta in self._penalidades_flag.values() if float(meta.get("penalidade", 0.0)) > 0.01
            )
            top = sorted(ativas, key=lambda r: (r.recompensa_suavizada, r.usos), reverse=True)[:5]
        return {
            "alpha_linucb": self.alpha,
            "politica_poda": "dominancia_wilson",
            "min_amostras_dominancia_wilson": self.min_amostras_dominancia_wilson,
            "teto_receitas_por_ferramenta": self.max_receitas_por_ferramenta,
            "ferramentas_cobertas": ferramentas,
            "receitas_ativas": len(ativas),
            "receitas_arquivadas": len(arquivadas),
            "total_execucoes_aprendidas": total_usos,
            "taxa_sucesso_global": round(calcular_wilson_nythral_lb(total_suc, total_usos), 4) if total_usos > 0 else 0.0,
            "taxa_sucesso_global_bruta": round(total_suc / total_usos, 4) if total_usos > 0 else 0.0,
            "penalidades_flags_ativas": pen_ativas,
            "padroes_sondas_aprendidos": len(self._sondas_padroes),
            "erros_esquema_sondas_total": sum(
                int(m.get("n_erros_esquema", 0) or 0) for m in self._sondas_padroes.values()
            ),
            "top_receitas": [r.to_summary_dict() for r in top],
        }

    def verificar_finitude_matrizes(self) -> bool:
        """Verifica que todos os elementos de A_inv e b_vec nas receitas são finitos."""
        with self._lock:
            for rec in self._receitas.values():
                for linha in rec.A_inv:
                    for v in linha:
                        if not math.isfinite(float(v)):
                            return False
                for v in rec.b_vec:
                    if not math.isfinite(float(v)):
                        return False
        return True

    def limpar_penalidades_ferramenta(
        self,
        ferramenta: str,
        *,
        apenas_causas: Sequence[str] = ("CLI_SYNTAX_ERROR",),
    ) -> int:
        """
        Camada 4 (Discounted/Grammar-Aware Reset): zera penalidades obsoletas de uma
        ferramenta quando sua gramática no `tool_registry` ou montagem de argv evolui.
        """
        ferr_low = Path(str(ferramenta or "")).stem.lower()
        if not ferr_low:
            return 0
        causas_set = {str(c).strip().upper() for c in apenas_causas if str(c).strip()}
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        limpas = 0
        with self._lock:
            for (f_k, fl, tag), meta in list(self._penalidades_flag.items()):
                if f_k != ferr_low:
                    continue
                if float(meta.get("penalidade", 0.0)) <= 0.0:
                    continue
                ult_c = str(meta.get("ultima_causa", "") or "").strip().upper()
                if causas_set and ult_c and ult_c not in causas_set:
                    continue
                meta["penalidade"] = 0.0
                meta["ultima_causa"] = "RESET_GRAMATICA"
                meta["atualizado_em"] = agora
                self._persistir_penalidade(f_k, fl, tag, meta)
                limpas += 1
        return limpas

    def exportar_estado_snapshot(self) -> Dict[str, Any]:
        """Exporta estado completo das receitas LinUCB e penalidades de flag para checkpoint WAL."""
        with self._lock:
            return {
                "receitas": [
                    {
                        "receita_id": r.receita_id,
                        "ferramenta": r.ferramenta,
                        "args_template": list(r.args_template),
                        "timeout_sugerido_s": float(r.timeout_sugerido_s),
                        "prerequisitos": list(r.prerequisitos),
                        "A_inv": [[float(v) for v in row] for row in r.A_inv],
                        "b_vec": [float(v) for v in r.b_vec],
                        "usos": int(r.usos),
                        "sucessos": int(r.sucessos),
                        "yield_medio": float(r.yield_medio),
                        "latencia_media_ms": float(r.latencia_media_ms),
                        "recompensa_media": float(r.recompensa_media),
                        "ativa": bool(r.ativa),
                        "origem": r.origem,
                        "atualizado_em": r.atualizado_em,
                    }
                    for r in sorted(self._receitas.values(), key=lambda x: x.receita_id)
                ],
                "penalidades": [
                    {
                        "ferramenta": f_k,
                        "flag": fl,
                        "contexto_tag": tag,
                        **dict(meta),
                    }
                    for (f_k, fl, tag), meta in sorted(self._penalidades_flag.items())
                ],
                "sondas_padroes": [
                    dict(meta)
                    for _, meta in sorted(self._sondas_padroes.items())
                ],
            }

    def restaurar_estado_snapshot(self, snap: Mapping[str, Any]) -> None:
        """Restaura atomicamente receitas LinUCB, penalidades e padrões de sondas a partir de um snapshot WAL."""
        with self._lock:
            self._receitas.clear()
            for item in snap.get("receitas") or ():
                rec = ReceitaFerramentaML(
                    receita_id=str(item["receita_id"]),
                    ferramenta=str(item["ferramenta"]).lower(),
                    args_template=tuple(str(x) for x in item.get("args_template") or ()),
                    timeout_sugerido_s=float(item.get("timeout_sugerido_s", 15.0)),
                    prerequisitos=tuple(str(x) for x in item.get("prerequisitos") or ()),
                    A_inv=[[float(v) for v in row] for row in item["A_inv"]],
                    b_vec=[float(v) for v in item["b_vec"]],
                    usos=int(item.get("usos", 0)),
                    sucessos=int(item.get("sucessos", 0)),
                    yield_medio=float(item.get("yield_medio", 0.0)),
                    latencia_media_ms=float(item.get("latencia_media_ms", 0.0)),
                    recompensa_media=float(item.get("recompensa_media", 0.0)),
                    ativa=bool(item.get("ativa", True)),
                    origem=str(item.get("origem", "seed")),
                    atualizado_em=str(item.get("atualizado_em", "")),
                )
                self._receitas[rec.receita_id] = rec
            self._penalidades_flag.clear()
            for p_it in snap.get("penalidades") or ():
                chave = (str(p_it["ferramenta"]).lower(), str(p_it["flag"]), str(p_it["contexto_tag"]))
                self._penalidades_flag[chave] = {
                    "falhas": int(p_it.get("falhas", 0)),
                    "sucessos": int(p_it.get("sucessos", 0)),
                    "penalidade": float(p_it.get("penalidade", 0.0)),
                    "ultima_causa": str(p_it.get("ultima_causa", "")),
                    "atualizado_em": str(p_it.get("atualizado_em", "")),
                }
            self._sondas_padroes.clear()
            for s_it in snap.get("sondas_padroes") or ():
                chave_s, campos_s = normalizar_assinatura_estrutural_sonda(
                    s_it.get("assinatura_chave") or s_it
                )
                self._sondas_padroes[chave_s] = {
                    "assinatura_chave": chave_s,
                    **campos_s,
                    "n_exec": max(0, int(s_it.get("n_exec", 0) or 0)),
                    "k_provas": max(0, int(s_it.get("k_provas", 0) or 0)),
                    "n_erros_esquema": max(0, int(s_it.get("n_erros_esquema", 0) or 0)),
                    "n_negacoes_politica": max(0, int(s_it.get("n_negacoes_politica", 0) or 0)),
                    "ultimo_status_http": int(s_it.get("ultimo_status_http", 0) or 0),
                    "atualizado_em": str(s_it.get("atualizado_em", "")),
                }
            if self.db_gateway is not None:
                with self.db_gateway.transacao_escrita() as conn:
                    conn.execute("DELETE FROM ml_nythral_receitas")
                    conn.execute("DELETE FROM ml_nythral_flag_penalidades")
                    conn.execute("DELETE FROM ml_nythral_sondas_padroes")
                for rec in self._receitas.values():
                    self._persistir_receita(rec)
                for (f_k, fl, tag), meta in self._penalidades_flag.items():
                    self._persistir_penalidade(f_k, fl, tag, meta)
                for chave_s, meta_s in self._sondas_padroes.items():
                    self._persistir_sonda_padrao(chave_s, meta_s)

    def resetar(self) -> None:
        with self._lock:
            self._receitas.clear()
            self._penalidades_flag.clear()
            self._sondas_padroes.clear()
            if self.db_gateway is not None:
                with self.db_gateway.transacao_escrita() as conn:
                    conn.execute("DELETE FROM ml_nythral_receitas")
                    conn.execute("DELETE FROM ml_nythral_flag_penalidades")
                    conn.execute("DELETE FROM ml_nythral_sondas_padroes")
        self._garantir_seeds()


def gerar_chunks_full_scan_paralelo(
    alvo: str,
    max_spores_policy: int = 4,
    rate_limit_policy: int = 0,
    eh_root: bool = False,
) -> List[Dict[str, Any]]:
    """
    Divide a varredura completa TCP 1-65535 em chunks paralelos para Spores no Q2,
    respeitando estritamente `max_spores` e `rate_limit` da `PolicyEngine` (sem overrides hardcoded).
    """
    alvo_limpo = str(alvo or "").strip()
    if not alvo_limpo:
        return []
    n_chunks = max(1, min(4, int(max_spores_policy or 1)))
    if rate_limit_policy > 0 and rate_limit_policy < 20:
        n_chunks = 1

    faixas_padrao: Dict[int, Tuple[str, ...]] = {
        1: ("1-65535",),
        2: ("1-32768", "32769-65535"),
        3: ("1-21845", "21846-43690", "43691-65535"),
        4: ("1-16384", "16385-32768", "32769-49152", "49153-65535"),
    }
    faixas = faixas_padrao[n_chunks]
    scan_flag = "-sS" if eh_root else "-sT"
    tarefas: List[Dict[str, Any]] = []
    for faixa in faixas:
        args_chunk = [scan_flag, "-Pn", "-p", faixa, "--max-retries", "1"]
        if rate_limit_policy > 0:
            taxa_chunk = max(5, int(rate_limit_policy) // n_chunks)
            args_chunk.extend(["--max-rate", str(taxa_chunk)])
        else:
            args_chunk.extend(["--min-rate", "500"])
        tarefas.append(
            {
                "ferramenta": "nmap",
                "alvo": alvo_limpo,
                "args": args_chunk,
                "dominio": "cli",
                "faixa_portas": faixa,
            }
        )
    return tarefas
