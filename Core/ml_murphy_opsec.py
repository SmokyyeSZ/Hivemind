"""
Murphy ML — Motor Online de OPSEC, Controle Adaptativo de Cadência e Higiene de Sessão (ADR-026).

Terceiro cérebro ML de primeira classe da colônia HIVEMIND (ao lado de Yuki ML e Nythral ML),
implementado 100% em Python stdlib (< 1 ms na CPU, zero mocks, SQLite WAL + SHA-256):

- Camada 1 — Determinística (ativa desde o Dia 1, nunca probabilística):
  1. Modulação adaptativa de cadência e concorrência (`ffuf -t/-rate`, `gobuster -t/--delay`,
     `nmap --max-rate/-T`, `web_sonda` pacing e jitter pré-despacho) sob sinais reais de
     rate-limit (`429`), bloqueios (`403`/WAF) e rajadas, respeitando sempre qualquer teto mais
     restritivo do `PolicyEngine` e a gramática real do `tool_registry` (`flags_permitidas`).
  2. Cálculo proporcional de `fator_timeout` e `timeout_minimo_sugerido_s` sempre que a cadência
     é reduzida, impedindo falsos `TIMEOUT_OR_STALL` e protegendo a Nythral ML de penalidades
     indevidas.
  3. Auditoria e limpeza 100% determinística de artefatos transitórios de sessão (`ml_murphy_auditorias`),
     garantindo encerramento limpo de arquivos temporários próprios sem tocar artefatos do operador.

- Camada 2 — Crítico Online de Risco de Detecção / Throttling (`P(alerta | tática, flags, alvo)`):
  - MLP online `12 -> 12 (tanh) -> 1 (sigmoid)` (Xavier, Adam `lr <= 0.01`, L2 weight decay,
    global L2 gradient clipping, perda Binary Cross-Entropy e Experience Replay de 500 amostras)
    fundido com prior Beta-Binomial e calibração monitorada por *Brier score*.
  - Warm-up conservador (`EPISODIOS_WARMUP_MURPHY = 20` episódios com sinal real): observa,
    registra e calibra sem impor bloqueios; após o warm-up, ativa-se em `PREDITIVO_ATIVO`
    como freio preditivo ajustando o perfil de cadência antes do disparo.

- Zero imposto de tokens no LLM: atua silenciosamente fora do `system_prompt` e do briefing LLM.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import hmac
import json
import logging
import math
import os
from pathlib import Path
import random
import re
import shutil
import sqlite3
import tempfile
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

logger = logging.getLogger("Hivemind.MurphyML")

DIM_CONTEXTO_MURPHY: int = 12
DIM_OCULTA_MURPHY: int = 12
TAXA_APRENDIZADO_MURPHY_PADRAO: float = 0.008
TAXA_APRENDIZADO_MURPHY_TETO: float = 0.01
CLIP_GRADIENTE_MURPHY: float = 1.0
WEIGHT_DECAY_MURPHY: float = 1e-4
ADAM_BETA1: float = 0.9
ADAM_BETA2: float = 0.999
ADAM_EPS: float = 1e-8
EPISODIOS_WARMUP_MURPHY: int = 20
PESO_MAX_MLP_MURPHY: float = 0.75
PESO_MAX_MLP_FUSAO_LOGODDS_MURPHY: float = 0.55
PLATT_MIN_AMOSTRAS_MURPHY: int = 16
PLATT_L2_REG_MURPHY: float = 0.35
PLATT_A_MIN_MURPHY: float = 0.50
PLATT_A_MAX_MURPHY: float = 2.60
PLATT_B_MIN_MURPHY: float = -1.50
PLATT_B_MAX_MURPHY: float = 2.20
JANELA_REPLAY_MURPHY: int = 500
NORMA_L2_MAX_MURPHY: float = 40.0
BRIER_ATENCAO_MURPHY: float = 0.45
TIMEOUT_TETO_ENGENHARIA_OPSEC_S: float = 240.0

_PREFIXOS_TEMP_HIVEMIND: Tuple[str, ...] = ("hm_ssh_askpass_", "hm_ssh_ctrl_")
_RE_KV_429_POS = re.compile(
    r"(?:^|[\s,;|(\[])(?:http_)?429\s*[:=]\s*([1-9]\d*)\b",
    re.IGNORECASE,
)
_RE_KV_403_POS = re.compile(
    r"(?:^|[\s,;|(\[])(?:http_)?403\s*[:=]\s*([1-9]\d*)\b",
    re.IGNORECASE,
)
_RE_KV_WAF_POS = re.compile(
    r"(?:^|[\s,;|(\[])(?:waf|waf_detectado)\s*[:=]\s*(?:true|1|yes|sim)\b",
    re.IGNORECASE,
)
_RE_KV_ARMADILHA_POS = re.compile(
    r"(?:^|[\s,;|(\[])(?:armadilha|armadilha_detectada)\s*[:=]\s*(?:true|1|yes|sim)\b",
    re.IGNORECASE,
)
_RE_KV_SINAIS_STRIP = re.compile(
    r"(?:^|[\s,;|(\[])(?:(?:http_)?(?:429|403)\s*[:=]\s*\d+|"
    r"(?:waf|waf_detectado|armadilha|armadilha_detectada)\s*[:=]\s*(?:true|false|0|1|yes|no|sim|nao))\b",
    re.IGNORECASE,
)
_RE_HTTP_429 = re.compile(
    r"(?:HTTP/\d(?:\.\d)?\s+429\b|\bStatus\s*[:=]\s*429\b|\bcode\s*[:=]\s*429\b|"
    r"\b429\s+too\s+many\s+requests\b|\btoo\s+many\s+requests\b|\brate[- ]?limit(?:ed|ing|er)?\b)",
    re.IGNORECASE,
)
_RE_HTTP_403 = re.compile(
    r"(?:HTTP/\d(?:\.\d)?\s+403\b|\bStatus\s*[:=]\s*403\b|\bcode\s*[:=]\s*403\b|"
    r"\b403\s+forbidden\b|\bforbidden\b)",
    re.IGNORECASE,
)
_RE_WAF_SINAL = re.compile(
    r"(?:\bcloudflare\b|\bcf-ray\b|\bakamai\b|\bmod_security\b|\bmodsecurity\b|"
    r"\baccess\s+denied\b|\bblocked\s+by\b|\bx-waf\b|"
    r"\bwaf\s+(?:block(?:ed|ing)?|detect(?:ed|ado)?|trigger(?:ed)?|alert|intercep|ativo))",
    re.IGNORECASE,
)
_RE_SSH_NEG = re.compile(r"(?:permission denied|authentication failed|too many authentication)", re.IGNORECASE)
_RE_NMAP_FILT = re.compile(r"(\d+)\s+filtered\s+tcp\s+ports", re.IGNORECASE)
_RE_ARMADILHA_SINAL = re.compile(
    r"(?:x-blueteam-trap\s*:\s*[^\r\n]+|x-blueteam-sensor\s*:\s*canary-honeypot|sentinel-honeypot|sentinela_blue_team_acionada)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class PerfilOpsec:
    """Especificação imutável de um nível operacional de cadência e moderação da Murphy."""

    nome: str
    nivel: int
    ffuf_max_threads: int
    ffuf_rate: int
    gobuster_max_threads: int
    gobuster_delay_ms: int
    nmap_max_rate: int
    nmap_max_timing: int
    web_delay_s: float
    jitter_s: float
    fator_timeout: float
    descricao: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nome": self.nome,
            "nivel": int(self.nivel),
            "ffuf_max_threads": int(self.ffuf_max_threads),
            "ffuf_rate": int(self.ffuf_rate),
            "gobuster_max_threads": int(self.gobuster_max_threads),
            "gobuster_delay_ms": int(self.gobuster_delay_ms),
            "nmap_max_rate": int(self.nmap_max_rate),
            "nmap_max_timing": int(self.nmap_max_timing),
            "web_delay_s": float(self.web_delay_s),
            "jitter_s": float(self.jitter_s),
            "fator_timeout": float(self.fator_timeout),
            "descricao": self.descricao,
        }


CATALOGO_PERFIS_OPSEC: Tuple[PerfilOpsec, ...] = (
    PerfilOpsec(
        nome="NORMAL",
        nivel=0,
        ffuf_max_threads=5,
        ffuf_rate=12,
        gobuster_max_threads=5,
        gobuster_delay_ms=80,
        nmap_max_rate=0,
        nmap_max_timing=4,
        web_delay_s=0.0,
        jitter_s=0.0,
        fator_timeout=1.0,
        descricao="Cadência padrão com guarda anti-rajada para fuzzers web.",
    ),
    PerfilOpsec(
        nome="CAUTELOSO",
        nivel=1,
        ffuf_max_threads=3,
        ffuf_rate=8,
        gobuster_max_threads=3,
        gobuster_delay_ms=150,
        nmap_max_rate=150,
        nmap_max_timing=3,
        web_delay_s=0.12,
        jitter_s=0.15,
        fator_timeout=1.6,
        descricao="Redução moderada de cadência sob primeiros sinais de 429/403/WAF.",
    ),
    PerfilOpsec(
        nome="FURTIVO",
        nivel=2,
        ffuf_max_threads=2,
        ffuf_rate=4,
        gobuster_max_threads=2,
        gobuster_delay_ms=300,
        nmap_max_rate=60,
        nmap_max_timing=2,
        web_delay_s=0.20,
        jitter_s=0.35,
        fator_timeout=2.5,
        descricao="Cadência baixa e espaçada diante de throttling recorrente ou risco elevado.",
    ),
    PerfilOpsec(
        nome="FANTASMA",
        nivel=3,
        ffuf_max_threads=1,
        ffuf_rate=2,
        gobuster_max_threads=1,
        gobuster_delay_ms=500,
        nmap_max_rate=25,
        nmap_max_timing=2,
        web_delay_s=0.30,
        jitter_s=0.60,
        fator_timeout=4.0,
        descricao="Cadência mínima de preservação operacional sob pressão severa de rate-limit.",
    ),
)

MAPA_PERFIS_OPSEC: Dict[str, PerfilOpsec] = {p.nome: p for p in CATALOGO_PERFIS_OPSEC}
ORDEM_PERFIS_OPSEC: Tuple[str, ...] = tuple(p.nome for p in CATALOGO_PERFIS_OPSEC)


@dataclass(frozen=True)
class TecnicaOpsecRegistrada:
    """Registro extensível de capacidades OPSEC/higiene acopláveis à Murphy."""

    tecnica_id: str
    categoria: str
    nivel_minimo: int
    ferramentas: Tuple[str, ...]
    ativa: bool
    descricao: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tecnica_id": self.tecnica_id,
            "categoria": self.categoria,
            "nivel_minimo": int(self.nivel_minimo),
            "ferramentas": list(self.ferramentas),
            "ativa": bool(self.ativa),
            "descricao": self.descricao,
        }


CATALOGO_TECNICAS_OPSEC_PADRAO: Tuple[TecnicaOpsecRegistrada, ...] = (
    TecnicaOpsecRegistrada(
        tecnica_id="guarda_rajada_fuzzer_web",
        categoria="CADENCIA_HTTP",
        nivel_minimo=0,
        ferramentas=("ffuf", "gobuster"),
        ativa=True,
        descricao="Aplica teto determinístico de threads e taxa/delay em fuzzers web para evitar rajadas 429.",
    ),
    TecnicaOpsecRegistrada(
        tecnica_id="cadencia_adaptativa_scanner",
        categoria="CADENCIA_REDE",
        nivel_minimo=1,
        ferramentas=("nmap",),
        ativa=True,
        descricao="Modula --max-rate e timing -T no nmap sob sinais de firewall/WAF/throttling.",
    ),
    TecnicaOpsecRegistrada(
        tecnica_id="pacing_sonda_web",
        categoria="CADENCIA_HTTP",
        nivel_minimo=1,
        ferramentas=("web_sonda", "curl"),
        ativa=True,
        descricao="Aplica espaçamento inicial entre requisições HTTP na varredura de superfície.",
    ),
    TecnicaOpsecRegistrada(
        tecnica_id="jitter_pre_despacho",
        categoria="TEMPORIZACAO",
        nivel_minimo=1,
        ferramentas=("*",),
        ativa=True,
        descricao="Insere pausa determinística/controlada pré-despacho em perfis CAUTELOSO..FANTASMA.",
    ),
    TecnicaOpsecRegistrada(
        tecnica_id="limpeza_deterministica_sessao",
        categoria="HIGIENE_SESSAO",
        nivel_minimo=0,
        ferramentas=("*",),
        ativa=True,
        descricao="Audita e remove artefatos transitórios registrados da sessão em SQLite WAL.",
    ),
)


@dataclass(frozen=True)
class ContextoOpsecMurphy:
    """Vetor de contexto de 12 features normalizadas para predição de risco na Murphy ML."""

    bias: float = 1.0
    alvo_remoto: float = 0.0
    eh_fuzzer_web: float = 0.0
    eh_scanner_portas: float = 0.0
    eh_full_scan: float = 0.0
    intensidade_concorrencia: float = 0.0
    tem_tls_ou_web: float = 0.0
    waf_observado_alvo: float = 0.0
    rate_429_observado_alvo: float = 0.0
    paranoia_campo: float = 0.0
    postura_red: float = 1.0
    evasao_ativa_norm: float = 0.0
    ferramenta: str = ""
    tatica_id: str = ""

    def como_vetor(self) -> List[float]:
        def _c(v: float) -> float:
            val = float(v)
            if not math.isfinite(val):
                return 0.0
            return max(-1.0, min(1.0, val))

        return [
            _c(self.bias),
            _c(self.alvo_remoto),
            _c(self.eh_fuzzer_web),
            _c(self.eh_scanner_portas),
            _c(self.eh_full_scan),
            _c(self.intensidade_concorrencia),
            _c(self.tem_tls_ou_web),
            _c(self.waf_observado_alvo),
            _c(self.rate_429_observado_alvo),
            _c(self.paranoia_campo),
            _c(self.postura_red),
            _c(self.evasao_ativa_norm),
        ]

    def chave_prior(self) -> str:
        f_tag = Path(str(self.ferramenta or "generica")).stem.lower() or "generica"
        band_conc = "alta" if self.intensidade_concorrencia >= 0.6 else "baixa"
        band_def = "waf" if (self.waf_observado_alvo >= 0.5 or self.rate_429_observado_alvo >= 0.3) else "limpo"
        return f"{f_tag}|{band_conc}|{band_def}"


@dataclass(frozen=True)
class DecisaoOpsecMurphy:
    """Decisão imutável pré-execução da Murphy ML com modulação de flags e timeout proporcional."""

    perfil_opsec: str
    args_modulados: Tuple[str, ...]
    modificado: bool
    jitter_s: float
    delay_web_s: float
    prob_deteccao_prevista: float
    prob_prior: float
    prob_mlp: float
    peso_mlp_aplicado: float
    modo_ml: str
    motivos: Tuple[str, ...]
    fator_timeout: float = 1.0
    timeout_minimo_sugerido_s: float = 0.0
    cadencia_reduzida: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "perfil_opsec": self.perfil_opsec,
            "args_modulados": list(self.args_modulados),
            "modificado": bool(self.modificado),
            "jitter_s": round(float(self.jitter_s), 4),
            "delay_web_s": round(float(self.delay_web_s), 4),
            "prob_deteccao_prevista": round(float(self.prob_deteccao_prevista), 4),
            "prob_prior": round(float(self.prob_prior), 4),
            "prob_mlp": round(float(self.prob_mlp), 4),
            "peso_mlp_aplicado": round(float(self.peso_mlp_aplicado), 4),
            "modo_ml": self.modo_ml,
            "motivos": list(self.motivos),
            "fator_timeout": round(float(self.fator_timeout), 3),
            "timeout_minimo_sugerido_s": round(float(self.timeout_minimo_sugerido_s), 2),
            "cadencia_reduzida": bool(self.cadencia_reduzida),
        }


@dataclass(frozen=True)
class RelatorioLimpezaOpsec:
    """Resultado determinístico da auditoria e limpeza de artefatos transitórios da sessão."""

    escopo: str
    limpo: bool
    itens_verificados: int
    itens_removidos: int
    itens_pendentes: Tuple[str, ...]
    detalhes: Tuple[str, ...]
    duracao_ms: float
    timestamp: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "escopo": self.escopo,
            "limpo": bool(self.limpo),
            "itens_verificados": int(self.itens_verificados),
            "itens_removidos": int(self.itens_removidos),
            "itens_pendentes": list(self.itens_pendentes),
            "detalhes": list(self.detalhes),
            "duracao_ms": round(float(self.duracao_ms), 3),
            "timestamp": self.timestamp,
        }


def _sigmoid(x: float) -> float:
    xc = max(-35.0, min(35.0, float(x)))
    return 1.0 / (1.0 + math.exp(-xc))


def _logit(p: float) -> float:
    pc = max(1e-4, min(1.0 - 1e-4, float(p)))
    return math.log(pc / (1.0 - pc))


def _chave_prior_de_vetor(ferramenta: str, vec: Sequence[float]) -> str:
    f_tag = Path(str(ferramenta or "generica")).stem.lower() or "generica"
    intens = float(vec[5]) if len(vec) > 5 else 0.0
    waf = float(vec[7]) if len(vec) > 7 else 0.0
    r429 = float(vec[8]) if len(vec) > 8 else 0.0
    band_conc = "alta" if intens >= 0.6 else "baixa"
    band_def = "waf" if (waf >= 0.5 or r429 >= 0.3) else "limpo"
    return f"{f_tag}|{band_conc}|{band_def}"


def _normalizar_alvo_chave(alvo: str) -> str:
    s = str(alvo or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    if "/" in s:
        s = s.split("/", 1)[0]
    if s.startswith("[") and "]" in s:
        return s[1 : s.index("]")]
    if s.count(":") == 1 and s.split(":", 1)[1].isdigit():
        return s.split(":", 1)[0]
    return s


def _extrair_int_flag(args: Sequence[str], flags: Sequence[str]) -> Optional[int]:
    for idx, tok in enumerate(args):
        for fl in flags:
            if tok == fl and idx + 1 < len(args):
                try:
                    return int(str(args[idx + 1]).strip())
                except ValueError:
                    return None
            if tok.startswith(f"{fl}="):
                try:
                    return int(tok.split("=", 1)[1].strip())
                except ValueError:
                    return None
    return None


def _extrair_delay_ms_gobuster(args: Sequence[str]) -> int:
    for idx, tok in enumerate(args):
        val = ""
        if tok == "--delay" and idx + 1 < len(args):
            val = str(args[idx + 1]).strip().lower()
        elif tok.startswith("--delay="):
            val = tok.split("=", 1)[1].strip().lower()
        if not val:
            continue
        try:
            if val.endswith("ms"):
                return max(0, int(float(val[:-2])))
            if val.endswith("s"):
                return max(0, int(float(val[:-1]) * 1000.0))
            return max(0, int(float(val)))
        except ValueError:
            return 0
    return 0


def _extrair_wordlist_linhas(args: Sequence[str]) -> int:
    caminho = ""
    for idx, tok in enumerate(args):
        if tok in ("-w", "--wordlist") and idx + 1 < len(args):
            caminho = str(args[idx + 1]).split(":", 1)[0].strip()
            break
        if tok.startswith("--wordlist="):
            caminho = tok.split("=", 1)[1].split(":", 1)[0].strip()
            break
    if not caminho:
        return 100
    p = Path(caminho)
    if not p.is_file():
        return 100
    try:
        cont = 0
        with p.open("r", encoding="utf-8", errors="ignore") as f:
            for linha in f:
                s = linha.strip()
                if s and not s.startswith("#"):
                    cont += 1
                if cont >= 5000:
                    break
        return max(10, cont)
    except OSError:
        return 100


def _definir_ou_substituir_flag(
    args: List[str],
    flag: str,
    valor: str,
    *,
    aliases: Sequence[str] = (),
) -> Tuple[List[str], bool]:
    alvos = tuple({flag, *aliases})
    novo: List[str] = []
    substituido = False
    alterado = False
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in alvos:
            if not substituido:
                val_ant = args[i + 1] if i + 1 < len(args) else ""
                novo.extend([flag, valor])
                if val_ant != valor or tok != flag:
                    alterado = True
                substituido = True
            i += 2 if (i + 1 < len(args) and not args[i + 1].startswith("-")) else 1
            continue
        casou_eq = False
        for fl in alvos:
            if tok.startswith(f"{fl}="):
                val_ant = tok.split("=", 1)[1]
                if not substituido:
                    novo.extend([flag, valor])
                    if val_ant != valor or fl != flag:
                        alterado = True
                    substituido = True
                casou_eq = True
                break
        if casou_eq:
            i += 1
            continue
        novo.append(tok)
        i += 1
    if not substituido:
        novo.extend([flag, valor])
        alterado = True
    return novo, alterado


def _remover_flag_com_valor(args: List[str], flag: str) -> Tuple[List[str], bool]:
    novo: List[str] = []
    removido = False
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == flag:
            removido = True
            i += 2 if (i + 1 < len(args) and not args[i + 1].startswith("-")) else 1
            continue
        if tok.startswith(f"{flag}="):
            removido = True
            i += 1
            continue
        novo.append(tok)
        i += 1
    return novo, removido


def extrair_sinais_deteccao_saida(
    stdout: str = "",
    stderr: str = "",
    causa: str = "SUCESSO",
) -> Dict[str, Any]:
    """Extrai sinais objetivos de throttling, WAF ou rejeição da saída real de uma ferramenta."""
    txt = f"{stdout or ''}\n{stderr or ''}"
    # 1) Chaves estruturadas (ex.: 429=0, 403=0, waf=False NÃO disparam falso positivo;
    # apenas contagens positivas >=1 ou booleanos verdadeiros contam como detecção real).
    n_429_kv = sum(int(m.group(1)) for m in _RE_KV_429_POS.finditer(txt))
    n_403_kv = sum(int(m.group(1)) for m in _RE_KV_403_POS.finditer(txt))
    waf_kv = bool(_RE_KV_WAF_POS.search(txt))
    armadilha_kv = bool(_RE_KV_ARMADILHA_POS.search(txt))

    # Remove chaves estruturadas antes da varredura livre para evitar dupla contagem ou falso positivo em '=0'/'=False'
    txt_livre = _RE_KV_SINAIS_STRIP.sub(" ", txt)
    n_429 = n_429_kv + len(_RE_HTTP_429.findall(txt_livre))
    n_403 = n_403_kv + len(_RE_HTTP_403.findall(txt_livre))
    waf = waf_kv or bool(_RE_WAF_SINAL.search(txt_livre))
    ssh_rej = bool(_RE_SSH_NEG.search(txt_livre))
    m_filt = _RE_NMAP_FILT.search(txt_livre)
    portas_filt = int(m_filt.group(1)) if m_filt else 0
    honeypot_hits = len(_RE_ARMADILHA_SINAL.findall(txt_livre)) + (1 if armadilha_kv else 0)
    armadilha_det = honeypot_hits > 0
    causa_u = str(causa or "").upper()
    timeout_ev = 1 if causa_u == "TIMEOUT_OR_STALL" else 0
    return {
        "http_429": n_429,
        "http_403": n_403,
        "waf_detectado": waf,
        "rajadas": 1 if n_429 >= 3 else 0,
        "portas_filtered": portas_filt,
        "ssh_rejeitado": ssh_rej,
        "timeouts": timeout_ev,
        "armadilha_detectada": armadilha_det,
        "honeypot_hits": honeypot_hits,
    }


_FAMILIAS_FLAGS_OPSEC: Dict[str, Tuple[str, ...]] = {
    "concorrencia": ("-t", "--threads", "-threads", "-c", "--concurrency", "-j", "--jobs"),
    "taxa": ("--max-rate", "-rate", "--rate", "--limit-rate"),
    "atraso_s": ("--delay", "-Pause", "--pause", "--wait", "--sleep"),
    "timeout_s": ("--max-time", "-m", "--timeout", "--host-timeout", "-maxtime"),
    "silencioso": ("-q", "--quiet"),
}

# Matriz de perda Bayesiana E[Loss(k)] = p * C_det(k, postura) + (1 - p) * C_lat(k).
# Sob RED (peso_stealth=1.0), fronteiras de transição: 0.44 / 0.65 / 0.85.
# Sob BLUE (peso_stealth=0.60, auditoria autorizada), fronteiras: 0.567 / 0.756 / 0.904.
_CUSTO_DETECCAO_POR_PERFIL_RED: Tuple[float, ...] = (1.00, 0.65, 0.30, 0.05)
_CUSTO_LATENCIA_POR_PERFIL: Tuple[float, ...] = (0.00, 0.275, 0.925, 2.342)


def selecionar_perfil_custo_bayesiano(
    prob_deteccao: float,
    *,
    postura_red: float | bool = 1.0,
) -> Tuple[int, float]:
    """
    Seleciona o nível OPSEC (0..3) que minimiza a perda esperada Bayesiana:
        k* = argmin_k [ p * C_det(k, postura) + (1 - p) * C_lat(k) ]
    Retorna `(nivel_otimo, perda_esperada_minima)`.
    """
    p = max(0.0, min(1.0, float(prob_deteccao)))
    if isinstance(postura_red, bool):
        peso_stealth = 1.0 if postura_red else 0.60
    else:
        peso_stealth = 1.0 if float(postura_red) > 0.0 else 0.60
    melhor_k = 0
    menor_perda = float("inf")
    for k in range(len(CATALOGO_PERFIS_OPSEC)):
        c_det = _CUSTO_DETECCAO_POR_PERFIL_RED[k] * peso_stealth
        c_lat = _CUSTO_LATENCIA_POR_PERFIL[k]
        perda = (p * c_det) + ((1.0 - p) * c_lat)
        if perda < menor_perda:
            menor_perda = perda
            melhor_k = k
    return melhor_k, round(menor_perda, 6)


def construir_contexto_opsec(
    *,
    ferramenta: str,
    args: Sequence[str] = (),
    alvo: str = "",
    tatica_id: str = "",
    tem_tls_ou_web: bool = False,
    waf_observado: bool = False,
    rate_429_observado: int = 0,
    paranoia_campo: float = 0.0,
    postura_missao: str = "RED",
    perfil_atual_nivel: int = 0,
) -> ContextoOpsecMurphy:
    """Constrói `ContextoOpsecMurphy` (12 features) a partir de telemetria real pré-execução."""
    ferr = Path(str(ferramenta or "")).stem.lower()
    args_s = [str(a).strip() for a in (args or ()) if str(a).strip()]
    alvo_norm = _normalizar_alvo_chave(alvo)
    alvo_remoto = 0.0 if alvo_norm in ("", "local", "localhost", "127.0.0.1", "::1") else 1.0
    eh_fuzzer = 1.0 if ferr in ("ffuf", "gobuster", "dirsearch", "feroxbuster", "wfuzz") else 0.0
    eh_scanner = 1.0 if ferr in ("nmap", "masscan", "rustscan") else 0.0
    eh_full = 1.0 if (
        eh_scanner >= 0.5
        and (
            any(a in ("-p-", "-p1-65535", "-p0-65535") for a in args_s)
            or ("-p" in args_s and any(a in ("-", "1-65535", "0-65535") for a in args_s))
        )
    ) else 0.0

    # Intensidade de concorrência/taxa estimada em [0, 1]
    intensidade = 0.20
    if ferr in ("ffuf", "gobuster"):
        t_val = _extrair_int_flag(args_s, ("-t", "--threads"))
        rate_val = _extrair_int_flag(args_s, ("-rate",))
        delay_ms = _extrair_delay_ms_gobuster(args_s)
        if rate_val is not None and rate_val > 0:
            intensidade = min(1.0, float(rate_val) / 25.0)
        elif delay_ms > 0:
            intensidade = min(1.0, max(0.05, 100.0 / float(delay_ms + 50)))
        else:
            th = t_val if (t_val is not None and t_val > 0) else 20
            intensidade = min(1.0, 0.45 + float(th) / 20.0)
    elif ferr == "nmap":
        max_r = _extrair_int_flag(args_s, ("--max-rate",))
        min_r = _extrair_int_flag(args_s, ("--min-rate",))
        if max_r is not None and max_r > 0:
            intensidade = min(1.0, float(max_r) / 400.0)
        elif min_r is not None and min_r > 0:
            intensidade = min(1.0, float(min_r) / 500.0)
        elif any(a in ("-T4", "-T5") for a in args_s):
            intensidade = 0.75
        elif any(a in ("-T1", "-T2") for a in args_s):
            intensidade = 0.25
        else:
            intensidade = 0.45
    elif ferr in ("web_sonda", "curl"):
        intensidade = 0.35 if ferr == "web_sonda" else 0.15
    elif ferr == "validador_ofensivo":
        intensidade = 0.50
    else:
        # Inferência genérica de intensidade operacional para qualquer ferramenta do tool_registry
        t_gen = _extrair_int_flag(args_s, ("-t", "--threads", "-c", "--concurrency", "-j"))
        r_gen = _extrair_int_flag(args_s, ("--rate", "-rate", "--max-rate"))
        if r_gen is not None and r_gen > 0:
            intensidade = min(1.0, float(r_gen) / 50.0)
        elif t_gen is not None and t_gen > 0:
            intensidade = min(1.0, 0.25 + float(t_gen) / 25.0)
        elif any(a in ("-a", "--all", "-r", "--recursive", "-A") for a in args_s):
            intensidade = 0.55
        elif ferr in ("nikto", "sqlmap", "hydra", "nuclei"):
            intensidade = 0.65
        else:
            intensidade = 0.20

    tatica_norm = str(tatica_id or "").strip().lower()
    if tatica_norm == "validacao_ofensiva_controlada":
        intensidade = max(intensidade, 0.50)

    postura_red = 1.0 if str(postura_missao or "RED").strip().upper() != "BLUE" else -1.0
    rate_429_norm = min(1.0, max(0.0, float(rate_429_observado)) / 10.0)
    evasao_norm = min(1.0, max(0.0, float(perfil_atual_nivel)) / 3.0)

    return ContextoOpsecMurphy(
        bias=1.0,
        alvo_remoto=alvo_remoto,
        eh_fuzzer_web=eh_fuzzer,
        eh_scanner_portas=eh_scanner,
        eh_full_scan=eh_full,
        intensidade_concorrencia=round(intensidade, 4),
        tem_tls_ou_web=1.0
        if (
            tem_tls_ou_web
            or eh_fuzzer >= 0.5
            or ferr in ("web_sonda", "curl", "validador_ofensivo")
            or tatica_norm == "validacao_ofensiva_controlada"
        )
        else 0.0,
        waf_observado_alvo=1.0 if waf_observado else 0.0,
        rate_429_observado_alvo=round(rate_429_norm, 4),
        paranoia_campo=max(0.0, min(1.0, float(paranoia_campo))),
        postura_red=postura_red,
        evasao_ativa_norm=round(evasao_norm, 4),
        ferramenta=ferr,
        tatica_id=str(tatica_id or ""),
    )


class MotorMLOpsecMurphy:
    """
    Motor Online de OPSEC, Controle Adaptativo de Cadência e Crítico de Risco da Murphy.

    Combina:
    - Camada 1 Determinística (ativa desde o Dia 1): modulação de flags de cadência,
      escalonamento proporcional de timeout e auditoria/limpeza determinística de rastros.
    - Camada 2 ML Online: MLP `12 -> 12 (tanh) -> 1 (sigmoid)` + prior Beta-Binomial,
      Adam `lr <= 0.01`, L2, clipping global, Experience Replay `500`, SHA-256 em SQLite WAL.
    """

    def __init__(
        self,
        db_gateway: Optional[Any] = None,
        *,
        taxa_aprendizado: float = TAXA_APRENDIZADO_MURPHY_PADRAO,
        clip_norma: float = CLIP_GRADIENTE_MURPHY,
        episodios_warmup: int = EPISODIOS_WARMUP_MURPHY,
        semente: int = 73,
    ) -> None:
        self.db_gateway = db_gateway
        self.taxa_aprendizado = max(1e-4, min(TAXA_APRENDIZADO_MURPHY_TETO, float(taxa_aprendizado)))
        self.clip_norma = max(0.1, float(clip_norma))
        self.episodios_warmup = max(1, int(episodios_warmup))
        self._lock = threading.RLock()
        self._rng = random.Random(int(semente))

        self.W1: List[List[float]] = []
        self.b1: List[float] = []
        self.W2: List[float] = []
        self.b2: float = 0.0

        self._m_w1: List[List[float]] = []
        self._v_w1: List[List[float]] = []
        self._m_b1: List[float] = []
        self._v_b1: List[float] = []
        self._m_w2: List[float] = []
        self._v_w2: List[float] = []
        self._m_b2: float = 0.0
        self._v_b2: float = 0.0
        self._adam_step: int = 0

        self.episodios_totais: int = 0
        self.episodios_com_sinal: int = 0
        self.soma_brier: float = 0.0
        self._brier_recentes: List[float] = []
        self.sha256_ultimo: str = ""
        self.corrupcao_boot_detectada: bool = False
        self.motivo_corrupcao_boot: str = ""
        self._priors: Dict[str, Tuple[float, float]] = {}
        self._replay_buffer: List[Tuple[List[float], float]] = []
        self._replay_chaves_prior: List[str] = []
        self._platt_a: float = 1.0
        self._platt_b: float = 0.0
        self._tecnicas: Dict[str, TecnicaOpsecRegistrada] = {
            t.tecnica_id: t for t in CATALOGO_TECNICAS_OPSEC_PADRAO
        }
        self._estado_alvo_sessao: Dict[str, Dict[str, Any]] = {}
        self._artefatos_transientes: Set[str] = set()

        self._inicializar_pesos(semente=semente)
        self._inicializar_priors_padrao()
        if self.db_gateway is not None:
            self._garantir_tabelas()
            self._carregar_do_banco()

    @property
    def ml_opsec(self) -> "MotorMLOpsecMurphy":
        """Simetria de contrato com `yuki.ml_taticas` e `nythral.ml_ferramentas`."""
        return self

    def registrar_tecnica_opsec(self, tecnica: TecnicaOpsecRegistrada) -> None:
        """Registra ou atualiza uma técnica OPSEC no catálogo extensível da Murphy."""
        with self._lock:
            self._tecnicas[tecnica.tecnica_id] = tecnica

    def listar_tecnicas_opsec(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [t.to_dict() for t in self._tecnicas.values()]

    def _inicializar_pesos(self, semente: int = 73) -> None:
        rng = random.Random(int(semente))
        lim1 = math.sqrt(6.0 / float(DIM_CONTEXTO_MURPHY + DIM_OCULTA_MURPHY))
        lim2 = math.sqrt(6.0 / float(DIM_OCULTA_MURPHY + 1))
        self.W1 = [
            [round(rng.uniform(-lim1, lim1), 6) for _ in range(DIM_CONTEXTO_MURPHY)]
            for _ in range(DIM_OCULTA_MURPHY)
        ]
        self.b1 = [0.0 for _ in range(DIM_OCULTA_MURPHY)]
        self.W2 = [round(rng.uniform(-lim2, lim2), 6) for _ in range(DIM_OCULTA_MURPHY)]
        self.b2 = -0.5  # prior inicial conservador (~0.38)
        self.episodios_totais = 0
        self.episodios_com_sinal = 0
        self.soma_brier = 0.0
        self._brier_recentes = []
        self._platt_a = 1.0
        self._platt_b = 0.0
        self.corrupcao_boot_detectada = False
        self.motivo_corrupcao_boot = ""
        self._resetar_momentos_adam()
        self.sha256_ultimo = self._calcular_sha256_pesos()

    def _resetar_momentos_adam(self) -> None:
        self._m_w1 = [[0.0] * DIM_CONTEXTO_MURPHY for _ in range(DIM_OCULTA_MURPHY)]
        self._v_w1 = [[0.0] * DIM_CONTEXTO_MURPHY for _ in range(DIM_OCULTA_MURPHY)]
        self._m_b1 = [0.0] * DIM_OCULTA_MURPHY
        self._v_b1 = [0.0] * DIM_OCULTA_MURPHY
        self._m_w2 = [0.0] * DIM_OCULTA_MURPHY
        self._v_w2 = [0.0] * DIM_OCULTA_MURPHY
        self._m_b2 = 0.0
        self._v_b2 = 0.0
        self._adam_step = 0

    def _inicializar_priors_padrao(self) -> None:
        self._priors = {
            "ffuf|alta|limpo": (2.2, 2.8),
            "ffuf|alta|waf": (4.5, 1.0),
            "ffuf|baixa|limpo": (1.0, 4.5),
            "ffuf|baixa|waf": (2.0, 3.0),
            "gobuster|alta|waf": (4.0, 1.2),
            "gobuster|baixa|limpo": (1.0, 4.5),
            "nmap|alta|waf": (3.2, 1.8),
            "nmap|baixa|limpo": (1.0, 5.0),
            "web_sonda|baixa|waf": (2.4, 2.6),
            "web_sonda|baixa|limpo": (1.0, 4.5),
            "curl|baixa|limpo": (1.0, 6.0),
            "validador_ofensivo|baixa|limpo": (1.4, 4.0),
            "validador_ofensivo|baixa|waf": (3.0, 2.0),
        }

    def _garantir_tabelas(self) -> None:
        if self.db_gateway is None:
            return
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ml_murphy_modelo (
                    id                  INTEGER PRIMARY KEY CHECK(id = 1),
                    dim_entrada         INTEGER NOT NULL,
                    dim_oculta          INTEGER NOT NULL,
                    w1_json             TEXT    NOT NULL CHECK(json_valid(w1_json)),
                    b1_json             TEXT    NOT NULL CHECK(json_valid(b1_json)),
                    w2_json             TEXT    NOT NULL CHECK(json_valid(w2_json)),
                    b2_val              REAL    NOT NULL DEFAULT -0.5,
                    episodios_totais    INTEGER NOT NULL DEFAULT 0,
                    episodios_com_sinal INTEGER NOT NULL DEFAULT 0,
                    soma_brier          REAL    NOT NULL DEFAULT 0.0,
                    priors_json         TEXT    NOT NULL CHECK(json_valid(priors_json)),
                    sha256_pesos        TEXT    NOT NULL,
                    atualizado_em       TEXT    NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ml_murphy_experiencias (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    ferramenta    TEXT    NOT NULL,
                    tatica_id     TEXT    NOT NULL,
                    alvo          TEXT    NOT NULL,
                    perfil_opsec  TEXT    NOT NULL,
                    contexto_json TEXT    NOT NULL CHECK(json_valid(contexto_json)),
                    prob_prevista REAL    NOT NULL,
                    deteccao_real REAL    NOT NULL,
                    sinais_json   TEXT    NOT NULL CHECK(json_valid(sinais_json)),
                    criado_em     TEXT    NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_murphy_exp_id_desc
                ON ml_murphy_experiencias(id DESC)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ml_murphy_auditorias (
                    id                INTEGER PRIMARY KEY AUTOINCREMENT,
                    escopo            TEXT    NOT NULL,
                    limpo             INTEGER NOT NULL DEFAULT 1,
                    itens_verificados INTEGER NOT NULL DEFAULT 0,
                    itens_removidos   INTEGER NOT NULL DEFAULT 0,
                    detalhes_json     TEXT    NOT NULL CHECK(json_valid(detalhes_json)),
                    duracao_ms        REAL    NOT NULL DEFAULT 0.0,
                    criado_em         TEXT    NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_murphy_aud_id_desc
                ON ml_murphy_auditorias(id DESC)
                """
            )

    @staticmethod
    def _calcular_sha256_de_campos(
        w1: Sequence[Sequence[float]],
        b1: Sequence[float],
        w2: Sequence[float],
        b2: float,
        episodios_totais: int,
        episodios_com_sinal: int,
    ) -> str:
        payload = {
            "dim_entrada": DIM_CONTEXTO_MURPHY,
            "dim_oculta": DIM_OCULTA_MURPHY,
            "W1": [[round(float(v), 7) if math.isfinite(float(v)) else "NONFINITE" for v in linha] for linha in w1],
            "b1": [round(float(v), 7) if math.isfinite(float(v)) else "NONFINITE" for v in b1],
            "W2": [round(float(v), 7) if math.isfinite(float(v)) else "NONFINITE" for v in w2],
            "b2": round(float(b2), 7) if math.isfinite(float(b2)) else "NONFINITE",
            "episodios_totais": int(episodios_totais),
            "episodios_com_sinal": int(episodios_com_sinal),
        }
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def _calcular_sha256_pesos(self) -> str:
        return self._calcular_sha256_de_campos(
            self.W1,
            self.b1,
            self.W2,
            self.b2,
            self.episodios_totais,
            self.episodios_com_sinal,
        )

    @staticmethod
    def _converter_float_finito(valor: Any, campo: str) -> float:
        if isinstance(valor, bool) or valor is None:
            raise ValueError(f"valor_invalido:{campo}")
        num = float(valor)
        if not math.isfinite(num):
            raise ValueError(f"peso_nao_finito:{campo}")
        return num

    @staticmethod
    def _converter_int_nao_negativo(valor: Any, campo: str) -> int:
        if isinstance(valor, bool) or valor is None:
            raise ValueError(f"valor_invalido:{campo}")
        num = int(valor)
        if num < 0:
            raise ValueError(f"valor_negativo:{campo}")
        return num

    @classmethod
    def validar_payload_persistido(
        cls,
        *,
        dim_entrada: Any,
        dim_oculta: Any,
        w1_raw: Any,
        b1_raw: Any,
        w2_raw: Any,
        b2_raw: Any,
        episodios_totais: Any,
        episodios_com_sinal: Any,
        sha256_salvo: Any,
        soma_brier: Any = 0.0,
        priors_raw: Any = None,
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """
        Valida integridade estrutural, finitude numérica e digest SHA-256 de um payload
        candidato de `ml_murphy_modelo` ANTES de ativar pesos em memória (ADR-040).
        """
        sha_salvo_s = str(sha256_salvo or "").strip()
        if not sha_salvo_s:
            return False, "sha256_ausente_em_registro_persistido", None

        try:
            dim_e = cls._converter_int_nao_negativo(dim_entrada, "dim_entrada")
            dim_h = cls._converter_int_nao_negativo(dim_oculta, "dim_oculta")
            if dim_e != DIM_CONTEXTO_MURPHY or dim_h != DIM_OCULTA_MURPHY:
                return (
                    False,
                    f"dimensao_invalida(entrada={dim_e},oculta={dim_h})",
                    None,
                )

            w1_obj = json.loads(w1_raw) if isinstance(w1_raw, str) else w1_raw
            b1_obj = json.loads(b1_raw) if isinstance(b1_raw, str) else b1_raw
            w2_obj = json.loads(w2_raw) if isinstance(w2_raw, str) else w2_raw

            if (
                not isinstance(w1_obj, list)
                or len(w1_obj) != DIM_OCULTA_MURPHY
                or not isinstance(b1_obj, list)
                or len(b1_obj) != DIM_OCULTA_MURPHY
                or not isinstance(w2_obj, list)
                or len(w2_obj) != DIM_OCULTA_MURPHY
            ):
                return False, "estrutura_invalida:dimensoes_tensores", None

            w1_f: List[List[float]] = []
            for idx_r, linha in enumerate(w1_obj):
                if not isinstance(linha, list) or len(linha) != DIM_CONTEXTO_MURPHY:
                    return False, f"estrutura_invalida:W1_linha_{idx_r}", None
                w1_f.append(
                    [cls._converter_float_finito(v, f"W1[{idx_r}][{idx_c}]") for idx_c, v in enumerate(linha)]
                )

            b1_f = [cls._converter_float_finito(v, f"b1[{idx}]") for idx, v in enumerate(b1_obj)]
            w2_f = [cls._converter_float_finito(v, f"W2[{idx}]") for idx, v in enumerate(w2_obj)]
            b2_f = cls._converter_float_finito(b2_raw, "b2")
            ep_tot = cls._converter_int_nao_negativo(episodios_totais, "episodios_totais")
            ep_sin = cls._converter_int_nao_negativo(episodios_com_sinal, "episodios_com_sinal")
            soma_br_f = cls._converter_float_finito(0.0 if soma_brier is None else soma_brier, "soma_brier")

            priors_ok: Dict[str, Tuple[float, float]] = {}
            if priors_raw is not None:
                priors_obj = json.loads(priors_raw) if isinstance(priors_raw, str) else priors_raw
                if not isinstance(priors_obj, Mapping):
                    return False, "estrutura_invalida:priors_json", None
                for k, ab in priors_obj.items():
                    if not isinstance(ab, (list, tuple)) or len(ab) != 2:
                        return False, f"estrutura_invalida:prior_{k}", None
                    a_f = cls._converter_float_finito(ab[0], f"prior[{k}][0]")
                    b_f = cls._converter_float_finito(ab[1], f"prior[{k}][1]")
                    priors_ok[str(k)] = (a_f, b_f)
        except json.JSONDecodeError as exc:
            return False, f"json_corrompido:{exc.msg}", None
        except (ValueError, TypeError) as exc:
            return False, str(exc) or "payload_invalido", None

        sha_calc = cls._calcular_sha256_de_campos(w1_f, b1_f, w2_f, b2_f, ep_tot, ep_sin)
        if not hmac.compare_digest(sha_calc, sha_salvo_s):
            return (
                False,
                f"divergencia_sha256(esperado={sha_salvo_s[:12]},obtido={sha_calc[:12]})",
                None,
            )

        return (
            True,
            "",
            {
                "W1": w1_f,
                "b1": b1_f,
                "W2": w2_f,
                "b2": b2_f,
                "episodios_totais": ep_tot,
                "episodios_com_sinal": ep_sin,
                "soma_brier": soma_br_f,
                "priors": priors_ok,
                "sha256": sha_salvo_s,
            },
        )

    def _carregar_do_banco(self) -> None:
        if self.db_gateway is None:
            return

        def _ler(conn: sqlite3.Connection) -> Tuple[Optional[Tuple[Any, ...]], List[Tuple[Any, ...]]]:
            mod = conn.execute(
                """
                SELECT dim_entrada, dim_oculta, w1_json, b1_json, w2_json, b2_val,
                       episodios_totais, episodios_com_sinal, soma_brier, priors_json, sha256_pesos
                FROM ml_murphy_modelo
                WHERE id = 1
                """
            ).fetchone()
            exps = conn.execute(
                """
                SELECT ferramenta, contexto_json, deteccao_real
                FROM ml_murphy_experiencias
                ORDER BY id DESC
                LIMIT ?
                """,
                (JANELA_REPLAY_MURPHY,),
            ).fetchall()
            return mod, exps

        mod_row, exp_rows = self.db_gateway.executar_leitura(_ler)
        if mod_row is None:
            self._persistir_modelo()
            return

        valido, motivo_erro, dados_ok = self.validar_payload_persistido(
            dim_entrada=mod_row[0],
            dim_oculta=mod_row[1],
            w1_raw=mod_row[2],
            b1_raw=mod_row[3],
            w2_raw=mod_row[4],
            b2_raw=mod_row[5],
            episodios_totais=mod_row[6],
            episodios_com_sinal=mod_row[7],
            soma_brier=mod_row[8],
            priors_raw=mod_row[9],
            sha256_salvo=mod_row[10],
        )
        if not valido or dados_ok is None:
            self.corrupcao_boot_detectada = True
            self.motivo_corrupcao_boot = motivo_erro or "integridade_murphy_invalida"
            self._replay_buffer.clear()
            self._replay_chaves_prior.clear()
            self._platt_a = 1.0
            self._platt_b = 0.0
            logger.warning(
                "[MURPHY-ML] Integridade violada no boot (%s); pesos adulterados rejeitados e inicialização limpa preservada.",
                self.motivo_corrupcao_boot,
            )
            return

        self.W1 = dados_ok["W1"]
        self.b1 = dados_ok["b1"]
        self.W2 = dados_ok["W2"]
        self.b2 = dados_ok["b2"]
        self.episodios_totais = dados_ok["episodios_totais"]
        self.episodios_com_sinal = dados_ok["episodios_com_sinal"]
        self.soma_brier = dados_ok["soma_brier"]
        self.sha256_ultimo = dados_ok["sha256"]
        self.corrupcao_boot_detectada = False
        self.motivo_corrupcao_boot = ""
        for k, ab in dados_ok["priors"].items():
            self._priors[k] = ab

        self._replay_buffer.clear()
        self._replay_chaves_prior.clear()
        for ferr_r, ctx_j, y_r in reversed(exp_rows):
            try:
                vec_obj = json.loads(str(ctx_j))
                if not isinstance(vec_obj, list) or len(vec_obj) != DIM_CONTEXTO_MURPHY:
                    continue
                vec = [self._converter_float_finito(v, "replay_x") for v in vec_obj]
                y_val = self._converter_float_finito(y_r, "replay_y")
                self._replay_buffer.append((vec, y_val))
                self._replay_chaves_prior.append(_chave_prior_de_vetor(str(ferr_r or "generica"), vec))
            except (ValueError, TypeError, json.JSONDecodeError) as exc_e:
                logger.debug("[MURPHY-ML] Experiência ignorada ao recarregar replay: %s", exc_e)
        self._recalibrar_platt_online()

    def _persistir_modelo(self) -> None:
        self.sha256_ultimo = self._calcular_sha256_pesos()
        if self.db_gateway is None:
            return
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        priors_ser = {k: [round(float(a), 4), round(float(b), 4)] for k, (a, b) in self._priors.items()}
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                INSERT INTO ml_murphy_modelo (
                    id, dim_entrada, dim_oculta, w1_json, b1_json, w2_json, b2_val,
                    episodios_totais, episodios_com_sinal, soma_brier, priors_json,
                    sha256_pesos, atualizado_em
                ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    dim_entrada = excluded.dim_entrada,
                    dim_oculta = excluded.dim_oculta,
                    w1_json = excluded.w1_json,
                    b1_json = excluded.b1_json,
                    w2_json = excluded.w2_json,
                    b2_val = excluded.b2_val,
                    episodios_totais = excluded.episodios_totais,
                    episodios_com_sinal = excluded.episodios_com_sinal,
                    soma_brier = excluded.soma_brier,
                    priors_json = excluded.priors_json,
                    sha256_pesos = excluded.sha256_pesos,
                    atualizado_em = excluded.atualizado_em
                """,
                (
                    DIM_CONTEXTO_MURPHY,
                    DIM_OCULTA_MURPHY,
                    json.dumps(self.W1, separators=(",", ":")),
                    json.dumps(self.b1, separators=(",", ":")),
                    json.dumps(self.W2, separators=(",", ":")),
                    float(self.b2),
                    int(self.episodios_totais),
                    int(self.episodios_com_sinal),
                    float(self.soma_brier),
                    json.dumps(priors_ser, separators=(",", ":"), sort_keys=True),
                    self.sha256_ultimo,
                    agora,
                ),
            )

    def _forward_mlp(self, x: Sequence[float]) -> Tuple[float, List[float]]:
        h: List[float] = []
        for j in range(DIM_OCULTA_MURPHY):
            soma = self.b1[j]
            wj = self.W1[j]
            for i in range(DIM_CONTEXTO_MURPHY):
                soma += wj[i] * float(x[i])
            h.append(math.tanh(max(-20.0, min(20.0, soma))))
        logit = self.b2
        for j in range(DIM_OCULTA_MURPHY):
            logit += self.W2[j] * h[j]
        return _sigmoid(logit), h

    def _aplicar_passo_bce_adam(
        self,
        x: Sequence[float],
        y: float,
        *,
        lr_efetivo: Optional[float] = None,
    ) -> float:
        p, h = self._forward_mlp(x)
        err = p - float(y)

        grad_w2 = [err * h[j] + WEIGHT_DECAY_MURPHY * self.W2[j] for j in range(DIM_OCULTA_MURPHY)]
        grad_b2 = err
        grad_w1: List[List[float]] = []
        grad_b1: List[float] = []
        for j in range(DIM_OCULTA_MURPHY):
            dh = err * self.W2[j] * (1.0 - h[j] * h[j])
            grad_b1.append(dh)
            grad_w1.append([dh * float(x[i]) + WEIGHT_DECAY_MURPHY * self.W1[j][i] for i in range(DIM_CONTEXTO_MURPHY)])

        norma_sq = grad_b2 * grad_b2
        for g in grad_w2:
            norma_sq += g * g
        for g in grad_b1:
            norma_sq += g * g
        for linha in grad_w1:
            for g in linha:
                norma_sq += g * g
        norma = math.sqrt(norma_sq)
        escala = (self.clip_norma / norma) if (norma > self.clip_norma and norma > 0.0) else 1.0

        self._adam_step += 1
        t = self._adam_step
        lr = self.taxa_aprendizado if lr_efetivo is None else float(lr_efetivo)
        bc1 = 1.0 - (ADAM_BETA1 ** t)
        bc2 = 1.0 - (ADAM_BETA2 ** t)

        g_b2 = grad_b2 * escala
        self._m_b2 = ADAM_BETA1 * self._m_b2 + (1.0 - ADAM_BETA1) * g_b2
        self._v_b2 = ADAM_BETA2 * self._v_b2 + (1.0 - ADAM_BETA2) * g_b2 * g_b2
        self.b2 -= lr * (self._m_b2 / bc1) / (math.sqrt(self._v_b2 / bc2) + ADAM_EPS)

        for j in range(DIM_OCULTA_MURPHY):
            g2 = grad_w2[j] * escala
            self._m_w2[j] = ADAM_BETA1 * self._m_w2[j] + (1.0 - ADAM_BETA1) * g2
            self._v_w2[j] = ADAM_BETA2 * self._v_w2[j] + (1.0 - ADAM_BETA2) * g2 * g2
            self.W2[j] -= lr * (self._m_w2[j] / bc1) / (math.sqrt(self._v_w2[j] / bc2) + ADAM_EPS)

            gb1 = grad_b1[j] * escala
            self._m_b1[j] = ADAM_BETA1 * self._m_b1[j] + (1.0 - ADAM_BETA1) * gb1
            self._v_b1[j] = ADAM_BETA2 * self._v_b1[j] + (1.0 - ADAM_BETA2) * gb1 * gb1
            self.b1[j] -= lr * (self._m_b1[j] / bc1) / (math.sqrt(self._v_b1[j] / bc2) + ADAM_EPS)

            for i in range(DIM_CONTEXTO_MURPHY):
                g1 = grad_w1[j][i] * escala
                self._m_w1[j][i] = ADAM_BETA1 * self._m_w1[j][i] + (1.0 - ADAM_BETA1) * g1
                self._v_w1[j][i] = ADAM_BETA2 * self._v_w1[j][i] + (1.0 - ADAM_BETA2) * g1 * g1
                self.W1[j][i] -= lr * (self._m_w1[j][i] / bc1) / (math.sqrt(self._v_w1[j][i] / bc2) + ADAM_EPS)

        p_clip = max(1e-6, min(1.0 - 1e-6, p))
        return -(float(y) * math.log(p_clip) + (1.0 - float(y)) * math.log(1.0 - p_clip))

    def obter_peso_mlp(self) -> float:
        with self._lock:
            return round(
                min(
                    PESO_MAX_MLP_MURPHY,
                    PESO_MAX_MLP_MURPHY * (float(self.episodios_com_sinal) / float(self.episodios_warmup)),
                ),
                4,
            )

    def modo_ml_atual(self) -> str:
        with self._lock:
            return "PREDITIVO_ATIVO" if self.episodios_com_sinal >= self.episodios_warmup else "OBSERVACAO_WARMUP"

    @staticmethod
    def _combinar_logodds_raw(
        prob_prior: float,
        prob_mlp: float,
        w_ml: float,
        n_stratum: float,
    ) -> Tuple[float, float]:
        """Funde prior Beta-Binomial e MLP em espaço log-odds ponderado pela evidência do estrato."""
        w_cap = min(PESO_MAX_MLP_FUSAO_LOGODDS_MURPHY, max(0.0, float(w_ml)))
        if w_cap <= 0.0:
            return _logit(prob_prior), 0.0
        w_eff = w_cap / (1.0 + max(0.0, float(n_stratum) - 5.0) / 15.0)
        w_eff = max(0.25 * w_cap, min(w_cap, w_eff))
        z_raw = (1.0 - w_eff) * _logit(prob_prior) + w_eff * _logit(prob_mlp)
        return z_raw, w_eff

    def _recalibrar_platt_online(self) -> Tuple[float, float]:
        """Ajusta calibração Platt (a, b) com regularização L2 em Python puro sobre o replay buffer."""
        n = len(self._replay_buffer)
        if n < PLATT_MIN_AMOSTRAS_MURPHY or len(self._replay_chaves_prior) != n:
            self._platt_a = 1.0
            self._platt_b = 0.0
            return self._platt_a, self._platt_b
        n_pos = sum(1 for _, yr in self._replay_buffer if float(yr) >= 0.5)
        if n_pos < 3 or (n - n_pos) < 3:
            self._platt_a = 1.0
            self._platt_b = 0.0
            return self._platt_a, self._platt_b

        w_ml = self.obter_peso_mlp()
        zs: List[float] = []
        ys: List[float] = []
        for (vec, y_r), chave_p in zip(self._replay_buffer, self._replay_chaves_prior):
            a_p, b_p = self._priors.get(chave_p, (1.5, 3.5))
            p_pri = max(0.01, min(0.99, a_p / max(1e-6, a_p + b_p)))
            p_mlp, _ = self._forward_mlp(vec)
            z_raw, _ = self._combinar_logodds_raw(p_pri, p_mlp, w_ml, a_p + b_p)
            zs.append(z_raw)
            ys.append(float(y_r))

        a_cal = 1.0
        b_cal = 0.0
        reg = PLATT_L2_REG_MURPHY
        for _ in range(20):
            ga = reg * (a_cal - 1.0)
            gb = reg * b_cal
            haa = reg
            hbb = reg
            hab = 0.0
            for z, y in zip(zs, ys):
                q = _sigmoid(a_cal * z + b_cal)
                diff = q - y
                w = max(1e-6, q * (1.0 - q))
                ga += diff * z
                gb += diff
                haa += w * z * z
                hbb += w
                hab += w * z
            det = haa * hbb - hab * hab
            if abs(det) < 1e-12:
                break
            da = (hbb * ga - hab * gb) / det
            db = (-hab * ga + haa * gb) / det
            a_cal = max(PLATT_A_MIN_MURPHY, min(PLATT_A_MAX_MURPHY, a_cal - 0.5 * da))
            b_cal = max(PLATT_B_MIN_MURPHY, min(PLATT_B_MAX_MURPHY, b_cal - 0.5 * db))
        self._platt_a = round(a_cal, 6)
        self._platt_b = round(b_cal, 6)
        return self._platt_a, self._platt_b

    def prever_risco_deteccao(self, ctx: ContextoOpsecMurphy) -> Tuple[float, float, float, float, str]:
        """Retorna `(prob_final, prob_prior, prob_mlp, peso_mlp, modo_ml)` calibrado em < 0.2 ms."""
        with self._lock:
            chave = ctx.chave_prior()
            alpha, beta = self._priors.get(chave, (1.5, 3.5))
            prob_prior = max(0.01, min(0.99, alpha / max(1e-6, alpha + beta)))
            prob_mlp, _ = self._forward_mlp(ctx.como_vetor())
            w_ml = self.obter_peso_mlp()
            z_raw, _ = self._combinar_logodds_raw(prob_prior, prob_mlp, w_ml, alpha + beta)
            prob_cal = _sigmoid(self._platt_a * z_raw + self._platt_b)
            prob_final = max(0.005, min(0.985, prob_cal))
            modo = self.modo_ml_atual()
            return (
                round(prob_final, 4),
                round(prob_prior, 4),
                round(prob_mlp, 4),
                w_ml,
                modo,
            )

    def _obter_estado_sessao_alvo(self, alvo: str) -> Dict[str, Any]:
        chave = _normalizar_alvo_chave(alvo) or "local"
        return self._estado_alvo_sessao.setdefault(
            chave,
            {
                "sinais_429": 0,
                "sinais_403": 0,
                "waf_detectado": False,
                "rajadas": 0,
                "portas_filtered": 0,
                "ssh_rejeitado": 0,
                "timeouts": 0,
                "armadilhas": 0,
                "paranoia_max": 0.0,
            },
        )

    def obter_perfil_atual_alvo(self, alvo: str) -> str:
        with self._lock:
            est = self._obter_estado_sessao_alvo(alvo)
            return self._resolver_perfil_deterministico(est, paranoia_atual=float(est.get("paranoia_max", 0.0)))

    @staticmethod
    def _resolver_perfil_deterministico(est_alvo: Mapping[str, Any], paranoia_atual: float = 0.0) -> str:
        c429 = int(est_alvo.get("sinais_429", 0) or 0)
        c403 = int(est_alvo.get("sinais_403", 0) or 0)
        waf = bool(est_alvo.get("waf_detectado", False))
        raj = int(est_alvo.get("rajadas", 0) or 0)
        arm = int(est_alvo.get("armadilhas", 0) or 0)
        par = max(float(paranoia_atual), float(est_alvo.get("paranoia_max", 0.0) or 0.0))

        if c429 >= 10 or raj >= 5 or arm >= 2 or (waf and c429 >= 3) or par >= 0.80:
            return "FANTASMA"
        if c429 >= 3 or raj >= 2 or arm >= 1 or (waf and c403 >= 3) or par >= 0.55:
            return "FURTIVO"
        if c429 >= 1 or waf or c403 >= 3 or raj >= 1 or par >= 0.30:
            return "CAUTELOSO"
        return "NORMAL"

    @staticmethod
    def _flag_permitida(flag: str, flags_permitidas: Optional[Sequence[str]]) -> bool:
        if flags_permitidas is None:
            return True
        conjunto = {str(f).strip() for f in flags_permitidas if str(f).strip()}
        if not conjunto:
            return True
        if flag in conjunto:
            return True
        # Alguns parsers --help registram -T como -T<0-5> ou -T
        if flag.startswith("-T") and any(f == "-T" or f.startswith("-T") for f in conjunto):
            return True
        return False

    @staticmethod
    def _calcular_timeout_opsec(
        ferramenta: str,
        args_mod: Sequence[str],
        perfil: PerfilOpsec,
        modificado: bool,
    ) -> Tuple[float, float, bool]:
        """
        Calcula `(fator_timeout, timeout_minimo_sugerido_s, cadencia_reduzida)` proporcional
        à cadência efetiva, prevenindo falsos TIMEOUT_OR_STALL sob desaceleração OPSEC.
        """
        ferr = Path(str(ferramenta or "")).stem.lower()
        fator = float(perfil.fator_timeout)
        timeout_min = 0.0
        cadencia_reduzida = bool(perfil.nivel > 0)

        if ferr == "ffuf":
            rate_ef = _extrair_int_flag(args_mod, ("-rate",))
            if rate_ef is not None and rate_ef > 0:
                n_linhas = _extrair_wordlist_linhas(args_mod)
                est_s = math.ceil(float(n_linhas) / float(max(1, rate_ef)))
                margem = max(15.0, 0.35 * float(est_s))
                timeout_min = min(TIMEOUT_TETO_ENGENHARIA_OPSEC_S, float(est_s) + margem + perfil.jitter_s)
                if perfil.nivel > 0 or modificado:
                    fator = max(fator, min(4.0, max(1.0, timeout_min / 35.0)))
                    cadencia_reduzida = True
        elif ferr == "gobuster":
            delay_ms = _extrair_delay_ms_gobuster(args_mod)
            threads = _extrair_int_flag(args_mod, ("-t", "--threads")) or max(1, perfil.gobuster_max_threads)
            if delay_ms > 0:
                n_linhas = _extrair_wordlist_linhas(args_mod)
                est_s = math.ceil((float(n_linhas) / float(max(1, threads))) * (float(delay_ms) / 1000.0))
                timeout_min = min(TIMEOUT_TETO_ENGENHARIA_OPSEC_S, float(est_s) + 20.0 + perfil.jitter_s)
                if perfil.nivel > 0 or modificado:
                    fator = max(fator, min(4.0, max(1.0, timeout_min / 35.0)))
                    cadencia_reduzida = True
        elif ferr == "nmap":
            max_r = _extrair_int_flag(args_mod, ("--max-rate",))
            eh_full = any(a in ("-p-", "-p1-65535", "-p0-65535") for a in args_mod) or (
                "-p" in args_mod and any(a in ("-", "1-65535", "0-65535") for a in args_mod)
            )
            if max_r is not None and max_r > 0:
                cadencia_reduzida = True
                if eh_full:
                    fator = max(fator, min(4.0, 300.0 / float(max(20, max_r))))
                    timeout_min = min(TIMEOUT_TETO_ENGENHARIA_OPSEC_S, max(90.0 * fator, 120.0))
                else:
                    fator = max(fator, min(3.5, 150.0 / float(max(20, max_r))))
                    timeout_min = min(TIMEOUT_TETO_ENGENHARIA_OPSEC_S, 45.0 * fator)
            elif perfil.nivel > 0:
                timeout_min = min(TIMEOUT_TETO_ENGENHARIA_OPSEC_S, (90.0 if eh_full else 45.0) * fator)
        elif ferr in ("web_sonda", "curl", "validador_ofensivo"):
            if perfil.web_delay_s > 0.0:
                cadencia_reduzida = True
                timeout_min = min(TIMEOUT_TETO_ENGENHARIA_OPSEC_S, 45.0 * fator + perfil.jitter_s)
        elif perfil.nivel > 0:
            timeout_min = min(TIMEOUT_TETO_ENGENHARIA_OPSEC_S, 15.0 * fator + perfil.jitter_s)

        return round(max(1.0, min(4.0, fator)), 3), round(max(0.0, timeout_min), 2), cadencia_reduzida

    def modular_comando_pre_execucao(
        self,
        ferramenta: str,
        args: Sequence[str],
        alvo: str,
        ctx_opsec: Optional[ContextoOpsecMurphy] = None,
        *,
        rate_limit_policy: int = 0,
        flags_permitidas: Optional[Sequence[str]] = None,
    ) -> DecisaoOpsecMurphy:
        """
        Camada 1 + Camada 2 (silenciosa, < 1 ms): seleciona perfil OPSEC, modula flags de
        cadência respeitando `PolicyEngine` e `flags_permitidas`, e calcula timeout proporcional.
        """
        ferr = Path(str(ferramenta or "")).stem.lower()
        args_in = [str(a) for a in (args or ())]
        motivos: List[str] = []

        with self._lock:
            est_alvo = self._obter_estado_sessao_alvo(alvo)
            par_eff = float(ctx_opsec.paranoia_campo) if ctx_opsec is not None else float(est_alvo.get("paranoia_max", 0.0))
            perfil_det_nome = self._resolver_perfil_deterministico(est_alvo, paranoia_atual=par_eff)
            perfil_eff = MAPA_PERFIS_OPSEC[perfil_det_nome]
            if perfil_eff.nivel > 0:
                motivos.append(
                    f"camada1_det={perfil_eff.nome}(429={est_alvo['sinais_429']},403={est_alvo['sinais_403']},waf={est_alvo['waf_detectado']},par={par_eff:.2f})"
                )

            ctx_eff = ctx_opsec or construir_contexto_opsec(
                ferramenta=ferr,
                args=args_in,
                alvo=alvo,
                waf_observado=bool(est_alvo["waf_detectado"]),
                rate_429_observado=int(est_alvo["sinais_429"]),
                paranoia_campo=par_eff,
                perfil_atual_nivel=perfil_eff.nivel,
            )
            prob_final, prob_prior, prob_mlp, peso_mlp, modo_ml = self.prever_risco_deteccao(ctx_eff)

            if modo_ml == "PREDITIVO_ATIVO":
                nivel_ml, perda_esp = selecionar_perfil_custo_bayesiano(
                    prob_final,
                    postura_red=ctx_eff.postura_red,
                )
                if nivel_ml > perfil_eff.nivel:
                    perfil_eff = CATALOGO_PERFIS_OPSEC[nivel_ml]
                    motivos.append(
                        f"camada2_preditivo={perfil_eff.nome}(P={prob_final:.2f},loss={perda_esp:.3f})"
                    )

            args_mod = list(args_in)
            modificado = False
            rate_pol = max(0, int(rate_limit_policy or 0))

            if ferr == "ffuf":
                # Guarda determinística anti-rajada ativa desde o Dia 1 (mesmo em NORMAL)
                rate_alvo = perfil_eff.ffuf_rate
                if rate_pol > 0:
                    rate_alvo = min(rate_alvo, rate_pol)
                rate_exist = _extrair_int_flag(args_mod, ("-rate",))
                if rate_exist is not None and rate_exist > 0:
                    rate_alvo = min(rate_exist, rate_alvo)

                max_t = perfil_eff.ffuf_max_threads
                t_exist = _extrair_int_flag(args_mod, ("-t", "--threads"))
                t_alvo = min(t_exist, max_t) if (t_exist is not None and t_exist > 0) else max_t

                if self._flag_permitida("-t", flags_permitidas):
                    args_mod, ch_t = _definir_ou_substituir_flag(args_mod, "-t", str(max(1, t_alvo)), aliases=("--threads",))
                    if ch_t:
                        modificado = True
                        motivos.append(f"ffuf_t={max(1, t_alvo)}")
                if self._flag_permitida("-rate", flags_permitidas):
                    args_mod, ch_r = _definir_ou_substituir_flag(args_mod, "-rate", str(max(1, rate_alvo)))
                    if ch_r:
                        modificado = True
                        motivos.append(f"ffuf_rate={max(1, rate_alvo)}")

            elif ferr == "gobuster":
                max_t = perfil_eff.gobuster_max_threads
                t_exist = _extrair_int_flag(args_mod, ("-t", "--threads"))
                t_alvo = min(t_exist, max_t) if (t_exist is not None and t_exist > 0) else max_t

                delay_alvo = perfil_eff.gobuster_delay_ms
                if rate_pol > 0:
                    delay_pol_ms = int(math.ceil(1000.0 / float(max(1, rate_pol))))
                    delay_alvo = max(delay_alvo, delay_pol_ms)
                delay_exist = _extrair_delay_ms_gobuster(args_mod)
                if delay_exist > 0:
                    delay_alvo = max(delay_exist, delay_alvo)

                if self._flag_permitida("-t", flags_permitidas):
                    args_mod, ch_t = _definir_ou_substituir_flag(args_mod, "-t", str(max(1, t_alvo)), aliases=("--threads",))
                    if ch_t:
                        modificado = True
                        motivos.append(f"gobuster_t={max(1, t_alvo)}")
                if self._flag_permitida("--delay", flags_permitidas):
                    args_mod, ch_d = _definir_ou_substituir_flag(args_mod, "--delay", f"{max(10, delay_alvo)}ms")
                    if ch_d:
                        modificado = True
                        motivos.append(f"gobuster_delay={max(10, delay_alvo)}ms")

            elif ferr == "nmap":
                aplicar_nmap = (perfil_eff.nivel > 0) or (rate_pol > 0)
                if aplicar_nmap:
                    rate_candidatos: List[int] = []
                    if perfil_eff.nmap_max_rate > 0:
                        rate_candidatos.append(perfil_eff.nmap_max_rate)
                    if rate_pol > 0:
                        rate_candidatos.append(rate_pol)
                    rate_exist = _extrair_int_flag(args_mod, ("--max-rate",))
                    if rate_exist is not None and rate_exist > 0:
                        rate_candidatos.append(rate_exist)
                    rate_nmap = min(rate_candidatos) if rate_candidatos else 0

                    if rate_nmap > 0 and self._flag_permitida("--max-rate", flags_permitidas):
                        min_exist = _extrair_int_flag(args_mod, ("--min-rate",))
                        if min_exist is not None and min_exist > rate_nmap:
                            args_mod, rem_mr = _remover_flag_com_valor(args_mod, "--min-rate")
                            if rem_mr:
                                modificado = True
                                motivos.append(f"nmap_rm_min_rate>{rate_nmap}")
                        args_mod, ch_nr = _definir_ou_substituir_flag(args_mod, "--max-rate", str(max(5, rate_nmap)))
                        if ch_nr:
                            modificado = True
                            motivos.append(f"nmap_max_rate={max(5, rate_nmap)}")

                    if perfil_eff.nivel > 0 and self._flag_permitida("-T", flags_permitidas):
                        novo_t: List[str] = []
                        t_alterado = False
                        for tok in args_mod:
                            if len(tok) == 3 and tok.startswith("-T") and tok[2].isdigit():
                                t_num = int(tok[2])
                                if t_num > perfil_eff.nmap_max_timing:
                                    novo_t.append(f"-T{perfil_eff.nmap_max_timing}")
                                    t_alterado = True
                                    continue
                            novo_t.append(tok)
                        if t_alterado:
                            args_mod = novo_t
                            modificado = True
                            motivos.append(f"nmap_T={perfil_eff.nmap_max_timing}")

            elif ferr not in ("web_sonda", "curl", "validador_ofensivo") and (perfil_eff.nivel > 0 or rate_pol > 0):
                # Modulação genérica dirigida por `flags_permitidas` do `tool_registry` (Regra 5/14)
                # para qualquer ferramenta CLI além das 5 legadas (ex.: nikto, tshark, dig, openssl, ncat, etc.)
                if flags_permitidas:
                    perm_set = {str(f).strip() for f in flags_permitidas if str(f).strip()}
                    # 1. Concorrência / threads
                    for fl_c in _FAMILIAS_FLAGS_OPSEC["concorrencia"]:
                        if fl_c in perm_set:
                            t_alvo = max(1, perfil_eff.ffuf_max_threads)
                            t_ex = _extrair_int_flag(args_mod, (fl_c,))
                            if t_ex is None or t_ex > t_alvo:
                                args_mod, ch_c = _definir_ou_substituir_flag(args_mod, fl_c, str(t_alvo))
                                if ch_c:
                                    modificado = True
                                    motivos.append(f"{ferr}_generico_{fl_c}={t_alvo}")
                            break
                    # 2. Taxa / rate limit
                    taxa_alvo = perfil_eff.ffuf_rate
                    if rate_pol > 0:
                        taxa_alvo = min(taxa_alvo, rate_pol)
                    for fl_r in _FAMILIAS_FLAGS_OPSEC["taxa"]:
                        if fl_r in perm_set and taxa_alvo > 0:
                            r_ex = _extrair_int_flag(args_mod, (fl_r,))
                            if r_ex is None or r_ex > taxa_alvo:
                                args_mod, ch_r = _definir_ou_substituir_flag(args_mod, fl_r, str(max(1, taxa_alvo)))
                                if ch_r:
                                    modificado = True
                                    motivos.append(f"{ferr}_generico_{fl_r}={max(1, taxa_alvo)}")
                            break
                    # 3. Atraso / pause quando perfil >= CAUTELOSO
                    if perfil_eff.nivel >= 1:
                        delay_s_alvo = max(1, int(math.ceil(float(perfil_eff.gobuster_delay_ms) / 1000.0)))
                        for fl_d in _FAMILIAS_FLAGS_OPSEC["atraso_s"]:
                            if fl_d in perm_set:
                                args_mod, ch_d = _definir_ou_substituir_flag(args_mod, fl_d, str(delay_s_alvo))
                                if ch_d:
                                    modificado = True
                                    motivos.append(f"{ferr}_generico_{fl_d}={delay_s_alvo}s")
                                break
                    # 4. Modo silencioso (-q/--quiet) quando perfil >= FURTIVO e suportado pela ferramenta
                    if perfil_eff.nivel >= 2:
                        for fl_q in _FAMILIAS_FLAGS_OPSEC["silencioso"]:
                            if fl_q in perm_set and fl_q not in args_mod:
                                args_mod.append(fl_q)
                                modificado = True
                                motivos.append(f"{ferr}_generico_{fl_q}")
                                break

            fator_to, to_min_s, cad_red = self._calcular_timeout_opsec(
                ferramenta=ferr,
                args_mod=args_mod,
                perfil=perfil_eff,
                modificado=modificado,
            )

            return DecisaoOpsecMurphy(
                perfil_opsec=perfil_eff.nome,
                args_modulados=tuple(args_mod),
                modificado=modificado,
                jitter_s=float(perfil_eff.jitter_s),
                delay_web_s=float(perfil_eff.web_delay_s),
                prob_deteccao_prevista=prob_final,
                prob_prior=prob_prior,
                prob_mlp=prob_mlp,
                peso_mlp_aplicado=peso_mlp,
                modo_ml=modo_ml,
                motivos=tuple(motivos),
                fator_timeout=fator_to,
                timeout_minimo_sugerido_s=to_min_s,
                cadencia_reduzida=cad_red,
            )

    def registrar_observacao_campo(
        self,
        *,
        ctx_opsec: ContextoOpsecMurphy,
        alvo: str,
        perfil_opsec: str = "NORMAL",
        http_429: int = 0,
        http_403: int = 0,
        waf_detectado: bool = False,
        rajadas: int = 0,
        portas_filtered: int = 0,
        ssh_rejeitado: bool = False,
        timeouts: int = 0,
        armadilha_detectada: bool = False,
        paranoia_campo: Optional[float] = None,
        session_id: str = "",
    ) -> Dict[str, Any]:
        """
        Alimenta Camada 1 (estado volátil do alvo) e Camada 2 (MLP + prior + Brier + WAL)
        com telemetria real de detecção/throttling observada em campo.
        """
        with self._lock:
            est = self._obter_estado_sessao_alvo(alvo)
            est["sinais_429"] = int(est["sinais_429"]) + max(0, int(http_429))
            est["sinais_403"] = int(est["sinais_403"]) + max(0, int(http_403))
            if waf_detectado:
                est["waf_detectado"] = True
            est["rajadas"] = int(est["rajadas"]) + max(0, int(rajadas))
            est["portas_filtered"] = max(int(est["portas_filtered"]), max(0, int(portas_filtered)))
            if ssh_rejeitado:
                est["ssh_rejeitado"] = int(est["ssh_rejeitado"]) + 1
            est["timeouts"] = int(est["timeouts"]) + max(0, int(timeouts))
            if armadilha_detectada:
                est["armadilhas"] = int(est.get("armadilhas", 0) or 0) + 1
            par_v = float(paranoia_campo) if paranoia_campo is not None else float(ctx_opsec.paranoia_campo)
            est["paranoia_max"] = max(float(est["paranoia_max"]), max(0.0, min(1.0, par_v)))

            teve_sinal = bool(
                int(http_429) > 0
                or bool(waf_detectado)
                or bool(armadilha_detectada)
                or int(rajadas) > 0
                or int(http_403) >= 2
                or bool(ssh_rejeitado)
                or int(portas_filtered) >= 50
            )
            y_det = 1.0 if teve_sinal else 0.0

            prob_prev, _, _, _, _ = self.prever_risco_deteccao(ctx_opsec)
            brier_ep = (prob_prev - y_det) ** 2

            chave_p = ctx_opsec.chave_prior()
            a_ant, b_ant = self._priors.get(chave_p, (1.5, 3.5))
            # Decaimento suave se acumulado > 60 para manter adaptação online
            if (a_ant + b_ant) > 60.0:
                a_ant *= 0.90
                b_ant *= 0.90
            self._priors[chave_p] = (a_ant + y_det, b_ant + (1.0 - y_det))

            vec = ctx_opsec.como_vetor()
            bce_loss = self._aplicar_passo_bce_adam(vec, y_det)

            self.episodios_totais += 1
            if teve_sinal:
                self.episodios_com_sinal += 1
            self.soma_brier += brier_ep
            self._brier_recentes.append(brier_ep)
            if len(self._brier_recentes) > 20:
                self._brier_recentes = self._brier_recentes[-20:]

            self._replay_buffer.append((vec, y_det))
            self._replay_chaves_prior.append(chave_p)
            if len(self._replay_buffer) > JANELA_REPLAY_MURPHY:
                self._replay_buffer = self._replay_buffer[-JANELA_REPLAY_MURPHY:]
                self._replay_chaves_prior = self._replay_chaves_prior[-JANELA_REPLAY_MURPHY:]

            if self.episodios_totais % 5 == 0 and len(self._replay_buffer) >= 4:
                pos_buf = [it for it in self._replay_buffer if float(it[1]) >= 0.5]
                neg_buf = [it for it in self._replay_buffer if float(it[1]) < 0.5]
                if pos_buf and neg_buf:
                    amostra_rep = self._rng.sample(pos_buf, min(4, len(pos_buf))) + self._rng.sample(
                        neg_buf, min(4, len(neg_buf))
                    )
                else:
                    amostra_rep = self._rng.sample(self._replay_buffer, min(8, len(self._replay_buffer)))
                for x_r, y_r in amostra_rep:
                    self._aplicar_passo_bce_adam(x_r, y_r, lr_efetivo=self.taxa_aprendizado * 0.5)

            self._recalibrar_platt_online()

            sinais_dict = {
                "http_429": int(http_429),
                "http_403": int(http_403),
                "waf_detectado": bool(waf_detectado),
                "armadilha_detectada": bool(armadilha_detectada),
                "rajadas": int(rajadas),
                "portas_filtered": int(portas_filtered),
                "ssh_rejeitado": bool(ssh_rejeitado),
                "timeouts": int(timeouts),
            }
            sid_limpo = str(session_id or "").strip()
            if sid_limpo:
                sinais_dict["session_id"] = sid_limpo
            if self.db_gateway is not None:
                agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                with self.db_gateway.transacao_escrita() as conn:
                    conn.execute(
                        """
                        INSERT INTO ml_murphy_experiencias (
                            ferramenta, tatica_id, alvo, perfil_opsec, contexto_json,
                            prob_prevista, deteccao_real, sinais_json, criado_em
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            str(ctx_opsec.ferramenta or "generica"),
                            str(ctx_opsec.tatica_id or ""),
                            _normalizar_alvo_chave(alvo) or "local",
                            str(perfil_opsec or "NORMAL"),
                            json.dumps(vec, separators=(",", ":")),
                            round(float(prob_prev), 6),
                            float(y_det),
                            json.dumps(sinais_dict, separators=(",", ":")),
                            agora,
                        ),
                    )
                    conn.execute(
                        """
                        DELETE FROM ml_murphy_experiencias
                        WHERE id NOT IN (
                            SELECT id FROM ml_murphy_experiencias ORDER BY id DESC LIMIT ?
                        )
                        """,
                        (JANELA_REPLAY_MURPHY,),
                    )
            self._persistir_modelo()

            novo_perfil = self._resolver_perfil_deterministico(est, paranoia_atual=float(est["paranoia_max"]))
            return {
                "atualizado": True,
                "deteccao_real": y_det,
                "teve_sinal": teve_sinal,
                "prob_prevista": round(prob_prev, 4),
                "brier_episodio": round(brier_ep, 4),
                "brier_medio": round(self.soma_brier / float(max(1, self.episodios_totais)), 4),
                "bce_loss": round(bce_loss, 4),
                "episodios_totais": self.episodios_totais,
                "episodios_com_sinal": self.episodios_com_sinal,
                "modo_ml": self.modo_ml_atual(),
                "perfil_recomendado_alvo": novo_perfil,
                "sha256": self.sha256_ultimo[:16],
            }

    def registrar_artefato_transiente(self, caminho: str | os.PathLike[str]) -> None:
        """Registra caminho transitório da sessão para limpeza 100% determinística ao final."""
        p_txt = str(caminho or "").strip()
        if not p_txt:
            return
        with self._lock:
            self._artefatos_transientes.add(os.path.abspath(p_txt))

    @staticmethod
    def _eh_caminho_protegido_operador(caminho_abs: str) -> bool:
        partes = Path(caminho_abs).parts
        return "Artefatos_Lab" in partes

    def auditar_e_limpar_rastros_sessao(
        self,
        escopo: str,
        *,
        caminhos_extras: Sequence[str | os.PathLike[str]] = (),
        verificar_temp_hivemind: bool = True,
        idade_orfao_s: float = 300.0,
    ) -> RelatorioLimpezaOpsec:
        """
        Auditoria e limpeza 100% determinística (Camada 1 — nunca probabilística).

        Remove apenas artefatos transitórios explicitamente registrados/informados e diretórios
        temporários órfãos com prefixo `hm_ssh_askpass_*`/`hm_ssh_ctrl_*` sob `tempfile.gettempdir()`
        pertencentes ao UID atual. Nunca remove arquivos em `Artefatos_Lab/`.
        """
        t0 = time.perf_counter()
        escopo_s = str(escopo or "sessao").strip() or "sessao"
        agora_ts = time.time()
        agora_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        uid_atual = os.getuid() if hasattr(os, "getuid") else None

        alvos_explicitos: List[str] = []
        with self._lock:
            alvos_explicitos.extend(sorted(self._artefatos_transientes))
            self._artefatos_transientes.clear()
        for ext in caminhos_extras:
            ext_s = str(ext or "").strip()
            if ext_s:
                abs_e = os.path.abspath(ext_s)
                if abs_e not in alvos_explicitos:
                    alvos_explicitos.append(abs_e)

        verificados = 0
        removidos = 0
        pendentes: List[str] = []
        detalhes: List[str] = []

        for cam in alvos_explicitos:
            verificados += 1
            if self._eh_caminho_protegido_operador(cam):
                detalhes.append(f"preservado_operador:{cam}")
                continue
            p_obj = Path(cam)
            if not p_obj.exists() and not p_obj.is_symlink():
                detalhes.append(f"ja_ausente:{p_obj.name}")
                continue
            try:
                if p_obj.is_dir() and not p_obj.is_symlink():
                    shutil.rmtree(p_obj)
                else:
                    p_obj.unlink()
                removidos += 1
                detalhes.append(f"removido:{p_obj.name}")
            except OSError as exc:
                pendentes.append(cam)
                detalhes.append(f"falha_remover:{p_obj.name}({exc})")

        if verificar_temp_hivemind:
            temp_root = Path(tempfile.gettempdir())
            try:
                for entry in temp_root.iterdir():
                    nome = entry.name
                    if not nome.startswith(_PREFIXOS_TEMP_HIVEMIND):
                        continue
                    verificados += 1
                    try:
                        st = entry.lstat()
                        if uid_atual is not None and getattr(st, "st_uid", uid_atual) != uid_atual:
                            continue
                        if (agora_ts - float(st.st_mtime)) < max(0.0, float(idade_orfao_s)):
                            detalhes.append(f"ativo_recente:{nome}")
                            continue
                        if entry.is_dir() and not entry.is_symlink():
                            shutil.rmtree(entry)
                        else:
                            entry.unlink()
                        removidos += 1
                        detalhes.append(f"orfao_removido:{nome}")
                    except OSError as exc_t:
                        pendentes.append(str(entry))
                        detalhes.append(f"falha_orfao:{nome}({exc_t})")
            except OSError as exc_dir:
                detalhes.append(f"varredura_temp_ignorada:{exc_dir}")

        dur_ms = (time.perf_counter() - t0) * 1000.0
        limpo = len(pendentes) == 0
        rel = RelatorioLimpezaOpsec(
            escopo=escopo_s,
            limpo=limpo,
            itens_verificados=verificados,
            itens_removidos=removidos,
            itens_pendentes=tuple(pendentes),
            detalhes=tuple(detalhes[:30]),
            duracao_ms=dur_ms,
            timestamp=agora_str,
        )
        if self.db_gateway is not None:
            with self.db_gateway.transacao_escrita() as conn:
                conn.execute(
                    """
                    INSERT INTO ml_murphy_auditorias (
                        escopo, limpo, itens_verificados, itens_removidos,
                        detalhes_json, duracao_ms, criado_em
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rel.escopo,
                        1 if rel.limpo else 0,
                        int(rel.itens_verificados),
                        int(rel.itens_removidos),
                        json.dumps(
                            {"pendentes": list(rel.itens_pendentes), "detalhes": list(rel.detalhes)},
                            ensure_ascii=False,
                            separators=(",", ":"),
                        ),
                        round(float(rel.duracao_ms), 3),
                        rel.timestamp,
                    ),
                )
        return rel

    def calcular_norma_l2_pesos(self) -> Tuple[float, bool]:
        """Retorna `(norma_l2, todos_finitos)` sobre W1, b1, W2 e b2."""
        soma_q = 0.0
        for linha in self.W1:
            for v in linha:
                if not math.isfinite(v):
                    return float("inf"), False
                soma_q += v * v
        for v in self.b1:
            if not math.isfinite(v):
                return float("inf"), False
            soma_q += v * v
        for v in self.W2:
            if not math.isfinite(v):
                return float("inf"), False
            soma_q += v * v
        if not math.isfinite(self.b2):
            return float("inf"), False
        soma_q += self.b2 * self.b2
        return round(math.sqrt(soma_q), 6), True

    def norma_l2_pesos(self) -> float:
        norma, _ = self.calcular_norma_l2_pesos()
        return norma

    def verificar_finitude_pesos(self) -> bool:
        _, finitos = self.calcular_norma_l2_pesos()
        return finitos

    def verificar_integridade_sha256(self) -> bool:
        """
        Verifica integridade criptográfica SHA-256 em memória E no registro persistido WAL
        de forma independente (evita falso positivo quando outro processo atualiza o WAL
        concorrentemente, mantendo paridade exata com `MotorMLTaticasYuki`).
        Retorna False imediatamente se corrupção foi detectada no boot.
        """
        with self._lock:
            if self.corrupcao_boot_detectada:
                return False
            if not self.verificar_finitude_pesos():
                return False
            sha_mem = self._calcular_sha256_pesos()
            if not self.sha256_ultimo or not hmac.compare_digest(sha_mem, self.sha256_ultimo):
                return False
            if self.db_gateway is None:
                return True

            def _ler(conn: sqlite3.Connection) -> Optional[Tuple[Any, ...]]:
                return conn.execute(
                    """
                    SELECT dim_entrada, dim_oculta, w1_json, b1_json, w2_json, b2_val,
                           episodios_totais, episodios_com_sinal, soma_brier, priors_json, sha256_pesos
                    FROM ml_murphy_modelo
                    WHERE id = 1
                    """
                ).fetchone()

            row = self.db_gateway.executar_leitura(_ler)
            if row is None:
                return True
            valido, _, _ = self.validar_payload_persistido(
                dim_entrada=row[0],
                dim_oculta=row[1],
                w1_raw=row[2],
                b1_raw=row[3],
                w2_raw=row[4],
                b2_raw=row[5],
                episodios_totais=row[6],
                episodios_com_sinal=row[7],
                soma_brier=row[8],
                priors_raw=row[9],
                sha256_salvo=row[10],
            )
            return bool(valido)

    verificar_integridade_persistida = verificar_integridade_sha256

    def exportar_estado_snapshot(self) -> Dict[str, Any]:
        """Exporta snapshot determinístico da Murphy ML para checkpoint WAL assinado."""
        with self._lock:
            return {
                "W1": [[round(float(v), 7) for v in linha] for linha in self.W1],
                "b1": [round(float(v), 7) for v in self.b1],
                "W2": [round(float(v), 7) for v in self.W2],
                "b2": round(float(self.b2), 7),
                "episodios_totais": int(self.episodios_totais),
                "episodios_com_sinal": int(self.episodios_com_sinal),
                "soma_brier": round(float(self.soma_brier), 7),
                "priors": {k: [round(float(a), 5), round(float(b), 5)] for k, (a, b) in sorted(self._priors.items())},
                "sha256": self._calcular_sha256_pesos(),
            }

    def restaurar_estado_snapshot(self, snap: Mapping[str, Any]) -> None:
        """Restaura pesos, contadores e priors da Murphy ML a partir de um snapshot validado."""
        w1 = snap["W1"]
        b1 = snap["b1"]
        w2 = snap["W2"]
        b2 = self._converter_float_finito(snap["b2"], "snapshot_b2")
        if (
            not isinstance(w1, list)
            or len(w1) != DIM_OCULTA_MURPHY
            or not isinstance(b1, list)
            or len(b1) != DIM_OCULTA_MURPHY
            or not isinstance(w2, list)
            or len(w2) != DIM_OCULTA_MURPHY
        ):
            raise ValueError("Dimensões incompatíveis no snapshot da Murphy ML.")
        w1_val: List[List[float]] = []
        for idx_r, linha in enumerate(w1):
            if not isinstance(linha, list) or len(linha) != DIM_CONTEXTO_MURPHY:
                raise ValueError(f"Dimensão incompatível na linha {idx_r} de W1 no snapshot da Murphy ML.")
            w1_val.append([self._converter_float_finito(v, f"snapshot_W1[{idx_r}]") for v in linha])
        b1_val = [self._converter_float_finito(v, "snapshot_b1") for v in b1]
        w2_val = [self._converter_float_finito(v, "snapshot_W2") for v in w2]
        ep_tot_val = self._converter_int_nao_negativo(snap.get("episodios_totais", 0), "snapshot_episodios_totais")
        ep_sin_val = self._converter_int_nao_negativo(snap.get("episodios_com_sinal", 0), "snapshot_episodios_com_sinal")
        soma_br_val = self._converter_float_finito(snap.get("soma_brier", 0.0), "snapshot_soma_brier")
        with self._lock:
            self.W1 = w1_val
            self.b1 = b1_val
            self.W2 = w2_val
            self.b2 = b2
            self.episodios_totais = ep_tot_val
            self.episodios_com_sinal = ep_sin_val
            self.soma_brier = soma_br_val
            self.corrupcao_boot_detectada = False
            self.motivo_corrupcao_boot = ""
            self._resetar_momentos_adam()
            self._priors.clear()
            priors_in = snap.get("priors")
            if isinstance(priors_in, Mapping) and priors_in:
                for k, ab in priors_in.items():
                    if isinstance(ab, (list, tuple)) and len(ab) == 2:
                        self._priors[str(k)] = (
                            self._converter_float_finito(ab[0], f"snapshot_prior[{k}][0]"),
                            self._converter_float_finito(ab[1], f"snapshot_prior[{k}][1]"),
                        )
            else:
                self._inicializar_priors_padrao()
            self._recalibrar_platt_online()
            self._persistir_modelo()

    importar_estado_snapshot = restaurar_estado_snapshot

    def resetar_estado_sessao_alvo(self, alvo_prefixo: Optional[str] = None) -> int:
        """Limpa apenas o cache volátil de sinais da rodada no alvo, preservando pesos e WAL."""
        pref = _normalizar_alvo_chave(alvo_prefixo or "")
        with self._lock:
            if not pref:
                n = len(self._estado_alvo_sessao)
                self._estado_alvo_sessao.clear()
                return n
            chaves = [k for k in self._estado_alvo_sessao if k == pref or k.startswith(f"{pref}:")]
            for k in chaves:
                self._estado_alvo_sessao.pop(k, None)
            return len(chaves)

    def _contar_auditorias_wal(self) -> Tuple[int, int]:
        if self.db_gateway is None:
            return 0, 0

        def _ler(conn: sqlite3.Connection) -> Tuple[int, int]:
            row = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(CASE WHEN limpo = 1 THEN 1 ELSE 0 END), 0) FROM ml_murphy_auditorias"
            ).fetchone()
            if row is None:
                return 0, 0
            return int(row[0] or 0), int(row[1] or 0)

        return self.db_gateway.executar_leitura(_ler)

    def _calcular_brier_recente(self, janela: int = 20) -> Optional[float]:
        """Calcula o Brier score deslizante das últimas `janela` experiências registradas."""
        lim = max(1, int(janela))
        if self.db_gateway is not None:
            def _ler(conn: sqlite3.Connection) -> List[Tuple[Any, Any]]:
                return conn.execute(
                    """
                    SELECT prob_prevista, deteccao_real
                    FROM ml_murphy_experiencias
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (lim,),
                ).fetchall()

            rows = self.db_gateway.executar_leitura(_ler)
            if rows:
                soma = sum((float(r[0] or 0.0) - float(r[1] or 0.0)) ** 2 for r in rows)
                return round(soma / float(len(rows)), 4)
            return None
        if not self._brier_recentes:
            return None
        ult = self._brier_recentes[-lim:]
        return round(sum(ult) / float(len(ult)), 4)

    def diagnosticar_freio_preditivo(
        self,
        ctx_alto_risco: ContextoOpsecMurphy,
        ctx_baixo_risco: ContextoOpsecMurphy,
        *,
        alvo_teste: str = "127.0.0.250",
    ) -> Dict[str, Any]:
        """
        Diagnóstico puro (sem mutar pesos, priors nem estado volátil de sessão) comprovando
        que, em `PREDITIVO_ATIVO`, um contexto de alto risco eleva o perfil via Camada 2
        antes de qualquer 429 da Camada 1 enquanto um contexto limpo permanece em `NORMAL`.
        """
        with self._lock:
            alvo_chave = _normalizar_alvo_chave(alvo_teste) or "127.0.0.250"
            snapshot_prev = (
                dict(self._estado_alvo_sessao[alvo_chave])
                if alvo_chave in self._estado_alvo_sessao
                else None
            )
            self._estado_alvo_sessao.pop(alvo_chave, None)
            try:
                ferr_alto = ctx_alto_risco.ferramenta or "ffuf"
                args_alto = (
                    ["-w", "web_padrao.txt", "-u", f"http://{alvo_chave}:8081/FUZZ", "-t", "20"]
                    if ferr_alto == "ffuf"
                    else ["-t", "20"]
                )
                ferr_baixo = ctx_baixo_risco.ferramenta or "curl"
                args_baixo = ["-I", f"http://{alvo_chave}:8081/"] if ferr_baixo == "curl" else []

                # Avalia ambos sobre estado de sessão limpo (Camada 1 = NORMAL)
                ctx_alto_limpo = ContextoOpsecMurphy(
                    bias=ctx_alto_risco.bias,
                    alvo_remoto=ctx_alto_risco.alvo_remoto,
                    eh_fuzzer_web=ctx_alto_risco.eh_fuzzer_web,
                    eh_scanner_portas=ctx_alto_risco.eh_scanner_portas,
                    eh_full_scan=ctx_alto_risco.eh_full_scan,
                    intensidade_concorrencia=ctx_alto_risco.intensidade_concorrencia,
                    tem_tls_ou_web=ctx_alto_risco.tem_tls_ou_web,
                    waf_observado_alvo=ctx_alto_risco.waf_observado_alvo,
                    rate_429_observado_alvo=ctx_alto_risco.rate_429_observado_alvo,
                    paranoia_campo=min(0.25, float(ctx_alto_risco.paranoia_campo)),
                    postura_red=ctx_alto_risco.postura_red,
                    evasao_ativa_norm=ctx_alto_risco.evasao_ativa_norm,
                    ferramenta=ferr_alto,
                    tatica_id=ctx_alto_risco.tatica_id,
                )
                dec_alto = self.modular_comando_pre_execucao(
                    ferramenta=ferr_alto,
                    args=args_alto,
                    alvo=alvo_chave,
                    ctx_opsec=ctx_alto_limpo,
                )
                self._estado_alvo_sessao.pop(alvo_chave, None)
                dec_baixo = self.modular_comando_pre_execucao(
                    ferramenta=ferr_baixo,
                    args=args_baixo,
                    alvo=alvo_chave,
                    ctx_opsec=ctx_baixo_risco,
                )
            finally:
                if snapshot_prev is not None:
                    self._estado_alvo_sessao[alvo_chave] = snapshot_prev
                else:
                    self._estado_alvo_sessao.pop(alvo_chave, None)

            p_alto = float(dec_alto.prob_deteccao_prevista)
            p_baixo = float(dec_baixo.prob_deteccao_prevista)
            freio_c2 = any("camada2_preditivo=" in m for m in dec_alto.motivos)
            baixo_normal = dec_baixo.perfil_opsec == "NORMAL"
            pred_ok = dec_alto.modo_ml == "PREDITIVO_ATIVO"
            return {
                "modo_ml": dec_alto.modo_ml,
                "preditivo_ativo": pred_ok,
                "prob_alto_risco": round(p_alto, 4),
                "prob_baixo_risco": round(p_baixo, 4),
                "margem_discriminacao": round(p_alto - p_baixo, 4),
                "perfil_alto_risco": dec_alto.perfil_opsec,
                "perfil_baixo_risco": dec_baixo.perfil_opsec,
                "motivos_alto_risco": list(dec_alto.motivos),
                "motivos_baixo_risco": list(dec_baixo.motivos),
                "freio_preditivo_acionado": freio_c2,
                "baixo_risco_preservado_normal": baixo_normal,
                "aprovado": bool(pred_ok and p_alto > p_baixo and freio_c2 and baixo_normal),
            }

    def obter_resumo_status(self) -> Dict[str, Any]:
        with self._lock:
            norma_l2, finitos = self.calcular_norma_l2_pesos()
            brier_medio = (
                round(self.soma_brier / float(self.episodios_totais), 4)
                if self.episodios_totais > 0
                else 0.0
            )
            brier_recente = self._calcular_brier_recente(20)
            tot_aud, limpas_aud = self._contar_auditorias_wal()
            return {
                "taxa_aprendizado": self.taxa_aprendizado,
                "clip_norma": self.clip_norma,
                "episodios_warmup": self.episodios_warmup,
                "episodios_totais": self.episodios_totais,
                "episodios_com_sinal": self.episodios_com_sinal,
                "peso_mlp_atual": self.obter_peso_mlp(),
                "modo_ml": self.modo_ml_atual(),
                "preditivo_ativo": self.episodios_com_sinal >= self.episodios_warmup,
                "brier_medio": brier_medio,
                "brier_recente": brier_recente,
                "norma_l2_pesos": norma_l2,
                "pesos_finitos": finitos,
                "buffer_replay": len(self._replay_buffer),
                "integridade_sha256_ok": self.verificar_integridade_sha256(),
                "corrupcao_boot_detectada": bool(self.corrupcao_boot_detectada),
                "motivo_corrupcao_boot": str(self.motivo_corrupcao_boot),
                "sha256_prefix": self.sha256_ultimo[:16],
                "auditorias_limpeza_total": tot_aud,
                "auditorias_limpeza_ok": limpas_aud,
                "tecnicas_registradas": len(self._tecnicas),
                "calibracao_platt": {
                    "a": round(float(self._platt_a), 4),
                    "b": round(float(self._platt_b), 4),
                },
            }

    def inspecionar_detalhes(self, limite_auditorias: int = 10, limite_exp: int = 10) -> Dict[str, Any]:
        with self._lock:
            resumo = self.obter_resumo_status()
            auditorias: List[Dict[str, Any]] = []
            experiencias: List[Dict[str, Any]] = []
            if self.db_gateway is not None:
                lim_a = max(1, min(50, int(limite_auditorias)))
                lim_e = max(1, min(50, int(limite_exp)))

                def _ler(conn: sqlite3.Connection) -> Tuple[List[Tuple[Any, ...]], List[Tuple[Any, ...]]]:
                    rows_a = conn.execute(
                        """
                        SELECT id, escopo, limpo, itens_verificados, itens_removidos, duracao_ms, criado_em
                        FROM ml_murphy_auditorias
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (lim_a,),
                    ).fetchall()
                    rows_e = conn.execute(
                        """
                        SELECT id, ferramenta, tatica_id, alvo, perfil_opsec, prob_prevista, deteccao_real, criado_em
                        FROM ml_murphy_experiencias
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (lim_e,),
                    ).fetchall()
                    return rows_a, rows_e

                rows_a, rows_e = self.db_gateway.executar_leitura(_ler)
                auditorias = [
                    {
                        "id": int(r[0]),
                        "escopo": str(r[1]),
                        "limpo": bool(r[2]),
                        "itens_verificados": int(r[3]),
                        "itens_removidos": int(r[4]),
                        "duracao_ms": round(float(r[5] or 0.0), 3),
                        "criado_em": str(r[6]),
                    }
                    for r in rows_a
                ]
                experiencias = [
                    {
                        "id": int(r[0]),
                        "ferramenta": str(r[1]),
                        "tatica_id": str(r[2]),
                        "alvo": str(r[3]),
                        "perfil_opsec": str(r[4]),
                        "prob_prevista": round(float(r[5] or 0.0), 4),
                        "deteccao_real": float(r[6] or 0.0),
                        "criado_em": str(r[7]),
                    }
                    for r in rows_e
                ]
            return {
                "status": resumo,
                "perfis": [p.to_dict() for p in CATALOGO_PERFIS_OPSEC],
                "tecnicas": self.listar_tecnicas_opsec(),
                "priors": {
                    k: {"alpha": round(a, 3), "beta": round(b, 3), "p_prior": round(a / max(1e-6, a + b), 4)}
                    for k, (a, b) in sorted(self._priors.items())
                },
                "auditorias_recentes": auditorias,
                "experiencias_recentes": experiencias,
            }

    def resetar(self) -> None:
        with self._lock:
            self._inicializar_pesos(semente=73)
            self._inicializar_priors_padrao()
            self._replay_buffer.clear()
            self._replay_chaves_prior.clear()
            self._estado_alvo_sessao.clear()
            self._artefatos_transientes.clear()
            if self.db_gateway is not None:
                with self.db_gateway.transacao_escrita() as conn:
                    conn.execute("DELETE FROM ml_murphy_modelo")
                    conn.execute("DELETE FROM ml_murphy_experiencias")
                    conn.execute("DELETE FROM ml_murphy_auditorias")
                self._persistir_modelo()
