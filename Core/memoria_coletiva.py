"""
========================================================================================
HIVEMIND — MEMÓRIA COLETIVA CoALA, RRF, WILSON, CRAG & ESTIGMERGIA (ONDA 1)
Arquivo: Core/memoria_coletiva.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Implementação integral em Python stdlib sobre banco SQLite WAL isolado
(`hivemind_cortex.db`), preservando intacto o schema de 31 tabelas de `hivemind.db`.

Fundamentação científica aplicada:
- CoALA (Sumers et al., 2023): separação explícita em Memória Semântica, Episódica,
  Procedural (skills verificadas) e quadro de trabalho/estigmergia;
- Contextual Retrieval (Anthropic, 2024): prefixo `[Fonte | Tipo | Seção]` indexado em
  SQLite FTS5 (`unicode61 remove_diacritics 2`) antes do conteúdo de cada chunk/card;
- Reciprocal Rank Fusion — RRF (Cormack et al., SIGIR 2009, k=60): fusão estritamente
  ordinal dos rankings (BM25 FTS5 ordenado ASC + Utilidade Wilson + Recência/Importância),
  eliminando a inversão causada por multiplicação direta do score negativo `bm25()`;
- Wilson Score Lower Bound (Wilson, 1927): estimativa conservadora de utilidade sob
  amostras pequenas (ex.: 1/1 -> 0.2065 vs. 19/20 -> 0.7639);
- Generative Agents (Park et al., UIST 2023): decaimento exponencial de recência
  `gamma ** delta_dias` combinado com importância estrutural;
- ExpeL (Zhao et al., AAAI 2024): registro explícito de contraste sucesso vs. falha na
  memória episódica;
- Voyager (Wang et al., 2023): biblioteca crescente de skills verificadas e compostas;
- CRAG (Yan et al., 2024): portão epistêmico calibrado em 3 estados (`CORRECT`,
  `AMBIGUOUS`, `INCORRECT`);
- Lost in the Middle (Liu et al., TACL 2024): reordenação em U colocando os itens de
  maior pontuação nas extremidades (início e fim) e limite estrito de contexto;
- Estigmergia (Grassé, 1959; Dorigo et al., 1996): feromônios de campo com evaporação
  exponencial contínua `tau_0 * exp(-rho * delta_h)`.
========================================================================================
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple, TypeVar
import unicodedata

try:
    from Core.logger_operacional import (
        sanitizar_estrutura_operacional,
        sanitizar_texto_operacional,
    )
    from Core.memoria_nemori_amem import (
        LinkNotaAMEM,
        NotaAtomicaAMEM,
        RegistroEvolucaoNotaAMEM,
        calcular_bm25f_nota,
        extrair_termos_por_campo_nota,
        normalizar_lista_termos_canonicos,
        normalizar_termo_canonico_amem,
        sanitizar_conteudo_memoria_amem,
    )
    from Core.sqlite_gateway import GerenciadorSQLiteWAL
except ImportError:
    from logger_operacional import (  # type: ignore
        sanitizar_estrutura_operacional,
        sanitizar_texto_operacional,
    )
    from memoria_nemori_amem import (  # type: ignore
        LinkNotaAMEM,
        NotaAtomicaAMEM,
        RegistroEvolucaoNotaAMEM,
        calcular_bm25f_nota,
        extrair_termos_por_campo_nota,
        normalizar_lista_termos_canonicos,
        normalizar_termo_canonico_amem,
        sanitizar_conteudo_memoria_amem,
    )
    from sqlite_gateway import GerenciadorSQLiteWAL  # type: ignore

logger = logging.getLogger("Hivemind.MemoriaColetiva")

RAIZ_PROJETO: Path = Path(__file__).resolve().parent.parent
CAMINHO_CORTEX_DB_PADRAO: Path = RAIZ_PROJETO / "hivemind_cortex.db"

K_RRF_PADRAO: int = 60
Z_WILSON_95: float = 1.96
GAMMA_RECENCIA_PADRAO: float = 0.97
LIMIAR_CRAG_CORRECT: float = 0.65
LIMIAR_CRAG_AMBIGUOUS: float = 0.35
LIMIAR_COBERTURA_CRAG_CORRECT: float = 0.50
LIMIAR_COBERTURA_MINIMA_CAP: float = 0.34
MAX_CHUNKS_CONTEXTO_LLM: int = 4
MAX_CHARS_CHUNK_LLM: int = 1000

CAMADAS_VALIDAS: Tuple[str, ...] = ("semantica", "episodica", "skills", "biblioteca", "notas_amem")

CATEGORIAS_ESTIGMERGIA_META_DECISAO: frozenset[str] = frozenset({"meta_decisao"})
PREFIXOS_CHAVE_AUTORREFERENTES: Tuple[str, ...] = (
    "deliberacao:",
    "decisao_mothermind:",
)


def eh_sinal_estigmergia_meta_decisao(categoria: str, chave: str) -> bool:
    """
    Identifica sinais autorreferentes de meta-decisão do coordenador que NÃO representam
    estado do ambiente (Swarm Intelligence — Grassé, 1959; Dorigo et al., 1996) e devem
    ser excluídos da percepção para evitar câmara de eco cognitiva.
    """
    cat_l = str(categoria or "").strip().lower()
    chv_l = str(chave or "").strip().lower()
    if cat_l in CATEGORIAS_ESTIGMERGIA_META_DECISAO:
        return True
    return any(chv_l.startswith(pref) for pref in PREFIXOS_CHAVE_AUTORREFERENTES)

_STOPWORDS_CONSULTA: frozenset[str] = frozenset(
    {
        "a", "as", "o", "os", "de", "da", "do", "das", "dos", "e", "em", "na", "no",
        "nas", "nos", "um", "uma", "uns", "umas", "para", "por", "com", "sem", "que",
        "como", "qual", "quais", "sobre", "entre", "ate", "ao", "aos", "ou", "se",
        "the", "and", "for", "with", "from", "that", "this", "into", "what", "how",
        "in", "on", "of", "to", "is", "are", "be", "by", "an", "or", "at",
    }
)

_RE_TOKEN_CONSULTA = re.compile(r"(?:--?[a-zA-Z0-9][a-zA-Z0-9_-]*|[a-zA-Z0-9][a-zA-Z0-9_.:/-]*)")
_RE_ESPACOS = re.compile(r"\s+")

TItem = TypeVar("TItem")


class EstadoCRAG(str, Enum):
    """Classificação epistêmica de recuperação segundo CRAG (Yan et al., 2024)."""

    CORRECT = "CORRECT"
    AMBIGUOUS = "AMBIGUOUS"
    INCORRECT = "INCORRECT"


def resolver_caminho_cortex_db(caminho: Optional[str | Path] = None) -> Path:
    """Resolve o caminho do banco isolado `hivemind_cortex.db` respeitando argumento ou env."""
    if caminho is not None and str(caminho).strip():
        return Path(str(caminho).strip())
    env_val = str(os.environ.get("HIVEMIND_CORTEX_DB", "") or "").strip()
    if env_val:
        return Path(env_val)
    return CAMINHO_CORTEX_DB_PADRAO


_RE_SHA256_HEX_VOYAGER = re.compile(r"^[0-9a-fA-F]{16,128}$")


def validar_evidencia_sha256_voyager(sha: Any) -> str:
    """
    Valida rigorosamente o hash criptográfico exigido pelo Portão Voyager (Sprint 0 — Eixo 5).
    Aceita exclusivamente string hexadecimal com 16..128 caracteres (sem placeholders ou
    valores vazios); retorna string normalizada em minúsculas ou `""` se inválida.
    """
    if sha is None or isinstance(sha, bool):
        return ""
    candidato = str(sha).strip()
    if not candidato or not _RE_SHA256_HEX_VOYAGER.fullmatch(candidato):
        return ""
    return candidato.lower()


def _agora_utc() -> datetime:
    return datetime.now(timezone.utc)


def _agora_utc_iso() -> str:
    return _agora_utc().strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_timestamp_utc(ts: str) -> Optional[datetime]:
    bruto = str(ts or "").strip()
    if not bruto:
        return None
    for fmt in (
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d",
    ):
        try:
            dt = datetime.strptime(bruto, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        dt_iso = datetime.fromisoformat(bruto.replace("Z", "+00:00"))
        if dt_iso.tzinfo is None:
            return dt_iso.replace(tzinfo=timezone.utc)
        return dt_iso.astimezone(timezone.utc)
    except ValueError:
        return None


def _normalizar_ascii_lower(texto: str) -> str:
    nfkd = unicodedata.normalize("NFKD", str(texto or ""))
    sem_acentos = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return sem_acentos.lower()


def _limpar_segmento_prefixo(valor: str, padrao: str, max_len: int = 80) -> str:
    limpo = sanitizar_texto_operacional(str(valor or ""))
    limpo = limpo.replace("[", "(").replace("]", ")").replace("|", "/")
    limpo = _RE_ESPACOS.sub(" ", limpo).strip()
    if not limpo:
        limpo = padrao
    return limpo[:max_len]


def construir_prefixo_contextual(fonte: str, tipo: str, secao: str) -> str:
    """
    Constrói o cabeçalho canônico `[Fonte | Tipo | Seção]` (Contextual Retrieval,
    Anthropic 2024) que precede obrigatoriamente o conteúdo indexado em FTS5.
    """
    f_seg = _limpar_segmento_prefixo(fonte, "origem_local", max_len=96)
    t_seg = _limpar_segmento_prefixo(tipo, "geral", max_len=48)
    s_seg = _limpar_segmento_prefixo(secao, "geral", max_len=96)
    return f"[{f_seg} | {t_seg} | {s_seg}]"


def _sha256_texto(texto: str) -> str:
    return hashlib.sha256(str(texto or "").encode("utf-8", errors="replace")).hexdigest()


def _json_dumps_seguro(obj: Any) -> str:
    return json.dumps(sanitizar_estrutura_operacional(obj), ensure_ascii=False, separators=(",", ":"))


def _json_loads_lista(raw: Any) -> Tuple[str, ...]:
    if not raw:
        return ()
    if isinstance(raw, (list, tuple)):
        return tuple(str(x) for x in raw if str(x).strip())
    try:
        dec = json.loads(str(raw))
        if isinstance(dec, list):
            return tuple(str(x) for x in dec if str(x).strip())
    except (ValueError, TypeError) as exc:
        logger.debug("[MEMORIA] Falha ao decodificar lista JSON: %s", exc)
    return ()


def calcular_wilson_lower_bound(
    sucessos: int,
    usos: int,
    z: float = Z_WILSON_95,
) -> float:
    """
    Limite inferior do intervalo de confiança de Wilson (1927) para proporção binomial:
        p_LB = (p + z^2/(2n) - z * sqrt((p(1-p) + z^2/(4n)) / n)) / (1 + z^2/n)

    Evita o viés de pequenas amostras (ex.: 1/1 -> 0.2065; 19/20 -> 0.7639; 0/0 -> 0.0).
    """
    n = max(0, int(usos))
    if n == 0:
        return 0.0
    k = max(0, min(n, int(sucessos)))
    zf = max(0.0, float(z))
    p = float(k) / float(n)
    z2 = zf * zf
    nf = float(n)
    denom = 1.0 + (z2 / nf)
    centro = p + (z2 / (2.0 * nf))
    rad = max(0.0, (p * (1.0 - p) + (z2 / (4.0 * nf))) / nf)
    margem = zf * math.sqrt(rad)
    return round(max(0.0, min(1.0, (centro - margem) / denom)), 6)


def calcular_wilson_upper_bound(
    sucessos: int,
    usos: int,
    z: float = Z_WILSON_95,
) -> float:
    """
    Limite superior do intervalo de confiança de Wilson (1927) para proporção binomial:
        p_UB = (p + z^2/(2n) + z * sqrt((p(1-p) + z^2/(4n)) / n)) / (1 + z^2/n)

    Utilizado na poda por dominância estatística (Successive Elimination / Even-Dar et al.,
    2006): uma receita `a` é dominada por `a*` somente quando `p_UB(a) < p_LB(a*)`.
    """
    n = max(0, int(usos))
    if n == 0:
        return 1.0
    k = max(0, min(n, int(sucessos)))
    zf = max(0.0, float(z))
    p = float(k) / float(n)
    z2 = zf * zf
    nf = float(n)
    denom = 1.0 + (z2 / nf)
    centro = p + (z2 / (2.0 * nf))
    rad = max(0.0, (p * (1.0 - p) + (z2 / (4.0 * nf))) / nf)
    margem = zf * math.sqrt(rad)
    return round(max(0.0, min(1.0, (centro + margem) / denom)), 6)


def calcular_decaimento_recencia(
    timestamp_iso: str,
    *,
    agora_utc: Optional[datetime] = None,
    gamma_por_dia: float = GAMMA_RECENCIA_PADRAO,
) -> float:
    """
    Decaimento exponencial de recência segundo Generative Agents (Park et al., UIST 2023):
        recencia(t) = gamma ** max(0, delta_dias)
    """
    g = max(0.01, min(1.0, float(gamma_por_dia)))
    ts = _parse_timestamp_utc(timestamp_iso)
    if ts is None:
        return round(g ** 30.0, 6)
    ref = agora_utc if agora_utc is not None else _agora_utc()
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    delta_dias = max(0.0, (ref - ts).total_seconds() / 86400.0)
    return round(max(0.0, min(1.0, g ** delta_dias)), 6)


def calcular_evaporacao_feromonio(
    intensidade_inicial: float,
    atualizado_em: str,
    taxa_evaporacao_h: float = 0.05,
    *,
    agora_utc: Optional[datetime] = None,
) -> float:
    """
    Evaporação contínua de feromônio na estigmergia (Dorigo et al., 1996):
        tau(t) = tau_0 * exp(-rho * delta_horas)
    """
    tau0 = max(0.0, float(intensidade_inicial))
    rho = max(0.0, float(taxa_evaporacao_h))
    if tau0 <= 0.0:
        return 0.0
    ts = _parse_timestamp_utc(atualizado_em)
    if ts is None:
        return round(tau0 * math.exp(-rho * 24.0), 6)
    ref = agora_utc if agora_utc is not None else _agora_utc()
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)
    delta_h = max(0.0, (ref - ts).total_seconds() / 3600.0)
    return round(tau0 * math.exp(-rho * delta_h), 6)


def calcular_rrf(
    rankings_por_sinal: Mapping[str, Sequence[str]],
    *,
    pesos: Optional[Mapping[str, float]] = None,
    k: int = K_RRF_PADRAO,
) -> Dict[str, float]:
    """
    Reciprocal Rank Fusion — RRF (Cormack et al., SIGIR 2009):
        RRF(d) = sum_{s in S} (w_s / (k + rank_s(d)))

    Cada sequência em `rankings_por_sinal` deve estar ordenada estritamente do melhor
    candidato (posto 1) para o pior (posto N). Jamais multiplica valores brutos de
    `bm25()` negativo do SQLite FTS5.
    """
    k_eff = max(1, int(k))
    pesos_eff = dict(pesos or {})
    acum: Dict[str, float] = {}
    for sinal, lista_ids in rankings_por_sinal.items():
        w = float(pesos_eff.get(sinal, 1.0))
        if w <= 0.0:
            continue
        vistos_sinal: Set[str] = set()
        posto = 0
        for item_id in lista_ids:
            doc_id = str(item_id)
            if doc_id in vistos_sinal:
                continue
            vistos_sinal.add(doc_id)
            posto += 1
            acum[doc_id] = acum.get(doc_id, 0.0) + (w / float(k_eff + posto))
    return {doc_id: round(val, 8) for doc_id, val in acum.items()}


def ordenar_anti_lost_in_the_middle(
    itens: Sequence[TItem],
    *,
    max_itens: int = MAX_CHUNKS_CONTEXTO_LLM,
) -> List[TItem]:
    """
    Reordenação em U para mitigação de *Lost in the Middle* (Liu et al., TACL 2024).

    Recebe itens já ordenados do maior score para o menor (`[r1, r2, r3, r4]`), aplica
    o teto `max_itens` (padrão <= 4) e distribui os itens alternadamente nas
    extremidades (primazia no início e recência no fim), empurrando itens de menor
    score para o centro:
        - `[r1]` -> `[r1]`
        - `[r1, r2]` -> `[r1, r2]`
        - `[r1, r2, r3]` -> `[r1, r3, r2]`
        - `[r1, r2, r3, r4]` -> `[r1, r3, r4, r2]`
    """
    cap = max(1, int(max_itens))
    topo = list(itens[:cap])
    if len(topo) <= 2:
        return topo
    esquerda: List[TItem] = []
    direita: List[TItem] = []
    for idx, item in enumerate(topo):
        if idx % 2 == 0:
            esquerda.append(item)
        else:
            direita.append(item)
    direita.reverse()
    return esquerda + direita


def extrair_tokens_consulta(consulta: str) -> Tuple[str, ...]:
    """Extrai tokens significativos normalizados de uma consulta em linguagem natural ou CLI."""
    norm = _normalizar_ascii_lower(consulta)
    brutos = _RE_TOKEN_CONSULTA.findall(norm)
    tokens: List[str] = []
    vistos: Set[str] = set()
    for tok in brutos:
        limpo = tok.strip(".,:;()[]{}\"'")
        if not limpo:
            continue
        # Preserva flags curtas significativas como -sV, -p, -T4, -Pn
        eh_flag = limpo.startswith("-") and len(limpo) >= 2
        if not eh_flag and len(limpo) < 2:
            continue
        if not eh_flag and limpo in _STOPWORDS_CONSULTA:
            continue
        if limpo not in vistos:
            vistos.add(limpo)
            tokens.append(limpo)
        # Se for flag com hífen (-sV, --script), também indexa forma sem hífens para casar com unicode61
        if eh_flag:
            sem_h = limpo.lstrip("-")
            if len(sem_h) >= 2 and sem_h not in vistos and sem_h not in _STOPWORDS_CONSULTA:
                vistos.add(sem_h)
                tokens.append(sem_h)
        # Se contiver separadores internos (ex: http/2, /etc/passwd, sub.domain), extrai subcomponentes úteis
        if any(sep in limpo for sep in ("/", ":", ".")):
            for parte in re.split(r"[/:\.]+", limpo):
                if len(parte) >= 2 and parte not in _STOPWORDS_CONSULTA and parte not in vistos:
                    vistos.add(parte)
                    tokens.append(parte)
    if not tokens:
        # Fallback seguro caso a consulta contenha apenas palavras curtas
        for tok in re.findall(r"[a-z0-9]+", norm):
            if tok and tok not in vistos:
                vistos.add(tok)
                tokens.append(tok)
    return tuple(tokens[:18])


def construir_query_fts5(consulta: str) -> Tuple[str, Tuple[str, ...]]:
    """
    Constrói uma expressão FTS5 segura (imune a erros de sintaxe por `-`, `/`, `:`, `*`, `"`),
    retornando `(match_expr, tokens_normalizados)`.
    """
    tokens = extrair_tokens_consulta(consulta)
    if not tokens:
        return "", ()
    termos_fts: List[str] = []
    vistos_fts: Set[str] = set()
    for tok in tokens:
        # Tokenizador unicode61 separa em pontuação; cada subtoken alfanumérico é citado com aspas duplas
        partes = [p for p in re.findall(r"[a-z0-9_]+", tok) if p]
        for p in partes:
            if len(p) < 2 and not tok.startswith("-"):
                continue
            if p not in vistos_fts:
                vistos_fts.add(p)
                termos_fts.append(f'"{p}"')
    if not termos_fts:
        return "", tokens
    return " OR ".join(termos_fts[:16]), tokens


def _calcular_cobertura_lexical(tokens_consulta: Sequence[str], texto_candidato: str) -> float:
    """Calcula fração de tokens da consulta realmente presentes no texto contextualizado do hit."""
    if not tokens_consulta:
        return 0.0
    norm_txt = _normalizar_ascii_lower(texto_candidato)
    tokens_doc = set(re.findall(r"[a-z0-9_]+", norm_txt))
    # Avalia termos únicos alfanuméricos da consulta (evitando duplicar -sV e sV na contagem)
    termos_base: List[str] = []
    vistos: Set[str] = set()
    for tok in tokens_consulta:
        sub = tok.lstrip("-")
        partes = [p for p in re.findall(r"[a-z0-9_]+", sub) if len(p) >= 2]
        if not partes and sub:
            partes = [sub]
        for p in partes:
            if p not in _STOPWORDS_CONSULTA and p not in vistos:
                vistos.add(p)
                termos_base.append(p)
    if not termos_base:
        return 0.0
    casados = sum(1 for t in termos_base if (t in tokens_doc or t in norm_txt))
    return round(float(casados) / float(len(termos_base)), 6)


@dataclass(frozen=True)
class CardSemantico:
    """Card de conhecimento técnico persistido na Memória Semântica (CoALA)."""

    card_id: str
    titulo: str
    dominio: str
    subtipo: str
    fonte: str
    secao: str
    prefixo_contextual: str
    resumo_tecnico: str
    comandos: Tuple[str, ...]
    armadilhas: Tuple[str, ...]
    tags: Tuple[str, ...]
    confianca_fonte: float
    importancia: float
    usos: int
    sucessos: int
    sha256_conteudo: str
    criado_em: str
    atualizado_em: str
    ultimo_acesso_em: str

    @property
    def wilson_lower_bound(self) -> float:
        return calcular_wilson_lower_bound(self.sucessos, self.usos)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "card_id": self.card_id,
            "titulo": self.titulo,
            "dominio": self.dominio,
            "subtipo": self.subtipo,
            "fonte": self.fonte,
            "secao": self.secao,
            "prefixo_contextual": self.prefixo_contextual,
            "resumo_tecnico": self.resumo_tecnico,
            "comandos": list(self.comandos),
            "armadilhas": list(self.armadilhas),
            "tags": list(self.tags),
            "confianca_fonte": round(float(self.confianca_fonte), 4),
            "importancia": round(float(self.importancia), 4),
            "usos": int(self.usos),
            "sucessos": int(self.sucessos),
            "wilson_lower_bound": self.wilson_lower_bound,
            "sha256_conteudo": self.sha256_conteudo,
            "criado_em": self.criado_em,
            "atualizado_em": self.atualizado_em,
            "ultimo_acesso_em": self.ultimo_acesso_em,
        }


@dataclass(frozen=True)
class EpisodioMemoria:
    """Episódio experiencial contrastivo sucesso vs. falha (ExpeL / Reflexion)."""

    episodio_id: str
    origem_tipo: str
    origem_ref: str
    classe_alvo: str
    contexto_situacao: str
    acao_sucesso: str
    acao_falha: str
    insight_contrastivo: str
    evidencias: Tuple[str, ...]
    ferramentas: Tuple[str, ...]
    teve_sucesso: bool
    importancia: float
    usos: int
    sucessos: int
    sha256_episodio: str
    criado_em: str
    ultimo_acesso_em: str

    @property
    def wilson_lower_bound(self) -> float:
        return calcular_wilson_lower_bound(self.sucessos, self.usos)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "episodio_id": self.episodio_id,
            "origem_tipo": self.origem_tipo,
            "origem_ref": self.origem_ref,
            "classe_alvo": self.classe_alvo,
            "contexto_situacao": self.contexto_situacao,
            "acao_sucesso": self.acao_sucesso,
            "acao_falha": self.acao_falha,
            "insight_contrastivo": self.insight_contrastivo,
            "evidencias": list(self.evidencias),
            "ferramentas": list(self.ferramentas),
            "teve_sucesso": bool(self.teve_sucesso),
            "importancia": round(float(self.importancia), 4),
            "usos": int(self.usos),
            "sucessos": int(self.sucessos),
            "wilson_lower_bound": self.wilson_lower_bound,
            "sha256_episodio": self.sha256_episodio,
            "criado_em": self.criado_em,
            "ultimo_acesso_em": self.ultimo_acesso_em,
        }


@dataclass(frozen=True)
class SkillVoyager:
    """Habilidade operacional verificada e composável (Voyager, Wang et al., 2023)."""

    skill_id: str
    nome: str
    dominio: str
    descricao: str
    precondicoes: Tuple[str, ...]
    ferramentas: Tuple[str, ...]
    passos: Tuple[Dict[str, Any], ...]
    skills_compostas: Tuple[str, ...]
    criterio_verificacao: str
    evidencia_verificacao_sha256: str
    verificada_em_campo: bool
    usos: int
    sucessos: int
    importancia: float
    criado_em: str
    atualizado_em: str
    ultimo_acesso_em: str

    @property
    def wilson_lower_bound(self) -> float:
        return calcular_wilson_lower_bound(self.sucessos, self.usos)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "skill_id": self.skill_id,
            "nome": self.nome,
            "dominio": self.dominio,
            "descricao": self.descricao,
            "precondicoes": list(self.precondicoes),
            "ferramentas": list(self.ferramentas),
            "passos": [dict(p) for p in self.passos],
            "skills_compostas": list(self.skills_compostas),
            "criterio_verificacao": self.criterio_verificacao,
            "evidencia_verificacao_sha256": self.evidencia_verificacao_sha256,
            "verificada_em_campo": bool(self.verificada_em_campo),
            "usos": int(self.usos),
            "sucessos": int(self.sucessos),
            "wilson_lower_bound": self.wilson_lower_bound,
            "importancia": round(float(self.importancia), 4),
            "criado_em": self.criado_em,
            "atualizado_em": self.atualizado_em,
            "ultimo_acesso_em": self.ultimo_acesso_em,
        }


@dataclass(frozen=True)
class SinalEstigmergia:
    """Sinal ambiental com evaporação exponencial no quadro estigmérgico compartilhado."""

    sinal_id: str
    escopo: str
    categoria: str
    chave: str
    conteudo: Dict[str, Any]
    intensidade_base: float
    intensidade_efetiva: float
    taxa_evaporacao_h: float
    emissor: str
    criado_em: str
    atualizado_em: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sinal_id": self.sinal_id,
            "escopo": self.escopo,
            "categoria": self.categoria,
            "chave": self.chave,
            "conteudo": dict(self.conteudo),
            "intensidade_base": round(float(self.intensidade_base), 4),
            "intensidade_efetiva": round(float(self.intensidade_efetiva), 6),
            "taxa_evaporacao_h": round(float(self.taxa_evaporacao_h), 4),
            "emissor": self.emissor,
            "criado_em": self.criado_em,
            "atualizado_em": self.atualizado_em,
        }


@dataclass(frozen=True)
class ResultadoBuscaMemoria:
    """Item retornado pela busca híbrida com decomposição matemática completa."""

    chave_global: str
    camada: str
    item_id: str
    titulo: str
    dominio: str
    fonte: str
    prefixo_contextual: str
    conteudo: str
    bm25_raw: float
    rank_bm25: int
    wilson_lower_bound: float
    rank_wilson: int
    recencia: float
    importancia: float
    rank_rec_imp: int
    score_rrf: float
    cobertura_lexical: float
    confianca_fonte: float
    metadados: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chave_global": self.chave_global,
            "camada": self.camada,
            "item_id": self.item_id,
            "titulo": self.titulo,
            "dominio": self.dominio,
            "fonte": self.fonte,
            "prefixo_contextual": self.prefixo_contextual,
            "conteudo": self.conteudo,
            "bm25_raw": round(float(self.bm25_raw), 6),
            "rank_bm25": int(self.rank_bm25),
            "wilson_lower_bound": round(float(self.wilson_lower_bound), 6),
            "rank_wilson": int(self.rank_wilson),
            "recencia": round(float(self.recencia), 6),
            "importancia": round(float(self.importancia), 4),
            "rank_rec_imp": int(self.rank_rec_imp),
            "score_rrf": round(float(self.score_rrf), 8),
            "cobertura_lexical": round(float(self.cobertura_lexical), 4),
            "confianca_fonte": round(float(self.confianca_fonte), 4),
            "metadados": dict(self.metadados),
        }


@dataclass(frozen=True)
class AvaliacaoCRAG:
    """Veredito epistêmico de 3 estados (CRAG — Yan et al., 2024)."""

    estado: EstadoCRAG
    confianca: float
    cobertura_max: float
    especificidade_bm25: float
    suporte_empirico: float
    corroboracao: float
    acao_recomendada: str
    justificativa: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "estado": self.estado.value,
            "confianca": round(float(self.confianca), 4),
            "cobertura_max": round(float(self.cobertura_max), 4),
            "especificidade_bm25": round(float(self.especificidade_bm25), 4),
            "suporte_empirico": round(float(self.suporte_empirico), 4),
            "corroboracao": round(float(self.corroboracao), 4),
            "acao_recomendada": self.acao_recomendada,
            "justificativa": self.justificativa,
        }


@dataclass(frozen=True)
class ResultadoConsultaMemoria:
    """Resposta completa de consulta híbrida à Memória Coletiva."""

    consulta: str
    query_fts5: str
    tokens_consulta: Tuple[str, ...]
    camadas_consultadas: Tuple[str, ...]
    total_candidatos_fts: int
    resultados: Tuple[ResultadoBuscaMemoria, ...]
    avaliacao_crag: AvaliacaoCRAG
    duracao_ms: float

    def selecionar_para_llm(
        self,
        *,
        max_chunks: int = MAX_CHUNKS_CONTEXTO_LLM,
        max_chars_chunk: int = MAX_CHARS_CHUNK_LLM,
    ) -> List[Dict[str, Any]]:
        """
        Seleciona até `max_chunks` (<= 4) evidências de até `max_chars_chunk` (~1000 chars)
        reordenadas pela estratégia anti-Lost-in-the-Middle (Liu et al., TACL 2024).
        """
        cap_c = max(1, min(MAX_CHUNKS_CONTEXTO_LLM, int(max_chunks)))
        cap_len = max(128, min(1200, int(max_chars_chunk)))
        reordenados = ordenar_anti_lost_in_the_middle(self.resultados, max_itens=cap_c)
        blocos: List[Dict[str, Any]] = []
        for pos, hit in enumerate(reordenados, start=1):
            texto_completo = f"{hit.prefixo_contextual}\n{hit.conteudo}".strip()
            if len(texto_completo) > cap_len:
                texto_completo = texto_completo[: cap_len - 3].rstrip() + "..."
            blocos.append(
                {
                    "posicao_prompt": pos,
                    "chave_global": hit.chave_global,
                    "camada": hit.camada,
                    "fonte": hit.fonte,
                    "prefixo_contextual": hit.prefixo_contextual,
                    "score_rrf": round(hit.score_rrf, 8),
                    "cobertura_lexical": round(hit.cobertura_lexical, 4),
                    "texto": texto_completo,
                }
            )
        return blocos

    def to_dict(self) -> Dict[str, Any]:
        return {
            "consulta": self.consulta,
            "query_fts5": self.query_fts5,
            "tokens_consulta": list(self.tokens_consulta),
            "camadas_consultadas": list(self.camadas_consultadas),
            "total_candidatos_fts": int(self.total_candidatos_fts),
            "total_retornados": len(self.resultados),
            "avaliacao_crag": self.avaliacao_crag.to_dict(),
            "duracao_ms": round(float(self.duracao_ms), 2),
            "resultados": [r.to_dict() for r in self.resultados],
        }


def avaliar_confianca_crag(
    consulta: str,
    hits: Sequence[ResultadoBuscaMemoria],
) -> AvaliacaoCRAG:
    """
    Portão epistêmico calibrado em 3 estados segundo CRAG (Yan et al., 2024):
      Conf_CRAG = 0.50 * C_max + 0.20 * B_max + 0.15 * U_max + 0.15 * S_corrob
    com trava de precisão: se C_max < 0.34, Conf_CRAG <= 0.34 (impede falso CORRECT
    por casamento parcial de 1 único termo genérico).
    """
    if not hits:
        return AvaliacaoCRAG(
            estado=EstadoCRAG.INCORRECT,
            confianca=0.0,
            cobertura_max=0.0,
            especificidade_bm25=0.0,
            suporte_empirico=0.0,
            corroboracao=0.0,
            acao_recomendada="ESTUDAR_DESCONHECIDO",
            justificativa="Nenhuma evidência lexical encontrada na memória coletiva; acionar estudo sob demanda.",
        )

    topo = list(hits[:3])
    c_max = max(float(h.cobertura_lexical) for h in topo)
    # No FTS5, bm25() <= 0; em corpus minúsculo (1-2 docs), SQLite FTS5 clampa IDF em 1e-6:
    # usa magnitude pura de bm25() quando |bm25| > 1e-4 e piso proporcional à cobertura em corpus minúsculo.
    b_max = max(
        (
            (1.0 - math.exp(-abs(float(h.bm25_raw)) / 2.5))
            if abs(float(h.bm25_raw)) > 1e-4
            else (0.65 * float(h.cobertura_lexical))
        )
        for h in topo
    )
    # Suporte combina evidência empírica (Wilson) com procedência auditada da fonte
    u_max = max(max(float(h.wilson_lower_bound), 0.50 * float(h.confianca_fonte)) for h in topo)
    n_corrob = sum(1 for h in hits[:5] if float(h.cobertura_lexical) >= 0.50)
    s_corrob = min(1.0, float(n_corrob) / 2.0)

    conf = (0.50 * c_max) + (0.20 * b_max) + (0.15 * u_max) + (0.15 * s_corrob)
    if c_max < LIMIAR_COBERTURA_MINIMA_CAP:
        conf = min(conf, LIMIAR_CRAG_AMBIGUOUS - 0.01)
    conf = round(max(0.0, min(1.0, conf)), 4)

    if conf >= LIMIAR_CRAG_CORRECT and c_max >= LIMIAR_COBERTURA_CRAG_CORRECT:
        return AvaliacaoCRAG(
            estado=EstadoCRAG.CORRECT,
            confianca=conf,
            cobertura_max=round(c_max, 4),
            especificidade_bm25=round(b_max, 4),
            suporte_empirico=round(u_max, 4),
            corroboracao=round(s_corrob, 4),
            acao_recomendada="REUTILIZAR_MEMORIA",
            justificativa=(
                f"Cobertura lexical alta ({c_max:.2f}) e suporte suficiente (conf={conf:.2f}); "
                "reutilizar conhecimento local validado."
            ),
        )
    if conf >= LIMIAR_CRAG_AMBIGUOUS:
        return AvaliacaoCRAG(
            estado=EstadoCRAG.AMBIGUOUS,
            confianca=conf,
            cobertura_max=round(c_max, 4),
            especificidade_bm25=round(b_max, 4),
            suporte_empirico=round(u_max, 4),
            corroboracao=round(s_corrob, 4),
            acao_recomendada="REFINAR_E_COMPLEMENTAR",
            justificativa=(
                f"Recuperação parcial/ambígua (conf={conf:.2f}, cobertura={c_max:.2f}); "
                "refinar consulta ou complementar via man/--help/biblioteca."
            ),
        )
    return AvaliacaoCRAG(
        estado=EstadoCRAG.INCORRECT,
        confianca=conf,
        cobertura_max=round(c_max, 4),
        especificidade_bm25=round(b_max, 4),
        suporte_empirico=round(u_max, 4),
        corroboracao=round(s_corrob, 4),
        acao_recomendada="ESTUDAR_DESCONHECIDO",
        justificativa=(
            f"Baixa aderência local (conf={conf:.2f}, cobertura={c_max:.2f}); "
            "acionar estudo ativo em fontes confiáveis e destilar novo card."
        ),
    )


class MemoriaColetiva:
    """
    Repositório cognitivo unificado CoALA em SQLite WAL isolado (`hivemind_cortex.db`).

    Isolamento estrito:
    - Toda escrita ocorre exclusivamente em `hivemind_cortex.db` (zero alteração no
      schema de 31 tabelas de `hivemind.db`);
    - `hidratar_do_banco_legado()` lê `hivemind.db` exclusivamente em `?mode=ro`.
    """

    def __init__(
        self,
        cortex_db_path: Optional[str | Path] = None,
        *,
        db_gateway: Optional[GerenciadorSQLiteWAL] = None,
    ) -> None:
        self._owns_gateway = db_gateway is None
        if db_gateway is not None:
            self.db_gateway = db_gateway
            self.cortex_db_path = Path(db_gateway.db_path)
        else:
            self.cortex_db_path = resolver_caminho_cortex_db(cortex_db_path)
            self.db_gateway = GerenciadorSQLiteWAL(str(self.cortex_db_path))
        self._ultimo_sig_vigilia: Optional[Tuple[str, int]] = None
        self._inicializar_schema()

    def fechar(self) -> None:
        if self._owns_gateway and self.db_gateway is not None:
            self.db_gateway.fechar()

    def __enter__(self) -> "MemoriaColetiva":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.fechar()

    def _inicializar_schema(self) -> None:
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS memoria_semantica (
                    card_id TEXT PRIMARY KEY,
                    titulo TEXT NOT NULL,
                    dominio TEXT NOT NULL,
                    subtipo TEXT NOT NULL,
                    fonte TEXT NOT NULL,
                    secao TEXT NOT NULL DEFAULT '',
                    prefixo_contextual TEXT NOT NULL,
                    resumo_tecnico TEXT NOT NULL,
                    comandos_json TEXT NOT NULL DEFAULT '[]',
                    armadilhas_json TEXT NOT NULL DEFAULT '[]',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    confianca_fonte REAL NOT NULL DEFAULT 0.8,
                    importancia REAL NOT NULL DEFAULT 0.6,
                    usos INTEGER NOT NULL DEFAULT 0,
                    sucessos INTEGER NOT NULL DEFAULT 0,
                    sha256_conteudo TEXT NOT NULL,
                    criado_em TEXT NOT NULL,
                    atualizado_em TEXT NOT NULL,
                    ultimo_acesso_em TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS memoria_semantica_fts USING fts5(
                    card_id UNINDEXED,
                    dominio UNINDEXED,
                    texto_contextual,
                    tags,
                    tokenize='unicode61 remove_diacritics 2'
                )
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS memoria_episodica (
                    episodio_id TEXT PRIMARY KEY,
                    origem_tipo TEXT NOT NULL,
                    origem_ref TEXT NOT NULL,
                    classe_alvo TEXT NOT NULL,
                    contexto_situacao TEXT NOT NULL,
                    acao_sucesso TEXT NOT NULL DEFAULT '',
                    acao_falha TEXT NOT NULL DEFAULT '',
                    insight_contrastivo TEXT NOT NULL,
                    evidencias_json TEXT NOT NULL DEFAULT '[]',
                    ferramentas_json TEXT NOT NULL DEFAULT '[]',
                    teve_sucesso INTEGER NOT NULL DEFAULT 0,
                    importancia REAL NOT NULL DEFAULT 0.5,
                    usos INTEGER NOT NULL DEFAULT 0,
                    sucessos INTEGER NOT NULL DEFAULT 0,
                    sha256_episodio TEXT NOT NULL UNIQUE,
                    criado_em TEXT NOT NULL,
                    ultimo_acesso_em TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS memoria_episodica_fts USING fts5(
                    episodio_id UNINDEXED,
                    classe_alvo UNINDEXED,
                    texto_contextual,
                    tokenize='unicode61 remove_diacritics 2'
                )
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS memoria_skills_voyager (
                    skill_id TEXT PRIMARY KEY,
                    nome TEXT NOT NULL UNIQUE,
                    dominio TEXT NOT NULL,
                    descricao TEXT NOT NULL,
                    precondicoes_json TEXT NOT NULL DEFAULT '[]',
                    ferramentas_json TEXT NOT NULL DEFAULT '[]',
                    passos_json TEXT NOT NULL DEFAULT '[]',
                    skills_compostas_json TEXT NOT NULL DEFAULT '[]',
                    criterio_verificacao TEXT NOT NULL,
                    evidencia_verificacao_sha256 TEXT NOT NULL DEFAULT '',
                    verificada_em_campo INTEGER NOT NULL DEFAULT 0,
                    usos INTEGER NOT NULL DEFAULT 0,
                    sucessos INTEGER NOT NULL DEFAULT 0,
                    importancia REAL NOT NULL DEFAULT 0.7,
                    criado_em TEXT NOT NULL,
                    atualizado_em TEXT NOT NULL,
                    ultimo_acesso_em TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS memoria_skills_fts USING fts5(
                    skill_id UNINDEXED,
                    dominio UNINDEXED,
                    texto_contextual,
                    tokenize='unicode61 remove_diacritics 2'
                )
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS estigmergia_sinais (
                    sinal_id TEXT PRIMARY KEY,
                    escopo TEXT NOT NULL,
                    categoria TEXT NOT NULL,
                    chave TEXT NOT NULL,
                    conteudo_json TEXT NOT NULL,
                    intensidade REAL NOT NULL DEFAULT 1.0,
                    taxa_evaporacao_h REAL NOT NULL DEFAULT 0.05,
                    emissor TEXT NOT NULL,
                    criado_em TEXT NOT NULL,
                    atualizado_em TEXT NOT NULL,
                    UNIQUE(escopo, categoria, chave)
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_estigmergia_escopo_cat ON estigmergia_sinais(escopo, categoria)"
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS biblioteca_documentos (
                    doc_id TEXT PRIMARY KEY,
                    fonte_tipo TEXT NOT NULL,
                    fonte_ref TEXT NOT NULL UNIQUE,
                    titulo TEXT NOT NULL,
                    dominio TEXT NOT NULL,
                    sha256_fonte TEXT NOT NULL,
                    total_chunks INTEGER NOT NULL DEFAULT 0,
                    tamanho_bytes INTEGER NOT NULL DEFAULT 0,
                    indexado_em TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS biblioteca_chunks (
                    chunk_id TEXT PRIMARY KEY,
                    doc_id TEXT NOT NULL,
                    indice_chunk INTEGER NOT NULL,
                    secao TEXT NOT NULL DEFAULT '',
                    prefixo_contextual TEXT NOT NULL,
                    conteudo TEXT NOT NULL,
                    sha256_chunk TEXT NOT NULL,
                    criado_em TEXT NOT NULL,
                    FOREIGN KEY(doc_id) REFERENCES biblioteca_documentos(doc_id) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_biblioteca_chunks_doc ON biblioteca_chunks(doc_id, indice_chunk)"
            )
            conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS biblioteca_chunks_fts USING fts5(
                    chunk_id UNINDEXED,
                    doc_id UNINDEXED,
                    dominio UNINDEXED,
                    texto_contextual,
                    tokenize='unicode61 remove_diacritics 2'
                )
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS linhagens_genoma_spores (
                    genoma_id TEXT PRIMARY KEY,
                    linhagem_id TEXT NOT NULL,
                    dominio_nicho TEXT NOT NULL,
                    geracao INTEGER NOT NULL DEFAULT 1,
                    pai_genoma_id TEXT NOT NULL DEFAULT '',
                    genoma_json TEXT NOT NULL,
                    usos_linhagem INTEGER NOT NULL DEFAULT 0,
                    sucessos_epistemicos INTEGER NOT NULL DEFAULT 0,
                    fitness_wilson REAL NOT NULL DEFAULT 0.0,
                    ruido_medio REAL NOT NULL DEFAULT 0.0,
                    ativo INTEGER NOT NULL DEFAULT 1,
                    criado_em TEXT NOT NULL,
                    atualizado_em TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_linhagens_nicho_fitness "
                "ON linhagens_genoma_spores(dominio_nicho, ativo, fitness_wilson DESC, geracao DESC)"
            )

            # Camada A-MEM (NeurIPS 2025) + Nemori (ACL 2026): 4 tabelas regulares WAL
            # (preserva exatamente 4 índices FTS5 virtuais e 100% retrocompatibilidade).
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS memoria_notas_atomicas (
                    nota_id TEXT PRIMARY KEY,
                    missao_origem_id TEXT NOT NULL,
                    dominio TEXT NOT NULL,
                    classe_alvo TEXT NOT NULL,
                    motivo_surpresa TEXT NOT NULL,
                    conteudo_destilado TEXT NOT NULL,
                    contexto_tecnico TEXT NOT NULL,
                    palavras_chave_json TEXT NOT NULL DEFAULT '[]',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    ferramentas_json TEXT NOT NULL DEFAULT '[]',
                    sinais_desfecho_json TEXT NOT NULL DEFAULT '{}',
                    erro_predicao REAL NOT NULL,
                    decomposicao_erro_json TEXT NOT NULL DEFAULT '{}',
                    confianca REAL NOT NULL DEFAULT 0.65,
                    importancia REAL NOT NULL DEFAULT 0.70,
                    usos INTEGER NOT NULL DEFAULT 1,
                    sucessos INTEGER NOT NULL DEFAULT 0,
                    versao INTEGER NOT NULL DEFAULT 1,
                    modo_destilacao TEXT NOT NULL DEFAULT 'deterministico',
                    sha256_conteudo TEXT NOT NULL,
                    sha256_episodio_origem TEXT NOT NULL UNIQUE,
                    criado_em TEXT NOT NULL,
                    atualizado_em TEXT NOT NULL,
                    ultimo_acesso_em TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_notas_atomicas_dominio_conf "
                "ON memoria_notas_atomicas(dominio, confianca DESC, atualizado_em DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_notas_atomicas_missao "
                "ON memoria_notas_atomicas(missao_origem_id)"
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS memoria_notas_termos (
                    termo TEXT NOT NULL,
                    nota_id TEXT NOT NULL,
                    campo TEXT NOT NULL,
                    tf INTEGER NOT NULL,
                    PRIMARY KEY (termo, nota_id, campo),
                    FOREIGN KEY(nota_id) REFERENCES memoria_notas_atomicas(nota_id) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_notas_termos_nota "
                "ON memoria_notas_termos(nota_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_notas_termos_termo "
                "ON memoria_notas_termos(termo)"
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS memoria_notas_links (
                    link_id TEXT PRIMARY KEY,
                    nota_origem_id TEXT NOT NULL,
                    nota_destino_id TEXT NOT NULL,
                    tipo_relacao TEXT NOT NULL,
                    forca_similaridade REAL NOT NULL,
                    racional_link TEXT NOT NULL DEFAULT '',
                    criado_em TEXT NOT NULL,
                    atualizado_em TEXT NOT NULL,
                    UNIQUE(nota_origem_id, nota_destino_id),
                    CHECK(nota_origem_id != nota_destino_id),
                    FOREIGN KEY(nota_origem_id) REFERENCES memoria_notas_atomicas(nota_id) ON DELETE CASCADE,
                    FOREIGN KEY(nota_destino_id) REFERENCES memoria_notas_atomicas(nota_id) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_notas_links_origem "
                "ON memoria_notas_links(nota_origem_id, forca_similaridade DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_notas_links_destino "
                "ON memoria_notas_links(nota_destino_id, forca_similaridade DESC)"
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS memoria_notas_evolucao (
                    evolucao_id TEXT PRIMARY KEY,
                    nota_alvo_id TEXT NOT NULL,
                    nota_gatilho_id TEXT NOT NULL,
                    versao_anterior INTEGER NOT NULL,
                    versao_nova INTEGER NOT NULL,
                    tipo_evolucao TEXT NOT NULL,
                    confianca_anterior REAL NOT NULL,
                    confianca_nova REAL NOT NULL,
                    delta_json TEXT NOT NULL,
                    motivo TEXT NOT NULL,
                    criado_em TEXT NOT NULL,
                    FOREIGN KEY(nota_alvo_id) REFERENCES memoria_notas_atomicas(nota_id) ON DELETE CASCADE,
                    FOREIGN KEY(nota_gatilho_id) REFERENCES memoria_notas_atomicas(nota_id) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_notas_evolucao_alvo "
                "ON memoria_notas_evolucao(nota_alvo_id, versao_nova DESC)"
            )

    # ------------------------------------------------------------------
    # Escrita: Memória Semântica (Cards de Estudo com Contextual BM25)
    # ------------------------------------------------------------------

    def registrar_card_semantico(
        self,
        *,
        titulo: str,
        dominio: str,
        subtipo: str,
        fonte: str,
        resumo_tecnico: str,
        secao: str = "geral",
        comandos: Sequence[str] = (),
        armadilhas: Sequence[str] = (),
        tags: Sequence[str] = (),
        confianca_fonte: float = 0.85,
        importancia: float = 0.65,
        card_id: Optional[str] = None,
        usos_iniciais: int = 0,
        sucessos_iniciais: int = 0,
    ) -> CardSemantico:
        tit_s = sanitizar_texto_operacional(titulo).strip()
        dom_s = _limpar_segmento_prefixo(dominio, "geral", max_len=48).lower()
        sub_s = _limpar_segmento_prefixo(subtipo, "card_estudo", max_len=48).lower()
        fnt_s = sanitizar_texto_operacional(fonte).strip() or "desconhecida"
        sec_s = sanitizar_texto_operacional(secao).strip() or "geral"
        res_s = sanitizar_texto_operacional(resumo_tecnico).strip()
        if not tit_s or not res_s:
            raise ValueError("titulo e resumo_tecnico são obrigatórios para CardSemantico.")

        cmds_t = tuple(sanitizar_texto_operacional(c).strip() for c in comandos if str(c).strip())[:16]
        arms_t = tuple(sanitizar_texto_operacional(a).strip() for a in armadilhas if str(a).strip())[:12]
        tags_t = tuple(
            dict.fromkeys(
                _normalizar_ascii_lower(sanitizar_texto_operacional(t)).strip()
                for t in tags
                if str(t).strip()
            )
        )[:20]

        prefixo = construir_prefixo_contextual(fnt_s, sub_s, sec_s)
        conf_f = max(0.0, min(1.0, float(confianca_fonte)))
        imp_f = max(0.0, min(1.0, float(importancia)))
        u_ini = max(0, int(usos_iniciais))
        s_ini = max(0, min(u_ini, int(sucessos_iniciais)))

        corpo_hash = f"{tit_s}|{dom_s}|{sub_s}|{fnt_s}|{sec_s}|{res_s}|{'|'.join(cmds_t)}|{'|'.join(arms_t)}"
        sha = _sha256_texto(corpo_hash)
        cid = str(card_id or "").strip() or f"card_{_sha256_texto(f'{fnt_s}|{sub_s}|{sec_s}|{tit_s}')[:16]}"
        agora = _agora_utc_iso()

        partes_fts = [prefixo, tit_s, res_s]
        if cmds_t:
            partes_fts.append("Comandos: " + " ; ".join(cmds_t))
        if arms_t:
            partes_fts.append("Armadilhas: " + " ; ".join(arms_t))
        texto_fts = "\n".join(partes_fts)
        tags_str = " ".join(tags_t)

        with self.db_gateway.transacao_escrita() as conn:
            existente = conn.execute(
                "SELECT usos, sucessos, criado_em FROM memoria_semantica WHERE card_id = ?",
                (cid,),
            ).fetchone()
            usos_fin = max(int(existente[0]), u_ini) if existente else u_ini
            suc_fin = max(int(existente[1]), s_ini) if existente else s_ini
            criado_fin = str(existente[2]) if existente else agora

            conn.execute(
                """
                INSERT INTO memoria_semantica (
                    card_id, titulo, dominio, subtipo, fonte, secao, prefixo_contextual,
                    resumo_tecnico, comandos_json, armadilhas_json, tags_json,
                    confianca_fonte, importancia, usos, sucessos, sha256_conteudo,
                    criado_em, atualizado_em, ultimo_acesso_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(card_id) DO UPDATE SET
                    titulo = excluded.titulo,
                    dominio = excluded.dominio,
                    subtipo = excluded.subtipo,
                    fonte = excluded.fonte,
                    secao = excluded.secao,
                    prefixo_contextual = excluded.prefixo_contextual,
                    resumo_tecnico = excluded.resumo_tecnico,
                    comandos_json = excluded.comandos_json,
                    armadilhas_json = excluded.armadilhas_json,
                    tags_json = excluded.tags_json,
                    confianca_fonte = excluded.confianca_fonte,
                    importancia = excluded.importancia,
                    usos = excluded.usos,
                    sucessos = excluded.sucessos,
                    sha256_conteudo = excluded.sha256_conteudo,
                    atualizado_em = excluded.atualizado_em,
                    ultimo_acesso_em = excluded.ultimo_acesso_em
                """,
                (
                    cid, tit_s, dom_s, sub_s, fnt_s, sec_s, prefixo,
                    res_s, _json_dumps_seguro(list(cmds_t)), _json_dumps_seguro(list(arms_t)),
                    _json_dumps_seguro(list(tags_t)), conf_f, imp_f, usos_fin, suc_fin,
                    sha, criado_fin, agora, agora,
                ),
            )
            conn.execute("DELETE FROM memoria_semantica_fts WHERE card_id = ?", (cid,))
            conn.execute(
                "INSERT INTO memoria_semantica_fts (card_id, dominio, texto_contextual, tags) VALUES (?, ?, ?, ?)",
                (cid, dom_s, texto_fts, tags_str),
            )

        return CardSemantico(
            card_id=cid,
            titulo=tit_s,
            dominio=dom_s,
            subtipo=sub_s,
            fonte=fnt_s,
            secao=sec_s,
            prefixo_contextual=prefixo,
            resumo_tecnico=res_s,
            comandos=cmds_t,
            armadilhas=arms_t,
            tags=tags_t,
            confianca_fonte=conf_f,
            importancia=imp_f,
            usos=usos_fin,
            sucessos=suc_fin,
            sha256_conteudo=sha,
            criado_em=criado_fin,
            atualizado_em=agora,
            ultimo_acesso_em=agora,
        )

    # ------------------------------------------------------------------
    # Escrita: Memória Episódica (Contraste ExpeL Sucesso vs. Falha)
    # ------------------------------------------------------------------

    def registrar_episodio(
        self,
        *,
        origem_tipo: str,
        origem_ref: str,
        classe_alvo: str,
        contexto_situacao: str,
        insight_contrastivo: str,
        acao_sucesso: str = "",
        acao_falha: str = "",
        evidencias: Sequence[str] = (),
        ferramentas: Sequence[str] = (),
        teve_sucesso: bool = True,
        importancia: float = 0.65,
        criado_em: Optional[str] = None,
    ) -> Tuple[EpisodioMemoria, bool]:
        """
        Registra episódio experiencial contrastivo (ExpeL) na memória episódica.
        Retorna `(episodio, inserido_novo)` com deduplicação idempotente por SHA-256.
        """
        ot = _limpar_segmento_prefixo(origem_tipo, "experimento", max_len=40).lower()
        oref = sanitizar_texto_operacional(origem_ref).strip() or "sessao_local"
        calvo = _limpar_segmento_prefixo(classe_alvo, "generico", max_len=64).lower()
        ctx_s = sanitizar_texto_operacional(contexto_situacao).strip()
        asuc = sanitizar_texto_operacional(acao_sucesso).strip()
        afal = sanitizar_texto_operacional(acao_falha).strip()
        ins_s = sanitizar_texto_operacional(insight_contrastivo).strip()
        if not ctx_s or not ins_s:
            raise ValueError("contexto_situacao e insight_contrastivo são obrigatórios em registrar_episodio.")

        ev_t = tuple(sanitizar_texto_operacional(e).strip() for e in evidencias if str(e).strip())[:16]
        ferr_t = tuple(
            dict.fromkeys(_normalizar_ascii_lower(sanitizar_texto_operacional(f)).strip() for f in ferramentas if str(f).strip())
        )[:16]
        imp_f = max(0.0, min(1.0, float(importancia)))
        suc_flag = bool(teve_sucesso)

        sha = _sha256_texto(f"{ot}|{oref}|{calvo}|{ctx_s}|{asuc}|{afal}|{ins_s}")
        eid = f"ep_{sha[:16]}"
        agora = _agora_utc_iso()
        criado = str(criado_em or "").strip() or agora
        if _parse_timestamp_utc(criado) is None:
            criado = agora

        rotulo_res = "SUCESSO_E_CONTRASTE" if (asuc and afal) else ("SUCESSO" if suc_flag else "FALHA")
        prefixo = construir_prefixo_contextual(f"{ot}:{oref}", f"episodio_{calvo}", rotulo_res)
        texto_fts = "\n".join(
            p
            for p in (
                prefixo,
                f"Contexto: {ctx_s}",
                f"Sucesso: {asuc}" if asuc else "",
                f"Falha: {afal}" if afal else "",
                f"Insight ExpeL: {ins_s}",
                ("Ferramentas: " + ", ".join(ferr_t)) if ferr_t else "",
                ("Evidências: " + " ; ".join(ev_t[:6])) if ev_t else "",
            )
            if p
        )

        inserido = False
        usos_fin = 1
        suc_fin = 1 if suc_flag else 0

        with self.db_gateway.transacao_escrita() as conn:
            row = conn.execute(
                "SELECT episodio_id, usos, sucessos, criado_em, ultimo_acesso_em FROM memoria_episodica WHERE sha256_episodio = ?",
                (sha,),
            ).fetchone()
            if row is not None:
                eid = str(row[0])
                usos_fin = int(row[1])
                suc_fin = int(row[2])
                criado = str(row[3])
                agora = str(row[4])
            else:
                inserido = True
                conn.execute(
                    """
                    INSERT INTO memoria_episodica (
                        episodio_id, origem_tipo, origem_ref, classe_alvo, contexto_situacao,
                        acao_sucesso, acao_falha, insight_contrastivo, evidencias_json,
                        ferramentas_json, teve_sucesso, importancia, usos, sucessos,
                        sha256_episodio, criado_em, ultimo_acesso_em
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        eid, ot, oref, calvo, ctx_s, asuc, afal, ins_s,
                        _json_dumps_seguro(list(ev_t)), _json_dumps_seguro(list(ferr_t)),
                        1 if suc_flag else 0, imp_f, usos_fin, suc_fin, sha, criado, agora,
                    ),
                )
                conn.execute("DELETE FROM memoria_episodica_fts WHERE episodio_id = ?", (eid,))
                conn.execute(
                    "INSERT INTO memoria_episodica_fts (episodio_id, classe_alvo, texto_contextual) VALUES (?, ?, ?)",
                    (eid, calvo, texto_fts),
                )

        return (
            EpisodioMemoria(
                episodio_id=eid,
                origem_tipo=ot,
                origem_ref=oref,
                classe_alvo=calvo,
                contexto_situacao=ctx_s,
                acao_sucesso=asuc,
                acao_falha=afal,
                insight_contrastivo=ins_s,
                evidencias=ev_t,
                ferramentas=ferr_t,
                teve_sucesso=suc_flag,
                importancia=imp_f,
                usos=usos_fin,
                sucessos=suc_fin,
                sha256_episodio=sha,
                criado_em=criado,
                ultimo_acesso_em=agora,
            ),
            inserido,
        )

    # ------------------------------------------------------------------
    # Escrita: Biblioteca Procedural de Skills Verificadas (Voyager)
    # ------------------------------------------------------------------

    def registrar_skill_voyager(
        self,
        *,
        nome: str,
        dominio: str,
        descricao: str,
        criterio_verificacao: str,
        precondicoes: Sequence[str] = (),
        ferramentas: Sequence[str] = (),
        passos: Sequence[Mapping[str, Any]] = (),
        skills_compostas: Sequence[str] = (),
        evidencia_verificacao_sha256: str = "",
        verificada_em_campo: bool = False,
        usos: int = 0,
        sucessos: int = 0,
        importancia: float = 0.72,
    ) -> SkillVoyager:
        nome_s = re.sub(r"[^a-zA-Z0-9_.:-]+", "_", sanitizar_texto_operacional(nome).strip()).strip("_")
        dom_s = _limpar_segmento_prefixo(dominio, "geral", max_len=48).lower()
        desc_s = sanitizar_texto_operacional(descricao).strip()
        crit_s = sanitizar_texto_operacional(criterio_verificacao).strip()
        if not nome_s or not desc_s or not crit_s:
            raise ValueError("nome, descricao e criterio_verificacao são obrigatórios para SkillVoyager.")

        pre_t = tuple(sanitizar_texto_operacional(p).strip() for p in precondicoes if str(p).strip())[:12]
        ferr_t = tuple(
            dict.fromkeys(_normalizar_ascii_lower(sanitizar_texto_operacional(f)).strip() for f in ferramentas if str(f).strip())
        )[:12]
        passos_t = tuple(sanitizar_estrutura_operacional(dict(p)) for p in passos)[:16]
        comp_t = tuple(dict.fromkeys(str(s).strip() for s in skills_compostas if str(s).strip()))[:12]
        sha_ev = validar_evidencia_sha256_voyager(evidencia_verificacao_sha256)
        if bool(verificada_em_campo) and not sha_ev:
            logger.warning(
                "[MEMORIA-VOYAGER] Skill '%s' solicitou verificada_em_campo=True sem "
                "evidencia_verificacao_sha256 hexadecimal válida; rebaixada fail-closed para CANDIDATA.",
                nome_s,
            )
        ver_flag = bool(verificada_em_campo) and bool(sha_ev)
        u_in = max(0, int(usos))
        s_in = max(0, min(u_in, int(sucessos)))
        imp_f = max(0.0, min(1.0, float(importancia)))

        sid = f"skill_{_sha256_texto(nome_s)[:16]}"
        agora = _agora_utc_iso()
        passos_resumo = " ; ".join(
            f"{p.get('ferramenta', p.get('acao', ''))} {p.get('args', '')}".strip()
            for p in passos_t
        )

        with self.db_gateway.transacao_escrita() as conn:
            row = conn.execute(
                """
                SELECT skill_id, usos, sucessos, verificada_em_campo,
                       evidencia_verificacao_sha256, criado_em
                FROM memoria_skills_voyager
                WHERE nome = ?
                """,
                (nome_s,),
            ).fetchone()
            if row is not None:
                sid = str(row[0])
                usos_fin = max(int(row[1]), u_in)
                suc_fin = max(int(row[2]), s_in)
                sha_existente = validar_evidencia_sha256_voyager(row[4])
                sha_fin = sha_ev or sha_existente
                ver_fin = (bool(int(row[3])) or ver_flag) and bool(sha_fin)
                criado_fin = str(row[5])
            else:
                usos_fin = u_in
                suc_fin = s_in
                sha_fin = sha_ev
                ver_fin = ver_flag
                criado_fin = agora

            estado_lbl = "VERIFICADA" if ver_fin else "CANDIDATA"
            prefixo = construir_prefixo_contextual(f"skill:{nome_s}", f"voyager_{dom_s}", estado_lbl)
            texto_fts = "\n".join(
                p
                for p in (
                    prefixo,
                    f"Skill: {nome_s} — {desc_s}",
                    ("Pré-condições: " + " ; ".join(pre_t)) if pre_t else "",
                    ("Ferramentas: " + ", ".join(ferr_t)) if ferr_t else "",
                    ("Passos: " + passos_resumo) if passos_resumo else "",
                    ("Compõe skills: " + ", ".join(comp_t)) if comp_t else "",
                    f"Verificação: {crit_s}",
                )
                if p
            )

            conn.execute(
                """
                INSERT INTO memoria_skills_voyager (
                    skill_id, nome, dominio, descricao, precondicoes_json, ferramentas_json,
                    passos_json, skills_compostas_json, criterio_verificacao,
                    evidencia_verificacao_sha256, verificada_em_campo, usos, sucessos,
                    importancia, criado_em, atualizado_em, ultimo_acesso_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(nome) DO UPDATE SET
                    dominio = excluded.dominio,
                    descricao = excluded.descricao,
                    precondicoes_json = excluded.precondicoes_json,
                    ferramentas_json = excluded.ferramentas_json,
                    passos_json = excluded.passos_json,
                    skills_compostas_json = excluded.skills_compostas_json,
                    criterio_verificacao = excluded.criterio_verificacao,
                    evidencia_verificacao_sha256 = CASE
                        WHEN excluded.evidencia_verificacao_sha256 != '' THEN excluded.evidencia_verificacao_sha256
                        ELSE memoria_skills_voyager.evidencia_verificacao_sha256
                    END,
                    verificada_em_campo = excluded.verificada_em_campo,
                    usos = excluded.usos,
                    sucessos = excluded.sucessos,
                    importancia = excluded.importancia,
                    atualizado_em = excluded.atualizado_em,
                    ultimo_acesso_em = excluded.ultimo_acesso_em
                """,
                (
                    sid, nome_s, dom_s, desc_s, _json_dumps_seguro(list(pre_t)),
                    _json_dumps_seguro(list(ferr_t)), _json_dumps_seguro(list(passos_t)),
                    _json_dumps_seguro(list(comp_t)), crit_s, sha_fin,
                    1 if ver_fin else 0, usos_fin, suc_fin, imp_f,
                    criado_fin, agora, agora,
                ),
            )
            conn.execute("DELETE FROM memoria_skills_fts WHERE skill_id = ?", (sid,))
            conn.execute(
                "INSERT INTO memoria_skills_fts (skill_id, dominio, texto_contextual) VALUES (?, ?, ?)",
                (sid, dom_s, texto_fts),
            )

        return SkillVoyager(
            skill_id=sid,
            nome=nome_s,
            dominio=dom_s,
            descricao=desc_s,
            precondicoes=pre_t,
            ferramentas=ferr_t,
            passos=passos_t,
            skills_compostas=comp_t,
            criterio_verificacao=crit_s,
            evidencia_verificacao_sha256=sha_fin,
            verificada_em_campo=ver_fin,
            usos=usos_fin,
            sucessos=suc_fin,
            importancia=imp_f,
            criado_em=criado_fin,
            atualizado_em=agora,
            ultimo_acesso_em=agora,
        )

    def reconciliar_rigor_voyager(self) -> Dict[str, Any]:
        """
        Auditoria/reconciliação idempotente em transação WAL sobre `memoria_skills_voyager`:
        rebaixa para `verificada_em_campo = 0` qualquer skill marcada como verificada sem
        `evidencia_verificacao_sha256` hexadecimal válida (`16..128` hex chars), preservando
        integralmente skills com prova criptográfica real de campo e atualizando `memoria_skills_fts`.
        """
        agora = _agora_utc_iso()
        avaliadas = 0
        rebaixadas = 0
        preservadas = 0
        ja_candidatas = 0
        nomes_rebaixadas: List[str] = []

        with self.db_gateway.transacao_escrita() as conn:
            rows = conn.execute(
                """
                SELECT skill_id, nome, dominio, descricao, precondicoes_json,
                       ferramentas_json, passos_json, skills_compostas_json,
                       criterio_verificacao, evidencia_verificacao_sha256, verificada_em_campo
                FROM memoria_skills_voyager
                ORDER BY skill_id ASC
                """
            ).fetchall()
            for r in rows:
                avaliadas += 1
                sid = str(r[0] or "")
                nome_s = str(r[1] or "")
                dom_s = str(r[2] or "geral")
                desc_s = str(r[3] or "")
                pre_t = _json_loads_lista(r[4])
                ferr_t = _json_loads_lista(r[5])
                passos_l = _json_loads_lista(r[6])
                comp_t = _json_loads_lista(r[7])
                crit_s = str(r[8] or "")
                sha_ok = validar_evidencia_sha256_voyager(r[9])
                ver_atual = bool(int(r[10] or 0))

                if not ver_atual:
                    ja_candidatas += 1
                    continue
                if sha_ok:
                    preservadas += 1
                    continue

                # Rebaixa fail-closed para CANDIDATA e reindexa prefixo FTS5
                conn.execute(
                    """
                    UPDATE memoria_skills_voyager
                    SET verificada_em_campo = 0, atualizado_em = ?
                    WHERE skill_id = ?
                    """,
                    (agora, sid),
                )
                passos_resumo = " ; ".join(
                    f"{p.get('ferramenta', p.get('acao', ''))} {p.get('args', '')}".strip()
                    for p in passos_l
                    if isinstance(p, Mapping)
                )
                prefixo = construir_prefixo_contextual(f"skill:{nome_s}", f"voyager_{dom_s}", "CANDIDATA")
                texto_fts = "\n".join(
                    p
                    for p in (
                        prefixo,
                        f"Skill: {nome_s} — {desc_s}",
                        ("Pré-condições: " + " ; ".join(str(x) for x in pre_t)) if pre_t else "",
                        ("Ferramentas: " + ", ".join(str(x) for x in ferr_t)) if ferr_t else "",
                        ("Passos: " + passos_resumo) if passos_resumo else "",
                        ("Compõe skills: " + ", ".join(str(x) for x in comp_t)) if comp_t else "",
                        f"Verificação: {crit_s}",
                    )
                    if p
                )
                conn.execute("DELETE FROM memoria_skills_fts WHERE skill_id = ?", (sid,))
                conn.execute(
                    "INSERT INTO memoria_skills_fts (skill_id, dominio, texto_contextual) VALUES (?, ?, ?)",
                    (sid, dom_s, texto_fts),
                )
                rebaixadas += 1
                nomes_rebaixadas.append(nome_s)

        return {
            "ok": True,
            "cortex_db_path": str(self.cortex_db_path),
            "avaliadas": avaliadas,
            "rebaixadas_sem_sha256": rebaixadas,
            "preservadas_com_sha256": preservadas,
            "ja_candidatas": ja_candidatas,
            "nomes_rebaixadas": nomes_rebaixadas[:32],
        }

    def registrar_feedback_utilidade(
        self,
        camada: str,
        item_id: str,
        *,
        sucesso: bool,
    ) -> Dict[str, Any]:
        """Atualiza `usos`, `sucessos` e `ultimo_acesso_em` de um item e retorna novo Wilson Score."""
        mapa = {
            "semantica": ("memoria_semantica", "card_id"),
            "episodica": ("memoria_episodica", "episodio_id"),
            "skills": ("memoria_skills_voyager", "skill_id"),
            "notas_amem": ("memoria_notas_atomicas", "nota_id"),
        }
        if camada not in mapa:
            raise ValueError(f"Camada inválida para feedback de utilidade: {camada!r}")
        tabela, col_id = mapa[camada]
        agora = _agora_utc_iso()
        inc_suc = 1 if sucesso else 0

        with self.db_gateway.transacao_escrita() as conn:
            row = conn.execute(
                f"SELECT usos, sucessos FROM {tabela} WHERE {col_id} = ?",
                (item_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Item '{item_id}' não encontrado em {tabela}.")
            novos_usos = int(row[0]) + 1
            novos_suc = int(row[1]) + inc_suc
            conn.execute(
                f"UPDATE {tabela} SET usos = ?, sucessos = ?, ultimo_acesso_em = ? WHERE {col_id} = ?",
                (novos_usos, novos_suc, agora, item_id),
            )
        return {
            "camada": camada,
            "item_id": item_id,
            "usos": novos_usos,
            "sucessos": novos_suc,
            "wilson_lower_bound": calcular_wilson_lower_bound(novos_suc, novos_usos),
            "atualizado_em": agora,
        }

    # ------------------------------------------------------------------
    # Escrita / Leitura: Estigmergia (Feromônios de Campo)
    # ------------------------------------------------------------------

    def emitir_sinal_estigmergia(
        self,
        *,
        escopo: str,
        categoria: str,
        chave: str,
        conteudo: Mapping[str, Any],
        emissor: str,
        intensidade: float = 1.0,
        taxa_evaporacao_h: float = 0.05,
    ) -> SinalEstigmergia:
        esc_s = _limpar_segmento_prefixo(escopo, "global", max_len=96)
        cat_s = _limpar_segmento_prefixo(categoria, "descoberta", max_len=48).lower()
        chv_s = _limpar_segmento_prefixo(chave, "sinal", max_len=128)
        emi_s = _limpar_segmento_prefixo(emissor, "Sistema", max_len=48)
        cont_san = sanitizar_estrutura_operacional(dict(conteudo))
        inten = max(0.05, min(10.0, float(intensidade)))
        evap = max(0.0, min(5.0, float(taxa_evaporacao_h)))
        sid = f"sig_{_sha256_texto(f'{esc_s}|{cat_s}|{chv_s}')[:16]}"
        agora = _agora_utc_iso()

        with self.db_gateway.transacao_escrita() as conn:
            row = conn.execute(
                "SELECT sinal_id, criado_em FROM estigmergia_sinais WHERE escopo = ? AND categoria = ? AND chave = ?",
                (esc_s, cat_s, chv_s),
            ).fetchone()
            criado_fin = str(row[1]) if row else agora
            if row is not None:
                sid = str(row[0])
            conn.execute(
                """
                INSERT INTO estigmergia_sinais (
                    sinal_id, escopo, categoria, chave, conteudo_json,
                    intensidade, taxa_evaporacao_h, emissor, criado_em, atualizado_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(escopo, categoria, chave) DO UPDATE SET
                    conteudo_json = excluded.conteudo_json,
                    intensidade = excluded.intensidade,
                    taxa_evaporacao_h = excluded.taxa_evaporacao_h,
                    emissor = excluded.emissor,
                    atualizado_em = excluded.atualizado_em
                """,
                (
                    sid, esc_s, cat_s, chv_s, json.dumps(cont_san, ensure_ascii=False),
                    inten, evap, emi_s, criado_fin, agora,
                ),
            )

        return SinalEstigmergia(
            sinal_id=sid,
            escopo=esc_s,
            categoria=cat_s,
            chave=chv_s,
            conteudo=cont_san,
            intensidade_base=inten,
            intensidade_efetiva=inten,
            taxa_evaporacao_h=evap,
            emissor=emi_s,
            criado_em=criado_fin,
            atualizado_em=agora,
        )

    def ler_sinais_estigmergia(
        self,
        *,
        escopo: Optional[str] = None,
        categoria: Optional[str] = None,
        intensidade_min: float = 0.05,
        limite: int = 32,
        agora_utc: Optional[datetime] = None,
        incluir_meta_decisoes: bool = False,
    ) -> List[SinalEstigmergia]:
        """
        Lê feromônios ativos aplicando evaporação exponencial contínua `tau_0 * exp(-rho * delta_h)`.
        Por padrão (`incluir_meta_decisoes=False`), exclui sinais autorreferentes
        (`categoria='meta_decisao'` ou chaves `deliberacao:*`) para impedir câmara de eco
        estigmérgica na percepção da MotherMind.
        """
        clausulas: List[str] = []
        params: List[Any] = []
        if escopo:
            clausulas.append("escopo = ?")
            params.append(str(escopo))
        if categoria:
            clausulas.append("categoria = ?")
            params.append(str(categoria).lower())
        where_sql = ("WHERE " + " AND ".join(clausulas)) if clausulas else ""

        def _ler(conn: sqlite3.Connection) -> List[Tuple[Any, ...]]:
            return conn.execute(
                f"""
                SELECT sinal_id, escopo, categoria, chave, conteudo_json,
                       intensidade, taxa_evaporacao_h, emissor, criado_em, atualizado_em
                FROM estigmergia_sinais
                {where_sql}
                ORDER BY atualizado_em DESC
                LIMIT ?
                """,
                (*params, max(1, int(limite) * 3)),
            ).fetchall()

        rows = self.db_gateway.executar_leitura(_ler)
        sinais: List[SinalEstigmergia] = []
        for r in rows:
            cat_r = str(r[2])
            chv_r = str(r[3])
            if (not incluir_meta_decisoes) and eh_sinal_estigmergia_meta_decisao(cat_r, chv_r):
                continue
            efetiva = calcular_evaporacao_feromonio(
                float(r[5]), str(r[9]), float(r[6]), agora_utc=agora_utc
            )
            if efetiva < float(intensidade_min):
                continue
            try:
                cont = json.loads(str(r[4] or "{}"))
                if not isinstance(cont, dict):
                    cont = {"valor": cont}
            except ValueError:
                cont = {}
            sinais.append(
                SinalEstigmergia(
                    sinal_id=str(r[0]),
                    escopo=str(r[1]),
                    categoria=cat_r,
                    chave=chv_r,
                    conteudo=cont,
                    intensidade_base=float(r[5]),
                    intensidade_efetiva=efetiva,
                    taxa_evaporacao_h=float(r[6]),
                    emissor=str(r[7]),
                    criado_em=str(r[8]),
                    atualizado_em=str(r[9]),
                )
            )
        sinais.sort(key=lambda s: (-s.intensidade_efetiva, s.atualizado_em), reverse=False)
        return sinais[: max(1, int(limite))]

    def remover_sinal_estigmergia(
        self,
        *,
        escopo: str,
        categoria: str,
        chave: str,
    ) -> bool:
        """Remove explicitamente um sinal ambiental encerrado (ex.: porta/container desligado)."""
        with self.db_gateway.transacao_escrita() as conn:
            cur = conn.execute(
                "DELETE FROM estigmergia_sinais WHERE escopo = ? AND categoria = ? AND chave = ?",
                (str(escopo), str(categoria).lower(), str(chave)),
            )
            return int(cur.rowcount or 0) > 0

    def sincronizar_estigmergia_vigilia(
        self,
        estado_path: Optional[Path | str] = None,
        *,
        forcar: bool = False,
    ) -> Dict[str, Any]:
        """
        Consome passivamente `Artefatos_Lab/vigilia_estado.json` (`< 2 ms`, zero SQLite no
        processo daemon da `SentinelaVigilia`) e sincroniza portas locais, containers e
        anomalias em `estigmergia_sinais` (`hivemind_cortex.db` WAL), removendo recursos
        que foram encerrados.
        """
        try:
            from Core.sentinela_vigilia import (
                CAMINHO_ESTADO_PADRAO as _VIG_ESTADO_PADRAO,
                projetar_sinais_ambientais_vigilia,
            )
        except ImportError:
            from sentinela_vigilia import (  # type: ignore
                CAMINHO_ESTADO_PADRAO as _VIG_ESTADO_PADRAO,
                projetar_sinais_ambientais_vigilia,
            )

        arq = Path(estado_path) if estado_path is not None else Path(_VIG_ESTADO_PADRAO)
        if not arq.is_file():
            return {"sincronizado": False, "motivo": "snapshot_ausente", "emitidos": 0, "removidos": 0}
        try:
            snap = json.loads(arq.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(snap, Mapping):
                return {"sincronizado": False, "motivo": "snapshot_invalido", "emitidos": 0, "removidos": 0}
        except (OSError, ValueError) as exc:
            logger.debug("[MEMORIA-VIGILIA] Falha ao ler snapshot da vigília '%s': %s", arq, exc)
            return {"sincronizado": False, "motivo": "erro_leitura", "emitidos": 0, "removidos": 0}

        sig_atual = (str(snap.get("atualizado_em") or ""), int(snap.get("ciclos_executados", 0) or 0))
        if (not forcar) and self._ultimo_sig_vigilia == sig_atual:
            return {"sincronizado": False, "motivo": "inalterado", "emitidos": 0, "removidos": 0}

        sinais = projetar_sinais_ambientais_vigilia(snap)
        chaves_atuais_por_cat: Dict[str, Set[str]] = {
            "servico_local": set(),
            "container_lab": set(),
            "vizinho_rede": set(),
        }
        emitidos = 0
        removidos = 0
        for s in sinais:
            esc = str(s.get("escopo") or "ambiente:local")
            cat = str(s.get("categoria") or "servico_local").lower()
            chv = str(s.get("chave") or "")
            if not chv:
                continue
            if bool(s.get("remover")):
                if self.remover_sinal_estigmergia(escopo=esc, categoria=cat, chave=chv):
                    removidos += 1
                continue
            if cat in chaves_atuais_por_cat:
                chaves_atuais_por_cat[cat].add(chv)
            self.emitir_sinal_estigmergia(
                escopo=esc,
                categoria=cat,
                chave=chv,
                conteudo=s.get("conteudo") if isinstance(s.get("conteudo"), Mapping) else {},
                emissor="SentinelaVigilia",
                intensidade=float(s.get("intensidade", 0.85) or 0.85),
                taxa_evaporacao_h=float(s.get("taxa_evaporacao_h", 0.25) or 0.25),
            )
            emitidos += 1

        # Reconcilia sinais antigos de SentinelaVigilia que não estão mais presentes no snapshot atual
        with self.db_gateway.transacao_escrita() as conn:
            for cat_rec, ativos_set in chaves_atuais_por_cat.items():
                rows_prev = conn.execute(
                    """
                    SELECT chave FROM estigmergia_sinais
                    WHERE emissor = 'SentinelaVigilia' AND escopo = 'ambiente:local' AND categoria = ?
                    """,
                    (cat_rec,),
                ).fetchall()
                for (chv_old,) in rows_prev:
                    if str(chv_old) not in ativos_set:
                        cur_d = conn.execute(
                            """
                            DELETE FROM estigmergia_sinais
                            WHERE emissor = 'SentinelaVigilia' AND escopo = 'ambiente:local'
                              AND categoria = ? AND chave = ?
                            """,
                            (cat_rec, str(chv_old)),
                        )
                        removidos += int(cur_d.rowcount or 0)

        self._ultimo_sig_vigilia = sig_atual
        return {
            "sincronizado": True,
            "motivo": "ok",
            "estado_path": str(arq),
            "emitidos": emitidos,
            "removidos": removidos,
        }

    # ------------------------------------------------------------------
    # Indexação Contextual de Documentos & Chunks (Biblioteca de Estudo)
    # ------------------------------------------------------------------

    def indexar_documento_e_chunks(
        self,
        *,
        fonte_tipo: str,
        fonte_ref: str,
        titulo: str,
        dominio: str,
        sha256_fonte: str,
        tamanho_bytes: int,
        chunks: Sequence[Mapping[str, Any]],
        forcar_reindexacao: bool = False,
    ) -> Dict[str, Any]:
        """
        Persiste documento e seus chunks contextualizados (`[Fonte | Tipo | Seção]`) em
        `biblioteca_documentos`, `biblioteca_chunks` e `biblioteca_chunks_fts`.
        Ignora reindexação quando `sha256_fonte` não mudou (salvo `forcar_reindexacao=True`).
        """
        ftipo = _limpar_segmento_prefixo(fonte_tipo, "documento", max_len=32).lower()
        fref = sanitizar_texto_operacional(fonte_ref).strip()
        tit_s = sanitizar_texto_operacional(titulo).strip() or fref
        dom_s = _limpar_segmento_prefixo(dominio, "geral", max_len=48).lower()
        if not fref:
            raise ValueError("fonte_ref é obrigatório para indexar_documento_e_chunks.")

        doc_id = f"doc_{_sha256_texto(fref)[:16]}"
        agora = _agora_utc_iso()

        with self.db_gateway.transacao_escrita() as conn:
            row_ex = conn.execute(
                "SELECT doc_id, sha256_fonte, total_chunks FROM biblioteca_documentos WHERE fonte_ref = ?",
                (fref,),
            ).fetchone()
            if (
                row_ex is not None
                and not forcar_reindexacao
                and str(row_ex[1]) == str(sha256_fonte)
                and int(row_ex[2]) > 0
            ):
                return {
                    "doc_id": str(row_ex[0]),
                    "fonte_ref": fref,
                    "status": "inalterado",
                    "chunks_indexados": int(row_ex[2]),
                }
            if row_ex is not None:
                doc_id = str(row_ex[0])
                conn.execute("DELETE FROM biblioteca_chunks_fts WHERE doc_id = ?", (doc_id,))
                conn.execute("DELETE FROM biblioteca_chunks WHERE doc_id = ?", (doc_id,))

            # Insere/atualiza o documento pai antes dos filhos para satisfazer PRAGMA foreign_keys = ON
            conn.execute(
                """
                INSERT INTO biblioteca_documentos (
                    doc_id, fonte_tipo, fonte_ref, titulo, dominio, sha256_fonte,
                    total_chunks, tamanho_bytes, indexado_em
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                ON CONFLICT(fonte_ref) DO UPDATE SET
                    fonte_tipo = excluded.fonte_tipo,
                    titulo = excluded.titulo,
                    dominio = excluded.dominio,
                    sha256_fonte = excluded.sha256_fonte,
                    total_chunks = 0,
                    tamanho_bytes = excluded.tamanho_bytes,
                    indexado_em = excluded.indexado_em
                """,
                (
                    doc_id, ftipo, fref, tit_s, dom_s, str(sha256_fonte),
                    max(0, int(tamanho_bytes)), agora,
                ),
            )

            total_ins = 0
            for idx, ch in enumerate(chunks):
                secao = sanitizar_texto_operacional(str(ch.get("secao") or "geral")).strip() or "geral"
                conteudo = sanitizar_texto_operacional(str(ch.get("conteudo") or "")).strip()
                if not conteudo:
                    continue
                prefixo = str(ch.get("prefixo_contextual") or "").strip()
                if not (prefixo.startswith("[") and "]" in prefixo and "|" in prefixo):
                    prefixo = construir_prefixo_contextual(fref, ftipo, secao)
                sha_ch = _sha256_texto(f"{prefixo}\n{conteudo}")
                chunk_id = f"chk_{_sha256_texto(f'{doc_id}:{idx}:{sha_ch}')[:16]}"
                texto_fts = f"{prefixo}\n{conteudo}"

                conn.execute(
                    """
                    INSERT INTO biblioteca_chunks (
                        chunk_id, doc_id, indice_chunk, secao, prefixo_contextual,
                        conteudo, sha256_chunk, criado_em
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (chunk_id, doc_id, idx, secao, prefixo, conteudo, sha_ch, agora),
                )
                conn.execute(
                    """
                    INSERT INTO biblioteca_chunks_fts (
                        chunk_id, doc_id, dominio, texto_contextual
                    ) VALUES (?, ?, ?, ?)
                    """,
                    (chunk_id, doc_id, dom_s, texto_fts),
                )
                total_ins += 1

            conn.execute(
                "UPDATE biblioteca_documentos SET total_chunks = ? WHERE doc_id = ?",
                (total_ins, doc_id),
            )

        return {
            "doc_id": doc_id,
            "fonte_ref": fref,
            "status": "indexado",
            "chunks_indexados": total_ins,
        }

    # ------------------------------------------------------------------
    # Recuperação Híbrida: Contextual BM25 + RRF (k=60) + Wilson + CRAG
    # ------------------------------------------------------------------

    def buscar_hibrido(
        self,
        consulta: str,
        *,
        camadas: Optional[Sequence[str]] = None,
        dominio: Optional[str] = None,
        limite: int = 8,
        k_rrf: int = K_RRF_PADRAO,
        agora_utc: Optional[datetime] = None,
    ) -> ResultadoConsultaMemoria:
        """
        Executa recuperação híbrida em todas (ou subset) das camadas CoALA + Biblioteca:
          1. Recupera candidatos lexicais via SQLite FTS5 `bm25()` (ordenados ASC);
          2. Calcula Wilson Score Lower Bound e decaimento de recência + importância;
          3. Funde os 3 sinais ordinais exclusivamente via RRF (k=60), sem jamais
             multiplicar `bm25()` negativo por pesos positivos;
          4. Classifica o resultado pelo Portão CRAG (`CORRECT` / `AMBIGUOUS` / `INCORRECT`).
        """
        t0 = time.monotonic()
        lim_eff = max(1, min(64, int(limite)))
        pool_por_camada = max(24, lim_eff * 4)
        camadas_eff = tuple(
            c for c in (camadas or CAMADAS_VALIDAS) if c in CAMADAS_VALIDAS
        ) or CAMADAS_VALIDAS
        dom_filtro = _normalizar_ascii_lower(dominio).strip() if dominio else ""

        query_fts, tokens = construir_query_fts5(consulta)
        if not query_fts:
            crag_vazio = avaliar_confianca_crag(consulta, ())
            return ResultadoConsultaMemoria(
                consulta=consulta,
                query_fts5="",
                tokens_consulta=tokens,
                camadas_consultadas=camadas_eff,
                total_candidatos_fts=0,
                resultados=(),
                avaliacao_crag=crag_vazio,
                duracao_ms=(time.monotonic() - t0) * 1000.0,
            )

        def _buscar_candidatos(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
            cands: List[Dict[str, Any]] = []

            if "semantica" in camadas_eff:
                sql = """
                    SELECT m.card_id, m.titulo, m.dominio, m.subtipo, m.fonte,
                           m.prefixo_contextual, m.resumo_tecnico, m.comandos_json,
                           m.armadilhas_json, m.tags_json, m.confianca_fonte, m.importancia,
                           m.usos, m.sucessos, m.ultimo_acesso_em,
                           bm25(memoria_semantica_fts) AS score_bm25
                    FROM memoria_semantica_fts
                    JOIN memoria_semantica m ON m.card_id = memoria_semantica_fts.card_id
                    WHERE memoria_semantica_fts MATCH ?
                    {dom_sql}
                    ORDER BY score_bm25 ASC
                    LIMIT ?
                """.format(dom_sql="AND LOWER(m.dominio) = ?" if dom_filtro else "")
                params = (query_fts, dom_filtro, pool_por_camada) if dom_filtro else (query_fts, pool_por_camada)
                for r in conn.execute(sql, params).fetchall():
                    cmds = _json_loads_lista(r[7])
                    arms = _json_loads_lista(r[8])
                    tags_c = _json_loads_lista(r[9])
                    corpo = str(r[6])
                    if cmds:
                        corpo = f"{corpo}\nComandos: {'; '.join(cmds[:5])}"
                    if arms:
                        corpo = f"{corpo}\nArmadilhas: {'; '.join(arms[:3])}"
                    cands.append(
                        {
                            "chave_global": f"semantica:{r[0]}",
                            "camada": "semantica",
                            "item_id": str(r[0]),
                            "titulo": str(r[1]),
                            "dominio": str(r[2]),
                            "fonte": str(r[4]),
                            "prefixo_contextual": str(r[5]),
                            "conteudo": corpo,
                            "tags_texto": " ".join(tags_c),
                            "bm25_raw": float(r[15]),
                            "confianca_fonte": float(r[10]),
                            "importancia": float(r[11]),
                            "usos": int(r[12]),
                            "sucessos": int(r[13]),
                            "timestamp": str(r[14]),
                            "metadados": {"subtipo": str(r[3]), "comandos": list(cmds), "armadilhas": list(arms), "tags": list(tags_c)},
                        }
                    )

            if "episodica" in camadas_eff:
                sql = """
                    SELECT e.episodio_id, e.origem_tipo, e.origem_ref, e.classe_alvo,
                           e.contexto_situacao, e.acao_sucesso, e.acao_falha,
                           e.insight_contrastivo, e.ferramentas_json, e.teve_sucesso,
                           e.importancia, e.usos, e.sucessos, e.ultimo_acesso_em,
                           bm25(memoria_episodica_fts) AS score_bm25
                    FROM memoria_episodica_fts
                    JOIN memoria_episodica e ON e.episodio_id = memoria_episodica_fts.episodio_id
                    WHERE memoria_episodica_fts MATCH ?
                    {dom_sql}
                    ORDER BY score_bm25 ASC
                    LIMIT ?
                """.format(dom_sql="AND LOWER(e.classe_alvo) = ?" if dom_filtro else "")
                params = (query_fts, dom_filtro, pool_por_camada) if dom_filtro else (query_fts, pool_por_camada)
                for r in conn.execute(sql, params).fetchall():
                    ferrs = _json_loads_lista(r[8])
                    pref = construir_prefixo_contextual(
                        f"{r[1]}:{r[2]}", f"episodio_{r[3]}", "SUCESSO" if int(r[9]) else "FALHA"
                    )
                    partes = [f"Situação: {r[4]}", f"Insight ExpeL: {r[7]}"]
                    if r[5]:
                        partes.append(f"Sucesso: {r[5]}")
                    if r[6]:
                        partes.append(f"Falha: {r[6]}")
                    cands.append(
                        {
                            "chave_global": f"episodica:{r[0]}",
                            "camada": "episodica",
                            "item_id": str(r[0]),
                            "titulo": f"Episódio {r[1]}:{r[2]} ({r[3]})",
                            "dominio": str(r[3]),
                            "fonte": f"{r[1]}:{r[2]}",
                            "prefixo_contextual": pref,
                            "conteudo": "\n".join(partes),
                            "bm25_raw": float(r[14]),
                            "confianca_fonte": 0.85 if int(r[9]) else 0.70,
                            "importancia": float(r[10]),
                            "usos": int(r[11]),
                            "sucessos": int(r[12]),
                            "timestamp": str(r[13]),
                            "metadados": {
                                "teve_sucesso": bool(int(r[9])),
                                "ferramentas": list(ferrs),
                                "acao_sucesso": str(r[5]),
                                "acao_falha": str(r[6]),
                            },
                        }
                    )

            if "skills" in camadas_eff:
                sql = """
                    SELECT s.skill_id, s.nome, s.dominio, s.descricao, s.ferramentas_json,
                           s.skills_compostas_json, s.criterio_verificacao,
                           s.verificada_em_campo, s.usos, s.sucessos, s.importancia,
                           s.ultimo_acesso_em, bm25(memoria_skills_fts) AS score_bm25
                    FROM memoria_skills_fts
                    JOIN memoria_skills_voyager s ON s.skill_id = memoria_skills_fts.skill_id
                    WHERE memoria_skills_fts MATCH ?
                    {dom_sql}
                    ORDER BY score_bm25 ASC
                    LIMIT ?
                """.format(dom_sql="AND LOWER(s.dominio) = ?" if dom_filtro else "")
                params = (query_fts, dom_filtro, pool_por_camada) if dom_filtro else (query_fts, pool_por_camada)
                for r in conn.execute(sql, params).fetchall():
                    ferrs = _json_loads_lista(r[4])
                    comp = _json_loads_lista(r[5])
                    ver = bool(int(r[7]))
                    pref = construir_prefixo_contextual(
                        f"skill:{r[1]}", f"voyager_{r[2]}", "VERIFICADA" if ver else "CANDIDATA"
                    )
                    corpo = f"{r[3]}\nFerramentas: {', '.join(ferrs) or '-'}\nVerificação: {r[6]}"
                    if comp:
                        corpo = f"{corpo}\nComposição: {', '.join(comp)}"
                    cands.append(
                        {
                            "chave_global": f"skills:{r[0]}",
                            "camada": "skills",
                            "item_id": str(r[0]),
                            "titulo": str(r[1]),
                            "dominio": str(r[2]),
                            "fonte": f"skill:{r[1]}",
                            "prefixo_contextual": pref,
                            "conteudo": corpo,
                            "bm25_raw": float(r[12]),
                            "confianca_fonte": 0.92 if ver else 0.60,
                            "importancia": float(r[10]),
                            "usos": int(r[8]),
                            "sucessos": int(r[9]),
                            "timestamp": str(r[11]),
                            "metadados": {
                                "verificada_em_campo": ver,
                                "ferramentas": list(ferrs),
                                "skills_compostas": list(comp),
                            },
                        }
                    )

            if "biblioteca" in camadas_eff:
                sql = """
                    SELECT c.chunk_id, c.doc_id, d.fonte_tipo, d.fonte_ref, d.titulo,
                           d.dominio, c.secao, c.prefixo_contextual, c.conteudo,
                           c.criado_em, bm25(biblioteca_chunks_fts) AS score_bm25
                    FROM biblioteca_chunks_fts
                    JOIN biblioteca_chunks c ON c.chunk_id = biblioteca_chunks_fts.chunk_id
                    JOIN biblioteca_documentos d ON d.doc_id = c.doc_id
                    WHERE biblioteca_chunks_fts MATCH ?
                    {dom_sql}
                    ORDER BY score_bm25 ASC
                    LIMIT ?
                """.format(dom_sql="AND LOWER(d.dominio) = ?" if dom_filtro else "")
                params = (query_fts, dom_filtro, pool_por_camada) if dom_filtro else (query_fts, pool_por_camada)
                for r in conn.execute(sql, params).fetchall():
                    ft = str(r[2])
                    conf_f = 0.88 if ft in ("man", "help", "pdf", "markdown", "texto") else 0.82
                    cands.append(
                        {
                            "chave_global": f"biblioteca:{r[0]}",
                            "camada": "biblioteca",
                            "item_id": str(r[0]),
                            "titulo": f"{r[4]} ({r[6]})",
                            "dominio": str(r[5]),
                            "fonte": str(r[3]),
                            "prefixo_contextual": str(r[7]),
                            "conteudo": str(r[8]),
                            "bm25_raw": float(r[10]),
                            "confianca_fonte": conf_f,
                            "importancia": 0.65,
                            "usos": 0,
                            "sucessos": 0,
                            "timestamp": str(r[9]),
                            "metadados": {"doc_id": str(r[1]), "fonte_tipo": ft, "secao": str(r[6])},
                        }
                    )

            if "notas_amem" in camadas_eff:
                total_notas_amem = int(
                    conn.execute("SELECT COUNT(*) FROM memoria_notas_atomicas").fetchone()[0]
                )
                if total_notas_amem > 0:
                    termos_q_amem = list(
                        dict.fromkeys(
                            t
                            for tok in tokens
                            for t in (
                                normalizar_termo_canonico_amem(tok),
                                _normalizar_ascii_lower(tok).strip(".,:;()[]{}\"'"),
                            )
                            if t and len(t) >= 2
                        )
                    )[:28]
                    if termos_q_amem:
                        placeholders = ",".join("?" for _ in termos_q_amem)
                        sql_n = (
                            f"""
                            SELECT DISTINCT n.nota_id, n.missao_origem_id, n.dominio, n.classe_alvo,
                                   n.motivo_surpresa, n.conteudo_destilado, n.contexto_tecnico,
                                   n.palavras_chave_json, n.tags_json, n.ferramentas_json,
                                   n.sinais_desfecho_json, n.erro_predicao, n.decomposicao_erro_json,
                                   n.confianca, n.importancia, n.usos, n.sucessos, n.versao,
                                   n.modo_destilacao, n.sha256_conteudo, n.sha256_episodio_origem,
                                   n.criado_em, n.atualizado_em, n.ultimo_acesso_em
                            FROM memoria_notas_atomicas n
                            JOIN memoria_notas_termos t ON t.nota_id = n.nota_id
                            WHERE t.termo IN ({placeholders})
                            {"AND LOWER(n.dominio) = ?" if dom_filtro else ""}
                            LIMIT ?
                            """
                        )
                        params_n: List[Any] = list(termos_q_amem)
                        if dom_filtro:
                            params_n.append(dom_filtro)
                        params_n.append(pool_por_camada)
                        rows_n = conn.execute(sql_n, params_n).fetchall()
                        if rows_n:
                            df_rows = conn.execute(
                                f"SELECT termo, COUNT(DISTINCT nota_id) FROM memoria_notas_termos WHERE termo IN ({placeholders}) GROUP BY termo",
                                termos_q_amem,
                            ).fetchall()
                            df_map = {str(r[0]): int(r[1]) for r in df_rows}
                            avg_rows = conn.execute(
                                "SELECT campo, SUM(tf) FROM memoria_notas_termos GROUP BY campo"
                            ).fetchall()
                            avgdl_map = {
                                str(r[0]): max(1.0, float(r[1]) / float(max(1, total_notas_amem)))
                                for r in avg_rows
                            }
                            for rn in rows_n:
                                nota_obj = self._row_para_nota_atomica_amem(rn)
                                campos_n = extrair_termos_por_campo_nota(
                                    conteudo_destilado=nota_obj.conteudo_destilado,
                                    contexto_tecnico=nota_obj.contexto_tecnico,
                                    palavras_chave=nota_obj.palavras_chave,
                                    tags=nota_obj.tags,
                                    ferramentas=nota_obj.ferramentas,
                                )
                                bm25_pos = calcular_bm25f_nota(
                                    termos_q_amem,
                                    campos_n,
                                    total_docs=total_notas_amem,
                                    df_por_termo=df_map,
                                    avgdl_por_campo=avgdl_map,
                                )
                                if bm25_pos <= 0.0:
                                    continue
                                # Recupera até 2 links 1-hop para enriquecer a tomada de decisão futura
                                lnk_rows = conn.execute(
                                    """
                                    SELECT nota_origem_id, nota_destino_id, tipo_relacao, forca_similaridade, racional_link
                                    FROM memoria_notas_links
                                    WHERE nota_origem_id = ? OR nota_destino_id = ?
                                    ORDER BY forca_similaridade DESC
                                    LIMIT 2
                                    """,
                                    (nota_obj.nota_id, nota_obj.nota_id),
                                ).fetchall()
                                links_1hop = [
                                    {
                                        "nota_conectada_id": str(lr[1] if str(lr[0]) == nota_obj.nota_id else lr[0]),
                                        "tipo_relacao": str(lr[2]),
                                        "forca_similaridade": round(float(lr[3]), 4),
                                        "racional": str(lr[4])[:120],
                                    }
                                    for lr in lnk_rows
                                ]
                                pref_n = construir_prefixo_contextual(
                                    f"amem:{nota_obj.missao_origem_id}",
                                    f"nota_{nota_obj.dominio}",
                                    f"v{nota_obj.versao}_{nota_obj.motivo_surpresa}",
                                )
                                corpo_n = f"{nota_obj.conteudo_destilado}\nContexto: {nota_obj.contexto_tecnico}"
                                if links_1hop:
                                    resumo_l = "; ".join(
                                        f"{lk['tipo_relacao']}->{lk['nota_conectada_id']}({lk['forca_similaridade']:.2f})"
                                        for lk in links_1hop
                                    )
                                    corpo_n = f"{corpo_n}\nLinks A-MEM: {resumo_l}"
                                cands.append(
                                    {
                                        "chave_global": f"notas_amem:{nota_obj.nota_id}",
                                        "camada": "notas_amem",
                                        "item_id": nota_obj.nota_id,
                                        "titulo": f"Nota A-MEM [{nota_obj.dominio}/v{nota_obj.versao}] {nota_obj.motivo_surpresa}",
                                        "dominio": nota_obj.dominio,
                                        "fonte": f"amem:{nota_obj.missao_origem_id}",
                                        "prefixo_contextual": pref_n,
                                        "conteudo": corpo_n,
                                        "tags_texto": " ".join((*nota_obj.palavras_chave, *nota_obj.tags, *nota_obj.ferramentas)),
                                        "bm25_raw": -float(bm25_pos),
                                        "confianca_fonte": float(nota_obj.confianca),
                                        "importancia": float(nota_obj.importancia),
                                        "usos": int(nota_obj.usos),
                                        "sucessos": int(nota_obj.sucessos),
                                        "timestamp": nota_obj.atualizado_em,
                                        "metadados": {
                                            "nota_id": nota_obj.nota_id,
                                            "versao": nota_obj.versao,
                                            "erro_predicao": nota_obj.erro_predicao,
                                            "confianca": nota_obj.confianca,
                                            "motivo_surpresa": nota_obj.motivo_surpresa,
                                            "palavras_chave": list(nota_obj.palavras_chave),
                                            "tags": list(nota_obj.tags),
                                            "links_amem": links_1hop,
                                        },
                                    }
                                )

            return cands

        candidatos = self.db_gateway.executar_leitura(_buscar_candidatos)
        if not candidatos:
            crag_vazio = avaliar_confianca_crag(consulta, ())
            return ResultadoConsultaMemoria(
                consulta=consulta,
                query_fts5=query_fts,
                tokens_consulta=tokens,
                camadas_consultadas=camadas_eff,
                total_candidatos_fts=0,
                resultados=(),
                avaliacao_crag=crag_vazio,
                duracao_ms=(time.monotonic() - t0) * 1000.0,
            )

        # Enriquece cada candidato com Wilson, Recência e Cobertura Lexical (incluindo tags indexadas)
        for c in candidatos:
            c["wilson"] = calcular_wilson_lower_bound(c["sucessos"], c["usos"])
            c["recencia"] = calcular_decaimento_recencia(c["timestamp"], agora_utc=agora_utc)
            c["cobertura"] = _calcular_cobertura_lexical(
                tokens,
                f"{c['prefixo_contextual']} {c['titulo']} {c['conteudo']} {c.get('tags_texto', '')}",
            )
            c["rec_imp"] = (0.50 * c["recencia"]) + (0.50 * float(c["importancia"]))

        # Construção de rankings ordinais ortogonais (BM25 ASC: mais negativo = posto 1; jamais multiplicar bm25() negativo!)
        ord_bm25 = sorted(
            candidatos,
            key=lambda c: (c["bm25_raw"], -c["cobertura"], c["chave_global"]),
        )
        ord_cobertura = sorted(
            candidatos,
            key=lambda c: (-c["cobertura"], c["bm25_raw"], c["chave_global"]),
        )
        # Apenas candidatos com evidência empírica real (`usos > 0`) entram no sinal ordinal de Wilson,
        # impedindo que empates artificiais em `usos == 0` distorçam o ranking lexical.
        cands_com_evidencia = [c for c in candidatos if int(c["usos"]) > 0]
        ord_wilson = sorted(
            cands_com_evidencia,
            key=lambda c: (-c["wilson"], -c["cobertura"], c["bm25_raw"], c["chave_global"]),
        )
        ord_rec_imp = sorted(
            candidatos,
            key=lambda c: (-round(c["rec_imp"], 3), -c["cobertura"], c["bm25_raw"], c["chave_global"]),
        )

        ranks_bm25 = {c["chave_global"]: i + 1 for i, c in enumerate(ord_bm25)}
        ranks_wilson = {c["chave_global"]: i + 1 for i, c in enumerate(ord_wilson)}
        ranks_rec_imp = {c["chave_global"]: i + 1 for i, c in enumerate(ord_rec_imp)}

        rankings_rrf: Dict[str, Sequence[str]] = {
            "bm25_contextual": [c["chave_global"] for c in ord_bm25],
            "cobertura_lexical": [c["chave_global"] for c in ord_cobertura],
            "recencia_importancia": [c["chave_global"] for c in ord_rec_imp],
        }
        pesos_rrf: Dict[str, float] = {
            "bm25_contextual": 1.20,
            "cobertura_lexical": 1.00,
            "recencia_importancia": 0.40,
        }
        if ord_wilson:
            rankings_rrf["wilson_utilidade"] = [c["chave_global"] for c in ord_wilson]
            pesos_rrf["wilson_utilidade"] = 0.55

        scores_rrf = calcular_rrf(
            rankings_rrf,
            pesos=pesos_rrf,
            k=k_rrf,
        )

        candidatos.sort(
            key=lambda c: (
                -scores_rrf.get(c["chave_global"], 0.0),
                -c["cobertura"],
                c["bm25_raw"],
                c["chave_global"],
            )
        )

        resultados_finais: List[ResultadoBuscaMemoria] = []
        for c in candidatos[:lim_eff]:
            cg = c["chave_global"]
            resultados_finais.append(
                ResultadoBuscaMemoria(
                    chave_global=cg,
                    camada=c["camada"],
                    item_id=c["item_id"],
                    titulo=c["titulo"],
                    dominio=c["dominio"],
                    fonte=c["fonte"],
                    prefixo_contextual=c["prefixo_contextual"],
                    conteudo=c["conteudo"],
                    bm25_raw=float(c["bm25_raw"]),
                    rank_bm25=ranks_bm25[cg],
                    wilson_lower_bound=float(c["wilson"]),
                    rank_wilson=ranks_wilson.get(cg, 0),
                    recencia=float(c["recencia"]),
                    importancia=float(c["importancia"]),
                    rank_rec_imp=ranks_rec_imp[cg],
                    score_rrf=float(scores_rrf.get(cg, 0.0)),
                    cobertura_lexical=float(c["cobertura"]),
                    confianca_fonte=float(c["confianca_fonte"]),
                    metadados=dict(c["metadados"]),
                )
            )

        crag = avaliar_confianca_crag(consulta, resultados_finais)
        return ResultadoConsultaMemoria(
            consulta=consulta,
            query_fts5=query_fts,
            tokens_consulta=tokens,
            camadas_consultadas=camadas_eff,
            total_candidatos_fts=len(candidatos),
            resultados=tuple(resultados_finais),
            avaliacao_crag=crag,
            duracao_ms=(time.monotonic() - t0) * 1000.0,
        )

    # ------------------------------------------------------------------
    # Listagens & Estatísticas
    # ------------------------------------------------------------------

    def listar_skills_voyager(
        self,
        *,
        dominio: Optional[str] = None,
        apenas_verificadas: bool = False,
        limite: int = 50,
    ) -> List[SkillVoyager]:
        clausulas: List[str] = []
        params: List[Any] = []
        if dominio:
            clausulas.append("LOWER(dominio) = ?")
            params.append(_normalizar_ascii_lower(dominio).strip())
        if apenas_verificadas:
            clausulas.append("verificada_em_campo = 1")
        where_sql = ("WHERE " + " AND ".join(clausulas)) if clausulas else ""

        def _ler(conn: sqlite3.Connection) -> List[Tuple[Any, ...]]:
            return conn.execute(
                f"""
                SELECT skill_id, nome, dominio, descricao, precondicoes_json,
                       ferramentas_json, passos_json, skills_compostas_json,
                       criterio_verificacao, evidencia_verificacao_sha256,
                       verificada_em_campo, usos, sucessos, importancia,
                       criado_em, atualizado_em, ultimo_acesso_em
                FROM memoria_skills_voyager
                {where_sql}
                ORDER BY atualizado_em DESC
                LIMIT ?
                """,
                (*params, max(1, int(limite) * 2)),
            ).fetchall()

        rows = self.db_gateway.executar_leitura(_ler)
        skills: List[SkillVoyager] = []
        for r in rows:
            try:
                passos_raw = json.loads(str(r[6] or "[]"))
                passos = tuple(dict(p) for p in passos_raw if isinstance(p, Mapping))
            except ValueError:
                passos = ()
            skills.append(
                SkillVoyager(
                    skill_id=str(r[0]),
                    nome=str(r[1]),
                    dominio=str(r[2]),
                    descricao=str(r[3]),
                    precondicoes=_json_loads_lista(r[4]),
                    ferramentas=_json_loads_lista(r[5]),
                    passos=passos,
                    skills_compostas=_json_loads_lista(r[7]),
                    criterio_verificacao=str(r[8]),
                    evidencia_verificacao_sha256=str(r[9]),
                    verificada_em_campo=bool(int(r[10])),
                    usos=int(r[11]),
                    sucessos=int(r[12]),
                    importancia=float(r[13]),
                    criado_em=str(r[14]),
                    atualizado_em=str(r[15]),
                    ultimo_acesso_em=str(r[16]),
                )
            )
        skills.sort(key=lambda s: (-s.wilson_lower_bound, -int(s.verificada_em_campo), s.nome))
        return skills[: max(1, int(limite))]

    def obter_estatisticas(self) -> Dict[str, Any]:
        """Retorna métricas consolidadas das camadas CoALA e FTS5 em `hivemind_cortex.db`."""

        def _ler(conn: sqlite3.Connection) -> Dict[str, Any]:
            tabelas = (
                "memoria_semantica",
                "memoria_episodica",
                "memoria_skills_voyager",
                "estigmergia_sinais",
                "biblioteca_documentos",
                "biblioteca_chunks",
                "linhagens_genoma_spores",
                "memoria_notas_atomicas",
                "memoria_notas_links",
                "memoria_notas_evolucao",
            )
            contagens: Dict[str, int] = {}
            for tb in tabelas:
                contagens[tb] = int(conn.execute(f"SELECT COUNT(*) FROM {tb}").fetchone()[0])

            fts_presentes = sorted(
                str(r[0])
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND sql LIKE '%USING fts5%'"
                ).fetchall()
            )
            docs_por_tipo = {
                str(r[0]): int(r[1])
                for r in conn.execute(
                    "SELECT fonte_tipo, COUNT(*) FROM biblioteca_documentos GROUP BY fonte_tipo"
                ).fetchall()
            }
            skills_verif = int(
                conn.execute(
                    "SELECT COUNT(*) FROM memoria_skills_voyager WHERE verificada_em_campo = 1"
                ).fetchone()[0]
            )
            ep_contraste = int(
                conn.execute(
                    "SELECT COUNT(*) FROM memoria_episodica WHERE acao_sucesso != '' AND acao_falha != ''"
                ).fetchone()[0]
            )
            return {
                "cortex_db_path": str(self.cortex_db_path.resolve()),
                "contagens": contagens,
                "indices_fts5": fts_presentes,
                "documentos_por_tipo": docs_por_tipo,
                "skills_verificadas": skills_verif,
                "episodios_com_contraste_expel": ep_contraste,
            }

        return self.db_gateway.executar_leitura(_ler)

    @staticmethod
    def obter_estatisticas_ro(cortex_db_path: Optional[str | Path] = None) -> Dict[str, Any]:
        """Lê estatísticas de `hivemind_cortex.db` estritamente em `?mode=ro` sem criar arquivo fantasma."""
        caminho = resolver_caminho_cortex_db(cortex_db_path)
        if not caminho.is_file():
            raise FileNotFoundError(
                f"Banco isolado hivemind_cortex.db não encontrado em '{caminho}' (leitura fail-closed)."
            )
        uri_ro = caminho.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri_ro, uri=True, timeout=5.0, isolation_level=None)
        try:
            existentes = {
                str(r[0])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            tabelas = (
                "memoria_semantica",
                "memoria_episodica",
                "memoria_skills_voyager",
                "estigmergia_sinais",
                "biblioteca_documentos",
                "biblioteca_chunks",
                "linhagens_genoma_spores",
                "memoria_notas_atomicas",
                "memoria_notas_links",
                "memoria_notas_evolucao",
            )
            contagens = {
                tb: (int(conn.execute(f"SELECT COUNT(*) FROM {tb}").fetchone()[0]) if tb in existentes else 0)
                for tb in tabelas
            }
            fts_presentes = sorted(
                str(r[0])
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND sql LIKE '%USING fts5%'"
                ).fetchall()
            )
            docs_por_tipo = (
                {
                    str(r[0]): int(r[1])
                    for r in conn.execute(
                        "SELECT fonte_tipo, COUNT(*) FROM biblioteca_documentos GROUP BY fonte_tipo"
                    ).fetchall()
                }
                if "biblioteca_documentos" in existentes
                else {}
            )
            skills_verif = (
                int(
                    conn.execute(
                        "SELECT COUNT(*) FROM memoria_skills_voyager WHERE verificada_em_campo = 1"
                    ).fetchone()[0]
                )
                if "memoria_skills_voyager" in existentes
                else 0
            )
            ep_contraste = (
                int(
                    conn.execute(
                        "SELECT COUNT(*) FROM memoria_episodica WHERE acao_sucesso != '' AND acao_falha != ''"
                    ).fetchone()[0]
                )
                if "memoria_episodica" in existentes
                else 0
            )
            return {
                "cortex_db_path": str(caminho.resolve()),
                "modo_leitura": "ro",
                "contagens": contagens,
                "indices_fts5": fts_presentes,
                "documentos_por_tipo": docs_por_tipo,
                "skills_verificadas": skills_verif,
                "episodios_com_contraste_expel": ep_contraste,
            }
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Persistência A-MEM + Nemori (Notas Atômicas, Links & Evolução)
    # ------------------------------------------------------------------

    @staticmethod
    def _json_loads_dict_seguro(raw: Any) -> Dict[str, Any]:
        if isinstance(raw, Mapping):
            return dict(raw)
        try:
            dec = json.loads(str(raw or "{}"))
            return dict(dec) if isinstance(dec, Mapping) else {}
        except (ValueError, TypeError) as exc:
            logger.debug("[MEMORIA-AMEM] Falha ao decodificar JSON dict: %s", exc)
            return {}

    @classmethod
    def _row_para_nota_atomica_amem(cls, r: Sequence[Any]) -> NotaAtomicaAMEM:
        decomp_raw = cls._json_loads_dict_seguro(r[12])
        decomp_float = {
            str(k): float(v)
            for k, v in decomp_raw.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool)
        }
        return NotaAtomicaAMEM(
            nota_id=str(r[0]),
            missao_origem_id=str(r[1]),
            dominio=str(r[2]),
            classe_alvo=str(r[3]),
            motivo_surpresa=str(r[4]),
            conteudo_destilado=str(r[5]),
            contexto_tecnico=str(r[6]),
            palavras_chave=_json_loads_lista(r[7]),
            tags=_json_loads_lista(r[8]),
            ferramentas=_json_loads_lista(r[9]),
            sinais_desfecho=cls._json_loads_dict_seguro(r[10]),
            erro_predicao=float(r[11] or 0.0),
            decomposicao_erro=decomp_float,
            confianca=float(r[13] or 0.65),
            importancia=float(r[14] or 0.70),
            usos=int(r[15] or 1),
            sucessos=int(r[16] or 0),
            versao=int(r[17] or 1),
            modo_destilacao=str(r[18] or "deterministico"),
            sha256_conteudo=str(r[19] or ""),
            sha256_episodio_origem=str(r[20] or ""),
            criado_em=str(r[21] or ""),
            atualizado_em=str(r[22] or ""),
            ultimo_acesso_em=str(r[23] or r[22] or ""),
        )

    @staticmethod
    def _reindexar_termos_nota_conn(conn: sqlite3.Connection, nota: NotaAtomicaAMEM) -> None:
        conn.execute("DELETE FROM memoria_notas_termos WHERE nota_id = ?", (nota.nota_id,))
        campos = extrair_termos_por_campo_nota(
            conteudo_destilado=nota.conteudo_destilado,
            contexto_tecnico=nota.contexto_tecnico,
            palavras_chave=nota.palavras_chave,
            tags=nota.tags,
            ferramentas=nota.ferramentas,
        )
        linhas_ins: List[Tuple[str, str, str, int]] = []
        for campo, mapa_tf in campos.items():
            for termo, tf in mapa_tf.items():
                if termo and int(tf) > 0:
                    linhas_ins.append((str(termo), nota.nota_id, str(campo), int(tf)))
        if linhas_ins:
            conn.executemany(
                "INSERT INTO memoria_notas_termos (termo, nota_id, campo, tf) VALUES (?, ?, ?, ?)",
                linhas_ins,
            )

    def existe_episodio_destilado_amem(self, sha256_episodio_origem: str) -> Optional[str]:
        """Verifica idempotentemente se um episódio (por SHA-256) já possui nota atômica A-MEM."""
        sha = str(sha256_episodio_origem or "").strip()
        if not sha:
            return None

        def _ler(conn: sqlite3.Connection) -> Optional[Tuple[Any, ...]]:
            return conn.execute(
                "SELECT nota_id FROM memoria_notas_atomicas WHERE sha256_episodio_origem = ?",
                (sha,),
            ).fetchone()

        row = self.db_gateway.executar_leitura(_ler)
        return str(row[0]) if row is not None else None

    def salvar_nota_atomica_amem(self, nota: NotaAtomicaAMEM) -> Tuple[NotaAtomicaAMEM, bool]:
        """
        Persiste uma `NotaAtomicaAMEM` de forma idempotente (deduplicação por
        `sha256_episodio_origem UNIQUE`) e atualiza o índice lexical `memoria_notas_termos`.
        Retorna `(nota_persistida, inserida_nova)`.
        """
        agora = _agora_utc_iso()
        cont_s = sanitizar_conteudo_memoria_amem(nota.conteudo_destilado, limite=650)
        ctx_s = sanitizar_conteudo_memoria_amem(nota.contexto_tecnico, limite=450)
        kws_s = normalizar_lista_termos_canonicos(nota.palavras_chave, limite=12)
        tags_s = normalizar_lista_termos_canonicos(nota.tags, limite=10)
        ferrs_s = normalizar_lista_termos_canonicos(nota.ferramentas, limite=12)
        if not cont_s or not ctx_s:
            raise ValueError("conteudo_destilado e contexto_tecnico são obrigatórios para NotaAtomicaAMEM.")

        sha_cont = _sha256_texto(f"{nota.dominio}|{cont_s}|{ctx_s}|{'|'.join(kws_s)}|{'|'.join(tags_s)}")
        sha_ep = str(nota.sha256_episodio_origem or "").strip() or _sha256_texto(
            f"{nota.missao_origem_id}|{nota.nota_id}|{sha_cont}"
        )
        nid = str(nota.nota_id or "").strip() or f"nota_{_sha256_texto(f'{nota.missao_origem_id}|{sha_ep}')[:16]}"
        criado = str(nota.criado_em or "").strip() or agora
        atualizado = str(nota.atualizado_em or "").strip() or agora
        ult_ac = str(nota.ultimo_acesso_em or "").strip() or atualizado

        nota_limpa = NotaAtomicaAMEM(
            nota_id=nid,
            conteudo_destilado=cont_s,
            contexto_tecnico=ctx_s,
            palavras_chave=kws_s,
            tags=tags_s,
            erro_predicao=round(max(0.0, min(1.0, float(nota.erro_predicao))), 4),
            confianca=round(max(0.05, min(0.99, float(nota.confianca))), 4),
            missao_origem_id=sanitizar_texto_operacional(nota.missao_origem_id).strip() or "missao_local",
            criado_em=criado,
            atualizado_em=atualizado,
            dominio=_limpar_segmento_prefixo(nota.dominio, "geral", max_len=32).lower(),
            classe_alvo=_limpar_segmento_prefixo(nota.classe_alvo, "generico", max_len=64).lower(),
            motivo_surpresa=_limpar_segmento_prefixo(nota.motivo_surpresa, "SURPRESA_COMPOSTA", max_len=48).upper(),
            ferramentas=ferrs_s,
            sinais_desfecho=sanitizar_estrutura_operacional(dict(nota.sinais_desfecho or {})),
            decomposicao_erro={
                str(k): round(float(v), 4)
                for k, v in (nota.decomposicao_erro or {}).items()
                if isinstance(v, (int, float)) and not isinstance(v, bool)
            },
            importancia=round(max(0.0, min(1.0, float(nota.importancia))), 4),
            usos=max(1, int(nota.usos)),
            sucessos=max(0, int(nota.sucessos)),
            versao=max(1, int(nota.versao)),
            modo_destilacao=_limpar_segmento_prefixo(nota.modo_destilacao, "deterministico", max_len=32).lower(),
            sha256_conteudo=sha_cont,
            sha256_episodio_origem=sha_ep,
            ultimo_acesso_em=ult_ac,
        )

        with self.db_gateway.transacao_escrita() as conn:
            row_ex = conn.execute(
                """
                SELECT nota_id, missao_origem_id, dominio, classe_alvo, motivo_surpresa,
                       conteudo_destilado, contexto_tecnico, palavras_chave_json, tags_json,
                       ferramentas_json, sinais_desfecho_json, erro_predicao, decomposicao_erro_json,
                       confianca, importancia, usos, sucessos, versao, modo_destilacao,
                       sha256_conteudo, sha256_episodio_origem, criado_em, atualizado_em, ultimo_acesso_em
                FROM memoria_notas_atomicas
                WHERE sha256_episodio_origem = ? OR nota_id = ?
                """,
                (sha_ep, nid),
            ).fetchone()
            if row_ex is not None:
                return self._row_para_nota_atomica_amem(row_ex), False

            conn.execute(
                """
                INSERT INTO memoria_notas_atomicas (
                    nota_id, missao_origem_id, dominio, classe_alvo, motivo_surpresa,
                    conteudo_destilado, contexto_tecnico, palavras_chave_json, tags_json,
                    ferramentas_json, sinais_desfecho_json, erro_predicao, decomposicao_erro_json,
                    confianca, importancia, usos, sucessos, versao, modo_destilacao,
                    sha256_conteudo, sha256_episodio_origem, criado_em, atualizado_em, ultimo_acesso_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    nota_limpa.nota_id,
                    nota_limpa.missao_origem_id,
                    nota_limpa.dominio,
                    nota_limpa.classe_alvo,
                    nota_limpa.motivo_surpresa,
                    nota_limpa.conteudo_destilado,
                    nota_limpa.contexto_tecnico,
                    _json_dumps_seguro(list(nota_limpa.palavras_chave)),
                    _json_dumps_seguro(list(nota_limpa.tags)),
                    _json_dumps_seguro(list(nota_limpa.ferramentas)),
                    _json_dumps_seguro(nota_limpa.sinais_desfecho),
                    nota_limpa.erro_predicao,
                    _json_dumps_seguro(nota_limpa.decomposicao_erro),
                    nota_limpa.confianca,
                    nota_limpa.importancia,
                    nota_limpa.usos,
                    nota_limpa.sucessos,
                    nota_limpa.versao,
                    nota_limpa.modo_destilacao,
                    nota_limpa.sha256_conteudo,
                    nota_limpa.sha256_episodio_origem,
                    nota_limpa.criado_em,
                    nota_limpa.atualizado_em,
                    nota_limpa.ultimo_acesso_em,
                ),
            )
            self._reindexar_termos_nota_conn(conn, nota_limpa)
        return nota_limpa, True

    def buscar_candidatas_notas_amem(
        self,
        termos: Sequence[str],
        *,
        dominio: Optional[str] = None,
        excluir_nota_id: str = "",
        limite: int = 40,
    ) -> List[NotaAtomicaAMEM]:
        """Recupera notas candidatas por índice invertido `memoria_notas_termos` + domínio."""
        lim_eff = max(1, min(128, int(limite)))
        termos_norm = list(
            dict.fromkeys(normalizar_termo_canonico_amem(str(t)) for t in termos if str(t).strip())
        )
        termos_norm = [t for t in termos_norm if t][:36]
        dom_s = _limpar_segmento_prefixo(dominio, "", max_len=32).lower() if dominio else ""
        excluir_s = str(excluir_nota_id or "").strip()

        def _ler(conn: sqlite3.Connection) -> List[Tuple[Any, ...]]:
            vistos: Set[str] = set()
            linhas: List[Tuple[Any, ...]] = []
            if termos_norm:
                ph = ",".join("?" for _ in termos_norm)
                params: List[Any] = list(termos_norm)
                sql_ex = ""
                if excluir_s:
                    sql_ex = "AND n.nota_id != ?"
                    params.append(excluir_s)
                params.append(lim_eff)
                rows_t = conn.execute(
                    f"""
                    SELECT n.nota_id, n.missao_origem_id, n.dominio, n.classe_alvo, n.motivo_surpresa,
                           n.conteudo_destilado, n.contexto_tecnico, n.palavras_chave_json, n.tags_json,
                           n.ferramentas_json, n.sinais_desfecho_json, n.erro_predicao, n.decomposicao_erro_json,
                           n.confianca, n.importancia, n.usos, n.sucessos, n.versao, n.modo_destilacao,
                           n.sha256_conteudo, n.sha256_episodio_origem, n.criado_em, n.atualizado_em,
                           n.ultimo_acesso_em, COUNT(DISTINCT t.termo) AS hits_termos
                    FROM memoria_notas_atomicas n
                    JOIN memoria_notas_termos t ON t.nota_id = n.nota_id
                    WHERE t.termo IN ({ph}) {sql_ex}
                    GROUP BY n.nota_id
                    ORDER BY hits_termos DESC, n.atualizado_em DESC
                    LIMIT ?
                    """,
                    params,
                ).fetchall()
                for rt in rows_t:
                    nid = str(rt[0])
                    if nid not in vistos:
                        vistos.add(nid)
                        linhas.append(rt[:24])

            if dom_s and len(linhas) < lim_eff:
                falta = lim_eff - len(linhas)
                params_d: List[Any] = [dom_s]
                sql_ex_d = ""
                if excluir_s:
                    sql_ex_d = "AND nota_id != ?"
                    params_d.append(excluir_s)
                params_d.append(falta * 2)
                rows_d = conn.execute(
                    f"""
                    SELECT nota_id, missao_origem_id, dominio, classe_alvo, motivo_surpresa,
                           conteudo_destilado, contexto_tecnico, palavras_chave_json, tags_json,
                           ferramentas_json, sinais_desfecho_json, erro_predicao, decomposicao_erro_json,
                           confianca, importancia, usos, sucessos, versao, modo_destilacao,
                           sha256_conteudo, sha256_episodio_origem, criado_em, atualizado_em, ultimo_acesso_em
                    FROM memoria_notas_atomicas
                    WHERE LOWER(dominio) = ? {sql_ex_d}
                    ORDER BY atualizado_em DESC
                    LIMIT ?
                    """,
                    params_d,
                ).fetchall()
                for rd in rows_d:
                    nid = str(rd[0])
                    if nid not in vistos:
                        vistos.add(nid)
                        linhas.append(rd)
                        if len(linhas) >= lim_eff:
                            break
            return linhas

        rows = self.db_gateway.executar_leitura(_ler)
        return [self._row_para_nota_atomica_amem(r) for r in rows]

    def estatisticas_vocabulario_notas_amem(
        self,
        termos: Sequence[str],
    ) -> Tuple[int, Dict[str, int], Dict[str, float]]:
        """Retorna `(total_notas, df_por_termo, avgdl_por_campo)` para Okapi BM25F e TF-IDF."""
        termos_u = list(dict.fromkeys(str(t) for t in termos if str(t).strip()))

        def _ler(conn: sqlite3.Connection) -> Tuple[int, Dict[str, int], Dict[str, float]]:
            total = int(conn.execute("SELECT COUNT(*) FROM memoria_notas_atomicas").fetchone()[0])
            if total <= 0:
                return 0, {}, {"keyword": 1.0, "tag": 1.0, "contexto": 1.0, "conteudo": 1.0}
            df_map: Dict[str, int] = {}
            if termos_u:
                for i in range(0, len(termos_u), 80):
                    fatia = termos_u[i : i + 80]
                    ph = ",".join("?" for _ in fatia)
                    for t_r, cnt_r in conn.execute(
                        f"SELECT termo, COUNT(DISTINCT nota_id) FROM memoria_notas_termos WHERE termo IN ({ph}) GROUP BY termo",
                        fatia,
                    ).fetchall():
                        df_map[str(t_r)] = int(cnt_r)
            avg_map: Dict[str, float] = {}
            for campo_r, soma_tf in conn.execute(
                "SELECT campo, SUM(tf) FROM memoria_notas_termos GROUP BY campo"
            ).fetchall():
                avg_map[str(campo_r)] = max(1.0, float(soma_tf or 0) / float(total))
            for c_pad in ("keyword", "tag", "contexto", "conteudo"):
                avg_map.setdefault(c_pad, 1.0)
            return total, df_map, avg_map

        return self.db_gateway.executar_leitura(_ler)

    def salvar_link_nota_amem(self, link: LinkNotaAMEM) -> LinkNotaAMEM:
        """Persiste ou atualiza um link semântico direcionado entre notas atômicas A-MEM."""
        if link.nota_origem_id == link.nota_destino_id:
            raise ValueError("Link A-MEM não pode conectar uma nota a ela mesma.")
        agora = _agora_utc_iso()
        lid = str(link.link_id or "").strip() or f"lnk_{_sha256_texto(f'{link.nota_origem_id}->{link.nota_destino_id}')[:16]}"
        rel = str(link.tipo_relacao or "CORRELACIONA").strip().upper()
        forca = round(max(0.0, min(1.0, float(link.forca_similaridade))), 4)
        rac = sanitizar_conteudo_memoria_amem(link.racional_link, limite=220)
        criado = str(link.criado_em or "").strip() or agora

        with self.db_gateway.transacao_escrita() as conn:
            row_ex = conn.execute(
                "SELECT link_id, criado_em FROM memoria_notas_links WHERE nota_origem_id = ? AND nota_destino_id = ?",
                (link.nota_origem_id, link.nota_destino_id),
            ).fetchone()
            if row_ex is not None:
                lid = str(row_ex[0])
                criado = str(row_ex[1])
            conn.execute(
                """
                INSERT INTO memoria_notas_links (
                    link_id, nota_origem_id, nota_destino_id, tipo_relacao,
                    forca_similaridade, racional_link, criado_em, atualizado_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(nota_origem_id, nota_destino_id) DO UPDATE SET
                    tipo_relacao = excluded.tipo_relacao,
                    forca_similaridade = excluded.forca_similaridade,
                    racional_link = excluded.racional_link,
                    atualizado_em = excluded.atualizado_em
                """,
                (lid, link.nota_origem_id, link.nota_destino_id, rel, forca, rac, criado, agora),
            )
        return LinkNotaAMEM(
            link_id=lid,
            nota_origem_id=link.nota_origem_id,
            nota_destino_id=link.nota_destino_id,
            tipo_relacao=rel,
            forca_similaridade=forca,
            racional_link=rac,
            criado_em=criado,
            atualizado_em=agora,
        )

    def evoluir_nota_atomica_amem(
        self,
        *,
        nota_alvo_id: str,
        nota_gatilho_id: str,
        tipo_evolucao: str,
        novo_contexto_tecnico: str,
        novas_palavras_chave: Sequence[str],
        novas_tags: Sequence[str],
        nova_confianca: float,
        motivo: str,
        delta: Mapping[str, Any],
    ) -> RegistroEvolucaoNotaAMEM:
        """
        Evolui de forma auditável uma `NotaAtomicaAMEM` existente em transação WAL atômica:
        incrementa `versao`, atualiza contexto/keywords/tags/confiança, reindexa
        `memoria_notas_termos` e grava registro append-only em `memoria_notas_evolucao`.
        JAMAIS altera `memoria_skills_voyager` ou `memoria_skills_fts`.
        """
        agora = _agora_utc_iso()
        ctx_san = sanitizar_conteudo_memoria_amem(novo_contexto_tecnico, limite=450)
        kws_norm = normalizar_lista_termos_canonicos(novas_palavras_chave, limite=12)
        tags_norm = normalizar_lista_termos_canonicos(novas_tags, limite=10)
        conf_nova = round(max(0.05, min(0.99, float(nova_confianca))), 4)
        mot_san = sanitizar_conteudo_memoria_amem(motivo, limite=220)
        tipo_ev = str(tipo_evolucao or "ENRIQUECER_CONTEXTO").strip().upper()

        with self.db_gateway.transacao_escrita() as conn:
            row = conn.execute(
                """
                SELECT nota_id, missao_origem_id, dominio, classe_alvo, motivo_surpresa,
                       conteudo_destilado, contexto_tecnico, palavras_chave_json, tags_json,
                       ferramentas_json, sinais_desfecho_json, erro_predicao, decomposicao_erro_json,
                       confianca, importancia, usos, sucessos, versao, modo_destilacao,
                       sha256_conteudo, sha256_episodio_origem, criado_em, atualizado_em, ultimo_acesso_em
                FROM memoria_notas_atomicas
                WHERE nota_id = ?
                """,
                (nota_alvo_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Nota A-MEM '{nota_alvo_id}' não encontrada para evolução.")

            atual = self._row_para_nota_atomica_amem(row)
            v_ant = int(atual.versao)
            v_nova = v_ant + 1
            c_ant = round(float(atual.confianca), 4)
            novo_sha = _sha256_texto(
                f"{atual.dominio}|{atual.conteudo_destilado}|{ctx_san}|{'|'.join(kws_norm)}|{'|'.join(tags_norm)}"
            )

            conn.execute(
                """
                UPDATE memoria_notas_atomicas
                SET contexto_tecnico = ?,
                    palavras_chave_json = ?,
                    tags_json = ?,
                    confianca = ?,
                    versao = ?,
                    sha256_conteudo = ?,
                    atualizado_em = ?
                WHERE nota_id = ?
                """,
                (
                    ctx_san,
                    _json_dumps_seguro(list(kws_norm)),
                    _json_dumps_seguro(list(tags_norm)),
                    conf_nova,
                    v_nova,
                    novo_sha,
                    agora,
                    nota_alvo_id,
                ),
            )

            nota_atualizada = NotaAtomicaAMEM(
                nota_id=atual.nota_id,
                conteudo_destilado=atual.conteudo_destilado,
                contexto_tecnico=ctx_san,
                palavras_chave=kws_norm,
                tags=tags_norm,
                erro_predicao=atual.erro_predicao,
                confianca=conf_nova,
                missao_origem_id=atual.missao_origem_id,
                criado_em=atual.criado_em,
                atualizado_em=agora,
                dominio=atual.dominio,
                classe_alvo=atual.classe_alvo,
                motivo_surpresa=atual.motivo_surpresa,
                ferramentas=atual.ferramentas,
                sinais_desfecho=atual.sinais_desfecho,
                decomposicao_erro=atual.decomposicao_erro,
                importancia=atual.importancia,
                usos=atual.usos,
                sucessos=atual.sucessos,
                versao=v_nova,
                modo_destilacao=atual.modo_destilacao,
                sha256_conteudo=novo_sha,
                sha256_episodio_origem=atual.sha256_episodio_origem,
                ultimo_acesso_em=atual.ultimo_acesso_em,
            )
            self._reindexar_termos_nota_conn(conn, nota_atualizada)

            delta_obj = sanitizar_estrutura_operacional(dict(delta or {}))
            delta_obj["sha256_novo"] = novo_sha
            evo_id = f"evo_{_sha256_texto(f'{nota_alvo_id}|{nota_gatilho_id}|{v_nova}|{agora}')[:16]}"
            conn.execute(
                """
                INSERT INTO memoria_notas_evolucao (
                    evolucao_id, nota_alvo_id, nota_gatilho_id, versao_anterior, versao_nova,
                    tipo_evolucao, confianca_anterior, confianca_nova, delta_json, motivo, criado_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evo_id,
                    nota_alvo_id,
                    nota_gatilho_id,
                    v_ant,
                    v_nova,
                    tipo_ev,
                    c_ant,
                    conf_nova,
                    _json_dumps_seguro(delta_obj),
                    mot_san,
                    agora,
                ),
            )
        return RegistroEvolucaoNotaAMEM(
            evolucao_id=evo_id,
            nota_alvo_id=nota_alvo_id,
            nota_gatilho_id=nota_gatilho_id,
            versao_anterior=v_ant,
            versao_nova=v_nova,
            tipo_evolucao=tipo_ev,
            confianca_anterior=c_ant,
            confianca_nova=conf_nova,
            delta=delta_obj,
            motivo=mot_san,
            criado_em=agora,
        )

    def listar_links_nota_amem(self, nota_id: str, *, limite: int = 12) -> List[LinkNotaAMEM]:
        nid = str(nota_id or "").strip()
        if not nid:
            return []

        def _ler(conn: sqlite3.Connection) -> List[Tuple[Any, ...]]:
            return conn.execute(
                """
                SELECT link_id, nota_origem_id, nota_destino_id, tipo_relacao,
                       forca_similaridade, racional_link, criado_em, atualizado_em
                FROM memoria_notas_links
                WHERE nota_origem_id = ? OR nota_destino_id = ?
                ORDER BY forca_similaridade DESC, atualizado_em DESC
                LIMIT ?
                """,
                (nid, nid, max(1, int(limite))),
            ).fetchall()

        rows = self.db_gateway.executar_leitura(_ler)
        return [
            LinkNotaAMEM(
                link_id=str(r[0]),
                nota_origem_id=str(r[1]),
                nota_destino_id=str(r[2]),
                tipo_relacao=str(r[3]),
                forca_similaridade=float(r[4] or 0.0),
                racional_link=str(r[5] or ""),
                criado_em=str(r[6] or ""),
                atualizado_em=str(r[7] or ""),
            )
            for r in rows
        ]

    def listar_notas_atomicas_amem(
        self,
        *,
        dominio: Optional[str] = None,
        missao_origem_id: Optional[str] = None,
        limite: int = 30,
    ) -> List[NotaAtomicaAMEM]:
        clausulas: List[str] = []
        params: List[Any] = []
        if dominio:
            clausulas.append("LOWER(dominio) = ?")
            params.append(_normalizar_ascii_lower(dominio).strip())
        if missao_origem_id:
            clausulas.append("missao_origem_id = ?")
            params.append(str(missao_origem_id).strip())
        where_sql = ("WHERE " + " AND ".join(clausulas)) if clausulas else ""

        def _ler(conn: sqlite3.Connection) -> List[Tuple[Any, ...]]:
            return conn.execute(
                f"""
                SELECT nota_id, missao_origem_id, dominio, classe_alvo, motivo_surpresa,
                       conteudo_destilado, contexto_tecnico, palavras_chave_json, tags_json,
                       ferramentas_json, sinais_desfecho_json, erro_predicao, decomposicao_erro_json,
                       confianca, importancia, usos, sucessos, versao, modo_destilacao,
                       sha256_conteudo, sha256_episodio_origem, criado_em, atualizado_em, ultimo_acesso_em
                FROM memoria_notas_atomicas
                {where_sql}
                ORDER BY atualizado_em DESC, erro_predicao DESC
                LIMIT ?
                """,
                (*params, max(1, int(limite))),
            ).fetchall()

        rows = self.db_gateway.executar_leitura(_ler)
        return [self._row_para_nota_atomica_amem(r) for r in rows]

    def listar_evolucoes_nota_amem(self, nota_id: str, *, limite: int = 20) -> List[RegistroEvolucaoNotaAMEM]:
        nid = str(nota_id or "").strip()
        if not nid:
            return []

        def _ler(conn: sqlite3.Connection) -> List[Tuple[Any, ...]]:
            return conn.execute(
                """
                SELECT evolucao_id, nota_alvo_id, nota_gatilho_id, versao_anterior, versao_nova,
                       tipo_evolucao, confianca_anterior, confianca_nova, delta_json, motivo, criado_em
                FROM memoria_notas_evolucao
                WHERE nota_alvo_id = ?
                ORDER BY versao_nova DESC, criado_em DESC
                LIMIT ?
                """,
                (nid, max(1, int(limite))),
            ).fetchall()

        rows = self.db_gateway.executar_leitura(_ler)
        return [
            RegistroEvolucaoNotaAMEM(
                evolucao_id=str(r[0]),
                nota_alvo_id=str(r[1]),
                nota_gatilho_id=str(r[2]),
                versao_anterior=int(r[3]),
                versao_nova=int(r[4]),
                tipo_evolucao=str(r[5]),
                confianca_anterior=float(r[6]),
                confianca_nova=float(r[7]),
                delta=self._json_loads_dict_seguro(r[8]),
                motivo=str(r[9]),
                criado_em=str(r[10]),
            )
            for r in rows
        ]

    @classmethod
    def listar_notas_atomicas_amem_ro(
        cls,
        cortex_db_path: Optional[str | Path] = None,
        *,
        dominio: Optional[str] = None,
        missao_origem_id: Optional[str] = None,
        limite: int = 30,
        incluir_links_e_evolucoes: bool = True,
    ) -> Dict[str, Any]:
        """Lê notas atômicas A-MEM, links e histórico de evolução em `?mode=ro` estrito."""
        caminho = resolver_caminho_cortex_db(cortex_db_path)
        if not caminho.is_file():
            raise FileNotFoundError(
                f"Banco isolado hivemind_cortex.db não encontrado em '{caminho}' (leitura fail-closed)."
            )
        uri_ro = caminho.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri_ro, uri=True, timeout=5.0, isolation_level=None)
        try:
            existentes = {
                str(r[0])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "memoria_notas_atomicas" not in existentes:
                return {
                    "cortex_db_path": str(caminho.resolve()),
                    "modo_leitura": "ro",
                    "total": 0,
                    "notas": [],
                }
            clausulas: List[str] = []
            params: List[Any] = []
            if dominio:
                clausulas.append("LOWER(dominio) = ?")
                params.append(_normalizar_ascii_lower(dominio).strip())
            if missao_origem_id:
                clausulas.append("missao_origem_id = ?")
                params.append(str(missao_origem_id).strip())
            where_sql = ("WHERE " + " AND ".join(clausulas)) if clausulas else ""
            rows = conn.execute(
                f"""
                SELECT nota_id, missao_origem_id, dominio, classe_alvo, motivo_surpresa,
                       conteudo_destilado, contexto_tecnico, palavras_chave_json, tags_json,
                       ferramentas_json, sinais_desfecho_json, erro_predicao, decomposicao_erro_json,
                       confianca, importancia, usos, sucessos, versao, modo_destilacao,
                       sha256_conteudo, sha256_episodio_origem, criado_em, atualizado_em, ultimo_acesso_em
                FROM memoria_notas_atomicas
                {where_sql}
                ORDER BY atualizado_em DESC, erro_predicao DESC
                LIMIT ?
                """,
                (*params, max(1, int(limite))),
            ).fetchall()

            notas_out: List[Dict[str, Any]] = []
            tem_links = "memoria_notas_links" in existentes
            tem_evos = "memoria_notas_evolucao" in existentes
            for r in rows:
                nota = cls._row_para_nota_atomica_amem(r)
                item = nota.to_dict()
                if incluir_links_e_evolucoes:
                    if tem_links:
                        l_rows = conn.execute(
                            """
                            SELECT link_id, nota_origem_id, nota_destino_id, tipo_relacao,
                                   forca_similaridade, racional_link, criado_em, atualizado_em
                            FROM memoria_notas_links
                            WHERE nota_origem_id = ? OR nota_destino_id = ?
                            ORDER BY forca_similaridade DESC
                            LIMIT 10
                            """,
                            (nota.nota_id, nota.nota_id),
                        ).fetchall()
                        item["links"] = [
                            {
                                "link_id": str(lr[0]),
                                "nota_origem_id": str(lr[1]),
                                "nota_destino_id": str(lr[2]),
                                "tipo_relacao": str(lr[3]),
                                "forca_similaridade": round(float(lr[4] or 0.0), 4),
                                "racional_link": str(lr[5] or ""),
                            }
                            for lr in l_rows
                        ]
                    else:
                        item["links"] = []
                    if tem_evos:
                        e_rows = conn.execute(
                            """
                            SELECT evolucao_id, nota_gatilho_id, versao_anterior, versao_nova,
                                   tipo_evolucao, confianca_anterior, confianca_nova, motivo, criado_em
                            FROM memoria_notas_evolucao
                            WHERE nota_alvo_id = ?
                            ORDER BY versao_nova DESC
                            LIMIT 10
                            """,
                            (nota.nota_id,),
                        ).fetchall()
                        item["evolucoes"] = [
                            {
                                "evolucao_id": str(er[0]),
                                "nota_gatilho_id": str(er[1]),
                                "versao_anterior": int(er[2]),
                                "versao_nova": int(er[3]),
                                "tipo_evolucao": str(er[4]),
                                "confianca_anterior": round(float(er[5]), 4),
                                "confianca_nova": round(float(er[6]), 4),
                                "motivo": str(er[7]),
                                "criado_em": str(er[8]),
                            }
                            for er in e_rows
                        ]
                    else:
                        item["evolucoes"] = []
                notas_out.append(item)

            return {
                "cortex_db_path": str(caminho.resolve()),
                "modo_leitura": "ro",
                "total": len(notas_out),
                "notas": notas_out,
            }
        finally:
            conn.close()

    # ------------------------------------------------------------------
    # Persistência Evolutiva: Linhagens de Genoma Operacional (Onda 3)
    # ------------------------------------------------------------------

    def salvar_linhagem_genoma(
        self,
        *,
        genoma_id: str,
        linhagem_id: str,
        dominio_nicho: str,
        geracao: int,
        pai_genoma_id: str,
        genoma_dict: Mapping[str, Any],
        usos_linhagem: int,
        sucessos_epistemicos: int,
        fitness_wilson: float,
        ruido_medio: float,
        ativo: bool = True,
    ) -> Dict[str, Any]:
        """Persiste ou atualiza uma geração de `GenomaOperacionalSpore` em `hivemind_cortex.db`."""
        gid = str(genoma_id or "").strip()
        lid = str(linhagem_id or "").strip()
        nicho = _limpar_segmento_prefixo(dominio_nicho, "geral", max_len=48).lower()
        if not gid or not lid:
            raise ValueError("genoma_id e linhagem_id são obrigatórios em salvar_linhagem_genoma.")
        agora = _agora_utc_iso()
        g_san = sanitizar_estrutura_operacional(dict(genoma_dict))
        g_json = json.dumps(g_san, ensure_ascii=False, separators=(",", ":"))
        with self.db_gateway.transacao_escrita() as conn:
            row = conn.execute(
                "SELECT criado_em FROM linhagens_genoma_spores WHERE genoma_id = ?",
                (gid,),
            ).fetchone()
            criado = str(row[0]) if row else agora
            conn.execute(
                """
                INSERT INTO linhagens_genoma_spores (
                    genoma_id, linhagem_id, dominio_nicho, geracao, pai_genoma_id,
                    genoma_json, usos_linhagem, sucessos_epistemicos,
                    fitness_wilson, ruido_medio, ativo, criado_em, atualizado_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(genoma_id) DO UPDATE SET
                    linhagem_id = excluded.linhagem_id,
                    dominio_nicho = excluded.dominio_nicho,
                    geracao = excluded.geracao,
                    pai_genoma_id = excluded.pai_genoma_id,
                    genoma_json = excluded.genoma_json,
                    usos_linhagem = excluded.usos_linhagem,
                    sucessos_epistemicos = excluded.sucessos_epistemicos,
                    fitness_wilson = excluded.fitness_wilson,
                    ruido_medio = excluded.ruido_medio,
                    ativo = excluded.ativo,
                    atualizado_em = excluded.atualizado_em
                """,
                (
                    gid,
                    lid,
                    nicho,
                    max(1, int(geracao)),
                    str(pai_genoma_id or ""),
                    g_json,
                    max(0, int(usos_linhagem)),
                    max(0, int(sucessos_epistemicos)),
                    round(max(0.0, min(1.0, float(fitness_wilson))), 6),
                    round(max(0.0, min(1.0, float(ruido_medio))), 6),
                    1 if ativo else 0,
                    criado,
                    agora,
                ),
            )
        return {
            "genoma_id": gid,
            "linhagem_id": lid,
            "dominio_nicho": nicho,
            "geracao": max(1, int(geracao)),
            "atualizado_em": agora,
        }

    def listar_linhagens_genoma(
        self,
        *,
        dominio_nicho: Optional[str] = None,
        apenas_ativas: bool = True,
        limite: int = 32,
    ) -> List[Dict[str, Any]]:
        """Lista linhagens de genomas ordenadas por fitness consolidado (Wilson Lower Bound)."""
        clausulas: List[str] = []
        params: List[Any] = []
        if dominio_nicho:
            clausulas.append("dominio_nicho = ?")
            params.append(_limpar_segmento_prefixo(dominio_nicho, "geral", max_len=48).lower())
        if apenas_ativas:
            clausulas.append("ativo = 1")
        where_sql = ("WHERE " + " AND ".join(clausulas)) if clausulas else ""

        def _ler(conn: sqlite3.Connection) -> List[Tuple[Any, ...]]:
            return conn.execute(
                f"""
                SELECT genoma_id, linhagem_id, dominio_nicho, geracao, pai_genoma_id,
                       genoma_json, usos_linhagem, sucessos_epistemicos,
                       fitness_wilson, ruido_medio, ativo, criado_em, atualizado_em
                FROM linhagens_genoma_spores
                {where_sql}
                ORDER BY fitness_wilson DESC, geracao DESC, atualizado_em DESC
                LIMIT ?
                """,
                (*params, max(1, int(limite))),
            ).fetchall()

        rows = self.db_gateway.executar_leitura(_ler)
        out: List[Dict[str, Any]] = []
        for r in rows:
            try:
                g_obj = json.loads(str(r[5] or "{}"))
                if not isinstance(g_obj, dict):
                    g_obj = {}
            except ValueError:
                g_obj = {}
            usos_r = int(r[6] or 0)
            suc_r = int(r[7] or 0)
            ruido_r = float(r[9] or 0.0)
            w_ub = round(max(0.0, calcular_wilson_upper_bound(suc_r, usos_r) * (1.0 - 0.30 * max(0.0, min(1.0, ruido_r)))), 6)
            g_obj.setdefault("genoma_id", str(r[0]))
            g_obj.setdefault("linhagem_id", str(r[1]))
            g_obj.setdefault("dominio_nicho", str(r[2]))
            g_obj["geracao"] = int(r[3] or 1)
            g_obj["pai_genoma_id"] = str(r[4] or "")
            g_obj["usos_linhagem"] = usos_r
            g_obj["sucessos_epistemicos"] = suc_r
            g_obj["fitness_wilson"] = float(r[8] or 0.0)
            g_obj["score_selecao_ucb_wilson"] = w_ub
            g_obj["ruido_medio"] = ruido_r
            g_obj["ativo"] = bool(int(r[10]))
            g_obj["criado_em"] = str(r[11] or "")
            g_obj["atualizado_em"] = str(r[12] or "")
            out.append(g_obj)
        return out

    def obter_linhagem_genoma(self, genoma_id: str) -> Optional[Dict[str, Any]]:
        """Recupera um genoma operacional específico por `genoma_id`."""
        gid = str(genoma_id or "").strip()
        if not gid:
            return None

        def _ler(conn: sqlite3.Connection) -> Optional[Tuple[Any, ...]]:
            return conn.execute(
                """
                SELECT genoma_id, linhagem_id, dominio_nicho, geracao, pai_genoma_id,
                       genoma_json, usos_linhagem, sucessos_epistemicos,
                       fitness_wilson, ruido_medio, ativo, criado_em, atualizado_em
                FROM linhagens_genoma_spores
                WHERE genoma_id = ?
                """,
                (gid,),
            ).fetchone()

        r = self.db_gateway.executar_leitura(_ler)
        if r is None:
            return None
        try:
            g_obj = json.loads(str(r[5] or "{}"))
            if not isinstance(g_obj, dict):
                g_obj = {}
        except ValueError:
            g_obj = {}
        usos_r = int(r[6] or 0)
        suc_r = int(r[7] or 0)
        ruido_r = float(r[9] or 0.0)
        g_obj["genoma_id"] = str(r[0])
        g_obj["linhagem_id"] = str(r[1])
        g_obj["dominio_nicho"] = str(r[2])
        g_obj["geracao"] = int(r[3] or 1)
        g_obj["pai_genoma_id"] = str(r[4] or "")
        g_obj["usos_linhagem"] = usos_r
        g_obj["sucessos_epistemicos"] = suc_r
        g_obj["fitness_wilson"] = float(r[8] or 0.0)
        g_obj["score_selecao_ucb_wilson"] = round(
            max(0.0, calcular_wilson_upper_bound(suc_r, usos_r) * (1.0 - 0.30 * max(0.0, min(1.0, ruido_r)))),
            6,
        )
        g_obj["ruido_medio"] = ruido_r
        g_obj["ativo"] = bool(int(r[10]))
        g_obj["criado_em"] = str(r[11] or "")
        g_obj["atualizado_em"] = str(r[12] or "")
        return g_obj

    # ------------------------------------------------------------------
    # Hidratação Idempotente a partir de hivemind.db (?mode=ro estrito)
    # ------------------------------------------------------------------

    @staticmethod
    def _classificar_alvo_agnostico(alvo_bruto: str, tem_http: bool, tem_ssh: bool) -> str:
        """Abstrai o endereço concreto do alvo em uma classe técnica agnóstica (Regra 5)."""
        if tem_http and tem_ssh:
            return "servidor_web_e_ssh"
        if tem_http:
            return "aplicacao_web_http"
        if tem_ssh:
            return "host_linux_ssh"
        low = str(alvo_bruto or "").lower()
        if ":3000" in low or ":8080" in low or ":80" in low or "http" in low:
            return "aplicacao_web_http"
        if ":22" in low or "ssh" in low:
            return "host_linux_ssh"
        return "superficie_rede_tcp"

    def hidratar_do_banco_legado(
        self,
        db_legado_path: str | Path = "hivemind.db",
    ) -> Dict[str, Any]:
        """
        Hidrata `hivemind_cortex.db` lendo `hivemind.db` estritamente em `?mode=ro`:
          1. `dossie_servidores_alvo` -> episódios contrastivos ExpeL em `memoria_episodica`;
          2. `missoes_estrategicas` -> episódios de ciclo OODA em `memoria_episodica`;
          3. `tool_learn_memory` -> reflexões de erro/correção em `memoria_episodica`;
          4. `tool_registry` (`help_bruto`) -> chunks contextualizados em `biblioteca_chunks`;
          5. `ml_nythral_receitas` (com `usos > 0` e `sucessos > 0`) -> skills em `memoria_skills_voyager`.

        100% idempotente (reexecuções deduplicam por SHA-256 sem criar duplicatas).
        """
        t0 = time.monotonic()
        caminho = Path(str(db_legado_path)).resolve()
        if not caminho.is_file():
            raise FileNotFoundError(
                f"Banco legado '{caminho}' não encontrado para hidratação (?mode=ro fail-closed)."
            )

        uri_ro = caminho.as_uri() + "?mode=ro"
        conn_ro = sqlite3.connect(uri_ro, uri=True, timeout=5.0, isolation_level=None)
        stats: Dict[str, Any] = {
            "db_legado_path": str(caminho),
            "cortex_db_path": str(self.cortex_db_path.resolve()),
            "dossies_lidos": 0,
            "missoes_lidas": 0,
            "tool_learn_lidos": 0,
            "episodios_inseridos": 0,
            "episodios_duplicados_ignorados": 0,
            "skills_importadas": 0,
            "ferramentas_help_indexadas": 0,
            "ferramentas_help_inalteradas": 0,
        }
        try:
            tabelas = {
                str(r[0])
                for r in conn_ro.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }

            # 1. Dossiês -> Episódios contrastivos ExpeL
            if "dossie_servidores_alvo" in tabelas:
                rows_d = conn_ro.execute(
                    """
                    SELECT id, alvo_canonico, modo_interno, status_externo, status_interno,
                           superficie_externa_json, postura_interna_json, correlacao_json,
                           sintese_llm, risco_score, criado_em
                    FROM dossie_servidores_alvo
                    ORDER BY id ASC
                    """
                ).fetchall()
                stats["dossies_lidos"] = len(rows_d)
                for rd in rows_d:
                    did = int(rd[0])
                    alvo = str(rd[1] or "")
                    modo_int = str(rd[2] or "")
                    st_ext = str(rd[3] or "")
                    st_int = str(rd[4] or "")
                    try:
                        corr = json.loads(str(rd[7] or "{}"))
                        if not isinstance(corr, dict):
                            corr = {}
                    except ValueError:
                        corr = {}
                    try:
                        sup = json.loads(str(rd[5] or "{}"))
                    except ValueError:
                        sup = {}
                    try:
                        post = json.loads(str(rd[6] or "{}"))
                    except ValueError:
                        post = {}

                    vals = corr.get("validacoes_ofensivas") or []
                    provas_ok: List[str] = []
                    falhas_lst: List[str] = []
                    ferrs: List[str] = []

                    if isinstance(vals, list):
                        for v in vals:
                            if not isinstance(v, Mapping):
                                continue
                            nome_v = str(
                                v.get("titulo")
                                or v.get("vetor")
                                or v.get("sonda_id")
                                or v.get("endpoint_ou_sonda")
                                or v.get("endpoint")
                                or ""
                            ).strip()
                            ep_v = str(v.get("endpoint") or v.get("endpoint_ou_sonda") or "").strip()
                            rotulo_v = f"{nome_v}({ep_v})" if (nome_v and ep_v and ep_v not in nome_v) else (nome_v or ep_v)
                            confirmada_v = bool(
                                v.get("confirmada")
                                or v.get("verificada")
                                or v.get("evidencia_sha256")
                                or str(v.get("categoria_no") or "").upper() == "IMPACTO_CONFIRMADO"
                            )
                            if confirmada_v:
                                if rotulo_v:
                                    provas_ok.append(rotulo_v)
                            else:
                                mot_f = str(v.get("motivo") or v.get("status_http") or "sem_prova")
                                if rotulo_v:
                                    falhas_lst.append(f"{rotulo_v}:{mot_f}")

                    # Telemetria declarativa (ADR-035/037/039): sondas executadas sem prova geram contraste ExpeL
                    tel_decl = corr.get("telemetria_declarativa")
                    if isinstance(tel_decl, Mapping):
                        for tr_p in (tel_decl.get("resultado_probes") or tel_decl.get("sondas_sem_prova") or ()):
                            if isinstance(tr_p, Mapping) and not tr_p.get("confirmada"):
                                sid_p = str(tr_p.get("sonda_id") or tr_p.get("endpoint") or "").strip()
                                st_p = str(tr_p.get("status_http") or tr_p.get("motivo") or "sem_prova")
                                if sid_p:
                                    falhas_lst.append(f"sonda:{sid_p}({st_p})")
                        for tr_s in (tel_decl.get("trace_sintetizador") or ()):
                            if isinstance(tr_s, Mapping):
                                for er_s in (tr_s.get("erros_schema") or ()):
                                    falhas_lst.append(f"schema:{str(er_s)[:80]}")
                                for rp in (tr_s.get("resultado_probes") or ()):
                                    if isinstance(rp, Mapping) and not rp.get("confirmada"):
                                        ep_rp = str(rp.get("endpoint") or rp.get("sonda_id") or "").strip()
                                        st_rp = str(rp.get("status_http") or rp.get("motivo") or "sem_prova")
                                        if ep_rp:
                                            falhas_lst.append(f"probe:{ep_rp}({st_rp})")

                    # Grafo de hipóteses / escalações OODA (ADR-052)
                    for gh in (corr.get("grafo_hipoteses") or ()):
                        if not isinstance(gh, Mapping):
                            continue
                        est_gh = str(gh.get("estado") or "").upper()
                        hip_gh = str(gh.get("hipotese") or gh.get("hipotese_id") or "").strip()[:100]
                        if est_gh in ("REFUTADA", "SATURADA", "BLOQUEADA", "ESCALADA") and hip_gh:
                            falhas_lst.append(f"hipotese_{est_gh.lower()}:{hip_gh}")
                        elif est_gh == "CONFIRMADA" and hip_gh:
                            provas_ok.append(f"hipotese:{hip_gh}")

                    for h_esc in (corr.get("hipoteses_pendentes_escalacao") or ()):
                        if isinstance(h_esc, Mapping):
                            he_t = str(h_esc.get("hipotese") or "").strip()[:100]
                            if he_t:
                                falhas_lst.append(f"escalacao_envelope:{he_t}")

                    if isinstance(post, Mapping):
                        for ph in (post.get("provas_host_declarativas") or ()):
                            if isinstance(ph, Mapping):
                                nm_h = str(
                                    ph.get("titulo")
                                    or ph.get("categoria")
                                    or ph.get("endpoint_ou_sonda")
                                    or ""
                                ).strip()
                                ep_h = str(ph.get("endpoint_ou_sonda") or "").strip()
                                rot_h = f"{nm_h}({ep_h})" if (nm_h and ep_h and ep_h not in nm_h) else (nm_h or ep_h)
                                if rot_h:
                                    provas_ok.append(rot_h)
                        for enf in (post.get("erros_nao_fatais") or ()):
                            if str(enf).strip():
                                falhas_lst.append(f"coleta_interna:{str(enf).strip()[:80]}")

                    for blk in (corr.get("bloqueios_politica") or ()):
                        det_b = blk.get("motivo") if isinstance(blk, Mapping) else str(blk)
                        falhas_lst.append(f"policy:{str(det_b)[:80]}")
                    for fc in (corr.get("falhas_conexao") or ()):
                        det_f = fc.get("erro") if isinstance(fc, Mapping) else str(fc)
                        falhas_lst.append(f"conexao:{str(det_f)[:80]}")

                    tem_http = bool(sup) or bool(vals) or ("http" in json.dumps(corr).lower())
                    tem_ssh = bool(modo_int and modo_int not in ("N/A", "DESATIVADO", "NAO_SOLICITADA")) or (st_int == "OK")
                    if tem_http:
                        ferrs.append("curl")
                    if tem_ssh:
                        ferrs.append("ssh")
                    if not ferrs:
                        ferrs.append("nmap")

                    classe = self._classificar_alvo_agnostico(alvo, tem_http=tem_http, tem_ssh=tem_ssh)
                    sintese = sanitizar_texto_operacional(str(rd[8] or "")).strip()[:420]
                    risco = float(rd[9] or 0.0)
                    criado = str(rd[10] or "")

                    acao_suc = "; ".join(dict.fromkeys(provas_ok))[:420]
                    acao_fal = "; ".join(dict.fromkeys(falhas_lst))[:420]
                    ctx_txt = (
                        f"Dossiê #{did} classe={classe} status_ext={st_ext} status_int={st_int} "
                        f"risco={risco:.2f}. {sintese[:240]}"
                    ).strip()
                    if acao_suc and acao_fal:
                        insight = (
                            f"Em {classe}, evidências confirmadas via [{acao_suc[:180]}] "
                            f"contrastaram com vetores sem confirmação/bloqueados [{acao_fal[:180]}]."
                        )
                    elif acao_suc:
                        insight = f"Em {classe}, confirmou-se evidência verificável em [{acao_suc[:220]}]."
                    elif acao_fal:
                        insight = f"Em {classe}, tentativas [{acao_fal[:220]}] não confirmaram evidência; ajustar estratégia/estudo."
                    else:
                        insight = f"Em {classe}, coleta concluída sem provas confirmadas ({sintese[:180]})."

                    _, novo = self.registrar_episodio(
                        origem_tipo="dossie",
                        origem_ref=f"dossie:{did}",
                        classe_alvo=classe,
                        contexto_situacao=ctx_txt,
                        acao_sucesso=acao_suc,
                        acao_falha=acao_fal,
                        insight_contrastivo=insight,
                        evidencias=provas_ok[:8],
                        ferramentas=ferrs,
                        teve_sucesso=bool(provas_ok),
                        importancia=max(0.45, min(0.95, 0.50 + 0.40 * risco)),
                        criado_em=criado,
                    )
                    if novo:
                        stats["episodios_inseridos"] += 1
                    else:
                        stats["episodios_duplicados_ignorados"] += 1

            # 2. Missões estratégicas -> Episódios OODA (compatível com estrategia_json._relatorio_consolidado)
            if "missoes_estrategicas" in tabelas:
                cols_m = {
                    str(r[1])
                    for r in conn_ro.execute("PRAGMA table_info(missoes_estrategicas)").fetchall()
                }
                sel_rel = (
                    "relatorio_consolidado_json"
                    if "relatorio_consolidado_json" in cols_m
                    else ("estrategia_json" if "estrategia_json" in cols_m else "''")
                )
                sel_err = "ultimo_erro" if "ultimo_erro" in cols_m else "''"
                rows_m = conn_ro.execute(
                    f"""
                    SELECT missao_id, estado_fsm, postura, {sel_rel}, {sel_err}, atualizado_em
                    FROM missoes_estrategicas
                    ORDER BY atualizado_em ASC
                    """
                ).fetchall()
                stats["missoes_lidas"] = len(rows_m)
                for rm in rows_m:
                    mid = str(rm[0])
                    est = str(rm[1] or "")
                    post_m = str(rm[2] or "RED")
                    raw_blob = str(rm[3] or "{}")
                    ult_err = sanitizar_texto_operacional(str(rm[4] or "")).strip()[:220]
                    try:
                        parsed_m = json.loads(raw_blob)
                        if not isinstance(parsed_m, dict):
                            parsed_m = {}
                    except ValueError:
                        parsed_m = {}

                    rel = (
                        parsed_m.get("_relatorio_consolidado")
                        if isinstance(parsed_m.get("_relatorio_consolidado"), Mapping)
                        else parsed_m
                    )
                    if not rel and not ult_err:
                        continue

                    provas = [
                        str(
                            p.get("titulo")
                            or p.get("categoria")
                            or p.get("endpoint_ou_sonda")
                            or ""
                        ).strip()
                        for p in (rel.get("provas_confirmadas") or ())
                        if isinstance(p, Mapping)
                    ]
                    provas = [p for p in provas if p]
                    hip_esc = [
                        str(h.get("hipotese") or "").strip()
                        for h in (
                            rel.get("hipoteses_pendentes_escalacao")
                            or parsed_m.get("_hipoteses_pendentes_escalacao")
                            or ()
                        )
                        if isinstance(h, Mapping) and str(h.get("hipotese") or "").strip()
                    ]
                    if ult_err:
                        hip_esc.append(f"erro:{ult_err}")
                    mot_parada = str(rel.get("motivo_parada_ooda") or est)
                    concl = sanitizar_texto_operacional(str(rel.get("conclusao_final") or ult_err or est))[:320]
                    classe_m = (
                        "host_linux_ssh"
                        if any(
                            tok in (concl + " " + " ".join(provas)).lower()
                            for tok in ("host", "sudo", "suid", "ssh", "privesc")
                        )
                        else "missao_ooda"
                    )
                    _, novo = self.registrar_episodio(
                        origem_tipo="missao",
                        origem_ref=mid,
                        classe_alvo=classe_m,
                        contexto_situacao=f"Missão {mid} postura={post_m} estado={est} parada={mot_parada}. {concl}",
                        acao_sucesso="; ".join(provas)[:360],
                        acao_falha="; ".join(hip_esc)[:360],
                        insight_contrastivo=(
                            f"Missão {mid} ({post_m}): {len(provas)} prova(s) confirmada(s), "
                            f"parada={mot_parada}. {concl[:180]}"
                        ),
                        evidencias=provas[:8],
                        ferramentas=("ssh",) if classe_m == "host_linux_ssh" else ("nmap", "curl"),
                        teve_sucesso=bool(provas),
                        importancia=0.82 if provas else 0.55,
                        criado_em=str(rm[5] or ""),
                    )
                    if novo:
                        stats["episodios_inseridos"] += 1
                    else:
                        stats["episodios_duplicados_ignorados"] += 1

            # 3. tool_learn_memory -> Episódios de reflexão CLI
            if "tool_learn_memory" in tabelas:
                rows_tl = conn_ro.execute(
                    """
                    SELECT id, nome_tool, causa_erro, stderr_resumo, reflexao_texto,
                           flags_banidas_json, flags_corrigidas_json, timestamp
                    FROM tool_learn_memory
                    ORDER BY id ASC
                    """
                ).fetchall()
                stats["tool_learn_lidos"] = len(rows_tl)
                for rtl in rows_tl:
                    tid = int(rtl[0])
                    ntool = str(rtl[1] or "")
                    causa = str(rtl[2] or "")
                    stderr_r = sanitizar_texto_operacional(str(rtl[3] or ""))[:220]
                    refl = sanitizar_texto_operacional(str(rtl[4] or ""))[:320]
                    ban = _json_loads_lista(rtl[5])
                    corr_f = _json_loads_lista(rtl[6])
                    _, novo = self.registrar_episodio(
                        origem_tipo="ferramenta_cli",
                        origem_ref=f"tool_learn:{tid}:{ntool}",
                        classe_alvo="ferramenta_cli",
                        contexto_situacao=f"Ferramenta {ntool} erro={causa}: {stderr_r}",
                        acao_sucesso=f"Flags corrigidas: {' '.join(corr_f)}" if corr_f else "",
                        acao_falha=f"Flags inválidas: {' '.join(ban)}" if ban else stderr_r[:160],
                        insight_contrastivo=refl or f"Evitar flags {ban} em {ntool} sob {causa}.",
                        ferramentas=(ntool,) if ntool else (),
                        teve_sucesso=bool(corr_f),
                        importancia=0.75,
                        criado_em=str(rtl[7] or ""),
                    )
                    if novo:
                        stats["episodios_inseridos"] += 1
                    else:
                        stats["episodios_duplicados_ignorados"] += 1

            # 4. tool_registry (help_bruto) -> Chunks contextualizados na biblioteca
            if "tool_registry" in tabelas:
                rows_tr = conn_ro.execute(
                    """
                    SELECT nome, binario, descricao, help_bruto, flags_descobertas_json
                    FROM tool_registry
                    WHERE help_bruto IS NOT NULL AND LENGTH(TRIM(help_bruto)) >= 40
                    ORDER BY nome ASC
                    """
                ).fetchall()
                for rtr in rows_tr:
                    ntool = str(rtr[0] or "").strip()
                    help_b = sanitizar_texto_operacional(str(rtr[3] or "")).strip()
                    if not ntool or not help_b:
                        continue
                    fref = f"help:{ntool}"
                    sha_h = _sha256_texto(help_b)
                    chunks_h = _fatiar_texto_simples_contextual(
                        help_b, fonte_ref=fref, fonte_tipo="help", secao_padrao=f"cli_{ntool}"
                    )
                    res_idx = self.indexar_documento_e_chunks(
                        fonte_tipo="help",
                        fonte_ref=fref,
                        titulo=f"Ajuda CLI {ntool}",
                        dominio="ferramenta_cli",
                        sha256_fonte=sha_h,
                        tamanho_bytes=len(help_b.encode("utf-8", errors="replace")),
                        chunks=chunks_h,
                    )
                    if res_idx["status"] == "indexado":
                        stats["ferramentas_help_indexadas"] += 1
                    else:
                        stats["ferramentas_help_inalteradas"] += 1

            # 5. ml_nythral_receitas verificadas -> Skills Voyager iniciais (com usos/sucessos reais)
            if "ml_nythral_receitas" in tabelas:
                rows_ny = conn_ro.execute(
                    """
                    SELECT receita_id, ferramenta, args_json, prerequisitos_json,
                           usos, sucessos, ativa, origem
                    FROM ml_nythral_receitas
                    WHERE ativa = 1 AND usos > 0 AND sucessos > 0
                    ORDER BY usos DESC
                    """
                ).fetchall()
                for rny in rows_ny:
                    rid = str(rny[0] or "").strip()
                    ferr = str(rny[1] or "").strip()
                    args_l = _json_loads_lista(rny[2])
                    prereqs = _json_loads_lista(rny[3])
                    usos_r = int(rny[4] or 0)
                    suc_r = int(rny[5] or 0)
                    if not rid or not ferr:
                        continue
                    self.registrar_skill_voyager(
                        nome=f"receita_{rid}",
                        dominio="ferramenta_cli",
                        descricao=f"Receita operacional para {ferr}: {' '.join(args_l)}",
                        precondicoes=prereqs,
                        ferramentas=(ferr,),
                        passos=({"ferramenta": ferr, "args": list(args_l)},),
                        criterio_verificacao="Prior hidratado do legado sem prova SHA-256 (hidratada_legado_sem_prova_sha256); requer verificação em campo.",
                        evidencia_verificacao_sha256="",
                        verificada_em_campo=False,
                        usos=usos_r,
                        sucessos=suc_r,
                        importancia=0.72,
                    )
                    stats["skills_importadas"] += 1
        finally:
            conn_ro.close()

        stats["duracao_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
        return stats


def _fatiar_texto_simples_contextual(
    texto: str,
    *,
    fonte_ref: str,
    fonte_tipo: str,
    secao_padrao: str = "geral",
    max_chars: int = 950,
    overlap: int = 120,
) -> List[Dict[str, str]]:
    """Fatiador enxuto para hidratação de `--help` preservando blocos atômicos de opções CLI."""
    limpo = texto.strip()
    if not limpo:
        return []
    re_opt = re.compile(r"^\s{0,8}(?:--[a-zA-Z0-9][a-zA-Z0-9_.-]*|-[a-zA-Z0-9?])(?:\s|,|=|<|\[|\||$)")
    blocos: List[str] = []
    atual: List[str] = []
    em_opt = False
    for ln_raw in limpo.splitlines():
        ln = ln_raw.rstrip()
        if not ln.strip():
            if atual:
                blocos.append("\n".join(atual).strip())
                atual = []
            em_opt = False
            continue
        if re_opt.match(ln):
            if atual:
                blocos.append("\n".join(atual).strip())
                atual = []
            atual.append(ln)
            em_opt = True
            continue
        indent = len(ln) - len(ln.lstrip(" \t"))
        if em_opt and indent >= 3:
            atual.append(ln)
            continue
        if em_opt:
            if atual:
                blocos.append("\n".join(atual).strip())
                atual = []
            em_opt = False
        atual.append(ln)
    if atual:
        blocos.append("\n".join(atual).strip())

    out: List[Dict[str, str]] = []
    acum: List[str] = []
    tam = 0
    idx = 0
    for bl in blocos:
        if not bl:
            continue
        if len(bl) > max_chars:
            if acum:
                idx += 1
                sec = f"{secao_padrao}#p{idx}"
                out.append(
                    {
                        "secao": sec,
                        "prefixo_contextual": construir_prefixo_contextual(fonte_ref, fonte_tipo, sec),
                        "conteudo": "\n\n".join(acum),
                    }
                )
                acum = []
                tam = 0
            ini = 0
            n = len(bl)
            while ini < n:
                fim = min(n, ini + max_chars)
                if fim < n:
                    q = bl.rfind("\n", ini + max_chars // 2, fim)
                    if q > ini:
                        fim = q + 1
                ped = bl[ini:fim].strip()
                if ped:
                    idx += 1
                    sec = f"{secao_padrao}#p{idx}"
                    out.append(
                        {
                            "secao": sec,
                            "prefixo_contextual": construir_prefixo_contextual(fonte_ref, fonte_tipo, sec),
                            "conteudo": ped,
                        }
                    )
                if fim >= n:
                    break
                ini = max(ini + 1, fim - overlap)
            continue
        adic = len(bl) + (2 if acum else 0)
        if acum and (tam + adic) > max_chars:
            idx += 1
            sec = f"{secao_padrao}#p{idx}"
            out.append(
                {
                    "secao": sec,
                    "prefixo_contextual": construir_prefixo_contextual(fonte_ref, fonte_tipo, sec),
                    "conteudo": "\n\n".join(acum),
                }
            )
            acum = [bl]
            tam = len(bl)
        else:
            acum.append(bl)
            tam += adic
    if acum:
        idx += 1
        sec = f"{secao_padrao}#p{idx}"
        out.append(
            {
                "secao": sec,
                "prefixo_contextual": construir_prefixo_contextual(fonte_ref, fonte_tipo, sec),
                "conteudo": "\n\n".join(acum),
            }
        )
    return out
