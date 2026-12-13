"""
Introspecção Cognitiva & Rastro de Decisão da Colônia HIVEMIND (ADR-035).

Responsabilidades:
- Resolução determinística `dossie_id <-> session_id` lendo `hivemind.db` estritamente
  em modo somente leitura (`?mode=ro`, zero lock de escrita), com fallback seguro por
  janela temporal para dossiês legados (#1–#47);
- Consolidação compacta (~4–6 KB em JSON) e legível para terminal da linha do tempo
  cognitiva de uma sessão/dossiê (decisão da Mother, trajetória passo-a-passo da
  Yuki/Nythral/Murphy, candidatas descartadas da Nythral, trace do `SintetizadorSondasOllama`
  + `ProbeRunner` e gargalos de latência);
- Inspeção viva read-only (`status --vivo`): saúde da Tríade ML (Yuki/Nythral/Murphy),
  integridade WAL, último dossiê/sessão e estado do Ollama local (`127.0.0.1:11434`).

Conformidade:
- 100% Python stdlib, zero mocks, zero mutação no banco SQLite;
- Redação OPSEC (Regra 4) aplicada sobre qualquer payload, header ou amostra exibida;
- Regra 5 (Arquitetura Evolutiva & Dados-Como-Código): zero lógica específica de alvo.
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime
import hashlib
import http.client
import json
import logging
import math
import os
from pathlib import Path
import re
import sqlite3
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

try:
    from Core.logger_operacional import listar_sessoes_operacionais
    from Core.sentinela_vigilia import ler_estado_vigilia_readonly
    from Core.validacao_controlada import redigir_amostra_evidencia, redigir_estrutura_opsec
except ImportError:
    from logger_operacional import listar_sessoes_operacionais  # type: ignore
    from sentinela_vigilia import ler_estado_vigilia_readonly  # type: ignore
    from validacao_controlada import redigir_amostra_evidencia, redigir_estrutura_opsec  # type: ignore

logger = logging.getLogger("Hivemind.IntrospecaoCognitiva")

VERSAO_ESQUEMA_INTROSPECAO: str = "adr-035.v1"

_RE_ETAPA_PASSO = re.compile(r"^react_passo_(\d+)$", re.IGNORECASE)
_RE_ORIGEM_PASSO = re.compile(r"^passo_(\d+)\b", re.IGNORECASE)

_TABELAS_STATUS_VIVO: Tuple[str, ...] = (
    "dossie_servidores_alvo",
    "estrategias",
    "epigenetica",
    "policy_rules",
    "tool_registry",
    "ml_yuki_experiencias",
    "ml_nythral_receitas",
    "ml_murphy_experiencias",
    "ml_triade_checkpoints",
)


def _diretorio_logs_padrao() -> Path:
    return Path(__file__).resolve().parent.parent / "Logs_Operacionais"


def _resolver_logs_dir(logs_dir: Optional[Path | str] = None) -> Path:
    if logs_dir is not None and str(logs_dir).strip():
        return Path(str(logs_dir))
    return _diretorio_logs_padrao()


def _abrir_sqlite_ro(db_path: str) -> sqlite3.Connection:
    """Abre SQLite estritamente em modo `?mode=ro` (fail-closed, zero arquivo fantasma)."""
    caminho = str(db_path or "").strip()
    if not caminho or not os.path.isfile(caminho):
        raise FileNotFoundError(
            f"Banco de dados SQLite não encontrado em '{caminho}' (leitura fail-closed ?mode=ro)."
        )
    uri_ro = Path(os.path.abspath(caminho)).as_uri() + "?mode=ro"
    return sqlite3.connect(uri_ro, uri=True, timeout=5.0, isolation_level=None)


def _parse_ts(texto: str) -> Optional[datetime]:
    s = str(texto or "").strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(s[:26], fmt)
        except ValueError:
            continue
    return None


def _carregar_eventos_jsonl(caminho: Path) -> List[Dict[str, Any]]:
    eventos: List[Dict[str, Any]] = []
    if not caminho.is_file():
        return eventos
    try:
        with open(caminho, "r", encoding="utf-8", errors="replace") as fh:
            for linha in fh:
                s = linha.strip()
                if not s:
                    continue
                try:
                    item = json.loads(s)
                    if isinstance(item, dict):
                        eventos.append(item)
                except json.JSONDecodeError as exc_j:
                    logger.debug("[INTROSPECAO] Linha JSONL inválida ignorada em %s: %s", caminho.name, exc_j)
    except OSError as exc_io:
        logger.debug("[INTROSPECAO] Falha ao ler JSONL %s: %s", caminho, exc_io)
    return eventos


def _validar_nome_sessao_seguro(session_id: str) -> Optional[str]:
    sid = str(session_id or "").strip()
    if not sid or ".." in sid or "/" in sid or "\\" in sid:
        return None
    if sid.endswith(".jsonl"):
        sid = sid[:-6]
    nome_limpo = Path(sid).name
    return nome_limpo if nome_limpo == sid else None


def _resumir_dossie_row(row: Tuple[Any, ...]) -> Dict[str, Any]:
    corr_raw = str(row[6] or "{}")
    try:
        corr = json.loads(corr_raw)
        if not isinstance(corr, dict):
            corr = {}
    except json.JSONDecodeError:
        corr = {}
    ext_raw = str(row[11] or "[]") if len(row) > 11 else "[]"
    try:
        ext_list = json.loads(ext_raw)
        n_ext = len(ext_list) if isinstance(ext_list, list) else 0
    except json.JSONDecodeError:
        n_ext = 0
    validacoes = corr.get("validacoes_ofensivas") if isinstance(corr.get("validacoes_ofensivas"), list) else []
    provas_ok = sum(
        1 for v in validacoes if isinstance(v, Mapping) and bool(v.get("verificada", v.get("verificado", True)))
    )
    return {
        "id": int(row[0]),
        "alvo_canonico": str(row[1] or ""),
        "modo_interno": str(row[2] or ""),
        "status_externo": str(row[3] or ""),
        "status_interno": str(row[4] or ""),
        "modelo_llm": str(row[5] or ""),
        "correlacao": corr,
        "risco_score": round(float(row[7] or 0.0), 4),
        "paranoia_media": round(float(row[8] or 0.0), 4),
        "passos_executados": int(row[9] or 0),
        "criado_em": str(row[10] or ""),
        "session_id_correlacao": str(corr.get("session_id") or "").strip(),
        "endpoints_externos": int(n_ext),
        "expostos": len(corr.get("expostos") or []) if isinstance(corr.get("expostos"), list) else 0,
        "filtrados": len(corr.get("filtrados") or []) if isinstance(corr.get("filtrados"), list) else 0,
        "provas_verificadas": int(provas_ok),
        "score_postura": round(float(corr.get("score_postura", 0.0) or 0.0), 4),
        "score_impacto": round(float(corr.get("score_impacto", 0.0) or 0.0), 4),
    }


def _carregar_dossie_ro(db_path: str, dossie_id: Optional[int]) -> Optional[Dict[str, Any]]:
    cols = (
        "id, alvo_canonico, modo_interno, status_externo, status_interno, "
        "modelo_llm, correlacao_json, risco_score, paranoia_media, passos_executados, criado_em, "
        "superficie_externa_json"
    )
    with closing(_abrir_sqlite_ro(db_path)) as conn:
        existe = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dossie_servidores_alvo'"
        ).fetchone()
        if not existe:
            return None
        if dossie_id is None:
            row = conn.execute(
                f"SELECT {cols} FROM dossie_servidores_alvo ORDER BY id DESC LIMIT 1"
            ).fetchone()
        else:
            row = conn.execute(
                f"SELECT {cols} FROM dossie_servidores_alvo WHERE id = ?",
                (int(dossie_id),),
            ).fetchone()
    if row is None:
        return None
    return _resumir_dossie_row(row)


def _localizar_dossie_por_session_id_ro(db_path: str, session_id: str) -> Optional[Dict[str, Any]]:
    sid = str(session_id or "").strip()
    if not sid:
        return None
    cols = (
        "id, alvo_canonico, modo_interno, status_externo, status_interno, "
        "modelo_llm, correlacao_json, risco_score, paranoia_media, passos_executados, criado_em, "
        "superficie_externa_json"
    )
    with closing(_abrir_sqlite_ro(db_path)) as conn:
        existe = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dossie_servidores_alvo'"
        ).fetchone()
        if not existe:
            return None
        rows = conn.execute(
            f"SELECT {cols} FROM dossie_servidores_alvo ORDER BY id DESC LIMIT 60"
        ).fetchall()
    for r in rows:
        info = _resumir_dossie_row(r)
        if info["session_id_correlacao"] == sid:
            return info
    return None


def _inspecionar_limites_jsonl(caminho: Path) -> Tuple[Optional[str], Optional[datetime], Optional[datetime], List[int], set[str]]:
    """Extrai `(session_id, dt_inicio, dt_fim, dossies_ids, alvos_citados)` de um JSONL."""
    sid: Optional[str] = None
    dt_ini: Optional[datetime] = None
    dt_fim: Optional[datetime] = None
    dossies_ids: List[int] = []
    alvos: set[str] = set()
    for ev in _carregar_eventos_jsonl(caminho):
        if sid is None and ev.get("session_id"):
            sid = str(ev.get("session_id"))
        dt_ev = _parse_ts(str(ev.get("ts") or ""))
        if dt_ev is not None:
            if dt_ini is None or dt_ev < dt_ini:
                dt_ini = dt_ev
            if dt_fim is None or dt_ev > dt_fim:
                dt_fim = dt_ev
        tipo = str(ev.get("tipo") or "")
        dados = ev.get("dados") if isinstance(ev.get("dados"), Mapping) else {}
        if tipo in ("dossie_persistido", "turno_fim") and dados.get("dossie_id") is not None:
            try:
                did = int(dados["dossie_id"])
                if did not in dossies_ids:
                    dossies_ids.append(did)
            except (TypeError, ValueError):
                logger.debug("[INTROSPECAO] dossie_id não inteiro ignorado em %s", caminho.name)
        alvo_ev = str(dados.get("alvo") or "").strip()
        if alvo_ev:
            alvos.add(alvo_ev)
    if sid is None:
        sid = caminho.stem
    return sid, dt_ini, dt_fim, dossies_ids, alvos


def resolver_sessao_por_dossie(
    db_path: str,
    dossie_id: Optional[int],
    logs_dir: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """
    Resolve de forma determinística o vínculo `dossie_id <-> session_id` em modo `?mode=ro`:
    1) Elo exato gravado em `correlacao_json["session_id"]`;
    2) Elo reverso em evento `dossie_persistido`/`turno_fim` nos JSONLs de `logs_dir`;
    3) Fallback seguro por janela temporal (`[inicio - 5s, fim + 120s]`) para dossiês legados (#1–#47).
    """
    dossie = _carregar_dossie_ro(db_path, dossie_id)
    if dossie is None:
        raise LookupError(
            f"Dossiê #{dossie_id} não encontrado em '{db_path}'."
            if dossie_id is not None
            else f"Nenhum dossiê persistido em '{db_path}'."
        )

    pasta_logs = _resolver_logs_dir(logs_dir)
    did = int(dossie["id"])
    alvo_d = str(dossie["alvo_canonico"] or "").strip()
    dt_dossie = _parse_ts(str(dossie["criado_em"] or ""))

    # 1) Elo exato em correlacao_json
    sid_corr = _validar_nome_sessao_seguro(str(dossie.get("session_id_correlacao") or ""))
    if sid_corr:
        cand_exato = pasta_logs / f"{sid_corr}.jsonl"
        if cand_exato.is_file():
            return {
                "dossie_id": did,
                "alvo": alvo_d,
                "criado_em": dossie["criado_em"],
                "session_id": sid_corr,
                "arquivo_jsonl": str(cand_exato),
                "metodo_resolucao": "elo_exato_correlacao_json",
                "dossie": dossie,
            }
        # Mesmo se o arquivo foi rotacionado, preserva o session_id exato do dossiê
        return {
            "dossie_id": did,
            "alvo": alvo_d,
            "criado_em": dossie["criado_em"],
            "session_id": sid_corr,
            "arquivo_jsonl": None,
            "metodo_resolucao": "elo_exato_arquivo_ausente",
            "dossie": dossie,
        }

    # 2) Busca reversa nos arquivos sessao_*.jsonl + coleta para janela temporal
    candidatos_temporais: List[Tuple[int, float, str, Path]] = []
    if pasta_logs.is_dir():
        for arq in sorted(pasta_logs.glob("sessao_*.jsonl"), reverse=True):
            sid_a, dt_ini, dt_fim, dossies_ev, alvos_ev = _inspecionar_limites_jsonl(arq)
            if did in dossies_ev:
                return {
                    "dossie_id": did,
                    "alvo": alvo_d,
                    "criado_em": dossie["criado_em"],
                    "session_id": sid_a,
                    "arquivo_jsonl": str(arq),
                    "metodo_resolucao": "elo_evento_jsonl",
                    "dossie": dossie,
                }
            if dt_dossie is not None and dt_ini is not None and dt_fim is not None:
                ini_s = (dt_dossie - dt_ini).total_seconds()
                fim_delta = (dt_dossie - dt_fim).total_seconds()
                if ini_s >= -5.0 and fim_delta <= 120.0:
                    afinidade_alvo = 0 if (alvo_d and alvo_d in alvos_ev) else 1
                    candidatos_temporais.append((afinidade_alvo, abs(fim_delta), str(sid_a or arq.stem), arq))

    if candidatos_temporais:
        candidatos_temporais.sort(key=lambda it: (it[0], it[1]))
        _, _, sid_fb, arq_fb = candidatos_temporais[0]
        return {
            "dossie_id": did,
            "alvo": alvo_d,
            "criado_em": dossie["criado_em"],
            "session_id": sid_fb,
            "arquivo_jsonl": str(arq_fb),
            "metodo_resolucao": "fallback_janela_temporal",
            "dossie": dossie,
        }

    return {
        "dossie_id": did,
        "alvo": alvo_d,
        "criado_em": dossie["criado_em"],
        "session_id": None,
        "arquivo_jsonl": None,
        "metodo_resolucao": "sem_sessao_jsonl",
        "dossie": dossie,
    }


def _compactar_yuki(lista: Any, max_itens: int = 3) -> List[Dict[str, Any]]:
    if not isinstance(lista, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in lista[:max_itens]:
        if isinstance(item, Mapping):
            out.append(
                {
                    "tatica_id": str(item.get("tatica_id") or ""),
                    "mitre_id": str(item.get("mitre_id") or ""),
                    "prob": round(float(item.get("prob", 0.0) or 0.0), 4),
                    "ferramenta": str((item.get("ferramentas") or [""])[0]) if isinstance(item.get("ferramentas"), list) and item.get("ferramentas") else "",
                }
            )
    return out


def _compactar_nythral_sel(lista: Any, max_itens: int = 3) -> List[Dict[str, Any]]:
    if not isinstance(lista, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in lista[:max_itens]:
        if isinstance(item, Mapping):
            out.append(
                {
                    "ferramenta": str(item.get("ferramenta") or ""),
                    "receita_id": str(item.get("receita_id") or ""),
                    "score_ucb": round(float(item.get("score_ucb", 0.0) or 0.0), 4),
                    "timeout_s": round(float(item.get("timeout_s", 0.0) or 0.0), 1),
                    **(
                        {"taxa_sucesso": round(float(item["taxa_sucesso"]), 4)}
                        if item.get("taxa_sucesso") is not None
                        else {}
                    ),
                }
            )
    return out


def _compactar_nythral_desc(lista: Any, max_itens: int = 6) -> List[Dict[str, Any]]:
    if not isinstance(lista, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in lista[:max_itens]:
        if isinstance(item, Mapping):
            out.append(
                {
                    "ferramenta": str(item.get("ferramenta") or ""),
                    "receita_id": str(item.get("receita_id") or ""),
                    "score_ucb": round(float(item["score_ucb"]), 4) if item.get("score_ucb") is not None else None,
                    "taxa_sucesso": round(float(item.get("taxa_sucesso", 0.0) or 0.0), 4),
                    "motivo_descarte": str(item.get("motivo_descarte") or "score_ucb_inferior"),
                }
            )
    return out


def _reconstruir_narrativa_eventos(
    eventos: Sequence[Mapping[str, Any]],
    correlacao: Mapping[str, Any],
) -> Dict[str, Any]:
    """Reconstrói linha do tempo passo-a-passo, evolução da Tríade e diagnóstico do sintetizador."""
    dt_ini: Optional[datetime] = None
    dt_fim: Optional[datetime] = None
    modelo_sessao = ""

    passos_mapa: Dict[int, Dict[str, Any]] = {}
    evolucao_triade: List[Dict[str, Any]] = []
    ultimo_briefing_passo: Dict[str, Any] = {}
    passo_corrente = 0
    lat_llm_ms = 0.0
    lat_tools_ms = 0.0
    chamadas_llm = 0
    duplicatas = 0
    vetos_lista: List[Dict[str, Any]] = []
    trace_val_eventos: List[Dict[str, Any]] = []
    aprendizados_pos: List[Dict[str, Any]] = []

    def _passo(idx: int, ts_ev: str = "") -> Dict[str, Any]:
        if idx not in passos_mapa:
            passos_mapa[idx] = {
                "passo": int(idx),
                "ts": ts_ev,
                "mother": None,
                "yuki_top1": None,
                "nythral": {"selecionada": None, "descartadas": []},
                "murphy": None,
                "execucao": None,
                "aprendizado_ml": None,
                "veto": None,
            }
        elif ts_ev and not passos_mapa[idx]["ts"]:
            passos_mapa[idx]["ts"] = ts_ev
        return passos_mapa[idx]

    def _associar_nythral_passo(slot: Dict[str, Any], snap: Mapping[str, Any], ferr_passo: str) -> None:
        yk_l = snap.get("yuki_top") if isinstance(snap.get("yuki_top"), list) else []
        if yk_l and slot.get("yuki_top1") is None:
            slot["yuki_top1"] = f"{yk_l[0].get('tatica_id', '')}(p={yk_l[0].get('prob', 0.0)})"
        sels = snap.get("nythral_selecionadas") if isinstance(snap.get("nythral_selecionadas"), list) else []
        descs = snap.get("nythral_descartadas") if isinstance(snap.get("nythral_descartadas"), list) else []
        ferr_l = str(ferr_passo or "").strip().lower()
        sel_match = next((s for s in sels if str(s.get("ferramenta") or "").lower() == ferr_l), None)
        if sel_match is None and sels:
            sel_match = sels[0]
        if sel_match is not None and slot["nythral"]["selecionada"] is None:
            slot["nythral"]["selecionada"] = {
                "receita_id": sel_match.get("receita_id"),
                "score_ucb": sel_match.get("score_ucb"),
            }
        desc_match = [d for d in descs if (not ferr_l or str(d.get("ferramenta") or "").lower() == ferr_l)]
        if not desc_match:
            desc_match = descs
        if desc_match and not slot["nythral"]["descartadas"]:
            slot["nythral"]["descartadas"] = [
                f"{d.get('receita_id')}({d.get('score_ucb')}:{d.get('motivo_descarte')})"
                for d in desc_match[:2]
            ]

    for ev in eventos:
        ts_s = str(ev.get("ts") or "")
        dt_e = _parse_ts(ts_s)
        if dt_e is not None:
            if dt_ini is None or dt_e < dt_ini:
                dt_ini = dt_e
            if dt_fim is None or dt_e > dt_fim:
                dt_fim = dt_e
        tipo = str(ev.get("tipo") or "")
        dados = ev.get("dados") if isinstance(ev.get("dados"), Mapping) else {}

        if tipo == "sessao_inicio":
            modelo_sessao = str(dados.get("modelo_llm") or modelo_sessao)
            continue

        if tipo == "briefing_ml":
            p_b = dados.get("passo")
            passo_b = int(p_b) if isinstance(p_b, int) else (0 if not evolucao_triade else passo_corrente)
            yk_c = _compactar_yuki(dados.get("yuki"), max_itens=3)
            ny_sel = _compactar_nythral_sel(dados.get("nythral"), max_itens=3)
            ny_desc_raw = dados.get("nythral_descartadas")
            if not isinstance(ny_desc_raw, list) and isinstance(dados.get("nythral"), list):
                ny_desc_raw = []
                for it_n in dados["nythral"]:
                    if isinstance(it_n, Mapping) and isinstance(it_n.get("descartadas"), list):
                        ny_desc_raw.extend(it_n["descartadas"])
            ny_desc = _compactar_nythral_desc(ny_desc_raw, max_itens=6)
            mp_b = dict(dados.get("murphy")) if isinstance(dados.get("murphy"), Mapping) else None
            snap_b = {
                "passo": passo_b,
                "yuki": [f"{y['tatica_id']}({y['prob']:.2f})" for y in yk_c[:2]],
                "nythral_sel": [f"{n['receita_id']}({n['score_ucb']:.2f})" for n in ny_sel[:2]],
                "nythral_desc": [f"{d['receita_id']}:{d['motivo_descarte']}" for d in ny_desc[:3]],
                **({"murphy": {"perfil": mp_b.get("perfil_opsec"), "p": mp_b.get("prob_deteccao")}} if mp_b else {}),
            }
            evolucao_triade.append(snap_b)
            ultimo_briefing_passo = {
                "yuki_top": yk_c,
                "nythral_selecionadas": ny_sel,
                "nythral_descartadas": ny_desc,
                "murphy": mp_b,
            }
            if passo_b > 0 and passo_b in passos_mapa:
                slot = passos_mapa[passo_b]
                ferr_s = str((slot.get("mother") or {}).get("ferramenta") or "")
                _associar_nythral_passo(slot, ultimo_briefing_passo, ferr_s)
                if slot["murphy"] is None and mp_b is not None:
                    slot["murphy"] = {
                        "perfil_opsec": mp_b.get("perfil_opsec"),
                        "prob_deteccao": mp_b.get("prob_deteccao"),
                    }
            continue

        if tipo == "chamada_llm":
            chamadas_llm += 1
            etapa = str(dados.get("etapa") or "")
            met = dados.get("metricas") if isinstance(dados.get("metricas"), Mapping) else {}
            wall_v = float(met.get("wall_ms", met.get("latencia_ms", 0.0)) or 0.0)
            lat_llm_ms += max(0.0, wall_v)
            m_p = _RE_ETAPA_PASSO.match(etapa)
            if m_p:
                passo_corrente = int(m_p.group(1))
                slot = _passo(passo_corrente, ts_s)
                rr = dados.get("resposta_raw") if isinstance(dados.get("resposta_raw"), Mapping) else {}
                args_rr = rr.get("args") if isinstance(rr.get("args"), list) else []
                ferr_rr = str(rr.get("ferramenta") or "")
                slot["mother"] = {
                    "modo": str(rr.get("modo") or ""),
                    "ferramenta": ferr_rr,
                    "args": [redigir_amostra_evidencia(str(a), limite=40) for a in args_rr[:3]],
                    "justificativa": redigir_amostra_evidencia(str(rr.get("justificativa") or ""), limite=72),
                    "wall_ms": round(wall_v, 1),
                    "tok": f"{int(met.get('prompt_tok', met.get('prompt_eval_count', 0)) or 0)}({int(met.get('cached_tok', 0) or 0)})->{int(met.get('eval_tok', met.get('eval_count', 0)) or 0)}",
                }
                if ultimo_briefing_passo:
                    _associar_nythral_passo(slot, ultimo_briefing_passo, ferr_rr)
                    if slot["murphy"] is None and ultimo_briefing_passo.get("murphy") is not None:
                        mp_u = ultimo_briefing_passo["murphy"]
                        slot["murphy"] = {
                            "perfil_opsec": mp_u.get("perfil_opsec"),
                            "prob_deteccao": mp_u.get("prob_deteccao"),
                        }
            continue

        if tipo == "murphy_opsec":
            det_m = dados.get("detalhes") if isinstance(dados.get("detalhes"), Mapping) else {}
            tipo_m = str(dados.get("tipo_evento") or "")
            if passo_corrente > 0 and tipo_m == "modulacao_pre_execucao":
                slot = _passo(passo_corrente, ts_s)
                prob_m = det_m.get("prob_deteccao_prevista", det_m.get("prob_deteccao", 0.0))
                slot["murphy"] = {
                    "perfil_opsec": str(det_m.get("perfil_opsec") or "NORMAL"),
                    "prob_deteccao": round(float(prob_m or 0.0), 4),
                    "modificado": bool(det_m.get("modificado", False)),
                }
            continue

        if tipo == "execucao_ferramenta":
            dur_t = float(dados.get("duracao_ms", 0.0) or 0.0)
            lat_tools_ms += max(0.0, dur_t)
            ferr_e = str(dados.get("ferramenta") or "")
            argv_e = dados.get("argv") if isinstance(dados.get("argv"), list) else []
            eh_pos_decl = (ferr_e == "validador_ofensivo" and "--declarativo" in [str(x) for x in argv_e])
            if passo_corrente > 0 and not eh_pos_decl:
                slot = _passo(passo_corrente, ts_s)
                slot["execucao"] = {
                    "ferramenta": ferr_e,
                    "rc": dados.get("rc"),
                    "causa": str(dados.get("causa") or ""),
                    "duracao_ms": round(dur_t, 1),
                    "endpoints_qtd": len(dados.get("endpoints_extraidos") or []) if isinstance(dados.get("endpoints_extraidos"), list) else 0,
                }
            continue

        if tipo == "veto_ou_erro":
            tv = str(dados.get("tipo_veto") or "")
            orig = str(dados.get("origem") or "")
            mot = redigir_amostra_evidencia(str(dados.get("motivo") or ""), limite=140)
            if tv == "DUPLICATA_EVITADA":
                duplicatas += 1
            if len(vetos_lista) < 12:
                vetos_lista.append({"tipo": tv, "origem": orig, "motivo": mot})
            m_o = _RE_ORIGEM_PASSO.match(orig)
            p_vet = int(m_o.group(1)) if m_o else passo_corrente
            if p_vet > 0:
                slot = _passo(p_vet, ts_s)
                slot["veto"] = {"tipo": tv, "motivo": mot}
            continue

        if tipo == "aprendizado_ml":
            det_a = dados.get("detalhes") if isinstance(dados.get("detalhes"), Mapping) else {}
            item_ap = {
                "tatica_id": str(det_a.get("tatica_id") or ""),
                "ferramenta": str(det_a.get("ferramenta") or ""),
                "r_yuki": round(float(dados["r_yuki"]), 4) if dados.get("r_yuki") is not None else None,
                "r_nythral": round(float(dados["r_nythral"]), 4) if dados.get("r_nythral") is not None else None,
                "receita_nythral": str(det_a.get("receita_nythral") or ""),
                "evidencias_novas": int(det_a.get("evidencias_novas", 0) or 0),
                "receita_promovida": bool(det_a.get("receita_promovida", False)),
            }
            if passo_corrente > 0 and passos_mapa.get(passo_corrente, {}).get("aprendizado_ml") is None:
                passos_mapa[passo_corrente]["aprendizado_ml"] = item_ap
            else:
                aprendizados_pos.append(item_ap)
            continue

        if tipo == "validacao_declarativa":
            trace_val_eventos.append(dict(dados))
            continue

    duracao_s = round(max(0.0, (dt_fim - dt_ini).total_seconds()), 2) if (dt_ini and dt_fim) else 0.0

    # Consolidação do diagnóstico do Sintetizador + ProbeRunner (JSONL + correlacao_json)
    tel_decl = correlacao.get("telemetria_declarativa") if isinstance(correlacao.get("telemetria_declarativa"), Mapping) else {}
    trace_decl: Dict[str, Any] = {}
    if trace_val_eventos:
        ev_v = trace_val_eventos[-1]
        tr_ev = ev_v.get("trace_sintetizador") if isinstance(ev_v.get("trace_sintetizador"), Mapping) else {}
        trace_decl = dict(tr_ev)
    elif isinstance(tel_decl.get("trace_sintetizador"), Mapping):
        trace_decl = dict(tel_decl["trace_sintetizador"])

    probes_brutos = trace_decl.get("resultado_probes") if isinstance(trace_decl.get("resultado_probes"), list) else []
    probes_ordenados = sorted(
        [p for p in probes_brutos if isinstance(p, Mapping)],
        key=lambda p: (
            0 if p.get("confirmada") else (1 if str(p.get("origem") or "") == "sintetizada" else 2),
        ),
    )
    probes_compactos = [
        {
            "sonda_id": str(p.get("sonda_id") or ""),
            "origem": str(p.get("origem") or "catalogo"),
            "metodo": str(p.get("metodo") or "GET"),
            "path": str(p.get("path") or ""),
            "status_http": int(p.get("status_http", 0) or 0),
            "confirmada": bool(p.get("confirmada", False)),
            "motivo": str(p.get("motivo") or ""),
            **(
                {"assinatura_estrutural": str(p["assinatura_estrutural"])}
                if p.get("assinatura_estrutural")
                else {}
            ),
            **(
                {"usa_autenticacao": bool(p["usa_autenticacao"])}
                if "usa_autenticacao" in p
                else {}
            ),
            **(
                {"b_nov": round(float(p["b_nov"]), 4)}
                if isinstance(p.get("b_nov"), (int, float))
                else {}
            ),
            **(
                {"decisao_murphy": str(p["decisao_murphy"])}
                if p.get("decisao_murphy")
                else {}
            ),
        }
        for p in probes_ordenados[:28]
    ]
    conselho_bruto = (
        trace_decl.get("conselho_candidatas")
        if isinstance(trace_decl.get("conselho_candidatas"), list)
        else []
    )
    conselho_compacto = [
        {
            "sonda_id": str(c.get("sonda_id") or ""),
            "assinatura_estrutural": str(c.get("assinatura_estrutural") or ""),
            "usa_autenticacao": bool(
                c.get("usa_autenticacao")
                or (
                    isinstance(c.get("assinatura_campos"), Mapping)
                    and c["assinatura_campos"].get("usa_autenticacao")
                )
                or ("|auth=1" in str(c.get("assinatura_estrutural") or ""))
            ),
            "r_beta": round(float(c.get("r_beta", 0.5) or 0.5), 4),
            "b_nov": round(float(c.get("b_nov", 0.0) or 0.0), 4),
            "prob_det_murphy": round(float(c.get("prob_det_murphy", 0.0) or 0.0), 4),
            "score_cand": round(float(c.get("score_cand", 0.0) or 0.0), 4),
            "perfil_murphy": str(c.get("perfil_murphy") or "NORMAL"),
            "delay_s_murphy": round(float(c.get("delay_s_murphy", 0.0) or 0.0), 3),
            "decisao_murphy": str(c.get("decisao_murphy") or "PERMITIDA"),
            "retida": bool(c.get("retida", False)),
            "confirmada": bool(c.get("confirmada", False)),
            "persistida": bool(c.get("persistida", False)),
        }
        for c in conselho_bruto[:10]
        if isinstance(c, Mapping)
    ]
    top_k_compactos = [
        f"{a.get('metodo', 'GET')} {a.get('rota', '')} ({a.get('categoria', '')})"
        for a in (trace_decl.get("top_k_alvos") or [])[:8]
        if isinstance(a, Mapping)
    ]
    diag_validacao = redigir_estrutura_opsec(
        {
            "modelo_escolhido": str(trace_decl.get("modelo_escolhido") or tel_decl.get("modelo_sintetizador") or ""),
            "origem_modelo": str(trace_decl.get("origem_modelo") or ""),
            **(
                {"timeout_efetivo_s": round(float(trace_decl["timeout_efetivo_s"]), 2)}
                if isinstance(trace_decl.get("timeout_efetivo_s"), (int, float))
                else {}
            ),
            **(
                {"origem_timeout": str(trace_decl["origem_timeout"])}
                if trace_decl.get("origem_timeout")
                else {}
            ),
            "modo_divergente": bool(trace_decl.get("modo_divergente", False)),
            "temperatura_usada": round(float(trace_decl.get("temperatura_usada", 0.1) or 0.1), 2),
            "num_predict_usado": int(trace_decl.get("num_predict_usado", 450) or 450),
            "top_k_alvos": top_k_compactos,
            "ja_falhou_entrada": [str(x) for x in (trace_decl.get("ja_falhou_entrada") or [])[:6]],
            "memoria_negativa_sessao": [str(x) for x in (trace_decl.get("memoria_negativa_sessao") or [])[:6]],
            "duplicatas_estruturais_removidas": int(trace_decl.get("duplicatas_estruturais_removidas", 0) or 0),
            "conselho_candidatas": conselho_compacto,
            "proposta_raw_redigida": str(trace_decl.get("proposta_raw_redigida") or "")[:600],
            "erros_schema": list(trace_decl.get("erros_schema") or [])[:6],
            "retry_usado": bool(trace_decl.get("retry_usado", int(tel_decl.get("tentativas_autocorrecao_schema", 0) or 0) > 0)),
            "latencia_ms": round(float(trace_decl.get("latencia_ms", 0.0) or 0.0), 2),
            "indisponivel": bool(trace_decl.get("indisponivel", False)),
            "sondas_executadas": int(tel_decl.get("sondas_executadas", 0) or 0),
            "sondas_aprovadas": list(tel_decl.get("sondas_aprovadas") or [])[:10],
            "sondas_sintetizadas_geradas": int(tel_decl.get("sondas_sintetizadas_geradas", 0) or 0),
            "sondas_sintetizadas_aprovadas": list(tel_decl.get("sondas_sintetizadas_aprovadas") or [])[:6],
            "receitas_persistidas": list(tel_decl.get("receitas_persistidas") or tel_decl.get("sondas_sintetizadas_salvas") or [])[:6],
            "esquemas_invalidos": int(tel_decl.get("esquemas_invalidos", trace_decl.get("esquemas_invalidos", 0)) or 0),
            "resultado_probes": probes_compactos,
        },
        limite_str=600,
    )

    linha_tempo: List[Dict[str, Any]] = []
    for k in sorted(passos_mapa):
        it_p = passos_mapa[k]
        compact_p: Dict[str, Any] = {"passo": it_p["passo"], "ts": it_p["ts"]}
        if it_p.get("mother") is not None:
            compact_p["mother"] = it_p["mother"]
        if it_p.get("yuki_top1"):
            compact_p["yuki_top1"] = it_p["yuki_top1"]
        ny_p = it_p.get("nythral") or {}
        if ny_p.get("selecionada") or ny_p.get("descartadas"):
            compact_p["nythral"] = {
                **({"selecionada": ny_p["selecionada"]} if ny_p.get("selecionada") else {}),
                **({"descartadas": ny_p["descartadas"]} if ny_p.get("descartadas") else {}),
            }
        if it_p.get("murphy") is not None:
            compact_p["murphy"] = it_p["murphy"]
        if it_p.get("execucao") is not None:
            compact_p["execucao"] = it_p["execucao"]
        if it_p.get("aprendizado_ml") is not None:
            compact_p["aprendizado_ml"] = it_p["aprendizado_ml"]
        if it_p.get("veto") is not None:
            compact_p["veto"] = it_p["veto"]
        linha_tempo.append(compact_p)
    return {
        "duracao_s": duracao_s,
        "modelo_sessao": modelo_sessao,
        "linha_do_tempo": linha_tempo[:16],
        "evolucao_triade": evolucao_triade[:16],
        "diagnostico_validacao_declarativa": diag_validacao,
        "gargalos_e_alertas": {
            "chamadas_llm": int(chamadas_llm),
            "latencia_llm_total_ms": round(lat_llm_ms, 1),
            "latencia_tools_total_ms": round(lat_tools_ms, 1),
            "latencia_sintetizador_ms": round(float(trace_decl.get("latencia_ms", 0.0) or 0.0), 1),
            "duplicatas_evitadas": int(duplicatas),
            "total_vetos_e_erros": len(vetos_lista),
            "vetos": vetos_lista,
        },
    }


def explicar_dossie(
    db_path: str,
    dossie_id: Optional[int] = None,
    logs_dir: Optional[Path | str] = None,
    *,
    ultima: bool = False,
) -> Dict[str, Any]:
    """
    Consolida a introspecção cognitiva completa de um dossiê (`--dossie N`) ou da
    sessão mais recente (`--ultima`) em estrutura JSON compacta (~4–6 KB) e segura (Regra 4).
    """
    pasta_logs = _resolver_logs_dir(logs_dir)
    dossie_info: Optional[Dict[str, Any]] = None
    session_id: Optional[str] = None
    arquivo_jsonl: Optional[Path] = None
    metodo_resolucao = "sem_sessao_jsonl"

    if dossie_id is not None:
        res_elo = resolver_sessao_por_dossie(db_path, int(dossie_id), logs_dir=pasta_logs)
        dossie_info = res_elo["dossie"]
        session_id = res_elo["session_id"]
        arquivo_jsonl = Path(res_elo["arquivo_jsonl"]) if res_elo["arquivo_jsonl"] else None
        metodo_resolucao = str(res_elo["metodo_resolucao"])
    elif ultima:
        ult_jsonl = pasta_logs / "ultima_sessao.jsonl"
        if not ult_jsonl.is_file() and pasta_logs.is_dir():
            cands = sorted(pasta_logs.glob("sessao_*.jsonl"), reverse=True)
            if cands:
                ult_jsonl = cands[0]
        if ult_jsonl.is_file():
            arquivo_jsonl = ult_jsonl
            sid_u, _, _, dids_u, _ = _inspecionar_limites_jsonl(ult_jsonl)
            session_id = sid_u
            if dids_u and os.path.isfile(db_path):
                dossie_info = _carregar_dossie_ro(db_path, dids_u[-1])
                metodo_resolucao = "ultima_sessao_elo_evento"
            elif session_id and os.path.isfile(db_path):
                dossie_info = _localizar_dossie_por_session_id_ro(db_path, session_id)
                if dossie_info is not None:
                    metodo_resolucao = "ultima_sessao_elo_correlacao"
                else:
                    metodo_resolucao = "ultima_sessao_sem_dossie"
        elif os.path.isfile(db_path):
            res_elo = resolver_sessao_por_dossie(db_path, None, logs_dir=pasta_logs)
            dossie_info = res_elo["dossie"]
            session_id = res_elo["session_id"]
            arquivo_jsonl = Path(res_elo["arquivo_jsonl"]) if res_elo["arquivo_jsonl"] else None
            metodo_resolucao = str(res_elo["metodo_resolucao"])
        else:
            raise LookupError("Nenhuma sessão operacional nem dossiê encontrado para introspecção.")
    else:
        res_elo = resolver_sessao_por_dossie(db_path, None, logs_dir=pasta_logs)
        dossie_info = res_elo["dossie"]
        session_id = res_elo["session_id"]
        arquivo_jsonl = Path(res_elo["arquivo_jsonl"]) if res_elo["arquivo_jsonl"] else None
        metodo_resolucao = str(res_elo["metodo_resolucao"])

    eventos = _carregar_eventos_jsonl(arquivo_jsonl) if arquivo_jsonl is not None else []
    correlacao = (dossie_info or {}).get("correlacao") or {}
    narrativa = _reconstruir_narrativa_eventos(eventos, correlacao)

    alvo_res = str((dossie_info or {}).get("alvo_canonico") or "")
    if not alvo_res:
        for ev in eventos:
            d_ev = ev.get("dados") if isinstance(ev.get("dados"), Mapping) else {}
            if d_ev.get("alvo"):
                alvo_res = str(d_ev["alvo"])
                break

    resumo = {
        "dossie_id": (dossie_info or {}).get("id"),
        "alvo": alvo_res,
        "session_id": session_id,
        "metodo_resolucao_sessao": metodo_resolucao,
        "criado_em": str((dossie_info or {}).get("criado_em") or ""),
        "duracao_s": narrativa["duracao_s"],
        "modelo_llm": str((dossie_info or {}).get("modelo_llm") or narrativa["modelo_sessao"] or ""),
        "risco_score": float((dossie_info or {}).get("risco_score", 0.0)),
        "score_postura": float((dossie_info or {}).get("score_postura", 0.0)),
        "score_impacto": float((dossie_info or {}).get("score_impacto", 0.0)),
        "passos_executados": int((dossie_info or {}).get("passos_executados", len(narrativa["linha_do_tempo"]))),
        "endpoints_externos": int((dossie_info or {}).get("endpoints_externos", 0)),
        "expostos": int((dossie_info or {}).get("expostos", 0)),
        "filtrados": int((dossie_info or {}).get("filtrados", 0)),
        "provas_verificadas": int((dossie_info or {}).get("provas_verificadas", 0)),
        "vetos_e_erros": int(narrativa["gargalos_e_alertas"]["total_vetos_e_erros"]),
        "status_externo": str((dossie_info or {}).get("status_externo") or ""),
        "status_interno": str((dossie_info or {}).get("status_interno") or ""),
        "eventos_jsonl_lidos": len(eventos),
    }
    return {
        "versao_esquema": VERSAO_ESQUEMA_INTROSPECAO,
        "resumo": resumo,
        "linha_do_tempo": narrativa["linha_do_tempo"],
        "evolucao_triade": narrativa["evolucao_triade"],
        "diagnostico_validacao_declarativa": narrativa["diagnostico_validacao_declarativa"],
        "gargalos_e_alertas": narrativa["gargalos_e_alertas"],
    }


def _verificar_finitude_e_norma(valores: Any) -> Tuple[float, bool]:
    soma_q = 0.0
    finitos = True

    def _visitar(node: Any) -> None:
        nonlocal soma_q, finitos
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            fv = float(node)
            if not math.isfinite(fv):
                finitos = False
            else:
                soma_q += fv * fv
        elif isinstance(node, Mapping):
            for v in node.values():
                _visitar(v)
        elif isinstance(node, (list, tuple)):
            for it in node:
                _visitar(it)

    _visitar(valores)
    return round(math.sqrt(soma_q), 4) if finitos else float("nan"), finitos


def _sondar_ollama_local(endpoint: str, timeout_s: float = 1.5) -> Dict[str, Any]:
    """Sonda `/api/tags` e `/api/ps` do Ollama local em IPv4 explícito com timeout curto."""
    url_norm = str(endpoint or "http://127.0.0.1:11434").strip()
    if "://" not in url_norm:
        url_norm = f"http://{url_norm}"
    parsed = urlsplit(url_norm)
    host = parsed.hostname or "127.0.0.1"
    porta = int(parsed.port or 11434)
    to_eff = max(0.3, min(5.0, float(timeout_s)))

    def _get_json(path: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        conn: Optional[http.client.HTTPConnection] = None
        try:
            conn = http.client.HTTPConnection(host, porta, timeout=to_eff)
            conn.request("GET", path, headers={"Accept": "application/json", "Connection": "close"})
            resp = conn.getresponse()
            raw = resp.read(65536).decode("utf-8", errors="replace")
            if resp.status != 200:
                return None, f"HTTP {resp.status} em {path}"
            obj = json.loads(raw)
            return (obj if isinstance(obj, dict) else {}), None
        except (OSError, http.client.HTTPException, ValueError) as exc:
            return None, str(exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError as exc_c:
                    logger.debug("[INTROSPECAO] Fechamento HTTP Ollama ignorado: %s", exc_c)

    tags_obj, err_tags = _get_json("/api/tags")
    if tags_obj is None:
        return {
            "online": False,
            "endpoint": f"http://{host}:{porta}",
            "modelos_instalados": [],
            "modelos_carregados": [],
            "erro": err_tags or "indisponivel",
        }
    modelos_inst = [
        str(m.get("name") or "")
        for m in (tags_obj.get("models") or [])
        if isinstance(m, Mapping) and str(m.get("name") or "").strip()
    ]
    ps_obj, _ = _get_json("/api/ps")
    modelos_ps: List[Dict[str, Any]] = []
    if isinstance(ps_obj, Mapping):
        for mp in (ps_obj.get("models") or []):
            if isinstance(mp, Mapping) and mp.get("name"):
                modelos_ps.append(
                    {
                        "name": str(mp.get("name")),
                        "size_mb": round(float(mp.get("size", 0) or 0) / (1024.0 * 1024.0), 1),
                        "expires_at": str(mp.get("expires_at") or "")[:19],
                    }
                )
    return {
        "online": True,
        "endpoint": f"http://{host}:{porta}",
        "modelos_instalados": modelos_inst[:20],
        "modelos_carregados": modelos_ps[:8],
        "erro": None,
    }


def obter_status_vivo(
    db_path: str,
    *,
    ollama_endpoint: str = "http://127.0.0.1:11434",
    logs_dir: Optional[Path | str] = None,
    timeout_ollama_s: float = 1.5,
    vigilia_estado_path: Optional[Path | str] = None,
    vigilia_pid_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """
    Retorna o estado vivo da colônia estritamente em modo `?mode=ro` (zero writes no SQLite):
    saúde da Tríade ML, receitas ativas da Nythral, último dossiê, integridade WAL e Ollama local.
    """
    abs_db = os.path.abspath(str(db_path))
    wal_path = Path(f"{abs_db}-wal")
    achados_saude: List[str] = []
    corrupcao = False

    with closing(_abrir_sqlite_ro(db_path)) as conn:
        existentes = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        qc_row = conn.execute("PRAGMA quick_check(1)").fetchone()
        quick_check = str(qc_row[0]) if qc_row else "erro"
        integridade_wal_ok = (quick_check.lower() == "ok")

        contagens: Dict[str, int] = {}
        for tb in _TABELAS_STATUS_VIVO:
            if tb in existentes:
                contagens[tb] = int(conn.execute(f"SELECT COUNT(*) FROM {tb}").fetchone()[0])
            else:
                contagens[tb] = 0

        # Yuki ML (?mode=ro)
        yuki_info: Dict[str, Any] = {
            "presente": False,
            "episodios_reais": 0,
            "baseline_recompensa": 0.0,
            "norma_l2_pesos": 0.0,
            "pesos_finitos": True,
            "sha256_ok": True,
            "atualizado_em": "",
        }
        if "ml_yuki_politica" in existentes:
            yr = conn.execute(
                "SELECT pesos_json, baseline_recompensa, episodios_reais, sha256_integridade, atualizado_em "
                "FROM ml_yuki_politica WHERE id = 1"
            ).fetchone()
            if yr is not None:
                p_json = str(yr[0] or "{}")
                base_r = float(yr[1] or 0.0)
                ep_r = int(yr[2] or 0)
                sha_db = str(yr[3] or "")
                bloco = f"{p_json}|{base_r:.6f}|{ep_r}".encode("utf-8")
                sha_calc = hashlib.sha256(bloco).hexdigest()
                sha_ok_y = (not sha_db) or (sha_calc == sha_db)
                try:
                    p_obj = json.loads(p_json)
                except json.JSONDecodeError:
                    p_obj = {}
                    sha_ok_y = False
                norm_y, fin_y = _verificar_finitude_e_norma(p_obj)
                if not sha_ok_y or not fin_y:
                    corrupcao = True
                    achados_saude.append("Yuki ML: falha de integridade SHA-256 ou pesos não finitos.")
                yuki_info = {
                    "presente": True,
                    "episodios_reais": ep_r,
                    "baseline_recompensa": round(base_r, 4),
                    "norma_l2_pesos": norm_y if fin_y else None,
                    "pesos_finitos": fin_y,
                    "sha256_ok": sha_ok_y,
                    "atualizado_em": str(yr[4] or ""),
                }

        # Nythral ML (?mode=ro)
        nyth_info: Dict[str, Any] = {
            "receitas_ativas": 0,
            "receitas_arquivadas": 0,
            "total_execucoes": 0,
            "taxa_sucesso_global": 0.0,
            "penalidades_ativas": 0,
            "padroes_sondas": 0,
            "por_ferramenta": {},
        }
        if "ml_nythral_receitas" in existentes:
            nr_rows = conn.execute(
                "SELECT ferramenta, ativa, usos, sucessos FROM ml_nythral_receitas"
            ).fetchall()
            por_ferr: Dict[str, int] = {}
            ativas_n = 0
            arq_n = 0
            tot_usos = 0
            tot_suc = 0
            for f_nm, atv, us, suc in nr_rows:
                tot_usos += int(us or 0)
                tot_suc += int(suc or 0)
                if int(atv or 0) == 1:
                    ativas_n += 1
                    por_ferr[str(f_nm)] = por_ferr.get(str(f_nm), 0) + 1
                else:
                    arq_n += 1
            pen_n = 0
            if "ml_nythral_flag_penalidades" in existentes:
                pen_n = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM ml_nythral_flag_penalidades WHERE penalidade > 0.01"
                    ).fetchone()[0]
                )
            pad_sondas_n = 0
            pad_sondas_auth_n = 0
            if "ml_nythral_sondas_padroes" in existentes:
                pad_sondas_n = int(
                    conn.execute("SELECT COUNT(*) FROM ml_nythral_sondas_padroes").fetchone()[0]
                )
                cols_sp_vivo = {
                    str(c[1])
                    for c in conn.execute("PRAGMA table_info(ml_nythral_sondas_padroes)").fetchall()
                }
                if "usa_autenticacao" in cols_sp_vivo:
                    pad_sondas_auth_n = int(
                        conn.execute(
                            "SELECT COUNT(*) FROM ml_nythral_sondas_padroes WHERE usa_autenticacao = 1"
                        ).fetchone()[0]
                    )
            nyth_info = {
                "receitas_ativas": ativas_n,
                "receitas_arquivadas": arq_n,
                "total_execucoes": tot_usos,
                "taxa_sucesso_global": round(tot_suc / tot_usos, 4) if tot_usos > 0 else 0.0,
                "penalidades_ativas": pen_n,
                "padroes_sondas": pad_sondas_n,
                "padroes_sondas_autenticados": pad_sondas_auth_n,
                "por_ferramenta": dict(sorted(por_ferr.items())),
            }

        # Murphy ML (?mode=ro)
        murphy_info: Dict[str, Any] = {
            "presente": False,
            "modo_ml": "INICIAL",
            "episodios_totais": 0,
            "episodios_com_sinal": 0,
            "brier_medio": 0.0,
            "norma_l2_pesos": 0.0,
            "pesos_finitos": True,
            "sha256_ok": True,
            "atualizado_em": "",
        }
        if "ml_murphy_modelo" in existentes:
            mr = conn.execute(
                "SELECT dim_entrada, dim_oculta, w1_json, b1_json, w2_json, b2_val, "
                "episodios_totais, episodios_com_sinal, soma_brier, sha256_pesos, atualizado_em "
                "FROM ml_murphy_modelo WHERE id = 1"
            ).fetchone()
            if mr is not None:
                dim_in = int(mr[0] or 10)
                dim_oc = int(mr[1] or 12)
                ep_tot = int(mr[6] or 0)
                ep_sin = int(mr[7] or 0)
                soma_br = float(mr[8] or 0.0)
                sha_mdb = str(mr[9] or "")
                try:
                    w1 = json.loads(str(mr[2] or "[]"))
                    b1 = json.loads(str(mr[3] or "[]"))
                    w2 = json.loads(str(mr[4] or "[]"))
                    b2 = float(mr[5] or 0.0)
                    norm_m, fin_m = _verificar_finitude_e_norma([w1, b1, w2, b2])
                    payload_m = {
                        "dim_entrada": dim_in,
                        "dim_oculta": dim_oc,
                        "W1": [[round(float(v), 7) if math.isfinite(float(v)) else "NONFINITE" for v in ln] for ln in w1],
                        "b1": [round(float(v), 7) if math.isfinite(float(v)) else "NONFINITE" for v in b1],
                        "W2": [round(float(v), 7) if math.isfinite(float(v)) else "NONFINITE" for v in w2],
                        "b2": round(float(b2), 7) if math.isfinite(float(b2)) else "NONFINITE",
                        "episodios_totais": ep_tot,
                        "episodios_com_sinal": ep_sin,
                    }
                    sha_mcalc = hashlib.sha256(
                        json.dumps(payload_m, separators=(",", ":"), sort_keys=True).encode("utf-8")
                    ).hexdigest()
                    sha_ok_m = (not sha_mdb) or (sha_mcalc == sha_mdb)
                except (json.JSONDecodeError, ValueError, TypeError):
                    norm_m, fin_m, sha_ok_m = float("nan"), False, False
                if not sha_ok_m or not fin_m:
                    corrupcao = True
                    achados_saude.append("Murphy ML: falha de integridade SHA-256 ou pesos não finitos.")
                murphy_info = {
                    "presente": True,
                    "modo_ml": "PREDITIVO_ATIVO" if ep_sin >= 20 else "AQUECIMENTO",
                    "episodios_totais": ep_tot,
                    "episodios_com_sinal": ep_sin,
                    "brier_medio": round(soma_br / ep_tot, 4) if ep_tot > 0 else 0.0,
                    "norma_l2_pesos": norm_m if fin_m else None,
                    "pesos_finitos": fin_m,
                    "sha256_ok": sha_ok_m,
                    "atualizado_em": str(mr[10] or ""),
                }

        # Checkpoints
        ckpt_total = 0
        ckpt_ult: Optional[Dict[str, Any]] = None
        if "ml_triade_checkpoints" in existentes:
            ckpt_total = int(conn.execute("SELECT COUNT(*) FROM ml_triade_checkpoints").fetchone()[0])
            cr = conn.execute(
                "SELECT id, motivo, nivel_lab, episodios_yuki, entropia_yuki, execs_nythral, criado_em "
                "FROM ml_triade_checkpoints ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if cr is not None:
                ckpt_ult = {
                    "id": int(cr[0]),
                    "motivo": str(cr[1] or ""),
                    "nivel_lab": int(cr[2] or 0),
                    "episodios_yuki": int(cr[3] or 0),
                    "entropia_yuki": round(float(cr[4] or 0.0), 4),
                    "execs_nythral": int(cr[5] or 0),
                    "criado_em": str(cr[6] or ""),
                }

        # Último dossiê
        ultimo_dossie: Optional[Dict[str, Any]] = None
        if "dossie_servidores_alvo" in existentes:
            dr = conn.execute(
                "SELECT id, alvo_canonico, modo_interno, status_externo, status_interno, "
                "modelo_llm, correlacao_json, risco_score, paranoia_media, passos_executados, criado_em "
                "FROM dossie_servidores_alvo ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if dr is not None:
                d_res = _resumir_dossie_row(dr)
                ultimo_dossie = {
                    "id": d_res["id"],
                    "alvo": d_res["alvo_canonico"],
                    "risco_score": d_res["risco_score"],
                    "passos_executados": d_res["passos_executados"],
                    "provas_verificadas": d_res["provas_verificadas"],
                    "criado_em": d_res["criado_em"],
                    "session_id": d_res["session_id_correlacao"] or None,
                }

    if not integridade_wal_ok:
        corrupcao = True
        achados_saude.append(f"SQLite quick_check falhou: {quick_check}")

    status_saude = "CORRUPCAO_CRITICA" if corrupcao else ("ATENCAO" if achados_saude else "SAUDAVEL")
    pasta_logs = _resolver_logs_dir(logs_dir)
    sessoes = listar_sessoes_operacionais(pasta_logs)
    ultima_sessao = (
        {
            "session_id": str(sessoes[0].get("session_id") or ""),
            "modo": str(sessoes[0].get("modo") or ""),
            "iniciado_em": str(sessoes[0].get("iniciado_em") or ""),
            "jsonl_bytes": int(sessoes[0].get("jsonl_bytes", 0) or 0),
        }
        if sessoes
        else None
    )
    ollama_info = _sondar_ollama_local(ollama_endpoint, timeout_s=timeout_ollama_s)
    vigilia_info = ler_estado_vigilia_readonly(
        estado_path=vigilia_estado_path,
        pid_path=vigilia_pid_path,
    )

    return {
        "versao_esquema": VERSAO_ESQUEMA_INTROSPECAO,
        "modo_leitura": "ro",
        "banco_wal": {
            "db_path": abs_db,
            "db_bytes": os.path.getsize(abs_db),
            "wal_existe": wal_path.is_file(),
            "wal_bytes": wal_path.stat().st_size if wal_path.is_file() else 0,
            "quick_check": quick_check,
            "integridade_ok": integridade_wal_ok,
            "tabelas": contagens,
        },
        "triade_ml": {
            "status_saude": status_saude,
            "achados": achados_saude,
            "yuki": yuki_info,
            "nythral": nyth_info,
            "murphy": murphy_info,
            "checkpoints": {"total": ckpt_total, "ultimo": ckpt_ult},
        },
        "ultimo_dossie": ultimo_dossie,
        "ultima_sessao": ultima_sessao,
        "ollama": ollama_info,
        "vigilia": vigilia_info,
    }


def formatar_explicacao_terminal(relatorio: Mapping[str, Any]) -> str:
    """Formata o relatório estruturado de `explicar_dossie` para exibição clara no terminal."""
    res = relatorio.get("resumo") if isinstance(relatorio.get("resumo"), Mapping) else {}
    did = res.get("dossie_id")
    did_txt = f"#{did}" if did is not None else "(sem dossiê)"
    linhas: List[str] = [
        f"[INTROSPECAO-COGNITIVA] Dossiê {did_txt} | Alvo={res.get('alvo') or '-'} | "
        f"Risco={float(res.get('risco_score', 0.0)):.4f} "
        f"(postura={float(res.get('score_postura', 0.0)):.2f}, impacto={float(res.get('score_impacto', 0.0)):.2f})",
        f"  Sessão    : {res.get('session_id') or '-'} ({res.get('metodo_resolucao_sessao') or '-'}) | "
        f"Duração={float(res.get('duracao_s', 0.0)):.1f}s | Modelo={res.get('modelo_llm') or '-'}",
        f"  Cobertura : passos={res.get('passos_executados', 0)} | ext={res.get('endpoints_externos', 0)} | "
        f"expostos={res.get('expostos', 0)} | filtrados={res.get('filtrados', 0)} | "
        f"provas_ok={res.get('provas_verificadas', 0)} | vetos={res.get('vetos_e_erros', 0)}",
    ]

    lt = relatorio.get("linha_do_tempo") if isinstance(relatorio.get("linha_do_tempo"), list) else []
    if lt:
        linhas.append("  Linha do Tempo Passo-a-Passo:")
        for item in lt:
            if not isinstance(item, Mapping):
                continue
            p_n = item.get("passo")
            mot = item.get("mother") if isinstance(item.get("mother"), Mapping) else {}
            exc = item.get("execucao") if isinstance(item.get("execucao"), Mapping) else {}
            mp = item.get("murphy") if isinstance(item.get("murphy"), Mapping) else {}
            ap = item.get("aprendizado_ml") if isinstance(item.get("aprendizado_ml"), Mapping) else {}
            ny = item.get("nythral") if isinstance(item.get("nythral"), Mapping) else {}
            vet = item.get("veto") if isinstance(item.get("veto"), Mapping) else None
            ferr = mot.get("ferramenta") or exc.get("ferramenta") or mot.get("modo") or "-"
            wall_m = mot.get("wall_ms", 0.0)
            mp_txt = f"{mp.get('perfil_opsec', '-')}(p={mp.get('prob_deteccao', '-')})" if mp else "-"
            ry_txt = f"{ap.get('r_yuki'):+.2f}" if isinstance(ap.get("r_yuki"), (int, float)) else "-"
            rn_txt = f"{ap.get('r_nythral'):+.2f}" if isinstance(ap.get("r_nythral"), (int, float)) else "-"
            n_desc = len(ny.get("descartadas") or []) if isinstance(ny.get("descartadas"), list) else 0
            vet_txt = f" | VETO={vet.get('tipo')}" if vet else ""
            linhas.append(
                f"    P{p_n}: {ferr} (llm={wall_m}ms, rc={exc.get('rc', '-')}) | "
                f"Murphy={mp_txt} | Nythral_desc={n_desc} | R_yuki={ry_txt} R_nyth={rn_txt}{vet_txt}"
            )

    diag = relatorio.get("diagnostico_validacao_declarativa")
    if isinstance(diag, Mapping):
        probes = diag.get("resultado_probes") if isinstance(diag.get("resultado_probes"), list) else []
        linhas.append(
            f"  Validação Declarativa & Sintetizador: modelo={diag.get('modelo_escolhido') or '-'} | "
            f"lat={float(diag.get('latencia_ms', 0.0)):.1f}ms | retry={diag.get('retry_usado')} | "
            f"sondas={diag.get('sondas_executadas', 0)} | sint_ger={diag.get('sondas_sintetizadas_geradas', 0)} | "
            f"persistidas={diag.get('receitas_persistidas', [])} | esq_inv={diag.get('esquemas_invalidos', 0)} | "
            f"probes_trace={len(probes)}"
        )
        conselho = diag.get("conselho_candidatas") if isinstance(diag.get("conselho_candidatas"), list) else []
        if conselho:
            res_c = ", ".join(
                f"{c.get('sonda_id')}[{'AUTH ' if c.get('usa_autenticacao') else ''}"
                f"B_nov={float(c.get('b_nov', 0.0)):.2f}, "
                f"score={float(c.get('score_cand', 0.0)):.2f}, Murphy={c.get('decisao_murphy', '-')}, "
                f"ok={c.get('confirmada', False)}]"
                for c in conselho[:4]
                if isinstance(c, Mapping)
            )
            linhas.append(f"  Conselho (Nythral+Murphy): {res_c}")
        mem_neg = diag.get("memoria_negativa_sessao") if isinstance(diag.get("memoria_negativa_sessao"), list) else []
        if mem_neg:
            linhas.append(f"  Memória Negativa (ja_falhou): {len(mem_neg)} ({'; '.join(str(x) for x in mem_neg[:4])})")

    garg = relatorio.get("gargalos_e_alertas") if isinstance(relatorio.get("gargalos_e_alertas"), Mapping) else {}
    linhas.append(
        f"  Gargalos  : llm={float(garg.get('latencia_llm_total_ms', 0.0)) / 1000.0:.1f}s "
        f"({garg.get('chamadas_llm', 0)} chamadas) | "
        f"tools={float(garg.get('latencia_tools_total_ms', 0.0)) / 1000.0:.1f}s | "
        f"duplicatas={garg.get('duplicatas_evitadas', 0)}"
    )
    return "\n".join(linhas)


def formatar_status_vivo_terminal(status: Mapping[str, Any]) -> str:
    """Formata o boletim de `status --vivo` para terminal."""
    bw = status.get("banco_wal") if isinstance(status.get("banco_wal"), Mapping) else {}
    tm = status.get("triade_ml") if isinstance(status.get("triade_ml"), Mapping) else {}
    yk = tm.get("yuki") if isinstance(tm.get("yuki"), Mapping) else {}
    ny = tm.get("nythral") if isinstance(tm.get("nythral"), Mapping) else {}
    mp = tm.get("murphy") if isinstance(tm.get("murphy"), Mapping) else {}
    ck = tm.get("checkpoints") if isinstance(tm.get("checkpoints"), Mapping) else {}
    ud = status.get("ultimo_dossie") if isinstance(status.get("ultimo_dossie"), Mapping) else None
    ol = status.get("ollama") if isinstance(status.get("ollama"), Mapping) else {}

    carregados = [str(m.get("name")) for m in (ol.get("modelos_carregados") or []) if isinstance(m, Mapping)]
    linhas = [
        f"[STATUS-VIVO RO] SaudeML={tm.get('status_saude', '?')} | "
        f"WAL={bw.get('quick_check', '?')} (wal={bw.get('wal_bytes', 0)}B) | "
        f"Ollama={'ONLINE' if ol.get('online') else 'OFFLINE'} ({ol.get('endpoint', '-')})",
        f"  Yuki ML    : ep={yk.get('episodios_reais', 0)} | ||W||_2={yk.get('norma_l2_pesos')} | sha256_ok={yk.get('sha256_ok')}",
        f"  Nythral ML : ativas={ny.get('receitas_ativas', 0)} | arq={ny.get('receitas_arquivadas', 0)} | "
        f"execs={ny.get('total_execucoes', 0)} | ok={ny.get('taxa_sucesso_global', 0.0):.2f} | ckpts={ck.get('total', 0)}",
        f"  Murphy ML  : modo={mp.get('modo_ml', '-')} | ep={mp.get('episodios_totais', 0)} "
        f"(sinal={mp.get('episodios_com_sinal', 0)}) | brier={mp.get('brier_medio', 0.0):.3f} | sha256_ok={mp.get('sha256_ok')}",
        f"  Ollama RAM : carregados={carregados} | instalados={len(ol.get('modelos_instalados') or [])}",
    ]
    if ud is not None:
        linhas.append(
            f"  Último Dossiê: #{ud.get('id')} alvo={ud.get('alvo')} risco={ud.get('risco_score')} "
            f"provas={ud.get('provas_verificadas')} em={ud.get('criado_em')} sessao={ud.get('session_id') or '-'}"
        )
    vg = status.get("vigilia") if isinstance(status.get("vigilia"), Mapping) else None
    if vg is not None:
        vg_st = "ATIVA" if vg.get("daemon_ativo") else ("SNAPSHOT" if vg.get("snapshot_disponivel") else "INATIVA")
        ecos_v = [
            f"{e.get('alvo')}({e.get('container_nome')})" if e.get("container_nome") else str(e.get("alvo"))
            for e in (vg.get("ecossistemas_loopback") or [])[:4]
            if isinstance(e, Mapping) and e.get("alvo")
        ]
        rss_v = f"{float(vg['rss_mb']):.1f}MB" if isinstance(vg.get("rss_mb"), (int, float)) else "-"
        linhas.append(
            f"  Sentinela  : {vg_st} (pid={vg.get('pid_daemon') or vg.get('ultimo_pid') or '-'}, rss={rss_v}) | "
            f"LISTEN={vg.get('portas_listen_qtd', 0)} TCP_ESTAB={vg.get('conexoes_estabelecidas_total', 0)} "
            f"Containers={vg.get('containers_ativos', 0)} | loopback={ecos_v}"
        )
    return "\n".join(linhas)


def executar_comando_introspecao_console(
    comando: str,
    rest: Sequence[str],
    *,
    db_path: str,
    logs_dir: Optional[Path | str] = None,
    ollama_endpoint: str = "http://127.0.0.1:11434",
) -> Tuple[bool, str, Tuple[str, ...]]:
    """
    Ponto único para slash commands `/explicar` e `/status --vivo` no console soberano,
    mantendo `Core/console_soberano.py` enxuto (< 30 linhas de cola).
    """
    cmd_low = str(comando or "").strip().lower()
    args_l = [str(a).strip() for a in (rest or ()) if str(a).strip()]
    usar_json = "--json" in args_l
    try:
        if cmd_low == "status":
            st = obter_status_vivo(db_path, ollama_endpoint=ollama_endpoint, logs_dir=logs_dir)
            if usar_json:
                return True, "[STATUS-VIVO JSON]", (json.dumps(st, ensure_ascii=False, indent=2),)
            texto = formatar_status_vivo_terminal(st)
            partes = texto.splitlines()
            return True, partes[0], tuple(partes[1:])

        dossie_id: Optional[int] = None
        ultima = False
        idx = 0
        while idx < len(args_l):
            tok = args_l[idx]
            if tok in ("--dossie", "-d") and idx + 1 < len(args_l) and args_l[idx + 1].isdigit():
                dossie_id = int(args_l[idx + 1])
                idx += 2
                continue
            if tok in ("--ultima", "ultima", "last"):
                ultima = True
                idx += 1
                continue
            if tok.isdigit() and dossie_id is None:
                dossie_id = int(tok)
            idx += 1
        if dossie_id is None and not ultima:
            ultima = True
        rel = explicar_dossie(db_path, dossie_id=dossie_id, logs_dir=logs_dir, ultima=ultima)
        if usar_json:
            return True, "[INTROSPECAO-COGNITIVA JSON]", (json.dumps(rel, ensure_ascii=False, indent=2),)
        texto_ex = formatar_explicacao_terminal(rel)
        partes_ex = texto_ex.splitlines()
        return True, partes_ex[0], tuple(partes_ex[1:])
    except (FileNotFoundError, LookupError, sqlite3.Error, ValueError, OSError) as exc:
        return False, f"[INTROSPECAO-ERRO] {exc}", ()
