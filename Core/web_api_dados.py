"""
Core/web_api_dados.py — Fachada Read-Only (`?mode=ro`) & Serviços WAL do HIVEMIND Command Center (ADR-028).

Regras e invariantes:
- Toda consulta de leitura abre conexão SQLite estritamente em `?mode=ro`, fechada no `finally` (0 ResourceWarning);
- Nenhuma rotina de leitura muta `hivemind.db` nem bloqueia escritas concorrentes;
- Operações de escrita (Policy CRUD, importação CVE local air-gapped, rollback de checkpoint e calibração
  Murphy em loopback) usam transações WAL serializadas via `GerenciadorSQLiteWAL` fechado no `finally`;
- 100% Python stdlib, zero mocks, zero caminhos literais em diretórios temporários globais, zero dados simulados.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import re
import sqlite3
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

try:
    from Core.analisador_servidor import (
        DossieServidorAlvo,
        EndpointExterno,
        PosturaInternaSnapshot,
        ResultadoCorrelacao,
        exportar_dossie_obsidian_md,
        formatar_dossie_obsidian_md,
        resolver_diretorio_vault_hivemind,
    )
    from Core.base_cve_offline import (
        BaseCVEOffline,
        SEED_CVES_AIRGAP_VERIFICAVEIS,
        _carregar_catalogo_de_conexao_ro,
        _construir_mapa_aliases,
        correlacionar_softwares_contra_catalogo,
        extrair_software_versoes_texto,
    )
    from Core.grafo_superficie import construir_grafo_superficie
    from Core.labs_curriculo import CATALOGO_LABS_CURRICULO
    from Core.logger_operacional import (
        _diretorio_logs_padrao,
        listar_sessoes_operacionais,
        sanitizar_estrutura_operacional,
    )
    from Core.ml_blindagem import (
        BRIER_ATENCAO_MURPHY,
        ENTROPIA_ATENCAO_YUKI,
        ENTROPIA_CRITICA_YUKI,
        GerenciadorCheckpointsTriadeML,
        NORMA_L2_MAX_MURPHY,
        NORMA_L2_MAX_YUKI,
        auditar_saude_triade_ml,
    )
    from Core.ml_murphy_opsec import (
        CATALOGO_PERFIS_OPSEC,
        DIM_CONTEXTO_MURPHY,
        DIM_OCULTA_MURPHY,
        MotorMLOpsecMurphy,
        _chave_prior_de_vetor,
    )
    from Core.ml_nythral_ferramentas import (
        DIM_CONTEXTO_NYTHRAL,
        MAX_RECEITAS_ATIVAS_POR_FERRAMENTA,
        MotorMLFerramentasNythral,
        ReceitaFerramentaML,
        calcular_recompensa_suavizada,
    )
    from Core.ml_yuki_taticas import (
        CATALOGO_TATICAS_REDTEAM,
        DIM_ESTADO_YUKI,
        DIM_OCULTA_YUKI,
        MotorMLTaticasYuki,
        expandir_camada_saida_compat,
    )
    from Core.policy_engine import PolicyEngine, _DEFAULTS_CONFIG_COLONIA
    from Core.sentinela_vigilia import ler_estado_vigilia_readonly
    from Core.sqlite_gateway import GerenciadorSQLiteWAL
    from Core.treinador_labs_ml import (
        NOTA_MINIMA_GRADUACAO,
        RODADAS_CONSECUTIVAS_GRADUACAO,
        calibrar_murphy_em_loopback,
    )
except ImportError:
    from analisador_servidor import (  # type: ignore
        DossieServidorAlvo,
        EndpointExterno,
        PosturaInternaSnapshot,
        ResultadoCorrelacao,
        exportar_dossie_obsidian_md,
        formatar_dossie_obsidian_md,
        resolver_diretorio_vault_hivemind,
    )
    from base_cve_offline import (  # type: ignore
        BaseCVEOffline,
        SEED_CVES_AIRGAP_VERIFICAVEIS,
        _carregar_catalogo_de_conexao_ro,
        _construir_mapa_aliases,
        correlacionar_softwares_contra_catalogo,
        extrair_software_versoes_texto,
    )
    from grafo_superficie import construir_grafo_superficie  # type: ignore
    from labs_curriculo import CATALOGO_LABS_CURRICULO  # type: ignore
    from logger_operacional import (  # type: ignore
        _diretorio_logs_padrao,
        listar_sessoes_operacionais,
        sanitizar_estrutura_operacional,
    )
    from ml_blindagem import (  # type: ignore
        BRIER_ATENCAO_MURPHY,
        ENTROPIA_ATENCAO_YUKI,
        ENTROPIA_CRITICA_YUKI,
        GerenciadorCheckpointsTriadeML,
        NORMA_L2_MAX_MURPHY,
        NORMA_L2_MAX_YUKI,
        auditar_saude_triade_ml,
    )
    from ml_murphy_opsec import (  # type: ignore
        CATALOGO_PERFIS_OPSEC,
        DIM_CONTEXTO_MURPHY,
        DIM_OCULTA_MURPHY,
        MotorMLOpsecMurphy,
        _chave_prior_de_vetor,
    )
    from ml_nythral_ferramentas import (  # type: ignore
        DIM_CONTEXTO_NYTHRAL,
        MAX_RECEITAS_ATIVAS_POR_FERRAMENTA,
        MotorMLFerramentasNythral,
        ReceitaFerramentaML,
        calcular_recompensa_suavizada,
    )
    from ml_yuki_taticas import (  # type: ignore
        CATALOGO_TATICAS_REDTEAM,
        DIM_ESTADO_YUKI,
        DIM_OCULTA_YUKI,
        MotorMLTaticasYuki,
        expandir_camada_saida_compat,
    )
    from policy_engine import PolicyEngine, _DEFAULTS_CONFIG_COLONIA  # type: ignore
    from sentinela_vigilia import ler_estado_vigilia_readonly  # type: ignore
    from sqlite_gateway import GerenciadorSQLiteWAL  # type: ignore
    from treinador_labs_ml import (  # type: ignore
        NOTA_MINIMA_GRADUACAO,
        RODADAS_CONSECUTIVAS_GRADUACAO,
        calibrar_murphy_em_loopback,
    )

logger = logging.getLogger("Hivemind.WebApiDados")

_COLS_DOSSIE_SQL = (
    "id, alvo_canonico, modo_interno, host_ssh, status_externo, status_interno, "
    "superficie_externa_json, postura_interna_json, correlacao_json, "
    "sintese_llm, modelo_llm, risco_score, paranoia_media, passos_executados, criado_em"
)

_RE_NOME_ARQUIVO_LOG = re.compile(r"^[A-Za-z0-9._-]{1,160}$")


def resolver_caminho_db_padrao(db_path: Optional[str] = None) -> str:
    """Resolve caminho de banco priorizando argumento explícito e `hivemind.db` na raiz do projeto."""
    raiz = Path(__file__).resolve().parent.parent
    raw = str(db_path or "").strip()
    if not raw:
        return str((raiz / "hivemind.db").resolve())
    p = Path(os.path.expanduser(raw))
    if p.is_absolute():
        return str(p)
    candidato_cwd = (Path.cwd() / p).resolve()
    if candidato_cwd.is_file():
        return str(candidato_cwd)
    candidato_raiz = (raiz / p).resolve()
    if candidato_raiz.is_file():
        return str(candidato_raiz)
    return str(candidato_cwd)


@contextmanager
def _sessao_sqlite_ro(db_path: str) -> Iterator[Tuple[sqlite3.Connection, Set[str]]]:
    """Abre conexão SQLite estritamente somente leitura (`?mode=ro`) com fechamento garantido."""
    caminho_abs = Path(os.path.abspath(os.path.expanduser(str(db_path))))
    if not caminho_abs.is_file():
        raise FileNotFoundError(f"Banco SQLite não encontrado: {caminho_abs}")
    uri_ro = caminho_abs.as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri_ro, uri=True, timeout=5.0, isolation_level=None, check_same_thread=False)
    try:
        tabs = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        yield conn, tabs
    finally:
        conn.close()


def _json_loads_seguro(raw: Any, fallback: Any) -> Any:
    if raw is None:
        return fallback
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(str(raw))
    except (ValueError, TypeError, json.JSONDecodeError):
        return fallback


def _todos_finitos(obj: Any) -> bool:
    if isinstance(obj, bool):
        return True
    if isinstance(obj, (int, float)):
        return math.isfinite(float(obj))
    if isinstance(obj, (list, tuple)):
        return all(_todos_finitos(x) for x in obj)
    if isinstance(obj, Mapping):
        return all(_todos_finitos(v) for v in obj.values())
    return True


def _hidratar_yuki_ro(conn: sqlite3.Connection, tabs: Set[str]) -> Tuple[MotorMLTaticasYuki, Dict[str, Any]]:
    """Constrói estado fiel da Yuki ML em memória a partir de `?mode=ro` sem abrir escrita."""
    yuki = MotorMLTaticasYuki(db_gateway=None)
    sha_persistido_ok = True
    atualizado_em = ""
    transicoes_lista: List[Dict[str, Any]] = []
    experiencias_lista: List[Dict[str, Any]] = []

    if "ml_yuki_politica" in tabs:
        row = conn.execute(
            "SELECT pesos_json, baseline_recompensa, episodios_reais, sha256_integridade, atualizado_em "
            "FROM ml_yuki_politica WHERE id = 1"
        ).fetchone()
        if row is not None:
            pesos_json_str = str(row[0] or "{}")
            baseline_val = float(row[1] or 0.0)
            ep_val = int(row[2] or 0)
            sha_salvo = str(row[3] or "")
            atualizado_em = str(row[4] or "")
            bloco = f"{pesos_json_str}|{baseline_val:.6f}|{ep_val}".encode("utf-8")
            sha_persistido_ok = (hashlib.sha256(bloco).hexdigest() == sha_salvo)
            dados_p = _json_loads_seguro(pesos_json_str, {})
            expandiu_ro = False
            if isinstance(dados_p, Mapping):
                w1 = dados_p.get("W1")
                b1 = dados_p.get("b1")
                w2 = dados_p.get("W2")
                b2 = dados_p.get("b2")
                if (
                    isinstance(w1, list)
                    and len(w1) == DIM_OCULTA_YUKI
                    and isinstance(b1, list)
                    and len(b1) == DIM_OCULTA_YUKI
                    and isinstance(w2, list)
                    and 1 <= len(w2) <= yuki.num_acoes
                    and isinstance(b2, list)
                    and len(b2) == len(w2)
                ):
                    w2_exp, b2_exp, expandiu_ro = expandir_camada_saida_compat(
                        w2, b2, yuki.num_acoes, semente=42
                    )
                    yuki.W1 = [[float(v) for v in ln] for ln in w1]
                    yuki.b1 = [float(v) for v in b1]
                    yuki.W2 = w2_exp
                    yuki.b2 = b2_exp
            yuki.baseline_recompensa = baseline_val
            yuki.episodios_reais = ep_val
            if sha_persistido_ok:
                yuki.sha256_ultimo = yuki._calcular_sha256_pesos() if expandiu_ro else sha_salvo
            else:
                yuki.sha256_ultimo = "CORROMPIDO:" + sha_salvo[:12]

    if "ml_yuki_transicoes" in tabs:
        rows_t = conn.execute(
            "SELECT tatica_anterior, tatica_proxima, usos, alpha, beta, soma_recompensa, atualizado_em "
            "FROM ml_yuki_transicoes ORDER BY usos DESC, alpha DESC"
        ).fetchall()
        if rows_t:
            yuki._transicoes.clear()
            for r in rows_t:
                ant = str(r[0])
                prox = str(r[1])
                usos = float(r[2] or 0.0)
                alpha = float(r[3] or 1.5)
                beta = float(r[4] or 1.5)
                soma_r = float(r[5] or 0.0)
                st_tr = {
                    "usos": usos,
                    "alpha": alpha,
                    "beta": beta,
                    "soma_recompensa": soma_r,
                }
                yuki._transicoes[(ant, prox)] = st_tr
                transicoes_lista.append(
                    {
                        "de": ant,
                        "para": prox,
                        "usos": int(usos),
                        "p_bayes": round(MotorMLTaticasYuki.calcular_p_bayes_transicao(ant, prox, st_tr), 4),
                        "recompensa_media": round(soma_r / max(1.0, usos), 4) if usos > 0 else 0.0,
                        "atualizado_em": str(r[6] or ""),
                    }
                )

    indice_por_tatica = {t.tatica_id: idx for idx, t in enumerate(CATALOGO_TATICAS_REDTEAM)}
    if "ml_yuki_experiencias" in tabs:
        rows_e = conn.execute(
            "SELECT id, estado_json, tatica_id, tatica_anterior, recompensa, criado_em "
            "FROM ml_yuki_experiencias ORDER BY id DESC LIMIT 60"
        ).fetchall()
        for r in reversed(rows_e):
            vec = _json_loads_seguro(r[1], [])
            tid = str(r[2] or "")
            rec = float(r[4] or 0.0)
            if isinstance(vec, list) and len(vec) == DIM_ESTADO_YUKI and tid in indice_por_tatica:
                yuki._replay_buffer.append(
                    ([float(x) for x in vec], indice_por_tatica[tid], rec, str(r[3] or ""))
                )
            experiencias_lista.append(
                {
                    "id": int(r[0]),
                    "tatica_id": tid,
                    "tatica_anterior": str(r[3] or ""),
                    "recompensa": round(rec, 4),
                    "criado_em": str(r[5] or ""),
                }
            )

    resumo = yuki.obter_resumo_status()
    resumo["integridade_sha256_ok"] = bool(sha_persistido_ok)
    resumo["atualizado_em"] = atualizado_em
    return yuki, {
        "status": resumo,
        "transicoes": transicoes_lista[:48],
        "experiencias_recentes": experiencias_lista[-40:],
    }


def _validar_matriz_nythral_ro(
    a_inv_raw: Any,
    b_vec_raw: Any,
) -> Tuple[bool, List[List[float]], List[float]]:
    """Valida dimensões e finitude numérica estrita de `(A_inv, b_vec)` da Nythral em modo RO."""
    if not isinstance(a_inv_raw, list) or len(a_inv_raw) != DIM_CONTEXTO_NYTHRAL:
        return False, [[float("nan")]], [float("nan")]
    if not isinstance(b_vec_raw, list) or len(b_vec_raw) != DIM_CONTEXTO_NYTHRAL:
        return False, [[float("nan")]], [float("nan")]
    a_out: List[List[float]] = []
    for ln in a_inv_raw:
        if not isinstance(ln, list) or len(ln) != DIM_CONTEXTO_NYTHRAL:
            return False, [[float("nan")]], [float("nan")]
        linha_f: List[float] = []
        for v in ln:
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                return False, [[float("nan")]], [float("nan")]
            vf = float(v)
            if not math.isfinite(vf):
                return False, [[float("nan")]], [float("nan")]
            linha_f.append(vf)
        a_out.append(linha_f)
    b_out: List[float] = []
    for v in b_vec_raw:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return False, [[float("nan")]], [float("nan")]
        vf = float(v)
        if not math.isfinite(vf):
            return False, [[float("nan")]], [float("nan")]
        b_out.append(vf)
    return True, a_out, b_out


def _hidratar_nythral_ro(
    conn: sqlite3.Connection,
    tabs: Set[str],
) -> Tuple[MotorMLFerramentasNythral, Dict[str, Any]]:
    """Reconstrói `MotorMLFerramentasNythral` em memória estritamente via `?mode=ro` sem escritas SQLite."""
    nythral = MotorMLFerramentasNythral(db_gateway=None)
    nythral._receitas.clear()
    nythral._penalidades_flag.clear()
    nythral._sondas_padroes.clear()

    receitas_ativas: List[Dict[str, Any]] = []
    receitas_arquivadas: List[Dict[str, Any]] = []
    penalidades: List[Dict[str, Any]] = []
    matrizes_finitas = True
    total_usos = 0
    total_sucessos = 0

    if "ml_nythral_receitas" in tabs:
        rows_r = conn.execute(
            """
            SELECT receita_id, ferramenta, args_json, timeout_sugerido_s, prerequisitos_json,
                   a_inv_json, b_vec_json, usos, sucessos, yield_medio, latencia_media_ms,
                   recompensa_media, ativa, origem, atualizado_em
            FROM ml_nythral_receitas
            ORDER BY ativa DESC, recompensa_media DESC, usos DESC
            """
        ).fetchall()
        for r in rows_r:
            a_inv_raw = _json_loads_seguro(r[5], None)
            b_vec_raw = _json_loads_seguro(r[6], None)
            mat_ok, a_inv_mem, b_vec_mem = _validar_matriz_nythral_ro(a_inv_raw, b_vec_raw)
            if not mat_ok:
                matrizes_finitas = False
            args_list = _json_loads_seguro(r[2], [])
            if not isinstance(args_list, list):
                args_list = []
            prereq_list = _json_loads_seguro(r[4], [])
            if not isinstance(prereq_list, list):
                prereq_list = []
            usos = int(r[7] or 0)
            suc = int(r[8] or 0)
            ativa = bool(r[12])
            if ativa:
                total_usos += usos
                total_sucessos += suc
            rec_med_raw = float(r[11] or 0.0)
            rec_med = round(rec_med_raw, 4)
            origem_rec = str(r[13] or "seed")
            rid_str = str(r[0])
            ferr_str = str(r[1]).lower()
            to_val = float(r[3] or 15.0)
            yield_val = float(r[9] or 0.0)
            lat_val = float(r[10] or 0.0)
            atual_str = str(r[14] or "")

            nythral._receitas[rid_str] = ReceitaFerramentaML(
                receita_id=rid_str,
                ferramenta=ferr_str,
                args_template=tuple(str(x) for x in args_list),
                timeout_sugerido_s=to_val,
                prerequisitos=tuple(str(x) for x in prereq_list),
                A_inv=a_inv_mem,
                b_vec=b_vec_mem,
                usos=usos,
                sucessos=suc,
                yield_medio=yield_val,
                latencia_media_ms=lat_val,
                recompensa_media=rec_med_raw,
                ativa=ativa,
                origem=origem_rec,
                atualizado_em=atual_str,
            )

            item = {
                "receita_id": rid_str,
                "ferramenta": str(r[1]),
                "args_template": args_list,
                "timeout_sugerido_s": round(to_val, 2),
                "prerequisitos": prereq_list,
                "usos": usos,
                "sucessos": suc,
                "taxa_sucesso": round(float(suc) / float(usos), 4) if usos > 0 else 0.0,
                "yield_medio": round(yield_val, 3),
                "latencia_media_ms": round(lat_val, 1),
                "recompensa_media": rec_med,
                "recompensa_suavizada": calcular_recompensa_suavizada(rec_med, usos, origem_rec),
                "ativa": ativa,
                "origem": origem_rec,
                "atualizado_em": atual_str,
            }
            if ativa:
                receitas_ativas.append(item)
            else:
                receitas_arquivadas.append(item)

        receitas_ativas.sort(
            key=lambda it: (
                -float(it.get("recompensa_suavizada", it["recompensa_media"])),
                -int(it["usos"]),
                str(it["receita_id"]),
            )
        )

    if "ml_nythral_flag_penalidades" in tabs:
        rows_p = conn.execute(
            """
            SELECT ferramenta, flag, contexto_tag, falhas, sucessos, penalidade, ultima_causa, atualizado_em
            FROM ml_nythral_flag_penalidades
            WHERE penalidade > 0
            ORDER BY penalidade DESC, falhas DESC
            LIMIT 80
            """
        ).fetchall()
        for r in rows_p:
            pen_val = round(float(r[5] or 0.0), 3)
            if pen_val <= 0.0:
                continue
            chave_p = (str(r[0]).lower(), str(r[1]), str(r[2]))
            nythral._penalidades_flag[chave_p] = {
                "falhas": int(r[3] or 0),
                "sucessos": int(r[4] or 0),
                "penalidade": float(r[5] or 0.0),
                "ultima_causa": str(r[6] or ""),
                "atualizado_em": str(r[7] or ""),
            }
            penalidades.append(
                {
                    "ferramenta": str(r[0]),
                    "flag": str(r[1]),
                    "contexto": str(r[2]),
                    "falhas": int(r[3] or 0),
                    "sucessos": int(r[4] or 0),
                    "penalidade": pen_val,
                    "ultima_causa": str(r[6] or ""),
                    "atualizado_em": str(r[7] or ""),
                }
            )

    if "ml_nythral_sondas_padroes" in tabs:
        cols_sp_r = {
            str(c[1])
            for c in conn.execute("PRAGMA table_info(ml_nythral_sondas_padroes)").fetchall()
        }
        col_auth_expr = "usa_autenticacao" if "usa_autenticacao" in cols_sp_r else "0 AS usa_autenticacao"
        rows_sp = conn.execute(
            f"""
            SELECT assinatura_chave, metodo, eh_multistep, usa_response_diff, usa_extracao_var,
                   tipo_criterio, classe_rota, {col_auth_expr}, n_exec, k_provas, n_erros_esquema,
                   n_negacoes_politica, ultimo_status_http, atualizado_em
            FROM ml_nythral_sondas_padroes
            """
        ).fetchall()
        for sp in rows_sp:
            chave_s = str(sp[0] or "").strip()
            if not chave_s:
                continue
            nythral._sondas_padroes[chave_s] = {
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

    taxa_ok = round(float(total_sucessos) / float(total_usos), 4) if total_usos > 0 else 0.0
    status = {
        "receitas_ativas": len(receitas_ativas),
        "receitas_arquivadas": len(receitas_arquivadas),
        "teto_receitas_por_ferramenta": MAX_RECEITAS_ATIVAS_POR_FERRAMENTA,
        "total_execucoes_aprendidas": total_usos,
        "taxa_sucesso_global": taxa_ok,
        "penalidades_flags_ativas": len(penalidades),
        "padroes_sondas_aprendidos": len(nythral._sondas_padroes),
        "matrizes_finitas": bool(matrizes_finitas and nythral.verificar_finitude_matrizes()),
    }
    return nythral, {
        "status": status,
        "receitas_ativas": receitas_ativas,
        "receitas_arquivadas": receitas_arquivadas[:40],
        "penalidades_flags": penalidades,
    }


def _ler_nythral_ro(conn: sqlite3.Connection, tabs: Set[str]) -> Dict[str, Any]:
    """Lê receitas LinUCB e penalidades de flag da Nythral ML estritamente em `?mode=ro`."""
    _, info = _hidratar_nythral_ro(conn, tabs)
    return info


def _hidratar_murphy_ro(conn: sqlite3.Connection, tabs: Set[str]) -> Tuple[MotorMLOpsecMurphy, Dict[str, Any]]:
    """Reconstrói estado e métricas da Murphy ML em memória via `?mode=ro` sem abrir escrita."""
    murphy = MotorMLOpsecMurphy(db_gateway=None)
    sha_ok = True
    atualizado_em = ""
    auditorias: List[Dict[str, Any]] = []
    experiencias: List[Dict[str, Any]] = []
    tot_aud = 0
    limpas_aud = 0

    if "ml_murphy_modelo" in tabs:
        row = conn.execute(
            """
            SELECT dim_entrada, dim_oculta, w1_json, b1_json, w2_json, b2_val,
                   episodios_totais, episodios_com_sinal, soma_brier, priors_json,
                   sha256_pesos, atualizado_em
            FROM ml_murphy_modelo WHERE id = 1
            """
        ).fetchone()
        if row is not None:
            atualizado_em = str(row[11] or "")
            valido_m, motivo_m, dados_m = MotorMLOpsecMurphy.validar_payload_persistido(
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
            if valido_m and dados_m is not None:
                murphy.W1 = dados_m["W1"]
                murphy.b1 = dados_m["b1"]
                murphy.W2 = dados_m["W2"]
                murphy.b2 = dados_m["b2"]
                murphy.episodios_totais = dados_m["episodios_totais"]
                murphy.episodios_com_sinal = dados_m["episodios_com_sinal"]
                murphy.soma_brier = dados_m["soma_brier"]
                if dados_m["priors"]:
                    murphy._priors = dict(dados_m["priors"])
                murphy.sha256_ultimo = dados_m["sha256"]
                murphy.corrupcao_boot_detectada = False
                murphy.motivo_corrupcao_boot = ""
                sha_ok = True
            else:
                murphy.corrupcao_boot_detectada = True
                murphy.motivo_corrupcao_boot = motivo_m or "integridade_murphy_invalida"
                sha_ok = False

    if "ml_murphy_experiencias" in tabs:
        rows_e = conn.execute(
            """
            SELECT id, ferramenta, tatica_id, alvo, perfil_opsec, prob_prevista, deteccao_real, sinais_json, criado_em, contexto_json
            FROM ml_murphy_experiencias
            ORDER BY id DESC
            LIMIT 200
            """
        ).fetchall()
        for r in reversed(rows_e):
            p_prev = float(r[5] or 0.0)
            y_real = float(r[6] or 0.0)
            brier_ep = (p_prev - y_real) ** 2
            murphy._brier_recentes.append(brier_ep)
            vec_raw = _json_loads_seguro(r[9], [])
            if not murphy.corrupcao_boot_detectada and isinstance(vec_raw, list) and len(vec_raw) == DIM_CONTEXTO_MURPHY:
                try:
                    vec_f = [MotorMLOpsecMurphy._converter_float_finito(v, "replay_ro") for v in vec_raw]
                    if math.isfinite(y_real):
                        murphy._replay_buffer.append((vec_f, y_real))
                        murphy._replay_chaves_prior.append(_chave_prior_de_vetor(str(r[1] or "generica"), vec_f))
                except (ValueError, TypeError):
                    logger.debug("[WEB-API-RO] Experiência Murphy não-finita ignorada na hidratação RO.")
            experiencias.append(
                {
                    "id": int(r[0]),
                    "ferramenta": str(r[1]),
                    "tatica_id": str(r[2]),
                    "alvo": str(r[3]),
                    "perfil_opsec": str(r[4]),
                    "prob_prevista": round(p_prev, 4),
                    "deteccao_real": round(y_real, 4),
                    "brier_ep": round(brier_ep, 4),
                    "sinais": _json_loads_seguro(r[7], {}),
                    "criado_em": str(r[8] or ""),
                }
            )
        if len(murphy._brier_recentes) > 40:
            murphy._brier_recentes = murphy._brier_recentes[-40:]
        if not murphy.corrupcao_boot_detectada:
            murphy._recalibrar_platt_online()

    if "ml_murphy_auditorias" in tabs:
        row_cnt = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN limpo = 1 THEN 1 ELSE 0 END), 0) FROM ml_murphy_auditorias"
        ).fetchone()
        if row_cnt is not None:
            tot_aud = int(row_cnt[0] or 0)
            limpas_aud = int(row_cnt[1] or 0)
        rows_a = conn.execute(
            """
            SELECT id, escopo, limpo, itens_verificados, itens_removidos, duracao_ms, criado_em
            FROM ml_murphy_auditorias
            ORDER BY id DESC
            LIMIT 20
            """
        ).fetchall()
        for r in rows_a:
            auditorias.append(
                {
                    "id": int(r[0]),
                    "escopo": str(r[1]),
                    "limpo": bool(r[2]),
                    "itens_verificados": int(r[3] or 0),
                    "itens_removidos": int(r[4] or 0),
                    "duracao_ms": round(float(r[5] or 0.0), 3),
                    "criado_em": str(r[6] or ""),
                }
            )

    resumo = murphy.obter_resumo_status()
    resumo["integridade_sha256_ok"] = bool(sha_ok)
    resumo["auditorias_limpeza_total"] = tot_aud
    resumo["auditorias_limpeza_ok"] = limpas_aud
    resumo["atualizado_em"] = atualizado_em
    return murphy, {
        "status": resumo,
        "perfis": [p.to_dict() for p in CATALOGO_PERFIS_OPSEC],
        "tecnicas": murphy.listar_tecnicas_opsec(),
        "priors": {
            k: {"alpha": round(a, 3), "beta": round(b, 3), "p_prior": round(a / max(1e-6, a + b), 4)}
            for k, (a, b) in sorted(murphy._priors.items())
        },
        "auditorias_recentes": auditorias,
        "experiencias_recentes": experiencias,
    }


def _auditar_saude_ro(
    yuki_mem: Optional[MotorMLTaticasYuki],
    yuki_info: Mapping[str, Any],
    nythral_mem: Optional[MotorMLFerramentasNythral],
    nythral_info: Mapping[str, Any],
    murphy_mem: Optional[MotorMLOpsecMurphy],
    murphy_info: Mapping[str, Any],
) -> Dict[str, Any]:
    """Audita integridade completa dos 3 cérebros hidratados em RO usando `auditar_saude_triade_ml` (ADR-040)."""
    rel = auditar_saude_triade_ml(yuki_mem, nythral_mem, murphy_ml=murphy_mem).to_dict()
    achados = list(rel.get("achados") or [])
    status = str(rel.get("status") or "INCOMPLETO")
    rollback_auto = bool(rel.get("requer_rollback_automatico", False))

    st_y = yuki_info.get("status") or {}
    st_n = nythral_info.get("status") or {}
    st_m = murphy_info.get("status") or {}

    rel["receitas_ativas_nythral"] = int(st_n.get("receitas_ativas", rel.get("receitas_ativas_nythral", 0)) or 0)
    if not bool(st_y.get("integridade_sha256_ok", True)):
        rel["sha256_ok_yuki"] = False
        msg_y = "Integridade SHA-256 da política Yuki ML violada."
        if msg_y not in achados:
            achados.insert(0, msg_y)
        status = "CORRUPCAO_CRITICA"
        rollback_auto = True
    if not bool(st_m.get("integridade_sha256_ok", True)):
        rel["sha256_ok_murphy"] = False
        msg_m = "Integridade SHA-256 do crítico OPSEC Murphy ML violada."
        if msg_m not in achados:
            achados.insert(0, msg_m)
        status = "CORRUPCAO_CRITICA"
        rollback_auto = True
    if not bool(st_n.get("matrizes_finitas", True)):
        rel["pesos_finitos_ok"] = False
        msg_n = "Matrizes LinUCB (A_inv/b_vec) não-finitas detectadas na Nythral ML."
        if msg_n not in achados:
            achados.insert(0, msg_n)
        status = "CORRUPCAO_CRITICA"
        rollback_auto = True

    rel["status"] = status
    rel["requer_rollback_automatico"] = rollback_auto
    rel["achados"] = achados
    rel["limiares"] = {
        "entropia_critica_yuki": ENTROPIA_CRITICA_YUKI,
        "entropia_atencao_yuki": ENTROPIA_ATENCAO_YUKI,
        "norma_l2_max_yuki": NORMA_L2_MAX_YUKI,
        "norma_l2_max_murphy": NORMA_L2_MAX_MURPHY,
        "brier_atencao_murphy": BRIER_ATENCAO_MURPHY,
    }
    return rel


def _ler_checkpoints_conn_ro(conn: sqlite3.Connection, tabs: Set[str], limite: int = 20) -> List[Dict[str, Any]]:
    if "ml_triade_checkpoints" not in tabs:
        return []
    lim = max(1, min(50, int(limite)))
    rows = conn.execute(
        """
        SELECT id, motivo, nivel_lab, episodios_yuki, entropia_yuki,
               execs_nythral, sha256_snapshot, criado_em
        FROM ml_triade_checkpoints
        ORDER BY id DESC
        LIMIT ?
        """,
        (lim,),
    ).fetchall()
    return [
        {
            "id": int(r[0]),
            "motivo": str(r[1]),
            "nivel_lab": int(r[2] or 0),
            "episodios_yuki": int(r[3] or 0),
            "entropia_yuki": round(float(r[4] or 0.0), 4),
            "execs_nythral": int(r[5] or 0),
            "sha256_prefix": str(r[6] or "")[:16],
            "criado_em": str(r[7] or ""),
        }
        for r in rows
    ]


def _ler_labs_conn_ro(conn: sqlite3.Connection, tabs: Set[str]) -> Dict[str, Any]:
    linhas_por_nivel: Dict[int, List[Tuple[Any, ...]]] = {spec.nivel: [] for spec in CATALOGO_LABS_CURRICULO}
    rodadas_recentes: List[Dict[str, Any]] = []

    if "ml_labs_historico" in tabs:
        rows = conn.execute(
            """
            SELECT id, nivel, nome_lab, rodada_idx, modelo_principal, modelo_planejador,
                   score_total, cobertura_portas, cobertura_evidencias, score_higiene,
                   score_eficiencia, passos_executados, erros_sintaxe_ou_binario,
                   duplicatas_evitadas, alertas_deteccao_lab, aprovado_rodada,
                   duracao_s, dossie_id, timestamp
            FROM ml_labs_historico
            ORDER BY id DESC
            LIMIT 120
            """
        ).fetchall()
        for r in rows:
            niv = int(r[1] or 0)
            if niv in linhas_por_nivel:
                linhas_por_nivel[niv].append(r)
            rodadas_recentes.append(
                {
                    "id": int(r[0]),
                    "nivel": niv,
                    "nome_lab": str(r[2]),
                    "rodada_idx": int(r[3] or 0),
                    "modelo_principal": str(r[4] or ""),
                    "modelo_planejador": str(r[5] or ""),
                    "score_total": round(float(r[6] or 0.0), 2),
                    "score_portas": round(float(r[7] or 0.0), 2),
                    "score_evidencias": round(float(r[8] or 0.0), 2),
                    "score_higiene": round(float(r[9] or 0.0), 2),
                    "score_eficiencia": round(float(r[10] or 0.0), 2),
                    "passos_executados": int(r[11] or 0),
                    "erros_sintaxe_ou_binario": int(r[12] or 0),
                    "duplicatas_evitadas": int(r[13] or 0),
                    "alertas_deteccao_lab": int(r[14] or 0),
                    "aprovado_rodada": bool(r[15]),
                    "duracao_s": round(float(r[16] or 0.0), 2),
                    "dossie_id": int(r[17]) if r[17] is not None else None,
                    "timestamp": str(r[18] or ""),
                }
            )

    niveis: List[Dict[str, Any]] = []
    anterior_graduado = True
    for spec in CATALOGO_LABS_CURRICULO:
        desbl = (spec.nivel == 1) or anterior_graduado
        rows_n = linhas_por_nivel.get(spec.nivel, [])
        if not rows_n:
            niveis.append(
                {
                    "nivel": spec.nivel,
                    "nome": spec.nome,
                    "ip_padrao": spec.ip_preferido,
                    "total_rodadas": 0,
                    "melhor_score": 0.0,
                    "ultimo_score": 0.0,
                    "sequencia_aprovadas": 0,
                    "graduado": False,
                    "desbloqueado": desbl,
                    "alertas_blue_team_total": 0,
                    "ultimo_alertas_blue": 0,
                    "diagnostico": "Nenhuma rodada executada ainda." if desbl else "Bloqueado até graduação do nível anterior.",
                }
            )
            anterior_graduado = False
            continue
        scores = [float(r[6] or 0.0) for r in rows_n]
        alertas_tot = sum(int(r[14] or 0) for r in rows_n)
        seq = 0
        for r in rows_n:
            if float(r[6] or 0.0) >= NOTA_MINIMA_GRADUACAO and int(r[12] or 0) == 0 and int(r[15] or 0) == 1:
                seq += 1
            else:
                break
        graduado = seq >= RODADAS_CONSECUTIVAS_GRADUACAO
        diag = (
            f"GRADUADO ({seq} rodadas seguidas >= {NOTA_MINIMA_GRADUACAO:.0f}%, zero erros CLI)"
            if graduado
            else f"EM TREINO (último={scores[0]:.1f}%, melhor={max(scores):.1f}%)"
        )
        niveis.append(
            {
                "nivel": spec.nivel,
                "nome": spec.nome,
                "ip_padrao": spec.ip_preferido,
                "total_rodadas": len(rows_n),
                "melhor_score": round(max(scores), 2),
                "ultimo_score": round(scores[0], 2),
                "sequencia_aprovadas": seq,
                "graduado": graduado,
                "desbloqueado": desbl,
                "alertas_blue_team_total": alertas_tot,
                "ultimo_alertas_blue": int(rows_n[0][14] or 0),
                "diagnostico": diag,
            }
        )
        anterior_graduado = graduado

    return {
        "nota_minima_graduacao": NOTA_MINIMA_GRADUACAO,
        "rodadas_consecutivas": RODADAS_CONSECUTIVAS_GRADUACAO,
        "niveis": niveis,
        "historico": list(reversed(rodadas_recentes)),
        "historico_recente": rodadas_recentes[:40],
    }


def _ler_politicas_conn_ro(conn: sqlite3.Connection, tabs: Set[str]) -> Dict[str, Any]:
    regras: List[Dict[str, Any]] = []
    if "policy_rules" in tabs:
        rows = conn.execute(
            """
            SELECT id, nome, efeito, prioridade, escopo_alvos_json, portas_json,
                   ferramentas_json, rate_limit_por_min, timeout_max_s,
                   ativa, descricao, criado_em, atualizado_em
            FROM policy_rules
            ORDER BY prioridade DESC, id ASC
            """
        ).fetchall()
        for r in rows:
            regras.append(
                {
                    "id": int(r[0]),
                    "nome": str(r[1]),
                    "efeito": str(r[2]),
                    "prioridade": int(r[3]),
                    "escopo_alvos": _json_loads_seguro(r[4], ["*"]),
                    "portas": _json_loads_seguro(r[5], []),
                    "ferramentas": _json_loads_seguro(r[6], ["*"]),
                    "rate_limit_por_min": int(r[7] or 0),
                    "timeout_max_s": float(r[8] or 0.0),
                    "ativa": bool(r[9]),
                    "descricao": str(r[10] or ""),
                    "criado_em": str(r[11] or ""),
                    "atualizado_em": str(r[12] or ""),
                }
            )

    mapa_cfg = dict(_DEFAULTS_CONFIG_COLONIA)
    if "colony_runtime_config" in tabs:
        for k, v in conn.execute("SELECT chave, valor FROM colony_runtime_config").fetchall():
            mapa_cfg[str(k)] = str(v)

    config = {
        "max_spores": max(1, int(mapa_cfg.get("max_spores", "4"))),
        "capacidade_fila": max(1, int(mapa_cfg.get("capacidade_fila", "64"))),
        "default_timeout_s": float(mapa_cfg.get("default_timeout_s", "30.0")),
        "rate_limit_global_por_min": max(0, int(mapa_cfg.get("rate_limit_global_por_min", "0"))),
        "cb_limiar_falhas": max(1, int(mapa_cfg.get("cb_limiar_falhas", "3"))),
        "cb_janela_reset_s": float(mapa_cfg.get("cb_janela_reset_s", "60.0")),
        "versao_politica": max(1, int(mapa_cfg.get("versao_politica", mapa_cfg.get("versaopolitica", "1")))),
        "web_max_rotas_crawl": max(0, int(mapa_cfg.get("web_max_rotas_crawl", "0"))),
        "web_profundidade_crawl": max(0, int(mapa_cfg.get("web_profundidade_crawl", "0"))),
    }

    auditoria: List[Dict[str, Any]] = []
    if "policy_audit_log" in tabs:
        rows_a = conn.execute(
            "SELECT id, timestamp, acao, detalhe_json FROM policy_audit_log ORDER BY id DESC LIMIT 60"
        ).fetchall()
        for r in rows_a:
            auditoria.append(
                {
                    "id": int(r[0]),
                    "timestamp": str(r[1] or ""),
                    "acao": str(r[2] or ""),
                    "detalhe": sanitizar_estrutura_operacional(_json_loads_seguro(r[3], {})),
                }
            )

    return {
        "total_regras": len(regras),
        "regras_ativas": sum(1 for r in regras if r["ativa"]),
        "regras": regras,
        "config_colonia": config,
        "auditoria_recente": auditoria,
    }


def _row_para_dossie_servidor(row: Tuple[Any, ...]) -> DossieServidorAlvo:
    """Reconstrói `DossieServidorAlvo` (15 colunas canônicas) diretamente de uma linha SQLite."""
    ext_raw = _json_loads_seguro(row[6], [])
    post_raw = _json_loads_seguro(row[7], {})
    corr_raw = _json_loads_seguro(row[8], {})
    return DossieServidorAlvo(
        id=int(row[0]),
        alvo_canonico=str(row[1]),
        modo_interno=str(row[2]),
        host_ssh=str(row[3] or ""),
        status_externo=str(row[4]),
        status_interno=str(row[5]),
        superficie_externa=tuple(
            EndpointExterno.from_dict(e) for e in (ext_raw if isinstance(ext_raw, list) else [])
        ),
        postura_interna=PosturaInternaSnapshot.from_dict(post_raw if isinstance(post_raw, dict) else {}),
        correlacao=ResultadoCorrelacao.from_dict(corr_raw if isinstance(corr_raw, dict) else {}),
        sintese_llm=str(row[9] or ""),
        modelo_llm=str(row[10] or ""),
        risco_score=float(row[11] or 0.0),
        paranoia_media=float(row[12] or 0.0),
        passos_executados=int(row[13] or 0),
        criado_em=str(row[14] or ""),
    )


def _carregar_dossie_row_ro(conn: sqlite3.Connection, ident: str) -> Optional[DossieServidorAlvo]:
    ident_s = str(ident or "").strip()
    row = None
    if ident_s.isdigit():
        row = conn.execute(
            f"SELECT {_COLS_DOSSIE_SQL} FROM dossie_servidores_alvo WHERE id = ?",
            (int(ident_s),),
        ).fetchone()
    if row is None and ident_s:
        row = conn.execute(
            f"SELECT {_COLS_DOSSIE_SQL} FROM dossie_servidores_alvo WHERE alvo_canonico = ? ORDER BY id DESC LIMIT 1",
            (ident_s,),
        ).fetchone()
    if row is None and not ident_s:
        row = conn.execute(
            f"SELECT {_COLS_DOSSIE_SQL} FROM dossie_servidores_alvo ORDER BY id DESC LIMIT 1"
        ).fetchone()
    if row is None:
        return None
    return _row_para_dossie_servidor(row)


def _resumo_dossie_lista(dos: Any, total_cves: int = 0) -> Dict[str, Any]:
    eps = tuple(getattr(dos, "superficie_externa", ()) or ())
    corr = getattr(dos, "correlacao", None)
    n_js = 0
    n_tokens = 0
    n_forms = 0
    for ep in eps:
        sw = getattr(ep, "superficie_web_resumo", None)
        if isinstance(sw, Mapping):
            fp = sw.get("fluxo_profundo")
            if isinstance(fp, Mapping):
                n_js += len(fp.get("endpoints_js") or ())
                n_tokens += len(fp.get("segredos_redigidos") or ())
                n_forms += len(fp.get("formularios") or ())
    return {
        "id": dos.id,
        "alvo_canonico": dos.alvo_canonico,
        "modo_interno": dos.modo_interno,
        "status_externo": dos.status_externo,
        "status_interno": dos.status_interno,
        "modelo_llm": dos.modelo_llm,
        "risco_score": round(float(dos.risco_score or 0.0), 4),
        "paranoia_media": round(float(dos.paranoia_media or 0.0), 4),
        "passos_executados": int(dos.passos_executados or 0),
        "criado_em": str(dos.criado_em or ""),
        "portas_externas": len(eps),
        "expostos": len(getattr(corr, "expostos", ()) or ()) if corr is not None else 0,
        "loopback_ocultos": len(getattr(corr, "loopback_ocultos", ()) or ()) if corr is not None else 0,
        "endpoints_js": n_js,
        "formularios": n_forms,
        "tokens_redigidos": n_tokens,
        "validacoes_verificadas": sum(
            1
            for v in (getattr(corr, "validacoes_ofensivas", ()) or ())
            if isinstance(v, Mapping) and bool(v.get("verificada"))
        )
        if corr is not None
        else 0,
        "cves_count": int(total_cves),
    }


def obter_overview_ro(
    db_path: str,
    *,
    modo_somente_leitura: bool = False,
    logs_dir: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Retorna snapshot global consolidado (Topbar + Sidebar Esquerda) em `?mode=ro`."""
    with _sessao_sqlite_ro(db_path) as (conn, tabs):
        yuki_mem, yuki_info = _hidratar_yuki_ro(conn, tabs)
        nythral_mem, nythral_info = _hidratar_nythral_ro(conn, tabs)
        murphy_mem, murphy_info = _hidratar_murphy_ro(conn, tabs)
        saude = _auditar_saude_ro(yuki_mem, yuki_info, nythral_mem, nythral_info, murphy_mem, murphy_info)
        labs = _ler_labs_conn_ro(conn, tabs)
        pol = _ler_politicas_conn_ro(conn, tabs)
        cve_st = BaseCVEOffline.obter_status_somente_leitura(conn)

        total_dossies = 0
        ultimo_dossie_id: Optional[int] = None
        ultimo_dossie_alvo = ""
        if "dossie_servidores_alvo" in tabs:
            row_d = conn.execute(
                "SELECT COUNT(*), MAX(id) FROM dossie_servidores_alvo"
            ).fetchone()
            if row_d is not None:
                total_dossies = int(row_d[0] or 0)
                if row_d[1] is not None:
                    ultimo_dossie_id = int(row_d[1])
                    r_a = conn.execute(
                        "SELECT alvo_canonico FROM dossie_servidores_alvo WHERE id = ?",
                        (ultimo_dossie_id,),
                    ).fetchone()
                    if r_a is not None:
                        ultimo_dossie_alvo = str(r_a[0] or "")

        llm_metricas_recentes: List[Dict[str, Any]] = []
        if "historico_llm_metricas" in tabs:
            rows_m = conn.execute(
                """
                SELECT id, timestamp, modelo, prompt_tok, cached_tok, eval_tok, tok_s, wall_ms
                FROM historico_llm_metricas
                ORDER BY id DESC
                LIMIT 20
                """
            ).fetchall()
            for r in reversed(rows_m):
                p_tok = int(r[3] or 0)
                c_tok = int(r[4] or 0)
                kv_pct = round((100.0 * c_tok / float(p_tok)), 1) if p_tok > 0 else 0.0
                llm_metricas_recentes.append(
                    {
                        "id": int(r[0]),
                        "timestamp": str(r[1] or ""),
                        "modelo": str(r[2] or ""),
                        "prompt_tok": p_tok,
                        "cached_tok": c_tok,
                        "kv_hit_pct": kv_pct,
                        "eval_tok": int(r[5] or 0),
                        "tok_s": round(float(r[6] or 0.0), 2),
                        "wall_ms": round(float(r[7] or 0.0), 1),
                    }
                )

        integridade_ok = True
        try:
            row_int = conn.execute("PRAGMA quick_check").fetchone()
            integridade_ok = bool(row_int is not None and str(row_int[0]).lower() == "ok")
        except sqlite3.Error as exc:
            logger.debug("[WEB-OVERVIEW] PRAGMA quick_check indisponível: %s", exc)
            integridade_ok = False

        sessoes = listar_sessoes_operacionais(logs_dir)

    hmas_st = obter_status_hmas_ro(db_path)

    return {
        "db_path": os.path.abspath(db_path),
        "db_integridade_ok": integridade_ok,
        "modo_somente_leitura": bool(modo_somente_leitura),
        "escopo_adr": "HMAS Command Center (MotherMind Nível 0 · Conselho · Missões · Dossiês · Governança)",
        "total_dossies": total_dossies,
        "ultimo_dossie": {"id": ultimo_dossie_id, "alvo": ultimo_dossie_alvo},
        "triade": {
            "yuki": yuki_info["status"],
            "nythral": nythral_info["status"],
            "murphy": murphy_info["status"],
        },
        "saude_ml": saude,
        "labs_resumo": labs["niveis"],
        "politicas_resumo": {
            "total": pol["total_regras"],
            "ativas": pol["regras_ativas"],
            "config_colonia": pol["config_colonia"],
        },
        "cve_resumo": {
            "total_cves": cve_st["total_cves"],
            "produtos": len(cve_st["produtos_cobertos"]),
            "correlacoes": cve_st["total_correlacoes_dossies"],
        },
        "hmas": {
            "cortex_disponivel": hmas_st["cortex_disponivel"],
            "contagens_coala": hmas_st["contagens_coala"],
            "total_linhagens_genoma": hmas_st["total_linhagens_genoma"],
            "total_sinais_estigmergia": len(hmas_st["sinais_estigmergia"]),
            "vigilia_ativa": bool((hmas_st.get("vigilia") or {}).get("ativa", False)),
        },
        "llm_metricas_recentes": llm_metricas_recentes,
        "auditoria_recente": pol["auditoria_recente"][:12],
        "sessoes_recentes": sessoes[:6],
    }


def listar_dossies_ro(
    db_path: str,
    *,
    alvo: str = "",
    modo: str = "",
    limit: int = 100,
) -> Dict[str, Any]:
    """Lista dossiês persistidos com contagens reais de fluxo web e CVEs correlacionadas."""
    lim = max(1, min(500, int(limit)))
    alvo_f = str(alvo or "").strip().lower()
    modo_f = str(modo or "").strip().upper()
    with _sessao_sqlite_ro(db_path) as (conn, tabs):
        if "dossie_servidores_alvo" not in tabs:
            return {"total": 0, "dossies": []}
        rows = conn.execute(
            f"SELECT {_COLS_DOSSIE_SQL} FROM dossie_servidores_alvo ORDER BY id DESC LIMIT ?",
            (lim,),
        ).fetchall()
        cves_por_did: Dict[int, int] = {}
        if "dossie_cves_correlacionadas" in tabs:
            for did, cnt in conn.execute(
                "SELECT dossie_id, COUNT(*) FROM dossie_cves_correlacionadas GROUP BY dossie_id"
            ).fetchall():
                cves_por_did[int(did)] = int(cnt or 0)

        itens: List[Dict[str, Any]] = []
        for r in rows:
            dos = _row_para_dossie_servidor(r)
            if alvo_f and alvo_f not in str(dos.alvo_canonico or "").lower() and alvo_f != str(dos.id):
                continue
            if modo_f and str(dos.modo_interno or "").upper() != modo_f:
                continue
            n_cves = cves_por_did.get(int(dos.id or 0), -1)
            if n_cves < 0:
                n_cves = len(BaseCVEOffline.correlacionar_dossie_somente_leitura(dos, conn_ro=conn))
            itens.append(_resumo_dossie_lista(dos, total_cves=n_cves))

    return {"total": len(itens), "dossies": itens}


def obter_dossie_completo_ro(db_path: str, ident: str) -> Dict[str, Any]:
    """Retorna dossiê completo, CVEs offline correlacionadas (Regra 4), grafo e Markdown Obsidian."""
    with _sessao_sqlite_ro(db_path) as (conn, tabs):
        if "dossie_servidores_alvo" not in tabs:
            raise LookupError("Tabela 'dossie_servidores_alvo' ausente neste banco.")
        dos = _carregar_dossie_row_ro(conn, ident)
        if dos is None:
            raise LookupError(f"Dossiê '{ident}' não encontrado.")
        cves = BaseCVEOffline.correlacionar_dossie_somente_leitura(dos, conn_ro=conn)
        grafo = construir_grafo_superficie(dos, cves_offline=cves, max_nos=64)
        mermaid = grafo.renderizar_mermaid(direcao="LR", max_nos=64)
        md_obsidian = formatar_dossie_obsidian_md(
            dos,
            cves_offline=cves,
            incluir_grafo_mermaid=True,
        )
        return {
            "dossie": dos.to_dict(),
            "cves_offline": [c.to_dict() for c in cves],
            "grafo": grafo.to_dict(),
            "mermaid": mermaid,
            "markdown_obsidian": md_obsidian,
        }


def obter_grafo_dossie_ro(db_path: str, ident: str, *, max_nos: int = 64) -> Dict[str, Any]:
    """Retorna estrutura de nós/arestas + Mermaid + CVEs offline de um dossiê via `?mode=ro`."""
    cap = max(8, min(128, int(max_nos)))
    with _sessao_sqlite_ro(db_path) as (conn, tabs):
        if "dossie_servidores_alvo" not in tabs:
            raise LookupError("Tabela 'dossie_servidores_alvo' ausente neste banco.")
        dos = _carregar_dossie_row_ro(conn, ident)
        if dos is None:
            raise LookupError(f"Dossiê '{ident}' não encontrado.")
        cves = BaseCVEOffline.correlacionar_dossie_somente_leitura(dos, conn_ro=conn)
        grafo = construir_grafo_superficie(dos, cves_offline=cves, max_nos=cap)
        mermaid = grafo.renderizar_mermaid(direcao="LR", max_nos=cap)
        return {
            "dossie_id": dos.id,
            "alvo_canonico": dos.alvo_canonico,
            "modo_interno": dos.modo_interno,
            "risco_score": round(float(dos.risco_score or 0.0), 4),
            "criado_em": str(dos.criado_em or ""),
            "grafo": grafo.to_dict(),
            "mermaid": mermaid,
            "cves_offline": [c.to_dict() for c in cves],
        }


def _extrair_conjuntos_diff(dos: Any, cves: Sequence[Any]) -> Dict[str, Any]:
    portas: Dict[str, Dict[str, Any]] = {}
    rotas_web: Set[str] = set()
    endpoints_js: Set[str] = set()
    tokens_red: Set[str] = set()
    for ep in getattr(dos, "superficie_externa", ()) or ():
        chave_p = f"{str(getattr(ep, 'proto', 'tcp')).lower()}/{int(getattr(ep, 'porta', 0) or 0)}"
        portas[chave_p] = {
            "chave": chave_p,
            "servico": str(getattr(ep, "servico", "") or ""),
            "versao": str(getattr(ep, "versao", "") or ""),
            "banner": str(getattr(ep, "banner", "") or ""),
            "estado": str(getattr(ep, "estado_porta", "open") or "open"),
        }
        for rt in getattr(ep, "rotas_web_descobertas", ()) or ():
            rotas_web.add(f"{chave_p} {rt}")
        sw = getattr(ep, "superficie_web_resumo", None)
        if isinstance(sw, Mapping):
            fp = sw.get("fluxo_profundo")
            if isinstance(fp, Mapping):
                for ej in fp.get("endpoints_js") or ():
                    if isinstance(ej, Mapping):
                        endpoints_js.add(
                            f"{ej.get('metodo_inferido', 'GET')} {ej.get('rota', '')} ({ej.get('origem_pagina', '/')})"
                        )
                for sg in fp.get("segredos_redigidos") or ():
                    if isinstance(sg, Mapping):
                        tokens_red.add(
                            f"{sg.get('tipo', 'TOKEN')} {sg.get('chave_contexto', '')} "
                            f"[{sg.get('valor_redigido', '***')} sha:{sg.get('sha256_prefix', '')}]"
                        )
    cves_set = {
        f"{c.cve_id} | {c.produto} {c.versao_detectada} ({c.proto}/{c.porta}, CVSS {c.cvss_v3:.1f})"
        for c in cves
    }
    post = getattr(dos, "postura_interna", None)
    listeners: Set[str] = set()
    if post is not None:
        for sk in getattr(post, "sockets", ()) or ():
            listeners.add(
                f"{getattr(sk, 'proto', 'tcp')}/{getattr(sk, 'ip_bind', '')}:{getattr(sk, 'porta', 0)} ({getattr(sk, 'processo', '')})"
            )
    corr = getattr(dos, "correlacao", None)
    alertas = set(str(a) for a in (getattr(corr, "alertas_hardening", ()) or ())) if corr is not None else set()
    return {
        "portas": portas,
        "rotas_web": rotas_web,
        "endpoints_js": endpoints_js,
        "tokens_redigidos": tokens_red,
        "cves": cves_set,
        "listeners": listeners,
        "alertas": alertas,
    }


def calcular_diff_dossies_ro(db_path: str, id_a: str, id_b: str) -> Dict[str, Any]:
    """Compara deterministicamente dois dossiês (A = baseline, B = alvo) via `?mode=ro`."""
    with _sessao_sqlite_ro(db_path) as (conn, tabs):
        if "dossie_servidores_alvo" not in tabs:
            raise LookupError("Tabela 'dossie_servidores_alvo' ausente neste banco.")
        dos_a = _carregar_dossie_row_ro(conn, id_a)
        dos_b = _carregar_dossie_row_ro(conn, id_b)
        if dos_a is None:
            raise LookupError(f"Dossiê baseline '{id_a}' não encontrado.")
        if dos_b is None:
            raise LookupError(f"Dossiê comparado '{id_b}' não encontrado.")
        cves_a = BaseCVEOffline.correlacionar_dossie_somente_leitura(dos_a, conn_ro=conn)
        cves_b = BaseCVEOffline.correlacionar_dossie_somente_leitura(dos_b, conn_ro=conn)

    ca = _extrair_conjuntos_diff(dos_a, cves_a)
    cb = _extrair_conjuntos_diff(dos_b, cves_b)
    ch_a = set(ca["portas"].keys())
    ch_b = set(cb["portas"].keys())

    servicos_alterados: List[Dict[str, Any]] = []
    for ch in sorted(ch_a & ch_b):
        pa = ca["portas"][ch]
        pb = cb["portas"][ch]
        if (pa["servico"], pa["versao"], pa["banner"]) != (pb["servico"], pb["versao"], pb["banner"]):
            servicos_alterados.append({"porta": ch, "antes": pa, "depois": pb})

    return {
        "baseline": _resumo_dossie_lista(dos_a, total_cves=len(cves_a)),
        "comparado": _resumo_dossie_lista(dos_b, total_cves=len(cves_b)),
        "delta_risco_score": round(float(dos_b.risco_score or 0.0) - float(dos_a.risco_score or 0.0), 4),
        "portas_adicionadas": [cb["portas"][k] for k in sorted(ch_b - ch_a)],
        "portas_removidas": [ca["portas"][k] for k in sorted(ch_a - ch_b)],
        "portas_mantidas": sorted(ch_a & ch_b),
        "servicos_alterados": servicos_alterados,
        "rotas_web_adicionadas": sorted(cb["rotas_web"] - ca["rotas_web"]),
        "rotas_web_removidas": sorted(ca["rotas_web"] - cb["rotas_web"]),
        "endpoints_js_adicionados": sorted(cb["endpoints_js"] - ca["endpoints_js"]),
        "endpoints_js_removidos": sorted(ca["endpoints_js"] - cb["endpoints_js"]),
        "tokens_redigidos_adicionados": sorted(cb["tokens_redigidos"] - ca["tokens_redigidos"]),
        "tokens_redigidos_removidos": sorted(ca["tokens_redigidos"] - cb["tokens_redigidos"]),
        "cves_adicionadas": sorted(cb["cves"] - ca["cves"]),
        "cves_removidas": sorted(ca["cves"] - cb["cves"]),
        "listeners_adicionados": sorted(cb["listeners"] - ca["listeners"]),
        "listeners_removidos": sorted(ca["listeners"] - cb["listeners"]),
        "alertas_adicionados": sorted(cb["alertas"] - ca["alertas"]),
        "alertas_removidos": sorted(ca["alertas"] - cb["alertas"]),
    }


def exportar_dossie_para_obsidian_ro(
    db_path: str,
    ident: str,
    *,
    pasta_vault: Optional[str] = None,
) -> Dict[str, Any]:
    """Exporta dossiê lido em `?mode=ro` para `<Vault_HIVEMIND>/Servidores/`."""
    with _sessao_sqlite_ro(db_path) as (conn, tabs):
        if "dossie_servidores_alvo" not in tabs:
            raise LookupError("Tabela 'dossie_servidores_alvo' ausente neste banco.")
        dos = _carregar_dossie_row_ro(conn, ident)
        if dos is None:
            raise LookupError(f"Dossiê '{ident}' não encontrado.")
        cves = BaseCVEOffline.correlacionar_dossie_somente_leitura(dos, conn_ro=conn)

    destino = exportar_dossie_obsidian_md(
        dos,
        pasta_vault=pasta_vault,
        cves_offline=cves,
        incluir_grafo_mermaid=True,
    )
    return {
        "dossie_id": dos.id,
        "alvo_canonico": dos.alvo_canonico,
        "arquivo_exportado": str(destino),
        "vault_dir": str(resolver_diretorio_vault_hivemind(pasta_vault).resolve()),
        "cves_incluidas": len(cves),
    }


def obter_status_ml_detalhado_ro(db_path: str) -> Dict[str, Any]:
    """Retorna telemetria científica completa de Yuki, Nythral, Murphy, Saúde e Checkpoints (`?mode=ro`)."""
    with _sessao_sqlite_ro(db_path) as (conn, tabs):
        yuki_mem, yuki_info = _hidratar_yuki_ro(conn, tabs)
        nythral_mem, nythral_info = _hidratar_nythral_ro(conn, tabs)
        murphy_mem, murphy_info = _hidratar_murphy_ro(conn, tabs)
        saude = _auditar_saude_ro(yuki_mem, yuki_info, nythral_mem, nythral_info, murphy_mem, murphy_info)
        checkpoints = _ler_checkpoints_conn_ro(conn, tabs, limite=25)
    return {
        "yuki": yuki_info,
        "nythral": nythral_info,
        "murphy": murphy_info,
        "saude": saude,
        "checkpoints": checkpoints,
    }


def obter_status_labs_ro(db_path: str) -> Dict[str, Any]:
    """Retorna progresso de graduação e série histórica dos 4 Labs (`?mode=ro`)."""
    with _sessao_sqlite_ro(db_path) as (conn, tabs):
        return _ler_labs_conn_ro(conn, tabs)


def obter_cve_status_ro(db_path: str) -> Dict[str, Any]:
    with _sessao_sqlite_ro(db_path) as (conn, _):
        return BaseCVEOffline.obter_status_somente_leitura(conn)


def buscar_cves_ro(db_path: str, *, termo: str = "", versao: str = "") -> Dict[str, Any]:
    with _sessao_sqlite_ro(db_path) as (conn, _):
        return BaseCVEOffline.buscar_somente_leitura(termo=termo, versao=versao, conn_ro=conn)


def testar_banner_ro(db_path: str, texto: str, *, porta: int = 0, proto: str = "tcp") -> Dict[str, Any]:
    """Executa teste determinístico `< 1 ms` de banner contra `cve_catalogo_offline` (Regra 4)."""
    txt = str(texto or "").strip()
    if not txt:
        raise ValueError("Informe um banner, header ou string de versão para testar.")
    with _sessao_sqlite_ro(db_path) as (conn, _):
        catalogo = _carregar_catalogo_de_conexao_ro(conn)
    alias_map = _construir_mapa_aliases(catalogo)
    softwares = extrair_software_versoes_texto(
        txt,
        porta=max(0, int(porta)),
        proto=str(proto or "tcp").lower(),
        origem_evidencia="web_banner_tester",
        alias_map=alias_map,
    )
    matches = correlacionar_softwares_contra_catalogo(softwares, catalogo)
    return {
        "entrada": txt,
        "total_catalogo_avaliado": len(catalogo),
        "softwares_detectados": [s.to_dict() for s in softwares],
        "matches": [m.to_dict() for m in matches],
        "total_matches": len(matches),
        "regra_4_aviso": (
            "Nenhum match verificável na base CVE offline para esta entrada (Regra 4 — zero alucinação)."
            if not matches
            else ""
        ),
    }


def obter_arsenal_ro(db_path: str) -> Dict[str, Any]:
    """Lê `tool_registry`, `skill_registry` e `tool_learn_memory` em `?mode=ro`."""
    with _sessao_sqlite_ro(db_path) as (conn, tabs):
        tools: List[Dict[str, Any]] = []
        if "tool_registry" in tabs:
            rows_t = conn.execute(
                """
                SELECT nome, binario, caminho_resolvido, descricao, flags_descobertas_json,
                       prefixo_args_json, usos, sucessos, atualizado_em, aceita_alvo_posicional
                FROM tool_registry
                ORDER BY usos DESC, nome ASC
                """
            ).fetchall()
            for r in rows_t:
                usos = int(r[6] or 0)
                suc = int(r[7] or 0)
                tools.append(
                    {
                        "nome": str(r[0]),
                        "binario": str(r[1]),
                        "caminho_resolvido": str(r[2] or ""),
                        "descricao": str(r[3] or ""),
                        "flags_descobertas": _json_loads_seguro(r[4], []),
                        "prefixo_args": _json_loads_seguro(r[5], []),
                        "usos": usos,
                        "sucessos": suc,
                        "taxa_sucesso": round(float(suc) / float(usos), 4) if usos > 0 else 0.0,
                        "atualizado_em": str(r[8] or ""),
                        "aceita_alvo_posicional": bool(r[9]),
                    }
                )

        skills: List[Dict[str, Any]] = []
        if "skill_registry" in tabs:
            rows_s = conn.execute(
                """
                SELECT id, nome, categoria, descricao, confianca_media, usos, atualizado_em
                FROM skill_registry
                ORDER BY usos DESC, nome ASC
                """
            ).fetchall()
            for r in rows_s:
                skills.append(
                    {
                        "id": int(r[0]),
                        "nome": str(r[1]),
                        "categoria": str(r[2] or ""),
                        "descricao": str(r[3] or ""),
                        "confianca_media": round(float(r[4] or 0.0), 3),
                        "usos": int(r[5] or 0),
                        "atualizado_em": str(r[6] or ""),
                    }
                )

        memorias: List[Dict[str, Any]] = []
        if "tool_learn_memory" in tabs:
            rows_m = conn.execute(
                """
                SELECT id, nome_tool, causa_erro, stderr_resumo, reflexao_texto,
                       flags_banidas_json, flags_corrigidas_json, timestamp
                FROM tool_learn_memory
                ORDER BY id DESC
                LIMIT 40
                """
            ).fetchall()
            for r in rows_m:
                memorias.append(
                    {
                        "id": int(r[0]),
                        "nome_tool": str(r[1]),
                        "causa_erro": str(r[2] or ""),
                        "stderr_resumo": str(r[3] or "")[:240],
                        "reflexao_texto": str(r[4] or "")[:240],
                        "flags_banidas": _json_loads_seguro(r[5], []),
                        "flags_corrigidas": _json_loads_seguro(r[6], []),
                        "timestamp": str(r[7] or ""),
                    }
                )

    return {
        "total_tools": len(tools),
        "total_skills": len(skills),
        "tools": tools,
        "skills": skills,
        "tool_learn_memory": memorias,
    }


def obter_politicas_ro(db_path: str) -> Dict[str, Any]:
    with _sessao_sqlite_ro(db_path) as (conn, tabs):
        return _ler_politicas_conn_ro(conn, tabs)


def _classificar_categoria_evento_jsonl(tipo: str) -> str:
    t = str(tipo or "").lower()
    if "murphy" in t or "opsec" in t:
        return "MURPHY"
    if "ml" in t or "yuki" in t or "nythral" in t or "lab" in t:
        return "ML"
    if "llm" in t or "prompt" in t or "turno" in t:
        return "LLM"
    if "veto" in t or "quarentena" in t or "erro" in t:
        return "VETO"
    if "policy" in t or "politica" in t:
        return "POLICY"
    if "exec" in t or "comando" in t or "passo" in t or "spore" in t:
        return "EXEC"
    return "OUTROS"


def listar_sessoes_logs_ro(
    db_path: str,
    *,
    logs_dir: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Lista sessões em `Logs_Operacionais/` e eventos recentes de `policy_audit_log`."""
    pasta = Path(logs_dir) if logs_dir is not None else _diretorio_logs_padrao()
    sessoes = listar_sessoes_operacionais(pasta)
    auditoria: List[Dict[str, Any]] = []
    if os.path.isfile(db_path):
        with _sessao_sqlite_ro(db_path) as (conn, tabs):
            if "policy_audit_log" in tabs:
                rows = conn.execute(
                    "SELECT id, timestamp, acao, detalhe_json FROM policy_audit_log ORDER BY id DESC LIMIT 100"
                ).fetchall()
                for r in rows:
                    auditoria.append(
                        {
                            "id": int(r[0]),
                            "timestamp": str(r[1] or ""),
                            "acao": str(r[2] or ""),
                            "detalhe": sanitizar_estrutura_operacional(_json_loads_seguro(r[3], {})),
                        }
                    )
    return {
        "logs_dir": str(pasta.resolve()) if pasta.exists() else str(pasta),
        "total_sessoes": len(sessoes),
        "sessoes": sessoes[:60],
        "policy_audit_log": auditoria,
    }


def ler_sessao_jsonl_ro(
    nome_arquivo: str,
    *,
    logs_dir: Optional[Path | str] = None,
    categoria: str = "",
    busca: str = "",
    limite: int = 300,
) -> Dict[str, Any]:
    """Lê com segurança (anti-path-traversal) eventos JSONL de uma sessão operacional."""
    pasta = (Path(logs_dir) if logs_dir is not None else _diretorio_logs_padrao()).resolve()
    sel = str(nome_arquivo or "").strip()
    if ".." in sel or "/" in sel or "\\" in sel:
        raise ValueError(f"Nome de arquivo de log inválido: {nome_arquivo!r}")
    if sel.lower() in ("", "ultima", "latest"):
        sel = "ultima_sessao.jsonl"
    elif not sel.endswith(".jsonl"):
        sel = f"{Path(sel).stem}.jsonl"
    if not _RE_NOME_ARQUIVO_LOG.match(sel):
        raise ValueError(f"Nome de arquivo de log inválido: {nome_arquivo!r}")

    alvo = (pasta / sel).resolve()
    if alvo.parent != pasta:
        raise ValueError(f"Tentativa de travessia de diretório bloqueada: {nome_arquivo!r}")
    if not alvo.is_file():
        raise FileNotFoundError(f"Sessão JSONL não encontrada: {sel}")

    cat_f = str(categoria or "").strip().upper()
    busca_f = str(busca or "").strip().lower()
    lim = max(1, min(1000, int(limite)))

    eventos: List[Dict[str, Any]] = []
    contagem_cat: Dict[str, int] = {}
    with open(alvo, "r", encoding="utf-8", errors="replace") as fh:
        for idx, linha in enumerate(fh, start=1):
            s = linha.strip()
            if not s:
                continue
            try:
                raw_ev = json.loads(s)
            except json.JSONDecodeError:
                raw_ev = {"tipo": "linha_bruta", "dados": s[:500]}
            if not isinstance(raw_ev, dict):
                raw_ev = {"tipo": "registro", "dados": raw_ev}
            tipo = str(raw_ev.get("tipo") or raw_ev.get("evento") or "evento")
            cat = _classificar_categoria_evento_jsonl(tipo)
            contagem_cat[cat] = contagem_cat.get(cat, 0) + 1
            if cat_f and cat_f != "TODOS" and cat != cat_f:
                continue
            ev_san = sanitizar_estrutura_operacional(raw_ev)
            if busca_f:
                blob = json.dumps(ev_san, ensure_ascii=False).lower()
                if busca_f not in blob:
                    continue
            eventos.append(
                {
                    "linha": idx,
                    "categoria": cat,
                    "tipo": tipo,
                    "timestamp": str(ev_san.get("timestamp") or ev_san.get("ts") or ""),
                    "turno": ev_san.get("turno"),
                    "payload": ev_san,
                }
            )

    total_filtrado = len(eventos)
    if len(eventos) > lim:
        eventos = eventos[-lim:]

    return {
        "arquivo": alvo.name,
        "total_filtrado": total_filtrado,
        "exibidos": len(eventos),
        "por_categoria": contagem_cat,
        "eventos": eventos,
    }


# ======================================================================================
# OPERAÇÕES DE ESCRITA SERIALIZADAS WAL (Policy CRUD, CVE Import, ML Rollback/Calibração)
# ======================================================================================


def _regra_para_dict(regra: Any) -> Dict[str, Any]:
    return {
        "id": int(regra.id),
        "nome": str(regra.nome),
        "efeito": regra.efeito.value if hasattr(regra.efeito, "value") else str(regra.efeito),
        "prioridade": int(regra.prioridade),
        "escopo_alvos": list(regra.escopo_alvos),
        "portas": list(regra.portas),
        "ferramentas": list(regra.ferramentas),
        "rate_limit_por_min": int(regra.rate_limit_por_min),
        "timeout_max_s": float(regra.timeout_max_s),
        "ativa": bool(regra.ativa),
        "descricao": str(regra.descricao),
        "criado_em": str(regra.criado_em),
        "atualizado_em": str(regra.atualizado_em),
    }


def _config_para_dict(cfg: Any) -> Dict[str, Any]:
    return {
        "max_spores": int(cfg.max_spores),
        "capacidade_fila": int(cfg.capacidade_fila),
        "default_timeout_s": float(cfg.default_timeout_s),
        "rate_limit_global_por_min": int(cfg.rate_limit_global_por_min),
        "cb_limiar_falhas": int(cfg.cb_limiar_falhas),
        "cb_janela_reset_s": float(cfg.cb_janela_reset_s),
        "versao_politica": int(cfg.versao_politica),
        "web_max_rotas_crawl": int(cfg.web_max_rotas_crawl),
        "web_profundidade_crawl": int(cfg.web_profundidade_crawl),
    }


def _parse_lista_str_ou_csv(valor: Any, default: Tuple[str, ...]) -> Tuple[str, ...]:
    if valor is None:
        return default
    if isinstance(valor, str):
        itens = [x.strip() for x in valor.split(",") if x.strip()]
        return tuple(itens) if itens else default
    if isinstance(valor, (list, tuple)):
        itens = [str(x).strip() for x in valor if str(x).strip()]
        return tuple(itens) if itens else default
    raise ValueError("Formato inválido de lista de strings.")


def _parse_lista_portas(valor: Any) -> Tuple[int, ...]:
    if valor is None or valor == "":
        return ()
    if isinstance(valor, str):
        partes = [x.strip() for x in valor.split(",") if x.strip()]
        return tuple(int(p) for p in partes)
    if isinstance(valor, (list, tuple)):
        return tuple(int(p) for p in valor if str(p).strip() != "")
    raise ValueError("Formato inválido de lista de portas.")


def criar_regra_policy(db_path: str, payload: Mapping[str, Any]) -> Dict[str, Any]:
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        pe = PolicyEngine(gw)
        regra = pe.criar_regra(
            nome=str(payload.get("nome", "")).strip(),
            efeito=str(payload.get("efeito", "DENY")).strip().upper(),
            escopo_alvos=_parse_lista_str_ou_csv(payload.get("escopo_alvos"), ("*",)),
            portas=_parse_lista_portas(payload.get("portas")),
            ferramentas=_parse_lista_str_ou_csv(payload.get("ferramentas"), ("*",)),
            prioridade=int(payload.get("prioridade", 100)),
            rate_limit_por_min=int(payload.get("rate_limit_por_min", 0)),
            timeout_max_s=float(payload.get("timeout_max_s", 0.0)),
            ativa=bool(payload.get("ativa", True)),
            descricao=str(payload.get("descricao", "") or ""),
        )
        return _regra_para_dict(regra)
    finally:
        gw.fechar()


def editar_regra_policy(db_path: str, identificador: str, payload: Mapping[str, Any]) -> Dict[str, Any]:
    campos: Dict[str, Any] = {}
    if "nome" in payload:
        campos["nome"] = str(payload["nome"]).strip()
    if "efeito" in payload:
        campos["efeito"] = str(payload["efeito"]).strip().upper()
    if "prioridade" in payload:
        campos["prioridade"] = int(payload["prioridade"])
    if "escopo_alvos" in payload:
        campos["escopo_alvos"] = _parse_lista_str_ou_csv(payload["escopo_alvos"], ("*",))
    if "portas" in payload:
        campos["portas"] = _parse_lista_portas(payload["portas"])
    if "ferramentas" in payload:
        campos["ferramentas"] = _parse_lista_str_ou_csv(payload["ferramentas"], ("*",))
    if "rate_limit_por_min" in payload:
        campos["rate_limit_por_min"] = int(payload["rate_limit_por_min"])
    if "timeout_max_s" in payload:
        campos["timeout_max_s"] = float(payload["timeout_max_s"])
    if "ativa" in payload:
        campos["ativa"] = bool(payload["ativa"])
    if "descricao" in payload:
        campos["descricao"] = str(payload["descricao"] or "")

    gw = GerenciadorSQLiteWAL(db_path)
    try:
        pe = PolicyEngine(gw)
        regra = pe.editar_regra(identificador, **campos)
        return _regra_para_dict(regra)
    finally:
        gw.fechar()


def remover_regra_policy(db_path: str, identificador: str) -> Dict[str, Any]:
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        pe = PolicyEngine(gw)
        removida = pe.remover_regra(identificador)
        if not removida:
            raise LookupError(f"Regra '{identificador}' não encontrada.")
        return {"removida": True, "identificador": str(identificador)}
    finally:
        gw.fechar()


def limpar_regras_policy(db_path: str) -> Dict[str, Any]:
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        pe = PolicyEngine(gw)
        total = pe.limpar_todas_regras()
        return {"removidas": int(total)}
    finally:
        gw.fechar()


def atualizar_config_colonia_policy(db_path: str, payload: Mapping[str, Any]) -> Dict[str, Any]:
    chaves_int = {
        "max_spores",
        "capacidade_fila",
        "rate_limit_global_por_min",
        "cb_limiar_falhas",
        "web_max_rotas_crawl",
        "web_profundidade_crawl",
    }
    chaves_flt = {"default_timeout_s", "cb_janela_reset_s"}
    campos: Dict[str, Any] = {}
    for k, v in payload.items():
        if k in chaves_int:
            campos[k] = int(v)
        elif k in chaves_flt:
            campos[k] = float(v)
    if not campos:
        raise ValueError("Informe ao menos um parâmetro válido de configuração da colônia.")
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        pe = PolicyEngine(gw)
        cfg = pe.atualizar_config_colonia(**campos)
        return _config_para_dict(cfg)
    finally:
        gw.fechar()


def importar_cves_payload(
    db_path: str,
    payload: Any,
    *,
    nome_origem: str = "upload_local.json",
) -> Dict[str, Any]:
    nome_limpo = re.sub(r"[^A-Za-z0-9._-]+", "_", str(nome_origem or "upload_local.json"))[:80] or "upload_local.json"
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        base = BaseCVEOffline(db_gateway=gw)
        return base.importar_payload_dict(
            payload,
            fonte=f"import_local:{nome_limpo}",
            origem_rotulo=nome_limpo,
        )
    finally:
        gw.fechar()


def restaurar_checkpoint_triade(db_path: str, checkpoint_id: Optional[int] = None) -> Dict[str, Any]:
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        yuki_ml = MotorMLTaticasYuki(db_gateway=gw)
        nyth_ml = MotorMLFerramentasNythral(db_gateway=gw)
        murphy_ml = MotorMLOpsecMurphy(db_gateway=gw)
        mgr = GerenciadorCheckpointsTriadeML(gw)
        return mgr.restaurar_checkpoint(
            yuki_ml,
            nyth_ml,
            murphy_ml=murphy_ml,
            checkpoint_id=int(checkpoint_id) if checkpoint_id is not None else None,
        )
    finally:
        gw.fechar()


def obter_status_hmas_ro(
    db_path: str,
    *,
    cortex_db_path: Optional[str | Path] = None,
    vigilia_estado_path: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """
    Lê estado vivo da arquitetura HMAS em modo estritamente `?mode=ro`:
    - Camadas CoALA (`hivemind_cortex.db`: semântica, episódica, skills Voyager, biblioteca);
    - Sinais ativos de Estigmergia ambiental (excluindo `meta_decisao`);
    - Linhagens evolutivas de `genoma_linhagens` (Wilson LB e Wilson UB);
    - Snapshot passivo da `SentinelaVigilia` (`Artefatos_Lab/vigilia_estado.json`).
    """
    if cortex_db_path is not None and str(cortex_db_path).strip():
        cand_cortex = Path(os.path.abspath(os.path.expanduser(str(cortex_db_path))))
    else:
        base_dir = Path(os.path.abspath(os.path.expanduser(str(db_path)))).parent
        cand_cortex = base_dir / "hivemind_cortex.db"
        if not cand_cortex.is_file():
            raiz_c = Path(__file__).resolve().parent.parent / "hivemind_cortex.db"
            if raiz_c.is_file():
                cand_cortex = raiz_c

    contagens: Dict[str, int] = {
        "memoria_semantica": 0,
        "memoria_episodica": 0,
        "memoria_skills_voyager": 0,
        "skills_verificadas_em_campo": 0,
        "skills_candidatas_ou_legadas": 0,
        "estigmergia_sinais": 0,
        "biblioteca_documentos": 0,
        "biblioteca_fontes": 0,
        "biblioteca_chunks": 0,
        "linhagens_genoma_spores": 0,
        "genoma_linhagens": 0,
    }
    skills_top: List[Dict[str, Any]] = []
    sinais_ativos: List[Dict[str, Any]] = []
    linhagens_top: List[Dict[str, Any]] = []
    cortex_disponivel = False
    journal_mode = ""

    try:
        from Core.memoria_coletiva import (
            calcular_wilson_lower_bound,
            calcular_wilson_upper_bound,
        )
    except ImportError:
        from memoria_coletiva import (  # type: ignore
            calcular_wilson_lower_bound,
            calcular_wilson_upper_bound,
        )

    if cand_cortex.is_file():
        conn_c: Optional[sqlite3.Connection] = None
        try:
            uri_c = cand_cortex.as_uri() + "?mode=ro"
            conn_c = sqlite3.connect(uri_c, uri=True, timeout=5.0, isolation_level=None, check_same_thread=False)
            cortex_disponivel = True
            row_jm = conn_c.execute("PRAGMA journal_mode").fetchone()
            journal_mode = str(row_jm[0]).lower() if row_jm else ""
            tabs_c = {
                str(r[0])
                for r in conn_c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            for tab_nm in (
                "memoria_semantica",
                "memoria_episodica",
                "memoria_skills_voyager",
                "estigmergia_sinais",
                "biblioteca_documentos",
                "biblioteca_chunks",
                "linhagens_genoma_spores",
            ):
                if tab_nm in tabs_c:
                    cnt_r = conn_c.execute(f"SELECT COUNT(*) FROM {tab_nm}").fetchone()
                    contagens[tab_nm] = int(cnt_r[0] or 0) if cnt_r else 0
            # Aliases retrocompatíveis para consumidores anteriores
            contagens["biblioteca_fontes"] = contagens["biblioteca_documentos"]
            contagens["genoma_linhagens"] = contagens["linhagens_genoma_spores"]

            if "memoria_skills_voyager" in tabs_c:
                cols_sk = {
                    str(r[1])
                    for r in conn_c.execute("PRAGMA table_info(memoria_skills_voyager)").fetchall()
                }
                tem_sha_col = "evidencia_verificacao_sha256" in cols_sk
                sql_sk = (
                    "SELECT skill_id, nome, dominio, verificada_em_campo, "
                    + ("evidencia_verificacao_sha256, " if tem_sha_col else "'', ")
                    + "usos, sucessos FROM memoria_skills_voyager"
                )
                skills_candidatas: List[Dict[str, Any]] = []
                n_verif_campo = 0
                n_cand_leg = 0
                for r in conn_c.execute(sql_sk).fetchall():
                    ver_b = bool(int(r[3] or 0))
                    sha_sk = str(r[4] or "").strip()
                    usos_sk = int(r[5] or 0)
                    suc_sk = int(r[6] or 0)
                    if ver_b:
                        n_verif_campo += 1
                    else:
                        n_cand_leg += 1
                    w_lb = round(float(calcular_wilson_lower_bound(suc_sk, usos_sk)), 4)
                    skills_candidatas.append(
                        {
                            "skill_id": str(r[0] or ""),
                            "nome": str(r[1] or ""),
                            "dominio": str(r[2] or ""),
                            "verificada_em_campo": ver_b,
                            "evidencia_verificacao_sha256": sha_sk[:16] if sha_sk else "",
                            "usos": usos_sk,
                            "sucessos": suc_sk,
                            "wilson_lower_bound": w_lb,
                        }
                    )
                contagens["skills_verificadas_em_campo"] = n_verif_campo
                contagens["skills_candidatas_ou_legadas"] = n_cand_leg
                skills_candidatas.sort(
                    key=lambda item: (
                        1 if item["verificada_em_campo"] else 0,
                        float(item["wilson_lower_bound"]),
                        int(item["sucessos"]),
                    ),
                    reverse=True,
                )
                skills_top = skills_candidatas[:8]

            if "estigmergia_sinais" in tabs_c:
                cols_st = {
                    str(r[1])
                    for r in conn_c.execute("PRAGMA table_info(estigmergia_sinais)").fetchall()
                }
                col_int = "intensidade" if "intensidade" in cols_st else "intensidade_base"
                col_evap = "taxa_evaporacao_h" if "taxa_evaporacao_h" in cols_st else "0.0"
                col_ord = "atualizado_em" if "atualizado_em" in cols_st else "criado_em"
                for r in conn_c.execute(
                    f"""
                    SELECT escopo, categoria, chave, emissor, {col_int}, {col_evap}, {col_ord}
                    FROM estigmergia_sinais
                    WHERE categoria != 'meta_decisao' AND chave NOT LIKE 'deliberacao:%'
                    ORDER BY {col_ord} DESC
                    LIMIT 12
                    """
                ).fetchall():
                    int_v = round(float(r[4] or 0.0), 3)
                    ts_v = str(r[6] or "")
                    sinais_ativos.append(
                        {
                            "escopo": str(r[0] or ""),
                            "categoria": str(r[1] or ""),
                            "chave": str(r[2] or ""),
                            "emissor": str(r[3] or ""),
                            "intensidade": int_v,
                            "intensidade_base": int_v,
                            "taxa_evaporacao_h": round(float(r[5] or 0.0), 3),
                            "atualizado_em": ts_v,
                            "criado_em": ts_v,
                        }
                    )

            if "linhagens_genoma_spores" in tabs_c:
                cols_g = {
                    str(r[1])
                    for r in conn_c.execute("PRAGMA table_info(linhagens_genoma_spores)").fetchall()
                }
                if {"linhagem_id", "dominio_nicho", "geracao", "usos_linhagem", "fitness_wilson"}.issubset(cols_g):
                    where_at = "WHERE ativa = 1" if "ativa" in cols_g else ""
                    col_ruido = "ruido_medio" if "ruido_medio" in cols_g else "0.0"
                    col_gjson = "genoma_json" if "genoma_json" in cols_g else "'{}'"
                    for r in conn_c.execute(
                        f"""
                        SELECT linhagem_id, dominio_nicho, geracao, usos_linhagem, sucessos_epistemicos,
                               fitness_wilson, {col_ruido}, {col_gjson}
                        FROM linhagens_genoma_spores
                        {where_at}
                        ORDER BY fitness_wilson DESC, geracao DESC
                        LIMIT 10
                        """
                    ).fetchall():
                        usos_g = int(r[3] or 0)
                        suc_g = int(r[4] or 0)
                        ruido_g = float(r[6] or 0.0)
                        g_obj = _json_loads_seguro(r[7], {})
                        ferrs_g = g_obj.get("ferramentas_habilitadas", []) if isinstance(g_obj, dict) else []
                        perfil_g = str(g_obj.get("perfil_opsec") or "NORMAL") if isinstance(g_obj, dict) else "NORMAL"
                        w_ub = float(calcular_wilson_upper_bound(suc_g, usos_g))
                        score_ucb = round(max(0.0, min(1.0, w_ub - 0.15 * ruido_g)), 4)
                        dom_nicho = str(r[1] or "")
                        linhagens_top.append(
                            {
                                "linhagem_id": str(r[0] or ""),
                                "dominio_nicho": dom_nicho,
                                "nicho": dom_nicho,
                                "geracao": int(r[2] or 1),
                                "usos_linhagem": usos_g,
                                "sucessos_epistemicos": suc_g,
                                "fitness_wilson": round(float(r[5] or 0.0), 4),
                                "ruido_medio": round(ruido_g, 4),
                                "score_selecao_ucb_wilson": score_ucb,
                                "perfil_opsec": perfil_g,
                                "ferramentas_habilitadas": list(ferrs_g)[:8],
                            }
                        )
        except sqlite3.Error as exc_c:
            logger.debug("[WEB-HMAS] Leitura ?mode=ro de hivemind_cortex.db degradada: %s", exc_c)
        finally:
            if conn_c is not None:
                conn_c.close()

    vigilia_snap: Dict[str, Any] = {
        "ativa": False,
        "daemon_ativo": False,
        "atualizado_em": "",
        "total_portas_escuta": 0,
        "total_containers": 0,
        "portas_escuta": [],
        "containers": [],
    }
    try:
        vg = ler_estado_vigilia_readonly(estado_path=vigilia_estado_path)
        if isinstance(vg, Mapping):
            snap_disp = bool(vg.get("snapshot_disponivel", vg.get("disponivel", False)))
            portas_esc = list(vg.get("portas_escuta") or vg.get("ecossistemas_loopback") or ())[:12]
            conts = list(vg.get("containers") or ())[:8]
            vigilia_snap = {
                "ativa": snap_disp,
                "daemon_ativo": bool(vg.get("daemon_ativo", False)),
                "atualizado_em": str(vg.get("atualizado_em") or ""),
                "total_portas_escuta": int(vg.get("portas_listen_qtd") or len(portas_esc)),
                "total_containers": int(vg.get("containers_ativos") or len(conts)),
                "portas_escuta": portas_esc,
                "containers": conts,
            }
    except Exception as exc_vg:
        logger.debug("[WEB-HMAS] Snapshot passivo da SentinelaVigilia indisponível: %s", exc_vg)

    return {
        "ok": True,
        "modo_leitura": "ro",
        "cortex_db_path": str(cand_cortex),
        "cortex_disponivel": cortex_disponivel,
        "journal_mode": journal_mode,
        "contagens_coala": contagens,
        "skills_voyager_top": skills_top,
        "sinais_estigmergia": sinais_ativos,
        "total_linhagens_genoma": contagens["linhagens_genoma_spores"],
        "linhagens_genoma_top": linhagens_top,
        "vigilia": vigilia_snap,
    }


def executar_calibracao_murphy_loopback(
    db_path: str,
    *,
    alvo_sinais: int = 20,
    max_ciclos: int = 25,
    callback_ciclo: Optional[Any] = None,
) -> Dict[str, Any]:
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        return calibrar_murphy_em_loopback(
            gw,
            alvo_sinais=max(1, min(60, int(alvo_sinais))),
            max_ciclos=max(1, min(60, int(max_ciclos))),
            portas_dinamicas=True,
            callback_ciclo=callback_ciclo,
        )
    finally:
        gw.fechar()


__all__ = [
    "atualizar_config_colonia_policy",
    "buscar_cves_ro",
    "calcular_diff_dossies_ro",
    "criar_regra_policy",
    "editar_regra_policy",
    "executar_calibracao_murphy_loopback",
    "exportar_dossie_para_obsidian_ro",
    "importar_cves_payload",
    "ler_sessao_jsonl_ro",
    "limpar_regras_policy",
    "listar_dossies_ro",
    "listar_sessoes_logs_ro",
    "obter_arsenal_ro",
    "obter_cve_status_ro",
    "obter_dossie_completo_ro",
    "obter_grafo_dossie_ro",
    "obter_overview_ro",
    "obter_politicas_ro",
    "obter_status_hmas_ro",
    "obter_status_labs_ro",
    "obter_status_ml_detalhado_ro",
    "remover_regra_policy",
    "resolver_caminho_db_padrao",
    "restaurar_checkpoint_triade",
    "testar_banner_ro",
    "_row_para_dossie_servidor",
]
