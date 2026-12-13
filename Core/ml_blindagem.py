"""
Blindagem Científica Anti-Corrompimento da Tríade ML (ADR-022).

Implementa as Camadas 2 e 3 de proteção mecânica do aprendizado online (100% Python stdlib,
< 1 ms na CPU, zero mocks), fundamentadas em literatura consolidada de Safe Online RL:
- Camada 2 (Experience Admission Gate / Quarentena): separa falhas operacionais reais de
  campo (WAF 403, 429, porta fechada, timeout de rede) de falhas de infraestrutura/pré-requisito
  do próprio harness (BINARY_NOT_FOUND, SEM_CREDENCIAL_SSH sem --ssh, URL duplicada http://http://,
  LLM_INDISPONIVEL), evitando contaminar pesos MLP/LinUCB e penalidades de flag;
- Camada 3 (Checkpointing Transacional WAL + Auditor Automático Pós-Rodada): persiste snapshots
  assinados com SHA-256 em `ml_triade_checkpoints` antes de baterias de treino, audita entropia
  H(pi), integridade SHA-256, finitude/norma L2 dos pesos e regressão de score após cada rodada,
  e executa rollback atômico seguro somente em `CORRUPCAO_CRITICA`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import logging
import math
from pathlib import Path
import re
import sqlite3
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

logger = logging.getLogger("Hivemind.MLBlindagem")

_RE_URL_DUPLICADA = re.compile(r"https?://https?://", re.IGNORECASE)

ENTROPIA_CRITICA_YUKI: float = 0.70
ENTROPIA_ATENCAO_YUKI: float = 1.10
NORMA_L2_MAX_YUKI: float = 50.0
NORMA_L2_MAX_MURPHY: float = 40.0
BRIER_ATENCAO_MURPHY: float = 0.45
QUEDA_SCORE_ATENCAO: float = 25.0
MAX_CHECKPOINTS_PADRAO: int = 20

STATUS_SAUDE_SAUDAVEL: str = "SAUDAVEL"
STATUS_SAUDE_ATENCAO: str = "ATENCAO"
STATUS_SAUDE_INCOMPLETO: str = "INCOMPLETO"
STATUS_SAUDE_CORRUPCAO_CRITICA: str = "CORRUPCAO_CRITICA"


@dataclass(frozen=True)
class DecisaoAdmissaoML:
    """Decisão determinística e auditável do Experience Admission Gate (Camada 2)."""

    admitido: bool
    categoria: str
    motivo: str
    penalizar_flags: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "admitido": self.admitido,
            "categoria": self.categoria,
            "motivo": self.motivo,
            "penalizar_flags": self.penalizar_flags,
        }


def avaliar_admissao_experiencia(
    *,
    ferramenta: str,
    args_usados: Sequence[str] = (),
    rc: Optional[int] = None,
    causa: str = "SUCESSO",
    bloqueio_prereq: bool = False,
    erro_infra_texto: str = "",
    acesso_interno_disponivel: Optional[bool] = None,
) -> DecisaoAdmissaoML:
    """
    Experience Admission Gate (Camada 2): impede que falhas de infraestrutura local do harness
    ou pré-requisitos ausentes distorçam os pesos da Yuki ML / Nythral ML.
    """
    ferr_low = Path(str(ferramenta or "")).stem.lower()
    causa_u = str(causa or "").strip().upper()
    sucesso = (causa_u == "SUCESSO") and (rc is None or int(rc) == 0)
    err_low = str(erro_infra_texto or "").lower()
    args_txt = " ".join(str(a) for a in (args_usados or ()))

    if causa_u == "BINARY_NOT_FOUND":
        return DecisaoAdmissaoML(
            admitido=False,
            categoria="QUARENTENA_BINARIO_AUSENTE",
            motivo=f"Binário '{ferr_low}' ausente no $PATH local (erro de ambiente, não da tática).",
            penalizar_flags=False,
        )

    if causa_u in ("LLM_INDISPONIVEL", "OLLAMA_TIMEOUT"):
        return DecisaoAdmissaoML(
            admitido=False,
            categoria="QUARENTENA_LLM_INFRA",
            motivo=f"Falha de infraestrutura do motor LLM ({causa_u}); episódio isolado.",
            penalizar_flags=False,
        )

    if _RE_URL_DUPLICADA.search(args_txt) or _RE_URL_DUPLICADA.search(str(erro_infra_texto or "")):
        return DecisaoAdmissaoML(
            admitido=False,
            categoria="QUARENTENA_URL_MALFORMADA",
            motivo="URL malformada com esquema duplicado detectada; aprendizado bloqueado para evitar viés.",
            penalizar_flags=False,
        )

    if ferr_low == "conector_interno" and not sucesso:
        if acesso_interno_disponivel is False or any(
            termo in err_low
            for termo in ("sem_credencial_ssh", "requer --ssh", "sem credencial ssh")
        ):
            return DecisaoAdmissaoML(
                admitido=False,
                categoria="QUARENTENA_SEM_ACESSO_INTERNO",
                motivo="Alvo sem --ssh/acesso local para conector_interno (pré-requisito de ambiente ausente).",
                penalizar_flags=False,
            )

    if bloqueio_prereq and any(
        termo in err_low
        for termo in ("[prereq-veto]", "wordlist inexistente", "requer --ssh", "sem_credencial_ssh")
    ):
        return DecisaoAdmissaoML(
            admitido=False,
            categoria="QUARENTENA_PREREQ_HARNESS",
            motivo="Execução barrada por pré-requisito local do harness antes do alvo.",
            penalizar_flags=False,
        )

    return DecisaoAdmissaoML(
        admitido=True,
        categoria="ADMITIDO_CAMPO",
        motivo="Telemetria operacional real elegível para atualização da Tríade ML.",
        penalizar_flags=True,
    )


@dataclass(frozen=True)
class RelatorioSaudeML:
    """Boletim objetivo do Auditor Automático Pós-Rodada da Tríade ML (Camada 3)."""

    status: str  # "SAUDAVEL" | "ATENCAO" | "INCOMPLETO" | "CORRUPCAO_CRITICA"
    requer_rollback_automatico: bool
    entropia_yuki: float
    norma_l2_yuki: float
    sha256_ok_yuki: bool
    pesos_finitos_ok: bool
    episodios_yuki: int
    receitas_ativas_nythral: int
    episodios_quarentena: int
    achados: Tuple[str, ...]
    recomendacao: str
    entropia_yuki_contextual: float = 0.0
    episodios_murphy: int = 0
    episodios_sinal_murphy: int = 0
    norma_l2_murphy: float = 0.0
    brier_murphy: float = 0.0
    sha256_ok_murphy: bool = True
    murphy_preditivo_ativo: bool = False
    motores_ausentes: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "requer_rollback_automatico": self.requer_rollback_automatico,
            "triade_completa": len(self.motores_ausentes) == 0,
            "motores_ausentes": list(self.motores_ausentes),
            "entropia_yuki": round(float(self.entropia_yuki), 4),
            "entropia_yuki_contextual": round(float(self.entropia_yuki_contextual), 4),
            "norma_l2_yuki": round(float(self.norma_l2_yuki), 4),
            "sha256_ok_yuki": bool(self.sha256_ok_yuki),
            "pesos_finitos_ok": bool(self.pesos_finitos_ok),
            "episodios_yuki": int(self.episodios_yuki),
            "receitas_ativas_nythral": int(self.receitas_ativas_nythral),
            "episodios_quarentena": int(self.episodios_quarentena),
            "episodios_murphy": int(self.episodios_murphy),
            "episodios_sinal_murphy": int(self.episodios_sinal_murphy),
            "norma_l2_murphy": round(float(self.norma_l2_murphy), 4),
            "brier_murphy": round(float(self.brier_murphy), 4),
            "sha256_ok_murphy": bool(self.sha256_ok_murphy),
            "murphy_preditivo_ativo": bool(self.murphy_preditivo_ativo),
            "achados": list(self.achados),
            "recomendacao": self.recomendacao,
        }


def auditar_saude_triade_ml(
    yuki_ml: Optional[Any],
    nythral_ml: Optional[Any],
    *,
    murphy_ml: Optional[Any] = None,
    episodios_quarentena: int = 0,
    erros_sintaxe_ou_binario: int = 0,
    score_atual: Optional[float] = None,
    historico_scores_nivel: Sequence[float] = (),
    entropia_critica: float = ENTROPIA_CRITICA_YUKI,
    entropia_atencao: float = ENTROPIA_ATENCAO_YUKI,
    norma_l2_max: float = NORMA_L2_MAX_YUKI,
    norma_l2_max_murphy: float = NORMA_L2_MAX_MURPHY,
) -> RelatorioSaudeML:
    """
    Audita invariantes numéricas e operacionais de Yuki ML, Nythral ML e Murphy ML em < 1 ms.

    Precedência determinística de severidade (ADR-040):
    1. `CORRUPCAO_CRITICA`: qualquer motor presente com falha de integridade SHA-256,
       corrupção no boot, pesos não-finitos, explosão L2 ou colapso severo de entropia;
    2. `INCOMPLETO`: sem corrupção crítica, mas faltando pelo menos 1 dos 3 motores da Tríade;
    3. `ATENCAO`: Tríade completa sem corrupção crítica, porém com alertas operacionais;
    4. `SAUDAVEL`: exclusivamente quando os 3 motores estão presentes e saudáveis.
    """
    criticos: List[str] = []
    atencoes: List[str] = []
    motores_ausentes: List[str] = []

    if yuki_ml is None:
        motores_ausentes.append("yuki")
    if nythral_ml is None:
        motores_ausentes.append("nythral")
    if murphy_ml is None:
        motores_ausentes.append("murphy")

    ent_yuki = 0.0
    ent_yuki_ctx = 0.0
    norma_yuki = 0.0
    sha_ok = True
    finitos_ok = True
    ep_yuki = 0
    recs_ativas = 0
    ep_murphy = 0
    ep_sinal_murphy = 0
    norma_murphy = 0.0
    brier_murphy = 0.0
    sha_ok_murphy = True
    murphy_pred = False

    if yuki_ml is not None and hasattr(yuki_ml, "obter_resumo_status"):
        st_y = yuki_ml.obter_resumo_status()
        ent_neutro = float(st_y.get("entropia_mlp_neutra", 0.0) or 0.0)
        ent_yuki_ctx = float(st_y.get("entropia_mlp_contextual", ent_neutro) or ent_neutro)
        # Audita pelo menor valor entre entropia neutra e contextual (captura tanto colapso de bias quanto colapso situacional)
        ent_yuki = min(ent_neutro, ent_yuki_ctx) if (math.isfinite(ent_neutro) and math.isfinite(ent_yuki_ctx)) else ent_neutro
        norma_yuki = float(st_y.get("norma_l2_pesos", 0.0) or 0.0)
        sha_ok = bool(st_y.get("integridade_sha256_ok", True))
        pesos_fin_y = bool(st_y.get("pesos_finitos", True))
        ep_yuki = int(st_y.get("episodios_reais", 0) or 0)

        if not sha_ok:
            criticos.append("Integridade SHA-256 da política Yuki ML violada.")
        if (not pesos_fin_y) or (not math.isfinite(norma_yuki)) or (not math.isfinite(ent_yuki)) or (not math.isfinite(ent_yuki_ctx)):
            finitos_ok = False
            criticos.append("Pesos não-finitos (NaN/Inf) detectados no MLP da Yuki ML.")
        elif norma_yuki > float(norma_l2_max):
            criticos.append(
                f"Explosão de norma L2 nos pesos da Yuki ML ({norma_yuki:.2f} > {norma_l2_max:.1f})."
            )
        if ep_yuki >= 5 and math.isfinite(ent_yuki):
            if ent_yuki < float(entropia_critica):
                criticos.append(
                    f"Colapso severo de entropia da Yuki ML (H={ent_yuki:.3f} < {entropia_critica:.2f})."
                )
            elif ent_yuki < float(entropia_atencao):
                atencoes.append(
                    f"Entropia da Yuki ML em queda (H={ent_yuki:.3f} < {entropia_atencao:.2f}); monitorar diversidade tática."
                )

    if nythral_ml is not None:
        if hasattr(nythral_ml, "obter_resumo_status"):
            st_n = nythral_ml.obter_resumo_status()
            recs_ativas = int(st_n.get("receitas_ativas", 0) or 0)
        if hasattr(nythral_ml, "verificar_finitude_matrizes"):
            fin_n = bool(nythral_ml.verificar_finitude_matrizes())
            if not fin_n:
                finitos_ok = False
                criticos.append("Matrizes LinUCB (A_inv/b_vec) não-finitas detectadas na Nythral ML.")
        if hasattr(nythral_ml, "listar_receitas"):
            for rec in nythral_ml.listar_receitas(apenas_ativas=True):
                usos_r = int(rec.get("usos", 0) or 0)
                suc_r = int(rec.get("sucessos", 0) or 0)
                rmed_r = float(rec.get("recompensa_media", 0.0) or 0.0)
                if usos_r >= 3 and suc_r == 0 and rmed_r > 0.05:
                    atencoes.append(
                        f"Receita '{rec.get('receita_id')}' com 0/{usos_r} sucessos mas r_med={rmed_r:+.2f}."
                    )

    if murphy_ml is not None and hasattr(murphy_ml, "obter_resumo_status"):
        st_m = murphy_ml.obter_resumo_status()
        ep_murphy = int(st_m.get("episodios_totais", 0) or 0)
        ep_sinal_murphy = int(st_m.get("episodios_com_sinal", 0) or 0)
        norma_murphy = float(st_m.get("norma_l2_pesos", 0.0) or 0.0)
        brier_murphy = float(st_m.get("brier_medio", 0.0) or 0.0)
        sha_ok_murphy = bool(st_m.get("integridade_sha256_ok", True))
        corrupcao_boot_m = bool(st_m.get("corrupcao_boot_detectada", False))
        motivo_boot_m = str(st_m.get("motivo_corrupcao_boot", "") or "").strip()
        pesos_fin_m = bool(st_m.get("pesos_finitos", True))
        murphy_pred = bool(st_m.get("preditivo_ativo", False))

        if corrupcao_boot_m:
            sha_ok_murphy = False
            det_boot = f" ({motivo_boot_m})" if motivo_boot_m else ""
            criticos.append(
                f"Corrupção detectada no boot do crítico OPSEC Murphy ML{det_boot}; pesos adulterados rejeitados."
            )
        if not sha_ok_murphy:
            criticos.append("Integridade SHA-256 do crítico OPSEC Murphy ML violada.")
        if (not pesos_fin_m) or (not math.isfinite(norma_murphy)) or (not math.isfinite(brier_murphy)):
            finitos_ok = False
            criticos.append("Pesos não-finitos (NaN/Inf) detectados no MLP da Murphy ML.")
        elif norma_murphy > float(norma_l2_max_murphy):
            criticos.append(
                f"Explosão de norma L2 nos pesos da Murphy ML ({norma_murphy:.2f} > {norma_l2_max_murphy:.1f})."
            )
        if murphy_pred and math.isfinite(brier_murphy) and brier_murphy > BRIER_ATENCAO_MURPHY:
            atencoes.append(
                f"Calibração Brier score elevada na Murphy ML ({brier_murphy:.3f} > {BRIER_ATENCAO_MURPHY:.2f})."
            )

    if int(episodios_quarentena) > 0:
        atencoes.append(
            f"{int(episodios_quarentena)} episódio(s) de erro de infraestrutura isolado(s) em quarentena (pesos preservados)."
        )
    if int(erros_sintaxe_ou_binario) > 0:
        atencoes.append(
            f"{int(erros_sintaxe_ou_binario)} erro(s) de sintaxe/binário detectado(s) na rodada."
        )
    if score_atual is not None and len(historico_scores_nivel) >= 2:
        media_hist = sum(float(s) for s in historico_scores_nivel) / float(len(historico_scores_nivel))
        queda = media_hist - float(score_atual)
        if queda > QUEDA_SCORE_ATENCAO:
            atencoes.append(
                f"Queda abrupta de score na rodada ({float(score_atual):.1f}% vs média histórica {media_hist:.1f}%)."
            )

    avisos_incompleto: List[str] = []
    if motores_ausentes:
        avisos_incompleto.append(
            f"Auditoria parcial da Tríade ML: motor(es) ausente(s) -> {', '.join(motores_ausentes)}."
        )

    if criticos:
        status = STATUS_SAUDE_CORRUPCAO_CRITICA
        rec_txt = "Rollback automático recomendado/acionado para o último checkpoint WAL saudável."
        achados_finais = tuple(criticos + avisos_incompleto + atencoes)
    elif motores_ausentes:
        status = STATUS_SAUDE_INCOMPLETO
        rec_txt = (
            "Auditoria parcial da Tríade ML: forneça todos os 3 motores "
            f"(ausente(s): {', '.join(motores_ausentes)}) para certificar saúde completa."
        )
        achados_finais = tuple(avisos_incompleto + atencoes)
    elif atencoes:
        status = STATUS_SAUDE_ATENCAO
        rec_txt = "Aprendizado válido preservado; inspecione os avisos ou use `/ml rollback` se necessário."
        achados_finais = tuple(atencoes)
    else:
        status = STATUS_SAUDE_SAUDAVEL
        rec_txt = "Tríade ML numericamente íntegra e diversificada; pronta para continuar o treino."
        achados_finais = ()

    return RelatorioSaudeML(
        status=status,
        requer_rollback_automatico=bool(criticos),
        entropia_yuki=ent_yuki,
        norma_l2_yuki=norma_yuki,
        sha256_ok_yuki=sha_ok,
        pesos_finitos_ok=finitos_ok,
        episodios_yuki=ep_yuki,
        receitas_ativas_nythral=recs_ativas,
        episodios_quarentena=int(episodios_quarentena),
        achados=achados_finais,
        recomendacao=rec_txt,
        entropia_yuki_contextual=ent_yuki_ctx,
        episodios_murphy=ep_murphy,
        episodios_sinal_murphy=ep_sinal_murphy,
        norma_l2_murphy=norma_murphy,
        brier_murphy=brier_murphy,
        sha256_ok_murphy=sha_ok_murphy,
        murphy_preditivo_ativo=murphy_pred,
        motores_ausentes=tuple(motores_ausentes),
    )


class GerenciadorCheckpointsTriadeML:
    """
    Gerencia checkpoints transacionais assinados (SHA-256) de Yuki ML + Nythral ML
    em SQLite WAL (`ml_triade_checkpoints`) com restauração atômica verificada.
    """

    def __init__(
        self,
        db_gateway: Any,
        *,
        max_checkpoints: int = MAX_CHECKPOINTS_PADRAO,
    ) -> None:
        self.db_gateway = db_gateway
        self.max_checkpoints = max(3, int(max_checkpoints))
        self._garantir_tabela()

    def _garantir_tabela(self) -> None:
        if self.db_gateway is None:
            return
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ml_triade_checkpoints (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    motivo          TEXT    NOT NULL,
                    nivel_lab       INTEGER NOT NULL DEFAULT 0,
                    episodios_yuki  INTEGER NOT NULL DEFAULT 0,
                    entropia_yuki   REAL    NOT NULL DEFAULT 0.0,
                    execs_nythral   INTEGER NOT NULL DEFAULT 0,
                    sha256_snapshot TEXT    NOT NULL,
                    payload_json    TEXT    NOT NULL CHECK(json_valid(payload_json)),
                    criado_em       TEXT    NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_ml_ckpt_id_desc
                ON ml_triade_checkpoints(id DESC)
                """
            )

    def criar_checkpoint(
        self,
        yuki_ml: Optional[Any],
        nythral_ml: Optional[Any],
        *,
        murphy_ml: Optional[Any] = None,
        motivo: str = "manual",
        nivel_lab: int = 0,
    ) -> int:
        """Persiste snapshot completo assinado de Yuki ML + Nythral ML (+ Murphy ML) na tabela WAL."""
        if self.db_gateway is None:
            raise RuntimeError("db_gateway obrigatório para persistir checkpoint da Tríade ML.")

        snap_yuki = yuki_ml.exportar_estado_snapshot() if (yuki_ml is not None and hasattr(yuki_ml, "exportar_estado_snapshot")) else None
        snap_nyth = nythral_ml.exportar_estado_snapshot() if (nythral_ml is not None and hasattr(nythral_ml, "exportar_estado_snapshot")) else None
        snap_murphy = murphy_ml.exportar_estado_snapshot() if (murphy_ml is not None and hasattr(murphy_ml, "exportar_estado_snapshot")) else None

        ep_y = int(snap_yuki.get("episodios_reais", 0)) if isinstance(snap_yuki, Mapping) else 0
        ent_y = 0.0
        if yuki_ml is not None and hasattr(yuki_ml, "obter_resumo_status"):
            st_ckpt_y = yuki_ml.obter_resumo_status()
            ent_y = float(
                st_ckpt_y.get("entropia_mlp_contextual", st_ckpt_y.get("entropia_mlp_neutra", 0.0)) or 0.0
            )
        ex_n = 0
        if nythral_ml is not None and hasattr(nythral_ml, "obter_resumo_status"):
            ex_n = int(nythral_ml.obter_resumo_status().get("total_execucoes_aprendidas", 0) or 0)

        payload: Dict[str, Any] = {
            "versao": 2 if snap_murphy is not None else 1,
            "motivo": str(motivo or "manual").strip() or "manual",
            "nivel_lab": int(nivel_lab or 0),
            "yuki": snap_yuki,
            "nythral": snap_nyth,
        }
        if snap_murphy is not None:
            payload["murphy"] = snap_murphy
        payload_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        with self.db_gateway.transacao_escrita() as conn:
            cur = conn.execute(
                """
                INSERT INTO ml_triade_checkpoints (
                    motivo, nivel_lab, episodios_yuki, entropia_yuki, execs_nythral,
                    sha256_snapshot, payload_json, criado_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    payload["motivo"],
                    int(nivel_lab or 0),
                    ep_y,
                    round(ent_y, 6),
                    ex_n,
                    digest,
                    payload_json,
                    agora,
                ),
            )
            ckpt_id = int(cur.lastrowid or 0)
            conn.execute(
                """
                DELETE FROM ml_triade_checkpoints
                WHERE id NOT IN (
                    SELECT id FROM ml_triade_checkpoints ORDER BY id DESC LIMIT ?
                )
                """,
                (self.max_checkpoints,),
            )
        return ckpt_id

    def listar_checkpoints(self, limite: int = 10) -> List[Dict[str, Any]]:
        if self.db_gateway is None:
            return []
        lim = max(1, min(50, int(limite)))

        def _ler(conn: sqlite3.Connection) -> List[Tuple[Any, ...]]:
            return conn.execute(
                """
                SELECT id, motivo, nivel_lab, episodios_yuki, entropia_yuki,
                       execs_nythral, sha256_snapshot, criado_em
                FROM ml_triade_checkpoints
                ORDER BY id DESC
                LIMIT ?
                """,
                (lim,),
            ).fetchall()

        rows = self.db_gateway.executar_leitura(_ler)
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

    def restaurar_checkpoint(
        self,
        yuki_ml: Optional[Any],
        nythral_ml: Optional[Any],
        *,
        murphy_ml: Optional[Any] = None,
        checkpoint_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Valida SHA-256 e restaura atomicamente Yuki ML + Nythral ML (+ Murphy ML) em memória + WAL."""
        if self.db_gateway is None:
            raise RuntimeError("db_gateway obrigatório para restaurar checkpoint da Tríade ML.")

        def _ler(conn: sqlite3.Connection) -> Optional[Tuple[Any, ...]]:
            if checkpoint_id is not None:
                return conn.execute(
                    """
                    SELECT id, motivo, nivel_lab, sha256_snapshot, payload_json, criado_em
                    FROM ml_triade_checkpoints
                    WHERE id = ?
                    """,
                    (int(checkpoint_id),),
                ).fetchone()
            return conn.execute(
                """
                SELECT id, motivo, nivel_lab, sha256_snapshot, payload_json, criado_em
                FROM ml_triade_checkpoints
                ORDER BY id DESC
                LIMIT 1
                """
            ).fetchone()

        row = self.db_gateway.executar_leitura(_ler)
        if row is None:
            alvo_txt = f"id={checkpoint_id}" if checkpoint_id is not None else "mais recente"
            raise ValueError(f"Nenhum checkpoint da Tríade ML encontrado ({alvo_txt}).")

        cid = int(row[0])
        motivo = str(row[1])
        nivel_lab = int(row[2] or 0)
        sha_salvo = str(row[3] or "")
        payload_json = str(row[4] or "")
        criado_em = str(row[5] or "")

        sha_calc = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        if sha_calc != sha_salvo:
            raise ValueError(
                f"Integridade SHA-256 violada no checkpoint #{cid} (esperado={sha_salvo[:12]}, obtido={sha_calc[:12]})."
            )

        payload = json.loads(payload_json)
        restaurados: List[str] = []
        if yuki_ml is not None and isinstance(payload.get("yuki"), Mapping) and hasattr(yuki_ml, "restaurar_estado_snapshot"):
            yuki_ml.restaurar_estado_snapshot(payload["yuki"])
            restaurados.append("yuki")
        if nythral_ml is not None and isinstance(payload.get("nythral"), Mapping) and hasattr(nythral_ml, "restaurar_estado_snapshot"):
            nythral_ml.restaurar_estado_snapshot(payload["nythral"])
            restaurados.append("nythral")
        if murphy_ml is not None and isinstance(payload.get("murphy"), Mapping) and hasattr(murphy_ml, "restaurar_estado_snapshot"):
            murphy_ml.restaurar_estado_snapshot(payload["murphy"])
            restaurados.append("murphy")

        return {
            "checkpoint_id": cid,
            "motivo": motivo,
            "nivel_lab": nivel_lab,
            "criado_em": criado_em,
            "sha256_prefix": sha_salvo[:16],
            "motores_restaurados": restaurados,
        }
