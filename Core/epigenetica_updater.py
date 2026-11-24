"""
epigenetica_updater.py — Atualização e Consulta de Memória Epigenética e Telemetria.
HIVEMIND — FACOM/UFU.

Gerencia a persistência de anticorpos (falhas de assimilação, mitigações hostis)
na tabela `epigenetica` do SQLite com estimador conjugado Beta-Binomial, fator de
esquecimento exponencial, limite de influência por episódio (Delta-cap), detector
sequencial CUSUM e separação causal contra Belief Poisoning.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
import json
import logging
import re
import sqlite3
import threading
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("Hivemind.EpigeneticaUpdater")


class ClassificacaoCausaEpigenetica(Enum):
    """Classificação causal de falhas operacionais para imunidade sem belief poisoning."""
    TRANSIENT_LOCAL = "TRANSIENT_LOCAL"
    AMBIENT_HOSTILE = "AMBIENT_HOSTILE"
    HARD_KERNEL_DEFENSE = "HARD_KERNEL_DEFENSE"


def anticorpo_casa_alvo(
    anti: Dict[str, Any],
    nome_processo: str,
    pid: int,
    alvo_recurso: Optional[str] = None,
) -> bool:
    """
    Verifica sem falso positivo por substring se um anticorpo epigenético pertence ao alvo:
    - Casa por `alvo_recurso` isolado quando especificado (isolamento CLI/Rede por recurso/porta).
    - Casa pelo executável (`processo` no JSON ou token delimitado na assinatura).
    - Casa pelo PID com delimitadores estritos (`pid_alvo` ou token `pid_<n>`), impedindo
      que registros de `PID=1234` contaminem `PID=12`.
    """
    alvo_low = str(alvo_recurso or "").lower().strip()
    rec_meta = str(anti.get("alvo_recurso", "") or "").lower().strip()
    assinatura = str(anti.get("padrao_assinatura", anti.get("assinatura", "")) or "")
    ass_low = assinatura.lower()
    proc_low = str(nome_processo or "").lower().strip()
    proc_san = proc_low.replace(".", "_")
    proc_meta = str(anti.get("processo", "") or "").lower().strip()

    if rec_meta:
        if not (alvo_low and rec_meta == alvo_low):
            return False
        if (
            proc_meta
            and proc_low
            and proc_low != alvo_low
            and proc_meta != alvo_low
            and proc_meta != proc_low
        ):
            return False
        return True

    if proc_meta:
        return bool(proc_low and proc_meta == proc_low)

    if proc_low:
        if re.search(rf"(?:^|[^a-z0-9_]){re.escape(proc_low)}(?:$|[^a-z0-9_])", ass_low):
            return True
        ass_sem_prefixo = re.sub(
            r"^falha_(?:3a_nativo|3b_python|3c_aob|blue_reverter)_",
            "",
            ass_low,
        )
        if re.match(rf"^{re.escape(proc_san)}(?:_|$)", ass_sem_prefixo):
            return True
        if re.search(rf"(?:^|[^a-z0-9_]){re.escape(proc_san)}(?:$|[^a-z0-9_])", ass_low):
            return True

    if pid > 0:
        pid_meta = anti.get("pid_alvo")
        if pid_meta is not None:
            try:
                if int(pid_meta) == int(pid):
                    return True
            except (TypeError, ValueError) as exc:
                logger.debug("pid_alvo epigenético não numérico (%r): %s", pid_meta, exc)
        if re.search(rf"(?:^|[^a-z0-9])pid[_:\-\s]*{int(pid)}(?:$|[^0-9])", ass_low):
            return True

    return False


class EpigeneticaUpdater:
    """Responsável por carregar e consolidar imunidade epigenética no banco relacional."""

    ALPHA_PRIOR: float = 1.0
    BETA_PRIOR: float = 1.0
    LAMBDA_ESQUECIMENTO: float = 0.90
    DELTA_MAX: float = 0.75
    CUSUM_MU0: float = 0.25
    CUSUM_K: float = 0.15
    CUSUM_H: float = 1.20

    COLUNAS_ESTENDIDAS: Tuple[Tuple[str, str], ...] = (
        ("s_hostil", "REAL DEFAULT 0.0"),
        ("f_seguro", "REAL DEFAULT 0.0"),
        ("cusum_acumulado", "REAL DEFAULT 0.0"),
        ("eh_estrutural", "INTEGER DEFAULT 0"),
        ("classe_causa", "TEXT DEFAULT 'AMBIENT_HOSTILE'"),
        ("atualizado_ts", "TEXT DEFAULT ''"),
    )

    def _executar_com_lock_e_tx(
        self,
        db_conn: sqlite3.Connection,
        db_lock: Optional[threading.RLock],
        fn: Any,
        apenas_leitura: bool = False,
    ) -> Any:
        if db_lock is not None:
            with db_lock:
                return self._executar_tx(db_conn, fn, apenas_leitura=apenas_leitura)
        return self._executar_tx(db_conn, fn, apenas_leitura=apenas_leitura)

    def _executar_tx(
        self,
        db_conn: sqlite3.Connection,
        fn: Any,
        apenas_leitura: bool = False,
    ) -> Any:
        if apenas_leitura:
            return fn(db_conn)

        iniciou = not db_conn.in_transaction
        if iniciou:
            db_conn.execute("BEGIN IMMEDIATE")
        try:
            resultado = fn(db_conn)
        except Exception:
            if iniciou and db_conn.in_transaction:
                db_conn.rollback()
            raise
        else:
            if iniciou and db_conn.in_transaction:
                db_conn.commit()
            return resultado

    # HIVEMIND-HOTL-EPIGEN: Garantia idempotente da tabela relacional epigenetica
    def garantir_schema(
        self,
        db_conn: sqlite3.Connection,
        db_lock: Optional[threading.RLock] = None,
    ) -> None:
        """
        Garante a existência da tabela epigenetica e aplica migração idempotente
        das colunas Beta-Binomial/CUSUM preservando integralmente o schema legado de 3 colunas.
        """
        def _ja_migrado(conn: sqlite3.Connection) -> bool:
            cur = conn.cursor()
            cols = {row[1] for row in cur.execute("PRAGMA table_info(epigenetica)").fetchall()}
            return {"padrao_assinatura", "risco_aprendido", "observacoes"}.issubset(cols) and all(
                nome_col in cols for nome_col, _ in self.COLUNAS_ESTENDIDAS
            )

        if self._executar_com_lock_e_tx(db_conn, db_lock, _ja_migrado, apenas_leitura=True):
            return

        def _aplicar_ddl(conn: sqlite3.Connection) -> None:
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS epigenetica (
                    padrao_assinatura TEXT PRIMARY KEY,
                    risco_aprendido REAL NOT NULL,
                    observacoes TEXT NOT NULL
                )
            """)
            colunas_existentes = {
                row[1] for row in cur.execute("PRAGMA table_info(epigenetica)").fetchall()
            }
            for nome_col, definicao in self.COLUNAS_ESTENDIDAS:
                if nome_col not in colunas_existentes:
                    cur.execute(f"ALTER TABLE epigenetica ADD COLUMN {nome_col} {definicao}")

        self._executar_com_lock_e_tx(db_conn, db_lock, _aplicar_ddl, apenas_leitura=False)

    # HIVEMIND-HOTL-EPIGEN: Serialização estruturada dos diagnósticos de 24 bytes de stubs
    def _serializar_diagnosticos_stubs(self, intel: Any) -> Dict[str, Dict[str, Any]]:
        """Converte IntelReport.diagnosticos_stubs em dicionário JSON-serializável."""
        resumo_stubs: Dict[str, Dict[str, Any]] = {}
        for nome_fn, diag in (getattr(intel, "diagnosticos_stubs", None) or {}).items():
            resumo_stubs[nome_fn] = {
                "modulo": getattr(diag, "modulo", ""),
                "hook_detectado": bool(getattr(diag, "hook_detectado", False)),
                "ssn": getattr(diag, "ssn", None),
                "offset_anomalia": getattr(diag, "offset_anomalia", None),
                "motivo": getattr(diag, "motivo", ""),
            }
        return resumo_stubs

    def registrar_sucesso_vetor(
        self,
        vetor: str,
        intel: Any,
        db_conn: sqlite3.Connection,
        db_lock: Optional[threading.RLock] = None,
    ) -> None:
        """
        Consolida evidência positiva de sucesso no vetor, aplicando fator de esquecimento
        lambda em `s_hostil`, incrementando `f_seguro` e recomputando `risco_aprendido`
        em registros compatíveis que não sejam `HARD_KERNEL_DEFENSE`.
        """
        nome_proc = str(getattr(intel, "nome_processo", "") or "")
        proc_sanitizado = nome_proc.replace(".", "_")
        vetor_upper = str(vetor or "").upper()
        agora_ts = datetime.now().isoformat()

        def _atualizar_sucesso(conn: sqlite3.Connection) -> None:
            self.garantir_schema(conn)
            cur = conn.cursor()
            rows = cur.execute("""
                SELECT padrao_assinatura, risco_aprendido, s_hostil, f_seguro,
                       cusum_acumulado, eh_estrutural, classe_causa
                FROM epigenetica
                WHERE (classe_causa IS NULL OR classe_causa != ?)
            """, (ClassificacaoCausaEpigenetica.HARD_KERNEL_DEFENSE.value,)).fetchall()

            for ass, risco_ant, s_ant, f_ant, cusum_ant, eh_est, classe_c in rows:
                ass_up = str(ass).upper()
                corresponde_proc = bool(proc_sanitizado) and (
                    proc_sanitizado.upper() in ass_up or nome_proc.upper() in ass_up
                )
                corresponde_vetor = bool(vetor_upper) and (vetor_upper in ass_up)
                if not (corresponde_proc and corresponde_vetor):
                    continue

                s_novo = round(self.LAMBDA_ESQUECIMENTO * float(s_ant or 0.0), 6)
                f_novo = round(self.LAMBDA_ESQUECIMENTO * float(f_ant or 0.0) + 1.0, 6)
                cusum_novo = round(max(0.0, float(cusum_ant or 0.0) - self.CUSUM_K), 6)
                r_post = (s_novo + self.ALPHA_PRIOR) / (
                    s_novo + f_novo + self.ALPHA_PRIOR + self.BETA_PRIOR
                )
                eh_est_novo = int(eh_est or 0)
                if eh_est_novo == 1 and cusum_novo <= 0.0 and r_post < 0.65:
                    eh_est_novo = 0
                risco_novo = (
                    round(max(r_post, 0.92), 4)
                    if eh_est_novo == 1
                    else round(min(r_post, 0.89), 4)
                )
                cur.execute("""
                    UPDATE epigenetica
                    SET risco_aprendido = ?,
                        s_hostil = ?,
                        f_seguro = ?,
                        cusum_acumulado = ?,
                        eh_estrutural = ?,
                        atualizado_ts = ?
                    WHERE padrao_assinatura = ?
                """, (risco_novo, s_novo, f_novo, cusum_novo, eh_est_novo, agora_ts, ass))

        self._executar_com_lock_e_tx(db_conn, db_lock, _atualizar_sucesso, apenas_leitura=False)

    def registrar_missao_completa(
        self,
        resultado: Any,  # ResultadoMissao
        intel: Any,      # IntelReport
        db_conn: sqlite3.Connection,
        training_pipeline: Optional[Any] = None,
        db_lock: Optional[threading.RLock] = None,
    ) -> None:
        """
        Persiste no SQLite sob transação serializada:
        1. Atualização Beta-Binomial + CUSUM + classificação causal na tabela `epigenetica`.
        2. Registro de telemetria no TrainingPipeline com status pendente de curadoria.
        """
        agora_ts = datetime.now().isoformat()

        def _persistir_missao(conn: sqlite3.Connection) -> None:
            self.garantir_schema(conn)
            cur = conn.cursor()

            if getattr(resultado, "sucesso", False):
                vetor_venc = getattr(resultado, "vetor_vencedor", None) or ""
                self.registrar_sucesso_vetor(vetor_venc, intel, conn)

            for anti in getattr(resultado, "anticorpos_gerados", []):
                assinatura = str(anti.get("assinatura", "")).strip()
                if not assinatura:
                    continue

                obs = json.dumps(anti, ensure_ascii=False)
                row_ant = cur.execute("""
                    SELECT risco_aprendido, s_hostil, f_seguro, cusum_acumulado,
                           eh_estrutural, classe_causa
                    FROM epigenetica
                    WHERE padrao_assinatura = ?
                """, (assinatura,)).fetchone()

                tem_classe_explicita = "classe_causa" in anti
                classe_raw = str(
                    anti.get("classe_causa", ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE.value)
                )
                try:
                    classe_causa = ClassificacaoCausaEpigenetica(classe_raw).value
                except ValueError:
                    classe_causa = ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE.value

                risco_estimado = float(anti.get("risco_estimado", 0.5))

                if not tem_classe_explicita and row_ant is None:
                    # Compatibilidade estrita com chamadores legados na primeira inserção
                    eh_est_novo = 1 if anti.get("eh_estrutural") else 0
                    risco_novo = (
                        0.95
                        if eh_est_novo == 1
                        else round(min(max(0.0, risco_estimado), 0.89), 4)
                    )
                    s_novo = round(min(self.DELTA_MAX, max(0.0, risco_estimado)), 6)
                    f_novo = 0.0
                    cusum_novo = round(max(0.0, risco_estimado - self.CUSUM_MU0 - self.CUSUM_K), 6)
                elif classe_causa == ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL.value:
                    # Falha local transitória nunca polui s_hostil, cusum nem bloqueia permanentemente
                    if row_ant is None:
                        s_novo = 0.0
                        f_novo = 0.0
                        cusum_novo = 0.0
                        eh_est_novo = 0
                        risco_novo = round(min(max(0.0, risco_estimado), 0.35), 4)
                    else:
                        risco_ant, s_ant, f_ant, cusum_ant, eh_est_ant, _ = row_ant
                        s_novo = float(s_ant or 0.0)
                        f_novo = float(f_ant or 0.0)
                        cusum_novo = float(cusum_ant or 0.0)
                        eh_est_novo = int(eh_est_ant or 0)
                        risco_novo = (
                            float(risco_ant)
                            if eh_est_novo == 1
                            else round(min(float(risco_ant), 0.69), 4)
                        )
                elif classe_causa == ClassificacaoCausaEpigenetica.HARD_KERNEL_DEFENSE.value:
                    s_ant = float(row_ant[1] or 0.0) if row_ant else 0.0
                    f_ant = float(row_ant[2] or 0.0) if row_ant else 0.0
                    cusum_ant = float(row_ant[3] or 0.0) if row_ant else 0.0
                    s_novo = round(s_ant + 1.0, 6)
                    f_novo = round(f_ant, 6)
                    cusum_novo = round(max(cusum_ant, self.CUSUM_H), 6)
                    eh_est_novo = 1
                    risco_novo = 0.95
                else:
                    # AMBIENT_HOSTILE (ou atualização subsequente): Beta-Binomial + lambda + Delta-cap + CUSUM
                    s_ant = float(row_ant[1] or 0.0) if row_ant else 0.0
                    f_ant = float(row_ant[2] or 0.0) if row_ant else 0.0
                    cusum_ant = float(row_ant[3] or 0.0) if row_ant else 0.0
                    eh_est_ant = int(row_ant[4] or 0) if row_ant else 0

                    delta = min(self.DELTA_MAX, max(0.0, risco_estimado))
                    s_novo = round(self.LAMBDA_ESQUECIMENTO * s_ant + delta, 6)
                    f_novo = round(self.LAMBDA_ESQUECIMENTO * f_ant, 6)
                    cusum_novo = round(
                        max(0.0, cusum_ant + risco_estimado - self.CUSUM_MU0 - self.CUSUM_K),
                        6,
                    )
                    r_post = (s_novo + self.ALPHA_PRIOR) / (
                        s_novo + f_novo + self.ALPHA_PRIOR + self.BETA_PRIOR
                    )
                    eh_est_novo = 1 if (eh_est_ant == 1 or cusum_novo >= self.CUSUM_H) else 0
                    risco_novo = (
                        round(max(r_post, 0.92), 4)
                        if eh_est_novo == 1
                        else round(min(r_post, 0.89), 4)
                    )

                cur.execute("""
                    INSERT INTO epigenetica (
                        padrao_assinatura, risco_aprendido, observacoes,
                        s_hostil, f_seguro, cusum_acumulado, eh_estrutural,
                        classe_causa, atualizado_ts
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(padrao_assinatura) DO UPDATE SET
                        risco_aprendido = excluded.risco_aprendido,
                        observacoes = excluded.observacoes,
                        s_hostil = excluded.s_hostil,
                        f_seguro = excluded.f_seguro,
                        cusum_acumulado = excluded.cusum_acumulado,
                        eh_estrutural = excluded.eh_estrutural,
                        classe_causa = excluded.classe_causa,
                        atualizado_ts = excluded.atualizado_ts
                """, (
                    assinatura,
                    risco_novo,
                    obs,
                    s_novo,
                    f_novo,
                    cusum_novo,
                    eh_est_novo,
                    classe_causa,
                    agora_ts,
                ))

            if training_pipeline and hasattr(training_pipeline, "registrar_interacao"):
                try:
                    contexto = {
                        "pid_alvo": intel.pid,
                        "processo": intel.nome_processo,
                        "tipo_processo": intel.tipo_processo,
                        "cfg": intel.cfg_ativo,
                        "acg": intel.acg_ativo,
                        "hooks": intel.hooks_ntdll,
                        "diagnosticos_stubs": self._serializar_diagnosticos_stubs(intel),
                        "vetores_tentados": getattr(resultado, "vetores_tentados", []),
                    }
                    resposta = {
                        "sucesso": getattr(resultado, "sucesso", False),
                        "vetor_vencedor": getattr(resultado, "vetor_vencedor", None),
                        "kill_switch": getattr(resultado, "kill_switch_ativado", False),
                        "duracao_total_ms": getattr(resultado, "duracao_total_ms", 0.0),
                        "erro_final": getattr(resultado, "erro_final", ""),
                    }
                    confianca = 1.0 if getattr(resultado, "sucesso", False) else 0.0

                    training_pipeline.registrar_interacao(
                        tipo_chamada="missao_assimilar_alvo",
                        contexto=contexto,
                        resposta=resposta,
                        confianca=confianca,
                    )
                except Exception as err:
                    logger.warning("Falha ao registrar interação no TrainingPipeline: %s", err)

        self._executar_com_lock_e_tx(db_conn, db_lock, _persistir_missao, apenas_leitura=False)

    def _decodificar_linha_epigenetica(
        self, row: Tuple[Any, ...]
    ) -> Dict[str, Any]:
        ass, risco, obs, s_h, f_s, cusum_a, eh_est, classe_c, atual_ts = row
        try:
            detalhes = json.loads(obs) if obs else {}
        except Exception as exc_json:
            logger.debug("Falha ao decodificar JSON epigenético (%r): %s", ass, exc_json)
            detalhes = {"observacoes_brutas": obs}

        detalhes["padrao_assinatura"] = ass
        detalhes["risco_aprendido"] = float(risco)
        detalhes["s_hostil"] = float(s_h or 0.0)
        detalhes["f_seguro"] = float(f_s or 0.0)
        detalhes["cusum_acumulado"] = float(cusum_a or 0.0)
        detalhes["eh_estrutural"] = int(eh_est or 0)
        detalhes["classe_causa"] = str(
            classe_c or ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE.value
        )
        detalhes["atualizado_ts"] = str(atual_ts or "")
        return detalhes

    def carregar_anticorpos_relevantes(
        self,
        pid: int,
        nome_processo: str,
        db_conn: sqlite3.Connection,
        limite: int = 15,
        db_lock: Optional[threading.RLock] = None,
        alvo_recurso: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Recupera do histórico epigenético os anticorpos associados ao processo ou `alvo_recurso`,
        respeitando conexões read-only (`?mode=ro` / `PRAGMA query_only=1`) sem disparar DDL.
        """
        alvo_efetivo = str(alvo_recurso or nome_processo or "").strip()

        def _inspecionar_schema_ro(conn: sqlite3.Connection) -> Tuple[bool, set[str]]:
            ro_row = conn.execute("PRAGMA query_only").fetchone()
            eh_ro = bool(ro_row and int(ro_row[0]) != 0)
            cols = {row[1] for row in conn.execute("PRAGMA table_info(epigenetica)").fetchall()}
            return eh_ro, cols

        try:
            eh_query_only, cols_atuais = self._executar_com_lock_e_tx(
                db_conn, db_lock, _inspecionar_schema_ro, apenas_leitura=True
            )
        except sqlite3.OperationalError:
            return []

        if not cols_atuais:
            if eh_query_only:
                return []
            try:
                self.garantir_schema(db_conn, db_lock=db_lock)
                _, cols_atuais = self._executar_com_lock_e_tx(
                    db_conn, db_lock, _inspecionar_schema_ro, apenas_leitura=True
                )
            except sqlite3.OperationalError as exc:
                if "readonly" in str(exc).lower():
                    return []
                raise

        if "padrao_assinatura" not in cols_atuais:
            return []

        nomes_estendidos = [c for c, _ in self.COLUNAS_ESTENDIDAS]
        tem_estendido = all(c in cols_atuais for c in nomes_estendidos)
        if not tem_estendido and not eh_query_only:
            try:
                self.garantir_schema(db_conn, db_lock=db_lock)
                tem_estendido = True
            except sqlite3.OperationalError as exc:
                if "readonly" not in str(exc).lower():
                    raise

        proc_real = str(nome_processo or "").strip()
        proc_busca = alvo_efetivo
        proc_low = proc_busca.lower()
        filtro_nome = f"%{proc_low}%"
        filtro_nome_san = f"%{proc_low.replace('.', '_')}%"
        proc_real_low = proc_real.lower()
        filtro_proc_real = f"%{proc_real_low}%"
        filtro_proc_real_san = f"%{proc_real_low.replace('.', '_')}%"
        col_risco = (
            "risco_aprendido"
            if "risco_aprendido" in cols_atuais
            else ("peso_risco" if "peso_risco" in cols_atuais else "0.0")
        )
        col_obs = "observacoes" if "observacoes" in cols_atuais else "'{}'"
        col_est = "eh_estrutural" if "eh_estrutural" in cols_atuais else "0"
        if tem_estendido:
            colunas_sql = """
                SELECT padrao_assinatura, risco_aprendido, observacoes,
                       s_hostil, f_seguro, cusum_acumulado, eh_estrutural,
                       classe_causa, atualizado_ts
                FROM epigenetica
            """
            ordem_sql = "ORDER BY eh_estrutural DESC, risco_aprendido DESC"
            filtro_global_sql = "WHERE risco_aprendido >= 0.70 OR eh_estrutural = 1"
        else:
            colunas_sql = f"""
                SELECT padrao_assinatura,
                       {col_risco} AS risco_aprendido,
                       {col_obs} AS observacoes,
                       0.0 AS s_hostil, 0.0 AS f_seguro, 0.0 AS cusum_acumulado,
                       {col_est} AS eh_estrutural,
                       'AMBIENT_HOSTILE' AS classe_causa, '' AS atualizado_ts
                FROM epigenetica
            """
            ordem_sql = f"ORDER BY {col_risco} DESC"
            filtro_global_sql = f"WHERE {col_risco} >= 0.70"

        def _consultar(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
            cur = conn.cursor()
            anticorpos: List[Dict[str, Any]] = []
            vistos: set[str] = set()

            def _coletar_se_casado(rows_candidatos: List[Tuple[Any, ...]]) -> None:
                for row in rows_candidatos:
                    if len(anticorpos) >= limite:
                        break
                    detalhes = self._decodificar_linha_epigenetica(row)
                    ass = detalhes["padrao_assinatura"]
                    if ass in vistos:
                        continue
                    if anticorpo_casa_alvo(
                        detalhes,
                        proc_real or proc_busca,
                        pid,
                        alvo_recurso=alvo_recurso,
                    ):
                        vistos.add(ass)
                        anticorpos.append(detalhes)

            if proc_low:
                if proc_real_low and proc_real_low != proc_low:
                    rows_nome = cur.execute(
                        colunas_sql
                        + f"""
                        WHERE LOWER(padrao_assinatura) LIKE ?
                           OR LOWER(padrao_assinatura) LIKE ?
                           OR LOWER({col_obs}) LIKE ?
                           OR LOWER(padrao_assinatura) LIKE ?
                           OR LOWER(padrao_assinatura) LIKE ?
                           OR LOWER({col_obs}) LIKE ?
                        {ordem_sql}
                        LIMIT ?
                        """,
                        (
                            filtro_nome,
                            filtro_nome_san,
                            filtro_nome,
                            filtro_proc_real,
                            filtro_proc_real_san,
                            filtro_proc_real,
                            max(limite * 4, 64),
                        ),
                    ).fetchall()
                else:
                    rows_nome = cur.execute(
                        colunas_sql
                        + f"""
                        WHERE LOWER(padrao_assinatura) LIKE ?
                           OR LOWER(padrao_assinatura) LIKE ?
                           OR LOWER({col_obs}) LIKE ?
                        {ordem_sql}
                        LIMIT ?
                        """,
                        (filtro_nome, filtro_nome_san, filtro_nome, max(limite * 4, 64)),
                    ).fetchall()
                _coletar_se_casado(rows_nome)

            if pid > 0 and len(anticorpos) < limite:
                rows_pid = cur.execute(
                    colunas_sql
                    + f"""
                    WHERE LOWER(padrao_assinatura) LIKE ?
                       OR {col_obs} LIKE ?
                    {ordem_sql}
                    LIMIT ?
                    """,
                    (f"%pid%{pid}%", f"%pid_alvo%{pid}%", max(limite * 4, 64)),
                ).fetchall()
                _coletar_se_casado(rows_pid)

            if len(anticorpos) < limite:
                alvo_iso_low = str(alvo_recurso or "").lower().strip()
                proc_iso_low = (proc_real_low or proc_low).strip()
                rows_globais = cur.execute(
                    colunas_sql
                    + f"""
                    {filtro_global_sql}
                    {ordem_sql}
                    LIMIT ?
                    """,
                    (limite * 2,),
                ).fetchall()
                for row in rows_globais:
                    if len(anticorpos) >= limite:
                        break
                    detalhes = self._decodificar_linha_epigenetica(row)
                    rec_meta_glob = str(detalhes.get("alvo_recurso", "") or "").lower().strip()
                    if rec_meta_glob and rec_meta_glob != alvo_iso_low:
                        continue
                    proc_meta_glob = str(detalhes.get("processo", "") or "").lower().strip()
                    if (
                        proc_meta_glob
                        and proc_iso_low
                        and proc_meta_glob != proc_iso_low
                        and proc_meta_glob != alvo_iso_low
                        and proc_iso_low != alvo_iso_low
                    ):
                        continue
                    pid_meta_glob = detalhes.get("pid_alvo")
                    if pid_meta_glob is not None:
                        try:
                            pid_m_int = int(pid_meta_glob)
                        except (TypeError, ValueError):
                            pid_m_int = 0
                        if pid_m_int > 0 and (pid <= 0 or pid_m_int != int(pid)):
                            continue
                    ass = detalhes["padrao_assinatura"]
                    if ass not in vistos:
                        vistos.add(ass)
                        anticorpos.append(detalhes)

            return anticorpos

        try:
            return self._executar_com_lock_e_tx(db_conn, db_lock, _consultar, apenas_leitura=True)
        except sqlite3.OperationalError as exc:
            if "no such table" in str(exc).lower() or "readonly" in str(exc).lower():
                return []
            raise
