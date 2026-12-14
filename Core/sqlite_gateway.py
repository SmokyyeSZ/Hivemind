"""
sqlite_gateway.py — Gateway Thread-Safe SQLite WAL e Serialização Determinística.
HIVEMIND — FACOM/UFU.

Implementa a camada de persistência concorrente em conformidade com as invariantes
de SQLite WAL e CPython 3.12–3.15+:
- Modo MEMORIA (`:memory:`): estritamente serializado por `threading.RLock` na conexão mestra.
- Modo DISCO_WAL: escritor único serializado por `RLock` com `BEGIN IMMEDIATE`,
  `busy_timeout=5000`, `synchronous=NORMAL`, `foreign_keys=ON`, e leitores curtos
  em modo somente leitura (`?mode=ro`) fechados determinísticamente no `finally`.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
from enum import Enum
import json
import logging
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, TypeVar
import urllib.parse
import urllib.request

logger = logging.getLogger("Hivemind.SQLiteGateway")

T = TypeVar("T")


class ModoBancoSQLite(Enum):
    """Regime operacional da instância SQLite gerenciada pelo gateway."""
    MEMORIA = "memory"
    DISCO_WAL = "wal"


class GerenciadorSQLiteWAL:
    """
    Orquestrador thread-safe de transações SQLite para bancos em disco (WAL) e `:memory:`.
    Previne deadlocks de upgrade `SHARED -> RESERVED` (`BEGIN IMMEDIATE`) e
    inanição de checkpoint (`checkpoint starvation`) no Windows.
    """

    def __init__(self, db_path: str = "hivemind.db", timeout_s: float = 5.0) -> None:
        self.db_path = db_path
        self.timeout_s = float(timeout_s)
        eh_uri = db_path.startswith("file:")
        self.modo = (
            ModoBancoSQLite.MEMORIA
            if (
                db_path == ":memory:"
                or db_path.startswith("file::memory:")
                or (eh_uri and "mode=memory" in db_path)
            )
            else ModoBancoSQLite.DISCO_WAL
        )
        if self.modo == ModoBancoSQLite.DISCO_WAL:
            caminho_disco = self._extrair_caminho_disco(db_path)
            if caminho_disco:
                dir_pai = os.path.dirname(os.path.abspath(caminho_disco))
                if dir_pai:
                    os.makedirs(dir_pai, exist_ok=True)
        self.lock = threading.RLock()
        self.conexao = sqlite3.connect(
            db_path,
            timeout=self.timeout_s,
            check_same_thread=False,
            uri=eh_uri,
        )
        try:
            self.cursor = self.conexao.cursor()
            self._aplicar_pragmas_conexao(
                self.conexao, modo_wal=(self.modo == ModoBancoSQLite.DISCO_WAL)
            )
            self.conexao.commit()
        except Exception:
            self.conexao.close()
            raise

    def _aplicar_pragmas_conexao(self, conn: sqlite3.Connection, modo_wal: bool) -> None:
        busy_ms = max(100, int(self.timeout_s * 1000))
        conn.execute(f"PRAGMA busy_timeout = {busy_ms};").fetchall()
        conn.execute("PRAGMA foreign_keys = ON;").fetchall()
        conn.execute("PRAGMA synchronous = NORMAL;").fetchall()
        if modo_wal:
            conn.execute("PRAGMA journal_mode = WAL;").fetchall()

    @contextmanager
    def transacao_escrita(self) -> Iterator[sqlite3.Connection]:
        """
        Context manager reentrante para escritas serializadas com `BEGIN IMMEDIATE`.
        Em qualquer exceção, executa rollback determinístico e propaga o erro bruto.
        """
        with self.lock:
            iniciou_transacao = not self.conexao.in_transaction
            if iniciou_transacao:
                self.conexao.execute("BEGIN IMMEDIATE")
            try:
                yield self.conexao
            except Exception:
                if iniciou_transacao and self.conexao.in_transaction:
                    self.conexao.rollback()
                raise
            else:
                if iniciou_transacao and self.conexao.in_transaction:
                    self.conexao.commit()

    @staticmethod
    def _extrair_caminho_disco(db_path: str) -> Optional[str]:
        if not db_path.startswith("file:"):
            return db_path
        parsed = urllib.parse.urlparse(db_path)
        if parsed.netloc not in ("", "localhost"):
            return None
        caminho_url = urllib.request.url2pathname(parsed.path or "")
        if not caminho_url or caminho_url == ":memory:":
            return None
        return caminho_url

    @staticmethod
    def _uri_somente_leitura(db_path: str) -> str:
        if db_path.startswith("file:"):
            if "mode=ro" in db_path:
                return db_path
            sep = "&" if "?" in db_path else "?"
            return f"{db_path}{sep}mode=ro"
        return Path(os.path.abspath(db_path)).as_uri() + "?mode=ro"

    def executar_leitura(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """
        Executa consulta somente leitura:
        - Em `MEMORIA`: serializa sob `self.lock` na conexão mestra sem fechá-la.
        - Em `DISCO_WAL`: abre conexão `?mode=ro`, executa `fn`, e fecha no `finally`.
        """
        if self.modo == ModoBancoSQLite.MEMORIA:
            with self.lock:
                return fn(self.conexao)

        uri_ro = self._uri_somente_leitura(self.db_path)
        conn_ro = sqlite3.connect(
            uri_ro,
            uri=True,
            timeout=self.timeout_s,
            isolation_level=None,
        )
        try:
            busy_ms = max(100, int(self.timeout_s * 1000))
            conn_ro.execute(f"PRAGMA busy_timeout = {busy_ms};").fetchall()
            conn_ro.execute("PRAGMA foreign_keys = ON;").fetchall()
            return fn(conn_ro)
        finally:
            try:
                if conn_ro.in_transaction:
                    conn_ro.rollback()
            finally:
                conn_ro.close()

    def checkpoint_passivo(self) -> Tuple[int, int, int]:
        """Executa `PRAGMA wal_checkpoint(PASSIVE)` sob `self.lock` em modo disco WAL."""
        with self.lock:
            if self.modo != ModoBancoSQLite.DISCO_WAL:
                return (0, 0, 0)
            row = self.conexao.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            if not row:
                return (0, 0, 0)
            return (int(row[0]), int(row[1]), int(row[2]))

    def checkpoint_truncar(self, estrito: bool = True) -> Tuple[int, int, int]:
        """
        Executa `PRAGMA wal_checkpoint(TRUNCATE)` sob `self.lock` consolidando 100% do WAL
        no arquivo `.db` único (portabilidade Windows <-> Linux).
        Se `estrito=True` e houver leitor ativo impedindo truncamento completo, lança RuntimeError.
        """
        with self.lock:
            if self.modo != ModoBancoSQLite.DISCO_WAL:
                return (0, 0, 0)
            row = self.conexao.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            if not row:
                return (0, 0, 0)
            busy, log_frames, ckpt_frames = int(row[0]), int(row[1]), int(row[2])
            if estrito and (busy != 0 or log_frames != ckpt_frames):
                raise RuntimeError(
                    f"Checkpoint WAL TRUNCATE bloqueado ou incompleto: "
                    f"busy={busy}, log_frames={log_frames}, checkpointed={ckpt_frames}"
                )
            return (busy, log_frames, ckpt_frames)

    def gerar_snapshot_portatil(self, caminho_destino: str) -> str:
        """
        Gera snapshot SQLite autocontido via `VACUUM INTO` (ou `backup` para `:memory:`),
        verifica `PRAGMA integrity_check == 'ok'` e promove atomicamente com `os.replace`.
        """
        destino_limpo = str(caminho_destino or "").strip()
        if not destino_limpo:
            raise ValueError("caminho_destino não pode ser vazio em gerar_snapshot_portatil.")

        abs_destino = os.path.abspath(destino_limpo)
        dir_pai = os.path.dirname(abs_destino) or os.getcwd()
        os.makedirs(dir_pai, exist_ok=True)

        fd, tmp_path = tempfile.mkstemp(prefix=".hm_snap_", suffix=".db.tmp", dir=dir_pai)
        os.close(fd)
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

        try:
            with self.lock:
                if self.modo == ModoBancoSQLite.MEMORIA:
                    conn_dst = sqlite3.connect(tmp_path, timeout=self.timeout_s)
                    try:
                        self.conexao.backup(conn_dst)
                    finally:
                        conn_dst.close()
                else:
                    self.conexao.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchall()
                    self.conexao.execute("VACUUM INTO ?", (tmp_path,)).fetchall()

            conn_chk = sqlite3.connect(tmp_path, timeout=self.timeout_s)
            try:
                chk_row = conn_chk.execute("PRAGMA integrity_check").fetchone()
                chk = str(chk_row[0]) if chk_row else ""
                if chk != "ok":
                    raise RuntimeError(f"Snapshot gerado falhou em PRAGMA integrity_check: {chk!r}")
            finally:
                conn_chk.close()

            os.replace(tmp_path, abs_destino)
            return abs_destino
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError as exc:
                    logger.debug("Falha ao remover snapshot temporário '%s': %s", tmp_path, exc)

    def fechar(self) -> None:
        """Executa checkpoint final de truncamento quando em disco e fecha a conexão mestra."""
        with self.lock:
            if self.modo == ModoBancoSQLite.DISCO_WAL:
                try:
                    self.conexao.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                except sqlite3.OperationalError as exc:
                    logger.debug("Checkpoint final WAL ignorado por leitor ativo: %s", exc)
            self.conexao.close()

    # =========================================================================
    # Persistência Aditiva de Missões Estratégicas — ADR-048 (Opção A Aprovada)
    # Adiciona exclusivamente 2 tabelas idempotentes (`missoes_estrategicas` e
    # `missao_tarefas_spores`), preservando 100% intactas as 29 tabelas originais
    # e as 15 colunas de `dossie_servidores_alvo`.
    # =========================================================================

    def _garantir_permissao_segura_disco(self) -> None:
        if self.modo != ModoBancoSQLite.DISCO_WAL or os.name != "posix":
            return
        caminho_disco = self._extrair_caminho_disco(self.db_path)
        if not caminho_disco or not os.path.isfile(caminho_disco):
            return
        try:
            modo_atual = os.stat(caminho_disco).st_mode & 0o777
            if modo_atual & 0o077:
                os.chmod(caminho_disco, 0o600)
        except OSError as exc_ch:
            logger.debug("Permissão segura 0o600 ignorada para '%s': %s", caminho_disco, exc_ch)

    def inicializar_tabelas_missoes(self) -> None:
        """Cria de forma idempotente `missoes_estrategicas` e `missao_tarefas_spores` em WAL."""
        with self.transacao_escrita() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS missoes_estrategicas (
                    missao_id TEXT PRIMARY KEY,
                    estado_fsm TEXT NOT NULL,
                    versao_estrategia INTEGER NOT NULL DEFAULT 0,
                    postura TEXT NOT NULL DEFAULT 'RED',
                    estrategia_sha256_atual TEXT NOT NULL DEFAULT '',
                    estrategia_sha256_aprovado TEXT NOT NULL DEFAULT '',
                    aprovado_em TEXT NOT NULL DEFAULT '',
                    pacote_contexto_json TEXT NOT NULL DEFAULT '{}',
                    diagnostico_leitura_json TEXT NOT NULL DEFAULT '{}',
                    interpretacao_json TEXT NOT NULL DEFAULT '{}',
                    estrategia_json TEXT NOT NULL DEFAULT '{}',
                    historico_transicoes_json TEXT NOT NULL DEFAULT '[]',
                    ultimo_erro TEXT NOT NULL DEFAULT '',
                    dossie_id INTEGER,
                    criado_em TEXT NOT NULL,
                    atualizado_em TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_missoes_estado
                ON missoes_estrategicas(estado_fsm, atualizado_em)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS missao_tarefas_spores (
                    missao_id TEXT NOT NULL,
                    versao_estrategia INTEGER NOT NULL,
                    tarefa_id TEXT NOT NULL,
                    ordem_topologica INTEGER NOT NULL DEFAULT 0,
                    onda INTEGER NOT NULL DEFAULT 0,
                    casta_spore TEXT NOT NULL,
                    ferramenta_ou_modo TEXT NOT NULL,
                    alvo_recurso TEXT NOT NULL,
                    porta INTEGER,
                    habilitada INTEGER NOT NULL DEFAULT 1,
                    depende_de_json TEXT NOT NULL DEFAULT '[]',
                    parametros_json TEXT NOT NULL DEFAULT '{}',
                    orcamento_json TEXT NOT NULL DEFAULT '{}',
                    preflight_status TEXT NOT NULL DEFAULT 'PENDENTE',
                    preflight_motivo TEXT NOT NULL DEFAULT '',
                    preflight_regra TEXT NOT NULL DEFAULT '',
                    status_execucao TEXT NOT NULL DEFAULT 'PLANEJADA',
                    resultado_json TEXT NOT NULL DEFAULT '{}',
                    atualizado_em TEXT NOT NULL,
                    PRIMARY KEY (missao_id, versao_estrategia, tarefa_id),
                    FOREIGN KEY (missao_id) REFERENCES missoes_estrategicas(missao_id) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_missao_tarefas_ordem
                ON missao_tarefas_spores(missao_id, versao_estrategia, ordem_topologica)
                """
            )
        self._garantir_permissao_segura_disco()

    @staticmethod
    def _serializar_json_seguro(valor: Any, padrao: str) -> str:
        if valor is None:
            return padrao
        if isinstance(valor, str):
            return valor if valor.strip() else padrao
        return json.dumps(valor, ensure_ascii=False, sort_keys=True)

    @staticmethod
    def _decodificar_json_seguro(bruto: Any, padrao: Any) -> Any:
        if not bruto or not isinstance(bruto, str):
            return padrao
        try:
            return json.loads(bruto)
        except json.JSONDecodeError:
            return padrao

    @classmethod
    def _linha_para_dict_missao(cls, row: Tuple[Any, ...]) -> Dict[str, Any]:
        return {
            "missao_id": str(row[0]),
            "estado_fsm": str(row[1]),
            "versao_estrategia": int(row[2] or 0),
            "postura": str(row[3] or "RED"),
            "estrategia_sha256_atual": str(row[4] or ""),
            "estrategia_sha256_aprovado": str(row[5] or ""),
            "aprovado_em": str(row[6] or ""),
            "pacote_contexto": cls._decodificar_json_seguro(row[7], {}),
            "diagnostico_leitura": cls._decodificar_json_seguro(row[8], {}),
            "interpretacao": cls._decodificar_json_seguro(row[9], {}),
            "estrategia": cls._decodificar_json_seguro(row[10], {}),
            "historico_transicoes": cls._decodificar_json_seguro(row[11], []),
            "ultimo_erro": str(row[12] or ""),
            "dossie_id": int(row[13]) if row[13] is not None else None,
            "criado_em": str(row[14] or ""),
            "atualizado_em": str(row[15] or ""),
        }

    @classmethod
    def _linha_para_dict_tarefa_spore(cls, row: Tuple[Any, ...]) -> Dict[str, Any]:
        return {
            "missao_id": str(row[0]),
            "versao_estrategia": int(row[1] or 0),
            "tarefa_id": str(row[2]),
            "ordem_topologica": int(row[3] or 0),
            "onda": int(row[4] or 0),
            "casta_spore": str(row[5] or ""),
            "ferramenta_ou_modo": str(row[6] or ""),
            "alvo_recurso": str(row[7] or ""),
            "porta": int(row[8]) if row[8] is not None else None,
            "habilitada": bool(int(row[9] if row[9] is not None else 1)),
            "depende_de": cls._decodificar_json_seguro(row[10], []),
            "parametros": cls._decodificar_json_seguro(row[11], {}),
            "orcamento": cls._decodificar_json_seguro(row[12], {}),
            "preflight_status": str(row[13] or "PENDENTE"),
            "preflight_motivo": str(row[14] or ""),
            "preflight_regra": str(row[15] or ""),
            "status_execucao": str(row[16] or "PLANEJADA"),
            "resultado": cls._decodificar_json_seguro(row[17], {}),
            "atualizado_em": str(row[18] or ""),
        }

    def salvar_missao_estrategica(self, registro: Mapping[str, Any]) -> None:
        """Persiste ou atualiza atomicamente o estado completo de uma missão estratégica."""
        missao_id = str(registro.get("missao_id") or "").strip()
        if not missao_id:
            raise ValueError("missao_id obrigatório em salvar_missao_estrategica.")
        estado_fsm = str(registro.get("estado_fsm") or "").strip()
        if not estado_fsm:
            raise ValueError("estado_fsm obrigatório em salvar_missao_estrategica.")

        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        criado_em = str(registro.get("criado_em") or agora)
        atualizado_em = str(registro.get("atualizado_em") or agora)
        dossie_id = registro.get("dossie_id")
        if isinstance(dossie_id, bool):
            raise ValueError("dossie_id não pode ser booleano.")
        dossie_val = int(dossie_id) if dossie_id is not None else None

        params = (
            missao_id,
            estado_fsm,
            int(registro.get("versao_estrategia", 0) or 0),
            str(registro.get("postura") or "RED").strip().upper(),
            str(registro.get("estrategia_sha256_atual") or ""),
            str(registro.get("estrategia_sha256_aprovado") or ""),
            str(registro.get("aprovado_em") or ""),
            self._serializar_json_seguro(registro.get("pacote_contexto"), "{}"),
            self._serializar_json_seguro(registro.get("diagnostico_leitura"), "{}"),
            self._serializar_json_seguro(registro.get("interpretacao"), "{}"),
            self._serializar_json_seguro(registro.get("estrategia"), "{}"),
            self._serializar_json_seguro(registro.get("historico_transicoes"), "[]"),
            str(registro.get("ultimo_erro") or ""),
            dossie_val,
            criado_em,
            atualizado_em,
        )

        with self.transacao_escrita() as conn:
            conn.execute(
                """
                INSERT INTO missoes_estrategicas (
                    missao_id, estado_fsm, versao_estrategia, postura,
                    estrategia_sha256_atual, estrategia_sha256_aprovado, aprovado_em,
                    pacote_contexto_json, diagnostico_leitura_json, interpretacao_json,
                    estrategia_json, historico_transicoes_json, ultimo_erro, dossie_id,
                    criado_em, atualizado_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(missao_id) DO UPDATE SET
                    estado_fsm = excluded.estado_fsm,
                    versao_estrategia = excluded.versao_estrategia,
                    postura = excluded.postura,
                    estrategia_sha256_atual = excluded.estrategia_sha256_atual,
                    estrategia_sha256_aprovado = excluded.estrategia_sha256_aprovado,
                    aprovado_em = excluded.aprovado_em,
                    pacote_contexto_json = excluded.pacote_contexto_json,
                    diagnostico_leitura_json = excluded.diagnostico_leitura_json,
                    interpretacao_json = excluded.interpretacao_json,
                    estrategia_json = excluded.estrategia_json,
                    historico_transicoes_json = excluded.historico_transicoes_json,
                    ultimo_erro = excluded.ultimo_erro,
                    dossie_id = excluded.dossie_id,
                    atualizado_em = excluded.atualizado_em
                """,
                params,
            )

    def salvar_tarefas_spores_missao(
        self,
        missao_id: str,
        versao_estrategia: int,
        tarefas: Sequence[Mapping[str, Any]],
    ) -> None:
        """Persiste o snapshot topológico das tarefas de Spores de uma versão da estratégia."""
        mid = str(missao_id or "").strip()
        if not mid:
            raise ValueError("missao_id obrigatório em salvar_tarefas_spores_missao.")
        versao = int(versao_estrategia)
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        with self.transacao_escrita() as conn:
            conn.execute(
                "DELETE FROM missao_tarefas_spores WHERE missao_id = ? AND versao_estrategia = ?",
                (mid, versao),
            )
            for item in tarefas:
                porta_raw = item.get("porta")
                if isinstance(porta_raw, bool):
                    raise ValueError(f"Porta booleana inválida na tarefa {item.get('tarefa_id')!r}.")
                porta_val = int(porta_raw) if porta_raw is not None else None
                conn.execute(
                    """
                    INSERT INTO missao_tarefas_spores (
                        missao_id, versao_estrategia, tarefa_id, ordem_topologica, onda,
                        casta_spore, ferramenta_ou_modo, alvo_recurso, porta, habilitada,
                        depende_de_json, parametros_json, orcamento_json,
                        preflight_status, preflight_motivo, preflight_regra,
                        status_execucao, resultado_json, atualizado_em
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        mid,
                        versao,
                        str(item.get("tarefa_id") or "").strip(),
                        int(item.get("ordem_topologica", 0) or 0),
                        int(item.get("onda", 0) or 0),
                        str(item.get("casta_spore") or "").strip(),
                        str(item.get("ferramenta_ou_modo") or "").strip(),
                        str(item.get("alvo_recurso") or "").strip(),
                        porta_val,
                        1 if bool(item.get("habilitada", True)) else 0,
                        self._serializar_json_seguro(item.get("depende_de"), "[]"),
                        self._serializar_json_seguro(item.get("parametros"), "{}"),
                        self._serializar_json_seguro(item.get("orcamento"), "{}"),
                        str(item.get("preflight_status") or "PENDENTE"),
                        str(item.get("preflight_motivo") or ""),
                        str(item.get("preflight_regra") or ""),
                        str(item.get("status_execucao") or "PLANEJADA"),
                        self._serializar_json_seguro(item.get("resultado"), "{}"),
                        str(item.get("atualizado_em") or agora),
                    ),
                )

    def obter_missao_estrategica(self, missao_id: str) -> Optional[Dict[str, Any]]:
        """Consulta uma missão estratégica em modo somente leitura (`?mode=ro` em disco)."""
        mid = str(missao_id or "").strip()
        if not mid:
            return None

        def _ler(conn: sqlite3.Connection) -> Optional[Dict[str, Any]]:
            existe = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='missoes_estrategicas'"
            ).fetchone()
            if not existe:
                return None
            row = conn.execute(
                """
                SELECT
                    missao_id, estado_fsm, versao_estrategia, postura,
                    estrategia_sha256_atual, estrategia_sha256_aprovado, aprovado_em,
                    pacote_contexto_json, diagnostico_leitura_json, interpretacao_json,
                    estrategia_json, historico_transicoes_json, ultimo_erro, dossie_id,
                    criado_em, atualizado_em
                FROM missoes_estrategicas
                WHERE missao_id = ?
                """,
                (mid,),
            ).fetchone()
            if row is None:
                return None
            return self._linha_para_dict_missao(row)

        return self.executar_leitura(_ler)

    def listar_missoes_estrategicas(
        self,
        *,
        estado_fsm: Optional[str] = None,
        limite: int = 50,
    ) -> List[Dict[str, Any]]:
        """Lista missões estratégicas em modo somente leitura (`?mode=ro` em disco)."""
        lim = max(1, min(500, int(limite)))
        est = str(estado_fsm or "").strip()

        def _ler(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
            existe = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='missoes_estrategicas'"
            ).fetchone()
            if not existe:
                return []
            cols = (
                "missao_id, estado_fsm, versao_estrategia, postura, "
                "estrategia_sha256_atual, estrategia_sha256_aprovado, aprovado_em, "
                "pacote_contexto_json, diagnostico_leitura_json, interpretacao_json, "
                "estrategia_json, historico_transicoes_json, ultimo_erro, dossie_id, "
                "criado_em, atualizado_em"
            )
            if est:
                rows = conn.execute(
                    f"SELECT {cols} FROM missoes_estrategicas WHERE estado_fsm = ? ORDER BY atualizado_em DESC LIMIT ?",
                    (est, lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"SELECT {cols} FROM missoes_estrategicas ORDER BY atualizado_em DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            return [self._linha_para_dict_missao(r) for r in rows]

        return self.executar_leitura(_ler)

    def listar_tarefas_spores_missao(
        self,
        missao_id: str,
        *,
        versao_estrategia: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Lista as tarefas planejadas/executadas de uma missão em modo somente leitura."""
        mid = str(missao_id or "").strip()
        if not mid:
            return []

        def _ler(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
            existe = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='missao_tarefas_spores'"
            ).fetchone()
            if not existe:
                return []
            cols = (
                "missao_id, versao_estrategia, tarefa_id, ordem_topologica, onda, "
                "casta_spore, ferramenta_ou_modo, alvo_recurso, porta, habilitada, "
                "depende_de_json, parametros_json, orcamento_json, "
                "preflight_status, preflight_motivo, preflight_regra, "
                "status_execucao, resultado_json, atualizado_em"
            )
            if versao_estrategia is not None:
                rows = conn.execute(
                    f"""
                    SELECT {cols} FROM missao_tarefas_spores
                    WHERE missao_id = ? AND versao_estrategia = ?
                    ORDER BY ordem_topologica ASC, tarefa_id ASC
                    """,
                    (mid, int(versao_estrategia)),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"""
                    SELECT {cols} FROM missao_tarefas_spores
                    WHERE missao_id = ?
                    ORDER BY versao_estrategia DESC, ordem_topologica ASC, tarefa_id ASC
                    """,
                    (mid,),
                ).fetchall()
            return [self._linha_para_dict_tarefa_spore(r) for r in rows]

        return self.executar_leitura(_ler)

    @classmethod
    def ler_missao_estrategica_ro(cls, db_path: str, missao_id: str) -> Optional[Dict[str, Any]]:
        """Leitura pura `?mode=ro` sem abrir conexão de escrita (compatível com arquivos `0o444`)."""
        caminho = str(db_path or "").strip()
        mid = str(missao_id or "").strip()
        if not caminho or not mid or not os.path.isfile(caminho):
            return None
        uri_ro = cls._uri_somente_leitura(caminho)
        conn_ro = sqlite3.connect(uri_ro, uri=True, timeout=5.0, isolation_level=None)
        try:
            existe = conn_ro.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='missoes_estrategicas'"
            ).fetchone()
            if not existe:
                return None
            row = conn_ro.execute(
                """
                SELECT
                    missao_id, estado_fsm, versao_estrategia, postura,
                    estrategia_sha256_atual, estrategia_sha256_aprovado, aprovado_em,
                    pacote_contexto_json, diagnostico_leitura_json, interpretacao_json,
                    estrategia_json, historico_transicoes_json, ultimo_erro, dossie_id,
                    criado_em, atualizado_em
                FROM missoes_estrategicas
                WHERE missao_id = ?
                """,
                (mid,),
            ).fetchone()
            if row is None:
                return None
            dados = cls._linha_para_dict_missao(row)
            est_dict = dados.get("estrategia")
            if isinstance(est_dict, dict) and "_relatorio_consolidado" in est_dict:
                rel_raw = est_dict.pop("_relatorio_consolidado", None)
                dados["relatorio_consolidado"] = rel_raw if isinstance(rel_raw, dict) else None
            else:
                dados["relatorio_consolidado"] = None
            versao = int(dados.get("versao_estrategia", 0) or 0)
            existe_t = conn_ro.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='missao_tarefas_spores'"
            ).fetchone()
            if existe_t and versao > 0:
                rows_t = conn_ro.execute(
                    """
                    SELECT
                        missao_id, versao_estrategia, tarefa_id, ordem_topologica, onda,
                        casta_spore, ferramenta_ou_modo, alvo_recurso, porta, habilitada,
                        depende_de_json, parametros_json, orcamento_json,
                        preflight_status, preflight_motivo, preflight_regra,
                        status_execucao, resultado_json, atualizado_em
                    FROM missao_tarefas_spores
                    WHERE missao_id = ? AND versao_estrategia = ?
                    ORDER BY ordem_topologica ASC, tarefa_id ASC
                    """,
                    (mid, versao),
                ).fetchall()
                dados["tarefas_spores"] = [cls._linha_para_dict_tarefa_spore(r) for r in rows_t]
            else:
                dados["tarefas_spores"] = []
            return dados
        finally:
            conn_ro.close()

    @classmethod
    def listar_missoes_estrategicas_ro(
        cls,
        db_path: str,
        *,
        estado_fsm: Optional[str] = None,
        limite: int = 50,
    ) -> List[Dict[str, Any]]:
        """Lista missões estratégicas em leitura pura `?mode=ro` (compatível com arquivos `0o444`)."""
        caminho = str(db_path or "").strip()
        if not caminho or not os.path.isfile(caminho):
            return []
        lim = max(1, min(500, int(limite)))
        est = str(estado_fsm or "").strip()
        uri_ro = cls._uri_somente_leitura(caminho)
        conn_ro = sqlite3.connect(uri_ro, uri=True, timeout=5.0, isolation_level=None)
        try:
            existe = conn_ro.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='missoes_estrategicas'"
            ).fetchone()
            if not existe:
                return []
            cols = (
                "missao_id, estado_fsm, versao_estrategia, postura, "
                "estrategia_sha256_atual, estrategia_sha256_aprovado, aprovado_em, "
                "pacote_contexto_json, diagnostico_leitura_json, interpretacao_json, "
                "estrategia_json, historico_transicoes_json, ultimo_erro, dossie_id, "
                "criado_em, atualizado_em"
            )
            if est:
                rows = conn_ro.execute(
                    f"SELECT {cols} FROM missoes_estrategicas WHERE estado_fsm = ? ORDER BY atualizado_em DESC LIMIT ?",
                    (est, lim),
                ).fetchall()
            else:
                rows = conn_ro.execute(
                    f"SELECT {cols} FROM missoes_estrategicas ORDER BY atualizado_em DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            saida: List[Dict[str, Any]] = []
            for r in rows:
                d = cls._linha_para_dict_missao(r)
                est_dict = d.get("estrategia")
                if isinstance(est_dict, dict) and "_relatorio_consolidado" in est_dict:
                    rel_raw = est_dict.pop("_relatorio_consolidado", None)
                    d["relatorio_consolidado"] = rel_raw if isinstance(rel_raw, dict) else None
                else:
                    d["relatorio_consolidado"] = None
                saida.append(d)
            return saida
        finally:
            conn_ro.close()
