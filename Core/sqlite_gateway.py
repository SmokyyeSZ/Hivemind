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
from enum import Enum
import logging
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
from typing import Callable, Iterator, Optional, Tuple, TypeVar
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
