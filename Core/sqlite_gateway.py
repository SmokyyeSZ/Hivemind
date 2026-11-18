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
import threading
from typing import Callable, Iterator, Tuple, TypeVar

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
        self.modo = (
            ModoBancoSQLite.MEMORIA
            if (db_path == ":memory:" or db_path.startswith("file::memory:"))
            else ModoBancoSQLite.DISCO_WAL
        )
        self.lock = threading.RLock()
        self.conexao = sqlite3.connect(
            db_path,
            timeout=self.timeout_s,
            check_same_thread=False,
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

    def executar_leitura(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """
        Executa consulta somente leitura:
        - Em `MEMORIA`: serializa sob `self.lock` na conexão mestra sem fechá-la.
        - Em `DISCO_WAL`: abre conexão `?mode=ro`, executa `fn`, e fecha no `finally`.
        """
        if self.modo == ModoBancoSQLite.MEMORIA:
            with self.lock:
                return fn(self.conexao)

        uri_ro = Path(os.path.abspath(self.db_path)).as_uri() + "?mode=ro"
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

    def fechar(self) -> None:
        """Executa checkpoint final de truncamento quando em disco e fecha a conexão mestra."""
        with self.lock:
            if self.modo == ModoBancoSQLite.DISCO_WAL:
                try:
                    self.conexao.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                except sqlite3.OperationalError as exc:
                    logger.debug("Checkpoint final WAL ignorado por leitor ativo: %s", exc)
            self.conexao.close()
