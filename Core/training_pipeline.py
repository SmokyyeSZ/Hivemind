"""
========================================================================================
HIVEMIND — PIPELINE DE ACUMULAÇÃO E CURADORIA DE DADOS DE TREINAMENTO
Arquivo: Core/training_pipeline.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. Acumulação Autônoma: Registra interações de inferência LLM estruturadas no SQLite.
2. Deduplicação Criptográfica: Valida SHA-256 do contexto antes de gravar novo registro.
3. Curadoria e Feedback Humano: Suporta anotações do operador (0=pendente, 1=aprovado, -1=rejeitado).
4. Exportação Multiformato: Gera datasets para fine-tuning (JSONL, Alpaca, ChatML) sem apagar o banco.
========================================================================================
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import threading
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar

logger = logging.getLogger("Hivemind.TrainingPipeline")
T = TypeVar("T")


class TrainingPipeline:
    """
    Sistema de captura contínua, deduplicação e curadoria de pares input/output
    gerados pela MotherMind para exportação e fine-tuning futuro (LoRA/QLoRA).
    """

    SYSTEM_PROMPT_MOTHERMIND = (
        "Você é a MotherMind, Meta-Córtex Soberano do HIVEMIND (FACOM/UFU). "
        "Governa o enxame bioinspirado sob as regras de integridade epistêmica e Regra 4. "
        "Responda sempre em JSON válido com schema estrito."
    )

    def __init__(
        self,
        db_conn: sqlite3.Connection,
        db_lock: Optional[threading.RLock] = None,
        db_gateway: Optional[Any] = None,
    ) -> None:
        self.db_conn = db_conn
        self.db_lock = db_lock if db_lock is not None else threading.RLock()
        self.db_gateway = db_gateway
        self._inicializar_tabela()

    def _executar_leitura(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        if self.db_gateway is not None:
            return self.db_gateway.executar_leitura(fn)
        with self.db_lock:
            return fn(self.db_conn)

    def _executar_escrita(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        if self.db_gateway is not None:
            with self.db_gateway.transacao_escrita() as conn:
                return fn(conn)
        with self.db_lock:
            iniciou_tx = not self.db_conn.in_transaction
            try:
                res = fn(self.db_conn)
            except Exception:
                if iniciou_tx and self.db_conn.in_transaction:
                    self.db_conn.rollback()
                raise
            else:
                if iniciou_tx and self.db_conn.in_transaction:
                    self.db_conn.commit()
                return res

    def _inicializar_tabela(self) -> None:
        """Cria a tabela dataset_treinamento com índices de desduplicação."""
        def _op(conn: sqlite3.Connection) -> None:
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS dataset_treinamento (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp       TEXT    NOT NULL,
                    tipo_chamada    TEXT    NOT NULL,
                    contexto_json   TEXT    NOT NULL,
                    resposta_json   TEXT    NOT NULL,
                    confianca       REAL    NOT NULL,
                    aprovado        INTEGER DEFAULT 0,
                    anotacao        TEXT,
                    hash_contexto   TEXT    NOT NULL
                )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_ds_hash ON dataset_treinamento(hash_contexto)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_ds_aprovado ON dataset_treinamento(aprovado)")

        self._executar_escrita(_op)

    def registrar_interacao(
        self,
        tipo_chamada: str,
        contexto: Dict[str, Any],
        resposta: Dict[str, Any],
        confianca: float,
    ) -> int:
        """
        Registra uma interação no dataset de treinamento com deduplicação por SHA-256.
        Retorna o ID do registro inserido ou do registro pré-existente.
        """
        contexto_str = json.dumps(contexto, sort_keys=True, ensure_ascii=False)
        resposta_str = json.dumps(resposta, sort_keys=True, ensure_ascii=False)
        hash_ctx = hashlib.sha256(contexto_str.encode("utf-8")).hexdigest()
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        def _op(conn: sqlite3.Connection) -> Tuple[int, bool]:
            cur = conn.cursor()
            cur.execute("SELECT id, anotacao FROM dataset_treinamento WHERE hash_contexto = ?", (hash_ctx,))
            existente = cur.fetchone()

            if existente:
                id_existente, anotacao_atual = existente[0], existente[1] or ""
                nova_anotacao = f"{anotacao_atual} [recorrência detectada]".strip()
                cur.execute("""
                    UPDATE dataset_treinamento
                    SET anotacao = ?, confianca = MAX(confianca, ?)
                    WHERE id = ?
                """, (nova_anotacao, confianca, id_existente))
                return int(id_existente), True

            cur.execute("""
                INSERT INTO dataset_treinamento
                (timestamp, tipo_chamada, contexto_json, resposta_json, confianca, aprovado, anotacao, hash_contexto)
                VALUES (?, ?, ?, ?, ?, 0, '', ?)
            """, (agora, tipo_chamada, contexto_str, resposta_str, confianca, hash_ctx))
            return int(cur.lastrowid), False

        reg_id, duplicado = self._executar_escrita(_op)
        if duplicado:
            logger.info(f"[TRAINING-PIPELINE] Contexto duplicado (hash {hash_ctx[:8]}...). Registro {reg_id} atualizado.")
        else:
            logger.info(f"[TRAINING-PIPELINE] Nova interação registrada: ID {reg_id} ({tipo_chamada}).")
        return reg_id

    def aprovar_interacao(self, id_registro: int, anotacao: str = "") -> None:
        """Marca o registro como aprovado (aprovado = 1) com anotação opcional."""
        def _op(conn: sqlite3.Connection) -> None:
            cur = conn.cursor()
            cur.execute("""
                UPDATE dataset_treinamento
                SET aprovado = 1, anotacao = CASE WHEN ? != '' THEN ? ELSE anotacao END
                WHERE id = ?
            """, (anotacao, anotacao, id_registro))

        self._executar_escrita(_op)
        logger.info(f"[TRAINING-PIPELINE] Interação ID {id_registro} APROVADA.")

    def rejeitar_interacao(self, id_registro: int, anotacao: str = "") -> None:
        """Marca o registro como rejeitado (aprovado = -1) com justificativa."""
        def _op(conn: sqlite3.Connection) -> None:
            cur = conn.cursor()
            cur.execute("""
                UPDATE dataset_treinamento
                SET aprovado = -1, anotacao = CASE WHEN ? != '' THEN ? ELSE anotacao END
                WHERE id = ?
            """, (anotacao, anotacao, id_registro))

        self._executar_escrita(_op)
        logger.info(f"[TRAINING-PIPELINE] Interação ID {id_registro} REJEITADA.")

    def exportar_dataset(
        self,
        caminho_saida: str,
        apenas_aprovados: bool = True,
        formato: str = "jsonl",
        system_prompt_custom: Optional[str] = None,
        tipo_filtro: Optional[str] = None,
    ) -> int:
        """
        Exporta pares de treino acumulados em formato JSONL, Alpaca ou ChatML.
        Operação estritamente somente leitura (não altera nem remove registros).
        """
        def _ler_linhas(conn: sqlite3.Connection) -> List[Any]:
            cur = conn.cursor()
            filtros: List[str] = []
            params: List[Any] = []
            if apenas_aprovados:
                filtros.append("aprovado = 1")
            else:
                filtros.append("aprovado >= 0")
            if tipo_filtro:
                filtros.append("tipo_chamada = ?")
                params.append(str(tipo_filtro).strip())
            clausula = " AND ".join(filtros)
            cur.execute(f"""
                SELECT tipo_chamada, contexto_json, resposta_json, anotacao
                FROM dataset_treinamento
                WHERE {clausula}
                ORDER BY id ASC
            """, tuple(params))
            return cur.fetchall()

        linhas = self._executar_leitura(_ler_linhas)
        registros_saida: List[Any] = []
        sys_prompt_eff = system_prompt_custom or self.SYSTEM_PROMPT_MOTHERMIND

        for row in linhas:
            tipo_chamada, ctx_raw, resp_raw, nota = row[0], row[1], row[2], row[3]

            if formato == "alpaca":
                registros_saida.append({
                    "instruction": f"Deliberação do Meta-Córtex Soberano HIVEMIND para: {tipo_chamada}",
                    "input": ctx_raw,
                    "output": resp_raw,
                })
            elif formato == "chatml":
                registros_saida.append({
                    "messages": [
                        {"role": "system", "content": sys_prompt_eff},
                        {"role": "user", "content": ctx_raw},
                        {"role": "assistant", "content": resp_raw},
                    ]
                })
            else:  # 'jsonl' padrão
                registros_saida.append({
                    "prompt": f"<tipo>{tipo_chamada}</tipo>\n<contexto>\n{ctx_raw}\n</contexto>",
                    "completion": resp_raw,
                })

        dir_pai = os.path.dirname(os.path.abspath(caminho_saida))
        if dir_pai:
            os.makedirs(dir_pai, exist_ok=True)

        with open(caminho_saida, "w", encoding="utf-8") as f:
            if formato == "alpaca":
                json.dump(registros_saida, f, ensure_ascii=False, indent=2)
            else:
                for item in registros_saida:
                    f.write(json.dumps(item, ensure_ascii=False) + "\n")

        logger.info(f"[TRAINING-PIPELINE] Exportados {len(registros_saida)} registros para '{caminho_saida}'.")
        return len(registros_saida)

    def estatisticas(self) -> Dict[str, Any]:
        """Calcula o panorama métrico do dataset de treinamento no banco SQLite."""
        def _op(conn: sqlite3.Connection) -> Dict[str, Any]:
            cur = conn.cursor()

            cur.execute("SELECT COUNT(*) FROM dataset_treinamento")
            total = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM dataset_treinamento WHERE aprovado = 1")
            aprovados = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM dataset_treinamento WHERE aprovado = -1")
            rejeitados = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM dataset_treinamento WHERE aprovado = 0")
            pendentes = cur.fetchone()[0]

            cur.execute("SELECT tipo_chamada, COUNT(*) FROM dataset_treinamento GROUP BY tipo_chamada")
            por_tipo = {r[0]: r[1] for r in cur.fetchall()}

            return {
                "total": total,
                "aprovados": aprovados,
                "rejeitados": rejeitados,
                "pendentes": pendentes,
                "por_tipo_chamada": por_tipo,
            }

        return self._executar_leitura(_op)
