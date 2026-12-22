"""
========================================================================================
HIVEMIND — MOTOR DE POLÍTICAS CONFIGURÁVEIS (PAP CRUD + PDP DETERMINÍSTICO)
Arquivo: Core/policy_engine.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES (Adendo Extensibilidade Sem Travas Ocultas):
1. Zero travas hardcoded no código-fonte: se não houver regras ativas em `policy_rules`,
   `avaliar(...)` opera em modo aberto (`permitido=True`, `SEM_REGRAS_ATIVAS_MODO_ABERTO`).
2. CRUD completo (criar, listar, obter, editar, ativar/desativar, remover, limpar_todas_regras)
   e configuração dinâmica em `colony_runtime_config` (`max_spores`, `capacidade_fila`, etc.).
3. Precedência formal: `DENY` explícito prevalece sobre `ALLOW`; havendo regras `ALLOW` ativas
   sem nenhum match de `ALLOW`, aplica default-deny condicional (`FORA_DO_ESCOPO_ALLOW_ATIVO`).
========================================================================================
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import fnmatch
import hashlib
import ipaddress
import json
import logging
import re
import sqlite3
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Sequence, Tuple, Union
import urllib.parse

try:
    from Core.sqlite_gateway import GerenciadorSQLiteWAL
except ImportError:
    from sqlite_gateway import GerenciadorSQLiteWAL  # type: ignore

logger = logging.getLogger("Hivemind.PolicyEngine")

MOTIVO_POLICY_ENGINE_AUSENTE: str = "POLICY_ENGINE_AUSENTE_FAIL_CLOSED"
MOTIVO_ERRO_AVALIACAO_POLITICA: str = "ERRO_AVALIACAO_POLITICA_FAIL_CLOSED"

_DEFAULTS_CONFIG_COLONIA: Dict[str, str] = {
    "max_spores": "5",
    "capacidade_fila": "64",
    "default_timeout_s": "15.0",
    "rate_limit_global_por_min": "0",
    "cb_limiar_falhas": "3",
    "cb_janela_reset_s": "30.0",
    "web_max_rotas_crawl": "0",
    "web_profundidade_crawl": "0",
    "versao_politica": "1",
}

_CAMPOS_EDITAVEIS_REGRA = frozenset(
    {
        "nome",
        "efeito",
        "prioridade",
        "escopo_alvos",
        "portas",
        "ferramentas",
        "rate_limit_por_min",
        "timeout_max_s",
        "ativa",
        "descricao",
    }
)


class EfeitoPolitica(str, Enum):
    """Efeito de decisão suportado por cada regra de política."""

    ALLOW = "ALLOW"
    DENY = "DENY"


@dataclass(frozen=True)
class RegraPolitica:
    """Representação tipada imutável de uma linha da tabela `policy_rules`."""

    id: int
    nome: str
    efeito: EfeitoPolitica
    prioridade: int
    escopo_alvos: Tuple[str, ...]
    portas: Tuple[int, ...]
    ferramentas: Tuple[str, ...]
    rate_limit_por_min: int
    timeout_max_s: float
    ativa: bool
    descricao: str
    criado_em: str
    atualizado_em: str


@dataclass(frozen=True)
class ConfigColoniaViva:
    """Configuração operacional dinâmica da Colônia Viva persistida em WAL."""

    max_spores: int
    capacidade_fila: int
    default_timeout_s: float
    rate_limit_global_por_min: int
    cb_limiar_falhas: int
    cb_janela_reset_s: float
    versao_politica: int
    web_max_rotas_crawl: int = 0
    web_profundidade_crawl: int = 0


@dataclass(frozen=True)
class DecisaoPolitica:
    """Decisão emitida pelo PDP e fixada criptograficamente no HMAC do Token."""

    permitido: bool
    motivo: str
    regra_aplicada: Optional[str]
    efeito_aplicado: Optional[EfeitoPolitica]
    timeout_efetivo_s: float
    rate_limit_efetivo: int
    politica_hash: str
    total_regras_ativas: int


class PolicyEngine:
    """Policy Administration Point (PAP) e Policy Decision Point (PDP) em SQLite WAL."""

    def __init__(self, db_gateway: GerenciadorSQLiteWAL) -> None:
        self.db_gateway = db_gateway
        self._rate_lock = threading.RLock()
        self._janelas_rate: Dict[str, Deque[float]] = {}
        self._cache_lock = threading.Lock()
        self._cache_versao: Optional[int] = None
        self._cache_regras: Tuple[RegraPolitica, ...] = tuple()
        self._cache_config: Optional[ConfigColoniaViva] = None
        self._inicializar_esquema()

    def _inicializar_esquema(self) -> None:
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        def _criar(conn: sqlite3.Connection) -> None:
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS policy_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    nome TEXT NOT NULL UNIQUE,
                    efeito TEXT NOT NULL CHECK(efeito IN ('ALLOW','DENY')),
                    prioridade INTEGER NOT NULL DEFAULT 100,
                    escopo_alvos_json TEXT NOT NULL,
                    portas_json TEXT NOT NULL,
                    ferramentas_json TEXT NOT NULL,
                    rate_limit_por_min INTEGER NOT NULL DEFAULT 0,
                    timeout_max_s REAL NOT NULL DEFAULT 0.0,
                    ativa INTEGER NOT NULL DEFAULT 1,
                    descricao TEXT NOT NULL DEFAULT '',
                    criado_em TEXT NOT NULL,
                    atualizado_em TEXT NOT NULL
                )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_policy_ativa ON policy_rules(ativa, prioridade)")
            cur.execute("""
                CREATE TABLE IF NOT EXISTS colony_runtime_config (
                    chave TEXT PRIMARY KEY,
                    valor TEXT NOT NULL,
                    atualizado_em TEXT NOT NULL
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS policy_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    acao TEXT NOT NULL,
                    detalhe_json TEXT NOT NULL
                )
            """)
            for chave, valor in _DEFAULTS_CONFIG_COLONIA.items():
                cur.execute(
                    """
                    INSERT OR IGNORE INTO colony_runtime_config (chave, valor, atualizado_em)
                    VALUES (?, ?, ?)
                    """,
                    (chave, valor, agora),
                )

        with self.db_gateway.transacao_escrita() as conn:
            _criar(conn)

    @staticmethod
    def _incrementar_versao_conn(conn: sqlite3.Connection, agora: str) -> int:
        row = conn.execute(
            "SELECT valor FROM colony_runtime_config WHERE chave = 'versao_politica'"
        ).fetchone()
        versao_atual = int(row[0]) if row and str(row[0]).isdigit() else 1
        nova_versao = versao_atual + 1
        conn.execute(
            """
            INSERT INTO colony_runtime_config (chave, valor, atualizado_em)
            VALUES ('versao_politica', ?, ?)
            ON CONFLICT(chave) DO UPDATE SET valor = excluded.valor, atualizado_em = excluded.atualizado_em
            """,
            (str(nova_versao), agora),
        )
        return nova_versao

    @staticmethod
    def _auditar_conn(
        conn: sqlite3.Connection, agora: str, acao: str, detalhe: Dict[str, Any]
    ) -> None:
        conn.execute(
            """
            INSERT INTO policy_audit_log (timestamp, acao, detalhe_json)
            VALUES (?, ?, ?)
            """,
            (agora, acao, json.dumps(detalhe, ensure_ascii=False, default=str)),
        )

    def registrar_evento_auditoria(self, acao: str, detalhe: Dict[str, Any]) -> None:
        """Persiste um evento de auditoria governança/deliberação em `policy_audit_log` via WAL."""
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.db_gateway.transacao_escrita() as conn:
            self._auditar_conn(conn, agora, str(acao), dict(detalhe))

    @staticmethod
    def _normalizar_efeito(efeito: Union[str, EfeitoPolitica]) -> EfeitoPolitica:
        if isinstance(efeito, EfeitoPolitica):
            return efeito
        texto = str(efeito or "").strip().upper()
        try:
            return EfeitoPolitica(texto)
        except ValueError as exc:
            raise ValueError(f"Efeito de política inválido: {efeito!r}. Use ALLOW ou DENY.") from exc

    @staticmethod
    def _normalizar_alvos(escopo_alvos: Sequence[str]) -> Tuple[str, ...]:
        if isinstance(escopo_alvos, str):
            escopo_alvos = (escopo_alvos,)
        lista = tuple(str(a).strip() for a in escopo_alvos if str(a).strip())
        if not lista:
            raise ValueError("escopo_alvos não pode ser vazio (use ('*',) para curinga).")
        for item in lista:
            if item in ("*", "local"):
                continue
            if any(ch.isspace() or ord(ch) < 32 for ch in item):
                raise ValueError(f"Escopo de alvo inválido (caracteres proibidos): {item!r}")
            if "/" in item:
                try:
                    ipaddress.ip_network(item, strict=False)
                except ValueError as exc:
                    raise ValueError(f"CIDR inválido em escopo_alvos: {item!r}") from exc
                continue
            partes = item.split(".")
            if len(partes) == 4 and all(p.isdigit() for p in partes):
                try:
                    ipaddress.ip_address(item)
                except ValueError as exc:
                    raise ValueError(f"Endereço IPv4 inválido em escopo_alvos: {item!r}") from exc
                continue
            if item.startswith("["):
                if "]:" in item:
                    host_v6, porta_v6 = item[1:].split("]:", 1)
                    if not porta_v6.isdigit() or not (1 <= int(porta_v6) <= 65535):
                        raise ValueError(f"Porta inválida em escopo IPv6: {item!r}")
                    try:
                        ipaddress.ip_address(host_v6)
                    except ValueError as exc:
                        raise ValueError(f"IPv6 inválido em escopo_alvos: {item!r}") from exc
                    continue
                if item.endswith("]"):
                    try:
                        ipaddress.ip_address(item[1:-1])
                    except ValueError as exc:
                        raise ValueError(f"IPv6 inválido em escopo_alvos: {item!r}") from exc
                    continue
                raise ValueError(f"IPv6 com colchetes malformado em escopo_alvos: {item!r}")
            if ":" in item and "*" not in item and not re.match(r"^[a-zA-Z0-9._-]+:\d+$", item):
                try:
                    ipaddress.ip_address(item)
                except ValueError as exc:
                    raise ValueError(f"IPv6/alvo inválido em escopo_alvos: {item!r}") from exc
                continue
            if not re.match(r"^[a-zA-Z0-9._*?:-]+$", item):
                raise ValueError(f"Hostname/padrão inválido em escopo_alvos: {item!r}")
        return lista

    @staticmethod
    def _normalizar_portas(portas: Sequence[int]) -> Tuple[int, ...]:
        resultado: List[int] = []
        for p in portas:
            if isinstance(p, bool):
                raise ValueError(f"Porta inválida: {p!r}")
            try:
                p_int = int(p)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Porta inválida: {p!r}") from exc
            if not (1 <= p_int <= 65535):
                raise ValueError(f"Porta fora do intervalo TCP/UDP válido (1..65535): {p_int}")
            if p_int not in resultado:
                resultado.append(p_int)
        return tuple(resultado)

    @staticmethod
    def _normalizar_ferramentas(ferramentas: Sequence[str]) -> Tuple[str, ...]:
        if isinstance(ferramentas, str):
            ferramentas = (ferramentas,)
        lista = tuple(str(f).strip() for f in ferramentas if str(f).strip())
        if not lista:
            raise ValueError("ferramentas não pode ser vazio (use ('*',) para curinga).")
        return lista

    @staticmethod
    def _row_para_regra(row: Tuple[Any, ...]) -> RegraPolitica:
        return RegraPolitica(
            id=int(row[0]),
            nome=str(row[1]),
            efeito=EfeitoPolitica(str(row[2])),
            prioridade=int(row[3]),
            escopo_alvos=tuple(json.loads(str(row[4]))),
            portas=tuple(int(p) for p in json.loads(str(row[5]))),
            ferramentas=tuple(json.loads(str(row[6]))),
            rate_limit_por_min=int(row[7]),
            timeout_max_s=float(row[8]),
            ativa=bool(row[9]),
            descricao=str(row[10] or ""),
            criado_em=str(row[11]),
            atualizado_em=str(row[12]),
        )

    def _invalidar_cache(self) -> None:
        with self._cache_lock:
            self._cache_versao = None
            self._cache_config = None
            self._cache_regras = tuple()

    def criar_regra(
        self,
        nome: str,
        efeito: Union[str, EfeitoPolitica],
        escopo_alvos: Sequence[str] = ("*",),
        portas: Sequence[int] = (),
        ferramentas: Sequence[str] = ("*",),
        prioridade: int = 100,
        rate_limit_por_min: int = 0,
        timeout_max_s: float = 0.0,
        ativa: bool = True,
        descricao: str = "",
    ) -> RegraPolitica:
        """Cria e persiste nova regra de política com validação sintática completa."""
        nome_limpo = str(nome or "").strip()
        if not nome_limpo:
            raise ValueError("Nome da regra não pode ser vazio.")
        efeito_enum = self._normalizar_efeito(efeito)
        alvos_norm = self._normalizar_alvos(escopo_alvos)
        portas_norm = self._normalizar_portas(portas)
        tools_norm = self._normalizar_ferramentas(ferramentas)
        rate_int = int(rate_limit_por_min)
        timeout_flt = float(timeout_max_s)
        if rate_int < 0 or timeout_flt < 0.0:
            raise ValueError("rate_limit_por_min e timeout_max_s não podem ser negativos.")

        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        alvos_json = json.dumps(list(alvos_norm), ensure_ascii=False)
        portas_json = json.dumps(list(portas_norm))
        tools_json = json.dumps(list(tools_norm), ensure_ascii=False)

        def _op(conn: sqlite3.Connection) -> RegraPolitica:
            cur = conn.cursor()
            try:
                cur.execute(
                    """
                    INSERT INTO policy_rules (
                        nome, efeito, prioridade, escopo_alvos_json, portas_json,
                        ferramentas_json, rate_limit_por_min, timeout_max_s,
                        ativa, descricao, criado_em, atualizado_em
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        nome_limpo,
                        efeito_enum.value,
                        int(prioridade),
                        alvos_json,
                        portas_json,
                        tools_json,
                        rate_int,
                        timeout_flt,
                        1 if ativa else 0,
                        str(descricao or ""),
                        agora,
                        agora,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"Já existe regra com nome '{nome_limpo}'.") from exc

            reg_id = int(cur.lastrowid)
            row = cur.execute(
                """
                SELECT id, nome, efeito, prioridade, escopo_alvos_json, portas_json,
                       ferramentas_json, rate_limit_por_min, timeout_max_s,
                       ativa, descricao, criado_em, atualizado_em
                FROM policy_rules WHERE id = ?
                """,
                (reg_id,),
            ).fetchone()
            assert row is not None
            regra = self._row_para_regra(row)
            self._incrementar_versao_conn(conn, agora)
            self._auditar_conn(conn, agora, "CRIAR_REGRA", {"nome": regra.nome, "efeito": regra.efeito.value})
            return regra

        with self.db_gateway.transacao_escrita() as conn:
            res = _op(conn)
        self._invalidar_cache()
        return res

    def _ler_regras_conn(
        self, conn: sqlite3.Connection, apenas_ativas: bool = False
    ) -> List[RegraPolitica]:
        sql = """
            SELECT id, nome, efeito, prioridade, escopo_alvos_json, portas_json,
                   ferramentas_json, rate_limit_por_min, timeout_max_s,
                   ativa, descricao, criado_em, atualizado_em
            FROM policy_rules
        """
        if apenas_ativas:
            sql += " WHERE ativa = 1"
        sql += " ORDER BY prioridade DESC, id ASC"
        return [self._row_para_regra(r) for r in conn.execute(sql).fetchall()]

    def listar_regras(self, apenas_ativas: bool = False) -> List[RegraPolitica]:
        """Lista regras persistidas ordenadas por prioridade decrescente e ID."""
        return self.db_gateway.executar_leitura(
            lambda conn: self._ler_regras_conn(conn, apenas_ativas=apenas_ativas)
        )

    def _buscar_id_ou_nome_sql(self, identificador: Union[int, str]) -> Tuple[str, Any]:
        if isinstance(identificador, int) and not isinstance(identificador, bool):
            return "id = ?", identificador
        txt = str(identificador or "").strip()
        if txt.isdigit():
            return "id = ? OR nome = ?", (int(txt), txt)
        return "nome = ?", (txt,)

    def obter_regra(self, identificador: Union[int, str]) -> Optional[RegraPolitica]:
        """Recupera uma regra pelo ID inteiro ou nome único."""
        where_sql, params = self._buscar_id_ou_nome_sql(identificador)
        params_tuple = params if isinstance(params, tuple) else (params,)

        def _ler(conn: sqlite3.Connection) -> Optional[RegraPolitica]:
            row = conn.execute(
                f"""
                SELECT id, nome, efeito, prioridade, escopo_alvos_json, portas_json,
                       ferramentas_json, rate_limit_por_min, timeout_max_s,
                       ativa, descricao, criado_em, atualizado_em
                FROM policy_rules WHERE {where_sql}
                """,
                params_tuple,
            ).fetchone()
            return self._row_para_regra(row) if row else None

        return self.db_gateway.executar_leitura(_ler)

    def editar_regra(
        self, identificador: Union[int, str], **campos_atualizados: Any
    ) -> RegraPolitica:
        """Edita atomicamente campos permitidos de uma regra existente."""
        if not campos_atualizados:
            raise ValueError("Informe ao menos um campo para editar_regra.")
        desconhecidos = set(campos_atualizados.keys()) - _CAMPOS_EDITAVEIS_REGRA
        if desconhecidos:
            raise ValueError(f"Campos inválidos em editar_regra: {sorted(desconhecidos)}")

        atual = self.obter_regra(identificador)
        if atual is None:
            raise LookupError(f"Regra de política '{identificador}' não encontrada.")

        novo_nome = str(campos_atualizados.get("nome", atual.nome)).strip()
        if not novo_nome:
            raise ValueError("nome não pode ser vazio.")
        novo_efeito = (
            self._normalizar_efeito(campos_atualizados["efeito"])
            if "efeito" in campos_atualizados
            else atual.efeito
        )
        nova_prio = int(campos_atualizados.get("prioridade", atual.prioridade))
        novos_alvos = (
            self._normalizar_alvos(campos_atualizados["escopo_alvos"])
            if "escopo_alvos" in campos_atualizados
            else atual.escopo_alvos
        )
        novas_portas = (
            self._normalizar_portas(campos_atualizados["portas"])
            if "portas" in campos_atualizados
            else atual.portas
        )
        novas_tools = (
            self._normalizar_ferramentas(campos_atualizados["ferramentas"])
            if "ferramentas" in campos_atualizados
            else atual.ferramentas
        )
        novo_rate = int(campos_atualizados.get("rate_limit_por_min", atual.rate_limit_por_min))
        novo_to = float(campos_atualizados.get("timeout_max_s", atual.timeout_max_s))
        if novo_rate < 0 or novo_to < 0.0:
            raise ValueError("rate_limit_por_min e timeout_max_s não podem ser negativos.")
        nova_ativa = bool(campos_atualizados.get("ativa", atual.ativa))
        nova_desc = str(campos_atualizados.get("descricao", atual.descricao))
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        def _op(conn: sqlite3.Connection) -> RegraPolitica:
            try:
                conn.execute(
                    """
                    UPDATE policy_rules
                    SET nome = ?, efeito = ?, prioridade = ?, escopo_alvos_json = ?,
                        portas_json = ?, ferramentas_json = ?, rate_limit_por_min = ?,
                        timeout_max_s = ?, ativa = ?, descricao = ?, atualizado_em = ?
                    WHERE id = ?
                    """,
                    (
                        novo_nome,
                        novo_efeito.value,
                        nova_prio,
                        json.dumps(list(novos_alvos), ensure_ascii=False),
                        json.dumps(list(novas_portas)),
                        json.dumps(list(novas_tools), ensure_ascii=False),
                        novo_rate,
                        novo_to,
                        1 if nova_ativa else 0,
                        nova_desc,
                        agora,
                        atual.id,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"Conflito de nome único ao editar regra: '{novo_nome}'") from exc
            row = conn.execute(
                """
                SELECT id, nome, efeito, prioridade, escopo_alvos_json, portas_json,
                       ferramentas_json, rate_limit_por_min, timeout_max_s,
                       ativa, descricao, criado_em, atualizado_em
                FROM policy_rules WHERE id = ?
                """,
                (atual.id,),
            ).fetchone()
            assert row is not None
            regra = self._row_para_regra(row)
            self._incrementar_versao_conn(conn, agora)
            self._auditar_conn(conn, agora, "EDITAR_REGRA", {"id": atual.id, "nome": regra.nome})
            return regra

        with self.db_gateway.transacao_escrita() as conn:
            res = _op(conn)
        self._invalidar_cache()
        return res

    def definir_ativa(self, identificador: Union[int, str], ativa: bool) -> RegraPolitica:
        """Ativa ou desativa uma regra existente sem removê-la."""
        return self.editar_regra(identificador, ativa=bool(ativa))

    def remover_regra(self, identificador: Union[int, str]) -> bool:
        """Remove uma regra específica por ID ou nome."""
        atual = self.obter_regra(identificador)
        if atual is None:
            return False
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute("DELETE FROM policy_rules WHERE id = ?", (atual.id,))
            self._incrementar_versao_conn(conn, agora)
            self._auditar_conn(conn, agora, "REMOVER_REGRA", {"id": atual.id, "nome": atual.nome})
        self._invalidar_cache()
        return True

    def limpar_todas_regras(self) -> int:
        """Remove 100% das regras em `policy_rules` deixando a política completamente aberta."""
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.db_gateway.transacao_escrita() as conn:
            cur = conn.execute("DELETE FROM policy_rules")
            removidas = int(cur.rowcount)
            self._incrementar_versao_conn(conn, agora)
            self._auditar_conn(conn, agora, "LIMPAR_TODAS_REGRAS", {"removidas": removidas})
        with self._rate_lock:
            self._janelas_rate.clear()
        self._invalidar_cache()
        return removidas

    @staticmethod
    def _ler_config_colonia_conn(conn: sqlite3.Connection) -> ConfigColoniaViva:
        rows = conn.execute("SELECT chave, valor FROM colony_runtime_config").fetchall()
        mapa = dict(_DEFAULTS_CONFIG_COLONIA)
        for k, v in rows:
            mapa[str(k)] = str(v)
        return ConfigColoniaViva(
            max_spores=max(1, int(mapa["max_spores"])),
            capacidade_fila=max(1, int(mapa["capacidade_fila"])),
            default_timeout_s=float(mapa["default_timeout_s"]),
            rate_limit_global_por_min=max(0, int(mapa["rate_limit_global_por_min"])),
            cb_limiar_falhas=max(1, int(mapa["cb_limiar_falhas"])),
            cb_janela_reset_s=float(mapa["cb_janela_reset_s"]),
            versao_politica=max(1, int(mapa.get("versao_politica", mapa.get("versaopolitica", "1")))),
            web_max_rotas_crawl=max(0, int(mapa.get("web_max_rotas_crawl", "0"))),
            web_profundidade_crawl=max(0, int(mapa.get("web_profundidade_crawl", "0"))),
        )

    def obter_config_colonia(self) -> ConfigColoniaViva:
        """Lê `ConfigColoniaViva` da tabela `colony_runtime_config`."""
        return self.db_gateway.executar_leitura(self._ler_config_colonia_conn)

    def atualizar_config_colonia(self, **kwargs: Any) -> ConfigColoniaViva:
        """Atualiza parâmetros operacionais dinâmicos validando limites mínimos seguros."""
        permitidas = {
            "max_spores",
            "capacidade_fila",
            "default_timeout_s",
            "rate_limit_global_por_min",
            "cb_limiar_falhas",
            "cb_janela_reset_s",
            "web_max_rotas_crawl",
            "web_profundidade_crawl",
        }
        invalidas = set(kwargs.keys()) - permitidas
        if invalidas:
            raise ValueError(f"Chaves de configuração desconhecidas: {sorted(invalidas)}")
        if not kwargs:
            return self.obter_config_colonia()

        atual = self.obter_config_colonia()
        novo_max = int(kwargs.get("max_spores", atual.max_spores))
        nova_cap = int(kwargs.get("capacidade_fila", atual.capacidade_fila))
        novo_to = float(kwargs.get("default_timeout_s", atual.default_timeout_s))
        novo_rate = int(kwargs.get("rate_limit_global_por_min", atual.rate_limit_global_por_min))
        novo_cb_lim = int(kwargs.get("cb_limiar_falhas", atual.cb_limiar_falhas))
        novo_cb_win = float(kwargs.get("cb_janela_reset_s", atual.cb_janela_reset_s))
        novo_web_rotas = int(kwargs.get("web_max_rotas_crawl", atual.web_max_rotas_crawl))
        novo_web_prof = int(kwargs.get("web_profundidade_crawl", atual.web_profundidade_crawl))

        if novo_max < 1 or nova_cap < 1:
            raise ValueError("max_spores e capacidade_fila devem ser >= 1.")
        if novo_to <= 0.0 or novo_cb_win <= 0.0:
            raise ValueError("default_timeout_s e cb_janela_reset_s devem ser > 0.0.")
        if novo_rate < 0 or novo_cb_lim < 1:
            raise ValueError("rate_limit_global_por_min >= 0 e cb_limiar_falhas >= 1 requeridos.")
        if novo_web_rotas < 0 or novo_web_prof < 0:
            raise ValueError("web_max_rotas_crawl e web_profundidade_crawl devem ser >= 0.")

        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        valores_persistir = {
            "max_spores": str(novo_max),
            "capacidade_fila": str(nova_cap),
            "default_timeout_s": str(novo_to),
            "rate_limit_global_por_min": str(novo_rate),
            "cb_limiar_falhas": str(novo_cb_lim),
            "cb_janela_reset_s": str(novo_cb_win),
            "web_max_rotas_crawl": str(novo_web_rotas),
            "web_profundidade_crawl": str(novo_web_prof),
        }
        with self.db_gateway.transacao_escrita() as conn:
            for k, v in valores_persistir.items():
                conn.execute(
                    """
                    INSERT INTO colony_runtime_config (chave, valor, atualizado_em)
                    VALUES (?, ?, ?)
                    ON CONFLICT(chave) DO UPDATE SET valor = excluded.valor, atualizado_em = excluded.atualizado_em
                    """,
                    (k, v, agora),
                )
            self._incrementar_versao_conn(conn, agora)
            self._auditar_conn(conn, agora, "ATUALIZAR_CONFIG", valores_persistir)

        self._invalidar_cache()
        return self.obter_config_colonia()

    def _carregar_estado_pdp(self) -> Tuple[ConfigColoniaViva, Tuple[RegraPolitica, ...]]:
        """Sincroniza snapshot único por versão (consistente inclusive entre múltiplos processos WAL)."""
        def _ler_snapshot(
            conn: sqlite3.Connection,
        ) -> Tuple[bool, int, ConfigColoniaViva, Tuple[RegraPolitica, ...]]:
            row = conn.execute(
                "SELECT valor FROM colony_runtime_config WHERE chave = 'versao_politica'"
            ).fetchone()
            versao_db = int(row[0]) if row and str(row[0]).isdigit() else 1
            with self._cache_lock:
                if (
                    self._cache_versao == versao_db
                    and self._cache_config is not None
                ):
                    return True, versao_db, self._cache_config, self._cache_regras
            cfg_lida = self._ler_config_colonia_conn(conn)
            regras_lidas = tuple(self._ler_regras_conn(conn, apenas_ativas=True))
            return False, cfg_lida.versao_politica, cfg_lida, regras_lidas

        hit, versao_lida, cfg, regras = self.db_gateway.executar_leitura(_ler_snapshot)
        if hit:
            return cfg, regras
        with self._cache_lock:
            self._cache_versao = versao_lida
            self._cache_config = cfg
            self._cache_regras = regras
        return cfg, regras

    @staticmethod
    def _extrair_host_e_porta_alvo(alvo_recurso: str) -> Tuple[str, Optional[int]]:
        txt = str(alvo_recurso or "").strip()
        if "://" in txt:
            parsed = urllib.parse.urlparse(txt)
            if parsed.hostname:
                try:
                    return parsed.hostname, parsed.port
                except ValueError:
                    return parsed.hostname, None
        if "@" in txt:
            txt = txt.rsplit("@", 1)[1].strip()
        if txt.startswith("[") and "]" in txt:
            idx = txt.index("]")
            host = txt[1:idx].strip()
            resto = txt[idx + 1 :].strip()
            if resto.startswith(":") and resto[1:].isdigit():
                return host, int(resto[1:])
            return host, None
        if ":" in txt and txt.count(":") == 1:
            host_p, porta_p = txt.split(":", 1)
            if porta_p.isdigit():
                return host_p.strip(), int(porta_p)
        return txt, None

    @classmethod
    def _extrair_host_alvo(cls, alvo_recurso: str) -> str:
        return cls._extrair_host_e_porta_alvo(alvo_recurso)[0]

    @classmethod
    def _alvo_casa(
        cls,
        escopo_alvos: Tuple[str, ...],
        alvo_recurso: str,
        porta: Optional[int] = None,
    ) -> bool:
        if "*" in escopo_alvos:
            return True
        host_extr, alvo_porta = cls._extrair_host_e_porta_alvo(alvo_recurso)
        porta_eff = alvo_porta if alvo_porta is not None else porta
        alvo_norm = host_extr.lower()
        alvo_bruto_low = str(alvo_recurso or "").strip().lower()
        ip_obj: Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]] = None
        try:
            ip_obj = ipaddress.ip_address(alvo_norm)
        except ValueError:
            ip_obj = None

        for padrao in escopo_alvos:
            p_low = padrao.lower()
            if "/" in p_low:
                if ip_obj is not None:
                    try:
                        if ip_obj in ipaddress.ip_network(p_low, strict=False):
                            return True
                    except ValueError:
                        continue
            elif p_low.startswith("[") and "]" in p_low:
                idx_f = p_low.index("]")
                p_host = p_low[1:idx_f].strip()
                p_resto = p_low[idx_f + 1 :].strip()
                p_porta: Optional[int] = None
                if p_resto.startswith(":") and p_resto[1:].isdigit():
                    p_porta = int(p_resto[1:])
                try:
                    p_ip = ipaddress.ip_address(p_host)
                except ValueError:
                    continue
                if ip_obj is not None and ip_obj == p_ip:
                    if p_porta is None or porta_eff == p_porta:
                        return True
            else:
                if ip_obj is not None:
                    try:
                        p_ip_lit = ipaddress.ip_address(p_low)
                    except ValueError:
                        p_ip_lit = None
                    if p_ip_lit is not None and ip_obj == p_ip_lit:
                        return True
                if "[" in p_low or "]" in p_low:
                    if alvo_norm == p_low or alvo_bruto_low == p_low:
                        return True
                elif (
                    fnmatch.fnmatchcase(alvo_norm, p_low)
                    or fnmatch.fnmatchcase(alvo_bruto_low, p_low)
                ):
                    return True
        return False

    @staticmethod
    def _ferramenta_casa(ferramentas_regra: Tuple[str, ...], ferramenta: str) -> bool:
        if "*" in ferramentas_regra or ferramenta == "*":
            return True
        f_low = str(ferramenta or "").strip().lower()
        return any(fnmatch.fnmatchcase(f_low, p.lower()) for p in ferramentas_regra)

    @staticmethod
    def _porta_casa(portas_regra: Tuple[int, ...], porta: Optional[int]) -> bool:
        if not portas_regra:
            return True
        if porta is None:
            return False
        return int(porta) in portas_regra

    @staticmethod
    def _calcular_politica_hash(
        versao: int,
        regra_nome: Optional[str],
        efeito: Optional[EfeitoPolitica],
        permitido: bool,
        timeout_efetivo: float,
    ) -> str:
        bruto = f"v={versao}|regra={regra_nome or 'NONE'}|efeito={efeito.value if efeito else 'NONE'}|perm={int(permitido)}|to={timeout_efetivo:.3f}"
        return hashlib.sha256(bruto.encode("utf-8")).hexdigest()[:32]

    def _consumir_rate_limit(
        self,
        chave_janela: str,
        limite_por_min: int,
        agora: float,
        consumir_cota: bool = True,
    ) -> bool:
        if limite_por_min <= 0:
            return True
        with self._rate_lock:
            fila = self._janelas_rate.setdefault(chave_janela, deque())
            corte = agora - 60.0
            while fila and fila[0] < corte:
                fila.popleft()
            if len(fila) >= limite_por_min:
                return False
            if consumir_cota:
                fila.append(agora)
            return True

    def _verificar_rate_limit_global(
        self,
        cfg: ConfigColoniaViva,
        agora_ts: float,
        regra_nome: Optional[str],
        efeito: Optional[EfeitoPolitica],
        timeout_efetivo: float,
        total_ativas: int,
        consumir_cota: bool = True,
    ) -> Optional[DecisaoPolitica]:
        """Aplica `rate_limit_global_por_min` quando configurado (> 0), independente do estado das regras."""
        lim = int(cfg.rate_limit_global_por_min)
        if lim <= 0:
            return None
        if self._consumir_rate_limit("global:colonia", lim, agora_ts, consumir_cota=consumir_cota):
            return None
        p_hash = self._calcular_politica_hash(
            cfg.versao_politica, regra_nome, efeito, False, timeout_efetivo
        )
        return DecisaoPolitica(
            permitido=False,
            motivo=f"RATE_LIMIT_GLOBAL_EXCEDIDO({lim}/min)",
            regra_aplicada=regra_nome,
            efeito_aplicado=efeito,
            timeout_efetivo_s=timeout_efetivo,
            rate_limit_efetivo=lim,
            politica_hash=p_hash,
            total_regras_ativas=total_ativas,
        )

    def avaliar(
        self,
        alvo_recurso: str,
        ferramenta: str = "*",
        porta: Optional[int] = None,
        modo: str = "cli",
        agora_monotonic: Optional[float] = None,
        consumir_cota: bool = True,
    ) -> DecisaoPolitica:
        """
        Avalia uma requisição operacional no PDP:
        - Sem regras ativas -> permite sem travas ocultas (`SEM_REGRAS_ATIVAS_MODO_ABERTO`);
        - Qualquer `DENY` casado -> nega com maior prioridade (`DENY > ALLOW`);
        - Havendo `ALLOW` ativo sem match -> default-deny (`FORA_DO_ESCOPO_ALLOW_ATIVO`);
        - Com `consumir_cota=False` executa dry-run sem debitar janelas de rate limit.
        """
        if isinstance(porta, bool):
            raise ValueError(f"Porta inválida (bool não aceito como porta): {porta!r}")
        cfg, regras_ativas = self._carregar_estado_pdp()
        agora_ts = time.monotonic() if agora_monotonic is None else float(agora_monotonic)
        total_ativas = len(regras_ativas)

        if total_ativas == 0:
            veto_global = self._verificar_rate_limit_global(
                cfg, agora_ts, None, None, cfg.default_timeout_s, 0, consumir_cota=consumir_cota
            )
            if veto_global is not None:
                return veto_global
            p_hash = self._calcular_politica_hash(
                cfg.versao_politica, None, None, True, cfg.default_timeout_s
            )
            return DecisaoPolitica(
                permitido=True,
                motivo="SEM_REGRAS_ATIVAS_MODO_ABERTO",
                regra_aplicada=None,
                efeito_aplicado=None,
                timeout_efetivo_s=cfg.default_timeout_s,
                rate_limit_efetivo=cfg.rate_limit_global_por_min,
                politica_hash=p_hash,
                total_regras_ativas=0,
            )

        _, alvo_porta_extr = self._extrair_host_e_porta_alvo(alvo_recurso)
        if (
            porta is not None
            and alvo_porta_extr is not None
            and int(porta) != int(alvo_porta_extr)
        ):
            p_hash = self._calcular_politica_hash(
                cfg.versao_politica, None, None, False, cfg.default_timeout_s
            )
            return DecisaoPolitica(
                permitido=False,
                motivo=f"CONFLITO_PORTA_ALVO_EXPLICITA:porta={int(porta)}!=alvo={int(alvo_porta_extr)}",
                regra_aplicada=None,
                efeito_aplicado=None,
                timeout_efetivo_s=cfg.default_timeout_s,
                rate_limit_efetivo=0,
                politica_hash=p_hash,
                total_regras_ativas=total_ativas,
            )
        porta_eff: Optional[int] = int(porta) if porta is not None else alvo_porta_extr

        denies_casados: List[RegraPolitica] = []
        allows_casados: List[RegraPolitica] = []
        existe_allow_ativa = any(r.efeito == EfeitoPolitica.ALLOW for r in regras_ativas)

        for r in regras_ativas:
            if (
                self._alvo_casa(r.escopo_alvos, alvo_recurso, porta=porta_eff)
                and self._ferramenta_casa(r.ferramentas, ferramenta)
                and self._porta_casa(r.portas, porta_eff)
            ):
                if r.efeito == EfeitoPolitica.DENY:
                    denies_casados.append(r)
                else:
                    allows_casados.append(r)

        if denies_casados:
            vencedora = denies_casados[0]
            p_hash = self._calcular_politica_hash(
                cfg.versao_politica, vencedora.nome, EfeitoPolitica.DENY, False, cfg.default_timeout_s
            )
            return DecisaoPolitica(
                permitido=False,
                motivo=f"NEGADO_POR_REGRA:{vencedora.nome}",
                regra_aplicada=vencedora.nome,
                efeito_aplicado=EfeitoPolitica.DENY,
                timeout_efetivo_s=cfg.default_timeout_s,
                rate_limit_efetivo=vencedora.rate_limit_por_min,
                politica_hash=p_hash,
                total_regras_ativas=total_ativas,
            )

        if allows_casados:
            vencedora = allows_casados[0]
            tos = [cfg.default_timeout_s] + [r.timeout_max_s for r in allows_casados if r.timeout_max_s > 0.0]
            timeout_efetivo = min(tos)
            rates = [r.rate_limit_por_min for r in allows_casados if r.rate_limit_por_min > 0]
            if cfg.rate_limit_global_por_min > 0:
                rates.append(cfg.rate_limit_global_por_min)
            rate_efetivo = min(rates) if rates else 0

            regras_rate = [r for r in allows_casados if r.rate_limit_por_min > 0]
            with self._rate_lock:
                for r_lim in regras_rate:
                    if not self._consumir_rate_limit(
                        f"regra:{r_lim.nome}:{modo}",
                        r_lim.rate_limit_por_min,
                        agora_ts,
                        consumir_cota=False,
                    ):
                        p_hash = self._calcular_politica_hash(
                            cfg.versao_politica, r_lim.nome, EfeitoPolitica.ALLOW, False, timeout_efetivo
                        )
                        return DecisaoPolitica(
                            permitido=False,
                            motivo=f"RATE_LIMIT_EXCEDIDO:{r_lim.nome}({r_lim.rate_limit_por_min}/min)",
                            regra_aplicada=r_lim.nome,
                            efeito_aplicado=EfeitoPolitica.ALLOW,
                            timeout_efetivo_s=timeout_efetivo,
                            rate_limit_efetivo=rate_efetivo,
                            politica_hash=p_hash,
                            total_regras_ativas=total_ativas,
                        )

                veto_global = self._verificar_rate_limit_global(
                    cfg,
                    agora_ts,
                    vencedora.nome,
                    EfeitoPolitica.ALLOW,
                    timeout_efetivo,
                    total_ativas,
                    consumir_cota=False,
                )
                if veto_global is not None:
                    return veto_global

                if consumir_cota:
                    for r_lim in regras_rate:
                        self._consumir_rate_limit(
                            f"regra:{r_lim.nome}:{modo}",
                            r_lim.rate_limit_por_min,
                            agora_ts,
                            consumir_cota=True,
                        )
                    self._verificar_rate_limit_global(
                        cfg,
                        agora_ts,
                        vencedora.nome,
                        EfeitoPolitica.ALLOW,
                        timeout_efetivo,
                        total_ativas,
                        consumir_cota=True,
                    )

            p_hash = self._calcular_politica_hash(
                cfg.versao_politica, vencedora.nome, EfeitoPolitica.ALLOW, True, timeout_efetivo
            )
            return DecisaoPolitica(
                permitido=True,
                motivo=f"PERMITIDO_POR_REGRA:{vencedora.nome}",
                regra_aplicada=vencedora.nome,
                efeito_aplicado=EfeitoPolitica.ALLOW,
                timeout_efetivo_s=timeout_efetivo,
                rate_limit_efetivo=rate_efetivo,
                politica_hash=p_hash,
                total_regras_ativas=total_ativas,
            )

        if existe_allow_ativa:
            p_hash = self._calcular_politica_hash(
                cfg.versao_politica, None, None, False, cfg.default_timeout_s
            )
            return DecisaoPolitica(
                permitido=False,
                motivo="FORA_DO_ESCOPO_ALLOW_ATIVO",
                regra_aplicada=None,
                efeito_aplicado=None,
                timeout_efetivo_s=cfg.default_timeout_s,
                rate_limit_efetivo=cfg.rate_limit_global_por_min,
                politica_hash=p_hash,
                total_regras_ativas=total_ativas,
            )

        veto_global = self._verificar_rate_limit_global(
            cfg, agora_ts, None, None, cfg.default_timeout_s, total_ativas, consumir_cota=consumir_cota
        )
        if veto_global is not None:
            return veto_global

        p_hash = self._calcular_politica_hash(
            cfg.versao_politica, None, None, True, cfg.default_timeout_s
        )
        return DecisaoPolitica(
            permitido=True,
            motivo="PERMITIDO_SEM_DENY_APLICAVEL",
            regra_aplicada=None,
            efeito_aplicado=None,
            timeout_efetivo_s=cfg.default_timeout_s,
            rate_limit_efetivo=cfg.rate_limit_global_por_min,
            politica_hash=p_hash,
            total_regras_ativas=total_ativas,
        )


def avaliar_politica_fail_closed(
    policy_engine: Optional[Any],
    *,
    alvo_recurso: str,
    ferramenta: str = "*",
    porta: Optional[int] = None,
    modo: str = "cli",
    consumir_cota: bool = True,
    auditar_negacao: bool = True,
    acao_auditoria: str = "POLITICA_EXECUCAO_BLOQUEADA",
    origem: str = "",
) -> Tuple[bool, str, Optional[Any]]:
    """
    Avaliador PDP estritamente fail-closed compartilhado entre fronteiras de execução (ADR-040/ADR-041).

    Contrato:
    - Nega imediatamente com `MOTIVO_POLICY_ENGINE_AUSENTE` se `policy_engine is None` ou sem `.avaliar` chamável.
    - Rejeita `isinstance(porta, bool)` e exceções reais do PDP com `MOTIVO_ERRO_AVALIACAO_POLITICA:<TipoExcecao>`.
    - Exige `getattr(dec, "permitido", False) is True` e `efeito_aplicado != "DENY"`.
    - Audita bloqueios em `policy_audit_log` quando houver `PolicyEngine` ativo e `auditar_negacao=True`.
    """
    if policy_engine is None:
        return False, MOTIVO_POLICY_ENGINE_AUSENTE, None
    avaliar_fn = getattr(policy_engine, "avaliar", None)
    if not callable(avaliar_fn):
        return False, MOTIVO_POLICY_ENGINE_AUSENTE, None

    alvo_norm = str(alvo_recurso or "").strip() or "local"
    ferr_norm = str(ferramenta or "*").strip() or "*"
    try:
        if isinstance(porta, bool):
            raise ValueError(f"Porta inválida (bool): {porta!r}")
        porta_eff: Optional[int] = int(porta) if porta is not None else None
        dec = avaliar_fn(
            alvo_recurso=alvo_norm,
            ferramenta=ferr_norm,
            porta=porta_eff,
            modo=str(modo or "cli").strip() or "cli",
            consumir_cota=bool(consumir_cota),
        )
    except Exception as exc:
        logger.warning(
            "[POLICY-FAIL-CLOSED] Falha ao avaliar PolicyEngine em %s: %s",
            origem or "fronteira",
            exc,
        )
        return False, f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:{type(exc).__name__}", None

    if dec is None:
        return False, "NEGADO_POR_POLITICA", None

    efeito_raw = getattr(dec, "efeito_aplicado", getattr(dec, "efeito", None))
    efeito_str = str(getattr(efeito_raw, "value", efeito_raw or "")).strip().upper()
    permitido = getattr(dec, "permitido", False) is True and efeito_str != "DENY"
    if not permitido:
        motivo = str(getattr(dec, "motivo", "") or "NEGADO_POR_POLITICA")
        reg_aud = getattr(policy_engine, "registrar_evento_auditoria", None)
        if auditar_negacao and callable(reg_aud):
            try:
                reg_aud(
                    str(acao_auditoria or "POLITICA_EXECUCAO_BLOQUEADA"),
                    {
                        "alvo": alvo_norm,
                        "porta": porta_eff,
                        "ferramenta": ferr_norm,
                        "modo": str(modo or "cli").strip() or "cli",
                        "motivo": motivo,
                        "regra": getattr(dec, "regra_aplicada", None),
                        "origem": str(origem or ""),
                    },
                )
            except Exception as exc_aud:
                logger.debug(
                    "[POLICY-FAIL-CLOSED] Falha ao gravar auditoria de bloqueio em %s: %s",
                    origem or "fronteira",
                    exc_aud,
                )
        return False, motivo, dec

    return True, str(getattr(dec, "motivo", "") or "PERMITIDO"), dec


def avaliar_remediacao_blue_fail_closed(
    policy_engine: Optional[Any],
    *,
    alvo_recurso: str,
    porta: Optional[int] = None,
    receita_id: str,
    avaliacao_risco: Any,
    envelope_mandato: Any,
    consumir_cota: bool = True,
    origem: str = "motor_remediacao_blue",
) -> Tuple[bool, str, Optional[Any]]:
    """
    Portão determinístico combinado (EnvelopeMandatoMissao selado + PolicyEngine fail-closed)
    para operações de remediação Blue Team. Zero alterações no schema SQLite (audita em
    `policy_audit_log` existente).
    """
    if envelope_mandato is None or not callable(
        getattr(envelope_mandato, "avaliar_conformidade_remediacao", None)
    ):
        return False, "ENVELOPE_MANDATO_AUSENTE_FAIL_CLOSED", None
    if avaliacao_risco is None:
        return False, "AVALIACAO_RISCO_AUSENTE_FAIL_CLOSED", None

    ok_env, mot_env = envelope_mandato.avaliar_conformidade_remediacao(
        alvo_recurso=alvo_recurso,
        porta=porta,
        avaliacao_risco=avaliacao_risco,
    )
    if not ok_env:
        reg_aud = getattr(policy_engine, "registrar_evento_auditoria", None) if policy_engine is not None else None
        if callable(reg_aud):
            try:
                reg_aud(
                    "REMEDIACAO_BLUE_BLOQUEADA_ENVELOPE",
                    {
                        "alvo": str(alvo_recurso or ""),
                        "porta": porta,
                        "receita_id": str(receita_id or ""),
                        "classe_risco": str(getattr(getattr(avaliacao_risco, "classe", None), "value", "")),
                        "motivo": mot_env,
                        "origem": str(origem or ""),
                    },
                )
            except Exception as exc_aud:
                logger.debug("[POLICY-BLUE] Falha ao registrar auditoria de bloqueio de envelope: %s", exc_aud)
        return False, mot_env, None

    ok_pol, mot_pol, dec_pol = avaliar_politica_fail_closed(
        policy_engine,
        alvo_recurso=alvo_recurso,
        ferramenta="remediacao_blue",
        porta=porta,
        modo="blue_remediation",
        consumir_cota=consumir_cota,
        auditar_negacao=True,
        acao_auditoria="REMEDIACAO_BLUE_BLOQUEADA_POLICY",
        origem=origem,
    )
    if not ok_pol:
        return False, mot_pol, dec_pol

    reg_aud = getattr(policy_engine, "registrar_evento_auditoria", None) if policy_engine is not None else None
    if callable(reg_aud):
        try:
            reg_aud(
                "REMEDIACAO_BLUE_AUTORIZADA",
                {
                    "alvo": str(alvo_recurso or ""),
                    "porta": porta,
                    "receita_id": str(receita_id or ""),
                    "classe_risco": str(getattr(getattr(avaliacao_risco, "classe", None), "value", "")),
                    "regra": getattr(dec_pol, "regra_aplicada", None),
                    "origem": str(origem or ""),
                },
            )
        except Exception as exc_aud:
            logger.debug("[POLICY-BLUE] Falha ao registrar auditoria de autorização Blue: %s", exc_aud)
    return True, mot_pol, dec_pol


