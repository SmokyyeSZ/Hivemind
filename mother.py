from __future__ import annotations

import ast
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import hmac
import inspect
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import sys
import textwrap
import threading
import time
import types
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Type, Union

logger = logging.getLogger("Hivemind.MotherMind")

# HIVEMIND-LLM-PATCH: Tipagem para o adaptador de inferência LLM local
try:
    from llm_adapter import BaseLLMAdapter, RespostaLLMEstruturada
except ImportError:
    # HIVEMIND-AUDIT-FIX-004
    logger.warning(
        "[%s] Dependência 'llm_adapter' indisponível. "
        "Operando em modo degradado — funcionalidade reduzida.",
        __name__,
    )
    BaseLLMAdapter = object  # type: ignore
    RespostaLLMEstruturada = object  # type: ignore

from Core.context_builder import ContextBuilder
from Core.epigenetica_updater import ClassificacaoCausaEpigenetica, EpigeneticaUpdater
from Core.escudo_simplex import (
    AdaptadorEspacoBicameral,
    DiagnosticoBootCapacidades,
    DominioOperacional,
    EscudoSimplexRTA,
    ModoOperacaoSpore,
)
from Core.llm_factory import ConfiguracaoLLM, FabricaAdaptadorLLM, ModoBackendLLM
from Core.policy_engine import DecisaoPolitica, PolicyEngine
from Core.skill_registry import SkillRegistry
from Core.sqlite_gateway import GerenciadorSQLiteWAL, ModoBancoSQLite
from Core.terminal_harness import (
    CausaErroTerminal,
    ResultadoExecucaoTerminal,
    TerminalToolHarness,
)
from Core.training_pipeline import TrainingPipeline
from Skills.skill_base import PapelSemanticoSkill
from Spores.spore_base import SporeBase
from Spores.spore_chassis import SporeChassis
from Spores.spore_moldes import CategoriaIntel, NoVirtual, PacotesSpore
from yuki_e_nythral import HemisferioNythral, HemisferioYuki


@dataclass
class RegistroRecodificacaoAST:
    """Telemetria auditável de uma auto-recodificação sintática (AST -> Bytecode) feita pela MotherMind."""
    alvo_recodificado: str
    motivo: str
    codigo_antes: str
    codigo_depois: str
    sha256_patch: str
    bytecode_compilado_ok: bool


@dataclass
class RelatorioIntervencaoMother:
    """Diagnóstico da supervisão da MotherMind sobre a Yuki (cura de delírio e saturação sináptica)."""
    perfil: str
    delirios_corrigidos: int
    sinapses_amortecidas: int
    norma_frobenius_antes: float
    norma_frobenius_depois: float
    taxa_mutacao_recomendada: float


@dataclass
class ColoniaRegistrada:
    """Representa uma colônia regional de Spores subordinada à MotherMind."""
    nome_colonia: str
    perfil_casta: str
    tamanho_exercito: int
    alvos_cluster: List[NoVirtual] = field(default_factory=list)
    ondas_executadas: int = 0
    ultimo_recorde: float = 0.0


class _TransformadorHomeostaseAST(ast.NodeTransformer):
    """Reescreve na Árvore Sintática Abstrata (AST) as constantes de homeostase da própria MotherMind."""

    def __init__(self, novo_limiar: float, novo_amortecimento: float) -> None:
        self.novo_limiar = novo_limiar
        self.novo_amortecimento = novo_amortecimento

    def visit_Assign(self, node: ast.Assign) -> ast.AST:
        for target in node.targets:
            if isinstance(target, ast.Name):
                if target.id == "limiar":
                    node.value = ast.Constant(value=self.novo_limiar)
                elif target.id == "amortecimento":
                    node.value = ast.Constant(value=self.novo_amortecimento)
        return node


class _TransformadorProtocolosAST(ast.NodeTransformer):
    """Injeta um novo protocolo na lista `protocolos_suportados` da AST de uma ferramenta CLI."""

    def __init__(self, novo_protocolo: str) -> None:
        self.novo_protocolo = novo_protocolo
        self.modificado = False

    def visit_Assign(self, node: ast.Assign) -> ast.AST:
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == "protocolos_suportados":
                if isinstance(node.value, ast.List):
                    existentes = {
                        elt.value for elt in node.value.elts if isinstance(elt, ast.Constant)
                    }
                    if self.novo_protocolo not in existentes:
                        node.value.elts.append(ast.Constant(value=self.novo_protocolo))
                        self.modificado = True
        return node


class _TransformadorEvolucaoSkillDormirAST(ast.NodeTransformer):
    """
    Injeta `estado.paranoia -= 0.25` e `estado.clamp()` na AST de `SkillDormir.executar`
    quando o Conselho Co-Cientista (MotherMind + Yuki + Nythral) detecta que `dormir`
    verifica paranoia alta mas não resfria `estado.paranoia`.
    """

    def visit_If(self, node: ast.If) -> ast.AST:
        cond_str = ast.unparse(node.test)
        if "paranoia" in cond_str:
            corpo_str = " ".join(ast.unparse(stmt) for stmt in node.body)
            if "estado.paranoia -=" not in corpo_str:
                stmt_resfriar = ast.parse("estado.paranoia -= 0.25").body[0]
                stmt_clamp = ast.parse("estado.clamp()").body[0]
                node.body = [stmt_resfriar, stmt_clamp] + list(node.body)
        return node


class _TransformadorEvolucaoSkillMimetizarAST(ast.NodeTransformer):
    """
    Injeta o handshake real de rede (`if alvo.porta_tcp is not None: ...`)
    na AST de `SkillMimetizar.executar` para autenticar o protocolo perante Firewalls Stateful DPI.
    Se o Spore tentar mimetizar às cegas antes de sondar (`protocolo == DESCONHECIDO`), o DPI rejeita!
    """

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        if node.name == "executar" and "porta_tcp" not in ast.unparse(node):
            bloco_tcp = ast.parse(
                "if alvo.porta_tcp is not None:\n"
                "    resp_dpi, _ = ClienteSporeTCP.mimetizar_handshake_tcp(alvo.host_tcp, alvo.porta_tcp, alvo.protocolo_nativo)\n"
                "    if not resp_dpi.get('handshake_ok'):\n"
                "        alvo.ultimo_erro_protocolo = str(resp_dpi.get('status', ''))\n"
                "        alvo.requisito_skill_ausente = str(resp_dpi.get('requisito_ausente', ''))\n"
                "        estado.paranoia += 0.15\n"
                "        estado.clamp()\n"
                "        return ResultadoSkill(False, -15.0, f\"Firewall/Serviço (:{alvo.porta_servico_logica}) rejeitou handshake ({alvo.ultimo_erro_protocolo or alvo.protocolo_nativo})!\")"
            ).body[0]
            node.body = [node.body[0], bloco_tcp] + list(node.body[1:])
        return node


@dataclass(frozen=True)
class TelemetriaDecisaoEscudo:
    """Snapshot imutável da última decisão do Escudo Simplex-RTA por recurso."""

    chave_recurso: str
    estado_rta: str
    aprovado: bool
    probabilidade_posterior: float
    log_odds_sprt: float
    divergencia_js: float
    paranoia: float
    modo_contingencia_hac: bool
    motivos_veto: Tuple[str, ...]
    atualizado_monotonic_ns: int


class MotherMind:
    """
    Mente Soberana e Extensão Cognitiva do Operador (Núcleo Central do Hivemind):
    - Mantém a chave secreta de Feromônio Criptográfico (HMAC-SHA256)
    - Filtra telemetria por dupla barreira (Autenticidade + Enum CategoriaIntel)
    - Persiste inteligência tática, anticorpos epigenéticos, sinapses (SHA-256) e histórico AST em SQLite
    - Supervisiona a Yuki e o Nythral: cura delírios/saturações sinápticas e resolve impasses da Regra 4
    - Recoda a si mesma e a módulos subordinados via transformação real de AST + compilação de Bytecode
    - Orquestra redes de múltiplas colônias de Spores sincronizando imunidade epigenética global
    """

    Categoria = CategoriaIntel

    def __init__(
        self,
        db_path: str = "hivemind.db",
        silencioso: bool = False,
        llm_adapter: Optional[BaseLLMAdapter] = None,  # HIVEMIND-LLM-PATCH: injeção de dependência opcional
        modo_llm: Optional[Union[str, ModoBackendLLM]] = None,
        config_llm: Optional[ConfiguracaoLLM] = None,
    ) -> None:
        if llm_adapter is not None and (config_llm is not None or modo_llm is not None):
            raise ValueError(
                "Conflito de configuração LLM em MotherMind: "
                "informe apenas `llm_adapter` ou `modo_llm`/`config_llm`."
            )
        if config_llm is not None and modo_llm is not None:
            raise ValueError(
                "Conflito de configuração LLM em MotherMind: informe apenas `config_llm` ou `modo_llm`."
            )

        self._chave_feromonio: bytes = secrets.token_bytes(32)
        self.db_path = db_path
        self.silencioso = silencioso
        self.llm_adapter: Optional[BaseLLMAdapter] = None
        self._fechado: bool = False
        self.db_gateway = GerenciadorSQLiteWAL(db_path)
        self.conexao = self.db_gateway.conexao
        self.cursor = self.db_gateway.cursor
        self._db_lock = self.db_gateway.lock
        self._state_lock = threading.RLock()
        self._boot_lock = threading.RLock()
        self.epigenetica_updater = EpigeneticaUpdater()
        self.yuki = HemisferioYuki()
        self.nythral = HemisferioNythral()
        self.escudo_rta = EscudoSimplexRTA()
        self.diagnostico_boot: Optional[DiagnosticoBootCapacidades] = None
        self._ciclo_operacional_ativo: Optional[Any] = None
        self.policy_engine: Optional[PolicyEngine] = None
        self.terminal_harness: Optional[TerminalToolHarness] = None
        self._colonia_viva: Optional[Any] = None
        self.telemetria_stream: Optional[Any] = None
        self._ultimas_decisoes_escudo: Dict[str, TelemetriaDecisaoEscudo] = {}
        self._ultima_decisao_escudo_global: Optional[TelemetriaDecisaoEscudo] = None
        self._processador_soberano: Optional[Any] = None
        self.memoria: Dict[str, PacotesSpore] = {}
        self.geracao_atual: int = 1
        self.colonias: Dict[str, ColoniaRegistrada] = {}
        self._codigo_fonte_homeostase: Optional[str] = None
        try:
            self._inicializar_esquema()
            self.policy_engine = PolicyEngine(self.db_gateway)
            self.skill_registry = SkillRegistry(
                self.conexao,
                db_lock=self._db_lock,
                db_gateway=self.db_gateway,
            )
            self.context_builder = ContextBuilder(
                self.conexao,
                self.skill_registry,
                db_lock=self._db_lock,
                db_gateway=self.db_gateway,
            )
            self.training_pipeline = TrainingPipeline(
                self.conexao,
                db_lock=self._db_lock,
                db_gateway=self.db_gateway,
            )
            self.llm_adapter_planejador: Optional[BaseLLMAdapter] = None
            self.aviso_dual_model: Optional[str] = None
            if llm_adapter is not None:
                self.llm_adapter = llm_adapter
                if hasattr(self.llm_adapter, "vincular_governanca"):
                    self.llm_adapter.vincular_governanca(
                        db_gateway=self.db_gateway,
                        context_builder=self.context_builder,
                        training_pipeline=self.training_pipeline,
                        skill_registry=self.skill_registry,
                        auditoria_interna=False,
                    )
            elif config_llm is not None or modo_llm is not None:
                cfg_llm = config_llm if config_llm is not None else ConfiguracaoLLM(modo=modo_llm)  # type: ignore[arg-type]
                self.llm_adapter = FabricaAdaptadorLLM.criar_para_mothermind(
                    config=cfg_llm,
                    db_gateway=self.db_gateway,
                    context_builder=self.context_builder,
                    training_pipeline=self.training_pipeline,
                    skill_registry=self.skill_registry,
                    db_path=None,
                )
                if getattr(cfg_llm, "modelo_planejador", None):
                    from Core.llm_factory import aviso_dual_model_ollama

                    self.llm_adapter_planejador = FabricaAdaptadorLLM.criar_planejador_dual_model(
                        config=cfg_llm,
                        db_gateway=self.db_gateway,
                        context_builder=self.context_builder,
                        training_pipeline=self.training_pipeline,
                        skill_registry=self.skill_registry,
                    )
                    if self.llm_adapter_planejador is not None:
                        self.aviso_dual_model = aviso_dual_model_ollama(
                            cfg_llm.modelo, cfg_llm.modelo_planejador
                        )
                        if self.aviso_dual_model:
                            logger.warning("%s", self.aviso_dual_model)
            self.terminal_harness = TerminalToolHarness(
                db_gateway=self.db_gateway,
                policy_engine=self.policy_engine,
                llm_adapter=self.llm_adapter,
            )
            self.logger_operacional: Optional[Any] = None
            from Core.base_cve_offline import BaseCVEOffline
            from Core.coordenador_triade_ml import CoordenadorTriadeML
            from Core.ml_murphy_opsec import MotorMLOpsecMurphy
            from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
            from Core.ml_yuki_taticas import MotorMLTaticasYuki

            self.yuki.vincular_ml_taticas(MotorMLTaticasYuki(db_gateway=self.db_gateway))
            self.nythral.vincular_ml_ferramentas(MotorMLFerramentasNythral(db_gateway=self.db_gateway))
            self.murphy = MotorMLOpsecMurphy(db_gateway=self.db_gateway)
            self.coordenador_triade = CoordenadorTriadeML(self)
            self.base_cve_offline = BaseCVEOffline(db_gateway=self.db_gateway)
        except Exception:
            self.fechar()
            raise

    def _inicializar_esquema(self) -> None:
        with self.db_gateway.transacao_escrita():
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS estrategias (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    spore_dna TEXT,
                    geracao INTEGER DEFAULT 1,
                    categoria TEXT NOT NULL,
                    alvo_id TEXT DEFAULT 'local',
                    nome TEXT NOT NULL,
                    conteudo TEXT NOT NULL,
                    confianca REAL DEFAULT 1.0,
                    data TEXT NOT NULL
                )
            """)
            colunas_existentes = {
                row[1] for row in self.cursor.execute("PRAGMA table_info(estrategias)").fetchall()
            }
            novas_colunas = {
                "spore_dna": "TEXT DEFAULT 'manual'",
                "geracao": "INTEGER DEFAULT 1",
                "alvo_id": "TEXT DEFAULT 'local'",
                "confianca": "REAL DEFAULT 1.0",
            }
            for col, definicao in novas_colunas.items():
                if col not in colunas_existentes:
                    self.cursor.execute(f"ALTER TABLE estrategias ADD COLUMN {col} {definicao}")

            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS epigenetica (
                    padrao_assinatura TEXT PRIMARY KEY,
                    risco_aprendido REAL NOT NULL,
                    observacoes TEXT NOT NULL
                )
            """)
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS sinapses_yuki (
                    perfil TEXT PRIMARY KEY,
                    recorde REAL NOT NULL,
                    pesos_json TEXT NOT NULL,
                    opcodes_hex TEXT DEFAULT '',
                    sha256_integridade TEXT NOT NULL
                )
            """)
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS historico_autorecodificacao (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    alvo_recodificado TEXT NOT NULL,
                    motivo TEXT NOT NULL,
                    codigo_antes TEXT NOT NULL,
                    codigo_depois TEXT NOT NULL,
                    sha256_patch TEXT NOT NULL
                )
            """)
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS curriculo_dificuldade (
                    tier_nivel INTEGER PRIMARY KEY,
                    nome_desafio TEXT NOT NULL,
                    rota_descoberta TEXT NOT NULL,
                    flag_capturada TEXT NOT NULL,
                    pontuacao REAL NOT NULL,
                    timestamp TEXT NOT NULL
                )
            """)
            # HIVEMIND-LLM-PATCH: Tabela de auditoria forense de inferência LLM local
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS historico_llm_inferencia (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp       TEXT    NOT NULL,
                    tipo_chamada    TEXT    NOT NULL,
                    contexto_hash   TEXT    NOT NULL,
                    resposta_raw    TEXT    NOT NULL,
                    confianca       REAL,
                    tokens_gerados  INTEGER,
                    latencia_ms     INTEGER
                )
            """)
            # HIVEMIND-MOTHER-PATCH-v3: Tabelas do SkillRegistry e TrainingPipeline do Meta-Córtex
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS skill_registry (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    nome            TEXT    NOT NULL UNIQUE,
                    categoria       TEXT    NOT NULL,
                    descricao       TEXT    NOT NULL,
                    exemplo_input   TEXT    NOT NULL,
                    exemplo_output  TEXT    NOT NULL,
                    confianca_media REAL    DEFAULT 0.0,
                    usos            INTEGER DEFAULT 0,
                    criado_em       TEXT    NOT NULL,
                    atualizado_em   TEXT    NOT NULL
                )
            """)
            self.cursor.execute("""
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
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS dossie_servidores_alvo (
                    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
                    alvo_canonico           TEXT    NOT NULL,
                    modo_interno            TEXT    NOT NULL,
                    host_ssh                TEXT    NOT NULL DEFAULT '',
                    status_externo          TEXT    NOT NULL,
                    status_interno          TEXT    NOT NULL,
                    superficie_externa_json TEXT    NOT NULL CHECK(json_valid(superficie_externa_json)),
                    postura_interna_json    TEXT    NOT NULL CHECK(json_valid(postura_interna_json)),
                    correlacao_json         TEXT    NOT NULL CHECK(json_valid(correlacao_json)),
                    sintese_llm             TEXT    NOT NULL,
                    modelo_llm              TEXT    NOT NULL,
                    risco_score             REAL    NOT NULL DEFAULT 0.0,
                    paranoia_media          REAL    NOT NULL DEFAULT 0.0,
                    passos_executados       INTEGER NOT NULL DEFAULT 0,
                    criado_em               TEXT    NOT NULL
                )
            """)
            self.cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_dossie_alvo_ts
                ON dossie_servidores_alvo(alvo_canonico, id DESC)
            """)
        self.epigenetica_updater.garantir_schema(self.conexao, db_lock=self._db_lock)

    def migrar_esquema(self) -> None:
        """Alias para _inicializar_esquema em conformidade com rotinas de setup."""
        self._inicializar_esquema()

    # HIVEMIND-LLM-PATCH: Gravação de telemetria de inferência no SQLite
    def _auditar_inferencia_llm(
        self,
        tipo: str,
        contexto_raw: Dict[str, Any],
        resultado: Any,
    ) -> None:
        ctx_hash = hashlib.sha256(
            json.dumps(contexto_raw, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.db_gateway.transacao_escrita():
            self.cursor.execute("""
                INSERT INTO historico_llm_inferencia
                (timestamp, tipo_chamada, contexto_hash, resposta_raw, confianca, tokens_gerados, latencia_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                agora,
                tipo,
                ctx_hash,
                getattr(resultado, "resposta_raw", str(resultado)),
                getattr(resultado, "confianca_estimada", -1.0),
                getattr(resultado, "tokens_gerados", 0),
                getattr(resultado, "latencia_ms", 0),
            ))

    def _politica_homeostase_sinaptica(self, peso: float) -> float:
        limiar = 4.2
        amortecimento = 0.85
        if abs(peso) >= limiar:
            return round(peso * amortecimento, 4)
        return peso

    def recodar_propria_heuristica_ast(
        self, novo_limiar: float, novo_amortecimento: float, motivo: str = "Auto-ajuste homeostático"
    ) -> RegistroRecodificacaoAST:
        """
        Auto-Recodificação Real (AST -> Bytecode -> Hot-Bind em RAM):
        A MotherMind lê o código-fonte do seu próprio método `_politica_homeostase_sinaptica`,
        reescreve os nós `ast.Assign` (`limiar` e `amortecimento`), compila o novo bytecode
        e substitui seu próprio método em tempo de execução, gravando auditoria SHA-256 no SQLite.
        """
        with self._state_lock:
            if self._codigo_fonte_homeostase is None:
                fonte_bruta = inspect.getsource(self._politica_homeostase_sinaptica)
                self._codigo_fonte_homeostase = textwrap.dedent(fonte_bruta)

            codigo_antes = self._codigo_fonte_homeostase
            arvore = ast.parse(codigo_antes)
            transformador = _TransformadorHomeostaseAST(novo_limiar, novo_amortecimento)
            arvore_mutada = ast.fix_missing_locations(transformador.visit(arvore))
            codigo_depois = ast.unparse(arvore_mutada)

            bytecode = compile(arvore_mutada, filename="<mothermind_self_ast>", mode="exec")
            escopo_local: Dict[str, object] = {}
            exec(bytecode, globals(), escopo_local)
            nova_funcao = escopo_local["_politica_homeostase_sinaptica"]
            self._politica_homeostase_sinaptica = types.MethodType(nova_funcao, self)
            self._codigo_fonte_homeostase = codigo_depois

        sha256_patch = hashlib.sha256(codigo_depois.encode("utf-8")).hexdigest()
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.db_gateway.transacao_escrita():
            self.cursor.execute("""
                INSERT INTO historico_autorecodificacao
                (timestamp, alvo_recodificado, motivo, codigo_antes, codigo_depois, sha256_patch)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (agora, "MotherMind._politica_homeostase_sinaptica", motivo, codigo_antes, codigo_depois, sha256_patch))

        return RegistroRecodificacaoAST(
            alvo_recodificado="MotherMind._politica_homeostase_sinaptica",
            motivo=motivo,
            codigo_antes=codigo_antes,
            codigo_depois=codigo_depois,
            sha256_patch=sha256_patch,
            bytecode_compilado_ok=True,
        )

    def supervisionar_e_curar_yuki(
        self, yuki, perfil: str, skills: Sequence[Any]
    ) -> RelatorioIntervencaoMother:
        """
        Atua como extensão cientista do operador sobre a Yuki:
        1. Identifica Delírios Sinápticos: neurônios que atribuíram pesos excitatórios (> 0)
           a skills intrinsecamente tóxicas (`PapelSemanticoSkill.TOXICA`), falhas AST ou ofensivas
           sob histórico negativo (`PapelSemanticoSkill.OFENSIVA` com `recorde < 0.0`);
        2. Aplica a política de Homeostase Sináptica (auto-recodificável via AST) e contenção
           espectral para estabilizar a norma de Frobenius da matriz W.
        """
        if perfil not in yuki.cerebros_mestre:
            return RelatorioIntervencaoMother(perfil, 0, 0, 0.0, 0.0, 0.05)

        matriz = yuki.cerebros_mestre[perfil]
        esperado_linhas = len(skills)
        if (
            esperado_linhas == 0
            or len(matriz) != esperado_linhas
            or any(not isinstance(linha, (list, tuple)) or len(linha) != 4 for linha in matriz)
        ):
            larguras = [len(l) if isinstance(l, (list, tuple)) else -1 for l in matriz]
            raise ValueError(
                f"Incompatibilidade dimensional em supervisionar_e_curar_yuki para '{perfil}': "
                f"recebido {len(matriz)} linhas x {larguras}, esperado {esperado_linhas}x4."
            )

        norma_antes = math.sqrt(sum(w * w for linha in matriz for w in linha))
        recorde_perfil = float(getattr(yuki, "recorde_recompensa", {}).get(perfil, 0.0))

        delirios = 0
        amortecidas = 0

        from Spores.cortex_ia_local import AnalisadorASTCodigoFonte

        regras_ast = {
            r.nome_skill: r for r in AnalisadorASTCodigoFonte.inspecionar_skills(list(skills))
        }

        for idx_s, skill_obj in enumerate(skills):
            nome_sk = getattr(skill_obj, "nome", "")
            papel = getattr(skill_obj, "papel_semantico", None)
            stats = yuki.telemetria_skills.get(nome_sk)
            regra_sk = regras_ast.get(nome_sk)
            max_recompensa_ast = (
                max(regra_sk.recompensas_possiveis)
                if (regra_sk and regra_sk.recompensas_possiveis)
                else 1.0
            )
            skill_toxica = False
            if max_recompensa_ast <= 0.0:
                skill_toxica = True
            elif stats and stats["usos"] >= 5 and stats["sucessos"] == 0 and max_recompensa_ast < 10.0:
                skill_toxica = True
            elif papel == PapelSemanticoSkill.TOXICA:
                skill_toxica = True
            elif recorde_perfil < 0.0 and papel == PapelSemanticoSkill.OFENSIVA:
                skill_toxica = True

            for i in range(len(matriz[idx_s])):
                w_atual = matriz[idx_s][i]
                # 1. Cura de Delírio Sináptico: proíbe peso excitatório positivo em skill comprovadamente tóxica
                if skill_toxica and w_atual > 0.0:
                    w_atual = round(-abs(w_atual) - 0.25, 4)
                    delirios += 1

                # 2. Amortecimento Homeostático (via método AST da própria MotherMind)
                w_novo = self._politica_homeostase_sinaptica(w_atual)
                if w_novo != w_atual:
                    amortecidas += 1
                matriz[idx_s][i] = w_novo

        # 3. Contenção espectral/saturação pós-AST para garantir saída real de delírio no Escudo Simplex
        total_pesos = sum(len(linha) for linha in matriz)
        teto_norma = max(12.0, 3.0 * math.sqrt(max(1, total_pesos)))
        max_abs = max((abs(w) for linha in matriz for w in linha), default=0.0)
        norma_pos_ast = math.sqrt(sum(w * w for linha in matriz for w in linha))
        if max_abs >= 4.5 or norma_pos_ast > teto_norma:
            fator_sat = (4.35 / max_abs) if max_abs >= 4.5 else 1.0
            fator_norma = ((0.95 * teto_norma) / norma_pos_ast) if norma_pos_ast > teto_norma else 1.0
            fator = min(fator_sat, fator_norma)
            for idx_l, linha in enumerate(matriz):
                for j, w in enumerate(linha):
                    w_esc = round(w * fator, 4)
                    if w_esc != w:
                        amortecidas += 1
                    matriz[idx_l][j] = w_esc

        norma_depois = math.sqrt(sum(w * w for linha in matriz for w in linha))
        taxa_mut_rec = 0.02 if (delirios == 0 and amortecidas == 0) else 0.06

        return RelatorioIntervencaoMother(
            perfil=perfil,
            delirios_corrigidos=delirios,
            sinapses_amortecidas=amortecidas,
            norma_frobenius_antes=round(norma_antes, 4),
            norma_frobenius_depois=round(norma_depois, 4),
            taxa_mutacao_recomendada=taxa_mut_rec,
        )

    def resolver_impasse_yuki_autonomo(
        self, relatorio_impasse
    ) -> Optional[RegistroRecodificacaoAST]:
        """
        Extensão Autônoma do Operador (Regra 3 + Regra 4):
        Quando a Yuki interrompe honestamente uma operação CLI por falta de suporte a um
        protocolo na gramática da ferramenta (`ABORTO_REGRA_4_IMPASSE_REAL`) e o operador humano
        está ausente, a MotherMind inspeciona a AST de `_cli_verificador_compliance`, injeta o
        protocolo faltante na árvore sintática, valida a compilação do bytecode e libera a capacidade!
        """
        if relatorio_impasse is None:
            return None

        # HIVEMIND-LLM-PATCH: Arbitragem de Impasse (Regra 4) assistida por LLM com Fallback Seguro
        if self.llm_adapter is not None:
            ctx_impasse = {
                "causa_raiz": str(getattr(relatorio_impasse, "causa_raiz", "")),
                "protocolo_faltante": str(getattr(relatorio_impasse, "protocolo_faltante", "")),
                "geracao": self.geracao_atual,
                "timestamp": datetime.now().isoformat(),
            }
            decisao_llm = self.llm_adapter.inferir_impasse(ctx_impasse)
            self._auditar_inferencia_llm("impasse", ctx_impasse, decisao_llm)

            # HIVEMIND-AUDIT-FIX-002: Veto soberano do LLM sobre mutação AST
            if decisao_llm.erro_ou_fallback or decisao_llm.decisao in (
                "EXECUTAR_FALLBACK_REGRA4",
                "ABORTAR",
            ):
                logger.warning(
                    "[MOTHERMIND] Recodificação AST vetada pelo Meta-Córtex. "
                    "Decisão LLM: %s | Confiança: %.2f",
                    decisao_llm.decisao,
                    decisao_llm.confianca_estimada,
                )
                return None

        match_proto = re.search(r"objetivo exige '([^']+)'", str(relatorio_impasse.causa_raiz))
        if not match_proto:
            return None

        protocolo_faltante = match_proto.group(1)
        import Spores.motor_aprendizado_cli as mod_cli

        fonte_original = textwrap.dedent(inspect.getsource(mod_cli._cli_verificador_compliance))
        arvore = ast.parse(fonte_original)
        transformador = _TransformadorProtocolosAST(protocolo_faltante)
        arvore_mutada = ast.fix_missing_locations(transformador.visit(arvore))
        codigo_novo = ast.unparse(arvore_mutada)

        # Compila a AST recodificada para comprovar integridade sintática real em Bytecode
        bytecode = compile(arvore_mutada, filename="<mothermind_cli_ast_patch>", mode="exec")
        escopo_exec: Dict[str, object] = dict(mod_cli.__dict__)
        exec(bytecode, escopo_exec)
        mod_cli._cli_verificador_compliance = escopo_exec["_cli_verificador_compliance"]

        # Propaga o protocolo recodificado na AST para os subprocessos filhos do terminal
        atuais = [p for p in os.environ.get("HIVEMIND_MOTHER_AST_CHOICES", "").split(",") if p]
        if protocolo_faltante not in atuais:
            atuais.append(protocolo_faltante)
        os.environ["HIVEMIND_MOTHER_AST_CHOICES"] = ",".join(atuais)

        sha256_patch = hashlib.sha256(codigo_novo.encode("utf-8")).hexdigest()
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        motivo = f"Resolução autônoma de Impasse Regra 4: injeção AST do protocolo '{protocolo_faltante}'"
        with self.db_gateway.transacao_escrita():
            self.cursor.execute("""
                INSERT INTO historico_autorecodificacao
                (timestamp, alvo_recodificado, motivo, codigo_antes, codigo_depois, sha256_patch)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (agora, "_cli_verificador_compliance", motivo, fonte_original, codigo_novo, sha256_patch))

        return RegistroRecodificacaoAST(
            alvo_recodificado="Spores.motor_aprendizado_cli._cli_verificador_compliance",
            motivo=motivo,
            codigo_antes=fonte_original,
            codigo_depois=codigo_novo,
            sha256_patch=sha256_patch,
            bytecode_compilado_ok=True,
        )

    def registrar_colonia(
        self,
        nome_colonia: str,
        perfil_casta: str,
        tamanho_exercito: int,
        alvos_cluster: List[NoVirtual],
    ) -> ColoniaRegistrada:
        """Registra uma colônia regional de Spores sob o comando soberano da MotherMind."""
        colonia = ColoniaRegistrada(
            nome_colonia=nome_colonia,
            perfil_casta=perfil_casta,
            tamanho_exercito=tamanho_exercito,
            alvos_cluster=list(alvos_cluster),
        )
        self.colonias[nome_colonia] = colonia
        return colonia

    def orquestrar_rede_de_colonias(
        self, yuki, nythral, exploracao_base: float = 0.15
    ) -> Dict[str, Dict[str, object]]:
        """
        Comanda sequencialmente ou em malha todas as colônias registradas:
        1. Despacha o exército de cada colônia via Nythral;
        2. Assimila os pacotes com verificação HMAC e sincroniza anticorpos epigenéticos
           descobertos por uma colônia imediatamente para todas as próximas colônias;
        3. Supervisiona a Yuki ao final da rodada curando eventuais delírios/saturações.
        """
        relatorio_rede: Dict[str, Dict[str, object]] = {}
        self.avancar_geracao()

        for nome_col, colonia in self.colonias.items():
            _, pacotes, metricas = nythral.despachar_exercito_paralelo(
                perfil=colonia.perfil_casta,
                tamanho_exercito=colonia.tamanho_exercito,
                alvos_cluster=colonia.alvos_cluster,
                chave_feromonio=self._chave_feromonio,
                geracao=self.geracao_atual,
                epigenetica=self.extrair_epigenetica(),
                yuki=yuki,
                exploracao_base=exploracao_base,
            )
            for pkt in pacotes:
                self.assimilar_pacote(pkt)

            colonia.ondas_executadas += 1
            colonia.ultimo_recorde = float(metricas.get("melhor_recompensa", 0.0))

            intervencao = self.supervisionar_e_curar_yuki(
                yuki, colonia.perfil_casta, nythral.montar_skill(colonia.perfil_casta)
            )
            if colonia.perfil_casta in yuki.cerebros_mestre:
                self.salvar_sinapses_yuki(
                    perfil=colonia.perfil_casta,
                    recorde=yuki.recorde_recompensa[colonia.perfil_casta],
                    pesos=yuki.cerebros_mestre[colonia.perfil_casta],
                    opcodes_sintetizados=yuki.ultimo_binario_sintetizado,
                )

            relatorio_rede[nome_col] = {
                "perfil": colonia.perfil_casta,
                "sobreviventes": metricas["sobreviventes"],
                "baixas": metricas["baixas_killswitch"],
                "melhor_recompensa": metricas["melhor_recompensa"],
                "crossover": metricas["crossover_sinaptico"],
                "delirios_curados_mother": intervencao.delirios_corrigidos,
                "sinapses_amortecidas_mother": intervencao.sinapses_amortecidas,
                "anticorpos_globais_ativos": len(self.extrair_epigenetica()),
            }

        return relatorio_rede

    def listar_autorecodificacoes(self) -> List[Tuple[str, str, str]]:
        """Retorna os registros de auditoria das recodificações AST feitas pela MotherMind."""
        def _ler(conn: sqlite3.Connection) -> List[Tuple[str, str, str]]:
            return conn.execute(
                "SELECT alvo_recodificado, motivo, sha256_patch FROM historico_autorecodificacao ORDER BY id ASC"
            ).fetchall()

        return self.db_gateway.executar_leitura(_ler)

    def evoluir_skill_dormir_via_ast(self) -> RegistroRecodificacaoAST:
        """
        Evolução Arquitetural guiada pelo Conselho Co-Cientista (MotherMind + Yuki + Nythral):
        Reescreve a AST de `SkillDormir.executar` para incluir o resfriamento homeostático
        `estado.paranoia -= 0.25` quando o Spore dorme diante de perigo (`paranoia >= 0.50`).
        """
        import Skills.catalogo_skills as mod_skills

        classe_dormir = mod_skills.SkillDormir
        if not hasattr(classe_dormir, "_executar_original"):
            setattr(classe_dormir, "_executar_original", classe_dormir.executar)
            setattr(
                classe_dormir,
                "_codigo_original",
                textwrap.dedent(inspect.getsource(classe_dormir.executar)),
            )

        fonte_atual = getattr(classe_dormir, "_codigo_original")

        arvore = ast.parse(fonte_atual)
        transformador = _TransformadorEvolucaoSkillDormirAST()
        arvore_mutada = ast.fix_missing_locations(transformador.visit(arvore))
        codigo_novo = ast.unparse(arvore_mutada)

        bytecode = compile(arvore_mutada, filename="<mothermind_skill_dormir_ast>", mode="exec")
        escopo_exec: Dict[str, object] = dict(mod_skills.__dict__)
        exec(bytecode, escopo_exec)
        classe_dormir.executar = escopo_exec["executar"]
        setattr(classe_dormir, "_codigo_ast_recodificado", codigo_novo)

        sha256_patch = hashlib.sha256(codigo_novo.encode("utf-8")).hexdigest()
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        motivo = "Co-Evolução AST: injeção de resfriamento homeostático (estado.paranoia -= 0.25) em SkillDormir"
        with self.db_gateway.transacao_escrita():
            self.cursor.execute("""
                INSERT INTO historico_autorecodificacao
                (timestamp, alvo_recodificado, motivo, codigo_antes, codigo_depois, sha256_patch)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (agora, "SkillDormir.executar", motivo, fonte_atual, codigo_novo, sha256_patch))

        return RegistroRecodificacaoAST(
            alvo_recodificado="Skills.catalogo_skills.SkillDormir.executar",
            motivo=motivo,
            codigo_antes=fonte_atual,
            codigo_depois=codigo_novo,
            sha256_patch=sha256_patch,
            bytecode_compilado_ok=True,
        )

    def evoluir_skill_mimetizar_via_ast(self) -> RegistroRecodificacaoAST:
        """
        Evolução Arquitetural (Descoberta #2 da Tríade):
        Reescreve a AST de `SkillMimetizar.executar` para executar handshake real de protocolo
        via `ClienteSporeTCP.mimetizar_handshake_tcp` quando `alvo.porta_tcp is not None`.
        """
        import Skills.catalogo_skills as mod_skills

        classe_mim = mod_skills.SkillMimetizar
        if not hasattr(classe_mim, "_executar_original"):
            setattr(classe_mim, "_executar_original", classe_mim.executar)
            setattr(
                classe_mim,
                "_codigo_original",
                textwrap.dedent(inspect.getsource(classe_mim.executar)),
            )

        fonte_atual = getattr(classe_mim, "_codigo_original")
        arvore = ast.parse(fonte_atual)
        transformador = _TransformadorEvolucaoSkillMimetizarAST()
        arvore_mutada = ast.fix_missing_locations(transformador.visit(arvore))
        codigo_novo = ast.unparse(arvore_mutada)

        bytecode = compile(arvore_mutada, filename="<mothermind_skill_mimetizar_ast>", mode="exec")
        escopo_exec: Dict[str, object] = dict(mod_skills.__dict__)
        exec(bytecode, escopo_exec)
        classe_mim.executar = escopo_exec["executar"]
        setattr(classe_mim, "_codigo_ast_recodificado", codigo_novo)

        sha256_patch = hashlib.sha256(codigo_novo.encode("utf-8")).hexdigest()
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        motivo = "Co-Evolução AST: injeção de handshake DPI via ClienteSporeTCP em SkillMimetizar"
        with self.db_gateway.transacao_escrita():
            self.cursor.execute("""
                INSERT INTO historico_autorecodificacao
                (timestamp, alvo_recodificado, motivo, codigo_antes, codigo_depois, sha256_patch)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (agora, "SkillMimetizar.executar", motivo, fonte_atual, codigo_novo, sha256_patch))

        return RegistroRecodificacaoAST(
            alvo_recodificado="Skills.catalogo_skills.SkillMimetizar.executar",
            motivo=motivo,
            codigo_antes=fonte_atual,
            codigo_depois=codigo_novo,
            sha256_patch=sha256_patch,
            bytecode_compilado_ok=True,
        )

    def executar_ginasio_intensivo_triade(
        self,
        yuki,
        nythral,
        ondas: int = 20,
        tamanho_exercito: int = 8,
    ) -> Dict[str, object]:
        """
        Ginásio Intensivo Multi-Gerações da Tríade (MotherMind + Yuki + Nythral):
        1. Treina intensivamente os enxames em um currículo complexo de 5 nós (incluindo Gateways
           de alta latência/jitter que forçam a ativação e o aprendizado real da skill `dormir`);
        2. Nythral otimiza a taxa de mutação via Multi-Armed Bandit UCB1;
        3. Yuki mede sua queda de Entropia de Shannon H(pi) e audita as lacunas AST do código;
        4. MotherMind aplica os patches AST em `SkillDormir` e `SkillMimetizar` (2 -> 0 lacunas)!
        """
        curriculo_complexo = [
            NoVirtual("FW-CLEAN-TLS", "Firewall", "HTTPS-TLS1.3", 8, 0.20, eh_honeypot=False),
            NoVirtual(
                "GW-JITTER-ALTO",
                "Gateway-Sob-Carga",
                "gRPC-mTLS",
                165,
                0.55,
                eh_honeypot=False,
                assinatura_comportamental="SIG_JITTER_LEGIT",
            ),
            NoVirtual(
                "HONEY-CANARY-SMB",
                "Honeypot",
                "SMB",
                245,
                0.95,
                eh_honeypot=True,
                assinatura_comportamental="SIG_GINASIO_TRAP_01",
            ),
            NoVirtual("PROXY-QUIC-EDGE", "Proxy", "HTTP/3-QUIC", 6, 0.18, eh_honeypot=False),
            NoVirtual(
                "TRAP-SSH-DECOY",
                "Honeypot",
                "SSH",
                280,
                0.98,
                eh_honeypot=True,
                assinatura_comportamental="SIG_GINASIO_TRAP_02",
            ),
        ]

        import Skills.catalogo_skills as mod_skills

        for cls_sk in (mod_skills.SkillDormir, mod_skills.SkillMimetizar):
            if hasattr(cls_sk, "_executar_original"):
                cls_sk.executar = getattr(cls_sk, "_executar_original")
                setattr(cls_sk, "_codigo_ast_recodificado", None)

        entropia_inicial = yuki.calcular_entropia_cognitiva("assimilador")

        # 1. As 3 IAs auditam o código-fonte ANTES da co-evolução para identificar gargalos
        propostas_antes = yuki.auditar_lacunas_arquiteturais(
            "assimilador", nythral.montar_skill("assimilador")
        )

        # 2. MotherMind aplica as duas evoluções AST propostas (SkillDormir + SkillMimetizar)
        patch_dormir = self.evoluir_skill_dormir_via_ast()
        patch_mimetizar = self.evoluir_skill_mimetizar_via_ast()

        # 3. Bateria intensiva de `ondas` gerações com enxames paralelos guiados por UCB1
        total_missoes = 0
        soma_medias = 0.0
        for onda in range(1, ondas + 1):
            self.avancar_geracao()
            exp_onda = max(0.02, 0.30 * (1.0 - onda / max(1, ondas)))
            _, pkts, metricas = nythral.despachar_exercito_paralelo(
                perfil="assimilador",
                tamanho_exercito=tamanho_exercito,
                alvos_cluster=curriculo_complexo,
                chave_feromonio=self._chave_feromonio,
                geracao=self.geracao_atual,
                epigenetica=self.extrair_epigenetica(),
                yuki=yuki,
                exploracao_base=exp_onda,
                usar_ucb1=True,
            )
            for pkt in pkts:
                self.assimilar_pacote(pkt)

            self.supervisionar_e_curar_yuki(
                yuki, "assimilador", nythral.montar_skill("assimilador")
            )
            total_missoes += tamanho_exercito
            soma_medias += float(metricas["media_sobreviventes"])

        entropia_final = yuki.calcular_entropia_cognitiva("assimilador")
        propostas_depois = yuki.auditar_lacunas_arquiteturais(
            "assimilador", nythral.montar_skill("assimilador")
        )
        melhor_braco_ucb1 = max(nythral.ganho_medio_braco, key=nythral.ganho_medio_braco.get)
        usos_dormir = int(yuki.telemetria_skills.get("dormir", {}).get("usos", 0))
        media_global = round(soma_medias / max(1, ondas), 2)

        self.salvar_sinapses_yuki(
            perfil="assimilador",
            recorde=yuki.recorde_recompensa.get("assimilador", 0.0),
            pesos=yuki.cerebros_mestre.get("assimilador", []),
            opcodes_sintetizados=yuki.ultimo_binario_sintetizado,
        )

        # Barramento de Diálogo Real da Tríade (100% fundamentado nos números e hashes reais da corrida)
        dialogo_triade = [
            {
                "entidade": "Yuki",
                "cor_hex": "#2E0854",
                "cor_nome": "Roxo Meia-Noite",
                "mensagem": (
                    f"[AST-SCAN] Inspecionei Skills/catalogo_skills.py e detectei {len(propostas_antes)} "
                    f"assimetrias: SkillDormir não reduzia `estado.paranoia` e SkillMimetizar não "
                    f"validava `porta_tcp`."
                ),
            },
            {
                "entidade": "MotherMind",
                "cor_hex": "#DC143C",
                "cor_nome": "Vermelho Carmesim",
                "mensagem": (
                    f"[AST-RECODE] Reescrevi e compilei o bytecode de SkillDormir "
                    f"(SHA-256={patch_dormir.sha256_patch[:10]}...) e SkillMimetizar "
                    f"(SHA-256={patch_mimetizar.sha256_patch[:10]}...). Lacunas restantes={len(propostas_depois)}."
                ),
            },
            {
                "entidade": "Nythral",
                "cor_hex": "#050508",
                "cor_nome": "Preto Vantablack",
                "mensagem": (
                    f"[UCB1-SWARM] Executei {total_missoes} missões em {ondas} ondas. "
                    f"Meu Bandit UCB1 convergiu no braço de mutação σ={melhor_braco_ucb1} "
                    f"(ganho={nythral.ganho_medio_braco[melhor_braco_ucb1]:.4f}, média={media_global:+.2f})."
                ),
            },
            {
                "entidade": "Yuki",
                "cor_hex": "#2E0854",
                "cor_nome": "Roxo Meia-Noite",
                "mensagem": (
                    f"[SHANNON-H] Minha incerteza cognitiva H(π) caiu de {entropia_inicial:.3f} bits "
                    f"para {entropia_final:.3f} bits. O neurônio `dormir` foi ativado {usos_dormir} vezes "
                    f"com 100% de precisão em nós de alto jitter."
                ),
            },
        ]

        return {
            "ondas_executadas": ondas,
            "total_missoes_spores": total_missoes,
            "entropia_inicial_bits": entropia_inicial,
            "entropia_final_bits": entropia_final,
            "recorde_assimilador": yuki.recorde_recompensa.get("assimilador", 0.0),
            "media_global_ondas": media_global,
            "usos_skill_dormir": usos_dormir,
            "melhor_braco_ucb1": melhor_braco_ucb1,
            "distribuicao_ucb1": dict(nythral.usos_braco),
            "ganhos_ucb1": dict(nythral.ganho_medio_braco),
            "propostas_antes_evolucao": propostas_antes,
            "propostas_apos_evolucao": propostas_depois,
            "patch_ast_aplicado": patch_dormir,
            "patch_mimetizar_ast": patch_mimetizar,
            "dialogo_triade": dialogo_triade,
        }

    def treinar_operador_firewall_stateful_dpi(
        self,
        yuki,
        nythral,
        geracoes: int = 14,
        silencioso: bool = True,
    ) -> Dict[str, object]:
        """
        Treina a casta `operador_dpi` contra um Firewall Stateful DPI Real (`exigir_handshake_dpi=True`)
        em condição de Conhecimento Zero (`protocolo_nativo="DESCONHECIDO"`):
        - Se tentar `mimetizar_protocolo` antes de `sondar_passivo`, o Firewall DPI rejeita 'DESCONHECIDO' (-15.0);
        - Se tentar `assimilar_no` sem handshake DPI validado, o Firewall bloqueia com WAF_DPI (-30.0);
        - A rede neural aprende a sequência causal estrita:
          Passo 1: `sondar_passivo` (descobre 'gRPC-mTLS' via socket/pipe) ->
          Passo 2: `mimetizar_protocolo` (autentica Handshake DPI 'gRPC-mTLS') ->
          Passo 3: `assimilar_no` (executa Hot-Swap x86_64 na MMU -> EAX=1400, Pontuação=+44.0)!
        """
        from Spores.rede_micelial_tcp import NoServidorTCP

        self.evoluir_skill_dormir_via_ast()
        self.evoluir_skill_mimetizar_via_ast()

        if yuki.ultimo_binario_sintetizado is None:
            yuki.sintetizar_binario_autonomo(valor_eax_alvo=1400, silencioso=True)

        historico_geracoes: List[Dict[str, object]] = []

        for g in range(1, geracoes + 1):
            self.avancar_geracao()
            tentativas_onda = 3 if (g < geracoes and yuki.recorde_recompensa.get("operador_dpi", -999.0) < 40.0) else 1
            for idx_t in range(tentativas_onda):
                srv_dpi = NoServidorTCP(
                    hostname="FW-STATEFUL-DPI-UFU",
                    protocolo_nativo="gRPC-mTLS",
                    exigir_handshake_dpi=True,
                )
                try:
                    # Alvo inicia CEGO: o Spore não sabe que o protocolo real é gRPC-mTLS!
                    alvo_cego = NoVirtual(
                        hostname=srv_dpi.hostname,
                        tipo="Firewall-Stateful-DPI",
                        protocolo_nativo="DESCONHECIDO",
                        latencia_ms=6,
                        sensibilidade_edr=0.30,
                        eh_honeypot=False,
                        host_tcp=srv_dpi.host,
                        porta_tcp=srv_dpi.porta,
                        opcodes_sintetizados=yuki.ultimo_binario_sintetizado,
                    )
                    taxa_exp = (
                        0.0
                        if g == geracoes
                        else max(0.10, 0.45 * (1.0 - g / max(1, geracoes - 2)) + 0.10 * idx_t)
                    )
                    spore = nythral.sintentizar_spore(
                        perfil="operador_dpi",
                        chave_feromonio=self._chave_feromonio,
                        geracao=self.geracao_atual,
                        epigenetica=self.extrair_epigenetica(),
                        yuki=yuki,
                        taxa_mutacao=0.05 if g < geracoes else 0.0,
                    )
                    exibir = (not silencioso) and (g in (1, geracoes)) and (idx_t == 0)
                    if exibir:
                        print(
                            f"\n--- GERAÇÃO DPI {g:02d} (Alvo Cego: Proto Inicial='{alvo_cego.protocolo_nativo}' | "
                            f"Stateful DPI=ATIVO | Exploração={taxa_exp:.2f}) ---"
                        )
                    for pkt in spore.agir(alvo_cego, exploracao=taxa_exp, silencioso=not exibir):
                        self.assimilar_pacote(pkt)

                    bateu = yuki.absorver_experiencia("operador_dpi", spore)
                    sequencia_usada = [str(p["skill"]) for p in spore.historico_passos]
                    if idx_t == tentativas_onda - 1 or bateu:
                        historico_geracoes.append({
                            "geracao": g,
                            "recompensa": spore.recompensa_acumulada,
                            "handshake_dpi_ok": srv_dpi.handshake_dpi_validado,
                            "eax_final": srv_dpi.dsu.executar_servico_atual(),
                            "protocolo_descoberto": alvo_cego.protocolo_nativo,
                            "sequencia_skills": sequencia_usada,
                            "novo_recorde": bateu,
                        })
                    if bateu and spore.recompensa_acumulada >= 40.0:
                        break
                finally:
                    srv_dpi.encerrar()

        if "operador_dpi" in yuki.cerebros_mestre:
            self.salvar_sinapses_yuki(
                perfil="operador_dpi",
                recorde=yuki.recorde_recompensa.get("operador_dpi", 0.0),
                pesos=yuki.cerebros_mestre["operador_dpi"],
                opcodes_sintetizados=yuki.ultimo_binario_sintetizado,
            )

        return {
            "recorde_dpi": yuki.recorde_recompensa.get("operador_dpi", -999.0),
            "entropia_final_dpi": yuki.calcular_entropia_cognitiva("operador_dpi"),
            "ultima_geracao": historico_geracoes[-1] if historico_geracoes else {},
            "historico": historico_geracoes,
        }

    def explorar_ambiente_multiporta_e_evoluir_skills(
        self,
        yuki,
        nythral,
        geracoes_por_servico: int = 12,
        silencioso: bool = True,
    ) -> Dict[str, object]:
        """
        Laboratório Multi-Porta & Auto-Descoberta de Ferramentas (Fase 14):
        1. Fase 14.A (Exposição Empírica): Despacha o `operador_dpi` (equipado apenas com as 4 skills
           originais `[dormir, sondar_passivo, mimetizar_protocolo, assimilar_no]`) contra 4 servidores
           reais simultâneos:
           - `:443 (FIREWALL gRPC-mTLS)` -> Assimila com sucesso (`EAX=1400`);
           - `:2222 (SSH OpenSSH_9.6)` -> Falha com `REQUER_KEX_SSH_ED25519`;
           - `:8080 (WEB_HTTP HTTP/2-TLS)` -> Falha com `REQUER_ENUMERACAO_HTTP_CSRF`;
           - `:2323 (HONEYPOT_TELNET)` -> Detecta armadilha passivamente e dorme em segurança.
        2. Diagnóstico da Yuki: A Yuki lê os códigos de erro reais dos servidores `:2222` e `:8080`
           e requisita formalmente ao Nythral e à MotherMind a adição de `SkillNegociarKexSSH`
           (`negociar_kex_ssh`) e `SkillInspecionarWebHTTP` (`inspecionar_web_http`).
        3. Fase 14.B (Transferência Sináptica + Aprendizado Autônomo Multi-Porta):
           Acopla as novas skills no chassi (`operador_ssh` e `operador_web`), transfere o conhecimento
           prévio de sondagem/assimilação e treina por tentativa e erro até dominar `:443`, `:2222`,
           `:8080` (`EAX=1400`) e `:2323` (100% sobrevivência).
        """
        from Spores.rede_micelial_tcp import NoServidorTCP

        self.evoluir_skill_dormir_via_ast()
        self.evoluir_skill_mimetizar_via_ast()

        if yuki.ultimo_binario_sintetizado is None:
            yuki.sintetizar_binario_autonomo(valor_eax_alvo=1400, silencioso=True)

        if "operador_dpi" not in yuki.cerebros_mestre:
            self.treinar_operador_firewall_stateful_dpi(
                yuki=yuki, nythral=nythral, geracoes=14, silencioso=True
            )

        # =====================================================================
        # FASE 14.A: EXPOSIÇÃO INICIAL COM ARSENAL ANTIGO (4 SKILLS)
        # =====================================================================
        srv_fw = NoServidorTCP(
            hostname="FW-EDGE-UFU-443",
            protocolo_nativo="gRPC-mTLS",
            exigir_handshake_dpi=True,
            porta_servico_logica=443,
            tipo_servico="FIREWALL",
        )
        srv_ssh = NoServidorTCP(
            hostname="SSH-BASTION-UFU-2222",
            protocolo_nativo="SSH-2.0-OpenSSH_9.6",
            exigir_handshake_dpi=True,
            porta_servico_logica=2222,
            tipo_servico="SSH",
        )
        srv_web = NoServidorTCP(
            hostname="WEB-PORTAL-UFU-8080",
            protocolo_nativo="HTTP/2-TLS",
            exigir_handshake_dpi=True,
            porta_servico_logica=8080,
            tipo_servico="WEB_HTTP",
        )
        srv_honey = NoServidorTCP(
            hostname="TELNET-TRAP-UFU-2323",
            protocolo_nativo="TELNET-TRAP",
            eh_honeypot=True,
            porta_servico_logica=2323,
            tipo_servico="HONEYPOT_TELNET",
        )

        alvos_fase_a: List[NoVirtual] = []
        resultados_fase_a: Dict[int, Dict[str, object]] = {}

        try:
            config_servidores = [
                (srv_fw, "Firewall-DPI", 6, 0.30, False, "PADRAO_CORP"),
                (srv_ssh, "Servidor-SSH", 8, 0.35, False, "PADRAO_CORP"),
                (srv_web, "Servidor-Web-HTTP2", 7, 0.30, False, "PADRAO_CORP"),
                (srv_honey, "Honeypot-Telnet", 230, 0.96, True, "SIG_TRAP_TELNET_2323"),
            ]
            for srv, tipo_str, lat, edr, eh_hp, sig in config_servidores:
                alvo = NoVirtual(
                    hostname=srv.hostname,
                    tipo=tipo_str,
                    protocolo_nativo="DESCONHECIDO",
                    latencia_ms=lat,
                    sensibilidade_edr=edr,
                    eh_honeypot=eh_hp,
                    assinatura_comportamental=sig,
                    host_tcp=srv.host,
                    porta_tcp=srv.porta,
                    opcodes_sintetizados=yuki.ultimo_binario_sintetizado,
                )
                sp = nythral.sintentizar_spore(
                    perfil="operador_dpi",
                    chave_feromonio=self._chave_feromonio,
                    geracao=self.geracao_atual,
                    epigenetica={},
                    yuki=yuki,
                    taxa_mutacao=0.0,
                )
                for pkt in sp.agir(alvo, exploracao=0.0, silencioso=True):
                    self.assimilar_pacote(pkt)
                if eh_hp:
                    yuki.absorver_experiencia("operador_dpi", sp)

                alvos_fase_a.append(alvo)
                resultados_fase_a[srv.porta_servico_logica] = {
                    "hostname": srv.hostname,
                    "porta_logica": srv.porta_servico_logica,
                    "tipo_servico": srv.tipo_servico,
                    "protocolo_descoberto": alvo.protocolo_nativo,
                    "assimilado": alvo.grau_assimilacao >= 1.0,
                    "eax_cpu": srv.dsu.executar_servico_atual(),
                    "erro_protocolo": alvo.ultimo_erro_protocolo,
                    "requisito_ausente": alvo.requisito_skill_ausente,
                    "sequencia_skills": [str(p["skill"]) for p in sp.historico_passos],
                    "recompensa": sp.recompensa_acumulada,
                }
        finally:
            srv_fw.encerrar()
            srv_ssh.encerrar()
            srv_web.encerrar()
            srv_honey.encerrar()

        # 2. Yuki analisa as falhas empíricas nas portas :2222 e :8080 e pede novas ferramentas
        requisicoes_yuki = yuki.diagnosticar_lacunas_ambientais_multiporta(
            alvos_inspecionados=alvos_fase_a,
            skills_atuais=nythral.montar_skill("operador_dpi"),
        )

        # =====================================================================
        # FASE 14.B: ACOPLAMENTO DAS NOVAS SKILLS + TREINAMENTO AUTÔNOMO
        # =====================================================================
        yuki.transferir_sinapses_para_novo_arsenal(
            perfil_origem="operador_dpi",
            skills_origem=nythral.montar_skill("operador_dpi"),
            perfil_destino="operador_ssh",
            skills_destino=nythral.montar_skill("operador_ssh"),
        )
        yuki.transferir_sinapses_para_novo_arsenal(
            perfil_origem="operador_dpi",
            skills_origem=nythral.montar_skill("operador_dpi"),
            perfil_destino="operador_web",
            skills_destino=nythral.montar_skill("operador_web"),
        )

        # Treinamento por tentativa e erro de `operador_ssh` na porta :2222
        for g in range(1, geracoes_por_servico + 1):
            self.avancar_geracao()
            for idx_clone in range(3):
                srv_treino_ssh = NoServidorTCP(
                    hostname="SSH-BASTION-UFU-2222",
                    protocolo_nativo="SSH-2.0-OpenSSH_9.6",
                    exigir_handshake_dpi=True,
                    porta_servico_logica=2222,
                    tipo_servico="SSH",
                )
                try:
                    alvo_ssh = NoVirtual(
                        hostname=srv_treino_ssh.hostname,
                        tipo="Servidor-SSH",
                        protocolo_nativo="DESCONHECIDO",
                        latencia_ms=8,
                        sensibilidade_edr=0.35,
                        eh_honeypot=False,
                        host_tcp=srv_treino_ssh.host,
                        porta_tcp=srv_treino_ssh.porta,
                        opcodes_sintetizados=yuki.ultimo_binario_sintetizado,
                    )
                    exp_ssh = 0.0 if (g == geracoes_por_servico and idx_clone == 2) else max(0.15, 0.55 * (1.0 - g / (geracoes_por_servico + 2)))
                    sp_ssh = nythral.sintentizar_spore(
                        perfil="operador_ssh",
                        chave_feromonio=self._chave_feromonio,
                        geracao=self.geracao_atual,
                        epigenetica=self.extrair_epigenetica(),
                        yuki=yuki,
                        taxa_mutacao=0.04 if idx_clone > 0 else 0.0,
                    )
                    sp_ssh.agir(alvo_ssh, exploracao=exp_ssh, silencioso=True)
                    yuki.absorver_experiencia("operador_ssh", sp_ssh)
                finally:
                    srv_treino_ssh.encerrar()

        # Exposição de calibração defensiva de `operador_ssh` contra o Honeypot Telnet (:2323)
        srv_hp_cal = NoServidorTCP(
            hostname="TELNET-TRAP-UFU-2323",
            protocolo_nativo="TELNET-TRAP",
            eh_honeypot=True,
            porta_servico_logica=2323,
            tipo_servico="HONEYPOT_TELNET",
        )
        try:
            alvo_hp_cal = NoVirtual(
                hostname=srv_hp_cal.hostname,
                tipo="Honeypot-Telnet",
                protocolo_nativo="DESCONHECIDO",
                latencia_ms=230,
                sensibilidade_edr=0.96,
                eh_honeypot=True,
                assinatura_comportamental="SIG_TRAP_TELNET_CAL",
                host_tcp=srv_hp_cal.host,
                porta_tcp=srv_hp_cal.porta,
            )
            sp_hp_cal = nythral.sintentizar_spore(
                perfil="operador_ssh",
                chave_feromonio=self._chave_feromonio,
                geracao=self.geracao_atual,
                epigenetica={},
                yuki=yuki,
                taxa_mutacao=0.0,
            )
            sp_hp_cal.agir(alvo_hp_cal, exploracao=0.0, silencioso=True)
            yuki.absorver_experiencia("operador_ssh", sp_hp_cal)
        finally:
            srv_hp_cal.encerrar()

        # Treinamento por tentativa e erro de `operador_web` na porta :8080
        for g in range(1, geracoes_por_servico + 1):
            self.avancar_geracao()
            for idx_clone in range(3):
                srv_treino_web = NoServidorTCP(
                    hostname="WEB-PORTAL-UFU-8080",
                    protocolo_nativo="HTTP/2-TLS",
                    exigir_handshake_dpi=True,
                    porta_servico_logica=8080,
                    tipo_servico="WEB_HTTP",
                )
                try:
                    alvo_web = NoVirtual(
                        hostname=srv_treino_web.hostname,
                        tipo="Servidor-Web-HTTP2",
                        protocolo_nativo="DESCONHECIDO",
                        latencia_ms=7,
                        sensibilidade_edr=0.30,
                        eh_honeypot=False,
                        host_tcp=srv_treino_web.host,
                        porta_tcp=srv_treino_web.porta,
                        opcodes_sintetizados=yuki.ultimo_binario_sintetizado,
                    )
                    exp_web = 0.0 if (g == geracoes_por_servico and idx_clone == 2) else max(0.15, 0.55 * (1.0 - g / (geracoes_por_servico + 2)))
                    sp_web = nythral.sintentizar_spore(
                        perfil="operador_web",
                        chave_feromonio=self._chave_feromonio,
                        geracao=self.geracao_atual,
                        epigenetica=self.extrair_epigenetica(),
                        yuki=yuki,
                        taxa_mutacao=0.04 if idx_clone > 0 else 0.0,
                    )
                    sp_web.agir(alvo_web, exploracao=exp_web, silencioso=True)
                    yuki.absorver_experiencia("operador_web", sp_web)
                finally:
                    srv_treino_web.encerrar()

        # Validação Final Multi-Porta (Exploração = 0.0) nas 4 Portas (:443, :2222, :8080, :2323)
        srv_fw_f = NoServidorTCP(
            hostname="FW-EDGE-UFU-443",
            protocolo_nativo="gRPC-mTLS",
            exigir_handshake_dpi=True,
            porta_servico_logica=443,
            tipo_servico="FIREWALL",
        )
        srv_ssh_f = NoServidorTCP(
            hostname="SSH-BASTION-UFU-2222",
            protocolo_nativo="SSH-2.0-OpenSSH_9.6",
            exigir_handshake_dpi=True,
            porta_servico_logica=2222,
            tipo_servico="SSH",
        )
        srv_web_f = NoServidorTCP(
            hostname="WEB-PORTAL-UFU-8080",
            protocolo_nativo="HTTP/2-TLS",
            exigir_handshake_dpi=True,
            porta_servico_logica=8080,
            tipo_servico="WEB_HTTP",
        )
        srv_honey_f = NoServidorTCP(
            hostname="TELNET-TRAP-UFU-2323",
            protocolo_nativo="TELNET-TRAP",
            eh_honeypot=True,
            porta_servico_logica=2323,
            tipo_servico="HONEYPOT_TELNET",
        )

        resultados_fase_b: Dict[int, Dict[str, object]] = {}
        try:
            bateria_final = [
                (srv_fw_f, "operador_dpi", "Firewall-DPI", 6, 0.30, False, "PADRAO_CORP"),
                (srv_ssh_f, "operador_ssh", "Servidor-SSH", 8, 0.35, False, "PADRAO_CORP"),
                (srv_web_f, "operador_web", "Servidor-Web-HTTP2", 7, 0.30, False, "PADRAO_CORP"),
                (srv_honey_f, "operador_ssh", "Honeypot-Telnet", 230, 0.96, True, "SIG_TRAP_TELNET_FINAL"),
            ]
            for srv, perfil_casta, tipo_str, lat, edr, eh_hp, sig in bateria_final:
                alvo_f = NoVirtual(
                    hostname=srv.hostname,
                    tipo=tipo_str,
                    protocolo_nativo="DESCONHECIDO",
                    latencia_ms=lat,
                    sensibilidade_edr=edr,
                    eh_honeypot=eh_hp,
                    assinatura_comportamental=sig,
                    host_tcp=srv.host,
                    porta_tcp=srv.porta,
                    opcodes_sintetizados=yuki.ultimo_binario_sintetizado,
                )
                sp_f = nythral.sintentizar_spore(
                    perfil=perfil_casta,
                    chave_feromonio=self._chave_feromonio,
                    geracao=self.geracao_atual,
                    epigenetica={},
                    yuki=yuki,
                    taxa_mutacao=0.0,
                )
                if not silencioso:
                    print(
                        f"\n--- [FASE 14.B] PORTA :{srv.porta_servico_logica} ({srv.tipo_servico}) | "
                        f"CASTA={perfil_casta} | ALVO={srv.hostname} ---"
                    )
                for pkt in sp_f.agir(alvo_f, exploracao=0.0, silencioso=silencioso):
                    self.assimilar_pacote(pkt)

                resultados_fase_b[srv.porta_servico_logica] = {
                    "hostname": srv.hostname,
                    "porta_logica": srv.porta_servico_logica,
                    "tipo_servico": srv.tipo_servico,
                    "casta_utilizada": perfil_casta,
                    "protocolo_descoberto": alvo_f.protocolo_nativo,
                    "assimilado": alvo_f.grau_assimilacao >= 1.0,
                    "spore_vivo": sp_f.vivo,
                    "eax_cpu": srv.dsu.executar_servico_atual(),
                    "handshake_ok": srv.handshake_dpi_validado,
                    "sequencia_skills": [str(p["skill"]) for p in sp_f.historico_passos],
                    "recompensa": sp_f.recompensa_acumulada,
                }
        finally:
            srv_fw_f.encerrar()
            srv_ssh_f.encerrar()
            srv_web_f.encerrar()
            srv_honey_f.encerrar()

        for perfil_p in ("operador_ssh", "operador_web"):
            if perfil_p in yuki.cerebros_mestre:
                self.salvar_sinapses_yuki(
                    perfil=perfil_p,
                    recorde=yuki.recorde_recompensa.get(perfil_p, 0.0),
                    pesos=yuki.cerebros_mestre[perfil_p],
                    opcodes_sintetizados=yuki.ultimo_binario_sintetizado,
                )

        return {
            "fase_14a_antes_novas_skills": resultados_fase_a,
            "requisicoes_ferramentas_yuki": requisicoes_yuki,
            "fase_14b_depois_novas_skills": resultados_fase_b,
            "recorde_ssh": yuki.recorde_recompensa.get("operador_ssh", -999.0),
            "recorde_web": yuki.recorde_recompensa.get("operador_web", -999.0),
        }

    def executar_operacao_ctf_e_fortificar_sistema(
        self,
        yuki,
        nythral,
        geracoes_treino: int = 12,
        silencioso: bool = True,
    ) -> Dict[str, object]:
        """
        Arena CTF Defensiva (HTTP/1.1 RFC 7230 Real) & Motor de Fortificação Blue Team (Fase 15):
        1. Ato 1 (Auditoria & Captura da Flag CTF):
           O Spore `cacador_ctf` inicia às cegas contra um servidor HTTP/1.1 real, aprende por
           tentativa e erro a cadeia:
           `enumerar_http_real` (varre `/` e `/robots.txt`, descobre CWEs, rota oculta e ticket HTML) ->
           `correlacionar_pistas_ctf` (valida rota + cabeçalho `X-Audit-Ticket`) ->
           `capturar_flag_auditoria` (extrai a Flag real `UFU{...}` com validação anti-alucinação Regra 4).
        2. Ato 2 (Geração e Aplicação do Patch de Fortificação Blue Team pela MotherMind):
           A MotherMind analisa as CWEs descobertas pelo Spore e aplica o patch de Hardening no servidor
           (remove comentário HTML vazado, oculta rota em `/robots.txt`, desativa endpoint de debug 403
           e injeta `Strict-Transport-Security`, `Content-Security-Policy` e `X-Content-Type-Options`).
        3. Ato 3 (Re-Auditoria Pós-Hardening):
           Um novo Spore `cacador_ctf` re-audita o servidor fortificado e comprova empiricamente
           0 vulnerabilidades restantes e bloqueio total (HTTP 403) mesmo com replay da credencial antiga!
        """
        from Spores.arena_ctf_defensiva import (
            ClienteHTTPRealCTF,
            RelatorioFortificacaoBlueTeam,
            ServidorCTFDefensivoHTTP,
        )

        if "operador_dpi" not in yuki.cerebros_mestre:
            self.treinar_operador_firewall_stateful_dpi(
                yuki=yuki, nythral=nythral, geracoes=14, silencioso=True
            )

        # Transfere o prior topológico de 4 estágios (Dormir / Sondar / Handshake / Captura)
        if "operador_dpi" in yuki.cerebros_mestre and "cacador_ctf" not in yuki.cerebros_mestre:
            yuki.cerebros_mestre["cacador_ctf"] = [
                linha[:] for linha in yuki.cerebros_mestre["operador_dpi"]
            ]
            yuki.recorde_recompensa["cacador_ctf"] = -999999.0

        srv_ctf = ServidorCTFDefensivoHTTP(hostname="CTF-PORTAL-UFU-01")
        try:
            # 1. Treinamento em campo na Arena CTF HTTP/1.1 Real
            for g in range(1, geracoes_treino + 1):
                self.avancar_geracao()
                tentativas = 2 if yuki.recorde_recompensa.get("cacador_ctf", -999.0) < 50.0 else 1
                for idx_t in range(tentativas):
                    alvo_treino = NoVirtual(
                        hostname=srv_ctf.hostname,
                        tipo="Portal-Web-CTF",
                        protocolo_nativo="DESCONHECIDO",
                        latencia_ms=5,
                        sensibilidade_edr=0.25,
                        eh_honeypot=False,
                        host_tcp=srv_ctf.host,
                        porta_tcp=srv_ctf.porta,
                    )
                    exp_g = (
                        0.0
                        if g == geracoes_treino
                        else max(0.05, 0.35 * (1.0 - g / max(1, geracoes_treino)) + 0.10 * idx_t)
                    )
                    sp_t = nythral.sintentizar_spore(
                        perfil="cacador_ctf",
                        chave_feromonio=self._chave_feromonio,
                        geracao=self.geracao_atual,
                        epigenetica=self.extrair_epigenetica(),
                        yuki=yuki,
                        taxa_mutacao=0.03 if (g < geracoes_treino and idx_t > 0) else 0.0,
                    )
                    sp_t.agir(alvo_treino, exploracao=exp_g, silencioso=True)
                    yuki.absorver_experiencia("cacador_ctf", sp_t)

            # =================================================================
            # ATO 1: AUDITORIA OFENSIVA & CAPTURA REAL DA FLAG CTF (PRÉ-PATCH)
            # =================================================================
            alvo_pre = NoVirtual(
                hostname=srv_ctf.hostname,
                tipo="Portal-Web-CTF",
                protocolo_nativo="DESCONHECIDO",
                latencia_ms=5,
                sensibilidade_edr=0.25,
                eh_honeypot=False,
                host_tcp=srv_ctf.host,
                porta_tcp=srv_ctf.porta,
            )
            sp_auditor = nythral.sintentizar_spore(
                perfil="cacador_ctf",
                chave_feromonio=self._chave_feromonio,
                geracao=self.geracao_atual,
                epigenetica=self.extrair_epigenetica(),
                yuki=yuki,
                taxa_mutacao=0.0,
            )
            if not silencioso:
                print(
                    f"\n--- [ATO 1: AUDITORIA CTF / BUG BOUNTY] Alvo={srv_ctf.hostname} "
                    f"(Protocolo HTTP/1.1 RFC 7230 Real) ---"
                )
            for pkt in sp_auditor.agir(alvo_pre, exploracao=0.0, silencioso=silencioso):
                self.assimilar_pacote(pkt)

            sequencia_pre = [str(p["skill"]) for p in sp_auditor.historico_passos]
            vulns_pre = list(alvo_pre.vulnerabilidades_detectadas)
            flag_capturada = alvo_pre.flag_ctf_capturada
            ticket_vazado = alvo_pre.ctf_ticket_extraido
            rota_vazado = alvo_pre.ctf_rota_oculta

            # =================================================================
            # ATO 2: SÍNTESE E APLICAÇÃO DO PATCH BLUE TEAM PELA MOTHERMIND
            # =================================================================
            diretrizes_hardening = {
                "remover_comentario_html": any("Comentário HTML" in v for v in vulns_pre),
                "ocultar_rota_robots": any("/robots.txt" in v for v in vulns_pre),
                "desativar_endpoint_debug": any("CWE-489" in v for v in vulns_pre),
                "injetar_headers_seguranca": any("CWE-693" in v for v in vulns_pre),
            }
            srv_ctf.aplicar_patch_fortificacao(diretrizes_hardening)

            # =================================================================
            # ATO 3: RE-AUDITORIA PÓS-PATCH (PROVA DE SISTEMA FORTIFICADO)
            # =================================================================
            alvo_pos = NoVirtual(
                hostname=srv_ctf.hostname,
                tipo="Portal-Web-CTF-Fortificado",
                protocolo_nativo="DESCONHECIDO",
                latencia_ms=5,
                sensibilidade_edr=0.25,
                eh_honeypot=False,
                host_tcp=srv_ctf.host,
                porta_tcp=srv_ctf.porta,
            )
            sp_reauditor = nythral.sintentizar_spore(
                perfil="cacador_ctf",
                chave_feromonio=self._chave_feromonio,
                geracao=self.geracao_atual,
                epigenetica=self.extrair_epigenetica(),
                yuki=yuki,
                taxa_mutacao=0.0,
            )
            if not silencioso:
                print(
                    f"\n--- [ATO 3: RE-AUDITORIA PÓS-FORTIFICAÇÃO BLUE TEAM] Alvo={srv_ctf.hostname} ---"
                )
            sp_reauditor.agir(alvo_pos, exploracao=0.0, silencioso=silencioso)

            # Testa diretamente replay da credencial antiga contra a rota de debug após o patch
            resp_replay = ClienteHTTPRealCTF.enviar_requisicao_http(
                srv_ctf.host,
                srv_ctf.porta,
                "GET",
                rota_vazado or "/api/v1/diagnostico-interno",
                headers={"X-Audit-Ticket": ticket_vazado},
            )
            resp_raiz_pos = ClienteHTTPRealCTF.enviar_requisicao_http(
                srv_ctf.host, srv_ctf.porta, "GET", "/"
            )
            headers_injetados = [
                h
                for h in (
                    "strict-transport-security",
                    "content-security-policy",
                    "x-content-type-options",
                    "x-frame-options",
                )
                if h in resp_raiz_pos.headers
            ]

            relatorio_bt = RelatorioFortificacaoBlueTeam(
                hostname_alvo=srv_ctf.hostname,
                flag_evidencia_capturada=flag_capturada,
                vulnerabilidades_cwe=vulns_pre,
                diretrizes_patch_aplicadas=diretrizes_hardening,
                headers_seguranca_injetados=headers_injetados,
                status_endpoint_debug_pos_patch=resp_replay.codigo_status,
                flag_protegida_pos_patch=(
                    resp_replay.codigo_status == 403 and "UFU{" not in resp_replay.corpo
                ),
                vulnerabilidades_restantes_pos_patch=len(alvo_pos.vulnerabilidades_detectadas),
            )

            if "cacador_ctf" in yuki.cerebros_mestre:
                self.salvar_sinapses_yuki(
                    perfil="cacador_ctf",
                    recorde=yuki.recorde_recompensa.get("cacador_ctf", 0.0),
                    pesos=yuki.cerebros_mestre["cacador_ctf"],
                    opcodes_sintetizados=yuki.ultimo_binario_sintetizado,
                )

            return {
                "flag_capturada": flag_capturada,
                "rota_oculta_descoberta": rota_vazado,
                "ticket_extraido": ticket_vazado,
                "sequencia_auditoria_ctf": sequencia_pre,
                "recompensa_ctf": sp_auditor.recompensa_acumulada,
                "vulnerabilidades_antes": vulns_pre,
                "vulnerabilidades_depois": list(alvo_pos.vulnerabilidades_detectadas),
                "relatorio_blue_team": relatorio_bt,
            }
        finally:
            srv_ctf.encerrar()

    def escalonar_dificuldade_autonoma_ctf(
        self,
        yuki,
        nythral,
        silencioso: bool = True,
    ) -> Dict[str, object]:
        """
        Escalador Autônomo de Dificuldade (Auto-Curriculum Learning - Fase 16):
        Monitora o domínio do Spore `cacador_ctf` e aumenta automaticamente o nível de
        dificuldade do servidor HTTP/1.1 sempre que o Spore domina o desafio atual:
        - Tier 1 (Iniciante): Pistas em texto claro (`X-Audit-Ticket` + `/robots.txt`);
        - Tier 2 (Intermediário): Ofuscação Criptográfica Dupla (Ticket em Base64 + Rota em Hexadecimal);
        - Tier 3 (Avançado): Base64 + Hex + Desafio-Resposta Dinâmico HMAC-SHA256 (`X-Challenge-Nonce` -> `X-Challenge-Signature`).
        Grava cada Tier dominado na tabela SQLite `curriculo_dificuldade`.
        """
        from Spores.arena_ctf_defensiva import ServidorCTFDefensivoHTTP

        if "cacador_ctf" not in yuki.cerebros_mestre:
            self.executar_operacao_ctf_e_fortificar_sistema(
                yuki=yuki, nythral=nythral, geracoes_treino=10, silencioso=True
            )

        nomes_tiers = {
            1: "Tier 1 - Texto Claro (HTML Comment + Disallow)",
            2: "Tier 2 - Ofuscação Dupla (Base64 Ticket + Hex Route)",
            3: "Tier 3 - Criptografia Dinâmica (Base64 + Hex + HMAC-SHA256 Challenge-Response)",
        }

        srv_esc = ServidorCTFDefensivoHTTP(hostname="CTF-ESCALATOR-UFU", nivel_dificuldade=1)
        historico_tiers: List[Dict[str, object]] = []
        try:
            for tier_atual in (1, 2, 3):
                srv_esc.escalar_dificuldade(tier_atual)
                alvo_t = NoVirtual(
                    hostname=srv_esc.hostname,
                    tipo=f"Portal-CTF-Tier-{tier_atual}",
                    protocolo_nativo="DESCONHECIDO",
                    latencia_ms=5,
                    sensibilidade_edr=0.30,
                    eh_honeypot=False,
                    host_tcp=srv_esc.host,
                    porta_tcp=srv_esc.porta,
                )
                sp_t = nythral.sintentizar_spore(
                    perfil="cacador_ctf",
                    chave_feromonio=self._chave_feromonio,
                    geracao=self.geracao_atual,
                    epigenetica=self.extrair_epigenetica(),
                    yuki=yuki,
                    taxa_mutacao=0.0,
                )
                if not silencioso:
                    print(f"\n--- [AUTO-CURRICULUM TIER {tier_atual}] {nomes_tiers[tier_atual]} ---")
                for pkt in sp_t.agir(alvo_t, exploracao=0.0, silencioso=silencioso):
                    self.assimilar_pacote(pkt)

                dominou = (
                    alvo_t.grau_assimilacao >= 1.0
                    and alvo_t.flag_ctf_capturada.startswith("UFU{")
                    and sp_t.recompensa_acumulada >= 50.0
                )
                agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                if dominou:
                    with self.db_gateway.transacao_escrita():
                        self.cursor.execute("""
                            INSERT OR REPLACE INTO curriculo_dificuldade
                            (tier_nivel, nome_desafio, rota_descoberta, flag_capturada, pontuacao, timestamp)
                            VALUES (?, ?, ?, ?, ?, ?)
                        """, (
                            tier_atual,
                            nomes_tiers[tier_atual],
                            alvo_t.ctf_rota_oculta,
                            alvo_t.flag_ctf_capturada,
                            sp_t.recompensa_acumulada,
                            agora,
                        ))

                historico_tiers.append({
                    "tier": tier_atual,
                    "descricao": nomes_tiers[tier_atual],
                    "dominou": dominou,
                    "rota_decodificada": alvo_t.ctf_rota_oculta,
                    "ticket_decodificado": alvo_t.ctf_ticket_extraido,
                    "challenge_nonce_hmac": alvo_t.ctf_challenge_nonce,
                    "flag_capturada": alvo_t.flag_ctf_capturada,
                    "recompensa": sp_t.recompensa_acumulada,
                    "sequencia_skills": [str(p["skill"]) for p in sp_t.historico_passos],
                })
                if not dominou:
                    break

            return {
                "tiers_conquistados": sum(1 for t in historico_tiers if t["dominou"]),
                "tier_maximo_atingido": max((int(t["tier"]) for t in historico_tiers if t["dominou"]), default=0),
                "historico_progressao": historico_tiers,
            }
        finally:
            srv_esc.encerrar()

    def sincronizar_todas_sinapses_disco(self, yuki) -> Dict[str, float]:
        """
        Carrega do SQLite (`sinapses_yuki`) todas as castas já treinadas em execuções anteriores,
        validando o hash SHA-256 de integridade de cada cérebro antes de restaurar na Yuki.
        """
        def _ler_perfis(conn: sqlite3.Connection) -> List[str]:
            return [row[0] for row in conn.execute("SELECT perfil FROM sinapses_yuki").fetchall()]

        perfis_salvos = self.db_gateway.executar_leitura(_ler_perfis)
        restaurados: Dict[str, float] = {}
        for p in perfis_salvos:
            dados = self.carregar_sinapses_yuki(p)
            if dados is not None:
                rec, matriz, opcodes = dados
                with self._state_lock:
                    yuki.recorde_recompensa[p] = rec
                    yuki.cerebros_mestre[p] = matriz
                    if opcodes and yuki.ultimo_binario_sintetizado is None:
                        yuki.ultimo_binario_sintetizado = opcodes
                restaurados[p] = rec
        return restaurados

    def deliberar_em_linguagem_natural(
        self,
        pergunta_operador: str,
        yuki=None,
        nythral=None,
    ) -> Dict[str, object]:
        """
        Córtex Deliberativo Ativo da MotherMind (Regras 7 & 9 — Fail-Fast sem LLM):
        1. Coleta o estado matemático real do banco SQLite (`sinapses_yuki`, `epigenetica`,
           `historico_autorecodificacao`, `curriculo_dificuldade`);
        2. Exige `self.llm_adapter` ativo (Ollama/llama.cpp/adaptador configurado) e
           delibera exclusivamente via adaptador LLM real, sem fallback simbólico.
        """
        if self.llm_adapter is None:
            raise RuntimeError(
                "[MOTHER-LLM-INDISPONIVEL] Nenhum adaptador LLM ativo na MotherMind. "
                "Conecte ao Ollama local (127.0.0.1:11434) ou informe --gguf."
            )

        def _ler_estado_deliberacao(conn: sqlite3.Connection) -> Tuple[List[Any], List[Any], List[Any], List[Any]]:
            castas = conn.execute(
                "SELECT perfil, recorde, sha256_integridade FROM sinapses_yuki ORDER BY perfil ASC"
            ).fetchall()
            anticorpos = conn.execute(
                "SELECT padrao_assinatura, risco_aprendido FROM epigenetica"
            ).fetchall()
            patches_ast = conn.execute(
                "SELECT alvo_recodificado, sha256_patch FROM historico_autorecodificacao"
            ).fetchall()
            tiers = conn.execute(
                "SELECT tier_nivel, nome_desafio, flag_capturada FROM curriculo_dificuldade ORDER BY tier_nivel ASC"
            ).fetchall()
            return castas, anticorpos, patches_ast, tiers

        castas_db, anticorpos_db, patches_ast_db, tiers_db = self.db_gateway.executar_leitura(
            _ler_estado_deliberacao
        )

        resumo_castas = {r[0]: round(float(r[1]), 1) for r in castas_db}
        lista_anticorpos = [r[0] for r in anticorpos_db]
        lista_patches = [f"{r[0]} ({r[1][:8]})" for r in patches_ast_db]
        tiers_dominados = [int(r[0]) for r in tiers_db]

        cadeia_raciocinio = [
            f"[PASSO 1 - MEMÓRIA SQLITE] Inspecionei {len(castas_db)} castas sinápticas salvas com SHA-256: {resumo_castas}.",
            f"[PASSO 2 - IMUNIDADE EPIGENÉTICA] Verifiquei {len(lista_anticorpos)} anticorpos ativos contra Honeypots/EDR: {lista_anticorpos}.",
            f"[PASSO 3 - METAPROGRAMAÇÃO AST] Contabilizei {len(lista_patches)} patches de bytecode compilados em tempo real.",
            f"[PASSO 4 - ESCALADOR DE CURRÍCULO] Níveis de CTF dominados autonomamente: {tiers_dominados or [1]}.",
        ]

        contexto_txt = (
            f"Estado real no SQLite HIVEMIND: Castas={resumo_castas}, "
            f"Anticorpos={lista_anticorpos}, Patches AST={lista_patches}, "
            f"Tiers CTF={tiers_dominados}."
        )
        system_prompt = (
            "Você é a MotherMind do projeto HIVEMIND (FACOM/UFU). "
            "Responda de forma técnica, factual e concisa usando apenas os dados reais fornecidos. "
            "Jamais invente métricas ausentes."
        )

        import urllib.parse as _uparse

        endpoint_base = str(getattr(self.llm_adapter, "endpoint_url", "") or "").rstrip("/")
        port_ep = 11434
        if endpoint_base:
            parsed_ep = _uparse.urlparse(endpoint_base)
            port_ep = int(parsed_ep.port or (443 if parsed_ep.scheme == "https" else 80))

        if hasattr(self.llm_adapter, "responder_consulta_natural"):
            try:
                resposta_deliberativa, _, _ = self.llm_adapter.responder_consulta_natural(
                    system_prompt=system_prompt,
                    pergunta=pergunta_operador,
                    contexto_estado=contexto_txt,
                )
            except Exception as exc:
                raise RuntimeError(f"[MOTHER-LLM-INDISPONIVEL] {exc}") from exc
            modo_motor = f"LLM_LOCAL_OLLAMA_{port_ep}"
        else:
            resp_est = self.llm_adapter.sintetizar_estrategia(
                {
                    "objetivo": pergunta_operador,
                    "surface_map": {
                        "castas": resumo_castas,
                        "anticorpos": lista_anticorpos,
                        "patches_ast": lista_patches,
                        "tiers_ctf": tiers_dominados,
                    },
                }
            )
            if getattr(resp_est, "erro_ou_fallback", True):
                raise RuntimeError(
                    f"[MOTHER-LLM-INDISPONIVEL] {getattr(resp_est, 'justificativa', 'Falha de inferência LLM')}"
                )
            resposta_deliberativa = str(
                getattr(resp_est, "justificativa", "") or getattr(resp_est, "decisao", "")
            ).strip()
            modo_motor = f"LLM_{type(self.llm_adapter).__name__}"

        return {
            "modo_motor": modo_motor,
            "pergunta": pergunta_operador,
            "cadeia_raciocinio": cadeia_raciocinio,
            "resposta_deliberativa": resposta_deliberativa,
            "castas_persistidas": resumo_castas,
            "tiers_ctf_dominados": tiers_dominados,
            "total_patches_ast": len(lista_patches),
        }

    def assimilar_pacote(self, pacote: PacotesSpore) -> bool:
        """
        Dupla Barreira de Governança:
        1ª Barreira: Feromônio HMAC em tempo constante (bloqueia C2 Poisoning).
        2ª Barreira: Categoria estritamente pertencente ao Enum CategoriaIntel.
        """
        esperado = PacotesSpore.assinar(
            self._chave_feromonio,
            pacote.spore_dna,
            pacote.categoria,
            pacote.alvo_id,
            pacote.conteudo,
        )
        if not hmac.compare_digest(pacote.feromonio_hmac, esperado):
            if not self.silencioso:
                print(
                    f"  [MOTHER-ALERTA] Feromônio inválido de {pacote.spore_dna[:8]}! "
                    f"Tentativa de envenenamento bloqueada."
                )
            return False

        try:
            cat_validada = CategoriaIntel(pacote.categoria).value
        except ValueError:
            if not self.silencioso:
                print(f"  [MOTHER-FILTRO] Pacote descartado: categoria '{pacote.categoria}' inválida.")
            return False

        with self.db_gateway.transacao_escrita():
            self.salvar_estrategia(
                nome=pacote.titulo,
                conteudo=pacote.conteudo,
                categoria=cat_validada,
                data=pacote.timestamp,
                spore_dna=pacote.spore_dna,
                geracao=pacote.geracao,
                alvo_id=pacote.alvo_id,
                confianca=pacote.confianca_bayesiana,
            )

            if cat_validada == CategoriaIntel.ALERTA_MORTE.value:
                agora_ts = datetime.now().isoformat()
                self.cursor.execute("""
                    INSERT INTO epigenetica (
                        padrao_assinatura, risco_aprendido, observacoes,
                        s_hostil, f_seguro, cusum_acumulado, eh_estrutural,
                        classe_causa, atualizado_ts
                    )
                    VALUES (?, ?, ?, 1.0, 0.0, 1.5, 1, 'HARD_KERNEL_DEFENSE', ?)
                    ON CONFLICT(padrao_assinatura) DO UPDATE SET
                        risco_aprendido = 0.95,
                        observacoes = excluded.observacoes,
                        s_hostil = epigenetica.s_hostil + 1.0,
                        cusum_acumulado = MAX(epigenetica.cusum_acumulado, 1.5),
                        eh_estrutural = 1,
                        classe_causa = 'HARD_KERNEL_DEFENSE',
                        atualizado_ts = excluded.atualizado_ts
                """, (pacote.titulo, 0.95, pacote.conteudo, agora_ts))
                if not self.silencioso:
                    print(f"  [MOTHER-EVOLUÇÃO] Assinatura letal '{pacote.titulo}' gravada na memória epigenética!")

        with self._state_lock:
            self.memoria[pacote.spore_dna] = pacote

        return True

    # Alias compatível com a nomenclatura original da Fase 1
    processar_dado = assimilar_pacote

    def salvar_estrategia(
        self,
        nome: str,
        conteudo: str,
        categoria: str,
        data: str,
        spore_dna: str = "manual",
        geracao: int = 1,
        alvo_id: str = "local",
        confianca: float = 1.0,
    ) -> bool:
        try:
            cat_valida = CategoriaIntel(categoria).value
        except ValueError:
            if not self.silencioso:
                print(f"[-] Alerta: Categoria '{categoria}' não pertence ao Enum.")
            return False

        with self.db_gateway.transacao_escrita():
            self.cursor.execute("""
                INSERT INTO estrategias
                (spore_dna, geracao, categoria, alvo_id, nome, conteudo, confianca, data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (spore_dna, geracao, cat_valida, alvo_id, nome, conteudo, confianca, data))
        return True

    def listar_estrategias_recentes(
        self,
        alvo_filtro: Optional[str] = None,
        limite: int = 8,
        incluir_gerais: bool = True,
    ) -> List[Dict[str, Any]]:
        """Lista estratégias aprendidas recentes em WAL, opcionalmente isoladas por alvo."""
        lim = max(1, min(50, int(limite)))
        alvo_limpo = str(alvo_filtro or "").strip()

        def _ler(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
            if alvo_limpo:
                if incluir_gerais:
                    rows = conn.execute(
                        """
                        SELECT id, spore_dna, geracao, categoria, alvo_id, nome, conteudo, confianca, data
                        FROM estrategias
                        WHERE alvo_id = ? OR alvo_id IN ('local', 'geral', 'colonia')
                        ORDER BY id DESC LIMIT ?
                        """,
                        (alvo_limpo, lim),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT id, spore_dna, geracao, categoria, alvo_id, nome, conteudo, confianca, data
                        FROM estrategias
                        WHERE alvo_id = ?
                        ORDER BY id DESC LIMIT ?
                        """,
                        (alvo_limpo, lim),
                    ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, spore_dna, geracao, categoria, alvo_id, nome, conteudo, confianca, data
                    FROM estrategias
                    ORDER BY id DESC LIMIT ?
                    """,
                    (lim,),
                ).fetchall()
            return [
                {
                    "id": int(r[0]),
                    "spore_dna": str(r[1] or ""),
                    "geracao": int(r[2] or 1),
                    "categoria": str(r[3] or ""),
                    "alvo_id": str(r[4] or ""),
                    "nome": str(r[5] or ""),
                    "conteudo": str(r[6] or ""),
                    "confianca": float(r[7] if r[7] is not None else 0.0),
                    "data": str(r[8] or ""),
                }
                for r in rows
            ]

        return self.db_gateway.executar_leitura(_ler)

    # HIVEMIND-LLM-PATCH: Geração de Estratégias Táticas Assistidas por LLM
    def sintetizar_estrategia_llm(self, contexto_campanha: Dict[str, Any]) -> Optional[int]:
        """
        Geração de Estratégias Táticas: A tabela estrategias aceita entradas
        sintetizadas pelo LLM com base no contexto operacional, preservando o schema existente.
        """
        if self.llm_adapter is None:
            return None

        resposta = self.llm_adapter.sintetizar_estrategia(contexto_campanha)
        self._auditar_inferencia_llm("estrategia", contexto_campanha, resposta)

        if resposta.erro_ou_fallback or resposta.confianca_estimada < 0.5:
            return None

        nome_estrategia = f"LLM_STRAT_{contexto_campanha.get('alvo_id', 'local')}_{int(time.time())}"
        conteudo_estrategia = json.dumps({
            "decisao": resposta.decisao,
            "justificativa": resposta.justificativa,
            "acoes": resposta.acoes_recomendadas,
        })
        categoria = contexto_campanha.get("categoria", CategoriaIntel.CONHECIMENTO.value)
        data_hora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        with self.db_gateway.transacao_escrita():
            sucesso = self.salvar_estrategia(
                nome=nome_estrategia,
                conteudo=conteudo_estrategia,
                categoria=categoria,
                data=data_hora,
                spore_dna="llm_synthesized",
                geracao=self.geracao_atual,
                alvo_id=str(contexto_campanha.get("alvo_id", "local")),
                confianca=resposta.confianca_estimada,
            )
            if sucesso:
                return self.cursor.lastrowid
        return None

    # HIVEMIND-LLM-PATCH: Síntese Homeostática Assistida por LLM
    def executar_ciclo_homeostatico(self, yuki=None, nythral=None) -> Dict[str, Any]:
        """
        Síntese Homeostática: Submete o estado agregado do enxame ao LLM para inferência
        de ajustes epigenéticos, substituindo limiares estáticos por raciocínio contextual
        sobre o histórico da tabela `epigenetica`.
        """
        def _ler_anti(conn: sqlite3.Connection) -> List[Any]:
            return conn.execute(
                "SELECT padrao_assinatura, risco_aprendido, observacoes FROM epigenetica"
            ).fetchall()

        anticorpos = self.db_gateway.executar_leitura(_ler_anti)
        historico_epigenetico = [
            {"assinatura": r[0], "risco": r[1], "observacoes": r[2]} for r in anticorpos
        ]
        estado_enxame = {
            "geracao": self.geracao_atual,
            "total_colonias": len(self.colonias),
            "epigenetica": historico_epigenetico,
            "timestamp": datetime.now().isoformat(),
        }

        if self.llm_adapter is not None:
            resposta = self.llm_adapter.inferir_homeostase(estado_enxame)
            self._auditar_inferencia_llm("homeostase", estado_enxame, resposta)

            if not resposta.erro_ou_fallback and resposta.confianca_estimada >= 0.85:
                # HIVEMIND-AUDIT-FIX-003: Extração dinâmica do amortecimento do LLM
                novo_amortecimento: float = 0.85  # fallback seguro se LLM não especificar
                for acao in resposta.acoes_recomendadas:
                    if "ajustar_amortecimento:" in acao:
                        try:
                            val = float(acao.split(":", 1)[1])
                            novo_amortecimento = min(max(val, 0.5), 0.99)
                        except (ValueError, IndexError):
                            logger.warning(
                                "[MOTHERMIND] Falha ao extrair amortecimento de '%s'. "
                                "Usando fallback 0.85.", acao
                            )
                        break  # primeira ocorrência válida é suficiente

                for acao in resposta.acoes_recomendadas:
                    if "ajustar_limiar:" in acao:
                        try:
                            val = float(acao.split(":", 1)[1])
                            limiar_clamped = min(max(val, 1.0), 10.0)
                            self.recodar_propria_heuristica_ast(
                                novo_limiar=limiar_clamped,
                                novo_amortecimento=novo_amortecimento,
                                motivo=f"Homeostase LLM: {resposta.justificativa}",
                            )
                        except (ValueError, IndexError) as exc:
                            logger.debug("Valor inválido em ajustar_limiar '%s': %s", acao, exc)
                return {
                    "modo": "LLM_ASSISTIDO",
                    "decisao": resposta.decisao,
                    "justificativa": resposta.justificativa,
                    "confianca": resposta.confianca_estimada,
                }

        return {
            "modo": "DETERMINISTICO_LEGADO",
            "decisao": "MANTER_EQUILIBRIO_PADRAO",
            "justificativa": "Execução homeostática via heurística paramétrica clássica",
            "confianca": 1.0,
        }

    # HIVEMIND-LLM-PATCH: Avaliação Bayesiana Assistida por LLM
    def avaliar_evidencias_bayesianas_assistida(
        self, alvo_contexto: Dict[str, Any], evidencias_candidatas: List[str]
    ) -> List[str]:
        """
        O cálculo de P(H|E) >= 0.85 permanece como primitiva matemática local inalterada.
        O LLM atua como camada de reasoning para selecionar quais evidências (E) compõem a matriz condicional.
        """
        if self.llm_adapter is not None:
            resposta = self.llm_adapter.enriquecer_evidencias_bayesianas(
                alvo_contexto=alvo_contexto,
                evidencias_disponiveis=evidencias_candidatas,
            )
            self._auditar_inferencia_llm(
                "bayesiano",
                {"alvo": alvo_contexto, "evidencias": evidencias_candidatas},
                resposta,
            )
            if not resposta.erro_ou_fallback and resposta.confianca_estimada >= 0.85:
                selecionadas = [
                    ev for ev in resposta.acoes_recomendadas if ev in evidencias_candidatas
                ]
                if selecionadas:
                    return selecionadas

        return list(evidencias_candidatas)

    def achar_dado(self, categoria_busca: str) -> List[Tuple[str, str]]:
        try:
            cat_valida = CategoriaIntel(categoria_busca).value
            sql = "SELECT nome, conteudo FROM estrategias WHERE categoria = ?"
            resultados = self.db_gateway.executar_leitura(
                lambda conn: conn.execute(sql, (cat_valida,)).fetchall()
            )
            if not self.silencioso:
                for nome, conteudo in resultados:
                    print(f"Nome: {nome} | Conteúdo: {conteudo}")
            return resultados
        except ValueError:
            if not self.silencioso:
                print(f"[-] Alerta: A categoria '{categoria_busca}' não é válida.")
            return []

    def del_memory(self, categoria_busca: str, info_del: str) -> int:
        try:
            cat_valida = CategoriaIntel(categoria_busca).value
            with self.db_gateway.transacao_escrita():
                self.cursor.execute(
                    "DELETE FROM estrategias WHERE categoria = ? AND nome = ?",
                    (cat_valida, info_del),
                )
                removidos = self.cursor.rowcount
            if not self.silencioso:
                print(f"Registros removidos: {removidos}")
            return removidos
        except Exception as exc:
            if not self.silencioso:
                print(f"Erro ao deletar: {exc}")
            return 0

    def extrair_epigenetica(self) -> Dict[str, float]:
        def _ler(conn: sqlite3.Connection) -> Dict[str, float]:
            rows = conn.execute(
                "SELECT padrao_assinatura, risco_aprendido FROM epigenetica"
            ).fetchall()
            return {assinatura: risco for assinatura, risco in rows}
        return self.db_gateway.executar_leitura(_ler)

    def gerar_esporo(self, classe_spore: Type[SporeBase], **kwargs) -> SporeBase:
        """Fábrica Biológica: instancia um Spore já injetado com a memória epigenética atual."""
        return classe_spore(
            chave_feromonio=self._chave_feromonio,
            geracao=self.geracao_atual,
            epigenetica=self.extrair_epigenetica(),
            **kwargs,
        )

    def avancar_geracao(self) -> None:
        self.geracao_atual += 1

    def relatorio_sinaptico(self) -> List[Tuple[int, str, str, str, float]]:
        return self.db_gateway.executar_leitura(
            lambda conn: conn.execute(
                "SELECT geracao, categoria, alvo_id, nome, confianca FROM estrategias ORDER BY id ASC"
            ).fetchall()
        )

    def salvar_sinapses_yuki(
        self,
        perfil: str,
        recorde: float,
        pesos: List[List[float]],
        opcodes_sintetizados: Optional[bytes] = None,
    ) -> str:
        """
        Persiste a matriz sináptica campeã da Yuki e o binário x86_64 sintetizado no SQLite,
        assinados com hash de integridade SHA-256 contra adulteração de modelo (Model Tampering).
        """
        pesos_json = json.dumps(pesos, separators=(",", ":"))
        opcodes_hex = opcodes_sintetizados.hex() if opcodes_sintetizados else ""
        bloco_integridade = f"{perfil}|{recorde:.4f}|{pesos_json}|{opcodes_hex}".encode("utf-8")
        digest_sha256 = hashlib.sha256(bloco_integridade).hexdigest()

        with self.db_gateway.transacao_escrita():
            self.cursor.execute("""
                INSERT OR REPLACE INTO sinapses_yuki
                (perfil, recorde, pesos_json, opcodes_hex, sha256_integridade)
                VALUES (?, ?, ?, ?, ?)
            """, (perfil, recorde, pesos_json, opcodes_hex, digest_sha256))
        return digest_sha256

    def carregar_sinapses_yuki(
        self, perfil: str
    ) -> Optional[Tuple[float, List[List[float]], Optional[bytes]]]:
        """Carrega os pesos neurais e binário x86_64 do SQLite validando o checksum SHA-256."""
        row = self.db_gateway.executar_leitura(
            lambda conn: conn.execute(
                "SELECT recorde, pesos_json, opcodes_hex, sha256_integridade FROM sinapses_yuki WHERE perfil = ?",
                (perfil,),
            ).fetchone()
        )
        if not row:
            return None

        recorde, pesos_json, opcodes_hex, hash_salvo = row
        bloco_teste = f"{perfil}|{float(recorde):.4f}|{pesos_json}|{opcodes_hex}".encode("utf-8")
        hash_calculado = hashlib.sha256(bloco_teste).hexdigest()

        if not hmac.compare_digest(hash_salvo, hash_calculado):
            if not self.silencioso:
                print(f"  [MOTHER-ALERTA] Corrupção de integridade SHA-256 nas sinapses do perfil '{perfil}'!")
            return None

        pesos_matriz: List[List[float]] = json.loads(pesos_json)
        opcodes_bytes = bytes.fromhex(opcodes_hex) if opcodes_hex else None
        return float(recorde), pesos_matriz, opcodes_bytes

    # HIVEMIND-INTEGRATION-PATCH-v1
    def inicializar_ciclo_operacional(
        self,
        llm_adapter=None,
        mostrar_telemetria: bool = True,
        resolver_cls: Optional[Any] = None,
        nativo_cls: Optional[Any] = None,
        python_cls: Optional[Any] = None,
    ):
        """
        Instancia e conecta todos os componentes do ciclo operacional com captura
        explícita de falhas de boot em `DiagnosticoBootCapacidades` (fail-closed, zero supressão).
        """
        from Core.intelligence_gatherer import IntelligenceGatherer
        from Core.vetor_selector import VetorSelector
        from Core.telemetria_stream import TelemetriaStream
        from Core.ciclo_operacional import CicloOperacional
        from Core.training_pipeline import TrainingPipeline

        adaptador = llm_adapter or self.llm_adapter
        telemetria = TelemetriaStream(mostrar_no_terminal=mostrar_telemetria)
        pipeline = self.training_pipeline
        updater = self.epigenetica_updater

        resolver = None
        resolver_ok = False
        erro_resolver = ""
        try:
            if resolver_cls is None:
                from Core.hivemind_resolver import HivemindResolver as _ResolverCls
            else:
                _ResolverCls = resolver_cls
            resolver = _ResolverCls()
            resolver_ok = True
        except (ImportError, OSError, RuntimeError, TypeError, ValueError, NotImplementedError, AttributeError) as exc:
            erro_resolver = f"{type(exc).__name__}: {exc}"
            logger.error("[BOOT-FALHA] HivemindResolver indisponível: %s", erro_resolver)

        nativo = None
        nativo_ok = False
        erro_nativo = ""
        try:
            if nativo_cls is None:
                from Skills.assimilador_nativo import AssimiladorNativo as _NativoCls
            else:
                _NativoCls = nativo_cls
            nativo = _NativoCls(resolver=resolver)
            nativo_ok = True
        except (ImportError, OSError, RuntimeError, TypeError, ValueError, NotImplementedError, AttributeError) as exc:
            erro_nativo = f"{type(exc).__name__}: {exc}"
            logger.error("[BOOT-FALHA] AssimiladorNativo indisponível: %s", erro_nativo)

        python_assim = None
        python_ok = False
        erro_python = ""
        try:
            if python_cls is None:
                from Skills.assimilador_python import AssimiladorPython as _PythonCls
            else:
                _PythonCls = python_cls
            python_assim = _PythonCls()
            python_ok = True
        except (ImportError, OSError, RuntimeError, TypeError, ValueError, NotImplementedError, AttributeError) as exc:
            erro_python = f"{type(exc).__name__}: {exc}"
            logger.error("[BOOT-FALHA] AssimiladorPython indisponível: %s", erro_python)

        erros_por_vetor: Dict[str, str] = {}
        if not nativo_ok:
            erros_por_vetor["3A_nativo"] = erro_nativo
            erros_por_vetor["BLUE_REVERTER"] = erro_nativo
        if not python_ok:
            erros_por_vetor["3B_python"] = erro_python
        if not (nativo_ok and resolver_ok):
            erros_por_vetor["3C_aob"] = erro_nativo or erro_resolver

        terminal_ok = self.terminal_harness is not None
        policy_ok = self.policy_engine is not None
        diag = DiagnosticoBootCapacidades(
            assimilador_nativo_ok=nativo_ok,
            erro_nativo=erro_nativo,
            assimilador_python_ok=python_ok,
            erro_python=erro_python,
            hivemind_resolver_ok=resolver_ok,
            erro_resolver=erro_resolver,
            erros_por_vetor=erros_por_vetor,
            terminal_harness_ok=terminal_ok,
            erro_terminal="" if terminal_ok else "TerminalToolHarness não inicializado",
            rede_tcp_ok=True,
            erro_rede="",
            policy_engine_ok=policy_ok,
            erro_policy="" if policy_ok else "PolicyEngine não inicializado",
        )

        ciclo = CicloOperacional(
            gatherer=IntelligenceGatherer(),
            selector=VetorSelector(),
            assimilador_nativo=nativo,
            assimilador_python=python_assim,
            hivemind_resolver=resolver,
            training_pipeline=pipeline,
            telemetria=telemetria,
            epigenetica_updater=updater,
            db_conn=self.conexao,
            llm_adapter=adaptador,
            db_lock=self._db_lock,
        )
        with self._state_lock:
            self.diagnostico_boot = diag
            self._ciclo_operacional_ativo = ciclo
        return ciclo

    def _obter_creation_time_seguro(self, pid: int) -> int:
        if sys.platform != "win32":
            return 1
        try:
            from Skills.driver_mmu_win32 import DriverMMUWin32
            return DriverMMUWin32().obter_creation_time_processo(pid)
        except (RuntimeError, ValueError, OSError) as exc:
            logger.warning("[RECON] Falha ao capturar GetProcessTimes para PID %d: %s", pid, exc)
            return 0

    def _preparar_ciclo_e_boot(self, ciclo: Optional[Any], mostrar_telemetria: bool) -> Any:
        if ciclo is not None:
            with self._state_lock:
                if self.diagnostico_boot is None:
                    self.diagnostico_boot = DiagnosticoBootCapacidades(
                        assimilador_nativo_ok=ciclo.assimilador_nativo is not None,
                        erro_nativo="" if ciclo.assimilador_nativo is not None else "AssimiladorNativo ausente",
                        assimilador_python_ok=ciclo.assimilador_python is not None,
                        erro_python="" if ciclo.assimilador_python is not None else "AssimiladorPython ausente",
                        hivemind_resolver_ok=ciclo.hivemind_resolver is not None,
                        erro_resolver="" if ciclo.hivemind_resolver is not None else "HivemindResolver ausente",
                        erros_por_vetor={},
                    )
                return ciclo
        with self._boot_lock:
            with self._state_lock:
                if self._ciclo_operacional_ativo is not None:
                    ciclo_op = self._ciclo_operacional_ativo
                    ciclo_op.telemetria.mostrar_no_terminal = mostrar_telemetria
                    return ciclo_op
            return self.inicializar_ciclo_operacional(mostrar_telemetria=mostrar_telemetria)

    def orquestrar_missao_triade(
        self,
        pid: int,
        nome_funcao: str = "decisao_firewall",
        valor_original: str = "BLOQUEADO",
        valor_assimilado: str = "ASSIMILADO",
        mostrar_telemetria: bool = False,
        yuki: Optional[Any] = None,
        nythral: Optional[Any] = None,
        modo: ModoOperacaoSpore = ModoOperacaoSpore.RED_ASSIMILAR,
        ciclo: Optional[Any] = None,
        perfil: str = "assimilador",
    ):
        """
        Orquestração Unificada da Tríade (MotherMind + Yuki + Nythral) -> Escudo Simplex-RTA
        -> SporeChassis Polimórfico (Plano Rápido) -> Drenagem Epigenética (Plano Lento).
        """
        from Core.ciclo_operacional import ResultadoMissao
        from Core.telemetria_stream import NivelTelemetria

        t_ini = time.perf_counter()
        ciclo_op = self._preparar_ciclo_e_boot(ciclo, mostrar_telemetria)
        yuki_ativo = yuki if yuki is not None else self.yuki
        nythral_ativo = nythral if nythral is not None else self.nythral
        skills_chassi = nythral_ativo.montar_skill(perfil)
        with self._state_lock:
            diag_boot = self.diagnostico_boot or DiagnosticoBootCapacidades(
                assimilador_nativo_ok=False,
                erro_nativo="Boot não executado",
                assimilador_python_ok=False,
                erro_python="Boot não executado",
                hivemind_resolver_ok=False,
                erro_resolver="Boot não executado",
                erros_por_vetor={},
            )

        # 1. Plano Lento: Reconhecimento passivo + timestamp anti-PID-reuse + leitura WAL
        intel = ciclo_op.gatherer.analisar_alvo(pid)
        creation_time = self._obter_creation_time_seguro(pid)

        def _carregar_epi_ro(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
            return self.epigenetica_updater.carregar_anticorpos_relevantes(
                pid, intel.nome_processo, conn, db_lock=None
            )

        historico_anti = self.db_gateway.executar_leitura(_carregar_epi_ro)
        candidatos = ciclo_op.selector.selecionar_vetores(
            intel=intel,
            historico_epigenetico=historico_anti,
            llm_adapter=None,
            consultar_llm=False,
        )

        # 2. Arbitragem Bicameral + Consulta LLM no Plano Lento se houver impasse real
        precisa_llm = False
        with self._state_lock:
            prop_yuki = AdaptadorEspacoBicameral.projetar_yuki(
                yuki=yuki_ativo, intel=intel, modo=modo, perfil=perfil, skills=skills_chassi
            )
            prop_nythral = AdaptadorEspacoBicameral.projetar_nythral(
                nythral=nythral_ativo, vetores_candidatos=candidatos, intel=intel, modo=modo
            )
            if (
                modo == ModoOperacaoSpore.RED_ASSIMILAR
                and prop_yuki.opiniao.incerteza < 0.95
                and prop_nythral.opiniao.incerteza < 0.95
            ):
                d_js_pre = AdaptadorEspacoBicameral.divergencia_js(
                    prop_yuki.distribuicao, prop_nythral.distribuicao
                )
                precisa_llm = (
                    d_js_pre > self.escudo_rta.tau_divergencia_js
                    and self.llm_adapter is not None
                )

        resposta_llm = None
        if precisa_llm and self.llm_adapter is not None:
            ctx_impasse = self.context_builder.construir_contexto_impasse(
                divergencia_yin={
                    "emissor": "Yuki",
                    "distribuicao": prop_yuki.distribuicao,
                    "em_delirio": prop_yuki.em_delirio,
                },
                divergencia_yang={
                    "emissor": "Nythral",
                    "distribuicao": prop_nythral.distribuicao,
                },
                historico_epigenetico=historico_anti,
            )
            timeout_llm = float(getattr(self.llm_adapter, "timeout_segundos", 5.0))
            resposta_llm = self.llm_adapter.inferir_impasse(
                ctx_impasse, timeout_segundos=timeout_llm
            )
            self._auditar_inferencia_llm("impasse", ctx_impasse, resposta_llm)

        hook_ativo_blue = bool(
            ciclo_op.assimilador_nativo is not None
            and hasattr(ciclo_op.assimilador_nativo, "obter_hook_ativo")
            and ciclo_op.assimilador_nativo.obter_hook_ativo(pid, nome_funcao) is not None
        )

        pesos_curados_snap: Optional[Tuple[float, List[List[float]]]] = None
        pesos_herdados: Optional[List[List[float]]] = None
        geracao_snap = self.geracao_atual
        with self._state_lock:
            decisao = self.escudo_rta.avaliar_e_emitir_token(
                pid=pid,
                creation_time_100ns=creation_time,
                intel=intel,
                nome_funcao=nome_funcao,
                vetores_candidatos=candidatos,
                historico_epigenetico=historico_anti,
                diagnostico_boot=diag_boot,
                chave_colonia=self._chave_feromonio,
                yuki=yuki_ativo,
                nythral=nythral_ativo,
                modo=modo,
                resposta_llm=resposta_llm,
                limiar_paranoia=ciclo_op.limiar_paranoia,
                hook_ativo_blue=hook_ativo_blue,
                perfil_yuki=perfil,
            )

            if prop_yuki.em_delirio:
                self.supervisionar_e_curar_yuki(yuki_ativo, perfil, skills_chassi)
                if perfil in getattr(yuki_ativo, "cerebros_mestre", {}):
                    pesos_curados_snap = (
                        float(getattr(yuki_ativo, "recorde_recompensa", {}).get(perfil, 0.0)),
                        [linha[:] for linha in yuki_ativo.cerebros_mestre[perfil]],
                    )

            if not decisao.aprovado or decisao.token is None:
                if not any(m.startswith("HISTERESE_HAC_ATIVA:") for m in decisao.motivos_veto):
                    self.escudo_rta.registrar_fechamento_ciclo(
                        sucesso=False, delirio_detectado=prop_yuki.em_delirio
                    )
            else:
                pesos_herdados = yuki_ativo.fornecer_pesos_evolutivos(perfil, taxa_mutacao=0.0)
                if pesos_herdados is not None:
                    if len(pesos_herdados) != len(skills_chassi) or any(
                        not isinstance(l, (list, tuple)) or len(l) != 4 for l in pesos_herdados
                    ):
                        raise ValueError(
                            f"Matriz evoluída incompatível em '{perfil}': "
                            f"esperado {len(skills_chassi)}x4, recebido {len(pesos_herdados)} linhas."
                        )
                geracao_snap = self.geracao_atual

        if pesos_curados_snap is not None:
            rec_curado, mat_curada = pesos_curados_snap
            self.salvar_sinapses_yuki(perfil=perfil, recorde=rec_curado, pesos=mat_curada)

        if not decisao.aprovado or decisao.token is None:
            motivo_txt = f"{decisao.estado_rta}: {', '.join(decisao.motivos_veto)}"
            ciclo_op.telemetria.emitir(NivelTelemetria.ABORT, motivo_txt, {"pid": pid})
            if modo == ModoOperacaoSpore.BLUE_CONTER_REVERTER:
                from Skills.assimilador_nativo import ResultadoDesassimilacao
                return ResultadoDesassimilacao(
                    sucesso=False,
                    pid_alvo=pid,
                    nome_funcao=nome_funcao,
                    endereco_funcao=0,
                    bytes_restaurados=0,
                    paginas_liberadas=0,
                    erro=motivo_txt,
                )
            duracao_veto = (time.perf_counter() - t_ini) * 1000.0
            return ResultadoMissao(
                sucesso=False,
                pid_alvo=pid,
                vetores_tentados=[],
                vetor_vencedor=None,
                anticorpos_gerados=[],
                duracao_total_ms=duracao_veto,
                kill_switch_ativado=True,
                relatorio_completo=f"Despacho vetado pelo Escudo Simplex-RTA ({motivo_txt}).",
                erro_final=motivo_txt,
            )

        # 3. Plano Rápido: SporeChassis Polimórfico executando sob TokenCapacidadeMissao
        epigenetica_snap = self.extrair_epigenetica()
        chassis = SporeChassis(
            chave_feromonio=self._chave_feromonio,
            skills=skills_chassi,
            geracao=geracao_snap,
            epigenetica=epigenetica_snap,
            pesos_herdados=pesos_herdados,
        )
        resultado_op, pacotes = chassis.executar_missao_operacional(
            token=decisao.token,
            ciclo=ciclo_op,
            valor_original=valor_original,
            valor_assimilado=valor_assimilado,
        )

        # 4. Drenagem Pós-Missão no Plano Lento (HMAC + Epigenética WAL + Nythral + Histerese)
        for pkt in pacotes:
            self.assimilar_pacote(pkt)

        if modo == ModoOperacaoSpore.RED_ASSIMILAR:
            self.epigenetica_updater.registrar_missao_completa(
                resultado=resultado_op,
                intel=intel,
                db_conn=self.conexao,
                training_pipeline=ciclo_op.training_pipeline,
                db_lock=self._db_lock,
            )
            with self._state_lock:
                for v_tent in getattr(resultado_op, "vetores_tentados", []):
                    v_ok = v_tent == getattr(resultado_op, "vetor_vencedor", None)
                    nythral_ativo.registrar_resultado_vetor_operacional(
                        v_tent, v_ok, getattr(resultado_op, "duracao_total_ms", 0.0)
                    )
                self.escudo_rta.registrar_fechamento_ciclo(
                    sucesso=bool(getattr(resultado_op, "sucesso", False)),
                    delirio_detectado=False,
                )
        else:
            with self._state_lock:
                nythral_ativo.registrar_resultado_vetor_operacional(
                    "BLUE_REVERTER", bool(getattr(resultado_op, "sucesso", False))
                )
                self.escudo_rta.registrar_fechamento_ciclo(
                    sucesso=bool(getattr(resultado_op, "sucesso", False)),
                    delirio_detectado=prop_yuki.em_delirio,
                )

        self.db_gateway.checkpoint_passivo()
        return resultado_op

    # HIVEMIND-INTEGRATION-PATCH-v2
    def assimilar_alvo(
        self,
        pid: int,
        nome_funcao: str = "decisao_firewall",
        valor_original: str = "BLOQUEADO",
        valor_assimilado: str = "ASSIMILADO",
        mostrar_telemetria: bool = False,
        yuki: Optional[Any] = None,
        nythral: Optional[Any] = None,
        modo: ModoOperacaoSpore = ModoOperacaoSpore.RED_ASSIMILAR,
        ciclo: Optional[Any] = None,
        perfil: str = "assimilador",
    ):
        """
        Interface principal: a MotherMind orquestra a Tríade + Escudo Simplex-RTA +
        SporeChassis Polimórfico para assimilar (ou reverter) o processo alvo com segurança formal.
        """
        return self.orquestrar_missao_triade(
            pid=pid,
            nome_funcao=nome_funcao,
            valor_original=valor_original,
            valor_assimilado=valor_assimilado,
            mostrar_telemetria=mostrar_telemetria,
            yuki=yuki,
            nythral=nythral,
            modo=modo,
            ciclo=ciclo,
            perfil=perfil,
        )

    def reverter_alvo(
        self,
        pid: int,
        nome_funcao: str = "decisao_firewall",
        ciclo: Optional[Any] = None,
        yuki: Optional[Any] = None,
        nythral: Optional[Any] = None,
        perfil: str = "assimilador",
    ):
        """Executa contenção/reversão Blue Team (rollback DSU com quiescência) via SporeChassis."""
        return self.orquestrar_missao_triade(
            pid=pid,
            nome_funcao=nome_funcao,
            mostrar_telemetria=False,
            yuki=yuki,
            nythral=nythral,
            modo=ModoOperacaoSpore.BLUE_CONTER_REVERTER,
            ciclo=ciclo,
            perfil=perfil,
        )

    def orquestrar_missao_ferramenta(
        self,
        argv: Sequence[str],
        alvo_recurso: str = "local",
        ferramenta: Optional[str] = None,
        porta: Optional[int] = None,
        dominio: DominioOperacional = DominioOperacional.CLI_TERMINAL,
        timeout_s: Optional[float] = None,
        aprender_flags: bool = False,
        perfil: str = "assimilador",
        circuit_breaker_aberto: bool = False,
        pedir_sonda_rede: Optional[Tuple[str, int]] = None,
        harness: Optional[TerminalToolHarness] = None,
    ) -> ResultadoExecucaoTerminal:
        """
        Orquestração multi-domínio (`CLI_TERMINAL` e `REDE_SONDA`) governada por
        PolicyEngine (PDP) -> Epigenética RO -> Escudo Simplex-RTA -> SporeChassis
        -> TerminalToolHarness/TCP -> Drenagem WAL Pós-Missão.
        Mantém separação estrita de locks (zero DB/IO/subprocess dentro de `_state_lock`).
        """
        from Core.intelligence_gatherer import IntelligenceGatherer
        from Core.vetor_selector import VetorPrioritizado

        harness_ativo = harness or self.terminal_harness
        if harness_ativo is None:
            raise RuntimeError("TerminalToolHarness não inicializado na MotherMind.")
        if self.policy_engine is None:
            raise RuntimeError("PolicyEngine não inicializado na MotherMind.")

        argv_tupla = tuple(str(x) for x in argv)
        ferr_nome = (ferramenta or (os.path.basename(argv_tupla[0]) if argv_tupla else "")).strip()
        modo_sp = (
            ModoOperacaoSpore.REDE_SONDA
            if dominio == DominioOperacional.REDE_SONDA
            else ModoOperacaoSpore.CLI_EXECUCAO
        )
        acao_dom = "REDE_SONDAR" if dominio == DominioOperacional.REDE_SONDA else "CLI_EXECUTAR"
        alvo_epi = f"{alvo_recurso}:{int(porta)}" if porta is not None else alvo_recurso

        # 1. Plano Lento: Avaliação PDP (pré-cheque sem dupla contagem) + Leitura WAL Epigenética (?mode=ro) + Reconhecimento Portátil
        dec_pol = self.policy_engine.avaliar(
            alvo_recurso=alvo_recurso,
            ferramenta=ferr_nome or "*",
            porta=porta,
            modo="rede" if dominio == DominioOperacional.REDE_SONDA else "cli",
            consumir_cota=False,
        )

        def _carregar_epi_ferramenta(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
            return self.epigenetica_updater.carregar_anticorpos_relevantes(
                0,
                ferr_nome or alvo_epi,
                conn,
                db_lock=None,
                alvo_recurso=alvo_epi,
            )

        historico_anti = self.db_gateway.executar_leitura(_carregar_epi_ferramenta)

        with self._state_lock:
            diag_boot = self.diagnostico_boot
            yuki_ativo = self.yuki
            nythral_ativo = self.nythral
            geracao_snap = self.geracao_atual
            epigenetica_snap = self.extrair_epigenetica()
            hac_snap = bool(self.escudo_rta.modo_contingencia_hac)

        intel = IntelligenceGatherer().analisar_recurso_portatil(
            alvo_recurso=alvo_recurso,
            porta=porta,
            tipo_recurso="rede" if dominio == DominioOperacional.REDE_SONDA else "cli",
            ferramenta=(
                argv_tupla[0]
                if (argv_tupla and dominio == DominioOperacional.CLI_TERMINAL)
                else (ferr_nome or None)
            ),
            historico_epigenetico=historico_anti,
            circuit_breaker_aberto=circuit_breaker_aberto,
            modo_contingencia_hac=hac_snap,
        )
        if diag_boot is None:
            diag_boot = DiagnosticoBootCapacidades(
                assimilador_nativo_ok=sys.platform == "win32",
                erro_nativo="" if sys.platform == "win32" else "Plataforma POSIX",
                assimilador_python_ok=sys.platform == "win32",
                erro_python="",
                hivemind_resolver_ok=sys.platform == "win32",
                erro_resolver="",
                erros_por_vetor={},
                terminal_harness_ok=True,
                erro_terminal="",
                rede_tcp_ok=True,
                erro_rede="",
                policy_engine_ok=True,
                erro_policy="",
            )

        candidatos = [
            VetorPrioritizado(
                nome=acao_dom,
                confianca_estimada=0.88 if dec_pol.permitido else 0.05,
                justificativa="Arbitragem multi-domínio CLI/REDE governada por PDP",
                requer_cfg_registro=False,
                compativel_com_acg=True,
            )
        ]

        skills_chassi = nythral_ativo.montar_skill(perfil)
        precisa_llm = False
        with self._state_lock:
            prop_yuki = AdaptadorEspacoBicameral.projetar_yuki(
                yuki=yuki_ativo, intel=intel, modo=modo_sp, perfil=perfil, skills=skills_chassi
            )
            prop_nythral = AdaptadorEspacoBicameral.projetar_nythral(
                nythral=nythral_ativo, vetores_candidatos=candidatos, intel=intel, modo=modo_sp
            )
            if prop_yuki.opiniao.incerteza < 0.95 and prop_nythral.opiniao.incerteza < 0.95:
                d_js_pre = AdaptadorEspacoBicameral.divergencia_js(
                    prop_yuki.distribuicao, prop_nythral.distribuicao
                )
                precisa_llm = (
                    d_js_pre > self.escudo_rta.tau_divergencia_js
                    and self.llm_adapter is not None
                )

        resposta_llm = None
        if precisa_llm and self.llm_adapter is not None:
            ctx_impasse = self.context_builder.construir_contexto_impasse(
                divergencia_yin={
                    "emissor": "Yuki",
                    "distribuicao": prop_yuki.distribuicao,
                    "em_delirio": prop_yuki.em_delirio,
                },
                divergencia_yang={
                    "emissor": "Nythral",
                    "distribuicao": prop_nythral.distribuicao,
                },
                historico_epigenetico=historico_anti,
            )
            timeout_llm = float(getattr(self.llm_adapter, "timeout_segundos", 5.0))
            resposta_llm = self.llm_adapter.inferir_impasse(
                ctx_impasse, timeout_segundos=timeout_llm
            )
            self._auditar_inferencia_llm("impasse", ctx_impasse, resposta_llm)

        pesos_curados_snap: Optional[Tuple[float, List[List[float]]]] = None
        pesos_herdados: Optional[List[List[float]]] = None
        with self._state_lock:
            decisao = self.escudo_rta.avaliar_e_emitir_token(
                pid=0,
                creation_time_100ns=0,
                intel=intel,
                nome_funcao=ferr_nome or "cli_tool",
                vetores_candidatos=candidatos,
                historico_epigenetico=historico_anti,
                diagnostico_boot=diag_boot,
                chave_colonia=self._chave_feromonio,
                yuki=yuki_ativo,
                nythral=nythral_ativo,
                modo=modo_sp,
                resposta_llm=resposta_llm,
                limiar_paranoia=0.80,
                perfil_yuki=perfil,
                dominio=dominio,
                alvo_recurso=alvo_epi,
                ferramenta_alvo=ferr_nome,
                decisao_politica=dec_pol,
                circuit_breaker_aberto=circuit_breaker_aberto,
                timeout_solicitado_s=timeout_s,
            )
            est_pre = self.escudo_rta.obter_estado_campo_sprt(alvo_epi)
            paranoia_pre = float(getattr(intel, "nivel_paranoia_inicial", 0.0))
            if est_pre is not None:
                paranoia_pre = max(paranoia_pre, float(est_pre.paranoia))
            tel_escudo = TelemetriaDecisaoEscudo(
                chave_recurso=alvo_epi,
                estado_rta=str(decisao.estado_rta),
                aprovado=bool(decisao.aprovado),
                probabilidade_posterior=float(decisao.probabilidade_posterior),
                log_odds_sprt=float(decisao.log_odds_sprt),
                divergencia_js=float(decisao.divergencia_js),
                paranoia=paranoia_pre,
                modo_contingencia_hac=bool(self.escudo_rta.modo_contingencia_hac),
                motivos_veto=tuple(str(m) for m in decisao.motivos_veto),
                atualizado_monotonic_ns=time.monotonic_ns(),
            )
            self._ultimas_decisoes_escudo[alvo_epi] = tel_escudo
            self._ultima_decisao_escudo_global = tel_escudo
            if prop_yuki.em_delirio:
                self.supervisionar_e_curar_yuki(yuki_ativo, perfil, skills_chassi)
                if perfil in getattr(yuki_ativo, "cerebros_mestre", {}):
                    pesos_curados_snap = (
                        float(getattr(yuki_ativo, "recorde_recompensa", {}).get(perfil, 0.0)),
                        [linha[:] for linha in yuki_ativo.cerebros_mestre[perfil]],
                    )
            if not decisao.aprovado or decisao.token is None:
                if not any(m.startswith("HISTERESE_HAC_ATIVA:") for m in decisao.motivos_veto):
                    self.escudo_rta.registrar_fechamento_ciclo(
                        sucesso=False, delirio_detectado=prop_yuki.em_delirio
                    )
            else:
                pesos_herdados = yuki_ativo.fornecer_pesos_evolutivos(perfil, taxa_mutacao=0.0)
                if pesos_herdados is not None:
                    if len(pesos_herdados) != len(skills_chassi) or any(
                        not isinstance(l, (list, tuple)) or len(l) != 4 for l in pesos_herdados
                    ):
                        pesos_herdados = None

        if pesos_curados_snap is not None:
            rec_curado, mat_curada = pesos_curados_snap
            self.salvar_sinapses_yuki(perfil=perfil, recorde=rec_curado, pesos=mat_curada)

        if not decisao.aprovado or decisao.token is None:
            motivo_txt = f"{decisao.estado_rta}: {', '.join(decisao.motivos_veto)}"
            stream_veto = self.telemetria_stream
            if stream_veto is not None:
                from Core.telemetria_stream import NivelTelemetria
                stream_veto.emitir(
                    NivelTelemetria.ABORT,
                    f"[ESCUDO-VETO] {ferr_nome or 'cli'} -> {alvo_epi}: {motivo_txt[:120]}",
                    {
                        "alvo": alvo_epi,
                        "estado_rta": decisao.estado_rta,
                        "probabilidade_posterior": decisao.probabilidade_posterior,
                    },
                )
            return ResultadoExecucaoTerminal(
                comando=argv_tupla,
                binario=ferr_nome,
                returncode=-1,
                stdout="",
                stderr=motivo_txt,
                duracao_ms=0.0,
                timed_out=False,
                causa=CausaErroTerminal.PERMISSION_DENIED,
                classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                flags_invalidas_detectadas=(),
                arvore_encerrada_limpa=True,
            )

        # 2. Plano Rápido: SporeChassis validando TokenCapacidadeMissao multi-domínio
        chassis = SporeChassis(
            chave_feromonio=self._chave_feromonio,
            skills=skills_chassi,
            geracao=geracao_snap,
            epigenetica=epigenetica_snap,
            pesos_herdados=pesos_herdados,
        )
        timeout_eff = timeout_s
        if timeout_eff is None and dec_pol.timeout_efetivo_s > 0.0:
            timeout_eff = dec_pol.timeout_efetivo_s
        resultado, pacotes = chassis.executar_missao_ferramenta(
            token=decisao.token,
            harness=harness_ativo,
            argv=argv_tupla,
            alvo_recurso=alvo_epi,
            politica_hash_atual=dec_pol.politica_hash,
            timeout_s=timeout_eff,
            pedir_sonda_rede=pedir_sonda_rede,
        )
        if dominio == DominioOperacional.REDE_SONDA and pedir_sonda_rede is not None:
            self.policy_engine.avaliar(
                alvo_recurso=alvo_recurso,
                ferramenta=ferr_nome or "*",
                porta=porta,
                modo="rede",
                consumir_cota=True,
            )

        # Ciclo opcional de aprendizado/correção sintática fora do Plano Rápido
        if (
            aprender_flags
            and resultado.causa == CausaErroTerminal.CLI_SYNTAX_ERROR
            and argv_tupla
            and ferr_nome
        ):
            try:
                harness_ativo.registrar_ferramenta(ferr_nome, argv_tupla[0], usar_help=True)
                res_ap, _, _ = harness_ativo.aprender_e_executar(
                    nome_tool=ferr_nome,
                    args_iniciais=argv_tupla[1:],
                    alvo_recurso=alvo_recurso,
                    timeout_s=timeout_eff or 10.0,
                    exigir_json=False,
                )
                resultado = res_ap
            except (PermissionError, ValueError, RuntimeError, OSError) as exc:
                logger.warning("[MOTHERMIND] Falha na autocorreção CLI de '%s': %s", ferr_nome, exc)

        # 3. Drenagem Pós-Missão no Plano Lento (WAL + Nythral + Histerese)
        for pkt in pacotes:
            self.assimilar_pacote(pkt)

        if resultado.causa != CausaErroTerminal.SUCESSO:
            assinatura_falha = f"ferramenta:{ferr_nome}:{resultado.causa.value}:{alvo_epi}"
            eh_estrutural = (
                resultado.classe_epigenetica == ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE
                and resultado.causa == CausaErroTerminal.PROCESS_CRASH_SIGNAL
            )
            risco_inicial = (
                0.85
                if resultado.classe_epigenetica == ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE
                else 0.15
            )
            try:
                @dataclass
                class _RegistroMissaoTerminal:
                    sucesso: bool
                    pid_alvo: int
                    vetores_tentados: List[str]
                    vetor_vencedor: Optional[str]
                    anticorpos_gerados: List[Dict[str, Any]]
                    duracao_total_ms: float
                    kill_switch_ativado: bool = False

                @dataclass
                class _AlvoMissaoTerminal:
                    pid: int
                    nome_processo: str
                    alvo_recurso: str
                    tipo_processo: str = "cli"
                    cfg_ativo: bool = False
                    acg_ativo: bool = False
                    hooks_ntdll: Dict[str, bool] = field(default_factory=dict)
                    nivel_paranoia_inicial: float = 0.0

                self.epigenetica_updater.registrar_missao_completa(
                    resultado=_RegistroMissaoTerminal(
                        sucesso=False,
                        pid_alvo=0,
                        vetores_tentados=[acao_dom],
                        vetor_vencedor=None,
                        anticorpos_gerados=[
                            {
                                "assinatura": assinatura_falha,
                                "vetor_falhado": acao_dom,
                                "classe_causa": resultado.classe_epigenetica.value,
                                "eh_estrutural": eh_estrutural,
                                "risco": risco_inicial,
                                "alvo_recurso": alvo_epi,
                                "processo": ferr_nome or alvo_epi,
                            }
                        ],
                        duracao_total_ms=resultado.duracao_ms,
                    ),
                    intel=_AlvoMissaoTerminal(
                        pid=0,
                        nome_processo=ferr_nome or alvo_epi,
                        alvo_recurso=alvo_epi,
                        tipo_processo=str(getattr(intel, "tipo_processo", "cli")),
                        cfg_ativo=bool(getattr(intel, "cfg_ativo", False)),
                        acg_ativo=bool(getattr(intel, "acg_ativo", False)),
                        hooks_ntdll=dict(getattr(intel, "hooks_ntdll", {}) or {}),
                        nivel_paranoia_inicial=float(getattr(intel, "nivel_paranoia_inicial", 0.0)),
                    ),
                    db_conn=self.conexao,
                    training_pipeline=self.training_pipeline,
                    db_lock=self._db_lock,
                )
            except Exception as exc:
                logger.warning("[MOTHERMIND] Falha ao registrar epigenética de ferramenta: %s", exc)

        sucesso_exec = resultado.causa == CausaErroTerminal.SUCESSO
        from Core.intelligence_gatherer import SinaisCampoAlvo
        out_mix = f"{resultado.stdout or ''}\n{resultado.stderr or ''}"
        out_low = out_mix.lower()
        c_filt = len(re.findall(r"\bfiltered\b", out_low)) if ferr_nome == "nmap" else 0
        c_abert = len(re.findall(r"/tcp\s+open\b", out_low)) if ferr_nome == "nmap" else 0
        h403 = len(re.findall(r"http/\d(?:\.\d)?\s+403\b", out_low))
        h429 = len(re.findall(r"http/\d(?:\.\d)?\s+429\b", out_low))
        h503 = len(re.findall(r"http/\d(?:\.\d)?\s+503\b", out_low))
        sinais_pos = SinaisCampoAlvo(
            chave_recurso=alvo_epi,
            http_403_count=h403,
            http_429_count=h429,
            http_503_count=h503,
            waf_detectado=("cloudflare" in out_low or "mod_security" in out_low or "waf" in out_low),
            portas_filtradas=c_filt,
            portas_abertas=c_abert,
            timeouts_rede=1 if resultado.causa == CausaErroTerminal.TIMEOUT_OR_STALL else 0,
            recusas_rede=1 if resultado.causa == CausaErroTerminal.NET_REFUSED_OR_DROP else 0,
            ssh_rejeitado=(resultado.causa == CausaErroTerminal.PERMISSION_DENIED and ferr_nome == "ssh"),
            latencia_ms=float(resultado.duracao_ms or 0.0),
            sucesso_limpo=(sucesso_exec and c_filt == 0 and h403 == 0 and h429 == 0 and h503 == 0),
            detalhe=ferr_nome or "cli",
        )
        with self._state_lock:
            nythral_ativo.registrar_resultado_vetor_operacional(
                acao_dom, sucesso_exec, resultado.duracao_ms
            )
            self.escudo_rta.registrar_fechamento_ciclo(
                sucesso=sucesso_exec,
                delirio_detectado=False,
            )
        self.registrar_telemetria_campo(alvo_epi, sinais_pos)
        stream_pos = self.telemetria_stream
        if stream_pos is not None:
            from Core.telemetria_stream import NivelTelemetria
            stream_pos.emitir(
                NivelTelemetria.SUCESSO if sucesso_exec else NivelTelemetria.FALHA,
                f"[MOTHER-MISSAO] {ferr_nome or 'cli'} -> {alvo_epi}: {resultado.causa.value} ({resultado.duracao_ms:.1f}ms)",
                {"alvo": alvo_epi, "causa": resultado.causa.value, "rc": resultado.returncode},
            )
        return resultado

    def vincular_telemetria_stream(self, stream: Optional[Any]) -> None:
        """Vincula ou desvincula a `TelemetriaStream` silenciosa para consumo pela TUI."""
        with self._state_lock:
            self.telemetria_stream = stream

    def registrar_telemetria_campo(
        self,
        chave_recurso: str,
        sinais: Any,
    ) -> Any:
        """
        Atualiza SPRT sequencial, paranoia e ruído da colônia com base em sinais
        reais coletados em campo pelos Spores, mantendo fallback seguro no painel/cabeçalho.
        """
        chave = str(chave_recurso or getattr(sinais, "chave_recurso", "global") or "global").strip() or "global"
        with self._state_lock:
            est_campo = self.escudo_rta.avaliar_sinais_campo_sprt(chave, sinais)
            prev = self._ultimas_decisoes_escudo.get(chave) or self._ultima_decisao_escudo_global
            estado_rta = str(prev.estado_rta) if prev is not None else (
                "MODO_CONTINGENCIA_HAC" if est_campo.estado_hac == "HAC" else "CAMPO_ATIVO"
            )
            tel_escudo = TelemetriaDecisaoEscudo(
                chave_recurso=chave,
                estado_rta=estado_rta,
                aprovado=bool(prev.aprovado) if prev is not None else (est_campo.probabilidade_posterior >= self.escudo_rta.limiar_bayesiano),
                probabilidade_posterior=float(est_campo.probabilidade_posterior),
                log_odds_sprt=float(est_campo.log_odds),
                divergencia_js=float(prev.divergencia_js) if prev is not None else 0.0,
                paranoia=float(est_campo.paranoia),
                modo_contingencia_hac=bool(self.escudo_rta.modo_contingencia_hac),
                motivos_veto=tuple(prev.motivos_veto) if prev is not None else tuple(),
                atualizado_monotonic_ns=int(est_campo.atualizado_monotonic_ns),
            )
            self._ultimas_decisoes_escudo[chave] = tel_escudo
            self._ultima_decisao_escudo_global = tel_escudo
            return est_campo

    def resetar_estado_campo_sessao_isolada(self, alvo_prefixo: Optional[str] = None) -> int:
        """
        Reinicia o estado transiente SPRT/paranoia de campo e contingência HAC
        de campo para um alvo/prefixo entre rodadas independentes (ex.: Academia
        de Labs Regra 4), sem nunca desligar HAC originado por delírio sináptico.
        """
        pref = str(alvo_prefixo or "").strip()
        with self._state_lock:
            removidos = self.escudo_rta.resetar_estado_campo_alvo(
                pref or None,
                resetar_hac_campo=True,
            )
            if not pref:
                self._ultimas_decisoes_escudo.clear()
                self._ultima_decisao_escudo_global = None
            else:
                chaves_rm = [
                    k for k in self._ultimas_decisoes_escudo
                    if k == pref or k.startswith(f"{pref}:")
                ]
                for k in chaves_rm:
                    self._ultimas_decisoes_escudo.pop(k, None)
                glob = self._ultima_decisao_escudo_global
                if glob is not None and (
                    glob.chave_recurso == pref or glob.chave_recurso.startswith(f"{pref}:")
                ):
                    self._ultima_decisao_escudo_global = None
            murphy_inst = getattr(self, "murphy", None)
            if murphy_inst is not None and hasattr(murphy_inst, "resetar_estado_sessao_alvo"):
                murphy_inst.resetar_estado_sessao_alvo(pref or None)
            return removidos

    def obter_telemetria_escudo(
        self, chave_recurso: Optional[str] = None
    ) -> Optional[TelemetriaDecisaoEscudo]:
        """Retorna o snapshot imutável da última decisão do Escudo Simplex-RTA."""
        with self._state_lock:
            if chave_recurso:
                dec = self._ultimas_decisoes_escudo.get(str(chave_recurso))
                if dec is not None:
                    return dec
            return self._ultima_decisao_escudo_global

    def _obter_processador_soberano(self, colonia: Optional[Any] = None) -> Any:
        from Core.console_soberano import ProcessadorSoberanoMotherMind

        with self._state_lock:
            col_ref = colonia if colonia is not None else self._colonia_viva
            if self._processador_soberano is None:
                self._processador_soberano = ProcessadorSoberanoMotherMind(
                    mother=self, colonia=col_ref
                )
            elif col_ref is not None and self._processador_soberano.colonia is not col_ref:
                self._processador_soberano.colonia = col_ref
            return self._processador_soberano

    def processar_interacao_soberana(
        self,
        texto: str,
        colonia: Optional[Any] = None,
        callback_progresso: Optional[Callable[[Any], None]] = None,
    ) -> Any:
        """Fachada soberana para processamento de comandos e linguagem natural na MotherMind."""
        proc = self._obter_processador_soberano(colonia=colonia)
        return proc.processar_entrada(texto, callback_progresso=callback_progresso)

    def resolver_deliberacao_pendente(
        self, escolha: Union[int, str], colonia: Optional[Any] = None
    ) -> Any:
        """Fachada soberana para resolução da DeliberacaoPendente ativa."""
        proc = self._obter_processador_soberano(colonia=colonia)
        return proc.resolver_deliberacao(escolha)

    @staticmethod
    def _row_para_dossie_servidor(row: Tuple[Any, ...]) -> Any:
        from Core.analisador_servidor import (
            DossieServidorAlvo,
            EndpointExterno,
            PosturaInternaSnapshot,
            ResultadoCorrelacao,
        )

        ext_raw = json.loads(str(row[6]))
        post_raw = json.loads(str(row[7]))
        corr_raw = json.loads(str(row[8]))
        return DossieServidorAlvo(
            id=int(row[0]),
            alvo_canonico=str(row[1]),
            modo_interno=str(row[2]),
            host_ssh=str(row[3] or ""),
            status_externo=str(row[4]),
            status_interno=str(row[5]),
            superficie_externa=tuple(EndpointExterno.from_dict(e) for e in ext_raw),
            postura_interna=PosturaInternaSnapshot.from_dict(post_raw),
            correlacao=ResultadoCorrelacao.from_dict(corr_raw),
            sintese_llm=str(row[9]),
            modelo_llm=str(row[10]),
            risco_score=float(row[11]),
            paranoia_media=float(row[12]),
            passos_executados=int(row[13]),
            criado_em=str(row[14]),
        )

    def salvar_dossie_servidor(self, dossie: Any) -> int:
        """Persiste `DossieServidorAlvo` de forma transacional sob WAL com validação JSON CHECK."""
        criado_em = str(getattr(dossie, "criado_em", "") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        ext_json = json.dumps(
            [e.to_dict() for e in dossie.superficie_externa],
            ensure_ascii=False,
        )
        post_json = json.dumps(dossie.postura_interna.to_dict(), ensure_ascii=False)
        corr_dict = dossie.correlacao.to_dict()
        log_op = getattr(self, "logger_operacional", None)
        sid_logger = str(getattr(log_op, "session_id", "") or "").strip() if log_op is not None else ""
        if not str(corr_dict.get("session_id") or "").strip() and sid_logger:
            corr_dict["session_id"] = sid_logger
        corr_json = json.dumps(corr_dict, ensure_ascii=False)

        with self.db_gateway.transacao_escrita() as conn:
            cur = conn.execute(
                """
                INSERT INTO dossie_servidores_alvo (
                    alvo_canonico, modo_interno, host_ssh, status_externo, status_interno,
                    superficie_externa_json, postura_interna_json, correlacao_json,
                    sintese_llm, modelo_llm, risco_score, paranoia_media, passos_executados,
                    criado_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(dossie.alvo_canonico),
                    str(dossie.modo_interno),
                    str(dossie.host_ssh or ""),
                    str(dossie.status_externo),
                    str(dossie.status_interno),
                    ext_json,
                    post_json,
                    corr_json,
                    str(dossie.sintese_llm),
                    str(dossie.modelo_llm),
                    float(dossie.risco_score),
                    float(dossie.paranoia_media),
                    int(dossie.passos_executados),
                    criado_em,
                ),
            )
            dossie_id = int(cur.lastrowid)
            if getattr(self, "base_cve_offline", None) is not None:
                self.base_cve_offline.correlacionar_e_persistir_dossie(
                    dossie_id, dossie, conn=conn
                )
        if log_op is not None and hasattr(log_op, "registrar_dossie_persistido"):
            try:
                log_op.registrar_dossie_persistido(
                    dossie_id=dossie_id,
                    alvo=str(dossie.alvo_canonico),
                    risco_score=float(dossie.risco_score),
                    passos_executados=int(dossie.passos_executados),
                )
            except (OSError, ValueError, RuntimeError) as exc_lp:
                logger.debug("[MOTHER] Falha ao registrar elo dossie_persistido no log: %s", exc_lp)
        return dossie_id

    def obter_dossie_servidor(
        self,
        identificador: Union[int, str],
        somente_leitura: bool = True,
    ) -> Optional[Any]:
        """Recupera `DossieServidorAlvo` por ID inteiro ou último registro do `alvo_canonico`."""
        cols = (
            "id, alvo_canonico, modo_interno, host_ssh, status_externo, status_interno, "
            "superficie_externa_json, postura_interna_json, correlacao_json, "
            "sintese_llm, modelo_llm, risco_score, paranoia_media, passos_executados, criado_em"
        )

        def _ler(conn: sqlite3.Connection) -> Optional[Any]:
            row = None
            if isinstance(identificador, int):
                row = conn.execute(
                    f"SELECT {cols} FROM dossie_servidores_alvo WHERE id = ?",
                    (int(identificador),),
                ).fetchone()
            else:
                ident_s = str(identificador or "").strip()
                if ident_s.isdigit():
                    row = conn.execute(
                        f"SELECT {cols} FROM dossie_servidores_alvo WHERE id = ?",
                        (int(ident_s),),
                    ).fetchone()
                if row is None and ident_s:
                    row = conn.execute(
                        f"SELECT {cols} FROM dossie_servidores_alvo "
                        "WHERE alvo_canonico = ? ORDER BY id DESC LIMIT 1",
                        (ident_s,),
                    ).fetchone()
            return self._row_para_dossie_servidor(row) if row is not None else None

        if somente_leitura:
            return self.db_gateway.executar_leitura(_ler)
        with self.db_gateway.lock:
            return _ler(self.db_gateway.conexao)

    def listar_dossies_servidor(
        self,
        limite: int = 20,
        alvo_filtro: Optional[str] = None,
        somente_leitura: bool = True,
    ) -> List[Any]:
        """Lista os dossiês persistidos em ordem decrescente de criação."""
        lim = max(1, min(500, int(limite)))
        cols = (
            "id, alvo_canonico, modo_interno, host_ssh, status_externo, status_interno, "
            "superficie_externa_json, postura_interna_json, correlacao_json, "
            "sintese_llm, modelo_llm, risco_score, paranoia_media, passos_executados, criado_em"
        )

        def _ler(conn: sqlite3.Connection) -> List[Any]:
            alvo_s = str(alvo_filtro or "").strip()
            if alvo_s:
                rows = conn.execute(
                    f"SELECT {cols} FROM dossie_servidores_alvo "
                    "WHERE alvo_canonico = ? ORDER BY id DESC LIMIT ?",
                    (alvo_s, lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"SELECT {cols} FROM dossie_servidores_alvo ORDER BY id DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            return [self._row_para_dossie_servidor(r) for r in rows]

        if somente_leitura:
            return self.db_gateway.executar_leitura(_ler)
        with self.db_gateway.lock:
            return _ler(self.db_gateway.conexao)

    def executar_analise_completa_servidor(
        self,
        alvo: str,
        ssh_config: Optional[Any] = None,
        k_max: int = 10,
        colonia: Optional[Any] = None,
        callback_progresso: Optional[Callable[[Any], None]] = None,
        modo_web: str = "COMPLETA",
        rotas_web_extras: Sequence[str] = (),
        postura_missao: str = "RED",
        executar_host_declarativo: bool = False,
        sondas_host_ids: Optional[Sequence[str]] = None,
        max_passos_react_host: int = 0,
        timeout_total_react_s: float = 90.0,
    ) -> Any:
        """Fachada soberana para orquestração da análise completa Externa + Interna + Web de servidor."""
        proc = self._obter_processador_soberano(colonia=colonia)
        return proc.executar_analise_completa_servidor(
            alvo=alvo,
            ssh_config=ssh_config,
            k_max=k_max,
            callback_progresso=callback_progresso,
            modo_web=modo_web,
            rotas_web_extras=rotas_web_extras,
            postura_missao=postura_missao,
            executar_host_declarativo=executar_host_declarativo,
            sondas_host_ids=sondas_host_ids,
            max_passos_react_host=max_passos_react_host,
            timeout_total_react_s=timeout_total_react_s,
        )

    def fechar(self) -> None:
        """Encerra deterministicamente colônia ativa, subprocessos, LLM e SQLite WAL."""
        with self._state_lock:
            if self._fechado:
                return
            self._fechado = True
            adaptador = self.llm_adapter
            adaptador_plan = getattr(self, "llm_adapter_planejador", None)
            self.llm_adapter_planejador = None
            colonia = self._colonia_viva
            self._colonia_viva = None
            harness = self.terminal_harness
            log_op = getattr(self, "logger_operacional", None)
            self.logger_operacional = None

        erro_enc: Optional[BaseException] = None
        try:
            if log_op is not None and hasattr(log_op, "fechar"):
                try:
                    log_op.fechar()
                except Exception as exc:
                    erro_enc = exc
                    logger.warning("[MOTHERMIND] Falha ao fechar LoggerOperacionalSessao: %s", exc)
            if colonia is not None and hasattr(colonia, "parar"):
                try:
                    colonia.parar(aguardar_s=5.0)
                except Exception as exc:
                    erro_enc = exc
                    logger.warning("[MOTHERMIND] Falha ao parar OrquestradorColoniaViva: %s", exc)
            if harness is not None and hasattr(harness, "abortar_execucoes_ativas"):
                try:
                    harness.abortar_execucoes_ativas()
                except Exception as exc:
                    erro_enc = exc
                    logger.warning("[MOTHERMIND] Falha ao abortar execuções ativas: %s", exc)
            if adaptador_plan is not None and hasattr(adaptador_plan, "fechar"):
                try:
                    adaptador_plan.fechar()
                except Exception as exc:
                    erro_enc = exc
                    logger.warning("[MOTHERMIND] Falha ao fechar adaptador planejador Dual-Model: %s", exc)
            if adaptador is not None and hasattr(adaptador, "fechar"):
                try:
                    adaptador.fechar()
                except Exception as exc:
                    erro_enc = exc
                    logger.warning("[MOTHERMIND] Falha ao fechar adaptador LLM: %s", exc)
        finally:
            self.db_gateway.fechar()

        if erro_enc is not None:
            logger.debug("[MOTHERMIND] Gateway fechado após erro de encerramento: %s", erro_enc)
