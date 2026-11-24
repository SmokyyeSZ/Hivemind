"""
========================================================================================
HIVEMIND — REGISTRO DE SKILLS E DATASET FEW-SHOT DO META-CÓRTEX
Arquivo: Core/skill_registry.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. Persistência Relacional: Mantém skills padronizadas em SQLite com migração idempotente.
2. Calibração Probabilística: Atualiza média móvel de confiança conforme validação empírica.
3. Seed Inicial Unificado: Sincroniza idempotentemente 4 fundacionais + 8 assimilação (12 canônicas).
4. Exportação Multiformato: Exporta para fine-tuning em JSONL genérico, Alpaca e ChatML (Qwen).
========================================================================================
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, TypeVar

try:
    from Core.skill_registry_assimilacao import SKILLS_ASSIMILACAO
except ImportError:
    from skill_registry_assimilacao import SKILLS_ASSIMILACAO

logger = logging.getLogger("Hivemind.SkillRegistry")
T = TypeVar("T")

_SKILLS_FUNDACIONAIS: List[Dict[str, Any]] = [
    {
        "nome": "impasse_divergencia_sinaptica",
        "categoria": "impasse",
        "descricao": "Resolução de divergência entre hemisfério Yin (cauteloso) e Yang (agressivo)",
        "exemplo_input": {
            "tipo": "impasse",
            "estado_atual": {
                "divergencia_yin": {"vetor": "RECUAR", "motivo": "Honeypot detectado em porta 2222"},
                "divergencia_yang": {"vetor": "EXPLORAR", "motivo": "Assinatura SSH vulnerável encontrada"},
            },
            "anticorpos_epigeneticos": [{"assinatura": "HONEYPOT_SSH_TARPIT", "risco": 0.92}],
        },
        "exemplo_output": {
            "decisao": "RESOLVER_IMPASSE",
            "justificativa": (
                "O hemisfério Yin possui confirmação epigenética de assinatura de tarpit com risco 0.92. "
                "Prevalência analítica defensiva acordada para preservação de integridade da colônia."
            ),
            "confianca_estimada": 0.95,
            "acoes_recomendadas": [
                "ABORTAR_CONEXAO_SSH:2222",
                "ISOLAR_NO_HOSTIL",
                "INCREMENTAR_ANTICORPO_TAR_PIT",
            ],
        },
    },
    {
        "nome": "homeostase_ajuste_limiar",
        "categoria": "homeostase",
        "descricao": "Calibração do limiar Bayesiano e amortecimento epigenético sob alta entropia",
        "exemplo_input": {
            "tipo": "homeostase",
            "estado_atual": {
                "taxa_falsos_positivos": 0.28,
                "mutacoes_geracao_atual": 14,
                "entropia_ambiente": 0.76,
            },
        },
        "exemplo_output": {
            "decisao": "AJUSTAR_LIMIAR",
            "justificativa": (
                "Entropia ambiental elevada combinada com 28% de falsos positivos exige elevação do limiar "
                "para restringir mutações prematuras e mitigar exposição da colônia."
            ),
            "confianca_estimada": 0.92,
            "acoes_recomendadas": [
                "ajustar_limiar:8.5",
                "ajustar_amortecimento:0.88",
            ],
        },
    },
    {
        "nome": "estrategia_reconhecimento_passivo",
        "categoria": "estrategia",
        "descricao": "Síntese de plano tático silencioso para o OSINTSpore",
        "exemplo_input": {
            "tipo": "estrategia",
            "estado_atual": {
                "objetivo": "Mapeamento perimetral sem engajamento ativo",
                "alvo_id": "cluster_lab_ufu",
            },
        },
        "exemplo_output": {
            "decisao": "EXECUTAR_RECON",
            "justificativa": (
                "Alvo classificado com monitoramento stateful DPI ativo. A abordagem ótima exige "
                "reconhecimento passivo baseado em banners, certificados TLS e preservação de fronteiras."
            ),
            "confianca_estimada": 0.89,
            "acoes_recomendadas": [
                "DELEGAR_OSINTSPORE_PASSIVO",
                "PROIBIR_PORT_SCAN_SYN_INTENSIVO",
                "COLETAR_HASHES_CERTIFICADOS_TLS",
            ],
        },
    },
    {
        "nome": "bayesiano_selecao_evidencias",
        "categoria": "bayesiano",
        "descricao": "Filtragem rigorosa de evidências para cálculo de probabilidade posterior P(H|E) >= 0.85",
        "exemplo_input": {
            "tipo": "bayesiano",
            "estado_atual": {
                "hipotese": "Presença de WAF/DPI Stateful inspecionando fragmentos TCP",
                "evidencias_candidatas": [
                    "RST_TCP_IMEDIATO_APOS_PAYLOAD",
                    "LATENCIA_ESTAVEL_5MS",
                    "RETRANSMISSAO_OUT_OF_ORDER_BLOQUEADA",
                    "HORARIO_COMERCIAL_REDE",
                ],
            },
        },
        "exemplo_output": {
            "decisao": "FILTRAR_EVIDENCIAS",
            "justificativa": (
                "RST imediato pós-payload e descarte de pacotes fora de ordem são causalmente acoplados "
                "ao comportamento de inspeção profunda DPI. Latência e horário são variáveis espúrias descartadas."
            ),
            "confianca_estimada": 0.94,
            "acoes_recomendadas": [
                "RST_TCP_IMEDIATO_APOS_PAYLOAD",
                "RETRANSMISSAO_OUT_OF_ORDER_BLOQUEADA",
            ],
        },
    },
]


class SkillRegistry:
    """
    Gerenciador relacional de competências cognitivas e repositório de exemplos
    de calibração few-shot para a MotherMind.
    """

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
        self._verificar_e_aplicar_seed()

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
        """Cria a tabela skill_registry com integridade relacional e índices."""
        def _op(conn: sqlite3.Connection) -> None:
            cur = conn.cursor()
            cur.execute("""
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
            cur.execute("CREATE INDEX IF NOT EXISTS idx_skill_cat ON skill_registry(categoria)")

        self._executar_escrita(_op)

    def registrar_skill(
        self,
        nome: str,
        categoria: str,
        descricao: str,
        exemplo_input: Dict[str, Any],
        exemplo_output: Dict[str, Any],
    ) -> None:
        """Registra ou atualiza atomicamente uma skill no banco relacional."""
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        input_json = json.dumps(exemplo_input, ensure_ascii=False)
        output_json = json.dumps(exemplo_output, ensure_ascii=False)

        def _op(conn: sqlite3.Connection) -> None:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO skill_registry
                (nome, categoria, descricao, exemplo_input, exemplo_output, confianca_media, usos, criado_em, atualizado_em)
                VALUES (?, ?, ?, ?, ?, 1.0, 1, ?, ?)
                ON CONFLICT(nome) DO UPDATE SET
                    categoria = excluded.categoria,
                    descricao = excluded.descricao,
                    exemplo_input = excluded.exemplo_input,
                    exemplo_output = excluded.exemplo_output,
                    atualizado_em = excluded.atualizado_em
            """, (nome, categoria, descricao, input_json, output_json, agora, agora))

        self._executar_escrita(_op)
        logger.info(f"[SKILL-REGISTRY] Skill '{nome}' registrada com sucesso.")

    @staticmethod
    def _deserializar_linha(row: Tuple[Any, ...]) -> Dict[str, Any]:
        """Deserializa uma tupla do banco `skill_registry` com fallback seguro."""
        try:
            inp = json.loads(row[3])
        except Exception:
            inp = row[3]
        try:
            out = json.loads(row[4])
        except Exception:
            out = row[4]

        return {
            "nome": row[0],
            "categoria": row[1],
            "descricao": row[2],
            "exemplo_input": inp,
            "exemplo_output": out,
            "confianca_media": row[5],
            "usos": row[6],
        }

    def buscar_por_categoria(self, categoria: str, limite: int = 5) -> List[Dict[str, Any]]:
        """Recupera skills filtradas por categoria (ou 'universal') ordenadas por confiança."""
        def _op(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
            cur = conn.cursor()
            cur.execute("""
                SELECT nome, categoria, descricao, exemplo_input, exemplo_output, confianca_media, usos
                FROM skill_registry
                WHERE categoria = ? OR categoria = 'universal'
                ORDER BY confianca_media DESC, usos DESC
                LIMIT ?
            """, (categoria, limite))
            return [self._deserializar_linha(row) for row in cur.fetchall()]

        return self._executar_leitura(_op)

    def listar_skills(self) -> List[Dict[str, Any]]:
        """Retorna todas as skills registradas ordenadas alfabeticamente por nome."""
        def _op(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
            cur = conn.cursor()
            cur.execute("""
                SELECT nome, categoria, descricao, exemplo_input, exemplo_output, confianca_media, usos
                FROM skill_registry
                ORDER BY id ASC
            """)
            return [self._deserializar_linha(row) for row in cur.fetchall()]

        return self._executar_leitura(_op)

    def atualizar_confianca(self, nome: str, nova_confianca: float) -> None:
        """Atualiza a média móvel cumulativa de confiança após uma deliberação real."""
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        def _op(conn: sqlite3.Connection) -> None:
            cur = conn.cursor()
            cur.execute("SELECT confianca_media, usos FROM skill_registry WHERE nome = ?", (nome,))
            row = cur.fetchone()
            if not row:
                return

            media_antiga, total_usos = float(row[0]), int(row[1])
            novo_usos = total_usos + 1
            nova_media = ((media_antiga * total_usos) + nova_confianca) / novo_usos

            cur.execute("""
                UPDATE skill_registry
                SET confianca_media = ?, usos = ?, atualizado_em = ?
                WHERE nome = ?
            """, (nova_media, novo_usos, agora, nome))

        self._executar_escrita(_op)

    def exportar_dataset_treinamento(
        self,
        caminho_saida: str,
        formato: str = "jsonl",
    ) -> int:
        """
        Exporta as skills registradas para um arquivo estruturado de fine-tuning.
        Formatos suportados: 'jsonl', 'alpaca', 'chatml'. Retorna total exportado.
        """
        def _ler_rows(conn: sqlite3.Connection) -> List[Any]:
            cur = conn.cursor()
            cur.execute("SELECT nome, categoria, descricao, exemplo_input, exemplo_output FROM skill_registry")
            return cur.fetchall()

        rows = self._executar_leitura(_ler_rows)

        registros_formatados: List[Any] = []
        for r in rows:
            nome, cat, desc, inp_str, out_str = r[0], r[1], r[2], r[3], r[4]
            if formato == "alpaca":
                registros_formatados.append({
                    "instruction": f"Atuar como Meta-Córtex do HIVEMIND na categoria '{cat}': {desc}",
                    "input": inp_str,
                    "output": out_str,
                })
            elif formato == "chatml":
                registros_formatados.append({
                    "messages": [
                        {
                            "role": "system",
                            "content": "Você é o Meta-Córtex da MotherMind (HIVEMIND). Responda sempre em JSON válido.",
                        },
                        {"role": "user", "content": inp_str},
                        {"role": "assistant", "content": out_str},
                    ]
                })
            else:  # jsonl padrão
                registros_formatados.append({
                    "prompt": f"CATEGORIA: {cat}\nDESCRICAO: {desc}\nINPUT:\n{inp_str}",
                    "completion": out_str,
                })

        dir_pai = os.path.dirname(os.path.abspath(caminho_saida))
        if dir_pai:
            os.makedirs(dir_pai, exist_ok=True)
        with open(caminho_saida, "w", encoding="utf-8") as f:
            if formato == "alpaca":
                json.dump(registros_formatados, f, ensure_ascii=False, indent=2)
            else:
                for reg in registros_formatados:
                    f.write(json.dumps(reg, ensure_ascii=False) + "\n")

        return len(registros_formatados)

    @staticmethod
    def _catalogo_canonico() -> List[Dict[str, Any]]:
        """Retorna o catálogo canônico unificado (4 fundacionais + 8 SKILLS_ASSIMILACAO = 12)."""
        return list(_SKILLS_FUNDACIONAIS) + list(SKILLS_ASSIMILACAO)

    def sincronizar_catalogo_canonico(self, sobrescrever_descricoes: bool = False) -> int:
        """
        Sincroniza idempotentemente as 12 skills canônicas (4 fundacionais + 8 assimilação)
        sem sobrescrever `confianca_media`, `usos` ou `criado_em` de skills já treinadas.
        Retorna a quantidade de skills novas inseridas (ou atualizadas se sobrescrever_descricoes=True).
        """
        catalogo = self._catalogo_canonico()
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        def _sync(conn: sqlite3.Connection) -> int:
            cur = conn.cursor()
            cur.execute("SELECT nome FROM skill_registry")
            existentes = {str(row[0]) for row in cur.fetchall()}
            alteradas = 0

            for skill in catalogo:
                nome = str(skill["nome"])
                cat = str(skill["categoria"])
                desc = str(skill["descricao"])
                inp_json = json.dumps(skill["exemplo_input"], ensure_ascii=False)
                out_json = json.dumps(skill["exemplo_output"], ensure_ascii=False)

                if nome not in existentes:
                    cur.execute(
                        """
                        INSERT INTO skill_registry
                        (nome, categoria, descricao, exemplo_input, exemplo_output, confianca_media, usos, criado_em, atualizado_em)
                        VALUES (?, ?, ?, ?, ?, 1.0, 1, ?, ?)
                        """,
                        (nome, cat, desc, inp_json, out_json, agora, agora),
                    )
                    existentes.add(nome)
                    alteradas += 1
                elif sobrescrever_descricoes:
                    cur.execute(
                        """
                        UPDATE skill_registry
                        SET categoria = ?, descricao = ?, exemplo_input = ?, exemplo_output = ?, atualizado_em = ?
                        WHERE nome = ?
                        """,
                        (cat, desc, inp_json, out_json, agora, nome),
                    )
                    alteradas += 1
            return alteradas

        return self._executar_escrita(_sync)

    def sincronizar_skills_recon_lab(self, sobrescrever_descricoes: bool = False) -> int:
        """
        Sincroniza idempotentemente as skills especializadas de laboratório (categoria 'recon_lab')
        no banco relacional `skill_registry`, preservando métricas de treino existentes.
        Não altera o catálogo canônico de 12 skills de fábrica.
        """
        try:
            from Core.skill_registry_recon import SKILLS_RECON_LAB
        except ImportError:
            from skill_registry_recon import SKILLS_RECON_LAB  # type: ignore

        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        def _sync(conn: sqlite3.Connection) -> int:
            cur = conn.cursor()
            cur.execute("SELECT nome FROM skill_registry")
            existentes = {str(row[0]) for row in cur.fetchall()}
            alteradas = 0

            for skill in SKILLS_RECON_LAB:
                nome = str(skill["nome"])
                cat = str(skill["categoria"])
                desc = str(skill["descricao"])
                inp_json = json.dumps(skill["exemplo_input"], ensure_ascii=False)
                out_json = json.dumps(skill["exemplo_output"], ensure_ascii=False)

                if nome not in existentes:
                    cur.execute(
                        """
                        INSERT INTO skill_registry
                        (nome, categoria, descricao, exemplo_input, exemplo_output, confianca_media, usos, criado_em, atualizado_em)
                        VALUES (?, ?, ?, ?, ?, 1.0, 1, ?, ?)
                        """,
                        (nome, cat, desc, inp_json, out_json, agora, agora),
                    )
                    alteradas += 1
                elif sobrescrever_descricoes:
                    cur.execute(
                        """
                        UPDATE skill_registry
                        SET categoria = ?, descricao = ?, exemplo_input = ?, exemplo_output = ?, atualizado_em = ?
                        WHERE nome = ?
                        """,
                        (cat, desc, inp_json, out_json, agora, nome),
                    )
                    alteradas += 1

            return alteradas

        num = self._executar_escrita(_sync)
        logger.info(f"[SKILL-REGISTRY] {num} skill(s) de recon_lab sincronizada(s).")
        return num

    def sincronizar_especialidades(
        self,
        dominios: Optional[Sequence[str]] = None,
        sobrescrever_descricoes: bool = False,
    ) -> int:
        """
        Sincroniza idempotentemente as skills de especialidades técnicas (ex.: ``analise_web``)
        no banco relacional ``skill_registry``, preservando o seed inicial de 12 skills na partida.
        """
        try:
            from Core.skill_registry_especialidades import obter_skills_especialidades
        except ImportError:
            from skill_registry_especialidades import obter_skills_especialidades  # type: ignore

        skills_alvo = obter_skills_especialidades(dominios=dominios)
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        def _sync(conn: sqlite3.Connection) -> int:
            cur = conn.cursor()
            cur.execute("SELECT nome FROM skill_registry")
            existentes = {str(row[0]) for row in cur.fetchall()}
            alteradas = 0

            for skill in skills_alvo:
                nome = str(skill["nome"])
                cat = str(skill["categoria"])
                desc = str(skill["descricao"])
                conf = float(skill.get("confianca_media", 1.0))
                inp_json = json.dumps(skill["exemplo_input"], ensure_ascii=False)
                out_json = json.dumps(skill["exemplo_output"], ensure_ascii=False)

                if nome not in existentes:
                    cur.execute(
                        """
                        INSERT INTO skill_registry
                        (nome, categoria, descricao, exemplo_input, exemplo_output, confianca_media, usos, criado_em, atualizado_em)
                        VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
                        """,
                        (nome, cat, desc, inp_json, out_json, conf, agora, agora),
                    )
                    existentes.add(nome)
                    alteradas += 1
                elif sobrescrever_descricoes:
                    cur.execute(
                        """
                        UPDATE skill_registry
                        SET categoria = ?, descricao = ?, exemplo_input = ?, exemplo_output = ?, atualizado_em = ?
                        WHERE nome = ?
                        """,
                        (cat, desc, inp_json, out_json, agora, nome),
                    )
                    alteradas += 1

            return alteradas

        num = self._executar_escrita(_sync)
        logger.info(f"[SKILL-REGISTRY] {num} skill(s) de especialidade sincronizada(s).")
        return num

    def _verificar_e_aplicar_seed(self) -> None:
        """Sincroniza idempotentemente o catálogo canônico unificado preservando métricas existentes."""
        catalogo = self._catalogo_canonico()
        nomes_canonicos = {str(s["nome"]) for s in catalogo}

        def _existentes(conn: sqlite3.Connection) -> set[str]:
            cur = conn.cursor()
            cur.execute("SELECT nome FROM skill_registry")
            return {str(row[0]) for row in cur.fetchall()}

        presentes = self._executar_leitura(_existentes)
        if nomes_canonicos.issubset(presentes):
            return

        inseridas = self.sincronizar_catalogo_canonico(sobrescrever_descricoes=False)
        if inseridas > 0:
            logger.info("[SKILL-REGISTRY] Seed unificado sincronizou %d novas skills canônicas.", inseridas)

    def _inserir_seed_fundacional(self) -> None:
        """Mantido para compatibilidade retroativa: sincroniza o catálogo unificado sem sobrescrever métricas."""
        self.sincronizar_catalogo_canonico(sobrescrever_descricoes=False)
