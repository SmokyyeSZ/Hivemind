"""
========================================================================================
HIVEMIND — CONSTRUTOR DINÂMICO DE CONTEXTO PARA O META-CÓRTEX
Arquivo: Core/context_builder.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. Enriquecimento Progressivo: Constrói payloads estruturados em RAM injetando estado,
   skills dinâmicas recuperadas do SkillRegistry e decisões análogas do histórico SQLite.
2. Contrato Estrutural Semântico: Injeta explicitamente o schema_resposta_esperado em
   cada requisição, substituindo function calling rígido por in-context guidance.
3. Isolamento e Integridade: Operações em SQLite são somente leitura (SELECTs), sem
   efeitos colaterais no banco de dados operacional.
========================================================================================
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, TypeVar

if TYPE_CHECKING:
    from Core.skill_registry import SkillRegistry

logger = logging.getLogger("Hivemind.ContextBuilder")
T = TypeVar("T")


class ContextBuilder:
    """
    Construtor e orquestrador de contexto cognitivo dinâmico para a MotherMind.
    Enriquece cada requisição antes do envio ao backend LLM local.
    """

    def __init__(
        self,
        db_conn: sqlite3.Connection,
        skill_registry: SkillRegistry,
        db_lock: Optional[threading.RLock] = None,
        db_gateway: Optional[Any] = None,
    ) -> None:
        self.db_conn = db_conn
        self.skill_registry = skill_registry
        self.db_lock = (
            db_lock
            if db_lock is not None
            else getattr(skill_registry, "db_lock", None) or threading.RLock()
        )
        self.db_gateway = (
            db_gateway
            if db_gateway is not None
            else getattr(skill_registry, "db_gateway", None)
        )

    def _executar_leitura(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        if self.db_gateway is not None:
            return self.db_gateway.executar_leitura(fn)
        with self.db_lock:
            return fn(self.db_conn)

    def _recuperar_skills_relevantes(
        self,
        tipo_chamada: str,
        limite: int = 5,
    ) -> List[Dict[str, Any]]:
        """Recupera skills estruturadas e calibradas a partir do SkillRegistry."""
        try:
            return self.skill_registry.buscar_por_categoria(tipo_chamada, limite=limite)
        except Exception as exc:
            logger.warning(f"[CONTEXT-BUILDER] Falha ao recuperar skills para '{tipo_chamada}': {exc}")
            return []

    def _recuperar_decisoes_analogas(
        self,
        tipo_chamada: str,
        limite: int = 3,
    ) -> List[Dict[str, Any]]:
        """
        Recupera as últimas decisões bem-sucedidas registradas na tabela
        historico_llm_inferencia para servir de aprendizado 'few-shot' contextual.
        """
        def _ler_analogas(conn: sqlite3.Connection) -> List[Any]:
            cur = conn.cursor()
            existe = cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='historico_llm_inferencia'"
            ).fetchone()
            if not existe:
                return []
            cur.execute("""
                SELECT tipo_chamada, resposta_raw, confianca, timestamp
                FROM historico_llm_inferencia
                WHERE tipo_chamada = ? AND confianca >= 0.5
                ORDER BY id DESC
                LIMIT ?
            """, (tipo_chamada, limite))
            return cur.fetchall()

        decisoes: List[Dict[str, Any]] = []
        try:
            rows = self._executar_leitura(_ler_analogas)

            for row in rows:
                raw_txt = row[1]
                # HIVEMIND-AUDIT-FIX-008: Filtro de integridade do contexto few-shot
                try:
                    decisao_obj = json.loads(raw_txt)
                except Exception:
                    logger.debug(
                        "[CONTEXT-BUILDER] Decisão análoga descartada: "
                        "conteúdo não é JSON válido. Primeiros 80 chars: %s",
                        raw_txt[:80],
                    )
                    continue  # pular este registro — não injetar string bruta no prompt

                decisoes.append({
                    "tipo": row[0],
                    "confianca": row[2],
                    "decisao": decisao_obj,
                    "timestamp": row[3],
                })
        except Exception as exc:
            logger.warning(f"[CONTEXT-BUILDER] Falha ao recuperar decisões análogas de '{tipo_chamada}': {exc}")

        return decisoes

    def construir_contexto_impasse(
        self,
        divergencia_yin: Dict[str, Any],
        divergencia_yang: Dict[str, Any],
        historico_epigenetico: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Constrói o payload para resolução de impasses cognitivos entre os hemisférios
        Yin (analítico) e Yang (tático), com salvaguarda estrita da Regra 4.
        """
        schema_esperado = {
            "decisao": "RESOLVER_IMPASSE | EXECUTAR_FALLBACK_REGRA4 | ABORTAR",
            "justificativa": "Fundamentação técnica causal e análise da divergência (string)",
            "confianca_estimada": "Grau de certeza matemática entre 0.0 e 1.0 (float)",
            "acoes_recomendadas": ["Lista de diretivas táticas de conciliação ou recuo (strings)"],
        }

        skills = self._recuperar_skills_relevantes("impasse", limite=5)
        skill_principal = skills[0]["nome"] if skills else "impasse_divergencia_sinaptica"

        return {
            "tipo": "impasse",
            # HIVEMIND-AUDIT-FIX-006: Identificação da skill principal aplicada para calibração
            "skill_aplicada": skill_principal,
            "estado_atual": {
                "divergencia_yin": divergencia_yin,
                "divergencia_yang": divergencia_yang,
            },
            "skills_relevantes": skills,
            "decisoes_analogas": self._recuperar_decisoes_analogas("impasse", limite=3),
            "anticorpos_epigeneticos": historico_epigenetico,
            "instrucao": (
                "Avalie rigorosamente o impasse analítico entre os hemisférios Yin e Yang. "
                "Em caso de evidências contraditórias ou ausência de dados empíricos verificáveis, "
                "não especule: ative a Regra 4 Anti-Alucinação retornando 'EXECUTAR_FALLBACK_REGRA4' "
                "com confianca_estimada 0.0."
            ),
            "schema_resposta_esperado": schema_esperado,
        }

    def construir_contexto_homeostase(
        self,
        estado_enxame: Dict[str, Any],
        metricas_sinapticas: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Constrói o payload para deliberação de homeostase sináptica e calibração
        dinâmica de limiares de mutação e amortecimento epigenético.
        """
        schema_esperado = {
            "decisao": "AJUSTAR_LIMIAR | MANTER_ESTABILIDADE | RECUAR_COLONIA",
            "justificativa": "Análise causal do estado dinâmico do enxame e equilíbrio de colônias (string)",
            "confianca_estimada": "Nível de certeza probabilística entre 0.0 e 1.0 (float)",
            "acoes_recomendadas": [
                "ajustar_limiar:<valor_float_entre_1.0_e_10.0>",
                "ajustar_amortecimento:<valor_float_entre_0.5_e_0.99>",
            ],
        }

        anticorpos = estado_enxame.get("epigenetica", [])
        skills = self._recuperar_skills_relevantes("homeostase", limite=5)
        skill_principal = skills[0]["nome"] if skills else "homeostase_ajuste_limiar"

        return {
            "tipo": "homeostase",
            # HIVEMIND-AUDIT-FIX-006: Identificação da skill principal aplicada para calibração
            "skill_aplicada": skill_principal,
            "estado_atual": {
                "estado_enxame": estado_enxame,
                "metricas_sinapticas": metricas_sinapticas,
            },
            "skills_relevantes": skills,
            "decisoes_analogas": self._recuperar_decisoes_analogas("homeostase", limite=3),
            "anticorpos_epigeneticos": anticorpos,
            "instrucao": (
                "Examine o estado de homeostase global do enxame bioinspirado. Recomende ajustes "
                "estritamente proporcionais para os limiares de sensibilidade sináptica caso "
                "haja sobrecarga ou estagnação adaptativa."
            ),
            "schema_resposta_esperado": schema_esperado,
        }

    def construir_contexto_bayesiano(
        self,
        hipotese: str,
        evidencias_brutas: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Constrói o payload para curadoria e seleção de evidências pré-cálculo da
        probabilidade posterior P(H|E) >= 0.85 da colônia Cordyceps.
        """
        schema_esperado = {
            "decisao": "FILTRAR_EVIDENCIAS | REJEITAR_HIPOTESE",
            "justificativa": "Avaliação de independência condicional e relevância causal das evidências (string)",
            "confianca_estimada": "Índice de certeza da inferência (float entre 0.0 e 1.0)",
            "acoes_recomendadas": ["Lista exata das strings de evidências válidas selecionadas"],
        }

        skills = self._recuperar_skills_relevantes("bayesiano", limite=5)
        skill_principal = skills[0]["nome"] if skills else "bayesiano_selecao_evidencias"

        return {
            "tipo": "bayesiano",
            # HIVEMIND-AUDIT-FIX-006: Identificação da skill principal aplicada para calibração
            "skill_aplicada": skill_principal,
            "estado_atual": {
                "hipotese_alvo": hipotese,
                "evidencias_brutas": evidencias_brutas,
            },
            "skills_relevantes": skills,
            "decisoes_analogas": self._recuperar_decisoes_analogas("bayesiano", limite=3),
            "anticorpos_epigeneticos": [],
            "instrucao": (
                "Selecione apenas as evidências empíricas causalmente vinculadas à hipótese investigada, "
                "descartando ruídos e artefatos de honeypots para o cálculo determinístico de P(H|E) >= 0.85."
            ),
            "schema_resposta_esperado": schema_esperado,
        }

    def construir_contexto_estrategia(
        self,
        objetivo_campanha: str,
        surface_map: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Constrói o payload para síntese tática de estratégias ofensivas/defensivas
        persistidas no banco de conhecimento da colônia.
        """
        schema_esperado = {
            "decisao": "EXECUTAR_RECON | EXPLORAR_VETOR | RECUAR_CAMUFLAGEM",
            "justificativa": "Análise da superfície e mapeamento de vetores de menor resistência (string)",
            "confianca_estimada": "Certeza estratégica entre 0.0 e 1.0 (float)",
            "acoes_recomendadas": ["Sequência de comandos operacionais para os Spores (strings)"],
        }

        skills = self._recuperar_skills_relevantes("estrategia", limite=5)
        skill_principal = skills[0]["nome"] if skills else "estrategia_reconhecimento_passivo"

        return {
            "tipo": "estrategia",
            # HIVEMIND-AUDIT-FIX-006: Identificação da skill principal aplicada para calibração
            "skill_aplicada": skill_principal,
            "estado_atual": {
                "objetivo_campanha": objetivo_campanha,
                "surface_map": surface_map,
            },
            "skills_relevantes": skills,
            "decisoes_analogas": self._recuperar_decisoes_analogas("estrategia", limite=3),
            "anticorpos_epigeneticos": [],
            "instrucao": (
                "Sintetize a estratégia tática ideal para a campanha informada, priorizando discrição, "
                "preservação de fronteiras de tráfego e conformidade com as políticas W^X de baixo nível."
            ),
            "schema_resposta_esperado": schema_esperado,
        }

    def construir_dicas_turnos_recon(
        self,
        alvo: str,
        modo_ssh: bool,
        limite_analogas: int = 2,
    ) -> Tuple[str, ...]:
        """
        Gera diretivas cognitivas dinâmicas e dicas contextuais de reconhecimento para
        injeção em `mensagens[0]` (preservando o prefixo estático do system prompt para KV cache).
        """
        dicas: List[str] = []
        skills_recon = self._recuperar_skills_relevantes("recon_lab", limite=4)
        if skills_recon:
            nomes_s = ", ".join(s["nome"] for s in skills_recon[:3])
            dicas.append(f"Skills canônicas de reconhecimento ativas: {nomes_s}")

        if modo_ssh:
            dicas.append(
                "Credencial SSH ativa: priorize FASE_EXTERNA (sondas de rede) e FASE_INTERNA "
                "(ferramenta='conector_interno', probes_internas=[]) antes de finalizar com CORRELACAO."
            )
        else:
            dicas.append(
                "Modo externo exclusivo: explore serviços de rede no alvo pinado (nmap, curl, tcp_sonda). "
                "Inicie a FASE_EXTERNA imediatamente sem pedir credenciais de SSH ao operador."
            )

        decisoes = self._recuperar_decisoes_analogas("recon_ei_ssh", limite=limite_analogas)
        if decisoes:
            resumos = []
            for d in decisoes:
                dec_obj = d.get("decisao")
                if isinstance(dec_obj, dict):
                    resumos.append(f"{dec_obj.get('modo')}:{dec_obj.get('fase_missao', 'GERAL')}")
            if resumos:
                dicas.append(f"Padrões de episódios anteriores: {', '.join(resumos)}")

        return tuple(dicas)
