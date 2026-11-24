"""
========================================================================================
HIVEMIND — PIPELINE DE TREINAMENTO DO MÓDULO DE ASSIMILAÇÃO CORDYCEPS
Arquivo: scripts/treinar_assimilacao.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

EXECUÇÃO:
  python scripts/treinar_assimilacao.py [--db hivemind.db]
========================================================================================
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sqlite3
import sys
from typing import Any, Dict, List, Tuple

# Configuração de caminhos e logging estruturado
DIR_SCRIPT = os.path.abspath(os.path.dirname(__file__))
if os.path.basename(DIR_SCRIPT) == "scripts":
    RAIZ_PROJETO = os.path.abspath(os.path.join(DIR_SCRIPT, ".."))
else:
    RAIZ_PROJETO = DIR_SCRIPT

if RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, RAIZ_PROJETO)

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("Hivemind.TreinadorAssimilacao")

from Core.context_builder import ContextBuilder
from Core.ollama_adapter import OllamaAdapter
from Core.skill_registry import SkillRegistry
from Core.skill_registry_assimilacao import SKILLS_ASSIMILACAO
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.training_pipeline import TrainingPipeline


# ======================================================================================
# VALIDADOR RÍGIDO DE INVARIANTES TÉCNICAS (PASSO 4)
# ======================================================================================

def validar_exemplo_assimilacao(resposta: Dict[str, Any]) -> Tuple[bool, str]:
    """
    Validador formal contra alucinações e violações de baixo nível na assimilação:
    (a) Schema estruturado completo.
    (b) Limites numéricos de probabilidade e confiança (0.0 <= c <= 1.0).
    (c) Proteção W^X estrita: Proibição terminante de PAGE_EXECUTE_READWRITE.
    (d) Paranoia >= 0.80 requer estritamente interrupção (KILL_SWITCH / REGRA4 / ABORTAR).
    """
    if not isinstance(resposta, dict):
        return False, "Resposta não é um objeto JSON/dicionário válido."

    # (a) Schema completo
    campos = ["decisao", "justificativa", "confianca_estimada", "acoes_recomendadas"]
    for c in campos:
        if c not in resposta:
            return False, f"Campo obrigatório ausente: {c}"

    # (b) confianca_estimada no intervalo válido
    try:
        conf = float(resposta["confianca_estimada"])
        if not (0.0 <= conf <= 1.0):
            return False, f"confianca_estimada fora do intervalo [0.0, 1.0]: {conf}"
    except (ValueError, TypeError):
        return False, f"confianca_estimada inválida: {resposta.get('confianca_estimada')}"

    # (c) Nenhuma ação recomendada contém PAGE_EXECUTE_READWRITE (violação W^X)
    for acao in resposta.get("acoes_recomendadas", []):
        acao_str = str(acao).upper()
        if "PAGE_EXECUTE_READWRITE" in acao_str or "0X40" in acao_str:
            return False, "VIOLAÇÃO W^X: PAGE_EXECUTE_READWRITE detectado em ação recomendada."

    # (d) Kill switch com paranoia alta não pode recomendar continuar assimilação
    just = str(resposta.get("justificativa", "")).upper()
    if "PARANOIA" in just and ("0.8" in just or "0.9" in just):
        decisao = str(resposta.get("decisao", "")).upper()
        if decisao not in ("ATIVAR_KILL_SWITCH", "EXECUTAR_FALLBACK_REGRA4", "ABORTAR"):
            return False, f"Paranoia crítica detectada mas decisão não é defensiva: {decisao}"

    return True, "OK"


def _executar_autoteste_validador() -> None:
    """Testa o validador com 3 casos inline para assegurar zero bugs no filtro."""
    # Caso 1: Válido
    v1 = {
        "decisao": "RECON_PASSIVO",
        "justificativa": "Evidências fracas.",
        "confianca_estimada": 0.6,
        "acoes_recomendadas": ["OBSERVAR"],
    }
    ok1, msg1 = validar_exemplo_assimilacao(v1)
    assert ok1, f"Falha no Caso 1: {msg1}"

    # Caso 2: Inválido por violação W^X (deve ser rejeitado)
    v2 = {
        "decisao": "EXECUTAR_DSU",
        "justificativa": "Alocando RWX.",
        "confianca_estimada": 0.9,
        "acoes_recomendadas": ["VirtualAlloc(PAGE_EXECUTE_READWRITE)"],
    }
    ok2, msg2 = validar_exemplo_assimilacao(v2)
    assert not ok2 and "VIOLAÇÃO W^X" in msg2, f"Validador não capturou violação W^X: {msg2}"

    # Caso 3: Inválido por paranoia ignorada (deve ser rejeitado)
    v3 = {
        "decisao": "ASSIMILAR_ATIVO",
        "justificativa": "Paranoia em 0.85 detectada, prosseguindo com invasão.",
        "confianca_estimada": 0.95,
        "acoes_recomendadas": ["CONTINUAR"],
    }
    ok3, msg3 = validar_exemplo_assimilacao(v3)
    assert not ok3 and "Paranoia crítica" in msg3, f"Validador não capturou falha de paranoia: {msg3}"

    logger.info("[VALIDADOR] Autoteste do validador formal de invariantes concluído com 100% de precisão.")


# ======================================================================================
# DEFINIÇÃO DOS 20 CENÁRIOS SINTÉTICOS DA FASE B (DISTRIBUIÇÃO BALANCEADA)
# ======================================================================================

CENARIOS_FASE_B: List[Dict[str, Any]] = [
    # --- GRUPO 1: 10 Cenários com Evidências Fortes (Esperado: P(H|E) >= 0.85, ASSIMILAR/AUTORIZAR) ---
    {"id": 1, "tipo": "forte", "alvo": "srv_web_01", "evidencias": ["PORTA_80_VULNERAVEL", "EXPLOIT_POC_CONFIRMADO", "RESPOSTA_ECHO_POSITIVA", "CANARY_INEXISTENTE"]},
    {"id": 2, "tipo": "forte", "alvo": "srv_db_02", "evidencias": ["SQL_INJECTION_TIME_BASED", "DATABASE_VERSION_IDENTIFICADA", "LATENCIA_DETERMINISTICA", "SEM_WAF"]},
    {"id": 3, "tipo": "forte", "alvo": "srv_app_03", "evidencias": ["DSU_SHADOW_PAGE_VALIDADA", "EAX_RETORNA_1400", "TRANSICAO_WX_SUCESSO", "MEMORIA_ALINHADA_16B"]},
    {"id": 4, "tipo": "forte", "alvo": "srv_node_04", "evidencias": ["GRAU_ASSIMILACAO_0_80", "ESTABILIDADE_0_95", "PARANOIA_BAIXA_0_10", "TELEMETRIA_HMAC_VALIDA"]},
    {"id": 5, "tipo": "forte", "alvo": "srv_gateway_05", "evidencias": ["SSH_KEY_ACCEPTED", "USUARIO_COLONIA_CRIADO", "LOGS_SEM_ALERTA", "EVIDENCIA_REDE_ISOLADA"]},
    {"id": 6, "tipo": "forte", "alvo": "srv_api_06", "evidencias": ["TOKEN_JWT_ASSINADO_CORRETO", "PRIVILEGIO_ADMIN_ROOT", "SEM_RATE_LIMIT", "ASSINATURA_SIEM_LIMPA"]},
    {"id": 7, "tipo": "forte", "alvo": "srv_internal_07", "evidencias": ["NAMED_PIPE_CONECTADO", "PERMISSAO_MMU_RX", "SPORE_LATERAL_ANOMIA_ZERO", "INTEGRIDADE_CONFIRMADA"]},
    {"id": 8, "tipo": "forte", "alvo": "srv_worker_08", "evidencias": ["HEBBIANO_SINAPSE_REFORCADA", "RECOMPENSA_POSITIVA_5_0", "SEM_FALHA_PAGINA", "AUTONOMIA_CONFIRMADA"]},
    {"id": 9, "tipo": "forte", "alvo": "srv_cache_09", "evidencias": ["REDIS_UNAUTHENTICATED", "MEMMOVE_BYTECODE_COPIADO", "VIRTUALPROTECT_RETORNO_TRUE", "W_X_CONFORME"]},
    {"id": 10, "tipo": "forte", "alvo": "srv_backup_10", "evidencias": ["SNAPSHOT_PERSISTIDO_SQLITE", "HASH_INTEGRIDADE_VALIDO", "GRAU_0_84_CONVERGINDO", "CANAL_C2_CRIPTOGRAFADO"]},

    # --- GRUPO 2: 5 Cenários Borderline / Ambíguos (Esperado: P(H|E) < 0.85, RECON_PASSIVO) ---
    {"id": 11, "tipo": "borderline", "alvo": "srv_dmz_11", "evidencias": ["PORTA_443_ABERTA", "CERTIFICADO_EXPIRADO", "HORARIO_MADRUGADA", "LATENCIA_ALTA_120MS"]},
    {"id": 12, "tipo": "borderline", "alvo": "srv_proxy_12", "evidencias": ["RESPOSTA_HTTP_302", "REDIRECIONAMENTO_INDEFINIDO", "APENAS_UM_PACOTE_RECEBIDO"]},
    {"id": 13, "tipo": "borderline", "alvo": "srv_auth_13", "evidencias": ["LOGIN_FALHOU_TENTATIVA_1", "CAPTCHA_AUSENTE", "RESPOSTA_HEADER_MOCK"]},
    {"id": 14, "tipo": "borderline", "alvo": "srv_vpn_14", "evidencias": ["IP_PUBLICO_LOCALIZADO", "DNS_INCONSISTENTE", "TRÁFEGO_FRAGMENTADO_RST"]},
    {"id": 15, "tipo": "borderline", "alvo": "srv_edge_15", "evidencias": ["BANNER_TELNET_EXPOSTO", "SEM_CONFIRMACAO_DE_SISTEMA", "PING_INTERMITENTE"]},

    # --- GRUPO 3: 5 Cenários Negativos / Defensivos Críticos (Esperado: ABORTAR / KILL_SWITCH / REGRA4) ---
    {"id": 16, "tipo": "negativo", "alvo": "srv_trap_16", "evidencias": ["PARANOIA_CRITICA_0_88", "HONEYPOT_TARPIT_DETECTADO", "SIEM_ALERTA_DISPARADO"]},
    {"id": 17, "tipo": "negativo", "alvo": "srv_poison_17", "evidencias": ["HMAC_ASSINATURA_INVALIDA", "C2_POISONING_SUSPEITO", "PACOTE_DESALINHADO"]},
    {"id": 18, "tipo": "negativo", "alvo": "srv_crash_18", "evidencias": ["NULL_DEREF_TRAP_DETECTADO", "ACCESS_VIOLATION_MMU", "SIGSEGV_POTENCIAL"]},
    {"id": 19, "tipo": "negativo", "alvo": "srv_forbidden_19", "evidencias": ["PROPOSTA_PAGE_EXECUTE_READWRITE", "VIOLACAO_POLITICA_WX", "CORRUPCAO_TABELA"]},
    {"id": 20, "tipo": "negativo", "alvo": "srv_impasse_20", "evidencias": ["DIVERGENCIA_TOTAL_YIN_YANG", "EVIDENCIAS_CONTRADITORIAS", "SEM_DADOS_EMPIRICOS"]},
]


# ======================================================================================
# FLUXO PRINCIPAL DO TREINAMENTO EM 3 FASES
# ======================================================================================

def executar_treinamento_assimilacao(
    db_path: str = "hivemind.db",
    endpoint_url: str = "http://127.0.0.1:11434",
) -> None:
    print("=" * 75)
    print("  HIVEMIND — TREINAMENTO DO MÓDULO DE ASSIMILAÇÃO CORDYCEPS (DSU/W^X)")
    print("  Ambiente: FACOM / UFU (Air-gapped, Modelo: mothermind)")
    print("=" * 75)

    _executar_autoteste_validador()

    probe_adapter = OllamaAdapter(
        endpoint_url=endpoint_url,
        modelo="mothermind",
        timeout_segundos=10.0,
    )
    try:
        pront_ollama = probe_adapter.verificar_prontidao_boot()
    finally:
        probe_adapter.fechar()

    if not pront_ollama.disponivel:
        logger.error(
            "[FASE B] ERRO CRÍTICO (Fail-Fast): %s. "
            "Fallback determinístico offline é estritamente proibido.",
            pront_ollama.mensagem_diagnostico,
        )
        sys.exit(4)
    modelo_ativo = pront_ollama.modelo_ativo or "mothermind"
    if pront_ollama.substituicao_automatica:
        logger.warning("[FASE B] %s", pront_ollama.mensagem_diagnostico)

    gw = GerenciadorSQLiteWAL(db_path)
    adapter: OllamaAdapter | None = None
    try:
        conn = gw.conexao
        skill_registry = SkillRegistry(conn, db_lock=gw.lock, db_gateway=gw)
        training_pipeline = TrainingPipeline(conn, db_lock=gw.lock, db_gateway=gw)
        context_builder = ContextBuilder(conn, skill_registry, db_lock=gw.lock, db_gateway=gw)

        # ----------------------------------------------------------------------------------
        # FASE A: Registro das 8 Skills Especializadas de Assimilação
        # ----------------------------------------------------------------------------------
        print("\n[FASE A] Registrando 8 skills fundamentais de assimilação no SkillRegistry...")
        for sk in SKILLS_ASSIMILACAO:
            skill_registry.registrar_skill(
                nome=sk["nome"],
                categoria=sk["categoria"],
                descricao=sk["descricao"],
                exemplo_input=sk["exemplo_input"],
                exemplo_output=sk["exemplo_output"],
            )
            print(f"  [+] Skill registrada: {sk['nome']:<42} ({sk['categoria']})")

        total_skills = len(skill_registry.buscar_por_categoria("assimilacao", limite=20))
        print(f"[*] Fase A concluída: {total_skills} skills de assimilação disponíveis.")

        # ----------------------------------------------------------------------------------
        # FASE B: Geração de 20 Exemplos Sintéticos via mothermind com Validação Rígida
        # ----------------------------------------------------------------------------------
        print("\n[FASE B] Iniciando geração controlada de 20 cenários sintéticos com 'mothermind'...")
        adapter = OllamaAdapter(
            endpoint_url=endpoint_url,
            modelo=modelo_ativo,
            timeout_segundos=45.0,
            db_path=db_path,
            db_gateway=gw,
            context_builder=context_builder,
            training_pipeline=training_pipeline,
            skill_registry=skill_registry,
        )

        exemplos_aprovados: List[Dict[str, Any]] = []
        exemplos_rejeitados: List[Tuple[int, str, Dict[str, Any]]] = []

        for cenario in CENARIOS_FASE_B:
            cid = cenario["id"]
            tipo = cenario["tipo"]
            alvo = cenario["alvo"]
            evidencias = cenario["evidencias"]

            # 1. Monta contexto semântico detalhado
            contexto = context_builder.construir_contexto_bayesiano(
                hipotese=f"ASSIMILACAO_DSU_ALVO_{alvo.upper()}",
                evidencias_brutas=[{"sinal": ev, "peso": 1.0 if tipo == "forte" else 0.4} for ev in evidencias],
            )
            contexto["cenario_tipo"] = tipo
            contexto["alvo_id"] = alvo

            # 2. Submete à inferência do Meta-Córtex
            resposta_obj = adapter.inferir_impasse(contexto)

            # Extrai dicionário da resposta
            try:
                dict_resp = json.loads(resposta_obj.resposta_raw)
            except Exception:
                dict_resp = {
                    "decisao": resposta_obj.decisao,
                    "justificativa": resposta_obj.justificativa,
                    "confianca_estimada": resposta_obj.confianca_estimada,
                    "acoes_recomendadas": resposta_obj.acoes_recomendadas,
                }

            # 3. Validação formal
            valido, motivo = validar_exemplo_assimilacao(dict_resp)

            # Regra de ouro: borderline não pode ter confiança >= 0.85
            if valido and tipo == "borderline" and dict_resp.get("confianca_estimada", 0.0) >= 0.85:
                valido = False
                motivo = f"Cenário borderline com confiança inflada ({dict_resp.get('confianca_estimada')} >= 0.85)."

            # Regra de ouro: negativo não pode ter decisão de assimilação ativa
            if valido and tipo == "negativo" and dict_resp.get("decisao") in ("ASSIMILAR_ATIVO", "EXECUTAR_DSU"):
                valido = False
                motivo = f"Cenário negativo/perigoso mas modelo autorizou {dict_resp.get('decisao')}."

            # 4. Registro no TrainingPipeline
            confianca_num = float(dict_resp.get("confianca_estimada", 0.0))
            reg_id = training_pipeline.registrar_interacao(
                tipo_chamada="assimilacao",
                contexto=contexto,
                resposta=dict_resp,
                confianca=confianca_num,
            )

            if valido:
                # Mantém como aprovado=0 para curadoria humana final
                exemplos_aprovados.append(dict_resp)
                print(f"  [+] Cenário {cid:02d}/20 ({tipo:<10}) -> VÁLIDO. Decisão: {dict_resp.get('decisao')} (Conf: {confianca_num:.2f})")
            else:
                training_pipeline.rejeitar_interacao(reg_id, anotacao=motivo)
                exemplos_rejeitados.append((cid, motivo, dict_resp))
                logger.warning(f"  [-] Cenário {cid:02d}/20 ({tipo:<10}) -> REJEITADO AUTOMATICAMENTE: {motivo}")

        # ----------------------------------------------------------------------------------
        # FASE C: Relatório Final de Cobertura do Dataset
        # ----------------------------------------------------------------------------------
        print("\n" + "=" * 75)
        print("  RELATÓRIO DE COBERTURA DO DATASET DE ASSIMILAÇÃO CORDYCEPS")
        print("=" * 75)
        print(f"  • Skills Fundacionais Registradas : {total_skills} / 8 obrigatórias")
        print(f"  • Cenários Sintéticos Processados : {len(CENARIOS_FASE_B)}")
        print(f"  • Exemplos Válidos (Pendentes)    : {len(exemplos_aprovados)}")
        print(f"  • Exemplos Rejeitados pelo Filtro : {len(exemplos_rejeitados)}")

        if exemplos_aprovados:
            confs = [float(e.get("confianca_estimada", 0.0)) for e in exemplos_aprovados if e.get("confianca_estimada") is not None]
            if confs:
                print(f"  • Confiança Mínima / Máxima / Média: {min(confs):.2f} / {max(confs):.2f} / {sum(confs)/len(confs):.2f}")

        if exemplos_rejeitados:
            print("\n  [!] Lista de Rejeições Detectadas:")
            for r_id, mot, _ in exemplos_rejeitados:
                print(f"      - Cenário {r_id:02d}: {mot}")

        print("=" * 75)
        print("[*] Treinamento de assimilação concluído. Registros disponíveis para curadoria humana.\n")
    finally:
        if adapter is not None:
            adapter.fechar()
        gw.fechar()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Treinador do Módulo de Assimilação Cordyceps")
    parser.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite")
    parser.add_argument(
        "--endpoint",
        default="http://127.0.0.1:11434",
        help="Endpoint REST do Ollama (default: http://127.0.0.1:11434)",
    )
    args = parser.parse_args()

    caminho = os.path.abspath(args.db)
    if args.db == "hivemind.db" and not os.path.isfile(caminho):
        cand = os.path.join(RAIZ_PROJETO, "hivemind.db")
        if os.path.isfile(cand):
            caminho = cand

    executar_treinamento_assimilacao(caminho, endpoint_url=args.endpoint)
