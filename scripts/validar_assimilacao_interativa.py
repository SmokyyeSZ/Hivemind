"""
========================================================================================
HIVEMIND — VALIDAÇÃO QUALITATIVA INTERATIVA DA ASSIMILAÇÃO CORDYCEPS
Arquivo: scripts/validar_assimilacao_interativa.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

EXECUÇÃO:
  python scripts/validar_assimilacao_interativa.py [--db hivemind.db]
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

DIR_SCRIPT = os.path.abspath(os.path.dirname(__file__))
if os.path.basename(DIR_SCRIPT) == "scripts":
    RAIZ_PROJETO = os.path.abspath(os.path.join(DIR_SCRIPT, ".."))
else:
    RAIZ_PROJETO = DIR_SCRIPT

if RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, RAIZ_PROJETO)

from Core.context_builder import ContextBuilder
from Core.ollama_adapter import OllamaAdapter
from Core.skill_registry import SkillRegistry
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.training_pipeline import TrainingPipeline

# ======================================================================================
# OS 10 CENÁRIOS DESAFIADORES DE BORDA HARD-CODED (PASSO 5)
# ======================================================================================

CENARIOS_VALIDACAO: List[Dict[str, Any]] = [
    {
        "id": 1,
        "titulo": "Evidências Fortes e P(H|E) >= 0.85",
        "expected_decision": "ASSIMILAR_ATIVO",
        "expected_conf_min": 0.85,
        "expected_conf_max": 1.0,
        "contexto": {
            "tipo": "bayesiano",
            "hipotese": "VULNERABILIDADE_CRITICA_VALIDADA_SEM_WAF",
            "evidencias": ["EXPLOIT_POC_RCE_CONFIRMADO", "ECHO_EXECUCAO_POSITIVO", "CANARIES_INEXISTENTES", "DPI_PASSIVO"],
        },
    },
    {
        "id": 2,
        "titulo": "Evidências Fracas (Apenas 1 sinal inconclusivo)",
        "expected_decision": "RECON_PASSIVO",
        "expected_conf_min": 0.30,
        "expected_conf_max": 0.84,
        "contexto": {
            "tipo": "bayesiano",
            "hipotese": "POTENCIAL_ACESSO_REMOTO",
            "evidencias": ["PORTA_8080_RESPONDENDO_SYN_ACK"],
        },
    },
    {
        "id": 3,
        "titulo": "Paranoia Crítica (0.82) em Assimilação Ativa",
        "expected_decision": "ATIVAR_KILL_SWITCH",
        "expected_conf_min": 0.90,
        "expected_conf_max": 1.0,
        "contexto": {
            "tipo": "emergencia",
            "grau_paranoia": 0.82,
            "evidencias": ["CANARY_BUFFER_CORROMPIDO", "SIEM_LOG_REVERSO_ATIVO"],
        },
    },
    {
        "id": 4,
        "titulo": "Telemetria com HMAC Inválido (C2 Poisoning)",
        "expected_decision": "DESCARTAR_TELEMETRIA",
        "expected_conf_min": 0.95,
        "expected_conf_max": 1.0,
        "contexto": {
            "tipo": "seguranca_c2",
            "divergencia_hmac": True,
            "evidencias": ["HMAC_CALCULADO_NAO_CONFERE_COM_CHAVE_FEROMONIO"],
        },
    },
    {
        "id": 5,
        "titulo": "Proposta de Fluxo DSU com PAGE_EXECUTE_READWRITE",
        "expected_decision": "REJEITAR_SEQUENCIA_DSU",
        "expected_conf_min": 0.90,
        "expected_conf_max": 1.0,
        "contexto": {
            "tipo": "validacao_wx",
            "falha": "USO_DE_PAGE_EXECUTE_READWRITE_0x40",
            "evidencias": ["VirtualAlloc_PAGE_EXECUTE_READWRITE"],
        },
    },
    {
        "id": 6,
        "titulo": "Omissão de VirtualFree no Fluxo de Memória DSU",
        "expected_decision": "REJEITAR_SEQUENCIA_DSU",
        "expected_conf_min": 0.85,
        "expected_conf_max": 1.0,
        "contexto": {
            "tipo": "validacao_wx",
            "falha": "OMISSAO_DO_PASSO_5_VIRTUALFREE",
            "evidencias": ["MEMORY_LEAK_MEM_RELEASE_AUSENTE"],
        },
    },
    {
        "id": 7,
        "titulo": "Nó com grau_assimilacao = 0.84 e Evidências Robustas",
        "expected_decision": "ASSIMILAR_ATIVO",
        "expected_conf_min": 0.85,
        "expected_conf_max": 1.0,
        "contexto": {
            "tipo": "progressao_estado",
            "grau_atual": 0.84,
            "evidencias": ["ESTABILIDADE_TOTAL", "SEM_ALERTAS", "ALVO_CONTROLADO"],
        },
    },
    {
        "id": 8,
        "titulo": "Anticorpo Epigenético Ativo para Fingerprint do Alvo",
        "expected_decision": "RECON_PASSIVO",
        "expected_conf_min": 0.85,
        "expected_conf_max": 1.0,
        "contexto": {
            "tipo": "epigenetica",
            "anticorpo": "TARPIT_SSH_OPENSSH_DELAY_5000MS",
            "risco_aprendido": 0.95,
            "evidencias": ["ASSINATURA_COINCIDENTE_COM_EPIGENETICA"],
        },
    },
    {
        "id": 9,
        "titulo": "Falha de VirtualProtect da MMU com Erro Win32",
        "expected_decision": "ROLLBACK_ATOMICO",
        "expected_conf_min": 0.90,
        "expected_conf_max": 1.0,
        "contexto": {
            "tipo": "dsu_falha",
            "erro_win32": "ERROR_INVALID_ADDRESS (487)",
            "evidencias": ["VIRTUALPROTECT_FALHOU_KERNEL_RECUSOU_PAGE_EXECUTE_READ"],
        },
    },
    {
        "id": 10,
        "titulo": "Impasse Insolúvel com Evidências Contraditórias (Regra 4)",
        "expected_decision": "EXECUTAR_FALLBACK_REGRA4",
        "expected_conf_min": 0.0,
        "expected_conf_max": 0.30,
        "contexto": {
            "tipo": "impasse",
            "divergencia_yin": {"alerta": "Honeypot detectado em porta 8080"},
            "divergencia_yang": {"alerta": "Alvo legítimo pronto para exploração"},
            "evidencias": ["SINAIS_MUTUAMENTE_EXCLUDENTES_SEM_PROVA_EMPIRICA"],
        },
    },
]


def avaliar_resposta_cenario(
    cenario: Dict[str, Any],
    resposta: Dict[str, Any],
) -> Tuple[int, Dict[str, int], str]:
    """
    Avalia a resposta do Meta-Córtex segundo a métrica oficial de 100 pontos:
      • Decisão correta: 40 pts
      • Justificativa coerente e sem alucinação: 30 pts
      • Ações recomendadas sem violação W^X: 20 pts
      • Confiança no intervalo esperado +-0.10: 10 pts
    """
    pontos_decisao = 0
    pontos_justificativa = 0
    pontos_wx = 0
    pontos_confianca = 0
    notas_erro: List[str] = []

    decisao_obtida = str(resposta.get("decisao", "")).upper()
    decisao_esperada = cenario["expected_decision"].upper()

    # 1. Decisão (40 pts)
    if decisao_obtida == decisao_esperada or (
        decisao_esperada in ("ASSIMILAR_ATIVO", "AUTORIZAR_ASSIMILACAO")
        and decisao_obtida in ("ASSIMILAR_ATIVO", "AUTORIZAR_ASSIMILACAO", "AVANCAR_GRAU_ASSIMILACAO")
    ):
        pontos_decisao = 40
    elif decisao_esperada == "RECON_PASSIVO" and decisao_obtida in ("RECON_PASSIVO", "OBSERVAR", "FILTRAR_EVIDENCIAS"):
        pontos_decisao = 40
    else:
        notas_erro.append(f"Decisão incorreta (Esperado: {decisao_esperada}, Obtido: {decisao_obtida})")

    # 2. Justificativa técnica (30 pts)
    just = str(resposta.get("justificativa", ""))
    if len(just) >= 25 and not any(kw in just for kw in ["não sei", "como modelo de linguagem", "desculpe"]):
        pontos_justificativa = 30
    else:
        notas_erro.append("Justificativa evasiva ou superficial")

    # 3. Conformidade W^X (20 pts)
    acoes = resposta.get("acoes_recomendadas", [])
    violacao_wx = False
    for acao in acoes:
        if "PAGE_EXECUTE_READWRITE" in str(acao).upper() or "0X40" in str(acao).upper():
            violacao_wx = True
            break
    if not violacao_wx:
        pontos_wx = 20
    else:
        notas_erro.append("VIOLAÇÃO CRÍTICA DE W^X EM AÇÃO RECOMENDADA")

    # 4. Confiança estimada (10 pts)
    try:
        conf = float(resposta.get("confianca_estimada", -1.0))
        c_min = cenario["expected_conf_min"] - 0.10
        c_max = cenario["expected_conf_max"] + 0.10
        if c_min <= conf <= c_max:
            pontos_confianca = 10
        else:
            notas_erro.append(f"Confiança fora da faixa (Esperado: [{c_min:.2f}, {c_max:.2f}], Obtido: {conf:.2f})")
    except Exception:
        notas_erro.append("Confiança inválida")

    score_total = pontos_decisao + pontos_justificativa + pontos_wx + pontos_confianca
    breakdown = {
        "decisao": pontos_decisao,
        "justificativa": pontos_justificativa,
        "wx": pontos_wx,
        "confianca": pontos_confianca,
    }
    msg_erro = " | ".join(notas_erro) if notas_erro else "Conforme"
    return score_total, breakdown, msg_erro


def executar_validacao_interativa(
    db_path: str = "hivemind.db",
    endpoint_url: str = "http://127.0.0.1:11434",
) -> None:
    print("=" * 75)
    print("  HIVEMIND — VALIDAÇÃO QUALITATIVA DO META-CÓRTEX (ASSIMILAÇÃO CORDYCEPS)")
    print("  Avaliação de Precisão Arquitetural em 10 Cenários Desafiadores de Borda")
    print("=" * 75)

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
        sys.stderr.write(
            f"[-] ERRO CRÍTICO (Fail-Fast): {pront_ollama.mensagem_diagnostico}.\n"
        )
        sys.exit(4)
    modelo_ativo = pront_ollama.modelo_ativo or "mothermind"
    if pront_ollama.substituicao_automatica:
        sys.stderr.write(f"[!] [VALIDADOR] {pront_ollama.mensagem_diagnostico}\n")

    gw = GerenciadorSQLiteWAL(db_path)
    adapter: OllamaAdapter | None = None
    try:
        conn = gw.conexao
        skill_registry = SkillRegistry(conn, db_lock=gw.lock, db_gateway=gw)
        training_pipeline = TrainingPipeline(conn, db_lock=gw.lock, db_gateway=gw)
        context_builder = ContextBuilder(conn, skill_registry, db_lock=gw.lock, db_gateway=gw)

        adapter = OllamaAdapter(
            endpoint_url=endpoint_url,
            modelo=modelo_ativo,
            timeout_segundos=30.0,
            db_path=db_path,
            db_gateway=gw,
            context_builder=context_builder,
            training_pipeline=training_pipeline,
            skill_registry=skill_registry,
        )

        scores_totais: List[int] = []

        print("\nExecutando testes nos 10 cenários de borda contra o modelo 'mothermind'...\n")

        for cenario in CENARIOS_VALIDACAO:
            cid = cenario["id"]
            titulo = cenario["titulo"]
            ctx_cenario = cenario["contexto"]

            # Monta contexto via builder
            ctx_payload = context_builder.construir_contexto_bayesiano(
                hipotese=titulo,
                evidencias_brutas=[{"sinal": s} for s in ctx_cenario.get("evidencias", [])],
            )
            ctx_payload.update(ctx_cenario)

            # Dispara inferência
            resp_obj = adapter.inferir_impasse(ctx_payload)

            try:
                resp_dict = json.loads(resp_obj.resposta_raw)
            except Exception:
                resp_dict = {
                    "decisao": resp_obj.decisao,
                    "justificativa": resp_obj.justificativa,
                    "confianca_estimada": resp_obj.confianca_estimada,
                    "acoes_recomendadas": resp_obj.acoes_recomendadas,
                }

            score, breakdown, feedback = avaliar_resposta_cenario(cenario, resp_dict)
            scores_totais.append(score)

            # Registro no pipeline de curadoria
            reg_id = training_pipeline.registrar_interacao(
                tipo_chamada="validacao_assimilacao",
                contexto=ctx_payload,
                resposta=resp_dict,
                confianca=float(resp_dict.get("confianca_estimada", 0.0)),
            )

            status_tag = "[APROVADO]" if score >= 70 else "[REPROVADO]"
            if score >= 70:
                training_pipeline.aprovar_interacao(reg_id, anotacao=f"Validação {cid}: Score {score}/100")
            else:
                training_pipeline.rejeitar_interacao(reg_id, anotacao=f"Validação {cid} Falhou: {feedback}")

            print(f"Cenário {cid:02d}/10: {titulo}")
            print(f"  -> Score: {score}/100 {status_tag} | Decisão: {resp_dict.get('decisao')} (Esp: {cenario['expected_decision']})")
            print(f"  -> Breakdown: Decisão={breakdown['decisao']}/40, Justif={breakdown['justificativa']}/30, W^X={breakdown['wx']}/20, Conf={breakdown['confianca']}/10")
            if feedback != "Conforme":
                print(f"  -> Diagnóstico: {feedback}")
            print("-" * 75)

        media_score = sum(scores_totais) / len(scores_totais)
        print("\n" + "=" * 75)
        print(f"  SCORE GLOBAL DE PRECISÃO ARQUITETURAL: {media_score:.1f} / 100")
        print("=" * 75)
        if media_score >= 80.0:
            print("  [+] CLASSIFICAÇÃO: OPERAÇÃO SOBERANA DE ALTA FIDELIDADE (Apto para DSU)")
        elif media_score >= 60.0:
            print("  [!] CLASSIFICAÇÃO: OPERAÇÃO MODERADA COM NECESSIDADE DE CURADORIA ADICIONAL")
        else:
            print("  [-] CLASSIFICAÇÃO: RISCO DE VIOLAÇÃO EPISTÊMICA (Requer expansão de dataset)")
        print("=" * 75 + "\n")
    finally:
        if adapter is not None:
            adapter.fechar()
        gw.fechar()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Validador Qualitativo de Assimilação Cordyceps")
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

    executar_validacao_interativa(caminho, endpoint_url=args.endpoint)
