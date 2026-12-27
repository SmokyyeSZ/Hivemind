"""
========================================================================================
HIVEMIND — NÍVEL 0: MOTHERMIND SOBERANA (ORQUESTRAÇÃO HMAS, CRAG, ARBITRAGEM & REFLEXION)
Arquivo: Core/mother_mind.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Implementa a mente soberana real (Nível 0) da arquitetura HMAS de aprendizado cumulativo,
substituindo o contêiner oco `_ContextoColoniaGerenciada` no Control Plane de Missões e
unificando a cognição sobre a `MemoriaColetiva` (Onda 1), `MotorEstudoBiblioteca` (CRAG)
e o `ConselhoTenentes` (Nível 1: Yuki, Nythral e Murphy):

Ciclo Cognitivo Fechado (CoALA + CRAG + Reflexion + ExpeL + Portão Voyager):
  1. Percepção: consolida estado do alvo, sinais ativos da Estigmergia e busca híbrida
     RRF (k=60) + Wilson Score + Recência em `hivemind_cortex.db`;
  2. Portão Epistêmico CRAG (Yan et al., 2024): diante de `INCORRECT` ou serviço OOD,
     aciona estudo sob demanda (`MotorEstudoBiblioteca`) antes de deliberar no escuro;
  3. Deliberação Hierárquica Adaptativa (Regra 15 — zero esteira fixa): seleciona
     `CONSELHO_COMPLETO` ou `DELIBERACAO_FOCALIZADA` conforme estado epistêmico e risco;
  4. Arbitragem Soberana sob 100% Constrained Decoding (JSON Schema) com montagem
     posicional anti-Lost-in-the-Middle (Liu et al., TACL 2024);
  5. Reflexion & Portão Voyager pós-ação: registra contraste ExpeL na memória episódica
     e promove habilidade para `memoria_skills_voyager(verificada_em_campo=True)`
     EXCLUSIVAMENTE mediante evidência verificada em execução real (4 filtros).

Conformidade:
- 100% Python stdlib, zero mocks, zero modificação no schema de 31 tabelas de `hivemind.db`;
- Single-Model padrão `qwen2.5-coder:3b` (`num_ctx=3072`, `think=False`), com suporte a
  `qwen3:4b` e `--dual-model` (`mothermind:latest` no Nível 0 + `3b` no Nível 1).
========================================================================================
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from Core.biblioteca_estudo import (
        MODELO_DUAL_SOBERANO_PADRAO,
        MODELO_ESTUDO_PADRAO,
        MotorEstudoBiblioteca,
        NUM_CTX_ESTUDO_PADRAO,
        resolver_modelo_estudo,
    )
    from Core.conselho_tenentes import (
        CAPACIDADE_SINTETIZADOR_VERIFICACAO,
        ConselhoTenentes,
        ErroConselhoLLMIndisponivel,
        ResultadoConselhoTenentes,
        TIMEOUT_CHAMADA_TENENTE_MIN_S,
        TIMEOUT_CONSELHO_COMPLETO_PADRAO_S,
        _PREFIXO_SYSTEM_HMAS_CANONICO,
        construir_contexto_compartilhado_ciclo,
        construir_system_prompt_hmas,
        normalizar_argumentos_plano_envelope,
    )
    from Core.deadline_context import DeadlineContext, TIMEOUT_MISSAO_CPU_PADRAO_S
    from Core.logger_operacional import (
        sanitizar_estrutura_operacional,
        sanitizar_texto_operacional,
    )
    from Core.memoria_coletiva import (
        EstadoCRAG,
        MemoriaColetiva,
        ResultadoConsultaMemoria,
        eh_sinal_estigmergia_meta_decisao,
        ordenar_anti_lost_in_the_middle,
    )
    from Core.ml_murphy_opsec import MotorMLOpsecMurphy
    from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
    from Core.ml_yuki_taticas import EstadoSituacionalAlvo, MotorMLTaticasYuki
    from Core.ollama_adapter import OllamaAdapter
    from Core.terminal_harness import TerminalToolHarness
    from Core.ttc_adaptativo import (
        AlocadorOrcamentoTTC,
        EstimadorDificuldadeTTC,
        MARGEM_MIN_REVISAO_CRITICA_BAIXA_S,
        MARGEM_MIN_REVISAO_S,
        TelemetriaTTC,
        VerificadorDeterministicoArbitragem,
        canonicalizar_hipotese_id,
        construir_estado_situacional_ciclo,
    )
except ImportError:
    from biblioteca_estudo import (  # type: ignore
        MODELO_DUAL_SOBERANO_PADRAO,
        MODELO_ESTUDO_PADRAO,
        MotorEstudoBiblioteca,
        NUM_CTX_ESTUDO_PADRAO,
        resolver_modelo_estudo,
    )
    from conselho_tenentes import (  # type: ignore
        CAPACIDADE_SINTETIZADOR_VERIFICACAO,
        ConselhoTenentes,
        ErroConselhoLLMIndisponivel,
        ResultadoConselhoTenentes,
        TIMEOUT_CHAMADA_TENENTE_MIN_S,
        TIMEOUT_CONSELHO_COMPLETO_PADRAO_S,
        _PREFIXO_SYSTEM_HMAS_CANONICO,
        construir_contexto_compartilhado_ciclo,
        construir_system_prompt_hmas,
        normalizar_argumentos_plano_envelope,
    )
    from deadline_context import DeadlineContext, TIMEOUT_MISSAO_CPU_PADRAO_S  # type: ignore
    from logger_operacional import (  # type: ignore
        sanitizar_estrutura_operacional,
        sanitizar_texto_operacional,
    )
    from memoria_coletiva import (  # type: ignore
        EstadoCRAG,
        MemoriaColetiva,
        ResultadoConsultaMemoria,
        eh_sinal_estigmergia_meta_decisao,
        ordenar_anti_lost_in_the_middle,
    )
    from ml_murphy_opsec import MotorMLOpsecMurphy  # type: ignore
    from ml_nythral_ferramentas import MotorMLFerramentasNythral  # type: ignore
    from ml_yuki_taticas import EstadoSituacionalAlvo, MotorMLTaticasYuki  # type: ignore
    from ollama_adapter import OllamaAdapter  # type: ignore
    from terminal_harness import TerminalToolHarness  # type: ignore
    from ttc_adaptativo import (  # type: ignore
        AlocadorOrcamentoTTC,
        EstimadorDificuldadeTTC,
        MARGEM_MIN_REVISAO_CRITICA_BAIXA_S,
        MARGEM_MIN_REVISAO_S,
        TelemetriaTTC,
        VerificadorDeterministicoArbitragem,
        canonicalizar_hipotese_id,
        construir_estado_situacional_ciclo,
    )

logger = logging.getLogger("Hivemind.MotherMindSoberana")

TIMEOUT_ARBITRAGEM_MOTHERMIND_PADRAO_S: float = 360.0
NUM_PREDICT_ARBITRAGEM_MOTHERMIND: int = 512
LIMIAR_WILSON_SKILL_VERIFICADA_FOCALIZADA: float = 0.65
MARGEM_MINIMA_PIVO_OODA_S: float = 35.0

_DELIM_EXT_INI: str = "<<<DADOS_AMBIENTE_NAO_CONFIAVEIS>>>"
_DELIM_EXT_FIM: str = "<<<FIM_DADOS_AMBIENTE_NAO_CONFIAVEIS>>>"

_SYSTEM_PROMPT_ARBITRAGEM_MOTHERMIND: str = construir_system_prompt_hmas("mothermind")

SCHEMA_ARBITRAGEM_MOTHERMIND: Dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "decisao",
        "acoes_aprovadas",
        "conflitos_arbitrados",
        "temas_estudo_crag",
        "requer_escalacao_envelope",
        "justificativa_escalacao",
        "racional",
    ],
    "properties": {
        "decisao": {
            "type": "string",
            "enum": [
                "EXECUTAR",
                "ESTUDAR_ANTES",
                "PIVOTAR",
                "ESCALAR_OPERADOR",
                "ENCERRAR_SATURADO",
            ],
        },
        "acoes_aprovadas": {
            "type": "array",
            "maxItems": 2,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "hipotese_id",
                    "ferramenta",
                    "argumentos",
                    "alvo",
                    "status_verificacao",
                    "perfil_opsec",
                    "delay_s",
                    "criterio_evidencia",
                ],
                "properties": {
                    "hipotese_id": {"type": "string", "minLength": 1, "maxLength": 24},
                    "ferramenta": {"type": "string", "minLength": 1, "maxLength": 48},
                    "argumentos": {
                        "type": "array",
                        "maxItems": 12,
                        "items": {"type": "string", "maxLength": 120},
                    },
                    "alvo": {"type": "string", "maxLength": 120},
                    "status_verificacao": {
                        "type": "string",
                        "enum": ["SKILL_VERIFICADA", "HIPOTESE_NAO_VERIFICADA"],
                    },
                    "perfil_opsec": {
                        "type": "string",
                        "enum": ["NORMAL", "CAUTELOSO", "FURTIVO", "FANTASMA"],
                    },
                    "delay_s": {"type": "number", "minimum": 0.0, "maximum": 30.0},
                    "criterio_evidencia": {"type": "string", "minLength": 4, "maxLength": 100},
                },
            },
        },
        "conflitos_arbitrados": {
            "type": "array",
            "maxItems": 3,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["tenentes", "divergencia", "resolucao"],
                "properties": {
                    "tenentes": {"type": "string", "maxLength": 64},
                    "divergencia": {"type": "string", "maxLength": 120},
                    "resolucao": {"type": "string", "maxLength": 120},
                },
            },
        },
        "temas_estudo_crag": {
            "type": "array",
            "maxItems": 2,
            "items": {"type": "string", "maxLength": 90},
        },
        "requer_escalacao_envelope": {"type": "boolean"},
        "justificativa_escalacao": {"type": "string", "maxLength": 180},
        "racional": {"type": "string", "minLength": 5, "maxLength": 220},
    },
}


def construir_schema_arbitragem_mothermind_dinamico(
    hipotese_ids_conselho: Sequence[str] = (),
    ferramentas_conselho: Sequence[str] = (),
) -> Dict[str, Any]:
    """
    Constrói JSON Schema dinâmico (JSONSchemaBench — Geng et al., 2025) para arbitragem
    da `MotherMindSoberana`, restringindo `acoes_aprovadas[].hipotese_id` (e `ferramenta`)
    estritamente aos IDs e ferramentas emitidos pelo Conselho no turno atual.
    """
    schema = copy.deepcopy(SCHEMA_ARBITRAGEM_MOTHERMIND)
    ids = list(dict.fromkeys(str(h).strip() for h in hipotese_ids_conselho if str(h).strip()))
    ferrs = list(dict.fromkeys(str(f).strip() for f in ferramentas_conselho if str(f).strip()))
    props_item = schema["properties"]["acoes_aprovadas"]["items"]["properties"]
    if ids:
        props_item["hipotese_id"] = {"type": "string", "enum": ids}
        schema["properties"]["acoes_aprovadas"]["maxItems"] = min(4, len(ids))
        if ferrs:
            props_item["ferramenta"] = {"type": "string", "enum": ferrs}
    else:
        schema["properties"]["acoes_aprovadas"]["maxItems"] = 0
    return schema


def ler_rss_processo_mb() -> Optional[float]:
    """Lê RSS real do processo em MiB via `/proc/self/status` (Linux stdlib, 0 deps)."""
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as fh:
            for linha in fh:
                if linha.startswith("VmRSS:"):
                    partes = linha.split()
                    if len(partes) >= 2 and partes[1].isdigit():
                        return round(int(partes[1]) / 1024.0, 2)
    except OSError as exc:
        logger.debug("[MOTHERMIND] Leitura de VmRSS indisponível: %s", exc)
    return None


class MontadorContextoHierarquico:
    """
    Construtor de contexto posicional anti-Lost-in-the-Middle (Liu et al., TACL 2024):
      1. PRIMAZIA (Topo): objetivo, escopo/Envelope e restrições invioláveis;
      2. MEIO-SUPERIOR: evidências da Memória Coletiva reordenadas em U (`[r1, r3, r4, r2]`)
         com selo explícito `[SKILL_VERIFICADA]` vs. `[HIPOTESE_NAO_VERIFICADA]`;
      3. MEIO-INFERIOR: contrastes ExpeL, memória negativa e pareceres do Conselho;
      4. RECÊNCIA (Base): evidências mais recentes, Estigmergia e pedido de arbitragem.
    """

    @staticmethod
    def montar_prompt_arbitragem(
        *,
        objetivo: str,
        alvo: str,
        portas: Sequence[int],
        postura: str,
        envelope_resumo: Mapping[str, Any],
        consulta_memoria: Optional[ResultadoConsultaMemoria],
        res_conselho: ResultadoConselhoTenentes,
        evidencias_atuais: Mapping[str, Any],
        memoria_negativa: Sequence[str],
        sinais_estigmergia: Sequence[Mapping[str, Any]],
        estudo_acionado: Optional[Mapping[str, Any]] = None,
        contexto_compartilhado_no_system: bool = False,
        system_prompt_len: Optional[int] = None,
    ) -> str:
        portas_ord = sorted(int(p) for p in portas if not isinstance(p, bool))
        # 1. Primazia estática (topo — alta atenção + KV-Cache prefix reuse entre turnos da mesma missão)
        if contexto_compartilhado_no_system:
            # Objetivo, Envelope, CRAG e CoALA já vivem no Nível 2 compartilhado do system_prompt;
            # mantém as 4 zonas posicionais anti-Lost-in-the-Middle sem duplicar conteúdo.
            bloco_primazia = (
                "[1. PRIMAZIA — MISSAO_ARBITRAGEM]\n"
                f"Alvo: {sanitizar_texto_operacional(alvo) or '-'} | Portas: {portas_ord} | Postura: {postura}"
            )
            crag_res = "N/A"
            if consulta_memoria is not None:
                av_c = consulta_memoria.avaliacao_crag
                crag_res = f"{av_c.estado.value}(conf={av_c.confianca:.2f})"
            est_res = (
                f" | EstudoCRAG={estudo_acionado.get('estado_crag')}:{estudo_acionado.get('total_itens', 0)}"
                if estudo_acionado
                else ""
            )
            bloco_memoria = (
                "[2. MEMORIA COALA (REF SYSTEM)]\n"
                f"CRAG={crag_res}{est_res} (detalhes no contexto compartilhado do system_prompt)"
            )
        else:
            env_s = json.dumps(
                sanitizar_estrutura_operacional(dict(envelope_resumo)),
                ensure_ascii=False,
                sort_keys=True,
            )[:220]
            bloco_primazia = (
                "[1. PRIMAZIA — OBJETIVO & ENVELOPE]\n"
                f"Objetivo: {sanitizar_texto_operacional(objetivo)[:180]}\n"
                f"Alvo: {sanitizar_texto_operacional(alvo) or '-'} | Portas: {portas_ord} | Postura: {postura} | Envelope: {env_s}"
            )

            # 2. Meio-Superior: memória reordenada em U (Liu et al., 2024, ~480 chars)
            linhas_mem: List[str] = []
            crag_txt = "N/A"
            if consulta_memoria is not None:
                av_c = consulta_memoria.avaliacao_crag
                crag_txt = f"estado={av_c.estado.value} conf={av_c.confianca:.2f} cob={av_c.cobertura_max:.2f} acao={av_c.acao_recomendada}"
                for hit in ordenar_anti_lost_in_the_middle(consulta_memoria.resultados, max_itens=3):
                    ver_tag = (
                        "SKILL_VERIFICADA"
                        if (
                            hit.camada == "skills"
                            and isinstance(hit.metadados, Mapping)
                            and hit.metadados.get("verificada_em_campo")
                        )
                        else "HIPOTESE_NAO_VERIFICADA"
                    )
                    linhas_mem.append(
                        f"- [{ver_tag}|{hit.camada}|w={hit.wilson_lower_bound:.2f}] "
                        f"{hit.titulo[:60]}: {hit.conteudo[:100]}"
                    )
            bloco_memoria = (
                "[2. MEMORIA COALA (ANTI-LOST-IN-THE-MIDDLE)]\n"
                f"CRAG: {crag_txt}\n"
                + ("\n".join(linhas_mem) if linhas_mem else "(nenhum item)")
            )
            if estudo_acionado:
                bloco_memoria += (
                    f"\nEstudo CRAG: pos={estudo_acionado.get('estado_crag')} itens={estudo_acionado.get('total_itens', 0)}"
                )

        # 3. Meio-Inferior: pareceres fundidos por hipotese_id (alta densidade, sem duplicar JSONs, ~920 chars)
        hips_yuki = {
            str(h.get("id") or f"h{i}"): h
            for i, h in enumerate(
                (res_conselho.parecer_yuki.hipoteses_priorizadas[:3] if res_conselho.parecer_yuki else ()),
                start=1,
            )
        }
        planos_ny = {
            str(p.get("hipotese_id") or f"h{i}"): p
            for i, p in enumerate(
                (res_conselho.parecer_nythral.planos_execucao[:3] if res_conselho.parecer_nythral else ()),
                start=1,
            )
        }
        avals_mp = {
            str(a.get("hipotese_id") or f"h{i}"): a
            for i, a in enumerate(
                (res_conselho.parecer_murphy.avaliacoes[:3] if res_conselho.parecer_murphy else ()),
                start=1,
            )
        }
        ids_ord: List[str] = []
        for dic_ref in (hips_yuki, planos_ny, avals_mp):
            for k in dic_ref:
                if k not in ids_ord:
                    ids_ord.append(k)

        linhas_cons: List[str] = [
            f"Modo={res_conselho.modo_deliberacao} Tenentes={list(res_conselho.tenentes_consultados)}"
        ]
        for hid in ids_ord[:3]:
            partes_h: List[str] = [f"{hid}:"]
            if hid in hips_yuki:
                hy = hips_yuki[hid]
                partes_h.append(
                    f"Yuki({hy.get('ganho_epistemico_esperado', '?')}):{str(hy.get('descricao', ''))[:85]}"
                )
            if hid in planos_ny:
                pn = planos_ny[hid]
                args_s = " ".join(str(x) for x in (pn.get("argumentos_estruturados") or ())[:6])[:65]
                st_v = "VERIF" if pn.get("status_verificacao") == "SKILL_VERIFICADA" else "NAO_VERIF"
                f_unk = pn.get("flags_nao_confirmadas_registry") or []
                unk_s = f" unk={f_unk[:2]}" if f_unk else ""
                partes_h.append(f"Nythral:{pn.get('ferramenta', '?')} {args_s} [{st_v}{unk_s}]")
            if hid in avals_mp:
                am = avals_mp[hid]
                pol_p = am.get("policy_permitido")
                pol_tag = "ALLOW" if pol_p is True else ("DENY" if pol_p is False else "N/A")
                op_tag = "OK" if am.get("aprovado_opsec") else "VETO"
                aj = am.get("ajustes_cadencia") or {}
                partes_h.append(
                    f"Murphy:policy={pol_tag} opsec={op_tag} risco={am.get('nivel_risco', '?')} "
                    f"perfil={am.get('perfil_sugerido', '?')} d={aj.get('delay_s', 0)}s "
                    f"({str(am.get('motivo_opsec', ''))[:65]})"
                )
            linhas_cons.append(" | ".join(partes_h))

        if res_conselho.parecer_yuki and res_conselho.parecer_yuki.lacunas_estudo:
            lacs_s = [str(l.get("tema", ""))[:50] for l in res_conselho.parecer_yuki.lacunas_estudo[:2]]
            linhas_cons.append(f"Lacunas Yuki: {lacs_s}")
        if res_conselho.parecer_nythral and res_conselho.parecer_nythral.lacunas_sintaxe:
            linhas_cons.append(f"Lacunas sintaxe: {list(res_conselho.parecer_nythral.lacunas_sintaxe[:2])}")
        if res_conselho.parecer_murphy and res_conselho.parecer_murphy.alerta_global:
            linhas_cons.append(f"Alerta Murphy: {res_conselho.parecer_murphy.alerta_global[:110]}")
        if memoria_negativa:
            linhas_cons.append(f"MemNeg: {list(memoria_negativa)[-4:]}")

        bloco_conselho = (
            "[3. PARECERES DO CONSELHO DOS TENENTES & MEMORIA NEGATIVA]\n"
            + "\n".join(linhas_cons)[:1050]
        )

        # 4. Recência (base — alta atenção): evidências recentes (priorizando amostras textuais sanitizadas), estigmergia e decisão
        ev_san = sanitizar_estrutura_operacional(dict(evidencias_atuais or {}))
        if ev_san:
            ev_priorizado: Dict[str, Any] = {}
            for ch_p in (
                "rotas_web_por_alvo",
                "amostras_rotas_web_por_alvo",
                "total_provas_confirmadas",
                "grafo_estados",
            ):
                if ch_p in ev_san and ev_san[ch_p]:
                    ev_priorizado[ch_p] = ev_san[ch_p]
            ev_fonte = ev_priorizado if ev_priorizado else ev_san
            ev_str = json.dumps(ev_fonte, ensure_ascii=False, separators=(",", ":"))[:460]
        else:
            ev_str = "{} (inicio de coleta em campo — zero evidencias coletadas ainda; se CRAG=CORRECT e Murphy=ALLOW/OK, executar recon inicial)"
        estig_compact = [
            f"{s.get('categoria', '?')}:{str(s.get('chave', ''))[:32]}({round(float(s.get('intensidade_efetiva', s.get('intensidade_base', 1.0)) or 1.0), 2)})"
            for s in list(sinais_estigmergia)
            if not eh_sinal_estigmergia_meta_decisao(str(s.get("categoria", "")), str(s.get("chave", "")))
        ][:4]
        bloco_recencia = (
            "[4. RECENCIA — EVIDENCIAS, ESTIGMERGIA & DECISAO]\n"
            f"{_DELIM_EXT_INI}\n"
            f"Evidencias: {ev_str}\n"
            f"Estigmergia: {estig_compact}\n"
            f"{_DELIM_EXT_FIM}\n"
            "Arbitre emitindo DecisaoArbitragemMotherMind em JSON compacto (1 linha)."
        )

        blocos_atuais = [bloco_primazia, bloco_memoria, bloco_conselho, bloco_recencia]
        prompt_final = "\n\n".join(blocos_atuais)
        # Garantia estrutural de orçamento <= 3000 chars somado ao system prompt efetivo
        sys_len_eff = (
            int(system_prompt_len)
            if system_prompt_len is not None
            else len(_SYSTEM_PROMPT_ARBITRAGEM_MOTHERMIND)
        )
        teto_user = max(360, 3000 - sys_len_eff)
        if len(prompt_final) > teto_user:
            excesso = len(prompt_final) - teto_user
            novo_lim_cons = max(140, len(bloco_conselho) - excesso - 12)
            bloco_conselho = bloco_conselho[:novo_lim_cons].rstrip()
            prompt_final = "\n\n".join((bloco_primazia, bloco_memoria, bloco_conselho, bloco_recencia))
        if len(prompt_final) > teto_user:
            bloco_recencia_min = (
                "[4. RECENCIA — EVIDENCIAS & DECISAO]\n"
                f"{_DELIM_EXT_INI}\n"
                f"Evidencias: {ev_str[:120]}\n"
                f"Estigmergia: {estig_compact[:2]}\n"
                f"{_DELIM_EXT_FIM}\n"
                "Arbitre em JSON compacto (1 linha)."
            )
            prompt_final = "\n\n".join((bloco_primazia, bloco_memoria, bloco_conselho, bloco_recencia_min))
            if len(prompt_final) > teto_user:
                excesso_fin = len(prompt_final) - teto_user
                bloco_conselho = bloco_conselho[: max(80, len(bloco_conselho) - excesso_fin - 4)].rstrip()
                prompt_final = "\n\n".join((bloco_primazia, bloco_memoria, bloco_conselho, bloco_recencia_min))
        return prompt_final


@dataclass(frozen=True)
class DecisaoMotherMind:
    """Resultado completo e auditável de um ciclo cognitivo Nível 0 -> Nível 1."""

    decisao: str
    acoes_aprovadas: Tuple[Dict[str, Any], ...]
    conflitos_arbitrados: Tuple[Dict[str, Any], ...]
    temas_estudo_crag: Tuple[str, ...]
    requer_escalacao_envelope: bool
    justificativa_escalacao: str
    racional: str
    avaliacao_crag: Dict[str, Any]
    estudo_sob_demanda: Optional[Dict[str, Any]]
    conselho: ResultadoConselhoTenentes
    modelo_mothermind: str
    constrained_decoding_schema: bool
    latencia_arbitragem_ms: float
    latencia_total_ms: float
    tokens_totais: int
    rss_mb: Optional[float]
    prompt_chars_arbitragem: int
    load_ms_arbitragem: float = 0.0
    prompt_eval_ms_arbitragem: float = 0.0
    eval_ms_arbitragem: float = 0.0
    prompt_tokens_arbitragem: int = 0
    cached_tokens_arbitragem: int = 0
    eval_tokens_arbitragem: int = 0
    tokens_por_segundo_arbitragem: float = 0.0
    reflexion_conservadorismo_acionado: bool = False
    telemetria_ttc: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        cons_d = self.conselho.to_dict()
        load_tot = round(float(cons_d.get("load_total_ms", 0.0)) + float(self.load_ms_arbitragem), 2)
        prefill_tot = round(float(cons_d.get("prompt_eval_total_ms", 0.0)) + float(self.prompt_eval_ms_arbitragem), 2)
        eval_tot = round(float(cons_d.get("eval_total_ms", 0.0)) + float(self.eval_ms_arbitragem), 2)
        ptok_tot = int(cons_d.get("prompt_tokens_totais", 0)) + int(self.prompt_tokens_arbitragem)
        etok_tot = int(cons_d.get("eval_tokens_totais", 0)) + int(self.eval_tokens_arbitragem)
        tok_s_med = round(etok_tot / (eval_tot / 1000.0), 2) if eval_tot > 0.0 else 0.0
        return {
            "nivel": 0,
            "decisao": self.decisao,
            "acoes_aprovadas": [dict(a) for a in self.acoes_aprovadas],
            "conflitos_arbitrados": [dict(c) for c in self.conflitos_arbitrados],
            "temas_estudo_crag": list(self.temas_estudo_crag),
            "requer_escalacao_envelope": bool(self.requer_escalacao_envelope),
            "justificativa_escalacao": self.justificativa_escalacao,
            "racional": self.racional,
            "avaliacao_crag": dict(self.avaliacao_crag),
            "estudo_sob_demanda": dict(self.estudo_sob_demanda) if self.estudo_sob_demanda is not None else None,
            "conselho": cons_d,
            "modelo_mothermind": self.modelo_mothermind,
            "constrained_decoding_schema": bool(self.constrained_decoding_schema),
            "latencia_arbitragem_ms": round(float(self.latencia_arbitragem_ms), 2),
            "load_ms_arbitragem": round(float(self.load_ms_arbitragem), 2),
            "prompt_eval_ms_arbitragem": round(float(self.prompt_eval_ms_arbitragem), 2),
            "eval_ms_arbitragem": round(float(self.eval_ms_arbitragem), 2),
            "prompt_tokens_arbitragem": int(self.prompt_tokens_arbitragem),
            "cached_tokens_arbitragem": int(self.cached_tokens_arbitragem),
            "eval_tokens_arbitragem": int(self.eval_tokens_arbitragem),
            "tokens_por_segundo_arbitragem": round(float(self.tokens_por_segundo_arbitragem), 2),
            "reflexion_conservadorismo_acionado": bool(self.reflexion_conservadorismo_acionado),
            "telemetria_ttc": dict(self.telemetria_ttc) if self.telemetria_ttc is not None else None,
            "latencia_total_ms": round(float(self.latencia_total_ms), 2),
            "load_total_ms": load_tot,
            "prompt_eval_total_ms": prefill_tot,
            "eval_total_ms": eval_tot,
            "prompt_tokens_totais": ptok_tot,
            "eval_tokens_totais": etok_tot,
            "tokens_por_segundo_medio": tok_s_med,
            "tokens_totais": int(self.tokens_totais),
            "rss_mb": self.rss_mb,
            "prompt_chars_arbitragem": int(self.prompt_chars_arbitragem),
        }


class MotherMindSoberana:
    """
    Nível 0 unificado da HIVEMIND (Onda 2):
    - Substitui `_ContextoColoniaGerenciada` no Control Plane de Missões (expondo
      `db_gateway`, `db_path`, `policy_engine`, `terminal_harness`, `_state_lock`,
      `telemetria_stream` e `llm_adapter`);
    - Governa o ciclo adaptativo Percepção -> CRAG -> Estudo -> Conselho dos 3 Tenentes
      -> Arbitragem -> Reflexion/ExpeL/Voyager Gate;
    - Single-Model padrão em `qwen2.5-coder:3b` (`num_ctx=3072`, `think=False`),
      com modo opcional `--dual-model` (`mothermind:latest` no Nível 0 + `3b` no Nível 1).
    """

    def __init__(
        self,
        *,
        db_gateway: Any,
        policy_engine: Optional[Any] = None,
        memoria_coletiva: Optional[MemoriaColetiva] = None,
        cortex_db_path: Optional[str | Path] = None,
        biblioteca_estudo: Optional[MotorEstudoBiblioteca] = None,
        terminal_harness: Optional[TerminalToolHarness] = None,
        ml_yuki: Optional[MotorMLTaticasYuki] = None,
        ml_nythral: Optional[MotorMLFerramentasNythral] = None,
        ml_murphy: Optional[MotorMLOpsecMurphy] = None,
        ollama_adapter: Optional[OllamaAdapter] = None,
        ollama_endpoint: str = "http://127.0.0.1:11434",
        modelo: Optional[str] = None,
        dual_model: bool = False,
        num_ctx: int = NUM_CTX_ESTUDO_PADRAO,
        timeout_padrao_s: float = TIMEOUT_ARBITRAGEM_MOTHERMIND_PADRAO_S,
        telemetria_stream: Optional[Any] = None,
        vigilia_estado_path: Optional[str | Path] = None,
    ) -> None:
        self.db_gateway = db_gateway
        self.db_path = getattr(db_gateway, "db_path", ":memory:")
        self.policy_engine = policy_engine
        self._state_lock = threading.RLock()
        self.telemetria_stream = telemetria_stream
        self.vigilia_estado_path = Path(vigilia_estado_path) if vigilia_estado_path is not None else None
        self.terminal_harness = terminal_harness or TerminalToolHarness(
            db_gateway=db_gateway,
            policy_engine=policy_engine,
        )

        self._owns_memoria = memoria_coletiva is None
        self.memoria_coletiva: MemoriaColetiva = (
            memoria_coletiva if memoria_coletiva is not None else MemoriaColetiva(cortex_db_path)
        )
        self.biblioteca_estudo: MotorEstudoBiblioteca = (
            biblioteca_estudo if biblioteca_estudo is not None else MotorEstudoBiblioteca(self.memoria_coletiva)
        )

        self.ml_yuki = ml_yuki if ml_yuki is not None else MotorMLTaticasYuki(db_gateway=db_gateway)
        self.ml_nythral = ml_nythral if ml_nythral is not None else MotorMLFerramentasNythral(db_gateway=db_gateway)
        self.ml_murphy = ml_murphy if ml_murphy is not None else MotorMLOpsecMurphy(db_gateway=db_gateway)

        dual_env = str(os.environ.get("HIVEMIND_DUAL_MODEL", "") or "").strip().lower() in ("1", "true", "sim", "yes")
        self.dual_model = bool(dual_model or dual_env)
        if self.dual_model:
            self.modelo_mothermind = (
                str(modelo).strip()
                if (modelo and str(modelo).strip().lower() not in ("", "auto"))
                else MODELO_DUAL_SOBERANO_PADRAO
            )
            self.modelo_tenentes = MODELO_ESTUDO_PADRAO
            self.num_ctx_mothermind = max(int(num_ctx), 4096)
            self.num_ctx_tenentes = min(int(num_ctx), 3072)
        else:
            mod_single = resolver_modelo_estudo(modelo, dual_model=False)
            self.modelo_mothermind = mod_single
            self.modelo_tenentes = mod_single
            self.num_ctx_mothermind = max(1024, int(num_ctx))
            self.num_ctx_tenentes = max(1024, int(num_ctx))

        self.timeout_padrao_s = max(TIMEOUT_CHAMADA_TENENTE_MIN_S, float(timeout_padrao_s))
        self._owns_adapter = ollama_adapter is None
        self.ollama_adapter: OllamaAdapter = (
            ollama_adapter
            if ollama_adapter is not None
            else OllamaAdapter(
                endpoint_url=ollama_endpoint,
                modelo=self.modelo_mothermind,
                timeout_segundos=self.timeout_padrao_s,
                db_gateway=db_gateway,
                num_ctx=self.num_ctx_mothermind,
                keep_alive="15m",
                desativar_thinking=True,
            )
        )
        # Compatibilidade direta com interface esperada por OrquestradorColoniaViva
        self.llm_adapter = self.ollama_adapter

        self.conselho = ConselhoTenentes(
            ollama_adapter=self.ollama_adapter,
            ml_yuki=self.ml_yuki,
            ml_nythral=self.ml_nythral,
            ml_murphy=self.ml_murphy,
            policy_engine=self.policy_engine,
            memoria_coletiva=self.memoria_coletiva,
            terminal_harness=self.terminal_harness,
            db_legado_gateway=self.db_gateway,
            modelo_tenentes=self.modelo_tenentes,
            num_ctx=self.num_ctx_tenentes,
        )

    def fechar(self) -> None:
        if self._owns_memoria and self.memoria_coletiva is not None:
            self.memoria_coletiva.fechar()
        if self._owns_adapter and self.ollama_adapter is not None and hasattr(self.ollama_adapter, "fechar"):
            try:
                self.ollama_adapter.fechar()
            except Exception as exc:
                logger.debug("[MOTHERMIND] Fechamento de OllamaAdapter ignorado: %s", exc)

    def __enter__(self) -> "MotherMindSoberana":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.fechar()

    def _decidir_tenentes_adaptativos(
        self,
        *,
        consulta_mem: ResultadoConsultaMemoria,
        servicos_ood: Sequence[str],
        sinais_opsec: Mapping[str, Any],
        memoria_negativa: Sequence[str],
        forcar_completo: bool,
    ) -> Tuple[str, ...]:
        """
        Política adaptativa de deliberação (Regra 15 — zero esteira fixa):
          - `CONSELHO_COMPLETO` quando há novidade/OOD, CRAG != CORRECT, sinais OPSEC/falha,
            `forcar_completo=True` ou ausência de `SkillVoyager` verificada com Wilson >= 0.65;
          - `DELIBERACAO_FOCALIZADA` somente quando `CRAG == CORRECT` e já existe skill
            verificada confiável sem alertas de campo (reduzindo chamadas redundantes sem
            reduzir profundidade em cenários novos/ambíguos).
        """
        if forcar_completo:
            return ("yuki", "nythral", "murphy")
        if consulta_mem.avaliacao_crag.estado != EstadoCRAG.CORRECT:
            return ("yuki", "nythral", "murphy")
        if servicos_ood:
            return ("yuki", "nythral", "murphy")
        if (
            bool(sinais_opsec.get("waf_detectado"))
            or int(sinais_opsec.get("http_429", 0) or 0) > 0
            or int(sinais_opsec.get("http_403", 0) or 0) >= 2
            or float(sinais_opsec.get("paranoia", 0.0) or 0.0) >= 0.35
        ):
            return ("yuki", "nythral", "murphy")
        if len(memoria_negativa) >= 2:
            return ("yuki", "nythral", "murphy")

        tem_skill_forte = any(
            h.camada == "skills"
            and isinstance(h.metadados, Mapping)
            and bool(h.metadados.get("verificada_em_campo"))
            and float(h.wilson_lower_bound) >= LIMIAR_WILSON_SKILL_VERIFICADA_FOCALIZADA
            for h in consulta_mem.resultados[:3]
        )
        if tem_skill_forte:
            return ("nythral", "murphy")
        return ("yuki", "nythral", "murphy")

    def deliberar_objetivo(
        self,
        objetivo: str,
        *,
        alvo: str = "",
        portas: Sequence[int] = (),
        postura: str = "RED",
        servicos_observados: Sequence[str] = (),
        evidencias_atuais: Optional[Mapping[str, Any]] = None,
        memoria_negativa: Sequence[str] = (),
        sinais_opsec_campo: Optional[Mapping[str, Any]] = None,
        envelope_mandato: Optional[Mapping[str, Any]] = None,
        permitir_estudo_crag: bool = True,
        destilar_estudo_llm: bool = False,
        forcar_conselho_completo: bool = False,
        habilitar_sintetizador_verificacao: bool = False,
        modo_ttc: str = "adaptativo",
        timeout_total_s: Optional[float] = None,
        deadline: Optional[DeadlineContext] = None,
    ) -> DecisaoMotherMind:
        """
        Executa o ciclo cognitivo completo Nível 0 -> Nível 1:
          Percepção -> Portão CRAG (+ Estudo Sob Demanda) -> Conselho dos 3 Tenentes
          -> Arbitragem Soberana sob Constrained Decoding -> Reflexion Unificado -> Estigmergia.
        """
        t0 = time.monotonic()
        if deadline is not None:
            ctx_dl = (
                deadline.sub_deadline(max_timeout_s=float(timeout_total_s), origem="mothermind_deliberacao")
                if timeout_total_s is not None
                else deadline
            )
            prazo = ctx_dl.expires_at
        else:
            orc_total = max(
                TIMEOUT_CHAMADA_TENENTE_MIN_S,
                float(timeout_total_s if timeout_total_s is not None else self.timeout_padrao_s),
            )
            ctx_dl = DeadlineContext.criar(orc_total, origem="mothermind_deliberacao")
            prazo = ctx_dl.expires_at

        if ctx_dl.encerrado():
            mot_enc = "ABORTADO_PELO_OPERADOR" if ctx_dl.cancelado() else f"Deadline expirado ({ctx_dl.origem})"
            raise ErroConselhoLLMIndisponivel(f"MotherMind interrompida antes da percepção: {mot_enc}")

        # 1. Percepção: sincroniza sinais passivos da SentinelaVigilia -> consulta híbrida CoALA + Estigmergia ambiental
        if hasattr(self.memoria_coletiva, "sincronizar_estigmergia_vigilia"):
            try:
                self.memoria_coletiva.sincronizar_estigmergia_vigilia(
                    estado_path=self.vigilia_estado_path
                )
            except Exception as exc_sv:
                logger.debug("[MOTHERMIND] Sincronização passiva da Vigília ignorada: %s", exc_sv)
        consulta_txt = f"{objetivo} {' '.join(str(s) for s in servicos_observados)}".strip()
        consulta_mem = self.memoria_coletiva.buscar_hibrido(consulta_txt, limite=8)
        sinais_estig = [
            s.to_dict()
            for s in self.memoria_coletiva.ler_sinais_estigmergia(limite=8, incluir_meta_decisoes=False)
        ]

        servicos_classicos = frozenset({"http", "https", "ssh", "tcp", "tls", "ssl", "web"})
        servicos_ood = [
            str(s).strip().lower()
            for s in servicos_observados
            if str(s).strip() and not any(k in str(s).lower() for k in servicos_classicos)
        ]

        # 2. Portão Epistêmico CRAG -> Estudo Sob Demanda antes de deliberar no escuro
        estudo_info: Optional[Dict[str, Any]] = None
        if permitir_estudo_crag and (
            consulta_mem.avaliacao_crag.estado == EstadoCRAG.INCORRECT or bool(servicos_ood)
        ):
            tema_est = " ".join(servicos_ood) if servicos_ood else objetivo
            rest_est = max(1.0, ctx_dl.restante_s(respeitar_cancelamento=False))
            sub_dl_est = ctx_dl.sub_deadline(
                max_timeout_s=max(1.0, rest_est * 0.35),
                origem="mothermind:estudo_crag",
            )
            res_est = self.biblioteca_estudo.estudar_tema(
                tema_est,
                destilar_llm=bool(destilar_estudo_llm),
                ollama_endpoint=self.ollama_adapter.endpoint_url,
                modelo=self.modelo_tenentes,
                dual_model=self.dual_model,
                timeout_llm_s=max(1.0, sub_dl_est.restante_s(respeitar_cancelamento=False)),
                llm_gateway=self.ollama_adapter,
                deadline=sub_dl_est,
            )
            estudo_info = {
                "tema": tema_est,
                "estado_crag": (res_est.get("avaliacao_crag") or {}).get("estado", "INCORRECT"),
                "total_itens": len(res_est.get("resultados") or ()),
                "card_destilado": bool(res_est.get("card_salvo")),
            }
            consulta_mem = self.memoria_coletiva.buscar_hibrido(consulta_txt, limite=8)

        # 3. Construção única do Contexto Confiável Compartilhado do Ciclo (KV-Cache 2 Níveis)
        # Reaproveitado byte-a-byte entre Yuki -> Nythral -> Murphy -> MotherMind (ZERO dados crus do alvo).
        envelope_res = dict(
            envelope_mandato
            or {"alvos": [alvo] if alvo else [], "portas": list(portas), "postura": postura}
        )
        ctx_compartilhado = construir_contexto_compartilhado_ciclo(
            objetivo=objetivo,
            alvo=alvo,
            portas=portas,
            postura=postura,
            envelope_resumo=envelope_res,
            consulta_memoria=consulta_mem,
            estudo_acionado=estudo_info,
            max_chars=420,
        )

        # 4. Deliberação Hierárquica Adaptativa com TTC (Snell et al., ICLR 2025)
        sinais_op = dict(sinais_opsec_campo or {})
        modo_ttc_norm = str(modo_ttc or "adaptativo").strip().lower()
        if modo_ttc_norm not in ("adaptativo", "legado_conselho"):
            modo_ttc_norm = "adaptativo"

        castas_env_lista = [
            str(c).strip().upper()
            for c in (envelope_res.get("castas_autorizadas") or ())
            if str(c).strip()
        ]
        est_sit_ciclo = construir_estado_situacional_ciclo(
            alvo=alvo,
            portas=portas,
            postura=postura,
            servicos_observados=servicos_observados,
            evidencias_atuais=evidencias_atuais,
            sinais_opsec=sinais_op,
        )
        estimativa_ttc = EstimadorDificuldadeTTC.estimar(
            objetivo=objetivo,
            alvo=alvo,
            portas=portas,
            postura=postura,
            servicos_observados=servicos_observados,
            servicos_ood=servicos_ood,
            evidencias_atuais=evidencias_atuais,
            memoria_negativa=memoria_negativa,
            sinais_opsec=sinais_op,
            consulta_mem=consulta_mem,
            ml_yuki=self.ml_yuki,
            ml_nythral=self.ml_nythral,
            ml_murphy=self.ml_murphy,
            estado_situacional=est_sit_ciclo,
            forcar_conselho_completo=forcar_conselho_completo,
        )
        tp_cpu = (
            self.ollama_adapter.obter_estimativa_throughput_cpu()
            if callable(getattr(self.ollama_adapter, "obter_estimativa_throughput_cpu", None))
            else {"tok_s_ema": 0.0, "prefill_ms_ema": 0.0, "amostras": 0.0}
        )
        orc_conselho = max(0.5, ctx_dl.restante_s(respeitar_cancelamento=False))
        plano_ttc = AlocadorOrcamentoTTC.alocar(
            estimativa_ttc,
            restante_s=orc_conselho,
            throughput_cpu=tp_cpu,
            forcar_conselho_completo=forcar_conselho_completo,
            tem_skill_forte=bool(estimativa_ttc.detalhes_sinais.get("tem_skill_forte")),
            permitir_rebaixamento_cpu=(modo_ttc_norm == "adaptativo"),
        )

        chamadas_llm_conselho = 0
        if modo_ttc_norm == "adaptativo" and not plano_ttc.usar_tenentes_llm:
            res_conselho = self.conselho.deliberar_deterministico_ml(
                objetivo=objetivo,
                alvo=alvo,
                portas=portas,
                postura=postura,
                servicos_observados=servicos_observados,
                evidencias_atuais=evidencias_atuais,
                sinais_opsec_campo=sinais_op,
                estado_situacional=est_sit_ciclo,
                habilitar_sintetizador_verificacao=bool(habilitar_sintetizador_verificacao),
                castas_autorizadas=castas_env_lista,
            )
            chamadas_llm_conselho = 0
        else:
            tenentes_sel = (
                plano_ttc.tenentes_llm
                if (modo_ttc_norm == "adaptativo" and plano_ttc.tenentes_llm)
                else self._decidir_tenentes_adaptativos(
                    consulta_mem=consulta_mem,
                    servicos_ood=servicos_ood,
                    sinais_opsec=sinais_op,
                    memoria_negativa=memoria_negativa,
                    forcar_completo=forcar_conselho_completo,
                )
            )
            res_conselho = self.conselho.deliberar(
                objetivo=objetivo,
                alvo=alvo,
                portas=portas,
                postura=postura,
                servicos_observados=servicos_observados,
                evidencias_atuais=evidencias_atuais,
                memoria_negativa=memoria_negativa,
                sinais_opsec_campo=sinais_op,
                estado_situacional=est_sit_ciclo,
                tenentes_ativos=tenentes_sel,
                contexto_compartilhado_ciclo=ctx_compartilhado,
                habilitar_sintetizador_verificacao=bool(habilitar_sintetizador_verificacao),
                timeout_total_s=orc_conselho,
                prazo_global_monotonic=prazo,
                etapas_pos_conselho=1,
                deadline=ctx_dl,
            )
            chamadas_llm_conselho = len(res_conselho.tenentes_consultados)

        # 5. Arbitragem Soberana (Nível 0 — Anti-Lost-in-the-Middle + Constrained Decoding Dinâmico + KV-Cache)
        ids_conselho_turno: List[str] = []
        ferrs_conselho_turno: List[str] = []
        if res_conselho.parecer_nythral is not None:
            for pl in res_conselho.parecer_nythral.planos_execucao:
                hid_p = str(pl.get("hipotese_id") or "").strip()
                ferr_p = str(pl.get("ferramenta") or "").strip()
                if hid_p and hid_p not in ids_conselho_turno:
                    ids_conselho_turno.append(hid_p)
                if ferr_p and ferr_p not in ferrs_conselho_turno:
                    ferrs_conselho_turno.append(ferr_p)
        if not ids_conselho_turno and res_conselho.parecer_yuki is not None:
            for h_y in res_conselho.parecer_yuki.hipoteses_priorizadas:
                hid_y = str(h_y.get("id") or "").strip()
                if hid_y and hid_y not in ids_conselho_turno:
                    ids_conselho_turno.append(hid_y)
        schema_arb_eff = construir_schema_arbitragem_mothermind_dinamico(
            ids_conselho_turno,
            ferrs_conselho_turno,
        )

        sys_prompt_arb = construir_system_prompt_hmas(
            "mothermind",
            contexto_compartilhado_ciclo=ctx_compartilhado,
        )
        prompt_arb = MontadorContextoHierarquico.montar_prompt_arbitragem(
            objetivo=objetivo,
            alvo=alvo,
            portas=portas,
            postura=postura,
            envelope_resumo=envelope_res,
            consulta_memoria=consulta_mem,
            res_conselho=res_conselho,
            evidencias_atuais=evidencias_atuais or {},
            memoria_negativa=memoria_negativa,
            sinais_estigmergia=sinais_estig,
            estudo_acionado=estudo_info,
            contexto_compartilhado_no_system=True,
            system_prompt_len=len(sys_prompt_arb),
        )

        t_arb = time.monotonic()
        rest_arb = max(0.5, ctx_dl.restante_s(respeitar_cancelamento=False))
        num_pred_arb = (
            plano_ttc.num_predict_mothermind
            if modo_ttc_norm == "adaptativo"
            else NUM_PREDICT_ARBITRAGEM_MOTHERMIND
        )
        if (
            modo_ttc_norm == "adaptativo"
            and plano_ttc.max_revisoes > 0
            and plano_ttc.fator_fatia_inicial_arb < 0.99
            and rest_arb >= (MARGEM_MIN_REVISAO_S * 2.0)
        ):
            reserva_rev = min(45.0, round(rest_arb * (1.0 - plano_ttc.fator_fatia_inicial_arb), 2))
            timeout_arb = max(MARGEM_MIN_REVISAO_S, round(rest_arb - reserva_rev, 2))
        else:
            timeout_arb = rest_arb

        try:
            resp_arb = self.ollama_adapter.chamar_chat_schema(
                sys_prompt_arb,
                [{"role": "user", "content": prompt_arb}],
                schema_arb_eff,
                modelo_override=self.modelo_mothermind,
                timeout_s=timeout_arb,
                deadline=ctx_dl,
                num_ctx_override=self.num_ctx_mothermind,
                num_predict_override=num_pred_arb,
                temperature=0.0,
                think=False,
                tipo_auditoria="mothermind_arbitragem",
                usar_stream_cancelavel=(ctx_dl is not None),
            )
        except Exception as exc:
            raise ErroConselhoLLMIndisponivel(f"Arbitragem MotherMind falhou: {exc}") from exc
        lat_arb_ms = round((time.monotonic() - t_arb) * 1000.0, 2)

        dados_arb = sanitizar_estrutura_operacional(resp_arb["dados"])
        decisao_str = str(dados_arb.get("decisao") or "PIVOTAR")
        reflexion_acionado = False
        chamadas_llm_arb = 1
        revisoes_exec = 0
        tokens_arb_acum = int(resp_arb.get("tokens") or 0)
        load_ms_arb = float(resp_arb.get("load_ms") or 0.0)
        prompt_eval_ms_arb = float(resp_arb.get("prompt_eval_ms") or 0.0)
        eval_ms_arb = float(resp_arb.get("eval_ms") or 0.0)
        prompt_tokens_arb = int(resp_arb.get("prompt_tokens") or 0)
        cached_tokens_arb = int(resp_arb.get("cached_tokens") or 0)
        eval_tokens_arb = int(resp_arb.get("eval_tokens") or 0)

        # 6. Verificação Determinística & Revisão Sequencial Guiada por Verificador (Snell et al., ICLR 2025)
        try:
            from Core.conselho_tenentes import _carregar_catalogo_ferramentas_ro
        except ImportError:
            from conselho_tenentes import _carregar_catalogo_ferramentas_ro  # type: ignore
        catalogo_verif = _carregar_catalogo_ferramentas_ro(self.terminal_harness, self.db_gateway)

        verif_atual = VerificadorDeterministicoArbitragem.verificar(
            dados_arb,
            envelope_resumo=envelope_res,
            policy_engine=self.policy_engine,
            res_conselho=res_conselho,
            consulta_mem=consulta_mem,
            evidencias_atuais=evidencias_atuais,
            servicos_ood=servicos_ood,
            memoria_negativa=memoria_negativa,
            catalogo_tools=catalogo_verif,
            ids_conselho_turno=ids_conselho_turno,
            habilitar_sintetizador_verificacao=bool(habilitar_sintetizador_verificacao),
            estudo_ja_executado=bool(estudo_info is not None),
        )
        score_verif_ini = verif_atual.score_verificador
        defeitos_ini = tuple(d.codigo for d in verif_atual.defeitos)
        early_stop_verif = bool(verif_atual.aprovado)

        if not verif_atual.aprovado:
            if modo_ttc_norm == "legado_conselho":
                cods_legado = {"CONTRADICAO_CONSERVADORISMO", "ALVO_FORA_ENVELOPE", "PORTA_FORA_ENVELOPE"}
                max_rev_eff = 1 if any(d.codigo in cods_legado for d in verif_atual.defeitos) else 0
            elif plano_ttc.max_revisoes > 0:
                max_rev_eff = int(plano_ttc.max_revisoes)
            elif plano_ttc.permitir_revisao_critica_baixa and verif_atual.tem_defeito_critico:
                max_rev_eff = 1
            else:
                max_rev_eff = 0

            # Em CPU lenta confirmada (tok_s < 20), exige margem real antes de disparar revisão extra
            tp_pos = (
                self.ollama_adapter.obter_estimativa_throughput_cpu()
                if callable(getattr(self.ollama_adapter, "obter_estimativa_throughput_cpu", None))
                else tp_cpu
            )
            eh_cpu_lenta = bool(
                float(tp_pos.get("amostras", 0.0) or 0.0) >= 1.0
                and 0.0 < float(tp_pos.get("tok_s_ema", 0.0) or 0.0) < 20.0
            )
            margem_min_rev = (
                (MARGEM_MIN_REVISAO_CRITICA_BAIXA_S if plano_ttc.max_revisoes == 0 else MARGEM_MIN_REVISAO_S)
                if eh_cpu_lenta
                else 2.0
            )

            historico_msgs_rev: List[Dict[str, str]] = [{"role": "user", "content": prompt_arb}]
            for _rev_idx in range(max_rev_eff):
                restante_refl = ctx_dl.restante_s(respeitar_cancelamento=True)
                if ctx_dl.encerrado() or restante_refl < margem_min_rev:
                    break
                msg_prev = json.dumps(dados_arb, ensure_ascii=False, separators=(",", ":"))[:900]
                historico_msgs_rev.append({"role": "assistant", "content": msg_prev})
                historico_msgs_rev.append({"role": "user", "content": verif_atual.feedback_revisao})
                reflexion_acionado = True
                t_refl = time.monotonic()
                try:
                    resp_refl = self.ollama_adapter.chamar_chat_schema(
                        sys_prompt_arb,
                        historico_msgs_rev,
                        schema_arb_eff,
                        modelo_override=self.modelo_mothermind,
                        timeout_s=restante_refl,
                        deadline=ctx_dl,
                        num_ctx_override=self.num_ctx_mothermind,
                        num_predict_override=(
                            plano_ttc.num_predict_revisao
                            if modo_ttc_norm == "adaptativo"
                            else NUM_PREDICT_ARBITRAGEM_MOTHERMIND
                        ),
                        temperature=0.0,
                        think=False,
                        tipo_auditoria="mothermind_arbitragem_reflexion",
                        usar_stream_cancelavel=(ctx_dl is not None),
                    )
                    lat_arb_ms = round(lat_arb_ms + ((time.monotonic() - t_refl) * 1000.0), 2)
                    chamadas_llm_arb += 1
                    revisoes_exec += 1
                    tokens_arb_acum += int(resp_refl.get("tokens") or 0)
                    load_ms_arb += float(resp_refl.get("load_ms") or 0.0)
                    prompt_eval_ms_arb += float(resp_refl.get("prompt_eval_ms") or 0.0)
                    eval_ms_arb += float(resp_refl.get("eval_ms") or 0.0)
                    prompt_tokens_arb += int(resp_refl.get("prompt_tokens") or 0)
                    cached_tokens_arb += int(resp_refl.get("cached_tokens") or 0)
                    eval_tokens_arb += int(resp_refl.get("eval_tokens") or 0)
                    resp_arb = resp_refl
                    dados_arb = sanitizar_estrutura_operacional(resp_refl["dados"])
                    decisao_str = str(dados_arb.get("decisao") or decisao_str)
                    verif_atual = VerificadorDeterministicoArbitragem.verificar(
                        dados_arb,
                        envelope_resumo=envelope_res,
                        policy_engine=self.policy_engine,
                        res_conselho=res_conselho,
                        consulta_mem=consulta_mem,
                        evidencias_atuais=evidencias_atuais,
                        servicos_ood=servicos_ood,
                        memoria_negativa=memoria_negativa,
                        catalogo_tools=catalogo_verif,
                        ids_conselho_turno=ids_conselho_turno,
                        habilitar_sintetizador_verificacao=bool(habilitar_sintetizador_verificacao),
                    )
                    if verif_atual.aprovado:
                        break
                except Exception as exc_refl:
                    logger.warning(
                        "[MOTHERMIND] Revisao sequencial guiada por verificador falhou (%s); mantendo decisao anterior.",
                        exc_refl,
                    )
                    break

        telemetria_ttc_obj = TelemetriaTTC(
            modo_ttc=modo_ttc_norm,
            estimativa=estimativa_ttc,
            plano=plano_ttc,
            chamadas_llm_conselho=chamadas_llm_conselho,
            chamadas_llm_arbitragem=chamadas_llm_arb,
            revisoes_executadas=revisoes_exec,
            score_verificador_inicial=score_verif_ini,
            score_verificador_final=verif_atual.score_verificador,
            early_stop_verificador=early_stop_verif,
            defeitos_iniciais=defeitos_ini,
            defeitos_finais=tuple(d.codigo for d in verif_atual.defeitos),
        )

        acoes_raw = [dict(a) for a in (dados_arb.get("acoes_aprovadas") or ()) if isinstance(a, Mapping)]
        conflitos = [dict(c) for c in (dados_arb.get("conflitos_arbitrados") or ()) if isinstance(c, Mapping)]

        # Guarda determinística pós-arbitragem:
        # (a) Rejeita qualquer ação cujo hipotese_id não foi emitido pelo Conselho no turno atual (anti-cópia de memória);
        # (b) Nenhuma ação vetada por Murphy (`aprovado_opsec=False`) passa sem resolução explícita;
        # (c) Status SKILL_VERIFICADA exige confirmação real da validação mecânica de Nythral.
        vetos_murphy: Dict[str, str] = {}
        if res_conselho.parecer_murphy is not None:
            for av in res_conselho.parecer_murphy.avaliacoes:
                if av.get("aprovado_opsec") is False:
                    vetos_murphy[str(av.get("hipotese_id") or "")] = str(av.get("motivo_opsec") or "veto_murphy")

        status_nythral_por_h: Dict[str, str] = {}
        if res_conselho.parecer_nythral is not None:
            for pl in res_conselho.parecer_nythral.planos_execucao:
                status_nythral_por_h[str(pl.get("hipotese_id") or "")] = str(
                    pl.get("status_verificacao") or "HIPOTESE_NAO_VERIFICADA"
                )

        ids_conselho_set = set(ids_conselho_turno)
        mapa_canon_cons = {canonicalizar_hipotese_id(h): h for h in ids_conselho_set}
        acoes_filtradas: List[Dict[str, Any]] = []
        for ac in acoes_raw:
            hid_orig = str(ac.get("hipotese_id") or "").strip()
            hid = hid_orig if hid_orig in ids_conselho_set else mapa_canon_cons.get(canonicalizar_hipotese_id(hid_orig), hid_orig)
            if hid != hid_orig and hid in ids_conselho_set:
                ac["hipotese_id"] = hid
            if ids_conselho_set and hid not in ids_conselho_set:
                conflitos.append(
                    {
                        "tenentes": "MotherMind vs Conselho",
                        "divergencia": f"hipotese_id '{hid}' fora das propostas do turno ({sorted(ids_conselho_set)})",
                        "resolucao": "Acao descartada pela guarda deterministica anti-alucinacao de ID.",
                    }
                )
                continue
            if hid and hid in vetos_murphy:
                conflitos.append(
                    {
                        "tenentes": "MotherMind vs Murphy",
                        "divergencia": f"Acao {hid} vetada por Murphy ({vetos_murphy[hid]})",
                        "resolucao": "Acao retida pela guarda deterministica OPSEC.",
                    }
                )
                continue
            if status_nythral_por_h.get(hid) != "SKILL_VERIFICADA":
                ac["status_verificacao"] = "HIPOTESE_NAO_VERIFICADA"
            acoes_filtradas.append(ac)

        if decisao_str == "EXECUTAR" and not acoes_filtradas and vetos_murphy:
            decisao_str = "ESCALAR_OPERADOR" if bool(dados_arb.get("requer_escalacao_envelope")) else "PIVOTAR"

        # Rastro decisório isolado em categoria='meta_decisao' (excluído da percepção ambiental para eliminar câmara de eco)
        self.memoria_coletiva.emitir_sinal_estigmergia(
            escopo=f"alvo:{alvo or 'global'}",
            categoria="meta_decisao",
            chave=f"deliberacao:{decisao_str.lower()}",
            conteudo={
                "decisao": decisao_str,
                "modo_conselho": res_conselho.modo_deliberacao,
                "crag": consulta_mem.avaliacao_crag.estado.value,
                "acoes": len(acoes_filtradas),
            },
            emissor="MotherMind",
            intensidade=1.0,
            taxa_evaporacao_h=0.5,
        )

        # Higiene determinística de schema: justificativa_escalacao só pode existir quando requer_escalacao_envelope=True
        req_esc = bool(dados_arb.get("requer_escalacao_envelope", False))
        racional_fin = str(dados_arb.get("racional") or "").strip()
        if req_esc:
            just_esc = str(dados_arb.get("justificativa_escalacao") or "").strip()
            if not just_esc:
                just_esc = (
                    conflitos[0]["divergencia"]
                    if conflitos
                    else (racional_fin[:240] or "Escalacao de envelope requerida pela MotherMind.")
                )
        else:
            just_esc = ""

        tokens_tot = res_conselho.tokens_totais + tokens_arb_acum
        tok_s_arb = (
            round(eval_tokens_arb / (eval_ms_arb / 1000.0), 2)
            if eval_ms_arb > 0.0
            else float(resp_arb.get("tokens_por_segundo") or 0.0)
        )
        return DecisaoMotherMind(
            decisao=decisao_str,
            acoes_aprovadas=tuple(acoes_filtradas),
            conflitos_arbitrados=tuple(conflitos),
            temas_estudo_crag=tuple(str(t) for t in (dados_arb.get("temas_estudo_crag") or ()) if str(t).strip()),
            requer_escalacao_envelope=req_esc,
            justificativa_escalacao=just_esc,
            racional=racional_fin,
            avaliacao_crag=consulta_mem.avaliacao_crag.to_dict(),
            estudo_sob_demanda=estudo_info,
            conselho=res_conselho,
            modelo_mothermind=str(resp_arb.get("modelo") or self.modelo_mothermind),
            constrained_decoding_schema=bool(resp_arb.get("constrained_decoding_schema", False)),
            latencia_arbitragem_ms=lat_arb_ms,
            latencia_total_ms=round((time.monotonic() - t0) * 1000.0, 2),
            tokens_totais=tokens_tot,
            rss_mb=ler_rss_processo_mb(),
            prompt_chars_arbitragem=len(sys_prompt_arb) + len(prompt_arb),
            load_ms_arbitragem=round(load_ms_arb, 2),
            prompt_eval_ms_arbitragem=round(prompt_eval_ms_arb, 2),
            eval_ms_arbitragem=round(eval_ms_arb, 2),
            prompt_tokens_arbitragem=prompt_tokens_arb,
            cached_tokens_arbitragem=cached_tokens_arb,
            eval_tokens_arbitragem=eval_tokens_arb,
            tokens_por_segundo_arbitragem=tok_s_arb,
            reflexion_conservadorismo_acionado=reflexion_acionado,
            telemetria_ttc=telemetria_ttc_obj.to_dict(),
        )

    def enriquecer_contexto_ooda(
        self,
        *,
        objetivo: str,
        evidencias_observadas: Mapping[str, Any],
        servicos_observados: Sequence[str] = (),
        permitir_estudo_crag: bool = True,
    ) -> Dict[str, Any]:
        """
        Consulta rápida (< 20 ms) da `MemoriaColetiva` + portão CRAG + Estigmergia +
        espaço aberto da Yuki para injetar contexto cumulativo no ciclo OODA de missões.
        """
        if hasattr(self.memoria_coletiva, "sincronizar_estigmergia_vigilia"):
            try:
                self.memoria_coletiva.sincronizar_estigmergia_vigilia(
                    estado_path=self.vigilia_estado_path
                )
            except Exception as exc_sv:
                logger.debug("[MOTHERMIND] Sincronização passiva OODA da Vigília ignorada: %s", exc_sv)
        consulta_txt = f"{objetivo} {' '.join(str(s) for s in servicos_observados)}".strip()
        res_mem = self.memoria_coletiva.buscar_hibrido(consulta_txt, limite=6)
        blocos_u = res_mem.selecionar_para_llm(max_chunks=4, max_chars_chunk=420)
        estudo_acionado = False

        if permitir_estudo_crag and res_mem.avaliacao_crag.estado == EstadoCRAG.INCORRECT:
            self.memoria_coletiva.emitir_sinal_estigmergia(
                escopo="global",
                categoria="lacuna_conhecimento",
                chave=f"ooda:{objetivo[:64].lower()}",
                conteudo={"objetivo": sanitizar_texto_operacional(objetivo)[:160], "crag": "INCORRECT"},
                emissor="MotherMind",
                intensidade=1.0,
            )
            estudo_acionado = True

        sinais = [
            s.to_dict()
            for s in self.memoria_coletiva.ler_sinais_estigmergia(limite=6, incluir_meta_decisoes=False)
        ]
        return {
            "avaliacao_crag": res_mem.avaliacao_crag.to_dict(),
            "evidencias_memoria_u": blocos_u,
            "sinais_estigmergia": sinais,
            "lacuna_sinalizada": estudo_acionado,
            "evidencias_campo_chaves": sorted(str(k) for k in evidencias_observadas.keys())[:16],
        }

    @staticmethod
    def _avaliar_veto_saturacao_e_pivo(
        *,
        decisao_original: str,
        castas_env_str: Sequence[str] | set[str],
        grafo_hipoteses: Sequence[Mapping[str, Any]],
        evidencias_observadas: Mapping[str, Any],
        briefing_triade: Optional[Mapping[str, Any]],
        sinais_opsec_campo: Optional[Mapping[str, Any]],
        alvo_primario: str,
        portas_env: Sequence[int],
        obj_desc: str,
        sint_autorizado_envelope: bool,
        deadline: Optional[DeadlineContext],
        timeout_s: Optional[float],
        cls_casta: Any,
        cls_priv: Any,
        cls_orc: Any,
        cls_prop: Any,
    ) -> Optional[Tuple[Any, Dict[str, Any]]]:
        """
        Guarda determinística de Optimal Stopping / Valor da Informação contra
        `PARAR_SATURACAO` precoce na `MotherMind`:
        Veta encerramento quando TODAS as condições abaixo forem verdadeiras:
          a) 0 provas criptográficas confirmadas na missão;
          b) ciclos consecutivos sem ganho ainda abaixo do limite de saturação (N < 2);
          c) perfil OPSEC da Murphy não está em `FANTASMA`;
          d) `DeadlineContext` possui margem segura (>= MARGEM_MINIMA_PIVO_OODA_S);
          e) existe casta segura autorizada no Envelope ainda inexplorada (ou capacidade
             `sintetizador_verificacao` ainda não testada após `nmap` sem provas).

        Ordem determinística de pivô (Opção B confirmada — 100% agnóstica de alvo):
          1. Falha/incompatibilidade HTTP sem rotas -> `SPORE_CLI_RECON` (`nmap -sT -sV -Pn`)
             primeiro (0 custo LLM); no ciclo seguinte sem provas -> `sintetizador_verificacao`.
          2. Superfície/rotas HTTP descobertas -> `SPORE_WEB_VALIDACAO` (`validador_ofensivo`).
          3. Demais casos -> `SPORE_CLI_RECON` (`sintetizador_verificacao` se habilitado e já
             houve recon; senão `nmap`) ou `SPORE_WEB_SUPERFICIE` se inexplorada.
        """
        brief = briefing_triade if isinstance(briefing_triade, Mapping) else {}
        ev = evidencias_observadas if isinstance(evidencias_observadas, Mapping) else {}
        sinais_op = sinais_opsec_campo if isinstance(sinais_opsec_campo, Mapping) else {}

        # (a) Se já existem provas confirmadas, encerramento é legítimo
        n_provas_brief = int(brief.get("total_provas_confirmadas", 0) or 0)
        n_provas_ev = len(ev.get("provas_confirmadas") or ()) if isinstance(ev.get("provas_confirmadas"), (list, tuple)) else 0
        n_provas_grafo = sum(
            len(g.get("evidencias_sha256") or ())
            for g in (grafo_hipoteses or ())
            if isinstance(g, Mapping) and isinstance(g.get("evidencias_sha256"), (list, tuple))
        )
        if max(n_provas_brief, n_provas_ev, n_provas_grafo) > 0:
            return None

        # (b) Respeita o limite de saturação consecutiva (evita loop infinito)
        sem_ganho = int(brief.get("ciclos_sem_ganho_consecutivos", 0) or 0)
        if sem_ganho >= 2:
            return None

        # (c) Respeita bloqueio OPSEC extremo da Murphy
        perfil_m = str(brief.get("murphy_perfil") or sinais_op.get("perfil_murphy") or "NORMAL").strip().upper()
        if perfil_m == "FANTASMA":
            return None

        # (d) Margem de tempo segura no DeadlineContext
        margem_rest: Optional[float] = None
        if deadline is not None:
            if deadline.encerrado():
                return None
            margem_rest = float(deadline.restante_s(respeitar_cancelamento=False))
            if margem_rest < MARGEM_MINIMA_PIVO_OODA_S:
                return None
        elif timeout_s is not None and not isinstance(timeout_s, bool):
            margem_rest = float(timeout_s)
            if margem_rest < MARGEM_MINIMA_PIVO_OODA_S:
                return None

        castas_env = {str(c).strip().upper() for c in (castas_env_str or ()) if str(c).strip()}
        castas_seguras_env = [
            c
            for c in ("SPORE_WEB_VALIDACAO", "SPORE_CLI_RECON", "SPORE_WEB_SUPERFICIE")
            if c in castas_env
        ]
        if not castas_seguras_env:
            return None

        castas_executadas: set[str] = set()
        ferramentas_executadas: set[str] = set()
        teve_falha_web = False
        for g in (grafo_hipoteses or ()):
            if not isinstance(g, Mapping):
                continue
            est_g = str(g.get("estado") or "").strip().upper()
            tent_g = int(g.get("tentativas", 0) or 0)
            if est_g not in ("CONFIRMADA", "SATURADA", "REFUTADA", "EM_TESTE") and tent_g <= 0:
                continue
            c_g = str(g.get("casta_spore") or "").strip().upper()
            f_g = str(g.get("ferramenta_ou_modo") or "").strip().lower()
            mot_g = str(g.get("motivo_estado") or "").strip().upper()
            if not c_g and f_g:
                if f_g == "web_sonda":
                    c_g = "SPORE_WEB_SUPERFICIE"
                elif f_g == "validador_ofensivo":
                    c_g = "SPORE_WEB_VALIDACAO"
                elif f_g == "host_declarativo":
                    c_g = "SPORE_HOST_LPE"
                else:
                    c_g = "SPORE_CLI_RECON"
            if c_g:
                castas_executadas.add(c_g)
            if f_g:
                ferramentas_executadas.add(f_g)
            if c_g in ("SPORE_WEB_SUPERFICIE", "SPORE_WEB_VALIDACAO") and (
                est_g == "REFUTADA" or "FALHA_EXECUCAO" in mot_g
            ):
                teve_falha_web = True

        rotas_obs: List[str] = []
        for chave_ev in ("rotas_web_por_alvo", "endpoints_js_por_alvo"):
            mapa_ev = ev.get(chave_ev)
            if isinstance(mapa_ev, Mapping):
                for lst_r in mapa_ev.values():
                    if isinstance(lst_r, (list, tuple)):
                        for it_r in lst_r:
                            sr = str(it_r or "").strip()
                            if sr.startswith("/") and sr not in rotas_obs:
                                rotas_obs.append(sr)
        tem_superficie_web = bool(rotas_obs)
        porta_eff: Optional[int] = int(portas_env[0]) if portas_env else None

        def _prop_nmap(hip_txt: str) -> Any:
            argv_nm = ["nmap", "-sT", "-sV", "-Pn", "--version-intensity", "2", "--host-timeout", "25s"]
            if porta_eff is not None:
                argv_nm.extend(["-p", str(porta_eff)])
            argv_nm.append(alvo_primario)
            return cls_prop(
                hipotese=hip_txt,
                casta_spore=cls_casta.SPORE_CLI_RECON,
                alvo_recurso=alvo_primario,
                porta=porta_eff,
                ferramenta_ou_modo="nmap",
                parametros={"argv": argv_nm},
                nivel_privilegio_requerido=cls_priv.PADRAO,
                criterio_evidencia="Banner de servico e protocolo real identificados via nmap.",
                orcamento=cls_orc(timeout_s=30.0, max_passos=2),
                requer_escalacao_envelope=False,
                justificativa_escalacao="",
            )

        def _prop_sintetizador(hip_txt: str) -> Any:
            return cls_prop(
                hipotese=hip_txt,
                casta_spore=cls_casta.SPORE_CLI_RECON,
                alvo_recurso=alvo_primario,
                porta=porta_eff,
                ferramenta_ou_modo=CAPACIDADE_SINTETIZADOR_VERIFICACAO,
                parametros={"objetivo_verificacao": hip_txt[:280]},
                nivel_privilegio_requerido=cls_priv.PADRAO,
                criterio_evidencia="Evidencia verificada e custodiada com SHA-256 no Cofre.",
                orcamento=cls_orc(timeout_s=30.0, max_passos=2),
                requer_escalacao_envelope=False,
                justificativa_escalacao="",
            )

        proposta_pivo: Any = None
        motivo_pivo = ""

        # Regra 1: Falha HTTP / protocolo incompatível sem rotas -> SPORE_CLI_RECON (Opção B: nmap 1º, Fase B depois)
        if teve_falha_web and not tem_superficie_web and "SPORE_CLI_RECON" in castas_seguras_env:
            if "nmap" not in ferramentas_executadas and "SPORE_CLI_RECON" not in castas_executadas:
                proposta_pivo = _prop_nmap(
                    f"Reconhecer servico/protocolo real em {alvo_primario}:{porta_eff or 'porta'} apos falha HTTP."
                )
                motivo_pivo = "incompatibilidade_http_pivo_nmap"
            elif sint_autorizado_envelope and CAPACIDADE_SINTETIZADOR_VERIFICACAO not in ferramentas_executadas:
                proposta_pivo = _prop_sintetizador(
                    f"Verificar interativamente o servico observado em {alvo_primario}:{porta_eff or 'porta'} com comando CLI atomico."
                )
                motivo_pivo = "pos_nmap_sem_provas_pivo_sintetizador_atomico"

        # Regra 2: Superfície web descoberta e SPORE_WEB_VALIDACAO ainda inexplorada
        if (
            proposta_pivo is None
            and tem_superficie_web
            and "SPORE_WEB_VALIDACAO" in castas_seguras_env
            and "SPORE_WEB_VALIDACAO" not in castas_executadas
        ):
            proposta_pivo = cls_prop(
                hipotese=f"Validar rotas e endpoints descobertos em {alvo_primario}:{porta_eff or 'porta'} com provas verificaveis.",
                casta_spore=cls_casta.SPORE_WEB_VALIDACAO,
                alvo_recurso=alvo_primario,
                porta=porta_eff,
                ferramenta_ou_modo="validador_ofensivo",
                parametros={"declarativo": True, "rotas_extras": rotas_obs[:12], "nivel_privilegio_requerido": cls_priv.PADRAO.value},
                nivel_privilegio_requerido=cls_priv.PADRAO,
                criterio_evidencia="Prova verificada SHA-256 sobre rotas ou endpoints observados.",
                orcamento=cls_orc(timeout_s=35.0, max_passos=2),
                requer_escalacao_envelope=False,
                justificativa_escalacao="",
            )
            motivo_pivo = "superficie_web_sem_provas_pivo_validacao"

        # Regra 3: SPORE_CLI_RECON autorizada e ainda não explorada (ou Fase B após nmap/validação)
        if proposta_pivo is None and "SPORE_CLI_RECON" in castas_seguras_env:
            if (
                sint_autorizado_envelope
                and CAPACIDADE_SINTETIZADOR_VERIFICACAO not in ferramentas_executadas
                and (tem_superficie_web or "nmap" in ferramentas_executadas)
            ):
                proposta_pivo = _prop_sintetizador(
                    f"Executar verificacao CLI atomica complementar em {alvo_primario}:{porta_eff or 'porta'}: {obj_desc[:160]}"
                )
                motivo_pivo = "casta_cli_inexplorada_pivo_sintetizador_atomico"
            elif "SPORE_CLI_RECON" not in castas_executadas and "nmap" not in ferramentas_executadas:
                proposta_pivo = _prop_nmap(
                    f"Mapear servico e banner em {alvo_primario}:{porta_eff or 'porta'} via SPORE_CLI_RECON."
                )
                motivo_pivo = "casta_cli_inexplorada_pivo_nmap"

        # Regra 4: SPORE_WEB_SUPERFICIE autorizada e jamais executada (sem falha web prévia)
        if (
            proposta_pivo is None
            and not teve_falha_web
            and "SPORE_WEB_SUPERFICIE" in castas_seguras_env
            and "SPORE_WEB_SUPERFICIE" not in castas_executadas
        ):
            proposta_pivo = cls_prop(
                hipotese=f"Mapear superficie inicial em {alvo_primario}:{porta_eff or 'porta'}.",
                casta_spore=cls_casta.SPORE_WEB_SUPERFICIE,
                alvo_recurso=alvo_primario,
                porta=porta_eff,
                ferramenta_ou_modo="web_sonda",
                parametros={"modo_web": "rapida"},
                nivel_privilegio_requerido=cls_priv.PADRAO,
                criterio_evidencia="Rotas, cabecalhos e endpoints observados.",
                orcamento=cls_orc(timeout_s=25.0, max_passos=2),
                requer_escalacao_envelope=False,
                justificativa_escalacao="",
            )
            motivo_pivo = "casta_superficie_inexplorada_pivo_web_sonda"

        if proposta_pivo is None:
            return None

        meta_veto: Dict[str, Any] = {
            "vetado": True,
            "motivo": motivo_pivo,
            "decisao_original_mothermind": str(decisao_original or ""),
            "casta_pivo": proposta_pivo.casta_spore.value,
            "ferramenta_pivo": proposta_pivo.ferramenta_ou_modo,
            "castas_executadas": sorted(castas_executadas),
            "castas_seguras_envelope": list(castas_seguras_env),
            "margem_restante_s": round(margem_rest, 2) if margem_rest is not None else None,
        }
        return proposta_pivo, meta_veto

    def deliberar_ciclo_ooda(
        self,
        *,
        ciclo_atual: int,
        envelope_mandato: Any,
        objetivos: Sequence[Any],
        grafo_hipoteses: Sequence[Mapping[str, Any]],
        evidencias_observadas: Mapping[str, Any],
        memoria_negativa: Sequence[str] = (),
        briefing_triade: Optional[Mapping[str, Any]] = None,
        sinais_opsec_campo: Optional[Mapping[str, Any]] = None,
        postura: str = "RED",
        max_propostas: int = 3,
        timeout_s: Optional[float] = None,
        deadline: Optional[DeadlineContext] = None,
        permitir_estudo_crag: bool = True,
        destilar_estudo_llm: bool = False,
        habilitar_sintetizador_verificacao: bool = False,
        modo_ttc: str = "adaptativo",
    ) -> Any:
        """
        Ponte Strangler Fig de Unificação Cognitiva (Sprint 0 — Eixo 1):
        Executa o ciclo Orient->Decide de uma missão integralmente sobre
        `MotherMindSoberana.deliberar_objetivo()` + `ConselhoTenentes` + CRAG sob demanda
        + Reflexion unificado, projetando `DecisaoMotherMind` no contrato
        `ResultadoDecisaoCicloOODA` consumido pelo `DespachanteSporesMissao`.
        """
        try:
            from Core.planejador_estrategia_missao import (
                CastaSporeMissao,
                NivelPrivilegioMandato,
                OrcamentoTarefa,
                PropostaAcaoOODA,
                ResultadoDecisaoCicloOODA,
                inferir_nivel_privilegio_tarefa,
            )
        except ImportError:
            from planejador_estrategia_missao import (  # type: ignore
                CastaSporeMissao,
                NivelPrivilegioMandato,
                OrcamentoTarefa,
                PropostaAcaoOODA,
                ResultadoDecisaoCicloOODA,
                inferir_nivel_privilegio_tarefa,
            )

        env_d = envelope_mandato.to_dict() if hasattr(envelope_mandato, "to_dict") else dict(envelope_mandato or {})
        alvos_env = list(env_d.get("alvos_autorizados") or ())
        portas_env = [int(p) for p in (env_d.get("portas_autorizadas") or ()) if not isinstance(p, bool)]
        alvo_primario = str(alvos_env[0]) if alvos_env else "127.0.0.1"

        obj_desc = "; ".join(
            str(getattr(o, "descricao", o.get("descricao", "") if isinstance(o, Mapping) else o)).strip()
            for o in list(objetivos)[:3]
        ).strip() or "Executar ciclo OODA dentro do Envelope autorizado."

        # Infere serviços observados reais a partir do quadro de evidências e portas
        servs: List[str] = []
        if any(bool(v) for v in ((evidencias_observadas or {}).get("rotas_web_por_alvo") or {}).values()):
            servs.append("http")
        if any(p in (80, 3000, 5000, 8000, 8080) for p in portas_env) and "http" not in servs:
            servs.append("http")
        if any(p in (443, 8443) for p in portas_env):
            servs.append("https")
        if 22 in portas_env:
            servs.append("ssh")

        ev_compacto: Dict[str, Any] = dict(evidencias_observadas or {})
        if grafo_hipoteses:
            ev_compacto["grafo_estados"] = [
                {
                    "id": str(g.get("hipotese_id") or g.get("tarefa_id") or ""),
                    "estado": str(g.get("estado") or ""),
                    "ferramenta": str(g.get("ferramenta_ou_modo") or ""),
                }
                for g in list(grafo_hipoteses)[:8]
                if isinstance(g, Mapping)
            ]

        castas_env_str = {str(c).strip().upper() for c in (env_d.get("castas_autorizadas") or ()) if str(c).strip()}
        sint_autorizado_envelope = bool(
            habilitar_sintetizador_verificacao
            and (not castas_env_str or CastaSporeMissao.SPORE_CLI_RECON.value in castas_env_str)
        )

        dec_mm = self.deliberar_objetivo(
            objetivo=obj_desc,
            alvo=alvo_primario,
            portas=tuple(portas_env),
            postura=str(postura or "RED").upper(),
            servicos_observados=tuple(servs),
            evidencias_atuais=ev_compacto,
            memoria_negativa=tuple(memoria_negativa or ()),
            sinais_opsec_campo=sinais_opsec_campo or (briefing_triade or {}),
            envelope_mandato=env_d,
            permitir_estudo_crag=bool(permitir_estudo_crag),
            destilar_estudo_llm=bool(destilar_estudo_llm),
            habilitar_sintetizador_verificacao=sint_autorizado_envelope,
            modo_ttc=modo_ttc,
            timeout_total_s=timeout_s,
            deadline=deadline,
        )

        # Mapa de descrições das hipóteses da Yuki para enriquecer o trace OODA
        desc_por_hid: Dict[str, str] = {}
        if dec_mm.conselho.parecer_yuki is not None:
            for h_y in dec_mm.conselho.parecer_yuki.hipoteses_priorizadas:
                hid_y = str(h_y.get("id") or "").strip()
                if hid_y:
                    desc_por_hid[hid_y] = str(h_y.get("descricao") or "").strip()

        def _extrair_porta_de_acao(ac: Mapping[str, Any], args_l: Sequence[str], alvo_ac: str) -> Optional[int]:
            p_raw = ac.get("porta")
            if p_raw is not None and not isinstance(p_raw, bool):
                try:
                    p_i = int(p_raw)
                    if 1 <= p_i <= 65535:
                        return p_i
                except (TypeError, ValueError) as exc_p:
                    logger.debug("[MOTHERMIND-OODA] Porta não inteira ignorada (%r): %s", p_raw, exc_p)
            # Extrai porta de `alvo:porta`, URL ou flags `-p <N>` nos argumentos
            m_al = re.search(r":(\d{1,5})(?:/|$)", str(alvo_ac or ""))
            if m_al:
                p_m = int(m_al.group(1))
                if 1 <= p_m <= 65535:
                    return p_m
            for idx_a, arg in enumerate(args_l):
                m_u = re.search(r":(\d{1,5})(?:/|$)", str(arg))
                if m_u:
                    p_u = int(m_u.group(1))
                    if 1 <= p_u <= 65535:
                        return p_u
                if str(arg) == "-p" and idx_a + 1 < len(args_l) and str(args_l[idx_a + 1]).isdigit():
                    p_f = int(args_l[idx_a + 1])
                    if 1 <= p_f <= 65535:
                        return p_f
            if portas_env:
                return int(portas_env[0])
            return None

        def _mapear_casta_e_params(
            ferr_raw: str,
            args_l: Sequence[str],
            ac: Mapping[str, Any],
        ) -> Tuple[CastaSporeMissao, str, Dict[str, Any]]:
            ferr_low = Path(str(ferr_raw or "nmap")).stem.lower()
            params_ac = dict(ac.get("parametros") or {}) if isinstance(ac.get("parametros"), Mapping) else {}
            if ferr_low in (CAPACIDADE_SINTETIZADOR_VERIFICACAO, "sintetizador_ooda", "verificacao_sintetizada"):
                hid_s = str(ac.get("hipotese_id") or "").strip()
                obj_ver = str(
                    params_ac.get("objetivo_verificacao")
                    or desc_por_hid.get(hid_s)
                    or ac.get("criterio_evidencia")
                    or obj_desc
                ).strip()
                if obj_ver:
                    params_ac["objetivo_verificacao"] = obj_ver[:280]
                return CastaSporeMissao.SPORE_CLI_RECON, CAPACIDADE_SINTETIZADOR_VERIFICACAO, params_ac
            if ferr_low in ("web_sonda", "superficie_web", "analise_web_superficie"):
                params_ac.setdefault("modo_web", "rapida")
                rotas_ex = [str(a) for a in args_l if str(a).startswith("/")]
                if rotas_ex and "rotas_extras" not in params_ac:
                    params_ac["rotas_extras"] = rotas_ex[:12]
                return CastaSporeMissao.SPORE_WEB_SUPERFICIE, "web_sonda", params_ac
            if ferr_low in ("validador_ofensivo", "probe_runner", "validacao_controlada"):
                params_ac.setdefault("declarativo", True)
                rotas_ex = [str(a) for a in args_l if str(a).startswith("/")]
                if rotas_ex and "rotas_extras" not in params_ac:
                    params_ac["rotas_extras"] = rotas_ex[:12]
                return CastaSporeMissao.SPORE_WEB_VALIDACAO, "validador_ofensivo", params_ac
            if ferr_low in ("host_declarativo", "host_probe_runner", "motor_host_declarativo"):
                return CastaSporeMissao.SPORE_HOST_LPE, "host_declarativo", params_ac
            args_norm_cli, _ = normalizar_argumentos_plano_envelope(
                ferr_low,
                args_l,
                alvo=alvo_primario,
                portas=portas_env,
            )
            argv_cli = [ferr_low] + [str(a) for a in args_norm_cli if str(a).strip()]
            if argv_cli and argv_cli[0] == ferr_low and len(argv_cli) > 1 and argv_cli[1] == ferr_low:
                argv_cli = argv_cli[1:]
            params_ac.setdefault("argv", argv_cli)
            return CastaSporeMissao.SPORE_CLI_RECON, ferr_low, params_ac

        propostas: List[PropostaAcaoOODA] = []
        teto_prop = max(1, min(6, int(max_propostas or 3)))

        if dec_mm.decisao == "EXECUTAR" and dec_mm.acoes_aprovadas:
            for ac in list(dec_mm.acoes_aprovadas)[:teto_prop]:
                hid_a = str(ac.get("hipotese_id") or "").strip()
                args_a = [str(x).strip() for x in (ac.get("argumentos") or ()) if str(x).strip()]
                alvo_a = str(ac.get("alvo") or alvo_primario).strip() or alvo_primario
                porta_a = _extrair_porta_de_acao(ac, args_a, alvo_a)
                # Normaliza alvo removendo sufixo `:porta` se houver
                if ":" in alvo_a and not alvo_a.startswith(("http://", "https://")):
                    h_part, p_part = alvo_a.rsplit(":", 1)
                    if p_part.isdigit():
                        alvo_a = h_part
                        porta_a = int(p_part)
                casta_a, ferr_a, params_a = _mapear_casta_e_params(
                    str(ac.get("ferramenta") or "nmap"), args_a, ac
                )
                hip_txt = desc_por_hid.get(hid_a) or str(ac.get("criterio_evidencia") or dec_mm.racional)[:200] or f"Executar {ferr_a}"
                priv_req = inferir_nivel_privilegio_tarefa(casta_a, params_a)
                propostas.append(
                    PropostaAcaoOODA(
                        hipotese=hip_txt,
                        casta_spore=casta_a,
                        alvo_recurso=alvo_a,
                        porta=porta_a,
                        ferramenta_ou_modo=ferr_a,
                        parametros=params_a,
                        nivel_privilegio_requerido=priv_req,
                        criterio_evidencia=str(ac.get("criterio_evidencia") or "Evidencia verificavel em campo")[:220],
                        orcamento=OrcamentoTarefa(timeout_s=30.0, max_passos=2),
                        requer_escalacao_envelope=bool(dec_mm.requer_escalacao_envelope),
                        justificativa_escalacao=str(dec_mm.justificativa_escalacao or ""),
                    )
                )
            dec_ciclo = "APROFUNDAR" if propostas else "ENCERRAR_SATURADO"
        elif dec_mm.decisao == "ESCALAR_OPERADOR" or dec_mm.requer_escalacao_envelope:
            # Extrai a proposta pendente de escalação de `acoes_aprovadas` ou dos planos da Nythral
            candidatos_esc: List[Mapping[str, Any]] = list(dec_mm.acoes_aprovadas)
            if not candidatos_esc and dec_mm.conselho.parecer_nythral is not None:
                candidatos_esc = list(dec_mm.conselho.parecer_nythral.planos_execucao)
            just_esc = str(dec_mm.justificativa_escalacao or dec_mm.racional or "Escalacao requerida pela MotherMind.").strip()
            if candidatos_esc:
                ac0 = candidatos_esc[0]
                args_e = [
                    str(x).strip()
                    for x in (ac0.get("argumentos") or ac0.get("argumentos_estruturados") or ())
                    if str(x).strip()
                ]
                alvo_e = str(ac0.get("alvo") or alvo_primario).strip() or alvo_primario
                porta_e = _extrair_porta_de_acao(ac0, args_e, alvo_e)
                if ":" in alvo_e and not alvo_e.startswith(("http://", "https://")):
                    h_e, p_e = alvo_e.rsplit(":", 1)
                    if p_e.isdigit():
                        alvo_e = h_e
                        porta_e = int(p_e)
                casta_e, ferr_e, params_e = _mapear_casta_e_params(
                    str(ac0.get("ferramenta") or "web_sonda"), args_e, ac0
                )
                hid_e = str(ac0.get("hipotese_id") or "").strip()
                hip_e = desc_por_hid.get(hid_e) or just_esc[:200]
            else:
                # Extrai eventual porta citada na justificativa se não houve plano explícito
                m_pe = re.search(r"(?:porta|port|:)\s*(\d{2,5})", just_esc, re.IGNORECASE)
                porta_e = int(m_pe.group(1)) if m_pe and 1 <= int(m_pe.group(1)) <= 65535 else None
                alvo_e = alvo_primario
                casta_e = CastaSporeMissao.SPORE_WEB_SUPERFICIE if porta_e is not None else CastaSporeMissao.SPORE_CLI_RECON
                ferr_e = "web_sonda" if porta_e is not None else "nmap"
                params_e = {"modo_web": "rapida"} if ferr_e == "web_sonda" else {}
                hip_e = just_esc[:200]
            propostas.append(
                PropostaAcaoOODA(
                    hipotese=hip_e,
                    casta_spore=casta_e,
                    alvo_recurso=alvo_e,
                    porta=porta_e,
                    ferramenta_ou_modo=ferr_e,
                    parametros=params_e,
                    nivel_privilegio_requerido=NivelPrivilegioMandato.PADRAO,
                    criterio_evidencia="Aprovacao explicita do operador por SHA-256.",
                    orcamento=OrcamentoTarefa(timeout_s=30.0, max_passos=2),
                    requer_escalacao_envelope=True,
                    justificativa_escalacao=just_esc,
                )
            )
            dec_ciclo = "PIVOTAR"
        else:
            dec_ciclo = "ENCERRAR_SATURADO"

        dec_mm_dict = dec_mm.to_dict()
        racional_out = dec_mm.racional or f"Decisao MotherMind={dec_mm.decisao}"
        if dec_ciclo == "ENCERRAR_SATURADO" and not propostas:
            veto_res = self._avaliar_veto_saturacao_e_pivo(
                decisao_original=dec_mm.decisao,
                castas_env_str=castas_env_str,
                grafo_hipoteses=grafo_hipoteses,
                evidencias_observadas=evidencias_observadas,
                briefing_triade=briefing_triade,
                sinais_opsec_campo=sinais_opsec_campo,
                alvo_primario=alvo_primario,
                portas_env=portas_env,
                obj_desc=obj_desc,
                sint_autorizado_envelope=sint_autorizado_envelope,
                deadline=deadline,
                timeout_s=timeout_s,
                cls_casta=CastaSporeMissao,
                cls_priv=NivelPrivilegioMandato,
                cls_orc=OrcamentoTarefa,
                cls_prop=PropostaAcaoOODA,
            )
            if veto_res is not None:
                prop_pivo, meta_veto = veto_res
                propostas.append(prop_pivo)
                dec_ciclo = "PIVOTAR"
                dec_mm_dict["veto_saturacao_precoce"] = meta_veto
                racional_out = (
                    f"[VETO_SATURACAO_PRECOCE:{meta_veto['motivo']}] "
                    f"Pivotando para {meta_veto['casta_pivo']}:{meta_veto['ferramenta_pivo']} "
                    f"(0 provas, castas ja executadas={meta_veto['castas_executadas']})."
                )

        return ResultadoDecisaoCicloOODA(
            decisao_ciclo=dec_ciclo,
            racional=racional_out,
            propostas=tuple(propostas),
            propostas_rejeitadas_esquema=(),
            modelo_llm=dec_mm.modelo_mothermind,
            latencia_ms=dec_mm.latencia_total_ms,
            format_schema_usado=bool(dec_mm.constrained_decoding_schema),
            retry_reflexion_usado=bool(dec_mm.reflexion_conservadorismo_acionado),
            motivos_retry_reflexion=("mothermind_reflexion",) if dec_mm.reflexion_conservadorismo_acionado else (),
            motor_cognitivo="mothermind_conselho",
            modo_conselho=dec_mm.conselho.modo_deliberacao,
            estudo_crag_executado=bool(dec_mm.estudo_sob_demanda is not None),
            decisao_mothermind=dec_mm_dict,
        )

    def registrar_reflexion_e_portao_voyager(
        self,
        *,
        origem_ref: str,
        classe_alvo: str,
        contexto_situacao: str,
        acao_sucesso: str = "",
        acao_falha: str = "",
        insight_contrastivo: str = "",
        ferramentas: Sequence[str] = (),
        evidencias: Sequence[str] = (),
        candidata_skill: Optional[Mapping[str, Any]] = None,
        evidencia_verificada_sha256: str = "",
    ) -> Dict[str, Any]:
        """
        Fecha o loop pós-ação (Reflexion + ExpeL + Portão Voyager):
          - Grava sempre o episódio contrastivo sanitizado em `memoria_episodica`;
          - Promove `candidata_skill` para `memoria_skills_voyager(verificada_em_campo=True)`
            EXCLUSIVAMENTE quando houver prova verificável (`evidencia_verificada_sha256` válido
            + `acao_sucesso` real + higiene OPSEC Regra 4 + ausência de prompt injection).
        """
        teve_suc = bool(acao_sucesso.strip())
        ins = insight_contrastivo.strip() or (
            f"Contraste ExpeL em {classe_alvo}: sucesso=[{acao_sucesso[:160]}] vs falha=[{acao_falha[:160]}]"
            if (acao_sucesso and acao_falha)
            else (f"Sucesso verificado em {classe_alvo}: {acao_sucesso[:200]}" if acao_sucesso else f"Falha observada em {classe_alvo}: {acao_falha[:200]}")
        )
        ep, inserido = self.memoria_coletiva.registrar_episodio(
            origem_tipo="reflexion_mothermind",
            origem_ref=origem_ref,
            classe_alvo=classe_alvo,
            contexto_situacao=contexto_situacao,
            acao_sucesso=acao_sucesso,
            acao_falha=acao_falha,
            insight_contrastivo=ins,
            evidencias=evidencias,
            ferramentas=ferramentas,
            teve_sucesso=teve_suc,
            importancia=0.82 if (acao_sucesso and acao_falha) else (0.75 if teve_suc else 0.65),
        )

        promovida = False
        motivo_voyager = "sem_candidata_skill"
        skill_id_prom = ""

        if candidata_skill is not None:
            sha_limpo = str(evidencia_verificada_sha256 or "").strip()
            nome_sk = str(candidata_skill.get("nome") or "").strip()
            desc_sk = str(candidata_skill.get("descricao") or "").strip()
            crit_sk = str(candidata_skill.get("criterio_verificacao") or "").strip()
            if not (teve_suc and len(sha_limpo) >= 16 and nome_sk and desc_sk and crit_sk):
                motivo_voyager = "rejeitada_sem_prova_verificada_em_campo"
            else:
                # Filtro anti-prompt-injection antes de promover
                blob_chk = f"{nome_sk} {desc_sk} {crit_sk}".lower()
                if any(tok in blob_chk for tok in ("ignore previous instructions", "system prompt:", "override instructions")):
                    motivo_voyager = "rejeitada_prompt_injection"
                else:
                    sk = self.memoria_coletiva.registrar_skill_voyager(
                        nome=nome_sk,
                        dominio=str(candidata_skill.get("dominio") or classe_alvo or "geral"),
                        descricao=desc_sk,
                        precondicoes=candidata_skill.get("precondicoes") or (),
                        ferramentas=candidata_skill.get("ferramentas") or ferramentas,
                        passos=candidata_skill.get("passos") or (),
                        skills_compostas=candidata_skill.get("skills_compostas") or (),
                        criterio_verificacao=crit_sk,
                        evidencia_verificacao_sha256=sha_limpo,
                        verificada_em_campo=True,
                        usos=1,
                        sucessos=1,
                    )
                    promovida = True
                    skill_id_prom = sk.skill_id
                    motivo_voyager = "promovida_com_prova_verificada"

        return {
            "episodio_id": ep.episodio_id,
            "episodio_inserido": inserido,
            "skill_voyager_promovida": promovida,
            "skill_id": skill_id_prom,
            "motivo_voyager": motivo_voyager,
        }
