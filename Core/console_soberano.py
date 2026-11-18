"""
========================================================================================
HIVEMIND — MOTOR COGNITIVO DO MINI-TERMINAL SOBERANO DA MOTHERMIND
Arquivo: Core/console_soberano.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. Separação estrita de rotas:
   - CONTROLE_LOCAL (swarm/policy/db/tool metadata/help/exit): executa localmente.
   - CONSULTA_READONLY (perguntas de diagnóstico/status): leitura passiva + Ollama local
     com fallback determinístico CORTEX_SIMBOLICO_CAUSAL_NATIVO (sem acionar portão ativo).
   - ACAO_ATIVA (tool run / swarm run / verbos ativos em linguagem natural): exige
     bateria passiva T1..T4 + Portão Soberano (Phi(x) and Psi(x)).
   - RESOLUCAO_PENDENCIA ("1".."4" ou "cancelar"): resolve DeliberacaoPendente ativa.
2. Zero débito duplo de rate limit: T1 invoca PolicyEngine.avaliar(..., consumir_cota=False).
3. Abstenção Chow-Simplex auditável: toda retenção grava `MOTHER_ABSTENTION` em
   `policy_audit_log`, expõe explicação causal e 2–4 opções onde opção 1 possui
   `recomendada=True` e prefixo `"(Recomendado) "`.
4. Proibição absoluta de bypass: nenhuma resolução humana pode contornar `shell=False`,
   `TerminalToolHarness.validar_argumentos_anti_injection` ou regra `DENY` ativa.
5. Worker assíncrono isolado (`MotherMindConsoleWorker`): garante que inferência HTTP
   lenta jamais bloqueie o loop de renderização TUI (20–30 FPS).
========================================================================================
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from enum import Enum
import json
import logging
import math
import os
import queue
import re
import shlex
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

try:
    from Core.colonia_viva import EstadoColonia, OrquestradorColoniaViva, TarefaColonia
    from Core.escudo_simplex import (
        AdaptadorEspacoBicameral,
        DiagnosticoBootCapacidades,
        DominioOperacional,
        ModoOperacaoSpore,
        OpiniaoSubjetiva,
    )
    from Core.intelligence_gatherer import IntelligenceGatherer
    from Core.policy_engine import DecisaoPolitica, EfeitoPolitica, PolicyEngine
    from Core.telemetria_stream import NivelTelemetria
    from Core.terminal_harness import (
        CausaErroTerminal,
        FichaFerramentaCLI,
        ResultadoExecucaoTerminal,
        TerminalToolHarness,
        _METACARACTERES_INJECTION,
    )
    from Core.vetor_selector import VetorPrioritizado
except ImportError:
    from colonia_viva import EstadoColonia, OrquestradorColoniaViva, TarefaColonia  # type: ignore
    from escudo_simplex import (  # type: ignore
        AdaptadorEspacoBicameral,
        DiagnosticoBootCapacidades,
        DominioOperacional,
        ModoOperacaoSpore,
        OpiniaoSubjetiva,
    )
    from intelligence_gatherer import IntelligenceGatherer  # type: ignore
    from policy_engine import DecisaoPolitica, EfeitoPolitica, PolicyEngine  # type: ignore
    from telemetria_stream import NivelTelemetria  # type: ignore
    from terminal_harness import (  # type: ignore
        CausaErroTerminal,
        FichaFerramentaCLI,
        ResultadoExecucaoTerminal,
        TerminalToolHarness,
        _METACARACTERES_INJECTION,
    )
    from vetor_selector import VetorPrioritizado  # type: ignore

logger = logging.getLogger("Hivemind.ConsoleSoberano")

_VERBOS_ACAO_ATIVA = frozenset({
    "executar",
    "execute",
    "rodar",
    "rode",
    "roda",
    "sondar",
    "sonde",
    "escanear",
    "escaneie",
    "varrer",
    "varra",
    "atacar",
    "ataque",
    "testar",
    "teste",
    "disparar",
    "dispare",
    "lancar",
    "lançar",
    "lance",
    "iniciar_ataque",
    "run",
    "exec",
    "scan",
    "probe",
    "attack",
    "fuzz",
})

_TERMOS_VAGOS_ALVO = frozenset({
    "alvo",
    "alvos",
    "servidor",
    "servidores",
    "host",
    "hosts",
    "maquina",
    "máquina",
    "rede",
    "sistema",
    "algo",
    "isso",
    "aquilo",
    "la",
    "lá",
    "aquele",
    "aquela",
    "destino",
})

_STOPWORDS_PT = frozenset({
    "a", "o", "as", "os", "um", "uma", "de", "do", "da", "dos", "das",
    "em", "no", "na", "nos", "nas", "para", "por", "com", "contra", "sobre",
    "agora", "ja", "já", "porfavor", "favor", "mothermind", "colonia", "colônia",
    "ferramenta", "binario", "binário", "comando", "porta", "port", "on", "in", "at", "to",
})

_RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_RE_HOST_PORTA = re.compile(r"\b((?:(?:\d{1,3}\.){3}\d{1,3})|localhost|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}):(\d{1,5})\b")
_RE_DOMINIO = re.compile(r"\b(?:localhost|(?:[a-zA-Z0-9-]+\.)+(?:local|lan|internal|lab|test|com|org|net|edu|br|io|gov))\b", re.IGNORECASE)
_RE_PORTA_EXPL = re.compile(r"\b(?:porta|port)\s+(\d{1,5})\b", re.IGNORECASE)


class TipoRotaInteracao(str, Enum):
    """Classificação determinística das rotas do Mini-Terminal Soberano."""

    CONTROLE_LOCAL = "CONTROLE_LOCAL"
    CONSULTA_READONLY = "CONSULTA_READONLY"
    ACAO_ATIVA = "ACAO_ATIVA"
    RESOLUCAO_PENDENCIA = "RESOLUCAO_PENDENCIA"


@dataclass(frozen=True)
class ResultadoPreTestes:
    """Telemetria completa dos 4 pré-testes passivos (T1..T4) sem efeitos colaterais."""

    t1_policy_ok: bool
    t1_motivo: str
    t1_decisao: Optional[DecisaoPolitica]
    t2_binario_ok: bool
    t2_cadastrado_registry: bool
    t2_anti_injection_ok: bool
    t2_motivo: str
    t3_colonia_saudavel: bool
    t3_cb_aberto: bool
    t3_motivo: str
    t4_confianca_sprt: float
    t4_divergencia_js: float
    t4_paranoia: float
    t4_hac_ativo: bool
    t4_motivo: str
    ambiguidade_alvo: bool


@dataclass(frozen=True)
class OpcaoDeliberacao:
    """Alternativa estruturada de resolução quando o Portão Soberano se abstém."""

    indice: int
    rotulo: str
    recomendada: bool
    tipo_acao: str
    payload: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DeliberacaoPendente:
    """Pendência de deliberação Chow-Simplex aguardando escolha do operador."""

    deliberacao_id: str
    entrada_original: str
    intencao_alvo: str
    ferramenta: str
    argv_proposto: Tuple[str, ...]
    pre_testes: ResultadoPreTestes
    justificativa_retencao: str
    opcoes: Tuple[OpcaoDeliberacao, ...]
    criado_monotonic_ns: int


@dataclass(frozen=True)
class RespostaSoberana:
    """Resposta estruturada emitida pelo motor cognitivo da MotherMind."""

    rota: TipoRotaInteracao
    executado_autonomamente: bool
    requer_escolha_operador: bool
    modo_motor: str
    resumo_texto: str
    linhas_detalhe: Tuple[str, ...]
    pre_testes: Optional[ResultadoPreTestes] = None
    deliberacao_pendente: Optional[DeliberacaoPendente] = None
    resultado_execucao: Optional[ResultadoExecucaoTerminal] = None
    encerrar_ui: bool = False


def _tokenizar_entrada(linha: str) -> List[str]:
    """Tokeniza linha de comando preservando caminhos Windows e aspas."""
    tokens = shlex.split(linha, posix=(os.name != "nt"))
    limpos: List[str] = []
    for tok in tokens:
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
            limpos.append(tok[1:-1])
        else:
            limpos.append(tok)
    return limpos


def _parse_csv_tokens(valor: Optional[str]) -> Tuple[str, ...]:
    if valor is None:
        return tuple()
    itens = [p.strip() for p in str(valor).split(",") if p.strip()]
    return tuple(itens) if itens else ("*",)


def _parse_csv_portas(valor: Optional[str]) -> Tuple[int, ...]:
    if valor is None or not str(valor).strip():
        return tuple()
    out: List[int] = []
    for part in str(valor).split(","):
        p = part.strip()
        if p:
            out.append(int(p))
    return tuple(out)


def _limpar_args_extra(args_extra: Optional[Sequence[str]]) -> List[str]:
    itens = [str(x) for x in (args_extra or [])]
    if itens and itens[0] == "--":
        itens = itens[1:]
    return itens


def _construir_subparser_silencioso(prog: str) -> argparse.ArgumentParser:
    """Cria ArgumentParser que lança ValueError em vez de escrever em stderr/SystemExit."""

    class _SilentParser(argparse.ArgumentParser):
        def error(self, message: str) -> None:  # type: ignore[override]
            raise ValueError(f"{self.prog}: {message}")

        def print_help(self, file: Any = None) -> None:
            return None

    return _SilentParser(prog=prog, add_help=False)


class ProcessadorSoberanoMotherMind:
    """
    Motor Cognitivo do Mini-Terminal Soberano da MotherMind.
    Aplica roteamento determinístico, bateria passiva T1..T4, Portão Soberano
    Chow-Simplex (Phi(x) and Psi(x)) e deliberação auditável em `policy_audit_log`.
    """

    def __init__(
        self,
        mother: Any,
        colonia: Optional[OrquestradorColoniaViva] = None,
        limiar_confianca: float = 0.85,
        limiar_paranoia: float = 0.80,
        limiar_djs: float = 0.35,
    ) -> None:
        self.mother = mother
        self.colonia = colonia
        self.limiar_confianca = float(limiar_confianca)
        self.limiar_paranoia = float(limiar_paranoia)
        self.limiar_djs = float(limiar_djs)

        self._lock = threading.RLock()
        self._deliberacao_pendente: Optional[DeliberacaoPendente] = None

    def obter_deliberacao_pendente(self) -> Optional[DeliberacaoPendente]:
        with self._lock:
            return self._deliberacao_pendente

    def _emitir_telemetria(
        self,
        nivel: NivelTelemetria,
        mensagem: str,
        dados: Optional[Dict[str, Any]] = None,
    ) -> None:
        stream = getattr(self.mother, "telemetria_stream", None)
        if stream is not None:
            stream.emitir(nivel, mensagem, dados or {})

    def _auditar_soberania(self, acao: str, detalhe: Dict[str, Any]) -> None:
        pe: Optional[PolicyEngine] = getattr(self.mother, "policy_engine", None)
        if pe is not None and hasattr(pe, "registrar_evento_auditoria"):
            try:
                pe.registrar_evento_auditoria(acao, detalhe)
            except (sqlite3.Error, OSError, RuntimeError) as exc:
                logger.warning("[CONSOLE-SOBERANO] Falha ao gravar auditoria '%s': %s", acao, exc)

    def _checar_metacaracteres(self, tokens: Sequence[str], alvo_recurso: str) -> Optional[str]:
        for tok in tokens:
            s = str(tok)
            if any(meta in s for meta in _METACARACTERES_INJECTION):
                return f"Metacaractere proibido detectado no token {s!r}"
        alvo_s = str(alvo_recurso or "")
        if any(meta in alvo_s for meta in _METACARACTERES_INJECTION):
            return f"Metacaractere proibido detectado no alvo {alvo_s!r}"
        return None

    def executar_pre_testes_passivos(
        self,
        ferramenta: str,
        argv: Sequence[str],
        alvo_recurso: str,
        porta: Optional[int] = None,
        dominio: DominioOperacional = DominioOperacional.CLI_TERMINAL,
        ambiguidade_alvo: bool = False,
    ) -> ResultadoPreTestes:
        """
        Executa os 4 pré-testes passivos (T1..T4) sem efeitos colaterais:
        - T1: PolicyEngine dry-run (`consumir_cota=False`);
        - T2: ToolRegistry + resolução de binário + PEP anti-injection;
        - T3: Saúde da Colônia Viva e estado dos Circuit Breakers;
        - T4: Epigenética `?mode=ro` + paranoia real + SPRT (`prontidao_ferramenta`) + D_JS + HAC.
        """
        argv_tupla = tuple(str(a) for a in argv)
        ferr_nome = str(ferramenta or (os.path.basename(argv_tupla[0]) if argv_tupla else "")).strip()
        alvo_limpo = str(alvo_recurso or "local").strip() or "local"
        alvo_epi = f"{alvo_limpo}:{int(porta)}" if porta is not None else alvo_limpo
        modo_str = "rede" if dominio == DominioOperacional.REDE_SONDA else "cli"

        # T1 — PolicyEngine dry-run sem consumir cota de rate-limit
        pe: Optional[PolicyEngine] = getattr(self.mother, "policy_engine", None)
        if pe is not None:
            dec_pol = pe.avaliar(
                alvo_recurso=alvo_limpo,
                ferramenta=ferr_nome or "*",
                porta=porta,
                modo=modo_str,
                consumir_cota=False,
            )
            t1_ok = bool(dec_pol.permitido)
            t1_motivo = str(dec_pol.motivo)
        else:
            dec_pol = None
            t1_ok = False
            t1_motivo = "PolicyEngine indisponível na MotherMind."

        # T2 — ToolRegistry + Binário + PEP Anti-Injection
        harness: Optional[TerminalToolHarness] = getattr(self.mother, "terminal_harness", None)
        ficha: Optional[FichaFerramentaCLI] = None
        if harness is not None and ferr_nome:
            ficha = harness.obter_ferramenta(ferr_nome)
            if ficha is None and os.path.basename(ferr_nome) != ferr_nome:
                ficha = harness.obter_ferramenta(os.path.basename(ferr_nome))

        t2_cadastrado = ficha is not None
        if dominio == DominioOperacional.REDE_SONDA and ferr_nome in ("tcp_sonda", "probe") and len(argv_tupla) <= 1:
            t2_binario_ok = True
        else:
            bin_cand = (
                (ficha.caminho_resolvido or ficha.binario)
                if ficha is not None
                else (argv_tupla[0] if argv_tupla else ferr_nome)
            )
            t2_binario_ok = bool(TerminalToolHarness._resolver_executavel(bin_cand))

        erro_meta = self._checar_metacaracteres(argv_tupla, alvo_limpo)
        erro_pep: Optional[str] = erro_meta
        if erro_pep is None and ficha is not None:
            args_apos_bin = list(argv_tupla[1:]) if len(argv_tupla) > 1 else []
            pref = tuple(getattr(ficha, "prefixo_args", ()) or ())
            if pref and tuple(args_apos_bin[: len(pref)]) == pref:
                args_validar = args_apos_bin[len(pref) :]
            else:
                args_validar = args_apos_bin
            erro_pep = TerminalToolHarness.validar_argumentos_anti_injection(args_validar, ficha)

        t2_anti_inj_ok = erro_pep is None
        motivos_t2: List[str] = []
        if not t2_anti_inj_ok and erro_pep:
            motivos_t2.append(erro_pep)
        if not t2_binario_ok:
            motivos_t2.append(f"Binário '{argv_tupla[0] if argv_tupla else ferr_nome}' não encontrado no PATH/filesystem.")
        if not t2_cadastrado:
            motivos_t2.append(f"Ferramenta '{ferr_nome or '?'}' não cadastrada no tool_registry.")
        t2_motivo = "OK" if not motivos_t2 else " | ".join(motivos_t2)

        # T3 — Saúde da Colônia e Circuit Breaker
        t3_saudavel = True
        t3_cb_aberto = False
        t3_motivo = "Execução direta via MotherMind (sem pool swarm vinculado)."
        if self.colonia is not None:
            tel = self.colonia.obter_telemetria()
            chaves_cb_cand = {
                f"{alvo_limpo}:{int(porta)}|{ferr_nome}" if porta is not None else f"{alvo_limpo}|{ferr_nome}",
                f"{alvo_limpo}|{ferr_nome}",
            }
            cbs_ativos = set(tel.circuit_breakers_abertos)
            t3_cb_aberto = any(
                (cb in chaves_cb_cand)
                or cb.startswith(f"{alvo_epi}|")
                or (porta is None and cb.startswith(f"{alvo_limpo}|"))
                for cb in cbs_ativos
            )
            motivos_t3: List[str] = []
            if t3_cb_aberto:
                motivos_t3.append(f"Circuit Breaker aberto para '{alvo_epi}'")
            if tel.pausado:
                t3_saudavel = False
                motivos_t3.append("Colônia pausada (use 'swarm resume')")
            elif not tel.ativo:
                t3_saudavel = False
                motivos_t3.append("Colônia parada (use 'swarm start')")
            if tel.max_spores <= 0:
                t3_saudavel = False
                motivos_t3.append("max_spores <= 0")
            if tel.fila_pendente >= max(1, tel.capacidade_fila):
                t3_saudavel = False
                motivos_t3.append(f"Fila saturada ({tel.fila_pendente}/{tel.capacidade_fila})")
            if t3_cb_aberto:
                t3_saudavel = False
            t3_motivo = "OK" if not motivos_t3 else " | ".join(motivos_t3)

        # T4 — Epigenética (?mode=ro) + Paranoia real + SPRT + D_JS + HAC
        def _ler_epi(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
            return self.mother.epigenetica_updater.carregar_anticorpos_relevantes(
                0,
                ferr_nome or alvo_epi,
                conn,
                db_lock=None,
                alvo_recurso=alvo_epi,
            )

        historico_anti = self.mother.db_gateway.executar_leitura(_ler_epi)

        modo_sp = (
            ModoOperacaoSpore.REDE_SONDA
            if dominio == DominioOperacional.REDE_SONDA
            else ModoOperacaoSpore.CLI_EXECUCAO
        )
        acao_dom = "REDE_SONDAR" if dominio == DominioOperacional.REDE_SONDA else "CLI_EXECUTAR"

        with self.mother._state_lock:
            yuki_ativo = self.mother.yuki
            nythral_ativo = self.mother.nythral
            hac_ativo = bool(self.mother.escudo_rta.modo_contingencia_hac)

        intel = IntelligenceGatherer().analisar_recurso_portatil(
            alvo_recurso=alvo_limpo,
            porta=porta,
            tipo_recurso=modo_str,
            ferramenta=(
                argv_tupla[0]
                if (argv_tupla and dominio == DominioOperacional.CLI_TERMINAL)
                else (ferr_nome or None)
            ),
            historico_epigenetico=historico_anti,
            circuit_breaker_aberto=t3_cb_aberto,
            modo_contingencia_hac=hac_ativo,
        )
        paranoia_val = float(getattr(intel, "nivel_paranoia_inicial", 0.0))

        candidatos = [
            VetorPrioritizado(
                nome=acao_dom,
                confianca_estimada=0.88 if t1_ok else 0.05,
                justificativa="Pré-teste passivo do Portão Soberano",
                requer_cfg_registro=False,
                compativel_com_acg=True,
            )
        ]
        perfil_default = "assimilador"
        skills_chassi = nythral_ativo.montar_skill(perfil_default)
        with self.mother._state_lock:
            prop_yuki = AdaptadorEspacoBicameral.projetar_yuki(
                yuki=yuki_ativo, intel=intel, modo=modo_sp, perfil=perfil_default, skills=skills_chassi
            )
            prop_nythral = AdaptadorEspacoBicameral.projetar_nythral(
                nythral=nythral_ativo, vetores_candidatos=candidatos, intel=intel, modo=modo_sp
            )
            if prop_yuki.opiniao.incerteza < 0.95 and prop_nythral.opiniao.incerteza < 0.95:
                d_js = float(
                    AdaptadorEspacoBicameral.divergencia_js(
                        prop_yuki.distribuicao, prop_nythral.distribuicao
                    )
                )
            else:
                d_js = 0.0
            op_fundida = OpiniaoSubjetiva.fusao_media(
                prop_yuki.opiniao, prop_nythral.opiniao
            )
            prontidao_ok = bool(t2_binario_ok and t2_cadastrado and t2_anti_inj_ok)
            log_odds = float(
                self.mother.escudo_rta._calcular_log_odds_sprt_cli_rede(
                    dominio=dominio,
                    alvo_recurso=alvo_epi,
                    ferramenta_alvo=ferr_nome,
                    decisao_politica=dec_pol,
                    historico_epigenetico=historico_anti,
                    opiniao_fundida=op_fundida,
                    intel=intel,
                    prontidao_ferramenta=prontidao_ok,
                )
            )

        z_clamp = max(-60.0, min(60.0, log_odds))
        conf_sprt = 1.0 / (1.0 + math.exp(-z_clamp))
        t4_motivo = (
            f"SPRT P={conf_sprt:.3f} (L={log_odds:+.2f}), D_JS={d_js:.3f}, "
            f"Paranoia={paranoia_val:.2f}, HAC={'ATIVO' if hac_ativo else 'NORMAL'}, "
            f"Prontidão={'OK' if prontidao_ok else 'PENDENTE'}"
        )

        return ResultadoPreTestes(
            t1_policy_ok=t1_ok,
            t1_motivo=t1_motivo,
            t1_decisao=dec_pol,
            t2_binario_ok=t2_binario_ok,
            t2_cadastrado_registry=t2_cadastrado,
            t2_anti_injection_ok=t2_anti_inj_ok,
            t2_motivo=t2_motivo,
            t3_colonia_saudavel=t3_saudavel,
            t3_cb_aberto=t3_cb_aberto,
            t3_motivo=t3_motivo,
            t4_confianca_sprt=round(conf_sprt, 4),
            t4_divergencia_js=round(d_js, 4),
            t4_paranoia=round(paranoia_val, 3),
            t4_hac_ativo=hac_ativo,
            t4_motivo=t4_motivo,
            ambiguidade_alvo=bool(ambiguidade_alvo),
        )

    def _coletar_resumo_estado_real(self) -> Tuple[str, List[str]]:
        """Coleta métricas 100% reais da Colônia, PolicyEngine, ToolRegistry e Escudo."""
        linhas: List[str] = []
        pe: Optional[PolicyEngine] = getattr(self.mother, "policy_engine", None)
        harness: Optional[TerminalToolHarness] = getattr(self.mother, "terminal_harness", None)

        if self.colonia is not None:
            tel = self.colonia.obter_telemetria()
            estado_col = "PAUSADA" if tel.pausado else ("ATIVA" if tel.ativo else "PARADA")
            linhas.append(
                f"Colônia={estado_col} | max_spores={tel.max_spores} | "
                f"exec={tel.spores_executando} dorm={tel.spores_dormindo} paus={tel.spores_pausados} | "
                f"fila={tel.fila_pendente}/{tel.capacidade_fila}"
            )
            linhas.append(
                f"Paranoia={tel.paranoia_colonia:.2f} | SPRT={tel.confianca_media_sprt:.2f} | "
                f"HAC={'ATIVO' if tel.modo_contingencia_hac else 'NORMAL'} | "
                f"CB_abertos={list(tel.circuit_breakers_abertos)}"
            )
        else:
            hac = bool(getattr(self.mother.escudo_rta, "modo_contingencia_hac", False))
            linhas.append(f"Colônia=NAO_VINCULADA | Escudo HAC={'ATIVO' if hac else 'NORMAL'}")

        if pe is not None:
            regras = pe.listar_regras(apenas_ativas=True)
            cfg = pe.obter_config_colonia()
            linhas.append(
                f"PolicyEngine: {len(regras)} regra(s) ativa(s) | "
                f"max_spores_db={cfg.max_spores} | rate_global={cfg.rate_limit_global_por_min}/min"
            )
        if harness is not None:
            tools = harness.listar_ferramentas()
            nomes = ", ".join(t.nome for t in tools[:8]) if tools else "(nenhuma)"
            linhas.append(f"ToolRegistry: {len(tools)} ferramenta(s) [{nomes}]")

        dec_esc = (
            self.mother.obter_telemetria_escudo()
            if hasattr(self.mother, "obter_telemetria_escudo")
            else None
        )
        if dec_esc is not None:
            linhas.append(
                f"Último Escudo: alvo={dec_esc.chave_recurso} estado={dec_esc.estado_rta} "
                f"P={dec_esc.probabilidade_posterior:.3f} paranoia={dec_esc.paranoia:.2f}"
            )

        resumo = linhas[0] if linhas else "Estado operacional coletado."
        return resumo, linhas

    def _consultar_llm_local_readonly(self, pergunta: str, contexto_linhas: Sequence[str]) -> Tuple[str, str]:
        """
        Consulta endpoint HTTP loopback configurado (OllamaAdapter / 127.0.0.1) em rota read-only
        sem proxy de sistema, caindo determinísticamente para CORTEX_SIMBOLICO_CAUSAL_NATIVO.
        """
        adapter = getattr(self.mother, "llm_adapter", None)
        endpoint = ""
        modelo = os.environ.get("HIVEMIND_OLLAMA_MODEL", "mothermind")
        timeout_http = 2.0
        if adapter is not None and hasattr(adapter, "endpoint_url"):
            endpoint = str(getattr(adapter, "endpoint_url", "") or "").rstrip("/")
            modelo = str(getattr(adapter, "modelo", modelo) or modelo)
            timeout_http = max(0.3, min(10.0, float(getattr(adapter, "timeout_segundos", 2.0))))
        if not endpoint:
            delib = self.mother.deliberar_em_linguagem_natural(pergunta)
            return str(delib.get("modo_motor", "CORTEX_SIMBOLICO_CAUSAL_NATIVO")), str(
                delib.get("resposta_deliberativa", "")
            )

        parsed = urllib.parse.urlparse(endpoint)
        host = (parsed.hostname or "").strip().lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if host not in ("127.0.0.1", "localhost", "::1"):
            delib = self.mother.deliberar_em_linguagem_natural(pergunta)
            return str(delib.get("modo_motor", "CORTEX_SIMBOLICO_CAUSAL_NATIVO")), str(
                delib.get("resposta_deliberativa", "")
            )

        prompt_txt = (
            "Você é a MotherMind do projeto HIVEMIND (UFU/FACOM). "
            "Responda de forma técnica e concisa usando apenas os dados reais abaixo.\n"
            + "\n".join(contexto_linhas)
            + f"\nPergunta do operador: {pergunta}"
        )
        payload = json.dumps(
            {"model": modelo, "prompt": prompt_txt, "stream": False},
            ensure_ascii=False,
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{endpoint}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=timeout_http) as resp:
                corpo = resp.read().decode("utf-8", errors="replace")
            dados = json.loads(corpo) if corpo.strip() else {}
            texto = str(dados.get("response") or dados.get("justificativa") or dados.get("decisao") or "").strip()
            if texto:
                return f"LLM_LOCAL_OLLAMA_{port}", texto
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            if hasattr(exc, "close"):
                try:
                    exc.close()
                except OSError as close_exc:
                    logger.debug("Falha ao fechar HTTPError: %s", close_exc)
            logger.debug("[CONSOLE-SOBERANO] Fallback simbólico após falha HTTP local %s: %s", endpoint, exc)

        delib = self.mother.deliberar_em_linguagem_natural(pergunta)
        return "CORTEX_SIMBOLICO_CAUSAL_NATIVO", str(delib.get("resposta_deliberativa", ""))

    def _executar_controle_policy(self, rest: Sequence[str]) -> RespostaSoberana:
        pe: PolicyEngine = self.mother.policy_engine
        if not rest:
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONTROLE_LOCAL,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="CONTROLE_LOCAL",
                resumo_texto="Uso: policy <list|create|get|update|enable|disable|delete|clear-all|config-get|config-set>",
                linhas_detalhe=(),
            )
        acao = rest[0].lower()
        sub = rest[1:]
        try:
            if acao == "list":
                apenas_ativas = "--ativas" in sub
                regras = pe.listar_regras(apenas_ativas=apenas_ativas)
                linhas = [
                    f"#{r.id} [{r.efeito.value}] {r.nome} prio={r.prioridade} ativa={r.ativa} "
                    f"alvos={','.join(r.escopo_alvos)} tools={','.join(r.ferramentas)}"
                    for r in regras
                ]
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[POLICY-LIST] {len(regras)} regra(s).",
                    linhas_detalhe=tuple(linhas),
                )
            if acao == "create":
                p = _construir_subparser_silencioso("policy create")
                p.add_argument("--nome", required=True)
                p.add_argument("--efeito", required=True, choices=("ALLOW", "DENY"))
                p.add_argument("--alvos", default="*")
                p.add_argument("--portas", default="")
                p.add_argument("--ferramentas", default="*")
                p.add_argument("--prioridade", type=int, default=100)
                p.add_argument("--rate-limit", type=int, default=0)
                p.add_argument("--timeout-max", type=float, default=0.0)
                p.add_argument("--inativa", action="store_true")
                p.add_argument("--descricao", default="")
                ns = p.parse_args(list(sub))
                regra = pe.criar_regra(
                    nome=ns.nome,
                    efeito=EfeitoPolitica(ns.efeito),
                    escopo_alvos=_parse_csv_tokens(ns.alvos),
                    portas=_parse_csv_portas(ns.portas),
                    ferramentas=_parse_csv_tokens(ns.ferramentas),
                    prioridade=int(ns.prioridade),
                    rate_limit_por_min=int(ns.rate_limit),
                    timeout_max_s=float(ns.timeout_max),
                    ativa=not bool(ns.inativa),
                    descricao=str(ns.descricao),
                )
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[POLICY-CREATE] #{regra.id} '{regra.nome}' ({regra.efeito.value}) criada.",
                    linhas_detalhe=(f"alvos={regra.escopo_alvos} tools={regra.ferramentas} prio={regra.prioridade}",),
                )
            if acao == "update":
                p = _construir_subparser_silencioso("policy update")
                p.add_argument("identificador", nargs="?", default=None)
                p.add_argument("--id", default=None)
                p.add_argument("--novo-nome", default=None)
                p.add_argument("--efeito", choices=("ALLOW", "DENY"), default=None)
                p.add_argument("--alvos", default=None)
                p.add_argument("--portas", default=None)
                p.add_argument("--ferramentas", default=None)
                p.add_argument("--prioridade", type=int, default=None)
                p.add_argument("--rate-limit", type=int, default=None)
                p.add_argument("--timeout-max", type=float, default=None)
                p.add_argument("--ativa", choices=("true", "false", "1", "0"), default=None)
                p.add_argument("--descricao", default=None)
                ns = p.parse_args(list(sub))
                raw_id = ns.id or ns.identificador
                if not raw_id:
                    raise ValueError("Informe ID ou nome para 'policy update'.")
                ident_u: Union[int, str] = int(raw_id) if str(raw_id).isdigit() else str(raw_id)
                campos: Dict[str, Any] = {}
                if ns.novo_nome is not None:
                    campos["nome"] = ns.novo_nome
                if ns.efeito is not None:
                    campos["efeito"] = EfeitoPolitica(ns.efeito)
                if ns.alvos is not None:
                    campos["escopo_alvos"] = _parse_csv_tokens(ns.alvos)
                if ns.portas is not None:
                    campos["portas"] = _parse_csv_portas(ns.portas)
                if ns.ferramentas is not None:
                    campos["ferramentas"] = _parse_csv_tokens(ns.ferramentas)
                if ns.prioridade is not None:
                    campos["prioridade"] = int(ns.prioridade)
                if ns.rate_limit is not None:
                    campos["rate_limit_por_min"] = int(ns.rate_limit)
                if ns.timeout_max is not None:
                    campos["timeout_max_s"] = float(ns.timeout_max)
                if ns.ativa is not None:
                    campos["ativa"] = ns.ativa in ("true", "1")
                if ns.descricao is not None:
                    campos["descricao"] = str(ns.descricao)
                regra_u = pe.editar_regra(ident_u, **campos)
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[POLICY-UPDATE] #{regra_u.id} '{regra_u.nome}' ({regra_u.efeito.value}) atualizada.",
                    linhas_detalhe=(f"prio={regra_u.prioridade} ativa={regra_u.ativa} alvos={regra_u.escopo_alvos}",),
                )
            if acao in ("get", "enable", "disable", "delete"):
                p = _construir_subparser_silencioso(f"policy {acao}")
                p.add_argument("identificador", nargs="?", default=None)
                p.add_argument("--id", default=None)
                ns = p.parse_args(list(sub))
                raw_id = ns.id or ns.identificador
                if not raw_id:
                    raise ValueError(f"Informe ID ou nome para 'policy {acao}'.")
                ident: Union[int, str] = int(raw_id) if str(raw_id).isdigit() else str(raw_id)
                if acao == "get":
                    r = pe.obter_regra(ident)
                    if r is None:
                        raise LookupError(f"Regra '{ident}' não encontrada.")
                    return RespostaSoberana(
                        rota=TipoRotaInteracao.CONTROLE_LOCAL,
                        executado_autonomamente=True,
                        requer_escolha_operador=False,
                        modo_motor="CONTROLE_LOCAL",
                        resumo_texto=f"[POLICY-GET] #{r.id} {r.nome} ({r.efeito.value}) ativa={r.ativa}",
                        linhas_detalhe=(f"alvos={r.escopo_alvos} portas={r.portas} tools={r.ferramentas}",),
                    )
                if acao == "enable":
                    r = pe.definir_ativa(ident, True)
                    return RespostaSoberana(
                        rota=TipoRotaInteracao.CONTROLE_LOCAL,
                        executado_autonomamente=True,
                        requer_escolha_operador=False,
                        modo_motor="CONTROLE_LOCAL",
                        resumo_texto=f"[POLICY-ENABLE] #{r.id} '{r.nome}' ativada.",
                        linhas_detalhe=(),
                    )
                if acao == "disable":
                    r = pe.definir_ativa(ident, False)
                    return RespostaSoberana(
                        rota=TipoRotaInteracao.CONTROLE_LOCAL,
                        executado_autonomamente=True,
                        requer_escolha_operador=False,
                        modo_motor="CONTROLE_LOCAL",
                        resumo_texto=f"[POLICY-DISABLE] #{r.id} '{r.nome}' desativada.",
                        linhas_detalhe=(),
                    )
                apagou = pe.remover_regra(ident)
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=apagou,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[POLICY-DELETE] '{ident}' removida={apagou}.",
                    linhas_detalhe=(),
                )
            if acao == "clear-all":
                tot = pe.limpar_todas_regras()
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[POLICY-CLEAR-ALL] {tot} regra(s) removida(s).",
                    linhas_detalhe=(),
                )
            if acao == "config-get":
                cfg = pe.obter_config_colonia()
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=(
                        f"[POLICY-CONFIG] max_spores={cfg.max_spores} fila={cfg.capacidade_fila} "
                        f"timeout={cfg.default_timeout_s}s rate_global={cfg.rate_limit_global_por_min}/min"
                    ),
                    linhas_detalhe=(f"cb_limiar={cfg.cb_limiar_falhas} cb_janela={cfg.cb_janela_reset_s}s",),
                )
            if acao == "config-set":
                p = _construir_subparser_silencioso("policy config-set")
                p.add_argument("--max-spores", type=int, default=None)
                p.add_argument("--capacidade-fila", type=int, default=None)
                p.add_argument("--default-timeout", type=float, default=None)
                p.add_argument("--rate-limit-global", type=int, default=None)
                p.add_argument("--cb-limiar", type=int, default=None)
                p.add_argument("--cb-janela", type=float, default=None)
                ns = p.parse_args(list(sub))
                cfg = pe.atualizar_config_colonia(
                    max_spores=ns.max_spores,
                    capacidade_fila=ns.capacidade_fila,
                    default_timeout_s=ns.default_timeout,
                    rate_limit_global_por_min=ns.rate_limit_global,
                    cb_limiar_falhas=ns.cb_limiar,
                    cb_janela_reset_s=ns.cb_janela,
                )
                if ns.max_spores is not None and self.colonia is not None:
                    self.colonia.redimensionar_pool(cfg.max_spores)
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[POLICY-CONFIG-SET] max_spores={cfg.max_spores} fila={cfg.capacidade_fila}",
                    linhas_detalhe=(),
                )
            raise ValueError(f"Subcomando policy desconhecido: {acao}")
        except (ValueError, LookupError, RuntimeError, sqlite3.Error) as exc:
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONTROLE_LOCAL,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="CONTROLE_LOCAL",
                resumo_texto=f"[POLICY-ERRO] {exc}",
                linhas_detalhe=(),
            )

    def _executar_controle_tool_local(self, rest: Sequence[str]) -> RespostaSoberana:
        harness: TerminalToolHarness = self.mother.terminal_harness
        acao = rest[0].lower() if rest else "list"
        sub = rest[1:]
        try:
            if acao == "list":
                fichas = harness.listar_ferramentas()
                linhas = [
                    f"{f.nome} -> {f.binario} (flags={len(f.flags_descobertas)} usos={f.usos} ok={f.sucessos})"
                    for f in fichas
                ]
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[TOOL-LIST] {len(fichas)} ferramenta(s) registrada(s).",
                    linhas_detalhe=tuple(linhas),
                )
            if acao == "info":
                nome_t = sub[0] if sub and not sub[0].startswith("-") else ""
                if "--nome" in sub:
                    idx = sub.index("--nome")
                    nome_t = sub[idx + 1] if idx + 1 < len(sub) else nome_t
                if not nome_t:
                    raise ValueError("Uso: tool info <nome>")
                ficha = harness.obter_ferramenta(nome_t)
                if ficha is None:
                    raise ValueError(f"Ferramenta '{nome_t}' não encontrada no tool_registry.")
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[TOOL-INFO:{ficha.nome}] bin={ficha.binario} flags={len(ficha.flags_descobertas)}",
                    linhas_detalhe=(
                        f"caminho={ficha.caminho_resolvido}",
                        f"prefixo={list(ficha.prefixo_args)} usos={ficha.usos} sucessos={ficha.sucessos}",
                        f"flags={', '.join(ficha.flags_descobertas[:12])}",
                    ),
                )
            if acao == "forget":
                nome_t = sub[0] if sub and not sub[0].startswith("-") else ""
                if "--nome" in sub:
                    idx = sub.index("--nome")
                    nome_t = sub[idx + 1] if idx + 1 < len(sub) else nome_t
                if not nome_t:
                    raise ValueError("Uso: tool forget <nome>")
                apagou = harness.esquecer_ferramenta(nome_t)
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=apagou,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[TOOL-FORGET:{nome_t}] removida={apagou}",
                    linhas_detalhe=(),
                )
            if acao == "learn":
                p = _construir_subparser_silencioso("tool learn")
                p.add_argument("--nome", required=True)
                p.add_argument("--binario", required=True)
                p.add_argument("--prefixo-args", default=None)
                p.add_argument("--alvo", default="local")
                p.add_argument("--timeout", type=float, default=10.0)
                p.add_argument("--max-tentativas", type=int, default=3)
                p.add_argument("--exigir-json", action="store_true")
                p.add_argument("args_extra", nargs=argparse.REMAINDER)
                ns = p.parse_args(list(sub))
                pref = tuple(_tokenizar_entrada(ns.prefixo_args)) if ns.prefixo_args else ()
                args_ex = _limpar_args_extra(ns.args_extra)
                ficha = harness.registrar_ferramenta(
                    nome=ns.nome, binario=ns.binario, usar_help=True, prefixo_args=pref
                )
                if args_ex:
                    res, ficha, impasse = harness.aprender_e_executar(
                        nome_tool=ns.nome,
                        args_iniciais=args_ex,
                        alvo_recurso=str(ns.alvo),
                        max_tentativas=int(ns.max_tentativas),
                        timeout_s=float(ns.timeout),
                        exigir_json=bool(ns.exigir_json),
                        prefixo_args=pref,
                    )
                    return RespostaSoberana(
                        rota=TipoRotaInteracao.CONTROLE_LOCAL,
                        executado_autonomamente=(res.causa == CausaErroTerminal.SUCESSO),
                        requer_escolha_operador=False,
                        modo_motor="CONTROLE_LOCAL",
                        resumo_texto=f"[TOOL-LEARN:{ficha.nome}] causa={res.causa.value} flags={len(ficha.flags_descobertas)}",
                        linhas_detalhe=(f"impasse={impasse.status_epistemico if impasse else 'NENHUM'}",),
                        resultado_execucao=res,
                    )
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[TOOL-LEARN:{ficha.nome}] cadastrada com {len(ficha.flags_descobertas)} flag(s).",
                    linhas_detalhe=(f"bin={ficha.caminho_resolvido or ficha.binario}",),
                )
            raise ValueError(f"Subcomando tool local desconhecido: {acao}")
        except (ValueError, PermissionError, RuntimeError, OSError, sqlite3.Error) as exc:
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONTROLE_LOCAL,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="CONTROLE_LOCAL",
                resumo_texto=f"[TOOL-ERRO] {exc}",
                linhas_detalhe=(),
            )

    def _executar_controle_db(self, rest: Sequence[str]) -> RespostaSoberana:
        acao = rest[0].lower() if rest else "integrity"
        try:
            if acao == "checkpoint":
                busy, log_f, ckpt_f = self.mother.db_gateway.checkpoint_truncar(estrito=True)
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[DB-CHECKPOINT] TRUNCATE OK (busy={busy}, log={log_f}, ckpt={ckpt_f})",
                    linhas_detalhe=(),
                )
            if acao == "integrity":
                res_int = self.mother.db_gateway.executar_leitura(
                    lambda conn: str((conn.execute("PRAGMA integrity_check").fetchone() or ("erro",))[0])
                )
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=(res_int.lower() == "ok"),
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[DB-INTEGRITY] {res_int}",
                    linhas_detalhe=(),
                )
            if acao == "snapshot":
                p = _construir_subparser_silencioso("db snapshot")
                p.add_argument("--out", required=True)
                ns = p.parse_args(list(rest[1:]))
                destino = self.mother.db_gateway.gerar_snapshot_portatil(str(ns.out))
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[DB-SNAPSHOT] Gerado em '{destino}'",
                    linhas_detalhe=(),
                )
            raise ValueError(f"Subcomando db desconhecido: {acao}")
        except (ValueError, RuntimeError, OSError, sqlite3.Error) as exc:
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONTROLE_LOCAL,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="CONTROLE_LOCAL",
                resumo_texto=f"[DB-ERRO] {exc}",
                linhas_detalhe=(),
            )

    def _executar_controle_swarm(self, rest: Sequence[str]) -> RespostaSoberana:
        if self.colonia is None:
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONTROLE_LOCAL,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="CONTROLE_LOCAL",
                resumo_texto="[SWARM] Nenhum OrquestradorColoniaViva vinculado.",
                linhas_detalhe=(),
            )
        sub = rest[0].lower() if rest else "status"
        try:
            if sub == "start":
                self.colonia.iniciar()
                tel = self.colonia.obter_telemetria()
                est = "PAUSADA" if tel.pausado else ("ATIVA" if tel.ativo else "PARADA")
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[SWARM-START] estado={est} max_spores={tel.max_spores}",
                    linhas_detalhe=(),
                )
            if sub == "pause":
                self.colonia.pausar()
                tel = self.colonia.obter_telemetria()
                est = "PAUSADA" if tel.pausado else ("ATIVA" if tel.ativo else "PARADA")
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[SWARM-PAUSE] estado={est} pausados={tel.spores_pausados}",
                    linhas_detalhe=(),
                )
            if sub == "resume":
                self.colonia.retomar()
                tel = self.colonia.obter_telemetria()
                est = "PAUSADA" if tel.pausado else ("ATIVA" if tel.ativo else "PARADA")
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[SWARM-RESUME] estado={est} dormindo={tel.spores_dormindo}",
                    linhas_detalhe=(),
                )
            if sub == "stop":
                self.colonia.parar(aguardar_s=5.0)
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto="[SWARM-STOP] Colônia encerrada com limpeza de subprocessos.",
                    linhas_detalhe=(),
                )
            if sub == "scale":
                if len(rest) < 2 or not str(rest[1]).isdigit():
                    raise ValueError("Uso: swarm scale <N>")
                novo = self.colonia.redimensionar_pool(int(rest[1]))
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONTROLE_LOCAL",
                    resumo_texto=f"[SWARM-SCALE] max_spores ajustado para {novo}.",
                    linhas_detalhe=(),
                )
            if sub == "status":
                resumo, linhas = self._coletar_resumo_estado_real()
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONSULTA_READONLY,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONSULTA_READONLY",
                    resumo_texto=f"[SWARM-STATUS] {resumo}",
                    linhas_detalhe=tuple(linhas),
                )
            raise ValueError(f"Subcomando swarm desconhecido: {sub}")
        except (ValueError, RuntimeError, sqlite3.Error) as exc:
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONTROLE_LOCAL,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="CONTROLE_LOCAL",
                resumo_texto=f"[SWARM-ERRO] {exc}",
                linhas_detalhe=(),
            )

    def _extrair_intencao_ativa(
        self, texto: str, tokens: Sequence[str]
    ) -> Tuple[str, Tuple[str, ...], str, Optional[int], DominioOperacional, bool, Optional[float]]:
        """
        Extrai `(ferramenta, argv, alvo_recurso, porta, dominio, ambiguidade_alvo, timeout_s)`
        tanto de comandos estruturados (`tool run`, `swarm run`) quanto de linguagem natural.
        """
        head = tokens[0].lstrip("/").lower() if tokens else ""
        harness: Optional[TerminalToolHarness] = getattr(self.mother, "terminal_harness", None)

        if head == "tool" and len(tokens) >= 2 and tokens[1].lower() == "run":
            p = _construir_subparser_silencioso("tool run")
            p.add_argument("--nome", default=None)
            p.add_argument("--binario", default=None)
            p.add_argument("--alvo", default=None)
            p.add_argument("--porta", type=int, default=None)
            p.add_argument("--dominio", choices=("cli", "rede"), default="cli")
            p.add_argument("--timeout", type=float, default=None)
            p.add_argument("--aprender", action="store_true")
            p.add_argument("args_extra", nargs=argparse.REMAINDER)
            ns = p.parse_args(list(tokens[2:]))
            args_in = _limpar_args_extra(ns.args_extra)
            nome = ns.nome
            binario = ns.binario
            ficha = harness.obter_ferramenta(nome) if (harness is not None and nome) else None
            dom = DominioOperacional.REDE_SONDA if ns.dominio == "rede" else DominioOperacional.CLI_TERMINAL
            if dom == DominioOperacional.REDE_SONDA and not binario and not nome:
                binario = "tcp_sonda"
                nome = "tcp_sonda"
            if not binario:
                binario = ficha.binario if ficha is not None else (nome or "")
            if (
                ficha is not None
                and getattr(ficha, "prefixo_args", ())
                and tuple(args_in[: len(ficha.prefixo_args)]) != ficha.prefixo_args
            ):
                args_in = [*ficha.prefixo_args, *args_in]
            ferr_nome = str(nome or os.path.basename(str(binario))).strip()
            alvo = str(ns.alvo or "").strip()
            ambig = (not ferr_nome) or (not alvo)
            if not alvo:
                alvo = "local"
            argv_cmd = tuple([str(binario), *args_in]) if binario else tuple()
            return ferr_nome, argv_cmd, alvo, ns.porta, dom, ambig, ns.timeout

        if head == "swarm" and len(tokens) >= 2 and tokens[1].lower() == "run":
            p = _construir_subparser_silencioso("swarm run")
            p.add_argument("--alvos", default="")
            p.add_argument("--ferramenta", default=None)
            p.add_argument("--cmd", default="")
            p.add_argument("--porta", type=int, default=None)
            p.add_argument("--dominio", choices=("cli", "rede"), default="cli")
            p.add_argument("--timeout", type=float, default=15.0)
            p.add_argument("args_extra", nargs=argparse.REMAINDER)
            ns = p.parse_args(list(tokens[2:]))
            alvos = [a.strip() for a in str(ns.alvos).split(",") if a.strip()]
            alvo = alvos[0] if alvos else ""
            dom = DominioOperacional.REDE_SONDA if ns.dominio == "rede" else DominioOperacional.CLI_TERMINAL
            ferr_nome = str(ns.ferramenta or "").strip()
            ficha = harness.obter_ferramenta(ferr_nome) if (harness is not None and ferr_nome) else None
            extras = _limpar_args_extra(ns.args_extra)
            cmd_toks = _tokenizar_entrada(ns.cmd) if str(ns.cmd).strip() else []
            args_in = cmd_toks + extras
            binario = ficha.binario if ficha is not None else ferr_nome
            if (
                ficha is not None
                and getattr(ficha, "prefixo_args", ())
                and tuple(args_in[: len(ficha.prefixo_args)]) != ficha.prefixo_args
            ):
                args_in = [*ficha.prefixo_args, *args_in]
            ambig = (not alvo) or (not ferr_nome)
            if not alvo:
                alvo = "local"
            argv_cmd = tuple([binario, *args_in]) if binario else tuple()
            return ferr_nome, argv_cmd, alvo, ns.porta, dom, ambig, ns.timeout

        # Linguagem natural com intenção ativa
        txt_orig = texto.strip()
        porta: Optional[int] = None
        alvo_detectado = ""

        m_hp = _RE_HOST_PORTA.search(txt_orig)
        if m_hp:
            alvo_detectado = m_hp.group(1)
            porta = int(m_hp.group(2))
        else:
            m_ip = _RE_IPV4.search(txt_orig)
            if m_ip:
                alvo_detectado = m_ip.group(0)
            else:
                m_dom = _RE_DOMINIO.search(txt_orig)
                if m_dom:
                    alvo_detectado = m_dom.group(0)
                elif re.search(r"\blocal\b", txt_orig, re.IGNORECASE):
                    alvo_detectado = "local"

        if porta is None:
            m_p = _RE_PORTA_EXPL.search(txt_orig)
            if m_p:
                porta = int(m_p.group(1))

        # Separa argumentos explícitos após '--' se fornecidos em linguagem natural
        args_extra_nl: List[str] = []
        toks_sem_extra = list(tokens)
        if "--" in toks_sem_extra:
            idx_sep = toks_sem_extra.index("--")
            args_extra_nl = toks_sem_extra[idx_sep + 1 :]
            toks_sem_extra = toks_sem_extra[:idx_sep]

        fichas_reg: Dict[str, FichaFerramentaCLI] = {}
        if harness is not None:
            for f in harness.listar_ferramentas():
                fichas_reg[f.nome.lower()] = f

        ferr_encontrada = ""
        ficha_sel: Optional[FichaFerramentaCLI] = None
        for tok in toks_sem_extra[1:]:
            t_low = tok.lower().strip(",.?!:")
            if t_low in fichas_reg:
                ficha_sel = fichas_reg[t_low]
                ferr_encontrada = ficha_sel.nome
                break

        if not ferr_encontrada:
            for tok in toks_sem_extra[1:]:
                t_clean = tok.strip(",.?!:")
                t_low = t_clean.lower()
                if (
                    not t_clean
                    or t_low in _STOPWORDS_PT
                    or t_low in _VERBOS_ACAO_ATIVA
                    or t_low in _TERMOS_VAGOS_ALVO
                    or t_clean == alvo_detectado
                    or (alvo_detectado and t_clean.startswith(f"{alvo_detectado}:"))
                    or t_clean.isdigit()
                    or t_clean.startswith("-")
                ):
                    continue
                ferr_encontrada = t_clean
                break

        dom_nl = (
            DominioOperacional.REDE_SONDA
            if (porta is not None or any(w in txt_orig.lower() for w in ("sondar", "porta", "tcp", "escanear", "scan", "probe")))
            and not ferr_encontrada
            else DominioOperacional.CLI_TERMINAL
        )
        if dom_nl == DominioOperacional.REDE_SONDA and not ferr_encontrada and porta is not None:
            ferr_encontrada = "tcp_sonda"

        ambiguidade = (not alvo_detectado) or (not ferr_encontrada)
        alvo_final = alvo_detectado or "alvo_indefinido"
        if ficha_sel is not None:
            argv_nl = tuple([ficha_sel.binario, *ficha_sel.prefixo_args, *args_extra_nl])
        elif ferr_encontrada:
            argv_nl = tuple([ferr_encontrada, *args_extra_nl])
        else:
            argv_nl = tuple(args_extra_nl)
        return ferr_encontrada, argv_nl, alvo_final, porta, dom_nl, ambiguidade, None

    def _construir_opcoes_deliberacao(
        self,
        pre: ResultadoPreTestes,
        ferramenta: str,
        argv_proposto: Tuple[str, ...],
        alvo_recurso: str,
        porta: Optional[int],
        dominio: DominioOperacional,
    ) -> Tuple[OpcaoDeliberacao, ...]:
        """Constrói 2–4 opções onde opção 1 é sempre recomendada e sem bypass de segurança."""
        payload_base: Dict[str, Any] = {
            "ferramenta": ferramenta,
            "argv": list(argv_proposto),
            "alvo_recurso": alvo_recurso,
            "porta": porta,
            "dominio": dominio.value,
        }
        opcoes: List[OpcaoDeliberacao] = []

        if not pre.t2_anti_injection_ok:
            opcoes.append(
                OpcaoDeliberacao(
                    indice=1,
                    rotulo="(Recomendado) Consultar diagnóstico de segurança e gramática válida (--help)",
                    recomendada=True,
                    tipo_acao="CONSULTAR_ESTADO",
                    payload=payload_base,
                )
            )
            opcoes.append(
                OpcaoDeliberacao(
                    indice=2,
                    rotulo="Cancelar intenção retida pelo PEP anti-injection",
                    recomendada=False,
                    tipo_acao="CANCELAR",
                    payload=payload_base,
                )
            )
            return tuple(opcoes)

        if not pre.t1_policy_ok:
            opcoes.append(
                OpcaoDeliberacao(
                    indice=1,
                    rotulo="(Recomendado) Exibir guia de política PAP e regras ativas para este alvo",
                    recomendada=True,
                    tipo_acao="AJUSTAR_POLITICA_GUIA",
                    payload=payload_base,
                )
            )
            opcoes.append(
                OpcaoDeliberacao(
                    indice=2,
                    rotulo="Consultar telemetria da colônia, regras ativas e auditoria",
                    recomendada=False,
                    tipo_acao="CONSULTAR_ESTADO",
                    payload=payload_base,
                )
            )
            opcoes.append(
                OpcaoDeliberacao(
                    indice=3,
                    rotulo="Cancelar operação bloqueada pela PolicyEngine",
                    recomendada=False,
                    tipo_acao="CANCELAR",
                    payload=payload_base,
                )
            )
            return tuple(opcoes)

        if pre.ambiguidade_alvo:
            opcoes.append(
                OpcaoDeliberacao(
                    indice=1,
                    rotulo="(Recomendado) Consultar estado da colônia, ferramentas cadastradas e alvos recentes",
                    recomendada=True,
                    tipo_acao="CONSULTAR_ESTADO",
                    payload=payload_base,
                )
            )
            opcoes.append(
                OpcaoDeliberacao(
                    indice=2,
                    rotulo="Executar sonda diagnóstica passiva sem disparar ação ativa",
                    recomendada=False,
                    tipo_acao="SONDA_DIAGNOSTICA",
                    payload=payload_base,
                )
            )
            opcoes.append(
                OpcaoDeliberacao(
                    indice=3,
                    rotulo="Cancelar e reformular especificando ferramenta e alvo explícito",
                    recomendada=False,
                    tipo_acao="CANCELAR",
                    payload=payload_base,
                )
            )
            return tuple(opcoes)

        if not pre.t2_cadastrado_registry:
            opcoes.append(
                OpcaoDeliberacao(
                    indice=1,
                    rotulo=f"(Recomendado) Cadastrar e aprender '{ferramenta}' via tool learn (--help real)",
                    recomendada=True,
                    tipo_acao="TOOL_LEARN",
                    payload=payload_base,
                )
            )
            opcoes.append(
                OpcaoDeliberacao(
                    indice=2,
                    rotulo="Consultar ferramentas já cadastradas no tool_registry",
                    recomendada=False,
                    tipo_acao="CONSULTAR_ESTADO",
                    payload=payload_base,
                )
            )
            opcoes.append(
                OpcaoDeliberacao(
                    indice=3,
                    rotulo="Cancelar execução em cold start sem cadastrar ferramenta",
                    recomendada=False,
                    tipo_acao="CANCELAR",
                    payload=payload_base,
                )
            )
            return tuple(opcoes)

        # Caso geral: CB aberto, paranoia >= 0.80, HAC ativo, D_JS alta ou confiança < 0.85
        tipo_primario = (
            "SONDA_DIAGNOSTICA"
            if (not pre.t3_cb_aberto and not pre.t4_hac_ativo)
            else "CONSULTAR_ESTADO"
        )
        opcoes.append(
            OpcaoDeliberacao(
                indice=1,
                rotulo=(
                    "(Recomendado) Executar sonda diagnóstica segura e inspecionar Escudo/Epigenética"
                    if tipo_primario == "SONDA_DIAGNOSTICA"
                    else "(Recomendado) Consultar telemetria do Escudo, Circuit Breakers e Epigenética"
                ),
                recomendada=True,
                tipo_acao=tipo_primario,
                payload=payload_base,
            )
        )
        if tipo_primario == "SONDA_DIAGNOSTICA":
            opcoes.append(
                OpcaoDeliberacao(
                    indice=2,
                    rotulo="Consultar estado detalhado da colônia e histórico de auditoria",
                    recomendada=False,
                    tipo_acao="CONSULTAR_ESTADO",
                    payload=payload_base,
                )
            )
        if pre.t1_policy_ok and pre.t2_anti_injection_ok and pre.t2_binario_ok and not pre.t4_hac_ativo:
            opcoes.append(
                OpcaoDeliberacao(
                    indice=len(opcoes) + 1,
                    rotulo="Executar explicitamente sob governança integral (Policy + PEP + Escudo)",
                    recomendada=False,
                    tipo_acao="EXECUTAR_EXPLICITO",
                    payload=payload_base,
                )
            )
        opcoes.append(
            OpcaoDeliberacao(
                indice=len(opcoes) + 1,
                rotulo="Cancelar intenção",
                recomendada=False,
                tipo_acao="CANCELAR",
                payload=payload_base,
            )
        )
        return tuple(opcoes[:4])

    def _despachar_execucao_real(
        self,
        ferramenta: str,
        argv_cmd: Tuple[str, ...],
        alvo_recurso: str,
        porta: Optional[int],
        dominio: DominioOperacional,
        timeout_s: Optional[float] = None,
    ) -> ResultadoExecucaoTerminal:
        """Executa missão real via OrquestradorColoniaViva (quando ativo) ou MotherMind."""
        pedir_sonda = (
            (alvo_recurso, int(porta))
            if (
                dominio == DominioOperacional.REDE_SONDA
                and porta is not None
                and ferramenta in ("tcp_sonda", "probe")
            )
            else None
        )
        if self.colonia is not None:
            tel_c = self.colonia.obter_telemetria()
            if tel_c.ativo and not tel_c.pausado:
                tarefa = TarefaColonia(
                    tarefa_id=f"soberano-{uuid.uuid4().hex[:8]}",
                    ferramenta=ferramenta,
                    argv=argv_cmd,
                    alvo_recurso=alvo_recurso,
                    porta=porta,
                    dominio=dominio,
                    timeout_s=float(timeout_s or 15.0),
                )
                resultados = self.colonia.executar_lote(
                    [tarefa], timeout_lote_s=max(10.0, float(timeout_s or 15.0) + 5.0)
                )
                if resultados:
                    return resultados[0]

        return self.mother.orquestrar_missao_ferramenta(
            argv=argv_cmd,
            alvo_recurso=alvo_recurso,
            ferramenta=ferramenta,
            porta=porta,
            dominio=dominio,
            timeout_s=timeout_s,
            pedir_sonda_rede=pedir_sonda,
        )

    def _processar_acao_ativa(self, texto: str, tokens: Sequence[str]) -> RespostaSoberana:
        try:
            ferramenta, argv_cmd, alvo, porta, dominio, ambig, timeout_s = self._extrair_intencao_ativa(
                texto, tokens
            )
        except ValueError as exc:
            return RespostaSoberana(
                rota=TipoRotaInteracao.ACAO_ATIVA,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="PORTAO_SOBERANO",
                resumo_texto=f"[ACAO-SINTAXE] {exc}",
                linhas_detalhe=(),
            )

        pre = self.executar_pre_testes_passivos(
            ferramenta=ferramenta,
            argv=argv_cmd,
            alvo_recurso=alvo,
            porta=porta,
            dominio=dominio,
            ambiguidade_alvo=ambig,
        )

        motivos_retencao: List[str] = []
        if pre.ambiguidade_alvo:
            motivos_retencao.append("Ambiguidade de alvo ou ferramenta na intenção do operador")
        if not pre.t1_policy_ok:
            motivos_retencao.append(f"T1 PolicyEngine: {pre.t1_motivo}")
        if not pre.t2_anti_injection_ok:
            motivos_retencao.append(f"T2 PEP Anti-Injection: {pre.t2_motivo}")
        if not pre.t2_binario_ok:
            motivos_retencao.append(f"T2 Binário indisponível: {pre.t2_motivo}")
        if not pre.t2_cadastrado_registry:
            motivos_retencao.append(f"T2 Ferramenta '{ferramenta or '?'}' ausente do tool_registry")
        if pre.t3_cb_aberto:
            motivos_retencao.append(f"T3 Circuit Breaker aberto: {pre.t3_motivo}")
        if not pre.t3_colonia_saudavel:
            motivos_retencao.append(f"T3 Colônia indisponível: {pre.t3_motivo}")
        if pre.t4_hac_ativo:
            motivos_retencao.append("T4 Modo de Contingência HAC ativo (histerese de segurança)")
        if pre.t4_paranoia >= self.limiar_paranoia:
            motivos_retencao.append(
                f"T4 Paranoia elevada ({pre.t4_paranoia:.2f} >= {self.limiar_paranoia:.2f})"
            )
        if pre.t4_divergencia_js > self.limiar_djs:
            motivos_retencao.append(
                f"T4 Divergência bicameral D_JS ({pre.t4_divergencia_js:.3f} > {self.limiar_djs:.3f})"
            )
        if pre.t4_confianca_sprt < self.limiar_confianca:
            motivos_retencao.append(
                f"T4 Confiança SPRT insuficiente ({pre.t4_confianca_sprt:.3f} < {self.limiar_confianca:.2f})"
            )

        if not motivos_retencao:
            self._auditar_soberania(
                "MOTHER_AUTO_DISPATCH",
                {
                    "entrada": texto,
                    "ferramenta": ferramenta,
                    "alvo": alvo,
                    "porta": porta,
                    "confianca_sprt": pre.t4_confianca_sprt,
                    "paranoia": pre.t4_paranoia,
                },
            )
            self._emitir_telemetria(
                NivelTelemetria.MOTHER,
                f"[MOTHER-AUTO] Despachando '{ferramenta}' -> {alvo} (P={pre.t4_confianca_sprt:.2f})",
                {"ferramenta": ferramenta, "alvo": alvo},
            )
            res = self._despachar_execucao_real(
                ferramenta=ferramenta,
                argv_cmd=argv_cmd,
                alvo_recurso=alvo,
                porta=porta,
                dominio=dominio,
                timeout_s=timeout_s,
            )
            linhas_out = [
                f"Comando: {' '.join(res.comando)}",
                f"Causa={res.causa.value} | RC={res.returncode} | Latência={res.duracao_ms:.1f}ms",
            ]
            if res.stdout.strip():
                linhas_out.append(f"STDOUT: {res.stdout.strip()[:220]}")
            if res.stderr.strip():
                linhas_out.append(f"STDERR: {res.stderr.strip()[:220]}")
            return RespostaSoberana(
                rota=TipoRotaInteracao.ACAO_ATIVA,
                executado_autonomamente=True,
                requer_escolha_operador=False,
                modo_motor="PORTAO_SOBERANO_AUTO",
                resumo_texto=f"[MOTHER-EXEC] {ferramenta} -> {alvo}: {res.causa.value} (rc={res.returncode})",
                linhas_detalhe=tuple(linhas_out),
                pre_testes=pre,
                resultado_execucao=res,
            )

        # Abstenção Chow-Simplex — retém execução automática e exige deliberação do operador
        justificativa = " ; ".join(motivos_retencao)
        opcoes = self._construir_opcoes_deliberacao(
            pre=pre,
            ferramenta=ferramenta,
            argv_proposto=argv_cmd,
            alvo_recurso=alvo,
            porta=porta,
            dominio=dominio,
        )
        pend = DeliberacaoPendente(
            deliberacao_id=f"delib-{uuid.uuid4().hex[:8]}",
            entrada_original=texto,
            intencao_alvo=f"{alvo}:{porta}" if porta is not None else alvo,
            ferramenta=ferramenta,
            argv_proposto=argv_cmd,
            pre_testes=pre,
            justificativa_retencao=justificativa,
            opcoes=opcoes,
            criado_monotonic_ns=time.monotonic_ns(),
        )
        with self._lock:
            self._deliberacao_pendente = pend

        self._auditar_soberania(
            "MOTHER_ABSTENTION",
            {
                "deliberacao_id": pend.deliberacao_id,
                "entrada": texto,
                "ferramenta": ferramenta,
                "alvo": alvo,
                "motivos": motivos_retencao,
                "confianca_sprt": pre.t4_confianca_sprt,
                "paranoia": pre.t4_paranoia,
                "hac": pre.t4_hac_ativo,
            },
        )
        self._emitir_telemetria(
            NivelTelemetria.AVISO,
            f"[MOTHER-ABSTENCAO] Execução retida ({ferramenta or '?'} -> {alvo}): {motivos_retencao[0]}",
            {"deliberacao_id": pend.deliberacao_id},
        )
        linhas_delib = [f"Retenção causal: {justificativa}", pre.t4_motivo]
        for op in opcoes:
            linhas_delib.append(f"  {op.indice}. {op.rotulo}")

        return RespostaSoberana(
            rota=TipoRotaInteracao.ACAO_ATIVA,
            executado_autonomamente=False,
            requer_escolha_operador=True,
            modo_motor="PORTAO_SOBERANO_ABSTENCAO",
            resumo_texto=f"[ABSTENCAO] Ação retida pelo Portão Soberano. Escolha 1..{len(opcoes)}:",
            linhas_detalhe=tuple(linhas_delib),
            pre_testes=pre,
            deliberacao_pendente=pend,
        )

    def resolver_deliberacao(self, escolha: Union[int, str]) -> RespostaSoberana:
        """Resolve a DeliberacaoPendente ativa sem jamais violar Policy DENY ou PEP anti-injection."""
        with self._lock:
            pend = self._deliberacao_pendente

        if pend is None:
            return RespostaSoberana(
                rota=TipoRotaInteracao.RESOLUCAO_PENDENCIA,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="PORTAO_SOBERANO",
                resumo_texto="[DELIBERACAO] Nenhuma pendência aguardando resolução.",
                linhas_detalhe=(),
            )

        escolha_str = str(escolha).strip().lower()
        op_sel: Optional[OpcaoDeliberacao] = None
        if escolha_str in ("cancelar", "cancel", "c", "n"):
            for op in pend.opcoes:
                if op.tipo_acao == "CANCELAR":
                    op_sel = op
                    break
        elif escolha_str.isdigit():
            idx = int(escolha_str)
            for op in pend.opcoes:
                if op.indice == idx:
                    op_sel = op
                    break

        if op_sel is None:
            return RespostaSoberana(
                rota=TipoRotaInteracao.RESOLUCAO_PENDENCIA,
                executado_autonomamente=False,
                requer_escolha_operador=True,
                modo_motor="PORTAO_SOBERANO",
                resumo_texto=f"[DELIBERACAO] Opção inválida '{escolha}'. Informe 1..{len(pend.opcoes)}.",
                linhas_detalhe=tuple(f"  {op.indice}. {op.rotulo}" for op in pend.opcoes),
                deliberacao_pendente=pend,
            )

        with self._lock:
            self._deliberacao_pendente = None

        self._auditar_soberania(
            "MOTHER_DELIBERATION_RESOLVED",
            {
                "deliberacao_id": pend.deliberacao_id,
                "opcao_indice": op_sel.indice,
                "tipo_acao": op_sel.tipo_acao,
                "rotulo": op_sel.rotulo,
                "ferramenta": pend.ferramenta,
                "alvo": pend.intencao_alvo,
            },
        )

        if op_sel.tipo_acao == "CANCELAR":
            return RespostaSoberana(
                rota=TipoRotaInteracao.RESOLUCAO_PENDENCIA,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="PORTAO_SOBERANO",
                resumo_texto=f"[DELIBERACAO] Intenção '{pend.deliberacao_id}' cancelada pelo operador.",
                linhas_detalhe=(),
            )

        if op_sel.tipo_acao == "CONSULTAR_ESTADO":
            resumo, linhas = self._coletar_resumo_estado_real()
            linhas.append(f"Motivo prévio de retenção: {pend.justificativa_retencao}")
            return RespostaSoberana(
                rota=TipoRotaInteracao.RESOLUCAO_PENDENCIA,
                executado_autonomamente=True,
                requer_escolha_operador=False,
                modo_motor="PORTAO_SOBERANO",
                resumo_texto=f"[DIAGNOSTICO] {resumo}",
                linhas_detalhe=tuple(linhas),
            )

        if op_sel.tipo_acao == "AJUSTAR_POLITICA_GUIA":
            pe: PolicyEngine = self.mother.policy_engine
            regras = pe.listar_regras(apenas_ativas=True)
            linhas_guia = [
                f"Bloqueio PDP ativo: {pend.pre_testes.t1_motivo}",
                "Nenhuma regra DENY é contornada automaticamente.",
                f"Regras ativas atuais ({len(regras)}):",
            ]
            for r in regras[:6]:
                linhas_guia.append(
                    f"  #{r.id} [{r.efeito.value}] {r.nome} prio={r.prioridade} alvos={','.join(r.escopo_alvos)}"
                )
            alvo_p = str(op_sel.payload.get("alvo_recurso", "127.0.0.1"))
            linhas_guia.append(
                f"Guia PAP: revise/desative a regra DENY ('policy disable <id>') ou crie ALLOW explícito ('policy create --nome allow_lab --efeito ALLOW --alvos {alvo_p}')."
            )
            return RespostaSoberana(
                rota=TipoRotaInteracao.RESOLUCAO_PENDENCIA,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="PORTAO_SOBERANO",
                resumo_texto="[POLICY-GUIA] Política DENY preservada; consulte instruções para ajuste explícito.",
                linhas_detalhe=tuple(linhas_guia),
            )

        if op_sel.tipo_acao == "TOOL_LEARN":
            harness: TerminalToolHarness = self.mother.terminal_harness
            ferr_l = str(op_sel.payload.get("ferramenta") or pend.ferramenta).strip()
            argv_l = tuple(str(x) for x in op_sel.payload.get("argv", ()))
            bin_l = argv_l[0] if argv_l else ferr_l
            erro_meta = self._checar_metacaracteres([ferr_l, bin_l], "local")
            if erro_meta:
                return RespostaSoberana(
                    rota=TipoRotaInteracao.RESOLUCAO_PENDENCIA,
                    executado_autonomamente=False,
                    requer_escolha_operador=False,
                    modo_motor="PORTAO_SOBERANO",
                    resumo_texto=f"[TOOL-LEARN-BLOQUEADO] {erro_meta}",
                    linhas_detalhe=(),
                )
            caminho_res = TerminalToolHarness._resolver_executavel(bin_l)
            if not caminho_res:
                return RespostaSoberana(
                    rota=TipoRotaInteracao.RESOLUCAO_PENDENCIA,
                    executado_autonomamente=False,
                    requer_escolha_operador=False,
                    modo_motor="PORTAO_SOBERANO",
                    resumo_texto=f"[TOOL-LEARN] Binário '{bin_l}' não encontrado no host; instale ou informe caminho absoluto.",
                    linhas_detalhe=("Use: tool learn --nome <nome> --binario <caminho>",),
                )
            pref_l: Tuple[str, ...] = ()
            if len(argv_l) >= 2 and os.path.isfile(argv_l[1]):
                pref_l = (argv_l[1],)
            ficha = harness.registrar_ferramenta(
                nome=ferr_l,
                binario=caminho_res,
                usar_help=True,
                prefixo_args=pref_l,
            )
            return RespostaSoberana(
                rota=TipoRotaInteracao.RESOLUCAO_PENDENCIA,
                executado_autonomamente=True,
                requer_escolha_operador=False,
                modo_motor="PORTAO_SOBERANO",
                resumo_texto=f"[TOOL-LEARN:{ficha.nome}] Cadastrada via --help ({len(ficha.flags_descobertas)} flags).",
                linhas_detalhe=(
                    f"caminho={ficha.caminho_resolvido}",
                    f"flags={', '.join(ficha.flags_descobertas[:12])}",
                    "Reenvie sua intenção agora que a ferramenta consta no tool_registry.",
                ),
            )

        if op_sel.tipo_acao == "SONDA_DIAGNOSTICA":
            alvo_s = str(op_sel.payload.get("alvo_recurso", "local"))
            porta_s = op_sel.payload.get("porta")
            intel_s = IntelligenceGatherer().analisar_recurso_portatil(
                alvo_recurso=alvo_s,
                porta=int(porta_s) if porta_s is not None else None,
                tipo_recurso="rede" if porta_s is not None else "cli",
                ferramenta=pend.ferramenta or None,
                circuit_breaker_aberto=pend.pre_testes.t3_cb_aberto,
                modo_contingencia_hac=pend.pre_testes.t4_hac_ativo,
            )
            resumo_est, linhas_est = self._coletar_resumo_estado_real()
            linhas_sonda = [
                f"Sonda passiva alvo='{alvo_s}' porta={porta_s} | tipo={intel_s.tipo_processo} | paranoia={intel_s.nivel_paranoia_inicial:.2f}",
                *linhas_est,
            ]
            return RespostaSoberana(
                rota=TipoRotaInteracao.RESOLUCAO_PENDENCIA,
                executado_autonomamente=True,
                requer_escolha_operador=False,
                modo_motor="PORTAO_SOBERANO",
                resumo_texto=f"[SONDA-DIAGNOSTICA] Reconhecimento passivo concluído ({resumo_est}).",
                linhas_detalhe=tuple(linhas_sonda),
            )

        if op_sel.tipo_acao == "EXECUTAR_EXPLICITO":
            alvo_e = str(op_sel.payload.get("alvo_recurso", "local"))
            porta_e = op_sel.payload.get("porta")
            dom_e = DominioOperacional(str(op_sel.payload.get("dominio", DominioOperacional.CLI_TERMINAL.value)))
            argv_e = tuple(str(x) for x in op_sel.payload.get("argv", ()))
            ferr_e = str(op_sel.payload.get("ferramenta") or pend.ferramenta)

            # Revalidação estrita: NUNCA permite bypass de Policy DENY, PEP anti-injection, binário ausente ou HAC
            recheck = self.executar_pre_testes_passivos(
                ferramenta=ferr_e,
                argv=argv_e,
                alvo_recurso=alvo_e,
                porta=int(porta_e) if porta_e is not None else None,
                dominio=dom_e,
                ambiguidade_alvo=False,
            )
            if (
                not recheck.t1_policy_ok
                or not recheck.t2_anti_injection_ok
                or not recheck.t2_binario_ok
                or recheck.t4_hac_ativo
            ):
                return RespostaSoberana(
                    rota=TipoRotaInteracao.RESOLUCAO_PENDENCIA,
                    executado_autonomamente=False,
                    requer_escolha_operador=False,
                    modo_motor="PORTAO_SOBERANO",
                    resumo_texto=(
                        f"[VETO-INVIOLAVEL] Execução explícita bloqueada: "
                        f"T1={recheck.t1_motivo} | T2={recheck.t2_motivo} | HAC={recheck.t4_hac_ativo}"
                    ),
                    linhas_detalhe=(),
                    pre_testes=recheck,
                )
            res = self._despachar_execucao_real(
                ferramenta=ferr_e,
                argv_cmd=argv_e,
                alvo_recurso=alvo_e,
                porta=int(porta_e) if porta_e is not None else None,
                dominio=dom_e,
            )
            return RespostaSoberana(
                rota=TipoRotaInteracao.RESOLUCAO_PENDENCIA,
                executado_autonomamente=(res.causa == CausaErroTerminal.SUCESSO),
                requer_escolha_operador=False,
                modo_motor="PORTAO_SOBERANO_EXPLICITO",
                resumo_texto=f"[MOTHER-EXPLICITO] {ferr_e} -> {alvo_e}: {res.causa.value} (rc={res.returncode})",
                linhas_detalhe=(f"STDOUT: {res.stdout.strip()[:200]}", f"STDERR: {res.stderr.strip()[:200]}"),
                pre_testes=recheck,
                resultado_execucao=res,
            )

        return RespostaSoberana(
            rota=TipoRotaInteracao.RESOLUCAO_PENDENCIA,
            executado_autonomamente=False,
            requer_escolha_operador=False,
            modo_motor="PORTAO_SOBERANO",
            resumo_texto=f"[DELIBERACAO] Ação não suportada: {op_sel.tipo_acao}",
            linhas_detalhe=(),
        )

    def processar_entrada(self, texto: str) -> RespostaSoberana:
        """Classifica e processa a entrada do operador no Mini-Terminal Soberano."""
        bruto = str(texto or "").strip()
        if not bruto:
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONTROLE_LOCAL,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="CONTROLE_LOCAL",
                resumo_texto="Digite um comando (help, status, policy, tool, swarm, db) ou pergunta à MotherMind.",
                linhas_detalhe=(),
            )

        # 1. Resolução direta se houver DeliberacaoPendente ativa
        with self._lock:
            pend_ativa = self._deliberacao_pendente
        if pend_ativa is not None:
            b_low = bruto.lower()
            if (b_low.isdigit() and 1 <= int(b_low) <= len(pend_ativa.opcoes)) or b_low in (
                "cancelar",
                "cancel",
            ):
                return self.resolver_deliberacao(bruto)

        try:
            tokens = _tokenizar_entrada(bruto)
        except ValueError as exc:
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONTROLE_LOCAL,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="CONTROLE_LOCAL",
                resumo_texto=f"[SINTAXE] {exc}",
                linhas_detalhe=(),
            )

        if not tokens:
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONTROLE_LOCAL,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="CONTROLE_LOCAL",
                resumo_texto="",
                linhas_detalhe=(),
            )

        head_raw = tokens[0]
        tem_barra = head_raw.startswith("/")
        head = head_raw.lstrip("/").lower()
        rest = tokens[1:]
        tokens_norm = [head, *rest]

        # 2. Rota CONTROLE_LOCAL (aceita prefixo opcional '/')
        if head in ("exit", "quit", "sair"):
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONTROLE_LOCAL,
                executado_autonomamente=True,
                requer_escolha_operador=False,
                modo_motor="CONTROLE_LOCAL",
                resumo_texto="Encerrando Cockpit TUI da Colônia HIVEMIND...",
                linhas_detalhe=(),
                encerrar_ui=True,
            )

        if head in ("help", "?", "ajuda"):
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONTROLE_LOCAL,
                executado_autonomamente=True,
                requer_escolha_operador=False,
                modo_motor="CONTROLE_LOCAL",
                resumo_texto="Comandos do Mini-Terminal Soberano da MotherMind (prefixo '/' opcional):",
                linhas_detalhe=(
                    "Controle: /help | /status | /spores | /recon <pid> | /pause | /resume | /spawn <N> | /quit",
                    "Swarm/DB: /swarm <start|pause|resume|stop|scale N|status|run> | /db <checkpoint|snapshot|integrity>",
                    "Governança: /policy <list|create|get|update|enable|disable|delete|clear-all|config-get|config-set>",
                    "Ferramentas: /tools | /tool <list|info|forget|learn|run> | /exec ... | Linguagem natural",
                ),
            )

        if head == "policy":
            return self._executar_controle_policy(rest)

        if head == "db":
            return self._executar_controle_db(rest)

        if head == "pause":
            return self._executar_controle_swarm(["pause"])

        if head == "resume":
            return self._executar_controle_swarm(["resume"])

        if head == "spawn":
            return self._executar_controle_swarm(["scale", *rest])

        if head == "swarm":
            sub_sw = rest[0].lower() if rest else "status"
            if sub_sw == "run":
                return self._processar_acao_ativa(bruto, tokens_norm)
            return self._executar_controle_swarm(rest)

        if head == "tools":
            return self._executar_controle_tool_local(["list", *rest])

        if head == "tool":
            sub_tl = rest[0].lower() if rest else "list"
            if sub_tl == "run":
                return self._processar_acao_ativa(bruto, tokens_norm)
            return self._executar_controle_tool_local(rest)

        # 3. Rota CONSULTA_READONLY explícita
        if head in ("status", "spores", "escudo", "slots", "epigenetica", "audit"):
            resumo, linhas = self._coletar_resumo_estado_real()
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONSULTA_READONLY,
                executado_autonomamente=True,
                requer_escolha_operador=False,
                modo_motor="CONSULTA_READONLY",
                resumo_texto=f"[STATUS] {resumo}",
                linhas_detalhe=tuple(linhas),
            )

        if head == "recon":
            if not rest or not rest[0].isdigit():
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONSULTA_READONLY,
                    executado_autonomamente=False,
                    requer_escolha_operador=False,
                    modo_motor="CONSULTA_READONLY",
                    resumo_texto="Uso: recon <pid>",
                    linhas_detalhe=(),
                )
            pid_r = int(rest[0])
            try:
                intel_r = IntelligenceGatherer().analisar_alvo(pid_r)
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONSULTA_READONLY,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="CONSULTA_READONLY",
                    resumo_texto=f"[RECON] PID={pid_r} processo={intel_r.nome_processo} tipo={intel_r.tipo_processo}",
                    linhas_detalhe=(
                        f"ACG={intel_r.acg_ativo} CFG={intel_r.cfg_ativo} paranoia={intel_r.nivel_paranoia_inicial:.2f}",
                    ),
                )
            except (OSError, ValueError, RuntimeError) as exc:
                return RespostaSoberana(
                    rota=TipoRotaInteracao.CONSULTA_READONLY,
                    executado_autonomamente=False,
                    requer_escolha_operador=False,
                    modo_motor="CONSULTA_READONLY",
                    resumo_texto=f"[RECON-ERRO] PID={pid_r}: {exc}",
                    linhas_detalhe=(),
                )

        if head in ("exec", "run"):
            return self._processar_acao_ativa(bruto, tokens_norm)

        if tem_barra:
            return RespostaSoberana(
                rota=TipoRotaInteracao.CONTROLE_LOCAL,
                executado_autonomamente=False,
                requer_escolha_operador=False,
                modo_motor="CONTROLE_LOCAL",
                resumo_texto=f"[COMANDO] Comando '/{head}' desconhecido. Digite /help para ver a sintaxe.",
                linhas_detalhe=(),
            )

        # 4. Rota ACAO_ATIVA em linguagem natural (verbo imperativo ativo)
        head_norm = head.strip(",.?!:")
        primeiras_palavras = [t.lstrip("/").lower().strip(",.?!:") for t in tokens[:3]]
        eh_pergunta_readonly = bruto.endswith("?") or head_norm in (
            "qual", "quais", "como", "quantos", "quantas", "onde", "porque", "por", "explique", "mostre", "liste", "o", "a",
        )
        if not eh_pergunta_readonly and any(w in _VERBOS_ACAO_ATIVA for w in primeiras_palavras):
            return self._processar_acao_ativa(bruto, tokens_norm)

        # 5. Rota CONSULTA_READONLY em linguagem natural (deliberação passiva + Ollama / fallback simbólico)
        _, linhas_ctx = self._coletar_resumo_estado_real()
        modo_motor, resposta_txt = self._consultar_llm_local_readonly(bruto, linhas_ctx)
        self._emitir_telemetria(
            NivelTelemetria.MOTHER,
            f"[MOTHER-QUERY:{modo_motor}] {bruto[:80]}",
            {"modo_motor": modo_motor},
        )
        return RespostaSoberana(
            rota=TipoRotaInteracao.CONSULTA_READONLY,
            executado_autonomamente=True,
            requer_escolha_operador=False,
            modo_motor=modo_motor,
            resumo_texto=resposta_txt or "Consulta processada pela MotherMind.",
            linhas_detalhe=tuple(linhas_ctx),
        )


class MotherMindConsoleWorker:
    """
    Worker assíncrono em thread dedicada para o Mini-Terminal Soberano.
    Mantém o loop de renderização da TUI livre de bloqueios HTTP/SQLite/subprocesso.
    """

    def __init__(
        self,
        processador: ProcessadorSoberanoMotherMind,
        capacidade_fila: int = 32,
    ) -> None:
        self._processador = processador
        self._capacidade_fila = max(1, int(capacidade_fila))
        self._fila_entrada: queue.Queue[Optional[str]] = queue.Queue(maxsize=self._capacidade_fila)
        self._fila_saida: queue.Queue[RespostaSoberana] = queue.Queue()
        self._parar = threading.Event()
        self._processando = threading.Event()
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None

    def iniciar(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._parar.clear()
            self._thread = threading.Thread(
                target=self._loop_worker,
                name="HivemindMotherConsole",
                daemon=True,
            )
            self._thread.start()

    def submeter(self, texto: str) -> bool:
        if self._parar.is_set():
            return False
        if self._thread is None or not self._thread.is_alive():
            self.iniciar()
        try:
            self._fila_entrada.put_nowait(str(texto))
            return True
        except queue.Full:
            return False

    def drenar_respostas(self) -> List[RespostaSoberana]:
        respostas: List[RespostaSoberana] = []
        while True:
            try:
                respostas.append(self._fila_saida.get_nowait())
            except queue.Empty:
                break
        return respostas

    def esta_processando(self) -> bool:
        return self._processando.is_set() or (not self._fila_entrada.empty())

    def encerrar(self, timeout_s: float = 3.0) -> None:
        self._parar.set()
        try:
            self._fila_entrada.put_nowait(None)
        except queue.Full:
            try:
                _ = self._fila_entrada.get_nowait()
                self._fila_entrada.put_nowait(None)
            except (queue.Empty, queue.Full):
                logger.debug("[CONSOLE-WORKER] Fila saturada durante encerramento.")
        with self._lock:
            t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=max(0.2, float(timeout_s)))

    def _loop_worker(self) -> None:
        while not self._parar.is_set():
            try:
                item = self._fila_entrada.get(timeout=0.1)
            except queue.Empty:
                continue
            if item is None:
                break
            self._processando.set()
            try:
                resp = self._processador.processar_entrada(item)
            except Exception as exc:
                logger.error("[CONSOLE-WORKER] Falha ao processar entrada: %s", exc)
                resp = RespostaSoberana(
                    rota=TipoRotaInteracao.CONTROLE_LOCAL,
                    executado_autonomamente=False,
                    requer_escolha_operador=False,
                    modo_motor="ERRO_INTERNO",
                    resumo_texto=f"[MOTHER-ERRO] {type(exc).__name__}: {exc}",
                    linhas_detalhe=(),
                )
            finally:
                self._processando.clear()
            self._fila_saida.put(resp)
