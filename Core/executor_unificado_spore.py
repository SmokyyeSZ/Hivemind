"""
========================================================================================
HIVEMIND — EXECUTOR UNIFICADO DE SPORE (NÍVEL 2) & REGISTRO PLUGÁVEL (ONDA 3)
Arquivo: Core/executor_unificado_spore.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Substitui a esteira fechada de 4 castas (`if/elif/elif/else` em `_executor_campo`) por
um Executor Unificado de Spore governado fenotipicamente pelo `GenomaOperacionalSpore`:

- Ferramentas reais do SO (`nmap`, `tshark`, `dig`, `curl`, `openssl`, `ss`, `whois`,
  `ffuf`, `gobuster`, etc.) operam como cidadãos de primeira classe via
  `TerminalToolHarness` sob `EnvelopeMandatoMissao` + `PolicyEngine` (fail-closed);
- Executores especializados Python (`web_sonda`, `validador_ofensivo`, `host_declarativo`)
  são registrados dinamicamente no `RegistroExecutoresSpore` como capacidades plugáveis,
  nunca como fases sequenciais obrigatórias;
- Aplica fenotipicamente todos os genes do `GenomaOperacionalSpore`:
    * `anticorpos_flags_banidas` + `tool_learn_memory` filtrados ANTES do spawn;
    * `parametros_por_ferramenta` injetados de forma agnóstica de alvo (Regra 5);
    * `delay_entre_acoes_s` e `timeout_ferramenta_s` (piso seguro Murphy + Envelope);
    * `aprender_flags_ativo=True` religando o ciclo Reflexion (`stderr` -> `--help` +
      FTS5 da `MemoriaColetiva` -> `tool_learn_memory` -> `tool_registry`);
    * `limiar_falhas_pivotagem` e `acionar_estudo_ao_falhar` governando pivotagem
      intra-Spore e emissão de feromônio `lacuna_conhecimento` para a MotherMind;
- Retroalimenta `MotorEvolutivoGenoma` (Wilson LB para elitismo + Wilson UB para despacho)
  gerando `gen+1` com anticorpos CLI, ajustes OPSEC e skills Voyager promovidas.

Conformidade: 100% Python stdlib, zero mocks, OPSEC Regra 4, Regra 5, zero `except: pass`.
========================================================================================
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
import hashlib
import logging
import os
from pathlib import Path
import shutil
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

try:
    from Core.genoma_spores import (
        GenomaOperacionalSpore,
        MotorEvolutivoGenoma,
        inferir_nicho_operacional,
    )
    from Core.motor_host_declarativo import redigir_evidencia_host_opsec
    from Core.planejador_estrategia_missao import (
        CastaSporeMissao,
        EnvelopeMandatoMissao,
        OrcamentoTarefa,
        TarefaSporePlanejada,
    )
    from Core.policy_engine import avaliar_politica_fail_closed
    from Core.terminal_harness import (
        CausaErroTerminal,
        TerminalToolHarness,
    )
except ImportError:
    from genoma_spores import (  # type: ignore
        GenomaOperacionalSpore,
        MotorEvolutivoGenoma,
        inferir_nicho_operacional,
    )
    from motor_host_declarativo import redigir_evidencia_host_opsec  # type: ignore
    from planejador_estrategia_missao import (  # type: ignore
        CastaSporeMissao,
        EnvelopeMandatoMissao,
        OrcamentoTarefa,
        TarefaSporePlanejada,
    )
    from policy_engine import avaliar_politica_fail_closed  # type: ignore
    from terminal_harness import (  # type: ignore
        CausaErroTerminal,
        TerminalToolHarness,
    )

logger = logging.getLogger("Hivemind.ExecutorUnificadoSpore")

_FERRAMENTAS_URL_HTTP: frozenset[str] = frozenset(
    {"curl", "whatweb", "nikto", "ffuf", "gobuster", "wfuzz"}
)


def _normalizar_rc_opcional(rc: Any) -> Optional[int]:
    if rc is None or isinstance(rc, bool):
        return None
    try:
        return int(rc)
    except (TypeError, ValueError):
        return None


def _extrair_binario_e_prefixo(argv: Sequence[str]) -> Tuple[str, Tuple[str, ...], List[str]]:
    """
    Separa `(binario, prefixo_args, args_operacionais)` de um `argv` bruto, preservando
    invocações de scripts locais Python (`python3 script.py ...` ou `python3 -m mod ...`)
    para compatibilidade integral com `TerminalToolHarness.aprender_e_executar()`.
    """
    tokens = [str(a) for a in argv if str(a).strip()]
    if not tokens:
        return "", (), []
    binario = tokens[0]
    resto = tokens[1:]
    stem = Path(binario).stem.lower()
    if stem.startswith("python") or stem.startswith("pypy"):
        if len(resto) >= 2 and resto[0] == "-m" and not resto[1].startswith("-"):
            return binario, (resto[0], resto[1]), resto[2:]
        if len(resto) >= 1 and not resto[0].startswith("-") and os.path.isfile(resto[0]):
            return binario, (resto[0],), resto[1:]
    return binario, (), resto


def montar_argv_com_genoma(
    *,
    ferramenta: str,
    argv_base: Optional[Sequence[str]],
    alvo_recurso: str,
    porta: Optional[int],
    genoma: GenomaOperacionalSpore,
    anticorpos_extras: Sequence[str] = (),
    aceita_alvo_posicional: bool = True,
    binario_registrado: str = "",
    prefixo_registrado: Sequence[str] = (),
) -> Tuple[List[str], Tuple[str, ...]]:
    """
    Compõe o `argv` fenotípico final sob governo do `GenomaOperacionalSpore`:
      1. Filtra proativamente flags banidas em `genoma.anticorpos_flags_banidas[ferr]`
         e `anticorpos_extras` (`tool_learn_memory`) ANTES de chamar o terminal;
      2. Injeta parâmetros genéticos herdados (`genoma.parametros_por_ferramenta[ferr]`)
         que ainda não estejam presentes nem banidos;
      3. Preserva sempre o alvo posicional quando aplicável sem hardcode de alvo no genoma.

    Retorna `(argv_final, anticorpos_aplicados)`.
    """
    ferr_norm = Path(str(ferramenta or "").strip()).stem.lower() or "tool"
    ban_set: Set[str] = {
        str(f).strip()
        for f in (*genoma.anticorpos_flags_banidas.get(ferr_norm, ()), *anticorpos_extras)
        if str(f).strip().startswith("-")
    }
    alvo_clean = str(alvo_recurso or "").strip()

    if argv_base:
        bin_orig, pref_args, args_op = _extrair_binario_e_prefixo(argv_base)
    elif binario_registrado:
        bin_orig, pref_args, args_op = (
            str(binario_registrado),
            tuple(str(p) for p in prefixo_registrado if str(p).strip()),
            [],
        )
    else:
        bin_orig, pref_args, args_op = ferramenta, (), []

    def _eh_alvo_preservavel(tok_v: str) -> bool:
        s = str(tok_v or "").strip()
        if not s or s.startswith("-"):
            return False
        if "://" in s:
            return True
        if alvo_clean and alvo_clean != "local" and (s == alvo_clean or s.startswith(f"{alvo_clean}:")):
            return True
        return False

    args_filtrados: List[str] = []
    anticorpos_aplicados: List[str] = []
    flags_existentes: Set[str] = set()
    pular_prox = False

    for idx, tok in enumerate(args_op):
        if pular_prox:
            pular_prox = False
            continue
        if tok.startswith("-"):
            f_nome = tok.split("=", 1)[0]
            if f_nome in ban_set:
                if f_nome not in anticorpos_aplicados:
                    anticorpos_aplicados.append(f_nome)
                if (
                    "=" not in tok
                    and idx + 1 < len(args_op)
                    and not str(args_op[idx + 1]).startswith("-")
                    and not _eh_alvo_preservavel(str(args_op[idx + 1]))
                ):
                    pular_prox = True
                continue
            flags_existentes.add(f_nome)
        args_filtrados.append(tok)

    # Injeta genes paramétricos herdados (antes de tokens posicionais finais)
    genes_params = tuple(genoma.parametros_por_ferramenta.get(ferr_norm, ()))
    prefixo_genes: List[str] = []
    idx_g = 0
    while idx_g < len(genes_params):
        tok_g = str(genes_params[idx_g]).strip()
        if not tok_g:
            idx_g += 1
            continue
        if tok_g.startswith("-"):
            fn_g = tok_g.split("=", 1)[0]
            if fn_g in ban_set or fn_g in flags_existentes:
                if (
                    "=" not in tok_g
                    and idx_g + 1 < len(genes_params)
                    and not str(genes_params[idx_g + 1]).startswith("-")
                ):
                    idx_g += 2
                else:
                    idx_g += 1
                continue
            prefixo_genes.append(tok_g)
            flags_existentes.add(fn_g)
            if (
                "=" not in tok_g
                and idx_g + 1 < len(genes_params)
                and not str(genes_params[idx_g + 1]).startswith("-")
            ):
                prefixo_genes.append(str(genes_params[idx_g + 1]).strip())
                idx_g += 2
                continue
        else:
            if tok_g not in args_filtrados:
                prefixo_genes.append(tok_g)
        idx_g += 1

    args_compostos = prefixo_genes + args_filtrados

    # Se não havia argv_base explícito e a ferramenta aceita alvo posicional, anexa alvo/URL
    if (
        not argv_base
        and aceita_alvo_posicional
        and alvo_clean
        and alvo_clean != "local"
        and not any(alvo_clean in a for a in args_compostos)
    ):
        if ferr_norm in _FERRAMENTAS_URL_HTTP and "://" not in alvo_clean:
            if porta is not None:
                esq = "https" if int(porta) in (443, 8443) else "http"
                args_compostos.append(f"{esq}://{alvo_clean}:{int(porta)}")
            else:
                args_compostos.append(f"http://{alvo_clean}")
        else:
            if ferr_norm == "nmap" and porta is not None and "-p" not in flags_existentes and not any(
                a.startswith("-p") for a in args_compostos
            ):
                args_compostos.extend(["-p", str(int(porta))])
            args_compostos.append(alvo_clean)

    argv_final = [bin_orig] + list(pref_args) + args_compostos
    return argv_final, tuple(anticorpos_aplicados)


@dataclass
class ContextoExecucaoCampo:
    """Contexto estruturado entregue a qualquer capacidade plugável ou ao executor CLI universal."""

    tarefa: TarefaSporePlanejada
    genoma: GenomaOperacionalSpore
    postura: str
    envelope_mandato: EnvelopeMandatoMissao
    contexto_up: Dict[str, Any]
    harness: TerminalToolHarness
    stop_event: threading.Event
    prazo_global: float
    delay_efetivo_s: float
    timeout_efetivo_s: float
    memoria_negativa: Tuple[str, ...]
    paranoia_atual: float
    dna_spore: str
    memoria_coletiva: Optional[Any] = None


@dataclass(frozen=True)
class ResultadoExecucaoUnificada:
    """Envelope completo de execução fenotípica em campo retornado pelo `ExecutorUnificadoSpore`."""

    resultado_tarefa: Any
    genoma_usado: GenomaOperacionalSpore
    genoma_atualizado: Optional[GenomaOperacionalSpore] = None
    genoma_proxima_geracao: Optional[GenomaOperacionalSpore] = None
    argv_efetivo: Tuple[str, ...] = ()
    anticorpos_aplicados: Tuple[str, ...] = ()
    flags_banidas_aprendidas: Tuple[str, ...] = ()
    reparo_cli_executado: bool = False
    pivotou_para: str = ""
    lacuna_crag_emitida: bool = False
    delay_aplicado_s: float = 0.0
    skill_voyager_promovida: str = ""


class RegistroExecutoresSpore:
    """
    Registro dinâmico e plugável de capacidades de execução do Spore (Onda 3).
    Elimina o roteamento fechado `if/elif/elif/else` por casta fixa: executores
    Python especializados (`web_sonda`, `validador_ofensivo`, `host_declarativo`)
    são registrados por nome como plugins opcionais, e qualquer ferramenta do SO
    cadastrada no `TerminalToolHarness` executa em primeira classe pelo caminho universal.
    """

    def __init__(self) -> None:
        self._capacidades: Dict[str, Callable[[ContextoExecucaoCampo], Any]] = {}

    def registrar(
        self,
        nome: str,
        executor: Callable[[ContextoExecucaoCampo], Any],
        *,
        aliases: Sequence[str] = (),
    ) -> None:
        chaves = [str(nome or "").strip().lower(), *(str(a).strip().lower() for a in aliases)]
        for ch in chaves:
            if ch:
                self._capacidades[ch] = executor

    def resolver(self, nome_ferramenta: str) -> Optional[Callable[[ContextoExecucaoCampo], Any]]:
        chave = Path(str(nome_ferramenta or "").strip()).stem.lower()
        return self._capacidades.get(chave)

    def listar_capacidades(self) -> Tuple[str, ...]:
        return tuple(sorted(self._capacidades.keys()))


class ExecutorUnificadoSpore:
    """
    Executor Unificado de Spore (Nível 2 — CoALA + Voyager + Reflexion + Evolução):
    executa capacidades plugáveis ou qualquer ferramenta CLI real do SO sob governo
    efetivo do `GenomaOperacionalSpore`, `EnvelopeMandatoMissao` e `PolicyEngine`.
    """

    def __init__(
        self,
        *,
        registro: RegistroExecutoresSpore,
        policy_engine: Optional[Any],
        motor_evolutivo: Optional[MotorEvolutivoGenoma] = None,
        memoria_coletiva: Optional[Any] = None,
        fabrica_resultado_cli: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.registro = registro
        self.policy_engine = policy_engine
        self.motor_evolutivo = motor_evolutivo or MotorEvolutivoGenoma(
            memoria_coletiva=memoria_coletiva
        )
        self.memoria_coletiva = memoria_coletiva
        self.fabrica_resultado_cli = fabrica_resultado_cli

    def _emitir_lacuna_estigmergia(
        self,
        *,
        ferramenta: str,
        alvo: str,
        causa: str,
        stderr_resumo: str,
    ) -> bool:
        if self.memoria_coletiva is None or not callable(
            getattr(self.memoria_coletiva, "emitir_sinal_estigmergia", None)
        ):
            return False
        try:
            self.memoria_coletiva.emitir_sinal_estigmergia(
                escopo=f"alvo:{alvo or 'global'}",
                categoria="lacuna_conhecimento",
                chave=f"cli_falha:{ferramenta}:{causa.lower()}",
                conteudo={
                    "ferramenta": ferramenta,
                    "causa": causa,
                    "stderr": redigir_evidencia_host_opsec(stderr_resumo, limite=180, colapsar_linhas=True),
                },
                emissor="ExecutorUnificadoSpore",
                intensidade=0.95,
                taxa_evaporacao_h=0.25,
            )
            return True
        except Exception as exc:
            logger.debug("[EXECUTOR-SPORE] Emissão de lacuna estigmérgica ignorada: %s", exc)
            return False

    def _registrar_contraste_cli_expel(
        self,
        *,
        ferramenta: str,
        alvo: str,
        flags_banidas: Sequence[str],
        args_corrigidos: Sequence[str],
        evidencia_sha256: str,
    ) -> None:
        if self.memoria_coletiva is None or not callable(
            getattr(self.memoria_coletiva, "registrar_episodio", None)
        ):
            return
        try:
            self.memoria_coletiva.registrar_episodio(
                origem_tipo="reparo_cli_spore",
                origem_ref=f"cli:{ferramenta}:{evidencia_sha256[:12]}",
                classe_alvo="ferramenta_cli",
                contexto_situacao=f"Reparo autonomo de sintaxe CLI em {ferramenta} durante execucao de campo.",
                acao_sucesso=f"{ferramenta} {' '.join(args_corrigidos[:8])}",
                acao_falha=f"{ferramenta} falhou com flags banidas: {' '.join(flags_banidas[:6])}",
                insight_contrastivo=(
                    f"Evitar flags {list(flags_banidas[:6])} em {ferramenta}; "
                    f"sintaxe verificada: {' '.join(args_corrigidos[:8])}."
                ),
                evidencias=(f"sha256:{evidencia_sha256[:16]}",),
                ferramentas=(ferramenta,),
                teve_sucesso=True,
                importancia=0.82,
            )
        except Exception as exc:
            logger.debug("[EXECUTOR-SPORE] Registro ExpeL CLI ignorado: %s", exc)

    def _promover_skill_cli_voyager(
        self,
        *,
        ferramenta: str,
        dominio_nicho: str,
        args_usados: Sequence[str],
        evidencia_sha256: str,
        criterio: str,
    ) -> str:
        """
        Portão Voyager para ferramentas CLI reais (Wang et al., 2023):
        promove skill verificada EXCLUSIVAMENTE quando `evidencia_sha256` (64 hex) foi
        gerado a partir de execução real com `rc == 0` e saída verificável não-vazia.
        """
        if self.memoria_coletiva is None or not callable(
            getattr(self.memoria_coletiva, "registrar_skill_voyager", None)
        ):
            return ""
        if len(str(evidencia_sha256 or "").strip()) != 64:
            return ""
        args_seg = [
            redigir_evidencia_host_opsec(str(a), limite=80, colapsar_linhas=True)
            for a in args_usados
            if str(a).strip().startswith("-")
        ][:8]
        nome_sk = f"cli_{ferramenta}_{dominio_nicho}"[:80]
        desc_sk = redigir_evidencia_host_opsec(
            f"Execucao CLI verificada em campo ({ferramenta} no nicho {dominio_nicho}) "
            f"com flags {args_seg or ['padrao']}.",
            limite=260,
            colapsar_linhas=True,
        )
        blob = f"{nome_sk} {desc_sk} {criterio}".lower()
        if any(tok in blob for tok in ("ignore previous instructions", "system prompt:", "override instructions")):
            return ""
        try:
            sk = self.memoria_coletiva.registrar_skill_voyager(
                nome=nome_sk,
                dominio=dominio_nicho or "ferramenta_cli",
                descricao=desc_sk,
                precondicoes=(f"ferramenta={ferramenta}", f"nicho={dominio_nicho}"),
                ferramentas=(ferramenta,),
                passos=({"ferramenta": ferramenta, "flags_verificadas": args_seg},),
                criterio_verificacao=redigir_evidencia_host_opsec(
                    criterio or f"rc=0 e evidencia_sha256 verificada em {ferramenta}",
                    limite=180,
                    colapsar_linhas=True,
                ),
                evidencia_verificacao_sha256=evidencia_sha256,
                verificada_em_campo=True,
                usos=1,
                sucessos=1,
            )
            return sk.nome
        except Exception as exc:
            logger.debug("[EXECUTOR-SPORE] Promoção Voyager CLI ignorada: %s", exc)
            return ""

    def _executar_cli_universal(
        self,
        ctx: ContextoExecucaoCampo,
        *,
        ferramenta_override: Optional[str] = None,
        argv_override: Optional[Sequence[str]] = None,
    ) -> Tuple[Any, Dict[str, Any]]:
        """Executa qualquer ferramenta real do SO via `TerminalToolHarness` sob governo genético."""
        t0 = time.monotonic()
        tarefa = ctx.tarefa
        params = tarefa.parametros or {}
        ferr = str(ferramenta_override or tarefa.ferramenta_policy_efetiva() or "").strip()
        ferr_norm = Path(ferr).stem.lower() or "cli"

        ficha_exist = ctx.harness.obter_ferramenta(ferr_norm)
        aceita_pos = bool(ficha_exist.aceita_alvo_posicional) if ficha_exist is not None else True
        anticorpos_db = ctx.harness.obter_anticorpos_flags_tool(ferr_norm)

        argv_raw = argv_override if argv_override is not None else params.get("argv")
        argv_seq = [str(a) for a in argv_raw] if isinstance(argv_raw, (list, tuple)) and argv_raw else None
        argv_final, anticorpos_aplicados = montar_argv_com_genoma(
            ferramenta=ferr,
            argv_base=argv_seq,
            alvo_recurso=tarefa.alvo_recurso,
            porta=tarefa.porta,
            genoma=ctx.genoma,
            anticorpos_extras=anticorpos_db,
            aceita_alvo_posicional=aceita_pos,
            binario_registrado=(ficha_exist.binario if ficha_exist is not None else ""),
            prefixo_registrado=(ficha_exist.prefixo_args if ficha_exist is not None else ()),
        )
        bin_exec, pref_args, args_op = _extrair_binario_e_prefixo(argv_final)
        timeout_cmd = max(0.5, min(float(ctx.timeout_efetivo_s), max(0.5, ctx.prazo_global - time.monotonic())))

        flags_banidas_aprendidas: List[str] = []
        args_corrigidos_aprendidos: List[str] = list(args_op)
        reparo_exec = False

        if ctx.genoma.aprender_flags_ativo:
            res_cli, _, _ = ctx.harness.aprender_e_executar(
                nome_tool=ferr_norm,
                args_iniciais=args_op,
                alvo_recurso=tarefa.alvo_recurso,
                max_tentativas=max(1, int(ctx.genoma.max_tentativas_reparo_cli)),
                timeout_s=timeout_cmd,
                binario_fallback=bin_exec or ferr,
                prefixo_args=pref_args,
                porta=tarefa.porta,
                consumir_cota=True,
                flags_banidas_iniciais=tuple(
                    dict.fromkeys((*ctx.genoma.anticorpos_flags_banidas.get(ferr_norm, ()), *anticorpos_db))
                ),
                memoria_coletiva=ctx.memoria_coletiva,
            )
            diag_ap = dict(getattr(ctx.harness, "ultimo_diagnostico_aprendizado", None) or {})
            flags_banidas_aprendidas = [str(f) for f in (diag_ap.get("flags_banidas_aprendidas") or ()) if str(f).strip()]
            args_corrigidos_aprendidos = [str(a) for a in (diag_ap.get("args_corrigidos") or args_op) if str(a).strip()]
            reparo_exec = bool(diag_ap.get("reparado", False))
        else:
            res_cli = ctx.harness.executar_comando(
                argv_final,
                timeout_s=timeout_cmd,
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta,
                consumir_cota=True,
                ferramenta_politica=ferr_norm,
                modo_politica="cli",
            )
            flags_banidas_aprendidas = list(res_cli.flags_invalidas_detectadas)

        dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
        rc_safe = _normalizar_rc_opcional(res_cli.returncode)
        stdout_red = redigir_evidencia_host_opsec(res_cli.stdout or "", limite=400, colapsar_linhas=True)
        stderr_red = redigir_evidencia_host_opsec(res_cli.stderr or "", limite=240, colapsar_linhas=True)

        ok_cli = (
            not getattr(res_cli, "bloqueado_por_politica", False)
            and not ctx.stop_event.is_set()
            and not res_cli.timed_out
            and res_cli.causa == CausaErroTerminal.SUCESSO
            and rc_safe == 0
        )
        evidencia_cli_sha256 = ""
        if ok_cli and len(stdout_red.strip()) >= 3:
            blob_ev = f"{ferr_norm}|{tarefa.alvo_recurso}|{tarefa.porta}|{stdout_red.strip()}"
            evidencia_cli_sha256 = hashlib.sha256(blob_ev.encode("utf-8", errors="replace")).hexdigest()

        if getattr(res_cli, "bloqueado_por_politica", False):
            status_ex = "BLOQUEADA_POLITICA"
        elif ctx.stop_event.is_set():
            status_ex = "ABORTADA"
        elif res_cli.timed_out or res_cli.causa == CausaErroTerminal.TIMEOUT_OR_STALL:
            status_ex = "TIMEOUT"
        elif ok_cli:
            status_ex = "CONCLUIDA"
        else:
            status_ex = "FALHA_EXECUCAO"

        meta_exec: Dict[str, Any] = {
            "ferramenta": ferr_norm,
            "argv_efetivo": tuple(res_cli.comando) if res_cli.comando else tuple(argv_final),
            "anticorpos_aplicados": anticorpos_aplicados,
            "flags_banidas_aprendidas": tuple(flags_banidas_aprendidas),
            "args_corrigidos": tuple(args_corrigidos_aprendidos),
            "reparo_cli_executado": reparo_exec,
            "evidencia_cli_sha256": evidencia_cli_sha256,
            "causa": res_cli.causa.value,
            "stderr_red": stderr_red,
            "stdout_red": stdout_red,
            "bloqueado_por_politica": bool(getattr(res_cli, "bloqueado_por_politica", False)),
            "motivo_politica": str(getattr(res_cli, "motivo_politica", "") or ""),
            "rc": rc_safe,
            "duracao_ms": dur_ms,
            "ok_cli": ok_cli,
            "status_execucao": status_ex,
        }

        if self.fabrica_resultado_cli is not None:
            res_tarefa = self.fabrica_resultado_cli(tarefa=tarefa, ctx=ctx, meta=meta_exec)
        else:
            res_tarefa = meta_exec
        return res_tarefa, meta_exec

    def _tentar_pivotagem_intra_spore(
        self,
        ctx: ContextoExecucaoCampo,
        *,
        ferramenta_falhou: str,
    ) -> Optional[Tuple[str, Any, Dict[str, Any]]]:
        """
        Pivotagem intra-Spore orientada pelo Genoma Operacional: se a ferramenta primária
        falha e o genoma habilita ferramenta CLI alternativa autorizada no `PolicyEngine`,
        tenta a alternativa melhor ranqueada em `genoma.preferencia_ferramentas`.
        """
        if ctx.stop_event.is_set() or (ctx.prazo_global - time.monotonic()) < 1.5:
            return None
        alternativas = [
            f
            for f in ctx.genoma.ferramentas_habilitadas
            if f
            and f != ferramenta_falhou
            and self.registro.resolver(f) is None
        ]
        alternativas.sort(
            key=lambda f: (-float(ctx.genoma.preferencia_ferramentas.get(f, 0.5)), f)
        )
        for alt in alternativas[:2]:
            ficha_alt = ctx.harness.obter_ferramenta(alt)
            if ficha_alt is None and shutil.which(alt) is None:
                continue
            perm_alt, _, _ = avaliar_politica_fail_closed(
                self.policy_engine,
                alvo_recurso=ctx.tarefa.alvo_recurso,
                ferramenta=alt,
                porta=ctx.tarefa.porta,
                modo="cli",
                consumir_cota=False,
                auditar_negacao=False,
                origem="ExecutorUnificadoSpore.pivotagem",
            )
            if not perm_alt:
                continue
            res_alt, meta_alt = self._executar_cli_universal(
                ctx,
                ferramenta_override=alt,
                argv_override=(),
            )
            if meta_alt.get("ok_cli"):
                return alt, res_alt, meta_alt
        return None

    def executar(
        self,
        *,
        tarefa: TarefaSporePlanejada,
        genoma: GenomaOperacionalSpore,
        postura: str,
        envelope_mandato: EnvelopeMandatoMissao,
        contexto_up: Dict[str, Any],
        harness: TerminalToolHarness,
        stop_event: threading.Event,
        prazo_global: float,
        delay_ciclo_s: float,
        memoria_negativa: Sequence[str],
        paranoia_atual: float,
        dna_spore: str = "",
        evoluir_genoma: bool = True,
    ) -> ResultadoExecucaoUnificada:
        """
        Executa uma tarefa em campo sob governança fenotípica do `GenomaOperacionalSpore`:
        - Resolve capacidade plugável por nome (ex.: `web_sonda`, `validador_ofensivo`,
          `host_declarativo`) ou despacha pelo executor CLI universal para qualquer
          ferramenta real do SO;
        - Aplica cadência OPSEC, anticorpos CLI, parâmetros herdados, reparo Reflexion,
          pivotagem intra-Spore, sinal de estudo CRAG, Portão Voyager e evolução `gen -> gen+1`.
        """
        delay_eff = round(max(float(delay_ciclo_s or 0.0), float(genoma.delay_entre_acoes_s or 0.0)), 3)
        delay_aplicado = 0.0
        if delay_eff > 0.0 and not stop_event.is_set():
            t_w0 = time.monotonic()
            stop_event.wait(timeout=min(delay_eff, max(0.0, prazo_global - time.monotonic())))
            delay_aplicado = round(time.monotonic() - t_w0, 3)

        restante = max(0.5, prazo_global - time.monotonic())
        timeout_eff = max(0.5, min(float(tarefa.orcamento.timeout_s), float(genoma.timeout_ferramenta_s), restante))

        ctx = ContextoExecucaoCampo(
            tarefa=tarefa,
            genoma=genoma,
            postura=postura,
            envelope_mandato=envelope_mandato,
            contexto_up=contexto_up,
            harness=harness,
            stop_event=stop_event,
            prazo_global=prazo_global,
            delay_efetivo_s=delay_eff,
            timeout_efetivo_s=timeout_eff,
            memoria_negativa=tuple(memoria_negativa),
            paranoia_atual=float(paranoia_atual),
            dna_spore=dna_spore,
            memoria_coletiva=self.memoria_coletiva,
        )

        ferr_alvo = tarefa.ferramenta_policy_efetiva()
        plugin_fn = self.registro.resolver(ferr_alvo)

        argv_efetivo: Tuple[str, ...] = ()
        anticorpos_aplicados: Tuple[str, ...] = ()
        flags_banidas_aprendidas: Tuple[str, ...] = ()
        args_corrigidos: Tuple[str, ...] = ()
        reparo_cli = False
        pivotou_para = ""
        lacuna_emitida = False
        skill_promovida = ""
        evidencia_cli_sha = ""
        bloqueado_pol = False

        if plugin_fn is not None:
            res_tarefa = plugin_fn(ctx)
            bloqueado_pol = not bool(getattr(res_tarefa, "permitido_politica", True))
        else:
            res_tarefa, meta_cli = self._executar_cli_universal(ctx)
            argv_efetivo = tuple(meta_cli.get("argv_efetivo") or ())
            anticorpos_aplicados = tuple(meta_cli.get("anticorpos_aplicados") or ())
            flags_banidas_aprendidas = tuple(meta_cli.get("flags_banidas_aprendidas") or ())
            args_corrigidos = tuple(meta_cli.get("args_corrigidos") or ())
            reparo_cli = bool(meta_cli.get("reparo_cli_executado", False))
            evidencia_cli_sha = str(meta_cli.get("evidencia_cli_sha256") or "")
            bloqueado_pol = bool(meta_cli.get("bloqueado_por_politica", False))

            if (
                not meta_cli.get("ok_cli")
                and not bloqueado_pol
                and not stop_event.is_set()
                and int(genoma.limiar_falhas_pivotagem) >= 1
            ):
                piv = self._tentar_pivotagem_intra_spore(ctx, ferramenta_falhou=Path(ferr_alvo).stem.lower())
                if piv is not None:
                    pivotou_para, res_tarefa, meta_piv = piv
                    argv_efetivo = tuple(meta_piv.get("argv_efetivo") or argv_efetivo)
                    evidencia_cli_sha = str(meta_piv.get("evidencia_cli_sha256") or "")
                    reparo_cli = reparo_cli or bool(meta_piv.get("reparo_cli_executado", False))
                elif genoma.acionar_estudo_ao_falhar:
                    lacuna_emitida = self._emitir_lacuna_estigmergia(
                        ferramenta=Path(ferr_alvo).stem.lower(),
                        alvo=tarefa.alvo_recurso,
                        causa=str(meta_cli.get("causa") or "FALHA_CLI"),
                        stderr_resumo=str(meta_cli.get("stderr_red") or ""),
                    )

            # Fecha contraste ExpeL + Portão Voyager quando execução CLI real gera evidência verificada
            if evidencia_cli_sha:
                ferr_vencedora = pivotou_para or Path(ferr_alvo).stem.lower()
                if reparo_cli and flags_banidas_aprendidas:
                    self._registrar_contraste_cli_expel(
                        ferramenta=ferr_vencedora,
                        alvo=tarefa.alvo_recurso,
                        flags_banidas=flags_banidas_aprendidas,
                        args_corrigidos=args_corrigidos,
                        evidencia_sha256=evidencia_cli_sha,
                    )
                skill_promovida = self._promover_skill_cli_voyager(
                    ferramenta=ferr_vencedora,
                    dominio_nicho=genoma.dominio_nicho,
                    args_usados=args_corrigidos or argv_efetivo[1:],
                    evidencia_sha256=evidencia_cli_sha,
                    criterio=tarefa.criterio_evidencia,
                )

        # Retroalimentação evolutiva real (Wilson LB + Wilson UB + mutação dirigida gen -> gen+1)
        gen_atualizado: Optional[GenomaOperacionalSpore] = None
        gen_filho: Optional[GenomaOperacionalSpore] = None
        if evoluir_genoma and self.motor_evolutivo is not None and not bloqueado_pol:
            sucesso_t = bool(getattr(res_tarefa, "sucesso", False))
            provas_t = getattr(res_tarefa, "provas_confirmadas", ()) or ()
            evid_novas = int(getattr(res_tarefa, "evidencias_novas", 0) or 0)
            teve_sha = bool(provas_t) or bool(evidencia_cli_sha)
            ganho_epi_real = bool(sucesso_t and (teve_sha or evid_novas > 0))

            h429 = int(getattr(res_tarefa, "http_429_observados", 0) or 0)
            h403 = int(getattr(res_tarefa, "http_403_observados", 0) or 0)
            waf = bool(getattr(res_tarefa, "waf_detectado", False))
            arm = bool(getattr(res_tarefa, "armadilha_detectada", False))
            status_t = str(getattr(res_tarefa, "status_execucao", "") or "")
            if h429 > 0 or waf or arm:
                ruido_obs = 0.85
            elif h403 > 0 or status_t in ("TIMEOUT", "FALHA_EXECUCAO", "ERRO_CONEXAO"):
                ruido_obs = 0.50
            elif reparo_cli:
                ruido_obs = 0.25
            else:
                ruido_obs = 0.0

            rotas_neg = tuple(getattr(res_tarefa, "memoria_negativa_tarefa", ()) or ())
            gen_atualizado, gen_filho = self.motor_evolutivo.registrar_desfecho_e_evoluir(
                genoma,
                ferramenta_executada=pivotou_para or Path(ferr_alvo).stem.lower(),
                ganho_epistemico_real=ganho_epi_real,
                teve_prova_sha256=teve_sha,
                ruido_observado=ruido_obs,
                flags_banidas_aprendidas=flags_banidas_aprendidas,
                args_corrigidos=args_corrigidos if (reparo_cli and sucesso_t) else (),
                rotas_refutadas_novas=rotas_neg,
                skill_voyager_promovida=skill_promovida,
                ferramenta_alternativa_sugerida=pivotou_para,
                bloqueado_politica=bloqueado_pol,
            )

        return ResultadoExecucaoUnificada(
            resultado_tarefa=res_tarefa,
            genoma_usado=genoma,
            genoma_atualizado=gen_atualizado,
            genoma_proxima_geracao=gen_filho,
            argv_efetivo=argv_efetivo,
            anticorpos_aplicados=anticorpos_aplicados,
            flags_banidas_aprendidas=flags_banidas_aprendidas,
            reparo_cli_executado=reparo_cli,
            pivotou_para=pivotou_para,
            lacuna_crag_emitida=lacuna_emitida,
            delay_aplicado_s=delay_aplicado,
            skill_voyager_promovida=skill_promovida,
        )


def construir_tarefas_de_decisao_mothermind(
    decisao_mothermind: Any,
    *,
    objetivo_id: str = "OBJ1",
    alvo_padrao: str = "",
    porta_padrao: Optional[int] = None,
) -> List[TarefaSporePlanejada]:
    """
    Traduz diretamente `DecisaoMotherMind.acoes_aprovadas` em `TarefaSporePlanejada`
    executáveis pelo `ExecutorUnificadoSpore`, permitindo que decisões da `MotherMindSoberana`
    sejam executadas em campo sem passar por esteira sequencial fixa.
    """
    acoes = getattr(decisao_mothermind, "acoes_aprovadas", ()) or ()
    tarefas: List[TarefaSporePlanejada] = []
    for idx, ac in enumerate(acoes, start=1):
        if not isinstance(ac, Mapping):
            continue
        ferr = str(ac.get("ferramenta") or "").strip()
        if not ferr:
            continue
        ferr_low = Path(ferr).stem.lower()
        args = [str(a).strip() for a in (ac.get("argumentos") or ()) if str(a).strip()]
        alvo_raw = str(ac.get("alvo") or alvo_padrao or "local").strip()
        porta_eff = porta_padrao
        if ":" in alvo_raw and "://" not in alvo_raw:
            partes = alvo_raw.rsplit(":", 1)
            if partes[1].isdigit():
                alvo_raw = partes[0]
                porta_eff = int(partes[1])

        if ferr_low in ("web_sonda", "superficie_web"):
            casta = CastaSporeMissao.SPORE_WEB_SUPERFICIE
            params: Dict[str, Any] = {}
        elif ferr_low in ("validador_ofensivo", "probe_runner"):
            casta = CastaSporeMissao.SPORE_WEB_VALIDACAO
            params = {"declarativo": True}
        elif ferr_low in ("host_declarativo", "host_probe_runner"):
            casta = CastaSporeMissao.SPORE_HOST_LPE
            params = {}
        else:
            casta = CastaSporeMissao.SPORE_CLI_RECON
            params = {"argv": [ferr, *args]} if args else {"argv": [ferr]}

        delay_ac = float(ac.get("delay_s") or 0.0)
        perfil_ac = str(ac.get("perfil_opsec") or "NORMAL").upper()
        params["perfil_opsec_mothermind"] = perfil_ac
        params["delay_mothermind_s"] = delay_ac

        tarefas.append(
            TarefaSporePlanejada(
                tarefa_id=f"MM{idx:02d}",
                objetivo_id=objetivo_id,
                casta_spore=casta,
                hipotese=f"Acao aprovada pela MotherMind ({ac.get('hipotese_id', f'H{idx}')}): {ferr}",
                alvo_recurso=alvo_raw,
                porta=porta_eff,
                ferramenta_ou_modo=ferr_low,
                parametros=params,
                depende_de=(),
                orcamento=OrcamentoTarefa(timeout_s=45.0, max_passos=3),
                criterio_evidencia=str(ac.get("criterio_evidencia") or f"Evidencia verificavel via {ferr}."),
                habilitada=True,
                ordem_topologica=idx - 1,
                onda=0,
            )
        )
    return tarefas
