"""
========================================================================================
HIVEMIND — ENTRYPOINT CLI PORTÁTIL DE OPERAÇÃO, RECONHECIMENTO E META-CÓRTEX
Arquivo: main.py (Raiz do repositório HIVEMIND)
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Subcomandos canônicos:
  - status : Inspeção read-only (`?mode=ro`) do banco SQLite WAL sem criar fantasmas.
  - meta   : Gestão do Meta-Córtex (`skills`, `dataset`, `curar`).
  - policy : CRUD PAP/PDP de regras e configurações da Colônia Viva.
  - tool   : Registro, aprendizado (`--help`/PEP) e execução de ferramentas CLI.
  - swarm  : Orquestração contínua em lote limitada por `max_spores`.
  - db     : Portabilidade SQLite WAL (`checkpoint`, `snapshot`, `integrity`).
  - dossie : Auditoria completa Externa+Interna (`list`, `show`, `run`).
  - missao : Fluxo estratégico estruturado (ingestão -> revisão SHA-256 -> Spores -> relatório).
  - web    : HIVEMIND Command Center Web Local Air-Gapped em `127.0.0.1` (alias `studio`).
========================================================================================
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime
from enum import IntEnum
import json
import logging
import os
from pathlib import Path
import shlex
import shutil
import signal
import sqlite3
import sys
import uuid
from typing import Any, Dict, List, Optional, Sequence, Tuple

RAIZ_REPOSITORIO = os.path.dirname(os.path.abspath(__file__))
if RAIZ_REPOSITORIO not in sys.path:
    sys.path.insert(0, RAIZ_REPOSITORIO)

from Core.analisador_servidor import (
    ConfigConexaoSSH,
    exportar_dossie_obsidian_md,
    resolver_diretorio_vault_hivemind,
    validar_spec_conexao_ssh,
)
from Core.colonia_viva import OrquestradorColoniaViva, TarefaColonia
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.escudo_simplex import DominioOperacional
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM
from Core.logger_operacional import LoggerOperacionalSessao
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.skill_registry import SkillRegistry
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import CausaErroTerminal, TerminalToolHarness
from Core.training_pipeline import TrainingPipeline
from mother import MotherMind
from yuki_e_nythral import PERFIS_CASTA_CANONICOS

logger = logging.getLogger("Hivemind.CLI")

_TABELAS_STATUS_CANONICAS = (
    "estrategias",
    "epigenetica",
    "sinapses_yuki",
    "skill_registry",
    "historico_llm_inferencia",
    "dataset_treinamento",
    "historico_autorecodificacao",
    "policy_rules",
    "tool_registry",
    "dossie_servidores_alvo",
)


class CodigoSaidaCLI(IntEnum):
    """Códigos de saída portáveis Windows/POSIX (zero dependência de os.EX_USAGE)."""

    SUCESSO = 0
    ERRO_OPERACIONAL = 1
    ERRO_USO = 2
    ALVO_REJEITADO_SEGURANCA = 3
    FALHA_INFRA_EXTERNA = 4


def _configurar_console_utf8() -> None:
    """Força UTF-8 resiliente em stdout/stderr no Windows para evitar UnicodeEncodeError."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError) as exc:
                logger.debug("Reconfiguração UTF-8 ignorada no stream: %s", exc)


def _emitir_saida(payload: Any, usar_json: bool, erro: bool = False) -> None:
    destino = sys.stderr if erro else sys.stdout
    if usar_json:
        texto = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
    else:
        texto = str(payload)
    print(texto, file=destino, flush=True)


def _emitir_erro_estruturado(
    subcomando: str,
    mensagem: str,
    usar_json: bool,
    codigo: CodigoSaidaCLI,
    **extras: Any,
) -> int:
    """Emite erro determinístico em JSON (quando `--json`) ou texto legível em stderr."""
    if usar_json:
        payload: Dict[str, Any] = {
            "erro": mensagem,
            "subcomando": subcomando,
            "codigo_saida": int(codigo),
        }
        payload.update(extras)
        _emitir_saida(payload, usar_json=True, erro=True)
    else:
        _emitir_saida(f"[{subcomando.upper()}-ERRO] {mensagem}", usar_json=False, erro=True)
    return int(codigo)


def _validar_db_cli(args: argparse.Namespace, subcomando: str = "cli") -> Optional[int]:
    """
    Valida estritamente `--db` antes de abrir qualquer conexão SQLite (ADR-044).
    Retorna `CodigoSaidaCLI.ERRO_USO` (`2`) se `--db` for string vazia ou apenas espaços;
    retorna `None` quando válido ou não aplicável (`None` em subcomandos opcionais como `web`).
    """
    if not hasattr(args, "db"):
        return None
    db_val = getattr(args, "db", None)
    if db_val is None:
        return None
    if not isinstance(db_val, str) or not db_val.strip():
        usar_json = bool(getattr(args, "json", False))
        msg_err = "[ERRO-CLI] Caminho --db vazio ou inválido."
        if usar_json:
            return _emitir_erro_estruturado(
                subcomando or "cli",
                msg_err,
                True,
                CodigoSaidaCLI.ERRO_USO,
            )
        _emitir_saida(msg_err, usar_json=False, erro=True)
        return int(CodigoSaidaCLI.ERRO_USO)
    return None


def _emitir_progresso_stderr(
    linha: str,
    *,
    segredos: Sequence[str] = (),
) -> None:
    """Emite linha enxuta de progresso em `sys.stderr` (`flush=True`) sob Regra 4 OPSEC."""
    from Core.motor_host_declarativo import redigir_evidencia_host_opsec

    txt = str(linha or "")
    for seg in segredos:
        s_val = str(seg or "")
        if s_val and len(s_val) >= 2 and s_val in txt:
            txt = txt.replace(s_val, "[REDIGIDO_OPSEC]")
    txt_seg = redigir_evidencia_host_opsec(txt, limite=220, colapsar_linhas=True)
    if txt_seg:
        print(txt_seg, file=sys.stderr, flush=True)


def _construir_config_llm(args: argparse.Namespace) -> ConfiguracaoLLM:
    modo_str = str(getattr(args, "modo_llm", "legado")).strip().lower()
    gguf_path = getattr(args, "gguf", None)
    if gguf_path is not None and str(gguf_path).strip() and modo_str in (
        ModoBackendLLM.OLLAMA.value,
        ModoBackendLLM.LEGADO.value,
    ):
        modo_str = ModoBackendLLM.LLAMACPP.value
    if modo_str == ModoBackendLLM.LEGADO.value:
        return ConfiguracaoLLM(modo=ModoBackendLLM.LEGADO)
    if modo_str == ModoBackendLLM.OLLAMA.value:
        timeout_llm = float(getattr(args, "timeout_llm", 120.0))
        if timeout_llm <= 0.0:
            raise ValueError(f"--timeout-llm deve ser maior que zero (recebido: {timeout_llm}).")
        num_ctx_raw = getattr(args, "num_ctx", 6144)
        num_ctx = int(num_ctx_raw) if num_ctx_raw is not None else 6144
        if num_ctx <= 0:
            raise ValueError(f"--num-ctx deve ser maior que zero (recebido: {num_ctx}).")
        num_predict_raw = getattr(args, "num_predict", 320)
        num_predict = int(num_predict_raw) if num_predict_raw is not None else 320
        if num_predict <= 0:
            raise ValueError(f"--num-predict deve ser maior que zero (recebido: {num_predict}).")
        keep_alive = str(getattr(args, "keep_alive", "30m") or "").strip() or "30m"
        num_thread_raw = getattr(args, "num_thread", None)
        num_thread = int(num_thread_raw) if num_thread_raw is not None else None
        if num_thread is not None and num_thread < 0:
            raise ValueError(f"--num-thread deve ser >= 0 (recebido: {num_thread}).")
        timeout_prefill_raw = getattr(args, "timeout_prefill", None)
        timeout_prefill = float(timeout_prefill_raw) if timeout_prefill_raw is not None else None
        if timeout_prefill is not None and timeout_prefill <= 0.0:
            raise ValueError(f"--timeout-prefill deve ser maior que zero (recebido: {timeout_prefill}).")
        return ConfiguracaoLLM(
            modo=ModoBackendLLM.OLLAMA,
            endpoint_url=getattr(args, "endpoint", "http://127.0.0.1:11434"),
            modelo=getattr(args, "modelo", "mothermind"),
            modelo_planejador=getattr(args, "modelo_planejador", None),
            timeout_segundos=timeout_llm,
            exigir_disponibilidade=True,
            validar_tags_boot=True,
            keep_alive=keep_alive,
            num_ctx=num_ctx,
            num_predict=num_predict,
            num_thread=num_thread,
            timeout_prefill_s=timeout_prefill,
        )
    if modo_str == ModoBackendLLM.LLAMACPP.value:
        return ConfiguracaoLLM(
            modo=ModoBackendLLM.LLAMACPP,
            caminho_modelo_gguf=gguf_path,
            exigir_disponibilidade=True,
        )
    raise ValueError(f"Modo LLM CLI inválido: {modo_str!r}")


def _instanciar_mothermind_cli(
    args: argparse.Namespace,
    subcomando: str,
    silencioso: bool,
) -> tuple[Optional[MotherMind], int]:
    """Instancia `MotherMind` para comandos CLI mapeando falhas para `CodigoSaidaCLI`."""
    cod_db_inv = _validar_db_cli(args, subcomando)
    if cod_db_inv is not None:
        return None, cod_db_inv
    usar_json = bool(getattr(args, "json", False))
    try:
        cfg_llm = _construir_config_llm(args)
        mother = MotherMind(
            db_path=args.db,
            silencioso=silencioso,
            config_llm=cfg_llm,
        )
        if getattr(mother, "aviso_dual_model", None) and not usar_json:
            sys.stderr.write(f"{mother.aviso_dual_model}\n")
        return mother, int(CodigoSaidaCLI.SUCESSO)
    except ValueError as exc:
        return None, _emitir_erro_estruturado(
            subcomando, str(exc), usar_json, CodigoSaidaCLI.ERRO_USO
        )
    except (RuntimeError, FileNotFoundError) as exc:
        return None, _emitir_erro_estruturado(
            subcomando, str(exc), usar_json, CodigoSaidaCLI.FALHA_INFRA_EXTERNA
        )
    except (sqlite3.Error, OSError) as exc:
        return None, _emitir_erro_estruturado(
            subcomando, str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL, db_path=str(args.db)
        )


def _cmd_status(args: argparse.Namespace) -> int:
    db_path = str(args.db)
    usar_json = bool(args.json)

    if bool(getattr(args, "vivo", False)):
        from Core.introspecao_cognitiva import formatar_status_vivo_terminal, obter_status_vivo

        try:
            st_vivo = obter_status_vivo(
                db_path,
                ollama_endpoint=str(getattr(args, "endpoint", "http://127.0.0.1:11434") or "http://127.0.0.1:11434"),
                logs_dir=getattr(args, "logs_dir", None),
                vigilia_estado_path=getattr(args, "vigilia_estado", None),
                vigilia_pid_path=getattr(args, "vigilia_pid", None),
            )
            if usar_json:
                _emitir_saida(st_vivo, usar_json=True)
            else:
                _emitir_saida(formatar_status_vivo_terminal(st_vivo), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)
        except (FileNotFoundError, sqlite3.Error, OSError, ValueError) as exc_v:
            return _emitir_erro_estruturado(
                "status",
                str(exc_v),
                usar_json,
                CodigoSaidaCLI.ERRO_OPERACIONAL,
                db_path=db_path,
            )

    # Guarda fail-closed obrigatória antes de abrir SQLite (proibido criar arquivo fantasma)
    if not os.path.isfile(db_path):
        msg = f"Banco de dados SQLite não encontrado em '{db_path}' (leitura fail-closed)."
        return _emitir_erro_estruturado(
            "status", msg, usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL, db_path=db_path
        )

    uri_ro = Path(os.path.abspath(db_path)).as_uri() + "?mode=ro"
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(uri_ro, uri=True, timeout=5.0, isolation_level=None)
        existentes = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        contagens: Dict[str, int] = {}
        for tabela in _TABELAS_STATUS_CANONICAS:
            if tabela in existentes:
                contagens[tabela] = int(conn.execute(f"SELECT COUNT(*) FROM {tabela}").fetchone()[0])
            else:
                contagens[tabela] = 0
        payload = {
            "db_path": os.path.abspath(db_path),
            "modo_leitura": "ro",
            "tabelas": contagens,
            "tabelas_presentes": sorted(existentes),
        }
        if usar_json:
            _emitir_saida(payload, usar_json=True)
        else:
            resumo = ", ".join(f"{k}={v}" for k, v in contagens.items())
            _emitir_saida(f"[STATUS RO] {payload['db_path']} | {resumo}", usar_json=False)
        return int(CodigoSaidaCLI.SUCESSO)
    except (sqlite3.Error, OSError) as exc:
        return _emitir_erro_estruturado(
            "status",
            f"Falha ao ler banco SQLite em '{db_path}': {exc}",
            usar_json,
            CodigoSaidaCLI.ERRO_OPERACIONAL,
            db_path=db_path,
        )
    finally:
        if conn is not None:
            conn.close()


def _cmd_explicar(args: argparse.Namespace) -> int:
    """Introspecção cognitiva read-only de um dossiê (`--dossie N`) ou da sessão mais recente (`--ultima`)."""
    from Core.introspecao_cognitiva import explicar_dossie, formatar_explicacao_terminal

    db_path = str(getattr(args, "db", "hivemind.db") or "hivemind.db")
    usar_json = bool(getattr(args, "json", False))
    dossie_id = getattr(args, "dossie", None)
    ultima = bool(getattr(args, "ultima", False)) or (dossie_id is None)
    logs_dir = getattr(args, "logs_dir", None)
    try:
        rel = explicar_dossie(
            db_path,
            dossie_id=int(dossie_id) if dossie_id is not None else None,
            logs_dir=logs_dir,
            ultima=ultima,
        )
        if usar_json:
            _emitir_saida(rel, usar_json=True)
        else:
            _emitir_saida(formatar_explicacao_terminal(rel), usar_json=False)
        return int(CodigoSaidaCLI.SUCESSO)
    except (FileNotFoundError, LookupError, sqlite3.Error, OSError, ValueError) as exc:
        return _emitir_erro_estruturado(
            "explicar",
            str(exc),
            usar_json,
            CodigoSaidaCLI.ERRO_OPERACIONAL,
            db_path=db_path,
        )


def _cmd_pedir(args: argparse.Namespace) -> int:
    """Modo Parceira / Despachante Cirúrgico Ad-Hoc via modelo leve local (ADR-036)."""
    from urllib.parse import urlsplit

    from Core.despachante_cirurgico import DespachanteCirurgico, formatar_resultado_cirurgico_terminal

    ordem_partes = getattr(args, "ordem", ()) or ()
    ordem = (
        " ".join(str(p) for p in ordem_partes).strip()
        if isinstance(ordem_partes, (list, tuple))
        else str(ordem_partes).strip()
    )
    usar_json = bool(getattr(args, "json", False))
    db_path = str(getattr(args, "db", "hivemind.db") or "hivemind.db")
    logs_dir = getattr(args, "logs_dir", None)
    endpoint = str(getattr(args, "endpoint", "http://127.0.0.1:11434") or "http://127.0.0.1:11434").strip()
    if "://" not in endpoint:
        endpoint = f"http://{endpoint}"
    parsed = urlsplit(endpoint)
    ol_host = parsed.hostname or "127.0.0.1"
    ol_porta = int(parsed.port or 11434)
    modelo = str(getattr(args, "modelo", "auto") or "auto").strip()
    persistir_s = bool(getattr(args, "persistir_sondas", False))

    if not ordem:
        return _emitir_erro_estruturado(
            "pedir",
            'Informe uma ordem em linguagem natural. Ex.: python3 main.py pedir "explique o achado V01 do dossie 48"',
            usar_json,
            CodigoSaidaCLI.ERRO_USO,
        )

    gw: Optional[GerenciadorSQLiteWAL] = None
    policy: Optional[PolicyEngine] = None
    try:
        if os.path.isfile(db_path):
            gw = GerenciadorSQLiteWAL(db_path)
            policy = PolicyEngine(gw)
        desp = DespachanteCirurgico(
            db_path=db_path,
            logs_dir=logs_dir,
            policy_engine=policy,
            ollama_host=ol_host,
            ollama_porta=ol_porta,
            modelo=modelo,
        )
        res = desp.processar_ordem(ordem, persistir_sintetizadas=persistir_s)
        if usar_json:
            _emitir_saida(res.to_dict(), usar_json=True)
        else:
            _emitir_saida(formatar_resultado_cirurgico_terminal(res), usar_json=False)
        if res.bloqueado_politica:
            return int(CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA)
        return int(CodigoSaidaCLI.SUCESSO) if res.sucesso else int(CodigoSaidaCLI.ERRO_OPERACIONAL)
    except (FileNotFoundError, sqlite3.Error, OSError, ValueError) as exc:
        return _emitir_erro_estruturado(
            "pedir",
            str(exc),
            usar_json,
            CodigoSaidaCLI.ERRO_OPERACIONAL,
            db_path=db_path,
        )
    finally:
        if gw is not None:
            gw.fechar()


def _cmd_vigilia(args: argparse.Namespace) -> int:
    """Gerencia a Sentinela de Vigília Residente passiva Zero-WAL (ADR-038)."""
    import subprocess as _subp_vig

    from Core.sentinela_vigilia import (
        INTERVALO_PADRAO_S,
        SentinelaVigilia,
        formatar_status_vigilia_terminal,
        iniciar_daemon_vigilia,
        instalar_unit_systemd_usuario,
        ler_estado_vigilia_readonly,
        parar_daemon_vigilia,
    )

    acao = str(getattr(args, "acao_vigilia", "status") or "status").strip().lower()
    usar_json = bool(getattr(args, "json", False))
    estado_path = getattr(args, "estado_path", None)
    log_path = getattr(args, "log_path", None)
    pid_path = getattr(args, "pid_path", None)
    intervalo = float(getattr(args, "intervalo", INTERVALO_PADRAO_S) or INTERVALO_PADRAO_S)

    try:
        if acao == "status":
            st = ler_estado_vigilia_readonly(estado_path=estado_path, pid_path=pid_path)
            if usar_json:
                _emitir_saida(st, usar_json=True)
            else:
                _emitir_saida(formatar_status_vigilia_terminal(st), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "ciclo":
            sent = SentinelaVigilia(
                estado_path=estado_path,
                log_path=log_path,
                pid_path=pid_path,
                intervalo_s=intervalo,
            )
            snap = sent.ciclo_unico(ativo_daemon=False)
            sem_cortex = bool(getattr(args, "sem_cortex", False))
            cortex_db_arg = getattr(args, "cortex_db", None)
            # Sincroniza estigmergia em hivemind_cortex.db (somente se --cortex-db explícito ou snapshot padrão)
            deve_sinc = (not sem_cortex) and (cortex_db_arg is not None or estado_path is None)
            if deve_sinc:
                try:
                    from Core.memoria_coletiva import MemoriaColetiva

                    with MemoriaColetiva(cortex_db_path=cortex_db_arg) as mem_vg:
                        res_sync = mem_vg.sincronizar_estigmergia_vigilia(
                            estado_path=sent.estado_path,
                            forcar=True,
                        )
                    snap["estigmergia_sync"] = res_sync
                except Exception as exc_sync:
                    snap["estigmergia_sync"] = {"sincronizado": False, "motivo": str(exc_sync)[:120]}
            if usar_json:
                _emitir_saida(snap, usar_json=True)
            else:
                st_pos = ler_estado_vigilia_readonly(estado_path=estado_path, pid_path=pid_path)
                _emitir_saida(formatar_status_vigilia_terminal(st_pos), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "start":
            if bool(getattr(args, "daemon", False)):
                res = iniciar_daemon_vigilia(
                    estado_path=estado_path,
                    log_path=log_path,
                    pid_path=pid_path,
                    intervalo_s=intervalo,
                )
                if usar_json:
                    _emitir_saida(res, usar_json=True)
                else:
                    lbl = "JÁ ATIVA" if res.get("ja_ativo") else ("INICIADA" if res.get("daemon_ativo") else "FALHOU")
                    rss_t = f"{float(res['rss_mb']):.1f}MB" if isinstance(res.get("rss_mb"), (int, float)) else "-"
                    _emitir_saida(
                        f"[VIGILIA-START] {lbl} | PID={res.get('pid')} | RSS={rss_t} | estado={res.get('estado_path')}",
                        usar_json=False,
                    )
                return int(CodigoSaidaCLI.SUCESSO) if res.get("daemon_ativo") else int(CodigoSaidaCLI.ERRO_OPERACIONAL)

            sent_fg = SentinelaVigilia(
                estado_path=estado_path,
                log_path=log_path,
                pid_path=pid_path,
                intervalo_s=intervalo,
            )
            max_ciclos = getattr(args, "max_ciclos", None)
            if not usar_json:
                _emitir_saida(
                    f"[VIGILIA] Modo residente em primeiro plano (intervalo={intervalo:.1f}s). Pressione Ctrl+C para encerrar.",
                    usar_json=False,
                )
            ult = sent_fg.executar_daemon(max_ciclos=max_ciclos, escrever_pid=True, instalar_sinais=True)
            if usar_json:
                _emitir_saida(ult, usar_json=True)
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "stop":
            res_st = parar_daemon_vigilia(pid_path=pid_path, estado_path=estado_path)
            if usar_json:
                _emitir_saida(res_st, usar_json=True)
            else:
                msg = (
                    f"[VIGILIA-STOP] Sentinela já estava inativa (pid={res_st.get('pid') or '-'})."
                    if res_st.get("ja_inativo")
                    else f"[VIGILIA-STOP] Sentinela encerrada (PID={res_st.get('pid')}, sinal={res_st.get('sinal')})."
                )
                _emitir_saida(msg, usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO) if res_st.get("parado") else int(CodigoSaidaCLI.ERRO_OPERACIONAL)

        if acao == "instalar-systemd":
            res_sd = instalar_unit_systemd_usuario(
                unit_dir=getattr(args, "unit_dir", None),
                intervalo_s=intervalo,
                estado_path=estado_path,
                log_path=log_path,
                pid_path=pid_path,
            )
            if usar_json:
                _emitir_saida(res_sd, usar_json=True)
            else:
                cmds = "\n  ".join(res_sd["comandos_ativacao"])
                _emitir_saida(
                    f"[VIGILIA-SYSTEMD] Unit instalada com segurança (0600) em: {res_sd['unit_path']}\n"
                    f"Ative no Arch Linux (sem sudo):\n  {cmds}",
                    usar_json=False,
                )
            return int(CodigoSaidaCLI.SUCESSO)

        return _emitir_erro_estruturado(
            "vigilia", f"Ação vigilia desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
        )
    except (OSError, ValueError, _subp_vig.SubprocessError) as exc:
        return _emitir_erro_estruturado(
            f"vigilia:{acao}", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL
        )


def _cmd_estudar(args: argparse.Namespace) -> int:
    from Core.biblioteca_estudo import MotorEstudoBiblioteca
    from Core.memoria_coletiva import MemoriaColetiva

    acao = str(args.acao_estudar)
    usar_json = bool(getattr(args, "json", False))
    cortex_db = getattr(args, "cortex_db", None)
    biblioteca_dir = getattr(args, "dir_biblioteca", None)
    allowlist_path = getattr(args, "allowlist", None)

    try:
        with MemoriaColetiva(cortex_db) as mem:
            motor = MotorEstudoBiblioteca(
                mem,
                diretorio_biblioteca=biblioteca_dir,
                allowlist_path=allowlist_path,
            )

            if acao == "ferramentas":
                ferrs = list(getattr(args, "ferramentas", None) or ())
                sem_leg = bool(getattr(args, "sem_db_legado", False))
                db_leg = None if sem_leg else str(getattr(args, "db", "hivemind.db") or "hivemind.db")
                res = motor.estudar_ferramentas_sistema(
                    ferramentas=ferrs or None,
                    db_legado_path=db_leg,
                    atualizar_tool_registry=(not sem_leg),
                    timeout_help_s=float(getattr(args, "timeout_help", 3.0) or 3.0),
                )
                if usar_json:
                    _emitir_saida(res, usar_json=True)
                else:
                    _emitir_saida(
                        f"[ESTUDAR-FERRAMENTAS] processadas={res['ferramentas_processadas']} "
                        f"man={res['manpages_indexadas']} help={res['helps_indexados']} "
                        f"cards={res['cards_semanticos_atualizados']} chunks={res['total_chunks']} "
                        f"tool_registry_atualizado={res['tool_registry_atualizado']} "
                        f"({res['duracao_ms']:.1f}ms)",
                        usar_json=False,
                    )
                    for item in res["detalhes"][:20]:
                        _emitir_saida(
                            f"  - {item['ferramenta']}: man={item['man_indexado']} "
                            f"help={item['help_indexado']} flags={item['flags_descobertas']} "
                            f"chunks={item['chunks_adicionados']}",
                            usar_json=False,
                        )
                return int(CodigoSaidaCLI.SUCESSO)

            if acao == "biblioteca":
                res = motor.indexar_biblioteca_local(
                    diretorio=biblioteca_dir,
                    forcar_reindexacao=bool(getattr(args, "forcar", False)),
                )
                if usar_json:
                    _emitir_saida(res, usar_json=True)
                else:
                    _emitir_saida(
                        f"[ESTUDAR-BIBLIOTECA] dir={res['diretorio']} "
                        f"encontrados={res['arquivos_encontrados']} "
                        f"indexados={res['arquivos_indexados']} "
                        f"inalterados={res['arquivos_inalterados']} "
                        f"chunks={res['total_chunks']} erros={len(res['erros'])} "
                        f"({res['duracao_ms']:.1f}ms)",
                        usar_json=False,
                    )
                    for err_i in res["erros"][:10]:
                        _emitir_saida(f"  [ERRO] {err_i}", usar_json=False)
                return int(CodigoSaidaCLI.SUCESSO)

            if acao == "url":
                url_alvo = str(getattr(args, "url", "") or "").strip()
                res = motor.estudar_url_confiavel(
                    url_alvo,
                    destilar_llm=bool(getattr(args, "destilar", False)),
                    ollama_endpoint=str(getattr(args, "endpoint", "http://127.0.0.1:11434") or "http://127.0.0.1:11434"),
                    modelo=getattr(args, "modelo", None),
                    dual_model=bool(getattr(args, "dual_model", False)),
                )
                if usar_json:
                    _emitir_saida(res, usar_json=True)
                else:
                    if not res.get("ok"):
                        _emitir_saida(f"[ESTUDAR-URL] BLOQUEADO/FALHA: {res.get('erro')}", usar_json=False, erro=True)
                    else:
                        idx_r = res.get("indexacao") or {}
                        _emitir_saida(
                            f"[ESTUDAR-URL] OK url={res['url']} dominio={res['dominio']} "
                            f"chunks={idx_r.get('chunks_indexados', 0)} "
                            f"injecoes_neutralizadas={res.get('padroes_injecao_neutralizados', 0)} "
                            f"({res['duracao_ms']:.1f}ms)",
                            usar_json=False,
                        )
                return int(CodigoSaidaCLI.SUCESSO) if res.get("ok") else int(CodigoSaidaCLI.ERRO_OPERACIONAL)

            if acao == "buscar":
                consulta_txt = " ".join(getattr(args, "consulta", None) or ()).strip()
                if not consulta_txt:
                    return _emitir_erro_estruturado(
                        "estudar:buscar", "Consulta vazia.", usar_json, CodigoSaidaCLI.ERRO_USO
                    )
                res_q = mem.buscar_hibrido(
                    consulta_txt,
                    camadas=("biblioteca", "semantica"),
                    dominio=getattr(args, "dominio", None),
                    limite=int(getattr(args, "limite", 8) or 8),
                )
                payload_q = res_q.to_dict()
                if usar_json:
                    _emitir_saida(payload_q, usar_json=True)
                else:
                    cr = payload_q["avaliacao_crag"]
                    _emitir_saida(
                        f"[ESTUDAR-BUSCAR] consulta={consulta_txt!r} crag={cr['estado']} "
                        f"conf={cr['confianca']:.2f} acao={cr['acao_recomendada']} "
                        f"retornados={payload_q['total_retornados']}/{payload_q['total_candidatos_fts']} "
                        f"({payload_q['duracao_ms']:.1f}ms)",
                        usar_json=False,
                    )
                    for i, h in enumerate(payload_q["resultados"], start=1):
                        trecho = str(h["conteudo"]).replace("\n", " ")[:150]
                        _emitir_saida(
                            f"  {i}. [{h['camada']}] rrf={h['score_rrf']:.5f} bm25={h['bm25_raw']:.3f} "
                            f"cov={h['cobertura_lexical']:.2f} {h['prefixo_contextual']} :: {trecho}",
                            usar_json=False,
                        )
                return int(CodigoSaidaCLI.SUCESSO)

            if acao == "tema":
                tema_txt = " ".join(getattr(args, "consulta", None) or ()).strip()
                if not tema_txt:
                    return _emitir_erro_estruturado(
                        "estudar:tema", "Tema vazio.", usar_json, CodigoSaidaCLI.ERRO_USO
                    )
                res_t = motor.estudar_tema(
                    tema_txt,
                    dominio=getattr(args, "dominio", None),
                    limite=int(getattr(args, "limite", 8) or 8),
                    destilar_llm=bool(getattr(args, "destilar", False)),
                    ollama_endpoint=str(getattr(args, "endpoint", "http://127.0.0.1:11434") or "http://127.0.0.1:11434"),
                    modelo=getattr(args, "modelo", None),
                    dual_model=bool(getattr(args, "dual_model", False)),
                    timeout_llm_s=float(getattr(args, "timeout", 90.0) or 90.0),
                )
                if usar_json:
                    _emitir_saida(res_t, usar_json=True)
                else:
                    cr = res_t["avaliacao_crag"]
                    _emitir_saida(
                        f"[ESTUDAR-TEMA] tema={tema_txt!r} crag={cr['estado']} "
                        f"conf={cr['confianca']:.2f} acao={cr['acao_recomendada']} "
                        f"blocos_llm={len(res_t['blocos_contexto_llm'])} ({res_t['duracao_ms']:.1f}ms)",
                        usar_json=False,
                    )
                    dest = res_t.get("destilacao_llm")
                    if isinstance(dest, dict):
                        if dest.get("ok") and res_t.get("card_salvo"):
                            cs = res_t["card_salvo"]
                            _emitir_saida(
                                f"  [CARD-SALVO] id={cs['card_id']} modelo={dest.get('modelo')} "
                                f"schema={dest.get('constrained_decoding_schema')} "
                                f"lat={dest.get('latencia_ms')}ms | {cs['titulo']}",
                                usar_json=False,
                            )
                        else:
                            _emitir_saida(f"  [DESTILACAO-FALHA] {dest.get('erro')}", usar_json=False, erro=True)
                dest_r = res_t.get("destilacao_llm")
                if isinstance(dest_r, dict) and not dest_r.get("ok"):
                    return int(CodigoSaidaCLI.FALHA_INFRA_EXTERNA)
                return int(CodigoSaidaCLI.SUCESSO)

        return _emitir_erro_estruturado(
            "estudar", f"Ação estudar desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
        )
    except (FileNotFoundError, OSError, ValueError, sqlite3.Error, RuntimeError) as exc:
        return _emitir_erro_estruturado(
            f"estudar:{acao}", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL
        )


def _cmd_memoria(args: argparse.Namespace) -> int:
    from Core.memoria_coletiva import CAMADAS_VALIDAS, MemoriaColetiva

    acao = str(args.acao_memoria)
    usar_json = bool(getattr(args, "json", False))
    cortex_db = getattr(args, "cortex_db", None)

    try:
        if acao == "status":
            stats = MemoriaColetiva.obter_estatisticas_ro(cortex_db)
            if usar_json:
                _emitir_saida(stats, usar_json=True)
            else:
                cnt = stats["contagens"]
                _emitir_saida(
                    f"[MEMORIA-STATUS] db={stats['cortex_db_path']} (ro)\n"
                    f"  semantica={cnt['memoria_semantica']} | episodica={cnt['memoria_episodica']} "
                    f"(contraste_expel={stats['episodios_com_contraste_expel']}) | "
                    f"skills_voyager={cnt['memoria_skills_voyager']} (verificadas={stats['skills_verificadas']}) | "
                    f"estigmergia={cnt['estigmergia_sinais']}\n"
                    f"  biblioteca_docs={cnt['biblioteca_documentos']} | chunks={cnt['biblioteca_chunks']} | "
                    f"fts5={','.join(stats['indices_fts5'])}",
                    usar_json=False,
                )
            return int(CodigoSaidaCLI.SUCESSO)

        with MemoriaColetiva(cortex_db) as mem:
            if acao == "hidratar":
                db_leg = str(getattr(args, "db", "hivemind.db") or "hivemind.db")
                res_h = mem.hidratar_do_banco_legado(db_leg)
                if usar_json:
                    _emitir_saida(res_h, usar_json=True)
                else:
                    _emitir_saida(
                        f"[MEMORIA-HIDRATAR] legado={res_h['db_legado_path']} -> cortex={res_h['cortex_db_path']}\n"
                        f"  dossies={res_h['dossies_lidos']} missoes={res_h['missoes_lidas']} "
                        f"tool_learn={res_h['tool_learn_lidos']} -> "
                        f"episodios_novos={res_h['episodios_inseridos']} "
                        f"(duplicados={res_h['episodios_duplicados_ignorados']}) | "
                        f"skills={res_h['skills_importadas']} | "
                        f"helps_idx={res_h['ferramentas_help_indexadas']} ({res_h['duracao_ms']:.1f}ms)",
                        usar_json=False,
                    )
                return int(CodigoSaidaCLI.SUCESSO)

            if acao == "buscar":
                consulta_txt = " ".join(getattr(args, "consulta", None) or ()).strip()
                if not consulta_txt:
                    return _emitir_erro_estruturado(
                        "memoria:buscar", "Consulta vazia.", usar_json, CodigoSaidaCLI.ERRO_USO
                    )
                cam_arg = str(getattr(args, "camada", "todas") or "todas").strip().lower()
                camadas = CAMADAS_VALIDAS if cam_arg == "todas" else (cam_arg,)
                res_b = mem.buscar_hibrido(
                    consulta_txt,
                    camadas=camadas,
                    dominio=getattr(args, "dominio", None),
                    limite=int(getattr(args, "limite", 8) or 8),
                )
                payload_b = res_b.to_dict()
                if usar_json:
                    _emitir_saida(payload_b, usar_json=True)
                else:
                    cr = payload_b["avaliacao_crag"]
                    _emitir_saida(
                        f"[MEMORIA-BUSCAR] consulta={consulta_txt!r} camadas={','.join(camadas)} "
                        f"crag={cr['estado']} conf={cr['confianca']:.2f} acao={cr['acao_recomendada']} "
                        f"({payload_b['duracao_ms']:.1f}ms)",
                        usar_json=False,
                    )
                    for i, h in enumerate(payload_b["resultados"], start=1):
                        trecho = str(h["conteudo"]).replace("\n", " ")[:150]
                        _emitir_saida(
                            f"  {i}. [{h['camada']}] rrf={h['score_rrf']:.5f} wilson={h['wilson_lower_bound']:.3f} "
                            f"rec={h['recencia']:.3f} bm25={h['bm25_raw']:.3f} {h['prefixo_contextual']} :: {trecho}",
                            usar_json=False,
                        )
                return int(CodigoSaidaCLI.SUCESSO)

            if acao == "skills":
                sks = mem.listar_skills_voyager(
                    dominio=getattr(args, "dominio", None),
                    apenas_verificadas=bool(getattr(args, "apenas_verificadas", False)),
                    limite=int(getattr(args, "limite", 30) or 30),
                )
                payload_s = {"total": len(sks), "skills": [s.to_dict() for s in sks]}
                if usar_json:
                    _emitir_saida(payload_s, usar_json=True)
                else:
                    _emitir_saida(f"[MEMORIA-SKILLS] Total={len(sks)}", usar_json=False)
                    for s in sks:
                        _emitir_saida(
                            f"  - {s.nome} [{s.dominio}] verif={s.verificada_em_campo} "
                            f"wilson={s.wilson_lower_bound:.4f} ({s.sucessos}/{s.usos}) :: {s.descricao[:100]}",
                            usar_json=False,
                        )
                return int(CodigoSaidaCLI.SUCESSO)

            if acao == "sinais":
                sns = mem.ler_sinais_estigmergia(
                    escopo=getattr(args, "escopo", None),
                    categoria=getattr(args, "categoria", None),
                    limite=int(getattr(args, "limite", 30) or 30),
                )
                payload_sn = {"total": len(sns), "sinais": [s.to_dict() for s in sns]}
                if usar_json:
                    _emitir_saida(payload_sn, usar_json=True)
                else:
                    _emitir_saida(f"[MEMORIA-SINAIS] Total={len(sns)}", usar_json=False)
                    for s in sns:
                        _emitir_saida(
                            f"  - [{s.escopo}|{s.categoria}] {s.chave} "
                            f"tau={s.intensidade_efetiva:.3f}/{s.intensidade_base:.2f} emissor={s.emissor}",
                            usar_json=False,
                        )
                return int(CodigoSaidaCLI.SUCESSO)

        return _emitir_erro_estruturado(
            "memoria", f"Ação memoria desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
        )
    except (FileNotFoundError, OSError, ValueError, sqlite3.Error) as exc:
        return _emitir_erro_estruturado(
            f"memoria:{acao}", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL
        )


def _cmd_meta(args: argparse.Namespace) -> int:
    acao = str(args.acao_meta)
    db_path = str(args.db)
    usar_json = bool(args.json)

    if acao in ("skills", "dataset"):
        gw: Optional[GerenciadorSQLiteWAL] = None
        try:
            gw = GerenciadorSQLiteWAL(db_path)
            if acao == "skills":
                reg = SkillRegistry(gw.conexao, db_lock=gw.lock, db_gateway=gw)
                skills = reg.listar_skills()
                if usar_json:
                    _emitir_saida({"total": len(skills), "skills": skills}, usar_json=True)
                else:
                    nomes = ", ".join(s["nome"] for s in skills)
                    _emitir_saida(f"[META-SKILLS] Total={len(skills)} | {nomes}", usar_json=False)
            else:
                tp = TrainingPipeline(gw.conexao, db_lock=gw.lock, db_gateway=gw)
                stats = tp.estatisticas()
                if usar_json:
                    _emitir_saida(stats, usar_json=True)
                else:
                    _emitir_saida(f"[META-DATASET] {stats}", usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)
        except (sqlite3.Error, OSError, ValueError) as exc:
            return _emitir_erro_estruturado(
                f"meta:{acao}",
                str(exc),
                usar_json,
                CodigoSaidaCLI.ERRO_OPERACIONAL,
                db_path=db_path,
            )
        finally:
            if gw is not None:
                gw.fechar()

    if acao == "curar":
        mother: Optional[MotherMind] = None
        try:
            mother = MotherMind(db_path=db_path, silencioso=True)
            perfis_curados: List[Dict[str, Any]] = []
            perfis_persistidos: List[str] = []
            for perfil in PERFIS_CASTA_CANONICOS:
                carregado = mother.carregar_sinapses_yuki(perfil)
                if carregado is not None:
                    recorde, pesos, opcodes_sintetizados = carregado
                    mother.yuki.recorde_recompensa[perfil] = recorde
                    mother.yuki.cerebros_mestre[perfil] = pesos
                    rel = mother.supervisionar_e_curar_yuki(
                        mother.yuki, perfil, mother.nythral.montar_skill(perfil)
                    )
                    perfis_curados.append(asdict(rel))
                    if rel.delirios_corrigidos > 0 or rel.sinapses_amortecidas > 0:
                        mother.salvar_sinapses_yuki(
                            perfil=perfil,
                            recorde=recorde,
                            pesos=mother.yuki.cerebros_mestre[perfil],
                            opcodes_sintetizados=opcodes_sintetizados,
                        )
                        perfis_persistidos.append(perfil)
            payload = {
                "epigenetica_total": len(mother.extrair_epigenetica()),
                "perfis_inspecionados": perfis_curados,
                "perfis_persistidos": perfis_persistidos,
            }
            if usar_json:
                _emitir_saida(payload, usar_json=True)
            else:
                _emitir_saida(
                    f"[META-CURAR] Anticorpos={payload['epigenetica_total']} "
                    f"PerfisCurados={len(perfis_curados)} Persistidos={len(perfis_persistidos)}",
                    usar_json=False,
                )
            return int(CodigoSaidaCLI.SUCESSO)
        except (sqlite3.Error, OSError, ValueError) as exc:
            return _emitir_erro_estruturado(
                "meta:curar",
                str(exc),
                usar_json,
                CodigoSaidaCLI.ERRO_OPERACIONAL,
                db_path=db_path,
            )
        finally:
            if mother is not None:
                mother.fechar()

    if acao == "curriculo":
        from Core.especialidades_catalogo import formatar_mapa_curricular, resumo_curriculo

        payload_curr = resumo_curriculo()
        if usar_json:
            _emitir_saida(payload_curr, usar_json=True)
        else:
            _emitir_saida(formatar_mapa_curricular(), usar_json=False)
        return int(CodigoSaidaCLI.SUCESSO)

    if acao == "sync-recon":
        gw_sync: Optional[GerenciadorSQLiteWAL] = None
        try:
            gw_sync = GerenciadorSQLiteWAL(db_path)
            reg = SkillRegistry(gw_sync.conexao, db_lock=gw_sync.lock, db_gateway=gw_sync)
            novas = reg.sincronizar_skills_recon_lab(sobrescrever_descricoes=True)
            novas_esp = reg.sincronizar_especialidades(sobrescrever_descricoes=True)
            skills = reg.buscar_por_categoria("recon_lab", limite=20)
            skills_esp = reg.buscar_por_categoria("analise_web", limite=20)
            payload = {
                "sincronizadas": novas,
                "total_recon": len(skills),
                "skills": [s["nome"] for s in skills],
                "especialidades_sincronizadas": novas_esp,
                "total_especialidades": len(skills_esp),
                "skills_especialidades": [s["nome"] for s in skills_esp],
            }
            if usar_json:
                _emitir_saida(payload, usar_json=True)
            else:
                _emitir_saida(
                    (
                        f"[META-SYNC-RECON] recon_lab={novas} (total={len(skills)}) | "
                        f"especialidades={novas_esp} (total={len(skills_esp)}): "
                        + ", ".join(payload["skills"] + payload["skills_especialidades"])
                    ),
                    usar_json=False,
                )
            return int(CodigoSaidaCLI.SUCESSO)
        except (sqlite3.Error, OSError, ValueError) as exc:
            return _emitir_erro_estruturado(
                "meta:sync-recon",
                str(exc),
                usar_json,
                CodigoSaidaCLI.ERRO_OPERACIONAL,
                db_path=db_path,
            )
        finally:
            if gw_sync is not None:
                gw_sync.fechar()

    if acao == "train-recon":
        mother_tr, cod_boot = _instanciar_mothermind_cli(
            args, "meta:train-recon", silencioso=True
        )
        if mother_tr is None:
            return cod_boot
        try:
            from Core.academia_recon import AcademiaReconMotherMind

            academia = AcademiaReconMotherMind(mother=mother_tr)
            alvo = str(getattr(args, "alvo", "127.0.0.1") or "127.0.0.1")
            missao = getattr(args, "missao", None)
            if missao:
                res = academia.executar_missao(str(missao), alvo=alvo)
            else:
                res = academia.executar_bateria_completa(alvo=alvo)
            if usar_json:
                _emitir_saida(res, usar_json=True)
            else:
                _emitir_saida(f"[META-TRAIN-RECON] {res}", usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)
        except RuntimeError as exc:
            return _emitir_erro_estruturado(
                "meta:train-recon",
                str(exc),
                usar_json,
                CodigoSaidaCLI.FALHA_INFRA_EXTERNA,
                db_path=db_path,
            )
        except (sqlite3.Error, OSError, ValueError) as exc:
            return _emitir_erro_estruturado(
                "meta:train-recon",
                str(exc),
                usar_json,
                CodigoSaidaCLI.ERRO_OPERACIONAL,
                db_path=db_path,
            )
        finally:
            mother_tr.fechar()

    if acao == "treinar-triade":
        mother_tr_ml: Optional[MotherMind] = None
        try:
            mother_tr_ml = MotherMind(db_path=db_path, silencioso=True)
            from Core.academia_recon import AcademiaReconMotherMind

            academia = AcademiaReconMotherMind(mother=mother_tr_ml)
            epocas_r = max(1, int(getattr(args, "epocas", 2) or 2))
            res_ml = academia.treinar_triade_offline(epocas_replay=epocas_r)
            if usar_json:
                _emitir_saida(res_ml, usar_json=True)
            else:
                yk = res_ml["yuki"]
                ny = res_ml["nythral"]
                _emitir_saida(
                    (
                        f"[META-TREINAR-TRIADE] Offline concluído (0 tokens LLM) | "
                        f"dossies={res_ml['dossies_replayed']} tool_logs={res_ml['tool_logs_replayed']} "
                        f"livros={res_ml['priors_curriculo_livros']} | "
                        f"Yuki(epis={yk['episodios_reais']}, w_mlp={yk['peso_mlp_atual']:.2f}, "
                        f"H={yk['entropia_mlp_neutra']:.3f}, sha256_ok={yk['integridade_sha256_ok']}) | "
                        f"Nythral(receitas={ny['receitas_ativas']}, execs={ny['total_execucoes_aprendidas']})"
                    ),
                    usar_json=False,
                )
            return int(CodigoSaidaCLI.SUCESSO)
        except (sqlite3.Error, OSError, ValueError, RuntimeError) as exc:
            return _emitir_erro_estruturado(
                "meta:treinar-triade",
                str(exc),
                usar_json,
                CodigoSaidaCLI.ERRO_OPERACIONAL,
                db_path=db_path,
            )
        finally:
            if mother_tr_ml is not None:
                mother_tr_ml.fechar()

    if acao == "export-dataset":
        if not os.path.isfile(db_path):
            return _emitir_erro_estruturado(
                "meta:export-dataset",
                f"Banco SQLite não encontrado para exportação: {db_path}",
                usar_json,
                CodigoSaidaCLI.ERRO_OPERACIONAL,
                db_path=db_path,
            )
        mother_exp: Optional[MotherMind] = None
        try:
            mother_exp = MotherMind(db_path=db_path, silencioso=True)
            from Core.academia_recon import AcademiaReconMotherMind

            academia = AcademiaReconMotherMind(mother=mother_exp)
            saida = str(getattr(args, "saida", "dataset_recon_chatml.jsonl") or "dataset_recon_chatml.jsonl")
            fmt = str(getattr(args, "formato", "chatml") or "chatml").lower()
            ap_aprovados = bool(getattr(args, "apenas_aprovados", False))
            if fmt == "chatml":
                qtd = academia.exportar_dataset_chatml(saida, apenas_aprovados=ap_aprovados)
            else:
                qtd = mother_exp.training_pipeline.exportar_dataset(
                    saida, apenas_aprovados=ap_aprovados, formato=fmt
                )
            payload = {"caminho": saida, "formato": fmt, "registros_exportados": qtd}
            if usar_json:
                _emitir_saida(payload, usar_json=True)
            else:
                _emitir_saida(
                    f"[META-EXPORT-DATASET] {qtd} registro(s) exportado(s) em formato '{fmt}' para '{saida}'.",
                    usar_json=False,
                )
            return int(CodigoSaidaCLI.SUCESSO)
        except (sqlite3.Error, OSError, ValueError) as exc:
            return _emitir_erro_estruturado(
                "meta:export-dataset",
                str(exc),
                usar_json,
                CodigoSaidaCLI.ERRO_OPERACIONAL,
                db_path=db_path,
            )
        finally:
            if mother_exp is not None:
                mother_exp.fechar()

    return _emitir_erro_estruturado(
        "meta", f"Subcomando meta desconhecido: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
    )


def _parse_csv_tokens(valor: Optional[str]) -> tuple[str, ...]:
    if valor is None:
        return tuple()
    return tuple(p.strip() for p in str(valor).split(",") if p.strip())


def _parse_csv_portas(valor: Optional[str]) -> tuple[int, ...]:
    if valor is None or not str(valor).strip():
        return tuple()
    out: List[int] = []
    for part in str(valor).split(","):
        p = part.strip()
        if p:
            out.append(int(p))
    return tuple(out)


def _resolver_identificador(args: argparse.Namespace) -> Any:
    raw = getattr(args, "id", None)
    if raw is None or not str(raw).strip():
        raw = getattr(args, "identificador", None)
    if raw is None or not str(raw).strip():
        raise ValueError("Informe identificador numérico (ID) ou nome da regra.")
    txt = str(raw).strip()
    return int(txt) if txt.isdigit() else txt


def _resolver_nome_tool(args: argparse.Namespace) -> str:
    raw = getattr(args, "nome_flag", None)
    if raw is None or not str(raw).strip():
        raw = getattr(args, "nome", None)
    if raw is None or not str(raw).strip():
        raise ValueError("Informe o nome da ferramenta.")
    return str(raw).strip()


def _limpar_args_extra(args_extra: Optional[Sequence[str]]) -> List[str]:
    itens = [str(x) for x in (args_extra or [])]
    if itens and itens[0] == "--":
        itens = itens[1:]
    return itens


def _tokenizar_linha_shell(linha: str) -> List[str]:
    tokens = shlex.split(linha, posix=(os.name != "nt"))
    limpos: List[str] = []
    for tok in tokens:
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
            limpos.append(tok[1:-1])
        else:
            limpos.append(tok)
    return limpos


def _executar_policy_com_engine(pe: PolicyEngine, args: argparse.Namespace) -> int:
    acao = str(args.acao_policy)
    usar_json = bool(getattr(args, "json", False))
    try:
        if acao == "create":
            regra = pe.criar_regra(
                nome=args.nome,
                efeito=EfeitoPolitica(args.efeito),
                escopo_alvos=_parse_csv_tokens(args.alvos),
                portas=_parse_csv_portas(args.portas),
                ferramentas=_parse_csv_tokens(args.ferramentas),
                prioridade=int(args.prioridade),
                rate_limit_por_min=int(args.rate_limit),
                timeout_max_s=float(args.timeout_max),
                ativa=not bool(args.inativa),
                descricao=str(args.descricao),
            )
            payload: Any = asdict(regra)
            msg = f"[POLICY-CREATE] id={regra.id} nome={regra.nome} efeito={regra.efeito.value}"
        elif acao == "list":
            regras = pe.listar_regras(apenas_ativas=bool(args.ativas))
            payload = {"total": len(regras), "regras": [asdict(r) for r in regras]}
            linhas_pol = [f"[POLICY-LIST] Total={len(regras)}"]
            for r in regras:
                alvos_fmt = ",".join(r.escopo_alvos) if r.escopo_alvos else "*"
                portas_fmt = ",".join(str(p) for p in r.portas) if r.portas else "*"
                linhas_pol.append(
                    f"  id={r.id} | nome={r.nome} | efeito={r.efeito.value} | "
                    f"ativa={r.ativa} | alvos={alvos_fmt} | portas={portas_fmt} | prioridade={r.prioridade}"
                )
            msg = "\n".join(linhas_pol)
        elif acao == "get":
            regra = pe.obter_regra(_resolver_identificador(args))
            if regra is None:
                return _emitir_erro_estruturado(
                    "policy:get", "Regra não encontrada.", usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL
                )
            payload = asdict(regra)
            msg = f"[POLICY-GET] id={regra.id} nome={regra.nome} ativa={regra.ativa}"
        elif acao == "update":
            ident = _resolver_identificador(args)
            campos: Dict[str, Any] = {}
            if getattr(args, "novo_nome", None) is not None:
                campos["nome"] = str(args.novo_nome).strip()
            if args.efeito is not None:
                campos["efeito"] = EfeitoPolitica(args.efeito)
            if args.alvos is not None:
                campos["escopo_alvos"] = _parse_csv_tokens(args.alvos)
            if args.portas is not None:
                campos["portas"] = _parse_csv_portas(args.portas)
            if args.ferramentas is not None:
                campos["ferramentas"] = _parse_csv_tokens(args.ferramentas)
            if args.prioridade is not None:
                campos["prioridade"] = int(args.prioridade)
            if args.rate_limit is not None:
                campos["rate_limit_por_min"] = int(args.rate_limit)
            if args.timeout_max is not None:
                campos["timeout_max_s"] = float(args.timeout_max)
            if args.ativa is not None:
                campos["ativa"] = str(args.ativa).lower() in ("true", "1")
            if args.descricao is not None:
                campos["descricao"] = str(args.descricao)
            regra = pe.editar_regra(ident, **campos)
            payload = asdict(regra)
            msg = f"[POLICY-UPDATE] id={regra.id} nome={regra.nome} prioridade={regra.prioridade}"
        elif acao == "enable":
            regra = pe.definir_ativa(_resolver_identificador(args), True)
            payload = asdict(regra)
            msg = f"[POLICY-ENABLE] {regra.nome} -> ativa=True"
        elif acao == "disable":
            regra = pe.definir_ativa(_resolver_identificador(args), False)
            payload = asdict(regra)
            msg = f"[POLICY-DISABLE] {regra.nome} -> ativa=False"
        elif acao == "delete":
            ident = _resolver_identificador(args)
            removida = pe.remover_regra(ident)
            if not removida:
                return _emitir_erro_estruturado(
                    "policy:delete", f"Regra '{ident}' não encontrada.", usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL
                )
            payload = {"removida": True, "identificador": ident}
            msg = f"[POLICY-DELETE] Regra '{ident}' removida."
        elif acao == "clear-all":
            qtd = pe.limpar_todas_regras()
            payload = {"removidas": qtd, "modo_aberto": True}
            msg = f"[POLICY-CLEAR-ALL] {qtd} regra(s) removida(s) — 0 travas ativas."
        elif acao == "config-get":
            cfg = pe.obter_config_colonia()
            payload = asdict(cfg)
            msg = (
                f"[POLICY-CONFIG] max_spores={cfg.max_spores} fila={cfg.capacidade_fila} "
                f"timeout={cfg.default_timeout_s}s versao={cfg.versao_politica}"
            )
        elif acao == "config-set":
            kwargs_cfg: Dict[str, Any] = {}
            if args.max_spores is not None:
                kwargs_cfg["max_spores"] = int(args.max_spores)
            if args.capacidade_fila is not None:
                kwargs_cfg["capacidade_fila"] = int(args.capacidade_fila)
            if args.default_timeout is not None:
                kwargs_cfg["default_timeout_s"] = float(args.default_timeout)
            if args.rate_limit_global is not None:
                kwargs_cfg["rate_limit_global_por_min"] = int(args.rate_limit_global)
            if args.cb_limiar is not None:
                kwargs_cfg["cb_limiar_falhas"] = int(args.cb_limiar)
            if args.cb_janela is not None:
                kwargs_cfg["cb_janela_reset_s"] = float(args.cb_janela)
            if getattr(args, "web_max_rotas_crawl", None) is not None:
                kwargs_cfg["web_max_rotas_crawl"] = int(args.web_max_rotas_crawl)
            if getattr(args, "web_profundidade_crawl", None) is not None:
                kwargs_cfg["web_profundidade_crawl"] = int(args.web_profundidade_crawl)
            cfg = pe.atualizar_config_colonia(**kwargs_cfg)
            payload = asdict(cfg)
            msg = f"[POLICY-CONFIG-SET] max_spores={cfg.max_spores} versao={cfg.versao_politica}"
        else:
            return _emitir_erro_estruturado(
                "policy", f"Ação policy desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
            )

        _emitir_saida(payload if usar_json else msg, usar_json=usar_json)
        return int(CodigoSaidaCLI.SUCESSO)
    except (ValueError, LookupError) as exc:
        cod = CodigoSaidaCLI.ERRO_OPERACIONAL if isinstance(exc, LookupError) else CodigoSaidaCLI.ERRO_USO
        return _emitir_erro_estruturado(f"policy:{acao}", str(exc), usar_json, cod)
    except sqlite3.Error as exc:
        return _emitir_erro_estruturado(f"policy:{acao}", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL)


def _cmd_policy(args: argparse.Namespace) -> int:
    usar_json = bool(args.json)
    db_path = str(args.db)
    gw: Optional[GerenciadorSQLiteWAL] = None
    try:
        gw = GerenciadorSQLiteWAL(db_path)
        pe = PolicyEngine(gw)
        return _executar_policy_com_engine(pe, args)
    except (sqlite3.Error, OSError, ValueError) as exc:
        return _emitir_erro_estruturado(
            "policy", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL, db_path=db_path
        )
    finally:
        if gw is not None:
            gw.fechar()


def _resolver_prefixo_e_args_tool(
    binario: str,
    args_in: List[str],
    prefixo_flag: Optional[str] = None,
) -> tuple[List[str], List[str]]:
    """Separa `prefixo_args` explícitos ou script Python passado após `--binario python --`."""
    if prefixo_flag is not None and str(prefixo_flag).strip():
        return _tokenizar_linha_shell(str(prefixo_flag).strip()), args_in
    base_low = os.path.basename(str(binario or "")).lower()
    if (
        args_in
        and base_low.startswith("python")
        and args_in[0].lower().endswith(".py")
        and os.path.isfile(args_in[0])
    ):
        return [args_in[0]], args_in[1:]
    return [], args_in


def _executar_tool_com_mother(mother: MotherMind, args: argparse.Namespace) -> int:
    acao = str(args.acao_tool)
    usar_json = bool(getattr(args, "json", False))
    harness = mother.terminal_harness
    if harness is None:
        return _emitir_erro_estruturado(
            f"tool:{acao}", "TerminalToolHarness não inicializado.", usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL
        )
    try:
        if acao in ("learn", "add"):
            nome_flag = getattr(args, "nome", None)
            nome_pos = getattr(args, "nome_posicional", None)
            nome_tool = str(nome_flag or nome_pos or "").strip()
            if not nome_tool:
                return _emitir_erro_estruturado(
                    f"tool:{acao}",
                    f"Informe o nome da ferramenta (ex.: 'tool {acao} nmap' ou 'tool {acao} --nome <nome> --binario <bin>').",
                    usar_json,
                    CodigoSaidaCLI.ERRO_USO,
                )

            bin_flag = getattr(args, "binario", None)
            binario_tool = str(bin_flag).strip() if (bin_flag and str(bin_flag).strip()) else (shutil.which(nome_tool) or nome_tool)

            args_brutos = _limpar_args_extra(args.args_extra)
            if nome_flag and nome_pos:
                args_brutos = [str(nome_pos), *args_brutos]

            prefixo_args, args_in = _resolver_prefixo_e_args_tool(
                binario_tool, args_brutos, getattr(args, "prefixo_args", None)
            )
            ficha_reg = harness.registrar_ferramenta(
                nome=nome_tool,
                binario=binario_tool,
                usar_help=True,
                timeout_s=min(5.0, float(args.timeout)),
                prefixo_args=prefixo_args,
            )
            if not args_in:
                encontrou_bin = bool(ficha_reg.caminho_resolvido)
                payload_reg = {
                    "ficha": asdict(ficha_reg),
                    "resultado": None,
                    "impasse": None,
                }
                if usar_json:
                    _emitir_saida(payload_reg, usar_json=True)
                else:
                    _emitir_saida(
                        f"[TOOL-LEARN:{ficha_reg.nome}] bin={ficha_reg.caminho_resolvido or ficha_reg.binario} "
                        f"flags={len(ficha_reg.flags_descobertas)} alvo_posicional={ficha_reg.aceita_alvo_posicional}",
                        usar_json=False,
                        erro=not encontrou_bin,
                    )
                return int(CodigoSaidaCLI.SUCESSO if encontrou_bin else CodigoSaidaCLI.ERRO_OPERACIONAL)

            res, ficha_final, impasse = harness.aprender_e_executar(
                nome_tool=ficha_reg.nome,
                args_iniciais=args_in,
                alvo_recurso=str(args.alvo),
                max_tentativas=int(args.max_tentativas),
                timeout_s=float(args.timeout),
                exigir_json=bool(args.exigir_json),
                prefixo_args=prefixo_args,
            )
            payload = {
                "ficha": asdict(ficha_final),
                "resultado": asdict(res),
                "impasse": asdict(impasse) if impasse is not None else None,
            }
            if usar_json:
                _emitir_saida(payload, usar_json=True)
            else:
                _emitir_saida(
                    f"[TOOL-LEARN:{ficha_final.nome}] causa={res.causa.value} rc={res.returncode} "
                    f"flags={len(ficha_final.flags_descobertas)} impasse={impasse is not None}",
                    usar_json=False,
                )
            if impasse is not None and res.causa != CausaErroTerminal.SUCESSO:
                return int(
                    CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA
                    if res.causa == CausaErroTerminal.PERMISSION_DENIED
                    else CodigoSaidaCLI.ERRO_OPERACIONAL
                )
            return int(CodigoSaidaCLI.SUCESSO if res.causa == CausaErroTerminal.SUCESSO else CodigoSaidaCLI.ERRO_OPERACIONAL)

        if acao == "run":
            args_in = _limpar_args_extra(args.args_extra)
            binario = getattr(args, "binario", None)
            nome = getattr(args, "nome", None)
            ficha = harness.obter_ferramenta(nome) if nome else None
            if args.dominio == "rede" and not binario and not nome:
                binario = "tcp_sonda"
                nome = "tcp_sonda"
            if not binario:
                if not nome:
                    return _emitir_erro_estruturado(
                        "tool:run", "Informe --nome registrado ou --binario.", usar_json, CodigoSaidaCLI.ERRO_USO
                    )
                binario = ficha.binario if ficha is not None else nome
            argv_cmd = list(
                ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
                    ficha=ficha,
                    binario=str(binario),
                    args_in=args_in,
                    alvo_recurso=str(args.alvo),
                )
            )
            dom = DominioOperacional.REDE_SONDA if args.dominio == "rede" else DominioOperacional.CLI_TERMINAL
            pedir_sonda = (
                (str(args.alvo), int(args.porta))
                if (
                    dom == DominioOperacional.REDE_SONDA
                    and args.porta is not None
                    and str(binario) in ("tcp_sonda", "probe")
                )
                else None
            )
            res = mother.orquestrar_missao_ferramenta(
                argv=argv_cmd,
                alvo_recurso=str(args.alvo),
                ferramenta=str(nome or os.path.basename(str(binario))),
                porta=args.porta,
                dominio=dom,
                timeout_s=args.timeout,
                aprender_flags=bool(args.aprender),
                pedir_sonda_rede=pedir_sonda,
            )
            payload = asdict(res)
            _emitir_saida(
                payload if usar_json else f"[TOOL-RUN:{res.binario}] causa={res.causa.value} rc={res.returncode}",
                usar_json=usar_json,
                erro=(False if usar_json else (res.causa != CausaErroTerminal.SUCESSO)),
            )
            if res.causa == CausaErroTerminal.SUCESSO:
                return int(CodigoSaidaCLI.SUCESSO)
            err_u = (res.stderr or "").upper()
            if "POLITICA_NEGADA" in err_u or "VETOED_FAIL_CLOSED" in err_u:
                return int(CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA)
            if "CIRCUIT_BREAKER" in err_u:
                return int(CodigoSaidaCLI.FALHA_INFRA_EXTERNA)
            return int(CodigoSaidaCLI.ERRO_OPERACIONAL)

        if acao == "list":
            fichas = harness.listar_ferramentas()
            payload = {"total": len(fichas), "ferramentas": [asdict(f) for f in fichas]}
            _emitir_saida(
                payload if usar_json else f"[TOOL-LIST] Total={len(fichas)} | {', '.join(f.nome for f in fichas)}",
                usar_json=usar_json,
            )
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "info":
            nome_t = _resolver_nome_tool(args)
            ficha = harness.obter_ferramenta(nome_t)
            if ficha is None:
                return _emitir_erro_estruturado(
                    "tool:info", f"Ferramenta '{nome_t}' não encontrada.", usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL
                )
            def _ler_mem(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
                rows = conn.execute(
                    "SELECT causa_erro, stderr_resumo, reflexao_texto, timestamp "
                    "FROM tool_learn_memory WHERE nome_tool=? ORDER BY id DESC LIMIT 5",
                    (nome_t,),
                ).fetchall()
                return [
                    {"causa": r[0], "stderr": r[1], "reflexao": r[2], "timestamp": r[3]}
                    for r in rows
                ]
            mem = mother.db_gateway.executar_leitura(_ler_mem)
            payload = {"ficha": asdict(ficha), "historico_aprendizado": mem}
            _emitir_saida(
                payload if usar_json else f"[TOOL-INFO:{ficha.nome}] bin={ficha.binario} flags={len(ficha.flags_descobertas)} usos={ficha.usos}",
                usar_json=usar_json,
            )
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "forget":
            nome_t = _resolver_nome_tool(args)
            apagou = harness.esquecer_ferramenta(nome_t)
            _emitir_saida(
                {"removida": apagou, "nome": nome_t} if usar_json else f"[TOOL-FORGET:{nome_t}] removida={apagou}",
                usar_json=usar_json,
            )
            return int(CodigoSaidaCLI.SUCESSO if apagou else CodigoSaidaCLI.ERRO_OPERACIONAL)

        return _emitir_erro_estruturado(
            "tool", f"Ação tool desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
        )
    except PermissionError as exc:
        return _emitir_erro_estruturado(
            f"tool:{acao}", str(exc), usar_json, CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA
        )
    except (ValueError, RuntimeError, OSError, sqlite3.Error) as exc:
        cod = CodigoSaidaCLI.ERRO_USO if isinstance(exc, ValueError) else CodigoSaidaCLI.ERRO_OPERACIONAL
        return _emitir_erro_estruturado(f"tool:{acao}", str(exc), usar_json, cod)


def _cmd_tool(args: argparse.Namespace) -> int:
    mother, cod_boot = _instanciar_mothermind_cli(args, "tool", silencioso=True)
    if mother is None:
        return cod_boot
    try:
        return _executar_tool_com_mother(mother, args)
    finally:
        mother.fechar()


def _parse_cmd_args_swarm(args: argparse.Namespace) -> List[str]:
    extras = _limpar_args_extra(getattr(args, "args_extra", None))
    raw_cmd = str(getattr(args, "cmd", "") or "").strip()
    if raw_cmd:
        if raw_cmd.startswith("["):
            parsed = json.loads(raw_cmd)
            return [str(x) for x in parsed] + extras
        return _tokenizar_linha_shell(raw_cmd) + extras
    return extras


def _executar_swarm_run(
    orq: OrquestradorColoniaViva,
    mother: MotherMind,
    args: argparse.Namespace,
    usar_json: bool,
) -> int:
    if args.max_spores is not None:
        orq.redimensionar_pool(int(args.max_spores))
    alvos = [a.strip() for a in str(args.alvos).split(",") if a.strip()]
    if not alvos:
        return _emitir_erro_estruturado(
            "swarm:run", "Informe ao menos um alvo em --alvos.", usar_json, CodigoSaidaCLI.ERRO_USO
        )
    cmd_args = _parse_cmd_args_swarm(args)
    dom = DominioOperacional.REDE_SONDA if args.dominio == "rede" else DominioOperacional.CLI_TERMINAL
    if args.ferramenta is not None:
        ferr_bin = str(args.ferramenta)
    elif dom == DominioOperacional.REDE_SONDA and not cmd_args:
        ferr_bin = "tcp_sonda"
    else:
        ferr_bin = sys.executable
    ferr_nome = os.path.basename(ferr_bin) or ferr_bin
    tarefas = [
        TarefaColonia(
            tarefa_id=f"swarm-{i}-{uuid.uuid4().hex[:6]}",
            ferramenta=ferr_nome,
            argv=tuple([ferr_bin, *cmd_args]),
            alvo_recurso=alvo,
            porta=args.porta,
            dominio=dom,
            timeout_s=float(args.timeout),
        )
        for i, alvo in enumerate(alvos)
    ]
    orq.iniciar()
    resultados = orq.executar_lote(
        tarefas,
        timeout_lote_s=max(10.0, float(args.timeout) * max(1, len(tarefas))),
    )
    tel = orq.obter_telemetria()
    ok_tot = sum(1 for r in resultados if r.causa == CausaErroTerminal.SUCESSO)
    payload = {
        "telemetria": asdict(tel),
        "total": len(resultados),
        "sucessos": ok_tot,
        "resultados": [asdict(r) for r in resultados],
    }
    _emitir_saida(
        payload
        if usar_json
        else f"[SWARM-RUN] Total={len(resultados)} Sucessos={ok_tot} "
        f"max_spores={tel.max_spores} CB_abertos={list(tel.circuit_breakers_abertos)}",
        usar_json=usar_json,
        erro=(False if usar_json else (ok_tot == 0)),
    )
    return int(CodigoSaidaCLI.SUCESSO if ok_tot == len(resultados) else CodigoSaidaCLI.ERRO_OPERACIONAL)


def _cmd_swarm(args: argparse.Namespace) -> int:
    acao = str(args.acao_swarm)
    db_path = str(args.db)
    usar_json = bool(args.json)

    if acao == "status":
        if not os.path.isfile(db_path):
            return _emitir_erro_estruturado(
                "swarm:status",
                f"Banco SQLite não encontrado em '{db_path}'.",
                usar_json,
                CodigoSaidaCLI.ERRO_OPERACIONAL,
                db_path=db_path,
            )
        uri_ro = Path(os.path.abspath(db_path)).as_uri() + "?mode=ro"
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(uri_ro, uri=True, timeout=5.0, isolation_level=None)
            tabs = {
                str(r[0])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            cfg_dict: Dict[str, str] = {}
            if "colony_runtime_config" in tabs:
                cfg_dict = {
                    str(k): str(v)
                    for k, v in conn.execute("SELECT chave, valor FROM colony_runtime_config").fetchall()
                }
            regras_ativas = (
                int(conn.execute("SELECT COUNT(*) FROM policy_rules WHERE ativa=1").fetchone()[0])
                if "policy_rules" in tabs
                else 0
            )
            tools_tot = (
                int(conn.execute("SELECT COUNT(*) FROM tool_registry").fetchone()[0])
                if "tool_registry" in tabs
                else 0
            )
            payload = {
                "db_path": os.path.abspath(db_path),
                "config_colonia": cfg_dict,
                "regras_policy_ativas": regras_ativas,
                "ferramentas_registradas": tools_tot,
            }
            _emitir_saida(
                payload
                if usar_json
                else f"[SWARM-STATUS] max_spores={cfg_dict.get('max_spores', '?')} "
                f"regras={regras_ativas} tools={tools_tot}",
                usar_json=usar_json,
            )
            return int(CodigoSaidaCLI.SUCESSO)
        except (sqlite3.Error, OSError) as exc:
            return _emitir_erro_estruturado(
                "swarm:status", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL, db_path=db_path
            )
        finally:
            if conn is not None:
                conn.close()

    if acao == "run":
        mother, cod_boot = _instanciar_mothermind_cli(args, "swarm:run", silencioso=True)
        if mother is None:
            return cod_boot
        orq: Optional[OrquestradorColoniaViva] = None
        try:
            orq = OrquestradorColoniaViva(mother)
            return _executar_swarm_run(orq, mother, args, usar_json)
        except (ValueError, RuntimeError, OSError, sqlite3.Error, json.JSONDecodeError) as exc:
            cod = CodigoSaidaCLI.ERRO_USO if isinstance(exc, (ValueError, json.JSONDecodeError)) else CodigoSaidaCLI.ERRO_OPERACIONAL
            return _emitir_erro_estruturado("swarm:run", str(exc), usar_json, cod, db_path=db_path)
        finally:
            if orq is not None:
                orq.parar(aguardar_s=5.0)
            mother.fechar()

    return _emitir_erro_estruturado(
        "swarm", f"Ação swarm desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
    )


def _executar_db_acao(db_path: str, args: argparse.Namespace, gw_aberto: Optional[GerenciadorSQLiteWAL] = None) -> int:
    acao = str(args.acao_db)
    usar_json = bool(getattr(args, "json", False))

    if acao in ("checkpoint", "snapshot", "integrity") and gw_aberto is None and not os.path.isfile(db_path):
        return _emitir_erro_estruturado(
            f"db:{acao}",
            f"Banco SQLite não encontrado em '{db_path}'.",
            usar_json,
            CodigoSaidaCLI.ERRO_OPERACIONAL,
            db_path=db_path,
        )

    if acao == "integrity":
        uri_ro = Path(os.path.abspath(db_path)).as_uri() + "?mode=ro"
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(uri_ro, uri=True, timeout=5.0, isolation_level=None)
            row = conn.execute("PRAGMA integrity_check").fetchone()
            status_ok = str(row[0]) if row else "erro"
            payload = {"db_path": os.path.abspath(db_path), "integrity_check": status_ok}
            _emitir_saida(
                payload if usar_json else f"[DB-INTEGRITY] {status_ok}",
                usar_json=usar_json,
                erro=(status_ok.lower() != "ok"),
            )
            return int(CodigoSaidaCLI.SUCESSO if status_ok.lower() == "ok" else CodigoSaidaCLI.ERRO_OPERACIONAL)
        except (sqlite3.Error, OSError) as exc:
            return _emitir_erro_estruturado(
                "db:integrity", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL, db_path=db_path
            )
        finally:
            if conn is not None:
                conn.close()

    gw_proprio = gw_aberto is None
    gw = gw_aberto
    try:
        if gw is None:
            gw = GerenciadorSQLiteWAL(db_path)
        if acao == "checkpoint":
            busy, log_f, ckpt_f = gw.checkpoint_truncar(estrito=True)
            payload = {
                "db_path": os.path.abspath(db_path) if db_path != ":memory:" else ":memory:",
                "busy": busy,
                "log_frames": log_f,
                "checkpointed_frames": ckpt_f,
            }
            _emitir_saida(
                payload if usar_json else f"[DB-CHECKPOINT] TRUNCATE OK ({busy}, {log_f}, {ckpt_f})",
                usar_json=usar_json,
            )
            return int(CodigoSaidaCLI.SUCESSO)
        if acao == "snapshot":
            destino = gw.gerar_snapshot_portatil(str(args.out))
            payload = {
                "db_origem": os.path.abspath(db_path) if db_path != ":memory:" else ":memory:",
                "snapshot": destino,
                "integrity_check": "ok",
            }
            _emitir_saida(
                payload if usar_json else f"[DB-SNAPSHOT] Gerado em '{destino}'",
                usar_json=usar_json,
            )
            return int(CodigoSaidaCLI.SUCESSO)
        return _emitir_erro_estruturado(
            "db", f"Ação db desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
        )
    except (RuntimeError, ValueError, OSError, sqlite3.Error) as exc:
        cod = CodigoSaidaCLI.ERRO_USO if isinstance(exc, ValueError) else CodigoSaidaCLI.ERRO_OPERACIONAL
        return _emitir_erro_estruturado(f"db:{acao}", str(exc), usar_json, cod, db_path=db_path)
    finally:
        if gw_proprio and gw is not None:
            gw.fechar()


def _parsear_ssh_cli(
    ssh_raw: Optional[str],
    porta_ssh: int,
    chave: Optional[str],
    senha_ssh: Optional[str] = None,
    senha_arquivo: Optional[str] = None,
    ssh_legado: bool = False,
) -> Optional[ConfigConexaoSSH]:
    if chave and (senha_ssh is not None or senha_arquivo is not None):
        raise ValueError("Informe --chave OU --senha/--senha-arquivo, não ambos.")
    if senha_ssh is not None and senha_arquivo is not None:
        raise ValueError("Flags --senha e --senha-arquivo são mutuamente exclusivas.")
    if not ssh_raw or not str(ssh_raw).strip():
        if senha_ssh is not None or senha_arquivo is not None or (chave and str(chave).strip()):
            raise ValueError("Informe --ssh [usuario@]host ao especificar --chave, --senha ou --senha-arquivo.")
        return None
    bruto = str(ssh_raw).strip()
    if "@" in bruto:
        usr_s, host_s = bruto.split("@", 1)
    else:
        usr_s, host_s = "", bruto
    porta_eff = int(porta_ssh)
    if not host_s.startswith("[") and host_s.count(":") == 1 and host_s.split(":", 1)[1].isdigit():
        host_s, p_inline = host_s.split(":", 1)
        porta_eff = int(p_inline)
    return validar_spec_conexao_ssh(
        ConfigConexaoSSH(
            host=host_s,
            usuario=usr_s,
            porta=porta_eff,
            chave_privada=chave,
            senha_ssh=senha_ssh,
            senha_arquivo=senha_arquivo,
            ssh_legado=bool(ssh_legado),
        )
    )


def _emitir_exportacao_obsidian(
    dossies: Sequence[Any],
    vault_dest: Optional[str],
    db_path: str,
    usar_json: bool,
    modo_ro: bool,
    *,
    conn_ro: Optional[sqlite3.Connection] = None,
    base_cve: Optional[Any] = None,
) -> int:
    """Exporta dossiês para notas `.md` do Vault Obsidian (com CVEs offline + Mermaid) e emite resposta estruturada."""
    from Core.base_cve_offline import BaseCVEOffline

    arquivos_gerados: List[str] = []
    for d in dossies:
        if base_cve is not None:
            cves_d = base_cve.correlacionar_dossie(d)
        elif conn_ro is not None:
            cves_d = BaseCVEOffline.correlacionar_dossie_somente_leitura(d, conn_ro=conn_ro)
        else:
            cves_d = BaseCVEOffline.correlacionar_dossie_em_memoria(d)
        arquivos_gerados.append(
            str(exportar_dossie_obsidian_md(d, pasta_vault=vault_dest, cves_offline=cves_d))
        )
    vault_resolvido = str(resolver_diretorio_vault_hivemind(vault_dest))
    db_str = os.path.abspath(db_path) if db_path != ":memory:" else ":memory:"
    payload: Dict[str, Any] = {
        "db_path": db_str,
        "vault_dir": vault_resolvido,
        "total_exportados": len(arquivos_gerados),
        "arquivos": arquivos_gerados,
    }
    if modo_ro:
        payload["modo_leitura"] = "ro"
    if usar_json:
        _emitir_saida(payload, usar_json=True)
    else:
        tag = "[DOSSIE-EXPORT-MD RO]" if modo_ro else "[DOSSIE-EXPORT-MD]"
        _emitir_saida(
            f"{tag} {len(arquivos_gerados)} nota(s) em '{vault_resolvido}':\n"
            + "\n".join(f"  - {p}" for p in arquivos_gerados),
            usar_json=False,
        )
    return int(CodigoSaidaCLI.SUCESSO)


def _executar_dossie_acao(
    db_path: str,
    args: argparse.Namespace,
    mother_aberto: Optional[MotherMind] = None,
) -> int:
    acao = str(args.acao_dossie)
    usar_json = bool(getattr(args, "json", False))

    if acao in ("list", "show", "export-md", "grafo"):
        from Core.base_cve_offline import BaseCVEOffline
        from Core.grafo_superficie import construir_grafo_superficie

        if mother_aberto is not None:
            if acao == "list":
                lim = max(1, min(500, int(getattr(args, "limit", 20))))
                alvo_f = getattr(args, "alvo", None)
                dossies = mother_aberto.listar_dossies_servidor(limite=lim, alvo_filtro=alvo_f)
                payload = {
                    "db_path": os.path.abspath(db_path) if db_path != ":memory:" else ":memory:",
                    "total": len(dossies),
                    "dossies": [d.to_dict() for d in dossies],
                }
                if usar_json:
                    _emitir_saida(payload, usar_json=True)
                else:
                    linhas = [
                        f"#{d.id} alvo={d.alvo_canonico} modo={d.modo_interno} risco={d.risco_score:.2f} ({d.criado_em})"
                        for d in dossies
                    ]
                    _emitir_saida(
                        f"[DOSSIE-LIST] Total={len(dossies)}\n" + ("\n".join(linhas) if linhas else "(vazio)"),
                        usar_json=False,
                    )
                return int(CodigoSaidaCLI.SUCESSO)

            if acao == "export-md":
                vault_dest = getattr(args, "vault", None)
                ident_raw = str(getattr(args, "identificador", "") or "").strip()
                exportar_todos = bool(getattr(args, "all", False)) or ident_raw.lower() == "all"
                lim = max(1, min(500, int(getattr(args, "limit", 100))))
                if exportar_todos:
                    alvos_dos = mother_aberto.listar_dossies_servidor(limite=lim)
                elif ident_raw:
                    dos_unico = mother_aberto.obter_dossie_servidor(ident_raw)
                    alvos_dos = [dos_unico] if dos_unico is not None else []
                else:
                    alvos_dos = mother_aberto.listar_dossies_servidor(limite=1)

                if not alvos_dos:
                    return _emitir_erro_estruturado(
                        "dossie:export-md",
                        f"Nenhum dossiê encontrado para exportação ({ident_raw or 'vazio'}).",
                        usar_json,
                        CodigoSaidaCLI.ERRO_OPERACIONAL,
                        db_path=db_path,
                    )
                return _emitir_exportacao_obsidian(
                    alvos_dos,
                    vault_dest,
                    db_path,
                    usar_json,
                    modo_ro=False,
                    base_cve=getattr(mother_aberto, "base_cve_offline", None),
                )

            ident = str(args.identificador).strip()
            dos = mother_aberto.obter_dossie_servidor(ident)
            if dos is None:
                return _emitir_erro_estruturado(
                    f"dossie:{acao}",
                    f"Dossiê '{ident}' não encontrado.",
                    usar_json,
                    CodigoSaidaCLI.ERRO_OPERACIONAL,
                    db_path=db_path,
                )
            base_cve_m = getattr(mother_aberto, "base_cve_offline", None)
            cves_m = base_cve_m.correlacionar_dossie(dos) if base_cve_m is not None else BaseCVEOffline.correlacionar_dossie_em_memoria(dos)
            if acao == "grafo":
                max_nos = max(8, int(getattr(args, "max_nos", 48) or 48))
                grafo = construir_grafo_superficie(dos, cves_offline=cves_m, max_nos=max_nos)
                mermaid_txt = grafo.renderizar_mermaid(direcao="LR", max_nos=max_nos)
                out_raw = getattr(args, "out", None)
                out_salvo: Optional[str] = None
                if out_raw and str(out_raw).strip():
                    dest_p = Path(os.path.abspath(os.path.expanduser(str(out_raw).strip())))
                    dest_p.parent.mkdir(parents=True, exist_ok=True)
                    dest_p.write_text(
                        f"# Grafo de Superfície — Dossiê #{dos.id} (`{dos.alvo_canonico}`)\n\n"
                        f"```mermaid\n{mermaid_txt}\n```\n",
                        encoding="utf-8",
                    )
                    out_salvo = str(dest_p)
                payload_g = {
                    "db_path": os.path.abspath(db_path) if db_path != ":memory:" else ":memory:",
                    "dossie_id": dos.id,
                    "alvo": dos.alvo_canonico,
                    "grafo": grafo.to_dict(),
                    "cves_offline": [c.to_dict() for c in cves_m],
                    "mermaid": mermaid_txt,
                    "out_path": out_salvo,
                }
                if usar_json:
                    _emitir_saida(payload_g, usar_json=True)
                else:
                    cab_g = (
                        f"[DOSSIE-GRAFO] #{dos.id} alvo={dos.alvo_canonico} "
                        f"nos={grafo.estatisticas['total_nos']} arestas={grafo.estatisticas['total_arestas']} "
                        f"cves={len(cves_m)}"
                    )
                    if out_salvo:
                        cab_g += f" -> salvo em '{out_salvo}'"
                    _emitir_saida(f"{cab_g}\n```mermaid\n{mermaid_txt}\n```", usar_json=False)
                return int(CodigoSaidaCLI.SUCESSO)

            secao = getattr(args, "secao", None)
            linhas_q4 = ProcessadorSoberanoMotherMind._formatar_relatorio_correlacao_q4(
                dos, secao=secao, cves_offline=cves_m
            )
            if usar_json:
                payload_show = (
                    {"dossie_id": dos.id, "alvo": dos.alvo_canonico, "secao": secao, "linhas": list(linhas_q4)}
                    if secao
                    else dos.to_dict()
                )
                _emitir_saida(payload_show, usar_json=True)
            else:
                _emitir_saida("\n".join(linhas_q4), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        if not os.path.isfile(db_path):
            return _emitir_erro_estruturado(
                f"dossie:{acao}",
                f"Banco de dados SQLite não encontrado em '{db_path}' (leitura fail-closed).",
                usar_json,
                CodigoSaidaCLI.ERRO_OPERACIONAL,
                db_path=db_path,
            )

        uri_ro = Path(os.path.abspath(db_path)).as_uri() + "?mode=ro"
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(uri_ro, uri=True, timeout=5.0, isolation_level=None)
            tabs = {
                str(r[0])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            cols = (
                "id, alvo_canonico, modo_interno, host_ssh, status_externo, status_interno, "
                "superficie_externa_json, postura_interna_json, correlacao_json, "
                "sintese_llm, modelo_llm, risco_score, paranoia_media, passos_executados, criado_em"
            )
            if acao == "list":
                lim = max(1, min(500, int(getattr(args, "limit", 20))))
                alvo_f = str(getattr(args, "alvo", "") or "").strip()
                dossies_ro = []
                if "dossie_servidores_alvo" in tabs:
                    if alvo_f:
                        rows = conn.execute(
                            f"SELECT {cols} FROM dossie_servidores_alvo WHERE alvo_canonico = ? ORDER BY id DESC LIMIT ?",
                            (alvo_f, lim),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            f"SELECT {cols} FROM dossie_servidores_alvo ORDER BY id DESC LIMIT ?",
                            (lim,),
                        ).fetchall()
                    dossies_ro = [MotherMind._row_para_dossie_servidor(r) for r in rows]
                payload = {
                    "db_path": os.path.abspath(db_path),
                    "modo_leitura": "ro",
                    "total": len(dossies_ro),
                    "dossies": [d.to_dict() for d in dossies_ro],
                }
                if usar_json:
                    _emitir_saida(payload, usar_json=True)
                else:
                    linhas = [
                        f"#{d.id} alvo={d.alvo_canonico} modo={d.modo_interno} risco={d.risco_score:.2f} ({d.criado_em})"
                        for d in dossies_ro
                    ]
                    _emitir_saida(
                        f"[DOSSIE-LIST RO] {payload['db_path']} | Total={len(dossies_ro)}"
                        + ("\n" + "\n".join(linhas) if linhas else ""),
                        usar_json=False,
                    )
                return int(CodigoSaidaCLI.SUCESSO)

            if acao == "export-md":
                if "dossie_servidores_alvo" not in tabs:
                    return _emitir_erro_estruturado(
                        "dossie:export-md",
                        f"Tabela 'dossie_servidores_alvo' ausente em '{db_path}'.",
                        usar_json,
                        CodigoSaidaCLI.ERRO_OPERACIONAL,
                        db_path=db_path,
                    )
                vault_dest = getattr(args, "vault", None)
                ident_raw = str(getattr(args, "identificador", "") or "").strip()
                exportar_todos = bool(getattr(args, "all", False)) or ident_raw.lower() == "all"
                lim = max(1, min(500, int(getattr(args, "limit", 100))))
                rows_exp: List[Tuple[Any, ...]] = []
                if exportar_todos:
                    rows_exp = conn.execute(
                        f"SELECT {cols} FROM dossie_servidores_alvo ORDER BY id DESC LIMIT ?",
                        (lim,),
                    ).fetchall()
                elif ident_raw:
                    row_exp = None
                    if ident_raw.isdigit():
                        row_exp = conn.execute(
                            f"SELECT {cols} FROM dossie_servidores_alvo WHERE id = ?",
                            (int(ident_raw),),
                        ).fetchone()
                    if row_exp is None:
                        row_exp = conn.execute(
                            f"SELECT {cols} FROM dossie_servidores_alvo WHERE alvo_canonico = ? ORDER BY id DESC LIMIT 1",
                            (ident_raw,),
                        ).fetchone()
                    if row_exp is not None:
                        rows_exp = [row_exp]
                else:
                    rows_exp = conn.execute(
                        f"SELECT {cols} FROM dossie_servidores_alvo ORDER BY id DESC LIMIT 1"
                    ).fetchall()

                if not rows_exp:
                    return _emitir_erro_estruturado(
                        "dossie:export-md",
                        f"Nenhum dossiê encontrado em '{db_path}' para exportação.",
                        usar_json,
                        CodigoSaidaCLI.ERRO_OPERACIONAL,
                        db_path=db_path,
                    )
                dossies_ro = [MotherMind._row_para_dossie_servidor(r) for r in rows_exp]
                return _emitir_exportacao_obsidian(
                    dossies_ro, vault_dest, db_path, usar_json, modo_ro=True, conn_ro=conn
                )

            ident = str(args.identificador).strip()
            if "dossie_servidores_alvo" not in tabs:
                return _emitir_erro_estruturado(
                    f"dossie:{acao}",
                    f"Tabela 'dossie_servidores_alvo' ausente em '{db_path}'.",
                    usar_json,
                    CodigoSaidaCLI.ERRO_OPERACIONAL,
                    db_path=db_path,
                )
            row = None
            if ident.isdigit():
                row = conn.execute(
                    f"SELECT {cols} FROM dossie_servidores_alvo WHERE id = ?",
                    (int(ident),),
                ).fetchone()
            if row is None and ident:
                row = conn.execute(
                    f"SELECT {cols} FROM dossie_servidores_alvo WHERE alvo_canonico = ? ORDER BY id DESC LIMIT 1",
                    (ident,),
                ).fetchone()
            if row is None:
                return _emitir_erro_estruturado(
                    f"dossie:{acao}",
                    f"Dossiê '{ident}' não encontrado em '{db_path}'.",
                    usar_json,
                    CodigoSaidaCLI.ERRO_OPERACIONAL,
                    db_path=db_path,
                )
            dos_ro = MotherMind._row_para_dossie_servidor(row)
            cves_ro = BaseCVEOffline.correlacionar_dossie_somente_leitura(dos_ro, conn_ro=conn)
            if acao == "grafo":
                max_nos_ro = max(8, int(getattr(args, "max_nos", 48) or 48))
                grafo_ro = construir_grafo_superficie(dos_ro, cves_offline=cves_ro, max_nos=max_nos_ro)
                mermaid_ro = grafo_ro.renderizar_mermaid(direcao="LR", max_nos=max_nos_ro)
                out_raw_ro = getattr(args, "out", None)
                out_salvo_ro: Optional[str] = None
                if out_raw_ro and str(out_raw_ro).strip():
                    dest_p_ro = Path(os.path.abspath(os.path.expanduser(str(out_raw_ro).strip())))
                    dest_p_ro.parent.mkdir(parents=True, exist_ok=True)
                    dest_p_ro.write_text(
                        f"# Grafo de Superfície — Dossiê #{dos_ro.id} (`{dos_ro.alvo_canonico}`)\n\n"
                        f"```mermaid\n{mermaid_ro}\n```\n",
                        encoding="utf-8",
                    )
                    out_salvo_ro = str(dest_p_ro)
                payload_gro = {
                    "db_path": os.path.abspath(db_path),
                    "modo_leitura": "ro",
                    "dossie_id": dos_ro.id,
                    "alvo": dos_ro.alvo_canonico,
                    "grafo": grafo_ro.to_dict(),
                    "cves_offline": [c.to_dict() for c in cves_ro],
                    "mermaid": mermaid_ro,
                    "out_path": out_salvo_ro,
                }
                if usar_json:
                    _emitir_saida(payload_gro, usar_json=True)
                else:
                    cab_gro = (
                        f"[DOSSIE-GRAFO RO] #{dos_ro.id} alvo={dos_ro.alvo_canonico} "
                        f"nos={grafo_ro.estatisticas['total_nos']} arestas={grafo_ro.estatisticas['total_arestas']} "
                        f"cves={len(cves_ro)}"
                    )
                    if out_salvo_ro:
                        cab_gro += f" -> salvo em '{out_salvo_ro}'"
                    _emitir_saida(f"{cab_gro}\n```mermaid\n{mermaid_ro}\n```", usar_json=False)
                return int(CodigoSaidaCLI.SUCESSO)

            secao_ro = getattr(args, "secao", None)
            linhas_ro = ProcessadorSoberanoMotherMind._formatar_relatorio_correlacao_q4(
                dos_ro, secao=secao_ro, cves_offline=cves_ro
            )
            if usar_json:
                payload_ro = (
                    {"dossie_id": dos_ro.id, "alvo": dos_ro.alvo_canonico, "secao": secao_ro, "linhas": list(linhas_ro)}
                    if secao_ro
                    else dos_ro.to_dict()
                )
                _emitir_saida(payload_ro, usar_json=True)
            else:
                _emitir_saida("\n".join(linhas_ro), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)
        except (sqlite3.Error, OSError, ValueError) as exc:
            return _emitir_erro_estruturado(
                f"dossie:{acao}",
                str(exc),
                usar_json,
                CodigoSaidaCLI.ERRO_OPERACIONAL,
                db_path=db_path,
            )
        finally:
            if conn is not None:
                conn.close()

    if acao == "run":
        alvo = str(getattr(args, "alvo_flag", None) or getattr(args, "alvo_pos", None) or "").strip()
        if not alvo:
            return _emitir_erro_estruturado(
                "dossie:run",
                "Informe o alvo posicional ou via --alvo.",
                usar_json,
                CodigoSaidaCLI.ERRO_USO,
            )
        web_rapido = bool(getattr(args, "web_rapido", False))
        sem_web = bool(getattr(args, "sem_web", False))
        if web_rapido and sem_web:
            return _emitir_erro_estruturado(
                "dossie:run",
                "Flags --web-rapido e --sem-web são mutuamente exclusivas.",
                usar_json,
                CodigoSaidaCLI.ERRO_USO,
            )
        try:
            rotas_extras = ProcessadorSoberanoMotherMind._carregar_wordlist_web(
                getattr(args, "web_wordlist", None)
            )
        except ValueError as exc:
            return _emitir_erro_estruturado(
                "dossie:run", str(exc), usar_json, CodigoSaidaCLI.ERRO_USO
            )
        modo_web_cli = "DESATIVADA" if sem_web else ("RAPIDA" if web_rapido else "COMPLETA")

        try:
            ssh_cfg = _parsear_ssh_cli(
                getattr(args, "ssh", None),
                int(getattr(args, "porta_ssh", 22)),
                getattr(args, "chave", None),
                senha_ssh=getattr(args, "senha", None),
                senha_arquivo=getattr(args, "senha_arquivo", None),
                ssh_legado=bool(getattr(args, "ssh_legado", False)),
            )
        except ValueError as exc:
            return _emitir_erro_estruturado(
                "dossie:run", str(exc), usar_json, CodigoSaidaCLI.ERRO_USO
            )

        fechar_final = False
        if mother_aberto is not None:
            mother_run: Optional[MotherMind] = mother_aberto
        else:
            mother_run, cod_boot = _instanciar_mothermind_cli(
                args, "dossie:run", silencioso=usar_json
            )
            if mother_run is None:
                return cod_boot
            fechar_final = True

        log_op_dos: Optional[LoggerOperacionalSessao] = None
        try:
            if getattr(mother_run, "logger_operacional", None) is None:
                try:
                    mod_dos = str(getattr(getattr(mother_run, "llm_adapter", None), "modelo", "") or getattr(args, "modelo", ""))
                    log_op_dos = LoggerOperacionalSessao(
                        modo="dossie",
                        db_path=db_path,
                        modelo_llm=mod_dos,
                    )
                    mother_run.logger_operacional = log_op_dos
                except OSError as exc_log_d:
                    logger.debug("[DOSSIE] Logger operacional desativado por erro de I/O: %s", exc_log_d)
            sondas_host_cli: Optional[Tuple[str, ...]] = None
            raw_sondas_h = getattr(args, "sondas_host", None)
            if raw_sondas_h:
                itens_sh = tuple(s.strip() for s in str(raw_sondas_h).split(",") if s.strip())
                if itens_sh:
                    sondas_host_cli = itens_sh

            segs_prog_dos: Tuple[str, ...] = (
                (str(getattr(args, "senha", "")),) if getattr(args, "senha", None) else ()
            )

            def _cb_progresso_dossie(ev: Any) -> None:
                meta = getattr(ev, "metadados_react", None) or {}
                fase = str(meta.get("fase") or "").strip().upper()
                if fase in ("THOUGHT", "STREAM"):
                    return
                if fase == "ACTION":
                    p_n = meta.get("passo", "?")
                    k_n = meta.get("k_max", "?")
                    ferr_p = str(meta.get("ferramenta") or "passo").strip()
                    alvo_p = str(meta.get("alvo") or alvo).strip()
                    _emitir_progresso_stderr(
                        f"[dossie:run] [PASSO {p_n}/{k_n}] iniciando {ferr_p} -> {alvo_p}...",
                        segredos=segs_prog_dos,
                    )
                    return
                if fase == "OBSERVATION":
                    p_n = meta.get("passo", "?")
                    k_n = meta.get("k_max", "?")
                    ferr_p = str(meta.get("ferramenta") or "passo").strip()
                    rc_raw = meta.get("rc", "?")
                    rc_p = "None" if rc_raw is None else str(rc_raw)
                    causa_p = str(meta.get("causa") or "OK").strip()
                    dur_p = float(meta.get("duracao_ms") or 0.0)
                    _emitir_progresso_stderr(
                        f"[dossie:run] [PASSO {p_n}/{k_n}] {ferr_p} -> rc={rc_p} status={causa_p} ({dur_p:.1f}ms)",
                        segredos=segs_prog_dos,
                    )
                    return
                resumo_ev = str(getattr(ev, "resumo_texto", "") or "").strip()
                if resumo_ev and any(
                    tag in resumo_ev for tag in ("[FASE EXTERNA]", "[FASE INTERNA]", "[ONDA", "[VALIDACAO")
                ):
                    _emitir_progresso_stderr(f"[dossie:run] {resumo_ev}", segredos=segs_prog_dos)

            max_passos_react_dos = 0
            raw_mr_dos = getattr(args, "max_passos_react_host", None)
            if raw_mr_dos is not None:
                if isinstance(raw_mr_dos, bool) or int(raw_mr_dos) < 0:
                    return _emitir_erro_estruturado(
                        "dossie:run",
                        f"--max-passos-react-host inválido: {raw_mr_dos!r}.",
                        usar_json,
                        CodigoSaidaCLI.ERRO_USO,
                    )
                max_passos_react_dos = int(raw_mr_dos)
            elif bool(getattr(args, "react_host", False)):
                max_passos_react_dos = 3
            timeout_react_dos = float(getattr(args, "timeout_react_host", 90.0) or 90.0)

            resp = mother_run.executar_analise_completa_servidor(
                alvo=alvo,
                ssh_config=ssh_cfg,
                k_max=int(getattr(args, "passos", 10)),
                callback_progresso=_cb_progresso_dossie,
                modo_web=modo_web_cli,
                rotas_web_extras=rotas_extras,
                executar_host_declarativo=bool(getattr(args, "host_declarativo", False) or max_passos_react_dos > 0),
                sondas_host_ids=sondas_host_cli,
                max_passos_react_host=max_passos_react_dos,
                timeout_total_react_s=timeout_react_dos,
            )
            if resp.modo_motor in ("SCOPE_VETO", "PEP_SSH_VETO"):
                return _emitir_erro_estruturado(
                    "dossie:run",
                    resp.resumo_texto,
                    usar_json,
                    CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA,
                    modo_motor=resp.modo_motor,
                    executado_autonomamente=False,
                    dossie=None,
                    dossie_id=None,
                )
            detalhe_junto_dos = "\n".join(resp.linhas_detalhe or ())
            pre_dos = resp.pre_testes
            veto_politica_abst = (
                resp.modo_motor == "POLICY_VETO"
                or (
                    resp.modo_motor == "PORTAO_SOBERANO_ABSTENCAO"
                    and (
                        (pre_dos is not None and not bool(getattr(pre_dos, "t1_policy_ok", True)))
                        or any(
                            marc in detalhe_junto_dos
                            for marc in (
                                "T1 PolicyEngine",
                                "FORA_DO_ESCOPO_ALLOW_ATIVO",
                                "NEGADO_POR_REGRA",
                                "POLICY_ENGINE_AUSENTE",
                                "ERRO_AVALIACAO_POLITICA",
                                "CONFLITO_PORTA_ALVO_EXPLICITA",
                                "RATE_LIMIT_",
                            )
                        )
                    )
                )
            )
            if veto_politica_abst:
                motivo_pol_dos = (
                    str(getattr(pre_dos, "t1_motivo", "") or "").strip()
                    if (pre_dos is not None and not bool(getattr(pre_dos, "t1_policy_ok", True)))
                    else ""
                )
                if not motivo_pol_dos:
                    motivo_pol_dos = resp.resumo_texto
                return _emitir_erro_estruturado(
                    "dossie:run",
                    f"Execução dossie run vetada pelo PolicyEngine: {motivo_pol_dos}",
                    usar_json,
                    CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA,
                    modo_motor=resp.modo_motor,
                    executado_autonomamente=False,
                    bloqueado_por_politica=True,
                    motivo_politica=motivo_pol_dos,
                    dossie=None,
                    dossie_id=None,
                    linhas_detalhe=list(resp.linhas_detalhe),
                )
            if resp.modo_motor == "LLM_INDISPONIVEL" and not resp.executado_autonomamente:
                # Se nenhuma fase salvou dossiê ou LLM offline antes do plano, retorna rc=4
                if "[CORRELACAO EXTERNA x INTERNA]" not in resp.resumo_texto:
                    return _emitir_erro_estruturado(
                        "dossie:run",
                        resp.resumo_texto,
                        usar_json,
                        CodigoSaidaCLI.FALHA_INFRA_EXTERNA,
                    )

            alvo_lookup = ProcessadorSoberanoMotherMind._normalizar_token_escopo(alvo) or alvo
            ultimo_dos = mother_run.obter_dossie_servidor(alvo_lookup, somente_leitura=False)
            payload = {
                "resumo": resp.resumo_texto,
                "modo_motor": resp.modo_motor,
                "executado_autonomamente": resp.executado_autonomamente,
                "dossie": ultimo_dos.to_dict() if ultimo_dos is not None else None,
                "linhas_detalhe": list(resp.linhas_detalhe),
            }
            if usar_json:
                _emitir_saida(payload, usar_json=True)
            else:
                _emitir_saida(
                    resp.resumo_texto + "\n" + "\n".join(resp.linhas_detalhe),
                    usar_json=False,
                )
            return int(CodigoSaidaCLI.SUCESSO)
        except (ValueError, RuntimeError, OSError, sqlite3.Error) as exc:
            cod = CodigoSaidaCLI.ERRO_USO if isinstance(exc, ValueError) else CodigoSaidaCLI.ERRO_OPERACIONAL
            return _emitir_erro_estruturado("dossie:run", str(exc), usar_json, cod, db_path=db_path)
        finally:
            if fechar_final and mother_run is not None:
                mother_run.fechar()

    return _emitir_erro_estruturado(
        "dossie", f"Ação dossie desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
    )


def _cmd_dossie(args: argparse.Namespace) -> int:
    return _executar_dossie_acao(str(args.db), args, mother_aberto=None)


def _executar_host_lpe_com_mother(mother: MotherMind, args: argparse.Namespace) -> int:
    """
    Executa o Motor Declarativo de Host (`HostProbeRunner`) estritamente via `mother.policy_engine`
    (fail-closed, auditando negações em `policy_audit_log`) e acoplando `nythral_ml=mother.nythral`.
    """
    from Core.analisador_servidor import (
        ConectorInternoServidor,
        CorrelatorExternoInterno,
        DossieServidorAlvo,
        PosturaInternaSnapshot,
    )
    from Core.motor_host_declarativo import (
        MOTIVO_POLICY_ENGINE_AUSENTE,
        redigir_evidencia_host_opsec,
    )

    usar_json = bool(getattr(args, "json", False))
    db_path = str(getattr(args, "db", "hivemind.db"))
    modo_raw = str(getattr(args, "modo_host", None) or "local").strip().lower()
    ssh_flag = getattr(args, "ssh", None)
    alvo_flag = getattr(args, "alvo", None)
    if ssh_flag:
        modo_raw = "ssh"
    if modo_raw not in ("local", "ssh"):
        return _emitir_erro_estruturado(
            "host-lpe",
            f"Modo inválido: {modo_raw!r} (use 'local' ou 'ssh').",
            usar_json,
            CodigoSaidaCLI.ERRO_USO,
        )

    porta_raw = getattr(args, "porta_ssh", 22)
    if isinstance(porta_raw, bool):
        return _emitir_erro_estruturado(
            "host-lpe",
            f"Porta SSH inválida (bool não aceito): {porta_raw!r}.",
            usar_json,
            CodigoSaidaCLI.ERRO_USO,
        )
    try:
        porta_ssh = int(porta_raw)
        if not (1 <= porta_ssh <= 65535):
            raise ValueError(f"--porta-ssh fora da faixa 1..65535: {porta_ssh}")
    except (TypeError, ValueError) as exc_p:
        return _emitir_erro_estruturado(
            "host-lpe", str(exc_p), usar_json, CodigoSaidaCLI.ERRO_USO
        )

    ssh_cfg = None
    if modo_raw == "ssh":
        ssh_alvo = str(ssh_flag or alvo_flag or "").strip()
        if not ssh_alvo:
            return _emitir_erro_estruturado(
                "host-lpe",
                "Modo 'ssh' exige --ssh [usuario@]host ou --alvo [usuario@]host.",
                usar_json,
                CodigoSaidaCLI.ERRO_USO,
            )
        try:
            ssh_cfg = _parsear_ssh_cli(
                ssh_alvo,
                porta_ssh,
                getattr(args, "chave", None),
                senha_ssh=getattr(args, "senha", None),
                senha_arquivo=getattr(args, "senha_arquivo", None),
                ssh_legado=bool(getattr(args, "ssh_legado", False)),
            )
        except ValueError as exc_ssh:
            return _emitir_erro_estruturado(
                "host-lpe", str(exc_ssh), usar_json, CodigoSaidaCLI.ERRO_USO
            )
        assert ssh_cfg is not None
        alvo_eff = str(alvo_flag or ssh_cfg.host).strip() or ssh_cfg.host
    else:
        alvo_eff = str(alvo_flag or "local").strip() or "local"

    sondas_raw = getattr(args, "sondas", None)
    sondas_filtro: Optional[Tuple[str, ...]] = None
    if sondas_raw:
        itens_s = tuple(s.strip() for s in str(sondas_raw).split(",") if s.strip())
        if itens_s:
            sondas_filtro = itens_s

    cat_dir: Optional[Path] = None
    cat_raw = getattr(args, "catalogo_dir", None)
    if cat_raw:
        cat_cand = Path(os.path.abspath(os.path.expanduser(str(cat_raw).strip())))
        if not cat_cand.is_dir():
            return _emitir_erro_estruturado(
                "host-lpe",
                f"Diretório de catálogo de sondas host inexistente: '{cat_cand}'.",
                usar_json,
                CodigoSaidaCLI.ERRO_USO,
            )
        cat_dir = cat_cand

    segs_prog_host: Tuple[str, ...] = (
        (str(getattr(args, "senha", "")),) if getattr(args, "senha", None) else ()
    )

    max_passos_react_cli = 0
    raw_mr_cli = getattr(args, "max_passos_react_host", None)
    if raw_mr_cli is not None:
        if isinstance(raw_mr_cli, bool):
            return _emitir_erro_estruturado(
                "host-lpe",
                f"--max-passos-react-host inválido (bool não aceito): {raw_mr_cli!r}.",
                usar_json,
                CodigoSaidaCLI.ERRO_USO,
            )
        try:
            max_passos_react_cli = int(raw_mr_cli)
            if max_passos_react_cli < 0:
                raise ValueError("deve ser >= 0")
        except (TypeError, ValueError) as exc_mr:
            return _emitir_erro_estruturado(
                "host-lpe",
                f"--max-passos-react-host inválido: {raw_mr_cli!r} ({exc_mr}).",
                usar_json,
                CodigoSaidaCLI.ERRO_USO,
            )
    elif bool(getattr(args, "react_host", False)):
        max_passos_react_cli = 3

    timeout_react_raw = getattr(args, "timeout_react_host", 90.0)
    try:
        if isinstance(timeout_react_raw, bool):
            raise ValueError("bool não aceito")
        timeout_react_cli = float(timeout_react_raw)
        if not (timeout_react_cli > 0.0 and timeout_react_cli < float("inf")):
            raise ValueError("deve ser positivo e finito")
    except (TypeError, ValueError) as exc_tr:
        return _emitir_erro_estruturado(
            "host-lpe",
            f"--timeout-react-host inválido: {timeout_react_raw!r} ({exc_tr}).",
            usar_json,
            CodigoSaidaCLI.ERRO_USO,
        )

    def _cb_progresso_host(ev: Dict[str, Any]) -> None:
        tipo_ev = str(ev.get("evento") or "").strip().lower()
        idx_ev = ev.get("indice", "?")
        tot_ev = ev.get("total", "?")
        sid_ev = str(ev.get("sonda_id") or "?").strip()
        modo_ev = str(ev.get("modo") or modo_raw).strip()
        if tipo_ev == "inicio":
            _emitir_progresso_stderr(
                f"[host-lpe] [{idx_ev}/{tot_ev}] iniciando {sid_ev} ({modo_ev})...",
                segredos=segs_prog_host,
            )
        elif tipo_ev == "fim":
            st_ev = str(ev.get("status") or "?").strip()
            dur_ev = float(ev.get("duracao_ms") or 0.0)
            _emitir_progresso_stderr(
                f"[host-lpe] [{idx_ev}/{tot_ev}] {sid_ev} -> {st_ev} ({dur_ev:.1f}ms)",
                segredos=segs_prog_host,
            )
        elif tipo_ev == "react_inicio":
            _emitir_progresso_stderr(
                f"[host-lpe:react] iniciando investigação controlada (max_passos={ev.get('max_passos', '?')}, "
                f"pistas={ev.get('pistas_iniciais', 0)})...",
                segredos=segs_prog_host,
            )
        elif tipo_ev == "react_passo":
            rc_raw_r = ev.get("returncode")
            rc_txt_r = "None" if rc_raw_r is None else str(rc_raw_r)
            dur_r = float(ev.get("duracao_ms") or 0.0)
            cmd_r = str(ev.get("comando") or "-").strip()
            _emitir_progresso_stderr(
                f"[host-lpe:react] [{ev.get('passo', '?')}/{ev.get('max_passos', '?')}] "
                f"{ev.get('status', '?')} cmd={cmd_r} rc={rc_txt_r} ({dur_r:.1f}ms)",
                segredos=segs_prog_host,
            )
        elif tipo_ev == "react_fim":
            dur_rf = float(ev.get("duracao_ms") or 0.0)
            _emitir_progresso_stderr(
                f"[host-lpe:react] encerrado ({ev.get('motivo_parada', '?')}) "
                f"passos={ev.get('passos_executados', 0)}/{ev.get('max_passos', 0)} "
                f"provas_novas={ev.get('provas_novas', 0)} ({dur_rf:.1f}ms)",
                segredos=segs_prog_host,
            )

    ollama_host_cli = "127.0.0.1"
    ollama_porta_cli = 11434
    ep_llm_cli = str(getattr(args, "endpoint", "") or "").strip()
    if ep_llm_cli:
        import urllib.parse as _up_cli

        parsed_ep = _up_cli.urlparse(ep_llm_cli if "://" in ep_llm_cli else f"http://{ep_llm_cli}")
        h_ep = (parsed_ep.hostname or "").strip().lower()
        if h_ep in ("127.0.0.1", "localhost"):
            ollama_host_cli = "127.0.0.1"
            ollama_porta_cli = int(parsed_ep.port or 11434)
    mod_llm_arg = str(getattr(args, "modelo", "") or "").strip()
    modelo_react_cli = mod_llm_arg if (mod_llm_arg and mod_llm_arg != "mothermind") else "auto"

    pe = getattr(mother, "policy_engine", None)
    harness = getattr(mother, "terminal_harness", None)
    if harness is None:
        harness = TerminalToolHarness(policy_engine=pe)
    conector = ConectorInternoServidor(harness=harness, policy_engine=pe)
    res = conector.executar_sondas_host_declarativas(
        alvo_canonico=alvo_eff,
        ssh_config=ssh_cfg,
        diretorio_sondas=cat_dir,
        sonda_ids=sondas_filtro,
        nythral_ml=getattr(getattr(mother, "nythral", None), "ml_ferramentas", None),
        callback_progresso=_cb_progresso_host,
        max_passos_react_host=max_passos_react_cli,
        timeout_total_react_s=timeout_react_cli,
        llm_adapter_react=getattr(mother, "llm_adapter", None),
        ollama_host_react=ollama_host_cli,
        ollama_porta_react=ollama_porta_cli,
        modelo_llm_react=modelo_react_cli,
    )

    bloqueado_total = (not res.permitido_politica) or (
        res.sondas_carregadas > 0
        and res.processos_executados == 0
        and res.sondas_bloqueadas_politica > 0
        and res.sondas_binario_ausente == 0
    )
    if bloqueado_total:
        motivo_bloq = res.motivo_politica
        if res.permitido_politica:
            for rs in res.resultados_sondas:
                if rs.status == "BLOQUEADA_POLITICA" and rs.motivo_politica:
                    motivo_bloq = rs.motivo_politica
                    break
        if not motivo_bloq:
            motivo_bloq = MOTIVO_POLICY_ENGINE_AUSENTE
        return _emitir_erro_estruturado(
            "host-lpe",
            f"Execução host-lpe vetada pelo PolicyEngine: {motivo_bloq}",
            usar_json,
            CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA,
            bloqueado_por_politica=True,
            motivo_politica=motivo_bloq,
            processos_executados=int(res.processos_executados),
            resultado=res.to_dict(),
        )

    erro_conexao_total = (
        int(getattr(res, "sondas_erro_conexao", 0) or 0) > 0
        and res.sondas_executadas == 0
        and res.total_provas_verificadas == 0
    )
    if erro_conexao_total:
        diag_ssh = ""
        for rs in res.resultados_sondas:
            if rs.status == "ERRO_CONEXAO_SSH" and rs.detalhe:
                diag_ssh = rs.detalhe
                break
        if not diag_ssh:
            diag_ssh = (
                redigir_evidencia_host_opsec(res.erros[0], limite=220, colapsar_linhas=True)
                if res.erros
                else "Falha de transporte/autenticacao SSH."
            )
        msg_ssh_err = f"Falha de conexão SSH em {res.alvo}: {diag_ssh}"
        if usar_json:
            payload_ssh_err: Dict[str, Any] = {
                "ok": False,
                "erro": msg_ssh_err,
                "subcomando": "host-lpe",
                "codigo_saida": int(CodigoSaidaCLI.FALHA_INFRA_EXTERNA),
                "db_path": os.path.abspath(db_path) if db_path != ":memory:" else ":memory:",
                "bloqueado_por_politica": False,
                "erro_conexao_ssh": True,
                "dossie_id": None,
                "resultado": res.to_dict(),
            }
            _emitir_saida(payload_ssh_err, usar_json=True, erro=False)
            _emitir_progresso_stderr(f"[HOST-LPE-ERRO] {msg_ssh_err}", segredos=segs_prog_host)
        else:
            _emitir_saida(f"[HOST-LPE-ERRO] {msg_ssh_err}", usar_json=False, erro=True)
        return int(CodigoSaidaCLI.FALHA_INFRA_EXTERNA)

    inv_r_cli = getattr(res, "investigacao_react", None)
    passos_react_cli_exec = int(getattr(inv_r_cli, "passos_executados", 0) or 0) if inv_r_cli is not None else 0
    dossie_id_salvo: Optional[int] = None
    risco_score_salvo: Optional[float] = None
    correlacao_dict: Optional[Dict[str, Any]] = None
    if bool(getattr(args, "salvar_dossie", False)):
        snap_h = PosturaInternaSnapshot(
            modo_coleta=res.modo_execucao,
            status_coleta="OK" if res.sondas_executadas > 0 else "PARCIAL",
            sistema_operacional="Linux" if sys.platform != "win32" else "Windows",
            kernel="",
            usuario_atual="",
            uid_ou_priv="",
            sudo_nopasswd=None,
            regras_sudo_resumo=(),
            sockets=(),
            processos_resumo=(),
            interfaces_resumo=(),
            rotas_resumo=(),
            erros_nao_fatais=tuple(res.erros[:16]),
            latencia_total_ms=res.duracao_ms,
            provas_host_declarativas=tuple(p.to_dict() for p in res.provas),
            resumo_host_declarativo=res.resumo_compacto(),
        )
        corr_h = CorrelatorExternoInterno.correlacionar(
            externos=(),
            postura=snap_h,
        )
        sint_cli_txt = f"Auditoria declarativa de host via CLI ({res.total_provas_verificadas} prova(s) SHA-256)."
        mod_cli_llm = "motor_host_declarativo"
        if inv_r_cli is not None and inv_r_cli.habilitado:
            sint_cli_txt = (
                f"Auditoria de host declarativa + ReAct via CLI ({res.total_provas_verificadas} prova(s) SHA-256, "
                f"react={inv_r_cli.passos_executados}/{inv_r_cli.max_passos} parada={inv_r_cli.motivo_parada})."
            )
            if inv_r_cli.conclusao_final:
                sint_cli_txt = f"{sint_cli_txt} {inv_r_cli.conclusao_final}"
            mod_cli_llm = str(inv_r_cli.modelo_llm or "motor_host_declarativo")
        dossie_h = DossieServidorAlvo(
            id=None,
            alvo_canonico=alvo_eff,
            modo_interno=res.modo_execucao,
            host_ssh=ssh_cfg.host if ssh_cfg is not None else "",
            status_externo="NAO_EXECUTADA",
            status_interno=snap_h.status_coleta,
            superficie_externa=(),
            postura_interna=snap_h,
            correlacao=corr_h,
            sintese_llm=sint_cli_txt,
            modelo_llm=mod_cli_llm,
            risco_score=corr_h.risco_score,
            paranoia_media=0.0,
            passos_executados=res.sondas_executadas + passos_react_cli_exec,
            criado_em=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        )
        dossie_id_salvo = mother.salvar_dossie_servidor(dossie_h)
        risco_score_salvo = corr_h.risco_score
        correlacao_dict = corr_h.to_dict()

    payload_ok: Dict[str, Any] = {
        "ok": True,
        "db_path": os.path.abspath(db_path) if db_path != ":memory:" else ":memory:",
        "bloqueado_por_politica": False,
        "resultado": res.to_dict(),
        "dossie_id": dossie_id_salvo,
        "risco_score": risco_score_salvo,
    }
    if correlacao_dict is not None:
        payload_ok["correlacao"] = correlacao_dict

    if usar_json:
        _emitir_saida(payload_ok, usar_json=True)
    else:
        linhas_txt: List[str] = [
            f"[HOST-LPE] alvo={res.alvo} modo={res.modo_execucao} "
            f"carregadas={res.sondas_carregadas} executadas={res.sondas_executadas} "
            f"provas_sha256={res.total_provas_verificadas} "
            f"bloqueadas={res.sondas_bloqueadas_politica} bin_ausente={res.sondas_binario_ausente}"
        ]
        if inv_r_cli is not None and inv_r_cli.habilitado:
            linhas_txt.append(
                f"  react_host: passos={inv_r_cli.passos_executados}/{inv_r_cli.max_passos} "
                f"parada={inv_r_cli.motivo_parada} modelo={inv_r_cli.modelo_llm or '-'} "
                f"provas_novas={len(inv_r_cli.provas)} bloqueios={inv_r_cli.bloqueios_politica} "
                f"duplicatas={inv_r_cli.duplicatas_bloqueadas}"
            )
            if inv_r_cli.conclusao_final:
                linhas_txt.append(f"  conclusao_react: {inv_r_cli.conclusao_final}")
        if dossie_id_salvo is not None and risco_score_salvo is not None:
            linhas_txt.append(f"  dossie_id=#{dossie_id_salvo} risco_score={risco_score_salvo:.4f}")
        for pv in res.provas:
            amostra_seg = redigir_evidencia_host_opsec(
                pv.amostra_evidencia, limite=140, colapsar_linhas=True
            )
            linhas_txt.append(
                f"  - [{pv.severidade}] {pv.sonda_id} ({pv.categoria_lpe}/{pv.tecnica_mitre or '-'}) "
                f"sha256={pv.sha256_evidencia[:16]} | {amostra_seg}"
            )
        if not res.provas:
            linhas_txt.append("  (nenhum vetor LPE fora da baseline confirmado)")
        _emitir_saida("\n".join(linhas_txt), usar_json=False)
    return int(CodigoSaidaCLI.SUCESSO)


def _cmd_host_lpe(args: argparse.Namespace) -> int:
    mother, cod_boot = _instanciar_mothermind_cli(args, "host-lpe", silencioso=True)
    if mother is None:
        return cod_boot
    try:
        return _executar_host_lpe_com_mother(mother, args)
    finally:
        mother.fechar()


def _cmd_db(args: argparse.Namespace) -> int:
    return _executar_db_acao(str(args.db), args, gw_aberto=None)


def _adicionar_flags_comuns_subparser(p: argparse.ArgumentParser, usar_default_global: bool) -> None:
    dflt_db = "hivemind.db" if usar_default_global else argparse.SUPPRESS
    dflt_json = False if usar_default_global else argparse.SUPPRESS
    p.add_argument("--db", default=dflt_db, help="Caminho do banco SQLite WAL.")
    p.add_argument("--json", action="store_true", default=dflt_json, help="Saída em JSON.")


def _adicionar_flags_llm(
    p: argparse.ArgumentParser,
    usar_default_global: bool,
    modo_padrao: str = "legado",
) -> None:
    dflt_modo = modo_padrao if usar_default_global else argparse.SUPPRESS
    dflt_mod = "mothermind" if usar_default_global else argparse.SUPPRESS
    dflt_mod_plan = None if usar_default_global else argparse.SUPPRESS
    dflt_end = "http://127.0.0.1:11434" if usar_default_global else argparse.SUPPRESS
    dflt_timeout = 120.0 if usar_default_global else argparse.SUPPRESS
    dflt_gguf = None if usar_default_global else argparse.SUPPRESS
    dflt_num_ctx = 6144 if usar_default_global else argparse.SUPPRESS
    dflt_num_predict = 320 if usar_default_global else argparse.SUPPRESS
    dflt_keep_alive = "30m" if usar_default_global else argparse.SUPPRESS
    dflt_num_thread = None if usar_default_global else argparse.SUPPRESS
    dflt_timeout_prefill = None if usar_default_global else argparse.SUPPRESS
    p.add_argument(
        "--modo-llm",
        default=dflt_modo,
        choices=("legado", "ollama", "llamacpp"),
        help=f"Backend LLM (padrão neste comando: {modo_padrao}).",
    )
    p.add_argument("--modelo", default=dflt_mod, help="Nome do modelo Ollama principal (síntese/código).")
    p.add_argument(
        "--modelo-planejador",
        dest="modelo_planejador",
        default=dflt_mod_plan,
        help=(
            "Modelo Ollama leve opcional para passos curtos ReAct JSON (ex.: qwen2.5-coder:3b). "
            "Configure OLLAMA_MAX_LOADED_MODELS=2 no Ollama para evitar thrashing em RAM."
        ),
    )
    p.add_argument("--endpoint", default=dflt_end, help="Endpoint HTTP do Ollama.")
    p.add_argument(
        "--timeout-llm",
        type=float,
        default=dflt_timeout,
        help="Timeout HTTP/inatividade (s) por tentativa do motor Ollama (padrão: 120.0).",
    )
    p.add_argument(
        "--timeout-prefill",
        type=float,
        default=dflt_timeout_prefill,
        help="Timeout (s) para prefill até 1o chunk em stream Ollama (padrão: max(timeout-llm, 240.0)).",
    )
    p.add_argument("--gguf", default=dflt_gguf, help="Caminho para modelo GGUF local (seleciona llamacpp).")
    p.add_argument(
        "--num-ctx",
        type=int,
        default=dflt_num_ctx,
        help="Janela de contexto num_ctx do Ollama (padrão: 6144).",
    )
    p.add_argument(
        "--num-predict",
        type=int,
        default=dflt_num_predict,
        help="Limite de geração num_predict por chamada ao Ollama (padrão: 320).",
    )
    p.add_argument(
        "--num-thread",
        type=int,
        default=dflt_num_thread,
        help="Número de threads CPU num_thread do Ollama (padrão: núcleos físicos auto; 0 = auto Ollama).",
    )
    p.add_argument(
        "--keep-alive",
        default=dflt_keep_alive,
        help="Tempo keep_alive do modelo em memória no Ollama (padrão: 30m).",
    )


def _registrar_subparsers_policy(parser: argparse.ArgumentParser, usar_default_global: bool = True) -> None:
    if usar_default_global:
        parser.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite WAL.")
        parser.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
    sub = parser.add_subparsers(dest="acao_policy", required=True)

    p_create = sub.add_parser("create", help="Cria uma nova regra PAP.")
    _adicionar_flags_comuns_subparser(p_create, False)
    p_create.add_argument("--nome", required=True)
    p_create.add_argument("--efeito", required=True, choices=("ALLOW", "DENY"))
    p_create.add_argument("--alvos", default="*")
    p_create.add_argument("--portas", default="")
    p_create.add_argument("--ferramentas", default="*")
    p_create.add_argument("--prioridade", type=int, default=100)
    p_create.add_argument("--rate-limit", type=int, default=0)
    p_create.add_argument("--timeout-max", type=float, default=0.0)
    p_create.add_argument("--inativa", action="store_true")
    p_create.add_argument("--descricao", default="")

    p_list = sub.add_parser("list", help="Lista regras configuradas.")
    _adicionar_flags_comuns_subparser(p_list, False)
    p_list.add_argument("--ativas", action="store_true")

    p_get = sub.add_parser("get", help="Obtém regra por ID ou nome.")
    _adicionar_flags_comuns_subparser(p_get, False)
    p_get.add_argument("identificador", nargs="?", default=None)
    p_get.add_argument("--id", default=None)

    p_upd = sub.add_parser("update", help="Atualiza campos de uma regra existente.")
    _adicionar_flags_comuns_subparser(p_upd, False)
    p_upd.add_argument("identificador", nargs="?", default=None)
    p_upd.add_argument("--id", default=None)
    p_upd.add_argument("--novo-nome", default=None)
    p_upd.add_argument("--efeito", choices=("ALLOW", "DENY"), default=None)
    p_upd.add_argument("--alvos", default=None)
    p_upd.add_argument("--portas", default=None)
    p_upd.add_argument("--ferramentas", default=None)
    p_upd.add_argument("--prioridade", type=int, default=None)
    p_upd.add_argument("--rate-limit", type=int, default=None)
    p_upd.add_argument("--timeout-max", type=float, default=None)
    p_upd.add_argument("--ativa", choices=("true", "false", "1", "0"), default=None)
    p_upd.add_argument("--descricao", default=None)

    for nm in ("enable", "disable", "delete"):
        p_t = sub.add_parser(nm, help=f"Operação '{nm}' sobre regra por ID ou nome.")
        _adicionar_flags_comuns_subparser(p_t, False)
        p_t.add_argument("identificador", nargs="?", default=None)
        p_t.add_argument("--id", default=None)

    for nm in ("clear-all", "config-get"):
        p_s = sub.add_parser(nm, help=f"Operação '{nm}' de governança PAP.")
        _adicionar_flags_comuns_subparser(p_s, False)

    p_cset = sub.add_parser("config-set", help="Atualiza parâmetros globais de runtime da Colônia.")
    _adicionar_flags_comuns_subparser(p_cset, False)
    p_cset.add_argument("--max-spores", type=int, default=None)
    p_cset.add_argument("--capacidade-fila", type=int, default=None)
    p_cset.add_argument("--default-timeout", type=float, default=None)
    p_cset.add_argument("--rate-limit-global", type=int, default=None)
    p_cset.add_argument("--cb-limiar", type=int, default=None)
    p_cset.add_argument("--cb-janela", type=float, default=None)
    p_cset.add_argument("--web-max-rotas-crawl", type=int, default=None)
    p_cset.add_argument("--web-profundidade-crawl", type=int, default=None)


def _registrar_subparsers_tool(parser: argparse.ArgumentParser, usar_default_global: bool = True) -> None:
    if usar_default_global:
        parser.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite WAL.")
        parser.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
        _adicionar_flags_llm(parser, True)
    sub = parser.add_subparsers(dest="acao_tool", required=True)

    p_learn = sub.add_parser(
        "learn",
        aliases=("add",),
        help="Registra e aprende flags via --help real e PEP anti-injection (aceita nome posicional).",
    )
    _adicionar_flags_comuns_subparser(p_learn, False)
    _adicionar_flags_llm(p_learn, False)
    p_learn.add_argument("nome_posicional", nargs="?", default=None, help="Nome da ferramenta (ex.: nmap, curl, python).")
    p_learn.add_argument("--nome", default=None)
    p_learn.add_argument("--binario", default=None)
    p_learn.add_argument("--prefixo-args", default=None, help="Prefixo antes dos argumentos (ex: script.py).")
    p_learn.add_argument("--alvo", default="local")
    p_learn.add_argument("--timeout", type=float, default=10.0)
    p_learn.add_argument("--max-tentativas", type=int, default=3)
    p_learn.add_argument("--exigir-json", action="store_true")
    p_learn.add_argument("args_extra", nargs="*")

    p_run = sub.add_parser("run", help="Executa ferramenta sob governança PolicyEngine + Escudo + SporeChassis.")
    _adicionar_flags_comuns_subparser(p_run, False)
    _adicionar_flags_llm(p_run, False)
    p_run.add_argument("--nome", default=None)
    p_run.add_argument("--binario", default=None)
    p_run.add_argument("--alvo", default="local")
    p_run.add_argument("--porta", type=int, default=None)
    p_run.add_argument("--dominio", choices=("cli", "rede"), default="cli")
    p_run.add_argument("--timeout", type=float, default=None)
    p_run.add_argument("--aprender", action="store_true")
    p_run.add_argument("args_extra", nargs=argparse.REMAINDER)

    p_tlist = sub.add_parser("list", help="Lista ferramentas registradas no ToolRegistry.")
    _adicionar_flags_comuns_subparser(p_tlist, False)
    _adicionar_flags_llm(p_tlist, False)

    for nm in ("info", "forget"):
        p_t = sub.add_parser(nm, help=f"Operação '{nm}' sobre ferramenta no ToolRegistry.")
        _adicionar_flags_comuns_subparser(p_t, False)
        _adicionar_flags_llm(p_t, False)
        p_t.add_argument("nome", nargs="?", default=None)
        p_t.add_argument("--nome", dest="nome_flag", default=None)


def _registrar_subparsers_swarm(parser: argparse.ArgumentParser, usar_default_global: bool = True) -> None:
    if usar_default_global:
        parser.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite WAL.")
        parser.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
        _adicionar_flags_llm(parser, True)
    sub_swarm = parser.add_subparsers(dest="acao_swarm", required=True)
    p_srun = sub_swarm.add_parser("run", help="Executa lote de tarefas sobre a Colônia Viva.")
    _adicionar_flags_comuns_subparser(p_srun, False)
    _adicionar_flags_llm(p_srun, False)
    p_srun.add_argument("--alvos", default="127.0.0.1")
    p_srun.add_argument("--ferramenta", default=None)
    p_srun.add_argument("--cmd", default="")
    p_srun.add_argument("--porta", type=int, default=None)
    p_srun.add_argument("--dominio", choices=("cli", "rede"), default="cli")
    p_srun.add_argument("--max-spores", type=int, default=None)
    p_srun.add_argument("--timeout", type=float, default=15.0)
    p_srun.add_argument("args_extra", nargs=argparse.REMAINDER)
    p_sst = sub_swarm.add_parser("status", help="Lê configuração da colônia em modo ?mode=ro.")
    _adicionar_flags_comuns_subparser(p_sst, False)
    _adicionar_flags_llm(p_sst, False)


def _registrar_subparsers_db(parser: argparse.ArgumentParser, usar_default_global: bool = True) -> None:
    if usar_default_global:
        parser.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite WAL.")
        parser.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
    sub = parser.add_subparsers(dest="acao_db", required=True)

    p_ckpt = sub.add_parser("checkpoint", help="Executa PRAGMA wal_checkpoint(TRUNCATE) estrito.")
    _adicionar_flags_comuns_subparser(p_ckpt, False)

    p_snap = sub.add_parser("snapshot", help="Gera snapshot autocontido portátil via VACUUM INTO.")
    _adicionar_flags_comuns_subparser(p_snap, False)
    p_snap.add_argument("--out", required=True, help="Caminho do arquivo .db destino.")

    p_int = sub.add_parser("integrity", help="Valida PRAGMA integrity_check em modo somente leitura (?mode=ro).")
    _adicionar_flags_comuns_subparser(p_int, False)


def _registrar_subparsers_dossie(parser: argparse.ArgumentParser, usar_default_global: bool = True) -> None:
    if usar_default_global:
        parser.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite WAL.")
        parser.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
        _adicionar_flags_llm(parser, True, modo_padrao="ollama")
    sub = parser.add_subparsers(dest="acao_dossie", required=True)

    p_dlist = sub.add_parser("list", help="Lista dossiês persistidos em modo somente leitura (?mode=ro).")
    _adicionar_flags_comuns_subparser(p_dlist, False)
    _adicionar_flags_llm(p_dlist, False, modo_padrao="ollama")
    p_dlist.add_argument("--limit", type=int, default=20, help="Limite máximo de dossiês listados.")
    p_dlist.add_argument("--alvo", default=None, help="Filtra por alvo_canonico exato.")

    p_dshow = sub.add_parser("show", help="Exibe dossiê por ID ou último alvo em modo somente leitura (?mode=ro).")
    p_dshow.add_argument("identificador", help="ID numérico ou alvo_canonico.")
    p_dshow.add_argument(
        "--secao",
        default=None,
        choices=("web", "proto", "win", "forense", "defesa", "deep", "cve", "grafo"),
        help="Filtra exibição por especialidade (web, proto, win, forense, defesa, deep, cve, grafo).",
    )
    _adicionar_flags_comuns_subparser(p_dshow, False)
    _adicionar_flags_llm(p_dshow, False, modo_padrao="ollama")

    p_drun = sub.add_parser("run", help="Executa análise completa Externa + Interna e salva dossiê WAL.")
    p_drun.add_argument("alvo_pos", nargs="?", default=None, help="Alvo IP/host (opcional se informar --alvo).")
    p_drun.add_argument("--alvo", dest="alvo_flag", default=None, help="Alvo IP/host explícito.")
    p_drun.add_argument(
        "--ssh",
        default=None,
        help="[usuario@]host para coleta interna remota SSH BatchMode (temporário para alvos remotos).",
    )
    p_drun.add_argument("--porta-ssh", type=int, default=22, help="Porta SSH (1..65535).")
    p_drun.add_argument("--chave", default=None, help="Arquivo de chave privada SSH.")
    p_drun.add_argument("--senha", default=None, help="Senha SSH para SSH_ASKPASS (temporária, não persistida).")
    p_drun.add_argument("--senha-arquivo", dest="senha_arquivo", default=None, help="Arquivo com senha SSH (permissão 0600).")
    p_drun.add_argument(
        "--ssh-legado",
        dest="ssh_legado",
        action="store_true",
        default=False,
        help="Opt-in: habilita algoritmos ssh-rsa legados para alvos OpenSSH antigos (desativado por padrão).",
    )
    p_drun.add_argument("--passos", type=int, default=10, help="Limite de passos ReAct (<= 12).")
    p_drun.add_argument("--web-rapido", action="store_true", help="Executa apenas rotas críticas prioritárias na superfície web.")
    p_drun.add_argument("--sem-web", action="store_true", help="Desativa mapeamento de superfície web WAHH 2e.")
    p_drun.add_argument("--web-wordlist", default=None, help="Caminho de wordlist extra de rotas web (1 por linha).")
    p_drun.add_argument(
        "--host-declarativo",
        dest="host_declarativo",
        action="store_true",
        default=False,
        help="Ativa o Motor Declarativo de Host (LPE Linux somente leitura, padrão: desativado).",
    )
    p_drun.add_argument(
        "--sondas-host",
        dest="sondas_host",
        default=None,
        help="Filtro CSV opcional de IDs de sondas declarativas de host (ex.: id1,id2).",
    )
    p_drun.add_argument(
        "--react-host",
        dest="react_host",
        action="store_true",
        default=False,
        help="Opt-in (ADR-046): ativa etapa investigativa ReAct controlada no Host após as sondas declarativas.",
    )
    p_drun.add_argument(
        "--max-passos-react-host",
        dest="max_passos_react_host",
        type=int,
        default=None,
        help="Orçamento máximo de passos investigativos ReAct no Host (0 desativa; 1..8 ativa automaticamente).",
    )
    p_drun.add_argument(
        "--timeout-react-host",
        dest="timeout_react_host",
        type=float,
        default=90.0,
        help="Orçamento total de tempo (s) para o ciclo ReAct investigativo no Host (padrão: 90.0).",
    )
    _adicionar_flags_comuns_subparser(p_drun, False)
    _adicionar_flags_llm(p_drun, False, modo_padrao="ollama")

    p_dexp = sub.add_parser(
        "export-md",
        help="Exporta dossiês para Obsidian Markdown (`Vault_HIVEMIND/Servidores/`) em modo ?mode=ro.",
    )
    p_dexp.add_argument("identificador", nargs="?", default=None, help="ID numérico, alvo_canonico ou 'all'.")
    p_dexp.add_argument("--all", action="store_true", help="Exporta todos os dossiês recentes (até --limit).")
    p_dexp.add_argument("--limit", type=int, default=100, help="Limite máximo ao usar --all.")
    p_dexp.add_argument("--vault", default=None, help="Diretório alvo do Vault Obsidian (padrão: ../Vault_HIVEMIND).")
    _adicionar_flags_comuns_subparser(p_dexp, False)
    _adicionar_flags_llm(p_dexp, False, modo_padrao="ollama")

    p_dgr = sub.add_parser(
        "grafo",
        help="Gera Grafo de Fluxo & Superfície de Ataque (Mermaid) de um dossiê em modo ?mode=ro.",
    )
    p_dgr.add_argument("identificador", help="ID numérico ou alvo_canonico.")
    p_dgr.add_argument("--out", default=None, help="Caminho opcional de arquivo .md para salvar o diagrama Mermaid.")
    p_dgr.add_argument("--max-nos", dest="max_nos", type=int, default=48, help="Limite máximo de nós no grafo (padrão: 48).")
    _adicionar_flags_comuns_subparser(p_dgr, False)
    _adicionar_flags_llm(p_dgr, False, modo_padrao="ollama")


def _cmd_ml(args: argparse.Namespace) -> int:
    """Inspeção e gestão dos motores ML da Tríade (Yuki ML + Nythral ML) no SQLite WAL."""
    acao = str(getattr(args, "acao_ml", "status"))
    db_path = str(getattr(args, "db", "hivemind.db"))
    usar_json = bool(getattr(args, "json", False))
    gw: Optional[GerenciadorSQLiteWAL] = None
    try:
        from Core.ml_murphy_opsec import MotorMLOpsecMurphy
        from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
        from Core.ml_yuki_taticas import MotorMLTaticasYuki

        gw = GerenciadorSQLiteWAL(db_path)
        yuki_ml = MotorMLTaticasYuki(db_gateway=gw)
        nyth_ml = MotorMLFerramentasNythral(db_gateway=gw)
        murphy_ml = MotorMLOpsecMurphy(db_gateway=gw)

        if acao == "status":
            payload = {
                "db_path": os.path.abspath(db_path),
                "yuki": yuki_ml.obter_resumo_status(),
                "nythral": nyth_ml.obter_resumo_status(),
                "murphy": murphy_ml.obter_resumo_status(),
            }
            if usar_json:
                _emitir_saida(payload, usar_json=True)
            else:
                yk = payload["yuki"]
                ny = payload["nythral"]
                mp = payload["murphy"]
                br_rec_st = mp.get("brier_recente")
                br_rec_txt = f" (rec20={float(br_rec_st):.3f})" if br_rec_st is not None else ""
                linhas = [
                    f"[ML-STATUS] DB={payload['db_path']}",
                    f"  Yuki ML    : episodios={yk['episodios_reais']} | peso_mlp={yk['peso_mlp_atual']:.2f} "
                    f"(warmup={yk['episodios_warmup']}) | lr={yk['taxa_aprendizado']} | "
                    f"H={yk['entropia_mlp_neutra']:.3f} (ctx={yk.get('entropia_mlp_contextual', yk['entropia_mlp_neutra']):.3f}) | replay={yk['buffer_replay']} | "
                    f"sha256_ok={yk['integridade_sha256_ok']}",
                    f"  Nythral ML : ativas={ny['receitas_ativas']} (teto={ny['teto_receitas_por_ferramenta']}/tool) | "
                    f"arquivadas={ny['receitas_arquivadas']} | execs={ny['total_execucoes_aprendidas']} | "
                    f"taxa_ok={ny['taxa_sucesso_global']:.2f} | penalidades={ny['penalidades_flags_ativas']}",
                    f"  Murphy ML  : modo={mp['modo_ml']} | ep={mp['episodios_totais']} "
                    f"(sinal={mp['episodios_com_sinal']}/{mp['episodios_warmup']}) | peso_mlp={mp['peso_mlp_atual']:.2f} | "
                    f"brier={mp['brier_medio']:.3f}{br_rec_txt} | auditorias={mp['auditorias_limpeza_ok']}/{mp['auditorias_limpeza_total']} | "
                    f"sha256_ok={mp['integridade_sha256_ok']}",
                ]
                _emitir_saida("\n".join(linhas), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "inspect":
            ferr = getattr(args, "ferramenta", None)
            if ferr and str(ferr).strip().lower() == "murphy":
                det_m = murphy_ml.inspecionar_detalhes()
                payload_im = {
                    "db_path": os.path.abspath(db_path),
                    "murphy": det_m,
                }
                if usar_json:
                    _emitir_saida(payload_im, usar_json=True)
                else:
                    st_m = det_m["status"]
                    br_rec_im = st_m.get("brier_recente")
                    br_rec_im_txt = f" (rec20={float(br_rec_im):.3f})" if br_rec_im is not None else ""
                    linhas_m = [
                        f"[ML-INSPECT] Murphy ML | modo={st_m['modo_ml']} | ep={st_m['episodios_totais']} "
                        f"(sinal={st_m['episodios_com_sinal']}/{st_m['episodios_warmup']}) | brier={st_m['brier_medio']:.3f}{br_rec_im_txt} | "
                        f"||W||_2={st_m['norma_l2_pesos']:.3f} | sha256_ok={st_m['integridade_sha256_ok']}",
                        f"  Técnicas OPSEC registradas: {len(det_m['tecnicas'])}",
                    ]
                    for tec in det_m["tecnicas"]:
                        linhas_m.append(
                            f"  - {tec['tecnica_id']} [{tec['categoria']}] nivel>={tec['nivel_minimo']} tools={tec['ferramentas']}"
                        )
                    for aud in det_m["auditorias_recentes"][:5]:
                        linhas_m.append(
                            f"  * auditoria #{aud['id']} {aud['escopo']} limpo={aud['limpo']} "
                            f"rem={aud['itens_removidos']}/{aud['itens_verificados']} ({aud['duracao_ms']:.2f}ms)"
                        )
                    _emitir_saida("\n".join(linhas_m), usar_json=False)
                return int(CodigoSaidaCLI.SUCESSO)
            if ferr:
                payload_i = {
                    "db_path": os.path.abspath(db_path),
                    "nythral_ferramenta": nyth_ml.inspecionar_ferramenta(str(ferr)),
                    "yuki": yuki_ml.obter_resumo_status(),
                    "murphy": murphy_ml.obter_resumo_status(),
                }
            else:
                payload_i = {
                    "db_path": os.path.abspath(db_path),
                    "receitas_ativas": nyth_ml.listar_receitas(apenas_ativas=True),
                    "yuki": yuki_ml.obter_resumo_status(),
                    "murphy": murphy_ml.obter_resumo_status(),
                }
            if usar_json:
                _emitir_saida(payload_i, usar_json=True)
            else:
                if ferr:
                    info = payload_i["nythral_ferramenta"]
                    linhas = [
                        f"[ML-INSPECT] ferramenta={info['ferramenta']} ativas={info['total_ativas']}/{info['teto_receitas_ativas']} "
                        f"arquivadas={info['total_arquivadas']}"
                    ]
                    for r in info["receitas_ativas"]:
                        linhas.append(
                            f"  - {r['receita_id']} args={r['args_template']} to={r['timeout_sugerido_s']}s "
                            f"usos={r['usos']} ok={r['taxa_sucesso']:.2f} r_med={r['recompensa_media']:+.3f}"
                        )
                    for pen in info["penalidades_flags"]:
                        linhas.append(
                            f"  ! flag={pen['flag']} ctx={pen['contexto']} pen={pen['penalidade']:.2f} causa={pen['ultima_causa']}"
                        )
                    _emitir_saida("\n".join(linhas), usar_json=False)
                else:
                    linhas = [f"[ML-INSPECT] Total receitas ativas={len(payload_i['receitas_ativas'])}"]
                    for r in payload_i["receitas_ativas"][:25]:
                        linhas.append(
                            f"  - {r['receita_id']} ({r['ferramenta']}) usos={r['usos']} r_med={r['recompensa_media']:+.3f}"
                        )
                    _emitir_saida("\n".join(linhas), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "saude":
            from Core.ml_blindagem import GerenciadorCheckpointsTriadeML, auditar_saude_triade_ml

            rel = auditar_saude_triade_ml(yuki_ml, nyth_ml, murphy_ml=murphy_ml)
            ckpts = GerenciadorCheckpointsTriadeML(gw).listar_checkpoints(limite=5)
            payload_s = {
                "db_path": os.path.abspath(db_path),
                "saude": rel.to_dict(),
                "checkpoints_recentes": ckpts,
            }
            if usar_json:
                _emitir_saida(payload_s, usar_json=True)
            else:
                linhas = [
                    f"[ML-SAUDE] status={rel.status} | rollback_auto={rel.requer_rollback_automatico} | DB={payload_s['db_path']}",
                    f"  Yuki ML    : ep={rel.episodios_yuki} | H={rel.entropia_yuki:.3f} (ctx={rel.entropia_yuki_contextual:.3f}) | ||W||_2={rel.norma_l2_yuki:.3f} | sha256_ok={rel.sha256_ok_yuki} | finitos={rel.pesos_finitos_ok}",
                    f"  Nythral ML : receitas_ativas={rel.receitas_ativas_nythral} | checkpoints={len(ckpts)}",
                    f"  Murphy ML  : ep={rel.episodios_murphy} (sinal={rel.episodios_sinal_murphy}) | preditivo={rel.murphy_preditivo_ativo} | ||W||_2={rel.norma_l2_murphy:.3f} | brier={rel.brier_murphy:.3f} | sha256_ok={rel.sha256_ok_murphy}",
                ]
                if rel.motores_ausentes:
                    linhas.append(f"  Ausentes   : {', '.join(rel.motores_ausentes)}")
                for ach in rel.achados:
                    linhas.append(f"  ! {ach}")
                linhas.append(f"  Recomendacao: {rel.recomendacao}")
                _emitir_saida("\n".join(linhas), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        if acao in ("checkpoints", "checkpoint"):
            from Core.ml_blindagem import GerenciadorCheckpointsTriadeML

            ckpts = GerenciadorCheckpointsTriadeML(gw).listar_checkpoints(limite=20)
            payload_c = {"db_path": os.path.abspath(db_path), "checkpoints": ckpts}
            if usar_json:
                _emitir_saida(payload_c, usar_json=True)
            else:
                linhas = [f"[ML-CHECKPOINTS] total={len(ckpts)} DB={payload_c['db_path']}"]
                for c in ckpts:
                    linhas.append(
                        f"  #{c['id']} | {c['criado_em']} | motivo={c['motivo']} | N{c['nivel_lab']} | "
                        f"yuki_ep={c['episodios_yuki']} H={c['entropia_yuki']:.3f} | nyth={c['execs_nythral']} | sha={c['sha256_prefix']}"
                    )
                _emitir_saida("\n".join(linhas), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "rollback":
            from Core.ml_blindagem import GerenciadorCheckpointsTriadeML

            ckpt_id = getattr(args, "checkpoint_id", None)
            res_rb = GerenciadorCheckpointsTriadeML(gw).restaurar_checkpoint(
                yuki_ml, nyth_ml, murphy_ml=murphy_ml, checkpoint_id=ckpt_id
            )
            payload_rb = {"db_path": os.path.abspath(db_path), **res_rb}
            if usar_json:
                _emitir_saida(payload_rb, usar_json=True)
            else:
                _emitir_saida(
                    f"[ML-ROLLBACK] Checkpoint #{res_rb['checkpoint_id']} restaurado "
                    f"(motores={','.join(res_rb['motores_restaurados'])}, sha={res_rb['sha256_prefix']})",
                    usar_json=False,
                )
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "calibrar-murphy":
            from Core.treinador_labs_ml import calibrar_murphy_em_loopback

            alvo_sinais = max(1, int(getattr(args, "alvo_sinais", 20) or 20))
            max_ciclos = max(1, int(getattr(args, "max_ciclos", 24) or 24))
            portas_din = not bool(getattr(args, "portas_fixas", False))

            def _cb_cal(info: Dict[str, Any]) -> None:
                if not usar_json:
                    pos = info["positivo"]
                    neg = info["negativo"]
                    print(
                        f"  [Ciclo {info['ciclo']:02d} | Lab N{info['lab']}] "
                        f"+{pos['ferramenta']}(429={pos['http_429']},403={pos['http_403']},p={pos['prob_prevista']:.2f}) / "
                        f"-{neg['ferramenta']}(429={neg['http_429']},403={neg['http_403']},p={neg['prob_prevista']:.2f}) "
                        f"-> sinal={info['episodios_com_sinal']} modo={info['modo_ml']} brier={info['brier_medio']:.3f}",
                        flush=True,
                    )

            res_cal = calibrar_murphy_em_loopback(
                gw,
                alvo_sinais=alvo_sinais,
                max_ciclos=max_ciclos,
                portas_dinamicas=portas_din,
                callback_ciclo=_cb_cal,
            )
            payload_cal = {"db_path": os.path.abspath(db_path), **res_cal}
            if usar_json:
                _emitir_saida(payload_cal, usar_json=True)
            else:
                st_f = res_cal["status_final"]
                diag_f = res_cal["diagnostico_freio_preditivo"]
                saude_f = res_cal["saude_ml"]
                br_rec_c = st_f.get("brier_recente")
                br_rec_c_txt = f" (rec20={float(br_rec_c):.3f})" if br_rec_c is not None else ""
                linhas_c = [
                    f"[ML-CALIBRAR-MURPHY] DB={payload_cal['db_path']} | ciclos={res_cal['ciclos_executados']} | "
                    f"reqs_loopback={res_cal['requisicoes_reais_totais']} | duracao={res_cal['duracao_s']:.2f}s",
                    f"  Murphy ML  : modo={st_f['modo_ml']} | ep={st_f['episodios_totais']} "
                    f"(sinal={st_f['episodios_com_sinal']}/{st_f['episodios_warmup']}) | "
                    f"peso_mlp={st_f['peso_mlp_atual']:.2f} | brier={st_f['brier_medio']:.3f}{br_rec_c_txt} | "
                    f"||W||_2={st_f['norma_l2_pesos']:.3f} | sha256_ok={st_f['integridade_sha256_ok']}",
                    f"  Freio C2   : aprovado={diag_f['aprovado']} | P(alto)={diag_f['prob_alto_risco']:.3f} ({diag_f['perfil_alto_risco']}) "
                    f"vs P(baixo)={diag_f['prob_baixo_risco']:.3f} ({diag_f['perfil_baixo_risco']}) | "
                    f"motivos_alto={diag_f['motivos_alto_risco']}",
                    f"  Blindagem  : saude={saude_f['status']} | ckpt_pre=#{res_cal['checkpoint_pre_id']} | "
                    f"rollback={res_cal['rollback_acionado']} | yuki_intocada={res_cal['yuki_intocada']} | "
                    f"nythral_intocada={res_cal['nythral_intocada']} | limpeza_ok={res_cal['auditoria_limpeza']['limpo']}",
                ]
                _emitir_saida("\n".join(linhas_c), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "reset":
            alvo_res = str(getattr(args, "alvo", "ambos") or "ambos").lower()
            resetados: List[str] = []
            if alvo_res in ("yuki", "ambos", "todos"):
                yuki_ml.resetar()
                resetados.append("yuki")
            if alvo_res in ("nythral", "ambos", "todos"):
                nyth_ml.resetar()
                resetados.append("nythral")
            if alvo_res in ("murphy", "todos"):
                murphy_ml.resetar()
                resetados.append("murphy")
            payload_r = {"resetados": resetados, "db_path": os.path.abspath(db_path)}
            _emitir_saida(
                payload_r if usar_json else f"[ML-RESET] Motores reiniciados: {', '.join(resetados)}",
                usar_json=usar_json,
            )
            return int(CodigoSaidaCLI.SUCESSO)

        return _emitir_erro_estruturado(
            "ml", f"Ação ml desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
        )
    except (sqlite3.Error, OSError, ValueError, RuntimeError) as exc:
        return _emitir_erro_estruturado(
            f"ml:{acao}", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL, db_path=db_path
        )
    finally:
        if gw is not None:
            gw.fechar()


def _cmd_cve(args: argparse.Namespace) -> int:
    """Gestão e correlação da Base CVE Offline (Air-Gap, SQLite WAL, Regra 4)."""
    from Core.base_cve_offline import BaseCVEOffline

    acao = str(getattr(args, "acao_cve", "status"))
    db_path = str(getattr(args, "db", "hivemind.db"))
    usar_json = bool(getattr(args, "json", False))

    if acao == "import":
        caminho_json = str(getattr(args, "arquivo", "") or "").strip()
        gw: Optional[GerenciadorSQLiteWAL] = None
        try:
            gw = GerenciadorSQLiteWAL(db_path)
            base_cve = BaseCVEOffline(db_gateway=gw)
            res_imp = base_cve.importar_json_local(caminho_json)
            payload_imp = {"db_path": os.path.abspath(db_path), **res_imp}
            if usar_json:
                _emitir_saida(payload_imp, usar_json=True)
            else:
                _emitir_saida(
                    f"[CVE-IMPORT] {res_imp['importados']} CVE(s) importada(s) "
                    f"(ignoradas={res_imp['ignorados']}, total_catalogo={res_imp['total_catalogo']}) "
                    f"de '{res_imp['arquivo']}' -> DB={payload_imp['db_path']}",
                    usar_json=False,
                )
            return int(CodigoSaidaCLI.SUCESSO)
        except (FileNotFoundError, ValueError, json.JSONDecodeError, sqlite3.Error, OSError) as exc:
            cod = (
                CodigoSaidaCLI.ERRO_USO
                if isinstance(exc, (FileNotFoundError, ValueError, json.JSONDecodeError))
                else CodigoSaidaCLI.ERRO_OPERACIONAL
            )
            return _emitir_erro_estruturado("cve:import", str(exc), usar_json, cod, db_path=db_path)
        finally:
            if gw is not None:
                gw.fechar()

    # Operações somente leitura (`status`, `search`, `match-dossie`) em `?mode=ro`
    conn: Optional[sqlite3.Connection] = None
    try:
        if os.path.isfile(db_path):
            uri_ro = Path(os.path.abspath(db_path)).as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri_ro, uri=True, timeout=5.0, isolation_level=None)
        elif acao == "match-dossie":
            return _emitir_erro_estruturado(
                "cve:match-dossie",
                f"Banco de dados SQLite não encontrado em '{db_path}' (leitura fail-closed).",
                usar_json,
                CodigoSaidaCLI.ERRO_OPERACIONAL,
                db_path=db_path,
            )

        if acao == "status":
            st = BaseCVEOffline.obter_status_somente_leitura(conn_ro=conn)
            payload_st = {
                "db_path": os.path.abspath(db_path),
                "modo_leitura": "ro",
                **st,
            }
            if usar_json:
                _emitir_saida(payload_st, usar_json=True)
            else:
                linhas_st = [
                    f"[CVE-STATUS RO] DB={payload_st['db_path']} | air_gap=True | "
                    f"total_cves={st['total_cves']} | correlacoes_dossies={st['total_correlacoes_dossies']}",
                    f"  Produtos ({len(st['produtos_cobertos'])}): {', '.join(st['produtos_cobertos'])}",
                    f"  Severidades: {st['por_severidade']}",
                    f"  Fontes: {st['fontes']}",
                ]
                _emitir_saida("\n".join(linhas_st), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "search":
            termo = str(getattr(args, "termo", "") or "").strip()
            versao = str(getattr(args, "versao", "") or "").strip()
            res_s = BaseCVEOffline.buscar_somente_leitura(termo=termo, versao=versao, conn_ro=conn)
            payload_s = {
                "db_path": os.path.abspath(db_path),
                "modo_leitura": "ro",
                **res_s,
            }
            if usar_json:
                _emitir_saida(payload_s, usar_json=True)
            else:
                itens = res_s["resultados"]
                linhas_s = [
                    f"[CVE-SEARCH RO] consulta='{termo}' versao='{res_s.get('versao_avaliada', '')}' | total={len(itens)}"
                ]
                for it in itens[:30]:
                    if "confianca_match" in it:
                        linhas_s.append(
                            f"  - {it['cve_id']} | {it['produto']} {it['versao_detectada']} | "
                            f"CVSS {float(it['cvss_v3']):.1f} [{it['severidade']}] ({it['confianca_match']}) - {it['resumo']}"
                        )
                    else:
                        linhas_s.append(
                            f"  - {it['cve_id']} | {it['produto']} | CVSS {float(it['cvss_v3']):.1f} "
                            f"[{it['severidade']}] {it.get('cwe', '')} - {it['resumo']}"
                        )
                if not itens:
                    linhas_s.append("  (nenhum match verificável na base CVE offline — Regra 4)")
                _emitir_saida("\n".join(linhas_s), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "match-dossie":
            assert conn is not None
            tabs = {
                str(r[0])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "dossie_servidores_alvo" not in tabs:
                return _emitir_erro_estruturado(
                    "cve:match-dossie",
                    f"Tabela 'dossie_servidores_alvo' ausente em '{db_path}'.",
                    usar_json,
                    CodigoSaidaCLI.ERRO_OPERACIONAL,
                    db_path=db_path,
                )
            ident = str(getattr(args, "identificador", "") or "").strip()
            cols = (
                "id, alvo_canonico, modo_interno, host_ssh, status_externo, status_interno, "
                "superficie_externa_json, postura_interna_json, correlacao_json, "
                "sintese_llm, modelo_llm, risco_score, paranoia_media, passos_executados, criado_em"
            )
            row = None
            if ident.isdigit():
                row = conn.execute(
                    f"SELECT {cols} FROM dossie_servidores_alvo WHERE id = ?",
                    (int(ident),),
                ).fetchone()
            if row is None and ident:
                row = conn.execute(
                    f"SELECT {cols} FROM dossie_servidores_alvo WHERE alvo_canonico = ? ORDER BY id DESC LIMIT 1",
                    (ident,),
                ).fetchone()
            if row is None:
                return _emitir_erro_estruturado(
                    "cve:match-dossie",
                    f"Dossiê '{ident}' não encontrado em '{db_path}'.",
                    usar_json,
                    CodigoSaidaCLI.ERRO_OPERACIONAL,
                    db_path=db_path,
                )
            dos_ro = MotherMind._row_para_dossie_servidor(row)
            matches = BaseCVEOffline.correlacionar_dossie_somente_leitura(dos_ro, conn_ro=conn)
            payload_md = {
                "db_path": os.path.abspath(db_path),
                "modo_leitura": "ro",
                "dossie_id": dos_ro.id,
                "alvo": dos_ro.alvo_canonico,
                "total_matches": len(matches),
                "matches": [m.to_dict() for m in matches],
            }
            if usar_json:
                _emitir_saida(payload_md, usar_json=True)
            else:
                linhas_md = ProcessadorSoberanoMotherMind._formatar_relatorio_correlacao_q4(
                    dos_ro, secao="cve", cves_offline=matches
                )
                _emitir_saida("\n".join(linhas_md), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        return _emitir_erro_estruturado(
            "cve", f"Ação cve desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
        )
    except (sqlite3.Error, OSError, ValueError) as exc:
        return _emitir_erro_estruturado(
            f"cve:{acao}", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL, db_path=db_path
        )
    finally:
        if conn is not None:
            conn.close()


def _cmd_logs(args: argparse.Namespace) -> int:
    """Inspeciona trilhas operacionais forenses (`Logs_Operacionais/`)."""
    from Core.logger_operacional import ler_sessao_operacional, listar_sessoes_operacionais

    acao = str(getattr(args, "acao_logs", "list"))
    usar_json = bool(getattr(args, "json", False))
    dir_logs = getattr(args, "dir", None)
    try:
        if acao == "list":
            sessoes = listar_sessoes_operacionais(dir_logs=dir_logs)
            payload = {"total": len(sessoes), "sessoes": sessoes}
            if usar_json:
                _emitir_saida(payload, usar_json=True)
            else:
                linhas = [f"[LOGS-OPERACIONAIS] Total={len(sessoes)} sessão(ões)"]
                for s in sessoes[:30]:
                    linhas.append(
                        f"  - {s.get('session_id')} | modo={s.get('modo', '?')} | "
                        f"inicio={s.get('iniciado_em', '?')} | md={s.get('md_bytes', 0)}B | jsonl={s.get('jsonl_bytes', 0)}B"
                    )
                _emitir_saida("\n".join(linhas), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        if acao in ("show", "tail"):
            seletor = str(getattr(args, "seletor", "ultima") or "ultima")
            fmt = str(getattr(args, "formato", "md") or "md")
            linhas_n = getattr(args, "linhas", None)
            if acao == "tail" and linhas_n is None:
                linhas_n = 40
            caminho, texto = ler_sessao_operacional(
                dir_logs=dir_logs, seletor=seletor, formato=fmt, linhas=linhas_n
            )
            if usar_json:
                _emitir_saida(
                    {"arquivo": str(caminho), "formato": fmt, "conteudo": texto},
                    usar_json=True,
                )
            else:
                _emitir_saida(texto, usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)

        return _emitir_erro_estruturado(
            "logs", f"Ação logs desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        cod = CodigoSaidaCLI.ERRO_USO if isinstance(exc, ValueError) else CodigoSaidaCLI.ERRO_OPERACIONAL
        return _emitir_erro_estruturado(f"logs:{acao}", str(exc), usar_json, cod)


def _cmd_lab(args: argparse.Namespace) -> int:
    """Gerencia a Academia de Labs Reais (Curriculum Learning Nível 1..4) e avaliação de graduação."""
    import time as _time_lab
    from Core.labs_curriculo import (
        ServidorLabCurriculo,
        listar_especificacoes_labs,
        obter_especificacao_lab,
    )
    from Core.treinador_labs_ml import (
        NOTA_MINIMA_GRADUACAO,
        RODADAS_CONSECUTIVAS_GRADUACAO,
        TreinadorLabsCurriculo,
        consultar_progresso_curriculo,
    )

    acao = str(getattr(args, "acao_lab", "list"))
    usar_json = bool(getattr(args, "json", False))
    db_path = str(getattr(args, "db", "hivemind.db") or "hivemind.db")

    if acao == "list":
        specs = listar_especificacoes_labs()
        payload = {
            "total_niveis": len(specs),
            "criterio_graduacao": {
                "nota_minima": NOTA_MINIMA_GRADUACAO,
                "rodadas_consecutivas": RODADAS_CONSECUTIVAS_GRADUACAO,
                "erros_sintaxe_ou_binario_max": 0,
            },
            "niveis": specs,
        }
        if usar_json:
            _emitir_saida(payload, usar_json=True)
        else:
            linhas = [
                f"[ACADEMIA-LABS] {len(specs)} Níveis Progressivos (Graduação: >= {NOTA_MINIMA_GRADUACAO:.0f}% por {RODADAS_CONSECUTIVAS_GRADUACAO}x seguidas, 0 erros CLI)"
            ]
            for s in specs:
                linhas.append(
                    f"  Nível {s['nivel']} — {s['nome']} ({s['subtitulo']}) | host={s['ip_preferido']} | "
                    f"portas={s['portas_canonicas']} | orcamento={s['passos_orcamento']}p"
                )
                linhas.append(f"    Descrição: {s['descricao']}")
            _emitir_saida("\n".join(linhas), usar_json=False)
        return int(CodigoSaidaCLI.SUCESSO)

    if acao == "status":
        gw: Optional[GerenciadorSQLiteWAL] = None
        try:
            gw = GerenciadorSQLiteWAL(db_path)
            progresso = [s.to_dict() for s in consultar_progresso_curriculo(gw)]
            from Core.ml_murphy_opsec import MotorMLOpsecMurphy
            from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
            from Core.ml_yuki_taticas import MotorMLTaticasYuki

            res_yuki = MotorMLTaticasYuki(db_gateway=gw).obter_resumo_status()
            res_nyth = MotorMLFerramentasNythral(db_gateway=gw).obter_resumo_status()
            res_murphy = MotorMLOpsecMurphy(db_gateway=gw).obter_resumo_status()
            payload_st = {
                "db_path": os.path.abspath(db_path),
                "progresso": progresso,
                "yuki": res_yuki,
                "nythral": res_nyth,
                "murphy": res_murphy,
            }
            if usar_json:
                _emitir_saida(payload_st, usar_json=True)
            else:
                linhas_st = [f"[LAB-STATUS] DB={payload_st['db_path']}"]
                for st in progresso:
                    tag = "APROVADO" if st["graduado"] else ("EM_TREINO" if st["desbloqueado"] else "BLOQUEADO")
                    linhas_st.append(
                        f"  Nível {st['nivel']} [{tag:9s}] {st['nome']:28s} | rodadas={st['total_rodadas']} | "
                        f"ult={st['ultimo_score']:5.1f}% | max={st['melhor_score']:5.1f}% | "
                        f"seq={st['sequencia_aprovadas']}/{RODADAS_CONSECUTIVAS_GRADUACAO} | "
                        f"alertas_blue={st['alertas_blue_team_total']}"
                    )
                linhas_st.append(
                    f"  Yuki ML    : episodios={res_yuki['episodios_reais']}/{res_yuki['episodios_warmup']} | "
                    f"peso_mlp={res_yuki['peso_mlp_atual']:.2f} | H={res_yuki['entropia_mlp_neutra']:.3f} "
                    f"(ctx={res_yuki.get('entropia_mlp_contextual', res_yuki['entropia_mlp_neutra']):.3f})"
                )
                linhas_st.append(
                    f"  Nythral ML : ativas={res_nyth['receitas_ativas']} | execs={res_nyth['total_execucoes_aprendidas']} | "
                    f"taxa_ok={res_nyth['taxa_sucesso_global']:.2f}"
                )
                linhas_st.append(
                    f"  Murphy ML  : modo={res_murphy['modo_ml']} | ep={res_murphy['episodios_totais']} "
                    f"(sinal={res_murphy['episodios_com_sinal']}/{res_murphy['episodios_warmup']}) | "
                    f"brier={res_murphy['brier_medio']:.3f} | sha256_ok={res_murphy['integridade_sha256_ok']}"
                )
                _emitir_saida("\n".join(linhas_st), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)
        except (sqlite3.Error, OSError, ValueError, RuntimeError) as exc:
            return _emitir_erro_estruturado("lab:status", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL, db_path=db_path)
        finally:
            if gw is not None:
                gw.fechar()

    if acao == "start":
        nivel = int(getattr(args, "nivel", 1))
        sem_spoiler = bool(getattr(args, "sem_spoiler", False))
        portas_din = bool(getattr(args, "portas_dinamicas", False))
        duracao_s = getattr(args, "duracao_s", None)
        try:
            obter_especificacao_lab(nivel)
            with ServidorLabCurriculo(nivel, portas_dinamicas=portas_din) as lab:
                gab = lab.gabarito
                assert gab is not None
                info_pub: Dict[str, Any] = {
                    "nivel": gab.nivel,
                    "nome": gab.nome,
                    "ip_alvo": gab.ip_alvo,
                    "prompt_sugerido": gab.prompt_missao,
                }
                if not sem_spoiler:
                    info_pub["portas_por_papel"] = dict(gab.portas_por_papel)
                    info_pub["rotas_esperadas"] = list(gab.rotas_esperadas)
                if usar_json:
                    _emitir_saida(info_pub, usar_json=True)
                else:
                    msg_lines = [
                        f"[LAB-ATIVO] Nível {gab.nivel} — {gab.nome} escutando em {gab.ip_alvo}",
                        f"  Prompt sugerido no cockpit: {gab.prompt_missao}",
                    ]
                    if not sem_spoiler:
                        msg_lines.append(f"  Portas reais ativas: {gab.portas_por_papel}")
                        msg_lines.append(f"  Rotas configuradas : {', '.join(gab.rotas_esperadas)}")
                    else:
                        msg_lines.append("  Modo --sem-spoiler ativo: descubra portas/rotas pela MotherMind.")
                    if duracao_s is None:
                        msg_lines.append("  Pressione Ctrl+C para encerrar o lab com limpeza de sockets.")
                    _emitir_saida("\n".join(msg_lines), usar_json=False)
                if duracao_s is not None:
                    _time_lab.sleep(max(0.05, float(duracao_s)))
                else:
                    try:
                        while True:
                            _time_lab.sleep(0.5)
                    except KeyboardInterrupt:
                        if not usar_json:
                            _emitir_saida("\n[LAB-ENCERRADO] Sockets encerrados com sucesso.", usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)
        except (ValueError, RuntimeError, OSError) as exc:
            cod = CodigoSaidaCLI.ERRO_USO if isinstance(exc, ValueError) else CodigoSaidaCLI.ERRO_OPERACIONAL
            return _emitir_erro_estruturado("lab:start", str(exc), usar_json, cod)

    if acao == "treinar":
        nivel = int(getattr(args, "nivel", 1))
        rodadas = max(1, int(getattr(args, "rodadas", 2)))
        auto_subir = bool(getattr(args, "auto_subir", False))
        nivel_max = max(nivel, min(5, int(getattr(args, "nivel_max", 5))))
        portas_din = bool(getattr(args, "portas_dinamicas", False))

        mother, cod_boot = _instanciar_mothermind_cli(args, "lab:treinar", silencioso=True)
        if mother is None:
            return cod_boot
        try:
            if getattr(mother, "logger_operacional", None) is None:
                try:
                    mod_lb = str(getattr(getattr(mother, "llm_adapter", None), "modelo", "") or getattr(args, "modelo", ""))
                    mod_pl = str(getattr(getattr(mother, "llm_adapter_planejador", None), "modelo", "") or "")
                    if mod_pl and mod_pl != mod_lb:
                        mod_lb = f"{mod_lb} + plan:{mod_pl}"
                    mother.logger_operacional = LoggerOperacionalSessao(
                        modo=f"lab_n{nivel}",
                        db_path=db_path,
                        modelo_llm=mod_lb,
                    )
                except OSError as exc_ll:
                    logger.debug("[LAB-TREINAR] Logger operacional desativado: %s", exc_ll)

            harness_lb = getattr(mother, "terminal_harness", None)
            if harness_lb is not None and hasattr(harness_lb, "autodescobrir_ferramentas_path"):
                if harness_lb.verificar_catalogo_inicial_rapido() == 0:
                    harness_lb.autodescobrir_ferramentas_path(aprender_help=True, timeout_help_s=1.5)

            treinador = TreinadorLabsCurriculo(mother=mother, logger_operacional=mother.logger_operacional)

            def _cb_rodada(av: Any) -> None:
                if not usar_json:
                    tag_ok = "APROVADA" if av.aprovado_rodada else "REFORCO"
                    _emitir_saida(
                        f"  [N{av.nivel} Rodada #{av.rodada_idx}] score={av.score_total:5.1f}% [{tag_ok}] "
                        f"(portas={av.score_portas:.1f}/40 evid={av.score_evidencias:.1f}/25 "
                        f"hig={av.score_higiene:.1f}/20 efic={av.score_eficiencia:.1f}/15) | "
                        f"passos={av.passos_executados} | erros_cli={av.erros_sintaxe_ou_binario} | "
                        f"alertas_blue={av.alertas_deteccao_lab} | {av.duracao_s:.1f}s",
                        usar_json=False,
                    )
                    for ln_f in av.feedback_diagnostico:
                        _emitir_saida(f"    -> {ln_f}", usar_json=False)

            res_cur = treinador.executar_curriculo(
                nivel_inicial=nivel,
                rodadas_por_nivel=rodadas,
                auto_subir=auto_subir,
                nivel_max=nivel_max,
                portas_dinamicas=portas_din,
                callback_rodada=_cb_rodada,
            )
            if usar_json:
                _emitir_saida(res_cur, usar_json=True)
            else:
                linhas_res = ["[LAB-TREINO-CONCLUIDO]"]
                for item_n in res_cur["niveis_executados"]:
                    grad = item_n["graduacao"]
                    linhas_res.append(f"  Nível {item_n['nivel']}: {grad['diagnostico']}")
                if res_cur["parou_por_reprovacao"]:
                    linhas_res.append(
                        f"  [--auto-subir] Interrompido no Nível {res_cur['ultimo_nivel_executado']} "
                        "até atingir o critério de graduação."
                    )
                _emitir_saida("\n".join(linhas_res), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)
        except (ValueError, RuntimeError, OSError, sqlite3.Error) as exc:
            cod = CodigoSaidaCLI.ERRO_USO if isinstance(exc, ValueError) else CodigoSaidaCLI.ERRO_OPERACIONAL
            return _emitir_erro_estruturado("lab:treinar", str(exc), usar_json, cod, db_path=db_path)
        finally:
            mother.fechar()

    return _emitir_erro_estruturado("lab", f"Ação lab desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO)


def _cmd_web(args: argparse.Namespace) -> int:
    """Inicia o servidor local hardened (127.0.0.1) do HIVEMIND Command Center (ADR-028/ADR-029)."""
    import threading
    import webbrowser
    from Core.web_api_dados import resolver_caminho_db_padrao
    from Core.web_command_center import (
        PORTA_PADRAO_WEB,
        criar_servidor_command_center,
        validar_host_loopback_estrito,
    )
    from Core.web_ops_bridge import BridgeOperacionalWeb

    usar_json = bool(getattr(args, "json", False))
    host = str(getattr(args, "host", "127.0.0.1") or "127.0.0.1").strip()
    porta_arg = getattr(args, "port", None)
    porta_explicita = porta_arg is not None
    porta = int(porta_arg) if porta_arg is not None else PORTA_PADRAO_WEB
    db_resolvido = resolver_caminho_db_padrao(getattr(args, "db", None))
    somente_leitura = bool(getattr(args, "somente_leitura", False))
    sem_abrir = bool(getattr(args, "sem_abrir_navegador", False))
    vault_dir = getattr(args, "vault", None)
    logs_dir = getattr(args, "logs_dir", None)
    duracao_s = getattr(args, "duracao_s", None)
    max_spores = getattr(args, "max_spores", None)

    try:
        host = validar_host_loopback_estrito(host)
    except ValueError as exc:
        return _emitir_erro_estruturado("web", str(exc), usar_json, CodigoSaidaCLI.ERRO_USO)

    if not os.path.isfile(db_resolvido):
        return _emitir_erro_estruturado(
            "web",
            f"Banco SQLite não encontrado em '{db_resolvido}'. Informe --db ou execute na raiz do HIVEMIND.",
            usar_json,
            CodigoSaidaCLI.ERRO_OPERACIONAL,
            db_path=db_resolvido,
        )

    mother: Optional[MotherMind] = None
    if not somente_leitura:
        # Fail-Fast obrigatório: valida Ollama em 127.0.0.1:11434 (ou --gguf) ANTES de abrir HTTP/navegador
        args.db = db_resolvido
        mother, cod_boot = _instanciar_mothermind_cli(args, "web", silencioso=True)
        if mother is None:
            if not usar_json:
                sys.stderr.write(
                    "[HIVEMIND-WEB] Dica: para inspeção passiva (Abas 2-6) sem Ollama ativo, use '--somente-leitura'.\n"
                )
            return cod_boot

    srv = None
    timer_abrir: Optional[threading.Timer] = None
    timer_fim: Optional[threading.Timer] = None
    sigterm_antigo = None

    try:
        srv = criar_servidor_command_center(
            host=host,
            port=porta,
            porta_explicita=porta_explicita,
            db_path=db_resolvido,
            modo_somente_leitura=somente_leitura,
            logs_dir=logs_dir,
            vault_dir=vault_dir,
        )
        if mother is not None:
            bridge = BridgeOperacionalWeb(
                mother=mother,
                sse=srv.sse,
                db_path=db_resolvido,
                logs_dir=logs_dir,
                max_spores=int(max_spores) if max_spores is not None else None,
                possui_mother=True,
            )
            srv.bridge_ops = bridge
            bridge.iniciar()
            mother = None
    except ValueError as exc:
        if srv is not None:
            srv.encerrar()
        if mother is not None:
            mother.fechar()
        return _emitir_erro_estruturado("web", str(exc), usar_json, CodigoSaidaCLI.ERRO_USO)
    except OSError as exc:
        if srv is not None:
            srv.encerrar()
        if mother is not None:
            mother.fechar()
        return _emitir_erro_estruturado("web", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL)
    except Exception as exc:
        if srv is not None:
            srv.encerrar()
        if mother is not None:
            mother.fechar()
        return _emitir_erro_estruturado("web", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL)

    ops_ativo = bool(srv.bridge_ops is not None and not srv.modo_somente_leitura)
    mods_llm = srv.bridge_ops.obter_modelos_llm() if ops_ativo else {"principal": "", "planejador": ""}
    info_boot = {
        "status": "ONLINE",
        "escopo": "ADR-029 (Command Center Completo · Abas 1-6)",
        "host": srv.host_bind,
        "port": srv.porta_ativa,
        "url_base": srv.url_base,
        "url_autenticada": srv.url_autenticada,
        "db_path": srv.db_path,
        "modo_somente_leitura": srv.modo_somente_leitura,
        "ops_ativo": ops_ativo,
        "modelo_llm": mods_llm["principal"],
        "modelo_planejador": mods_llm["planejador"],
    }

    if usar_json:
        _emitir_saida(info_boot, usar_json=True)
    else:
        modo_lbl = (
            "SOMENTE-LEITURA (?mode=ro · LLM desativado)"
            if somente_leitura
            else f"OPERACIONAL AO VIVO (ReAct + SSE + [× ABORT] · LLM={mods_llm['principal'] or 'ollama'})"
        )
        linhas_banner = [
            "======================================================================",
            "  HIVEMIND COMMAND CENTER — LOCAL AIR-GAPPED HARDENED (ADR-029)",
            "======================================================================",
            f"  URL Autenticada : {srv.url_autenticada}",
            f"  Banco SQLite    : {srv.db_path}",
            f"  Modo            : {modo_lbl}",
        ]
        if mods_llm["planejador"]:
            linhas_banner.append(f"  Dual-Model      : principal={mods_llm['principal']} | plan={mods_llm['planejador']}")
        linhas_banner.extend(
            [
                "  Segurança       : 127.0.0.1 | Cookie HttpOnly+Strict | CSRF | CSP",
                "  Atalho          : Pressione Ctrl+C para encerrar com segurança.",
                "======================================================================",
            ]
        )
        _emitir_saida("\n".join(linhas_banner), usar_json=False)

    def _abrir_browser() -> None:
        try:
            webbrowser.open(srv.url_autenticada, new=2)
        except OSError as exc_br:
            logger.debug("[WEB] Abertura automática do navegador indisponível: %s", exc_br)

    if not sem_abrir and not usar_json:
        timer_abrir = threading.Timer(0.25, _abrir_browser)
        timer_abrir.daemon = True
        timer_abrir.start()

    if duracao_s is not None and float(duracao_s) > 0.0:
        timer_fim = threading.Timer(float(duracao_s), srv.encerrar)
        timer_fim.daemon = True
        timer_fim.start()

    if hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread():
        def _tratar_sigterm(_signum: int, _frame: Any) -> None:
            threading.Thread(target=srv.encerrar, daemon=True).start()

        sigterm_antigo = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, _tratar_sigterm)

    try:
        srv.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        if not usar_json:
            _emitir_saida("\n[HIVEMIND-WEB] Encerrando servidor com segurança...", usar_json=False)
    finally:
        if timer_abrir is not None:
            timer_abrir.cancel()
        if timer_fim is not None:
            timer_fim.cancel()
        if sigterm_antigo is not None and hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, sigterm_antigo)
            except ValueError as exc_sig:
                logger.debug("[WEB] Restauração SIGTERM ignorada fora da main thread: %s", exc_sig)
        if srv is not None:
            srv.encerrar()
    return int(CodigoSaidaCLI.SUCESSO)


def _ler_enunciado_multilinha_stdin(max_bytes: int = 256 * 1024) -> str:
    """Lê enunciado multilinha de `sys.stdin` até EOF ou linha delimitadora isolada `---`."""
    linhas: List[str] = []
    total_bytes = 0
    for linha in sys.stdin:
        if linha.strip() == "---":
            break
        enc = linha.encode("utf-8", errors="replace")
        if total_bytes + len(enc) > max_bytes:
            raise ValueError(f"Enunciado via stdin excede o limite de {max_bytes} bytes.")
        total_bytes += len(enc)
        linhas.append(linha)
    return "".join(linhas).strip()


def _parsear_csv_ids(valor: Optional[str]) -> Tuple[str, ...]:
    if not valor:
        return ()
    return tuple(item.strip().upper() for item in str(valor).split(",") if item.strip())


def _parsear_csv_textos(valor: Optional[str]) -> Tuple[str, ...]:
    if not valor:
        return ()
    return tuple(item.strip() for item in str(valor).split(",") if item.strip())


def _parsear_csv_portas(valor: Optional[str]) -> Tuple[int, ...]:
    if not valor:
        return ()
    portas: List[int] = []
    for item in str(valor).split(","):
        tok = item.strip()
        if not tok:
            continue
        if not tok.isdigit():
            raise ValueError(f"Porta inválida em --adicionar-portas-envelope: {tok!r} (esperado inteiro 1..65535).")
        p_int = int(tok)
        if not (1 <= p_int <= 65535):
            raise ValueError(f"Porta fora da faixa [1, 65535]: {p_int}.")
        if p_int not in portas:
            portas.append(p_int)
    return tuple(portas)


def _formatar_texto_relatorio_missao(dados: Dict[str, Any]) -> str:
    rel = dados.get("relatorio") if isinstance(dados.get("relatorio"), dict) else {}
    ciclos_ooda = int(rel.get("ciclos_ooda_executados", 0) or 0)
    motivo_parada = str(rel.get("motivo_parada_ooda") or "-")
    linhas = [
        f"=== RELATORIO DE MISSAO — {dados.get('missao_id', '')} ===",
        f"Estado FSM  : {dados.get('estado_fsm', '')} | Postura: {dados.get('postura', 'RED')} | Versao: v{dados.get('versao_estrategia', 0)}",
        f"Status      : {rel.get('status_consolidado', '')} | Risco: {float(rel.get('risco_estimado', 0.0) or 0.0):.4f}",
        f"Ciclos OODA : {ciclos_ooda} | Parada: {motivo_parada}",
        f"Provas OK   : {int(rel.get('total_provas_confirmadas', 0) or 0)} | Bloqueios Policy: {int(rel.get('total_bloqueios_politica', 0) or 0)} | Falhas Conexao: {int(rel.get('total_falhas_conexao', 0) or 0)}",
        f"Tarefas     : concluidas={int(rel.get('total_tarefas_concluidas', 0) or 0)} falhas={int(rel.get('total_tarefas_falhas', 0) or 0)}",
    ]
    if rel.get("dossie_id") is not None:
        linhas.append(f"Dossie ID   : #{rel.get('dossie_id')}")
    if rel.get("foi_reconciliada_anti_contradicao"):
        linhas.append(f"Guarda      : Anti-contradicao aplicada ({rel.get('motivo_reconciliacao', '')})")
    linhas.append(f"Conclusao   : {rel.get('conclusao_final', '')}")
    provas = rel.get("provas_confirmadas") if isinstance(rel.get("provas_confirmadas"), list) else []
    if provas:
        linhas.append("Provas SHA-256 confirmadas:")
        for pv in provas:
            if not isinstance(pv, dict):
                continue
            porta = pv.get("porta")
            alvo_s = f"{pv.get('alvo', '')}:{porta}" if porta is not None else str(pv.get("alvo", ""))
            linhas.append(
                f"  - [{pv.get('origem', '')}/{pv.get('severidade', '')}] {pv.get('categoria', '')} "
                f"em {alvo_s} ({pv.get('endpoint_ou_sonda', '')}) sha256={str(pv.get('evidencia_sha256', ''))[:16]}"
            )
    bloqueios = dados.get("bloqueios_politica") if isinstance(dados.get("bloqueios_politica"), list) else []
    if bloqueios:
        linhas.append("Bloqueios PolicyEngine:")
        for bl in bloqueios:
            if isinstance(bl, dict):
                linhas.append(
                    f"  - {bl.get('tarefa_id', '?')} ({bl.get('ferramenta', '')} -> {bl.get('alvo', '')}): {bl.get('motivo', '')}"
                )
    falhas_c = dados.get("falhas_conexao") if isinstance(dados.get("falhas_conexao"), list) else []
    if falhas_c:
        linhas.append("Falhas de conexao:")
        for fc in falhas_c:
            if isinstance(fc, dict):
                linhas.append(
                    f"  - {fc.get('tarefa_id', '?')} ({fc.get('alvo', '')}): {fc.get('erro', '')}"
                )
    trace_ascii = str(rel.get("trace_ooda_ascii") or dados.get("trace_ooda_ascii") or "").strip()
    if trace_ascii and trace_ascii != "(sem registros OODA)":
        linhas.append("Trace OODA (ASCII):")
        for ln_tr in trace_ascii.splitlines():
            linhas.append(f"  {ln_tr}")
    grafo = rel.get("grafo_hipoteses") if isinstance(rel.get("grafo_hipoteses"), list) else dados.get("grafo_hipoteses")
    if isinstance(grafo, list) and grafo:
        linhas.append(f"Grafo de Hipoteses ({len(grafo)}):")
        for g in grafo:
            if not isinstance(g, dict):
                continue
            gp = g.get("porta")
            galvo = f"{g.get('alvo_recurso', '')}:{gp}" if gp is not None else str(g.get("alvo_recurso", ""))
            marc = f" [{g.get('marcacao')}]" if g.get("marcacao") else ""
            linhas.append(
                f"  - {g.get('hipotese_id', '?')} [{g.get('estado', '?')}] "
                f"{g.get('casta_spore', '')}@{galvo} | {g.get('motivo_estado', '')}{marc}"
            )
    escalacoes = (
        rel.get("hipoteses_pendentes_escalacao")
        if isinstance(rel.get("hipoteses_pendentes_escalacao"), list)
        else dados.get("hipoteses_pendentes_escalacao")
    )
    if isinstance(escalacoes, list) and escalacoes:
        mid_s = str(dados.get("missao_id") or "<MISSAO_ID>")
        linhas.append(f"Escalacoes Pendentes ({len(escalacoes)} — Fora do Envelope):")
        ids_esc: List[str] = []
        for h_esc in escalacoes:
            if not isinstance(h_esc, dict):
                continue
            hid_e = str(h_esc.get("hipotese_id") or "?")
            ids_esc.append(hid_e)
            pe_e = h_esc.get("porta")
            al_e = f"{h_esc.get('alvo_recurso', '')}:{pe_e}" if pe_e is not None else str(h_esc.get("alvo_recurso", ""))
            linhas.append(
                f"  - [{hid_e}] {h_esc.get('casta_spore', '')} -> {al_e} "
                f"({h_esc.get('motivo_fora_envelope', '')}) | {h_esc.get('hipotese', '')}"
            )
        if ids_esc:
            linhas.append(
                f"Proximo     : python3 main.py missao editar {mid_s} ... --promover-escaladas {','.join(ids_esc)}"
            )
    return "\n".join(linhas)


def _cmd_missao(args: argparse.Namespace) -> int:
    """Control Plane CLI unificado de Missões Estratégicas (ADR-050)."""
    from Core.motor_missao_fsm import ErroAprovacaoEstrategia, ErroTransicaoFSMInvalida
    from Core.planejador_estrategia_missao import (
        ErroLLMPlanejadorIndisponivel,
        ErroValidacaoEstrategia,
    )
    from Core.servicos_missao import (
        abortar_missao,
        aprovar_missao,
        editar_missao,
        executar_missao,
        fornecer_enunciado_missao,
        iniciar_missao,
        listar_missoes_ro,
        obter_missao_ro,
        obter_relatorio_missao_ro,
        replanejar_missao,
    )

    acao = str(getattr(args, "acao_missao", "") or "").strip()
    usar_json = bool(getattr(args, "json", False))
    db_path = str(getattr(args, "db", "hivemind.db") or "hivemind.db").strip()

    def _prog(linha: str) -> None:
        _emitir_progresso_stderr(linha)

    def _responder(payload: Dict[str, Any], texto_humano: str, codigo: CodigoSaidaCLI) -> int:
        if usar_json:
            out = dict(payload)
            out["codigo_saida"] = int(codigo)
            _emitir_saida(out, usar_json=True, erro=False)
        else:
            _emitir_saida(texto_humano, usar_json=False, erro=(codigo != CodigoSaidaCLI.SUCESSO))
        return int(codigo)

    try:
        if acao == "list":
            res = listar_missoes_ro(
                db_path,
                estado_fsm=getattr(args, "estado", None),
                limite=int(getattr(args, "limite", 50) or 50),
            )
            missoes = res["missoes"]
            if not missoes:
                txt = "[MISSAO] Nenhuma missão estratégica registrada neste banco."
            else:
                linhas = [f"=== MISSOES ESTRATEGICAS ({len(missoes)}) ==="]
                for m in missoes:
                    sha_curto = str(m.get("estrategia_sha256_atual") or "-")[:12]
                    linhas.append(
                        f"  {m['missao_id']} | {m['estado_fsm']} | v{m['versao_estrategia']} | "
                        f"{m['postura']} | tarefas={m['total_tarefas']} | provas={m['total_provas_confirmadas']} | "
                        f"sha={sha_curto}"
                    )
                txt = "\n".join(linhas)
            return _responder(res, txt, CodigoSaidaCLI.SUCESSO)

        if acao == "status":
            mid = str(args.missao_id).strip()
            res = obter_missao_ro(db_path, mid)
            m = res["missao"]
            txt = (
                f"[MISSAO] {m['missao_id']} | Estado={m['estado_fsm']} | v{m['versao_estrategia']} | "
                f"Postura={m['postura']} | SHA={m['estrategia_sha256_atual'] or '-'} | "
                f"Aprovado={m['estrategia_sha256_aprovado'] or '-'}"
            )
            if m.get("ultimo_erro"):
                txt += f"\nUltimo erro: {m['ultimo_erro']}"
            return _responder(res, txt, CodigoSaidaCLI.SUCESSO)

        if acao == "revisar":
            mid = str(args.missao_id).strip()
            res = obter_missao_ro(db_path, mid)
            m = res["missao"]
            sha_atual = str(m.get("estrategia_sha256_atual") or "")
            payload = {
                "ok": True,
                "missao_id": m["missao_id"],
                "estado_fsm": m["estado_fsm"],
                "versao_estrategia": m["versao_estrategia"],
                "estrategia_sha256_atual": sha_atual,
                "estrategia_sha256_aprovado": m.get("estrategia_sha256_aprovado", ""),
                "estrategia": m.get("estrategia", {}),
                "tarefas_spores": m.get("tarefas_spores", []),
                "diagnostico_leitura": m.get("diagnostico_leitura", {}),
                "resumo_revisao_terminal": m.get("resumo_revisao_terminal", ""),
                "comando_aprovacao": (
                    f"python3 main.py missao aprovar {m['missao_id']} {sha_atual}"
                    if sha_atual
                    else ""
                ),
            }
            return _responder(payload, str(m.get("resumo_revisao_terminal", "")), CodigoSaidaCLI.SUCESSO)

        if acao == "relatorio":
            mid = str(args.missao_id).strip()
            res = obter_relatorio_missao_ro(db_path, mid)
            return _responder(res, _formatar_texto_relatorio_missao(res), CodigoSaidaCLI.SUCESSO)

        if acao == "start":
            enunc_inline = getattr(args, "enunciado", None)
            usar_stdin = bool(getattr(args, "stdin", False))
            if usar_stdin:
                if enunc_inline is not None:
                    raise ValueError("Não combine --stdin com --enunciado.")
                enunc_inline = _ler_enunciado_multilinha_stdin()
            postura_cli = getattr(args, "postura", None)
            postura_explicita = postura_cli is not None and str(postura_cli).strip() != ""
            res = iniciar_missao(
                db_path,
                url=getattr(args, "url", None),
                arquivo=getattr(args, "arquivo", None),
                enunciado=enunc_inline,
                enunciado_arquivo=getattr(args, "enunciado_arquivo", None),
                dossie_id=getattr(args, "dossie_id", None),
                plano_arquivo=getattr(args, "plano_arquivo", None),
                confirmar_hash=getattr(args, "confirmar_hash", None),
                postura=str(postura_cli).strip().upper() if postura_explicita else "RED",
                postura_forcada=postura_explicita,
                somente_ingestao=bool(getattr(args, "somente_ingestao", False)),
                ollama_endpoint=getattr(args, "endpoint", None),
                modelo=str(getattr(args, "modelo", "") or ""),
                timeout_s=getattr(args, "timeout", None),
                callback_progresso=_prog,
            )
            if res.get("ok"):
                return _responder(
                    res,
                    str(res.get("resumo_revisao_terminal") or f"[MISSAO] {res['missao_id']} -> {res['estado_fsm']}"),
                    CodigoSaidaCLI.SUCESSO,
                )
            diag = res.get("diagnostico_leitura") if isinstance(res.get("diagnostico_leitura"), dict) else {}
            cod_saida = (
                CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA
                if res.get("bloqueado_politica_local")
                else (
                    CodigoSaidaCLI.FALHA_INFRA_EXTERNA
                    if res.get("aguardando_enunciado_manual")
                    else CodigoSaidaCLI.ERRO_OPERACIONAL
                )
            )
            linhas_diag = [
                f"[MISSAO] {res['missao_id']} -> {res['estado_fsm']}",
                f"Origem     : {diag.get('origem_falha', 'DESCONHECIDA')} | Codigo: {diag.get('codigo_falha', 'DESCONHECIDO')}",
                f"Bug Interno: {bool(diag.get('eh_possivel_bug_interno', False))} | Retomavel Manual: {bool(diag.get('retomavel_manual', False))}",
                f"Diagnostico: {diag.get('mensagem_operador', 'Falha na leitura da fonte.')}",
            ]
            if diag.get("evidencia_tecnica"):
                linhas_diag.append(f"Evidencia  : {diag.get('evidencia_tecnica')}")
            if res.get("proximo_passo"):
                linhas_diag.append(f"Proximo    : {res['proximo_passo']}")
            return _responder(res, "\n".join(linhas_diag), cod_saida)

        if acao == "fornecer-enunciado":
            mid = str(args.missao_id).strip()
            enunc_inline = getattr(args, "enunciado", None)
            enunc_arq = getattr(args, "enunciado_arquivo", None)
            usar_stdin = bool(getattr(args, "stdin", False))
            fontes_m = sum(
                1
                for x in (
                    enunc_inline is not None,
                    enunc_arq is not None,
                    usar_stdin,
                )
                if x
            )
            if fontes_m > 1:
                raise ValueError("Use apenas uma origem de enunciado: --enunciado, --enunciado-arquivo ou --stdin.")
            if enunc_arq is not None:
                p_en = Path(str(enunc_arq)).expanduser().resolve()
                if not p_en.is_file():
                    raise FileNotFoundError(f"Arquivo de enunciado não encontrado: {p_en}")
                texto_manual = p_en.read_text(encoding="utf-8", errors="replace")
            elif usar_stdin or (fontes_m == 0 and not sys.stdin.isatty()):
                texto_manual = _ler_enunciado_multilinha_stdin()
            elif enunc_inline is not None:
                texto_manual = str(enunc_inline)
            else:
                raise ValueError("Informe --enunciado, --enunciado-arquivo ou --stdin.")

            res = fornecer_enunciado_missao(
                db_path,
                mid,
                texto_manual,
                somente_ingestao=bool(getattr(args, "somente_ingestao", False)),
                ollama_endpoint=getattr(args, "endpoint", None),
                modelo=str(getattr(args, "modelo", "") or ""),
                timeout_s=getattr(args, "timeout", None),
                callback_progresso=_prog,
            )
            cod = CodigoSaidaCLI.SUCESSO if res.get("ok") else CodigoSaidaCLI.ERRO_USO
            txt = str(
                res.get("resumo_revisao_terminal")
                or f"[MISSAO] {res['missao_id']} -> {res['estado_fsm']}"
            )
            return _responder(res, txt, cod)

        if acao == "editar":
            mid = str(args.missao_id).strip()
            res = editar_missao(
                db_path,
                mid,
                desabilitar_tarefas=_parsear_csv_ids(getattr(args, "desabilitar", None)),
                habilitar_tarefas=_parsear_csv_ids(getattr(args, "habilitar", None)),
                max_spores=getattr(args, "max_spores", None),
                timeout_total_s=getattr(args, "timeout_total", None),
                postura=getattr(args, "postura", None),
                adicionar_alvos_envelope=_parsear_csv_textos(getattr(args, "adicionar_alvos_envelope", None)),
                adicionar_portas_envelope=_parsear_csv_portas(getattr(args, "adicionar_portas_envelope", None)),
                permitir_alvo_sem_porta=getattr(args, "permitir_alvo_sem_porta", None),
                adicionar_castas_envelope=_parsear_csv_ids(getattr(args, "adicionar_castas_envelope", None)),
                nivel_privilegio_max=getattr(args, "nivel_privilegio_max", None),
                max_ciclos_ooda=getattr(args, "max_ciclos_ooda", None),
                max_passos_react_host=getattr(args, "max_passos_react_host", None),
                persistir_sintetizadas=getattr(args, "persistir_sintetizadas", None),
                promover_hipoteses_escaladas=_parsear_csv_ids(getattr(args, "promover_escaladas", None)),
                reexecutar_preflight=bool(getattr(args, "reexecutar_preflight", False)),
            )
            return _responder(
                res,
                str(res.get("resumo_revisao_terminal") or f"[MISSAO] {mid} editada."),
                CodigoSaidaCLI.SUCESSO,
            )

        if acao == "replanejar":
            mid = str(args.missao_id).strip()
            res = replanejar_missao(
                db_path,
                mid,
                str(args.feedback),
                ollama_endpoint=getattr(args, "endpoint", None),
                modelo=str(getattr(args, "modelo", "") or ""),
                timeout_s=getattr(args, "timeout", None),
                callback_progresso=_prog,
            )
            return _responder(
                res,
                str(res.get("resumo_revisao_terminal") or f"[MISSAO] {mid} replanejada."),
                CodigoSaidaCLI.SUCESSO,
            )

        if acao == "aprovar":
            mid = str(args.missao_id).strip()
            sha = str(args.sha256).strip()
            res = aprovar_missao(db_path, mid, sha)
            txt = (
                f"[MISSAO] Estratégia aprovada para {mid} | Estado={res['estado_fsm']} | "
                f"SHA-256={res['estrategia_sha256_aprovado']}\n"
                f"Executar: python3 main.py missao executar {mid}"
            )
            return _responder(res, txt, CodigoSaidaCLI.SUCESSO)

        if acao == "executar":
            mid = str(args.missao_id).strip()
            dir_web = Path(args.sondas_web_dir).expanduser().resolve() if getattr(args, "sondas_web_dir", None) else None
            dir_host = Path(args.sondas_host_dir).expanduser().resolve() if getattr(args, "sondas_host_dir", None) else None

            porta_ssh_raw = str(getattr(args, "porta_ssh", "22") or "22").strip()
            if not porta_ssh_raw.isdigit():
                raise ValueError(f"--porta-ssh inválida: {porta_ssh_raw!r} (esperado inteiro 1..65535).")
            senha_ssh_raw = getattr(args, "senha", None)
            ssh_cfg = _parsear_ssh_cli(
                getattr(args, "ssh", None),
                int(porta_ssh_raw),
                getattr(args, "chave_ssh", None),
                senha_ssh=senha_ssh_raw,
                senha_arquivo=getattr(args, "senha_arquivo", None),
                ssh_legado=bool(getattr(args, "ssh_legado", False)),
            )
            ssh_map = {ssh_cfg.host: ssh_cfg} if ssh_cfg is not None else None
            segs_exec: Tuple[str, ...] = (str(senha_ssh_raw),) if senha_ssh_raw else ()

            def _prog_exec(linha: str) -> None:
                _emitir_progresso_stderr(linha, segredos=segs_exec)

            res = executar_missao(
                db_path,
                mid,
                salvar_dossie=bool(getattr(args, "salvar_dossie", False)),
                diretorio_sondas_web=dir_web,
                diretorio_sondas_host=dir_host,
                ollama_endpoint=getattr(args, "endpoint", None),
                modelo=str(getattr(args, "modelo", "") or ""),
                timeout_llm_s=getattr(args, "timeout", None),
                cortex_db_path=getattr(args, "cortex_db", None),
                dual_model=bool(getattr(args, "dual_model", False)),
                ssh_configs_por_alvo=ssh_map,
                habilitar_ooda_llm=(not bool(getattr(args, "sem_ooda_llm", False))),
                habilitar_sintetizador=(not bool(getattr(args, "sem_sintetizador", False))),
                callback_progresso=_prog_exec,
            )
            cod = (
                CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA
                if res.get("bloqueado_total_politica")
                else (CodigoSaidaCLI.ERRO_OPERACIONAL if res.get("abortada") else CodigoSaidaCLI.SUCESSO)
            )
            rel_visao = {
                "missao_id": res["missao_id"],
                "estado_fsm": res["estado_fsm"],
                "postura": res["missao"].get("postura", "RED"),
                "versao_estrategia": res["missao"].get("versao_estrategia", 0),
                "relatorio": res["consolidacao"],
                "bloqueios_politica": res["despacho"].get("bloqueios_politica", []),
                "falhas_conexao": res["despacho"].get("falhas_conexao", []),
            }
            return _responder(res, _formatar_texto_relatorio_missao(rel_visao), cod)

        if acao == "abortar":
            mid = str(args.missao_id).strip()
            motivo = str(getattr(args, "motivo", None) or "Cancelado pelo operador")
            res = abortar_missao(db_path, mid, motivo=motivo)
            return _responder(
                res,
                f"[MISSAO] {mid} encerrada em {res['estado_fsm']} ({motivo}).",
                CodigoSaidaCLI.SUCESSO,
            )

        raise ValueError(f"Subação de missão desconhecida: {acao!r}")
    except ErroAprovacaoEstrategia as exc:
        return _responder(
            {"ok": False, "erro": str(exc), "subcomando": "missao", "acao": acao, "codigo_erro": "APROVACAO_OU_POLICY_REJEITADA"},
            f"[MISSAO-BLOQUEIO] {exc}",
            CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA,
        )
    except ErroLLMPlanejadorIndisponivel as exc:
        return _responder(
            {
                "ok": False,
                "erro": str(exc),
                "subcomando": "missao",
                "acao": acao,
                "codigo_erro": "ERRO_MOTOR_LLM_INDISPONIVEL",
                "diagnostico_leitura": exc.diagnostico.to_dict(),
            },
            f"[MISSAO-LLM] {exc}",
            CodigoSaidaCLI.FALHA_INFRA_EXTERNA,
        )
    except LookupError as exc:
        return _responder(
            {"ok": False, "erro": str(exc), "subcomando": "missao", "acao": acao, "codigo_erro": "MISSAO_NAO_ENCONTRADA"},
            f"[MISSAO-ERRO] {exc}",
            CodigoSaidaCLI.ERRO_OPERACIONAL,
        )
    except (ValueError, ErroValidacaoEstrategia, FileNotFoundError) as exc:
        return _responder(
            {"ok": False, "erro": str(exc), "subcomando": "missao", "acao": acao, "codigo_erro": "VALIDACAO_INVALIDA"},
            f"[MISSAO-USO] {exc}",
            CodigoSaidaCLI.ERRO_USO,
        )
    except ErroTransicaoFSMInvalida as exc:
        return _responder(
            {"ok": False, "erro": str(exc), "subcomando": "missao", "acao": acao, "codigo_erro": "TRANSICAO_FSM_INVALIDA"},
            f"[MISSAO-FSM] {exc}",
            CodigoSaidaCLI.ERRO_OPERACIONAL,
        )
    except (sqlite3.Error, OSError) as exc:
        return _responder(
            {"ok": False, "erro": str(exc), "subcomando": "missao", "acao": acao, "codigo_erro": "ERRO_IO_SQLITE"},
            f"[MISSAO-ERRO] {exc}",
            CodigoSaidaCLI.ERRO_OPERACIONAL,
        )


def _cmd_genoma(args: argparse.Namespace) -> int:
    """Inspeciona linhagens evolutivas de `GenomaOperacionalSpore` em `hivemind_cortex.db` (Onda 3)."""
    from Core.memoria_coletiva import MemoriaColetiva

    acao = str(getattr(args, "acao_genoma", "linhagens") or "linhagens").strip().lower()
    usar_json = bool(getattr(args, "json", False))
    cortex_db = getattr(args, "cortex_db", None)
    nicho = getattr(args, "nicho", None)
    limite = max(1, int(getattr(args, "limite", 24) or 24))

    try:
        with MemoriaColetiva(cortex_db_path=cortex_db) as mem:
            if acao == "linhagens":
                linhagens = mem.listar_linhagens_genoma(
                    dominio_nicho=nicho,
                    apenas_ativas=True,
                    limite=limite,
                )
                payload = {
                    "ok": True,
                    "cortex_db": str(mem.cortex_db_path),
                    "nicho": nicho,
                    "total": len(linhagens),
                    "linhagens": linhagens,
                }
                if usar_json:
                    _emitir_saida(payload, usar_json=True)
                else:
                    linhas = [
                        f"[GENOMA-LINHAGENS] total={len(linhagens)} | cortex={mem.cortex_db_path}"
                    ]
                    for g in linhagens:
                        anti = g.get("anticorpos_flags_banidas") or {}
                        anti_n = sum(len(v) for v in anti.values()) if isinstance(anti, dict) else 0
                        linhas.append(
                            f"  - {g.get('genoma_id')} | lin={g.get('linhagem_id')} g={g.get('geracao')} "
                            f"nicho={g.get('dominio_nicho')} usos={g.get('usos_linhagem')} "
                            f"suc={g.get('sucessos_epistemicos')} W_LB={float(g.get('fitness_wilson', 0.0)):.4f} "
                            f"W_UB={float(g.get('score_selecao_ucb_wilson', 1.0)):.4f} "
                            f"ruido={float(g.get('ruido_medio', 0.0)):.3f} opsec={g.get('perfil_opsec')} "
                            f"anticorpos={anti_n}"
                        )
                    _emitir_saida("\n".join(linhas), usar_json=False)
                return int(CodigoSaidaCLI.SUCESSO)
        return int(CodigoSaidaCLI.ERRO_USO)
    except (ValueError, RuntimeError, sqlite3.Error, OSError) as exc:
        return _emitir_erro_estruturado(
            f"genoma:{acao}",
            str(exc),
            usar_json,
            CodigoSaidaCLI.ERRO_OPERACIONAL,
        )


def _cmd_conselho(args: argparse.Namespace) -> int:
    """Deliberação hierárquica Nível 0 (MotherMind) + Nível 1 (Yuki/Nythral/Murphy — Onda 2)."""
    from Core.conselho_tenentes import ErroConselhoLLMIndisponivel
    from Core.mother_mind import MotherMindSoberana
    from Core.policy_engine import PolicyEngine
    from Core.servicos_missao import _resolver_cortex_db_para_missao, parsear_endpoint_ollama_loopback
    from Core.sqlite_gateway import GerenciadorSQLiteWAL

    acao = str(getattr(args, "acao_conselho", "") or "").strip()
    usar_json = bool(getattr(args, "json", False))
    db_path = str(getattr(args, "db", "hivemind.db") or "hivemind.db").strip()

    if acao != "deliberar":
        return _emitir_erro_estruturado(
            "conselho", f"Ação conselho desconhecida: {acao!r}.", usar_json, CodigoSaidaCLI.ERRO_USO
        )

    objetivo = " ".join(str(x) for x in (getattr(args, "objetivo", ()) or ())).strip()
    if not objetivo:
        return _emitir_erro_estruturado(
            "conselho:deliberar",
            "Informe o objetivo técnico para deliberação.",
            usar_json,
            CodigoSaidaCLI.ERRO_USO,
        )

    try:
        host_ol, porta_ol = parsear_endpoint_ollama_loopback(getattr(args, "endpoint", None))
        endpoint_eff = f"http://{host_ol}:{porta_ol}"
        portas = _parsear_csv_portas(getattr(args, "portas", None))
        servicos = _parsear_csv_textos(getattr(args, "servicos", None))
        alvo = str(getattr(args, "alvo", "") or "").strip()
        postura = str(getattr(args, "postura", "RED") or "RED").strip().upper()
        timeout_s = float(getattr(args, "timeout", 360.0) or 360.0)
        if timeout_s <= 0.0:
            raise ValueError("--timeout deve ser maior que zero.")
    except ValueError as exc:
        return _emitir_erro_estruturado(
            "conselho:deliberar", str(exc), usar_json, CodigoSaidaCLI.ERRO_USO
        )

    cortex_eff = _resolver_cortex_db_para_missao(db_path, getattr(args, "cortex_db", None))
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        pe = PolicyEngine(gw)
        with MotherMindSoberana(
            db_gateway=gw,
            policy_engine=pe,
            cortex_db_path=cortex_eff,
            ollama_endpoint=endpoint_eff,
            modelo=getattr(args, "modelo", None),
            dual_model=bool(getattr(args, "dual_model", False)),
            timeout_padrao_s=timeout_s,
        ) as mm:
            dec = mm.deliberar_objetivo(
                objetivo,
                alvo=alvo,
                portas=portas,
                postura=postura,
                servicos_observados=servicos,
                permitir_estudo_crag=not bool(getattr(args, "sem_estudo_crag", False)),
                destilar_estudo_llm=bool(getattr(args, "destilar_estudo", False)),
                forcar_conselho_completo=bool(getattr(args, "forcar_completo", False)),
                timeout_total_s=timeout_s,
            )
            dados = dec.to_dict()
            dados["ok"] = True
            dados["db_path"] = os.path.abspath(db_path)
            dados["cortex_db_path"] = os.path.abspath(str(cortex_eff)) if cortex_eff != ":memory:" else ":memory:"
            if usar_json:
                _emitir_saida(dados, usar_json=True)
            else:
                cons_d = dados.get("conselho") or {}
                linhas = [
                    "=== DELIBERACAO HIERARQUICA (MOTHERMIND + CONSELHO DOS 3 TENENTES) ===",
                    f"Decisao      : {dados['decisao']} | Modo Conselho: {cons_d.get('modo_deliberacao', '-')} | CRAG: {(dados.get('avaliacao_crag') or {}).get('estado', '-')}",
                    f"Modelo L0/L1 : {dados['modelo_mothermind']} / {cons_d.get('modelo_tenentes', '-')} | ConstrainedSchema: {dados['constrained_decoding_schema']}",
                    f"Latencia     : total={dados['latencia_total_ms']}ms | conselho={cons_d.get('latencia_total_ms', 0)}ms | arbitragem={dados['latencia_arbitragem_ms']}ms",
                    f"Prefill/Eval : prefill={dados.get('prompt_eval_total_ms', 0.0)}ms | eval={dados.get('eval_total_ms', 0.0)}ms | tok/s={dados.get('tokens_por_segundo_medio', 0.0)} | prompt_arb={dados.get('prompt_chars_arbitragem', 0)} chars",
                    f"Tokens / RSS : tokens={dados['tokens_totais']} | rss={dados['rss_mb']} MiB",
                    f"Racional     : {dados['racional']}",
                    f"Acoes ({len(dados['acoes_aprovadas'])})  :",
                ]
                mp_d = cons_d.get("parecer_murphy") or {}
                pol_map = mp_d.get("decisoes_policy_por_hipotese") or {}
                neg_pol = [
                    f"{hid}({info.get('ferramenta')}@{info.get('alvo')}:{info.get('porta')}={info.get('motivo')})"
                    for hid, info in pol_map.items()
                    if isinstance(info, dict) and info.get("permitido") is False
                ]
                if neg_pol:
                    linhas.insert(-1, f"PolicyEngine : NEGADO em {', '.join(neg_pol)}")
                for ac in dados["acoes_aprovadas"]:
                    args_ac = ac.get("argumentos") or ac.get("args") or ()
                    linhas.append(
                        f"  - [{ac.get('hipotese_id')}] {ac.get('ferramenta')} {' '.join(str(x) for x in args_ac)} "
                        f"| status={ac.get('status_verificacao')} | opsec={ac.get('perfil_opsec')} delay={ac.get('delay_s')}s"
                    )
                if dados.get("conflitos_arbitrados"):
                    linhas.append(f"Conflitos ({len(dados['conflitos_arbitrados'])}):")
                    for cf in dados["conflitos_arbitrados"]:
                        linhas.append(f"  - {cf.get('tenentes')}: {cf.get('divergencia')} -> {cf.get('resolucao')}")
                _emitir_saida("\n".join(linhas), usar_json=False)
            return int(CodigoSaidaCLI.SUCESSO)
    except ErroConselhoLLMIndisponivel as exc:
        return _emitir_erro_estruturado(
            "conselho:deliberar",
            str(exc),
            usar_json,
            CodigoSaidaCLI.FALHA_INFRA_EXTERNA,
            db_path=db_path,
        )
    except (ValueError, RuntimeError, sqlite3.Error, OSError) as exc:
        cod = CodigoSaidaCLI.ERRO_USO if isinstance(exc, ValueError) else CodigoSaidaCLI.ERRO_OPERACIONAL
        return _emitir_erro_estruturado("conselho:deliberar", str(exc), usar_json, cod, db_path=db_path)
    finally:
        gw.fechar()


def construir_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI oficial do HIVEMIND ACM v1.1."""
    parser = argparse.ArgumentParser(
        prog="hivemind",
        description="HIVEMIND (FACOM/UFU) — Orquestrador CLI ACM v1.1",
    )
    sub = parser.add_subparsers(dest="subcomando", required=True)

    p_status = sub.add_parser("status", help="Sumariza tabelas do SQLite em modo somente leitura (?mode=ro).")
    p_status.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite existente.")
    p_status.add_argument("--vivo", action="store_true", help="Exibe estado vivo completo (Tríade ML, WAL, último dossiê, Ollama local e Sentinela).")
    p_status.add_argument("--logs-dir", dest="logs_dir", default=None, help="Diretório alternativo de Logs_Operacionais.")
    p_status.add_argument("--endpoint", default="http://127.0.0.1:11434", help="Endpoint HTTP do Ollama local para --vivo.")
    p_status.add_argument("--vigilia-estado", dest="vigilia_estado", default=None, help="Caminho alternativo para vigilia_estado.json.")
    p_status.add_argument("--vigilia-pid", dest="vigilia_pid", default=None, help="Caminho alternativo para sentinela_vigilia.pid.")
    p_status.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")

    p_explicar = sub.add_parser(
        "explicar",
        help="Introspecção cognitiva read-only de um dossiê (`--dossie N`) ou da sessão mais recente (`--ultima`).",
    )
    p_explicar.add_argument("--dossie", type=int, default=None, help="ID numérico do dossiê em hivemind.db.")
    p_explicar.add_argument("--ultima", action="store_true", help="Inspeciona a sessão operacional mais recente.")
    p_explicar.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite existente.")
    p_explicar.add_argument("--logs-dir", dest="logs_dir", default=None, help="Diretório alternativo de Logs_Operacionais.")
    p_explicar.add_argument("--json", action="store_true", help="Saída estruturada compacta em JSON.")

    p_pedir = sub.add_parser(
        "pedir",
        help="Modo Parceira / Despachante Cirúrgico Ad-Hoc via modelo leve local (ADR-036).",
    )
    p_pedir.add_argument("ordem", nargs="+", help="Ordem pontual em linguagem natural.")
    p_pedir.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite existente.")
    p_pedir.add_argument("--logs-dir", dest="logs_dir", default=None, help="Diretório alternativo de Logs_Operacionais.")
    p_pedir.add_argument("--endpoint", default="http://127.0.0.1:11434", help="Endpoint HTTP do Ollama local.")
    p_pedir.add_argument("--modelo", default="auto", help="Modelo leve classificador/sintetizador (padrão: auto -> qwen2.5-coder:3b).")
    p_pedir.add_argument("--persistir-sondas", dest="persistir_sondas", action="store_true", help="Persiste sondas sintetizadas confirmadas no catálogo.")
    p_pedir.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")

    p_vig = sub.add_parser(
        "vigilia",
        help="Sentinela de Vigília Residente passiva Zero-WAL (`status`, `ciclo`, `start`, `stop`, `instalar-systemd`).",
    )
    p_vig.add_argument("--estado-path", dest="estado_path", default=None, help="Caminho alternativo para vigilia_estado.json.")
    p_vig.add_argument("--log-path", dest="log_path", default=None, help="Caminho alternativo para vigilia_eventos.jsonl.")
    p_vig.add_argument("--pid-path", dest="pid_path", default=None, help="Caminho alternativo para sentinela_vigilia.pid.")
    p_vig.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
    sub_vig = p_vig.add_subparsers(dest="acao_vigilia", required=True)
    for nm_vg, aj_vg in (
        ("status", "Exibe estado atual da Sentinela e do snapshot vigilia_estado.json (read-only)."),
        ("ciclo", "Executa 1 varredura passiva imediata e atualiza vigilia_estado.json."),
        ("start", "Inicia a Sentinela de Vigília em primeiro plano ou em background (--daemon)."),
        ("stop", "Encerra o daemon ativo da Sentinela via SIGTERM."),
        ("instalar-systemd", "Gera unit segura para `~/.config/systemd/user/hivemind-vigilia.service` (sem sudo)."),
    ):
        p_va = sub_vig.add_parser(nm_vg, help=aj_vg)
        p_va.add_argument("--estado-path", dest="estado_path", default=argparse.SUPPRESS)
        p_va.add_argument("--log-path", dest="log_path", default=argparse.SUPPRESS)
        p_va.add_argument("--pid-path", dest="pid_path", default=argparse.SUPPRESS)
        p_va.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        if nm_vg == "ciclo":
            p_va.add_argument("--cortex-db", dest="cortex_db", default=None, help="Banco hivemind_cortex.db para sincronizar estigmergia.")
            p_va.add_argument("--sem-cortex", dest="sem_cortex", action="store_true", default=False, help="Não sincroniza sinais ambientais para hivemind_cortex.db.")
        if nm_vg in ("ciclo", "start", "instalar-systemd"):
            p_va.add_argument("--intervalo", type=float, default=5.0, help="Intervalo entre varreduras em segundos (padrão: 5.0).")
        if nm_vg == "start":
            p_va.add_argument("--daemon", action="store_true", help="Executa em background desacoplado com PID file seguro.")
            p_va.add_argument("--max-ciclos", dest="max_ciclos", type=int, default=None, help="Encerra após N ciclos no modo foreground.")
        if nm_vg == "instalar-systemd":
            p_va.add_argument("--unit-dir", dest="unit_dir", default=None, help="Diretório alternativo para gravar a unit systemd --user.")

    p_est = sub.add_parser(
        "estudar",
        help="Motor de Estudo contextualizado FTS5/CRAG (`ferramentas`, `biblioteca`, `url`, `tema`, `buscar`).",
    )
    p_est.add_argument("--cortex-db", dest="cortex_db", default=None, help="Caminho do banco isolado hivemind_cortex.db.")
    p_est.add_argument("--dir", dest="dir_biblioteca", default=None, help="Diretório local de livros/notas (padrão: biblioteca/).")
    p_est.add_argument("--allowlist", dest="allowlist", default=None, help="Caminho para fontes_confiaveis.json.")
    p_est.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
    sub_est = p_est.add_subparsers(dest="acao_estudar", required=True)

    p_est_f = sub_est.add_parser("ferramentas", help="Indexa manpages (/usr/share/man) e --help real das ferramentas CLI.")
    p_est_f.add_argument("ferramentas", nargs="*", help="Nomes específicos de ferramentas (omita para todas instaladas).")
    p_est_f.add_argument("--db", default="hivemind.db", help="Banco legado para atualizar apenas tool_registry.")
    p_est_f.add_argument("--sem-db-legado", dest="sem_db_legado", action="store_true", help="Indexa apenas em hivemind_cortex.db sem tocar em hivemind.db.")
    p_est_f.add_argument("--timeout-help", dest="timeout_help", type=float, default=3.0, help="Timeout por --help em segundos.")
    p_est_f.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_est_f.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_est_b = sub_est.add_parser("biblioteca", help="Indexa arquivos reais (.pdf, .md, .txt, .rst, .json) em biblioteca/.")
    p_est_b.add_argument("--dir", dest="dir_biblioteca", default=argparse.SUPPRESS)
    p_est_b.add_argument("--forcar", action="store_true", help="Força reindexação mesmo quando SHA-256 não mudou.")
    p_est_b.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_est_b.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_est_u = sub_est.add_parser("url", help="Busca e indexa documentação técnica sob allowlist declarativa.")
    p_est_u.add_argument("url", help="URL HTTPS de domínio homologado em biblioteca/fontes_confiaveis.json.")
    p_est_u.add_argument("--allowlist", dest="allowlist", default=argparse.SUPPRESS)
    p_est_u.add_argument("--destilar", action="store_true", help="Destila Card de Estudo via Ollama local (Constrained Decoding).")
    p_est_u.add_argument("--endpoint", default="http://127.0.0.1:11434", help="Endpoint Ollama loopback.")
    p_est_u.add_argument("--modelo", default=None, help="Modelo Ollama (padrão: qwen2.5-coder:3b; opção: qwen3:4b).")
    p_est_u.add_argument("--dual-model", dest="dual_model", action="store_true", help="Ativa modo Dual-Model opcional.")
    p_est_u.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_est_u.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_est_q = sub_est.add_parser("buscar", help="Busca Contextual BM25 + RRF (k=60) + CRAG sobre documentação e cards.")
    p_est_q.add_argument("consulta", nargs="+", help="Termos técnicos de busca.")
    p_est_q.add_argument("--dominio", default=None, help="Filtro opcional de domínio.")
    p_est_q.add_argument("--limite", type=int, default=8, help="Máximo de resultados (padrão: 8).")
    p_est_q.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_est_q.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_est_t = sub_est.add_parser("tema", help="Executa avaliação CRAG sobre um tema e opcionalmente destila Card via LLM.")
    p_est_t.add_argument("consulta", nargs="+", help="Tema técnico a estudar.")
    p_est_t.add_argument("--dominio", default=None, help="Filtro opcional de domínio.")
    p_est_t.add_argument("--limite", type=int, default=8, help="Máximo de resultados recuperados.")
    p_est_t.add_argument("--destilar", action="store_true", help="Destila Card via Ollama local (<= 4 chunks anti-Lost-in-the-Middle).")
    p_est_t.add_argument("--endpoint", default="http://127.0.0.1:11434", help="Endpoint Ollama loopback.")
    p_est_t.add_argument("--modelo", default=None, help="Modelo Ollama (padrão: qwen2.5-coder:3b; opção: qwen3:4b).")
    p_est_t.add_argument("--dual-model", dest="dual_model", action="store_true", help="Ativa modo Dual-Model opcional.")
    p_est_t.add_argument("--timeout", type=float, default=90.0, help="Timeout LLM em segundos (padrão: 90).")
    p_est_t.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_est_t.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_mem = sub.add_parser(
        "memoria",
        help="Memória Coletiva CoALA isolada em hivemind_cortex.db (`status`, `hidratar`, `buscar`, `skills`, `sinais`).",
    )
    p_mem.add_argument("--cortex-db", dest="cortex_db", default=None, help="Caminho do banco isolado hivemind_cortex.db.")
    p_mem.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
    sub_mem = p_mem.add_subparsers(dest="acao_memoria", required=True)

    p_mem_st = sub_mem.add_parser("status", help="Exibe contagens e índices FTS5 de hivemind_cortex.db (?mode=ro).")
    p_mem_st.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_mem_st.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_mem_hi = sub_mem.add_parser("hidratar", help="Hidrata hivemind_cortex.db de forma idempotente lendo hivemind.db (?mode=ro).")
    p_mem_hi.add_argument("--db", default="hivemind.db", help="Banco legado hivemind.db para leitura ?mode=ro.")
    p_mem_hi.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_mem_hi.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_mem_bu = sub_mem.add_parser("buscar", help="Busca híbrida RRF (k=60) + Wilson + Recência + CRAG na Memória Coletiva.")
    p_mem_bu.add_argument("consulta", nargs="+", help="Termos técnicos de consulta.")
    p_mem_bu.add_argument("--camada", default="todas", choices=("todas", "semantica", "episodica", "skills", "biblioteca"), help="Camada CoALA alvo.")
    p_mem_bu.add_argument("--dominio", default=None, help="Filtro opcional de domínio/classe.")
    p_mem_bu.add_argument("--limite", type=int, default=8, help="Máximo de resultados (padrão: 8).")
    p_mem_bu.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_mem_bu.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_mem_sk = sub_mem.add_parser("skills", help="Lista skills Voyager ordenadas por Wilson Score Lower Bound.")
    p_mem_sk.add_argument("--dominio", default=None, help="Filtro de domínio.")
    p_mem_sk.add_argument("--apenas-verificadas", dest="apenas_verificadas", action="store_true", help="Exibe apenas skills verificadas em campo.")
    p_mem_sk.add_argument("--limite", type=int, default=30, help="Limite de skills.")
    p_mem_sk.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_mem_sk.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_mem_sn = sub_mem.add_parser("sinais", help="Lista feromônios ativos na estigmergia com evaporação exponencial.")
    p_mem_sn.add_argument("--escopo", default=None, help="Filtro de escopo.")
    p_mem_sn.add_argument("--categoria", default=None, help="Filtro de categoria.")
    p_mem_sn.add_argument("--limite", type=int, default=30, help="Limite de sinais.")
    p_mem_sn.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_mem_sn.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_meta = sub.add_parser("meta", help="Operações de catálogo, dataset e cura do Meta-Córtex.")
    p_meta.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite WAL.")
    p_meta.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
    sub_meta = p_meta.add_subparsers(dest="acao_meta", required=True)
    for nome_acao, ajuda in (
        ("skills", "Lista o catálogo unificado de skills canônicas."),
        ("dataset", "Exibe métricas de dataset de treinamento."),
        ("curar", "Inspeciona telemetria e executa supervisão homeostática da Yuki."),
        ("curriculo", "Exibe o currículo técnico de livros e especialidades do HIVEMIND."),
        ("sync-recon", "Sincroniza skills especializadas de reconhecimento (recon_lab + especialidades)."),
        ("train-recon", "Executa missões de treino e validação na AcademiaRecon."),
        ("treinar-triade", "Bootstrap offline determinístico da Yuki ML e Nythral ML (replay DB + 17 livros, 0 tokens LLM)."),
        ("export-dataset", "Exporta dataset de treinamento nos formatos ChatML, Alpaca ou JSONL."),
    ):
        p_acao = sub_meta.add_parser(nome_acao, help=ajuda)
        p_acao.add_argument("--db", default=argparse.SUPPRESS, help="Caminho do banco SQLite WAL.")
        p_acao.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Saída JSON.")
        if nome_acao == "train-recon":
            p_acao.add_argument("--alvo", default="127.0.0.1", help="Alvo autorizado para as missões.")
            p_acao.add_argument("--missao", default=None, help="Nome da missão específica (ou todas).")
            _adicionar_flags_llm(p_acao, True, modo_padrao="ollama")
        elif nome_acao == "treinar-triade":
            p_acao.add_argument("--epocas", type=int, default=2, help="Épocas conservadoras de Experience Replay (padrão: 2).")
        elif nome_acao == "export-dataset":
            p_acao.add_argument("--saida", default="dataset_recon_chatml.jsonl", help="Caminho do arquivo de saída.")
            p_acao.add_argument("--formato", default="chatml", choices=("chatml", "alpaca", "jsonl"), help="Formato.")
            p_acao.add_argument("--apenas-aprovados", action="store_true", help="Exportar apenas registros aprovados.")

    p_policy = sub.add_parser("policy", help="Gestão PAP/PDP completa da PolicyEngine.")
    _registrar_subparsers_policy(p_policy, usar_default_global=True)

    p_tool = sub.add_parser("tool", help="Catálogo isolado, aprendizado e execução via TerminalToolHarness.")
    _registrar_subparsers_tool(p_tool, usar_default_global=True)

    p_swarm = sub.add_parser("swarm", help="Orquestração em lote da Colônia Viva limitada por max_spores.")
    _registrar_subparsers_swarm(p_swarm, usar_default_global=True)

    p_db = sub.add_parser("db", help="Manutenção e portabilidade WAL (`checkpoint`, `snapshot`, `integrity`).")
    _registrar_subparsers_db(p_db, usar_default_global=True)

    p_dossie = sub.add_parser(
        "dossie",
        help="Análise completa Externa + Interna e consulta a dossiês (`list`, `show`, `run`).",
    )
    _registrar_subparsers_dossie(p_dossie, usar_default_global=True)

    p_host = sub.add_parser(
        "host-lpe",
        help="Executa o Motor Declarativo de Host (LPE Linux somente leitura, fail-closed via PolicyEngine).",
    )
    p_host.add_argument(
        "modo_host",
        nargs="?",
        default="local",
        choices=("local", "ssh"),
        help="Modo de execução do motor de host ('local' ou 'ssh'; padrão: local).",
    )
    p_host.add_argument("--alvo", default=None, help="Alvo canônico (padrão: 'local' no modo local).")
    p_host.add_argument("--ssh", default=None, help="[usuario@]host para execução remota via SSH BatchMode/Askpass.")
    p_host.add_argument("--porta-ssh", dest="porta_ssh", default="22", help="Porta SSH (1..65535; padrão: 22).")
    p_host.add_argument("--chave", default=None, help="Arquivo de chave privada SSH.")
    p_host.add_argument("--senha", default=None, help="Senha SSH para SSH_ASKPASS (temporária, não persistida).")
    p_host.add_argument("--senha-arquivo", dest="senha_arquivo", default=None, help="Arquivo com senha SSH (0600).")
    p_host.add_argument(
        "--ssh-legado",
        dest="ssh_legado",
        action="store_true",
        default=False,
        help="Opt-in: habilita algoritmos ssh-rsa legados para alvos OpenSSH antigos (desativado por padrão).",
    )
    p_host.add_argument("--sondas", default=None, help="Filtro CSV opcional de IDs de receitas (ex.: id1,id2).")
    p_host.add_argument(
        "--catalogo-dir",
        dest="catalogo_dir",
        default=None,
        help="Diretório alternativo de receitas JSON de host (opcional).",
    )
    p_host.add_argument(
        "--salvar-dossie",
        dest="salvar_dossie",
        action="store_true",
        default=False,
        help="Correlaciona e persiste o resultado em dossie_servidores_alvo no SQLite WAL.",
    )
    p_host.add_argument(
        "--react-host",
        dest="react_host",
        action="store_true",
        default=False,
        help="Opt-in (ADR-046): ativa etapa investigativa ReAct controlada no Host sob PolicyEngine.",
    )
    p_host.add_argument(
        "--max-passos-react-host",
        dest="max_passos_react_host",
        type=int,
        default=None,
        help="Orçamento máximo de passos investigativos ReAct no Host (0 desativa; 1..8 ativa automaticamente).",
    )
    p_host.add_argument(
        "--timeout-react-host",
        dest="timeout_react_host",
        type=float,
        default=90.0,
        help="Orçamento total de tempo (s) para o ciclo ReAct investigativo no Host (padrão: 90.0).",
    )
    _adicionar_flags_comuns_subparser(p_host, True)
    _adicionar_flags_llm(p_host, True)

    p_ml = sub.add_parser(
        "ml",
        help="Inspeção, saúde e checkpoints dos motores ML da Tríade (`status`, `inspect`, `saude`, `checkpoints`, `rollback`, `reset`).",
    )
    p_ml.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite WAL.")
    p_ml.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
    sub_ml = p_ml.add_subparsers(dest="acao_ml", required=True)
    p_ml_st = sub_ml.add_parser("status", help="Exibe métricas da Yuki ML e Nythral ML.")
    _adicionar_flags_comuns_subparser(p_ml_st, False)
    p_ml_in = sub_ml.add_parser("inspect", help="Inspeciona receitas e penalidades por ferramenta.")
    _adicionar_flags_comuns_subparser(p_ml_in, False)
    p_ml_in.add_argument("--ferramenta", default=None, help="Filtrar receitas por ferramenta (ex.: nmap).")
    p_ml_sd = sub_ml.add_parser("saude", help="Executa auditoria de saúde anti-corrompimento da Tríade ML.")
    _adicionar_flags_comuns_subparser(p_ml_sd, False)
    p_ml_ck = sub_ml.add_parser("checkpoints", aliases=["checkpoint"], help="Lista checkpoints WAL assinados da Tríade ML.")
    _adicionar_flags_comuns_subparser(p_ml_ck, False)
    p_ml_rb = sub_ml.add_parser("rollback", help="Restaura Yuki ML e Nythral ML para um checkpoint WAL assinado.")
    _adicionar_flags_comuns_subparser(p_ml_rb, False)
    p_ml_rb.add_argument("--id", dest="checkpoint_id", type=int, default=None, help="ID do checkpoint (padrão: mais recente).")
    p_ml_rs = sub_ml.add_parser("reset", help="Reinicia pesos/receitas de yuki, nythral, murphy, ambos ou todos.")
    _adicionar_flags_comuns_subparser(p_ml_rs, False)
    p_ml_rs.add_argument("--alvo", default="ambos", choices=("yuki", "nythral", "murphy", "ambos", "todos"))
    p_ml_cal = sub_ml.add_parser(
        "calibrar-murphy",
        help="Executa bateria balanceada real em loopback (Labs N3/N4) elevando a Murphy ML até PREDITIVO_ATIVO.",
    )
    _adicionar_flags_comuns_subparser(p_ml_cal, False)
    p_ml_cal.add_argument("--alvo-sinais", dest="alvo_sinais", type=int, default=20, help="Meta de episódios com sinal real (padrão: 20).")
    p_ml_cal.add_argument("--max-ciclos", dest="max_ciclos", type=int, default=24, help="Teto de ciclos balanceados em loopback (padrão: 24).")
    p_ml_cal.add_argument("--portas-fixas", dest="portas_fixas", action="store_true", help="Usa portas canônicas fixas nos labs em vez de portas dinâmicas.")

    p_cve = sub.add_parser(
        "cve",
        help="Base CVE Offline air-gapped (SQLite WAL, Regra 4): `status`, `search`, `import`, `match-dossie`.",
    )
    p_cve.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite WAL.")
    p_cve.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
    sub_cve = p_cve.add_subparsers(dest="acao_cve", required=True)
    p_cve_st = sub_cve.add_parser("status", help="Exibe estatísticas do catálogo CVE offline em modo ?mode=ro.")
    _adicionar_flags_comuns_subparser(p_cve_st, False)
    p_cve_se = sub_cve.add_parser("search", help="Busca CVEs por produto, CVE-ID ou banner/versão em modo ?mode=ro.")
    p_cve_se.add_argument("termo", help="Produto, CVE-ID, texto ou banner/versão (ex.: redis/6.2.6).")
    p_cve_se.add_argument("--versao", default="", help="Versão específica opcional para validação de faixa.")
    _adicionar_flags_comuns_subparser(p_cve_se, False)
    p_cve_im = sub_cve.add_parser("import", help="Importa entradas CVE de arquivo JSON local (HIVEMIND ou NVD 2.0) sob WAL.")
    p_cve_im.add_argument("arquivo", help="Caminho do arquivo JSON local air-gapped.")
    _adicionar_flags_comuns_subparser(p_cve_im, False)
    p_cve_md = sub_cve.add_parser("match-dossie", help="Correlaciona versões reais de um dossiê com a Base CVE Offline (?mode=ro).")
    p_cve_md.add_argument("identificador", help="ID numérico ou alvo_canonico do dossiê.")
    _adicionar_flags_comuns_subparser(p_cve_md, False)

    p_logs = sub.add_parser("logs", help="Lista e exibe logs operacionais unificados (`list`, `show`, `tail`).")
    p_logs.add_argument("--dir", default=None, help="Diretório de logs (padrão: Logs_Operacionais/).")
    p_logs.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
    sub_logs = p_logs.add_subparsers(dest="acao_logs", required=True)
    p_lg_ls = sub_logs.add_parser("list", help="Lista sessões gravadas.")
    p_lg_ls.add_argument("--dir", default=argparse.SUPPRESS)
    p_lg_ls.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    for nm_lg, aj_lg in (
        ("show", "Exibe a última sessão ou sessão específica."),
        ("tail", "Exibe as últimas linhas da sessão operacional."),
    ):
        p_lg_s = sub_logs.add_parser(nm_lg, help=aj_lg)
        p_lg_s.add_argument("seletor", nargs="?", default="ultima", help="'ultima' ou nome do arquivo de sessão.")
        p_lg_s.add_argument("--formato", default="md", choices=("md", "jsonl"))
        p_lg_s.add_argument("--linhas", type=int, default=None, help="Exibir apenas as últimas N linhas.")
        p_lg_s.add_argument("--dir", default=argparse.SUPPRESS)
        p_lg_s.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_lab = sub.add_parser(
        "lab",
        help="Academia de 5 Labs Reais em Loopback e avaliação de graduação da Tríade ML (`list`, `start`, `treinar`, `status`).",
    )
    p_lab.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite WAL.")
    p_lab.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
    sub_lab = p_lab.add_subparsers(dest="acao_lab", required=True)

    p_lab_ls = sub_lab.add_parser("list", help="Lista os 5 níveis da escada de Curriculum Learning.")
    _adicionar_flags_comuns_subparser(p_lab_ls, False)

    p_lab_st = sub_lab.add_parser("status", help="Exibe notas, graduação e estado atual da Tríade ML.")
    _adicionar_flags_comuns_subparser(p_lab_st, False)

    p_lab_run = sub_lab.add_parser("start", help="Sobe um lab real em loopback (127.0.0.10..14) para testes manuais na TUI.")
    p_lab_run.add_argument("--nivel", type=int, required=True, choices=(1, 2, 3, 4, 5), help="Nível do lab (1 a 5).")
    p_lab_run.add_argument("--sem-spoiler", action="store_true", help="Oculta portas/rotas para prática às cegas.")
    p_lab_run.add_argument("--portas-dinamicas", action="store_true", help="Usa portas livres dinâmicas do SO.")
    p_lab_run.add_argument("--duracao-s", type=float, default=None, help="Encerra automaticamente após N segundos.")
    p_lab_run.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_lab_tr = sub_lab.add_parser("treinar", help="Executa treino supervisionado da MotherMind contra o lab e avalia graduação.")
    _adicionar_flags_comuns_subparser(p_lab_tr, False)
    p_lab_tr.add_argument("--nivel", type=int, default=1, choices=(1, 2, 3, 4, 5), help="Nível inicial (1 a 5).")
    p_lab_tr.add_argument("--rodadas", type=int, default=2, help="Número de rodadas por nível (padrão: 2).")
    p_lab_tr.add_argument(
        "--auto-subir",
        action="store_true",
        help="Avança automaticamente para o próximo nível apenas após graduação (>= 80%% por 2x seguidas, 0 erros CLI).",
    )
    p_lab_tr.add_argument("--nivel-max", type=int, default=5, choices=(1, 2, 3, 4, 5), help="Nível teto com --auto-subir.")
    p_lab_tr.add_argument("--portas-dinamicas", action="store_true", help="Usa portas livres dinâmicas do SO.")
    _adicionar_flags_llm(p_lab_tr, True, modo_padrao="ollama")

    p_web = sub.add_parser(
        "web",
        aliases=("studio",),
        help="HIVEMIND Command Center (Web Local Air-Gapped em 127.0.0.1 — ADR-029).",
    )
    p_web.add_argument("--host", default="127.0.0.1", help="Endereço IPv4 loopback estrito (padrão: 127.0.0.1).")
    p_web.add_argument("--port", type=int, default=None, help="Porta TCP local (padrão inteligente: 18787..18807).")
    p_web.add_argument("--db", default=None, help="Caminho do banco SQLite WAL (padrão: hivemind.db local).")
    p_web.add_argument("--max-spores", type=int, default=None, help="Sobrescreve max_spores inicial da colônia ativa.")
    p_web.add_argument(
        "--somente-leitura",
        action="store_true",
        help="Inspeção passiva (?mode=ro): não instancia LLM e bloqueia mutações/comandos ativos.",
    )
    p_web.add_argument(
        "--sem-abrir-navegador",
        action="store_true",
        help="Não abre automaticamente o navegador após iniciar o servidor.",
    )
    p_web.add_argument("--vault", default=None, help="Diretório do Vault Obsidian para exportações.")
    p_web.add_argument("--logs-dir", dest="logs_dir", default=None, help="Diretório alternativo de Logs_Operacionais.")
    p_web.add_argument("--duracao-s", dest="duracao_s", type=float, default=None, help="Encerra automaticamente após N segundos.")
    p_web.add_argument("--json", action="store_true", help="Emite JSON de inicialização sem abrir o navegador.")
    _adicionar_flags_llm(p_web, True, modo_padrao="ollama")

    p_missao = sub.add_parser(
        "missao",
        help="Control Plane de Missões Estratégicas (ingestão -> revisão SHA-256 -> Spores -> relatório — ADR-050).",
    )
    _adicionar_flags_comuns_subparser(p_missao, True)
    sub_missao = p_missao.add_subparsers(dest="acao_missao", required=True)

    p_m_start = sub_missao.add_parser(
        "start",
        help="Inicia nova missão (URL, arquivo, enunciado, dossiê ou --plano-arquivo + --confirmar-hash).",
    )
    p_m_start.add_argument("--url", default=None, help="URL HTTP/HTTPS do enunciado/contexto alvo.")
    p_m_start.add_argument("--arquivo", default=None, help="Arquivo local de enunciado/notas.")
    p_m_start.add_argument("--enunciado", default=None, help="Texto direto do enunciado da missão.")
    p_m_start.add_argument("--enunciado-arquivo", dest="enunciado_arquivo", default=None, help="Arquivo de texto manual do enunciado.")
    p_m_start.add_argument("--stdin", action="store_true", help="Lê enunciado multilinha de stdin até EOF ou '---'.")
    p_m_start.add_argument("--dossie-id", dest="dossie_id", type=int, default=None, help="ID de dossiê existente (?mode=ro).")
    p_m_start.add_argument("--plano-arquivo", dest="plano_arquivo", default=None, help="Estratégia JSON previamente revisada (exige --confirmar-hash).")
    p_m_start.add_argument("--confirmar-hash", dest="confirmar_hash", default=None, help="SHA-256 canônico obrigatório junto com --plano-arquivo.")
    p_m_start.add_argument(
        "--postura",
        default=None,
        choices=("RED", "BLUE"),
        help="Postura soberana da missão (RED ou BLUE); quando informada, prevalece sobre a sugestão do LLM (padrão inicial: RED).",
    )
    p_m_start.add_argument("--somente-ingestao", dest="somente_ingestao", action="store_true", help="Para após ingestão sem invocar o LLM.")
    p_m_start.add_argument("--endpoint", default=None, help="Endpoint Ollama loopback (padrão: http://127.0.0.1:11434).")
    p_m_start.add_argument("--modelo", default="", help="Modelo Ollama explícito (padrão: reutiliza residente em /api/ps).")
    p_m_start.add_argument("--timeout", type=float, default=None, help="Timeout em segundos para chamadas LLM do planejador.")
    _adicionar_flags_comuns_subparser(p_m_start, False)

    p_m_status = sub_missao.add_parser("status", help="Exibe estado atual da FSM da missão (?mode=ro).")
    p_m_status.add_argument("missao_id", help="Identificador da missão (ex.: MISSAO-...).")
    _adicionar_flags_comuns_subparser(p_m_status, False)

    p_m_manual = sub_missao.add_parser(
        "fornecer-enunciado",
        help="Fornece enunciado manual para missão em AGUARDANDO_ENUNCIADO_MANUAL e planeja estratégia.",
    )
    p_m_manual.add_argument("missao_id", help="Identificador da missão.")
    p_m_manual.add_argument("--enunciado", default=None, help="Texto do enunciado manual.")
    p_m_manual.add_argument("--enunciado-arquivo", dest="enunciado_arquivo", default=None, help="Arquivo contendo o enunciado manual.")
    p_m_manual.add_argument("--stdin", action="store_true", help="Lê enunciado multilinha de stdin até EOF ou '---'.")
    p_m_manual.add_argument("--somente-ingestao", dest="somente_ingestao", action="store_true", help="Salva enunciado sem chamar o planejador LLM.")
    p_m_manual.add_argument("--endpoint", default=None, help="Endpoint Ollama loopback (padrão: http://127.0.0.1:11434).")
    p_m_manual.add_argument("--modelo", default="", help="Modelo Ollama explícito.")
    p_m_manual.add_argument("--timeout", type=float, default=None, help="Timeout em segundos para o planejador LLM.")
    _adicionar_flags_comuns_subparser(p_m_manual, False)

    p_m_rev = sub_missao.add_parser("revisar", help="Exibe estratégia DAG, Pre-Flight PolicyEngine e SHA-256 (?mode=ro).")
    p_m_rev.add_argument("missao_id", help="Identificador da missão.")
    _adicionar_flags_comuns_subparser(p_m_rev, False)

    p_m_ed = sub_missao.add_parser("editar", help="Ajusta tarefas, Envelope de Mandato e promoções escaladas em REVISAO_OPERADOR.")
    p_m_ed.add_argument("missao_id", help="Identificador da missão.")
    p_m_ed.add_argument("--desabilitar", default=None, help="IDs de tarefas CSV a desabilitar (ex.: T02,T03).")
    p_m_ed.add_argument("--habilitar", default=None, help="IDs de tarefas CSV a habilitar.")
    p_m_ed.add_argument("--max-spores", dest="max_spores", type=int, default=None, help="Novo limite de max_spores.")
    p_m_ed.add_argument("--timeout-total", dest="timeout_total", type=float, default=None, help="Novo timeout global em segundos.")
    p_m_ed.add_argument("--postura", default=None, choices=("RED", "BLUE"), help="Nova postura (RED/BLUE).")
    p_m_ed.add_argument("--adicionar-alvos-envelope", dest="adicionar_alvos_envelope", default=None, help="Hosts/IPs CSV a acrescentar no Envelope (ex.: 10.10.10.2,sub.lab).")
    p_m_ed.add_argument("--adicionar-portas-envelope", dest="adicionar_portas_envelope", default=None, help="Portas TCP CSV a acrescentar no Envelope (ex.: 8080,8443).")
    grp_sem_porta = p_m_ed.add_mutually_exclusive_group()
    grp_sem_porta.add_argument("--permitir-alvo-sem-porta", dest="permitir_alvo_sem_porta", action="store_true", default=None, help="Autoriza tarefas sem porta explícita (ex.: CLI/Host local) no Envelope.")
    grp_sem_porta.add_argument("--exigir-porta-envelope", dest="permitir_alvo_sem_porta", action="store_false", help="Exige porta explícita no Envelope.")
    p_m_ed.add_argument("--adicionar-castas-envelope", dest="adicionar_castas_envelope", default=None, help="Castas CSV a acrescentar no Envelope (ex.: SPORE_HOST_LPE,SPORE_WEB_VALIDACAO).")
    p_m_ed.add_argument("--nivel-privilegio-max", dest="nivel_privilegio_max", default=None, choices=("PADRAO", "AUTENTICADO", "PRIVILEGIADO_HOST"), help="Novo teto de privilégio do Envelope.")
    p_m_ed.add_argument("--max-ciclos-ooda", dest="max_ciclos_ooda", type=int, default=None, help="Novo teto de ciclos OODA no Envelope (1..12).")
    p_m_ed.add_argument("--max-passos-react-host", dest="max_passos_react_host", type=int, default=None, help="Novo orçamento de passos ReAct no Host (0..8).")
    grp_pers_sint = p_m_ed.add_mutually_exclusive_group()
    grp_pers_sint.add_argument("--persistir-sintetizadas", dest="persistir_sintetizadas", action="store_true", default=None, help="Habilita promoção em disco de sondas sintetizadas (via portão de 4 filtros).")
    grp_pers_sint.add_argument("--nao-persistir-sintetizadas", dest="persistir_sintetizadas", action="store_false", help="Desabilita gravação em disco de sondas sintetizadas no Envelope.")
    p_m_ed.add_argument("--promover-escaladas", dest="promover_escaladas", default=None, help="IDs CSV de hipóteses escaladas a promover após expandir o Envelope (ex.: H-ESC-C2-P1).")
    p_m_ed.add_argument("--reexecutar-preflight", dest="reexecutar_preflight", action="store_true", help="Reexecuta Pre-Flight PolicyEngine sem alterar tarefas.")
    _adicionar_flags_comuns_subparser(p_m_ed, False)

    p_m_rep = sub_missao.add_parser("replanejar", help="Solicita nova versão (v+1) da estratégia ao LLM com feedback do operador.")
    p_m_rep.add_argument("missao_id", help="Identificador da missão.")
    p_m_rep.add_argument("--feedback", required=True, help="Instrução/ajuste do operador para o replanejamento.")
    p_m_rep.add_argument("--endpoint", default=None, help="Endpoint Ollama loopback.")
    p_m_rep.add_argument("--modelo", default="", help="Modelo Ollama explícito.")
    p_m_rep.add_argument("--timeout", type=float, default=None, help="Timeout em segundos para o planejador LLM.")
    _adicionar_flags_comuns_subparser(p_m_rep, False)

    p_m_ap = sub_missao.add_parser("aprovar", help="Aprova estratégia em REVISAO_OPERADOR exigindo match exato do SHA-256.")
    p_m_ap.add_argument("missao_id", help="Identificador da missão.")
    p_m_ap.add_argument("sha256", help="SHA-256 canônico da estratégia revisada.")
    _adicionar_flags_comuns_subparser(p_m_ap, False)

    p_m_ex = sub_missao.add_parser("executar", help="Despacha ciclo OODA e Spores de missão estritamente aprovada e consolida evidências.")
    p_m_ex.add_argument("missao_id", help="Identificador da missão em DESPACHO_SPORES.")
    p_m_ex.add_argument("--salvar-dossie", dest="salvar_dossie", action="store_true", help="Persiste resumo em dossie_servidores_alvo (15 colunas preservadas).")
    p_m_ex.add_argument("--sondas-web-dir", dest="sondas_web_dir", default=None, help="Diretório alternativo de receitas declarativas Web.")
    p_m_ex.add_argument("--sondas-host-dir", dest="sondas_host_dir", default=None, help="Diretório alternativo de receitas declarativas de Host.")
    p_m_ex.add_argument("--ssh", default=None, help="Alvo/credencial SSH '[usuario@]host' para tarefas SPORE_HOST_LPE.")
    p_m_ex.add_argument("--porta-ssh", dest="porta_ssh", default="22", help="Porta SSH para SPORE_HOST_LPE (1..65535; padrão: 22).")
    p_m_ex.add_argument("--chave-ssh", "--chave", dest="chave_ssh", default=None, help="Arquivo de chave privada SSH.")
    p_m_ex.add_argument("--senha", default=None, help="Senha SSH temporária em memória (SSH_ASKPASS; nunca persistida).")
    p_m_ex.add_argument("--senha-arquivo", dest="senha_arquivo", default=None, help="Arquivo com senha SSH (permissão 0600).")
    p_m_ex.add_argument("--ssh-legado", dest="ssh_legado", action="store_true", default=False, help="Opt-in: habilita algoritmos ssh-rsa legados para OpenSSH antigos.")
    p_m_ex.add_argument("--endpoint", default=None, help="Endpoint Ollama loopback para OODA/sintetizador/ReAct Host (padrão: herda da missão ou 127.0.0.1:11434).")
    p_m_ex.add_argument("--modelo", default="", help="Modelo Ollama explícito para OODA/sintetizador (padrão: modelo da estratégia ou residente em /api/ps).")
    p_m_ex.add_argument("--timeout", type=float, default=None, help="Timeout em segundos para chamadas LLM durante a execução.")
    p_m_ex.add_argument("--sem-ooda-llm", dest="sem_ooda_llm", action="store_true", default=False, help="Desativa ciclos adaptativos OODA via LLM (executa apenas o DAG aprovado + Tríade ML).")
    p_m_ex.add_argument("--sem-sintetizador", dest="sem_sintetizador", action="store_true", default=False, help="Desativa síntese de sondas via LLM (executa apenas catálogo declarativo).")
    p_m_ex.add_argument("--cortex-db", dest="cortex_db", default=None, help="Caminho alternativo do banco isolado hivemind_cortex.db.")
    p_m_ex.add_argument("--dual-model", dest="dual_model", action="store_true", default=False, help="Opt-in: ativa Dual-Model (mothermind:latest L0 + qwen2.5-coder:3b L1).")
    _adicionar_flags_comuns_subparser(p_m_ex, False)

    p_m_rel = sub_missao.add_parser("relatorio", help="Exibe relatório consolidado, provas SHA-256 e bloqueios (?mode=ro).")
    p_m_rel.add_argument("missao_id", help="Identificador da missão.")
    _adicionar_flags_comuns_subparser(p_m_rel, False)

    p_m_ab = sub_missao.add_parser("abortar", help="Encerra a missão de forma segura em ABORTADA.")
    p_m_ab.add_argument("missao_id", help="Identificador da missão.")
    p_m_ab.add_argument("--motivo", default="Cancelado pelo operador", help="Motivo registrado no histórico da FSM.")
    _adicionar_flags_comuns_subparser(p_m_ab, False)

    p_m_ls = sub_missao.add_parser("list", help="Lista missões estratégicas persistidas (?mode=ro).")
    p_m_ls.add_argument("--estado", default=None, help="Filtra por estado FSM (ex.: REVISAO_OPERADOR, CONCLUIDA).")
    p_m_ls.add_argument("--limite", type=int, default=50, help="Limite máximo de missões exibidas (padrão: 50).")
    _adicionar_flags_comuns_subparser(p_m_ls, False)

    p_cons = sub.add_parser(
        "conselho",
        help="Deliberação cognitiva hierárquica Nível 0 (MotherMind) + Nível 1 (Yuki/Nythral/Murphy — Onda 2).",
    )
    _adicionar_flags_comuns_subparser(p_cons, True)
    sub_cons = p_cons.add_subparsers(dest="acao_conselho", required=True)
    p_cons_del = sub_cons.add_parser(
        "deliberar",
        help="Executa ciclo completo Percepção -> CRAG -> Conselho dos 3 Tenentes -> Arbitragem MotherMind.",
    )
    p_cons_del.add_argument("objetivo", nargs="+", help="Objetivo técnico em linguagem natural.")
    p_cons_del.add_argument("--alvo", default="", help="Host/IP alvo autorizado (opcional).")
    p_cons_del.add_argument("--portas", default=None, help="Portas TCP CSV observadas (ex.: 80,443,3000).")
    p_cons_del.add_argument("--servicos", default=None, help="Serviços/protocolos CSV observados (ex.: http,redis,mqtt).")
    p_cons_del.add_argument("--postura", default="RED", choices=("RED", "BLUE"), help="Postura operacional (padrão: RED).")
    p_cons_del.add_argument("--cortex-db", dest="cortex_db", default=None, help="Caminho do banco isolado hivemind_cortex.db.")
    p_cons_del.add_argument("--endpoint", default="http://127.0.0.1:11434", help="Endpoint Ollama loopback.")
    p_cons_del.add_argument("--modelo", default=None, help="Modelo Ollama (padrão Single-Model: qwen2.5-coder:3b; opção: qwen3:4b).")
    p_cons_del.add_argument("--dual-model", dest="dual_model", action="store_true", default=False, help="Opt-in: Dual-Model (mothermind:latest L0 + 3b L1).")
    p_cons_del.add_argument("--timeout", type=float, default=360.0, help="Orçamento total de timeout em segundos (padrão: 360.0).")
    p_cons_del.add_argument("--sem-estudo-crag", dest="sem_estudo_crag", action="store_true", default=False, help="Desativa disparo automático de estudo local quando CRAG=INCORRECT.")
    p_cons_del.add_argument("--destilar-estudo", dest="destilar_estudo", action="store_true", default=False, help="Destila Card via LLM se estudo sob demanda for acionado.")
    p_cons_del.add_argument("--forcar-completo", dest="forcar_completo", action="store_true", default=False, help="Força consulta aos 3 Tenentes mesmo quando CRAG=CORRECT.")
    _adicionar_flags_comuns_subparser(p_cons_del, False)

    p_gen = sub.add_parser(
        "genoma",
        help="Auditoria das linhagens evolutivas de GenomaOperacionalSpore (Wilson LB/UB — Onda 3).",
    )
    p_gen.add_argument("--cortex-db", dest="cortex_db", default=None, help="Caminho do banco isolado hivemind_cortex.db.")
    p_gen.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
    sub_gen = p_gen.add_subparsers(dest="acao_genoma", required=True)
    p_gen_ls = sub_gen.add_parser("linhagens", help="Lista linhagens ativas ordenadas por Wilson Lower Bound (exibindo Wilson UB de seleção).")
    p_gen_ls.add_argument("--nicho", default=None, help="Filtra por nicho operacional (ex.: aplicacao_web, rede_tcp, host_ssh).")
    p_gen_ls.add_argument("--limite", type=int, default=24, help="Máximo de linhagens exibidas (padrão: 24).")
    p_gen_ls.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_gen_ls.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Ponto de entrada principal retornando um `CodigoSaidaCLI` inteiro portável."""
    _configurar_console_utf8()
    parser = construir_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        if exc.code in (None, 0):
            return int(CodigoSaidaCLI.SUCESSO)
        return int(CodigoSaidaCLI.ERRO_USO)

    cod_db_inv = _validar_db_cli(args, str(getattr(args, "subcomando", "") or "cli"))
    if cod_db_inv is not None:
        return cod_db_inv

    despacho = {
        "status": _cmd_status,
        "explicar": _cmd_explicar,
        "pedir": _cmd_pedir,
        "vigilia": _cmd_vigilia,
        "estudar": _cmd_estudar,
        "memoria": _cmd_memoria,
        "meta": _cmd_meta,
        "policy": _cmd_policy,
        "tool": _cmd_tool,
        "swarm": _cmd_swarm,
        "db": _cmd_db,
        "dossie": _cmd_dossie,
        "missao": _cmd_missao,
        "conselho": _cmd_conselho,
        "genoma": _cmd_genoma,
        "host-lpe": _cmd_host_lpe,
        "ml": _cmd_ml,
        "cve": _cmd_cve,
        "logs": _cmd_logs,
        "lab": _cmd_lab,
        "web": _cmd_web,
        "studio": _cmd_web,
    }
    handler = despacho.get(args.subcomando)
    if handler is None:
        return int(CodigoSaidaCLI.ERRO_USO)
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
