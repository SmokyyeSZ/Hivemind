"""
========================================================================================
HIVEMIND — ENTRYPOINT CLI UNIFICADO HMAS (Nível 0 + Conselho + Memória CoALA + Campo)
Arquivo: main.py (Raiz do repositório HIVEMIND)
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Subcomandos centrais HMAS:
  - missao   : Control Plane de Missões Estratégicas (ingestão -> revisão SHA-256 -> OODA -> relatório).
  - conselho : Deliberação cognitiva hierárquica (MotherMind + Yuki/Nythral/Murphy + CRAG).
  - estudar  : Motor de Estudo contextualizado FTS5/CRAG (`ferramentas`, `biblioteca`, `url`, `tema`, `buscar`).
  - memoria  : Memória Coletiva CoALA em `hivemind_cortex.db` (`status`, `hidratar`, `buscar`, `skills`, `sinais`).
  - genoma   : Auditoria das linhagens evolutivas (`linhagens` — Wilson LB/UB).
  - vigilia  : Sentinela de Vigília Residente passiva Zero-WAL (`status`, `ciclo`, `start`, `stop`, `instalar-systemd`).
  - policy   : Gestão PAP/PDP fail-closed de regras e configuração da Colônia.
  - db       : Portabilidade SQLite WAL (`checkpoint`, `snapshot`, `integrity`).
  - web      : HIVEMIND Command Center Web Local Air-Gapped em `127.0.0.1` (alias `studio`).
  - status   : Inspeção read-only (`?mode=ro`) do banco SQLite WAL (`--vivo`).

Utilitários ativos de observabilidade e suporte:
  - explicar : Introspecção cognitiva read-only de dossiês e sessões (`--dossie`, `--ultima`).
  - tool     : Catálogo, aprendizado `--help` e execução governada via `TerminalToolHarness`.
  - ml       : Inspeção, saúde, checkpoints, rollback e calibração Murphy ML.
  - cve      : Base CVE Offline air-gapped (`status`, `search`, `import`, `match-dossie`).
  - logs     : Trilhas operacionais forenses (`list`, `show`, `tail`).
  - dossie   : Consulta e exportação read-only (`list`, `show`, `export-md`/`export`, `grafo`).
========================================================================================
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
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
from typing import Any, Dict, List, Optional, Sequence, Tuple

RAIZ_REPOSITORIO = os.path.dirname(os.path.abspath(__file__))
if RAIZ_REPOSITORIO not in sys.path:
    sys.path.insert(0, RAIZ_REPOSITORIO)

from Core.analisador_servidor import (
    ConfigConexaoSSH,
    exportar_dossie_obsidian_md,
    formatar_dossie_obsidian_md,
    resolver_diretorio_vault_hivemind,
    validar_spec_conexao_ssh,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import CausaErroTerminal, TerminalToolHarness
from Core.web_api_dados import _row_para_dossie_servidor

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


def _construir_config_llm(args: argparse.Namespace) -> Any:
    """Constrói e valida `ConfiguracaoLLM` a partir dos argumentos CLI (timeout padrão 120s)."""
    from Core.llm_factory import ConfiguracaoLLM

    timeout_raw = getattr(args, "timeout_llm", None)
    timeout_s = 120.0 if timeout_raw is None else float(timeout_raw)
    if timeout_s <= 0.0:
        raise ValueError(f"--timeout-llm deve ser > 0 (recebido: {timeout_s}).")
    modo_raw = str(getattr(args, "modo_llm", "ollama") or "ollama").strip().lower()
    endpoint = str(getattr(args, "endpoint", "http://127.0.0.1:11434") or "http://127.0.0.1:11434").strip()
    modelo = str(getattr(args, "modelo", "qwen2.5-coder:3b") or "qwen2.5-coder:3b").strip()
    return ConfiguracaoLLM(
        modo=modo_raw,
        endpoint_url=endpoint,
        modelo=modelo,
        timeout_segundos=timeout_s,
    )


def _instanciar_mothermind_soberana_cli(
    args: argparse.Namespace,
    subcomando: str,
    *,
    exigir_ollama: bool = True,
) -> Tuple[Optional[GerenciadorSQLiteWAL], Optional[Any], int]:
    """
    Instancia `GerenciadorSQLiteWAL` + `PolicyEngine` + `MotherMindSoberana` (Nível 0 HMAS),
    validando prontidão do Ollama em modo fail-fast quando `exigir_ollama=True`.
    """
    from Core.mother_mind import MotherMindSoberana
    from Core.servicos_missao import _resolver_cortex_db_para_missao, parsear_endpoint_ollama_loopback

    cod_db_inv = _validar_db_cli(args, subcomando)
    if cod_db_inv is not None:
        return None, None, cod_db_inv
    usar_json = bool(getattr(args, "json", False))
    db_path = str(getattr(args, "db", "hivemind.db") or "hivemind.db")
    endpoint_raw = str(getattr(args, "endpoint", "http://127.0.0.1:11434") or "http://127.0.0.1:11434").strip()
    modelo_arg = getattr(args, "modelo", None)
    if modelo_arg is not None and str(modelo_arg).strip().lower() in ("", "mothermind"):
        modelo_arg = None
    dual_model = bool(getattr(args, "dual_model", False))
    num_ctx_raw = getattr(args, "num_ctx", None)
    num_ctx = int(num_ctx_raw) if (num_ctx_raw is not None and int(num_ctx_raw) > 0) else 3072
    timeout_raw = getattr(args, "timeout_llm", None)
    timeout_s = float(timeout_raw) if (timeout_raw is not None and float(timeout_raw) > 0.0) else 360.0

    gw: Optional[GerenciadorSQLiteWAL] = None
    mother: Optional[MotherMindSoberana] = None
    try:
        host_ol, porta_ol = parsear_endpoint_ollama_loopback(endpoint_raw)
        endpoint_ok = f"http://{host_ol}:{porta_ol}"
        gw = GerenciadorSQLiteWAL(db_path)
        pe = PolicyEngine(gw)
        cortex_path = _resolver_cortex_db_para_missao(db_path, getattr(args, "cortex_db", None))
        mother = MotherMindSoberana(
            db_gateway=gw,
            policy_engine=pe,
            cortex_db_path=cortex_path,
            ollama_endpoint=endpoint_ok,
            modelo=str(modelo_arg).strip() if modelo_arg else None,
            dual_model=dual_model,
            num_ctx=num_ctx,
            timeout_padrao_s=timeout_s,
        )
        if exigir_ollama:
            pront = mother.ollama_adapter.verificar_prontidao_boot()
            if not pront.disponivel:
                msg_err = (
                    f"Motor LLM Ollama indisponível/sem modelo em '{endpoint_ok}': "
                    f"{pront.mensagem_diagnostico}"
                )
                mother.fechar()
                gw.fechar()
                return None, None, _emitir_erro_estruturado(
                    subcomando, msg_err, usar_json, CodigoSaidaCLI.FALHA_INFRA_EXTERNA
                )
        return gw, mother, int(CodigoSaidaCLI.SUCESSO)
    except ValueError as exc:
        if mother is not None:
            mother.fechar()
        if gw is not None:
            gw.fechar()
        return None, None, _emitir_erro_estruturado(
            subcomando, str(exc), usar_json, CodigoSaidaCLI.ERRO_USO
        )
    except (RuntimeError, FileNotFoundError) as exc:
        if mother is not None:
            mother.fechar()
        if gw is not None:
            gw.fechar()
        return None, None, _emitir_erro_estruturado(
            subcomando, str(exc), usar_json, CodigoSaidaCLI.FALHA_INFRA_EXTERNA
        )
    except (sqlite3.Error, OSError) as exc:
        if mother is not None:
            mother.fechar()
        if gw is not None:
            gw.fechar()
        return None, None, _emitir_erro_estruturado(
            subcomando, str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL, db_path=db_path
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
                    f"  notas_amem={cnt.get('memoria_notas_atomicas', 0)} "
                    f"(links={cnt.get('memoria_notas_links', 0)}, evolucoes={cnt.get('memoria_notas_evolucao', 0)}) | "
                    f"biblioteca_docs={cnt['biblioteca_documentos']} | chunks={cnt['biblioteca_chunks']} | "
                    f"fts5={','.join(stats['indices_fts5'])}",
                    usar_json=False,
                )
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "notas":
            dados_n = MemoriaColetiva.listar_notas_atomicas_amem_ro(
                cortex_db,
                dominio=getattr(args, "dominio", None),
                missao_origem_id=getattr(args, "missao", None),
                limite=int(getattr(args, "limite", 30) or 30),
                incluir_links_e_evolucoes=True,
            )
            if usar_json:
                _emitir_saida(dados_n, usar_json=True)
            else:
                _emitir_saida(
                    f"[MEMORIA-NOTAS-AMEM] db={dados_n['cortex_db_path']} (ro) Total={dados_n['total']}",
                    usar_json=False,
                )
                for nt in dados_n["notas"]:
                    tags_s = ",".join(nt.get("tags") or ())
                    n_lnk = len(nt.get("links") or ())
                    n_evo = len(nt.get("evolucoes") or ())
                    _emitir_saida(
                        f"  - {nt['nota_id']} [{nt['dominio']}|v{nt['versao']}] "
                        f"e_pred={nt['erro_predicao']:.3f} conf={nt['confianca']:.3f} "
                        f"motivo={nt['motivo_surpresa']} modo={nt['modo_destilacao']} "
                        f"links={n_lnk} evos={n_evo} tags=[{tags_s}]\n"
                        f"    {str(nt['conteudo_destilado'])[:180]}",
                        usar_json=False,
                    )
            return int(CodigoSaidaCLI.SUCESSO)

        if acao == "destilar":
            from Core.servicos_missao import destilar_memoria_missao

            mid_d = str(getattr(args, "missao", "") or "").strip()
            if not mid_d:
                return _emitir_erro_estruturado(
                    "memoria:destilar",
                    "Informe --missao <MISSAO_ID> para destilação Nemori + A-MEM.",
                    usar_json,
                    CodigoSaidaCLI.ERRO_USO,
                )
            db_leg = str(getattr(args, "db", "hivemind.db") or "hivemind.db")
            res_d = destilar_memoria_missao(
                db_leg,
                mid_d,
                cortex_db_path=cortex_db,
                habilitar_llm=bool(getattr(args, "llm", False)),
                ollama_endpoint=getattr(args, "endpoint", None),
                modelo=str(getattr(args, "modelo", "") or ""),
                timeout_pos_missao_s=float(getattr(args, "timeout", 90.0) or 90.0),
                limiar_erro_predicao=getattr(args, "limiar", None),
                max_episodios=getattr(args, "max_episodios", None),
            )
            if usar_json:
                _emitir_saida(res_d, usar_json=True)
            else:
                _emitir_saida(
                    f"[MEMORIA-DESTILAR] missao={res_d['missao_id']} cortex={res_d['cortex_db_path']}\n"
                    f"  episodios={res_d['episodios_segmentados']} "
                    f"(filtrados_infra={res_d['episodios_filtrados_infra']}, "
                    f"baixo_erro={res_d['episodios_descartados_baixo_erro']}, "
                    f"duplicados_ignorados={res_d['episodios_duplicados_ignorados']}, "
                    f"cortados_teto={res_d['episodios_cortados_teto_missao']})\n"
                    f"  notas_destiladas={res_d['total_notas_destiladas']} | "
                    f"links={res_d['total_links_criados']} | "
                    f"evolucoes={res_d['total_evolucoes_registradas']} | "
                    f"llm_calls={res_d['chamadas_llm_executadas']} | "
                    f"fallbacks={res_d['fallbacks_deterministicos']} ({res_d['duracao_ms']:.1f}ms)",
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

            if acao == "reconciliar-voyager":
                res_rv = mem.reconciliar_rigor_voyager()
                if usar_json:
                    _emitir_saida(res_rv, usar_json=True)
                else:
                    _emitir_saida(
                        f"[MEMORIA-RECONCILIAR-VOYAGER] cortex={res_rv['cortex_db_path']}\n"
                        f"  avaliadas={res_rv['avaliadas']} | "
                        f"rebaixadas_sem_sha256={res_rv['rebaixadas_sem_sha256']} | "
                        f"preservadas_com_sha256={res_rv['preservadas_com_sha256']} | "
                        f"ja_candidatas={res_rv['ja_candidatas']}",
                        usar_json=False,
                    )
                return int(CodigoSaidaCLI.SUCESSO)

        return _emitir_erro_estruturado(
            "memoria", f"Ação memoria desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
        )
    except (FileNotFoundError, LookupError, OSError, ValueError, sqlite3.Error) as exc:
        return _emitir_erro_estruturado(
            f"memoria:{acao}", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL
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


def _montar_argv_tool_cli(
    ficha: Optional[Any],
    binario: str,
    args_in: Sequence[str],
    alvo_recurso: str,
) -> List[str]:
    prefixo = list(getattr(ficha, "prefixo_args", ()) or ()) if ficha is not None else []
    bin_eff = str(getattr(ficha, "caminho_resolvido", "") or getattr(ficha, "binario", "") or binario)
    argv = [bin_eff, *prefixo, *(str(a) for a in args_in)]
    if alvo_recurso and alvo_recurso != "local" and alvo_recurso not in argv and ficha is not None and getattr(ficha, "aceita_alvo_posicional", False):
        argv.append(alvo_recurso)
    return argv


def _executar_tool_cli(
    gw: GerenciadorSQLiteWAL,
    pe: PolicyEngine,
    harness: TerminalToolHarness,
    args: argparse.Namespace,
) -> int:
    acao = str(args.acao_tool)
    usar_json = bool(getattr(args, "json", False))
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
            if not binario:
                if not nome:
                    return _emitir_erro_estruturado(
                        "tool:run", "Informe --nome registrado ou --binario.", usar_json, CodigoSaidaCLI.ERRO_USO
                    )
                binario = ficha.binario if ficha is not None else nome
            ferr_nome = str(nome or os.path.basename(str(binario)))
            alvo_rec = str(args.alvo)
            porta_val = args.porta
            dec_pol = pe.avaliar_alvo(alvo_rec, porta=porta_val, ferramenta=ferr_nome)
            if not dec_pol.permitido:
                return _emitir_erro_estruturado(
                    "tool:run",
                    f"POLITICA_NEGADA: {dec_pol.motivo}",
                    usar_json,
                    CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA,
                )
            timeout_eff = float(args.timeout) if args.timeout is not None else 15.0
            if bool(args.aprender):
                if ficha is None:
                    harness.registrar_ferramenta(nome=ferr_nome, binario=str(binario), usar_help=True)
                res, _, _ = harness.aprender_e_executar(
                    nome_tool=ferr_nome,
                    args_iniciais=args_in,
                    alvo_recurso=alvo_rec,
                    timeout_s=timeout_eff,
                )
            else:
                argv_cmd = _montar_argv_tool_cli(ficha, str(binario), args_in, alvo_rec)
                res = harness.executar(
                    argv_cmd,
                    alvo_recurso=alvo_rec,
                    porta=porta_val,
                    ferramenta=ferr_nome,
                    timeout_s=timeout_eff,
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
            mem = gw.executar_leitura(_ler_mem)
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
    usar_json = bool(getattr(args, "json", False))
    db_path = str(getattr(args, "db", "hivemind.db") or "hivemind.db")
    gw: Optional[GerenciadorSQLiteWAL] = None
    try:
        gw = GerenciadorSQLiteWAL(db_path)
        pe = PolicyEngine(gw)
        harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
        return _executar_tool_cli(gw, pe, harness, args)
    except (sqlite3.Error, OSError, ValueError) as exc:
        return _emitir_erro_estruturado(
            "tool", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL, db_path=db_path
        )
    finally:
        if gw is not None:
            gw.fechar()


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


def _formatar_dossie_resumo_terminal(
    dos: Any,
    *,
    secao: Optional[str] = None,
    cves_offline: Sequence[Any] = (),
) -> List[str]:
    """Formatação read-only limpa de `DossieServidorAlvo` para terminal (zero acoplamento a console_soberano)."""
    if secao == "cve":
        linhas_c = [f"[DOSSIE #{dos.id} — CVES OFFLINE] alvo={dos.alvo_canonico} matches={len(cves_offline)}"]
        for m in cves_offline:
            md = m.to_dict() if hasattr(m, "to_dict") else (dict(m) if isinstance(m, dict) else {})
            linhas_c.append(
                f"  - {md.get('cve_id', '?')} | {md.get('produto', '?')} {md.get('versao_detectada', '')} "
                f"[{md.get('severidade', '?')}] CVSS={float(md.get('cvss_v3', 0.0) or 0.0):.1f} - {md.get('resumo', '')}"
            )
        if not cves_offline:
            linhas_c.append("  (nenhum CVE correlacionado no catálogo offline)")
        return linhas_c
    md_full = formatar_dossie_obsidian_md(dos, cves_offline=list(cves_offline), incluir_grafo_mermaid=(secao == "grafo"))
    return md_full.splitlines()


def _executar_dossie_acao(
    db_path: str,
    args: argparse.Namespace,
) -> int:
    """Consulta e exportação estritamente read-only (`?mode=ro`) de dossiês persistidos."""
    acao = str(args.acao_dossie)
    if acao == "export":
        acao = "export-md"
    usar_json = bool(getattr(args, "json", False))

    if acao not in ("list", "show", "export-md", "grafo"):
        return _emitir_erro_estruturado(
            "dossie", f"Ação dossie desconhecida: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
        )

    from Core.base_cve_offline import BaseCVEOffline
    from Core.grafo_superficie import construir_grafo_superficie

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
                dossies_ro = [_row_para_dossie_servidor(r) for r in rows]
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
            dossies_ro = [_row_para_dossie_servidor(r) for r in rows_exp]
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
        dos_ro = _row_para_dossie_servidor(row)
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
        linhas_ro = _formatar_dossie_resumo_terminal(dos_ro, secao=secao_ro, cves_offline=cves_ro)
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


def _cmd_dossie(args: argparse.Namespace) -> int:
    return _executar_dossie_acao(str(args.db), args)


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
    sub = parser.add_subparsers(dest="acao_dossie", required=True)

    p_dlist = sub.add_parser("list", help="Lista dossiês persistidos em modo somente leitura (?mode=ro).")
    _adicionar_flags_comuns_subparser(p_dlist, False)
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

    p_dexp = sub.add_parser(
        "export-md",
        aliases=("export",),
        help="Exporta dossiês para Obsidian Markdown (`Vault_HIVEMIND/Servidores/`) em modo ?mode=ro.",
    )
    p_dexp.add_argument("identificador", nargs="?", default=None, help="ID numérico, alvo_canonico ou 'all'.")
    p_dexp.add_argument("--all", action="store_true", help="Exporta todos os dossiês recentes (até --limit).")
    p_dexp.add_argument("--limit", type=int, default=100, help="Limite máximo ao usar --all.")
    p_dexp.add_argument("--vault", default=None, help="Diretório alvo do Vault Obsidian (padrão: ../Vault_HIVEMIND).")
    _adicionar_flags_comuns_subparser(p_dexp, False)

    p_dgr = sub.add_parser(
        "grafo",
        help="Gera Grafo de Fluxo & Superfície de Ataque (Mermaid) de um dossiê em modo ?mode=ro.",
    )
    p_dgr.add_argument("identificador", help="ID numérico ou alvo_canonico.")
    p_dgr.add_argument("--out", default=None, help="Caminho opcional de arquivo .md para salvar o diagrama Mermaid.")
    p_dgr.add_argument("--max-nos", dest="max_nos", type=int, default=48, help="Limite máximo de nós no grafo (padrão: 48).")
    _adicionar_flags_comuns_subparser(p_dgr, False)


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
            dos_ro = _row_para_dossie_servidor(row)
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
                linhas_md = _formatar_dossie_resumo_terminal(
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


def _cmd_web(args: argparse.Namespace) -> int:
    """Inicia o servidor local hardened (127.0.0.1) do HIVEMIND Command Center HMAS."""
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

    gw_web: Optional[GerenciadorSQLiteWAL] = None
    mother: Optional[Any] = None
    if not somente_leitura:
        # Fail-Fast obrigatório: valida Ollama em 127.0.0.1:11434 ANTES de abrir HTTP/navegador
        args.db = db_resolvido
        gw_web, mother, cod_boot = _instanciar_mothermind_soberana_cli(args, "web", exigir_ollama=True)
        if mother is None:
            if not usar_json:
                sys.stderr.write(
                    "[HIVEMIND-WEB] Dica: para inspeção passiva (Abas 2-7) sem Ollama ativo, use '--somente-leitura'.\n"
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
                possui_db_gateway=True,
            )
            srv.bridge_ops = bridge
            bridge.iniciar()
            mother = None
            gw_web = None
    except ValueError as exc:
        if srv is not None:
            srv.encerrar()
        if mother is not None:
            mother.fechar()
        if gw_web is not None:
            gw_web.fechar()
        return _emitir_erro_estruturado("web", str(exc), usar_json, CodigoSaidaCLI.ERRO_USO)
    except OSError as exc:
        if srv is not None:
            srv.encerrar()
        if mother is not None:
            mother.fechar()
        if gw_web is not None:
            gw_web.fechar()
        return _emitir_erro_estruturado("web", str(exc), usar_json, CodigoSaidaCLI.ERRO_OPERACIONAL)
    except Exception as exc:
        if srv is not None:
            srv.encerrar()
        if mother is not None:
            mother.fechar()
        if gw_web is not None:
            gw_web.fechar()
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
    res_nem = rel.get("resumo_nemori_amem")
    if isinstance(res_nem, dict):
        linhas.append(
            f"Memoria     : notas_amem={int(rel.get('notas_atomicas_destiladas', 0) or 0)} | "
            f"links={int(rel.get('links_amem_criados', 0) or 0)} | "
            f"evolucoes={int(rel.get('notas_amem_evoluidas', 0) or 0)} | "
            f"descartados_baixo_erro={int(res_nem.get('episodios_descartados_baixo_erro', 0) or 0)}"
        )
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
        executar_remediacao_missao,
        fornecer_enunciado_missao,
        iniciar_missao,
        listar_missoes_ro,
        obter_artefatos_missao_ro,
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
                risco_operacional_max=getattr(args, "risco_operacional_max", None),
                permitir_remediacao_blue=getattr(args, "permitir_remediacao_blue", None),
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
                motor_ooda=str(getattr(args, "motor_ooda", "mothermind") or "mothermind"),
                ssh_configs_por_alvo=ssh_map,
                habilitar_ooda_llm=(not bool(getattr(args, "sem_ooda_llm", False))),
                habilitar_sintetizador=(not bool(getattr(args, "sem_sintetizador", False))),
                habilitar_nemori_amem=(not bool(getattr(args, "sem_nemori", False))),
                habilitar_llm_nemori=getattr(args, "nemori_llm", None),
                timeout_pos_missao_nemori_s=float(getattr(args, "timeout_nemori", 90.0) or 90.0),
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

        if acao == "artefatos":
            mid = str(args.missao_id).strip()
            cofre_dir = getattr(args, "cofre_dir", None)
            res = obter_artefatos_missao_ro(db_path, mid, diretorio_cofre=cofre_dir)
            arts = res.get("artefatos") or []
            if not arts:
                txt = (
                    f"[MISSAO-ARTEFATOS] {mid} | Cofre={res.get('caminho_cofre')} "
                    f"(existe={res.get('cofre_existe')}, total=0)"
                )
            else:
                linhas_a = [
                    f"=== COFRE ISOLADO DE ARTEFATOS ({mid} | perm={res.get('permissao_octal') or '-'} | total={len(arts)}) ==="
                ]
                for a in arts:
                    linhas_a.append(
                        f"  {a['artefato_id']} | {a['tipo']} | {a['caminho_alvo']} | "
                        f"modo={a.get('modo_octal') or '-'} | bytes={a.get('tamanho_bytes', 0)} | "
                        f"sha256={str(a.get('sha256') or '')[:16]}..."
                    )
                txt = "\n".join(linhas_a)
            return _responder(res, txt, CodigoSaidaCLI.SUCESSO)

        if acao == "remediar":
            mid = str(args.missao_id).strip()
            params_patch: Dict[str, Any] = {}
            params_json_raw = getattr(args, "parametros_json", None)
            if params_json_raw:
                parsed_p = json.loads(str(params_json_raw))
                if not isinstance(parsed_p, dict):
                    raise ValueError("--parametros-json deve ser um objeto JSON.")
                params_patch.update(parsed_p)
            if getattr(args, "modo_destino", None):
                params_patch["modo_destino"] = str(args.modo_destino).strip()

            sonda_spec_cli: Optional[Any] = None
            sonda_arq = getattr(args, "sonda_arquivo", None)
            if sonda_arq:
                p_sonda = Path(str(sonda_arq)).expanduser().resolve()
                sonda_spec_cli = json.loads(p_sonda.read_text(encoding="utf-8"))

            porta_ssh_raw = str(getattr(args, "porta_ssh", "22") or "22").strip()
            if not porta_ssh_raw.isdigit():
                raise ValueError(f"--porta-ssh inválida: {porta_ssh_raw!r}.")
            senha_ssh_raw = getattr(args, "senha", None)
            ssh_cfg = _parsear_ssh_cli(
                getattr(args, "ssh", None),
                int(porta_ssh_raw),
                getattr(args, "chave_ssh", None),
                senha_ssh=senha_ssh_raw,
                senha_arquivo=getattr(args, "senha_arquivo", None),
                ssh_legado=bool(getattr(args, "ssh_legado", False)),
            )
            segs_rem: Tuple[str, ...] = (str(senha_ssh_raw),) if senha_ssh_raw else ()

            def _prog_rem(linha: str) -> None:
                _emitir_progresso_stderr(linha, segredos=segs_rem)

            dir_host = Path(args.sondas_host_dir).expanduser().resolve() if getattr(args, "sondas_host_dir", None) else None
            res = executar_remediacao_missao(
                db_path,
                mid,
                receita_id=str(args.receita).strip(),
                caminho_alvo=str(args.caminho).strip(),
                alvo_recurso=getattr(args, "alvo", None),
                porta=getattr(args, "porta", None),
                parametros_patch=params_patch,
                sonda_verificacao_spec=sonda_spec_cli,
                sonda_verificacao_id=str(getattr(args, "sonda_id", "") or ""),
                rollback_se_incompleta=(not bool(getattr(args, "sem_rollback_incompleta", False))),
                ssh_config=ssh_cfg,
                timeout_s=getattr(args, "timeout", None),
                cortex_db_path=getattr(args, "cortex_db", None),
                diretorio_cofre=getattr(args, "cofre_dir", None),
                diretorio_sondas_host=dir_host,
                callback_progresso=_prog_rem,
            )
            rem = res["remediacao"]
            cod = (
                CodigoSaidaCLI.SUCESSO
                if res.get("ok")
                else (
                    CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA
                    if rem.get("status") == "BLOQUEADO_GOVERNANCA"
                    else CodigoSaidaCLI.ERRO_OPERACIONAL
                )
            )
            prova = rem.get("prova_remediacao") or {}
            txt = (
                f"[MISSAO-BLUE] {mid} | Receita={rem['receita_id']} | Status={rem['status']} | "
                f"Transicao={rem['transicao']} | Risco={rem['classe_risco']} | "
                f"Rollback={rem['rollback_executado']} | Prova={str(prova.get('prova_remediacao_sha256') or '-')[:16]}\n"
                f"Motivo: {rem.get('motivo', '')}"
            )
            return _responder(res, txt, cod)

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
        help="Memória Coletiva CoALA + A-MEM/Nemori em hivemind_cortex.db (`status`, `hidratar`, `buscar`, `skills`, `sinais`, `notas`, `destilar`).",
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
    p_mem_bu.add_argument(
        "--camada",
        default="todas",
        choices=("todas", "semantica", "episodica", "skills", "biblioteca", "notas_amem"),
        help="Camada CoALA/A-MEM alvo.",
    )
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

    p_mem_rv = sub_mem.add_parser(
        "reconciliar-voyager",
        help="Reconcilia rigor epistêmico Voyager: rebaixa skills sem evidencia_verificacao_sha256 válida.",
    )
    p_mem_rv.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_mem_rv.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_mem_nt = sub_mem.add_parser(
        "notas",
        help="Lista notas atômicas A-MEM, links semânticos e histórico de evolução (?mode=ro).",
    )
    p_mem_nt.add_argument("--dominio", default=None, help="Filtro de domínio (web, host_linux, rede, opsec, ferramenta_cli, protocolo, geral).")
    p_mem_nt.add_argument("--missao", default=None, help="Filtro por missao_origem_id.")
    p_mem_nt.add_argument("--limite", type=int, default=30, help="Limite de notas exibidas (padrão: 30).")
    p_mem_nt.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_mem_nt.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_mem_ds = sub_mem.add_parser(
        "destilar",
        help="Executa destilação pós-missão Nemori + A-MEM idempotente a partir de uma missão salva (?mode=ro em hivemind.db).",
    )
    p_mem_ds.add_argument("--missao", required=True, help="Identificador da missão (ex.: MISSAO-...) a destilar.")
    p_mem_ds.add_argument("--db", default="hivemind.db", help="Banco hivemind.db lido estritamente em ?mode=ro.")
    p_mem_ds.add_argument("--llm", action="store_true", default=False, help="Ativa destilação via Constrained Decoding no Ollama local (fallback determinístico se offline).")
    p_mem_ds.add_argument("--endpoint", default=None, help="Endpoint Ollama loopback (padrão: http://127.0.0.1:11434).")
    p_mem_ds.add_argument("--modelo", default="", help="Modelo Ollama explícito (padrão: qwen2.5-coder:3b).")
    p_mem_ds.add_argument("--timeout", type=float, default=90.0, help="Orçamento total pós-missão em segundos (padrão: 90).")
    p_mem_ds.add_argument("--limiar", type=float, default=None, help="Limiar customizado de erro de predição Nemori (padrão: 0.45).")
    p_mem_ds.add_argument("--max-episodios", dest="max_episodios", type=int, default=None, help="Máximo de episódios destilados (padrão: 3).")
    p_mem_ds.add_argument("--cortex-db", dest="cortex_db", default=argparse.SUPPRESS)
    p_mem_ds.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    p_policy = sub.add_parser("policy", help="Gestão PAP/PDP completa da PolicyEngine.")
    _registrar_subparsers_policy(p_policy, usar_default_global=True)

    p_tool = sub.add_parser("tool", help="Catálogo isolado, aprendizado e execução via TerminalToolHarness.")
    _registrar_subparsers_tool(p_tool, usar_default_global=True)

    p_db = sub.add_parser("db", help="Manutenção e portabilidade WAL (`checkpoint`, `snapshot`, `integrity`).")
    _registrar_subparsers_db(p_db, usar_default_global=True)

    p_dossie = sub.add_parser(
        "dossie",
        help="Consulta e exportação read-only de dossiês (`list`, `show`, `export-md`/`export`, `grafo`).",
    )
    _registrar_subparsers_dossie(p_dossie, usar_default_global=True)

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

    p_web = sub.add_parser(
        "web",
        aliases=("studio",),
        help="HIVEMIND Command Center HMAS (Web Local Air-Gapped em 127.0.0.1).",
    )
    p_web.add_argument("--host", default="127.0.0.1", help="Endereço IPv4 loopback estrito (padrão: 127.0.0.1).")
    p_web.add_argument("--port", type=int, default=None, help="Porta TCP local (padrão inteligente: 18787..18807).")
    p_web.add_argument("--db", default=None, help="Caminho do banco SQLite WAL (padrão: hivemind.db local).")
    p_web.add_argument("--cortex-db", dest="cortex_db", default=None, help="Caminho alternativo do banco hivemind_cortex.db.")
    p_web.add_argument("--dual-model", dest="dual_model", action="store_true", default=False, help="Opt-in: ativa Dual-Model (mothermind:latest L0 + 3b L1).")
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
    p_m_ed.add_argument(
        "--risco-operacional-max",
        dest="risco_operacional_max",
        default=None,
        choices=("SEGURO_NAO_DESTRUTIVO", "INSTAVEL_OU_DESTRUTIVO"),
        help="Teto de risco operacional autorizado no Envelope (selado no SHA-256).",
    )
    grp_perm_blue = p_m_ed.add_mutually_exclusive_group()
    grp_perm_blue.add_argument("--permitir-remediacao-blue", dest="permitir_remediacao_blue", action="store_true", default=None, help="Autoriza explicitamente remediação Blue Team no Envelope selado.")
    grp_perm_blue.add_argument("--nao-permitir-remediacao-blue", dest="permitir_remediacao_blue", action="store_false", help="Revoga autorização de remediação Blue Team no Envelope.")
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
    p_m_ex.add_argument("--sem-nemori", dest="sem_nemori", action="store_true", default=False, help="Desativa o pipeline pós-missão Nemori + A-MEM.")
    grp_nem_llm = p_m_ex.add_mutually_exclusive_group()
    grp_nem_llm.add_argument("--nemori-llm", dest="nemori_llm", action="store_true", default=None, help="Força destilação LLM pós-missão Nemori (mesmo se --sem-ooda-llm).")
    grp_nem_llm.add_argument("--sem-nemori-llm", dest="nemori_llm", action="store_false", help="Executa Nemori + A-MEM em modo 100% determinístico (0 chamadas Ollama pós-missão).")
    p_m_ex.add_argument("--timeout-nemori", dest="timeout_nemori", type=float, default=90.0, help="Orçamento total pós-missão Nemori/A-MEM em segundos (padrão: 90).")
    p_m_ex.add_argument("--cortex-db", dest="cortex_db", default=None, help="Caminho alternativo do banco isolado hivemind_cortex.db.")
    p_m_ex.add_argument("--dual-model", dest="dual_model", action="store_true", default=False, help="Opt-in: ativa Dual-Model (mothermind:latest L0 + qwen2.5-coder:3b L1).")
    p_m_ex.add_argument(
        "--motor-ooda",
        dest="motor_ooda",
        choices=("mothermind", "legado_planejador"),
        default="mothermind",
        help="Motor cognitivo do ciclo OODA (padrão: mothermind = MotherMind + ConselhoTenentes + CRAG + Reflexion).",
    )
    _adicionar_flags_comuns_subparser(p_m_ex, False)

    p_m_rel = sub_missao.add_parser("relatorio", help="Exibe relatório consolidado, provas SHA-256 e bloqueios (?mode=ro).")
    p_m_rel.add_argument("missao_id", help="Identificador da missão.")
    _adicionar_flags_comuns_subparser(p_m_rel, False)

    p_m_rem = sub_missao.add_parser(
        "remediar",
        help="Executa remediação Blue Team em ciclo fechado (Snapshot 0o600 -> Patch -> Rollback -> Re-Verificação).",
    )
    p_m_rem.add_argument("missao_id", help="Identificador da missão aprovada com permitir_remediacao_blue=True.")
    p_m_rem.add_argument("--receita", required=True, help="ID da receita declarativa em Core/remediacoes_blue/ (ex.: hardening_permissoes_arquivo_critico).")
    p_m_rem.add_argument("--caminho", required=True, help="Caminho absoluto do arquivo alvo no host autorizado.")
    p_m_rem.add_argument("--alvo", default=None, help="Host/IP alvo dentro do Envelope (padrão: primeiro alvo do Envelope ou SSH).")
    p_m_rem.add_argument("--porta", type=int, default=None, help="Porta TCP alvo dentro do Envelope (opcional se permitido sem porta).")
    p_m_rem.add_argument("--modo-destino", dest="modo_destino", default=None, help="Modo octal/simbólico seguro para hardening de permissão (ex.: 0600).")
    p_m_rem.add_argument("--parametros-json", dest="parametros_json", default=None, help="Objeto JSON com parâmetros estruturados do patch.")
    p_m_rem.add_argument("--sonda-id", dest="sonda_id", default="", help="ID da sonda declarativa de verificação em Core/sondas_host_declarativas/.")
    p_m_rem.add_argument("--sonda-arquivo", dest="sonda_arquivo", default=None, help="Arquivo JSON contendo especificação de sonda declarativa para pré/re-verificação.")
    p_m_rem.add_argument("--sondas-host-dir", dest="sondas_host_dir", default=None, help="Diretório alternativo de sondas declarativas de Host.")
    p_m_rem.add_argument("--sem-rollback-incompleta", dest="sem_rollback_incompleta", action="store_true", default=False, help="Não reverter automaticamente se re-verificação ainda indicar VULNERAVEL.")
    p_m_rem.add_argument("--ssh", default=None, help="Alvo/credencial SSH '[usuario@]host' para remediação remota.")
    p_m_rem.add_argument("--porta-ssh", dest="porta_ssh", default="22", help="Porta SSH (padrão: 22).")
    p_m_rem.add_argument("--chave-ssh", "--chave", dest="chave_ssh", default=None, help="Arquivo de chave privada SSH.")
    p_m_rem.add_argument("--senha", default=None, help="Senha SSH em memória (SSH_ASKPASS; nunca persistida).")
    p_m_rem.add_argument("--senha-arquivo", dest="senha_arquivo", default=None, help="Arquivo 0600 com senha SSH.")
    p_m_rem.add_argument("--ssh-legado", dest="ssh_legado", action="store_true", default=False, help="Habilita algoritmos ssh-rsa legados.")
    p_m_rem.add_argument("--timeout", type=float, default=None, help="Timeout total em segundos para a remediação.")
    p_m_rem.add_argument("--cortex-db", dest="cortex_db", default=None, help="Caminho alternativo de hivemind_cortex.db.")
    p_m_rem.add_argument("--cofre-dir", dest="cofre_dir", default=None, help="Diretório alternativo para artefatos_missoes/.")
    _adicionar_flags_comuns_subparser(p_m_rem, False)

    p_m_art = sub_missao.add_parser(
        "artefatos",
        help="Lista metadados do cofre isolado 0o600 da missão (?mode=ro, sem conteúdo bruto).",
    )
    p_m_art.add_argument("missao_id", help="Identificador da missão.")
    p_m_art.add_argument("--cofre-dir", dest="cofre_dir", default=None, help="Diretório alternativo para artefatos_missoes/.")
    _adicionar_flags_comuns_subparser(p_m_art, False)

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
        "vigilia": _cmd_vigilia,
        "estudar": _cmd_estudar,
        "memoria": _cmd_memoria,
        "policy": _cmd_policy,
        "tool": _cmd_tool,
        "db": _cmd_db,
        "dossie": _cmd_dossie,
        "missao": _cmd_missao,
        "conselho": _cmd_conselho,
        "genoma": _cmd_genoma,
        "ml": _cmd_ml,
        "cve": _cmd_cve,
        "logs": _cmd_logs,
        "web": _cmd_web,
        "studio": _cmd_web,
    }
    handler = despacho.get(args.subcomando)
    if handler is None:
        return int(CodigoSaidaCLI.ERRO_USO)
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
