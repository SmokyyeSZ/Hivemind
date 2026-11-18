"""
========================================================================================
HIVEMIND — ENTRYPOINT CLI PORTÁTIL DE OPERAÇÃO, RECONHECIMENTO E META-CÓRTEX
Arquivo: main.py (Raiz do repositório HIVEMIND)
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Subcomandos canônicos:
  - recon  : Reconhecimento estritamente passivo (somente leitura) de PID vivo.
  - operar : Orquestração da Tríade (MotherMind + Yuki + Nythral + Escudo Simplex-RTA).
  - status : Inspeção read-only (`?mode=ro`) do banco SQLite WAL sem criar fantasmas.
  - meta   : Gestão do Meta-Córtex (`skills`, `dataset`, `curar`).
  - demo   : Execução explícita de demonstração laboratorial controlada.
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
import sqlite3
import sys
from typing import Any, Dict, List, Optional, Sequence

RAIZ_REPOSITORIO = os.path.dirname(os.path.abspath(__file__))
if RAIZ_REPOSITORIO not in sys.path:
    sys.path.insert(0, RAIZ_REPOSITORIO)

from Core.intelligence_gatherer import IntelligenceGatherer
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM
from Core.escudo_simplex import ModoOperacaoSpore
from Core.skill_registry import SkillRegistry
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.training_pipeline import TrainingPipeline
from Skills.assimilador_externo import AssimiladorExterno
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
)

_TERMOS_VETO_SEGURANCA = (
    "VETOED_FAIL_CLOSED",
    "MODO_CONTINGENCIA_HAC",
    "ACG",
    "PERFIL_SEM_SKILL_OFENSIVA",
    "PARANOIA",
    "NENHUM_HOOK_ATIVO",
    "DELIRIO_SINAPTICO",
    "SPRT_POSTERIOR",
    "HISTERESE_HAC",
    "CAPACIDADE_INDISPONIVEL",
    "ASSIMILADOR_NATIVO_INDISPONIVEL",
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


def _verificar_pid_ativo(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == "win32":
        return AssimiladorExterno._processo_esta_vivo(pid)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _construir_config_llm(args: argparse.Namespace) -> ConfiguracaoLLM:
    modo_str = str(getattr(args, "modo_llm", "legado")).strip().lower()
    if modo_str == ModoBackendLLM.LEGADO.value:
        return ConfiguracaoLLM(modo=ModoBackendLLM.LEGADO)
    if modo_str == ModoBackendLLM.OLLAMA.value:
        return ConfiguracaoLLM(
            modo=ModoBackendLLM.OLLAMA,
            endpoint_url=getattr(args, "endpoint", "http://localhost:11434"),
            modelo=getattr(args, "modelo", "mothermind"),
            exigir_disponibilidade=True,
        )
    if modo_str == ModoBackendLLM.LLAMACPP.value:
        return ConfiguracaoLLM(
            modo=ModoBackendLLM.LLAMACPP,
            caminho_modelo_gguf=getattr(args, "gguf", None),
            exigir_disponibilidade=True,
        )
    raise ValueError(f"Modo LLM CLI inválido: {modo_str!r}")


def _cmd_recon(args: argparse.Namespace) -> int:
    pid = int(args.pid)
    usar_json = bool(args.json)
    if pid <= 0:
        _emitir_saida(
            {"erro": f"PID inválido para reconhecimento: {pid}", "codigo": int(CodigoSaidaCLI.ERRO_USO)},
            usar_json,
            erro=True,
        )
        return int(CodigoSaidaCLI.ERRO_USO)

    if not _verificar_pid_ativo(pid):
        msg = f"Processo alvo PID={pid} inexistente ou inacessível no sistema operacional."
        _emitir_saida({"erro": msg, "pid": pid}, usar_json, erro=True)
        return int(CodigoSaidaCLI.ERRO_OPERACIONAL)

    intel = IntelligenceGatherer().analisar_alvo(pid)
    dados = asdict(intel)
    if usar_json:
        _emitir_saida(dados, usar_json=True)
    else:
        resumo = (
            f"[RECON] PID={intel.pid} Proc={intel.nome_processo} Runtime={intel.tipo_processo} "
            f"CFG={intel.cfg_ativo} ACG={intel.acg_ativo} Paranoia={intel.nivel_paranoia_inicial:.2f}"
        )
        _emitir_saida(resumo, usar_json=False)
    return int(CodigoSaidaCLI.SUCESSO)


def _classificar_codigo_operacao(resultado: Any) -> int:
    if bool(getattr(resultado, "sucesso", False)):
        return int(CodigoSaidaCLI.SUCESSO)
    texto_erro = str(
        getattr(resultado, "erro_final", "") or getattr(resultado, "erro", "") or ""
    )
    upper = texto_erro.upper()
    if "CIRCUIT_BREAKER_ABERTO" in upper or "OLLAMA INDISPON" in upper:
        return int(CodigoSaidaCLI.FALHA_INFRA_EXTERNA)
    if any(termo in upper for termo in _TERMOS_VETO_SEGURANCA) or bool(
        getattr(resultado, "kill_switch_ativado", False)
    ):
        return int(CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA)
    return int(CodigoSaidaCLI.ERRO_OPERACIONAL)


def _instanciar_mothermind_cli(
    args: argparse.Namespace,
    subcomando: str,
    silencioso: bool,
) -> tuple[Optional[MotherMind], int]:
    """Instancia `MotherMind` para comandos CLI mapeando falhas para `CodigoSaidaCLI`."""
    usar_json = bool(args.json)
    try:
        cfg_llm = _construir_config_llm(args)
        mother = MotherMind(
            db_path=args.db,
            silencioso=silencioso,
            config_llm=cfg_llm,
        )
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


def _cmd_operar(args: argparse.Namespace) -> int:
    pid = int(args.pid)
    usar_json = bool(args.json)
    if pid <= 0:
        _emitir_saida({"erro": f"PID inválido para operação: {pid}"}, usar_json, erro=True)
        return int(CodigoSaidaCLI.ERRO_USO)

    if not _verificar_pid_ativo(pid):
        _emitir_saida(
            {"erro": f"PID={pid} inexistente ou encerrado antes do despacho."},
            usar_json,
            erro=True,
        )
        return int(CodigoSaidaCLI.ERRO_OPERACIONAL)

    mother, cod_boot = _instanciar_mothermind_cli(args, "operar", silencioso=usar_json)
    if mother is None:
        return cod_boot

    try:
        if args.modo == "red":
            resultado = mother.assimilar_alvo(
                pid=pid,
                nome_funcao=args.funcao,
                valor_assimilado=args.valor,
                mostrar_telemetria=not usar_json,
                modo=ModoOperacaoSpore.RED_ASSIMILAR,
                perfil=args.perfil,
            )
        else:
            resultado = mother.reverter_alvo(
                pid=pid,
                nome_funcao=args.funcao,
                perfil=args.perfil,
            )

        codigo = _classificar_codigo_operacao(resultado)
        payload = asdict(resultado) if hasattr(resultado, "__dataclass_fields__") else {"resultado": str(resultado)}
        payload["codigo_saida"] = codigo
        if usar_json:
            _emitir_saida(payload, usar_json=True, erro=False)
        else:
            status_txt = "SUCESSO" if codigo == 0 else f"BLOQUEADO/FALHA (codigo={codigo})"
            detalhe = getattr(resultado, "erro_final", "") or getattr(resultado, "erro", "") or "OK"
            _emitir_saida(
                f"[OPERAR:{args.modo.upper()}] PID={pid} Perfil={args.perfil} -> {status_txt} | {detalhe}",
                usar_json=False,
                erro=(codigo != 0),
            )
        return codigo
    except ValueError as exc:
        return _emitir_erro_estruturado("operar", str(exc), usar_json, CodigoSaidaCLI.ERRO_USO)
    except (RuntimeError, OSError, sqlite3.Error) as exc:
        msg = str(exc)
        cod_enum = (
            CodigoSaidaCLI.FALHA_INFRA_EXTERNA
            if "CIRCUIT_BREAKER_ABERTO" in msg.upper()
            else CodigoSaidaCLI.ERRO_OPERACIONAL
        )
        return _emitir_erro_estruturado("operar", msg, usar_json, cod_enum)
    finally:
        mother.fechar()


def _cmd_status(args: argparse.Namespace) -> int:
    db_path = str(args.db)
    usar_json = bool(args.json)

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

    return _emitir_erro_estruturado(
        "meta", f"Subcomando meta desconhecido: {acao}", usar_json, CodigoSaidaCLI.ERRO_USO
    )


def _cmd_demo(args: argparse.Namespace) -> int:
    usar_json = bool(args.json)
    mother, cod_boot = _instanciar_mothermind_cli(args, "demo", silencioso=usar_json)
    if mother is None:
        return cod_boot
    cfg_llm = _construir_config_llm(args)

    try:
        intel_self = IntelligenceGatherer().analisar_alvo(os.getpid())
        skills = mother.skill_registry.listar_skills()
        perfis = {p: len(mother.nythral.montar_skill(p)) for p in PERFIS_CASTA_CANONICOS}
        payload = {
            "demo_pid": os.getpid(),
            "runtime_host": intel_self.tipo_processo,
            "skills_canonicas": len(skills),
            "perfis_nythral": perfis,
            "modo_llm": cfg_llm.modo.value,
        }
        if usar_json:
            _emitir_saida(payload, usar_json=True)
        else:
            _emitir_saida(
                f"[DEMO] Host={intel_self.tipo_processo} Skills={len(skills)} "
                f"LLM={cfg_llm.modo.value} Perfis={len(perfis)}",
                usar_json=False,
            )
        return int(CodigoSaidaCLI.SUCESSO)
    finally:
        mother.fechar()


def construir_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI oficial do HIVEMIND ACM v1.1."""
    parser = argparse.ArgumentParser(
        prog="hivemind",
        description="HIVEMIND (FACOM/UFU) — Orquestrador CLI ACM v1.1",
    )
    sub = parser.add_subparsers(dest="subcomando", required=True)

    p_recon = sub.add_parser("recon", help="Reconhecimento passivo não-destrutivo de PID vivo.")
    p_recon.add_argument("--pid", type=int, required=True, help="PID alvo para introspecção.")
    p_recon.add_argument("--json", action="store_true", help="Emite relatório estruturado em JSON.")

    p_operar = sub.add_parser("operar", help="Executa missão Red/Blue governada pelo Escudo Simplex-RTA.")
    p_operar.add_argument("--pid", type=int, required=True, help="PID do processo alvo.")
    p_operar.add_argument("--modo", required=True, choices=("red", "blue"), help="Modo operacional.")
    p_operar.add_argument("--funcao", default="decisao_firewall", help="Símbolo alvo.")
    p_operar.add_argument("--perfil", default="assimilador", choices=PERFIS_CASTA_CANONICOS, help="Casta Yuki/Nythral.")
    p_operar.add_argument("--valor", default="ASSIMILADO", help="Valor assimilado no modo red.")
    p_operar.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite WAL.")
    p_operar.add_argument("--modo-llm", default="legado", choices=("legado", "ollama", "llamacpp"), help="Backend LLM explícito.")
    p_operar.add_argument("--modelo", default="mothermind", help="Nome do modelo Ollama.")
    p_operar.add_argument("--endpoint", default="http://localhost:11434", help="Endpoint HTTP do Ollama.")
    p_operar.add_argument("--gguf", default=None, help="Caminho para modelo GGUF local (llamacpp).")
    p_operar.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")

    p_status = sub.add_parser("status", help="Sumariza tabelas do SQLite em modo somente leitura (?mode=ro).")
    p_status.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite existente.")
    p_status.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")

    p_meta = sub.add_parser("meta", help="Operações de catálogo, dataset e cura do Meta-Córtex.")
    p_meta.add_argument("--db", default="hivemind.db", help="Caminho do banco SQLite WAL.")
    p_meta.add_argument("--json", action="store_true", help="Saída estruturada em JSON.")
    sub_meta = p_meta.add_subparsers(dest="acao_meta", required=True)
    for nome_acao, ajuda in (
        ("skills", "Lista o catálogo unificado de skills canônicas."),
        ("dataset", "Exibe métricas de dataset de treinamento."),
        ("curar", "Inspeciona telemetria e executa supervisão homeostática da Yuki."),
    ):
        p_acao = sub_meta.add_parser(nome_acao, help=ajuda)
        p_acao.add_argument("--db", default=argparse.SUPPRESS, help="Caminho do banco SQLite WAL.")
        p_acao.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="Saída JSON.")

    p_demo = sub.add_parser("demo", help="Harness explícito de demonstração laboratorial.")
    p_demo.add_argument("--modo-llm", default="legado", choices=("legado", "ollama", "llamacpp"), help="Backend LLM explícito.")
    p_demo.add_argument("--modelo", default="mothermind", help="Modelo Ollama.")
    p_demo.add_argument("--endpoint", default="http://localhost:11434", help="Endpoint HTTP Ollama.")
    p_demo.add_argument("--gguf", default=None, help="Caminho do modelo GGUF.")
    p_demo.add_argument("--db", default=":memory:", help="Banco SQLite para demonstração.")
    p_demo.add_argument("--json", action="store_true", help="Saída JSON.")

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

    despacho = {
        "recon": _cmd_recon,
        "operar": _cmd_operar,
        "status": _cmd_status,
        "meta": _cmd_meta,
        "demo": _cmd_demo,
    }
    handler = despacho.get(args.subcomando)
    if handler is None:
        return int(CodigoSaidaCLI.ERRO_USO)
    return handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
