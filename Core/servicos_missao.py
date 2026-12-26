"""
========================================================================================
HIVEMIND — SERVIÇOS UNIFICADOS DE MISSÕES ESTRATÉGICAS (ADR-050)
Arquivo: Core/servicos_missao.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Responsabilidades:
- Fachada enxuta e coesa do Control Plane + Data Plane de Missões compartilhada entre
  a CLI (`main.py missao`) e o Command Center Web (`Core/web_command_center.py`), sem
  inflar `Core/console_soberano.py`;
- Leituras estritamente `?mode=ro` (`listar_missoes_ro`, `obter_missao_ro`,
  `obter_relatorio_missao_ro`) compatíveis com bancos somente leitura (`0o444`) e com
  `main.py web --somente-leitura`;
- Orquestração ponta a ponta de ingestão, diagnóstico interno vs. externo, handoff
  manual, interpretação/planejamento LLM (fail-fast sem heurísticas), Pre-Flight
  `PolicyEngine`, revisão obrigatória por `SHA-256` (zero `--auto-aprovar`), despacho
  via `OrquestradorColoniaViva` + `SporeChassis` e consolidação anti-contradição;
- Coordenação thread-safe de execuções Web em segundo plano (`GerenciadorMissoesWeb`)
  com cancelamento cooperativo (`stop_event`), publicação de eventos SSE sob OPSEC
  (Regra 4) e encerramento limpo livre de `ResourceWarning`.
========================================================================================
"""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
import hashlib
import hmac
import ipaddress
import json
import logging
from pathlib import Path
import threading
import time
import urllib.parse
import uuid
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from Core.analisador_servidor import ConectorInternoServidor
    from Core.biblioteca_estudo import NUM_CTX_ESTUDO_PADRAO
    from Core.classificador_risco_operacional import ClassificadorRiscoOperacional
    from Core.cofre_artefatos import CofreArtefatosMissao, SUBDIRETORIO_COFRE_PADRAO
    from Core.consolidador_missao import (
        ConsolidadorMissao,
        ResultadoConsolidacaoMissao,
        formatar_trace_ooda_ascii,
    )
    from Core.coordenador_triade_ml import CoordenadorTriadeML
    from Core.deadline_context import DeadlineContext, TIMEOUT_MISSAO_CPU_PADRAO_S
    from Core.despachante_spores_missao import (
        DespachanteSporesMissao,
        ResultadoDespachoMissao,
        STATUS_TAREFA_BLOQUEADA_POLITICA,
        STATUS_TAREFA_CONCLUIDA,
        STATUS_TAREFA_DESABILITADA,
        STATUS_TAREFA_ERRO_CONEXAO,
    )
    from Core.leitor_contexto_missao import (
        CodigoFalhaLeitura,
        FonteContextoMissao,
        LeitorContextoMissao,
        ResultadoLeituraContexto,
    )
    from Core.llm_gateway import LLMGateway
    from Core.memoria_coletiva import MemoriaColetiva
    from Core.memoria_nemori_amem import (
        OrcamentoNemoriAMEM,
        PipelineMemoriaNemoriAMEM,
        TIMEOUT_POS_MISSAO_NEMORI_PADRAO_S,
    )
    from Core.ml_murphy_opsec import MotorMLOpsecMurphy
    from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
    from Core.ml_yuki_taticas import MotorMLTaticasYuki
    from Core.mother_mind import MotherMindSoberana
    from Core.motor_host_declarativo import HostProbeRunner, redigir_evidencia_host_opsec
    from Core.motor_missao_fsm import (
        ErroAprovacaoEstrategia,
        ErroTransicaoFSMInvalida,
        EstadoMissaoFSM,
        MotorMissaoFSM,
        SnapshotMissaoFSM,
    )
    from Core.motor_remediacao_blue import (
        MotorRemediacaoBlue,
        SolicitacaoRemediacaoBlue,
    )
    from Core.ollama_adapter import OllamaAdapter
    from Core.opsec_redactor import OPSEC_REDACTOR_CANONICO
    from Core.planejador_estrategia_missao import (
        CastaSporeMissao,
        ErroLLMPlanejadorIndisponivel,
        ErroValidacaoEstrategia,
        PlanejadorEstrategiaMissao,
        calcular_sha256_estrategia,
        normalizar_alvo_envelope,
    )
    from Core.policy_engine import PolicyEngine
    from Core.session_transport import (
        SessaoPTYLocal,
        SessaoSSHPersistente,
        SessionTransport,
    )
    from Core.sqlite_gateway import GerenciadorSQLiteWAL
    from Core.terminal_harness import TerminalToolHarness
    from Core.validacao_controlada import SintetizadorSondasOllama
except ImportError:
    from analisador_servidor import ConectorInternoServidor  # type: ignore
    from biblioteca_estudo import NUM_CTX_ESTUDO_PADRAO  # type: ignore
    from classificador_risco_operacional import ClassificadorRiscoOperacional  # type: ignore
    from cofre_artefatos import CofreArtefatosMissao, SUBDIRETORIO_COFRE_PADRAO  # type: ignore
    from consolidador_missao import (  # type: ignore
        ConsolidadorMissao,
        ResultadoConsolidacaoMissao,
        formatar_trace_ooda_ascii,
    )
    from coordenador_triade_ml import CoordenadorTriadeML  # type: ignore
    from deadline_context import DeadlineContext, TIMEOUT_MISSAO_CPU_PADRAO_S  # type: ignore
    from despachante_spores_missao import (  # type: ignore
        DespachanteSporesMissao,
        ResultadoDespachoMissao,
        STATUS_TAREFA_BLOQUEADA_POLITICA,
        STATUS_TAREFA_CONCLUIDA,
        STATUS_TAREFA_DESABILITADA,
        STATUS_TAREFA_ERRO_CONEXAO,
    )
    from leitor_contexto_missao import (  # type: ignore
        CodigoFalhaLeitura,
        FonteContextoMissao,
        LeitorContextoMissao,
        ResultadoLeituraContexto,
    )
    from llm_gateway import LLMGateway  # type: ignore
    from memoria_coletiva import MemoriaColetiva  # type: ignore
    from memoria_nemori_amem import (  # type: ignore
        OrcamentoNemoriAMEM,
        PipelineMemoriaNemoriAMEM,
        TIMEOUT_POS_MISSAO_NEMORI_PADRAO_S,
    )
    from ml_murphy_opsec import MotorMLOpsecMurphy  # type: ignore
    from ml_nythral_ferramentas import MotorMLFerramentasNythral  # type: ignore
    from ml_yuki_taticas import MotorMLTaticasYuki  # type: ignore
    from mother_mind import MotherMindSoberana  # type: ignore
    from motor_host_declarativo import HostProbeRunner, redigir_evidencia_host_opsec  # type: ignore
    from motor_missao_fsm import (  # type: ignore
        ErroAprovacaoEstrategia,
        ErroTransicaoFSMInvalida,
        EstadoMissaoFSM,
        MotorMissaoFSM,
        SnapshotMissaoFSM,
    )
    from motor_remediacao_blue import (  # type: ignore
        MotorRemediacaoBlue,
        SolicitacaoRemediacaoBlue,
    )
    from ollama_adapter import OllamaAdapter  # type: ignore
    from opsec_redactor import OPSEC_REDACTOR_CANONICO  # type: ignore
    from planejador_estrategia_missao import (  # type: ignore
        CastaSporeMissao,
        ErroLLMPlanejadorIndisponivel,
        ErroValidacaoEstrategia,
        PlanejadorEstrategiaMissao,
        calcular_sha256_estrategia,
        normalizar_alvo_envelope,
    )
    from policy_engine import PolicyEngine  # type: ignore
    from session_transport import (  # type: ignore
        SessaoPTYLocal,
        SessaoSSHPersistente,
        SessionTransport,
    )
    from sqlite_gateway import GerenciadorSQLiteWAL  # type: ignore
    from terminal_harness import TerminalToolHarness  # type: ignore
    from validacao_controlada import SintetizadorSondasOllama  # type: ignore

logger = logging.getLogger("Hivemind.ServicosMissao")

MAX_BYTES_ARQUIVO_ENUNCIADO: int = 256 * 1024
MAX_JOBS_MISSAO_HISTORICO: int = 64
MAX_WORKERS_MISSOES_WEB: int = 4
TTL_IDEMPOTENCIA_WEB_S: float = 120.0

EVENTOS_SSE_MISSAO: Tuple[str, ...] = (
    "mission_state_change",
    "mission_read_diagnostic",
    "mission_strategy_ready",
    "mission_spore_update",
    "mission_consolidated",
    "mission_job_update",
    "mission_remediation_update",
)


def _agora_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class _PortadorTriadeMissao:
    """Contêiner leve real da Tríade ML (Yuki, Nythral, Murphy) sobre um GerenciadorSQLiteWAL."""

    def __init__(self, gateway: GerenciadorSQLiteWAL) -> None:
        self.db_gateway = gateway
        self.yuki = type("_EnvoltorioYuki", (), {"ml_taticas": MotorMLTaticasYuki(db_gateway=gateway)})()
        self.nythral = type("_EnvoltorioNythral", (), {"ml_ferramentas": MotorMLFerramentasNythral(db_gateway=gateway)})()
        self.murphy = MotorMLOpsecMurphy(db_gateway=gateway)


def _construir_triade_ml_para_gateway(gateway: GerenciadorSQLiteWAL) -> CoordenadorTriadeML:
    """Instancia `CoordenadorTriadeML` real (< 5 ms CPU, 100% stdlib, sem carregar MotherMind/LLM)."""
    return CoordenadorTriadeML(_PortadorTriadeMissao(gateway))


def construir_ssh_configs_de_payload(body: Mapping[str, Any]) -> Dict[str, Any]:
    """
    Constrói mapa `alvo -> ConfigConexaoSSH` estritamente em memória a partir de payload JSON
    Web (`ssh` ou `ssh_configs_por_alvo`). Credenciais nunca são gravadas em SQLite,
    em `EstadoJobMissaoWeb` nem publicadas em eventos SSE (OPSEC Regra 4).
    """
    if not isinstance(body, Mapping):
        return {}
    ssh_raw = body.get("ssh")
    mapa_raw = body.get("ssh_configs_por_alvo")
    if not ssh_raw and not mapa_raw:
        return {}

    try:
        from Core.analisador_servidor import ConfigConexaoSSH, validar_spec_conexao_ssh
    except ImportError:
        from analisador_servidor import ConfigConexaoSSH, validar_spec_conexao_ssh  # type: ignore

    def _montar_item(item: Mapping[str, Any], chave_alvo: str = "") -> Tuple[str, Any]:
        destino = str(item.get("destino") or item.get("host") or chave_alvo or "").strip()
        if not destino:
            raise ValueError("Objeto SSH exige 'destino' (ex.: usuario@host) ou 'host'.")
        usr_in = str(item.get("usuario") or "").strip()
        if "@" in destino:
            usr_dest, host_s = destino.split("@", 1)
            usr_eff = usr_in or usr_dest.strip()
        else:
            usr_eff = usr_in
            host_s = destino
        porta_raw = item.get("porta", 22)
        if isinstance(porta_raw, bool):
            raise ValueError("Porta SSH não pode ser booleana.")
        porta_eff = int(porta_raw) if porta_raw is not None and str(porta_raw).strip() != "" else 22
        if not host_s.startswith("[") and host_s.count(":") == 1 and host_s.split(":", 1)[1].isdigit():
            host_s, p_inline = host_s.split(":", 1)
            porta_eff = int(p_inline)
        if not (1 <= porta_eff <= 65535):
            raise ValueError(f"Porta SSH fora da faixa [1, 65535]: {porta_eff}")
        chave_priv = str(item.get("chave_privada") or item.get("chave_ssh") or "").strip() or None
        senha_val = item.get("senha")
        senha_str = str(senha_val) if (senha_val is not None and str(senha_val) != "") else None
        senha_arq = str(item.get("senha_arquivo") or "").strip() or None
        if chave_priv and (senha_str is not None or senha_arq is not None):
            raise ValueError("Informe chave_privada OU senha/senha_arquivo SSH, não ambos.")
        if senha_str is not None and senha_arq is not None:
            raise ValueError("Campos SSH 'senha' e 'senha_arquivo' são mutuamente exclusivos.")
        cfg = validar_spec_conexao_ssh(
            ConfigConexaoSSH(
                host=host_s.strip(),
                usuario=usr_eff,
                porta=porta_eff,
                chave_privada=chave_priv,
                senha_ssh=senha_str,
                senha_arquivo=senha_arq,
                ssh_legado=bool(item.get("ssh_legado", False)),
            )
        )
        return (chave_alvo or cfg.host), cfg

    saida: Dict[str, Any] = {}
    if ssh_raw is not None:
        if not isinstance(ssh_raw, Mapping):
            raise ValueError("Campo 'ssh' deve ser um objeto JSON.")
        if any(
            str(ssh_raw.get(k) or "").strip()
            for k in ("destino", "host", "usuario", "chave_privada", "chave_ssh", "senha", "senha_arquivo")
        ):
            k_s, cfg_s = _montar_item(ssh_raw)
            saida[k_s] = cfg_s
    if mapa_raw is not None:
        if not isinstance(mapa_raw, Mapping):
            raise ValueError("Campo 'ssh_configs_por_alvo' deve ser um objeto JSON.")
        for alvo_k, item_v in mapa_raw.items():
            if not isinstance(item_v, Mapping):
                raise ValueError(f"Configuração SSH inválida para alvo {alvo_k!r}.")
            k_m, cfg_m = _montar_item(item_v, chave_alvo=str(alvo_k or "").strip())
            saida[k_m] = cfg_m
    return saida


def _coletar_contexto_memoria_se_existir(
    db_path: str,
    cortex_db_path: Optional[str],
    consulta: str,
) -> Optional[Dict[str, Any]]:
    """
    Consulta contexto cumulativo CoALA/CRAG no `hivemind_cortex.db` apenas se o arquivo já
    existir em disco (sem jamais criar um novo arquivo durante ingestão/planejamento).
    """
    q = str(consulta or "").strip()
    if not q:
        return None
    cand = _resolver_cortex_db_para_missao(db_path, cortex_db_path)
    if not cand or cand == ":memory:" or not Path(cand).is_file():
        return None
    try:
        try:
            from Core.memoria_coletiva import MemoriaColetiva
        except ImportError:
            from memoria_coletiva import MemoriaColetiva  # type: ignore

        with MemoriaColetiva(cortex_db_path=cand) as mem:
            res = mem.buscar_hibrido(q[:240], limite=4)
            if not res.resultados:
                return None
            return {
                "crag_estado": res.avaliacao_crag.estado.value,
                "hits": [
                    {
                        "camada": h.camada,
                        "titulo": h.prefixo_contextual[:80],
                        "wilson_lb": round(float(h.wilson_lower_bound), 3),
                        "resumo": h.conteudo[:160],
                    }
                    for h in res.resultados[:3]
                ],
            }
    except Exception as exc_mem:
        logger.debug("[SERVICOS-MISSAO] Consulta opcional de MemoriaColetiva ignorada: %s", exc_mem)
        return None


def _normalizar_mapa_ssh_missao(
    ssh_configs_por_alvo: Optional[Mapping[str, Any]],
    tarefas_missao: Sequence[Any],
) -> Dict[str, Any]:
    """
    Normaliza o mapa `alvo -> ConfigConexaoSSH` cobrindo chaves equivalentes (`host`, `user@host`,
    `host:porta`) e tarefas `SPORE_HOST_LPE` cujo host canônico corresponda ao host SSH informado.
    """
    mapa: Dict[str, Any] = {}
    if not ssh_configs_por_alvo:
        return mapa
    por_host_norm: Dict[str, Any] = {}
    for chave_raw, cfg in ssh_configs_por_alvo.items():
        if cfg is None:
            continue
        k_s = str(chave_raw or "").strip()
        if k_s:
            mapa[k_s] = cfg
        host_cfg = str(getattr(cfg, "host", "") or "").strip()
        usr_cfg = str(getattr(cfg, "usuario", "") or "").strip()
        porta_cfg = getattr(cfg, "porta", None)
        if host_cfg:
            h_low = host_cfg.lower()
            mapa.setdefault(host_cfg, cfg)
            mapa.setdefault(h_low, cfg)
            por_host_norm[h_low] = cfg
            if usr_cfg:
                mapa.setdefault(f"{usr_cfg}@{host_cfg}", cfg)
                mapa.setdefault(f"{usr_cfg}@{h_low}", cfg)
            if porta_cfg is not None and not isinstance(porta_cfg, bool):
                mapa.setdefault(f"{host_cfg}:{int(porta_cfg)}", cfg)
                if usr_cfg:
                    mapa.setdefault(f"{usr_cfg}@{host_cfg}:{int(porta_cfg)}", cfg)
    for t in tarefas_missao:
        if getattr(t, "casta_spore", None) != CastaSporeMissao.SPORE_HOST_LPE:
            continue
        alvo_t = str(getattr(t, "alvo_recurso", "") or "").strip()
        if not alvo_t or alvo_t in mapa:
            continue
        try:
            host_t = normalizar_alvo_envelope(alvo_t)
        except Exception:
            host_t = alvo_t.lower()
        if host_t in por_host_norm:
            mapa[alvo_t] = por_host_norm[host_t]
    return mapa


def parsear_endpoint_ollama_loopback(endpoint: Optional[str]) -> Tuple[str, int]:
    """
    Valida e normaliza endpoint Ollama estritamente para IPv4 loopback (`127.0.0.1`),
    impedindo SSRF via parâmetros CLI/Web e respeitando Linux Hardened (IPv4 explícito).
    """
    bruto = str(endpoint or "").strip()
    if not bruto:
        return "127.0.0.1", 11434

    if "://" not in bruto:
        bruto = f"http://{bruto}"
    parsed = urllib.parse.urlsplit(bruto)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Esquema inválido para endpoint Ollama: {parsed.scheme!r} (use http://127.0.0.1:<porta>).")
    host_raw = str(parsed.hostname or "").strip()
    if not host_raw:
        raise ValueError("Host ausente no endpoint Ollama.")

    if host_raw.lower() == "localhost":
        host_ok = "127.0.0.1"
    else:
        try:
            ip_obj = ipaddress.ip_address(host_raw)
        except ValueError as exc:
            raise ValueError(
                f"Endpoint Ollama '{host_raw}' rejeitado: utilize exclusivamente IPv4 loopback (127.0.0.1)."
            ) from exc
        if not isinstance(ip_obj, ipaddress.IPv4Address) or not ip_obj.is_loopback:
            raise ValueError(
                f"Endpoint Ollama '{host_raw}' rejeitado: restrito a IPv4 loopback (127.0.0.1)."
            )
        host_ok = str(ip_obj)

    try:
        porta_raw = parsed.port
    except ValueError as exc:
        raise ValueError(f"Porta inválida no endpoint Ollama: {exc}") from exc
    if isinstance(porta_raw, bool):
        raise ValueError("Porta booleana inválida no endpoint Ollama.")
    porta_ok = int(porta_raw) if porta_raw is not None else 11434
    if not (1 <= porta_ok <= 65535):
        raise ValueError(f"Porta fora do intervalo permitido (1..65535): {porta_ok}")
    return host_ok, porta_ok


def construir_planejador_missao(
    *,
    ollama_endpoint: Optional[str] = None,
    modelo: str = "",
    modelo_sessao_ativo: str = "",
    timeout_s: Optional[float] = None,
    llm_gateway: Optional[LLMGateway] = None,
) -> PlanejadorEstrategiaMissao:
    """Constrói `PlanejadorEstrategiaMissao` apontando exclusivamente para Ollama loopback."""
    host, porta = parsear_endpoint_ollama_loopback(ollama_endpoint)
    if timeout_s is not None and isinstance(timeout_s, bool):
        raise ValueError("timeout_s não pode ser booleano.")
    return PlanejadorEstrategiaMissao(
        ollama_host=host,
        ollama_porta=porta,
        modelo=str(modelo or "").strip(),
        modelo_sessao_ativo=str(modelo_sessao_ativo or "").strip(),
        timeout_s=float(timeout_s) if timeout_s is not None else None,
        llm_gateway=llm_gateway,
    )


def _publicar_evento_sse(
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]],
    evento: str,
    payload: Mapping[str, Any],
) -> None:
    if publicar_sse is None:
        return
    try:
        publicar_sse(str(evento), dict(payload))
    except Exception as exc:
        logger.debug("[SERVICOS-MISSAO] Falha não fatal ao publicar SSE '%s': %s", evento, exc)


def _emitir_estado_sse(
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]],
    snap: SnapshotMissaoFSM,
    *,
    detalhe: str = "",
) -> None:
    _publicar_evento_sse(
        publicar_sse,
        "mission_state_change",
        {
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "versao_estrategia": int(snap.versao_estrategia),
            "postura": snap.postura,
            "estrategia_sha256_atual": snap.estrategia_sha256_atual,
            "estrategia_sha256_aprovado": snap.estrategia_sha256_aprovado,
            "detalhe": redigir_evidencia_host_opsec(detalhe, limite=180, colapsar_linhas=True),
            "timestamp": _agora_iso(),
        },
    )


def _emitir_diagnostico_sse(
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]],
    snap: SnapshotMissaoFSM,
) -> None:
    diag = snap.diagnostico_leitura
    if diag is None:
        return
    _publicar_evento_sse(
        publicar_sse,
        "mission_read_diagnostic",
        {
            "missao_id": snap.missao_id,
            "origem_falha": diag.origem_falha.value,
            "codigo_falha": diag.codigo_falha.value,
            "eh_possivel_bug_interno": bool(diag.eh_possivel_bug_interno),
            "retomavel_manual": bool(diag.retomavel_manual),
            "acao_recomendada": diag.acao_recomendada.value,
            "mensagem_operador": redigir_evidencia_host_opsec(
                diag.mensagem_operador, limite=260, colapsar_linhas=True
            ),
            "timestamp": _agora_iso(),
        },
    )


def _emitir_estrategia_pronta_sse(
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]],
    snap: SnapshotMissaoFSM,
) -> None:
    if snap.estrategia is None:
        return
    negadas = sum(
        1
        for t in snap.estrategia.tarefas
        if t.habilitada and t.preflight.status == "NEGADA_POLICY"
    )
    _publicar_evento_sse(
        publicar_sse,
        "mission_strategy_ready",
        {
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "versao_estrategia": int(snap.versao_estrategia),
            "estrategia_sha256_atual": snap.estrategia_sha256_atual,
            "total_tarefas": len(snap.estrategia.tarefas),
            "preflight_negadas": negadas,
            "timestamp": _agora_iso(),
        },
    )


def _formatar_resumo_revisao_de_dict(dados: Mapping[str, Any]) -> str:
    """Formata resumo de revisão para terminal diretamente de um dict `?mode=ro`."""
    mid = str(dados.get("missao_id") or "")
    estado = str(dados.get("estado_fsm") or "")
    postura = str(dados.get("postura") or "RED")
    versao = int(dados.get("versao_estrategia") or 0)
    sha_atual = str(dados.get("estrategia_sha256_atual") or "")
    sha_aprov = str(dados.get("estrategia_sha256_aprovado") or "")

    linhas = [
        f"=== REVISAO DE ESTRATEGIA — {mid} ===",
        f"Estado      : {estado} | Postura: {postura} | Versao: v{versao}",
        f"SHA-256     : {sha_atual or '(nao gerado)'}",
    ]
    if sha_aprov:
        linhas.append(f"SHA Aprovado: {sha_aprov}")

    est = dados.get("estrategia")
    if not isinstance(est, Mapping) or not est.get("tarefas"):
        diag = dados.get("diagnostico_leitura")
        if isinstance(diag, Mapping) and diag.get("codigo_falha"):
            linhas.append(
                f"Diagnostico : [{diag.get('origem_falha')}] {diag.get('codigo_falha')} — {diag.get('mensagem_operador', '')}"
            )
            if diag.get("retomavel_manual"):
                linhas.append(
                    f"Proximo     : python3 main.py missao fornecer-enunciado {mid} --enunciado \"...\""
                )
        else:
            linhas.append("(Nenhuma estrategia gerada ate o momento)")
        return "\n".join(linhas)

    orc = est.get("orcamento_global") if isinstance(est.get("orcamento_global"), Mapping) else {}
    linhas.append(
        f"Orcamento   : max_spores={orc.get('max_spores', 0)} | timeout_total={orc.get('timeout_total_s', 0)}s"
    )
    env = est.get("envelope_mandato") if isinstance(est.get("envelope_mandato"), Mapping) else None
    if env is not None:
        linhas.append(
            f"Envelope    : alvos={list(env.get('alvos_autorizados') or ())} | "
            f"portas={list(env.get('portas_autorizadas') or ())} | "
            f"priv_max={env.get('nivel_privilegio_max', 'PADRAO')} | "
            f"max_ciclos_ooda={env.get('max_ciclos_ooda', 4)} | "
            f"max_passos_react_host={env.get('max_passos_react_host', 2)} | "
            f"persistir_sintetizadas={bool(env.get('persistir_sintetizadas', True))}"
        )
    esc_raw = dados.get("hipoteses_pendentes_escalacao") or est.get("_hipoteses_pendentes_escalacao") or []
    if isinstance(esc_raw, list) and esc_raw:
        linhas.append("Escalacoes Pendentes (Fora do Envelope):")
        for h_esc in esc_raw:
            if not isinstance(h_esc, Mapping):
                continue
            p_esc = h_esc.get("porta")
            al_esc = f"{h_esc.get('alvo_recurso', '')}:{p_esc}" if p_esc is not None else str(h_esc.get("alvo_recurso", ""))
            linhas.append(
                f"  - [{h_esc.get('hipotese_id', '?')}] {h_esc.get('casta_spore', '')} -> {al_esc} "
                f"({h_esc.get('motivo_fora_envelope', '')}) | {h_esc.get('hipotese', '')}"
            )
    if est.get("racional_estrategico"):
        linhas.append(f"Racional    : {est.get('racional_estrategico')}")

    linhas.append("Tarefas (ordem topologica / ondas):")
    tarefas = est.get("tarefas") if isinstance(est.get("tarefas"), list) else []
    for t in tarefas:
        if not isinstance(t, Mapping):
            continue
        deps_raw = t.get("depende_de") or []
        deps = ",".join(str(d) for d in deps_raw) if deps_raw else "-"
        porta = t.get("porta")
        alvo_str = f"{t.get('alvo_recurso', '')}:{porta}" if porta is not None else str(t.get("alvo_recurso", ""))
        pf = t.get("preflight") if isinstance(t.get("preflight"), Mapping) else {}
        pf_st = str(pf.get("status") or "PENDENTE")
        pf_mot = str(pf.get("motivo_policy") or "")
        hab = "ON" if bool(t.get("habilitada", True)) else "OFF"
        linhas.append(
            f"  [Onda {t.get('onda', 0)}] {t.get('tarefa_id', '?')} ({hab}) | "
            f"{t.get('casta_spore', '')} | {t.get('ferramenta_ou_modo', '')} -> {alvo_str} | "
            f"deps=[{deps}] | PreFlight={pf_st}"
            + (f" ({pf_mot})" if pf_mot else "")
        )
    if estado == EstadoMissaoFSM.REVISAO_OPERADOR.value and sha_atual:
        linhas.append(f"Aprovar     : python3 main.py missao aprovar {mid} {sha_atual}")
    return "\n".join(linhas)


def _construir_relatorio_de_registro_ro(dados: Mapping[str, Any]) -> Dict[str, Any]:
    """Extrai o relatório consolidado persistido ou reconstrói visão factual `?mode=ro`."""
    mid = str(dados.get("missao_id") or "")
    estado = str(dados.get("estado_fsm") or "")
    tarefas = list(dados.get("tarefas_spores") or [])
    rel_pers = dados.get("relatorio_consolidado")

    bloqueios: List[Dict[str, Any]] = []
    falhas_conn: List[Dict[str, Any]] = []
    provas_tarefas: List[Dict[str, Any]] = []
    concluidas = 0
    falhas = 0

    for t in tarefas:
        if not isinstance(t, Mapping):
            continue
        st = str(t.get("status_execucao") or "PLANEJADA")
        res = t.get("resultado") if isinstance(t.get("resultado"), Mapping) else {}
        if st == STATUS_TAREFA_CONCLUIDA:
            concluidas += 1
        elif st not in ("PLANEJADA", STATUS_TAREFA_DESABILITADA):
            falhas += 1
        if st == STATUS_TAREFA_BLOQUEADA_POLITICA:
            bloqueios.append(
                {
                    "tarefa_id": t.get("tarefa_id"),
                    "alvo": t.get("alvo_recurso"),
                    "porta": t.get("porta"),
                    "ferramenta": res.get("ferramenta") or t.get("ferramenta_ou_modo"),
                    "motivo": res.get("motivo_politica") or t.get("preflight_motivo") or "BLOQUEADO_POLICY",
                }
            )
        elif st == STATUS_TAREFA_ERRO_CONEXAO:
            falhas_conn.append(
                {
                    "tarefa_id": t.get("tarefa_id"),
                    "alvo": t.get("alvo_recurso"),
                    "porta": t.get("porta"),
                    "erro": res.get("erro_redigido") or "Falha de conexão",
                }
            )
        for pv in res.get("provas_confirmadas") or []:
            if isinstance(pv, Mapping) and pv.get("verificada") and pv.get("evidencia_sha256"):
                provas_tarefas.append(dict(pv))

    est_d = dados.get("estrategia") if isinstance(dados.get("estrategia"), Mapping) else {}
    trace_raw = (
        (rel_pers.get("trace_ooda") if isinstance(rel_pers, Mapping) else None)
        or dados.get("trace_ooda")
        or est_d.get("_trace_ooda")
        or []
    )
    trace_list = [dict(t) for t in trace_raw if isinstance(t, Mapping)] if isinstance(trace_raw, list) else []
    trace_ascii = (
        str(rel_pers.get("trace_ooda_ascii") or "")
        if isinstance(rel_pers, Mapping) and rel_pers.get("trace_ooda_ascii")
        else (formatar_trace_ooda_ascii(trace_list) if trace_list else "")
    )
    grafo_raw = (
        (rel_pers.get("grafo_hipoteses") if isinstance(rel_pers, Mapping) else None)
        or dados.get("grafo_hipoteses")
        or est_d.get("_grafo_hipoteses")
        or []
    )
    grafo_list = [dict(g) for g in grafo_raw if isinstance(g, Mapping)] if isinstance(grafo_raw, list) else []
    esc_raw = (
        (rel_pers.get("hipoteses_pendentes_escalacao") if isinstance(rel_pers, Mapping) else None)
        or dados.get("hipoteses_pendentes_escalacao")
        or est_d.get("_hipoteses_pendentes_escalacao")
        or []
    )
    esc_list = [dict(h) for h in esc_raw if isinstance(h, Mapping)] if isinstance(esc_raw, list) else []

    if isinstance(rel_pers, Mapping) and rel_pers.get("status_consolidado"):
        relatorio = dict(rel_pers)
        relatorio.setdefault("provas_confirmadas", provas_tarefas)
        relatorio.setdefault("trace_ooda", trace_list)
        relatorio.setdefault("trace_ooda_ascii", trace_ascii)
        relatorio.setdefault("grafo_hipoteses", grafo_list)
        relatorio.setdefault("hipoteses_pendentes_escalacao", esc_list)
    else:
        if estado == EstadoMissaoFSM.ABORTADA.value:
            status_cons = "ABORTADA"
            conclusao = f"Missao abortada ({dados.get('ultimo_erro') or 'cancelamento operador'})."
        elif estado == EstadoMissaoFSM.CONCLUIDA.value:
            status_cons = (
                "PROVAS_CONFIRMADAS"
                if provas_tarefas
                else ("PARCIAL_COM_BLOQUEIOS" if (bloqueios or falhas_conn) else "SEM_ACHADOS_CONFIRMADOS")
            )
            conclusao = (
                f"Missao concluida com {len(provas_tarefas)} prova(s) SHA-256 confirmada(s), "
                f"{len(bloqueios)} bloqueio(s) de politica e {len(falhas_conn)} falha(s) de conexao."
            )
        elif estado == EstadoMissaoFSM.REVISAO_OPERADOR.value and esc_list:
            status_cons = "PAUSADA_ESCALACAO_ENVELOPE"
            conclusao = (
                f"Missao pausada em REVISAO_OPERADOR com {len(esc_list)} hipotese(s) fora do Envelope "
                "aguardando nova aprovacao SHA-256."
            )
        else:
            status_cons = f"PENDENTE_{estado}"
            conclusao = f"Missao ainda em estado {estado}; relatorio final disponivel apos execucao."

        relatorio = {
            "missao_id": mid,
            "estado_final_fsm": estado,
            "status_consolidado": status_cons,
            "provas_confirmadas": provas_tarefas,
            "total_provas_confirmadas": len(provas_tarefas),
            "total_bloqueios_politica": len(bloqueios),
            "total_falhas_conexao": len(falhas_conn),
            "total_tarefas_concluidas": concluidas,
            "total_tarefas_falhas": falhas,
            "risco_estimado": 0.0,
            "conclusao_final": redigir_evidencia_host_opsec(conclusao, limite=600, colapsar_linhas=True),
            "foi_reconciliada_anti_contradicao": False,
            "motivo_reconciliacao": "",
            "feedback_ml_registrado": 0,
            "dossie_id": dados.get("dossie_id"),
            "criado_em": str(dados.get("atualizado_em") or ""),
            "ciclos_ooda_executados": 0,
            "motivo_parada_ooda": "",
            "trace_ooda": trace_list,
            "trace_ooda_ascii": trace_ascii,
            "grafo_hipoteses": grafo_list,
            "hipoteses_pendentes_escalacao": esc_list,
        }

    return {
        "ok": True,
        "missao_id": mid,
        "estado_fsm": estado,
        "versao_estrategia": int(dados.get("versao_estrategia") or 0),
        "postura": str(dados.get("postura") or "RED"),
        "estrategia_sha256_atual": str(dados.get("estrategia_sha256_atual") or ""),
        "estrategia_sha256_aprovado": str(dados.get("estrategia_sha256_aprovado") or ""),
        "aprovado_em": str(dados.get("aprovado_em") or ""),
        "dossie_id": dados.get("dossie_id"),
        "relatorio": relatorio,
        "bloqueios_politica": bloqueios,
        "falhas_conexao": falhas_conn,
        "tarefas_spores": tarefas,
        "historico_transicoes": list(dados.get("historico_transicoes") or []),
        "trace_ooda": trace_list,
        "trace_ooda_ascii": trace_ascii,
        "grafo_hipoteses": grafo_list,
        "hipoteses_pendentes_escalacao": esc_list,
    }


def listar_missoes_ro(
    db_path: str,
    *,
    estado_fsm: Optional[str] = None,
    limite: int = 50,
) -> Dict[str, Any]:
    """Lista missões estratégicas em modo `?mode=ro` sem criar/modificar o banco."""
    itens = GerenciadorSQLiteWAL.listar_missoes_estrategicas_ro(
        db_path,
        estado_fsm=estado_fsm,
        limite=limite,
    )
    resumos: List[Dict[str, Any]] = []
    for d in itens:
        est = d.get("estrategia") if isinstance(d.get("estrategia"), Mapping) else {}
        diag = d.get("diagnostico_leitura") if isinstance(d.get("diagnostico_leitura"), Mapping) else {}
        rel = d.get("relatorio_consolidado") if isinstance(d.get("relatorio_consolidado"), Mapping) else {}
        pac = d.get("pacote_contexto") if isinstance(d.get("pacote_contexto"), Mapping) else {}
        resumos.append(
            {
                "missao_id": d["missao_id"],
                "estado_fsm": d["estado_fsm"],
                "versao_estrategia": d["versao_estrategia"],
                "postura": d["postura"],
                "estrategia_sha256_atual": d["estrategia_sha256_atual"],
                "estrategia_sha256_aprovado": d["estrategia_sha256_aprovado"],
                "aprovado_em": d["aprovado_em"],
                "tipo_fonte": str(pac.get("tipo_fonte") or ""),
                "origem_referencia": str(pac.get("origem_referencia") or ""),
                "total_tarefas": len(est.get("tarefas") or []) if isinstance(est.get("tarefas"), list) else 0,
                "codigo_falha_leitura": str(diag.get("codigo_falha") or ""),
                "origem_falha_leitura": str(diag.get("origem_falha") or ""),
                "status_consolidado": str(rel.get("status_consolidado") or ""),
                "total_provas_confirmadas": int(rel.get("total_provas_confirmadas") or 0),
                "risco_estimado": float(rel.get("risco_estimado") or 0.0),
                "dossie_id": d.get("dossie_id"),
                "ultimo_erro": d.get("ultimo_erro", ""),
                "criado_em": d["criado_em"],
                "atualizado_em": d["atualizado_em"],
            }
        )
    return {"ok": True, "total": len(resumos), "missoes": resumos}


def obter_missao_ro(db_path: str, missao_id: str) -> Dict[str, Any]:
    """Obtém snapshot completo de uma missão em modo `?mode=ro`."""
    dados = GerenciadorSQLiteWAL.ler_missao_estrategica_ro(db_path, missao_id)
    if dados is None:
        raise LookupError(f"Missão '{missao_id}' não encontrada.")
    est_d = dados.get("estrategia")
    if isinstance(est_d, dict):
        esc_r = est_d.pop("_hipoteses_pendentes_escalacao", None)
        gr_r = est_d.pop("_grafo_hipoteses", None)
        tr_r = est_d.pop("_trace_ooda", None)
        ps_r = est_d.pop("_postura_soberana", None)
        dados["hipoteses_pendentes_escalacao"] = [dict(h) for h in esc_r if isinstance(h, Mapping)] if isinstance(esc_r, list) else []
        dados["grafo_hipoteses"] = [dict(g) for g in gr_r if isinstance(g, Mapping)] if isinstance(gr_r, list) else []
        dados["trace_ooda"] = [dict(t) for t in tr_r if isinstance(t, Mapping)] if isinstance(tr_r, list) else []
        ps_norm = str(ps_r or "").strip().upper()
        dados["postura_soberana"] = ps_norm if ps_norm in ("RED", "BLUE") else None
    else:
        dados.setdefault("hipoteses_pendentes_escalacao", [])
        dados.setdefault("grafo_hipoteses", [])
        dados.setdefault("trace_ooda", [])
        dados.setdefault("postura_soberana", None)
    dados["resumo_revisao_terminal"] = _formatar_resumo_revisao_de_dict(dados)
    return {"ok": True, "missao": dados}


def obter_relatorio_missao_ro(db_path: str, missao_id: str) -> Dict[str, Any]:
    """Obtém o relatório consolidado de uma missão em modo `?mode=ro`."""
    dados = GerenciadorSQLiteWAL.ler_missao_estrategica_ro(db_path, missao_id)
    if dados is None:
        raise LookupError(f"Missão '{missao_id}' não encontrada.")
    return _construir_relatorio_de_registro_ro(dados)


def _ler_arquivo_enunciado_manual(caminho: str | Path) -> str:
    p = Path(caminho).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Arquivo de enunciado não encontrado: {p}")
    bruto = p.read_bytes()
    if len(bruto) > MAX_BYTES_ARQUIVO_ENUNCIADO:
        raise ValueError(
            f"Arquivo de enunciado excede o limite de {MAX_BYTES_ARQUIVO_ENUNCIADO} bytes."
        )
    return bruto.decode("utf-8", errors="replace")


def iniciar_missao(
    db_path: str,
    *,
    url: Optional[str] = None,
    arquivo: Optional[str] = None,
    enunciado: Optional[str] = None,
    enunciado_arquivo: Optional[str] = None,
    dossie_id: Optional[int] = None,
    plano_arquivo: Optional[str] = None,
    confirmar_hash: Optional[str] = None,
    postura: str = "RED",
    postura_forcada: bool = False,
    somente_ingestao: bool = False,
    ollama_endpoint: Optional[str] = None,
    modelo: str = "",
    modelo_sessao_ativo: str = "",
    timeout_s: Optional[float] = None,
    deadline: Optional[DeadlineContext] = None,
    cortex_db_path: Optional[str] = None,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
    callback_progresso: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """
    Cria e inicia uma nova missão estratégica através da FSM oficial (`MotorMissaoFSM`),
    garantindo revisão obrigatória por `SHA-256` (zero `--auto-aprovar`).
    """
    def _log(msg: str) -> None:
        if callback_progresso is not None:
            callback_progresso(msg)

    if dossie_id is not None and isinstance(dossie_id, bool):
        raise ValueError("dossie_id não pode ser booleano.")

    tem_plano = bool(str(plano_arquivo or "").strip())
    tem_hash = bool(str(confirmar_hash or "").strip())
    if tem_plano != tem_hash:
        raise ErroAprovacaoEstrategia(
            "O modo não-interativo exige obrigatoriamente --plano-arquivo <estrategia.json> "
            "junto de --confirmar-hash <sha256> (sem bypass ou auto-aprovação)."
        )

    fontes_padrao = [
        nome
        for nome, val in (
            ("url", url),
            ("arquivo", arquivo),
            ("enunciado", enunciado),
            ("enunciado_arquivo", enunciado_arquivo),
            ("dossie_id", dossie_id),
        )
        if val is not None and str(val).strip() != ""
    ]
    if tem_plano and fontes_padrao:
        raise ValueError(
            f"Não combine --plano-arquivo com fontes de ingestão ({', '.join(fontes_padrao)})."
        )
    if not tem_plano and len(fontes_padrao) == 0:
        raise ValueError(
            "Informe exatamente uma fonte: --url, --arquivo, --enunciado, --enunciado-arquivo, --stdin, --dossie-id ou --plano-arquivo + --confirmar-hash."
        )
    if len(fontes_padrao) > 1:
        raise ValueError(
            f"Informe apenas uma fonte de contexto por missão (recebidas: {', '.join(fontes_padrao)})."
        )

    planejador = construir_planejador_missao(
        ollama_endpoint=ollama_endpoint,
        modelo=modelo,
        modelo_sessao_ativo=modelo_sessao_ativo,
        timeout_s=timeout_s,
    )

    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        leitor = LeitorContextoMissao(policy_engine=pe)
        fsm = MotorMissaoFSM(
            db_gateway=gw,
            policy_engine=pe,
            leitor=leitor,
            planejador=planejador,
            postura=postura,
            postura_forcada=bool(postura_forcada),
        )
        _emitir_estado_sse(publicar_sse, fsm.snapshot(), detalhe="missao_criada")

        if tem_plano:
            _log(f"[MISSAO] Validando plano aprovado em arquivo e Pre-Flight Policy ({fsm.missao_id})...")
            snap = fsm.aprovar_plano_arquivo_verificado(
                str(plano_arquivo),
                str(confirmar_hash),
            )
            _emitir_estrategia_pronta_sse(publicar_sse, snap)
            _emitir_estado_sse(publicar_sse, snap, detalhe="plano_arquivo_verificado_aprovado")
            return {
                "ok": True,
                "missao_id": snap.missao_id,
                "estado_fsm": snap.estado.value,
                "aguardando_enunciado_manual": False,
                "bloqueado_politica_local": False,
                "missao": snap.to_dict(),
                "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
            }

        # Constrói FonteContextoMissao conforme tipo solicitado (preservando endpoint Ollama loopback nos metadados)
        meta_op_ep: Optional[Dict[str, str]] = None
        if ollama_endpoint is not None and str(ollama_endpoint).strip():
            meta_op_ep = {"ollama_endpoint": f"http://{planejador.ollama_host}:{planejador.ollama_porta}"}

        if url is not None and str(url).strip():
            fonte = FonteContextoMissao.de_url(str(url).strip(), metadados_operador=meta_op_ep)
        elif arquivo is not None and str(arquivo).strip():
            fonte = FonteContextoMissao.de_arquivo_local(str(arquivo).strip(), metadados_operador=meta_op_ep)
        elif enunciado_arquivo is not None and str(enunciado_arquivo).strip():
            txt_enunc = _ler_arquivo_enunciado_manual(str(enunciado_arquivo).strip())
            fonte = FonteContextoMissao.de_texto_manual(txt_enunc, metadados_operador=meta_op_ep)
        elif dossie_id is not None:
            fonte = FonteContextoMissao.de_dossie_existente(int(dossie_id), db_path=db_path, metadados_operador=meta_op_ep)
        else:
            fonte = FonteContextoMissao.de_texto_manual(str(enunciado or ""), metadados_operador=meta_op_ep)

        _log(f"[MISSAO] Ingerindo contexto ({fonte.tipo.value}) em {fsm.missao_id}...")
        res_leitura, snap = fsm.ingerir_fonte(fonte)
        _emitir_estado_sse(publicar_sse, snap, detalhe="ingestao_concluida")

        if not res_leitura.sucesso:
            _emitir_diagnostico_sse(publicar_sse, snap)
            diag = res_leitura.diagnostico
            bloq_local = bool(
                diag is not None and diag.codigo_falha == CodigoFalhaLeitura.POLITICA_LOCAL_BLOQUEADA
            )
            return {
                "ok": False,
                "missao_id": snap.missao_id,
                "estado_fsm": snap.estado.value,
                "aguardando_enunciado_manual": snap.estado == EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL,
                "bloqueado_politica_local": bloq_local,
                "diagnostico_leitura": diag.to_dict() if diag else None,
                "missao": snap.to_dict(),
                "proximo_passo": (
                    f"python3 main.py missao fornecer-enunciado {snap.missao_id} --enunciado \"...\""
                    if snap.estado == EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL
                    else ""
                ),
            }

        if somente_ingestao:
            return {
                "ok": True,
                "missao_id": snap.missao_id,
                "estado_fsm": snap.estado.value,
                "aguardando_enunciado_manual": False,
                "bloqueado_politica_local": False,
                "missao": snap.to_dict(),
                "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
            }

        _log(f"[MISSAO] Interpretando contexto via LLM local ({fsm.missao_id})...")
        snap = fsm.interpretar_contexto(timeout_s=timeout_s, deadline=deadline)
        _emitir_estado_sse(publicar_sse, snap, detalhe="interpretacao_concluida")

        ctx_mem = _coletar_contexto_memoria_se_existir(
            db_path,
            cortex_db_path,
            fsm.interpretacao.resumo_objetivo if fsm.interpretacao is not None else "",
        )
        _log(f"[MISSAO] Montando estratégia DAG + Pre-Flight PolicyEngine ({fsm.missao_id})...")
        snap = fsm.planejar_estrategia(
            timeout_s=timeout_s,
            deadline=deadline,
            contexto_memoria_coletiva=ctx_mem,
        )
        _emitir_estrategia_pronta_sse(publicar_sse, snap)
        _emitir_estado_sse(publicar_sse, snap, detalhe="estrategia_pronta_para_revisao")

        return {
            "ok": True,
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "aguardando_enunciado_manual": False,
            "bloqueado_politica_local": False,
            "missao": snap.to_dict(),
            "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
        }
    finally:
        gw.fechar()


def fornecer_enunciado_missao(
    db_path: str,
    missao_id: str,
    texto_manual: str,
    *,
    somente_ingestao: bool = False,
    ollama_endpoint: Optional[str] = None,
    modelo: str = "",
    modelo_sessao_ativo: str = "",
    timeout_s: Optional[float] = None,
    deadline: Optional[DeadlineContext] = None,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
    callback_progresso: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Recebe enunciado manual para missão em `AGUARDANDO_ENUNCIADO_MANUAL` e planeja até `REVISAO_OPERADOR`."""
    def _log(msg: str) -> None:
        if callback_progresso is not None:
            callback_progresso(msg)

    planejador = construir_planejador_missao(
        ollama_endpoint=ollama_endpoint,
        modelo=modelo,
        modelo_sessao_ativo=modelo_sessao_ativo,
        timeout_s=timeout_s,
    )

    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        leitor = LeitorContextoMissao(policy_engine=pe)
        try:
            fsm = MotorMissaoFSM.carregar(
                missao_id,
                db_gateway=gw,
                policy_engine=pe,
                leitor=leitor,
                planejador=planejador,
            )
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        _log(f"[MISSAO] Registrando enunciado manual para {fsm.missao_id}...")
        meta_op_man: Optional[Dict[str, str]] = None
        if ollama_endpoint is not None and str(ollama_endpoint).strip():
            meta_op_man = {"ollama_endpoint": f"http://{planejador.ollama_host}:{planejador.ollama_porta}"}
        res_leitura, snap = fsm.fornecer_enunciado_manual(texto_manual, metadados_operador=meta_op_man)
        _emitir_estado_sse(publicar_sse, snap, detalhe="enunciado_manual_recebido")

        if not res_leitura.sucesso:
            _emitir_diagnostico_sse(publicar_sse, snap)
            return {
                "ok": False,
                "missao_id": snap.missao_id,
                "estado_fsm": snap.estado.value,
                "aguardando_enunciado_manual": snap.estado == EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL,
                "diagnostico_leitura": res_leitura.diagnostico.to_dict() if res_leitura.diagnostico else None,
                "missao": snap.to_dict(),
            }

        if somente_ingestao:
            return {
                "ok": True,
                "missao_id": snap.missao_id,
                "estado_fsm": snap.estado.value,
                "missao": snap.to_dict(),
                "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
            }

        _log(f"[MISSAO] Interpretando enunciado manual via LLM local ({fsm.missao_id})...")
        snap = fsm.interpretar_contexto(timeout_s=timeout_s, deadline=deadline)
        _emitir_estado_sse(publicar_sse, snap, detalhe="interpretacao_concluida")

        _log(f"[MISSAO] Montando estratégia DAG + Pre-Flight PolicyEngine ({fsm.missao_id})...")
        snap = fsm.planejar_estrategia(timeout_s=timeout_s, deadline=deadline)
        _emitir_estrategia_pronta_sse(publicar_sse, snap)
        _emitir_estado_sse(publicar_sse, snap, detalhe="estrategia_pronta_para_revisao")

        return {
            "ok": True,
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "missao": snap.to_dict(),
            "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
        }
    finally:
        gw.fechar()


def editar_missao(
    db_path: str,
    missao_id: str,
    *,
    desabilitar_tarefas: Sequence[str] = (),
    habilitar_tarefas: Sequence[str] = (),
    max_spores: Optional[int] = None,
    timeout_total_s: Optional[float] = None,
    postura: Optional[str] = None,
    adicionar_alvos_envelope: Sequence[str] = (),
    adicionar_portas_envelope: Sequence[int] = (),
    permitir_alvo_sem_porta: Optional[bool] = None,
    adicionar_castas_envelope: Sequence[str] = (),
    nivel_privilegio_max: Optional[str] = None,
    max_ciclos_ooda: Optional[int] = None,
    max_passos_react_host: Optional[int] = None,
    persistir_sintetizadas: Optional[bool] = None,
    risco_operacional_max: Optional[str] = None,
    permitir_remediacao_blue: Optional[bool] = None,
    promover_hipoteses_escaladas: Sequence[str] = (),
    reexecutar_preflight: bool = False,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Edita tarefas, Envelope de Mandato, promoções escaladas ou reexecuta Pre-Flight em `REVISAO_OPERADOR`."""
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(missao_id, db_gateway=gw, policy_engine=pe)
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        tem_edicao = bool(
            desabilitar_tarefas
            or habilitar_tarefas
            or max_spores is not None
            or timeout_total_s is not None
            or postura is not None
            or adicionar_alvos_envelope
            or adicionar_portas_envelope
            or permitir_alvo_sem_porta is not None
            or adicionar_castas_envelope
            or nivel_privilegio_max is not None
            or max_ciclos_ooda is not None
            or max_passos_react_host is not None
            or persistir_sintetizadas is not None
            or risco_operacional_max is not None
            or permitir_remediacao_blue is not None
            or promover_hipoteses_escaladas
        )
        if reexecutar_preflight and not tem_edicao:
            snap = fsm.reexecutar_preflight()
            det = "preflight_reexecutado"
        else:
            if not tem_edicao:
                raise ValueError(
                    "Informe ao menos uma alteração (tarefas, orçamento, Envelope, --promover-escaladas "
                    "ou --reexecutar-preflight)."
                )
            snap = fsm.editar_estrategia(
                desabilitar_tarefas=desabilitar_tarefas,
                habilitar_tarefas=habilitar_tarefas,
                max_spores=max_spores,
                timeout_total_s=timeout_total_s,
                postura=postura,
                adicionar_alvos_envelope=adicionar_alvos_envelope,
                adicionar_portas_envelope=adicionar_portas_envelope,
                permitir_alvo_sem_porta=permitir_alvo_sem_porta,
                adicionar_castas_envelope=adicionar_castas_envelope,
                nivel_privilegio_max=nivel_privilegio_max,
                max_ciclos_ooda=max_ciclos_ooda,
                max_passos_react_host=max_passos_react_host,
                persistir_sintetizadas=persistir_sintetizadas,
                risco_operacional_max=risco_operacional_max,
                permitir_remediacao_blue=permitir_remediacao_blue,
                promover_hipoteses_escaladas=promover_hipoteses_escaladas,
            )
            det = "estrategia_editada"

        _emitir_estrategia_pronta_sse(publicar_sse, snap)
        _emitir_estado_sse(publicar_sse, snap, detalhe=det)
        return {
            "ok": True,
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "missao": snap.to_dict(),
            "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
        }
    finally:
        gw.fechar()


def replanejar_missao(
    db_path: str,
    missao_id: str,
    feedback_operador: str,
    *,
    ollama_endpoint: Optional[str] = None,
    modelo: str = "",
    modelo_sessao_ativo: str = "",
    timeout_s: Optional[float] = None,
    deadline: Optional[DeadlineContext] = None,
    cortex_db_path: Optional[str] = None,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
    callback_progresso: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Solicita nova versão (`versao + 1`) da estratégia ao LLM local incorporando feedback do operador."""
    planejador = construir_planejador_missao(
        ollama_endpoint=ollama_endpoint,
        modelo=modelo,
        modelo_sessao_ativo=modelo_sessao_ativo,
        timeout_s=timeout_s,
    )
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(
                missao_id,
                db_gateway=gw,
                policy_engine=pe,
                planejador=planejador,
            )
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        ctx_mem = _coletar_contexto_memoria_se_existir(db_path, cortex_db_path, feedback_operador)
        if callback_progresso is not None:
            callback_progresso(f"[MISSAO] Replanejando estratégia de {fsm.missao_id} via LLM local...")
        snap = fsm.replanejar_estrategia(
            feedback_operador,
            timeout_s=timeout_s,
            deadline=deadline,
            contexto_memoria_coletiva=ctx_mem,
        )
        _emitir_estrategia_pronta_sse(publicar_sse, snap)
        _emitir_estado_sse(publicar_sse, snap, detalhe=f"replanejado_v{snap.versao_estrategia}")
        return {
            "ok": True,
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "missao": snap.to_dict(),
            "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
        }
    finally:
        gw.fechar()


def aprovar_missao(
    db_path: str,
    missao_id: str,
    sha256_esperado: str,
    *,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Aprova explicitamente a estratégia em `REVISAO_OPERADOR` exigindo match exato do `SHA-256`."""
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(missao_id, db_gateway=gw, policy_engine=pe)
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        snap = fsm.aprovar_estrategia(sha256_esperado)
        _emitir_estado_sse(publicar_sse, snap, detalhe="estrategia_aprovada")
        return {
            "ok": True,
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "estrategia_sha256_aprovado": snap.estrategia_sha256_aprovado,
            "aprovado_em": snap.aprovado_em,
            "missao": snap.to_dict(),
        }
    finally:
        gw.fechar()


def abortar_missao(
    db_path: str,
    missao_id: str,
    *,
    motivo: str = "Cancelado pelo operador",
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Transita a missão de forma segura para `ABORTADA`."""
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(missao_id, db_gateway=gw, policy_engine=pe)
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        snap = fsm.abortar(motivo)
        _emitir_estado_sse(publicar_sse, snap, detalhe=motivo)
        return {
            "ok": True,
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "missao": snap.to_dict(),
        }
    finally:
        gw.fechar()


def validar_missao_pronta_para_execucao(db_path: str, missao_id: str) -> SnapshotMissaoFSM:
    """Valida sincronamente que a missão existe, está em `DESPACHO_SPORES` e com `SHA-256` íntegro."""
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(missao_id, db_gateway=gw, policy_engine=pe)
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc
        fsm.validar_pronto_para_despacho()
        return fsm.snapshot()
    finally:
        gw.fechar()


def _resolver_cortex_db_para_missao(
    db_path: str,
    cortex_db_path: Optional[str],
) -> Optional[str]:
    """
    Resolve caminho isolado de `hivemind_cortex.db` para a missão:
    - Se `cortex_db_path` for informado explicitamente, usa-o;
    - Se `db_path` for um arquivo local (inclusive em diretório temporário de teste),
      posiciona `hivemind_cortex.db` ao lado de `db_path` para isolamento limpo;
    - Para `:memory:`, retorna `:memory:`.
    """
    if cortex_db_path is not None and str(cortex_db_path).strip():
        return str(cortex_db_path).strip()
    bruto = str(db_path or "").strip()
    if not bruto or bruto == ":memory:":
        return ":memory:"
    return str(Path(bruto).expanduser().resolve().parent / "hivemind_cortex.db")


def _resolver_diretorio_cofre_para_missao(
    db_path: str,
    diretorio_cofre: Optional[str | Path] = None,
) -> Path:
    """Resolve `<raiz>/artefatos_missoes` (ou diretório do `db_path` em testes isolados)."""
    if diretorio_cofre is not None and str(diretorio_cofre).strip():
        return Path(diretorio_cofre).expanduser().resolve()
    bruto = str(db_path or "").strip()
    if not bruto or bruto == ":memory:":
        return (Path(__file__).resolve().parent.parent / SUBDIRETORIO_COFRE_PADRAO).resolve()
    return (Path(bruto).expanduser().resolve().parent / SUBDIRETORIO_COFRE_PADRAO).resolve()


def obter_artefatos_missao_ro(
    db_path: str,
    missao_id: str,
    *,
    diretorio_cofre: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """
    Lista exclusivamente metadados (sem conteúdo bruto) do cofre isolado `0o600` da missão
    em modo estritamente `?mode=ro` (compatível com `--somente-leitura` e banco `0o444`).
    """
    dados = GerenciadorSQLiteWAL.ler_missao_estrategica_ro(db_path, missao_id)
    if dados is None:
        raise LookupError(f"Missão '{missao_id}' não encontrada.")
    dir_cofre = _resolver_diretorio_cofre_para_missao(db_path, diretorio_cofre)
    res_cofre = CofreArtefatosMissao.ler_metadados_ro(missao_id, diretorio_cofre=dir_cofre)
    return {
        "ok": True,
        "missao_id": str(dados["missao_id"]),
        "estado_fsm": str(dados["estado_fsm"]),
        **res_cofre,
    }


def _validar_missao_autorizada_para_remediacao(fsm: MotorMissaoFSM) -> None:
    """Valida fail-closed estado + selo SHA-256 aprovado + permissão Blue Team no Envelope."""
    if fsm.estado not in (EstadoMissaoFSM.DESPACHO_SPORES, EstadoMissaoFSM.CONCLUIDA):
        raise ErroTransicaoFSMInvalida(
            f"Remediação Blue Team exige missão aprovada em DESPACHO_SPORES ou CONCLUIDA (atual: {fsm.estado.value})."
        )
    if fsm.estrategia is None:
        raise ErroAprovacaoEstrategia("Missão sem estratégia persistida; remediação bloqueada.")
    sha_atual = calcular_sha256_estrategia(fsm.estrategia)
    if not fsm.estrategia_sha256_aprovado or not hmac.compare_digest(sha_atual, fsm.estrategia_sha256_aprovado):
        raise ErroAprovacaoEstrategia(
            "Integridade SHA-256 da aprovação humana não verificada; re-aprove a estratégia antes de remediar."
        )
    env = fsm.estrategia.obter_envelope_mandato()
    if not env.permitir_remediacao_blue:
        raise ErroAprovacaoEstrategia(
            "EnvelopeMandatoMissao não autoriza remediação Blue Team (permitir_remediacao_blue=False)."
        )


def executar_remediacao_missao(
    db_path: str,
    missao_id: str,
    *,
    receita_id: str,
    caminho_alvo: str,
    alvo_recurso: Optional[str] = None,
    porta: Optional[int] = None,
    parametros_patch: Optional[Mapping[str, Any]] = None,
    sonda_verificacao_spec: Optional[Any] = None,
    sonda_verificacao_id: str = "",
    evidencia_antes_sha256: str = "",
    rollback_se_incompleta: bool = True,
    ssh_config: Optional[Any] = None,
    sessao: Optional[SessionTransport] = None,
    classificador_risco: Optional[ClassificadorRiscoOperacional] = None,
    llm_gateway: Optional[LLMGateway] = None,
    deadline: Optional[DeadlineContext] = None,
    timeout_s: Optional[float] = None,
    stop_event: Optional[threading.Event] = None,
    cortex_db_path: Optional[str] = None,
    diretorio_cofre: Optional[str | Path] = None,
    diretorio_receitas: Optional[Path] = None,
    diretorio_sondas_host: Optional[Path] = None,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
    callback_progresso: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """
    Executa remediação Blue Team em ciclo fechado (Snapshot 0o600 -> Patch -> Sintaxe ->
    Rollback automático -> Re-Verificação Independente -> Consolidação ExpeL/Voyager) sob
    `EnvelopeMandatoMissao` selado por SHA-256, `PolicyEngine` fail-closed e `DeadlineContext` único.

    Pontos de extensão Ports & Adapters:
      - `sessao: Optional[SessionTransport]` (padrão: `SessaoSSHPersistente` ou `SessaoPTYLocal`);
      - `classificador_risco: Optional[ClassificadorRiscoOperacional]`;
      - `llm_gateway: Optional[LLMGateway]` (canal opcional para futuros módulos cognitivos,
        jamais interferindo na classificação determinística de risco ou no PolicyEngine);
      - `deadline: Optional[DeadlineContext]` (orçamento temporal + cancelamento cooperativo único).
    """
    if timeout_s is not None and isinstance(timeout_s, bool):
        raise ValueError("timeout_s não pode ser booleano.")
    if porta is not None and isinstance(porta, bool):
        raise ValueError("porta não pode ser booleana.")
    if llm_gateway is not None and not isinstance(llm_gateway, LLMGateway):
        raise TypeError("llm_gateway deve satisfazer o protocolo estrutural LLMGateway.")

    gw = GerenciadorSQLiteWAL(db_path)
    mem_cortex: Optional[MemoriaColetiva] = None
    sessao_propria: Optional[SessionTransport] = None
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(missao_id, db_gateway=gw, policy_engine=pe)
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        _validar_missao_autorizada_para_remediacao(fsm)
        assert fsm.estrategia is not None
        envelope = fsm.estrategia.obter_envelope_mandato()

        alvo_eff = str(alvo_recurso or "").strip()
        if not alvo_eff:
            if ssh_config is not None:
                alvo_eff = str(getattr(ssh_config, "host", "") or "").strip()
            if not alvo_eff and envelope.alvos_autorizados:
                alvo_eff = envelope.alvos_autorizados[0]
            if not alvo_eff:
                alvo_eff = "127.0.0.1"

        porta_eff: Optional[int] = int(porta) if porta is not None else None
        if porta_eff is None:
            if ssh_config is not None:
                porta_eff = int(getattr(ssh_config, "porta", 22))
            elif not envelope.permitir_alvo_sem_porta and envelope.portas_autorizadas:
                porta_eff = int(envelope.portas_autorizadas[0])

        stop_ev_eff = (
            stop_event
            if stop_event is not None
            else (
                deadline.cancel_event
                if (deadline is not None and deadline.cancel_event is not None)
                else threading.Event()
            )
        )
        dl_eff = (
            deadline
            if deadline is not None
            else DeadlineContext.criar(
                max(5.0, float(timeout_s) if timeout_s is not None else 120.0),
                cancel_event=stop_ev_eff,
                origem=f"remediar_missao:{fsm.missao_id}",
            )
        )

        dir_cofre = _resolver_diretorio_cofre_para_missao(db_path, diretorio_cofre)
        cofre = CofreArtefatosMissao(fsm.missao_id, diretorio_cofre=dir_cofre)

        cortex_eff = _resolver_cortex_db_para_missao(db_path, cortex_db_path)
        mem_cortex = MemoriaColetiva(cortex_db_path=cortex_eff)

        harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
        conector_ssh = ConectorInternoServidor(harness, policy_engine=pe) if ssh_config is not None else None
        runner_ro = HostProbeRunner(
            pe,
            harness=harness,
            conector_ssh=conector_ssh,
            diretorio_sondas=diretorio_sondas_host,
        )

        sessao_eff = sessao
        if sessao_eff is None:
            if ssh_config is not None:
                sessao_propria = SessaoSSHPersistente(
                    ssh_config=ssh_config,
                    policy_engine=pe,
                )
            else:
                sessao_propria = SessaoPTYLocal(
                    policy_engine=pe,
                    alvo=alvo_eff,
                    porta=porta_eff,
                )
            sessao_propria.abrir(deadline=dl_eff)
            sessao_eff = sessao_propria

        if callback_progresso is not None:
            callback_progresso(
                f"[MISSAO-BLUE] Executando remediação '{receita_id}' em {alvo_eff}:{porta_eff or 'local'} ({caminho_alvo})..."
            )

        motor = MotorRemediacaoBlue(
            policy_engine=pe,
            classificador_risco=classificador_risco,
            diretorio_receitas=diretorio_receitas,
            diretorio_sondas_host=diretorio_sondas_host,
        )
        sol = SolicitacaoRemediacaoBlue(
            missao_id=fsm.missao_id,
            alvo_recurso=alvo_eff,
            porta=porta_eff,
            receita_id=str(receita_id or "").strip(),
            caminho_alvo=str(caminho_alvo or "").strip(),
            envelope_mandato=envelope,
            parametros_patch=dict(parametros_patch or {}),
            sonda_verificacao_spec=sonda_verificacao_spec,
            sonda_verificacao_id=str(sonda_verificacao_id or "").strip(),
            evidencia_antes_sha256=str(evidencia_antes_sha256 or "").strip(),
            rollback_se_incompleta=bool(rollback_se_incompleta),
            ssh_config=ssh_config,
        )
        res_blue = motor.executar_remediacao(
            sol,
            sessao=sessao_eff,
            cofre=cofre,
            host_probe_runner=runner_ro,
            memoria_coletiva=mem_cortex,
            deadline=dl_eff,
        )

        res_dict = res_blue.to_dict()
        ev_sse = {
            "missao_id": fsm.missao_id,
            "receita_id": res_blue.receita_id,
            "caminho_alvo": res_blue.caminho_alvo,
            "status": res_blue.status,
            "transicao": res_blue.transicao,
            "classe_risco": res_blue.classe_risco,
            "mutacao_aplicada": bool(res_blue.mutacao_aplicada),
            "rollback_executado": bool(res_blue.rollback_executado),
            "prova_remediacao_sha256": (
                res_blue.prova_remediacao.prova_remediacao_sha256
                if res_blue.prova_remediacao is not None
                else ""
            ),
            "snapshot_artefato_id": res_blue.snapshot_artefato_id,
            "timestamp": _agora_iso(),
        }
        _publicar_evento_sse(publicar_sse, "mission_remediation_update", ev_sse)

        return {
            "ok": bool(res_blue.sucesso),
            "missao_id": fsm.missao_id,
            "estado_fsm": fsm.estado.value,
            "remediacao": res_dict,
            "cofre_metadados": cofre.listar_metadados_sem_conteudo(),
            "llm_gateway_injetado": llm_gateway is not None,
        }
    finally:
        if sessao_propria is not None:
            sessao_propria.fechar()
        if mem_cortex is not None:
            mem_cortex.fechar()
        gw.fechar()


def executar_missao(
    db_path: str,
    missao_id: str,
    *,
    salvar_dossie: bool = False,
    diretorio_sondas_web: Optional[Path] = None,
    diretorio_sondas_host: Optional[Path] = None,
    stop_event: Optional[threading.Event] = None,
    deadline: Optional[DeadlineContext] = None,
    coordenador_ml: Optional[Any] = None,
    colonia: Optional[Any] = None,
    ollama_endpoint: Optional[str] = None,
    modelo: str = "",
    modelo_sessao_ativo: str = "",
    timeout_llm_s: Optional[float] = None,
    cortex_db_path: Optional[str] = None,
    dual_model: bool = False,
    motor_ooda: str = "mothermind",
    planejador_ooda: Optional[Any] = None,
    sintetizador_llm: Optional[Any] = None,
    llm_adapter_react_host: Optional[Any] = None,
    ssh_configs_por_alvo: Optional[Mapping[str, Any]] = None,
    habilitar_ooda_llm: bool = True,
    habilitar_sintetizador: bool = True,
    habilitar_execucao_sintese_controlada: bool = False,
    politica_sintese_execucao: Optional[Any] = None,
    sessoes_sintese_por_alvo: Optional[Mapping[str, Any]] = None,
    diretorio_cofre: Optional[str | Path] = None,
    diretorio_staging_sintese: Optional[str] = None,
    habilitar_nemori_amem: bool = True,
    habilitar_llm_nemori: Optional[bool] = None,
    timeout_pos_missao_nemori_s: float = TIMEOUT_POS_MISSAO_NEMORI_PADRAO_S,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
    callback_progresso: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """
    Executa o ciclo OODA e ondas de Spores de uma missão estritamente aprovada
    (`DESPACHO_SPORES` + SHA-256 íntegro), sob comando hierárquico de `MotherMindSoberana`
    + `ConselhoTenentes` (padrão `motor_ooda="mothermind"`, zero fallback silencioso)
    + Tríade ML (Yuki/Nythral/Murphy) + `MemoriaColetiva` (`hivemind_cortex.db`),
    compartilhando um único `OllamaAdapter` (`LLMGateway`) e um único `DeadlineContext`,
    e consolidando evidências com guarda anti-contradição, contraste ExpeL e Portão Voyager.
    """
    motor_ooda_norm = str(motor_ooda or "mothermind").strip().lower()
    if motor_ooda_norm not in ("mothermind", "legado_planejador"):
        raise ValueError(
            f"motor_ooda inválido: {motor_ooda!r} (esperado 'mothermind' ou 'legado_planejador')."
        )
    if isinstance(habilitar_execucao_sintese_controlada, bool) is False:
        raise TypeError("habilitar_execucao_sintese_controlada deve ser booleano.")
    gw = GerenciadorSQLiteWAL(db_path)
    mother_mind: Optional[MotherMindSoberana] = None
    ollama_compartilhado: Optional[OllamaAdapter] = None
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(missao_id, db_gateway=gw, policy_engine=pe)
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        # Portão obrigatório antes de instanciar Data Plane ou Spores
        fsm.validar_pronto_para_despacho()

        # Precedência de endpoint Ollama loopback: explícito > metadados da missão > padrão 127.0.0.1:11434
        ep_herdado = ""
        if fsm.pacote_contexto is not None and fsm.pacote_contexto.metadados_operador:
            try:
                meta_op_d = dict(fsm.pacote_contexto.metadados_operador)
                ep_herdado = str(meta_op_d.get("ollama_endpoint") or "").strip()
            except (TypeError, ValueError):
                ep_herdado = ""
        ep_raw = str(ollama_endpoint or "").strip() or ep_herdado or "http://127.0.0.1:11434"
        host_ol, porta_ol = parsear_endpoint_ollama_loopback(ep_raw)
        ep_eff = f"http://{host_ol}:{porta_ol}"

        mod_est = str(fsm.estrategia.modelo_llm or "").strip() if fsm.estrategia is not None else ""
        mod_eff = str(modelo or modelo_sessao_ativo or mod_est or "").strip()

        coord_eff = coordenador_ml if coordenador_ml is not None else _construir_triade_ml_para_gateway(gw)
        yuki_eff = coord_eff._obter_yuki_ml() if hasattr(coord_eff, "_obter_yuki_ml") else None
        nythral_eff = coord_eff._obter_nythral_ml() if hasattr(coord_eff, "_obter_nythral_ml") else None
        murphy_eff = coord_eff._obter_murphy_ml() if hasattr(coord_eff, "_obter_murphy_ml") else None

        if timeout_llm_s is not None and isinstance(timeout_llm_s, bool):
            raise ValueError("timeout_llm_s não pode ser booleano.")
        timeout_llm_eff = float(timeout_llm_s) if timeout_llm_s is not None else None
        if timeout_llm_eff is not None and timeout_llm_eff <= 0.0:
            raise ValueError(f"timeout_llm_s deve ser > 0 (recebido: {timeout_llm_s!r}).")
        timeout_estrategia_s = (
            float(fsm.estrategia.orcamento_global.timeout_total_s)
            if fsm.estrategia is not None
            else float(TIMEOUT_MISSAO_CPU_PADRAO_S)
        )
        # Precedência única do DeadlineContext raiz:
        # 1) deadline explícito do chamador; 2) timeout_llm_s explícito do operador (CLI/Web); 3) timeout da estratégia (600s padrão).
        timeout_efetivo_missao_s = (
            max(1.0, float(timeout_llm_eff))
            if timeout_llm_eff is not None
            else timeout_estrategia_s
        )
        stop_ev_eff = (
            stop_event
            if stop_event is not None
            else (
                deadline.cancel_event
                if (deadline is not None and deadline.cancel_event is not None)
                else threading.Event()
            )
        )
        deadline_missao = (
            deadline
            if deadline is not None
            else DeadlineContext.criar(
                timeout_efetivo_missao_s,
                cancel_event=stop_ev_eff,
                origem=f"executar_missao:{fsm.missao_id}",
            )
        )

        # Único OllamaAdapter (LLMGateway) compartilhado pela missão inteira com num_ctx uniforme (KV-Cache)
        ollama_compartilhado = OllamaAdapter(
            db_gateway=gw,
            endpoint_url=ep_eff,
            modelo=mod_eff or "qwen2.5-coder:3b",
            timeout_segundos=timeout_efetivo_missao_s,
            num_ctx=NUM_CTX_ESTUDO_PADRAO if not dual_model else 4096,
            max_tentativas=1,
        )

        cortex_eff = _resolver_cortex_db_para_missao(db_path, cortex_db_path)
        mother_mind = MotherMindSoberana(
            db_gateway=gw,
            policy_engine=pe,
            cortex_db_path=cortex_eff,
            ml_yuki=yuki_eff,
            ml_nythral=nythral_eff,
            ml_murphy=murphy_eff,
            ollama_adapter=ollama_compartilhado,
            ollama_endpoint=ep_eff,
            modelo=mod_eff or None,
            dual_model=bool(dual_model),
            num_ctx=NUM_CTX_ESTUDO_PADRAO,
            timeout_padrao_s=max(120.0, timeout_efetivo_missao_s),
        )

        plan_ooda_eff = planejador_ooda
        if plan_ooda_eff is None and habilitar_ooda_llm:
            plan_ooda_eff = construir_planejador_missao(
                ollama_endpoint=ep_eff,
                modelo=mod_eff,
                modelo_sessao_ativo=mod_eff,
                timeout_s=timeout_llm_eff,
                llm_gateway=ollama_compartilhado,
            )

        sint_eff = sintetizador_llm
        if sint_eff is None and habilitar_sintetizador:
            sint_eff = SintetizadorSondasOllama(
                ollama_host=host_ol,
                ollama_porta=porta_ol,
                modelo=mod_eff or "auto",
                modelo_sessao_ativo=mod_eff,
                modo_divergente=True,
                nythral_ml=nythral_eff,
                timeout_s=timeout_llm_eff,
                llm_gateway=ollama_compartilhado,
            )

        tarefas_est = fsm.estrategia.tarefas if fsm.estrategia is not None else ()
        ssh_map_eff = _normalizar_mapa_ssh_missao(ssh_configs_por_alvo, tarefas_est)

        def _cb_despacho(ev: Dict[str, Any]) -> None:
            tipo_ev = str(ev.get("tipo") or "progresso")
            ev_seguro = {
                "missao_id": fsm.missao_id,
                "tipo": tipo_ev,
                "tarefa_id": str(ev.get("tarefa_id") or ""),
                "onda": int(ev.get("onda") or 0),
                "ciclo_ooda": int(ev.get("ciclo_ooda") or ev.get("ciclo") or 0),
                "status": str(ev.get("status") or ""),
                "provas": int(ev.get("provas") or 0),
                "ganho_epistemico": bool(ev.get("ganho_epistemico", False)),
                "spore_dna": redigir_evidencia_host_opsec(
                    str(ev.get("spore_dna") or ""), limite=64, colapsar_linhas=True
                ),
                "timestamp": _agora_iso(),
            }
            _publicar_evento_sse(publicar_sse, "mission_spore_update", ev_seguro)
            if callback_progresso is not None:
                if tipo_ev == "escalacao_envelope":
                    n_hip = len(ev.get("hipoteses") or ())
                    callback_progresso(
                        f"[MISSAO] Ciclo OODA {ev_seguro['ciclo_ooda']} | ESCALACAO_ENVELOPE "
                        f"({n_hip} hipotese(s) fora do Envelope -> REVISAO_OPERADOR)"
                    )
                else:
                    callback_progresso(
                        f"[MISSAO] Onda {ev_seguro['onda']} (C{ev_seguro['ciclo_ooda']:02d}) | "
                        f"{ev_seguro['tarefa_id']} -> {ev_seguro['status']} (provas={ev_seguro['provas']})"
                    )

        if callback_progresso is not None:
            callback_progresso(
                f"[MISSAO] Despachando ciclo OODA para {fsm.missao_id} "
                f"(sha256={fsm.estrategia_sha256_aprovado[:12]}, motor_ooda={motor_ooda_norm}, "
                f"ooda_llm={'ON' if habilitar_ooda_llm else 'OFF'}, ssh_alvos={len(ssh_map_eff)})..."
            )

        dir_cofre_eff = _resolver_diretorio_cofre_para_missao(db_path, diretorio_cofre)
        despachante = DespachanteSporesMissao(
            policy_engine=pe,
            colonia=colonia,
            coordenador_ml=coord_eff,
            sintetizador_llm=sint_eff,
            planejador_ooda=plan_ooda_eff,
            mother_mind=mother_mind,
            memoria_coletiva=mother_mind.memoria_coletiva,
            llm_adapter_react_host=(
                llm_adapter_react_host if llm_adapter_react_host is not None else ollama_compartilhado
            ),
            ollama_host_react=host_ol,
            ollama_porta_react=porta_ol,
            timeout_llm_s=timeout_llm_eff,
            modelo_llm_react=mod_eff or "auto",
            modelo_sessao_ativo_react=mod_eff,
            ssh_configs_por_alvo=ssh_map_eff,
            diretorio_sondas_web=diretorio_sondas_web,
            diretorio_sondas_host=diretorio_sondas_host,
            motor_ooda=motor_ooda_norm,
            habilitar_ooda_llm=bool(habilitar_ooda_llm),
            llm_gateway_sintese=ollama_compartilhado,
            diretorio_cofre=dir_cofre_eff,
            politica_sintese_execucao=politica_sintese_execucao,
            habilitar_execucao_sintese_controlada=habilitar_execucao_sintese_controlada,
            sessoes_sintese_por_alvo=sessoes_sintese_por_alvo,
            diretorio_staging_sintese=diretorio_staging_sintese,
        )
        despacho: ResultadoDespachoMissao = despachante.despachar(
            fsm,
            stop_event=stop_ev_eff,
            deadline=deadline_missao,
            callback_evento=_cb_despacho,
        )

        # Decisão 2 (Opção A): Nemori+A-MEM sempre ativo no pós-missão; LLM Constrained Decoding
        # ativo automaticamente quando habilitar_ooda_llm=True e a missão não foi abortada (salvo override explícito).
        llm_nemori_eff = (
            bool(habilitar_llm_nemori)
            if habilitar_llm_nemori is not None
            else (bool(habilitar_ooda_llm) and (not despacho.abortada) and (not stop_ev_eff.is_set()))
        )
        orc_nemori = OrcamentoNemoriAMEM(
            timeout_total_pos_missao_s=max(1.0, float(timeout_pos_missao_nemori_s)),
        )
        consolidador = ConsolidadorMissao(
            coordenador_ml=coord_eff,
            memoria_coletiva=mother_mind.memoria_coletiva,
            llm_gateway_nemori=ollama_compartilhado if llm_nemori_eff else None,
            habilitar_nemori_amem=bool(habilitar_nemori_amem),
            habilitar_llm_nemori=llm_nemori_eff,
            orcamento_nemori=orc_nemori,
        )
        cons: ResultadoConsolidacaoMissao = consolidador.consolidar(
            fsm,
            despacho,
            salvar_dossie=salvar_dossie,
            cancel_event=stop_ev_eff,
        )
        snap_final = fsm.snapshot()

        _publicar_evento_sse(
            publicar_sse,
            "mission_consolidated",
            {
                "missao_id": cons.missao_id,
                "estado_final_fsm": cons.estado_final_fsm,
                "status_consolidado": cons.status_consolidado,
                "ciclos_ooda_executados": int(cons.ciclos_ooda_executados),
                "motivo_parada_ooda": str(cons.motivo_parada_ooda),
                "escalada_operador": bool(despacho.escalada_operador),
                "total_provas_confirmadas": cons.total_provas_confirmadas,
                "total_bloqueios_politica": cons.total_bloqueios_politica,
                "total_falhas_conexao": cons.total_falhas_conexao,
                "risco_estimado": cons.risco_estimado,
                "conclusao_final": redigir_evidencia_host_opsec(
                    cons.conclusao_final, limite=400, colapsar_linhas=True
                ),
                "dossie_id": cons.dossie_id,
                "timestamp": _agora_iso(),
            },
        )
        _emitir_estado_sse(publicar_sse, snap_final, detalhe=f"consolidada:{cons.status_consolidado}")

        habilitadas = [
            r for r in despacho.resultados_tarefas if r.status_execucao != STATUS_TAREFA_DESABILITADA
        ]
        bloqueado_total_politica = bool(
            habilitadas
            and cons.total_tarefas_concluidas == 0
            and cons.total_bloqueios_politica > 0
            and not despacho.abortada
            and not despacho.escalada_operador
        )

        return {
            "ok": not bloqueado_total_politica and not despacho.abortada,
            "missao_id": fsm.missao_id,
            "estado_fsm": snap_final.estado.value,
            "escalada_operador": bool(despacho.escalada_operador),
            "bloqueado_total_politica": bloqueado_total_politica,
            "abortada": bool(despacho.abortada),
            "mother_mind_ativa": True,
            "motor_ooda": motor_ooda_norm,
            "contexto_colonia_tipo": despachante.ultimo_contexto_colonia_tipo,
            "skills_voyager_promovidas": int(cons.skills_voyager_promovidas),
            "notas_atomicas_destiladas": int(cons.notas_atomicas_destiladas),
            "links_amem_criados": int(cons.links_amem_criados),
            "notas_amem_evoluidas": int(cons.notas_amem_evoluidas),
            "resumo_nemori_amem": cons.resumo_nemori_amem,
            "despacho": despacho.to_dict(),
            "consolidacao": cons.to_dict(),
            "missao": snap_final.to_dict(),
        }
    finally:
        if mother_mind is not None:
            mother_mind.fechar()
        if ollama_compartilhado is not None:
            ollama_compartilhado.fechar()
        gw.fechar()


def destilar_memoria_missao(
    db_path: str,
    missao_id: str,
    *,
    cortex_db_path: Optional[str] = None,
    habilitar_llm: bool = False,
    ollama_endpoint: Optional[str] = None,
    modelo: str = "",
    timeout_pos_missao_s: float = TIMEOUT_POS_MISSAO_NEMORI_PADRAO_S,
    limiar_erro_predicao: Optional[float] = None,
    max_episodios: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Executa consolidação/destilação explícita pós-missão Nemori + A-MEM lendo os
    resultados persistidos da missão em `hivemind.db` estritamente em `?mode=ro` e
    persistindo notas atômicas, links e evoluções em `hivemind_cortex.db` (100% idempotente
    via `sha256_episodio_origem UNIQUE`).
    """
    rel_ro = obter_relatorio_missao_ro(db_path, missao_id)
    tarefas_raw = rel_ro.get("tarefas_spores") or []
    resultados_tarefas: List[Dict[str, Any]] = []
    for t in tarefas_raw:
        if not isinstance(t, Mapping):
            continue
        res_t = t.get("resultado") if isinstance(t.get("resultado"), Mapping) else {}
        item: Dict[str, Any] = dict(res_t)
        item.setdefault("tarefa_id", str(t.get("tarefa_id") or ""))
        item.setdefault("onda", int(t.get("onda", 0) or 0))
        item.setdefault("casta_spore", str(t.get("casta_spore") or ""))
        item.setdefault("ferramenta", str(t.get("ferramenta_ou_modo") or t.get("casta_spore") or ""))
        item.setdefault("alvo_recurso", str(t.get("alvo_recurso") or ""))
        item.setdefault("porta", t.get("porta"))
        item.setdefault("status_execucao", str(t.get("status_execucao") or "CONCLUIDA"))
        item.setdefault("sucesso", item["status_execucao"] == STATUS_TAREFA_CONCLUIDA)
        resultados_tarefas.append(item)

    despacho_reconstruido: Dict[str, Any] = {
        "missao_id": str(rel_ro.get("missao_id") or missao_id),
        "resultados_tarefas": resultados_tarefas,
        "trace_ooda": list(rel_ro.get("trace_ooda") or ()),
        "hipoteses_pendentes_escalacao": list(rel_ro.get("hipoteses_pendentes_escalacao") or ()),
        "bloqueios_politica": list(rel_ro.get("bloqueios_politica") or ()),
        "falhas_conexao": list(rel_ro.get("falhas_conexao") or ()),
        "sinais_murphy_ciclos": [],
    }

    cortex_eff = _resolver_cortex_db_para_missao(db_path, cortex_db_path)
    orc = OrcamentoNemoriAMEM(
        limiar_erro_predicao=(
            float(limiar_erro_predicao)
            if limiar_erro_predicao is not None
            else OrcamentoNemoriAMEM().limiar_erro_predicao
        ),
        max_episodios_por_missao=(
            max(1, int(max_episodios))
            if max_episodios is not None
            else OrcamentoNemoriAMEM().max_episodios_por_missao
        ),
        timeout_total_pos_missao_s=max(1.0, float(timeout_pos_missao_s)),
    )

    ollama_gw: Optional[OllamaAdapter] = None
    mem = MemoriaColetiva(cortex_eff)
    try:
        if habilitar_llm:
            host_ol, porta_ol = parsear_endpoint_ollama_loopback(ollama_endpoint or "http://127.0.0.1:11434")
            ollama_gw = OllamaAdapter(
                db_gateway=None,
                auditoria_interna=False,
                endpoint_url=f"http://{host_ol}:{porta_ol}",
                modelo=str(modelo or "qwen2.5-coder:3b").strip() or "qwen2.5-coder:3b",
                timeout_segundos=max(1.0, float(timeout_pos_missao_s)),
                num_ctx=NUM_CTX_ESTUDO_PADRAO,
                max_tentativas=1,
            )
        pipe = PipelineMemoriaNemoriAMEM(
            mem,
            llm_gateway=ollama_gw if habilitar_llm else None,
            orcamento=orc,
            habilitar_llm=bool(habilitar_llm),
        )
        res = pipe.executar_pos_missao(
            despacho_reconstruido,
            missao_id=str(rel_ro.get("missao_id") or missao_id),
        )
        out = res.to_dict()
        out["ok"] = True
        out["cortex_db_path"] = str(Path(cortex_eff).resolve())
        out["habilitar_llm"] = bool(habilitar_llm)
        return out
    finally:
        if ollama_gw is not None:
            ollama_gw.fechar()
        mem.fechar()


@dataclass
class EstadoJobMissaoWeb:
    """Registro OPSEC-redigido de job assíncrono (`202 Accepted`) da aba Missões Web."""

    job_id: str
    operacao: str
    missao_id: str = ""
    status: str = "QUEUED"
    criado_em: str = ""
    iniciado_em: str = ""
    concluido_em: str = ""
    erro: str = ""
    codigo_erro: str = ""
    http_status_resultado: int = 202
    resultado: Optional[Dict[str, Any]] = None
    chave_idempotencia: str = ""
    idempotencia_explicita: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "job_id": self.job_id,
            "operacao": self.operacao,
            "missao_id": self.missao_id,
            "status": self.status,
            "criado_em": self.criado_em,
            "iniciado_em": self.iniciado_em,
            "concluido_em": self.concluido_em,
            "erro": self.erro,
            "codigo_erro": self.codigo_erro,
            "http_status_resultado": int(self.http_status_resultado),
            "resultado": self.resultado,
            "status_url": f"/api/missions/jobs/{self.job_id}",
        }


def _classificar_erro_job_missao(exc: BaseException) -> Tuple[int, str]:
    if isinstance(exc, ErroAprovacaoEstrategia):
        return 403, "APPROVAL_OR_POLICY_REJECTED"
    if isinstance(exc, ErroLLMPlanejadorIndisponivel):
        return 503, "LLM_UNAVAILABLE"
    if isinstance(exc, ErroTransicaoFSMInvalida):
        return 409, "INVALID_FSM_TRANSITION"
    if isinstance(exc, (ErroValidacaoEstrategia, ValueError)):
        return 400, "STRATEGY_VALIDATION_ERROR"
    if isinstance(exc, (LookupError, FileNotFoundError)):
        return 404, "NOT_FOUND"
    if isinstance(exc, TimeoutError):
        return 504, "DEADLINE_EXCEEDED"
    return 500, "INTERNAL_JOB_ERROR"


class GerenciadorMissoesWeb:
    """
    Coordenador de concorrência estruturada (`ThreadPoolExecutor`) e Async Request-Reply
    (`202 Accepted`) para missões no Command Center Web (ADR-050 / Sprint 0):
    - Pool limitado de workers + `DeadlineContext` próprio por job;
    - Deduplicação idempotente (`Idempotency-Key` explícita ou chave determinística de
      operação/missão/SHA-256) prevenindo disparos duplicados por duplo clique/reconexão;
    - Publicação SSE (`mission_job_update` + eventos da FSM) 100% redigida sob OPSEC Regra 4;
    - `encerrar()` dispara `cancel_event.set()` em todos os `DeadlineContext` ativos e
      drena o `ThreadPoolExecutor` com zero threads zumbis e `0 ResourceWarning`.
    """

    def __init__(
        self,
        *,
        db_path: str,
        sse: Any,
        max_workers: int = MAX_WORKERS_MISSOES_WEB,
    ) -> None:
        self.db_path = str(db_path)
        self.sse = sse
        self._max_workers = max(1, int(max_workers))
        self._lock = threading.Lock()
        self._executor = ThreadPoolExecutor(
            max_workers=self._max_workers,
            thread_name_prefix="HivemindMissaoJob",
        )
        self._encerrado: bool = False
        self._jobs: Dict[str, EstadoJobMissaoWeb] = {}
        self._ordem_jobs: List[str] = []
        self._jobs_ativos: Dict[str, Tuple[Future[Any], DeadlineContext]] = {}
        self._ativas_por_missao: Dict[str, str] = {}
        self._idempotencia: Dict[str, Tuple[str, float, bool]] = {}
        self._ultimos_erros: Dict[str, str] = {}

    def publicar_sse(self, evento: str, payload: Mapping[str, Any]) -> None:
        if self.sse is not None and hasattr(self.sse, "publicar"):
            self.sse.publicar(evento, payload)

    def _publicar_job_sse(self, job: EstadoJobMissaoWeb) -> None:
        self.publicar_sse(
            "mission_job_update",
            {
                "job_id": job.job_id,
                "operacao": job.operacao,
                "missao_id": job.missao_id,
                "status": job.status,
                "erro": job.erro,
                "codigo_erro": job.codigo_erro,
                "http_status_resultado": int(job.http_status_resultado),
                "status_url": f"/api/missions/jobs/{job.job_id}",
                "timestamp": _agora_iso(),
            },
        )

    def _podar_historico_jobs_locked(self) -> None:
        while len(self._ordem_jobs) > MAX_JOBS_MISSAO_HISTORICO:
            removido = False
            for idx, jid in enumerate(self._ordem_jobs):
                if jid not in self._jobs_ativos:
                    self._ordem_jobs.pop(idx)
                    self._jobs.pop(jid, None)
                    removido = True
                    break
            if not removido:
                break
        agora_m = time.monotonic()
        expiradas = [
            k
            for k, (jid, ts_m, _) in self._idempotencia.items()
            if (jid not in self._jobs_ativos and (agora_m - ts_m) > TTL_IDEMPOTENCIA_WEB_S)
            or (jid not in self._jobs)
        ]
        for k in expiradas:
            self._idempotencia.pop(k, None)

    @staticmethod
    def _hash_chave_idempotencia(partes: Mapping[str, Any]) -> str:
        bruto = json.dumps(partes, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(bruto.encode("utf-8")).hexdigest()[:32]

    def _buscar_job_idempotente_locked(
        self,
        chave: str,
        *,
        explicita: bool,
        reutilizar_concluido: bool,
    ) -> Optional[EstadoJobMissaoWeb]:
        if not chave:
            return None
        reg = self._idempotencia.get(chave)
        if reg is None:
            return None
        jid, ts_m, _ = reg
        job = self._jobs.get(jid)
        if job is None:
            self._idempotencia.pop(chave, None)
            return None
        if job.status in ("QUEUED", "RUNNING"):
            return job
        if (explicita or reutilizar_concluido) and job.status == "SUCCEEDED":
            if (time.monotonic() - ts_m) <= TTL_IDEMPOTENCIA_WEB_S:
                return job
        return None

    def _submeter_job_async(
        self,
        *,
        operacao: str,
        missao_id: str,
        fn: Callable[[DeadlineContext], Dict[str, Any]],
        timeout_s: float,
        chave_idempotencia: str,
        idempotencia_explicita: bool,
        reutilizar_concluido: bool = False,
        exigir_exclusividade_missao: bool = False,
    ) -> Dict[str, Any]:
        mid = str(missao_id or "").strip()
        with self._lock:
            if self._encerrado:
                raise RuntimeError("GerenciadorMissoesWeb já está encerrado.")
            dup = self._buscar_job_idempotente_locked(
                chave_idempotencia,
                explicita=idempotencia_explicita,
                reutilizar_concluido=reutilizar_concluido,
            )
            if dup is not None:
                return {
                    "ok": True,
                    "aceito": True,
                    "idempotente_reutilizado": True,
                    "job_id": dup.job_id,
                    "operacao": dup.operacao,
                    "missao_id": dup.missao_id,
                    "status": dup.status,
                    "status_url": f"/api/missions/jobs/{dup.job_id}",
                    "em_execucao": dup.status in ("QUEUED", "RUNNING"),
                }
            if exigir_exclusividade_missao and mid:
                jid_ativo = self._ativas_por_missao.get(mid)
                if jid_ativo and jid_ativo in self._jobs_ativos:
                    raise RuntimeError(f"Missão '{mid}' já possui job ativo ({jid_ativo}).")

            jid = f"JOB-{datetime.now().strftime('%Y%m%d_%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
            job = EstadoJobMissaoWeb(
                job_id=jid,
                operacao=operacao,
                missao_id=mid,
                status="QUEUED",
                criado_em=_agora_iso(),
                chave_idempotencia=chave_idempotencia,
                idempotencia_explicita=idempotencia_explicita,
            )
            cancel_ev = threading.Event()
            dl_job = DeadlineContext.criar(
                max(5.0, float(timeout_s)),
                cancel_event=cancel_ev,
                origem=f"web_job:{operacao}:{jid}",
            )
            self._jobs[jid] = job
            self._ordem_jobs.append(jid)
            if chave_idempotencia:
                self._idempotencia[chave_idempotencia] = (jid, time.monotonic(), idempotencia_explicita)
            if mid:
                self._ativas_por_missao[mid] = jid
            self._podar_historico_jobs_locked()

            def _runner() -> None:
                with self._lock:
                    job.status = "RUNNING"
                    job.iniciado_em = _agora_iso()
                self._publicar_job_sse(job)
                try:
                    res_fn = fn(dl_job)
                    res_limpo = OPSEC_REDACTOR_CANONICO.redigir_estrutura(res_fn)
                    if not isinstance(res_limpo, dict):
                        res_limpo = {"ok": True}
                    with self._lock:
                        if res_limpo.get("missao_id"):
                            job.missao_id = str(res_limpo["missao_id"])
                        if dl_job.cancelado():
                            job.status = "CANCELLED"
                            job.http_status_resultado = 499
                        elif operacao == "iniciar" and res_limpo.get("bloqueado_politica_local"):
                            job.status = "FAILED"
                            job.codigo_erro = "POLITICA_LOCAL_BLOQUEADA"
                            job.erro = "Leitura bloqueada pela política local do PolicyEngine."
                            job.http_status_resultado = 403
                        else:
                            job.status = "SUCCEEDED"
                            job.http_status_resultado = 201 if (operacao == "iniciar" and res_limpo.get("ok")) else 200
                        job.resultado = res_limpo
                        job.concluido_em = _agora_iso()
                        if chave_idempotencia and chave_idempotencia in self._idempotencia:
                            self._idempotencia[chave_idempotencia] = (jid, time.monotonic(), idempotencia_explicita)
                except Exception as exc:
                    http_st, cod_err = _classificar_erro_job_missao(exc)
                    msg_err = OPSEC_REDACTOR_CANONICO.redigir_texto(
                        f"{type(exc).__name__}: {exc}", limite=260, colapsar_linhas=True
                    )
                    logger.error("[WEB-MISSAO-JOB] Falha no job %s (%s): %s", jid, operacao, msg_err)
                    with self._lock:
                        job.status = "CANCELLED" if dl_job.cancelado() else "FAILED"
                        job.erro = msg_err
                        job.codigo_erro = "JOB_CANCELLED" if dl_job.cancelado() else cod_err
                        job.http_status_resultado = 499 if dl_job.cancelado() else http_st
                        job.concluido_em = _agora_iso()
                        if job.missao_id:
                            self._ultimos_erros[job.missao_id] = msg_err
                    if operacao == "executar":
                        self.publicar_sse(
                            "mission_spore_update",
                            {
                                "missao_id": job.missao_id,
                                "tipo": "erro_execucao",
                                "status": "FALHA_EXECUCAO",
                                "erro": msg_err,
                                "timestamp": _agora_iso(),
                            },
                        )
                finally:
                    with self._lock:
                        self._jobs_ativos.pop(jid, None)
                        if mid and self._ativas_por_missao.get(mid) == jid:
                            self._ativas_por_missao.pop(mid, None)
                        if job.missao_id and self._ativas_por_missao.get(job.missao_id) == jid:
                            self._ativas_por_missao.pop(job.missao_id, None)
                    self._publicar_job_sse(job)

            fut = self._executor.submit(_runner)
            self._jobs_ativos[jid] = (fut, dl_job)

        self._publicar_job_sse(job)
        return {
            "ok": True,
            "aceito": True,
            "idempotente_reutilizado": False,
            "job_id": jid,
            "operacao": operacao,
            "missao_id": mid,
            "status": job.status,
            "status_url": f"/api/missions/jobs/{jid}",
            "em_execucao": True,
        }

    def obter_job(self, job_id: str) -> Dict[str, Any]:
        jid = str(job_id or "").strip()
        with self._lock:
            job = self._jobs.get(jid)
            if job is None:
                raise LookupError(f"Job de missão '{jid}' não encontrado.")
            return job.to_dict()

    def listar_jobs(self, *, limite: int = 32) -> List[Dict[str, Any]]:
        lim = max(1, min(MAX_JOBS_MISSAO_HISTORICO, int(limite or 32)))
        with self._lock:
            ids_rec = list(reversed(self._ordem_jobs))[:lim]
            return [self._jobs[jid].to_dict() for jid in ids_rec if jid in self._jobs]

    def listar_ativas(self) -> List[str]:
        with self._lock:
            return [
                mid
                for mid, jid in self._ativas_por_missao.items()
                if jid in self._jobs_ativos
            ]

    def esta_em_execucao(self, missao_id: str) -> bool:
        with self._lock:
            jid = self._ativas_por_missao.get(str(missao_id))
            return bool(jid is not None and jid in self._jobs_ativos)

    def submeter_job_iniciar(
        self,
        *,
        url: Optional[str] = None,
        arquivo: Optional[str] = None,
        enunciado: Optional[str] = None,
        enunciado_arquivo: Optional[str] = None,
        dossie_id: Optional[int] = None,
        plano_arquivo: Optional[str] = None,
        confirmar_hash: Optional[str] = None,
        postura: str = "RED",
        postura_forcada: bool = False,
        somente_ingestao: bool = False,
        ollama_endpoint: Optional[str] = None,
        modelo: str = "",
        modelo_sessao_ativo: str = "",
        timeout_s: Optional[float] = None,
        cortex_db_path: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        # Pré-validação síncrona barata (400/403 imediato antes do 202 Accepted)
        if dossie_id is not None and isinstance(dossie_id, bool):
            raise ValueError("dossie_id não pode ser booleano.")
        if timeout_s is not None and isinstance(timeout_s, bool):
            raise ValueError("timeout_s não pode ser booleano.")
        tem_plano = bool(str(plano_arquivo or "").strip())
        tem_hash = bool(str(confirmar_hash or "").strip())
        if tem_plano != tem_hash:
            raise ErroAprovacaoEstrategia(
                "O modo não-interativo exige obrigatoriamente plano_arquivo junto de confirmar_hash."
            )
        fontes = [
            nm
            for nm, val in (
                ("url", url),
                ("arquivo", arquivo),
                ("enunciado", enunciado),
                ("enunciado_arquivo", enunciado_arquivo),
                ("dossie_id", dossie_id),
            )
            if val is not None and str(val).strip() != ""
        ]
        if tem_plano and fontes:
            raise ValueError(f"Não combine plano_arquivo com fontes de ingestão ({', '.join(fontes)}).")
        if not tem_plano and len(fontes) != 1:
            raise ValueError("Informe exatamente uma fonte: url, arquivo, enunciado, enunciado_arquivo ou dossie_id.")
        parsear_endpoint_ollama_loopback(ollama_endpoint)

        idemp_exp = bool(str(idempotency_key or "").strip())
        chave_idemp = (
            f"exp:iniciar:{str(idempotency_key).strip()}"
            if idemp_exp
            else "det:iniciar:" + self._hash_chave_idempotencia(
                {
                    "url": url,
                    "arquivo": arquivo,
                    "enunciado": enunciado,
                    "enunciado_arquivo": enunciado_arquivo,
                    "dossie_id": dossie_id,
                    "plano_arquivo": plano_arquivo,
                    "confirmar_hash": confirmar_hash,
                    "postura": postura,
                    "somente_ingestao": bool(somente_ingestao),
                }
            )
        )
        to_job = float(timeout_s) if timeout_s is not None else float(TIMEOUT_MISSAO_CPU_PADRAO_S)
        return self._submeter_job_async(
            operacao="iniciar",
            missao_id="",
            timeout_s=to_job,
            chave_idempotencia=chave_idemp,
            idempotencia_explicita=idemp_exp,
            reutilizar_concluido=False,
            exigir_exclusividade_missao=False,
            fn=lambda dl: iniciar_missao(
                self.db_path,
                url=url,
                arquivo=arquivo,
                enunciado=enunciado,
                enunciado_arquivo=enunciado_arquivo,
                dossie_id=dossie_id,
                plano_arquivo=plano_arquivo,
                confirmar_hash=confirmar_hash,
                postura=postura,
                postura_forcada=postura_forcada,
                somente_ingestao=somente_ingestao,
                ollama_endpoint=ollama_endpoint,
                modelo=modelo,
                modelo_sessao_ativo=modelo_sessao_ativo,
                timeout_s=timeout_s,
                deadline=dl,
                cortex_db_path=cortex_db_path,
                publicar_sse=self.publicar_sse,
            ),
        )

    def submeter_job_manual(
        self,
        missao_id: str,
        texto_manual: str,
        *,
        somente_ingestao: bool = False,
        ollama_endpoint: Optional[str] = None,
        modelo: str = "",
        modelo_sessao_ativo: str = "",
        timeout_s: Optional[float] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        mid = str(missao_id or "").strip()
        if not str(texto_manual or "").strip():
            raise ValueError("Campo 'enunciado' obrigatório para handoff manual.")
        if timeout_s is not None and isinstance(timeout_s, bool):
            raise ValueError("timeout_s não pode ser booleano.")
        parsear_endpoint_ollama_loopback(ollama_endpoint)
        # Pré-validação síncrona de existência e estado FSM (404 / 409)
        dados_ro = obter_missao_ro(self.db_path, mid)["missao"]
        est_atual = str(dados_ro.get("estado_fsm") or "")
        if est_atual not in (
            EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL.value,
            EstadoMissaoFSM.INGESTAO_CONTEXTO.value,
        ):
            raise ErroTransicaoFSMInvalida(
                f"fornecer_enunciado_manual exige estado AGUARDANDO_ENUNCIADO_MANUAL ou INGESTAO_CONTEXTO (atual: {est_atual})."
            )

        idemp_exp = bool(str(idempotency_key or "").strip())
        chave_idemp = (
            f"exp:manual:{mid}:{str(idempotency_key).strip()}"
            if idemp_exp
            else f"det:manual:{mid}:" + self._hash_chave_idempotencia({"enunciado": texto_manual})
        )
        to_job = float(timeout_s) if timeout_s is not None else float(TIMEOUT_MISSAO_CPU_PADRAO_S)
        return self._submeter_job_async(
            operacao="manual",
            missao_id=mid,
            timeout_s=to_job,
            chave_idempotencia=chave_idemp,
            idempotencia_explicita=idemp_exp,
            reutilizar_concluido=False,
            exigir_exclusividade_missao=True,
            fn=lambda dl: fornecer_enunciado_missao(
                self.db_path,
                mid,
                texto_manual,
                somente_ingestao=somente_ingestao,
                ollama_endpoint=ollama_endpoint,
                modelo=modelo,
                modelo_sessao_ativo=modelo_sessao_ativo,
                timeout_s=timeout_s,
                deadline=dl,
                publicar_sse=self.publicar_sse,
            ),
        )

    def submeter_job_replan(
        self,
        missao_id: str,
        feedback_operador: str,
        *,
        ollama_endpoint: Optional[str] = None,
        modelo: str = "",
        modelo_sessao_ativo: str = "",
        timeout_s: Optional[float] = None,
        cortex_db_path: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        mid = str(missao_id or "").strip()
        if len(str(feedback_operador or "").strip()) < 3:
            raise ErroValidacaoEstrategia("feedback_operador obrigatório para replanejamento.")
        if timeout_s is not None and isinstance(timeout_s, bool):
            raise ValueError("timeout_s não pode ser booleano.")
        parsear_endpoint_ollama_loopback(ollama_endpoint)
        dados_ro = obter_missao_ro(self.db_path, mid)["missao"]
        est_atual = str(dados_ro.get("estado_fsm") or "")
        if est_atual != EstadoMissaoFSM.REVISAO_OPERADOR.value:
            raise ErroTransicaoFSMInvalida(
                f"replanejar_estrategia exige estado REVISAO_OPERADOR (atual: {est_atual})."
            )

        idemp_exp = bool(str(idempotency_key or "").strip())
        chave_idemp = (
            f"exp:replan:{mid}:{str(idempotency_key).strip()}"
            if idemp_exp
            else f"det:replan:{mid}:" + self._hash_chave_idempotencia(
                {"feedback": feedback_operador, "versao": dados_ro.get("versao_estrategia")}
            )
        )
        to_job = float(timeout_s) if timeout_s is not None else float(TIMEOUT_MISSAO_CPU_PADRAO_S)
        return self._submeter_job_async(
            operacao="replan",
            missao_id=mid,
            timeout_s=to_job,
            chave_idempotencia=chave_idemp,
            idempotencia_explicita=idemp_exp,
            reutilizar_concluido=False,
            exigir_exclusividade_missao=True,
            fn=lambda dl: replanejar_missao(
                self.db_path,
                mid,
                feedback_operador,
                ollama_endpoint=ollama_endpoint,
                modelo=modelo,
                modelo_sessao_ativo=modelo_sessao_ativo,
                timeout_s=timeout_s,
                deadline=dl,
                cortex_db_path=cortex_db_path,
                publicar_sse=self.publicar_sse,
            ),
        )

    def submeter_job_executar(
        self,
        missao_id: str,
        *,
        salvar_dossie: bool = False,
        diretorio_sondas_web: Optional[Path] = None,
        diretorio_sondas_host: Optional[Path] = None,
        coordenador_ml: Optional[Any] = None,
        ollama_endpoint: Optional[str] = None,
        modelo: str = "",
        modelo_sessao_ativo: str = "",
        timeout_llm_s: Optional[float] = None,
        cortex_db_path: Optional[str] = None,
        dual_model: bool = False,
        motor_ooda: str = "mothermind",
        planejador_ooda: Optional[Any] = None,
        sintetizador_llm: Optional[Any] = None,
        llm_adapter_react_host: Optional[Any] = None,
        ssh_configs_por_alvo: Optional[Mapping[str, Any]] = None,
        habilitar_ooda_llm: bool = True,
        habilitar_sintetizador: bool = True,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        mid = str(missao_id or "").strip()
        if timeout_llm_s is not None and isinstance(timeout_llm_s, bool):
            raise ValueError("timeout_llm_s não pode ser booleano.")
        if ollama_endpoint:
            parsear_endpoint_ollama_loopback(ollama_endpoint)
        # Verifica dedup idempotente antes de rejeitar por transição se já executou o mesmo SHA-256
        idemp_exp = bool(str(idempotency_key or "").strip())
        if idemp_exp:
            chave_exp = f"exp:executar:{mid}:{str(idempotency_key).strip()}"
            with self._lock:
                dup_exp = self._buscar_job_idempotente_locked(
                    chave_exp, explicita=True, reutilizar_concluido=True
                )
            if dup_exp is not None:
                return {
                    "ok": True,
                    "aceito": True,
                    "idempotente_reutilizado": True,
                    "job_id": dup_exp.job_id,
                    "operacao": dup_exp.operacao,
                    "missao_id": dup_exp.missao_id,
                    "status": dup_exp.status,
                    "status_url": f"/api/missions/jobs/{dup_exp.job_id}",
                    "em_execucao": dup_exp.status in ("QUEUED", "RUNNING"),
                    "estado_fsm": EstadoMissaoFSM.DESPACHO_SPORES.value,
                }

        snap_val = validar_missao_pronta_para_execucao(self.db_path, mid)
        sha_ap = str(snap_val.estrategia_sha256_aprovado or "")
        chave_idemp = (
            f"exp:executar:{mid}:{str(idempotency_key).strip()}"
            if idemp_exp
            else f"det:executar:{mid}:{sha_ap}"
        )
        timeout_est = (
            float(snap_val.estrategia.orcamento_global.timeout_total_s)
            if snap_val.estrategia is not None
            else float(TIMEOUT_MISSAO_CPU_PADRAO_S)
        )
        to_job = max(1.0, float(timeout_llm_s)) if timeout_llm_s is not None else timeout_est
        res_job = self._submeter_job_async(
            operacao="executar",
            missao_id=mid,
            timeout_s=to_job,
            chave_idempotencia=chave_idemp,
            idempotencia_explicita=idemp_exp,
            reutilizar_concluido=True,
            exigir_exclusividade_missao=True,
            fn=lambda dl: executar_missao(
                self.db_path,
                mid,
                salvar_dossie=salvar_dossie,
                diretorio_sondas_web=diretorio_sondas_web,
                diretorio_sondas_host=diretorio_sondas_host,
                stop_event=dl.cancel_event,
                deadline=dl,
                coordenador_ml=coordenador_ml,
                ollama_endpoint=ollama_endpoint,
                modelo=modelo,
                modelo_sessao_ativo=modelo_sessao_ativo,
                timeout_llm_s=timeout_llm_s,
                cortex_db_path=cortex_db_path,
                dual_model=dual_model,
                motor_ooda=motor_ooda,
                planejador_ooda=planejador_ooda,
                sintetizador_llm=sintetizador_llm,
                llm_adapter_react_host=llm_adapter_react_host,
                ssh_configs_por_alvo=ssh_configs_por_alvo,
                habilitar_ooda_llm=habilitar_ooda_llm,
                habilitar_sintetizador=habilitar_sintetizador,
                publicar_sse=self.publicar_sse,
            ),
        )
        res_job.setdefault("estado_fsm", EstadoMissaoFSM.DESPACHO_SPORES.value)
        return res_job

    def iniciar_execucao(
        self,
        missao_id: str,
        *,
        salvar_dossie: bool = False,
        sincrono: bool = False,
        diretorio_sondas_web: Optional[Path] = None,
        diretorio_sondas_host: Optional[Path] = None,
        coordenador_ml: Optional[Any] = None,
        ollama_endpoint: Optional[str] = None,
        modelo: str = "",
        modelo_sessao_ativo: str = "",
        timeout_llm_s: Optional[float] = None,
        cortex_db_path: Optional[str] = None,
        dual_model: bool = False,
        motor_ooda: str = "mothermind",
        planejador_ooda: Optional[Any] = None,
        sintetizador_llm: Optional[Any] = None,
        llm_adapter_react_host: Optional[Any] = None,
        ssh_configs_por_alvo: Optional[Mapping[str, Any]] = None,
        habilitar_ooda_llm: bool = True,
        habilitar_sintetizador: bool = True,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        mid = str(missao_id or "").strip()
        if not sincrono:
            return self.submeter_job_executar(
                mid,
                salvar_dossie=salvar_dossie,
                diretorio_sondas_web=diretorio_sondas_web,
                diretorio_sondas_host=diretorio_sondas_host,
                coordenador_ml=coordenador_ml,
                ollama_endpoint=ollama_endpoint,
                modelo=modelo,
                modelo_sessao_ativo=modelo_sessao_ativo,
                timeout_llm_s=timeout_llm_s,
                cortex_db_path=cortex_db_path,
                dual_model=dual_model,
                motor_ooda=motor_ooda,
                planejador_ooda=planejador_ooda,
                sintetizador_llm=sintetizador_llm,
                llm_adapter_react_host=llm_adapter_react_host,
                ssh_configs_por_alvo=ssh_configs_por_alvo,
                habilitar_ooda_llm=habilitar_ooda_llm,
                habilitar_sintetizador=habilitar_sintetizador,
                idempotency_key=idempotency_key,
            )

        validar_missao_pronta_para_execucao(self.db_path, mid)
        with self._lock:
            jid_ativo = self._ativas_por_missao.get(mid)
            if jid_ativo and jid_ativo in self._jobs_ativos:
                raise RuntimeError(f"Missão '{mid}' já está em execução.")
        return executar_missao(
            self.db_path,
            mid,
            salvar_dossie=salvar_dossie,
            diretorio_sondas_web=diretorio_sondas_web,
            diretorio_sondas_host=diretorio_sondas_host,
            coordenador_ml=coordenador_ml,
            ollama_endpoint=ollama_endpoint,
            modelo=modelo,
            modelo_sessao_ativo=modelo_sessao_ativo,
            timeout_llm_s=timeout_llm_s,
            cortex_db_path=cortex_db_path,
            dual_model=dual_model,
            motor_ooda=motor_ooda,
            planejador_ooda=planejador_ooda,
            sintetizador_llm=sintetizador_llm,
            llm_adapter_react_host=llm_adapter_react_host,
            ssh_configs_por_alvo=ssh_configs_por_alvo,
            habilitar_ooda_llm=habilitar_ooda_llm,
            habilitar_sintetizador=habilitar_sintetizador,
            publicar_sse=self.publicar_sse,
        )

    def submeter_job_remediar(
        self,
        missao_id: str,
        *,
        receita_id: str,
        caminho_alvo: str,
        alvo_recurso: Optional[str] = None,
        porta: Optional[int] = None,
        parametros_patch: Optional[Mapping[str, Any]] = None,
        sonda_verificacao_spec: Optional[Any] = None,
        sonda_verificacao_id: str = "",
        evidencia_antes_sha256: str = "",
        rollback_se_incompleta: bool = True,
        ssh_config: Optional[Any] = None,
        timeout_s: Optional[float] = None,
        cortex_db_path: Optional[str] = None,
        diretorio_cofre: Optional[str | Path] = None,
        diretorio_receitas: Optional[Path] = None,
        diretorio_sondas_host: Optional[Path] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        mid = str(missao_id or "").strip()
        if not str(receita_id or "").strip():
            raise ValueError("Campo 'receita_id' obrigatório para remediação Blue Team.")
        if not str(caminho_alvo or "").strip():
            raise ValueError("Campo 'caminho_alvo' obrigatório para remediação Blue Team.")
        if timeout_s is not None and isinstance(timeout_s, bool):
            raise ValueError("timeout_s não pode ser booleano.")
        if porta is not None and isinstance(porta, bool):
            raise ValueError("porta não pode ser booleana.")

        # Pré-validação síncrona de existência, estado, SHA-256 aprovado e permissão Blue Team
        gw = GerenciadorSQLiteWAL(self.db_path)
        try:
            gw.inicializar_tabelas_missoes()
            pe = PolicyEngine(gw)
            try:
                fsm = MotorMissaoFSM.carregar(mid, db_gateway=gw, policy_engine=pe)
            except FileNotFoundError as exc:
                raise LookupError(str(exc)) from exc
            _validar_missao_autorizada_para_remediacao(fsm)
            sha_ap = str(fsm.estrategia_sha256_aprovado or "")
        finally:
            gw.fechar()

        idemp_exp = bool(str(idempotency_key or "").strip())
        chave_idemp = (
            f"exp:remediar:{mid}:{str(idempotency_key).strip()}"
            if idemp_exp
            else f"det:remediar:{mid}:"
            + self._hash_chave_idempotencia(
                {
                    "sha": sha_ap,
                    "receita_id": str(receita_id).strip(),
                    "caminho_alvo": str(caminho_alvo).strip(),
                    "alvo": alvo_recurso,
                    "porta": porta,
                }
            )
        )
        to_job = max(5.0, float(timeout_s)) if timeout_s is not None else 120.0
        return self._submeter_job_async(
            operacao="remediar",
            missao_id=mid,
            timeout_s=to_job,
            chave_idempotencia=chave_idemp,
            idempotencia_explicita=idemp_exp,
            reutilizar_concluido=True,
            exigir_exclusividade_missao=True,
            fn=lambda dl: executar_remediacao_missao(
                self.db_path,
                mid,
                receita_id=receita_id,
                caminho_alvo=caminho_alvo,
                alvo_recurso=alvo_recurso,
                porta=porta,
                parametros_patch=parametros_patch,
                sonda_verificacao_spec=sonda_verificacao_spec,
                sonda_verificacao_id=sonda_verificacao_id,
                evidencia_antes_sha256=evidencia_antes_sha256,
                rollback_se_incompleta=rollback_se_incompleta,
                ssh_config=ssh_config,
                deadline=dl,
                timeout_s=timeout_s,
                stop_event=dl.cancel_event,
                cortex_db_path=cortex_db_path,
                diretorio_cofre=diretorio_cofre,
                diretorio_receitas=diretorio_receitas,
                diretorio_sondas_host=diretorio_sondas_host,
                publicar_sse=self.publicar_sse,
            ),
        )

    def iniciar_remediacao(
        self,
        missao_id: str,
        *,
        receita_id: str,
        caminho_alvo: str,
        alvo_recurso: Optional[str] = None,
        porta: Optional[int] = None,
        parametros_patch: Optional[Mapping[str, Any]] = None,
        sonda_verificacao_spec: Optional[Any] = None,
        sonda_verificacao_id: str = "",
        evidencia_antes_sha256: str = "",
        rollback_se_incompleta: bool = True,
        ssh_config: Optional[Any] = None,
        sincrono: bool = False,
        timeout_s: Optional[float] = None,
        cortex_db_path: Optional[str] = None,
        diretorio_cofre: Optional[str | Path] = None,
        diretorio_receitas: Optional[Path] = None,
        diretorio_sondas_host: Optional[Path] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not sincrono:
            return self.submeter_job_remediar(
                missao_id,
                receita_id=receita_id,
                caminho_alvo=caminho_alvo,
                alvo_recurso=alvo_recurso,
                porta=porta,
                parametros_patch=parametros_patch,
                sonda_verificacao_spec=sonda_verificacao_spec,
                sonda_verificacao_id=sonda_verificacao_id,
                evidencia_antes_sha256=evidencia_antes_sha256,
                rollback_se_incompleta=rollback_se_incompleta,
                ssh_config=ssh_config,
                timeout_s=timeout_s,
                cortex_db_path=cortex_db_path,
                diretorio_cofre=diretorio_cofre,
                diretorio_receitas=diretorio_receitas,
                diretorio_sondas_host=diretorio_sondas_host,
                idempotency_key=idempotency_key,
            )
        return executar_remediacao_missao(
            self.db_path,
            missao_id,
            receita_id=receita_id,
            caminho_alvo=caminho_alvo,
            alvo_recurso=alvo_recurso,
            porta=porta,
            parametros_patch=parametros_patch,
            sonda_verificacao_spec=sonda_verificacao_spec,
            sonda_verificacao_id=sonda_verificacao_id,
            evidencia_antes_sha256=evidencia_antes_sha256,
            rollback_se_incompleta=rollback_se_incompleta,
            ssh_config=ssh_config,
            timeout_s=timeout_s,
            cortex_db_path=cortex_db_path,
            diretorio_cofre=diretorio_cofre,
            diretorio_receitas=diretorio_receitas,
            diretorio_sondas_host=diretorio_sondas_host,
            publicar_sse=self.publicar_sse,
        )

    def solicitar_aborto(self, missao_id: str, *, motivo: str = "Cancelado pelo operador") -> Dict[str, Any]:
        mid = str(missao_id or "").strip()
        fut_ativo: Optional[Future[Any]] = None
        with self._lock:
            jid = self._ativas_por_missao.get(mid)
            if jid and jid in self._jobs_ativos:
                fut_ativo, dl_ativo = self._jobs_ativos[jid]
                dl_ativo.cancelar()
        if fut_ativo is not None:
            try:
                fut_ativo.result(timeout=3.0)
            except Exception as exc_ab:
                logger.debug("[WEB-MISSAO] Aguardar aborto cooperativo de %s finalizado: %s", mid, exc_ab)
        return abortar_missao(
            self.db_path,
            mid,
            motivo=motivo,
            publicar_sse=self.publicar_sse,
        )

    def encerrar(self, aguardar_s: float = 5.0) -> None:
        """Graceful shutdown: cancela todos os `DeadlineContext` ativos e drena o `ThreadPoolExecutor`."""
        with self._lock:
            self._encerrado = True
            ativos = list(self._jobs_ativos.values())
        for _, dl in ativos:
            dl.cancelar()
        prazo = time.monotonic() + max(0.2, float(aguardar_s))
        for fut, _ in ativos:
            rest = max(0.05, prazo - time.monotonic())
            try:
                fut.result(timeout=rest)
            except Exception as exc_sh:
                logger.debug("[WEB-MISSAO] Encerramento de future de job: %s", exc_sh)
        try:
            self._executor.shutdown(wait=True, cancel_futures=True)
        except Exception as exc_ex:
            logger.debug("[WEB-MISSAO] Shutdown do ThreadPoolExecutor: %s", exc_ex)
        with self._lock:
            self._jobs_ativos.clear()
            self._ativas_por_missao.clear()


__all__ = [
    "EVENTOS_SSE_MISSAO",
    "EstadoJobMissaoWeb",
    "GerenciadorMissoesWeb",
    "abortar_missao",
    "aprovar_missao",
    "construir_planejador_missao",
    "construir_ssh_configs_de_payload",
    "editar_missao",
    "executar_missao",
    "executar_remediacao_missao",
    "fornecer_enunciado_missao",
    "iniciar_missao",
    "listar_missoes_ro",
    "obter_artefatos_missao_ro",
    "obter_missao_ro",
    "obter_relatorio_missao_ro",
    "parsear_endpoint_ollama_loopback",
    "replanejar_missao",
    "validar_missao_pronta_para_execucao",
]
