"""
Core/web_ops_bridge.py — Ponte Operacional HMAS Ao Vivo do HIVEMIND Command Center (Onda 4).

Conecta o Command Center Web (`Core/web_command_center.py` + SSE) diretamente à arquitetura
HMAS viva, sem qualquer dependência do monólito legado `Core/console_soberano.py` nem `mother.py`:
- Nível 0: `MotherMindSoberana` (Percepção CoALA + CRAG + Arbitragem sob Constrained Decoding);
- Nível 1: `ConselhoTenentes` (Yuki, Nythral e Murphy);
- Nível 2: `ExecutorUnificadoSpore` + `MotorEvolutivoGenoma` + `OrquestradorColoniaViva`;
- Warmup assíncrono do KV Cache em `OllamaAdapter` (`qwen2.5-coder:3b`, `num_ctx=3072`);
- Tradução em tempo real para eventos SSE tipados (`react_turn_start`, `react_thought`,
  `react_action`, `react_observation`, `react_deliberation`, `react_final`, `warmup_status`,
  `ops_abort`, `telemetry_tick`);
- Aborto cooperativo auditado (`WEB_OPERADOR_ABORT` em `policy_audit_log` + JSONL) com
  reset sincronizado sob `_ops_lock` para eliminar flags residuais no turno seguinte.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime
import logging
from pathlib import Path
import queue
import re
import threading
import time
from typing import Any, Deque, Dict, List, Mapping, Optional, Tuple

try:
    from Core.colonia_viva import OrquestradorColoniaViva, SlotSporeEstado, TelemetriaColonia
    from Core.coordenador_triade_ml import CoordenadorTriadeML
    from Core.deadline_context import DeadlineContext
    from Core.executor_unificado_spore import (
        ExecutorUnificadoSpore,
        RegistroExecutoresSpore,
        construir_tarefas_de_decisao_mothermind,
    )
    from Core.genoma_spores import MotorEvolutivoGenoma, inferir_nicho_operacional
    from Core.logger_operacional import (
        LoggerOperacionalSessao,
        sanitizar_estrutura_operacional,
        sanitizar_texto_operacional,
    )
    from Core.mother_mind import (
        DecisaoMotherMind,
        MotherMindSoberana,
        _SYSTEM_PROMPT_ARBITRAGEM_MOTHERMIND,
    )
    from Core.planejador_estrategia_missao import EnvelopeMandatoMissao
    from Core.telemetria_stream import EventoTelemetria, NivelTelemetria, TelemetriaStream
    from Core.web_api_dados import (
        obter_dossie_completo_ro,
        obter_grafo_dossie_ro,
        obter_overview_ro,
        obter_status_hmas_ro,
    )
except ImportError:
    from colonia_viva import OrquestradorColoniaViva, SlotSporeEstado, TelemetriaColonia  # type: ignore
    from coordenador_triade_ml import CoordenadorTriadeML  # type: ignore
    from deadline_context import DeadlineContext  # type: ignore
    from executor_unificado_spore import (  # type: ignore
        ExecutorUnificadoSpore,
        RegistroExecutoresSpore,
        construir_tarefas_de_decisao_mothermind,
    )
    from genoma_spores import MotorEvolutivoGenoma, inferir_nicho_operacional  # type: ignore
    from logger_operacional import (  # type: ignore
        LoggerOperacionalSessao,
        sanitizar_estrutura_operacional,
        sanitizar_texto_operacional,
    )
    from mother_mind import (  # type: ignore
        DecisaoMotherMind,
        MotherMindSoberana,
        _SYSTEM_PROMPT_ARBITRAGEM_MOTHERMIND,
    )
    from planejador_estrategia_missao import EnvelopeMandatoMissao  # type: ignore
    from telemetria_stream import EventoTelemetria, NivelTelemetria, TelemetriaStream  # type: ignore
    from web_api_dados import (  # type: ignore
        obter_dossie_completo_ro,
        obter_grafo_dossie_ro,
        obter_overview_ro,
        obter_status_hmas_ro,
    )

logger = logging.getLogger("Hivemind.WebOpsBridge")

MAX_PROMPT_CHARS: int = 8192
MAX_TURNOS_HISTORICO: int = 40
MAX_SPARKLINE_PONTOS: int = 30
MAX_SAIDA_PREVIEW_CHARS: int = 12000

_RE_IPV4_PORTA = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?\b")
_RE_HOST_PORTA = re.compile(r"\b([a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}|localhost):(\d{1,5})\b")
_RE_PORTA_SOLTA = re.compile(r"\bporta[s]?\s*[:=]?\s*(\d{1,5})\b", re.IGNORECASE)


class ErroConflitoOperacionalWeb(RuntimeError):
    """Exceção mapeada para HTTP 409 Conflict com código de erro explícito."""

    def __init__(self, mensagem: str, codigo: str = "OPS_CONFLICT") -> None:
        super().__init__(mensagem)
        self.codigo = str(codigo or "OPS_CONFLICT")


def _ts_agora() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _extrair_alvo_e_portas_texto(texto: str) -> Tuple[str, Tuple[int, ...]]:
    """Extração genérica (agnóstica de alvo) de host/IP e portas citadas na ordem natural."""
    alvo = ""
    portas: List[int] = []
    m_ip = _RE_IPV4_PORTA.search(texto)
    if m_ip:
        alvo = m_ip.group(1)
        if m_ip.group(2) and 1 <= int(m_ip.group(2)) <= 65535:
            portas.append(int(m_ip.group(2)))
    else:
        m_hp = _RE_HOST_PORTA.search(texto)
        if m_hp:
            alvo = m_hp.group(1)
            if m_hp.group(2) and 1 <= int(m_hp.group(2)) <= 65535:
                portas.append(int(m_hp.group(2)))
    for m_p in _RE_PORTA_SOLTA.finditer(texto):
        p_val = int(m_p.group(1))
        if 1 <= p_val <= 65535 and p_val not in portas:
            portas.append(p_val)
    return alvo, tuple(portas)


def _serializar_pre_testes(pre: Any) -> Optional[Dict[str, Any]]:
    if pre is None:
        return None
    if isinstance(pre, Mapping):
        t2_bin = bool(pre.get("t2_binario_ok", True))
        t2_reg = bool(pre.get("t2_cadastrado_registry", True))
        t2_inj = bool(pre.get("t2_anti_injection_ok", True))
        t3_sau = bool(pre.get("t3_colonia_saudavel", True))
        t3_cb = bool(pre.get("t3_cb_aberto", False))
        return {
            "t1_policy_ok": bool(pre.get("t1_policy_ok", True)),
            "t1_motivo": str(pre.get("t1_motivo", "") or ""),
            "t2_binario_ok": t2_bin,
            "t2_cadastrado_registry": t2_reg,
            "t2_anti_injection_ok": t2_inj,
            "t2_ok": bool(t2_bin and t2_reg and t2_inj),
            "t2_motivo": str(pre.get("t2_motivo", "") or ""),
            "t3_colonia_saudavel": t3_sau,
            "t3_cb_aberto": t3_cb,
            "t3_ok": bool(t3_sau and (not t3_cb)),
            "t3_motivo": str(pre.get("t3_motivo", "") or ""),
            "t4_confianca_sprt": round(float(pre.get("t4_confianca_sprt", 0.0) or 0.0), 4),
            "t4_paranoia": round(float(pre.get("t4_paranoia", 0.0) or 0.0), 4),
            "t4_divergencia_js": round(float(pre.get("t4_divergencia_js", 0.0) or 0.0), 4),
            "t4_hac_ativo": bool(pre.get("t4_hac_ativo", False)),
            "t4_motivo": str(pre.get("t4_motivo", "") or ""),
            "ambiguidade_alvo": bool(pre.get("ambiguidade_alvo", False)),
        }
    t2_bin = bool(getattr(pre, "t2_binario_ok", True))
    t2_reg = bool(getattr(pre, "t2_cadastrado_registry", True))
    t2_inj = bool(getattr(pre, "t2_anti_injection_ok", True))
    t3_sau = bool(getattr(pre, "t3_colonia_saudavel", True))
    t3_cb = bool(getattr(pre, "t3_cb_aberto", False))
    return {
        "t1_policy_ok": bool(getattr(pre, "t1_policy_ok", True)),
        "t1_motivo": str(getattr(pre, "t1_motivo", "") or ""),
        "t2_binario_ok": t2_bin,
        "t2_cadastrado_registry": t2_reg,
        "t2_anti_injection_ok": t2_inj,
        "t2_ok": bool(t2_bin and t2_reg and t2_inj),
        "t2_motivo": str(getattr(pre, "t2_motivo", "") or ""),
        "t3_colonia_saudavel": t3_sau,
        "t3_cb_aberto": t3_cb,
        "t3_ok": bool(t3_sau and (not t3_cb)),
        "t3_motivo": str(getattr(pre, "t3_motivo", "") or ""),
        "t4_confianca_sprt": round(float(getattr(pre, "t4_confianca_sprt", 0.0) or 0.0), 4),
        "t4_paranoia": round(float(getattr(pre, "t4_paranoia", 0.0) or 0.0), 4),
        "t4_divergencia_js": round(float(getattr(pre, "t4_divergencia_js", 0.0) or 0.0), 4),
        "t4_hac_ativo": bool(getattr(pre, "t4_hac_ativo", False)),
        "t4_motivo": str(getattr(pre, "t4_motivo", "") or ""),
        "ambiguidade_alvo": bool(getattr(pre, "ambiguidade_alvo", False)),
    }


def _serializar_resultado_execucao(res: Any) -> Optional[Dict[str, Any]]:
    if res is None:
        return None
    if isinstance(res, Mapping):
        rc_raw = res.get("returncode")
        return {
            "comando": [str(a) for a in (res.get("comando") or ())],
            "binario": str(res.get("binario") or ""),
            "returncode": int(rc_raw) if rc_raw is not None else -1,
            "causa": str(res.get("causa") or ""),
            "duracao_ms": round(float(res.get("duracao_ms") or 0.0), 1),
            "timed_out": bool(res.get("timed_out", False)),
            "stdout": sanitizar_texto_operacional(str(res.get("stdout") or ""))[:MAX_SAIDA_PREVIEW_CHARS],
            "stderr": sanitizar_texto_operacional(str(res.get("stderr") or ""))[:MAX_SAIDA_PREVIEW_CHARS],
            "stdout_truncado": len(str(res.get("stdout") or "")) > MAX_SAIDA_PREVIEW_CHARS,
            "stderr_truncado": len(str(res.get("stderr") or "")) > MAX_SAIDA_PREVIEW_CHARS,
        }
    rc_raw = getattr(res, "returncode", None)
    causa_raw = getattr(res, "causa", "")
    causa_str = str(getattr(causa_raw, "value", causa_raw) or "")
    stdout_txt = str(getattr(res, "stdout", "") or "")
    stderr_txt = str(getattr(res, "stderr", "") or "")
    return {
        "comando": [str(a) for a in (getattr(res, "comando", ()) or ())],
        "binario": str(getattr(res, "binario", "") or ""),
        "returncode": int(rc_raw) if rc_raw is not None else -1,
        "causa": causa_str,
        "duracao_ms": round(float(getattr(res, "duracao_ms", 0.0) or 0.0), 1),
        "timed_out": bool(getattr(res, "timed_out", False)),
        "stdout": sanitizar_texto_operacional(stdout_txt)[:MAX_SAIDA_PREVIEW_CHARS],
        "stderr": sanitizar_texto_operacional(stderr_txt)[:MAX_SAIDA_PREVIEW_CHARS],
        "stdout_truncado": len(stdout_txt) > MAX_SAIDA_PREVIEW_CHARS,
        "stderr_truncado": len(stderr_txt) > MAX_SAIDA_PREVIEW_CHARS,
    }


def _serializar_slot_spore(slot: SlotSporeEstado) -> Dict[str, Any]:
    return {
        "slot_id": int(slot.slot_id),
        "estado": str(slot.estado),
        "tarefa_id": str(slot.tarefa_id or ""),
        "ferramenta": str(slot.ferramenta or ""),
        "alvo_recurso": str(slot.alvo_recurso or ""),
        "ultima_latencia_ms": round(float(slot.ultima_latencia_ms or 0.0), 1),
        "confianca_sprt": round(float(slot.confianca_sprt or 0.0), 3),
        "paranoia": round(float(slot.paranoia or 0.0), 3),
        "estado_hac": str(slot.estado_hac or "NORMAL"),
        "fase_viva": str(slot.fase_viva or "OCIOSO"),
        "casta": str(slot.casta or ""),
        "postura": str(slot.postura or "RED"),
        "energia": round(float(slot.energia), 2),
        "ultimo_resumo": str(slot.ultimo_resumo or "")[:120],
    }


class BridgeOperacionalWeb:
    """
    Orquestrador operacional HMAS ao vivo do Command Center (Onda 4).
    Conecta `MotherMindSoberana` + `ConselhoTenentes` + `MotorEvolutivoGenoma` +
    `ExecutorUnificadoSpore` + `OrquestradorColoniaViva` + `TelemetriaStream` ao SSE.
    """

    def __init__(
        self,
        *,
        mother: MotherMindSoberana,
        sse: Any,
        db_path: str,
        logs_dir: Optional[Path | str] = None,
        max_spores: Optional[int] = None,
        possui_mother: bool = False,
        habilitar_warmup: bool = True,
        descobrir_tools_no_boot: bool = True,
        possui_db_gateway: bool = False,
        timeout_deliberacao_s: float = 600.0,
    ) -> None:
        self._mother: MotherMindSoberana = mother
        self._sse = sse
        self._db_path = str(db_path)
        self._logs_dir = Path(logs_dir).resolve() if logs_dir is not None else None
        self._possui_mother = bool(possui_mother)
        self._possui_db_gateway = bool(possui_db_gateway)
        self._habilitar_warmup = bool(habilitar_warmup)
        self._descobrir_tools_no_boot = bool(descobrir_tools_no_boot)
        self._timeout_deliberacao_s: float = max(1.0, float(timeout_deliberacao_s))

        self._ops_lock = threading.RLock()
        self._parar = threading.Event()
        self._abort_turno_evt = threading.Event()
        self._encerrado = False
        self._iniciado = False
        self._processando = False

        self._aborto_em_desarme: bool = False
        self._aborto_iniciado_mono: float = 0.0
        self._aborto_desarmado_evt = threading.Event()
        self._aborto_desarmado_evt.set()

        self._telemetria = TelemetriaStream(mostrar_no_terminal=False, limite_historico=500)
        self._telemetria.configurar_modo_tui(True, limite_historico=500)
        self._telemetria.iniciar()
        self._mother.telemetria_stream = self._telemetria

        pe = getattr(self._mother, "policy_engine", None)
        if max_spores is not None and pe is not None and hasattr(pe, "atualizar_config_colonia"):
            pe.atualizar_config_colonia(max_spores=int(max_spores))

        self._logger_criado_aqui = False
        self._logger_operacional: Optional[LoggerOperacionalSessao] = None
        try:
            mod_princ = str(getattr(self._mother, "modelo_mothermind", "") or "")
            mod_ten = str(getattr(self._mother, "modelo_tenentes", "") or "")
            rotulo_mod = f"{mod_princ} + ten:{mod_ten}" if (mod_ten and mod_ten != mod_princ) else mod_princ
            self._logger_operacional = LoggerOperacionalSessao(
                modo="web_hmas",
                dir_logs=self._logs_dir,
                db_path=self._db_path,
                modelo_llm=rotulo_mod,
            )
            self._logger_criado_aqui = True
        except OSError as exc_log:
            logger.debug("[WEB-OPS] Logger operacional desativado por I/O: %s", exc_log)

        self._coordenador_ml: Optional[CoordenadorTriadeML] = None
        if getattr(self._mother, "ml_yuki", None) is not None:
            try:
                self._coordenador_ml = CoordenadorTriadeML(self._mother)
            except Exception as exc_cm:
                logger.debug("[WEB-OPS] CoordenadorTriadeML opcional ignorado: %s", exc_cm)

        self._colonia = OrquestradorColoniaViva(self._mother, telemetria=self._telemetria)
        self._colonia.iniciar()

        self._motor_genoma = MotorEvolutivoGenoma(memoria_coletiva=self._mother.memoria_coletiva)
        self._registro_executores = RegistroExecutoresSpore()
        self._executor_spore = ExecutorUnificadoSpore(
            registro=self._registro_executores,
            policy_engine=self._mother.policy_engine,
            motor_evolutivo=self._motor_genoma,
            memoria_coletiva=self._mother.memoria_coletiva,
        )

        self._fila_turnos: queue.Queue[Optional[Dict[str, Any]]] = queue.Queue(maxsize=32)
        self._postura_sessao: str = "RED"
        self._modo_web_padrao: str = "completa"
        self._turno_seq: int = 0
        self._turno_atual_id: Optional[int] = None
        self._turnos_fila_ids: Deque[int] = deque()
        self._turnos_recentes: Deque[Dict[str, Any]] = deque(maxlen=MAX_TURNOS_HISTORICO)
        self._turnos_por_id: Dict[int, Dict[str, Any]] = {}
        self._deliberacao_pendente: Optional[Dict[str, Any]] = None

        self._cards_react: Dict[str, Optional[Dict[str, Any]]] = {
            "thought": None,
            "action": None,
            "observation": None,
        }
        self._superficie_viva: Dict[str, Any] = {
            "alvo": "",
            "dossie_id": None,
            "portas_open": 0,
            "portas_filtered": 0,
            "banners": 0,
            "rotas_web": 0,
            "cves": 0,
            "alertas_429": 0,
            "alertas_403": 0,
            "grafo": None,
        }

        self._modelos = self._descobrir_modelos_ativos()
        self._warmup_estado: Dict[str, Any] = {
            "status": "pendente" if self._habilitar_warmup else "pronto",
            "fase": "inicializando" if self._habilitar_warmup else "pronto",
            "mensagem": (
                f"Preparando KV Cache HMAS ({self._modelos['principal'] or 'Ollama'})..."
                if self._habilitar_warmup
                else "MotherMind HMAS pronta para operar."
            ),
            "duracao_ms": 0,
            "modelo": self._modelos["principal"],
            "modelo_planejador": self._modelos["planejador"],
            "ts": _ts_agora(),
        }

        self._sparkline_tok_s: Deque[Dict[str, Any]] = deque(maxlen=MAX_SPARKLINE_PONTOS)
        self._ultima_chave_metrica_llm: str = ""
        self._ultimo_tok_s: float = 0.0
        self._ultimo_kv_hit_pct: float = 0.0
        self._ultima_telemetria_vista: Optional[Tuple[str, str, str]] = None
        self._ultimo_tick_mono: float = 0.0
        self._carregar_estado_inicial_passivo()

        self._thread_warmup: Optional[threading.Thread] = None
        self._thread_worker: Optional[threading.Thread] = None
        self._thread_bombeamento: Optional[threading.Thread] = None

    def _descobrir_modelos_ativos(self) -> Dict[str, str]:
        mod_p = str(getattr(self._mother, "modelo_mothermind", "") or "")
        mod_t = str(getattr(self._mother, "modelo_tenentes", "") or "")
        if not mod_p:
            ad = getattr(self._mother, "ollama_adapter", None)
            mod_p = str(getattr(ad, "modelo", "") or "")
        return {
            "principal": mod_p,
            "planejador": mod_t if (mod_t and mod_t != mod_p) else "",
        }

    def _obter_adaptadores_llm_unicos(self) -> List[Any]:
        vistos: set[int] = set()
        out: List[Any] = []
        candidatos = [getattr(self._mother, "ollama_adapter", None)]
        conselho = getattr(self._mother, "conselho", None)
        if conselho is not None:
            for attr in ("ollama_adapter", "yuki", "nythral", "murphy"):
                obj = getattr(conselho, attr, None)
                if obj is None:
                    continue
                ad = obj if attr == "ollama_adapter" else getattr(obj, "ollama_adapter", None)
                if ad is not None:
                    candidatos.append(ad)
        for ad in candidatos:
            if ad is not None and id(ad) not in vistos:
                vistos.add(id(ad))
                out.append(ad)
        return out

    def _carregar_estado_inicial_passivo(self) -> None:
        try:
            ov = obter_overview_ro(
                self._db_path,
                modo_somente_leitura=False,
                logs_dir=self._logs_dir,
            )
            for item in ov.get("llm_metricas_recentes", [])[-MAX_SPARKLINE_PONTOS:]:
                ts = str(item.get("timestamp") or "")
                tok_s = float(item.get("tok_s") or 0.0)
                if tok_s > 0.0:
                    self._sparkline_tok_s.append(
                        {
                            "label": ts[-8:] if len(ts) >= 8 else ts,
                            "y": round(tok_s, 2),
                            "modelo": str(item.get("modelo") or ""),
                            "kv_hit_pct": float(item.get("kv_hit_pct") or 0.0),
                        }
                    )
                    self._ultimo_tok_s = round(tok_s, 2)
                    self._ultimo_kv_hit_pct = float(item.get("kv_hit_pct") or 0.0)
            ult_d = ov.get("ultimo_dossie") or {}
            if ult_d.get("id") is not None:
                self._atualizar_superficie_de_dossie(int(ult_d["id"]))
        except Exception as exc:
            logger.debug("[WEB-OPS] Hidratação inicial passiva ignorada: %s", exc)

    def _atualizar_superficie_de_dossie(self, dossie_id: int) -> None:
        try:
            resp_dos = obter_dossie_completo_ro(self._db_path, str(dossie_id))
            dos = resp_dos.get("dossie") if isinstance(resp_dos.get("dossie"), dict) else resp_dos
            grafo = obter_grafo_dossie_ro(self._db_path, str(dossie_id), max_nos=48)
            sup_ext = dos.get("superficie_externa") or []
            abertas = sum(
                1 for ep in sup_ext if str(ep.get("estado_porta") or "open").lower() != "filtered"
            )
            filtradas = sum(
                1 for ep in sup_ext if str(ep.get("estado_porta") or "open").lower() == "filtered"
            )
            banners = sum(1 for ep in sup_ext if ep.get("versao") or ep.get("banner"))
            rotas = sum(len(ep.get("rotas_web_descobertas") or []) for ep in sup_ext)
            cves_lista = resp_dos.get("cves_offline")
            if cves_lista is None:
                cves_lista = grafo.get("cves_offline") or []
            al_429_dos = 0
            al_403_dos = 0
            for ep in sup_ext:
                sw = ep.get("superficie_web_resumo")
                if isinstance(sw, dict):
                    al_429_dos += int(sw.get("http_429_count") or 0)
                    al_403_dos += int(sw.get("http_403_count") or 0)
            alvo_dos = str(dos.get("alvo_canonico") or grafo.get("alvo_canonico") or "")
            with self._ops_lock:
                self._superficie_viva = {
                    "alvo": alvo_dos,
                    "dossie_id": int(dossie_id),
                    "portas_open": int(abertas),
                    "portas_filtered": int(filtradas),
                    "banners": int(banners),
                    "rotas_web": int(rotas),
                    "cves": len(cves_lista),
                    "alertas_429": max(al_429_dos, int(self._superficie_viva.get("alertas_429", 0))),
                    "alertas_403": max(al_403_dos, int(self._superficie_viva.get("alertas_403", 0))),
                    "grafo": grafo,
                }
        except Exception as exc:
            logger.debug("[WEB-OPS] Falha ao atualizar superfície do dossiê #%s: %s", dossie_id, exc)

    def iniciar(self) -> None:
        """Inicia o worker HMAS, o bombeamento SSE e o warmup assíncrono do KV Cache."""
        with self._ops_lock:
            if self._iniciado or self._encerrado:
                return
            self._iniciado = True

        self._thread_worker = threading.Thread(
            target=self._loop_worker_hmas,
            name="HivemindWebHMASWorker",
            daemon=True,
        )
        self._thread_worker.start()

        self._thread_bombeamento = threading.Thread(
            target=self._loop_bombeamento,
            name="HivemindWebOpsPump",
            daemon=True,
        )
        self._thread_bombeamento.start()

        if self._habilitar_warmup:
            self._thread_warmup = threading.Thread(
                target=self._worker_warmup_kv,
                name="HivemindWebWarmup",
                daemon=True,
            )
            self._thread_warmup.start()

    def _publicar_warmup(self, status: str, fase: str, mensagem: str, duracao_ms: int = 0) -> None:
        with self._ops_lock:
            self._warmup_estado = {
                "status": str(status),
                "fase": str(fase),
                "mensagem": str(mensagem),
                "duracao_ms": int(duracao_ms),
                "modelo": self._modelos["principal"],
                "modelo_planejador": self._modelos["planejador"],
                "ts": _ts_agora(),
            }
            payload = dict(self._warmup_estado)
        self._sse.publicar("warmup_status", payload)
        self._publicar_telemetry_tick_agora()

    def _worker_warmup_kv(self) -> None:
        t0 = time.perf_counter()
        if self._parar.is_set():
            return
        harness = getattr(self._mother, "terminal_harness", None)
        if self._descobrir_tools_no_boot and harness is not None:
            try:
                if not harness.listar_ferramentas():
                    self._publicar_warmup(
                        "aquecendo",
                        "descobrindo_tools",
                        "Descobrindo ferramentas CLI no $PATH...",
                    )
                    harness.autodescobrir_ferramentas_path(aprender_help=True, timeout_help_s=1.5)
            except Exception as exc_h:
                logger.debug("[WEB-WARMUP] Autodescoberta de ferramentas ignorada: %s", exc_h)

        if self._parar.is_set():
            return

        prefill_msgs = [{"role": "system", "content": _SYSTEM_PROMPT_ARBITRAGEM_MOTHERMIND}]
        adaptadores = [
            ad for ad in self._obter_adaptadores_llm_unicos() if hasattr(ad, "aquecer_modelo_async")
        ]
        if not adaptadores:
            dur = int((time.perf_counter() - t0) * 1000)
            self._publicar_warmup("pronto", "pronto", "MotherMind HMAS ativa.", duracao_ms=dur)
            return

        modelos_nomes = ", ".join(str(getattr(a, "modelo", "") or "ollama") for a in adaptadores)
        self._publicar_warmup(
            "aquecendo",
            "kv_cache",
            f"Aquecendo KV Cache HMAS ({modelos_nomes})...",
            duracao_ms=int((time.perf_counter() - t0) * 1000),
        )

        pendentes_lock = threading.Lock()
        resultados: List[Tuple[bool, str]] = []
        concluido_evt = threading.Event()
        total_esperados = len(adaptadores)

        def _on_done(ok: bool, msg: str) -> None:
            with pendentes_lock:
                resultados.append((bool(ok), str(msg or "")))
                if len(resultados) >= total_esperados:
                    concluido_evt.set()

        for ad in adaptadores:
            try:
                ad.aquecer_modelo_async(prefill_messages=prefill_msgs, callback_conclusao=_on_done)
            except Exception as exc_w:
                _on_done(False, str(exc_w))

        concluido_evt.wait(timeout=45.0)
        if self._parar.is_set():
            return

        dur_ms = int((time.perf_counter() - t0) * 1000)
        with pendentes_lock:
            ok_all = bool(resultados) and all(ok for ok, _ in resultados)
            det = "; ".join(msg for _, msg in resultados if msg)[:180]
        if ok_all:
            self._publicar_warmup(
                "pronto",
                "pronto",
                f"KV Cache HMAS pronto ({modelos_nomes}, {dur_ms}ms).",
                duracao_ms=dur_ms,
            )
        else:
            self._publicar_warmup(
                "aviso",
                "degradado",
                f"Warmup parcial/offline ({det or 'timeout'}). Operação liberada.",
                duracao_ms=dur_ms,
            )

    def _limpar_aborto_adaptadores_llm(self) -> None:
        for ad in self._obter_adaptadores_llm_unicos():
            if hasattr(ad, "limpar_aborto_inferencia"):
                ad.limpar_aborto_inferencia()
            elif hasattr(ad, "limpar_aborto"):
                ad.limpar_aborto()

    def _abortar_adaptadores_llm(self) -> int:
        desbloqueados = 0
        for ad in self._obter_adaptadores_llm_unicos():
            if hasattr(ad, "solicitar_aborto_inferencia"):
                desbloqueados += int(ad.solicitar_aborto_inferencia() or 0)
            elif hasattr(ad, "solicitar_aborto"):
                desbloqueados += int(ad.solicitar_aborto(contar_cb=False) or 0)
        return desbloqueados

    def _limpar_todas_flags_aborto_locked(self) -> None:
        self._abort_turno_evt.clear()
        self._limpar_aborto_adaptadores_llm()
        harness = getattr(self._mother, "terminal_harness", None)
        if harness is not None and hasattr(harness, "limpar_sinal_aborto"):
            try:
                harness.limpar_sinal_aborto()
            except Exception as exc_ha:
                logger.debug("[WEB-OPS] Limpeza de sinal de aborto no harness ignorada: %s", exc_ha)
        for _ in range(16):
            if self._telemetria.aguardar_sinal_operador(timeout_ms=0) is None:
                break

    def _concluir_desarme_aborto_locked(self) -> None:
        self._limpar_todas_flags_aborto_locked()
        self._aborto_em_desarme = False
        self._aborto_desarmado_evt.set()

    def _descartar_fila_pendente_locked(self) -> Tuple[int, List[Tuple[str, Dict[str, Any]]]]:
        descartados = 0
        eventos: List[Tuple[str, Dict[str, Any]]] = []
        while True:
            try:
                item = self._fila_turnos.get_nowait()
                if item is not None:
                    descartados += 1
            except queue.Empty:
                break
        ts = _ts_agora()
        while self._turnos_fila_ids:
            tid_q = self._turnos_fila_ids.popleft()
            rec_q = self._turnos_por_id.get(tid_q)
            if rec_q is not None:
                rec_q["status"] = "abortado"
                rec_q["abortado"] = True
                rec_q["modo_motor"] = "ABORTADO_OPERADOR"
                rec_q["resumo_texto"] = "Turno cancelado na fila por aborto cooperativo do operador."
                rec_q["concluido_em"] = ts
            eventos.append(
                (
                    "react_final",
                    {
                        "turno_id": tid_q,
                        "rota": "HMAS_ABORT",
                        "modo_motor": "ABORTADO_OPERADOR",
                        "executado_autonomamente": False,
                        "requer_escolha_operador": False,
                        "resumo_texto": "Turno cancelado na fila por aborto cooperativo do operador.",
                        "linhas_detalhe": [],
                        "dossie_id": None,
                        "alvo": "",
                        "postura": self._postura_sessao,
                        "resultado_execucao": None,
                        "pre_testes": None,
                        "deliberacao_pendente": None,
                        "abortado": True,
                        "ts": ts,
                    },
                )
            )
        return descartados, eventos

    def _registrar_metrica_llm_live(self) -> None:
        for ad in self._obter_adaptadores_llm_unicos():
            met = getattr(ad, "ultima_metrica_inferencia", None) or getattr(ad, "ultima_metrica_llm", None)
            if not isinstance(met, dict) or not met:
                continue
            ts_raw = str(met.get("timestamp") or "")
            tok_s = float(met.get("tok_s") or 0.0)
            p_tok = int(met.get("prompt_tok") or 0)
            c_tok = int(met.get("cached_tok") or 0)
            chave = f"{ts_raw}|{met.get('modelo')}|{tok_s:.2f}|{p_tok}|{c_tok}"
            if chave == self._ultima_chave_metrica_llm:
                continue
            self._ultima_chave_metrica_llm = chave
            kv_pct = round((100.0 * c_tok / float(p_tok)), 1) if p_tok > 0 else 0.0
            with self._ops_lock:
                self._ultimo_tok_s = round(tok_s, 2)
                self._ultimo_kv_hit_pct = kv_pct
                if tok_s > 0.0:
                    self._sparkline_tok_s.append(
                        {
                            "label": ts_raw[-8:] if len(ts_raw) >= 8 else ts_raw,
                            "y": round(tok_s, 2),
                            "modelo": str(met.get("modelo") or ""),
                            "kv_hit_pct": kv_pct,
                        }
                    )

    def _loop_worker_hmas(self) -> None:
        while not self._parar.is_set():
            try:
                item = self._fila_turnos.get(timeout=0.1)
            except queue.Empty:
                continue
            if item is None:
                break
            tid = int(item["turno_id"])
            texto = str(item["texto"])
            postura = str(item["postura"])
            with self._ops_lock:
                if self._turnos_fila_ids and self._turnos_fila_ids[0] == tid:
                    self._turnos_fila_ids.popleft()
                self._turno_atual_id = tid
                self._processando = True
                rec = self._turnos_por_id.get(tid)
                if rec is not None:
                    rec["status"] = "executando"
            try:
                self._executar_turno_hmas(tid, texto, postura)
            except Exception as exc_w:
                logger.exception("[WEB-HMAS] Erro no turno #%s: %s", tid, exc_w)
                self._finalizar_turno_erro(tid, f"{type(exc_w).__name__}: {exc_w}")
            finally:
                with self._ops_lock:
                    self._processando = False
                    self._turno_atual_id = None
                    if self._aborto_em_desarme:
                        self._concluir_desarme_aborto_locked()
                self._publicar_telemetry_tick_agora()

    def _finalizar_turno_erro(self, tid: int, msg: str, *, abortado: bool = False) -> None:
        ts = _ts_agora()
        modo = "ABORTADO_OPERADOR" if abortado else "ERRO_HMAS"
        payload = {
            "turno_id": tid,
            "rota": "HMAS",
            "modo_motor": modo,
            "executado_autonomamente": False,
            "requer_escolha_operador": False,
            "resumo_texto": sanitizar_texto_operacional(msg)[:500],
            "linhas_detalhe": [],
            "dossie_id": None,
            "alvo": str(self._superficie_viva.get("alvo") or ""),
            "postura": self._postura_sessao,
            "resultado_execucao": None,
            "pre_testes": None,
            "deliberacao_pendente": None,
            "abortado": abortado,
            "ts": ts,
        }
        with self._ops_lock:
            rec = self._turnos_por_id.get(tid)
            if rec is not None:
                rec["status"] = "abortado" if abortado else "concluido"
                rec["modo_motor"] = modo
                rec["resumo_texto"] = payload["resumo_texto"]
                rec["abortado"] = abortado
                rec["concluido_em"] = ts
        self._sse.publicar("react_final", payload)

    def _executar_turno_hmas(self, tid: int, texto: str, postura: str) -> None:
        ts = _ts_agora()
        cmd_low = texto.strip().lower()

        # 1) Comando rápido local `/status` (zero chamada LLM — resposta instantânea)
        if cmd_low in ("/status", "status"):
            hmas_st = obter_status_hmas_ro(self._db_path)
            cont = hmas_st.get("contagens_coala") or {}
            resumo = (
                f"[HMAS-STATUS] MotherMind={self._modelos['principal']} | "
                f"CoALA(sem={cont.get('memoria_semantica', 0)}, ep={cont.get('memoria_episodica', 0)}, "
                f"skills={cont.get('memoria_skills_voyager', 0)}, estig={cont.get('estigmergia_sinais', 0)}, "
                f"genoma={cont.get('genoma_linhagens', 0)}) | postura={postura}"
            )
            with self._ops_lock:
                rec = self._turnos_por_id.get(tid)
                if rec is not None:
                    rec["status"] = "concluido"
                    rec["modo_motor"] = "STATUS_LOCAL"
                    rec["resumo_texto"] = resumo
                    rec["concluido_em"] = ts
            self._sse.publicar(
                "react_final",
                {
                    "turno_id": tid,
                    "rota": "HMAS_STATUS",
                    "modo_motor": "STATUS_LOCAL",
                    "executado_autonomamente": True,
                    "requer_escolha_operador": False,
                    "resumo_texto": resumo,
                    "linhas_detalhe": [],
                    "dossie_id": None,
                    "alvo": "",
                    "postura": postura,
                    "resultado_execucao": None,
                    "pre_testes": None,
                    "deliberacao_pendente": None,
                    "abortado": False,
                    "hmas_status": hmas_st,
                    "ts": ts,
                },
            )
            return

        # 2) Cancelamento de deliberação pendente
        if cmd_low in ("cancelar", "/cancelar"):
            with self._ops_lock:
                self._deliberacao_pendente = None
            self._finalizar_turno_erro(tid, "Deliberação pendente cancelada pelo operador.", abortado=False)
            return

        if self._abort_turno_evt.is_set() or self._parar.is_set():
            self._finalizar_turno_erro(tid, "Operação interrompida pelo operador.", abortado=True)
            return

        alvo_det, portas_det = _extrair_alvo_e_portas_texto(texto)
        self._telemetria.emitir(
            NivelTelemetria.MOTHER,
            f"[HMAS-T{tid}] MotherMind iniciando deliberação (postura={postura}, alvo={alvo_det or '-'})",
            {"turno_id": tid, "alvo": alvo_det, "portas": list(portas_det)},
        )

        # 3) Ciclo Cognitivo Nível 0 -> Nível 1 (Percepção -> CRAG -> Conselho -> Arbitragem)
        dl_turno = DeadlineContext.criar(
            self._timeout_deliberacao_s,
            cancel_event=self._abort_turno_evt,
            origem=f"web_ops_turno:{tid}",
        )
        try:
            dec: DecisaoMotherMind = self._mother.deliberar_objetivo(
                texto,
                alvo=alvo_det,
                portas=portas_det,
                postura=postura,
                permitir_estudo_crag=True,
                destilar_estudo_llm=False,
                timeout_total_s=self._timeout_deliberacao_s,
                deadline=dl_turno,
            )
        except Exception as exc_d:
            if self._abort_turno_evt.is_set():
                self._finalizar_turno_erro(tid, "Deliberação interrompida cooperativamente pelo operador.", abortado=True)
                return
            motivo_err = f"{type(exc_d).__name__}: {exc_d}"
            if self._logger_operacional is not None:
                try:
                    self._logger_operacional.registrar_veto_ou_erro(
                        "ERRO_HMAS",
                        "mothermind_deliberacao",
                        motivo_err,
                        {
                            "turno_id": tid,
                            "alvo": alvo_det,
                            "portas": list(portas_det),
                            "postura": postura,
                            "timeout_deliberacao_s": self._timeout_deliberacao_s,
                            "ordem_resumo": sanitizar_texto_operacional(texto)[:240],
                        },
                    )
                except Exception as exc_log:
                    logger.debug("[WEB-HMAS] Falha ao gravar ERRO_HMAS no LoggerOperacional: %s", exc_log)
            self._finalizar_turno_erro(tid, f"Falha na deliberação HMAS: {exc_d}", abortado=False)
            return

        if self._abort_turno_evt.is_set() or self._parar.is_set():
            self._finalizar_turno_erro(tid, "Turno interrompido após deliberação pelo operador.", abortado=True)
            return

        crag_est = str((dec.avaliacao_crag or {}).get("estado") or "?")
        tatica_yuki = ""
        if dec.conselho.parecer_yuki and dec.conselho.parecer_yuki.hipoteses_priorizadas:
            h0 = dec.conselho.parecer_yuki.hipoteses_priorizadas[0]
            tatica_yuki = str(h0.get("tatica") or h0.get("id") or "")

        thought_payload = {
            "turno_id": tid,
            "passo": 1,
            "k_max": max(1, len(dec.acoes_aprovadas) or 1),
            "tatica_yuki": tatica_yuki or f"CRAG:{crag_est}",
            "justificativa": sanitizar_texto_operacional(dec.racional)[:420],
            "modo_passo": dec.conselho.modo_deliberacao,
            "ferramenta": (str(dec.acoes_aprovadas[0].get("ferramenta") or "") if dec.acoes_aprovadas else ""),
            "alvo": alvo_det,
            "tokens_stream": int(dec.tokens_totais),
            "elapsed_s": round(float(dec.latencia_total_ms) / 1000.0, 2),
            "texto": f"[{dec.decisao} | CRAG={crag_est}] {sanitizar_texto_operacional(dec.racional)[:240]}",
            "ts": _ts_agora(),
        }
        with self._ops_lock:
            self._cards_react["thought"] = thought_payload
            rec = self._turnos_por_id.get(tid)
            if rec is not None:
                rec["passos"].append({"fase": "THOUGHT", **thought_payload})
        self._sse.publicar("react_thought", thought_payload)

        # 4) Escalação / Retenção para Operador Humano
        if dec.decisao == "ESCALAR_OPERADOR" or dec.requer_escalacao_envelope:
            delib = {
                "deliberacao_id": f"hmas-delib-{tid}",
                "entrada_original": texto,
                "intencao_alvo": alvo_det,
                "ferramenta": (str(dec.acoes_aprovadas[0].get("ferramenta") or "") if dec.acoes_aprovadas else ""),
                "argv_proposto": list(dec.acoes_aprovadas[0].get("argumentos") or ()) if dec.acoes_aprovadas else [],
                "justificativa_retencao": dec.justificativa_escalacao or dec.racional,
                "pre_testes": None,
                "opcoes": [
                    {"indice": 1, "rotulo": "Aprovar via missão (main.py missao)", "recomendada": True, "tipo_acao": "missao"},
                    {"indice": 2, "rotulo": "Cancelar operação", "recomendada": False, "tipo_acao": "cancelar"},
                ],
            }
            with self._ops_lock:
                self._deliberacao_pendente = delib
            self._sse.publicar(
                "react_deliberation",
                {"turno_id": tid, **delib, "resumo_texto": dec.racional, "ts": _ts_agora()},
            )
            self._publicar_final_hmas(
                tid=tid,
                dec=dec,
                alvo=alvo_det,
                postura=postura,
                executado=False,
                requer_escolha=True,
                deliberacao=delib,
                linhas_detalhe=[f"[ESCALACAO] {dec.justificativa_escalacao or dec.racional}"],
                resultado_exec=None,
            )
            return

        # 5) Execução em Campo (Nível 2 — ExecutorUnificadoSpore + MotorEvolutivoGenoma + PolicyEngine)
        linhas_det: List[str] = []
        res_exec_ultimo: Optional[Dict[str, Any]] = None
        if dec.decisao == "EXECUTAR" and dec.acoes_aprovadas:
            tarefas_sp = construir_tarefas_de_decisao_mothermind(
                dec,
                objetivo_id=f"WEB-T{tid}",
                alvo_padrao=alvo_det or "local",
                porta_padrao=(portas_det[0] if portas_det else None),
            )
            k_tot = len(tarefas_sp)
            for idx, (acao, tarefa_sp) in enumerate(zip(dec.acoes_aprovadas, tarefas_sp), start=1):
                if self._abort_turno_evt.is_set() or self._parar.is_set():
                    self._finalizar_turno_erro(tid, "Execução interrompida pelo operador.", abortado=True)
                    return
                ferr = str(acao.get("ferramenta") or tarefa_sp.ferramenta_ou_modo or "").strip()
                args_ac = [str(a) for a in (acao.get("argumentos") or ())]
                alvo_ac = str(tarefa_sp.alvo_recurso or alvo_det or "local").strip()
                porta_ac = tarefa_sp.porta

                act_payload = {
                    "turno_id": tid,
                    "passo": idx,
                    "k_max": k_tot,
                    "ferramenta": ferr,
                    "argv": [ferr, *args_ac],
                    "alvo": alvo_ac,
                    "porta": porta_ac,
                    "tatica_yuki": tatica_yuki,
                    "timeout_s": 45.0,
                    "murphy_opsec": {
                        "perfil": str(acao.get("perfil_opsec") or "NORMAL"),
                        "delay_s": float(acao.get("delay_s") or 0.0),
                    },
                    "pre_testes": None,
                    "texto": f"Executando {ferr} {' '.join(args_ac[:6])} -> {alvo_ac}",
                    "ts": _ts_agora(),
                }
                with self._ops_lock:
                    self._cards_react["action"] = act_payload
                    if alvo_ac:
                        self._superficie_viva["alvo"] = alvo_ac
                    rec = self._turnos_por_id.get(tid)
                    if rec is not None:
                        rec["passos"].append({"fase": "ACTION", **act_payload})
                self._sse.publicar("react_action", act_payload)

                nicho = inferir_nicho_operacional(
                    ferramenta=ferr,
                    porta=porta_ac,
                )
                genoma_sp = self._motor_genoma.forjar_ou_selecionar_para_campo(
                    dominio_nicho=nicho,
                    ferramenta_primaria=ferr,
                    ferramentas_candidatas=(ferr,),
                    perfil_opsec=str(acao.get("perfil_opsec") or "NORMAL"),
                    delay_s=float(acao.get("delay_s") or 0.0),
                )
                env_web = EnvelopeMandatoMissao(
                    alvos_autorizados=(alvo_ac,) if alvo_ac else (),
                    portas_autorizadas=(int(porta_ac),) if porta_ac is not None else (),
                    permitir_alvo_sem_porta=(porta_ac is None),
                    castas_autorizadas=(tarefa_sp.casta_spore.value,),
                )
                res_unif = self._executor_spore.executar(
                    tarefa=tarefa_sp,
                    genoma=genoma_sp,
                    postura=postura,
                    envelope_mandato=env_web,
                    contexto_up={},
                    harness=self._mother.terminal_harness,
                    stop_event=self._abort_turno_evt,
                    prazo_global=time.monotonic() + 45.0,
                    delay_ciclo_s=float(acao.get("delay_s") or 0.0),
                    memoria_negativa=(),
                    paranoia_atual=0.0,
                    dna_spore=f"web-{tid}-{idx}",
                    evoluir_genoma=True,
                )
                rt_raw = res_unif.resultado_tarefa
                rt_d = sanitizar_estrutura_operacional(
                    dict(rt_raw) if isinstance(rt_raw, Mapping) else {"status_execucao": "CONCLUIDA"}
                )
                stdout_prev = str(rt_d.get("stdout_red") or "")[:MAX_SAIDA_PREVIEW_CHARS]
                stderr_prev = str(rt_d.get("stderr_red") or rt_d.get("motivo_politica") or "")[:MAX_SAIDA_PREVIEW_CHARS]
                rc_val = rt_d.get("rc")
                res_exec_ultimo = {
                    "comando": [str(a) for a in (res_unif.argv_efetivo or (ferr, *args_ac))],
                    "binario": ferr,
                    "returncode": int(rc_val) if rc_val is not None else -1,
                    "causa": str(rt_d.get("status_execucao") or rt_d.get("causa") or ""),
                    "duracao_ms": round(float(rt_d.get("duracao_ms") or 0.0), 1),
                    "timed_out": str(rt_d.get("status_execucao") or "") == "TIMEOUT",
                    "stdout": stdout_prev,
                    "stderr": stderr_prev,
                    "stdout_truncado": False,
                    "stderr_truncado": False,
                }
                lin_id = str(getattr(res_unif.genoma_usado, "linhagem_id", "") or "")
                obs_payload = {
                    "turno_id": tid,
                    "passo": idx,
                    "k_max": k_tot,
                    "ferramenta": ferr,
                    "alvo": alvo_ac,
                    "rc": res_exec_ultimo["returncode"],
                    "causa": res_exec_ultimo["causa"],
                    "duracao_ms": res_exec_ultimo["duracao_ms"],
                    "novas_portas_open": 0,
                    "novas_portas_filtered": 0,
                    "novos_banners": 0,
                    "stdout_preview": stdout_prev[:600],
                    "stderr_preview": stderr_prev[:400],
                    "resultado_execucao": res_exec_ultimo,
                    "linhagem_id": lin_id,
                    "texto": f"{ferr} -> {res_exec_ultimo['causa']} (rc={res_exec_ultimo['returncode']})",
                    "ts": _ts_agora(),
                }
                with self._ops_lock:
                    self._cards_react["observation"] = obs_payload
                    rec = self._turnos_por_id.get(tid)
                    if rec is not None:
                        rec["passos"].append({"fase": "OBSERVATION", **obs_payload})
                self._sse.publicar("react_observation", obs_payload)
                linhas_det.append(
                    f"[{idx}/{k_tot}] {ferr}@{alvo_ac or 'local'} -> status={res_exec_ultimo['causa']} "
                    f"linhagem={lin_id or '-'}"
                )

                try:
                    ok_sp = bool(rt_d.get("ok_cli", False))
                    self._mother.registrar_reflexion_e_portao_voyager(
                        origem_ref=f"web_turno:{tid}:{idx}",
                        classe_alvo=nicho,
                        contexto_situacao=f"Web Ops HMAS: {texto[:160]}",
                        acao_sucesso=(f"{ferr} {' '.join(args_ac)}" if ok_sp else ""),
                        acao_falha=("" if ok_sp else f"{ferr} {' '.join(args_ac)} -> {stderr_prev[:140]}"),
                        ferramentas=(ferr,),
                        evidencias=(stdout_prev[:200],) if stdout_prev else (),
                    )
                except Exception as exc_rf:
                    logger.debug("[WEB-HMAS] Reflexion pós-execução ignorada: %s", exc_rf)

        self._publicar_final_hmas(
            tid=tid,
            dec=dec,
            alvo=alvo_det,
            postura=postura,
            executado=(dec.decisao == "EXECUTAR" and bool(dec.acoes_aprovadas)),
            requer_escolha=False,
            deliberacao=None,
            linhas_detalhe=linhas_det,
            resultado_exec=res_exec_ultimo,
        )

    def _publicar_final_hmas(
        self,
        *,
        tid: int,
        dec: DecisaoMotherMind,
        alvo: str,
        postura: str,
        executado: bool,
        requer_escolha: bool,
        deliberacao: Optional[Dict[str, Any]],
        linhas_detalhe: List[str],
        resultado_exec: Optional[Dict[str, Any]],
    ) -> None:
        ts = _ts_agora()
        resumo = f"[MotherMind HMAS -> {dec.decisao}] {sanitizar_texto_operacional(dec.racional)}"
        payload = {
            "turno_id": tid,
            "rota": "HMAS_CONSELHO",
            "modo_motor": f"HMAS_{dec.decisao}",
            "executado_autonomamente": bool(executado),
            "requer_escolha_operador": bool(requer_escolha),
            "resumo_texto": resumo,
            "linhas_detalhe": linhas_detalhe[:120],
            "dossie_id": None,
            "alvo": alvo,
            "postura": postura,
            "resultado_execucao": resultado_exec,
            "pre_testes": None,
            "deliberacao_pendente": deliberacao,
            "abortado": False,
            "decisao_hmas": dec.to_dict(),
            "ts": ts,
        }
        with self._ops_lock:
            rec = self._turnos_por_id.get(tid)
            if rec is not None:
                rec["status"] = "aguardando_escolha" if requer_escolha else "concluido"
                rec["modo_motor"] = payload["modo_motor"]
                rec["resumo_texto"] = resumo
                rec["linhas_detalhe"] = payload["linhas_detalhe"]
                rec["resultado_execucao"] = resultado_exec
                rec["deliberacao_pendente"] = deliberacao
                rec["abortado"] = False
                rec["concluido_em"] = ts
        self._sse.publicar("react_final", payload)

    def _coletar_eventos_telemetria_recentes(self, limite: int = 30) -> List[Dict[str, Any]]:
        brutos: List[EventoTelemetria] = self._telemetria.obter_ultimos_eventos(limite=limite)
        return [
            {
                "timestamp": str(ev.timestamp),
                "nivel": str(getattr(ev.nivel, "value", ev.nivel)),
                "mensagem": str(ev.mensagem)[:280],
            }
            for ev in brutos
        ]

    def _construir_telemetry_tick(self) -> Dict[str, Any]:
        self._registrar_metrica_llm_live()
        tel_col: TelemetriaColonia = self._colonia.obter_telemetria()
        paranoia_val = float(tel_col.paranoia_colonia)
        conf_val = float(tel_col.confianca_media_sprt)
        hac_ativo = bool(tel_col.modo_contingencia_hac)
        estado_hac = "HAC" if hac_ativo else ("CAUTELA" if paranoia_val >= 0.40 else "NORMAL")

        pol_ativas = 0
        pe = getattr(self._mother, "policy_engine", None)
        if pe is not None and hasattr(pe, "listar_regras"):
            try:
                pol_ativas = sum(1 for r in pe.listar_regras() if bool(getattr(r, "ativa", False)))
            except Exception as exc_pe:
                logger.debug("[WEB-OPS] Contagem de políticas ativas ignorada: %s", exc_pe)

        with self._ops_lock:
            delib = dict(self._deliberacao_pendente) if self._deliberacao_pendente else None
            warmup_cp = dict(self._warmup_estado)
            sup_cp = {k: v for k, v in self._superficie_viva.items() if k != "grafo"}
            spark_cp = list(self._sparkline_tok_s)
            aborto_des = bool(self._aborto_em_desarme)
            modo_web_cp = self._modo_web_padrao
            ultimo_tok_s = self._ultimo_tok_s
            ultimo_kv_pct = self._ultimo_kv_hit_pct
            proc_now = bool(self._processando)
            postura_now = self._postura_sessao

        return {
            "ativo": True,
            "arquitetura": "HMAS",
            "processando": proc_now,
            "aborto_em_desarme": aborto_des,
            "postura": postura_now,
            "modo_web": modo_web_cp,
            "warmup": warmup_cp,
            "modelos": {
                "principal": self._modelos["principal"],
                "planejador": self._modelos["planejador"],
                "tok_s_ultimo": ultimo_tok_s,
                "kv_hit_pct_ultimo": ultimo_kv_pct,
            },
            "escudo_rta": {
                "paranoia": round(max(0.0, min(1.0, paranoia_val)), 4),
                "divergencia_js": 0.0,
                "confianca_sprt": round(max(0.0, min(1.0, conf_val)), 4),
                "estado_hac": estado_hac,
                "modo_contingencia_hac": hac_ativo,
                "chave_recurso": "",
                "politicas_ativas": pol_ativas,
            },
            "colonia": {
                "ativo": bool(tel_col.ativo),
                "pausado": bool(tel_col.pausado),
                "max_spores": int(tel_col.max_spores),
                "workers_ativos": int(tel_col.workers_ativos),
                "spores_executando": int(tel_col.spores_executando),
                "spores_dormindo": int(tel_col.spores_dormindo),
                "spores_pausados": int(tel_col.spores_pausados),
                "fila_pendente": int(tel_col.fila_pendente),
                "capacidade_fila": int(tel_col.capacidade_fila),
                "concluidas": int(tel_col.concluidas),
                "falhas": int(tel_col.falhas),
                "latencia_media_ms": round(float(tel_col.latencia_media_ms), 1),
                "circuit_breakers_abertos": list(tel_col.circuit_breakers_abertos),
                "slots": [_serializar_slot_spore(s) for s in tel_col.slots_spores],
            },
            "deliberacao_pendente": delib,
            "eventos_stream": self._coletar_eventos_telemetria_recentes(limite=30),
            "superficie_viva": sup_cp,
            "sparkline_tok_s": spark_cp,
            "ts": _ts_agora(),
        }

    def _publicar_telemetry_tick_agora(self) -> None:
        if self._parar.is_set() or self._sse.encerrado:
            return
        try:
            tick = self._construir_telemetry_tick()
            self._ultimo_tick_mono = time.monotonic()
            self._sse.publicar("telemetry_tick", tick)
        except Exception as exc:
            logger.debug("[WEB-OPS] Falha não-fatal ao publicar telemetry_tick: %s", exc)

    def _loop_bombeamento(self) -> None:
        while not self._parar.is_set():
            try:
                forcar_tick = False
                reacionar_aborto = False
                with self._ops_lock:
                    if self._aborto_em_desarme:
                        if not self._processando:
                            self._concluir_desarme_aborto_locked()
                            forcar_tick = True
                        elif (time.monotonic() - self._aborto_iniciado_mono) >= 6.0:
                            self._aborto_iniciado_mono = time.monotonic()
                            reacionar_aborto = True

                if reacionar_aborto:
                    harness = getattr(self._mother, "terminal_harness", None)
                    if harness is not None and hasattr(harness, "abortar_execucoes_ativas"):
                        try:
                            harness.abortar_execucoes_ativas()
                        except Exception as exc_ha:
                            logger.debug("[WEB-OPS] Reacionamento de aborto no harness ignorado: %s", exc_ha)
                    self._abortar_adaptadores_llm()

                agora = time.monotonic()
                ultimos = self._telemetria.obter_ultimos_eventos(limite=1)
                chave_tel = (
                    (ultimos[0].timestamp, ultimos[0].nivel.value, ultimos[0].mensagem)
                    if ultimos
                    else None
                )
                if chave_tel != self._ultima_telemetria_vista:
                    self._ultima_telemetria_vista = chave_tel
                    if (agora - self._ultimo_tick_mono) >= 0.35:
                        forcar_tick = True

                if forcar_tick or (agora - self._ultimo_tick_mono) >= 1.0:
                    self._publicar_telemetry_tick_agora()
            except Exception as exc_loop:
                logger.exception("[WEB-OPS] Erro recuperável no loop de bombeamento SSE: %s", exc_loop)

            self._parar.wait(timeout=0.06)

    def obter_warmup_estado(self) -> Dict[str, Any]:
        with self._ops_lock:
            return dict(self._warmup_estado)

    def obter_modelos_llm(self) -> Dict[str, str]:
        return dict(self._modelos)

    def obter_resumo_overview(self) -> Dict[str, Any]:
        tick = self._construir_telemetry_tick()
        return {
            "ops_ativo": True,
            "arquitetura": "HMAS",
            "processando": tick["processando"],
            "aborto_em_desarme": tick["aborto_em_desarme"],
            "postura": tick["postura"],
            "warmup": tick["warmup"],
            "modelos": tick["modelos"],
            "colonia_resumo": {
                "pausado": tick["colonia"]["pausado"],
                "max_spores": tick["colonia"]["max_spores"],
                "spores_executando": tick["colonia"]["spores_executando"],
            },
            "escudo_rta": tick["escudo_rta"],
        }

    def obter_tick_inicial_sse(self) -> Dict[str, Any]:
        return self._construir_telemetry_tick()

    def obter_estado_completo(self) -> Dict[str, Any]:
        tick = self._construir_telemetry_tick()
        with self._ops_lock:
            cards_cp = {k: (dict(v) if isinstance(v, dict) else None) for k, v in self._cards_react.items()}
            turnos_cp = [dict(t) for t in self._turnos_recentes]
            sup_cp = dict(self._superficie_viva)
        return {
            "ok": True,
            "ops_ativo": True,
            "arquitetura": "HMAS",
            "modo_somente_leitura": False,
            "telemetria": tick,
            "cards_react": cards_cp,
            "turnos": turnos_cp,
            "superficie_viva": sup_cp,
            "hmas": obter_status_hmas_ro(self._db_path),
        }

    def submeter_prompt(
        self,
        texto: str,
        *,
        postura: Optional[str] = None,
        modo_web: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Submete ordem do operador ao ciclo HMAS da `MotherMindSoberana`."""
        bruto = str(texto or "").strip()
        if not bruto:
            raise ValueError("Informe uma ordem operacional não vazia.")
        if len(bruto) > MAX_PROMPT_CHARS:
            raise ValueError(f"Ordem excede o limite de {MAX_PROMPT_CHARS} caracteres.")

        postura_norm: Optional[str] = None
        if postura is not None and str(postura).strip():
            p_up = str(postura).strip().upper()
            if p_up not in ("RED", "BLUE"):
                raise ValueError(f"Postura inválida: {postura!r} (esperado RED ou BLUE).")
            postura_norm = p_up

        modo_web_norm: Optional[str] = None
        if modo_web is not None and str(modo_web).strip():
            m_low = str(modo_web).strip().lower()
            if m_low not in ("completa", "rapida", "sem_web"):
                raise ValueError(f"modo_web inválido: {modo_web!r}.")
            modo_web_norm = m_low

        with self._ops_lock:
            if self._encerrado:
                raise ErroConflitoOperacionalWeb("Bridge operacional encerrado.", codigo="BRIDGE_CLOSED")
            if self._aborto_em_desarme:
                if not self._processando:
                    self._concluir_desarme_aborto_locked()
                else:
                    raise ErroConflitoOperacionalWeb(
                        "Aborto cooperativo anterior ainda está desarmando o turno em andamento. Aguarde instantes.",
                        codigo="ABORT_IN_PROGRESS",
                    )

            self._limpar_todas_flags_aborto_locked()
            if postura_norm is not None:
                self._postura_sessao = postura_norm
            if modo_web_norm is not None:
                self._modo_web_padrao = modo_web_norm

            self._turno_seq += 1
            tid = self._turno_seq
            ts_ini = _ts_agora()
            postura_eff = self._postura_sessao
            modo_web_eff = self._modo_web_padrao

            rec_turno: Dict[str, Any] = {
                "turno_id": tid,
                "texto": bruto,
                "postura": postura_eff,
                "modo_web": modo_web_eff,
                "status": "enfileirado",
                "iniciado_em": ts_ini,
                "concluido_em": "",
                "modo_motor": "",
                "resumo_texto": "",
                "linhas_detalhe": [],
                "dossie_id": None,
                "resultado_execucao": None,
                "deliberacao_pendente": None,
                "abortado": False,
                "passos": [],
            }
            try:
                self._fila_turnos.put_nowait({"turno_id": tid, "texto": bruto, "postura": postura_eff})
            except queue.Full as exc_f:
                raise ErroConflitoOperacionalWeb(
                    "Fila operacional saturada (32 turnos). Aguarde ou acione [× ABORT].",
                    codigo="QUEUE_FULL",
                ) from exc_f

            self._turnos_fila_ids.append(tid)
            self._turnos_recentes.append(rec_turno)
            self._turnos_por_id[tid] = rec_turno
            if len(self._turnos_por_id) > MAX_TURNOS_HISTORICO * 2:
                vivos_ids = {t["turno_id"] for t in self._turnos_recentes}
                for k_old in list(self._turnos_por_id.keys()):
                    if k_old not in vivos_ids and k_old != self._turno_atual_id:
                        self._turnos_por_id.pop(k_old, None)

        self._sse.publicar(
            "react_turn_start",
            {
                "turno_id": tid,
                "texto": bruto,
                "postura": postura_eff,
                "modo_web": modo_web_eff,
                "ts": ts_ini,
            },
        )
        self._publicar_telemetry_tick_agora()
        return {
            "ok": True,
            "turno_id": tid,
            "texto_enviado": bruto,
            "postura": postura_eff,
            "modo_web": modo_web_eff,
        }

    def abortar_operacao(self, motivo: str = "COMMAND_CENTER_ABORT") -> Dict[str, Any]:
        """Executa aborto cooperativo em 1 clique, auditado em policy_audit_log + JSONL."""
        motivo_limpo = str(motivo or "COMMAND_CENTER_ABORT").strip()[:160]
        with self._ops_lock:
            if self._encerrado:
                raise ErroConflitoOperacionalWeb("Bridge operacional já foi encerrado.", codigo="BRIDGE_CLOSED")
            self._aborto_em_desarme = True
            self._aborto_iniciado_mono = time.monotonic()
            self._aborto_desarmado_evt.clear()
            self._abort_turno_evt.set()
            em_execucao_antes = bool(self._processando or self._turno_atual_id is not None)
            turno_alvo = self._turno_atual_id
            descartados_fila, eventos_cancelados_fila = self._descartar_fila_pendente_locked()
            delib_cancelada = self._deliberacao_pendente is not None
            self._deliberacao_pendente = None

        for ev_n, ev_p in eventos_cancelados_fila:
            self._sse.publicar(ev_n, ev_p)

        self._telemetria.injetar_sinal_operador("ABORT")
        self._telemetria.emitir(
            NivelTelemetria.ABORT,
            f"[WEB-ABORT] Operação HMAS interrompida cooperativamente ({motivo_limpo}).",
            {"turno_id": turno_alvo, "motivo": motivo_limpo},
        )

        harness = getattr(self._mother, "terminal_harness", None)
        encerrados_proc = 0
        if harness is not None and hasattr(harness, "abortar_execucoes_ativas"):
            try:
                encerrados_proc = int(harness.abortar_execucoes_ativas() or 0)
            except Exception as exc_h:
                logger.debug("[WEB-ABORT] Erro ao abortar execuções do harness: %s", exc_h)

        desbloqueados_llm = self._abortar_adaptadores_llm()

        detalhe_aud = {
            "motivo": motivo_limpo,
            "turno_id": turno_alvo,
            "em_execucao_antes": em_execucao_antes,
            "descartados_fila": descartados_fila,
            "processos_encerrados": encerrados_proc,
            "inferencias_desbloqueadas": desbloqueados_llm,
            "deliberacao_cancelada": delib_cancelada,
        }
        pe = getattr(self._mother, "policy_engine", None)
        if pe is not None and hasattr(pe, "registrar_evento_auditoria"):
            try:
                pe.registrar_evento_auditoria("WEB_OPERADOR_ABORT", detalhe_aud)
            except Exception as exc_aud:
                logger.warning("[WEB-ABORT] Falha ao gravar WEB_OPERADOR_ABORT em policy_audit_log: %s", exc_aud)
        if self._logger_operacional is not None:
            try:
                self._logger_operacional.registrar_veto_ou_erro(
                    "WEB_OPERADOR_ABORT", "command_center", motivo_limpo, detalhe_aud
                )
            except Exception as exc_lo:
                logger.debug("[WEB-ABORT] Falha ao gravar WEB_OPERADOR_ABORT em JSONL: %s", exc_lo)

        deadline = time.monotonic() + 0.35
        while self._processando and time.monotonic() < deadline:
            time.sleep(0.02)

        with self._ops_lock:
            if not self._processando:
                self._concluir_desarme_aborto_locked()
            desarme_concluido = not self._aborto_em_desarme

        payload_abort = {
            "ok": True,
            "turno_id": turno_alvo,
            "motivo": motivo_limpo,
            "em_execucao_antes": em_execucao_antes,
            "descartados_fila": descartados_fila,
            "processos_encerrados": encerrados_proc,
            "inferencias_desbloqueadas": desbloqueados_llm,
            "deliberacao_cancelada": delib_cancelada,
            "desarme_concluido": desarme_concluido,
            "auditado": True,
            "ts": _ts_agora(),
        }
        self._sse.publicar("ops_abort", payload_abort)
        self._publicar_telemetry_tick_agora()
        return payload_abort

    def pausar_colonia(self) -> Dict[str, Any]:
        self._colonia.pausar()
        pe = getattr(self._mother, "policy_engine", None)
        if pe is not None and hasattr(pe, "registrar_evento_auditoria"):
            try:
                pe.registrar_evento_auditoria("WEB_COLONY_PAUSE", {"origem": "command_center"})
            except Exception as exc_p:
                logger.warning("[WEB-OPS] Falha ao auditar WEB_COLONY_PAUSE: %s", exc_p)
        self._publicar_telemetry_tick_agora()
        tel = self._colonia.obter_telemetria()
        return {"ok": True, "pausado": bool(tel.pausado), "ativo": bool(tel.ativo)}

    def retomar_colonia(self) -> Dict[str, Any]:
        self._colonia.retomar()
        pe = getattr(self._mother, "policy_engine", None)
        if pe is not None and hasattr(pe, "registrar_evento_auditoria"):
            try:
                pe.registrar_evento_auditoria("WEB_COLONY_RESUME", {"origem": "command_center"})
            except Exception as exc_r:
                logger.warning("[WEB-OPS] Falha ao auditar WEB_COLONY_RESUME: %s", exc_r)
        self._publicar_telemetry_tick_agora()
        tel = self._colonia.obter_telemetria()
        return {"ok": True, "pausado": bool(tel.pausado), "ativo": bool(tel.ativo)}

    def sincronizar_pos_mutacao_db(self, tipo: str) -> None:
        t_norm = str(tipo or "").strip().lower()
        if t_norm in ("config", "policy", "colonia"):
            try:
                self._colonia._sincronizar_config_runtime()
            except Exception as exc_c:
                logger.debug("[WEB-OPS] Sincronia config colônia ignorada: %s", exc_c)
        if t_norm in ("ml", "rollback", "murphy"):
            for motor in (self._mother.ml_yuki, self._mother.ml_nythral, self._mother.ml_murphy):
                if motor is not None and hasattr(motor, "_carregar_do_banco"):
                    try:
                        motor._carregar_do_banco()
                    except Exception as exc_m:
                        logger.debug("[WEB-OPS] Reload ML ignorado: %s", exc_m)
        self._publicar_telemetry_tick_agora()

    def obter_contexto_missoes(self) -> Dict[str, Any]:
        """Fornece endpoint/modelo LLM, coordenador ML e MotherMindSoberana para o Control Plane de Missões."""
        adapt = getattr(self._mother, "ollama_adapter", None)
        endpoint = str(getattr(adapt, "endpoint_url", "") or getattr(adapt, "endpoint", "") or "").strip() or None
        modelo = str(self._modelos.get("principal") or getattr(adapt, "modelo", "") or "").strip()
        return {
            "ollama_endpoint": endpoint,
            "modelo_sessao_ativo": modelo,
            "coordenador_ml": self._coordenador_ml,
            "mother_mind": self._mother,
        }

    def encerrar(self) -> None:
        """Teardown determinístico em ordem segura com 0 ResourceWarning."""
        with self._ops_lock:
            if self._encerrado:
                return
            self._encerrado = True
            self._parar.set()
            self._abort_turno_evt.set()
            self._aborto_em_desarme = False
            self._aborto_desarmado_evt.set()

        try:
            self._fila_turnos.put_nowait(None)
        except queue.Full:
            logger.debug("[WEB-OPS] Fila cheia ao sinalizar sentinela de parada.")

        try:
            self._abortar_adaptadores_llm()
        except Exception as exc_ab:
            logger.debug("[WEB-OPS] Desbloqueio LLM durante encerramento ignorado: %s", exc_ab)

        harness = getattr(self._mother, "terminal_harness", None)
        if harness is not None and hasattr(harness, "abortar_execucoes_ativas"):
            try:
                harness.abortar_execucoes_ativas()
            except Exception as exc_h:
                logger.debug("[WEB-OPS] Encerramento de subprocessos do harness ignorado: %s", exc_h)

        for th in (self._thread_bombeamento, self._thread_worker, self._thread_warmup):
            if th is not None and th.is_alive():
                th.join(timeout=2.5)

        try:
            self._colonia.parar(aguardar_s=4.0)
        except Exception as exc_c:
            logger.debug("[WEB-OPS] Encerramento colônia ignorado: %s", exc_c)
        try:
            self._mother.telemetria_stream = None
        except Exception as exc_t:
            logger.debug("[WEB-OPS] Desvinculação telemetria ignorada: %s", exc_t)
        try:
            self._telemetria.encerrar()
        except Exception as exc_te:
            logger.debug("[WEB-OPS] Encerramento telemetria ignorado: %s", exc_te)
        if self._logger_criado_aqui and self._logger_operacional is not None:
            try:
                self._logger_operacional.fechar()
            except Exception as exc_lg:
                logger.debug("[WEB-OPS] Fechamento logger operacional ignorado: %s", exc_lg)
        if self._possui_mother and hasattr(self._mother, "fechar"):
            try:
                self._mother.fechar()
            except Exception as exc_mf:
                logger.debug("[WEB-OPS] Fechamento MotherMindSoberana ignorado: %s", exc_mf)
        if self._possui_db_gateway:
            gw = getattr(self._mother, "db_gateway", None)
            if gw is not None and hasattr(gw, "fechar"):
                try:
                    gw.fechar()
                except Exception as exc_gw:
                    logger.debug("[WEB-OPS] Fechamento db_gateway ignorado: %s", exc_gw)


__all__ = [
    "BridgeOperacionalWeb",
    "ErroConflitoOperacionalWeb",
    "_serializar_pre_testes",
    "_serializar_resultado_execucao",
]
