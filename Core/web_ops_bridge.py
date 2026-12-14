"""
Core/web_ops_bridge.py — Ponte Operacional Ao Vivo do HIVEMIND Command Center (ADR-029).

Encapsula o runtime ativo da pilha cognitiva real fora de `Core/web_command_center.py`:
- `OrquestradorColoniaViva` + `ProcessadorSoberanoMotherMind` + `MotherMindConsoleWorker` + `TelemetriaStream`;
- Warmup assíncrono do KV Cache usando o `system_prompt` byte-estático (`0` tokens extras);
- Tradução em tempo real de `RespostaSoberana` e `TelemetriaStream` para eventos SSE tipados
  (`react_turn_start`, `react_thought`, `react_action`, `react_observation`, `react_deliberation`,
  `react_final`, `warmup_status`, `ops_abort`, `telemetry_tick`);
- Aborto cooperativo auditado (`[× ABORT]`) com sincronização estrita sob lock para que um
  `POST /api/ops/prompt` imediato jamais herde flag de aborto residual do turno em encerramento.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime
import logging
from pathlib import Path
import re
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple

try:
    from Core.colonia_viva import OrquestradorColoniaViva, SlotSporeEstado, TelemetriaColonia
    from Core.console_soberano import (
        DeliberacaoPendente,
        MotherMindConsoleWorker,
        ProcessadorSoberanoMotherMind,
        RespostaSoberana,
    )
    from Core.logger_operacional import LoggerOperacionalSessao
    from Core.telemetria_stream import EventoTelemetria, NivelTelemetria, TelemetriaStream
    from Core.web_api_dados import (
        obter_dossie_completo_ro,
        obter_grafo_dossie_ro,
        obter_overview_ro,
    )
except ImportError:
    from colonia_viva import OrquestradorColoniaViva, SlotSporeEstado, TelemetriaColonia  # type: ignore
    from console_soberano import (  # type: ignore
        DeliberacaoPendente,
        MotherMindConsoleWorker,
        ProcessadorSoberanoMotherMind,
        RespostaSoberana,
    )
    from logger_operacional import LoggerOperacionalSessao  # type: ignore
    from telemetria_stream import EventoTelemetria, NivelTelemetria, TelemetriaStream  # type: ignore
    from web_api_dados import (  # type: ignore
        obter_dossie_completo_ro,
        obter_grafo_dossie_ro,
        obter_overview_ro,
    )

logger = logging.getLogger("Hivemind.WebOpsBridge")

MAX_PROMPT_CHARS: int = 8192
MAX_TURNOS_HISTORICO: int = 40
MAX_SPARKLINE_PONTOS: int = 30
MAX_SAIDA_PREVIEW_CHARS: int = 12000

_RE_LOG_POS_PROCESSAMENTO = re.compile(
    r"^\s*\[(?:CORRELACAO|FASE[\s_-]|AVISO-SSH|LAB-|DEFENSOR_BLUE|POS-PROCESS)",
    re.IGNORECASE,
)


def _eh_log_pos_processamento_ou_status(resp: RespostaSoberana, meta: Dict[str, Any]) -> bool:
    """Identifica logs parciais de progresso/pós-processamento que não devem sobrescrever o card THOUGHT."""
    fase_meta = str(meta.get("fase") or "").strip().upper()
    if fase_meta in ("STATUS", "POST_PROCESS", "CORRELACAO", "PROGRESSO"):
        return True
    if not fase_meta and resp.resultado_execucao is None:
        return True
    just_meta = str(meta.get("justificativa") or "").strip()
    toks_stream = int(meta.get("tokens_stream") or 0)
    if not just_meta and toks_stream == 0 and _RE_LOG_POS_PROCESSAMENTO.match(str(resp.resumo_texto or "")):
        return True
    return False


def _registrar_passo_thought_dedup(rec: Dict[str, Any], ev_payload: Dict[str, Any]) -> None:
    """Registra ou atualiza in-place passo THOUGHT em `rec['passos']` sem duplicar linhas idênticas."""
    just_norm = str(ev_payload.get("justificativa") or "").strip()
    if not just_norm:
        return
    passo_alvo = int(ev_payload.get("passo") or 1)
    passos = rec.setdefault("passos", [])
    for prev in reversed(passos):
        if prev.get("fase") != "THOUGHT":
            continue
        if int(prev.get("passo") or 0) != passo_alvo:
            continue
        prev_txt = str(prev.get("justificativa") or prev.get("texto") or "").strip()
        if prev_txt == just_norm:
            prev.update({"fase": "THOUGHT", **ev_payload})
            return
        break
    passos.append({"fase": "THOUGHT", **ev_payload})


class ErroConflitoOperacionalWeb(RuntimeError):
    """Exceção mapeada para HTTP 409 Conflict com código de erro explícito."""

    def __init__(self, mensagem: str, codigo: str = "OPS_CONFLICT") -> None:
        super().__init__(mensagem)
        self.codigo = str(codigo or "OPS_CONFLICT")


def _ts_agora() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _serializar_pre_testes(pre: Any) -> Optional[Dict[str, Any]]:
    if pre is None:
        return None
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
    causa_obj = getattr(res, "causa", None)
    causa_str = str(getattr(causa_obj, "value", causa_obj) or "")
    stdout = str(getattr(res, "stdout", "") or "")
    stderr = str(getattr(res, "stderr", "") or "")
    rc_raw = getattr(res, "returncode", None)
    rc_val = int(rc_raw) if rc_raw is not None else -1
    return {
        "comando": [str(c) for c in (getattr(res, "comando", ()) or ())],
        "binario": str(getattr(res, "binario", "") or ""),
        "returncode": rc_val,
        "causa": causa_str,
        "duracao_ms": round(float(getattr(res, "duracao_ms", 0.0) or 0.0), 1),
        "timed_out": bool(getattr(res, "timed_out", False)),
        "stdout": stdout[:MAX_SAIDA_PREVIEW_CHARS],
        "stderr": stderr[:MAX_SAIDA_PREVIEW_CHARS],
        "stdout_truncado": len(stdout) > MAX_SAIDA_PREVIEW_CHARS,
        "stderr_truncado": len(stderr) > MAX_SAIDA_PREVIEW_CHARS,
    }


def _serializar_deliberacao(pend: Optional[DeliberacaoPendente]) -> Optional[Dict[str, Any]]:
    if pend is None:
        return None
    opcoes_ser: List[Dict[str, Any]] = []
    for op in getattr(pend, "opcoes", ()) or ():
        opcoes_ser.append(
            {
                "indice": int(getattr(op, "indice", 0)),
                "rotulo": str(getattr(op, "rotulo", "") or ""),
                "recomendada": bool(getattr(op, "recomendada", False)),
                "tipo_acao": str(getattr(op, "tipo_acao", "") or ""),
            }
        )
    return {
        "deliberacao_id": str(getattr(pend, "deliberacao_id", "") or ""),
        "entrada_original": str(getattr(pend, "entrada_original", "") or ""),
        "intencao_alvo": str(getattr(pend, "intencao_alvo", "") or ""),
        "ferramenta": str(getattr(pend, "ferramenta", "") or ""),
        "argv_proposto": [str(a) for a in (getattr(pend, "argv_proposto", ()) or ())],
        "justificativa_retencao": str(getattr(pend, "justificativa_retencao", "") or ""),
        "pre_testes": _serializar_pre_testes(getattr(pend, "pre_testes", None)),
        "opcoes": opcoes_ser,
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
    Orquestrador operacional ao vivo do Command Center (ADR-029).
    Conecta `MotherMind` + `OrquestradorColoniaViva` + `ProcessadorSoberanoMotherMind`
    + `MotherMindConsoleWorker` + `TelemetriaStream` ao barramento SSE `GerenciadorSSE`.
    """

    def __init__(
        self,
        *,
        mother: Any,
        sse: Any,
        db_path: str,
        logs_dir: Optional[Path | str] = None,
        max_spores: Optional[int] = None,
        possui_mother: bool = False,
        habilitar_warmup: bool = True,
        descobrir_tools_no_boot: bool = True,
    ) -> None:
        self._mother = mother
        self._sse = sse
        self._db_path = str(db_path)
        self._logs_dir = Path(logs_dir).resolve() if logs_dir is not None else None
        self._possui_mother = bool(possui_mother)
        self._habilitar_warmup = bool(habilitar_warmup)
        self._descobrir_tools_no_boot = bool(descobrir_tools_no_boot)

        self._ops_lock = threading.RLock()
        self._parar = threading.Event()
        self._encerrado = False
        self._iniciado = False

        # Sincronização estrita de aborto: garante zero flag residual para o próximo turno
        self._aborto_em_desarme: bool = False
        self._aborto_iniciado_mono: float = 0.0
        self._aborto_desarmado_evt = threading.Event()
        self._aborto_desarmado_evt.set()

        # Telemetria silenciosa (modo TUI: sem stdout, sem stdin)
        self._telemetria = TelemetriaStream(mostrar_no_terminal=False, limite_historico=500)
        self._telemetria.configurar_modo_tui(True, limite_historico=500)
        self._telemetria.iniciar()
        if hasattr(self._mother, "vincular_telemetria_stream"):
            self._mother.vincular_telemetria_stream(self._telemetria)

        if max_spores is not None and getattr(self._mother, "policy_engine", None) is not None:
            self._mother.policy_engine.atualizar_config_colonia(max_spores=int(max_spores))

        self._logger_criado_aqui = False
        self._logger_operacional: Optional[LoggerOperacionalSessao] = getattr(
            self._mother, "logger_operacional", None
        )
        if self._logger_operacional is None:
            try:
                mod_princ = str(getattr(getattr(self._mother, "llm_adapter", None), "modelo", "") or "")
                mod_plan = str(getattr(getattr(self._mother, "llm_adapter_planejador", None), "modelo", "") or "")
                rotulo_mod = f"{mod_princ} + plan:{mod_plan}" if (mod_plan and mod_plan != mod_princ) else mod_princ
                self._logger_operacional = LoggerOperacionalSessao(
                    modo="web",
                    dir_logs=self._logs_dir,
                    db_path=self._db_path,
                    modelo_llm=rotulo_mod,
                )
                self._mother.logger_operacional = self._logger_operacional
                self._logger_criado_aqui = True
            except OSError as exc_log:
                logger.debug("[WEB-OPS] Logger operacional desativado por I/O: %s", exc_log)

        self._colonia = OrquestradorColoniaViva(self._mother, telemetria=self._telemetria)
        self._colonia.iniciar()

        self._processador = ProcessadorSoberanoMotherMind(
            mother=self._mother,
            colonia=self._colonia,
            logger_operacional=self._logger_operacional,
        )
        self._worker = MotherMindConsoleWorker(self._processador, capacidade_fila=32)
        self._worker.iniciar()

        self._modo_web_padrao: str = "completa"
        self._turno_seq: int = 0
        self._turno_atual_id: Optional[int] = None
        self._turnos_fila_ids: Deque[int] = deque()
        self._turnos_recentes: Deque[Dict[str, Any]] = deque(maxlen=MAX_TURNOS_HISTORICO)
        self._turnos_por_id: Dict[int, Dict[str, Any]] = {}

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
                f"Preparando KV Cache ({self._modelos['principal'] or 'Ollama'})..."
                if self._habilitar_warmup
                else "Pronto para operar."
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
        self._thread_bombeamento: Optional[threading.Thread] = None

    def _descobrir_modelos_ativos(self) -> Dict[str, str]:
        ad_p = getattr(self._mother, "llm_adapter", None)
        ad_pl = getattr(self._mother, "llm_adapter_planejador", None)
        mod_p = str(getattr(ad_p, "modelo", "") or "")
        mod_pl = str(getattr(ad_pl, "modelo", "") or "")
        return {
            "principal": mod_p,
            "planejador": mod_pl if mod_pl and mod_pl != mod_p else "",
        }

    def _obter_adaptadores_llm_unicos(self) -> List[Any]:
        vistos: Dict[int, Any] = {}
        for attr in ("llm_adapter", "llm_adapter_planejador"):
            ad = getattr(self._mother, attr, None)
            if ad is not None:
                vistos[id(ad)] = ad
        return list(vistos.values())

    def _carregar_estado_inicial_passivo(self) -> None:
        """Hidrata sparkline tok/s e superfície viva inicial a partir do banco em `?mode=ro`."""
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
            cves = len(cves_lista)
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
                    "cves": int(cves),
                    "alertas_429": max(al_429_dos, int(self._superficie_viva.get("alertas_429", 0))),
                    "alertas_403": max(al_403_dos, int(self._superficie_viva.get("alertas_403", 0))),
                    "grafo": grafo,
                }
        except Exception as exc:
            logger.debug("[WEB-OPS] Falha ao atualizar superfície do dossiê #%s: %s", dossie_id, exc)

    def iniciar(self) -> None:
        """Inicia o loop drenador 10 Hz e dispara o warmup assíncrono do KV Cache."""
        with self._ops_lock:
            if self._iniciado or self._encerrado:
                return
            self._iniciado = True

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

        sys_estatico = ""
        try:
            sys_estatico = self._processador.obter_system_prompt_react_estatico()
        except Exception as exc_sp:
            logger.debug("[WEB-WARMUP] Falha ao obter system_prompt estático: %s", exc_sp)

        prefill_msgs = [{"role": "system", "content": sys_estatico}] if sys_estatico else None
        adaptadores = [
            ad for ad in self._obter_adaptadores_llm_unicos() if hasattr(ad, "aquecer_modelo_async")
        ]
        if not adaptadores:
            dur = int((time.perf_counter() - t0) * 1000)
            self._publicar_warmup("pronto", "pronto", "Motor operacional ativo.", duracao_ms=dur)
            return

        modelos_nomes = ", ".join(str(getattr(a, "modelo", "") or "ollama") for a in adaptadores)
        self._publicar_warmup(
            "aquecendo",
            "kv_cache",
            f"Aquecendo KV Cache ({modelos_nomes})...",
            duracao_ms=int((time.perf_counter() - t0) * 1000),
        )

        pendentes_lock = threading.Lock()
        resultados: List[Tuple[bool, str]] = []
        concluido_evt = threading.Event()
        total_esperados = 0

        def _on_done(ok: bool, msg: str) -> None:
            with pendentes_lock:
                resultados.append((bool(ok), str(msg or "")))
                if len(resultados) >= total_esperados:
                    concluido_evt.set()

        disparados: List[Any] = []
        for ad in adaptadores:
            if self._parar.is_set():
                return
            try:
                iniciou = ad.aquecer_modelo_async(
                    prefill_messages=prefill_msgs,
                    callback_conclusao=_on_done,
                )
                if iniciou:
                    disparados.append(ad)
            except Exception as exc_w:
                logger.debug("[WEB-WARMUP] Warmup ignorado em %s: %s", getattr(ad, "modelo", "?"), exc_w)

        with pendentes_lock:
            total_esperados = len(disparados)
            if total_esperados == 0 or len(resultados) >= total_esperados:
                concluido_evt.set()

        while not concluido_evt.is_set() and not self._parar.is_set():
            concluido_evt.wait(timeout=0.2)

        if self._parar.is_set():
            return

        dur_total = int((time.perf_counter() - t0) * 1000)
        with pendentes_lock:
            oks = [ok for ok, _ in resultados]
            msgs = [m for _, m in resultados if m]

        if not oks or all(oks):
            self._publicar_warmup(
                "pronto",
                "pronto",
                f"MotherMind pronta · KV Cache aquecido ({dur_total / 1000.0:.1f}s)",
                duracao_ms=dur_total,
            )
        else:
            falhas_msg = [m for ok, m in resultados if (not ok) and m]
            detalhe = falhas_msg[0] if falhas_msg else (msgs[0] if msgs else "Warmup concluído com aviso.")
            self._publicar_warmup("aviso", "aviso", detalhe, duracao_ms=dur_total)

    def _drenar_sinais_telemetria_residuais(self) -> None:
        """Remove sinais 'ABORT' residuais da fila da TelemetriaStream após concluir desarme."""
        for _ in range(32):
            sinal = self._telemetria.aguardar_sinal_operador(timeout_ms=0)
            if sinal is None:
                break

    def _limpar_aborto_adaptadores_llm(self) -> None:
        for ad in self._obter_adaptadores_llm_unicos():
            if hasattr(ad, "limpar_aborto_inferencia"):
                ad.limpar_aborto_inferencia()

    def _abortar_adaptadores_llm(self) -> int:
        total = 0
        for ad in self._obter_adaptadores_llm_unicos():
            if hasattr(ad, "solicitar_aborto_inferencia"):
                total += int(ad.solicitar_aborto_inferencia() or 0)
        return total

    def _limpar_todas_flags_aborto_locked(self) -> None:
        """Limpa atomically todas as flags cooperativas de aborto (processador, LLMs, harness, telemetria)."""
        self._processador.limpar_aborto_turno()
        self._limpar_aborto_adaptadores_llm()
        harness = getattr(self._mother, "terminal_harness", None)
        if harness is not None and hasattr(harness, "limpar_sinal_aborto"):
            harness.limpar_sinal_aborto()
        self._drenar_sinais_telemetria_residuais()

    def _concluir_desarme_aborto_locked(self) -> None:
        self._limpar_todas_flags_aborto_locked()
        self._aborto_em_desarme = False
        self._aborto_desarmado_evt.set()

    def _cancelar_turnos_enfileirados_locked(self) -> List[Tuple[str, Dict[str, Any]]]:
        eventos_cancel: List[Tuple[str, Dict[str, Any]]] = []
        ts = _ts_agora()
        postura_atual = self._processador.obter_postura_sessao()
        while self._turnos_fila_ids:
            tid = self._turnos_fila_ids.popleft()
            rec = self._turnos_por_id.get(tid)
            if rec is not None and rec.get("status") == "enfileirado":
                rec["status"] = "abortado"
                rec["modo_motor"] = "ABORTADO_OPERADOR"
                rec["resumo_texto"] = "[ABORT] Comando descartado da fila pelo operador."
                rec["abortado"] = True
                rec["concluido_em"] = ts
                eventos_cancel.append(
                    (
                        "react_final",
                        {
                            "turno_id": tid,
                            "rota": "CONTROLE_LOCAL",
                            "modo_motor": "ABORTADO_OPERADOR",
                            "executado_autonomamente": False,
                            "requer_escolha_operador": False,
                            "resumo_texto": rec["resumo_texto"],
                            "linhas_detalhe": [],
                            "dossie_id": None,
                            "alvo": "",
                            "postura": str(rec.get("postura") or postura_atual),
                            "resultado_execucao": None,
                            "pre_testes": None,
                            "deliberacao_pendente": None,
                            "abortado": True,
                            "ts": ts,
                        },
                    )
                )
        return eventos_cancel

    def _registrar_metrica_llm_live(self) -> None:
        for ad in self._obter_adaptadores_llm_unicos():
            met = getattr(ad, "ultima_metrica_inferencia", None)
            if not isinstance(met, dict):
                continue
            chave = f"{met.get('timestamp')}|{met.get('modelo')}|{met.get('wall_ms')}|{met.get('eval_tok')}"
            if chave == self._ultima_chave_metrica_llm:
                continue
            self._ultima_chave_metrica_llm = chave
            tok_s = float(met.get("tok_s") or 0.0)
            p_tok = int(met.get("prompt_tok") or 0)
            c_tok = int(met.get("cached_tok") or 0)
            kv_pct = round((100.0 * c_tok / float(p_tok)), 1) if p_tok > 0 else 0.0
            if tok_s > 0.0:
                ts_raw = str(met.get("timestamp") or _ts_agora())
                with self._ops_lock:
                    self._ultimo_tok_s = round(tok_s, 2)
                    self._ultimo_kv_hit_pct = kv_pct
                    self._sparkline_tok_s.append(
                        {
                            "label": ts_raw[-8:] if len(ts_raw) >= 8 else ts_raw,
                            "y": round(tok_s, 2),
                            "modelo": str(met.get("modelo") or ""),
                            "kv_hit_pct": kv_pct,
                        }
                    )

    def _obter_turno_ativo_para_resposta_locked(self, eh_final: bool) -> int:
        if self._turno_atual_id is None:
            if self._turnos_fila_ids:
                self._turno_atual_id = self._turnos_fila_ids.popleft()
            else:
                self._turno_seq += 1
                self._turno_atual_id = self._turno_seq
        tid = self._turno_atual_id
        rec = self._turnos_por_id.get(tid)
        if rec is not None and rec.get("status") == "enfileirado":
            rec["status"] = "executando"
        if eh_final:
            self._turno_atual_id = None
        return tid

    def _traduzir_e_publicar_resposta_locked(self, resp: RespostaSoberana) -> Tuple[List[Tuple[str, Dict[str, Any]]], Optional[int]]:
        """Atualiza estado interno sob lock e retorna lista de eventos SSE a publicar fora do lock."""
        eventos_out: List[Tuple[str, Dict[str, Any]]] = []
        meta = dict(resp.metadados_react) if isinstance(resp.metadados_react, dict) else {}
        ts = _ts_agora()
        dossie_para_refresh: Optional[int] = None

        if resp.eh_parcial:
            tid = self._obter_turno_ativo_para_resposta_locked(eh_final=False)
            rec = self._turnos_por_id.get(tid)

            if _eh_log_pos_processamento_ou_status(resp, meta):
                texto_st = str(resp.resumo_texto or "").strip()
                detalhes_st = [str(l) for l in (resp.linhas_detalhe or ())[:30] if str(l).strip()]
                if rec is not None:
                    linhas_rec = rec.setdefault("linhas_detalhe", [])
                    if texto_st and (not linhas_rec or linhas_rec[-1] != texto_st):
                        linhas_rec.append(texto_st)
                    for dl in detalhes_st:
                        if not linhas_rec or linhas_rec[-1] != dl:
                            linhas_rec.append(dl)
                    if len(linhas_rec) > 120:
                        del linhas_rec[:-120]
                eventos_out.append(
                    (
                        "react_status",
                        {
                            "turno_id": tid,
                            "texto": texto_st,
                            "linhas_detalhe": detalhes_st,
                            "ts": ts,
                        },
                    )
                )
                return eventos_out, None

            fase = str(meta.get("fase") or "").upper()
            if not fase:
                fase = "OBSERVATION" if resp.resultado_execucao is not None else "THOUGHT"

            if fase == "THOUGHT":
                prev_th = self._cards_react.get("thought")
                mesmo_turno = isinstance(prev_th, dict) and prev_th.get("turno_id") == tid
                passo_prev = int(prev_th.get("passo") or 0) if mesmo_turno else 0
                passo_novo = int(meta.get("passo") or 0)
                passo_eff = passo_novo or (passo_prev if mesmo_turno else 1)
                mesmo_passo = mesmo_turno and (passo_eff == passo_prev)
                just_nova = str(meta.get("justificativa") or "").strip()
                tatica_nova = str(meta.get("tatica_yuki") or "").strip()
                ev_payload = {
                    "turno_id": tid,
                    "passo": passo_eff,
                    "k_max": int(meta.get("k_max") or (prev_th.get("k_max", 1) if mesmo_turno else 1)),
                    "tatica_yuki": tatica_nova or (str(prev_th.get("tatica_yuki") or "") if mesmo_passo else ""),
                    "justificativa": just_nova or (str(prev_th.get("justificativa") or "") if mesmo_passo else ""),
                    "modo_passo": str(meta.get("modo_passo") or (prev_th.get("modo_passo", "") if mesmo_passo else "")),
                    "ferramenta": str(meta.get("ferramenta") or (prev_th.get("ferramenta", "") if mesmo_passo else "")),
                    "alvo": str(meta.get("alvo") or (prev_th.get("alvo", "") if mesmo_passo else "")),
                    "tokens_stream": int(meta.get("tokens_stream") or 0),
                    "elapsed_s": float(meta.get("elapsed_s") or 0.0),
                    "texto": str(resp.resumo_texto or ""),
                    "ts": ts,
                }
                self._cards_react["thought"] = ev_payload
                if rec is not None and just_nova:
                    _registrar_passo_thought_dedup(rec, ev_payload)
                eventos_out.append(("react_thought", ev_payload))
            elif fase == "ACTION":
                ev_payload = {
                    "turno_id": tid,
                    "passo": int(meta.get("passo") or 1),
                    "k_max": int(meta.get("k_max") or 1),
                    "ferramenta": str(meta.get("ferramenta") or ""),
                    "argv": [str(a) for a in (meta.get("argv") or [])],
                    "alvo": str(meta.get("alvo") or ""),
                    "porta": meta.get("porta"),
                    "tatica_yuki": str(meta.get("tatica_yuki") or ""),
                    "timeout_s": float(meta.get("timeout_s") or 0.0),
                    "murphy_opsec": meta.get("murphy_opsec"),
                    "pre_testes": _serializar_pre_testes(resp.pre_testes),
                    "texto": str(resp.resumo_texto or ""),
                    "ts": ts,
                }
                self._cards_react["action"] = ev_payload
                if ev_payload["alvo"]:
                    self._superficie_viva["alvo"] = ev_payload["alvo"]
                if rec is not None:
                    rec["passos"].append({"fase": "ACTION", **ev_payload})
                eventos_out.append(("react_action", ev_payload))
            else:
                res_ser = _serializar_resultado_execucao(resp.resultado_execucao)
                novas_open = int(meta.get("novas_portas_open") or 0)
                novas_filt = int(meta.get("novas_portas_filtered") or 0)
                novos_ban = int(meta.get("novos_banners") or 0)
                out_comb = (
                    ((res_ser["stdout"] if res_ser else "") + "\n" + (res_ser["stderr"] if res_ser else ""))
                    .lower()
                )
                if "429" in out_comb:
                    self._superficie_viva["alertas_429"] = int(self._superficie_viva.get("alertas_429", 0)) + 1
                if "403" in out_comb:
                    self._superficie_viva["alertas_403"] = int(self._superficie_viva.get("alertas_403", 0)) + 1
                self._superficie_viva["portas_open"] = int(self._superficie_viva.get("portas_open", 0)) + novas_open
                self._superficie_viva["portas_filtered"] = int(self._superficie_viva.get("portas_filtered", 0)) + novas_filt
                self._superficie_viva["banners"] = int(self._superficie_viva.get("banners", 0)) + novos_ban

                rc_meta = meta.get("rc")
                if rc_meta is not None:
                    rc_obs = int(rc_meta)
                elif res_ser is not None and res_ser.get("returncode") is not None:
                    rc_obs = int(res_ser["returncode"])
                else:
                    rc_obs = -1

                ev_payload = {
                    "turno_id": tid,
                    "passo": int(meta.get("passo") or 1),
                    "k_max": int(meta.get("k_max") or 1),
                    "ferramenta": str(meta.get("ferramenta") or (res_ser["binario"] if res_ser else "")),
                    "alvo": str(meta.get("alvo") or ""),
                    "rc": rc_obs,
                    "causa": str(meta.get("causa") or (res_ser["causa"] if res_ser else "")),
                    "duracao_ms": float(meta.get("duracao_ms") or (res_ser["duracao_ms"] if res_ser else 0.0)),
                    "novas_portas_open": novas_open,
                    "novas_portas_filtered": novas_filt,
                    "novos_banners": novos_ban,
                    "stdout_preview": (res_ser["stdout"][:600] if res_ser else ""),
                    "stderr_preview": (res_ser["stderr"][:400] if res_ser else ""),
                    "resultado_execucao": res_ser,
                    "texto": str(resp.resumo_texto or ""),
                    "ts": ts,
                }
                self._cards_react["observation"] = ev_payload
                if rec is not None:
                    rec["passos"].append({"fase": "OBSERVATION", **ev_payload})
                eventos_out.append(("react_observation", ev_payload))
            return eventos_out, None

        # Resposta FINAL do turno
        tid = self._obter_turno_ativo_para_resposta_locked(eh_final=True)
        rec = self._turnos_por_id.get(tid)
        dossie_id = meta.get("dossie_id")
        if dossie_id is None:
            dossie_id = getattr(self._processador, "_ultimo_dossie_id_turno", None)
        if dossie_id is not None:
            dossie_para_refresh = int(dossie_id)

        abortado = bool(meta.get("abortado", False)) or str(resp.modo_motor or "") == "ABORTADO_OPERADOR"
        res_ser = _serializar_resultado_execucao(resp.resultado_execucao)
        delib_ser = _serializar_deliberacao(resp.deliberacao_pendente)
        if delib_ser is not None and resp.requer_escolha_operador:
            eventos_out.append(
                (
                    "react_deliberation",
                    {
                        "turno_id": tid,
                        **delib_ser,
                        "resumo_texto": str(resp.resumo_texto or ""),
                        "ts": ts,
                    },
                )
            )

        alvo_final = str(meta.get("alvo") or self._superficie_viva.get("alvo") or "")
        final_payload = {
            "turno_id": tid,
            "rota": str(getattr(resp.rota, "value", resp.rota) or ""),
            "modo_motor": str(resp.modo_motor or ""),
            "executado_autonomamente": bool(resp.executado_autonomamente),
            "requer_escolha_operador": bool(resp.requer_escolha_operador),
            "resumo_texto": str(resp.resumo_texto or ""),
            "linhas_detalhe": [str(l) for l in (resp.linhas_detalhe or ())[:120]],
            "dossie_id": dossie_para_refresh,
            "alvo": alvo_final,
            "postura": self._processador.obter_postura_sessao(),
            "resultado_execucao": res_ser,
            "pre_testes": _serializar_pre_testes(resp.pre_testes),
            "deliberacao_pendente": delib_ser,
            "abortado": abortado,
            "ts": ts,
        }
        if rec is not None:
            rec["status"] = "abortado" if abortado else ("aguardando_escolha" if resp.requer_escolha_operador else "concluido")
            rec["modo_motor"] = final_payload["modo_motor"]
            rec["resumo_texto"] = final_payload["resumo_texto"]
            rec["linhas_detalhe"] = final_payload["linhas_detalhe"]
            rec["dossie_id"] = dossie_para_refresh
            rec["resultado_execucao"] = res_ser
            rec["deliberacao_pendente"] = delib_ser
            rec["abortado"] = abortado
            rec["concluido_em"] = ts
        eventos_out.append(("react_final", final_payload))
        return eventos_out, dossie_para_refresh

    def _drenar_respostas_worker_locked(self) -> Tuple[List[Tuple[str, Dict[str, Any]]], List[int]]:
        respostas = self._worker.drenar_respostas()
        eventos: List[Tuple[str, Dict[str, Any]]] = []
        dossies_refresh: List[int] = []
        for resp in respostas:
            evs, d_id = self._traduzir_e_publicar_resposta_locked(resp)
            eventos.extend(evs)
            if d_id is not None and d_id not in dossies_refresh:
                dossies_refresh.append(d_id)
        return eventos, dossies_refresh

    def _coletar_eventos_telemetria_recentes(self, limite: int = 30) -> List[Dict[str, Any]]:
        brutos: List[EventoTelemetria] = self._telemetria.obter_ultimos_eventos(limite=limite)
        saida: List[Dict[str, Any]] = []
        for ev in brutos:
            saida.append(
                {
                    "timestamp": str(ev.timestamp),
                    "nivel": str(getattr(ev.nivel, "value", ev.nivel)),
                    "mensagem": str(ev.mensagem)[:280],
                }
            )
        return saida

    def _construir_telemetry_tick(self) -> Dict[str, Any]:
        self._registrar_metrica_llm_live()
        tel_col: TelemetriaColonia = self._colonia.obter_telemetria()
        esc_rta = getattr(self._mother, "escudo_rta", None)
        dec_esc = (
            self._mother.obter_telemetria_escudo()
            if hasattr(self._mother, "obter_telemetria_escudo")
            else None
        )
        hac_ativo = bool(getattr(esc_rta, "modo_contingencia_hac", False)) if esc_rta is not None else bool(tel_col.modo_contingencia_hac)
        paranoia_val = float(getattr(dec_esc, "paranoia", 0.0) or 0.0) if dec_esc is not None else float(tel_col.paranoia_colonia)
        paranoia_val = max(paranoia_val, float(tel_col.paranoia_colonia))
        djs_val = float(getattr(dec_esc, "divergencia_js", 0.0) or 0.0) if dec_esc is not None else 0.0
        conf_val = (
            float(getattr(dec_esc, "probabilidade_posterior", 0.0) or 0.0)
            if dec_esc is not None
            else float(tel_col.confianca_media_sprt)
        )
        estado_hac = "HAC" if hac_ativo else ("CAUTELA" if paranoia_val >= 0.40 else "NORMAL")
        chave_rec = str(getattr(dec_esc, "chave_recurso", "") or "") if dec_esc is not None else ""

        pol_ativas = 0
        pe = getattr(self._mother, "policy_engine", None)
        if pe is not None and hasattr(pe, "listar_regras"):
            try:
                pol_ativas = sum(1 for r in pe.listar_regras() if bool(getattr(r, "ativa", False)))
            except Exception as exc_pe:
                logger.debug("[WEB-OPS] Contagem de políticas ativas ignorada: %s", exc_pe)

        with self._ops_lock:
            delib = _serializar_deliberacao(self._processador.obter_deliberacao_pendente())
            warmup_cp = dict(self._warmup_estado)
            sup_cp = {k: v for k, v in self._superficie_viva.items() if k != "grafo"}
            spark_cp = list(self._sparkline_tok_s)
            aborto_des = bool(self._aborto_em_desarme)
            modo_web_cp = self._modo_web_padrao
            ultimo_tok_s = self._ultimo_tok_s
            ultimo_kv_pct = self._ultimo_kv_hit_pct

        return {
            "ativo": True,
            "processando": bool(self._worker.esta_processando()),
            "aborto_em_desarme": aborto_des,
            "postura": self._processador.obter_postura_sessao(),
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
                "divergencia_js": round(max(0.0, min(1.0, djs_val)), 4),
                "confianca_sprt": round(max(0.0, min(1.0, conf_val)), 4),
                "estado_hac": estado_hac,
                "modo_contingencia_hac": hac_ativo,
                "chave_recurso": chave_rec,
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
                eventos_pub: List[Tuple[str, Dict[str, Any]]] = []
                dossies_refresh: List[int] = []
                forcar_tick = False

                reacionar_aborto = False
                with self._ops_lock:
                    evs, dos_ids = self._drenar_respostas_worker_locked()
                    eventos_pub.extend(evs)
                    dossies_refresh.extend(dos_ids)

                    if self._aborto_em_desarme:
                        if not self._worker.esta_processando():
                            self._concluir_desarme_aborto_locked()
                            forcar_tick = True
                        elif (time.monotonic() - self._aborto_iniciado_mono) >= 6.0:
                            logger.warning(
                                "[WEB-OPS] Turno abortado ainda em unwind após 6s; reacionando desbloqueio cooperativo."
                            )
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

                for d_id in dossies_refresh:
                    self._atualizar_superficie_de_dossie(d_id)
                    forcar_tick = True

                for ev_nome, ev_payload in eventos_pub:
                    self._sse.publicar(ev_nome, ev_payload)
                    if ev_nome in ("react_final", "react_deliberation", "react_observation"):
                        forcar_tick = True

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
            "processando": tick["processando"],
            "aborto_em_desarme": tick["aborto_em_desarme"],
            "postura": tick["postura"],
            "warmup": tick["warmup"],
            "modelos": tick["modelos"],
            "spores_executando": tick["colonia"]["spores_executando"],
            "max_spores": tick["colonia"]["max_spores"],
            "colonia_pausada": tick["colonia"]["pausado"],
            "estado_hac": tick["escudo_rta"]["estado_hac"],
            "paranoia": tick["escudo_rta"]["paranoia"],
            "divergencia_js": tick["escudo_rta"]["divergencia_js"],
            "deliberacao_pendente": tick["deliberacao_pendente"] is not None,
        }

    def obter_tick_inicial_sse(self) -> Dict[str, Any]:
        return self._construir_telemetry_tick()

    def obter_estado_completo(self) -> Dict[str, Any]:
        tick = self._construir_telemetry_tick()
        with self._ops_lock:
            turnos = [dict(t) for t in self._turnos_recentes]
            cards = {k: (dict(v) if isinstance(v, dict) else None) for k, v in self._cards_react.items()}
            sup_full = dict(self._superficie_viva)
        return {
            "ok": True,
            "ops_ativo": True,
            "modo_somente_leitura": False,
            "telemetria": tick,
            "cards_react": cards,
            "turnos": turnos,
            "superficie_viva": sup_full,
        }

    @staticmethod
    def _aplicar_modo_web_ao_comando(texto: str, modo_web: Optional[str]) -> str:
        cmd = str(texto or "").strip()
        mw = str(modo_web or "").strip().lower()
        if mw not in ("rapida", "off"):
            return cmd
        partes = cmd.split()
        if not partes:
            return cmd
        head = partes[0].lstrip("/").lower()
        if head not in ("analisar", "analyze", "defesa", "defense", "blue", "ataque", "attack", "red"):
            return cmd
        if len(partes) < 2:
            return cmd
        low_cmd = cmd.lower()
        if "--web-rapido" in low_cmd or "--sem-web" in low_cmd:
            return cmd
        flag = "--web-rapido" if mw == "rapida" else "--sem-web"
        return f"{cmd} {flag}"

    def submeter_prompt(
        self,
        texto: str,
        *,
        postura: Optional[str] = None,
        modo_web: Optional[str] = None,
    ) -> Dict[str, Any]:
        bruto = str(texto or "").strip()
        if not bruto:
            raise ValueError("Campo 'texto' obrigatório e não pode ser vazio.")
        if len(bruto) > MAX_PROMPT_CHARS:
            raise ValueError(f"Prompt excede o limite máximo de {MAX_PROMPT_CHARS} caracteres.")

        # Se um aborto anterior ainda estiver concluindo o desarme, aguarda brevemente antes de decidir.
        if self._aborto_em_desarme:
            self._aborto_desarmado_evt.wait(timeout=0.45)

        eventos_drenados: List[Tuple[str, Dict[str, Any]]] = []
        with self._ops_lock:
            if self._encerrado:
                raise ErroConflitoOperacionalWeb(
                    "Bridge operacional já foi encerrado.", codigo="BRIDGE_CLOSED"
                )

            evs, _ = self._drenar_respostas_worker_locked()
            eventos_drenados.extend(evs)

            if self._aborto_em_desarme:
                if not self._worker.esta_processando():
                    self._concluir_desarme_aborto_locked()
                else:
                    raise ErroConflitoOperacionalWeb(
                        "Aborto anterior ainda em desarme; aguarde o encerramento do turno atual e tente novamente.",
                        codigo="ABORT_IN_PROGRESS",
                    )

            # Invariante de concorrência: antes de enfileirar quando ocioso, assegura 100% das flags limpas sob lock
            if not self._worker.esta_processando():
                self._limpar_todas_flags_aborto_locked()

            if postura is not None and str(postura).strip():
                self._processador.definir_postura_sessao(str(postura))
            postura_eff = self._processador.obter_postura_sessao()

            if modo_web is not None and str(modo_web).strip().lower() in ("completa", "rapida", "off"):
                self._modo_web_padrao = str(modo_web).strip().lower()
            modo_web_eff = self._modo_web_padrao

            cmd_final = self._aplicar_modo_web_ao_comando(bruto, modo_web_eff)

            self._turno_seq += 1
            tid = self._turno_seq
            ts_ini = _ts_agora()
            registro_turno: Dict[str, Any] = {
                "turno_id": tid,
                "texto_original": bruto,
                "texto_enviado": cmd_final,
                "postura": postura_eff,
                "modo_web": modo_web_eff,
                "status": "enfileirado",
                "iniciado_em": ts_ini,
                "concluido_em": "",
                "modo_motor": "",
                "resumo_texto": "",
                "linhas_detalhe": [],
                "passos": [],
                "dossie_id": None,
                "resultado_execucao": None,
                "deliberacao_pendente": None,
                "abortado": False,
            }
            if not self._worker.submeter(cmd_final):
                self._turno_seq -= 1
                raise ErroConflitoOperacionalWeb(
                    "Fila operacional da MotherMind está cheia; aguarde conclusão ou acione [× ABORT].",
                    codigo="QUEUE_FULL",
                )
            self._turnos_recentes.append(registro_turno)
            self._turnos_por_id[tid] = registro_turno
            # Mantém o mapa limitado ao ring buffer
            if len(self._turnos_por_id) > MAX_TURNOS_HISTORICO * 2:
                ativos_ids = {int(t["turno_id"]) for t in self._turnos_recentes}
                for k_old in list(self._turnos_por_id.keys()):
                    if k_old not in ativos_ids:
                        self._turnos_por_id.pop(k_old, None)
            self._turnos_fila_ids.append(tid)

        for ev_n, ev_p in eventos_drenados:
            self._sse.publicar(ev_n, ev_p)

        self._sse.publicar(
            "react_turn_start",
            {
                "turno_id": tid,
                "texto": cmd_final,
                "postura": postura_eff,
                "modo_web": modo_web_eff,
                "ts": ts_ini,
            },
        )
        self._publicar_telemetry_tick_agora()
        return {
            "ok": True,
            "turno_id": tid,
            "texto_enviado": cmd_final,
            "postura": postura_eff,
            "modo_web": modo_web_eff,
        }

    def abortar_operacao(self, motivo: str = "COMMAND_CENTER_ABORT") -> Dict[str, Any]:
        """
        Executa aborto cooperativo em 1 clique:
        - Sinaliza TelemetriaStream, Processador, Worker, Harness e adaptadores LLM (`contar_cb=False`);
        - Audita `WEB_OPERADOR_ABORT` em `policy_audit_log` e `LoggerOperacionalSessao`;
        - Sincroniza o reset limpo das flags para o próximo turno sem race conditions.
        """
        motivo_limpo = str(motivo or "COMMAND_CENTER_ABORT").strip()[:160]
        eventos_pre_abort: List[Tuple[str, Dict[str, Any]]] = []
        eventos_cancelados_fila: List[Tuple[str, Dict[str, Any]]] = []
        with self._ops_lock:
            if self._encerrado:
                raise ErroConflitoOperacionalWeb(
                    "Bridge operacional já foi encerrado.", codigo="BRIDGE_CLOSED"
                )
            # Drena primeiro respostas já prontas antes de mapear o turno ativo/enfileirado
            evs_pre, _ = self._drenar_respostas_worker_locked()
            eventos_pre_abort.extend(evs_pre)

            self._aborto_em_desarme = True
            self._aborto_iniciado_mono = time.monotonic()
            self._aborto_desarmado_evt.clear()
            em_execucao_antes = bool(self._worker.esta_processando() or self._turno_atual_id is not None)
            descartados_fila = self._worker.descartar_fila_pendente()
            if self._turno_atual_id is None and len(self._turnos_fila_ids) > descartados_fila:
                self._turno_atual_id = self._turnos_fila_ids.popleft()
                rec_atv = self._turnos_por_id.get(self._turno_atual_id)
                if rec_atv is not None and rec_atv.get("status") == "enfileirado":
                    rec_atv["status"] = "executando"
            turno_alvo = self._turno_atual_id
            eventos_cancelados_fila = self._cancelar_turnos_enfileirados_locked()
            delib_cancelada = self._processador.cancelar_deliberacao_pendente()
            self._processador.solicitar_aborto_turno()

        for ev_n, ev_p in eventos_pre_abort:
            self._sse.publicar(ev_n, ev_p)
        for ev_n, ev_p in eventos_cancelados_fila:
            self._sse.publicar(ev_n, ev_p)

        self._telemetria.injetar_sinal_operador("ABORT")
        self._telemetria.emitir(
            NivelTelemetria.ABORT,
            f"[WEB-ABORT] Operação interrompida cooperativamente pelo operador ({motivo_limpo}).",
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

        # Auditoria obrigatória em policy_audit_log + LoggerOperacionalSessao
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
                    "WEB_OPERADOR_ABORT",
                    "command_center",
                    motivo_limpo,
                    detalhe_aud,
                )
            except Exception as exc_lo:
                logger.debug("[WEB-ABORT] Falha ao gravar WEB_OPERADOR_ABORT em JSONL: %s", exc_lo)

        # Aguarda brevemente o worker concluir o unwind do turno abortado para concluir desarme ainda aqui
        deadline = time.monotonic() + 0.35
        while self._worker.esta_processando() and time.monotonic() < deadline:
            time.sleep(0.02)

        eventos_drenados: List[Tuple[str, Dict[str, Any]]] = []
        with self._ops_lock:
            evs, _ = self._drenar_respostas_worker_locked()
            eventos_drenados.extend(evs)
            if not self._worker.esta_processando():
                self._concluir_desarme_aborto_locked()
            desarme_concluido = not self._aborto_em_desarme

        for ev_n, ev_p in eventos_drenados:
            self._sse.publicar(ev_n, ev_p)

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
        """Sincroniza estado em memória da Colônia ou Tríade ML após mutação via REST."""
        t_norm = str(tipo or "").strip().lower()
        if t_norm in ("config", "policy", "colonia"):
            try:
                self._colonia._sincronizar_config_runtime()
            except Exception as exc_c:
                logger.debug("[WEB-OPS] Sincronia config colônia ignorada: %s", exc_c)
        if t_norm in ("ml", "rollback", "murphy"):
            coord = getattr(self._mother, "coordenador_triade", None)
            if coord is not None:
                for getter in ("_obter_yuki_ml", "_obter_nythral_ml", "_obter_murphy_ml"):
                    fn = getattr(coord, getter, None)
                    if callable(fn):
                        motor = fn()
                        if motor is not None and hasattr(motor, "_carregar_do_banco"):
                            try:
                                motor._carregar_do_banco()
                            except Exception as exc_m:
                                logger.debug("[WEB-OPS] Reload ML %s ignorado: %s", getter, exc_m)
        self._publicar_telemetry_tick_agora()

    def obter_contexto_missoes(self) -> Dict[str, Any]:
        """Fornece endpoint/modelo LLM e coordenador ML ativos para o Control Plane de Missões (ADR-050)."""
        adapt = getattr(self._mother, "llm_adapter", None)
        endpoint = str(getattr(adapt, "endpoint", "") or "").strip() or None
        modelo = str(self._modelos.get("principal") or getattr(adapt, "modelo", "") or "").strip()
        coord_ml = getattr(self._mother, "coordenador_ml", None)
        return {
            "ollama_endpoint": endpoint,
            "modelo_sessao_ativo": modelo,
            "coordenador_ml": coord_ml,
        }

    def encerrar(self) -> None:
        """Teardown determinístico em ordem segura com 0 ResourceWarning."""
        with self._ops_lock:
            if self._encerrado:
                return
            self._encerrado = True
            self._parar.set()
            self._aborto_em_desarme = False
            self._aborto_desarmado_evt.set()

        # Desbloqueia eventual inferência ou processo pendente para garantir saída rápida
        try:
            self._processador.solicitar_aborto_turno()
            self._abortar_adaptadores_llm()
        except Exception as exc_ab:
            logger.debug("[WEB-OPS] Desbloqueio durante encerramento ignorado: %s", exc_ab)

        harness = getattr(self._mother, "terminal_harness", None)
        if harness is not None and hasattr(harness, "abortar_execucoes_ativas"):
            try:
                harness.abortar_execucoes_ativas()
            except Exception as exc_h:
                logger.debug("[WEB-OPS] Encerramento de subprocessos do harness ignorado: %s", exc_h)

        if self._thread_bombeamento is not None and self._thread_bombeamento.is_alive():
            self._thread_bombeamento.join(timeout=2.0)
        if self._thread_warmup is not None and self._thread_warmup.is_alive():
            self._thread_warmup.join(timeout=2.0)

        try:
            self._worker.encerrar(timeout_s=3.0)
        except Exception as exc_w:
            logger.debug("[WEB-OPS] Encerramento worker ignorado: %s", exc_w)
        try:
            self._colonia.parar(aguardar_s=4.0)
        except Exception as exc_c:
            logger.debug("[WEB-OPS] Encerramento colônia ignorado: %s", exc_c)
        try:
            if hasattr(self._mother, "vincular_telemetria_stream"):
                self._mother.vincular_telemetria_stream(None)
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
                logger.debug("[WEB-OPS] Fechamento MotherMind ignorado: %s", exc_mf)


__all__ = [
    "BridgeOperacionalWeb",
    "ErroConflitoOperacionalWeb",
]
