"""
Modo Parceira / Despachante Cirúrgico Ad-Hoc da Colônia HIVEMIND (ADR-036).

Responsabilidades:
- Classificação cognitiva de ordens em linguagem natural via modelo leve local do Ollama
  (`qwen2.5-coder:3b`, `format: "json"`, `temperature: 0.1`, `num_predict: 220`,
  `keep_alive: "15m"`), seguindo estritamente a diretriz de Mente IA Ativa (zero listas
  rígidas de regex/if-else fingindo compreensão);
- Roteamento para 4 intenções canônicas:
  1. `EXPLICAR_DOSSIE`: perguntas sobre dossiês existentes, achados `V01+`, decisões da
     Tríade ML ou comparação entre dossiês (`?mode=ro` via `Core/introspecao_cognitiva.py`);
  2. `INSPECIONAR_WEB_JS`: extração pontual de superfície web/SPA/JS/cabeçalhos/comentários
     via `analisar_superficie_web_alvo()` filtrada ao pedido do operador (< 10s);
  3. `EXECUTAR_SONDA_PONTUAL`: verificação/síntese de sonda declarativa isolada sobre um
     endpoint específico via `SintetizadorSondasOllama` + `ProbeRunner` sob `PolicyEngine`;
  4. `AUDITORIA_COMPLETA`: missões amplas/multi-fase encaminhadas ao loop ReAct completo.
- Fallback seguro em caso de indisponibilidade do Ollama ou JSON inválido após 1 tentativa
  (sem travar e sem inventar compreensão simbólica);
- Redação OPSEC (Regra 4) em toda saída, cabeçalho, amostra ou comando `curl` exibido.

Conformidade:
- 100% Python stdlib, zero mocks, zero lógica específica de alvo hardcoded (Regra 5).
"""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass, replace
import http.client
import json
import logging
import os
from pathlib import Path
import re
import shlex
import sqlite3
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

try:
    from Core.analisador_servidor import (
        _montar_comando_curl_reproducao,
        sanitizar_comando_curl_opsec,
    )
    from Core.analise_web_superficie import (
        MODO_WEB_RAPIDA,
        analisar_superficie_web_alvo,
        calibrar_baseline_soft404,
    )
    from Core.introspecao_cognitiva import (
        _abrir_sqlite_ro,
        explicar_dossie,
        formatar_explicacao_terminal,
    )
    from Core.sentinela_vigilia import construir_contexto_passivo_vigilia
    from Core.validacao_controlada import (
        DIRETORIO_SONDAS_PADRAO,
        ProbeRunner,
        SessaoHTTPVerificacao,
        SintetizadorSondasOllama,
        _normalizar_nome_modelo_ollama,
        calcular_sha256_texto,
        carregar_catalogo_sondas,
        redigir_amostra_evidencia,
        redigir_cabecalhos_opsec,
        redigir_estrutura_opsec,
        selecionar_modelo_leve_ollama,
    )
except ImportError:
    from analisador_servidor import (  # type: ignore
        _montar_comando_curl_reproducao,
        sanitizar_comando_curl_opsec,
    )
    from analise_web_superficie import (  # type: ignore
        MODO_WEB_RAPIDA,
        analisar_superficie_web_alvo,
        calibrar_baseline_soft404,
    )
    from introspecao_cognitiva import (  # type: ignore
        _abrir_sqlite_ro,
        explicar_dossie,
        formatar_explicacao_terminal,
    )
    from sentinela_vigilia import construir_contexto_passivo_vigilia  # type: ignore
    from validacao_controlada import (  # type: ignore
        DIRETORIO_SONDAS_PADRAO,
        ProbeRunner,
        SessaoHTTPVerificacao,
        SintetizadorSondasOllama,
        _normalizar_nome_modelo_ollama,
        calcular_sha256_texto,
        carregar_catalogo_sondas,
        redigir_amostra_evidencia,
        redigir_cabecalhos_opsec,
        redigir_estrutura_opsec,
        selecionar_modelo_leve_ollama,
    )

logger = logging.getLogger("Hivemind.DespachanteCirurgico")

INTENCOES_CANONICAS: Tuple[str, ...] = (
    "EXPLICAR_DOSSIE",
    "INSPECIONAR_WEB_JS",
    "EXECUTAR_SONDA_PONTUAL",
    "AUDITORIA_COMPLETA",
)

_RE_ALVO_EXPLICITO_FALLBACK = re.compile(
    r"(?:https?://)?(?:\d{1,3}(?:\.\d{1,3}){3}|localhost)(?::\d{1,5})?",
    re.IGNORECASE,
)
_RE_ACHADO_V = re.compile(r"^V0*(\d+)$", re.IGNORECASE)

_SYSTEM_PROMPT_CLASSIFICADOR: str = (
    "Roteador de intencoes do HIVEMIND. Classifique a ordem do operador em EXATAMENTE 1 JSON compacto de 1 linha.\n"
    "Intencoes validas:\n"
    "- EXPLICAR_DOSSIE: explicar dossie existente, achado V01/V02, decisoes ML ou comparar dossies.\n"
    "- INSPECIONAR_WEB_JS: baixar/inspecionar JS, rotas SPA, endpoints de API, cabecalhos ou comentarios de um host:porta sem auditoria completa.\n"
    "- EXECUTAR_SONDA_PONTUAL: testar ou sintetizar sonda HTTP isolada contra uma rota/endpoint especifico de um alvo.\n"
    "- AUDITORIA_COMPLETA: auditoria completa, varredura de portas, SSH interno ou reconhecimento amplo.\n"
    'Esquema: {"intencao":"...","alvo":"","porta":null,"usar_tls":false,"dossie_id":null,"dossie_id_comparar":null,'
    '"achado_ref":"","rota_alvo":"","filtro":"","filtro_termos":[],"confianca":0.9,"justificativa":""}\n'
    "Regra: para INSPECIONAR_WEB_JS preencha filtro_termos com 2-6 palavras-chave inglesas/portuguesas do tema pedido "
    '(ex: autenticacao -> ["login","auth","password","2fa","token","session"]). '
    "Se a ordem citar lab/container ativo sem IP explicito, use o alvo do Contexto passivo Vigilia se presente.\n"
    "Responda SOMENTE JSON valido em 1 linha."
)

_SYSTEM_PROMPT_SINTESE_DOSSIE: str = (
    "Analista tecnico do HIVEMIND (Regra 4 — zero alucinacao). Responda de forma objetiva em portugues "
    "usando EXCLUSIVAMENTE os fatos reais fornecidos no JSON de evidencias. Nao invente CVEs, rotas, "
    "status HTTP ou credenciais ausentes nos dados. Inclua o comando curl redigido se presente."
)


@dataclass(frozen=True)
class ClassificacaoIntencaoCirurgica:
    """Resultado estruturado da classificação cognitiva de uma ordem em linguagem natural."""

    intencao: str
    alvo: str = ""
    porta: Optional[int] = None
    usar_tls: bool = False
    dossie_id: Optional[int] = None
    dossie_id_comparar: Optional[int] = None
    achado_ref: str = ""
    rota_alvo: str = ""
    filtro: str = ""
    filtro_termos: Tuple[str, ...] = ()
    confianca: float = 0.0
    justificativa: str = ""
    modelo_classificador: str = ""
    latencia_ms: float = 0.0
    fallback_aplicado: bool = False
    erro_classificador: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "intencao": self.intencao,
            "alvo": self.alvo,
            "porta": self.porta,
            "usar_tls": bool(self.usar_tls),
            "dossie_id": self.dossie_id,
            "dossie_id_comparar": self.dossie_id_comparar,
            "achado_ref": self.achado_ref,
            "rota_alvo": self.rota_alvo,
            "filtro": self.filtro,
            "filtro_termos": list(self.filtro_termos),
            "confianca": round(float(self.confianca), 3),
            "justificativa": self.justificativa,
            "modelo_classificador": self.modelo_classificador,
            "latencia_ms": round(float(self.latencia_ms), 2),
            "fallback_aplicado": bool(self.fallback_aplicado),
            "erro_classificador": self.erro_classificador,
        }


@dataclass(frozen=True)
class ResultadoDespachoCirurgico:
    """Resultado consolidado da execução cirúrgica ou encaminhamento para auditoria completa."""

    executado_cirurgicamente: bool
    intencao: str
    sucesso: bool
    bloqueado_politica: bool
    resumo_texto: str
    linhas_detalhe: Tuple[str, ...]
    dados: Dict[str, Any]
    classificacao: ClassificacaoIntencaoCirurgica
    duracao_total_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "executado_cirurgicamente": bool(self.executado_cirurgicamente),
            "intencao": self.intencao,
            "sucesso": bool(self.sucesso),
            "bloqueado_politica": bool(self.bloqueado_politica),
            "resumo_texto": self.resumo_texto,
            "linhas_detalhe": list(self.linhas_detalhe),
            "dados": redigir_estrutura_opsec(self.dados, limite_str=800),
            "classificacao": self.classificacao.to_dict(),
            "duracao_total_ms": round(float(self.duracao_total_ms), 2),
        }


def _parse_alvo_host_porta(
    alvo_raw: str,
    porta_raw: Optional[int] = None,
    usar_tls_raw: bool = False,
) -> Tuple[str, Optional[int], bool, str]:
    """Extrai `(host, porta, usar_tls, rota_embutida)` de um alvo em formato host, host:porta ou URL."""
    s = str(alvo_raw or "").strip()
    usar_tls = bool(usar_tls_raw)
    porta_eff: Optional[int] = None
    if porta_raw is not None:
        try:
            p_int = int(porta_raw)
            if 1 <= p_int <= 65535:
                porta_eff = p_int
        except (TypeError, ValueError):
            porta_eff = None
    if not s:
        return "", porta_eff, usar_tls, ""

    rota_emb = ""
    if "://" in s:
        parsed = urlsplit(s)
        host = str(parsed.hostname or "").strip()
        if parsed.scheme.lower() == "https":
            usar_tls = True
        if parsed.port is not None and porta_eff is None:
            porta_eff = int(parsed.port)
        if parsed.path and parsed.path != "/":
            rota_emb = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    else:
        parte_host = s.split("/", 1)[0].strip()
        if "/" in s:
            resto = "/" + s.split("/", 1)[1].strip()
            if resto != "/":
                rota_emb = resto
        if parte_host.startswith("[") and "]" in parte_host:
            host = parte_host[1 : parte_host.index("]")].strip()
            apos = parte_host[parte_host.index("]") + 1 :].strip()
            if apos.startswith(":") and apos[1:].isdigit() and porta_eff is None:
                porta_eff = int(apos[1:])
        elif parte_host.count(":") == 1 and parte_host.split(":", 1)[1].isdigit():
            host, p_s = parte_host.split(":", 1)
            host = host.strip()
            if porta_eff is None:
                porta_eff = int(p_s)
        else:
            host = parte_host

    if porta_eff in (443, 8443, 8444, 9443):
        usar_tls = True
    return host, porta_eff, usar_tls, rota_emb


def _normalizar_rota_segura(rota: str) -> str:
    s = str(rota or "").strip()
    if not s:
        return ""
    if "://" in s:
        p = urlsplit(s)
        s = (p.path or "/") + (f"?{p.query}" if p.query else "")
    if not s.startswith("/"):
        s = "/" + s
    if ".." in s or "\r" in s or "\n" in s or "\x00" in s:
        return ""
    return s[:256]


def _extrair_int_opcional(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if val > 0 else None
    s = str(val).strip().lstrip("#")
    if s.isdigit():
        n = int(s)
        return n if n > 0 else None
    return None


def _carregar_detalhes_dossie_ro(db_path: str, dossie_id: Optional[int]) -> Optional[Dict[str, Any]]:
    """Carrega dossiê completo em modo `?mode=ro` incluindo `validacoes_ofensivas` e `sintese_llm`."""
    cols = (
        "id, alvo_canonico, modo_interno, status_externo, status_interno, "
        "correlacao_json, sintese_llm, modelo_llm, risco_score, passos_executados, criado_em"
    )
    with closing(_abrir_sqlite_ro(db_path)) as conn:
        existe = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dossie_servidores_alvo'"
        ).fetchone()
        if not existe:
            return None
        if dossie_id is None:
            row = conn.execute(
                f"SELECT {cols} FROM dossie_servidores_alvo ORDER BY id DESC LIMIT 1"
            ).fetchone()
        else:
            row = conn.execute(
                f"SELECT {cols} FROM dossie_servidores_alvo WHERE id = ?",
                (int(dossie_id),),
            ).fetchone()
    if row is None:
        return None
    try:
        corr = json.loads(str(row[5] or "{}"))
        if not isinstance(corr, dict):
            corr = {}
    except json.JSONDecodeError:
        corr = {}
    return {
        "id": int(row[0]),
        "alvo_canonico": str(row[1] or ""),
        "modo_interno": str(row[2] or ""),
        "status_externo": str(row[3] or ""),
        "status_interno": str(row[4] or ""),
        "correlacao": corr,
        "sintese_llm": str(row[6] or ""),
        "modelo_llm": str(row[7] or ""),
        "risco_score": round(float(row[8] or 0.0), 4),
        "passos_executados": int(row[9] or 0),
        "criado_em": str(row[10] or ""),
    }


class DespachanteCirurgico:
    """
    Classificador cognitivo e executor de tarefas cirúrgicas ad-hoc (ADR-036).

    Reutiliza exclusivamente os motores reais da colônia (`introspecao_cognitiva`,
    `analisar_superficie_web_alvo`, `SintetizadorSondasOllama`, `ProbeRunner`, `PolicyEngine`).
    """

    def __init__(
        self,
        *,
        db_path: str = "hivemind.db",
        logs_dir: Optional[Path | str] = None,
        policy_engine: Optional[Any] = None,
        ollama_host: str = "127.0.0.1",
        ollama_porta: int = 11434,
        modelo: str = "auto",
        keep_alive: str = "15m",
        timeout_classificacao_s: float = 25.0,
        timeout_sintese_s: float = 30.0,
        diretorio_sondas: Optional[Path] = None,
        logger_operacional: Optional[Any] = None,
        vigilia_estado_path: Optional[Path | str] = None,
    ) -> None:
        self.db_path = str(db_path or "hivemind.db")
        self.logs_dir = Path(logs_dir) if logs_dir is not None else None
        self.policy_engine = policy_engine
        self.ollama_host = str(ollama_host or "127.0.0.1").strip() or "127.0.0.1"
        self.ollama_porta = int(ollama_porta or 11434)
        self.keep_alive = str(keep_alive or "15m").strip()
        self.timeout_classificacao_s = max(2.0, float(timeout_classificacao_s))
        self.timeout_sintese_s = max(2.0, float(timeout_sintese_s))
        self.diretorio_sondas = Path(diretorio_sondas) if diretorio_sondas is not None else DIRETORIO_SONDAS_PADRAO
        self.logger_operacional = logger_operacional
        self.vigilia_estado_path = Path(vigilia_estado_path) if vigilia_estado_path is not None else None
        self._ultimo_contexto_vigilia: Dict[str, Any] = {}
        mod_in = str(modelo or "").strip()
        self._auto_modelo = (not mod_in or mod_in.lower() == "auto")
        self.modelo = mod_in if not self._auto_modelo else "qwen2.5-coder:3b"

    def resolver_modelo_leve(self) -> str:
        if not self._auto_modelo:
            return self.modelo
        escolhido, _ = selecionar_modelo_leve_ollama(
            self.ollama_host,
            self.ollama_porta,
            modelo_fallback=self.modelo,
            timeout_s=2.5,
        )
        self.modelo = escolhido
        self._auto_modelo = False
        return self.modelo

    def _chamar_ollama_chat(
        self,
        *,
        system_prompt: str,
        mensagens: Sequence[Mapping[str, str]],
        formato_json: bool,
        num_predict: int,
        temperature: float,
        timeout_s: float,
    ) -> Tuple[Optional[str], Optional[str]]:
        conn: Optional[http.client.HTTPConnection] = None
        modelo_eff = self.resolver_modelo_leve()
        corpo_req: Dict[str, Any] = {
            "model": modelo_eff,
            "stream": False,
            "keep_alive": self.keep_alive,
            "messages": [{"role": "system", "content": system_prompt}, *[dict(m) for m in mensagens]],
            "options": {"temperature": float(temperature), "num_predict": int(num_predict)},
        }
        if formato_json:
            corpo_req["format"] = "json"
        try:
            payload = json.dumps(corpo_req, ensure_ascii=False).encode("utf-8")
            conn = http.client.HTTPConnection(self.ollama_host, self.ollama_porta, timeout=float(timeout_s))
            conn.request(
                "POST",
                "/api/chat",
                body=payload,
                headers={"Content-Type": "application/json", "Connection": "close"},
            )
            resp = conn.getresponse()
            raw = resp.read(131072).decode("utf-8", errors="replace")
            if resp.status != 200 or not raw:
                return None, f"Ollama HTTP {resp.status}"
            env = json.loads(raw)
            conteudo = str((env.get("message") or {}).get("content") or "").strip()
            if not conteudo:
                return None, "Resposta vazia do Ollama"
            return conteudo, None
        except (OSError, http.client.HTTPException, ValueError, TypeError) as exc:
            logger.debug("[DESPACHANTE] Falha ao consultar Ollama (%s): %s", modelo_eff, exc)
            return None, str(exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError as exc_c:
                    logger.debug("[DESPACHANTE] Fechamento conexão Ollama ignorado: %s", exc_c)

    def _validar_json_classificacao(
        self,
        raw_txt: str,
        *,
        modelo: str,
        latencia_ms: float,
    ) -> Tuple[Optional[ClassificacaoIntencaoCirurgica], Optional[str]]:
        try:
            obj = json.loads(raw_txt)
        except json.JSONDecodeError as exc:
            return None, f"JSON invalido: {exc}"
        if not isinstance(obj, Mapping):
            return None, "Resposta nao e um objeto JSON"
        intencao_raw = str(obj.get("intencao") or "").strip().upper()
        if intencao_raw not in INTENCOES_CANONICAS:
            return None, f"intencao '{intencao_raw}' fora de {list(INTENCOES_CANONICAS)}"

        alvo_raw = str(obj.get("alvo") or "").strip()
        porta_in = _extrair_int_opcional(obj.get("porta"))
        tls_in = bool(obj.get("usar_tls", False))
        host, porta_eff, usar_tls, rota_emb = _parse_alvo_host_porta(alvo_raw, porta_in, tls_in)
        alvo_norm = f"{host}:{porta_eff}" if (host and porta_eff is not None) else host

        rota_raw = str(obj.get("rota_alvo") or "").strip() or rota_emb
        rota_norm = _normalizar_rota_segura(rota_raw) if rota_raw else ""

        achado_raw = str(obj.get("achado_ref") or "").strip().upper()
        m_v = _RE_ACHADO_V.match(achado_raw)
        achado_norm = f"V{int(m_v.group(1)):02d}" if m_v else achado_raw[:24]

        termos_raw = obj.get("filtro_termos")
        termos_limpos: List[str] = []
        if isinstance(termos_raw, (list, tuple)):
            for t in termos_raw[:8]:
                ts = str(t or "").strip().lower()
                if ts and ts not in termos_limpos:
                    termos_limpos.append(ts[:40])
        filtro_str = str(obj.get("filtro") or "").strip().lower()[:48]
        if filtro_str and filtro_str not in ("todos", "all", "nenhum", "none") and filtro_str not in termos_limpos:
            termos_limpos.insert(0, filtro_str)

        try:
            conf = max(0.0, min(1.0, float(obj.get("confianca", 0.8) or 0.8)))
        except (TypeError, ValueError):
            conf = 0.8

        return (
            ClassificacaoIntencaoCirurgica(
                intencao=intencao_raw,
                alvo=alvo_norm,
                porta=porta_eff,
                usar_tls=usar_tls,
                dossie_id=_extrair_int_opcional(obj.get("dossie_id")),
                dossie_id_comparar=_extrair_int_opcional(obj.get("dossie_id_comparar")),
                achado_ref=achado_norm,
                rota_alvo=rota_norm,
                filtro=filtro_str,
                filtro_termos=tuple(termos_limpos[:8]),
                confianca=conf,
                justificativa=redigir_amostra_evidencia(str(obj.get("justificativa") or ""), limite=140),
                modelo_classificador=modelo,
                latencia_ms=round(latencia_ms, 2),
                fallback_aplicado=False,
                erro_classificador="",
            ),
            None,
        )

    def _construir_fallback_seguro(
        self,
        ordem: str,
        *,
        erro: str,
        modelo: str,
        latencia_ms: float,
    ) -> ClassificacaoIntencaoCirurgica:
        """Fallback seguro sem fingir cognição: encaminha para AUDITORIA_COMPLETA (se houver alvo) ou CONSULTA_GERAL."""
        m_alvo = _RE_ALVO_EXPLICITO_FALLBACK.search(str(ordem or ""))
        if m_alvo is not None:
            host, porta, tls, _ = _parse_alvo_host_porta(m_alvo.group(0))
            alvo_fb = f"{host}:{porta}" if (host and porta is not None) else host
            return ClassificacaoIntencaoCirurgica(
                intencao="AUDITORIA_COMPLETA",
                alvo=alvo_fb,
                porta=porta,
                usar_tls=tls,
                confianca=0.0,
                justificativa="Fallback seguro por indisponibilidade/erro do classificador leve.",
                modelo_classificador=modelo,
                latencia_ms=round(latencia_ms, 2),
                fallback_aplicado=True,
                erro_classificador=redigir_amostra_evidencia(erro, limite=140),
            )
        return ClassificacaoIntencaoCirurgica(
            intencao="CONSULTA_GERAL",
            confianca=0.0,
            justificativa="Fallback consultivo seguro por indisponibilidade/erro do classificador leve.",
            modelo_classificador=modelo,
            latencia_ms=round(latencia_ms, 2),
            fallback_aplicado=True,
            erro_classificador=redigir_amostra_evidencia(erro, limite=140),
        )

    def classificar_ordem(self, ordem: str) -> ClassificacaoIntencaoCirurgica:
        """Classifica a ordem natural do operador via modelo leve local com 1 retry em caso de JSON inválido."""
        t0 = time.perf_counter()
        ordem_limpa = str(ordem or "").strip()
        modelo_eff = self.resolver_modelo_leve()
        if not ordem_limpa:
            return self._construir_fallback_seguro(
                "", erro="Ordem vazia.", modelo=modelo_eff, latencia_ms=0.0
            )

        ctx_vig = construir_contexto_passivo_vigilia(self.vigilia_estado_path)
        self._ultimo_contexto_vigilia = ctx_vig
        conteudo_user = f"Ordem do operador: {ordem_limpa}"
        if ctx_vig.get("disponivel") and ctx_vig.get("texto_compacto"):
            conteudo_user = f"{conteudo_user}\n{ctx_vig['texto_compacto']}"

        msgs: List[Dict[str, str]] = [
            {"role": "user", "content": conteudo_user}
        ]
        raw1, err1 = self._chamar_ollama_chat(
            system_prompt=_SYSTEM_PROMPT_CLASSIFICADOR,
            mensagens=msgs,
            formato_json=True,
            num_predict=220,
            temperature=0.1,
            timeout_s=self.timeout_classificacao_s,
        )
        if raw1 is None:
            return self._construir_fallback_seguro(
                ordem_limpa,
                erro=err1 or "Ollama indisponivel",
                modelo=modelo_eff,
                latencia_ms=(time.perf_counter() - t0) * 1000.0,
            )

        classif, err_val = self._validar_json_classificacao(
            raw1,
            modelo=modelo_eff,
            latencia_ms=(time.perf_counter() - t0) * 1000.0,
        )
        if classif is not None:
            return classif

        # Se o endpoint respondeu com envelope ReAct (`modo` sem `intencao`), cai direto no fallback seguro sem retry
        try:
            obj_raw1 = json.loads(raw1)
            if isinstance(obj_raw1, Mapping) and "modo" in obj_raw1 and "intencao" not in obj_raw1:
                return self._construir_fallback_seguro(
                    ordem_limpa,
                    erro=err_val or "envelope ReAct sem intencao",
                    modelo=modelo_eff,
                    latencia_ms=(time.perf_counter() - t0) * 1000.0,
                )
        except json.JSONDecodeError:
            logger.debug("[DESPACHANTE] Resposta inicial não JSON; iniciando 1 tentativa de autocorreção.")

        # 1 tentativa de autocorreção de esquema JSON
        msgs_retry = [
            {"role": "user", "content": conteudo_user},
            {"role": "assistant", "content": raw1[:600]},
            {
                "role": "user",
                "content": f"Erro de esquema ({err_val}). Retorne APENAS JSON valido em 1 linha com intencao em {list(INTENCOES_CANONICAS)}.",
            },
        ]
        raw2, err2 = self._chamar_ollama_chat(
            system_prompt=_SYSTEM_PROMPT_CLASSIFICADOR,
            mensagens=msgs_retry,
            formato_json=True,
            num_predict=220,
            temperature=0.1,
            timeout_s=self.timeout_classificacao_s,
        )
        if raw2 is not None:
            classif2, err_val2 = self._validar_json_classificacao(
                raw2,
                modelo=modelo_eff,
                latencia_ms=(time.perf_counter() - t0) * 1000.0,
            )
            if classif2 is not None:
                return classif2
            err_final = err_val2 or err_val or "esquema invalido"
        else:
            err_final = err2 or err_val or "retry indisponivel"

        return self._construir_fallback_seguro(
            ordem_limpa,
            erro=err_final,
            modelo=modelo_eff,
            latencia_ms=(time.perf_counter() - t0) * 1000.0,
        )

    def _executar_explicar_dossie(
        self,
        classif: ClassificacaoIntencaoCirurgica,
        ordem_original: str,
        *,
        usar_sintese_llm: bool = True,
    ) -> ResultadoDespachoCirurgico:
        """Consulta `introspecao_cognitiva` e `dossie_servidores_alvo` (?mode=ro) e responde fundamentado (Regra 4)."""
        t0 = time.perf_counter()
        try:
            dossie_full = _carregar_detalhes_dossie_ro(self.db_path, classif.dossie_id)
            if dossie_full is None:
                msg = (
                    f"[PARCEIRA:EXPLICAR] Dossiê #{classif.dossie_id} não encontrado em '{self.db_path}'."
                    if classif.dossie_id is not None
                    else f"[PARCEIRA:EXPLICAR] Nenhum dossiê persistido em '{self.db_path}'."
                )
                return ResultadoDespachoCirurgico(
                    executado_cirurgicamente=True,
                    intencao="EXPLICAR_DOSSIE",
                    sucesso=False,
                    bloqueado_politica=False,
                    resumo_texto=msg,
                    linhas_detalhe=(),
                    dados={"erro": msg},
                    classificacao=classif,
                    duracao_total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

            did = int(dossie_full["id"])
            rel_intro = explicar_dossie(
                self.db_path,
                dossie_id=did,
                logs_dir=self.logs_dir,
                ultima=False,
            )
            corr = dossie_full["correlacao"]
            validacoes_raw = corr.get("validacoes_ofensivas") if isinstance(corr.get("validacoes_ofensivas"), list) else []
            provas_verificadas = [
                dict(v) for v in validacoes_raw
                if isinstance(v, Mapping) and bool(v.get("verificada", v.get("verificado", True)))
            ]

            achado_foco: Optional[Dict[str, Any]] = None
            curl_foco = ""
            if classif.achado_ref:
                m_v = _RE_ACHADO_V.match(classif.achado_ref)
                if m_v is not None:
                    idx_v = int(m_v.group(1)) - 1
                    if 0 <= idx_v < len(provas_verificadas):
                        pv = provas_verificadas[idx_v]
                        curl_foco = _montar_comando_curl_reproducao(pv, dossie_full["alvo_canonico"])
                        achado_foco = redigir_estrutura_opsec(
                            {
                                "codigo": f"V{idx_v + 1:02d}",
                                "categoria": str(pv.get("categoria_no") or ""),
                                "vetor": str(pv.get("vetor") or ""),
                                "metodo": str(pv.get("metodo_http") or "GET"),
                                "endpoint": str(pv.get("endpoint") or ""),
                                "alvo": str(pv.get("alvo") or dossie_full["alvo_canonico"]),
                                "porta": int(pv.get("porta", 0) or 0),
                                "status_http": int(pv.get("status_http", 0) or 0),
                                "evidencia_sha256": str(pv.get("evidencia_sha256") or ""),
                                "canary_redigido": str(pv.get("canary_redigido") or ""),
                                "detalhe": str(pv.get("detalhe") or ""),
                                "coletado_em": str(pv.get("coletado_em") or ""),
                                "curl_redigido": curl_foco,
                            },
                            limite_str=320,
                        )

            comparacao: Optional[Dict[str, Any]] = None
            if classif.dossie_id_comparar is not None and classif.dossie_id_comparar != did:
                outro = _carregar_detalhes_dossie_ro(self.db_path, classif.dossie_id_comparar)
                if outro is not None:
                    rel_outro = explicar_dossie(
                        self.db_path,
                        dossie_id=int(outro["id"]),
                        logs_dir=self.logs_dir,
                        ultima=False,
                    )
                    comparacao = {
                        "dossie_a": did,
                        "dossie_b": int(outro["id"]),
                        "delta_risco": round(float(dossie_full["risco_score"]) - float(outro["risco_score"]), 4),
                        "delta_duracao_s": round(
                            float(rel_intro["resumo"]["duracao_s"]) - float(rel_outro["resumo"]["duracao_s"]), 2
                        ),
                        "passos_a": dossie_full["passos_executados"],
                        "passos_b": outro["passos_executados"],
                        "provas_a": rel_intro["resumo"]["provas_verificadas"],
                        "provas_b": rel_outro["resumo"]["provas_verificadas"],
                    }

            evidencias_factuais: Dict[str, Any] = {
                "dossie_id": did,
                "alvo": dossie_full["alvo_canonico"],
                "session_id": rel_intro["resumo"].get("session_id"),
                "risco_score": dossie_full["risco_score"],
                "passos_executados": dossie_full["passos_executados"],
                "provas_verificadas_qtd": len(provas_verificadas),
                "sintese_dossie": redigir_amostra_evidencia(dossie_full["sintese_llm"], limite=320),
                "diagnostico_validacao": rel_intro["diagnostico_validacao_declarativa"],
                "gargalos": rel_intro["gargalos_e_alertas"],
            }
            if achado_foco is not None:
                evidencias_factuais["achado_foco"] = achado_foco
            else:
                evidencias_factuais["fichas_verificadas"] = [
                    {
                        "codigo": f"V{i:02d}",
                        "categoria": str(p.get("categoria_no") or ""),
                        "vetor": str(p.get("vetor") or ""),
                        "endpoint": str(p.get("endpoint") or ""),
                        "status_http": int(p.get("status_http", 0) or 0),
                        "sha256_prefix": str(p.get("evidencia_sha256") or "")[:16],
                    }
                    for i, p in enumerate(provas_verificadas[:6], 1)
                ]
            if comparacao is not None:
                evidencias_factuais["comparacao"] = comparacao

            evidencias_seguras = redigir_estrutura_opsec(evidencias_factuais, limite_str=360)

            explicacao_llm = ""
            if usar_sintese_llm:
                payload_sint = (
                    {
                        "dossie_id": did,
                        "alvo": dossie_full["alvo_canonico"],
                        "risco_score": dossie_full["risco_score"],
                        "achado_foco": evidencias_seguras.get("achado_foco"),
                    }
                    if achado_foco is not None and comparacao is None
                    else evidencias_seguras
                )
                prompt_exp = (
                    f"Pergunta: {ordem_original}\n"
                    f"Evidencias verificadas (Regra 4):\n"
                    f"{json.dumps(payload_sint, ensure_ascii=False, separators=(',', ':'))[:1600]}"
                )
                txt_llm, _ = self._chamar_ollama_chat(
                    system_prompt=_SYSTEM_PROMPT_SINTESE_DOSSIE,
                    mensagens=[{"role": "user", "content": prompt_exp}],
                    formato_json=False,
                    num_predict=140,
                    temperature=0.1,
                    timeout_s=self.timeout_sintese_s,
                )
                if txt_llm:
                    explicacao_llm = redigir_amostra_evidencia(txt_llm, limite=1400)

            linhas: List[str] = []
            if achado_foco is not None:
                resumo_cab = (
                    f"[PARCEIRA:EXPLICAR] Dossiê #{did} · {achado_foco['codigo']} "
                    f"({achado_foco['categoria']}: {achado_foco['vetor']}) em "
                    f"{achado_foco['metodo']} {achado_foco['endpoint']} [HTTP {achado_foco['status_http']}]"
                )
                linhas.append(f"SHA-256 Evidência : {achado_foco['evidencia_sha256'][:16]}...")
                linhas.append(f"Amostra (Regra 4) : {achado_foco['canary_redigido']}")
                linhas.append(f"Reprodução (OPSEC): {achado_foco['curl_redigido']}")
            else:
                resumo_cab = (
                    f"[PARCEIRA:EXPLICAR] Dossiê #{did} | Alvo={dossie_full['alvo_canonico']} | "
                    f"Risco={dossie_full['risco_score']:.4f} | Provas={len(provas_verificadas)} | "
                    f"Sessão={rel_intro['resumo'].get('session_id') or '-'}"
                )
                linhas.extend(formatar_explicacao_terminal(rel_intro).splitlines()[1:6])

            if explicacao_llm:
                linhas.append("")
                linhas.append(f"Análise ({self.modelo}): {explicacao_llm}")

            dados_out = {
                "dossie_id": did,
                "session_id": rel_intro["resumo"].get("session_id"),
                "achado_foco": achado_foco,
                "comparacao": comparacao,
                "explicacao": explicacao_llm or resumo_cab,
                "introspecao_resumo": rel_intro["resumo"],
                "evidencias_factuais": evidencias_seguras,
            }
            return ResultadoDespachoCirurgico(
                executado_cirurgicamente=True,
                intencao="EXPLICAR_DOSSIE",
                sucesso=True,
                bloqueado_politica=False,
                resumo_texto=resumo_cab,
                linhas_detalhe=tuple(linhas),
                dados=dados_out,
                classificacao=classif,
                duracao_total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        except (FileNotFoundError, LookupError, sqlite3.Error, ValueError, OSError) as exc:
            msg_e = f"[PARCEIRA:EXPLICAR-ERRO] {exc}"
            return ResultadoDespachoCirurgico(
                executado_cirurgicamente=True,
                intencao="EXPLICAR_DOSSIE",
                sucesso=False,
                bloqueado_politica=False,
                resumo_texto=msg_e,
                linhas_detalhe=(),
                dados={"erro": str(exc)},
                classificacao=classif,
                duracao_total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    def _executar_inspecao_web_js(
        self,
        classif: ClassificacaoIntencaoCirurgica,
        ordem_original: str,
    ) -> ResultadoDespachoCirurgico:
        """Executa extração direcionada de superfície web/SPA/JS (< 10s) sob `PolicyEngine` e Regra 4."""
        t0 = time.perf_counter()
        host, porta, usar_tls, rota_emb = _parse_alvo_host_porta(
            classif.alvo, classif.porta, classif.usar_tls
        )
        if not host:
            m_fb = _RE_ALVO_EXPLICITO_FALLBACK.search(str(ordem_original or ""))
            if m_fb is not None:
                host, porta, usar_tls, rota_emb = _parse_alvo_host_porta(m_fb.group(0))
        if not host:
            msg = "[PARCEIRA:WEB-JS] Nenhum host/porta identificado na ordem. Informe ex.: `127.0.0.1:3000`."
            return ResultadoDespachoCirurgico(
                executado_cirurgicamente=True,
                intencao="INSPECIONAR_WEB_JS",
                sucesso=False,
                bloqueado_politica=False,
                resumo_texto=msg,
                linhas_detalhe=(),
                dados={"erro": msg},
                classificacao=classif,
                duracao_total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        porta_eff = porta if porta is not None else (443 if usar_tls else 80)
        rotas_ex: Tuple[str, ...] = (rota_emb,) if rota_emb else ()
        if classif.rota_alvo and classif.rota_alvo not in rotas_ex:
            rotas_ex = (*rotas_ex, classif.rota_alvo)

        res_web = analisar_superficie_web_alvo(
            host,
            int(porta_eff),
            usar_tls=usar_tls,
            modo_web=MODO_WEB_RAPIDA,
            rotas_extras=rotas_ex,
            policy_engine=self.policy_engine,
            escopo_pinado=frozenset({host}),
            timeout_s=3.0,
        )
        if res_web.bloqueado_por_politica:
            msg_blq = f"[PARCEIRA:WEB-JS-BLOQUEADO] {res_web.motivo_bloqueio}"
            return ResultadoDespachoCirurgico(
                executado_cirurgicamente=True,
                intencao="INSPECIONAR_WEB_JS",
                sucesso=False,
                bloqueado_politica=True,
                resumo_texto=msg_blq,
                linhas_detalhe=(),
                dados={"bloqueado_por_politica": True, "motivo": res_web.motivo_bloqueio},
                classificacao=classif,
                duracao_total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        fp = res_web.fluxo_profundo if isinstance(res_web.fluxo_profundo, Mapping) else {}
        bundles_js = [str(b) for b in (fp.get("bundles_js_analisados") or res_web.scripts_js or ()) if str(b).strip()]
        rotas_spa_all = [str(r) for r in (fp.get("rotas_spa") or ()) if str(r).strip()]
        endpoints_raw = fp.get("endpoints_js") if isinstance(fp.get("endpoints_js"), list) else []
        endpoints_all: List[Dict[str, Any]] = []
        vistos_ep: set[Tuple[str, str]] = set()
        for ep in endpoints_raw:
            if not isinstance(ep, Mapping):
                continue
            met = str(ep.get("metodo_inferido") or ep.get("metodo") or "GET").upper()
            rota_e = str(ep.get("rota") or "").strip()
            if not rota_e or (met, rota_e) in vistos_ep:
                continue
            vistos_ep.add((met, rota_e))
            endpoints_all.append(
                {
                    "metodo": met,
                    "rota": redigir_amostra_evidencia(rota_e, limite=140),
                    "origem": str(ep.get("origem_pagina") or ""),
                    "parametros": [str(p) for p in (ep.get("parametros_query") or ())[:6]],
                }
            )
        headers_inf = [redigir_amostra_evidencia(str(h), limite=140) for h in (fp.get("headers_informativos") or ())[:15]]
        comentarios = [
            redigir_amostra_evidencia(str(c), limite=140)
            for c in ([*(fp.get("comentarios_dev") or ()), *res_web.comentarios_sensiveis])[:12]
        ]

        termos = [t.lower() for t in classif.filtro_termos if t and t not in ("todos", "all", "nenhum", "none")]

        def _casa_termos(texto: str) -> bool:
            if not termos:
                return True
            low = texto.lower()
            return any(tok in low for tok in termos)

        endpoints_filt = [
            e for e in endpoints_all if _casa_termos(f"{e['metodo']} {e['rota']} {' '.join(e['parametros'])}")
        ]
        rotas_spa_filt = [r for r in rotas_spa_all if _casa_termos(r)]

        filtro_lbl = f"filtro={termos}" if termos else "sem filtro"
        resumo = (
            f"[PARCEIRA:WEB-JS] {host}:{porta_eff} ({'https' if usar_tls else 'http'}) | "
            f"bundles_js={len(bundles_js)} | endpoints_js={len(endpoints_filt)}/{len(endpoints_all)} | "
            f"rotas_spa={len(rotas_spa_filt)}/{len(rotas_spa_all)} ({filtro_lbl})"
        )
        linhas: List[str] = []
        if bundles_js:
            linhas.append(f"Bundles JS ({len(bundles_js)}): {', '.join(bundles_js[:8])}")
        if endpoints_filt:
            linhas.append(f"Endpoints JS ({len(endpoints_filt)}):")
            for ep_f in endpoints_filt[:25]:
                linhas.append(f"  - {ep_f['metodo']} {ep_f['rota']} ({ep_f['origem'] or 'js'})")
        elif endpoints_all:
            linhas.append(f"Nenhum endpoint JS casou com {termos} (total extraído={len(endpoints_all)}).")
        if rotas_spa_filt:
            linhas.append(f"Rotas SPA ({len(rotas_spa_filt)}): {', '.join(rotas_spa_filt[:20])}")
        if headers_inf and (not termos or any(t in ("header", "headers", "cabecalho", "cabecalhos", "cors", "csp") for t in termos)):
            linhas.append(f"Headers Informativos: {'; '.join(headers_inf[:8])}")
        if comentarios and (not termos or any(t in ("comentario", "comentarios", "comment", "dev", "todo") for t in termos)):
            linhas.append(f"Comentários (Regra 4): {'; '.join(comentarios[:5])}")

        dados_out = redigir_estrutura_opsec(
            {
                "alvo": host,
                "porta": int(porta_eff),
                "usar_tls": usar_tls,
                "filtro_termos": termos,
                "bundles_js": bundles_js[:20],
                "total_endpoints_js": len(endpoints_all),
                "endpoints_filtrados": endpoints_filt[:50],
                "total_rotas_spa": len(rotas_spa_all),
                "rotas_spa_filtradas": rotas_spa_filt[:40],
                "headers_informativos": headers_inf,
                "comentarios_redigidos": comentarios,
                "rotas_descobertas_qtd": len(res_web.rotas_descobertas),
            },
            limite_str=300,
        )
        return ResultadoDespachoCirurgico(
            executado_cirurgicamente=True,
            intencao="INSPECIONAR_WEB_JS",
            sucesso=True,
            bloqueado_politica=False,
            resumo_texto=resumo,
            linhas_detalhe=tuple(linhas),
            dados=dados_out,
            classificacao=classif,
            duracao_total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    def _executar_sonda_pontual(
        self,
        classif: ClassificacaoIntencaoCirurgica,
        ordem_original: str,
        *,
        persistir_sintetizadas: bool = False,
    ) -> ResultadoDespachoCirurgico:
        """Executa verificação declarativa pontual (`SintetizadorSondasOllama` + `ProbeRunner`) sob `PolicyEngine`."""
        t0 = time.perf_counter()
        host, porta, usar_tls, rota_emb = _parse_alvo_host_porta(
            classif.alvo, classif.porta, classif.usar_tls
        )
        if not host:
            m_fb = _RE_ALVO_EXPLICITO_FALLBACK.search(str(ordem_original or ""))
            if m_fb is not None:
                host, porta, usar_tls, rota_emb = _parse_alvo_host_porta(m_fb.group(0))
        rota = _normalizar_rota_segura(classif.rota_alvo or rota_emb or "/")
        if not host or not rota:
            msg = "[PARCEIRA:SONDA] Informe alvo e rota válidos (ex.: `127.0.0.1:3000` e `/metrics`)."
            return ResultadoDespachoCirurgico(
                executado_cirurgicamente=True,
                intencao="EXECUTAR_SONDA_PONTUAL",
                sucesso=False,
                bloqueado_politica=False,
                resumo_texto=msg,
                linhas_detalhe=(),
                dados={"erro": msg},
                classificacao=classif,
                duracao_total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        porta_eff = porta if porta is not None else (443 if usar_tls else 80)

        runner = ProbeRunner(
            policy_engine=self.policy_engine,
            diretorio_sondas=self.diretorio_sondas,
            timeout_padrao_s=4.0,
        )
        perm, mot_pol, to_eff = runner._avaliar_politica(host, int(porta_eff))
        if not perm:
            msg_blq = f"[PARCEIRA:SONDA-BLOQUEADA] {mot_pol}"
            return ResultadoDespachoCirurgico(
                executado_cirurgicamente=True,
                intencao="EXECUTAR_SONDA_PONTUAL",
                sucesso=False,
                bloqueado_politica=True,
                resumo_texto=msg_blq,
                linhas_detalhe=(),
                dados={"bloqueado_por_politica": True, "motivo": mot_pol},
                classificacao=classif,
                duracao_total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        # 1) Observação controlada única da rota alvo (status HTTP real, content-type, digest SHA-256)
        sess = SessaoHTTPVerificacao()
        st_obs, hdrs_obs, _, corpo_b, corpo_txt, err_obs = sess.requisitar(
            host,
            int(porta_eff),
            "GET",
            rota,
            headers={"Accept": "application/json, text/plain, */*"},
            usar_tls=usar_tls,
            timeout_s=to_eff,
        )
        hdrs_red = redigir_cabecalhos_opsec(hdrs_obs)
        ct_obs = str(hdrs_obs.get("content-type") or "").split(";", 1)[0].strip()
        sha_obs = calcular_sha256_texto(corpo_txt) if corpo_txt else ""
        amostra_obs = redigir_amostra_evidencia(corpo_txt[:140], limite=96)

        # 2) Síntese + execução de sonda declarativa pontual via SintetizadorSondasOllama + ProbeRunner
        contexto_pontual: Dict[str, Any] = {
            "rotas_descobertas": [rota],
            "endpoints_js": [{"metodo": "GET", "rota": rota}],
            "achados_web": [f"HTTP {st_obs} em {rota} ({ct_obs or 'desconhecido'})"] if st_obs > 0 else [],
            "rotas_spa": [],
        }
        specs_cat, _ = carregar_catalogo_sondas(self.diretorio_sondas)
        base_s404 = calibrar_baseline_soft404(
            host,
            int(porta_eff),
            usar_tls=usar_tls,
            timeout_s=min(2.0, to_eff),
            policy_engine=self.policy_engine,
            escopo_pinado=frozenset({host}),
            ferramenta="validador_ofensivo",
            consumir_cota=False,
        )
        from Core.validacao_controlada import (
            ENV_TIMEOUT_SINTETIZADOR_S,
            avaliar_conselho_sondas_declarativas,
            extrair_memoria_negativa_probes,
            resolver_timeout_sintetizador_s,
        )

        ja_falhou_ini = [f"GET {rota}:{st_obs}"] if st_obs in (401, 403, 404, 405) else []
        sint = SintetizadorSondasOllama(
            ollama_host=self.ollama_host,
            ollama_porta=self.ollama_porta,
            modelo=self.resolver_modelo_leve(),
            keep_alive=self.keep_alive,
            auto_selecionar_modelo=False,
            modo_divergente=True,
        )
        env_to_sint = str(os.environ.get(ENV_TIMEOUT_SINTETIZADOR_S, "") or "").strip()
        if env_to_sint:
            timeout_sint_pontual: Optional[float] = None
        else:
            to_padrao_sint, _ = resolver_timeout_sintetizador_s()
            timeout_sint_pontual = max(to_padrao_sint, float(self.timeout_sintese_s))
        specs_prop, n_inv, errs_sint = sint.propor_sondas(
            contexto_pontual,
            ids_existentes=[s.id for s in specs_cat],
            memoria_negativa=ja_falhou_ini,
            max_sondas=2,
            timeout_s=timeout_sint_pontual,
            modo_divergente=True,
            exemplos_aprovados=specs_cat,
        )

        trace_probes: List[Dict[str, Any]] = []
        provas_conf: List[Dict[str, Any]] = []
        conselho_pontual: List[Dict[str, Any]] = []
        segs_pontuais: set[str] = set(sess.segredos_em_memoria())
        cands_p = avaliar_conselho_sondas_declarativas(specs_prop, host)
        for cand_p in cands_p:
            sp = cand_p["spec"]
            sig_p = cand_p["sig"]
            pont_p = cand_p["pontuacao"]
            idx_tp = len(trace_probes)
            sess_cand = sess.clonar_limpa(manter_cookies=bool(getattr(sp, "manter_cookies", True)))
            pvs, _, _, _ = runner.executar_sonda(
                sp,
                host,
                int(porta_eff),
                usar_tls=usar_tls,
                delay_s=float(cand_p["delay_s_murphy"]),
                contexto_alvo=contexto_pontual,
                sessao=sess_cand,
                baseline_soft404=base_s404,
                trace_execucoes=trace_probes,
                origem_sonda="sintetizada",
            )
            segs_pontuais.update(sess_cand.segredos_em_memoria())
            for item_tp in trace_probes[idx_tp:]:
                item_tp["assinatura_estrutural"] = sig_p.chave
                item_tp["usa_autenticacao"] = bool(sig_p.usa_autenticacao)
                item_tp["b_nov"] = float(pont_p["b_nov"])
                item_tp["decisao_murphy"] = str(cand_p["decisao_murphy"])
            for pv in pvs:
                pv_d = pv.to_dict()
                pv_d["curl_redigido"] = _montar_comando_curl_reproducao(pv_d, host)
                provas_conf.append(pv_d)
            persist_ok = False
            if pvs and persistir_sintetizadas:
                from Core.validacao_controlada import persistir_sonda_sintetizada

                persistir_sonda_sintetizada(sp, diretorio=self.diretorio_sondas)
                persist_ok = True
            conselho_pontual.append(
                {
                    "sonda_id": sp.id,
                    "assinatura_estrutural": sig_p.chave,
                    "usa_autenticacao": bool(sig_p.usa_autenticacao),
                    "r_beta": float(pont_p["r_beta"]),
                    "b_nov": float(pont_p["b_nov"]),
                    "score_cand": float(pont_p["score_cand"]),
                    "decisao_murphy": str(cand_p["decisao_murphy"]),
                    "confirmada": bool(pvs),
                    "persistida": persist_ok,
                }
            )
        mem_neg_p = list(extrair_memoria_negativa_probes(trace_probes, limite=6))

        curl_obs = _montar_comando_curl_reproducao(
            {
                "metodo_http": "GET",
                "alvo": host,
                "porta": int(porta_eff),
                "endpoint": rota,
                "usar_tls": usar_tls,
                "headers_redigidos": (("Accept", "application/json, text/plain, */*"),),
            },
            host,
        )
        curl_final = sanitizar_comando_curl_opsec(
            provas_conf[0]["curl_redigido"] if provas_conf else curl_obs
        )

        resumo = (
            f"[PARCEIRA:SONDA] GET {host}:{porta_eff}{rota} -> HTTP {st_obs} "
            f"({ct_obs or '-'}, {len(corpo_b)}B) | provas_confirmadas={len(provas_conf)} | "
            f"sondas_sint={len(specs_prop)} esq_inv={n_inv}"
        )
        linhas = [
            f"Status Observado  : HTTP {st_obs} | Content-Type={ct_obs or '-'} | Tamanho={len(corpo_b)}B",
            f"SHA-256 Resposta  : {sha_obs[:16] if sha_obs else '-'}",
            f"Amostra (Regra 4) : {amostra_obs or '(vazio)'}",
            f"Reprodução (OPSEC): {curl_final}",
        ]
        if err_obs:
            linhas.append(f"Erro Rede         : {redigir_amostra_evidencia(err_obs, limite=120)}")
        if provas_conf:
            p0 = provas_conf[0]
            linhas.append(
                f"Prova Confirmada  : {p0['categoria_no']} ({p0['vetor']}) sha256={str(p0['evidencia_sha256'])[:16]}"
            )
        elif trace_probes:
            t0_p = trace_probes[0]
            linhas.append(
                f"Probe Sintetizada : {t0_p['sonda_id']} -> HTTP {t0_p['status_http']} ({t0_p['motivo']})"
            )

        from Core.validacao_controlada import redigir_estrutura_com_segredos

        dados_out = redigir_estrutura_com_segredos(
            {
                "alvo": host,
                "porta": int(porta_eff),
                "usar_tls": usar_tls,
                "rota": rota,
                "status_http_observado": int(st_obs),
                "content_type": ct_obs,
                "tamanho_bytes": len(corpo_b),
                "evidencia_sha256": sha_obs,
                "amostra_redigida": amostra_obs,
                "headers_redigidos": [[k, v] for k, v in hdrs_red[:12]],
                "curl_redigido": curl_final,
                "provas_verificadas": provas_conf,
                "resultado_probes": trace_probes[:10],
                "conselho_candidatas": conselho_pontual,
                "memoria_negativa_sessao": mem_neg_p,
                "trace_sintetizador": {
                    **dict(sint.ultimo_trace_sintese),
                    "conselho_candidatas": conselho_pontual,
                    "memoria_negativa_sessao": mem_neg_p,
                },
                "erros_sintese": list(errs_sint)[:5],
            },
            segs_pontuais,
            limite_str=360,
        )
        return ResultadoDespachoCirurgico(
            executado_cirurgicamente=True,
            intencao="EXECUTAR_SONDA_PONTUAL",
            sucesso=(st_obs > 0 and not err_obs),
            bloqueado_politica=False,
            resumo_texto=resumo,
            linhas_detalhe=tuple(linhas),
            dados=dados_out,
            classificacao=classif,
            duracao_total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    def processar_ordem(
        self,
        ordem: str,
        *,
        usar_sintese_llm_dossie: bool = True,
        persistir_sintetizadas: bool = False,
    ) -> ResultadoDespachoCirurgico:
        """Classifica a ordem via modelo leve e executa cirurgicamente (ou encaminha para auditoria completa)."""
        t0 = time.perf_counter()
        classif = self.classificar_ordem(ordem)

        if classif.intencao == "EXPLICAR_DOSSIE":
            res = self._executar_explicar_dossie(
                classif, ordem, usar_sintese_llm=usar_sintese_llm_dossie
            )
        elif classif.intencao == "INSPECIONAR_WEB_JS":
            res = self._executar_inspecao_web_js(classif, ordem)
        elif classif.intencao == "EXECUTAR_SONDA_PONTUAL":
            res = self._executar_sonda_pontual(
                classif, ordem, persistir_sintetizadas=persistir_sintetizadas
            )
        elif classif.intencao == "AUDITORIA_COMPLETA":
            ordem_red = redigir_amostra_evidencia(ordem, limite=220)
            alvo_str = str(classif.alvo or "").strip()
            if alvo_str.lower().startswith(("http://", "https://")):
                comando_sugerido = f"python3 main.py missao start --url {shlex.quote(alvo_str)}"
            else:
                comando_sugerido = f"python3 main.py missao start --enunciado {shlex.quote(ordem_red)}"
            res = ResultadoDespachoCirurgico(
                executado_cirurgicamente=False,
                intencao=classif.intencao,
                sucesso=True,
                bloqueado_politica=False,
                resumo_texto=(
                    "[PARCEIRA:MISSAO] Auditoria completa requer estratégia DAG, Pre-Flight PolicyEngine "
                    "e revisão explícita por SHA-256 antes do despacho de Spores"
                    + (f" (alvo='{alvo_str}')" if alvo_str else "")
                    + (" [fallback seguro]" if classif.fallback_aplicado else "")
                    + " -> utilize o fluxo estruturado 'main.py missao' ou Aba 7 (Missões) no Command Center."
                ),
                linhas_detalhe=(
                    f"Justificativa: {classif.justificativa}",
                    f"Fluxo recomendado (com revisão SHA-256 obrigatória): {comando_sugerido}",
                    "Web Command Center: Aba 7 · Missões Estratégicas (#tab-missions).",
                    *(
                        (f"Aviso classificador: {classif.erro_classificador}",)
                        if classif.erro_classificador
                        else ()
                    ),
                ),
                dados={
                    "encaminhar_para": "MISSAO_ESTRATEGICA",
                    "intencao_original": "AUDITORIA_COMPLETA",
                    "fluxo_recomendado": "missao_estrategica",
                    "requer_revisao_estrategia": True,
                    "comando_sugerido": comando_sugerido,
                    "aba_web_sugerida": "tab-missions",
                    "alvo": classif.alvo,
                    **(
                        {"contexto_vigilia": dict(self._ultimo_contexto_vigilia)}
                        if self._ultimo_contexto_vigilia.get("disponivel")
                        else {}
                    ),
                },
                classificacao=classif,
                duracao_total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        else:
            res = ResultadoDespachoCirurgico(
                executado_cirurgicamente=False,
                intencao=classif.intencao,
                sucesso=True,
                bloqueado_politica=False,
                resumo_texto=(
                    f"[PARCEIRA:ENCAMINHAR] Intenção='{classif.intencao}'"
                    + (f" alvo='{classif.alvo}'" if classif.alvo else "")
                    + (" (fallback seguro)" if classif.fallback_aplicado else "")
                    + " -> delegando ao fluxo padrão da MotherMind."
                ),
                linhas_detalhe=(
                    f"Justificativa: {classif.justificativa}",
                    *(
                        (f"Aviso classificador: {classif.erro_classificador}",)
                        if classif.erro_classificador
                        else ()
                    ),
                ),
                dados={
                    "encaminhar_para": classif.intencao,
                    "alvo": classif.alvo,
                    **(
                        {"contexto_vigilia": dict(self._ultimo_contexto_vigilia)}
                        if self._ultimo_contexto_vigilia.get("disponivel")
                        else {}
                    ),
                },
                classificacao=classif,
                duracao_total_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        dur_total_real_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        res = replace(res, duracao_total_ms=dur_total_real_ms)

        if self.logger_operacional is not None and hasattr(self.logger_operacional, "_emitir_evento_bruto"):
            try:
                self.logger_operacional._emitir_evento_bruto(
                    "despacho_cirurgico",
                    {
                        "intencao": res.intencao,
                        "executado_cirurgicamente": res.executado_cirurgicamente,
                        "sucesso": res.sucesso,
                        "bloqueado_politica": res.bloqueado_politica,
                        "duracao_total_ms": res.duracao_total_ms,
                        "classificacao": classif.to_dict(),
                    },
                    md_bloco=f"\n### Despacho Cirúrgico (`{res.intencao}`)\n- {res.resumo_texto}\n",
                    sincronizar_ponteiros=True,
                )
            except (OSError, ValueError, RuntimeError) as exc_lg:
                logger.debug("[DESPACHANTE] Log operacional ignorado: %s", exc_lg)
        return res


def formatar_resultado_cirurgico_terminal(res: ResultadoDespachoCirurgico) -> str:
    """Formata a resposta do `DespachanteCirurgico` para exibição clara no terminal."""
    linhas = [res.resumo_texto]
    for det in res.linhas_detalhe:
        linhas.append(f"  {det}" if det else "")
    linhas.append(
        f"  [meta] intencao={res.intencao} modelo={res.classificacao.modelo_classificador or '-'} "
        f"classif_ms={res.classificacao.latencia_ms:.0f} total_ms={res.duracao_total_ms:.0f} "
        f"fallback={res.classificacao.fallback_aplicado}"
    )
    return "\n".join(linhas)


def _extrair_host_porta_ollama(mother: Any) -> Tuple[str, int]:
    adapter = getattr(mother, "llm_adapter", None)
    ep_url = str(getattr(adapter, "endpoint_url", "") or "http://127.0.0.1:11434").strip()
    if "://" not in ep_url:
        ep_url = f"http://{ep_url}"
    parsed = urlsplit(ep_url)
    return (parsed.hostname or "127.0.0.1"), int(parsed.port or 11434)


def tentar_despacho_cirurgico_console(
    texto: str,
    *,
    mother: Any,
    logger_operacional: Optional[Any] = None,
    exigir_modelo_leve_dedicado: bool = True,
) -> Optional[ResultadoDespachoCirurgico]:
    """
    Cola enxuta para `_processar_entrada_interno()` em `Core/console_soberano.py` (< 30 linhas).
    Retorna `ResultadoDespachoCirurgico` somente quando a ordem foi resolvida cirurgicamente;
    retorna `None` para encaminhar ao loop ReAct / consulta streaming padrão sem interferência.

    Quando `exigir_modelo_leve_dedicado=True` (interceptação automática em linguagem natural),
    só aciona o pré-roteador se o Ollama local expuser em `/api/tags` um modelo leve separado
    do modelo principal/planejador ReAct (protegendo o KV-cache do modelo principal e evitando
    latência extra em servidores single-model, conforme ADR-034 + ADR-036).
    """
    adapter = getattr(mother, "llm_adapter", None)
    if adapter is None or not hasattr(adapter, "endpoint_url"):
        return None
    host_ol, porta_ol = _extrair_host_porta_ollama(mother)
    modelo_sel = "auto"
    if exigir_modelo_leve_dedicado:
        mod_leve, origem_sel = selecionar_modelo_leve_ollama(
            host_ol,
            porta_ol,
            consultar_api_ps=False,
            timeout_s=1.5,
        )
        if origem_sel != "api_tags_leve":
            return None
        mod_leve_norm = _normalizar_nome_modelo_ollama(mod_leve)
        mod_princ_norm = _normalizar_nome_modelo_ollama(str(getattr(adapter, "modelo", "") or ""))
        mod_plan_norm = _normalizar_nome_modelo_ollama(str(getattr(adapter, "modelo_planejador", "") or ""))
        if not mod_leve_norm or mod_leve_norm == mod_princ_norm or (mod_plan_norm and mod_leve_norm == mod_plan_norm):
            return None
        modelo_sel = mod_leve
    db_p = str(getattr(mother, "db_path", "hivemind.db") or "hivemind.db")
    policy = getattr(mother, "policy_engine", None)
    desp = DespachanteCirurgico(
        db_path=db_p,
        policy_engine=policy,
        ollama_host=host_ol,
        ollama_porta=porta_ol,
        modelo=modelo_sel,
        logger_operacional=logger_operacional,
    )
    res = desp.processar_ordem(texto)
    return res if res.executado_cirurgicamente else None
