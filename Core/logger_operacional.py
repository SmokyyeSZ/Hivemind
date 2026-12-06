"""
Sistema de Logs Operacionais Unificados do HIVEMIND.

Registra toda a trilha operacional de uma sessão simultaneamente em:
- Markdown organizado por turno (`sessao_*.md` e ponteiro portátil `ultima_sessao.md`)
  para leitura direta pelo operador humano;
- JSONL estruturado (`sessao_*.jsonl` e ponteiro portátil `ultima_sessao.jsonl`)
  para auditoria automatizada e inspeção por agentes.

Garantias de engenharia e hardening:
- Permissões restritivas POSIX (`0o700` para diretório, `0o600` para arquivos);
- Zero caminhos fixos em diretórios temporários globais;
- Redação obrigatória de segredos (`--senha-ssh`, `SSH_ASKPASS`, tokens, `secret`);
- Limite rígido de bytes por `stdout`/`stderr` (padrão: 16 KB);
- Rotação automática mantendo as últimas `max_sessoes` sessões (padrão: 30);
- Escrita atômica via staging local + `os.replace` para ponteiros portáteis (Windows + Linux).
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

logger = logging.getLogger("Hivemind.LoggerOperacional")

MAX_SESSOES_PADRAO: int = 30
MAX_BYTES_SAIDA_PADRAO: int = 16384

_RE_REDACAO_PADROES: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(--senha-ssh|--senha|--password|--passphrase)(\s*[:=]\s*|\s+)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)", re.IGNORECASE),
        r"\1\2[REDACTED]",
    ),
    (
        re.compile(r"\b(SSH_ASKPASS|SSH_PASS|HIVEMIND_SSH_PASS|API_KEY|AUTH_TOKEN|ACCESS_TOKEN|SECRET_KEY)\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)", re.IGNORECASE),
        r"\1=[REDACTED]",
    ),
    (
        re.compile(r"(Authorization\s*:\s*Bearer\s+)[^\s\r\n]+", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"\b(senha|password|passphrase|token|secret|api_key)\s*([:=])\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;\"']+)", re.IGNORECASE),
        r"\1\2[REDACTED]",
    ),
)


def _diretorio_logs_padrao() -> Path:
    return Path(__file__).resolve().parent.parent / "Logs_Operacionais"


def sanitizar_texto_operacional(
    texto: Any,
    extras_sensiveis: Sequence[str] = (),
) -> str:
    """Remove credenciais, senhas SSH, tokens e segredos transientes antes de gravar em disco."""
    s = str(texto if texto is not None else "")
    if not s:
        return ""
    for padrao, subst in _RE_REDACAO_PADROES:
        s = padrao.sub(subst, s)
    for seg in extras_sensiveis:
        seg_s = str(seg or "")
        if len(seg_s) >= 2 and seg_s in s:
            s = s.replace(seg_s, "[REDACTED]")
    return s


def sanitizar_estrutura_operacional(
    obj: Any,
    extras_sensiveis: Sequence[str] = (),
) -> Any:
    """Sanitiza recursivamente dicts/listas/tuplas/strings preservando tipagem serializável em JSON."""
    if isinstance(obj, str):
        return sanitizar_texto_operacional(obj, extras_sensiveis=extras_sensiveis)
    if isinstance(obj, Mapping):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            k_str = str(k)
            k_low = k_str.lower()
            if any(tok in k_low for tok in ("senha", "password", "passphrase", "secret", "api_key", "askpass")):
                out[k_str] = "[REDACTED]" if v not in (None, "") else v
            else:
                out[k_str] = sanitizar_estrutura_operacional(v, extras_sensiveis=extras_sensiveis)
        return out
    if isinstance(obj, (list, tuple)):
        return [sanitizar_estrutura_operacional(x, extras_sensiveis=extras_sensiveis) for x in obj]
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return sanitizar_texto_operacional(str(obj), extras_sensiveis=extras_sensiveis)


def _truncar_saida_bytes(texto: str, max_bytes: int) -> str:
    """Limita texto ao teto exato em bytes UTF-8 sem corromper caracteres multibyte."""
    lim = max(256, int(max_bytes))
    raw = str(texto or "").encode("utf-8", errors="replace")
    if len(raw) <= lim:
        return str(texto or "")
    sufixo = f"\n... [TRUNCADO: >{lim}B, original={len(raw)}B]"
    suf_b = sufixo.encode("utf-8")
    corte = max(0, lim - len(suf_b))
    prefixo = raw[:corte].decode("utf-8", errors="ignore")
    return prefixo + sufixo


def _escapar_bloco_md(texto: str) -> str:
    """Evita fechamento acidental de blocos cercados Markdown dentro de stdout/stderr."""
    return str(texto or "").replace("```", "``\u200b`")


def _escrever_arquivo_atomico(destino: Path, conteudo: bytes, modo_posix: int = 0o600) -> None:
    """Escreve arquivo atomicamente no mesmo diretório (zero paths temporários externos)."""
    destino.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        try:
            os.chmod(str(destino.parent), 0o700)
        except OSError as exc:
            logger.debug("Aviso chmod diretório de log %s: %s", destino.parent, exc)
    staging = destino.parent / f".{destino.name}.{os.getpid()}.{threading.get_ident()}.staging"
    try:
        fd = os.open(str(staging), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, modo_posix)
        try:
            view = memoryview(conteudo)
            escrito = 0
            while escrito < len(conteudo):
                n = os.write(fd, view[escrito:])
                if n <= 0:
                    raise OSError(f"Escrita interrompida em {staging}")
                escrito += n
            os.fsync(fd)
        finally:
            os.close(fd)
        if sys.platform != "win32":
            os.chmod(str(staging), modo_posix)
        os.replace(str(staging), str(destino))
    finally:
        if staging.exists():
            try:
                os.unlink(str(staging))
            except OSError as exc:
                logger.debug("Falha ao remover staging %s: %s", staging, exc)


def _garantir_perm_arquivo(caminho: Path, modo_posix: int = 0o600) -> None:
    if sys.platform != "win32" and caminho.exists():
        try:
            os.chmod(str(caminho), modo_posix)
        except OSError as exc:
            logger.debug("Falha ao ajustar permissão %s: %s", caminho, exc)


class LoggerOperacionalSessao:
    """
    Trilha operacional forense unificada (Markdown + JSONL) para sessões do HIVEMIND.
    Thread-safe (`RLock`), com flush imediato, redação de segredos, corte de 16 KB
    por saída de ferramenta e rotação automática de até 30 sessões.
    """

    def __init__(
        self,
        modo: str = "ui",
        dir_logs: Optional[Path | str] = None,
        max_sessoes: int = MAX_SESSOES_PADRAO,
        max_bytes_saida: int = MAX_BYTES_SAIDA_PADRAO,
        db_path: str = "",
        modelo_llm: str = "",
    ) -> None:
        self._lock = threading.RLock()
        self.modo = re.sub(r"[^a-zA-Z0-9_-]+", "_", str(modo or "sessao").strip().lower()) or "sessao"
        self.dir_logs = Path(dir_logs) if dir_logs is not None else _diretorio_logs_padrao()
        self.max_sessoes = max(1, int(max_sessoes))
        self.max_bytes_saida = max(512, int(max_bytes_saida))
        self.db_path = str(db_path or "")
        self.modelo_llm = str(modelo_llm or "")

        self.dir_logs.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            try:
                os.chmod(str(self.dir_logs), 0o700)
            except OSError as exc:
                logger.debug("Falha ao aplicar chmod 0700 em %s: %s", self.dir_logs, exc)

        ts_nome = datetime.now().strftime("%Y%m%d_%H%M%S")
        pid = os.getpid()
        base = f"sessao_{ts_nome}_{self.modo}_{pid}"
        # Evita colisão quando duas sessões iniciam no mesmo segundo/PID (ex.: testes)
        sufixo = 0
        while (self.dir_logs / f"{base}.jsonl").exists() or (self.dir_logs / f"{base}.md").exists():
            sufixo += 1
            base = f"sessao_{ts_nome}_{self.modo}_{pid}_{sufixo}"

        self.session_id = base
        self.iniciado_em = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.arquivo_md = self.dir_logs / f"{base}.md"
        self.arquivo_jsonl = self.dir_logs / f"{base}.jsonl"
        self.ponteiro_md = self.dir_logs / "ultima_sessao.md"
        self.ponteiro_jsonl = self.dir_logs / "ultima_sessao.jsonl"
        self.arquivo_indice = self.dir_logs / "indice_sessoes.jsonl"

        self._segredos: List[str] = []
        self._turno_atual: int = 0
        self._turno_t0: float = time.monotonic()
        self._eventos_sessao: int = 0
        self._fechado: bool = False

        cabecalho_md = (
            f"# Sessão Operacional HIVEMIND — `{self.session_id}`\n\n"
            f"- **Início:** {self.iniciado_em}\n"
            f"- **Modo:** `{self.modo}` | **PID:** `{pid}`\n"
            f"- **Banco SQLite:** `{self.db_path or '(padrão)'}`\n"
            f"- **Modelo LLM:** `{self.modelo_llm or '(dinâmico)'}`\n"
            f"- **Limites:** retenção=`{self.max_sessoes}` sessões | saída=`{self.max_bytes_saida}` bytes/tool\n\n"
            "---\n"
        )
        _escrever_arquivo_atomico(self.arquivo_md, cabecalho_md.encode("utf-8"), 0o600)
        _escrever_arquivo_atomico(self.arquivo_jsonl, b"", 0o600)

        self._emitir_evento_bruto(
            "sessao_inicio",
            {
                "session_id": self.session_id,
                "modo": self.modo,
                "pid": pid,
                "iniciado_em": self.iniciado_em,
                "db_path": self.db_path,
                "modelo_llm": self.modelo_llm,
                "max_sessoes": self.max_sessoes,
                "max_bytes_saida": self.max_bytes_saida,
            },
            md_bloco="",
            sincronizar_ponteiros=True,
        )
        self._registrar_no_indice_e_rotacionar()

    def registrar_segredo(self, segredo: Optional[str]) -> None:
        if not segredo:
            return
        seg_s = str(segredo)
        if len(seg_s) < 2:
            return
        with self._lock:
            if seg_s not in self._segredos:
                self._segredos.append(seg_s)

    def _extras(self) -> Tuple[str, ...]:
        with self._lock:
            return tuple(self._segredos)

    def _registrar_no_indice_e_rotacionar(self) -> None:
        with self._lock:
            entradas: List[Dict[str, Any]] = []
            if self.arquivo_indice.exists():
                try:
                    for linha in self.arquivo_indice.read_text(encoding="utf-8", errors="replace").splitlines():
                        linha_s = linha.strip()
                        if not linha_s:
                            continue
                        try:
                            item = json.loads(linha_s)
                            if isinstance(item, dict) and item.get("session_id"):
                                entradas.append(item)
                        except json.JSONDecodeError as exc:
                            logger.debug("Linha inválida ignorada em indice_sessoes.jsonl: %s", exc)
                except OSError as exc:
                    logger.debug("Falha ao ler indice_sessoes.jsonl: %s", exc)

            entradas = [e for e in entradas if e.get("session_id") != self.session_id]
            entradas.append(
                {
                    "session_id": self.session_id,
                    "modo": self.modo,
                    "pid": os.getpid(),
                    "iniciado_em": self.iniciado_em,
                    "arquivo_md": self.arquivo_md.name,
                    "arquivo_jsonl": self.arquivo_jsonl.name,
                }
            )

            removidas: List[Dict[str, Any]] = []
            if len(entradas) > self.max_sessoes:
                excesso = len(entradas) - self.max_sessoes
                removidas = entradas[:excesso]
                entradas = entradas[excesso:]

            for rem in removidas:
                for chave_arq in ("arquivo_md", "arquivo_jsonl"):
                    nome_arq = str(rem.get(chave_arq) or "").strip()
                    if not nome_arq:
                        continue
                    alvo_del = self.dir_logs / Path(nome_arq).name
                    if alvo_del.exists() and alvo_del.is_file():
                        try:
                            alvo_del.unlink()
                        except OSError as exc:
                            logger.debug("Falha ao rotacionar log antigo %s: %s", alvo_del, exc)

            corpo_idx = "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in entradas).encode("utf-8")
            _escrever_arquivo_atomico(self.arquivo_indice, corpo_idx, 0o600)

    def _sincronizar_ponteiros(self) -> None:
        try:
            if self.arquivo_md.exists():
                _escrever_arquivo_atomico(self.ponteiro_md, self.arquivo_md.read_bytes(), 0o600)
            if self.arquivo_jsonl.exists():
                _escrever_arquivo_atomico(self.ponteiro_jsonl, self.arquivo_jsonl.read_bytes(), 0o600)
        except OSError as exc:
            logger.debug("Falha ao atualizar ponteiros de sessão em %s: %s", self.dir_logs, exc)

    def _emitir_evento_bruto(
        self,
        tipo: str,
        dados: Mapping[str, Any],
        md_bloco: str = "",
        sincronizar_ponteiros: bool = True,
    ) -> None:
        with self._lock:
            if self._fechado:
                return
            extras = tuple(self._segredos)
            registro = {
                "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "session_id": self.session_id,
                "turno": self._turno_atual,
                "tipo": str(tipo),
                "dados": sanitizar_estrutura_operacional(dict(dados), extras_sensiveis=extras),
            }
            linha_json = json.dumps(registro, ensure_ascii=False) + "\n"
            with open(self.arquivo_jsonl, "a", encoding="utf-8") as fh_j:
                fh_j.write(linha_json)
                fh_j.flush()
            _garantir_perm_arquivo(self.arquivo_jsonl, 0o600)

            if md_bloco:
                md_seguro = sanitizar_texto_operacional(md_bloco, extras_sensiveis=extras)
                with open(self.arquivo_md, "a", encoding="utf-8") as fh_m:
                    fh_m.write(md_seguro)
                    if not md_seguro.endswith("\n"):
                        fh_m.write("\n")
                    fh_m.flush()
                _garantir_perm_arquivo(self.arquivo_md, 0o600)

            self._eventos_sessao += 1
            if sincronizar_ponteiros:
                self._sincronizar_ponteiros()

    def iniciar_turno(
        self,
        entrada: str,
        postura: str = "RED",
        escopo: Sequence[str] = (),
        rota: str = "REACT",
    ) -> int:
        with self._lock:
            self._turno_atual += 1
            turno_id = self._turno_atual
            self._turno_t0 = time.monotonic()
            extras = tuple(self._segredos)
            entrada_seg = sanitizar_texto_operacional(entrada, extras_sensiveis=extras)
            escopo_limpo = [sanitizar_texto_operacional(str(e), extras_sensiveis=extras) for e in escopo if str(e).strip()]
            postura_limpa = str(postura or "RED").upper()
            ts_hum = datetime.now().strftime("%H:%M:%S")
            md = (
                f"\n## Turno #{turno_id} ({ts_hum}) — Postura `{postura_limpa}` | Rota `{rota}`\n\n"
                f"- **Prompt Operador:** `{entrada_seg}`\n"
                f"- **Escopo Pinado:** `{', '.join(escopo_limpo) if escopo_limpo else '(local/nenhum)'}`\n"
            )
            self._emitir_evento_bruto(
                "turno_inicio",
                {
                    "entrada": entrada_seg,
                    "postura": postura_limpa,
                    "escopo": escopo_limpo,
                    "rota": str(rota),
                },
                md_bloco=md,
                sincronizar_ponteiros=True,
            )
            return turno_id

    def registrar_briefing_ml(
        self,
        briefing_yuki: Any,
        briefing_nythral: Any,
        *,
        passo: Optional[int] = None,
        murphy: Optional[Mapping[str, Any]] = None,
        nythral_descartadas: Optional[Sequence[Any]] = None,
        evitar: Optional[Sequence[Any]] = None,
    ) -> None:
        extras = self._extras()
        yuki_s = sanitizar_estrutura_operacional(briefing_yuki, extras_sensiveis=extras)
        nyth_s = sanitizar_estrutura_operacional(briefing_nythral, extras_sensiveis=extras)
        dados_ev: Dict[str, Any] = {"yuki": yuki_s, "nythral": nyth_s}
        cab_passo = f" (Passo {int(passo)})" if passo is not None else ""
        linhas_md = [
            f"\n### Briefing Tríade ML{cab_passo} (Yuki + Nythral + Murphy)",
            f"- **Yuki ML (Táticas):** `{json.dumps(yuki_s, ensure_ascii=False)[:600]}`",
            f"- **Nythral ML (Ferramentas):** `{json.dumps(nyth_s, ensure_ascii=False)[:600]}`",
        ]
        if passo is not None:
            dados_ev["passo"] = int(passo)
        if evitar is not None:
            ev_s = sanitizar_estrutura_operacional(list(evitar), extras_sensiveis=extras)
            dados_ev["evitar"] = ev_s
        if nythral_descartadas is not None:
            desc_s = sanitizar_estrutura_operacional(list(nythral_descartadas), extras_sensiveis=extras)
            dados_ev["nythral_descartadas"] = desc_s
            if desc_s:
                linhas_md.append(
                    f"- **Nythral ML (Descartadas):** `{json.dumps(desc_s, ensure_ascii=False)[:500]}`"
                )
        if murphy is not None:
            mp_s = sanitizar_estrutura_operacional(dict(murphy), extras_sensiveis=extras)
            dados_ev["murphy"] = mp_s
            linhas_md.append(
                f"- **Murphy ML (OPSEC):** `{json.dumps(mp_s, ensure_ascii=False)[:400]}`"
            )
        self._emitir_evento_bruto(
            "briefing_ml",
            dados_ev,
            md_bloco="\n".join(linhas_md) + "\n",
            sincronizar_ponteiros=True,
        )

    def registrar_validacao_declarativa(
        self,
        *,
        alvo: str,
        porta: int,
        resumo: Mapping[str, Any],
        trace_sintetizador: Optional[Mapping[str, Any]] = None,
    ) -> None:
        """Persiste o evento estruturado de validação declarativa e trace OPSEC do sintetizador (ADR-035)."""
        extras = self._extras()
        alvo_seg = sanitizar_texto_operacional(str(alvo or ""), extras_sensiveis=extras)
        res_limpo = sanitizar_estrutura_operacional(dict(resumo or {}), extras_sensiveis=extras)
        trace_limpo = (
            sanitizar_estrutura_operacional(dict(trace_sintetizador), extras_sensiveis=extras)
            if isinstance(trace_sintetizador, Mapping)
            else {}
        )
        mod_s = str(trace_limpo.get("modelo_escolhido") or res_limpo.get("modelo_sintetizador") or "-")
        n_probes = len(trace_limpo.get("resultado_probes", ()) or ())
        md = (
            f"\n### Validação Declarativa & Sintetizador (`{alvo_seg}:{int(porta)}`)\n"
            f"- **Modelo:** `{mod_s}` | **Probes:** `{n_probes}` | "
            f"**Resumo:** `{json.dumps(res_limpo, ensure_ascii=False)[:500]}`\n"
        )
        self._emitir_evento_bruto(
            "validacao_declarativa",
            {
                "alvo": alvo_seg,
                "porta": int(porta),
                "resumo": res_limpo,
                "trace_sintetizador": trace_limpo,
            },
            md_bloco=md,
            sincronizar_ponteiros=True,
        )

    def registrar_dossie_persistido(
        self,
        *,
        dossie_id: int,
        alvo: str,
        risco_score: float,
        passos_executados: int = 0,
    ) -> None:
        """Registra o elo exato `dossie_id <-> session_id` no JSONL operacional (ADR-035)."""
        extras = self._extras()
        alvo_seg = sanitizar_texto_operacional(str(alvo or ""), extras_sensiveis=extras)
        md = (
            f"\n### Dossiê Persistido (`#{int(dossie_id)}` → `{alvo_seg}`)\n"
            f"- **Risco:** `{float(risco_score):.4f}` | **Passos:** `{int(passos_executados)}` | "
            f"**Sessão:** `{self.session_id}`\n"
        )
        self._emitir_evento_bruto(
            "dossie_persistido",
            {
                "dossie_id": int(dossie_id),
                "alvo": alvo_seg,
                "risco_score": round(float(risco_score), 4),
                "passos_executados": int(passos_executados),
            },
            md_bloco=md,
            sincronizar_ponteiros=True,
        )

    def registrar_chamada_llm(
        self,
        etapa: str,
        modelo: str,
        metricas: Optional[Mapping[str, Any]] = None,
        payload_resposta_raw: Any = None,
    ) -> None:
        extras = self._extras()
        met_limpo = sanitizar_estrutura_operacional(dict(metricas or {}), extras_sensiveis=extras)
        if isinstance(payload_resposta_raw, (dict, list)):
            resp_ser = json.dumps(
                sanitizar_estrutura_operacional(payload_resposta_raw, extras_sensiveis=extras),
                ensure_ascii=False,
            )
            resp_obj: Any = sanitizar_estrutura_operacional(payload_resposta_raw, extras_sensiveis=extras)
        else:
            resp_ser = sanitizar_texto_operacional(str(payload_resposta_raw or ""), extras_sensiveis=extras)
            resp_obj = resp_ser

        resp_trunc = _truncar_saida_bytes(resp_ser, self.max_bytes_saida)
        p_tok = met_limpo.get("prompt_eval_count", met_limpo.get("prompt_tok", "-"))
        e_tok = met_limpo.get("eval_count", met_limpo.get("eval_tok", "-"))
        wall_ms = met_limpo.get("wall_ms", met_limpo.get("latencia_ms", "-"))
        md = (
            f"\n### LLM `{etapa}` (`{modelo}`)\n"
            f"- **Métricas:** `prompt_tok={p_tok}` | `eval_tok={e_tok}` | `wall_ms={wall_ms}`\n"
            "<details><summary>Decisão / Resposta Bruta do LLM</summary>\n\n"
            f"```json\n{_escapar_bloco_md(resp_trunc)}\n```\n\n"
            "</details>\n"
        )
        self._emitir_evento_bruto(
            "chamada_llm",
            {
                "etapa": str(etapa),
                "modelo": str(modelo),
                "metricas": met_limpo,
                "resposta_raw": resp_obj if len(resp_ser.encode("utf-8", errors="replace")) <= self.max_bytes_saida else resp_trunc,
            },
            md_bloco=md,
            sincronizar_ponteiros=True,
        )

    def registrar_execucao_ferramenta(
        self,
        ferramenta: str,
        argv: Sequence[str],
        alvo: str,
        rc: Optional[int],
        causa: str,
        duracao_ms: float,
        stdout: str = "",
        stderr: str = "",
        endpoints_extraidos: Sequence[Any] = (),
    ) -> None:
        extras = self._extras()
        argv_seg = [sanitizar_texto_operacional(str(a), extras_sensiveis=extras) for a in argv]
        alvo_seg = sanitizar_texto_operacional(str(alvo), extras_sensiveis=extras)
        stdout_seg = _truncar_saida_bytes(
            sanitizar_texto_operacional(stdout, extras_sensiveis=extras),
            self.max_bytes_saida,
        )
        stderr_seg = _truncar_saida_bytes(
            sanitizar_texto_operacional(stderr, extras_sensiveis=extras),
            self.max_bytes_saida,
        )
        eps_norm: List[Dict[str, Any]] = []
        for ep in endpoints_extraidos:
            if hasattr(ep, "to_dict"):
                eps_norm.append(sanitizar_estrutura_operacional(ep.to_dict(), extras_sensiveis=extras))
            elif isinstance(ep, Mapping):
                eps_norm.append(sanitizar_estrutura_operacional(dict(ep), extras_sensiveis=extras))
            else:
                eps_norm.append({"desc": sanitizar_texto_operacional(str(ep), extras_sensiveis=extras)})

        cmd_txt = " ".join(argv_seg)
        partes_md = [
            f"\n### Execução Ferramenta: `{ferramenta}` → `{alvo_seg}`",
            f"- **Comando (`argv`):** `{cmd_txt}`",
            f"- **Resultado:** `rc={rc}` | `causa={causa}` | `duracao_ms={float(duracao_ms):.1f}` | `endpoints={len(eps_norm)}`",
        ]
        if eps_norm:
            resumo_eps = ", ".join(
                f"{e.get('proto', 'tcp')}/{e.get('porta', '?')}({e.get('estado_porta', 'open')}:{e.get('servico', '?')})"
                for e in eps_norm[:20]
            )
            partes_md.append(f"- **Endpoints Extraídos:** `{resumo_eps}`")
        if stdout_seg.strip():
            partes_md.append(
                "<details><summary>STDOUT</summary>\n\n"
                f"```text\n{_escapar_bloco_md(stdout_seg)}\n```\n\n</details>"
            )
        if stderr_seg.strip():
            partes_md.append(
                "<details><summary>STDERR</summary>\n\n"
                f"```text\n{_escapar_bloco_md(stderr_seg)}\n```\n\n</details>"
            )

        self._emitir_evento_bruto(
            "execucao_ferramenta",
            {
                "ferramenta": str(ferramenta),
                "argv": argv_seg,
                "alvo": alvo_seg,
                "rc": rc,
                "causa": str(causa),
                "duracao_ms": round(float(duracao_ms), 2),
                "stdout": stdout_seg,
                "stderr": stderr_seg,
                "endpoints_extraidos": eps_norm,
            },
            md_bloco="\n".join(partes_md) + "\n",
            sincronizar_ponteiros=True,
        )

    def registrar_coleta_ssh(
        self,
        alvo: str,
        modo: str,
        status: str,
        qtd_sockets: int,
        sockets_resumo: Sequence[Any] = (),
        sondas_status: Optional[Mapping[str, Any]] = None,
        erros: Sequence[str] = (),
    ) -> None:
        extras = self._extras()
        alvo_seg = sanitizar_texto_operacional(str(alvo), extras_sensiveis=extras)
        sockets_norm: List[Any] = []
        for s in list(sockets_resumo)[:120]:
            if hasattr(s, "to_dict"):
                sockets_norm.append(sanitizar_estrutura_operacional(s.to_dict(), extras_sensiveis=extras))
            elif isinstance(s, Mapping):
                sockets_norm.append(sanitizar_estrutura_operacional(dict(s), extras_sensiveis=extras))
            else:
                sockets_norm.append(sanitizar_texto_operacional(str(s), extras_sensiveis=extras))
        sondas_norm = sanitizar_estrutura_operacional(dict(sondas_status or {}), extras_sensiveis=extras)
        erros_norm = [sanitizar_texto_operacional(str(e), extras_sensiveis=extras) for e in erros]

        linhas_md = [
            f"\n### Coleta Interna SSH / OS (`{modo}`) → `{alvo_seg}`",
            f"- **Status:** `{status}` | **Sockets Passivos:** `{int(qtd_sockets)}` | **Erros Não-Fatais:** `{len(erros_norm)}`",
        ]
        if sockets_norm:
            linhas_md.append("\n| Proto | Porta | Bind | Escopo | Processo | PID |")
            linhas_md.append("| :--- | :---: | :--- | :--- | :--- | :---: |")
            for item in sockets_norm[:40]:
                if isinstance(item, Mapping):
                    linhas_md.append(
                        f"| {item.get('proto', '?')} | {item.get('porta', '?')} | "
                        f"`{item.get('ip_bind', '')}` | {item.get('escopo_bind', '')} | "
                        f"`{item.get('processo', '')}` | {item.get('pid', '')} |"
                    )
        if erros_norm:
            linhas_md.append("- **Notas/Erros:** " + " ; ".join(f"`{e[:180]}`" for e in erros_norm[:8]))

        self._emitir_evento_bruto(
            "coleta_ssh",
            {
                "alvo": alvo_seg,
                "modo": str(modo),
                "status": str(status),
                "qtd_sockets": int(qtd_sockets),
                "sockets_resumo": sockets_norm,
                "sondas_status": sondas_norm,
                "erros": erros_norm,
            },
            md_bloco="\n".join(linhas_md) + "\n",
            sincronizar_ponteiros=True,
        )

    def registrar_aprendizado_ml(
        self,
        r_yuki: Optional[float],
        r_nythral: Optional[float],
        detalhes: Optional[Mapping[str, Any]] = None,
    ) -> None:
        extras = self._extras()
        det_limpo = sanitizar_estrutura_operacional(dict(detalhes or {}), extras_sensiveis=extras)
        ry_str = f"{float(r_yuki):+.3f}" if r_yuki is not None else "-"
        rn_str = f"{float(r_nythral):+.3f}" if r_nythral is not None else "-"
        md = (
            f"\n### Aprendizado Tríade ML\n"
            f"- **Recompensas:** `R_yuki={ry_str}` | `R_nythral={rn_str}`\n"
            f"- **Detalhes:** `{json.dumps(det_limpo, ensure_ascii=False)[:600]}`\n"
        )
        self._emitir_evento_bruto(
            "aprendizado_ml",
            {
                "r_yuki": float(r_yuki) if r_yuki is not None else None,
                "r_nythral": float(r_nythral) if r_nythral is not None else None,
                "detalhes": det_limpo,
            },
            md_bloco=md,
            sincronizar_ponteiros=True,
        )

    def registrar_evento_opsec_murphy(
        self,
        tipo_evento: str,
        alvo: str,
        ferramenta: str = "",
        detalhes: Optional[Mapping[str, Any]] = None,
    ) -> None:
        """Registra modulações silenciosas de cadência e auditorias determinísticas da Murphy ML."""
        extras = self._extras()
        alvo_seg = sanitizar_texto_operacional(str(alvo or ""), extras_sensiveis=extras)
        det_limpo = sanitizar_estrutura_operacional(dict(detalhes or {}), extras_sensiveis=extras)
        perfil = det_limpo.get("perfil_opsec", det_limpo.get("perfil_recomendado_alvo", "-"))
        md = (
            f"\n### Murphy OPSEC (`{tipo_evento}` | `{ferramenta or 'sessao'}` → `{alvo_seg}`)\n"
            f"- **Perfil:** `{perfil}` | **Detalhes:** `{json.dumps(det_limpo, ensure_ascii=False)[:600]}`\n"
        )
        self._emitir_evento_bruto(
            "murphy_opsec",
            {
                "tipo_evento": str(tipo_evento),
                "alvo": alvo_seg,
                "ferramenta": str(ferramenta or ""),
                "detalhes": det_limpo,
            },
            md_bloco=md,
            sincronizar_ponteiros=True,
        )

    def registrar_veto_ou_erro(
        self,
        tipo_veto: str,
        origem: str,
        motivo: str,
        contexto: Optional[Mapping[str, Any]] = None,
    ) -> None:
        extras = self._extras()
        motivo_seg = sanitizar_texto_operacional(motivo, extras_sensiveis=extras)
        ctx_seg = sanitizar_estrutura_operacional(dict(contexto or {}), extras_sensiveis=extras)
        md = (
            f"\n> **[{tipo_veto}]** (`{origem}`): {motivo_seg}\n"
        )
        self._emitir_evento_bruto(
            "veto_ou_erro",
            {
                "tipo_veto": str(tipo_veto),
                "origem": str(origem),
                "motivo": motivo_seg,
                "contexto": ctx_seg,
            },
            md_bloco=md,
            sincronizar_ponteiros=True,
        )

    def finalizar_turno(
        self,
        resumo_final: str,
        dossie_id: Optional[int] = None,
        duracao_total_s: Optional[float] = None,
        tokens_totais: Optional[Mapping[str, Any]] = None,
    ) -> None:
        with self._lock:
            extras = tuple(self._segredos)
            dur = (
                float(duracao_total_s)
                if duracao_total_s is not None
                else max(0.0, time.monotonic() - self._turno_t0)
            )
            resumo_seg = _truncar_saida_bytes(
                sanitizar_texto_operacional(resumo_final, extras_sensiveis=extras),
                self.max_bytes_saida,
            )
            toks_limpo = sanitizar_estrutura_operacional(dict(tokens_totais or {}), extras_sensiveis=extras)
            md = (
                f"\n### Resumo Final do Turno #{self._turno_atual}\n"
                f"- **Duração:** `{dur:.2f}s` | **Dossiê ID:** `{dossie_id if dossie_id is not None else '-'}`"
                + (f" | **Tokens:** `{json.dumps(toks_limpo, ensure_ascii=False)}`" if toks_limpo else "")
                + f"\n- **Resposta:** {resumo_seg}\n\n---\n"
            )
            self._emitir_evento_bruto(
                "turno_fim",
                {
                    "resumo_final": resumo_seg,
                    "dossie_id": dossie_id,
                    "duracao_total_s": round(dur, 3),
                    "tokens_totais": toks_limpo,
                },
                md_bloco=md,
                sincronizar_ponteiros=True,
            )

    def fechar(self) -> None:
        with self._lock:
            if self._fechado:
                return
            self._sincronizar_ponteiros()
            self._fechado = True

    def __enter__(self) -> "LoggerOperacionalSessao":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.fechar()


def listar_sessoes_operacionais(dir_logs: Optional[Path | str] = None) -> List[Dict[str, Any]]:
    """Lista sessões registradas em `Logs_Operacionais/indice_sessoes.jsonl` (mais recentes primeiro)."""
    pasta = Path(dir_logs) if dir_logs is not None else _diretorio_logs_padrao()
    if not pasta.exists():
        return []
    indice = pasta / "indice_sessoes.jsonl"
    sessoes: List[Dict[str, Any]] = []
    if indice.exists():
        for linha in indice.read_text(encoding="utf-8", errors="replace").splitlines():
            s = linha.strip()
            if not s:
                continue
            try:
                item = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict) and item.get("session_id"):
                arq_md = pasta / str(item.get("arquivo_md") or "")
                arq_j = pasta / str(item.get("arquivo_jsonl") or "")
                item_enr = dict(item)
                item_enr["md_bytes"] = arq_md.stat().st_size if arq_md.is_file() else 0
                item_enr["jsonl_bytes"] = arq_j.stat().st_size if arq_j.is_file() else 0
                item_enr["md_existe"] = arq_md.is_file()
                item_enr["jsonl_existe"] = arq_j.is_file()
                sessoes.append(item_enr)
    else:
        for arq in sorted(pasta.glob("sessao_*.md")):
            sessoes.append(
                {
                    "session_id": arq.stem,
                    "arquivo_md": arq.name,
                    "arquivo_jsonl": f"{arq.stem}.jsonl",
                    "md_bytes": arq.stat().st_size,
                    "jsonl_bytes": (pasta / f"{arq.stem}.jsonl").stat().st_size
                    if (pasta / f"{arq.stem}.jsonl").is_file()
                    else 0,
                    "md_existe": True,
                    "jsonl_existe": (pasta / f"{arq.stem}.jsonl").is_file(),
                }
            )
    sessoes.reverse()
    return sessoes


def ler_sessao_operacional(
    dir_logs: Optional[Path | str] = None,
    seletor: str = "ultima",
    formato: str = "md",
    linhas: Optional[int] = None,
) -> Tuple[Path, str]:
    """Lê o conteúdo de `ultima_sessao.{md|jsonl}` ou de uma sessão específica sem travessia de diretório."""
    pasta = Path(dir_logs) if dir_logs is not None else _diretorio_logs_padrao()
    ext = "jsonl" if str(formato or "md").strip().lower() == "jsonl" else "md"
    sel = str(seletor or "ultima").strip()
    if sel.lower() in ("", "ultima", "last", "latest"):
        alvo = pasta / f"ultima_sessao.{ext}"
    else:
        nome_limpo = Path(sel).name
        if nome_limpo != sel or ".." in sel:
            raise ValueError(f"Seletor de sessão inválido: {seletor!r}")
        if not nome_limpo.endswith(f".{ext}"):
            if nome_limpo.endswith((".md", ".jsonl")):
                nome_limpo = Path(nome_limpo).stem + f".{ext}"
            else:
                nome_limpo = f"{nome_limpo}.{ext}"
        alvo = pasta / nome_limpo

    if not alvo.is_file():
        raise FileNotFoundError(f"Arquivo de log operacional não encontrado: {alvo}")

    texto = alvo.read_text(encoding="utf-8", errors="replace")
    if linhas is not None and int(linhas) > 0:
        partes = texto.splitlines()
        texto = "\n".join(partes[-int(linhas) :])
    return alvo, texto
