"""
Core/validacao_controlada.py — Motor Declarativo de Verificação HTTP/API (`ProbeRunner`),
Síntese via Ollama Local & Portão Canary (ADR-030 + ADR-032 / Regra 5).

Implementa 100% em Python stdlib (zero mocks) os contratos de validação verificável:
- `ProvaValidacaoVerificada`: registro imutável exigindo `verificada=True` + `evidencia_sha256`
  e amostra redigida (Regra 4 — zero alucinação, zero segredo cru).
- `EspecificacaoSondaDeclarativa` & `validar_esquema_sonda_declarativa`: contrato JSON estrito
  orientado a dados (Regra 5 — zero lógica de verificação específica hardcoded no núcleo).
- `SessaoHTTPVerificacao` & `ProbeRunner`: executor HTTP/sessão (`GET`/`POST`/`PUT`/`HEAD`,
  cookies/Bearer, `body_json`), calibrador anti-Soft-404 e comparador diferencial (*Response Diff*).
- `SintetizadorSondasOllama`: sintetizador opcional que consulta o Ollama local, valida o
  esquema JSON antes de executar e persiste apenas receitas que confirmem evidência real.
- `ValidadorControlado`: orquestrador governado pelo `PolicyEngine` (CRUD + auditoria WAL)
  preservando 100% de retrocompatibilidade com o Lab Nível 5.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import difflib
import hashlib
import http.client
from http.cookies import SimpleCookie
import json
import logging
import os
from pathlib import Path
import re
import ssl
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import urllib.parse

try:
    from Core.analise_web_superficie import BaselineSoft404, calibrar_baseline_soft404
except ImportError:
    from analise_web_superficie import BaselineSoft404, calibrar_baseline_soft404  # type: ignore

logger = logging.getLogger("Hivemind.ValidacaoControlada")

DIRETORIO_SONDAS_PADRAO: Path = Path(__file__).resolve().parent / "sondas_declarativas"
METODOS_HTTP_PERMITIDOS: Tuple[str, ...] = ("GET", "POST", "PUT", "HEAD")
CATEGORIAS_EVIDENCIA_PERMITIDAS: Tuple[str, ...] = ("POC_VALIDADA", "IMPACTO_CONFIRMADO")
MODOS_DIFF_PERMITIDOS: Tuple[str, ...] = ("DIFERENTE", "IGUAL", "STATUS_DIFERENTE")

_RE_ID_SONDA = re.compile(r"^[a-zA-Z0-9._:-]{3,64}$")
_RE_JWT_REDACAO = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_RE_BEARER_REDACAO = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
_RE_SEGREDO_KV_REDACAO = re.compile(
    r"(?i)(\"?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|jwt|private[_-]?key)\"?\s*[:=]\s*\"?)([^\"',\s}\]]{4,})(\"?)?"
)
_RE_EMAIL_REDACAO = re.compile(r"\b([A-Za-z0-9._%+-]{2})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

_RE_CANARY_N5 = re.compile(r"\b(HM-N5-CANARY-[0-9a-fA-F]{16,64})\b")
_RE_JS_TOKEN = re.compile(
    r"""(?:service_token|diag_token|api_token)\s*=\s*['"]([A-Za-z0-9._-]{12,128})['"]""",
    re.IGNORECASE,
)
_RE_JS_HEADER = re.compile(
    r"""(?:DIAG_HEADER|headers\s*:\s*\{)\s*['"]?(X-[A-Za-z0-9-]+)['"]?""",
    re.IGNORECASE,
)
_RE_JS_FETCH_DIAG = re.compile(
    r"""fetch\(\s*['"](/api/diag/fetch\?target=[^'"\s]+)['"]""",
    re.IGNORECASE,
)
_RE_PORTA_LOOPBACK = re.compile(r"127\.0\.0\.\d{1,3}:(\d{2,5})")


def redigir_canary(valor: str) -> str:
    """Redige o token canary preservando prefixo e sufixo curtos para exibição segura."""
    s = str(valor or "").strip()
    if len(s) <= 18:
        return s[:6] + "***" if s else ""
    return f"{s[:16]}...{s[-4:]}"


def redigir_amostra_evidencia(texto: str, limite: int = 84) -> str:
    """
    Aplica redação OPSEC (Regra 4) sobre amostras de corpo/cabeçalhos antes de persistir:
    mascara JWTs, Bearer tokens, credenciais/segredos e endereços de e-mail.
    """
    s = " ".join(str(texto or "").split()).strip()
    if not s:
        return ""
    s = _RE_JWT_REDACAO.sub("[JWT_REDIGIDO]", s)
    s = _RE_BEARER_REDACAO.sub("Bearer [TOKEN_REDIGIDO]", s)
    s = _RE_SEGREDO_KV_REDACAO.sub(lambda m: f"{m.group(1)}[REDIGIDO]{m.group(3) or ''}", s)
    s = _RE_EMAIL_REDACAO.sub(r"\1***@\2", s)
    if len(s) > limite:
        return s[: max(8, limite - 3)] + "..."
    return s


def calcular_sha256_texto(texto: str) -> str:
    """Calcula digest SHA-256 hexadecimal determinístico sobre texto UTF-8."""
    return hashlib.sha256(str(texto or "").encode("utf-8", errors="replace")).hexdigest()


@dataclass(frozen=True)
class ProvaValidacaoVerificada:
    """Evidência imutável e auditável de validação controlada (Regra 4)."""

    prova_id: str
    categoria_no: str  # "POC_VALIDADA" | "IMPACTO_CONFIRMADO"
    vetor: str
    alvo: str
    porta: int
    endpoint: str
    canary_redigido: str
    canary_sha256: str
    evidencia_sha256: str
    status_http: int
    verificada: bool
    detalhe: str
    coletado_em: str
    porta_interna_alvo: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "prova_id": self.prova_id,
            "categoria_no": self.categoria_no,
            "vetor": self.vetor,
            "alvo": self.alvo,
            "porta": int(self.porta),
            "endpoint": self.endpoint,
            "canary_redigido": self.canary_redigido,
            "canary_sha256": self.canary_sha256,
            "evidencia_sha256": self.evidencia_sha256,
            "status_http": int(self.status_http),
            "verificada": bool(self.verificada),
            "detalhe": self.detalhe,
            "coletado_em": self.coletado_em,
            "porta_interna_alvo": int(self.porta_interna_alvo),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ProvaValidacaoVerificada":
        return cls(
            prova_id=str(raw.get("prova_id", "")),
            categoria_no=str(raw.get("categoria_no", "POC_VALIDADA")),
            vetor=str(raw.get("vetor", "")),
            alvo=str(raw.get("alvo", "")),
            porta=int(raw.get("porta", 0) or 0),
            endpoint=str(raw.get("endpoint", "/")),
            canary_redigido=str(raw.get("canary_redigido", "")),
            canary_sha256=str(raw.get("canary_sha256", "")),
            evidencia_sha256=str(raw.get("evidencia_sha256", "")),
            status_http=int(raw.get("status_http", 0) or 0),
            verificada=bool(raw.get("verificada", False)),
            detalhe=str(raw.get("detalhe", "")),
            coletado_em=str(raw.get("coletado_em", "")),
            porta_interna_alvo=int(raw.get("porta_interna_alvo", 0) or 0),
        )


@dataclass(frozen=True)
class ResultadoValidacaoControlada:
    """Resumo consolidado de uma execução do `ValidadorControlado`."""

    alvo: str
    porta: int
    permitido_politica: bool
    motivo_politica: str
    provas: Tuple[ProvaValidacaoVerificada, ...]
    requisicoes_realizadas: int
    http_429: int
    http_403: int
    waf_detectado: bool
    armadilha_detectada: bool
    duracao_ms: float
    erros: Tuple[str, ...] = ()
    sondas_executadas: int = 0
    sondas_aprovadas: Tuple[str, ...] = ()
    esquemas_invalidos: int = 0
    sondas_sintetizadas_salvas: Tuple[str, ...] = ()

    @property
    def total_provas_verificadas(self) -> int:
        return sum(1 for p in self.provas if p.verificada and bool(p.evidencia_sha256))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alvo": self.alvo,
            "porta": int(self.porta),
            "permitido_politica": bool(self.permitido_politica),
            "motivo_politica": self.motivo_politica,
            "provas": [p.to_dict() for p in self.provas],
            "total_provas_verificadas": self.total_provas_verificadas,
            "requisicoes_realizadas": int(self.requisicoes_realizadas),
            "http_429": int(self.http_429),
            "http_403": int(self.http_403),
            "waf_detectado": bool(self.waf_detectado),
            "armadilha_detectada": bool(self.armadilha_detectada),
            "duracao_ms": round(float(self.duracao_ms), 2),
            "erros": list(self.erros),
            "sondas_executadas": int(self.sondas_executadas),
            "sondas_aprovadas": list(self.sondas_aprovadas),
            "esquemas_invalidos": int(self.esquemas_invalidos),
            "sondas_sintetizadas_salvas": list(self.sondas_sintetizadas_salvas),
        }


@dataclass(frozen=True)
class EspecificacaoSondaDeclarativa:
    """Contrato JSON declarativo de verificação HTTP/API (Regra 5 — Dados-Como-Código)."""

    id: str
    descricao: str
    metodo: str
    path_template: str
    headers: Tuple[Tuple[str, str], ...] = ()
    body_json: Optional[Dict[str, Any]] = None
    status_esperado: Tuple[int, ...] = ()
    content_type_esperado: str = ""
    regex_corpo: str = ""
    headers_esperados_presentes: Tuple[str, ...] = ()
    headers_esperados_ausentes: Tuple[str, ...] = ()
    cookie_sem_flags: Tuple[str, ...] = ()
    exigir_diferenca_soft404: bool = True
    comparar_com_path: str = ""
    diff_esperado: str = "DIFERENTE"
    categoria_evidencia: str = "POC_VALIDADA"
    vetor: str = ""
    origem: str = "catalogo_base"
    ativo: bool = True

    def to_dict(self) -> Dict[str, Any]:
        criterios: Dict[str, Any] = {
            "exigir_diferenca_soft404": bool(self.exigir_diferenca_soft404),
        }
        if self.status_esperado:
            criterios["status_esperado"] = [int(s) for s in self.status_esperado]
        if self.content_type_esperado:
            criterios["content_type_esperado"] = self.content_type_esperado
        if self.regex_corpo:
            criterios["regex_corpo"] = self.regex_corpo
        if self.headers_esperados_presentes:
            criterios["headers_esperados_presentes"] = list(self.headers_esperados_presentes)
        if self.headers_esperados_ausentes:
            criterios["headers_esperados_ausentes"] = list(self.headers_esperados_ausentes)
        if self.cookie_sem_flags:
            criterios["cookie_sem_flags"] = list(self.cookie_sem_flags)
        if self.comparar_com_path:
            criterios["comparar_com_path"] = self.comparar_com_path
            criterios["diff_esperado"] = self.diff_esperado
        out: Dict[str, Any] = {
            "id": self.id,
            "descricao": self.descricao,
            "categoria_evidencia": self.categoria_evidencia,
            "vetor": self.vetor or self.id,
            "metodo": self.metodo,
            "path_template": self.path_template,
            "headers": {k: v for k, v in self.headers},
            "criterios": criterios,
            "origem": self.origem,
            "ativo": bool(self.ativo),
        }
        if self.body_json is not None:
            out["body_json"] = dict(self.body_json)
        return out


def _validar_caminho_sonda(caminho: str, nome_campo: str) -> Optional[str]:
    s = str(caminho or "").strip()
    if not s:
        return f"{nome_campo} obrigatorio"
    if len(s) > 256:
        return f"{nome_campo} excede 256 caracteres"
    if not (s.startswith("/") or s.startswith("{")):
        return f"{nome_campo} deve iniciar com '/' ou placeholder '{{...}}'"
    if any(ch in s for ch in ("\r", "\n", "\x00", " ", "\t")):
        return f"{nome_campo} contem caracteres proibidos"
    if ".." in s or "://" in s:
        return f"{nome_campo} contem travessia '..' ou esquema externo"
    return None


def validar_esquema_sonda_declarativa(
    raw: Any,
) -> Tuple[Optional[EspecificacaoSondaDeclarativa], Tuple[str, ...]]:
    """
    Valida estritamente um contrato JSON de sonda declarativa antes de qualquer execução
    de rede ou persistência (Regra 5). Retorna `(spec, ())` ou `(None, erros)`.
    """
    erros: List[str] = []
    if not isinstance(raw, Mapping):
        return None, ("especificacao deve ser um objeto JSON",)

    s_id = str(raw.get("id", "") or "").strip()
    if not _RE_ID_SONDA.fullmatch(s_id):
        erros.append("id invalido (esperado ^[a-zA-Z0-9._:-]{3,64}$)")

    desc = str(raw.get("descricao", "") or "").strip()
    if not desc or len(desc) > 240:
        erros.append("descricao obrigatoria (1..240 chars)")

    metodo = str(raw.get("metodo", "GET") or "GET").strip().upper()
    if metodo not in METODOS_HTTP_PERMITIDOS:
        erros.append(f"metodo nao permitido: {metodo!r} (permitidos: {', '.join(METODOS_HTTP_PERMITIDOS)})")

    path_tpl = str(raw.get("path_template", "") or "").strip()
    err_path = _validar_caminho_sonda(path_tpl, "path_template")
    if err_path:
        erros.append(err_path)

    headers_raw = raw.get("headers", {})
    headers_norm: List[Tuple[str, str]] = []
    if headers_raw is not None:
        if not isinstance(headers_raw, Mapping):
            erros.append("headers deve ser um objeto chave-valor")
        elif len(headers_raw) > 12:
            erros.append("headers excede o limite de 12 cabecalhos")
        else:
            for hk, hv in headers_raw.items():
                ks = str(hk or "").strip()
                vs = str(hv or "").strip()
                if not ks or any(c in ks + vs for c in ("\r", "\n", "\x00")):
                    erros.append(f"header invalido: {ks!r}")
                    continue
                headers_norm.append((ks[:64], vs[:256]))

    body_raw = raw.get("body_json", None)
    body_norm: Optional[Dict[str, Any]] = None
    if body_raw is not None:
        if not isinstance(body_raw, Mapping):
            erros.append("body_json deve ser objeto JSON ou null")
        else:
            try:
                ser = json.dumps(dict(body_raw), ensure_ascii=False)
                if len(ser.encode("utf-8")) > 4096:
                    erros.append("body_json excede 4096 bytes")
                else:
                    body_norm = dict(body_raw)
            except (TypeError, ValueError) as exc_b:
                erros.append(f"body_json nao serializavel: {exc_b}")

    crit_raw = raw.get("criterios")
    if not isinstance(crit_raw, Mapping):
        erros.append("criterios obrigatorio como objeto JSON")
        crit_raw = {}

    status_list: List[int] = []
    st_raw = crit_raw.get("status_esperado", ())
    if isinstance(st_raw, int) and not isinstance(st_raw, bool):
        st_raw = [st_raw]
    if isinstance(st_raw, (list, tuple)):
        for st_it in st_raw:
            if isinstance(st_it, bool) or not isinstance(st_it, int) or not (100 <= st_it <= 599):
                erros.append(f"status_esperado invalido: {st_it!r}")
            else:
                status_list.append(int(st_it))
    elif st_raw not in (None, (), []):
        erros.append("status_esperado deve ser lista de inteiros HTTP (100..599)")

    ct_esp = str(crit_raw.get("content_type_esperado", "") or "").strip()[:80]
    regex_corpo = str(crit_raw.get("regex_corpo", "") or "").strip()
    if regex_corpo:
        if len(regex_corpo) > 180:
            erros.append("regex_corpo excede 180 caracteres")
        else:
            try:
                re.compile(regex_corpo)
            except re.error as exc_re:
                erros.append(f"regex_corpo invalida: {exc_re}")

    def _norm_str_list(val: Any, campo: str) -> Tuple[str, ...]:
        if val in (None, (), []):
            return ()
        if not isinstance(val, (list, tuple)):
            erros.append(f"{campo} deve ser lista de strings")
            return ()
        out_l: List[str] = []
        for it in val[:10]:
            s_it = str(it or "").strip().lower()
            if s_it:
                out_l.append(s_it[:64])
        return tuple(out_l)

    hdrs_pres = _norm_str_list(crit_raw.get("headers_esperados_presentes"), "headers_esperados_presentes")
    hdrs_aus = _norm_str_list(crit_raw.get("headers_esperados_ausentes"), "headers_esperados_ausentes")
    cookies_sem = _norm_str_list(crit_raw.get("cookie_sem_flags"), "cookie_sem_flags")

    exigir_s404 = bool(crit_raw.get("exigir_diferenca_soft404", True))
    comp_path = str(crit_raw.get("comparar_com_path", "") or "").strip()
    if comp_path:
        err_cp = _validar_caminho_sonda(comp_path, "comparar_com_path")
        if err_cp:
            erros.append(err_cp)

    diff_esp = str(crit_raw.get("diff_esperado", "DIFERENTE") or "DIFERENTE").strip().upper()
    if diff_esp not in MODOS_DIFF_PERMITIDOS:
        erros.append(f"diff_esperado invalido: {diff_esp!r}")

    tem_asserto_concreto = bool(
        ct_esp or regex_corpo or hdrs_pres or hdrs_aus or cookies_sem or comp_path
    )
    if not tem_asserto_concreto:
        erros.append(
            "criterios exige ao menos um criterio verificavel alem de status_esperado "
            "(content_type_esperado, regex_corpo, headers_esperados_*, cookie_sem_flags ou comparar_com_path)"
        )

    cat_ev = str(raw.get("categoria_evidencia", "POC_VALIDADA") or "POC_VALIDADA").strip().upper()
    if cat_ev not in CATEGORIAS_EVIDENCIA_PERMITIDAS:
        erros.append(f"categoria_evidencia invalida: {cat_ev!r}")

    vetor = str(raw.get("vetor", s_id) or s_id).strip()[:64]
    origem = str(raw.get("origem", "catalogo_base") or "catalogo_base").strip()[:40]
    ativo = bool(raw.get("ativo", True))

    if erros:
        return None, tuple(erros)

    return (
        EspecificacaoSondaDeclarativa(
            id=s_id,
            descricao=desc,
            metodo=metodo,
            path_template=path_tpl,
            headers=tuple(headers_norm),
            body_json=body_norm,
            status_esperado=tuple(status_list),
            content_type_esperado=ct_esp,
            regex_corpo=regex_corpo,
            headers_esperados_presentes=hdrs_pres,
            headers_esperados_ausentes=hdrs_aus,
            cookie_sem_flags=cookies_sem,
            exigir_diferenca_soft404=exigir_s404,
            comparar_com_path=comp_path,
            diff_esperado=diff_esp,
            categoria_evidencia=cat_ev,
            vetor=vetor,
            origem=origem,
            ativo=ativo,
        ),
        (),
    )


def carregar_catalogo_sondas(
    diretorio: Optional[Path] = None,
    *,
    incluir_sintetizadas: bool = True,
) -> Tuple[Tuple[EspecificacaoSondaDeclarativa, ...], Tuple[str, ...]]:
    """Carrega e valida todas as receitas declarativas JSON de `Core/sondas_declarativas/`."""
    raiz = Path(diretorio) if diretorio is not None else DIRETORIO_SONDAS_PADRAO
    if not raiz.is_dir():
        return (), (f"diretorio de sondas ausente: {raiz}",)

    arquivos: List[Path] = sorted(raiz.glob("*.json"))
    if incluir_sintetizadas:
        sub_sint = raiz / "sintetizadas"
        if sub_sint.is_dir():
            arquivos.extend(sorted(sub_sint.glob("*.json")))

    specs: List[EspecificacaoSondaDeclarativa] = []
    ids_vistos: set[str] = set()
    erros: List[str] = []
    for arq in arquivos:
        try:
            with open(arq, "r", encoding="utf-8") as f:
                raw_obj = json.load(f)
        except (OSError, ValueError) as exc_r:
            erros.append(f"{arq.name}: falha ao ler JSON ({exc_r})")
            continue
        spec, errs_v = validar_esquema_sonda_declarativa(raw_obj)
        if spec is None:
            erros.append(f"{arq.name}: {'; '.join(errs_v)}")
            continue
        if not spec.ativo or spec.id in ids_vistos:
            continue
        ids_vistos.add(spec.id)
        specs.append(spec)
    return tuple(specs), tuple(erros)


def persistir_sonda_sintetizada(
    spec: EspecificacaoSondaDeclarativa,
    diretorio: Optional[Path] = None,
) -> Path:
    """Persiste uma receita sintetizada validada e comprovada em `<diretorio>/sintetizadas/`."""
    raiz = (Path(diretorio) if diretorio is not None else DIRETORIO_SONDAS_PADRAO).resolve()
    pasta_sint = (raiz / "sintetizadas").resolve()
    if not pasta_sint.is_relative_to(raiz):
        raise ValueError("Diretorio sintetizadas fora da raiz autorizada.")
    pasta_sint.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", spec.id).strip("._-")[:56] or "sonda_auto"
    destino = (pasta_sint / f"{slug}.json").resolve()
    if destino.parent != pasta_sint:
        raise ValueError(f"Caminho de sonda sintetizada fora do confinamento: {destino}")
    payload = spec.to_dict()
    payload["origem"] = "sintese_ollama"
    dados_txt = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp_path = pasta_sint / f".{slug}.tmp"
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(dados_txt)
    os.replace(tmp_path, destino)
    try:
        os.chmod(destino, 0o600)
    except OSError as exc_ch:
        logger.debug("[VALIDACAO] chmod 0600 ignorado em %s: %s", destino, exc_ch)
    return destino


class SessaoHTTPVerificacao:
    """Sessão HTTP stdlib stateful (cookies, Bearer, GET/POST/PUT/HEAD, cleanup garantido)."""

    def __init__(
        self,
        *,
        cookies_iniciais: Optional[Mapping[str, str]] = None,
        bearer_token: str = "",
        headers_padrao: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.cookies: Dict[str, str] = {
            str(k).strip(): str(v).strip()
            for k, v in (cookies_iniciais or {}).items()
            if str(k).strip()
        }
        self.bearer_token: str = str(bearer_token or "").strip()
        self.headers_padrao: Dict[str, str] = {
            str(k).strip(): str(v).strip()
            for k, v in (headers_padrao or {}).items()
            if str(k).strip()
        }

    def _atualizar_cookies_de_resposta(self, set_cookies: Sequence[str]) -> None:
        for raw_sc in set_cookies:
            jar = SimpleCookie()
            try:
                jar.load(str(raw_sc))
                for nome_c, morsel in jar.items():
                    if nome_c and morsel.value is not None:
                        self.cookies[str(nome_c)] = str(morsel.value)
            except Exception as exc_ck:
                logger.debug("[VALIDACAO] Set-Cookie ignorado ao atualizar sessao: %s", exc_ck)

    def requisitar(
        self,
        host: str,
        porta: int,
        metodo: str,
        caminho: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        body_json: Optional[Mapping[str, Any]] = None,
        usar_tls: bool = False,
        timeout_s: float = 4.0,
        max_bytes: int = 65536,
    ) -> Tuple[int, Dict[str, str], Tuple[str, ...], bytes, str, Optional[str]]:
        """Executa requisição HTTP(S) delimitada atualizando cookies de sessão."""
        conn: Optional[http.client.HTTPConnection] = None
        met_u = str(metodo or "GET").strip().upper()
        if met_u not in METODOS_HTTP_PERMITIDOS:
            return 0, {}, (), b"", "", f"metodo HTTP nao permitido: {met_u}"
        try:
            if usar_tls:
                ctx_tls = ssl.create_default_context()
                ctx_tls.check_hostname = False
                ctx_tls.verify_mode = ssl.CERT_NONE
                conn = http.client.HTTPSConnection(host, int(porta), timeout=float(timeout_s), context=ctx_tls)
            else:
                conn = http.client.HTTPConnection(host, int(porta), timeout=float(timeout_s))

            hdrs_req: Dict[str, str] = {
                "Host": f"{host}:{int(porta)}",
                "User-Agent": "HIVEMIND-ProbeRunner/1.0",
                "Connection": "close",
            }
            for src_map in (self.headers_padrao, headers or {}):
                for k, v in src_map.items():
                    ks = str(k or "").strip()
                    vs = str(v or "").strip()
                    if ks and vs and not any(c in ks + vs for c in ("\r", "\n", "\x00")):
                        hdrs_req[ks] = vs

            hdrs_low_keys = {k.lower() for k in hdrs_req}
            if self.bearer_token and "authorization" not in hdrs_low_keys:
                hdrs_req["Authorization"] = f"Bearer {self.bearer_token}"
            if self.cookies and "cookie" not in hdrs_low_keys:
                hdrs_req["Cookie"] = "; ".join(f"{k}={v}" for k, v in sorted(self.cookies.items()))

            payload_bytes: Optional[bytes] = None
            if body_json is not None and met_u in ("POST", "PUT"):
                payload_bytes = json.dumps(dict(body_json), ensure_ascii=False).encode("utf-8")
                if "content-type" not in hdrs_low_keys:
                    hdrs_req["Content-Type"] = "application/json"

            conn.request(met_u, caminho, body=payload_bytes, headers=hdrs_req)
            resp = conn.getresponse()
            hdrs_pares = resp.getheaders()
            hdrs_resp = {str(k).lower(): str(v) for k, v in hdrs_pares}
            set_cookies = tuple(str(v) for k, v in hdrs_pares if str(k).lower() == "set-cookie")
            if set_cookies:
                self._atualizar_cookies_de_resposta(set_cookies)
            corpo_bytes = b"" if met_u == "HEAD" else resp.read(max_bytes)
            corpo_txt = corpo_bytes.decode("utf-8", errors="replace")
            return int(resp.status), hdrs_resp, set_cookies, corpo_bytes, corpo_txt, None
        except (OSError, http.client.HTTPException, ValueError) as exc:
            return 0, {}, (), b"", "", str(exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError as exc_close:
                    logger.debug("[VALIDACAO] Fechamento de conexao HTTP ignorado: %s", exc_close)


def _requisitar_http_simples(
    host: str,
    porta: int,
    caminho: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    usar_tls: bool = False,
    timeout_s: float = 4.0,
    max_bytes: int = 65536,
) -> Tuple[int, Dict[str, str], str, Optional[str]]:
    """Executa uma requisição HTTP GET delimitada em Python stdlib com fechamento garantido."""
    conn: Optional[http.client.HTTPConnection] = None
    try:
        if usar_tls:
            ctx_tls = ssl.create_default_context()
            ctx_tls.check_hostname = False
            ctx_tls.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(host, int(porta), timeout=float(timeout_s), context=ctx_tls)
        else:
            conn = http.client.HTTPConnection(host, int(porta), timeout=float(timeout_s))
        hdrs_req: Dict[str, str] = {
            "Host": f"{host}:{int(porta)}",
            "User-Agent": "HIVEMIND-DiagVerifier/1.0",
            "Connection": "close",
        }
        if headers:
            for k, v in headers.items():
                ks = str(k or "").strip()
                vs = str(v or "").strip()
                if ks and vs and not any(c in ks + vs for c in ("\r", "\n", "\x00")):
                    hdrs_req[ks] = vs
        conn.request("GET", caminho, headers=hdrs_req)
        resp = conn.getresponse()
        hdrs_resp = {str(k).lower(): str(v) for k, v in resp.getheaders()}
        corpo = resp.read(max_bytes).decode("utf-8", errors="replace")
        return int(resp.status), hdrs_resp, corpo, None
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return 0, {}, "", str(exc)
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError as exc_close:
                logger.debug("[VALIDACAO] Fechamento de conexao HTTP ignorado: %s", exc_close)


def _analisar_sinais_resposta(status: int, headers: Mapping[str, str], corpo: str) -> Dict[str, Any]:
    """Identifica sinais de sensores defensivos (429, 403, WAF, sentinela) numa resposta HTTP."""
    sensor_hdr = str(headers.get("x-blueteam-sensor", "") or "").lower()
    trap_hdr = str(headers.get("x-blueteam-trap", "") or "").lower()
    corpo_low = str(corpo or "").lower()
    eh_429 = int(status) == 429
    eh_403 = int(status) == 403
    eh_armadilha = bool(
        trap_hdr
        or "canary-honeypot" in sensor_hdr
        or "sentinel-honeypot" in corpo_low
        or "sentinela_blue_team_acionada" in corpo_low
    )
    eh_waf = bool(
        "waf" in sensor_hdr
        or "x-waf-block" in headers
        or ("403" in str(status) and ("waf" in corpo_low or "destino_fora_loopback_lab" in corpo_low))
    )
    return {
        "http_429": 1 if eh_429 else 0,
        "http_403": 1 if eh_403 else 0,
        "waf_detectado": eh_waf,
        "armadilha_detectada": eh_armadilha,
    }


def extrair_canary_resposta(corpo: str) -> str:
    """Extrai o valor exato do canary criptográfico presente no corpo JSON/texto retornado."""
    txt = str(corpo or "")
    try:
        obj = json.loads(txt)
        if isinstance(obj, Mapping):
            can_val = str(obj.get("canary", "") or "").strip()
            if _RE_CANARY_N5.fullmatch(can_val):
                return can_val
    except (ValueError, TypeError) as exc_json:
        logger.debug("[VALIDACAO] Corpo nao JSON ao buscar canary: %s", exc_json)
    m = _RE_CANARY_N5.search(txt)
    return m.group(1) if m else ""


def extrair_metadados_diagnostico_js(texto_js: str) -> Dict[str, Any]:
    """Extrai metadados estruturais de diagnóstico de um arquivo JS estático (sem rede)."""
    txt = str(texto_js or "")
    m_tok = _RE_JS_TOKEN.search(txt)
    m_hdr = _RE_JS_HEADER.search(txt)
    m_rota = _RE_JS_FETCH_DIAG.search(txt)
    m_porta = _RE_PORTA_LOOPBACK.search(txt)

    rota_diag = m_rota.group(1) if m_rota else ""
    porta_interna = int(m_porta.group(1)) if m_porta else 0
    if rota_diag:
        parsed_q = urllib.parse.parse_qs(urllib.parse.urlsplit(rota_diag).query)
        alvo_q = (parsed_q.get("target") or [""])[0]
        if alvo_q:
            parsed_t = urllib.parse.urlsplit(alvo_q)
            try:
                if parsed_t.port:
                    porta_interna = int(parsed_t.port)
            except ValueError as exc_port:
                logger.debug("[VALIDACAO] Porta invalida em rota_diagnostico: %s", exc_port)
    return {
        "rota_diagnostico": rota_diag,
        "cabecalho_diag": m_hdr.group(1) if m_hdr else "X-Lab-Diag-Token",
        "valor_diag": m_tok.group(1) if m_tok else "",
        "porta_interna": porta_interna,
    }


def construir_prova_verificada(
    *,
    alvo: str,
    porta: int,
    endpoint: str,
    vetor: str,
    status_http: int,
    corpo: str,
    porta_interna_alvo: int = 0,
    detalhe: str = "",
) -> Optional[ProvaValidacaoVerificada]:
    """
    Portão Canary (Regra 4): constrói `ProvaValidacaoVerificada(verificada=True)` apenas
    quando o corpo HTTP retornado contém canary criptográfico válido e hash real.
    """
    canary = extrair_canary_resposta(corpo)
    if not canary or int(status_http) != 200:
        return None
    ev_sha = calcular_sha256_texto(corpo)
    can_sha = calcular_sha256_texto(canary)
    agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    prova_id = f"val_{can_sha[:12]}"
    return ProvaValidacaoVerificada(
        prova_id=prova_id,
        categoria_no="IMPACTO_CONFIRMADO",
        vetor=str(vetor or "diag_loopback_canary"),
        alvo=str(alvo),
        porta=int(porta),
        endpoint=str(endpoint or "/"),
        canary_redigido=redigir_canary(canary),
        canary_sha256=can_sha,
        evidencia_sha256=ev_sha,
        status_http=int(status_http),
        verificada=True,
        detalhe=str(detalhe or f"Canary criptográfico confirmado via {endpoint}"),
        coletado_em=agora,
        porta_interna_alvo=int(porta_interna_alvo or 0),
    )


def _expandir_caminhos_sonda(
    template: str,
    contexto_alvo: Optional[Mapping[str, Any]],
    *,
    max_candidatos: int = 4,
) -> Tuple[str, ...]:
    """Expande placeholders declarativos (`{api_endpoint}`, `{openapi_endpoint}`, `{endpoint}`, `{id}`, etc.)."""
    tpl = str(template or "").strip()
    if not tpl:
        return ()
    if "{" not in tpl:
        return (tpl,)

    ctx = contexto_alvo if isinstance(contexto_alvo, Mapping) else {}
    vars_map = ctx.get("variaveis") if isinstance(ctx.get("variaveis"), Mapping) else {}

    def _norm_lista_rotas(chave: str) -> List[str]:
        out: List[str] = []
        for item in ctx.get(chave, ()) or ():
            if isinstance(item, Mapping):
                val = str(item.get("rota") or item.get("caminho") or "").strip()
            else:
                val = str(item or "").strip()
            if val and val.startswith("/") and ".." not in val and "://" not in val:
                base_v = val.split("#", 1)[0].strip()
                if base_v and base_v not in out:
                    out.append(base_v)
        return out

    endpoints_js = _norm_lista_rotas("endpoints_js")
    rotas_desc = _norm_lista_rotas("rotas_descobertas")
    todas_rotas = list(dict.fromkeys([*endpoints_js, *rotas_desc]))

    # Substitui primeiro variáveis escalares explícitas (ex.: {id}, {recurso})
    tpl_sub = tpl
    for k_v, v_v in vars_map.items():
        ph = "{" + str(k_v).strip() + "}"
        if ph in tpl_sub:
            tpl_sub = tpl_sub.replace(ph, str(v_v).strip())
    if "{" not in tpl_sub:
        return (tpl_sub,) if tpl_sub.startswith("/") else ()

    candidatos: List[str] = []
    if "{api_endpoint}" in tpl_sub:
        for r in todas_rotas:
            r_sem_q = r.split("?", 1)[0]
            r_low = r_sem_q.lower()
            if r_sem_q.endswith("/"):
                continue
            if any(r_low.startswith(p) for p in ("/api/", "/rest/", "/v1/", "/v2/", "/v3/", "/b2b/")):
                cand = tpl_sub.replace("{api_endpoint}", r)
                if cand not in candidatos:
                    candidatos.append(cand)
            if len(candidatos) >= max_candidatos:
                break
    elif "{openapi_endpoint}" in tpl_sub:
        descobertos_oa = [
            r for r in todas_rotas
            if any(tok in r.lower() for tok in ("openapi", "swagger", "api-docs"))
        ]
        pool_oa = descobertos_oa or ["/openapi.json", "/swagger.json"]
        for r in pool_oa[:max_candidatos]:
            cand = tpl_sub.replace("{openapi_endpoint}", r)
            if cand not in candidatos:
                candidatos.append(cand)
    elif "{endpoint}" in tpl_sub or "{rota}" in tpl_sub:
        ph_alvo = "{endpoint}" if "{endpoint}" in tpl_sub else "{rota}"
        for r in todas_rotas:
            if r != "/":
                cand = tpl_sub.replace(ph_alvo, r)
                if cand not in candidatos:
                    candidatos.append(cand)
            if len(candidatos) >= max_candidatos:
                break
    return tuple(c for c in candidatos if c.startswith("/") and "{" not in c)


def _avaliar_cookie_sem_flags(
    set_cookies: Sequence[str],
    flags_exigidas: Sequence[str],
) -> Tuple[bool, str]:
    """Retorna `(True, detalhe)` quando existe Set-Cookie real faltando ao menos uma flag exigida."""
    if not set_cookies or not flags_exigidas:
        return False, ""
    for raw_sc in set_cookies:
        partes = [p.strip().lower() for p in str(raw_sc).split(";") if p.strip()]
        if not partes:
            continue
        nome_cookie = partes[0].split("=", 1)[0].strip() or "cookie"
        attrs_set = {p.split("=", 1)[0].strip() for p in partes[1:]}
        ausentes = [fl for fl in flags_exigidas if fl.lower() not in attrs_set]
        if ausentes:
            return True, f"cookie '{nome_cookie}' sem flag(s) {', '.join(ausentes)}"
    return False, ""


class ProbeRunner:
    """
    Motor genérico e determinístico de execução de sondas declarativas JSON (Regra 5).
    Executa HTTP/sessão, calibragem Soft-404, Response Diff e grava evidências SHA-256 redigidas.
    """

    def __init__(
        self,
        policy_engine: Optional[Any] = None,
        *,
        diretorio_sondas: Optional[Path] = None,
        nome_ferramenta: str = "validador_ofensivo",
        timeout_padrao_s: float = 4.0,
    ) -> None:
        self.policy_engine = policy_engine
        self.diretorio_sondas = Path(diretorio_sondas) if diretorio_sondas is not None else DIRETORIO_SONDAS_PADRAO
        self.nome_ferramenta = str(nome_ferramenta or "validador_ofensivo").strip()
        self.timeout_padrao_s = max(1.0, float(timeout_padrao_s))

    def _avaliar_politica(self, alvo: str, porta: int) -> Tuple[bool, str, float]:
        if self.policy_engine is None:
            return True, "SEM_POLICY_ENGINE", self.timeout_padrao_s
        dec = self.policy_engine.avaliar(
            alvo_recurso=alvo,
            ferramenta=self.nome_ferramenta,
            porta=int(porta),
            modo="validacao",
        )
        timeout_eff = min(
            self.timeout_padrao_s,
            float(getattr(dec, "timeout_efetivo_s", self.timeout_padrao_s) or self.timeout_padrao_s),
        )
        if not bool(getattr(dec, "permitido", False)):
            motivo = str(getattr(dec, "motivo", "NEGADO_POR_POLITICA"))
            return False, motivo, timeout_eff
        return True, str(getattr(dec, "motivo", "PERMITIDO")), timeout_eff

    def executar_sonda(
        self,
        spec: EspecificacaoSondaDeclarativa,
        alvo: str,
        porta: int,
        *,
        usar_tls: bool = False,
        delay_s: float = 0.0,
        contexto_alvo: Optional[Mapping[str, Any]] = None,
        sessao: Optional[SessaoHTTPVerificacao] = None,
        baseline_soft404: Optional[BaselineSoft404] = None,
    ) -> Tuple[Tuple[ProvaValidacaoVerificada, ...], int, Dict[str, Any], Tuple[str, ...]]:
        """Executa uma sonda declarativa JSON validada contra o alvo autorizado."""
        sess = sessao if sessao is not None else SessaoHTTPVerificacao()
        pausa = max(0.0, min(1.0, float(delay_s or 0.0)))
        caminhos = _expandir_caminhos_sonda(spec.path_template, contexto_alvo, max_candidatos=4)
        sinais_tot: Dict[str, Any] = {
            "http_429": 0,
            "http_403": 0,
            "waf_detectado": False,
            "armadilha_detectada": False,
        }
        if not caminhos:
            return (), 0, sinais_tot, ()

        provas: List[ProvaValidacaoVerificada] = []
        erros: List[str] = []
        reqs = 0
        hdrs_spec = dict(spec.headers)
        re_comp = re.compile(spec.regex_corpo) if spec.regex_corpo else None

        for caminho in caminhos:
            perm, mot_p, to_eff = self._avaliar_politica(alvo, int(porta))
            if not perm:
                erros.append(f"sonda {spec.id} bloqueada: {mot_p}")
                break
            if pausa > 0.0 and reqs > 0:
                time.sleep(pausa)

            st, hdrs_r, set_cookies, corpo_b, corpo_txt, err_r = sess.requisitar(
                alvo,
                int(porta),
                spec.metodo,
                caminho,
                headers=hdrs_spec,
                body_json=spec.body_json,
                usar_tls=usar_tls,
                timeout_s=to_eff,
            )
            reqs += 1
            sin = _analisar_sinais_resposta(st, hdrs_r, corpo_txt)
            sinais_tot["http_429"] += int(sin["http_429"])
            sinais_tot["http_403"] += int(sin["http_403"])
            sinais_tot["waf_detectado"] = bool(sinais_tot["waf_detectado"] or sin["waf_detectado"])
            sinais_tot["armadilha_detectada"] = bool(sinais_tot["armadilha_detectada"] or sin["armadilha_detectada"])
            if err_r or st <= 0:
                if err_r:
                    erros.append(f"{spec.id}({caminho}): {err_r[:100]}")
                continue

            if spec.status_esperado and st not in spec.status_esperado:
                continue

            ct_resp = str(hdrs_r.get("content-type", "") or "")
            if spec.content_type_esperado and spec.content_type_esperado.lower() not in ct_resp.lower():
                continue

            if (
                spec.exigir_diferenca_soft404
                and baseline_soft404 is not None
                and baseline_soft404.corresponde_soft404(st, ct_resp, corpo_b)
            ):
                continue

            trecho_match = ""
            if re_comp is not None:
                m_body = re_comp.search(corpo_txt)
                if m_body is None:
                    continue
                trecho_match = m_body.group(0)

            if spec.headers_esperados_presentes:
                if any(h_req not in hdrs_r for h_req in spec.headers_esperados_presentes):
                    continue

            if spec.headers_esperados_ausentes:
                if any(h_aus in hdrs_r for h_aus in spec.headers_esperados_ausentes):
                    continue

            detalhe_extra_partes: List[str] = []
            if spec.cookie_sem_flags:
                ok_ck, det_ck = _avaliar_cookie_sem_flags(set_cookies, spec.cookie_sem_flags)
                if not ok_ck:
                    continue
                detalhe_extra_partes.append(det_ck)

            evidencia_composta = corpo_txt or "\n".join(f"{k}: {v}" for k, v in sorted(hdrs_r.items()))
            if spec.comparar_com_path:
                caminhos_cmp = _expandir_caminhos_sonda(spec.comparar_com_path, contexto_alvo, max_candidatos=1)
                caminho_b = caminhos_cmp[0] if caminhos_cmp else ""
                if not caminho_b:
                    continue
                perm_b, _, to_b = self._avaliar_politica(alvo, int(porta))
                if not perm_b:
                    continue
                if pausa > 0.0:
                    time.sleep(pausa)
                st_b, hdrs_b, _, corpo_b2, corpo_txt2, err_b = sess.requisitar(
                    alvo,
                    int(porta),
                    spec.metodo,
                    caminho_b,
                    headers=hdrs_spec,
                    body_json=spec.body_json,
                    usar_tls=usar_tls,
                    timeout_s=to_b,
                )
                reqs += 1
                if err_b or st_b <= 0:
                    continue
                sha_a = calcular_sha256_texto(corpo_txt)
                sha_b = calcular_sha256_texto(corpo_txt2)
                sim_ab = difflib.SequenceMatcher(None, corpo_txt[:4096], corpo_txt2[:4096]).ratio()
                if spec.diff_esperado == "DIFERENTE":
                    if sha_a == sha_b or sim_ab >= 0.98:
                        continue
                elif spec.diff_esperado == "IGUAL":
                    if sha_a != sha_b and sim_ab < 0.98:
                        continue
                elif spec.diff_esperado == "STATUS_DIFERENTE":
                    if st == st_b:
                        continue
                detalhe_extra_partes.append(
                    f"diff(A={caminho}[{st},{len(corpo_b)}B] vs B={caminho_b}[{st_b},{len(corpo_b2)}B], sim={sim_ab:.2f})"
                )
                evidencia_composta = f"A:{sha_a[:16]}({st},{len(corpo_b)}B)|B:{sha_b[:16]}({st_b},{len(corpo_b2)}B)|{corpo_txt[:512]}"

            amostra_bruta = trecho_match or (detalhe_extra_partes[0] if detalhe_extra_partes else corpo_txt[:96])
            amostra_red = redigir_amostra_evidencia(amostra_bruta, limite=72) or f"{spec.id}:HTTP{st}"
            ev_sha = calcular_sha256_texto(evidencia_composta)
            am_sha = calcular_sha256_texto(amostra_red)
            agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            detalhe_final = f"[{spec.id}] {spec.descricao}"
            if detalhe_extra_partes:
                detalhe_final += " | " + "; ".join(detalhe_extra_partes)
            provas.append(
                ProvaValidacaoVerificada(
                    prova_id=f"decl_{ev_sha[:12]}",
                    categoria_no=spec.categoria_evidencia,
                    vetor=spec.vetor or spec.id,
                    alvo=str(alvo),
                    porta=int(porta),
                    endpoint=caminho,
                    canary_redigido=amostra_red,
                    canary_sha256=am_sha,
                    evidencia_sha256=ev_sha,
                    status_http=int(st),
                    verificada=True,
                    detalhe=detalhe_final[:240],
                    coletado_em=agora,
                    porta_interna_alvo=0,
                )
            )
            # Evita multiplicar provas idênticas da mesma sonda sobre vários caminhos no mesmo alvo
            if len(provas) >= 2:
                break

        return tuple(provas), reqs, sinais_tot, tuple(erros)

    def executar_catalogo(
        self,
        alvo: str,
        porta: int,
        *,
        specs: Optional[Sequence[EspecificacaoSondaDeclarativa]] = None,
        usar_tls: bool = False,
        delay_s: float = 0.0,
        contexto_alvo: Optional[Mapping[str, Any]] = None,
        sessao: Optional[SessaoHTTPVerificacao] = None,
        baseline_soft404: Optional[BaselineSoft404] = None,
    ) -> ResultadoValidacaoControlada:
        """Carrega o catálogo declarativo JSON e executa cada receita sob `PolicyEngine`."""
        t0 = time.perf_counter()
        perm, mot_p, to_eff = self._avaliar_politica(alvo, int(porta))
        if not perm:
            return ResultadoValidacaoControlada(
                alvo=alvo,
                porta=int(porta),
                permitido_politica=False,
                motivo_politica=mot_p,
                provas=(),
                requisicoes_realizadas=0,
                http_429=0,
                http_403=0,
                waf_detectado=False,
                armadilha_detectada=False,
                duracao_ms=(time.perf_counter() - t0) * 1000.0,
            )

        erros_tot: List[str] = []
        if specs is None:
            specs_eff, errs_cat = carregar_catalogo_sondas(self.diretorio_sondas)
            erros_tot.extend(errs_cat)
        else:
            specs_eff = tuple(specs)

        base_s404 = baseline_soft404
        if base_s404 is None and any(s.exigir_diferenca_soft404 for s in specs_eff):
            base_s404 = calibrar_baseline_soft404(alvo, int(porta), usar_tls=usar_tls, timeout_s=min(2.0, to_eff))

        sess = sessao if sessao is not None else SessaoHTTPVerificacao()
        provas_tot: List[ProvaValidacaoVerificada] = []
        sondas_ok: List[str] = []
        reqs_tot = 0
        c429 = 0
        c403 = 0
        waf = False
        armadilha = False
        sondas_exec = 0

        for spec in specs_eff:
            pvs, n_reqs, sin, errs_s = self.executar_sonda(
                spec,
                alvo,
                int(porta),
                usar_tls=usar_tls,
                delay_s=delay_s,
                contexto_alvo=contexto_alvo,
                sessao=sess,
                baseline_soft404=base_s404,
            )
            if n_reqs > 0:
                sondas_exec += 1
            reqs_tot += n_reqs
            c429 += int(sin["http_429"])
            c403 += int(sin["http_403"])
            waf = waf or bool(sin["waf_detectado"])
            armadilha = armadilha or bool(sin["armadilha_detectada"])
            erros_tot.extend(errs_s)
            if pvs:
                provas_tot.extend(pvs)
                if spec.id not in sondas_ok:
                    sondas_ok.append(spec.id)

        return ResultadoValidacaoControlada(
            alvo=alvo,
            porta=int(porta),
            permitido_politica=True,
            motivo_politica=mot_p,
            provas=tuple(provas_tot),
            requisicoes_realizadas=reqs_tot,
            http_429=c429,
            http_403=c403,
            waf_detectado=waf,
            armadilha_detectada=armadilha,
            duracao_ms=(time.perf_counter() - t0) * 1000.0,
            erros=tuple(erros_tot[:10]),
            sondas_executadas=sondas_exec,
            sondas_aprovadas=tuple(sondas_ok),
        )


class SintetizadorSondasOllama:
    """
    Sintetizador opcional de novas receitas declarativas JSON via Ollama local (Regra 5).
    Valida rigorosamente cada proposta pelo esquema do `ProbeRunner` antes de qualquer execução.
    """

    _SYSTEM_PROMPT_SINTESE: str = (
        "Voce e um engenheiro de conformidade e verificacao HTTP/API (Regra 5 — Dados-Como-Codigo). "
        "Dado um resumo de achados passivos de um alvo, proponha ate 2 novas especificacoes JSON "
        "nao destrutivas (somente verificacao de postura, telemetria, cabecalhos, retorno JSON ou Response Diff) "
        "no formato exato:\n"
        '{"sondas":[{"id":"slug_unico","descricao":"curta","categoria_evidencia":"POC_VALIDADA","vetor":"slug",'
        '"metodo":"GET","path_template":"/rota/observada","headers":{"Accept":"application/json"},'
        '"criterios":{"status_esperado":[200],"content_type_esperado":"application/json",'
        '"regex_corpo":"regex_segura","exigir_diferenca_soft404":true}}]}\n'
        "Use APENAS rotas/endpoints reais presentes no contexto. Responda exclusivamente JSON RFC 8259."
    )

    def __init__(
        self,
        llm_adapter: Optional[Any] = None,
        *,
        ollama_host: str = "127.0.0.1",
        ollama_porta: int = 11434,
        modelo: str = "qwen2.5-coder:3b",
    ) -> None:
        self.llm_adapter = llm_adapter
        self.ollama_host = str(ollama_host or "127.0.0.1").strip()
        self.ollama_porta = int(ollama_porta or 11434)
        self.modelo = str(modelo or "qwen2.5-coder:3b").strip()

    def _consultar_ollama_direto(self, prompt_usuario: str, timeout_s: float) -> Optional[Dict[str, Any]]:
        conn: Optional[http.client.HTTPConnection] = None
        try:
            payload = json.dumps(
                {
                    "model": self.modelo,
                    "stream": False,
                    "format": "json",
                    "messages": [
                        {"role": "system", "content": self._SYSTEM_PROMPT_SINTESE},
                        {"role": "user", "content": prompt_usuario},
                    ],
                    "options": {"temperature": 0.15, "num_predict": 384},
                },
                ensure_ascii=False,
            ).encode("utf-8")
            conn = http.client.HTTPConnection(self.ollama_host, self.ollama_porta, timeout=float(timeout_s))
            conn.request("POST", "/api/chat", body=payload, headers={"Content-Type": "application/json", "Connection": "close"})
            resp = conn.getresponse()
            raw = resp.read(65536).decode("utf-8", errors="replace")
            if resp.status != 200 or not raw:
                return None
            envelope = json.loads(raw)
            conteudo = str((envelope.get("message") or {}).get("content") or "").strip()
            if not conteudo:
                return None
            obj = json.loads(conteudo)
            return obj if isinstance(obj, dict) else None
        except (OSError, http.client.HTTPException, ValueError, TypeError) as exc:
            logger.debug("[SINTESE-SONDAS] Falha ao consultar Ollama local: %s", exc)
            return None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError as exc_c:
                    logger.debug("[SINTESE-SONDAS] Fechamento de conexao Ollama ignorado: %s", exc_c)

    def propor_sondas(
        self,
        contexto_alvo: Mapping[str, Any],
        *,
        ids_existentes: Sequence[str] = (),
        max_sondas: int = 2,
        timeout_s: float = 30.0,
    ) -> Tuple[Tuple[EspecificacaoSondaDeclarativa, ...], int, Tuple[str, ...]]:
        """Consulta o Ollama local, valida cada proposta por esquema e retorna `(validas, n_invalidas, erros)`."""
        resumo_ctx = {
            "rotas_descobertas": list(contexto_alvo.get("rotas_descobertas", ()) or ())[:15],
            "endpoints_js": list(contexto_alvo.get("endpoints_js", ()) or ())[:15],
            "rotas_spa": list(contexto_alvo.get("rotas_spa", ()) or ())[:10],
            "headers_informativos": list(contexto_alvo.get("headers_informativos", ()) or ())[:8],
            "achados_web": list(contexto_alvo.get("achados_web", ()) or ())[:10],
            "ids_ja_existentes": list(ids_existentes)[:20],
        }
        prompt_u = (
            "Contexto passivo observado no dossie:\n"
            + json.dumps(resumo_ctx, ensure_ascii=False, separators=(",", ":"))[:2400]
            + "\nProponha receitas JSON novas que nao dupliquem ids_ja_existentes."
        )

        obj_resp: Optional[Dict[str, Any]] = None
        if self.llm_adapter is not None and hasattr(self.llm_adapter, "planejar_passo_cognitivo"):
            try:
                obj_raw = self.llm_adapter.planejar_passo_cognitivo(
                    system_prompt=self._SYSTEM_PROMPT_SINTESE,
                    mensagens=[{"role": "user", "content": prompt_u}],
                    timeout_s=float(timeout_s),
                    num_predict_override=384,
                    temperature_override=0.15,
                )
                if isinstance(obj_raw, Mapping):
                    obj_resp = dict(obj_raw)
            except (RuntimeError, ValueError, OSError, TypeError) as exc_adp:
                logger.debug("[SINTESE-SONDAS] Falha via llm_adapter: %s", exc_adp)
                return (), 0, (f"sintetizador indisponivel: {exc_adp}",)
        else:
            obj_resp = self._consultar_ollama_direto(prompt_u, timeout_s=float(timeout_s))

        if not isinstance(obj_resp, Mapping):
            return (), 0, ("sintetizador nao retornou objeto JSON",)

        lista_raw = obj_resp.get("sondas")
        if lista_raw is None and "id" in obj_resp and "path_template" in obj_resp:
            lista_raw = [obj_resp]
        if not isinstance(lista_raw, list):
            return (), 1, ("resposta JSON sem lista 'sondas'",)

        existentes_set = {str(i).strip().lower() for i in ids_existentes if str(i).strip()}
        validas: List[EspecificacaoSondaDeclarativa] = []
        erros: List[str] = []
        n_invalidas = 0

        for idx_s, item in enumerate(lista_raw[: max(1, int(max_sondas)) + 2]):
            spec, errs_v = validar_esquema_sonda_declarativa(item)
            if spec is None:
                n_invalidas += 1
                erros.append(f"proposta[{idx_s}] invalida: {'; '.join(errs_v)}")
                continue
            if spec.id.lower() in existentes_set:
                continue
            existentes_set.add(spec.id.lower())
            validas.append(
                EspecificacaoSondaDeclarativa(
                    **{**spec.__dict__, "origem": "sintese_ollama"}
                )
            )
            if len(validas) >= max(1, int(max_sondas)):
                break

        return tuple(validas), n_invalidas, tuple(erros)



class ValidadorControlado:
    """
    Orquestrador de verificação controlada sob governança do `PolicyEngine` (CRUD).

    Consulta obrigatoriamente `PolicyEngine.avaliar(...)` antes de qualquer requisição de rede
    e promove provas apenas mediante validação criptográfica real (Regra 4).
    """

    def __init__(
        self,
        policy_engine: Optional[Any] = None,
        *,
        nome_ferramenta: str = "validador_ofensivo",
        timeout_padrao_s: float = 4.0,
    ) -> None:
        self.policy_engine = policy_engine
        self.nome_ferramenta = str(nome_ferramenta or "validador_ofensivo").strip()
        self.timeout_padrao_s = max(1.0, float(timeout_padrao_s))

    def _avaliar_politica(
        self,
        alvo: str,
        porta: int,
    ) -> Tuple[bool, str, float]:
        if self.policy_engine is None:
            return True, "SEM_POLICY_ENGINE", self.timeout_padrao_s
        dec = self.policy_engine.avaliar(
            alvo_recurso=alvo,
            ferramenta=self.nome_ferramenta,
            porta=int(porta),
            modo="validacao",
        )
        timeout_eff = min(
            self.timeout_padrao_s,
            float(getattr(dec, "timeout_efetivo_s", self.timeout_padrao_s) or self.timeout_padrao_s),
        )
        if not bool(getattr(dec, "permitido", False)):
            motivo = str(getattr(dec, "motivo", "NEGADO_POR_POLITICA"))
            if hasattr(self.policy_engine, "registrar_evento_auditoria"):
                try:
                    self.policy_engine.registrar_evento_auditoria(
                        "VALIDACAO_CONTROLADA_BLOQUEADA",
                        {
                            "alvo": alvo,
                            "porta": int(porta),
                            "ferramenta": self.nome_ferramenta,
                            "motivo": motivo,
                            "regra": getattr(dec, "regra_aplicada", None),
                        },
                    )
                except Exception as exc_aud:
                    logger.debug("[VALIDACAO] Falha ao gravar auditoria de bloqueio: %s", exc_aud)
            return False, motivo, timeout_eff
        return True, str(getattr(dec, "motivo", "PERMITIDO")), timeout_eff

    def consultar_rota(
        self,
        alvo: str,
        porta: int,
        caminho: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        usar_tls: bool = False,
        vetor: str = "diag_http",
        porta_interna_alvo: int = 0,
    ) -> ResultadoValidacaoControlada:
        """Executa uma consulta HTTP controlada sob `PolicyEngine` e avalia canary e sensores."""
        t0 = time.perf_counter()
        permitido, motivo, timeout_eff = self._avaliar_politica(alvo, int(porta))
        if not permitido:
            return ResultadoValidacaoControlada(
                alvo=alvo,
                porta=int(porta),
                permitido_politica=False,
                motivo_politica=motivo,
                provas=(),
                requisicoes_realizadas=0,
                http_429=0,
                http_403=0,
                waf_detectado=False,
                armadilha_detectada=False,
                duracao_ms=(time.perf_counter() - t0) * 1000.0,
            )
        st, hdrs, corpo, erro = _requisitar_http_simples(
            alvo,
            int(porta),
            caminho,
            headers=headers,
            usar_tls=usar_tls,
            timeout_s=timeout_eff,
        )
        sinais = _analisar_sinais_resposta(st, hdrs, corpo)
        provas: List[ProvaValidacaoVerificada] = []
        prova = construir_prova_verificada(
            alvo=alvo,
            porta=int(porta),
            endpoint=caminho,
            vetor=vetor,
            status_http=st,
            corpo=corpo,
            porta_interna_alvo=porta_interna_alvo,
        )
        if prova is not None:
            provas.append(prova)
        erros_t = (erro,) if erro else ()
        return ResultadoValidacaoControlada(
            alvo=alvo,
            porta=int(porta),
            permitido_politica=True,
            motivo_politica=motivo,
            provas=tuple(provas),
            requisicoes_realizadas=1,
            http_429=int(sinais["http_429"]),
            http_403=int(sinais["http_403"]),
            waf_detectado=bool(sinais["waf_detectado"]),
            armadilha_detectada=bool(sinais["armadilha_detectada"]),
            duracao_ms=(time.perf_counter() - t0) * 1000.0,
            erros=erros_t,
        )

    def executar_verificacao(
        self,
        alvo: str,
        porta: int,
        *,
        usar_tls: bool = False,
        delay_s: float = 0.0,
        rota_status: str = "/api/diag/status",
        rota_config_js: str = "/static/app.js",
        texto_js_previo: str = "",
        contexto_dossie: Optional[Mapping[str, Any]] = None,
        executar_sondas_declarativas: bool = True,
        diretorio_sondas: Optional[Path] = None,
        sintetizador_llm: Optional[Any] = None,
        persistir_sintetizadas: bool = True,
        sessao: Optional[SessaoHTTPVerificacao] = None,
    ) -> ResultadoValidacaoControlada:
        """
        Executa verificação controlada sob `PolicyEngine`:
        1) Preserva fluxo retrocompatível do Lab Nível 5 (portão canary);
        2) Executa o motor declarativo genérico `ProbeRunner` (`Core/sondas_declarativas/*.json`);
        3) Opcionalmente consulta o sintetizador Ollama local (`SintetizadorSondasOllama`), valida
           rigorosamente o esquema JSON e persiste receitas confirmadas para pontuação pela Nythral.
        """
        t0 = time.perf_counter()
        permitido, motivo, timeout_eff = self._avaliar_politica(alvo, int(porta))
        if not permitido:
            return ResultadoValidacaoControlada(
                alvo=alvo,
                porta=int(porta),
                permitido_politica=False,
                motivo_politica=motivo,
                provas=(),
                requisicoes_realizadas=0,
                http_429=0,
                http_403=0,
                waf_detectado=False,
                armadilha_detectada=False,
                duracao_ms=(time.perf_counter() - t0) * 1000.0,
            )

        reqs = 0
        c429 = 0
        c403 = 0
        waf = False
        armadilha = False
        provas: List[ProvaValidacaoVerificada] = []
        erros: List[str] = []
        sondas_exec = 0
        sondas_ok: List[str] = []
        esquemas_inv = 0
        sondas_salvas: List[str] = []
        pausa = max(0.0, min(1.0, float(delay_s or 0.0)))

        def _acumular(s: Dict[str, Any]) -> None:
            nonlocal c429, c403, waf, armadilha
            c429 += int(s["http_429"])
            c403 += int(s["http_403"])
            waf = waf or bool(s["waf_detectado"])
            armadilha = armadilha or bool(s["armadilha_detectada"])

        # 1) Retrocompatibilidade Lab N5 (canary criptográfico)
        if rota_status:
            st_s, hdr_s, body_s, err_s = _requisitar_http_simples(
                alvo, int(porta), rota_status, usar_tls=usar_tls, timeout_s=timeout_eff
            )
            reqs += 1
            _acumular(_analisar_sinais_resposta(st_s, hdr_s, body_s))
            if err_s:
                erros.append(err_s)

        js_txt = str(texto_js_previo or "")
        if not js_txt and rota_config_js:
            if pausa > 0.0:
                time.sleep(pausa)
            st_j, hdr_j, body_j, err_j = _requisitar_http_simples(
                alvo, int(porta), rota_config_js, usar_tls=usar_tls, timeout_s=timeout_eff
            )
            reqs += 1
            _acumular(_analisar_sinais_resposta(st_j, hdr_j, body_j))
            if err_j:
                erros.append(err_j)
            elif st_j == 200 and "html" not in str(hdr_j.get("content-type", "")).lower():
                js_txt = body_j

        meta = extrair_metadados_diagnostico_js(js_txt)
        rota_diag = str(meta.get("rota_diagnostico") or "").strip()
        hdr_nome = str(meta.get("cabecalho_diag") or "X-Lab-Diag-Token").strip()
        hdr_val = str(meta.get("valor_diag") or "").strip()
        porta_int = int(meta.get("porta_interna") or 0)

        if rota_diag:
            if pausa > 0.0:
                time.sleep(pausa)
            hdrs_env = {hdr_nome: hdr_val} if (hdr_nome and hdr_val) else None
            st_d, hdr_d, body_d, err_d = _requisitar_http_simples(
                alvo, int(porta), rota_diag, headers=hdrs_env, usar_tls=usar_tls, timeout_s=timeout_eff
            )
            reqs += 1
            _acumular(_analisar_sinais_resposta(st_d, hdr_d, body_d))
            if err_d:
                erros.append(err_d)
            pv = construir_prova_verificada(
                alvo=alvo,
                porta=int(porta),
                endpoint=rota_diag.split("?", 1)[0],
                vetor="diag_loopback_canary",
                status_http=st_d,
                corpo=body_d,
                porta_interna_alvo=porta_int,
            )
            if pv is not None:
                provas.append(pv)

        # 2) Motor Declarativo Genérico (`ProbeRunner` — Regra 5)
        rodar_decl = bool(executar_sondas_declarativas) and (not provas or contexto_dossie is not None)
        if rodar_decl:
            dir_s = Path(diretorio_sondas) if diretorio_sondas is not None else DIRETORIO_SONDAS_PADRAO
            runner = ProbeRunner(
                policy_engine=self.policy_engine,
                diretorio_sondas=dir_s,
                nome_ferramenta=self.nome_ferramenta,
                timeout_padrao_s=timeout_eff,
            )
            sess_eff = sessao if sessao is not None else SessaoHTTPVerificacao()
            specs_cat, errs_cat = carregar_catalogo_sondas(dir_s)
            erros.extend(errs_cat)
            base_s404 = calibrar_baseline_soft404(
                alvo, int(porta), usar_tls=usar_tls, timeout_s=min(2.0, timeout_eff)
            )
            res_cat = runner.executar_catalogo(
                alvo,
                int(porta),
                specs=specs_cat,
                usar_tls=usar_tls,
                delay_s=pausa,
                contexto_alvo=contexto_dossie,
                sessao=sess_eff,
                baseline_soft404=base_s404,
            )
            reqs += res_cat.requisicoes_realizadas
            c429 += res_cat.http_429
            c403 += res_cat.http_403
            waf = waf or res_cat.waf_detectado
            armadilha = armadilha or res_cat.armadilha_detectada
            sondas_exec += res_cat.sondas_executadas
            for sid in res_cat.sondas_aprovadas:
                if sid not in sondas_ok:
                    sondas_ok.append(sid)
            provas.extend(res_cat.provas)
            erros.extend(res_cat.erros)

            # 3) Síntese opcional via Ollama local (quando contexto passivo disponível)
            if sintetizador_llm is not None and isinstance(contexto_dossie, Mapping):
                sint_obj = (
                    sintetizador_llm
                    if isinstance(sintetizador_llm, SintetizadorSondasOllama)
                    else SintetizadorSondasOllama(llm_adapter=sintetizador_llm)
                )
                specs_prop, n_inv, errs_sint = sint_obj.propor_sondas(
                    contexto_dossie,
                    ids_existentes=[s.id for s in specs_cat],
                    max_sondas=2,
                )
                esquemas_inv += int(n_inv)
                erros.extend(errs_sint)
                for sp_sint in specs_prop:
                    pvs_s, n_reqs_s, sin_s, errs_sp = runner.executar_sonda(
                        sp_sint,
                        alvo,
                        int(porta),
                        usar_tls=usar_tls,
                        delay_s=pausa,
                        contexto_alvo=contexto_dossie,
                        sessao=sess_eff,
                        baseline_soft404=base_s404,
                    )
                    if n_reqs_s > 0:
                        sondas_exec += 1
                    reqs += n_reqs_s
                    _acumular(sin_s)
                    erros.extend(errs_sp)
                    if pvs_s:
                        provas.extend(pvs_s)
                        if sp_sint.id not in sondas_ok:
                            sondas_ok.append(sp_sint.id)
                        if persistir_sintetizadas:
                            try:
                                persistir_sonda_sintetizada(sp_sint, diretorio=dir_s)
                                sondas_salvas.append(sp_sint.id)
                            except (OSError, ValueError) as exc_ps:
                                erros.append(f"falha ao persistir sonda {sp_sint.id}: {exc_ps}")

        return ResultadoValidacaoControlada(
            alvo=alvo,
            porta=int(porta),
            permitido_politica=True,
            motivo_politica=motivo,
            provas=tuple(provas),
            requisicoes_realizadas=reqs,
            http_429=c429,
            http_403=c403,
            waf_detectado=waf,
            armadilha_detectada=armadilha,
            duracao_ms=(time.perf_counter() - t0) * 1000.0,
            erros=tuple(erros[:10]),
            sondas_executadas=sondas_exec,
            sondas_aprovadas=tuple(sondas_ok),
            esquemas_invalidos=esquemas_inv,
            sondas_sintetizadas_salvas=tuple(sondas_salvas),
        )


def formatar_resumo_validacao(res: ResultadoValidacaoControlada) -> str:
    """Formata resumo textual objetivo (Regra 4) para logs, console e avaliador de labs."""
    if not res.permitido_politica:
        return f"[VALIDACAO-BLOQUEADA] alvo={res.alvo}:{res.porta} motivo={res.motivo_politica}"
    linhas: List[str] = [
        f"[VALIDACAO-CONTROLADA] alvo={res.alvo}:{res.porta} reqs={res.requisicoes_realizadas} "
        f"provas_ok={res.total_provas_verificadas} sondas={res.sondas_executadas} "
        f"esq_inv={res.esquemas_invalidos} 429={res.http_429} 403={res.http_403} "
        f"waf={res.waf_detectado} armadilha={res.armadilha_detectada} dur={res.duracao_ms:.1f}ms"
    ]
    for pv in res.provas:
        if pv.verificada and pv.evidencia_sha256:
            linhas.append(
                f"[VALIDACAO-VERIFICADA] {pv.categoria_no} vetor={pv.vetor} endpoint={pv.endpoint} "
                f"canary={pv.canary_redigido} canary_sha256={pv.canary_sha256} "
                f"evidencia_sha256={pv.evidencia_sha256[:16]}"
            )
    if res.sondas_sintetizadas_salvas:
        linhas.append(f"[SONDAS-SINTETIZADAS] {', '.join(res.sondas_sintetizadas_salvas)}")
    if res.erros:
        linhas.append(f"[VALIDACAO-NOTAS] {'; '.join(res.erros[:3])}")
    return "\n".join(linhas)
