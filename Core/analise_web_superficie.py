"""Analisador de superfície web passiva/ativa somente-leitura (WAHH 2e).

Implementa descoberta estruturada de aplicação HTTP/HTTPS baseada nos
capítulos 3, 4, 7 e 16 de *The Web Application Hacker's Handbook (2nd Ed.)*
utilizando exclusivamente biblioteca padrão Python, resolução IPv4 explícita,
Target Scope Pinning estrito, prevenção contra XXE em sitemaps e governança
dinâmica via ``PolicyEngine`` e ``colony_runtime_config``.
"""

from __future__ import annotations

import hashlib
import html.parser
import ipaddress
import logging
import re
import socket
import ssl
import time
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Deque, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

try:
    from Core.opsec_redactor import OPSEC_REDACTOR_CANONICO
    from Core.policy_engine import (
        MOTIVO_ERRO_AVALIACAO_POLITICA,
        MOTIVO_POLICY_ENGINE_AUSENTE,
    )
except ImportError:
    from opsec_redactor import OPSEC_REDACTOR_CANONICO  # type: ignore
    from policy_engine import (  # type: ignore
        MOTIVO_ERRO_AVALIACAO_POLITICA,
        MOTIVO_POLICY_ENGINE_AUSENTE,
    )

logger = logging.getLogger("Hivemind.AnaliseWeb")

MODO_WEB_COMPLETA = "COMPLETA"
MODO_WEB_RAPIDA = "RAPIDA"
MODO_WEB_DESATIVADA = "DESATIVADA"
MODO_WEB_BLOQUEADO = "BLOQUEADO_POLITICA"

_MAX_BODY_BYTES = 262_144
_MAX_JS_BUNDLE_BYTES = 4_194_304
_MAX_BUNDLES_JS_BAIXAR = 12
_RE_LAZY_IMPORT_JS = re.compile(
    r"""\bimport\s*\(\s*['"`]((?:\./|/)?[A-Za-z0-9._/@-]{2,140}\.(?:js|mjs|cjs))['"`]\s*\)"""
)
_CAP_SEGURANCA_ROTAS_SEM_LIMITE = 240
_PROBES_SOFT404: Tuple[str, str] = (
    "/__hm_nonexistent_probe_a__",
    "/__hm_nonexistent_probe_b__",
)

ROTAS_RAPIDAS_WAHH2E: Tuple[str, ...] = (
    "/",
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/.git/HEAD",
    "/.env",
    "/admin",
    "/login",
    "/api",
    "/swagger.json",
    "/openapi.json",
    "/graphql",
    "/metrics",
    "/actuator/health",
)

ROTAS_CRITICAS_WAHH2E: Tuple[str, ...] = (
    # Descoberta estrutural e padrões well-known
    "/",
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
    "/.well-known/jwks.json",
    "/manifest.json",
    "/crossdomain.xml",
    # Controle de versão, segredos, env e backups (WAHH Cap. 4)
    "/.git/HEAD",
    "/.git/config",
    "/.svn/entries",
    "/.hg/requires",
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.htaccess",
    "/.htpasswd",
    "/backup.zip",
    "/backup.tar.gz",
    "/db.sql",
    "/dump.sql",
    "/.DS_Store",
    # Painéis administrativos e autenticação
    "/admin",
    "/admin/",
    "/administrator",
    "/login",
    "/signin",
    "/auth/login",
    "/console",
    "/dashboard",
    "/manager",
    "/panel",
    "/wp-admin",
    "/wp-login.php",
    "/phpmyadmin",
    "/server-status",
    "/server-info",
    # APIs, schemas OpenAPI/Swagger e GraphQL
    "/api",
    "/api/v1",
    "/api/health",
    "/swagger.json",
    "/swagger-ui.html",
    "/swagger-ui/",
    "/openapi.json",
    "/v3/api-docs",
    "/graphql",
    "/graphiql",
    "/docs",
    "/redoc",
    # Observabilidade, healthchecks e diagnósticos/debug
    "/metrics",
    "/prometheus",
    "/health",
    "/healthz",
    "/readyz",
    "/status",
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/phpinfo.php",
    "/info.php",
    "/debug",
    "/trace.axd",
    "/elmah.axd",
)

_ROTAS_VCS_OU_ENV: FrozenSet[str] = frozenset({
    "/.git/HEAD",
    "/.git/config",
    "/.svn/entries",
    "/.hg/requires",
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.htpasswd",
    "/backup.zip",
    "/backup.tar.gz",
    "/db.sql",
    "/dump.sql",
})

_ROTAS_API_DOCS: FrozenSet[str] = frozenset({
    "/swagger.json",
    "/swagger-ui.html",
    "/swagger-ui/",
    "/openapi.json",
    "/v3/api-docs",
    "/graphql",
    "/graphiql",
    "/redoc",
    "/docs",
})

_ROTAS_METRICS: FrozenSet[str] = frozenset({
    "/metrics",
    "/prometheus",
    "/server-status",
    "/server-info",
})

_ROTAS_ADMIN: FrozenSet[str] = frozenset({
    "/admin",
    "/admin/",
    "/administrator",
    "/console",
    "/manager",
    "/panel",
    "/wp-admin",
    "/phpmyadmin",
    "/actuator",
    "/actuator/env",
})

_PADROES_DEBUG_TRACE: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("Python Traceback", re.compile(r"Traceback \(most recent call last\):", re.IGNORECASE)),
    ("Werkzeug Debugger", re.compile(r"Werkzeug\s+Debugger|__debugger__\.js", re.IGNORECASE)),
    ("Django Debug", re.compile(r"You're seeing this error because you have <code>DEBUG = True</code>", re.IGNORECASE)),
    ("PHP Fatal/Warning", re.compile(r"(?:Fatal error|Parse error|Warning):\s+[^\n]{5,120}\s+in\s+\S+\s+on line \d+", re.IGNORECASE)),
    ("SQL Error Leak", re.compile(r"SQLSTATE\[\w+\]|You have an error in your SQL syntax|PostgreSQL.*ERROR:", re.IGNORECASE)),
    ("Java/Spring Trace", re.compile(r"Whitelabel Error Page|at [a-zA-Z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)")),
    ("ASP.NET Trace", re.compile(r"System\.NullReferenceException|Server Error in '/' Application", re.IGNORECASE)),
    ("PHPInfo Exposed", re.compile(r"<title>phpinfo\(\)</title>|PHP Version \d+\.\d+", re.IGNORECASE)),
)

_PADROES_COMENTARIO_SENSIVEL = re.compile(
    r"\b(?:TODO|FIXME|HACK|XXX|password|passwd|pwd|secret|token|api[_-]?key|internal|"
    r"staging|debug|admin|backdoor|db_host|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)\b",
    re.IGNORECASE,
)


_MAX_TRECHO_CORPO_HTTP_CHARS: int = 320
_RE_BLOCO_SCRIPT_STYLE = re.compile(r"(?is)<(?:script|style|noscript)\b[^>]*>.*?</(?:script|style|noscript)>")
_RE_TAG_HTML_SIMPLES = re.compile(r"<[^>]+>")
_RE_CTRL_NAO_ESPACO = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_CONTENT_TYPES_TEXTUAIS_EXATOS: FrozenSet[str] = frozenset(
    {
        "application/json",
        "application/xml",
        "application/javascript",
        "application/x-javascript",
        "application/xhtml+xml",
        "application/yaml",
        "application/x-yaml",
        "application/toml",
    }
)


def _eh_content_type_textual(content_type: str, corpo_texto: str) -> bool:
    """Determina de forma agnóstica se uma resposta HTTP tem carga textual segura para extrato."""
    if "\x00" in corpo_texto:
        return False
    ct = str(content_type or "").split(";", 1)[0].strip().lower()
    if ct:
        if ct.startswith("text/") or ct in _CONTENT_TYPES_TEXTUAIS_EXATOS:
            return True
        if ct.endswith(("+json", "+xml")):
            return True
        return False
    amostra = corpo_texto[:512]
    if not amostra:
        return False
    imprimiveis = sum(1 for ch in amostra if ch.isprintable() or ch in ("\n", "\r", "\t"))
    return (imprimiveis / float(len(amostra))) >= 0.85


def sanitizar_trecho_corpo_http(
    corpo_texto: str,
    content_type: str = "",
    *,
    max_chars: int = _MAX_TRECHO_CORPO_HTTP_CHARS,
) -> str:
    """
    Extrai trecho textual compacto e OPSEC-redigido de resposta HTTP (dado não confiável):
    - Ignora cargas binárias ou com byte NUL;
    - Remove blocos script/style e tags HTML em documentos HTML;
    - Remove caracteres de controle ASCII, colapsa espaços e aplica `OPSEC_REDACTOR_CANONICO`.
    """
    if not corpo_texto or not _eh_content_type_textual(content_type, corpo_texto):
        return ""
    limite = max(40, min(640, int(max_chars)))
    bruto = corpo_texto[: max(2048, limite * 6)]
    ct_low = str(content_type or "").lower()
    if "html" in ct_low or "<html" in bruto[:300].lower() or "<body" in bruto[:400].lower():
        bruto = _RE_BLOCO_SCRIPT_STYLE.sub(" ", bruto)
        bruto = _RE_TAG_HTML_SIMPLES.sub(" ", bruto)
    bruto = _RE_CTRL_NAO_ESPACO.sub(" ", bruto)
    colapsado = " ".join(bruto.split()).strip()
    if not colapsado:
        return ""
    return OPSEC_REDACTOR_CANONICO.redigir_texto(colapsado, limite=limite, colapsar_linhas=True)


@dataclass(frozen=True)
class RotaWebDescoberta:
    """Endpoint HTTP descoberto e validado dentro do escopo do alvo."""

    caminho: str
    status_http: int
    content_type: str = ""
    tamanho_bytes: int = 0
    titulo: str = ""
    categoria: str = "pagina"
    sensivel: bool = False
    motivo: str = ""
    observacao: str = ""
    trecho_corpo_sanitizado: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "caminho": self.caminho,
            "status_http": int(self.status_http),
            "content_type": self.content_type,
            "tamanho_bytes": int(self.tamanho_bytes),
            "titulo": self.titulo,
            "categoria": self.categoria,
            "sensivel": bool(self.sensivel),
            "motivo": self.motivo,
            "observacao": self.observacao,
            "trecho_corpo_sanitizado": self.trecho_corpo_sanitizado,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "RotaWebDescoberta":
        return cls(
            caminho=str(raw.get("caminho", "/")),
            status_http=int(raw.get("status_http", 0)),
            content_type=str(raw.get("content_type", "")),
            tamanho_bytes=int(raw.get("tamanho_bytes", 0)),
            titulo=str(raw.get("titulo", "")),
            categoria=str(raw.get("categoria", "pagina")),
            sensivel=bool(raw.get("sensivel", False)),
            motivo=str(raw.get("motivo", "")),
            observacao=str(raw.get("observacao", "")),
            trecho_corpo_sanitizado=str(raw.get("trecho_corpo_sanitizado", "")),
        )


@dataclass(frozen=True)
class FormularioWebDetectado:
    """Formulário HTML extraído durante o crawling passivo/somente-leitura."""

    pagina_origem: str
    action: str
    metodo: str
    tem_upload: bool = False
    tem_password: bool = False
    campos: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pagina_origem": self.pagina_origem,
            "action": self.action,
            "metodo": self.metodo,
            "tem_upload": bool(self.tem_upload),
            "tem_password": bool(self.tem_password),
            "campos": list(self.campos),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "FormularioWebDetectado":
        return cls(
            pagina_origem=str(raw.get("pagina_origem", "/")),
            action=str(raw.get("action", "")),
            metodo=str(raw.get("metodo", "GET")).upper(),
            tem_upload=bool(raw.get("tem_upload", False)),
            tem_password=bool(raw.get("tem_password", False)),
            campos=tuple(str(c) for c in raw.get("campos", ())),
        )


@dataclass(frozen=True)
class ResumoSuperficieWeb:
    """Resultado consolidado da análise de superfície web (WAHH 2e)."""

    alvo: str
    porta: int
    usar_tls: bool
    modo_execucao: str
    rotas_testadas: int
    rotas_descobertas: Tuple[RotaWebDescoberta, ...] = ()
    formularios: Tuple[FormularioWebDetectado, ...] = ()
    scripts_js: Tuple[str, ...] = ()
    comentarios_sensiveis: Tuple[str, ...] = ()
    debug_traces: Tuple[str, ...] = ()
    cookies_inseguros: Tuple[str, ...] = ()
    stack_detectada: Tuple[str, ...] = ()
    endpoints_api_ou_docs: Tuple[str, ...] = ()
    rotas_sensiveis_confirmadas: Tuple[str, ...] = ()
    links_externos_ignorados: Tuple[str, ...] = ()
    achados_web: Tuple[str, ...] = ()
    robots_txt_presente: bool = False
    sitemap_xml_presente: bool = False
    security_txt_presente: bool = False
    bloqueado_por_politica: bool = False
    motivo_bloqueio: str = ""
    erros_nao_fatais: Tuple[str, ...] = ()
    fluxo_profundo: Optional[Dict[str, Any]] = None
    http_2xx_count: int = 0
    http_403_count: int = 0
    http_429_count: int = 0
    respostas_http_validas: int = 0
    waf_detectado: bool = False

    def to_dict(self) -> Dict[str, Any]:
        c_2xx_rotas = sum(1 for r in self.rotas_descobertas if 200 <= int(r.status_http) < 300)
        c_403_rotas = sum(1 for r in self.rotas_descobertas if int(r.status_http) == 403)
        c_429_rotas = sum(1 for r in self.rotas_descobertas if int(r.status_http) == 429)
        return {
            "alvo": self.alvo,
            "porta": int(self.porta),
            "usar_tls": bool(self.usar_tls),
            "modo_execucao": self.modo_execucao,
            "rotas_testadas": int(self.rotas_testadas),
            "http_2xx_count": max(int(self.http_2xx_count), c_2xx_rotas),
            "http_403_count": max(int(self.http_403_count), c_403_rotas),
            "http_429_count": max(int(self.http_429_count), c_429_rotas),
            "respostas_http_validas": max(
                int(self.respostas_http_validas),
                len(self.rotas_descobertas),
                c_2xx_rotas + c_403_rotas + c_429_rotas,
            ),
            "waf_detectado": bool(self.waf_detectado),
            "rotas_descobertas": [r.to_dict() for r in self.rotas_descobertas],
            "formularios": [f.to_dict() for f in self.formularios],
            "scripts_js": list(self.scripts_js),
            "comentarios_sensiveis": list(self.comentarios_sensiveis),
            "debug_traces": list(self.debug_traces),
            "cookies_inseguros": list(self.cookies_inseguros),
            "stack_detectada": list(self.stack_detectada),
            "endpoints_api_ou_docs": list(self.endpoints_api_ou_docs),
            "rotas_sensiveis_confirmadas": list(self.rotas_sensiveis_confirmadas),
            "links_externos_ignorados": list(self.links_externos_ignorados),
            "achados_web": list(self.achados_web),
            "robots_txt_presente": bool(self.robots_txt_presente),
            "sitemap_xml_presente": bool(self.sitemap_xml_presente),
            "security_txt_presente": bool(self.security_txt_presente),
            "bloqueado_por_politica": bool(self.bloqueado_por_politica),
            "motivo_bloqueio": self.motivo_bloqueio,
            "erros_nao_fatais": list(self.erros_nao_fatais),
            "fluxo_profundo": dict(self.fluxo_profundo) if isinstance(self.fluxo_profundo, Mapping) else None,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ResumoSuperficieWeb":
        raw_fp = raw.get("fluxo_profundo")
        rotas = tuple(
            r if isinstance(r, RotaWebDescoberta) else RotaWebDescoberta.from_dict(r)
            for r in raw.get("rotas_descobertas", ())
        )
        c_2xx_rotas = sum(1 for r in rotas if 200 <= int(r.status_http) < 300)
        c_403_rotas = sum(1 for r in rotas if int(r.status_http) == 403)
        c_429_rotas = sum(1 for r in rotas if int(r.status_http) == 429)
        c_2xx_raw = int(raw.get("http_2xx_count") or 0)
        c_403_raw = int(raw.get("http_403_count") or 0)
        c_429_raw = int(raw.get("http_429_count") or 0)
        resp_ok_raw = int(raw.get("respostas_http_validas") or 0)
        return cls(
            alvo=str(raw.get("alvo", "")),
            porta=int(raw.get("porta", 80)),
            usar_tls=bool(raw.get("usar_tls", False)),
            modo_execucao=str(raw.get("modo_execucao", MODO_WEB_COMPLETA)),
            rotas_testadas=int(raw.get("rotas_testadas", 0)),
            rotas_descobertas=rotas,
            formularios=tuple(
                f if isinstance(f, FormularioWebDetectado) else FormularioWebDetectado.from_dict(f)
                for f in raw.get("formularios", ())
            ),
            scripts_js=tuple(str(x) for x in raw.get("scripts_js", ())),
            comentarios_sensiveis=tuple(str(x) for x in raw.get("comentarios_sensiveis", ())),
            debug_traces=tuple(str(x) for x in raw.get("debug_traces", ())),
            cookies_inseguros=tuple(str(x) for x in raw.get("cookies_inseguros", ())),
            stack_detectada=tuple(str(x) for x in raw.get("stack_detectada", ())),
            endpoints_api_ou_docs=tuple(str(x) for x in raw.get("endpoints_api_ou_docs", ())),
            rotas_sensiveis_confirmadas=tuple(str(x) for x in raw.get("rotas_sensiveis_confirmadas", ())),
            links_externos_ignorados=tuple(str(x) for x in raw.get("links_externos_ignorados", ())),
            achados_web=tuple(str(x) for x in raw.get("achados_web", ())),
            robots_txt_presente=bool(raw.get("robots_txt_presente", False)),
            sitemap_xml_presente=bool(raw.get("sitemap_xml_presente", False)),
            security_txt_presente=bool(raw.get("security_txt_presente", False)),
            bloqueado_por_politica=bool(raw.get("bloqueado_por_politica", False)),
            motivo_bloqueio=str(raw.get("motivo_bloqueio", "")),
            erros_nao_fatais=tuple(str(x) for x in raw.get("erros_nao_fatais", ())),
            fluxo_profundo=dict(raw_fp) if isinstance(raw_fp, Mapping) else None,
            http_2xx_count=max(c_2xx_raw, c_2xx_rotas),
            http_403_count=max(c_403_raw, c_403_rotas),
            http_429_count=max(c_429_raw, c_429_rotas),
            respostas_http_validas=max(resp_ok_raw, len(rotas), c_2xx_rotas + c_403_rotas + c_429_rotas),
            waf_detectado=bool(raw.get("waf_detectado", False)),
        )


class _ExtratorHTMLSuperficie(html.parser.HTMLParser):
    """Parser HTML tolerante para extrair superfície sem execução de scripts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.titulo_partes: List[str] = []
        self._em_title = False
        self.links: List[str] = []
        self.scripts: List[str] = []
        self.modulepreloads: List[str] = []
        self.generators: List[str] = []
        self.comentarios: List[str] = []
        self.forms: List[Dict[str, Any]] = []
        self._form_atual: Optional[Dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = {str(k).lower(): ("" if v is None else str(v)) for k, v in attrs}

        if tag_l == "title":
            self._em_title = True
        elif tag_l == "a":
            href = attr_map.get("href", "").strip()
            if href:
                self.links.append(href)
        elif tag_l == "script":
            src = attr_map.get("src", "").strip()
            if src:
                self.scripts.append(src)
        elif tag_l == "link":
            rel_tokens = {t.strip().lower() for t in attr_map.get("rel", "").split() if t.strip()}
            href_l = attr_map.get("href", "").strip()
            if href_l and (
                "modulepreload" in rel_tokens
                or ("preload" in rel_tokens and attr_map.get("as", "").strip().lower() == "script")
            ):
                self.modulepreloads.append(href_l)
        elif tag_l == "meta":
            nome_meta = attr_map.get("name", "").strip().lower()
            if nome_meta in ("generator", "framework") and attr_map.get("content", "").strip():
                self.generators.append(attr_map["content"].strip()[:80])
        elif tag_l == "form":
            if self._form_atual is not None:
                self.forms.append(self._form_atual)
            self._form_atual = {
                "action": attr_map.get("action", "").strip() or "",
                "metodo": (attr_map.get("method", "GET").strip() or "GET").upper(),
                "tem_upload": "multipart/form-data" in attr_map.get("enctype", "").lower(),
                "tem_password": False,
                "campos": [],
            }
        elif tag_l in ("input", "textarea", "select") and self._form_atual is not None:
            tipo = attr_map.get("type", "text").strip().lower()
            nome = attr_map.get("name", "").strip() or attr_map.get("id", "").strip()
            if tipo == "file":
                self._form_atual["tem_upload"] = True
            elif tipo == "password":
                self._form_atual["tem_password"] = True
            if nome and nome not in self._form_atual["campos"]:
                self._form_atual["campos"].append(nome[:48])

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "title":
            self._em_title = False
        elif tag_l == "form" and self._form_atual is not None:
            self.forms.append(self._form_atual)
            self._form_atual = None

    def close(self) -> None:
        super().close()
        if self._form_atual is not None:
            self.forms.append(self._form_atual)
            self._form_atual = None

    def handle_data(self, data: str) -> None:
        if self._em_title and len(self.titulo_partes) < 8:
            self.titulo_partes.append(data)

    def handle_comment(self, data: str) -> None:
        txt = " ".join(data.split()).strip()
        if txt:
            self.comentarios.append(txt[:240])


def _conectar_tcp_ipv4_explicito(host: str, porta: int, timeout_s: float) -> socket.socket:
    """Conecta via IPv4 explícito antes de recorrer a IPv6 literal, garantindo fechamento no erro."""
    alvo = host.strip().strip("[]")
    usar_v6_literal = False
    try:
        ip_obj = ipaddress.ip_address(alvo)
        usar_v6_literal = isinstance(ip_obj, ipaddress.IPv6Address)
    except ValueError as exc:
        logger.debug("[ANALISE-WEB] Alvo não é IP literal (%s): %s", alvo, exc)

    familias = (socket.AF_INET6, socket.AF_INET) if usar_v6_literal else (socket.AF_INET, socket.AF_UNSPEC)
    ultimo_erro: Optional[BaseException] = None
    for familia in familias:
        try:
            infos = socket.getaddrinfo(alvo, int(porta), familia, socket.SOCK_STREAM)
        except OSError as exc:
            ultimo_erro = exc
            continue
        for fam, stype, proto, _, sockaddr in infos:
            sock: Optional[socket.socket] = None
            try:
                sock = socket.socket(fam, stype, proto)
                sock.settimeout(timeout_s)
                sock.connect(sockaddr)
                return sock
            except OSError as exc:
                ultimo_erro = exc
                if sock is not None:
                    sock.close()
    raise OSError(f"Falha TCP web em {host}:{porta}: {ultimo_erro}")


def _decodificar_chunked(payload: bytes, max_bytes: int = _MAX_BODY_BYTES) -> bytes:
    """Decodifica corpo HTTP com Transfer-Encoding: chunked de forma segura."""
    limite = max(1024, int(max_bytes or _MAX_BODY_BYTES))
    saida = bytearray()
    pos = 0
    total = len(payload)
    while pos < total:
        fim_linha = payload.find(b"\r\n", pos)
        if fim_linha == -1:
            break
        tam_txt = payload[pos:fim_linha].split(b";", 1)[0].strip()
        try:
            tam = int(tam_txt, 16)
        except ValueError:
            break
        pos = fim_linha + 2
        if tam <= 0:
            break
        bloco = payload[pos:pos + tam]
        saida.extend(bloco)
        pos += tam + 2
        if len(saida) >= limite:
            break
    return bytes(saida[:limite])


def _chunked_completo(payload: bytes) -> bool:
    """Verifica se o payload chunked já contém o chunk terminal `0\\r\\n...\\r\\n`."""
    pos = 0
    total = len(payload)
    while pos < total:
        fim_linha = payload.find(b"\r\n", pos)
        if fim_linha == -1:
            return False
        tam_txt = payload[pos:fim_linha].split(b";", 1)[0].strip()
        try:
            tam = int(tam_txt, 16)
        except ValueError:
            return False
        pos = fim_linha + 2
        if tam < 0:
            return False
        if tam == 0:
            if pos + 2 <= total and payload[pos:pos + 2] == b"\r\n":
                return True
            return payload.find(b"\r\n\r\n", fim_linha) != -1
        if pos + tam + 2 > total:
            return False
        pos += tam + 2
    return False


def _analisar_metadados_cabecalho_bruto(cab_raw: bytes) -> Tuple[int, Optional[int], bool]:
    """Extrai `(status_code, content_length, eh_chunked)` de cabeçalhos já recebidos."""
    linhas = cab_raw.decode("iso-8859-1", errors="replace").splitlines()
    status_code = 0
    if linhas:
        m_st = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", linhas[0].strip())
        if m_st:
            status_code = int(m_st.group(1))
    content_length: Optional[int] = None
    eh_chunked = False
    for ln in linhas[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        kl = k.strip().lower()
        vl = v.strip().lower()
        if kl == "transfer-encoding" and "chunked" in vl:
            eh_chunked = True
        elif kl == "content-length":
            try:
                content_length = max(0, int(vl))
            except ValueError as exc:
                logger.debug("[ANALISE-WEB] Content-Length inválido no cabeçalho (%r): %s", vl, exc)
    return status_code, content_length, eh_chunked


def _ler_resposta_http_stream(
    conn: Any,
    limite_leitura: int,
    max_corpo: int = _MAX_BODY_BYTES,
) -> bytes:
    """Lê resposta HTTP/1.x encerrando imediatamente após Content-Length, chunk final ou EOF."""
    limite_corpo = max(1024, int(max_corpo or _MAX_BODY_BYTES))
    buf = bytearray()
    cab_fim_idx = -1
    sep_len = 4
    status_code = 0
    content_length: Optional[int] = None
    eh_chunked = False

    while len(buf) < limite_leitura:
        try:
            bloco = conn.recv(8192)
        except (TimeoutError, ssl.SSLEOFError):
            if cab_fim_idx != -1:
                break
            raise
        if not bloco:
            break
        buf.extend(bloco)

        if cab_fim_idx == -1:
            idx_crlf = buf.find(b"\r\n\r\n")
            idx_lf = buf.find(b"\n\n")
            if idx_crlf != -1 and (idx_lf == -1 or idx_crlf <= idx_lf):
                cab_fim_idx = idx_crlf
                sep_len = 4
            elif idx_lf != -1:
                cab_fim_idx = idx_lf
                sep_len = 2

            if cab_fim_idx != -1:
                status_code, content_length, eh_chunked = _analisar_metadados_cabecalho_bruto(
                    bytes(buf[:cab_fim_idx])
                )
                if status_code in (204, 304) or content_length == 0:
                    break

        if cab_fim_idx != -1:
            corpo_atual = bytes(buf[cab_fim_idx + sep_len:])
            if content_length is not None and len(corpo_atual) >= min(content_length, limite_corpo):
                break
            if eh_chunked and _chunked_completo(corpo_atual):
                break

    return bytes(buf)


def _sanitizar_caminho_requisicao(caminho: str) -> str:
    """Garante caminho HTTP seguro livre de CRLF, NUL e espaços crus."""
    limpo = str(caminho or "/").replace("\r", "").replace("\n", "").replace("\x00", "").strip()
    if not limpo:
        return "/"
    if not limpo.startswith("/"):
        limpo = "/" + limpo
    return limpo.replace(" ", "%20")[:512]


@dataclass(frozen=True)
class BaselineSoft404:
    """Calibração de Soft-404 / SPA Catch-All via 2 sondas aleatórias inexistentes."""

    ativo: bool
    tamanho_bytes: int = 0
    sha256_corpo: str = ""
    content_type: str = ""
    prefixo_corpo: str = ""
    status_http: int = 0
    eh_spa_html: bool = False
    tolerancia_bytes: int = 32

    def corresponde_soft404(self, status_http: int, content_type: str, corpo_bytes: bytes) -> bool:
        if not self.ativo or int(status_http) != 200 or not corpo_bytes:
            return False
        sha_resp = hashlib.sha256(corpo_bytes).hexdigest()
        if self.sha256_corpo and sha_resp == self.sha256_corpo:
            return True
        ct_base_b = self.content_type.split(";", 1)[0].strip().lower()
        ct_base_r = str(content_type or "").split(";", 1)[0].strip().lower()
        if (
            self.tamanho_bytes > 0
            and abs(len(corpo_bytes) - self.tamanho_bytes) <= self.tolerancia_bytes
            and (not ct_base_b or not ct_base_r or ct_base_b == ct_base_r)
        ):
            pref = corpo_bytes[:256].decode("utf-8", errors="replace")
            if self.prefixo_corpo and pref == self.prefixo_corpo:
                return True
            if self.eh_spa_html and ("html" in ct_base_r or "<html" in pref.lower() or "<!doctype html" in pref.lower()):
                return True
        return False


_EXTENSOES_ESTATICAS_NAO_HTML: Tuple[str, ...] = (
    ".js", ".mjs", ".cjs", ".json", ".map", ".yml", ".yaml",
)


def _eh_resposta_html_falsa_para_estatico(caminho: str, content_type: str, corpo_bytes: bytes) -> bool:
    """Detecta fallback SPA `text/html` (index.html) servido para arquivos `.js/.json/.map/.yml`."""
    caminho_sem_q = str(caminho or "").split("?", 1)[0].strip().lower()
    if not caminho_sem_q.endswith(_EXTENSOES_ESTATICAS_NAO_HTML):
        return False
    ct_low = str(content_type or "").lower()
    if "html" in ct_low:
        return True
    if any(tok in ct_low for tok in ("javascript", "ecmascript", "json", "yaml", "x-yaml")):
        return False
    inicio = corpo_bytes[:256].decode("utf-8", errors="replace").lstrip().lower()
    return inicio.startswith(("<!doctype html", "<html"))


def _eh_resposta_html_falsa_para_js(caminho: str, content_type: str, corpo_bytes: bytes) -> bool:
    """Alias retrocompatível para detecção de fallback SPA `text/html` em ativos estáticos."""
    return _eh_resposta_html_falsa_para_estatico(caminho, content_type, corpo_bytes)


def _prioridade_bundle_js(caminho_js: str) -> Tuple[int, str]:
    """Ordena bundles JS priorizando `main.js` e `chunk-*.js` lazy-loaded antes de `vendor`/`polyfills`."""
    nome = str(caminho_js or "").split("?", 1)[0].rsplit("/", 1)[-1].lower()
    if any(tok in nome for tok in ("main", "app", "bundle", "index", "client")):
        return (0, caminho_js)
    if any(tok in nome for tok in ("chunk", "page", "route", "view", "score", "admin", "api")):
        return (1, caminho_js)
    if any(tok in nome for tok in ("polyfills", "vendor", "jquery", "bootstrap", "zone", "rolldown-runtime")):
        return (4, caminho_js)
    if any(tok in nome for tok in ("runtime", "common", "config", "env", "scripts")):
        return (2, caminho_js)
    return (3, caminho_js)


def _extrair_hostname_limpo_sni(valor: Optional[str]) -> str:
    """Extrai apenas o hostname limpo de `hostname_sni` (aceitando URL, host:porta ou host puro)."""
    bruto = str(valor or "").strip()
    if not bruto:
        return ""
    if "://" in bruto:
        esquema_raw, resto = bruto.split("://", 1)
        autoridade = resto.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in autoridade:
            url_parse = f"{esquema_raw}://{autoridade.rsplit('@', 1)[1]}"
        else:
            url_parse = bruto
        try:
            parsed = urllib.parse.urlsplit(url_parse)
            return (parsed.hostname or "").strip().strip("[]")
        except ValueError:
            return ""
    if "/" in bruto:
        bruto = bruto.split("/", 1)[0].strip()
    if "@" in bruto:
        bruto = bruto.rsplit("@", 1)[1].strip()
    if bruto.startswith("[") and "]" in bruto:
        return bruto[1 : bruto.index("]")].strip()
    if bruto.count(":") == 1:
        h_p, p_p = bruto.split(":", 1)
        if p_p.isdigit():
            return h_p.strip()
    return bruto.strip("[]")


def normalizar_alvo_web(
    host: str,
    porta: Any = None,
    *,
    usar_tls: bool = False,
) -> Tuple[str, Any, bool, str]:
    """
    Normaliza `host` (URL `http://...` / `https://...`, `host:porta`, `[ipv6]:porta` ou host puro)
    para `(hostname, porta_efetiva, usar_tls_efetivo, esquema)`.

    Regras de segurança (fail-closed):
    - `porta` booleana (`True`/`False`) nunca é silenciada nem sobrescrita (preservada para
      rejeição fail-closed por `_avaliar_politica_web` / `ValueError`).
    - Em URLs (`http://` ou `https://`), extrai `hostname`, `scheme` (`https` -> `usar_tls=True`,
      `http` -> `usar_tls=False`) e porta explícita (que prevalece sobre `porta` padrão ou divergente).
    - Em URLs sem porta explícita, usa `porta` informada ou o padrão do esquema (`80`/`443`).
    - Em `host:porta` / `[ipv6]:porta`, extrai `hostname` limpo e porta explícita sem duplicar `:porta`
      e sem passar `host:porta` para resolução DNS.
    - Rejeita com `ValueError` esquemas fora de `http`/`https`, hostname vazio ou portas fora de `[1, 65535]`.
    """
    bruto = str(host or "").strip()
    tls_eff = bool(usar_tls)
    porta_eh_bool = isinstance(porta, bool)

    if not bruto:
        raise ValueError("Host alvo web vazio.")

    if "://" in bruto:
        esquema_raw, resto = bruto.split("://", 1)
        autoridade = resto.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in autoridade:
            url_parse = f"{esquema_raw}://{autoridade.rsplit('@', 1)[1]}"
        else:
            url_parse = bruto
        try:
            parsed = urllib.parse.urlsplit(url_parse)
        except ValueError as exc:
            raise ValueError(f"URL web malformada: {bruto!r}") from exc
        esquema = (parsed.scheme or "").strip().lower()
        if esquema not in ("http", "https"):
            raise ValueError(f"Esquema de URL não suportado para sonda web: {esquema!r}")
        hostname = (parsed.hostname or "").strip()
        if not hostname:
            raise ValueError(f"URL web sem hostname válido: {bruto!r}")
        try:
            porta_url = parsed.port
        except ValueError as exc:
            raise ValueError(f"Porta inválida na URL web: {bruto!r}") from exc
        if porta_url is not None and not (1 <= int(porta_url) <= 65535):
            raise ValueError(f"Porta fora da faixa [1, 65535] na URL web: {porta_url}")

        tls_eff = esquema == "https"
        if porta_eh_bool:
            return hostname, porta, tls_eff, esquema
        if porta_url is not None:
            return hostname, int(porta_url), tls_eff, esquema
        if porta is not None and str(porta).strip() != "":
            return hostname, porta, tls_eff, esquema
        return hostname, (443 if tls_eff else 80), tls_eff, esquema

    sem_path = bruto.split("/", 1)[0].strip()
    if "@" in sem_path:
        sem_path = sem_path.rsplit("@", 1)[1].strip()

    if sem_path.startswith("[") and "]" in sem_path:
        idx = sem_path.index("]")
        hostname = sem_path[1:idx].strip()
        if not hostname:
            raise ValueError(f"Host IPv6 vazio em: {bruto!r}")
        resto_v6 = sem_path[idx + 1 :].strip()
        porta_extr: Optional[int] = None
        if resto_v6:
            if not resto_v6.startswith(":") or not resto_v6[1:].isdigit():
                raise ValueError(f"Porta inválida em host IPv6: {bruto!r}")
            porta_extr = int(resto_v6[1:])
            if not (1 <= porta_extr <= 65535):
                raise ValueError(f"Porta fora da faixa [1, 65535]: {porta_extr}")
        if porta_eh_bool:
            return hostname, porta, tls_eff, ""
        if porta_extr is not None:
            return hostname, porta_extr, tls_eff, ""
        return hostname, porta, tls_eff, ""

    if sem_path.count(":") == 1:
        h_part, p_part = sem_path.split(":", 1)
        h_clean = h_part.strip()
        p_clean = p_part.strip()
        if h_clean and p_clean.isdigit():
            porta_hp = int(p_clean)
            if not (1 <= porta_hp <= 65535):
                raise ValueError(f"Porta fora da faixa [1, 65535]: {porta_hp}")
            if porta_eh_bool:
                return h_clean, porta, tls_eff, ""
            return h_clean, porta_hp, tls_eff, ""
        if h_clean and p_clean:
            raise ValueError(f"Porta inválida em host:porta: {bruto!r}")

    return sem_path, porta, tls_eff, ""


def _requisicao_http_bruta(
    host: str,
    porta: Optional[int],
    caminho: str,
    *,
    usar_tls: bool = False,
    timeout_s: float = 2.5,
    hostname_sni: Optional[str] = None,
    max_body_bytes: Optional[int] = None,
) -> Tuple[int, List[Tuple[str, str]], bytes]:
    """Executa uma requisição GET HTTP/1.1 com Connection: close e cleanup determinístico."""
    host_limpo, porta_eff, usar_tls_eff, _ = normalizar_alvo_web(
        host, porta, usar_tls=bool(usar_tls)
    )
    if isinstance(porta_eff, bool) or porta_eff is None:
        raise ValueError(f"Porta inválida para requisição HTTP: {porta_eff!r}")
    porta_int = int(porta_eff)
    if not (1 <= porta_int <= 65535):
        raise ValueError(f"Porta fora da faixa [1, 65535] para requisição HTTP: {porta_int}")

    caminho_norm = _sanitizar_caminho_requisicao(caminho)
    sni_limpo = _extrair_hostname_limpo_sni(hostname_sni) if hostname_sni else ""
    host_hdr = (sni_limpo or host_limpo).strip()
    if ":" in host_hdr and not host_hdr.startswith("["):
        host_hdr = f"[{host_hdr}]"
    porta_padrao = 443 if usar_tls_eff else 80
    host_linha = host_hdr if porta_int == porta_padrao else f"{host_hdr}:{porta_int}"

    req_bytes = (
        f"GET {caminho_norm} HTTP/1.1\r\n"
        f"Host: {host_linha}\r\n"
        "User-Agent: Hivemind-WebSonda/1.0\r\n"
        "Accept: text/html,application/xhtml+xml,application/xml,application/json;q=0.9,*/*;q=0.8\r\n"
        "Accept-Encoding: identity\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")

    max_corpo_eff = max(1024, int(max_body_bytes)) if max_body_bytes is not None else _MAX_BODY_BYTES
    limite_leitura = max_corpo_eff + 32_768

    if not usar_tls_eff:
        with _conectar_tcp_ipv4_explicito(host_limpo, porta_int, timeout_s=timeout_s) as conn:
            conn.sendall(req_bytes)
            bruto = _ler_resposta_http_stream(conn, limite_leitura, max_corpo=max_corpo_eff)
    else:
        sni = (sni_limpo or host_limpo).strip().strip("[]") or None
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with _conectar_tcp_ipv4_explicito(host_limpo, porta_int, timeout_s=timeout_s) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=sni) as sconn:
                sconn.sendall(req_bytes)
                bruto = _ler_resposta_http_stream(sconn, limite_leitura, max_corpo=max_corpo_eff)

    if not bruto:
        return 0, [], b""

    sep_idx = bruto.find(b"\r\n\r\n")
    sep_len = 4
    if sep_idx == -1:
        sep_idx = bruto.find(b"\n\n")
        sep_len = 2

    if sep_idx == -1:
        cab_raw = bruto
        corpo = b""
    else:
        cab_raw = bruto[:sep_idx]
        corpo = bruto[sep_idx + sep_len:]

    linhas_cab = cab_raw.decode("iso-8859-1", errors="replace").splitlines()
    status_code = 0
    if linhas_cab:
        m_st = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", linhas_cab[0].strip())
        if m_st:
            status_code = int(m_st.group(1))

    headers: List[Tuple[str, str]] = []
    eh_chunked = False
    eh_gzip = False
    content_length: Optional[int] = None
    for ln in linhas_cab[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k_s = k.strip()
        v_s = v.strip()
        headers.append((k_s, v_s))
        kl = k_s.lower()
        vl = v_s.lower()
        if kl == "transfer-encoding" and "chunked" in vl:
            eh_chunked = True
        elif kl == "content-encoding" and "gzip" in vl:
            eh_gzip = True
        elif kl == "content-length":
            try:
                content_length = max(0, int(v_s))
            except ValueError as exc:
                logger.debug("[ANALISE-WEB] Content-Length inválido na resposta (%r): %s", v_s, exc)

    if eh_chunked:
        corpo = _decodificar_chunked(corpo, max_bytes=max_corpo_eff)[:max_corpo_eff]
    elif content_length is not None:
        corpo = corpo[: min(content_length, max_corpo_eff)]
    else:
        corpo = corpo[:max_corpo_eff]

    if eh_gzip and corpo:
        try:
            corpo = zlib.decompress(corpo, 16 + zlib.MAX_WBITS)[:max_corpo_eff]
        except zlib.error:
            logger.debug("[ANALISE-WEB] Falha ao descomprimir corpo gzip em %s", caminho_norm)

    return status_code, headers, corpo


def calibrar_baseline_soft404(
    host: str,
    porta: Optional[int] = None,
    *,
    usar_tls: bool = False,
    timeout_s: float = 2.0,
    hostname_sni: Optional[str] = None,
    policy_engine: Any = None,
    escopo_pinado: FrozenSet[str] = frozenset(),
    ferramenta: str = "web_sonda",
    consumir_cota: bool = False,
) -> BaselineSoft404:
    """
    Calibra detecção de Soft-404 / SPA Catch-All sondando 2 caminhos inexistentes distintos.
    Opera estritamente em modo fail-closed (ADR-040): sem `PolicyEngine` ativo e autorização
    explícita, aborta antes de qualquer operação de rede retornando `BaselineSoft404(ativo=False)`.
    Ativa o filtro somente quando ambos retornam HTTP 200 com hash SHA-256 ou tamanho/tipo
    consistentes (comportamento típico de Angular/React/Vue fallback para `index.html`).
    """
    try:
        host_limpo, porta_eff, usar_tls_eff, _ = normalizar_alvo_web(
            host, porta, usar_tls=bool(usar_tls)
        )
    except ValueError as exc_alvo:
        logger.debug("[ANALISE-WEB] Calibração soft-404 abortada (alvo/porta inválidos): %s", exc_alvo)
        return BaselineSoft404(ativo=False)

    perm_cal, mot_cal, to_pol, _ = _avaliar_politica_web(
        policy_engine,
        alvo=host_limpo,
        porta=porta_eff,
        escopo_pinado=escopo_pinado,
        consumir_cota=consumir_cota,
        ferramenta=ferramenta,
    )
    if not perm_cal:
        logger.debug("[ANALISE-WEB] Calibração soft-404 bloqueada por política (fail-closed): %s", mot_cal)
        return BaselineSoft404(ativo=False)

    porta_int = int(porta_eff)
    timeout_eff = min(float(timeout_s), to_pol) if to_pol > 0.0 else float(timeout_s)
    sni_alvo = _extrair_hostname_limpo_sni(hostname_sni) or host_limpo
    resultados: List[Tuple[int, str, bytes]] = []
    for probe in _PROBES_SOFT404:
        try:
            st, hdrs, corpo = _requisicao_http_bruta(
                host_limpo,
                porta_int,
                probe,
                usar_tls=usar_tls_eff,
                timeout_s=timeout_eff,
                hostname_sni=sni_alvo,
            )
            ct = next((v for k, v in hdrs if k.lower() == "content-type"), "")
            resultados.append((st, ct, corpo))
        except (OSError, ssl.SSLError, ValueError) as exc:
            logger.debug("[ANALISE-WEB] Sonda baseline soft-404 falhou em %s:%s%s: %s", host_limpo, porta_int, probe, exc)
            return BaselineSoft404(ativo=False)

    if len(resultados) != 2:
        return BaselineSoft404(ativo=False)

    (st_a, ct_a, corpo_a), (st_b, ct_b, corpo_b) = resultados
    if st_a != 200 or st_b != 200 or not corpo_a or not corpo_b:
        return BaselineSoft404(ativo=False, status_http=st_a)

    sha_a = hashlib.sha256(corpo_a).hexdigest()
    sha_b = hashlib.sha256(corpo_b).hexdigest()
    ct_base_a = ct_a.split(";", 1)[0].strip().lower()
    ct_base_b = ct_b.split(";", 1)[0].strip().lower()
    mesmo_hash = sha_a == sha_b
    mesmo_tamanho_e_tipo = (
        abs(len(corpo_a) - len(corpo_b)) <= 32
        and (not ct_base_a or not ct_base_b or ct_base_a == ct_base_b)
    )
    if not (mesmo_hash or mesmo_tamanho_e_tipo):
        return BaselineSoft404(ativo=False, status_http=st_a)

    pref_a = corpo_a[:256].decode("utf-8", errors="replace")
    eh_html = ("html" in ct_base_a) or ("<html" in pref_a.lower()) or ("<!doctype html" in pref_a.lower())
    return BaselineSoft404(
        ativo=True,
        tamanho_bytes=len(corpo_a),
        sha256_corpo=sha_a if mesmo_hash else "",
        content_type=ct_a,
        prefixo_corpo=pref_a,
        status_http=200,
        eh_spa_html=eh_html,
    )


_ESQUEMAS_NAO_NAVEGAVEIS: Tuple[str, ...] = (
    "#",
    "javascript:",
    "mailto:",
    "tel:",
    "data:",
    "vbscript:",
    "about:",
    "blob:",
)


def _normalizar_caminho_relativo(url_ou_caminho: str, base_caminho: str = "/") -> Optional[str]:
    """Normaliza um path relativo ignorando âncoras, pseudo-esquemas e controles CRLF."""
    bruto = url_ou_caminho.strip()
    if not bruto or any(ch in bruto for ch in ("\r", "\n", "\x00")):
        return None
    if bruto.lower().startswith(_ESQUEMAS_NAO_NAVEGAVEIS):
        return None
    base_url = f"http://escopo.local{base_caminho if base_caminho.startswith('/') else '/' + base_caminho}"
    resolvida = urllib.parse.urljoin(base_url, bruto)
    parsed = urllib.parse.urlparse(resolvida)
    if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
        return None
    if parsed.netloc and parsed.netloc.lower() != "escopo.local":
        return None
    caminho = parsed.path or "/"
    if not caminho.startswith("/"):
        caminho = "/" + caminho
    if parsed.query:
        caminho = f"{caminho}?{parsed.query}"
    return caminho.replace(" ", "%20")[:256]


def _avaliar_link_same_origin(
    referencia: str,
    *,
    host_alvo: str,
    porta_alvo: int,
    usar_tls: bool,
    base_caminho: str,
) -> Tuple[Optional[str], Optional[str]]:
    """
    Classifica uma URL/link em ``(caminho_mesma_origem, url_externa_ignorada)``.
    Nunca permite sair do esquema/host/porta pinados pelo Target Scope Pinning.
    """
    bruto = referencia.strip()
    if not bruto or any(ch in bruto for ch in ("\r", "\n", "\x00")):
        return None, None
    if bruto.lower().startswith(_ESQUEMAS_NAO_NAVEGAVEIS):
        return None, None

    if bruto.startswith("//") or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", bruto):
        esquema_base = "https" if usar_tls else "http"
        abs_url = f"{esquema_base}:{bruto}" if bruto.startswith("//") else bruto
        parsed = urllib.parse.urlparse(abs_url)
        esquema_link = (parsed.scheme or "").strip().lower()
        host_link = (parsed.hostname or "").strip().lower()
        porta_link = parsed.port or (443 if esquema_link == "https" else 80)
        if (
            esquema_link != esquema_base
            or host_link != host_alvo.strip().strip("[]").lower()
            or int(porta_link) != int(porta_alvo)
        ):
            return None, abs_url[:200]
        caminho = parsed.path or "/"
        if not caminho.startswith("/"):
            caminho = "/" + caminho
        if parsed.query:
            caminho = f"{caminho}?{parsed.query}"
        return caminho.replace(" ", "%20")[:256], None

    return _normalizar_caminho_relativo(bruto, base_caminho=base_caminho), None


def _extrair_rotas_sitemap_seguro(
    xml_texto: str,
    *,
    host_alvo: str,
    porta_alvo: int,
    usar_tls: bool,
) -> Tuple[List[str], List[str], Optional[str]]:
    """
    Analisa sitemap.xml prevenindo XXE/billion-laughs ao rejeitar DOCTYPE/ENTITY.
    Retorna ``(caminhos_mesma_origem, externos_ignorados, alerta_seguranca)``.
    """
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", xml_texto, re.IGNORECASE):
        return [], [], "[WEB-SITEMAP-DOCTYPE-BLOQUEADO] Sitemap XML contém <!DOCTYPE/<!ENTITY; parsing rejeitado por proteção XXE."

    caminhos: List[str] = []
    externos: List[str] = []
    try:
        raiz = ET.fromstring(xml_texto)
    except ET.ParseError:
        return [], [], None

    for elem in raiz.iter():
        tag_limpa = elem.tag.split("}", 1)[-1].lower()
        if tag_limpa == "loc" and elem.text:
            c_mesmo, c_ext = _avaliar_link_same_origin(
                elem.text.strip(),
                host_alvo=host_alvo,
                porta_alvo=porta_alvo,
                usar_tls=usar_tls,
                base_caminho="/sitemap.xml",
            )
            if c_mesmo and c_mesmo not in caminhos:
                caminhos.append(c_mesmo)
            elif c_ext and c_ext not in externos:
                externos.append(c_ext)
    return caminhos, externos, None


def _extrair_rotas_robots(
    robots_texto: str,
    *,
    host_alvo: str,
    porta_alvo: int,
    usar_tls: bool,
) -> Tuple[List[str], List[str]]:
    """Extrai rotas Allow/Disallow e Sitemaps same-origin de robots.txt."""
    caminhos: List[str] = []
    externos: List[str] = []
    for linha in robots_texto.splitlines()[:250]:
        limpa = linha.split("#", 1)[0].strip()
        if ":" not in limpa:
            continue
        diretiva, valor = limpa.split(":", 1)
        dir_l = diretiva.strip().lower()
        val_s = valor.strip()
        if not val_s:
            continue
        if dir_l in ("disallow", "allow"):
            sem_curinga = val_s.rstrip("$").split("*", 1)[0].strip()
            if sem_curinga and sem_curinga.startswith("/"):
                if sem_curinga not in caminhos:
                    caminhos.append(sem_curinga[:256])
        elif dir_l == "sitemap":
            c_mesmo, c_ext = _avaliar_link_same_origin(
                val_s,
                host_alvo=host_alvo,
                porta_alvo=porta_alvo,
                usar_tls=usar_tls,
                base_caminho="/robots.txt",
            )
            if c_mesmo and c_mesmo not in caminhos:
                caminhos.append(c_mesmo)
            elif c_ext and c_ext not in externos:
                externos.append(c_ext)
    return caminhos, externos


def _detectar_stack_e_cookies(
    headers: Sequence[Tuple[str, str]],
    corpo_texto: str,
    generators: Sequence[str],
    scripts: Sequence[str],
    usar_tls: bool,
    porta: int,
    cookies_vistos: Set[str],
    stack_vista: Set[str],
) -> None:
    """Identifica tecnologias web e cookies sem flags seguras."""
    for nome, valor in headers:
        nl = nome.lower()
        vl = valor.lower()
        if nl == "server" and valor.strip():
            stack_vista.add(f"Server: {valor.strip()[:60]}")
        elif nl == "x-powered-by" and valor.strip():
            stack_vista.add(f"X-Powered-By: {valor.strip()[:60]}")
        elif nl == "x-aspnet-version" and valor.strip():
            stack_vista.add(f"ASP.NET: {valor.strip()[:40]}")
        elif nl == "set-cookie":
            segmentos = [p.strip() for p in valor.split(";")]
            par_principal = segmentos[0] if segmentos else ""
            nome_cookie = par_principal.split("=", 1)[0].strip() or "cookie"
            flags: Set[str] = set()
            samesite_val = ""
            for p in segmentos[1:]:
                if not p:
                    continue
                k_raw, sep_a, v_raw = p.partition("=")
                k_low = k_raw.strip().lower()
                if not k_low:
                    continue
                flags.add(k_low)
                if k_low == "samesite" and sep_a:
                    samesite_val = v_raw.strip().lower()
            faltas: List[str] = []
            if "httponly" not in flags:
                faltas.append("HttpOnly")
            if (usar_tls or samesite_val == "none") and "secure" not in flags:
                faltas.append("Secure")
            if "samesite" not in flags or samesite_val not in ("strict", "lax", "none"):
                faltas.append("SameSite")
            if faltas:
                cookies_vistos.add(
                    f"Cookie '{nome_cookie}' em {porta}/tcp sem {'/'.join(faltas)}"
                )
            nc_l = nome_cookie.lower()
            if "phpsessid" in nc_l:
                stack_vista.add("PHP")
            elif "jsessionid" in nc_l:
                stack_vista.add("Java/Servlet")
            elif "csrftoken" in nc_l or "sessionid" == nc_l:
                stack_vista.add("Django/Python")
            elif "asp.net" in nc_l:
                stack_vista.add("ASP.NET")
            elif "connect.sid" in nc_l:
                stack_vista.add("Node.js/Express")
        elif nl == "x-generator" and valor.strip():
            stack_vista.add(f"Generator: {valor.strip()[:50]}")

    for gen in generators:
        stack_vista.add(f"Meta-Generator: {gen[:60]}")

    for sc in scripts:
        scl = sc.lower()
        if "/_next/" in scl:
            stack_vista.add("Next.js")
        elif "/wp-content/" in scl or "/wp-includes/" in scl:
            stack_vista.add("WordPress")
        elif "/static/admin/" in scl:
            stack_vista.add("Django Admin")

    if "werkzeug" in corpo_texto.lower() and "__debugger__" in corpo_texto.lower():
        stack_vista.add("Flask/Werkzeug")


def _confirmar_rota_sensivel(
    caminho: str,
    status_http: int,
    content_type: str,
    corpo_texto: str,
) -> Tuple[bool, str, str, bool]:
    """
    Classifica uma resposta HTTP evitando falsos positivos de soft-404 catch-all.
    Retorna ``(relevante, categoria, motivo, eh_sensivel)``.
    """
    caminho_base = caminho.split("?", 1)[0]
    ctl = content_type.lower()
    corpo_l = corpo_texto.lower()

    if status_http == 404 or status_http == 0:
        return False, "inexistente", "", False

    # 1. VCS / .env / Backups
    if caminho_base in _ROTAS_VCS_OU_ENV:
        if status_http != 200:
            return False, "nao_confirmada", "", False
        if caminho_base == "/.git/HEAD":
            confirmado = "ref:" in corpo_l[:200] or bool(re.match(r"^[0-9a-f]{40}\s*$", corpo_texto.strip()))
        elif caminho_base == "/.git/config":
            confirmado = "[core]" in corpo_l or "[remote" in corpo_l
        elif caminho_base.startswith("/.env"):
            confirmado = "<html" not in corpo_l[:200] and bool(
                re.search(r"^[A-Z0-9_]{2,}=[^\r\n]*", corpo_texto, re.MULTILINE)
            )
        elif caminho_base == "/.htpasswd":
            confirmado = ":" in corpo_texto and "<html" not in corpo_l[:200]
        elif caminho_base.endswith((".zip", ".tar.gz", ".sql")):
            confirmado = "<html" not in corpo_l[:200] and len(corpo_texto) > 0
        else:
            confirmado = "<html" not in corpo_l[:200] and len(corpo_texto) > 0

        if confirmado:
            return True, "vcs_ou_segredo", f"Artefato sensível '{caminho_base}' exposto (HTTP 200)", True
        return False, "soft_404_descartada", "", False

    # 2. Métricas / server-status
    if caminho_base in _ROTAS_METRICS:
        if status_http == 200 and (
            "# help " in corpo_l
            or "# type " in corpo_l
            or "apache server status" in corpo_l
            or "total accesses:" in corpo_l
            or ("json" in ctl and len(corpo_texto.strip()) > 2)
        ):
            return True, "metricas_telemetria", f"Endpoint de telemetria '{caminho_base}' aberto (HTTP 200)", True
        return False, "nao_confirmada", "", False

    # 3. APIs e OpenAPI/Swagger/GraphQL
    if caminho_base in _ROTAS_API_DOCS:
        if status_http == 200 and (
            '"openapi"' in corpo_l
            or '"swagger"' in corpo_l
            or '"paths"' in corpo_l
            or "swagger-ui" in corpo_l
            or "graphiql" in corpo_l
            or "redoc" in corpo_l
            or ("json" in ctl and ("query" in corpo_l or "data" in corpo_l or "errors" in corpo_l))
        ):
            return True, "api_docs", f"Documentação/API '{caminho_base}' exposta (HTTP 200)", True
        if caminho_base == "/graphql" and status_http in (400, 405) and "json" in ctl:
            return True, "api_docs", f"Endpoint GraphQL '{caminho_base}' ativo (HTTP {status_http})", True
        return False, "nao_confirmada", "", False

    # 4. Endpoints administrativos / Actuator / PHPInfo
    if caminho_base in ("/phpinfo.php", "/info.php", "/debug", "/trace.axd", "/elmah.axd"):
        if status_http == 200 and ("phpinfo" in corpo_l or "php version" in corpo_l or "werkzeug" in corpo_l or "trace" in corpo_l):
            return True, "debug_diagnostico", f"Diagnóstico '{caminho_base}' exposto (HTTP 200)", True
        return False, "nao_confirmada", "", False

    if caminho_base in _ROTAS_ADMIN:
        if status_http in (200, 401, 403):
            if caminho_base.startswith("/actuator") and status_http == 200:
                if "json" not in ctl and "_links" not in corpo_l and '"status"' not in corpo_l:
                    return False, "nao_confirmada", "", False
            sensivel = status_http == 200 or caminho_base == "/actuator/env"
            obs_status = "aberta" if status_http == 200 else f"protegida (HTTP {status_http})"
            return True, "painel_admin", f"Rota administrativa '{caminho_base}' {obs_status}", True
        return False, "nao_confirmada", "", False

    if status_http in (200, 201, 204, 301, 302, 303, 307, 308, 401, 403, 405):
        return True, "superficie", f"HTTP {status_http}", False

    return False, "outro", "", False


def _porta_segura_resumo(porta: Any) -> int:
    """Converte porta para inteiro de telemetria sem aceitar bool nem levantar exceção."""
    if isinstance(porta, bool):
        return 0
    try:
        return int(porta)
    except (TypeError, ValueError):
        return 0


def _avaliar_politica_web(
    policy_engine: Any,
    *,
    alvo: str,
    porta: int,
    escopo_pinado: FrozenSet[str],
    consumir_cota: bool = False,
    ferramenta: str = "web_sonda",
    auditar_negacao: bool = True,
) -> Tuple[bool, str, float, int]:
    """Valida Target Scope Pinning e consulta PolicyEngine em modo estritamente fail-closed (ADR-040)."""
    if escopo_pinado:
        alvo_norm = (_extrair_hostname_limpo_sni(alvo) or str(alvo or "").strip().strip("[]")).lower()
        escopo_norm = {
            (_extrair_hostname_limpo_sni(s) or str(s).strip().strip("[]")).lower()
            for s in escopo_pinado
            if str(s).strip()
        }
        if alvo_norm and escopo_norm and alvo_norm not in escopo_norm:
            return False, f"Alvo '{alvo}' fora do escopo pinado autorizado ({sorted(escopo_norm)}).", 0.0, 0

    if policy_engine is None:
        return False, MOTIVO_POLICY_ENGINE_AUSENTE, 0.0, 0
    avaliar_fn = getattr(policy_engine, "avaliar", None)
    if not callable(avaliar_fn):
        return False, MOTIVO_POLICY_ENGINE_AUSENTE, 0.0, 0

    ferr_eff = str(ferramenta or "web_sonda").strip() or "web_sonda"
    try:
        if isinstance(porta, bool):
            raise ValueError(f"Porta inválida: {porta!r}")
        porta_int = int(porta)
        decisao = avaliar_fn(
            alvo_recurso=alvo,
            ferramenta=ferr_eff,
            porta=porta_int,
            modo="rede",
            consumir_cota=bool(consumir_cota),
        )
    except Exception as exc:
        logger.warning("[ANALISE-WEB] Erro ao avaliar PolicyEngine (fail-closed): %s", exc)
        return False, f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:{type(exc).__name__} (fail-closed)", 0.0, 0

    if decisao is None:
        return False, "NEGADO_POR_POLITICA", 0.0, 0

    efeito_raw = getattr(decisao, "efeito_aplicado", getattr(decisao, "efeito", None))
    efeito = str(getattr(efeito_raw, "value", efeito_raw or "")).strip().upper()
    permitido = getattr(decisao, "permitido", False) is True and efeito != "DENY"
    try:
        raw_to = getattr(decisao, "timeout_efetivo_s", 0.0)
        timeout_eff = float(raw_to) if raw_to is not None else 0.0
    except (TypeError, ValueError):
        timeout_eff = 0.0
    try:
        raw_rate = getattr(decisao, "rate_limit_efetivo", 0)
        rate_eff = int(raw_rate) if raw_rate is not None else 0
    except (TypeError, ValueError):
        rate_eff = 0
    if not permitido:
        motivo = str(getattr(decisao, "motivo", "") or "NEGADO_POR_POLITICA")
        if auditar_negacao and hasattr(policy_engine, "registrar_evento_auditoria"):
            try:
                policy_engine.registrar_evento_auditoria(
                    "WEB_SUPERFICIE_BLOQUEADA",
                    {
                        "alvo": alvo,
                        "porta": porta_int,
                        "ferramenta": ferr_eff,
                        "motivo": motivo,
                        "regra": getattr(decisao, "regra_aplicada", None),
                        "origem": "analise_web_superficie",
                    },
                )
            except Exception as exc_aud:
                logger.debug("[ANALISE-WEB] Falha ao gravar auditoria de bloqueio: %s", exc_aud)
        return False, motivo, timeout_eff, rate_eff
    return True, "", timeout_eff, rate_eff


def _carregar_limites_dinamicos(
    policy_engine: Any,
    *,
    modo_web: str,
    max_rotas_override: Optional[int],
    profundidade_override: Optional[int],
) -> Tuple[int, int]:
    """Lê ``colony_runtime_config`` no PolicyEngine sem travas estáticas ocultas."""
    cfg_max = 0
    cfg_prof = 0
    if policy_engine is not None and hasattr(policy_engine, "obter_config_colonia"):
        try:
            cfg = policy_engine.obter_config_colonia()
            cfg_max = max(0, int(getattr(cfg, "web_max_rotas_crawl", 0)))
            cfg_prof = max(0, int(getattr(cfg, "web_profundidade_crawl", 0)))
        except Exception as exc:
            logger.debug(f"[ANALISE-WEB] Config dinâmica indisponível: {exc}")

    if modo_web == MODO_WEB_RAPIDA:
        max_rotas = min(16, cfg_max) if cfg_max > 0 else 16
        prof = min(1, cfg_prof) if cfg_prof > 0 else 1
    else:
        max_rotas = cfg_max if cfg_max > 0 else _CAP_SEGURANCA_ROTAS_SEM_LIMITE
        prof = cfg_prof if cfg_prof > 0 else 4

    if max_rotas_override is not None and max_rotas_override > 0:
        max_rotas = int(max_rotas_override)
    if profundidade_override is not None and profundidade_override >= 0:
        prof = int(profundidade_override)
    return max_rotas, prof


_VENDORS_WAF_GENERICOS: Tuple[str, ...] = (
    "cloudflare",
    "cf-ray",
    "mod_security",
    "modsecurity",
    "x-sucuri",
    "awswaf",
    "x-amzn-waf",
    "incapsula",
    "akamai",
    "x-iinfo",
    "f5-bigip",
    "barracuda",
)

_PREFIXOS_HEADER_WAF_GENERICOS: Tuple[str, ...] = (
    "x-waf",
    "x-firewall",
)

_NOMES_HEADER_BLOQUEIO_GENERICOS: Tuple[str, ...] = (
    "x-security-block",
    "x-denied-reason",
    "x-block-reason",
)


def _detectar_sinal_waf_resposta(
    status_http: int,
    headers: Sequence[Tuple[str, str]],
    corpo_texto: str = "",
) -> bool:
    """
    Detecta sinais genéricos de WAF/bloqueio defensivo a partir de cabeçalhos HTTP e
    corpo de resposta em códigos de bloqueio (100% agnóstico de alvo — Regra 5).
    """
    hdrs_low = " ".join(f"{k}:{v}".lower() for k, v in headers)
    if any(mk in hdrs_low for mk in _VENDORS_WAF_GENERICOS):
        return True
    for k_raw, v_raw in headers:
        kl = str(k_raw or "").strip().lower()
        vl = str(v_raw or "").strip().lower()
        if any(kl.startswith(pref) for pref in _PREFIXOS_HEADER_WAF_GENERICOS):
            return True
        if kl in _NOMES_HEADER_BLOQUEIO_GENERICOS and vl:
            return True
        if kl == "x-blueteam-sensor" and "waf" in vl:
            return True
    if int(status_http) in (403, 406, 429, 503):
        if any(tok in hdrs_low for tok in ("web application firewall", "waf-block", "waf_block", "request blocked")):
            return True
        corpo_low = str(corpo_texto or "")[:2048].lower()
        if any(
            tok in corpo_low
            for tok in (
                "web application firewall",
                "blocked by waf",
                "waf block",
                "access denied by security policy",
            )
        ):
            return True
    return False


def analisar_superficie_web_alvo(
    host: str,
    porta: Optional[int] = None,
    *,
    usar_tls: bool = False,
    hostname_sni: Optional[str] = None,
    modo_web: str = MODO_WEB_COMPLETA,
    rotas_extras: Sequence[str] = (),
    policy_engine: Any = None,
    escopo_pinado: FrozenSet[str] = frozenset(),
    timeout_s: float = 2.5,
    max_rotas_override: Optional[int] = None,
    profundidade_override: Optional[int] = None,
    callback_progresso: Optional[Callable[[Dict[str, Any]], None]] = None,
    controlador_campo: Optional[Callable[[Dict[str, Any]], str]] = None,
    delay_inicial_entre_reqs_s: float = 0.0,
) -> ResumoSuperficieWeb:
    """
    Executa mapeamento de superfície web WAHH 2e em modo somente-leitura.

    - ``modo_web="COMPLETA"`` (padrão): dicionário curado completo (~61 rotas),
      ``robots.txt``, ``sitemap.xml``, crawling BFS same-origin e ``rotas_extras``.
    - ``modo_web="RAPIDA"`` (`--web-rapido`): subconjunto crítico prioritário.
    - ``modo_web="DESATIVADA"`` (`--sem-web`): não realiza requisições web.
    """
    modo_norm = str(modo_web or MODO_WEB_COMPLETA).strip().upper()
    if modo_norm in ("DESATIVADA", "OFF", "SEM_WEB"):
        try:
            host_des, porta_des, tls_des, _ = normalizar_alvo_web(host, porta, usar_tls=bool(usar_tls))
        except ValueError:
            host_des, porta_des, tls_des = str(host or "").strip(), porta, bool(usar_tls)
        return ResumoSuperficieWeb(
            alvo=host_des,
            porta=_porta_segura_resumo(porta_des),
            usar_tls=bool(tls_des),
            modo_execucao=MODO_WEB_DESATIVADA,
            rotas_testadas=0,
        )
    if modo_norm in ("RAPIDO", "RAPIDA", "FAST"):
        modo_norm = MODO_WEB_RAPIDA
    else:
        modo_norm = MODO_WEB_COMPLETA

    try:
        host_limpo, porta_eff, usar_tls_eff, _ = normalizar_alvo_web(
            host, porta, usar_tls=bool(usar_tls)
        )
    except ValueError as exc_alvo:
        logger.warning("[ANALISE-WEB] Alvo/porta inválidos (fail-closed): %s", exc_alvo)
        motivo_inv = f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:ValueError (fail-closed)"
        return ResumoSuperficieWeb(
            alvo=str(host or "").strip(),
            porta=_porta_segura_resumo(porta),
            usar_tls=bool(usar_tls),
            modo_execucao=MODO_WEB_BLOQUEADO,
            rotas_testadas=0,
            bloqueado_por_politica=True,
            motivo_bloqueio=motivo_inv,
            achados_web=(f"[WEB-BLOQUEADO-POLITICA] {motivo_inv}",),
        )

    permitido, motivo_veto, timeout_pol, rate_pol = _avaliar_politica_web(
        policy_engine,
        alvo=host_limpo,
        porta=porta_eff,
        escopo_pinado=escopo_pinado,
        consumir_cota=False,
    )
    if not permitido:
        return ResumoSuperficieWeb(
            alvo=host_limpo,
            porta=_porta_segura_resumo(porta_eff),
            usar_tls=bool(usar_tls_eff),
            modo_execucao=MODO_WEB_BLOQUEADO,
            rotas_testadas=0,
            bloqueado_por_politica=True,
            motivo_bloqueio=motivo_veto,
            achados_web=(f"[WEB-BLOQUEADO-POLITICA] {motivo_veto}",),
        )
    porta_int = int(porta_eff)
    if not (1 <= porta_int <= 65535):
        motivo_rng = f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:ValueError (fail-closed)"
        return ResumoSuperficieWeb(
            alvo=host_limpo,
            porta=0,
            usar_tls=bool(usar_tls_eff),
            modo_execucao=MODO_WEB_BLOQUEADO,
            rotas_testadas=0,
            bloqueado_por_politica=True,
            motivo_bloqueio=motivo_rng,
            achados_web=(f"[WEB-BLOQUEADO-POLITICA] {motivo_rng}",),
        )
    host = host_limpo
    porta = porta_int
    usar_tls = bool(usar_tls_eff)

    max_rotas, prof_max = _carregar_limites_dinamicos(
        policy_engine,
        modo_web=modo_norm,
        max_rotas_override=max_rotas_override,
        profundidade_override=profundidade_override,
    )
    timeout_eff = min(float(timeout_s), timeout_pol) if timeout_pol > 0.0 else float(timeout_s)

    base_rotas = list(ROTAS_RAPIDAS_WAHH2E if modo_norm == MODO_WEB_RAPIDA else ROTAS_CRITICAS_WAHH2E)
    # Prioriza rotas customizadas (--web-wordlist) logo após descoberta base ('/', '/robots.txt', '/sitemap.xml')
    cabeca = [r for r in base_rotas if r in ("/", "/robots.txt", "/sitemap.xml")]
    cauda = [r for r in base_rotas if r not in ("/", "/robots.txt", "/sitemap.xml")]
    extras_norm: List[str] = []
    for extra in rotas_extras:
        limpa = str(extra).replace("\r", "").replace("\n", "").replace("\x00", "").strip()
        if not limpa or limpa.startswith("#"):
            continue
        if not limpa.startswith("/"):
            limpa = "/" + limpa
        limpa = limpa.replace(" ", "%20")[:256]
        if limpa not in cabeca and limpa not in extras_norm:
            extras_norm.append(limpa)
    sementes = cabeca + extras_norm + [r for r in cauda if r not in extras_norm]

    fila: Deque[Tuple[str, int]] = deque((r, 0) for r in sementes)
    visitadas: Set[str] = set()
    descobertas: List[RotaWebDescoberta] = []
    formularios: List[FormularioWebDetectado] = []
    forms_vistos: Set[Tuple[str, str, str]] = set()
    scripts_vistos: List[str] = []
    comentarios_sensiveis: List[str] = []
    debug_traces: List[str] = []
    cookies_inseguros: Set[str] = set()
    stack_detectada: Set[str] = set()
    endpoints_api: List[str] = []
    rotas_sensiveis: List[str] = []
    externos_ignorados: List[str] = []
    achados: List[str] = []
    erros: List[str] = []
    try:
        from Core.analisador_fluxo_web import AnalisadorFluxoWebPassivo
    except ImportError:
        from analisador_fluxo_web import AnalisadorFluxoWebPassivo  # type: ignore
    analisador_fluxo = AnalisadorFluxoWebPassivo(alvo_host=host, porta_alvo=int(porta))

    robots_ok = False
    sitemap_ok = False
    security_ok = False
    rotas_testadas = 0
    respostas_http_validas = 0
    respostas_nao_http_consec = 0
    http_2xx_total = 0
    http_403_total = 0
    http_429_total = 0
    http_503_total = 0
    timeouts_total = 0
    recusas_total = 0
    waf_detectado = False
    delay_init_eff = max(0.0, min(0.50, float(delay_inicial_entre_reqs_s or 0.0)))
    delay_cauteloso_s = max(0.10, delay_init_eff) if delay_init_eff > 0.0 else 0.10
    modo_cauteloso_ativo = bool(delay_init_eff > 0.0)
    retentativas_429: Set[str] = set()
    sni_alvo = _extrair_hostname_limpo_sni(hostname_sni) or host
    baseline_404 = BaselineSoft404(ativo=False)
    bundles_js_candidatos: List[str] = []

    # Calibração Soft-404 / SPA Catch-All usando 2 sondas aleatórias inexistentes
    if max_rotas >= 8 and (rate_pol == 0 or rate_pol >= 12):
        perm_404, _, to_404, _ = _avaliar_politica_web(
            policy_engine,
            alvo=host,
            porta=porta_int,
            escopo_pinado=escopo_pinado,
            consumir_cota=True,
        )
        if perm_404:
            req_to_404 = min(timeout_eff, to_404) if to_404 > 0.0 else timeout_eff
            baseline_404 = calibrar_baseline_soft404(
                host,
                porta_int,
                usar_tls=usar_tls,
                timeout_s=req_to_404,
                hostname_sni=sni_alvo,
                policy_engine=policy_engine,
                escopo_pinado=escopo_pinado,
                ferramenta="web_sonda",
                consumir_cota=False,
            )

    while fila and rotas_testadas < max_rotas:
        caminho, profundidade = fila.popleft()
        if caminho in visitadas:
            continue
        visitadas.add(caminho)

        perm_req, mot_req, to_req, _ = _avaliar_politica_web(
            policy_engine,
            alvo=host,
            porta=int(porta),
            escopo_pinado=escopo_pinado,
            consumir_cota=True,
        )
        if not perm_req:
            if rotas_testadas == 0:
                return ResumoSuperficieWeb(
                    alvo=host,
                    porta=int(porta),
                    usar_tls=bool(usar_tls),
                    modo_execucao=MODO_WEB_BLOQUEADO,
                    rotas_testadas=0,
                    bloqueado_por_politica=True,
                    motivo_bloqueio=mot_req,
                    achados_web=(f"[WEB-BLOQUEADO-POLITICA] {mot_req}",),
                )
            erros.append(f"[WEB-RATE-LIMIT-POLITICA] Coleta interrompida após {rotas_testadas} rota(s): {mot_req}")
            break

        req_timeout = min(timeout_eff, to_req) if to_req > 0.0 else timeout_eff
        if modo_cauteloso_ativo:
            time.sleep(delay_cauteloso_s)
        t0_req = time.monotonic()
        try:
            status_http, headers, corpo_bytes = _requisicao_http_bruta(
                host,
                int(porta),
                caminho,
                usar_tls=usar_tls,
                timeout_s=req_timeout,
                hostname_sni=sni_alvo,
            )
        except (OSError, ssl.SSLError) as exc:
            err_str = str(exc)
            erros.append(f"{caminho}: {err_str[:100]}")
            if isinstance(exc, socket.timeout) or "timed out" in err_str.lower() or "timeout" in err_str.lower():
                timeouts_total += 1
            else:
                recusas_total += 1
            snap_err_campo = {
                "host": host,
                "porta": int(porta),
                "caminho": caminho,
                "status_http": 0,
                "rotas_testadas": rotas_testadas,
                "max_rotas": max_rotas,
                "descobertas": len(descobertas),
                "sensiveis": len(rotas_sensiveis),
                "http_403_count": http_403_total,
                "http_429_count": http_429_total,
                "http_503_count": http_503_total,
                "timeouts_rede": timeouts_total,
                "recusas_rede": recusas_total,
                "waf_detectado": waf_detectado,
                "latencia_ms": round((time.monotonic() - t0_req) * 1000.0, 2),
                "relevante": False,
                "erro": err_str[:100],
            }
            if callback_progresso is not None:
                callback_progresso(dict(snap_err_campo))
            if controlador_campo is not None:
                acao_err = str(controlador_campo(dict(snap_err_campo)) or "MODO_COMPLETO").upper()
                if acao_err == "RECUAR":
                    erros.append(f"[WEB-RECUO-CAMPO] Operador recuou após erro em {caminho} ({rotas_testadas} testadas).")
                    break
                if acao_err == "MODO_CAUTELOSO":
                    time.sleep(0.10)
            if rotas_testadas == 0:
                # Se a própria primeira conexão TCP/TLS falhar, não insistir em 60 timeouts sequenciais
                break
            continue
        lat_req_ms = round((time.monotonic() - t0_req) * 1000.0, 2)
        rotas_testadas += 1

        if status_http == 0 or not (100 <= int(status_http) <= 599):
            respostas_nao_http_consec += 1
            erros.append(f"{caminho}: protocolo_nao_http_ou_sem_status_valido")
            if respostas_http_validas == 0 and respostas_nao_http_consec >= 2:
                break
            continue

        respostas_http_validas += 1
        respostas_nao_http_consec = 0

        retry_after_429_s = 0.0
        if status_http == 403:
            http_403_total += 1
        elif status_http == 429:
            http_429_total += 1
            modo_cauteloso_ativo = True
            ra_hdr = next((v for k, v in headers if k.lower() == "retry-after"), "").strip()
            try:
                ra_val = float(ra_hdr) if ra_hdr else 0.5
            except ValueError:
                ra_val = 0.5
            retry_after_429_s = max(0.35, min(1.2, ra_val))
        elif status_http == 503:
            http_503_total += 1

        content_type = next((v for k, v in headers if k.lower() == "content-type"), "")
        location = next((v for k, v in headers if k.lower() == "location"), "")
        corpo_texto = corpo_bytes.decode("utf-8", errors="replace")

        if _detectar_sinal_waf_resposta(status_http, headers, corpo_texto):
            waf_detectado = True

        # Retenta rota atingida por 429 puramente de rate-limit (sem assinatura WAF), após backoff
        if (
            status_http == 429
            and not waf_detectado
            and caminho not in retentativas_429
            and len(retentativas_429) < 2
        ):
            retentativas_429.add(caminho)
            visitadas.discard(caminho)
            fila.appendleft((caminho, profundidade))

        # Descarta catch-all SPA idêntico ao soft-404 baseline quando não for raiz '/'
        if caminho != "/" and baseline_404.corresponde_soft404(status_http, content_type, corpo_bytes):
            continue

        # Valida Content-Type para supostos arquivos `.js`: fallback `text/html` da SPA não é bundle nem rota real
        if _eh_resposta_html_falsa_para_js(caminho, content_type, corpo_bytes):
            continue

        if 200 <= status_http < 300:
            http_2xx_total += 1

        # Análise Profunda Passiva em RAM (HTML/CSS/JS — 0 requisições extras ao alvo).
        # Páginas de erro 404/410 não entram em `paginas_analisadas` nem contaminam referências/parâmetros (ADR-045).
        if status_http not in (404, 410):
            analisador_fluxo.alimentar_resposta(
                caminho=caminho,
                status_http=status_http,
                content_type=content_type,
                headers=headers,
                corpo_texto=corpo_texto,
            )

        if location and status_http in (301, 302, 303, 307, 308):
            c_red, ext_red = _avaliar_link_same_origin(
                location,
                host_alvo=host,
                porta_alvo=int(porta),
                usar_tls=usar_tls,
                base_caminho=caminho,
            )
            if ext_red and ext_red not in externos_ignorados:
                externos_ignorados.append(ext_red)
            elif c_red and c_red not in visitadas and profundidade + 1 <= prof_max:
                fila.append((c_red, profundidade + 1))

        titulo = ""
        gens: List[str] = []
        scripts_pag: List[str] = []
        if "html" in content_type.lower() or "<html" in corpo_texto[:300].lower():
            parser_html = _ExtratorHTMLSuperficie()
            try:
                parser_html.feed(corpo_texto)
                parser_html.close()
            except Exception as exc:
                erros.append(f"HTML parse em {caminho}: {exc}")

            titulo = " ".join("".join(parser_html.titulo_partes).split()).strip()[:120]
            gens = parser_html.generators
            scripts_pag = parser_html.scripts

            for sc in [*scripts_pag, *parser_html.modulepreloads]:
                c_sc, ext_sc = _avaliar_link_same_origin(
                    sc,
                    host_alvo=host,
                    porta_alvo=int(porta),
                    usar_tls=usar_tls,
                    base_caminho=caminho,
                )
                if c_sc and c_sc not in scripts_vistos:
                    scripts_vistos.append(c_sc)
                    if c_sc.split("?", 1)[0].lower().endswith((".js", ".mjs", ".cjs")) and c_sc not in bundles_js_candidatos:
                        bundles_js_candidatos.append(c_sc)
                elif ext_sc and ext_sc not in externos_ignorados:
                    externos_ignorados.append(ext_sc)

            if profundidade + 1 <= prof_max:
                for lnk in parser_html.links:
                    c_lnk, ext_lnk = _avaliar_link_same_origin(
                        lnk,
                        host_alvo=host,
                        porta_alvo=int(porta),
                        usar_tls=usar_tls,
                        base_caminho=caminho,
                    )
                    if c_lnk and c_lnk not in visitadas:
                        fila.append((c_lnk, profundidade + 1))
                    elif ext_lnk and ext_lnk not in externos_ignorados:
                        externos_ignorados.append(ext_lnk)

            for frm in parser_html.forms:
                act_raw = frm["action"] or caminho
                c_act, ext_act = _avaliar_link_same_origin(
                    act_raw,
                    host_alvo=host,
                    porta_alvo=int(porta),
                    usar_tls=usar_tls,
                    base_caminho=caminho,
                )
                destino_act = c_act or (ext_act or act_raw)
                chave_frm = (caminho, destino_act, frm["metodo"])
                if chave_frm not in forms_vistos:
                    forms_vistos.add(chave_frm)
                    formularios.append(
                        FormularioWebDetectado(
                            pagina_origem=caminho,
                            action=destino_act[:180],
                            metodo=frm["metodo"],
                            tem_upload=bool(frm["tem_upload"]),
                            tem_password=bool(frm["tem_password"]),
                            campos=tuple(frm["campos"][:12]),
                        )
                    )
                if c_act and c_act not in visitadas and profundidade + 1 <= prof_max:
                    fila.append((c_act, profundidade + 1))

            for com in parser_html.comentarios:
                if _PADROES_COMENTARIO_SENSIVEL.search(com):
                    resumo_com = f"{caminho}: <!-- {com[:140]} -->"
                    if resumo_com not in comentarios_sensiveis:
                        comentarios_sensiveis.append(resumo_com)

        _detectar_stack_e_cookies(
            headers,
            corpo_texto,
            gens,
            scripts_pag,
            usar_tls,
            int(porta),
            cookies_inseguros,
            stack_detectada,
        )

        # Detecção de stack traces / mensagens de erro detalhadas
        for nome_pat, pat in _PADROES_DEBUG_TRACE:
            if pat.search(corpo_texto):
                entrada_dbg = f"{caminho}: {nome_pat}"
                if entrada_dbg not in debug_traces:
                    debug_traces.append(entrada_dbg)

        # Parsing dedicado de robots.txt, sitemap.xml e security.txt
        caminho_base = caminho.split("?", 1)[0]
        if caminho_base == "/robots.txt" and status_http == 200 and (
            "user-agent:" in corpo_texto.lower() or "disallow:" in corpo_texto.lower()
        ):
            robots_ok = True
            rotas_rb, exts_rb = _extrair_rotas_robots(
                corpo_texto,
                host_alvo=host,
                porta_alvo=int(porta),
                usar_tls=usar_tls,
            )
            for ext in exts_rb:
                if ext not in externos_ignorados:
                    externos_ignorados.append(ext)
            if profundidade + 1 <= prof_max:
                em_fila_rb = {c for c, _ in fila}
                for cr in reversed(rotas_rb):
                    if cr not in visitadas and cr not in em_fila_rb:
                        fila.appendleft((cr, profundidade + 1))

        elif caminho_base == "/sitemap.xml" and status_http == 200 and "<" in corpo_texto:
            sitemap_ok = True
            rotas_sm, exts_sm, alerta_xxe = _extrair_rotas_sitemap_seguro(
                corpo_texto,
                host_alvo=host,
                porta_alvo=int(porta),
                usar_tls=usar_tls,
            )
            if alerta_xxe and alerta_xxe not in achados:
                achados.append(alerta_xxe)
            for ext in exts_sm:
                if ext not in externos_ignorados:
                    externos_ignorados.append(ext)
            if profundidade + 1 <= prof_max:
                for cs in rotas_sm:
                    if cs not in visitadas:
                        fila.append((cs, profundidade + 1))

        elif caminho_base == "/.well-known/security.txt" and status_http == 200 and "contact:" in corpo_texto.lower():
            security_ok = True

        relevante, categoria, motivo, sensivel = _confirmar_rota_sensivel(
            caminho,
            status_http,
            content_type,
            corpo_texto,
        )
        if relevante:
            trecho_san = (
                sanitizar_trecho_corpo_http(corpo_texto, content_type)
                if (200 <= status_http < 500 and status_http not in (404, 410))
                else ""
            )
            descobertas.append(
                RotaWebDescoberta(
                    caminho=caminho,
                    status_http=status_http,
                    content_type=content_type[:80],
                    tamanho_bytes=len(corpo_bytes),
                    titulo=titulo,
                    categoria=categoria,
                    sensivel=sensivel,
                    motivo=motivo,
                    observacao=f"redirect={location}" if location else "",
                    trecho_corpo_sanitizado=trecho_san,
                )
            )
            if categoria == "api_docs" and caminho not in endpoints_api:
                endpoints_api.append(caminho)
            if sensivel and caminho not in rotas_sensiveis:
                rotas_sensiveis.append(caminho)

            if categoria == "vcs_ou_segredo":
                achados.append(f"[WEB-VCS-OU-ENV-EXPOSTO] {motivo} na porta {int(porta)}/tcp.")
            elif categoria == "api_docs":
                achados.append(f"[WEB-API-DOCS-EXPOSTA] {motivo} na porta {int(porta)}/tcp.")
            elif categoria == "metricas_telemetria":
                achados.append(f"[WEB-METRICS-ABERTO] {motivo} na porta {int(porta)}/tcp.")
            elif categoria == "painel_admin":
                achados.append(f"[WEB-ADMIN-EXPOSTO] {motivo} na porta {int(porta)}/tcp.")
            elif categoria == "debug_diagnostico":
                achados.append(f"[WEB-DEBUG-TRACE-EXPOSTO] {motivo} na porta {int(porta)}/tcp.")

        notificar_passo = (
            rotas_testadas == 1
            or (rotas_testadas % 5 == 0)
            or status_http in (403, 429, 503)
            or relevante
            or not fila
            or rotas_testadas >= max_rotas
        )
        if notificar_passo and (callback_progresso is not None or controlador_campo is not None):
            snap_campo = {
                "host": host,
                "porta": int(porta),
                "caminho": caminho,
                "status_http": int(status_http),
                "rotas_testadas": rotas_testadas,
                "max_rotas": max_rotas,
                "descobertas": len(descobertas),
                "sensiveis": len(rotas_sensiveis),
                "http_403_count": http_403_total,
                "http_429_count": http_429_total,
                "http_503_count": http_503_total,
                "timeouts_rede": timeouts_total,
                "recusas_rede": recusas_total,
                "waf_detectado": waf_detectado,
                "latencia_ms": lat_req_ms,
                "relevante": bool(relevante),
            }
            if callback_progresso is not None:
                callback_progresso(dict(snap_campo))
            if controlador_campo is not None:
                acao_ctrl = str(controlador_campo(dict(snap_campo)) or "MODO_COMPLETO").upper()
                if acao_ctrl == "RECUAR":
                    erros.append(
                        f"[WEB-RECUO-CAMPO] Recuo tático acionado em {caminho} após {rotas_testadas} rota(s)."
                    )
                    break
                if acao_ctrl == "MODO_CAUTELOSO":
                    modo_cauteloso_ativo = True
                    if retry_after_429_s <= 0.0:
                        time.sleep(0.08)
        if retry_after_429_s > 0.0:
            time.sleep(retry_after_429_s)

    # Baixa e inspeciona dinamicamente bundles `<script src>`, `<link rel="modulepreload">`
    # e chunks lazy-loaded (`import("./*.js")`) same-origin dentro do limite seguro.
    fila_bundles: deque[str] = deque(
        sorted(
            [b for b in bundles_js_candidatos if b not in visitadas],
            key=_prioridade_bundle_js,
        )
    )
    bundles_enfileirados: Set[str] = set(fila_bundles)
    bundles_baixados = 0
    while fila_bundles and bundles_baixados < _MAX_BUNDLES_JS_BAIXAR:
        bundle_js = fila_bundles.popleft()
        if bundle_js in visitadas:
            continue
        if rate_pol > 0 and rotas_testadas >= max_rotas:
            break
        perm_js, _, to_js, _ = _avaliar_politica_web(
            policy_engine,
            alvo=host,
            porta=int(porta),
            escopo_pinado=escopo_pinado,
            consumir_cota=True,
        )
        if not perm_js:
            break
        if modo_cauteloso_ativo:
            time.sleep(delay_cauteloso_s)
        req_to_js = min(max(timeout_eff, 4.0), to_js) if to_js > 0.0 else max(timeout_eff, 4.0)
        try:
            st_js, hdrs_js, corpo_js = _requisicao_http_bruta(
                host,
                int(porta),
                bundle_js,
                usar_tls=usar_tls,
                timeout_s=req_to_js,
                hostname_sni=sni_alvo,
                max_body_bytes=_MAX_JS_BUNDLE_BYTES,
            )
        except (OSError, ssl.SSLError) as exc_js:
            logger.debug("[ANALISE-WEB] Falha ao baixar bundle JS %s em %s:%s: %s", bundle_js, host, porta, exc_js)
            continue
        visitadas.add(bundle_js)
        rotas_testadas += 1
        bundles_baixados += 1
        if st_js != 200 or not corpo_js:
            continue
        ct_js = next((v for k, v in hdrs_js if k.lower() == "content-type"), "")
        if _eh_resposta_html_falsa_para_js(bundle_js, ct_js, corpo_js):
            continue
        if baseline_404.corresponde_soft404(st_js, ct_js, corpo_js):
            continue
        http_2xx_total += 1
        js_texto = corpo_js.decode("utf-8", errors="replace")
        analisador_fluxo.alimentar_resposta(
            caminho=bundle_js,
            status_http=st_js,
            content_type=ct_js or "application/javascript",
            headers=hdrs_js,
            corpo_texto=js_texto,
        )
        # Descobre chunks lazy-loaded (`import("./*.js")`) referenciados dentro do bundle
        if bundles_baixados + len(fila_bundles) < _MAX_BUNDLES_JS_BAIXAR + 4:
            novos_lazy: List[str] = []
            for m_imp in _RE_LAZY_IMPORT_JS.finditer(js_texto):
                c_lz, _ = _avaliar_link_same_origin(
                    m_imp.group(1),
                    host_alvo=host,
                    porta_alvo=int(porta),
                    usar_tls=usar_tls,
                    base_caminho=bundle_js,
                )
                if c_lz and c_lz not in visitadas and c_lz not in bundles_enfileirados:
                    bundles_enfileirados.add(c_lz)
                    novos_lazy.append(c_lz)
                    if c_lz not in scripts_vistos:
                        scripts_vistos.append(c_lz)
            for c_lz in sorted(novos_lazy, key=_prioridade_bundle_js):
                fila_bundles.append(c_lz)

    # Consolida achados agregados de corpo/formulários/comentários
    if debug_traces and not any(a.startswith("[WEB-DEBUG-TRACE-EXPOSTO]") for a in achados):
        achados.append(
            f"[WEB-DEBUG-TRACE-EXPOSTO] Vazamento de stack trace/debug na porta {int(porta)}/tcp: "
            f"{'; '.join(debug_traces[:3])}."
        )
    if comentarios_sensiveis:
        achados.append(
            f"[WEB-COMENTARIO-SENSIVEL] Comentário HTML com indício sensível/interno na porta {int(porta)}/tcp: "
            f"{comentarios_sensiveis[0][:140]}."
        )
    if any(f.tem_upload for f in formularios):
        uploads = [f.action for f in formularios if f.tem_upload][:3]
        achados.append(
            f"[WEB-UPLOAD-DETECTADO] Formulário de upload de arquivo identificado na porta {int(porta)}/tcp "
            f"({', '.join(uploads)})."
        )

    rel_fluxo = analisador_fluxo.consolidar()
    fluxo_profundo_dict = rel_fluxo.to_dict()
    for ep_js in rel_fluxo.endpoints_js[:25]:
        r_ep = str(ep_js.rota or "").split("?", 1)[0]
        if r_ep and r_ep not in endpoints_api and len(endpoints_api) < 40:
            endpoints_api.append(r_ep)
    for ach_prof in rel_fluxo.achados_profundos:
        if ach_prof.startswith((
            "[WEB-JS-ENDPOINT-OCULTO]",
            "[WEB-TOKEN-EXPOSTO]",
            "[WEB-JWT-PASSIVO]",
            "[WEB-SPA-ROTA]",
            "[WEB-HEADER-INFORMATIVO]",
        )):
            achados.append(ach_prof)

    # Deduplica achados preservando ordem
    achados_unicos: List[str] = []
    for a in achados:
        if a not in achados_unicos:
            achados_unicos.append(a)

    return ResumoSuperficieWeb(
        alvo=host,
        porta=int(porta),
        usar_tls=bool(usar_tls),
        modo_execucao=modo_norm,
        rotas_testadas=rotas_testadas,
        rotas_descobertas=tuple(descobertas),
        formularios=tuple(formularios),
        scripts_js=tuple(scripts_vistos[:40]),
        comentarios_sensiveis=tuple(comentarios_sensiveis[:20]),
        debug_traces=tuple(debug_traces[:20]),
        cookies_inseguros=tuple(sorted(cookies_inseguros)),
        stack_detectada=tuple(sorted(stack_detectada)),
        endpoints_api_ou_docs=tuple(endpoints_api),
        rotas_sensiveis_confirmadas=tuple(rotas_sensiveis),
        links_externos_ignorados=tuple(externos_ignorados[:30]),
        achados_web=tuple(achados_unicos),
        robots_txt_presente=robots_ok,
        sitemap_xml_presente=sitemap_ok,
        security_txt_presente=security_ok,
        bloqueado_por_politica=False,
        motivo_bloqueio="",
        erros_nao_fatais=tuple(erros[:15]),
        fluxo_profundo=fluxo_profundo_dict,
        http_2xx_count=max(http_2xx_total, sum(1 for r in descobertas if 200 <= int(r.status_http) < 300)),
        http_403_count=max(http_403_total, sum(1 for r in descobertas if int(r.status_http) == 403)),
        http_429_count=max(http_429_total, sum(1 for r in descobertas if int(r.status_http) == 429)),
        respostas_http_validas=max(int(respostas_http_validas), len(descobertas)),
        waf_detectado=bool(waf_detectado),
    )


def resumir_web_para_llm_e_q4(
    resumo: ResumoSuperficieWeb | Mapping[str, Any],
    *,
    limite_chars: int = 900,
) -> str:
    """
    Gera resumo técnico compacto priorizando achados críticos e stack web
    para caber com folga no orçamento ``num_ctx=6144`` da MotherMind.
    """
    obj = resumo if isinstance(resumo, ResumoSuperficieWeb) else ResumoSuperficieWeb.from_dict(resumo)
    if obj.bloqueado_por_politica:
        return f"Web {obj.alvo}:{obj.porta} BLOQUEADA por politica: {obj.motivo_bloqueio}"[:limite_chars]
    if obj.modo_execucao == MODO_WEB_DESATIVADA:
        return f"Web {obj.alvo}:{obj.porta} desativada (--sem-web)."[:limite_chars]

    partes: List[str] = [
        (
            f"Web({obj.alvo}:{obj.porta} {'HTTPS' if obj.usar_tls else 'HTTP'}, "
            f"modo={obj.modo_execucao}, testadas={obj.rotas_testadas}, "
            f"descobertas={len(obj.rotas_descobertas)})"
        )
    ]
    if obj.stack_detectada:
        partes.append("stack=[" + ", ".join(obj.stack_detectada[:5]) + "]")
    if obj.rotas_sensiveis_confirmadas:
        partes.append("sensiveis=[" + ", ".join(obj.rotas_sensiveis_confirmadas[:8]) + "]")
    elif obj.rotas_descobertas:
        partes.append("rotas=[" + ", ".join(f"{r.caminho}({r.status_http})" for r in obj.rotas_descobertas[:6]) + "]")
    if obj.endpoints_api_ou_docs:
        partes.append("api=[" + ", ".join(obj.endpoints_api_ou_docs[:4]) + "]")
    if obj.formularios:
        uploads = sum(1 for f in obj.formularios if f.tem_upload)
        senhas = sum(1 for f in obj.formularios if f.tem_password)
        partes.append(f"forms={len(obj.formularios)}(pw={senhas},up={uploads})")
    if obj.cookies_inseguros:
        partes.append(f"cookies_fracos={len(obj.cookies_inseguros)}")
    if obj.debug_traces:
        partes.append("debug=[" + ", ".join(obj.debug_traces[:2]) + "]")
    if obj.achados_web:
        partes.append("alertas=[" + "; ".join(a.split(" ", 1)[0] for a in obj.achados_web[:6]) + "]")

    texto = " | ".join(partes)
    if len(texto) <= limite_chars:
        return texto
    return texto[: max(0, limite_chars - 3)] + "..."


__all__ = [
    "BaselineSoft404",
    "FormularioWebDetectado",
    "MODO_WEB_BLOQUEADO",
    "MODO_WEB_COMPLETA",
    "MODO_WEB_DESATIVADA",
    "MODO_WEB_RAPIDA",
    "MOTIVO_ERRO_AVALIACAO_POLITICA",
    "MOTIVO_POLICY_ENGINE_AUSENTE",
    "ROTAS_CRITICAS_WAHH2E",
    "ROTAS_RAPIDAS_WAHH2E",
    "ResumoSuperficieWeb",
    "RotaWebDescoberta",
    "analisar_superficie_web_alvo",
    "calibrar_baseline_soft404",
    "normalizar_alvo_web",
    "resumir_web_para_llm_e_q4",
]
