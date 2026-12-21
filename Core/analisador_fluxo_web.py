"""
Core/analisador_fluxo_web.py — Extrator Passivo de Fluxo Web (HTML/CSS/JS — Zero Ruído Extra, ADR-027).

Implementação 100% Python stdlib, estritamente passiva em memória (zero sockets, zero requisições
HTTP adicionais ao alvo): consome apenas respostas já baixadas pela coleta web existente para
extrair:
- Endpoints e rotas de API ocultos em JavaScript (`fetch`, `axios`, `XMLHttpRequest`, `$.ajax`,
  `WebSocket` e literais de rota `/api/...`, `/vN/...`, `/internal/...`, `/graphql`, `/admin/...`);
- Formulários detalhados (`action`, `method`, campos com tipo/placeholder/value_presente sem vazar
  senhas) e parâmetros de entrada (`form_input`, `query_link`, `query_js`, `query_redirect`);
- Comentários de desenvolvedor em HTML (`<!-- ... -->`), JS (`// ...`, `/* ... */` via lexer
  ciente de strings para não confundir `http://`) e CSS (`/* ... */`);
- Referências CSS (`url(...)`, `@import`, `sourceMappingURL=`) e referências internas/loopback;
- Chaves, tokens e segredos expostos com **redação obrigatória** (`valor_redigido`, `tamanho`,
  `sha256_prefix`, nunca o segredo cru).
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import html.parser
import ipaddress
import json
import logging
import re
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple
import urllib.parse

try:
    from Core.opsec_redactor import OPSEC_REDACTOR_CANONICO
except ImportError:
    from opsec_redactor import OPSEC_REDACTOR_CANONICO  # type: ignore

logger = logging.getLogger("Hivemind.AnalisadorFluxoWeb")

_MAX_ENDPOINTS_JS = 120
_MAX_ROTAS_SPA = 80
_MAX_JWTS = 20
_MAX_HEADERS_INFO = 20
_MAX_PARAMETROS = 80
_MAX_FORMULARIOS = 30
_MAX_COMENTARIOS = 40
_MAX_REFS_CSS = 40
_MAX_SEGREDOS = 30
_MAX_REFS_INTERNAS = 30
_MAX_ACHADOS = 50

_SENSIVEIS_PARAM_NOMES: FrozenSet[str] = frozenset({
    "password",
    "passwd",
    "passcode",
    "pwd",
    "secret",
    "token",
    "auth",
    "api_key",
    "apikey",
    "access_token",
    "csrf",
    "csrf_token",
    "csrf_scope",
    "jwt",
    "session",
    "session_id",
    "role",
    "admin",
    "debug",
    "node",
    "cluster_node",
    "cmd",
    "command",
    "exec",
    "url",
    "redirect",
    "next",
    "return_url",
    "file",
    "path",
    "filepath",
    "query",
    "q",
    "id",
    "user_id",
    "uid",
    "username",
    "operator",
})

_RE_COMENTARIO_SENSIVEL = re.compile(
    r"\b(?:password|passwd|passcode|pwd|secret|token|api[_-]?key|cred(?:ential)?|"
    r"backdoor|bypass|auth|private[_-]?key|bearer|jwt|x-api-key)\b",
    re.IGNORECASE,
)
_RE_COMENTARIO_INTERNO = re.compile(
    r"(?:\b(?:internal|loopback|localhost|staging|preprod|redis|postgres|mysql|mongo|"
    r"cluster|bus\d*|intranet|private|backend|upstream|admin)\b|"
    r"\b127\.0\.0\.\d{1,3}(?::\d{1,5})?\b|"
    r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d{1,5})?\b|"
    r"\b192\.168\.\d{1,3}\.\d{1,3}(?::\d{1,5})?\b|"
    r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}(?::\d{1,5})?\b)",
    re.IGNORECASE,
)
_RE_COMENTARIO_DEV = re.compile(
    r"\b(?:TO" + r"DO|FIX" + r"ME|HACK|XXX|DEV\s*NOTE|NOTE|DEBUG|TEMP|DEPRECATED|WORKAROUND|REVIEW)\b",
    re.IGNORECASE,
)

_RE_REF_INTERNA = re.compile(
    r"(?:\b127\.0\.0\.\d{1,3}(?::\d{1,5})?\b|"
    r"\blocalhost(?::\d{1,5})?\b|"
    r"\[::1\](?::\d{1,5})?|"
    r"(?<![0-9a-fA-F:])::1(?![0-9a-fA-F:\w])|"
    r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d{1,5})?\b|"
    r"\b192\.168\.\d{1,3}\.\d{1,3}(?::\d{1,5})?\b|"
    r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}(?::\d{1,5})?\b)",
    re.IGNORECASE,
)

_LOOPBACK_HOSTS: FrozenSet[str] = frozenset({"127.0.0.1", "localhost", "::1"})


def _normalizar_host_alvo_fluxo(alvo_raw: str) -> Tuple[str, bool]:
    """Extrai o host/IP canônico (minúsculo, sem esquema/porta/colchetes) e se é loopback."""
    s = str(alvo_raw or "").strip()
    if not s:
        return "", False
    if "://" in s:
        p = urllib.parse.urlparse(s)
        s = (p.hostname or "").strip()
    else:
        if "@" in s and "/" not in s:
            s = s.rsplit("@", 1)[1].strip()
        if "/" in s:
            s = s.split("/", 1)[0].strip()
        if s.startswith("[") and "]" in s:
            s = s[1 : s.index("]")].strip()
        elif s.count(":") == 1 and s.split(":", 1)[1].isdigit():
            s = s.split(":", 1)[0].strip()
    s = s.strip().lower().rstrip(".")
    if not s:
        return "", False
    if s in _LOOPBACK_HOSTS:
        return s, True
    try:
        return s, bool(ipaddress.ip_address(s).is_loopback)
    except ValueError:
        return s, False


def _separar_host_porta_ref_interna(match_str: str) -> Tuple[str, Optional[int]]:
    """Extrai `(host_canonico, porta_opcional)` de uma ocorrência capturada por `_RE_REF_INTERNA`."""
    tok = str(match_str or "").strip()
    if not tok:
        return "", None
    if tok.startswith("[") and "]" in tok:
        fim = tok.index("]")
        host = tok[1:fim].strip().lower()
        resto = tok[fim + 1 :].strip()
        if resto.startswith(":") and resto[1:].isdigit():
            return host, int(resto[1:])
        return host, None
    if tok == "::1":
        return "::1", None
    if ":" in tok:
        h, p = tok.rsplit(":", 1)
        if p.isdigit():
            return h.strip().lower(), int(p)
    return tok.lower(), None

# Padrões de endpoints em JavaScript
_RE_JS_FETCH = re.compile(
    r"\bfetch\s*\(\s*(?P<q>['\"`])(?P<url>[^'\"`\r\n]{1,240})(?P=q)"
    r"(?:\s*,\s*\{(?P<opts>[^}]{0,400})\})?",
    re.IGNORECASE | re.DOTALL,
)
_RE_JS_FETCH_EXPR = re.compile(
    r"\bfetch\s*\(\s*(?P<arg1>[^,\)\r\n]{1,200})(?:\s*,\s*\{(?P<opts>[^}]{0,400})\})?",
    re.IGNORECASE | re.DOTALL,
)
_RE_JS_HTTP_METHOD_CALL = re.compile(
    r"\.\s*(?P<method>get|post|put|patch|delete|head|options)\s*(?:<[^>\r\n]{1,80}>)?\s*\(\s*"
    r"(?P<arg1>[^,\)\r\n]{1,220})",
    re.IGNORECASE,
)
_RE_JS_TEMPLATE_VAR = re.compile(r"\$\{[^}]{0,80}\}")
_RE_JS_STRING_FRAGMENT = re.compile(r"(?P<q>['\"`])(?P<val>[^'\"`\r\n]{1,220})(?P=q)")
_RE_JS_AXIOS_METODO = re.compile(
    r"\baxios\s*\.\s*(?P<method>get|post|put|patch|delete|head|options)\s*\(\s*"
    r"(?P<q>['\"`])(?P<url>[^'\"`\r\n]{1,240})(?P=q)",
    re.IGNORECASE,
)
_RE_JS_AXIOS_OBJ = re.compile(
    r"\baxios\s*\(\s*\{(?P<opts>[^}]{1,400})\}\s*\)",
    re.IGNORECASE | re.DOTALL,
)
_RE_JS_XHR_OPEN = re.compile(
    r"\.\s*open\s*\(\s*['\"`](?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"`]\s*,\s*"
    r"(?P<q>['\"`])(?P<url>[^'\"`\r\n]{1,240})(?P=q)",
    re.IGNORECASE,
)
_RE_JS_JQUERY_SHORT = re.compile(
    r"\$\s*\.\s*(?P<method>get|post|getJSON)\s*\(\s*"
    r"(?P<q>['\"`])(?P<url>[^'\"`\r\n]{1,240})(?P=q)",
    re.IGNORECASE,
)
_RE_JS_JQUERY_AJAX = re.compile(
    r"\$\s*\.\s*ajax\s*\(\s*\{(?P<opts>[^}]{1,400})\}\s*\)",
    re.IGNORECASE | re.DOTALL,
)
_RE_JS_WEBSOCKET = re.compile(
    r"\bnew\s+WebSocket\s*\(\s*(?P<q>['\"`])(?P<url>[^'\"`\r\n]{1,240})(?P=q)",
    re.IGNORECASE,
)
_RE_JS_ROTA_LITERAL = re.compile(
    r"(?P<q>['\"`])(?P<url>/(?:rest|api|v[1-9]\d*|b2b|ftp|encryptionkeys|support|graphql|graphiql|internal|admin|ws|wss|"
    r"auth|oauth|metrics|actuator|debug|config|status|health|swagger|openapi|snippets|file-server|redirect|chatbot|socket\.io)"
    r"(?:/[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]*)?(?:\?[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]*)?)(?P=q)",
    re.IGNORECASE,
)
_RE_JS_ROTA_RELATIVA_API = re.compile(
    r"(?P<q>['\"`])(?P<url>(?:rest|api|b2b|ftp|encryptionkeys|support)/[A-Za-z0-9._~/%-]{1,120}(?:\?[A-Za-z0-9._~=&%-]{1,80})?)(?P=q)",
    re.IGNORECASE,
)
_RE_SPA_HASH_ROTA = re.compile(
    r"(?:/#/|['\"`]#/)([A-Za-z0-9][A-Za-z0-9_./:-]{1,78})",
)
_RE_SPA_ROUTER_PATH = re.compile(
    r"(?:\bpath\s*:\s*|\brouterLink\s*=\s*|\[['\"`]routerLink['\"`]\s*,\s*)['\"`]([a-zA-Z0-9][a-zA-Z0-9_/:.-]{1,72})['\"`]",
)
_EXTENSOES_ESTATICAS_IGNORAR: Tuple[str, ...] = (
    ".js", ".mjs", ".cjs", ".css", ".scss", ".less", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp3", ".mp4", ".webm", ".pdf",
)
_SPA_RUIDO_EXATO: FrozenSet[str] = frozenset({
    "http", "https", "true", "false", "null", "none", "auto", "default",
    "index", "assets", "static", "public", "node_modules", "vendor", "polyfills",
    "runtime", "main", "styles", "favicon", "utf-8", "utf8", "text", "html",
    "json", "xml", "svg", "div", "span", "img", "src", "href", "path", "full", "prefix",
    "engine.io", "socket.io", "component", "module", "redirect", "match", "root",
    "blank", "self", "parent", "top", "application", "javascript", "charset",
    "bearer", "basic", "cookie", "header", "query", "body", "object", "string",
    "number", "boolean", "undefined", "function", "window", "document",
})
_PREFIXOS_API_CONHECIDOS: Tuple[str, ...] = (
    "/rest/", "/api/", "/b2b/", "/ftp", "/encryptionkeys", "/support/",
    "/graphql", "/graphiql", "/internal/", "/admin/", "/auth/", "/oauth/",
    "/metrics", "/actuator", "/debug", "/config", "/status", "/health",
    "/swagger", "/openapi", "/snippets", "/file-server", "/redirect",
    "/chatbot", "/v1/", "/v2/", "/v3/", "/v4/", "/v5/",
)
_HEADERS_CUSTOM_INFORMATIVOS: FrozenSet[str] = frozenset({
    "x-recruiting",
    "x-powered-by",
    "x-generator",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-runtime",
    "x-version",
    "x-app-version",
    "x-backend-server",
    "x-served-by",
    "x-debug-token",
    "x-debug-token-link",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "server",
})
_JWT_CLAIMS_INTERESSE: FrozenSet[str] = frozenset({
    "admin", "data", "email", "exp", "iat", "id", "isadmin", "is_admin",
    "iss", "jti", "permissions", "role", "roles", "scope", "sub",
    "tenant", "uid", "user", "user_id", "username",
})
_RE_OPT_METHOD = re.compile(
    r"\b(?:method|type)\s*:\s*['\"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['\"`]",
    re.IGNORECASE,
)
_RE_OPT_URL = re.compile(
    r"\burl\s*:\s*(?P<q>['\"`])(?P<url>[^'\"`\r\n]{1,240})(?P=q)",
    re.IGNORECASE,
)
_RE_SOURCEMAP = re.compile(r"sourceMappingURL\s*=\s*([^\s*'\"]+)", re.IGNORECASE)

# Padrões CSS
_RE_CSS_URL = re.compile(r"url\s*\(\s*['\"]?([^)'\"\r\n]{1,240})['\"]?\s*\)", re.IGNORECASE)
_RE_CSS_IMPORT = re.compile(
    r"@import\s+(?:url\s*\(\s*)?['\"]([^'\"\r\n]{1,240})['\"]",
    re.IGNORECASE,
)
_RE_CSS_COMMENT = re.compile(r"/\*([\s\S]*?)\*/")

# Padrões de segredos/tokens (sempre redigidos antes de persistir/exibir)
_RE_JWT = re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)(?=[^A-Za-z0-9_-]|$)")
_RE_AWS_KEY = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")
_RE_GITHUB_TOK = re.compile(r"\b((?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}))\b")
_RE_PRIVATE_KEY = re.compile(r"(-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY-----)")
_RE_BEARER = re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=-]{12,180})\b")
_RE_ATRIB_SEGREDO = re.compile(
    r"(?:^|[\s,{;(])['\"]?(?P<chave>(?:[a-zA-Z0-9_.-]{0,24}_)?(?:"
    r"api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|"
    r"internal[_-]?token|readonly[_-]?token|private[_-]?token|session[_-]?token|"
    r"x-api-key|service[_-]?token|master[_-]?key|jwt[_-]?secret|signing[_-]?key|"
    r"apiKey|secretKey|accessToken|authToken|clientSecret|internalToken|bearerToken"
    r"))['\"]?\s*[:=]\s*['\"`](?P<val>[^'\"`\r\n\s]{10,200})['\"`]",
    re.IGNORECASE | re.MULTILINE,
)

_PLACEHOLDERS_EXATOS: FrozenSet[str] = frozenset({
    "null",
    "none",
    "undefined",
    "true",
    "false",
    "changeme",
    "example",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "your_token_here",
    "replace_me",
    "insert_here",
    "xxxxxxxxxx",
    "0000000000",
    "1234567890",
    "secret_key_here",
})


def _eh_placeholder_segredo(valor: str) -> bool:
    """Descarta placeholders óbvios, interpolações de template e caminhos comuns."""
    v = str(valor or "").strip()
    if len(v) < 10:
        return True
    if any(ch in v for ch in (" ", "\t", "\r", "\n", "<", ">")):
        return True
    if "${" in v or "{{" in v or "}}" in v:
        return True
    vl = v.lower()
    if vl in _PLACEHOLDERS_EXATOS:
        return True
    if vl.startswith(("http://", "https://", "ws://", "wss://", "/", "./", "../")):
        return True
    if any(tok in vl for tok in ("changeme", "placeholder", "your_api_key", "your-api-key", "example_key", "example_token")):
        return True
    if len(set(v)) <= 3:
        return True
    return False


def _redigir_valor(valor: str) -> Tuple[str, int, str]:
    """
    Aplica redação obrigatória de segredos/tokens (ADR-027 Decisão 4) via `OpsecRedactor` canônico.
    Retorna `(valor_redigido, tamanho, sha256_prefix)` sem jamais preservar o segredo completo.
    """
    return OPSEC_REDACTOR_CANONICO.redigir_valor_curto(valor)


def _sanitizar_trecho_sem_segredos(texto: str, limite: int = 180) -> str:
    """Redige eventuais tokens dentro de comentários via `OpsecRedactor` canônico antes de expor o trecho."""
    t = " ".join(str(texto or "").split()).strip()
    for pat in (_RE_JWT, _RE_AWS_KEY, _RE_GITHUB_TOK):
        t = pat.sub(lambda m: _redigir_valor(m.group(1))[0], t)
    t = _RE_BEARER.sub(lambda m: f"Bearer {_redigir_valor(m.group(1))[0]}", t)

    def _sub_atrib(m: re.Match[str]) -> str:
        val = m.group("val")
        if _eh_placeholder_segredo(val):
            return m.group(0)
        red, _, _ = _redigir_valor(val)
        return m.group(0).replace(val, red)

    t = _RE_ATRIB_SEGREDO.sub(_sub_atrib, t)
    return OPSEC_REDACTOR_CANONICO.redigir_texto(t, colapsar_espacos=True)[:limite]


def _extrair_comentarios_js(codigo: str) -> List[str]:
    """
    Extrai comentários `// ...` e `/* ... */` em JavaScript respeitando strings `'...'`,
    `"..."` e template literals `` `...` `` (evita falsos positivos em `http://` / `https://`).
    """
    comentarios: List[str] = []
    n = len(codigo)
    i = 0
    estado = "codigo"
    delim = ""
    while i < n:
        ch = codigo[i]
        prox = codigo[i + 1] if (i + 1) < n else ""
        if estado == "codigo":
            if ch in ("'", '"', "`"):
                estado = "string"
                delim = ch
                i += 1
                continue
            if ch == "/" and prox == "/":
                j = codigo.find("\n", i + 2)
                if j == -1:
                    j = n
                trecho = codigo[i + 2 : j].strip()
                if trecho:
                    comentarios.append(trecho)
                i = j + 1
                continue
            if ch == "/" and prox == "*":
                j = codigo.find("*/", i + 2)
                if j == -1:
                    trecho = codigo[i + 2 :].strip()
                    if trecho:
                        comentarios.append(trecho)
                    break
                trecho = codigo[i + 2 : j].strip()
                if trecho:
                    comentarios.append(trecho)
                i = j + 2
                continue
            i += 1
        else:
            if ch == "\\" and (i + 1) < n:
                i += 2
                continue
            if ch == delim:
                estado = "codigo"
                delim = ""
            i += 1
    return comentarios


def _classificar_comentario(trecho: str) -> Optional[str]:
    """Classifica um comentário como `sensivel`, `interno`, `desenvolvimento` ou `None`."""
    if not trecho or len(trecho) < 3:
        return None
    if _RE_COMENTARIO_SENSIVEL.search(trecho):
        return "sensivel"
    if _RE_COMENTARIO_INTERNO.search(trecho):
        return "interno"
    if _RE_COMENTARIO_DEV.search(trecho):
        return "desenvolvimento"
    return None


def _eh_parametro_sensivel(nome: str, tipo_campo: str) -> bool:
    tl = str(tipo_campo or "").strip().lower()
    nl = str(nome or "").strip().lower()
    if tl in ("password", "hidden", "file"):
        return True
    if nl in _SENSIVEIS_PARAM_NOMES:
        return True
    return any(
        tok in nl
        for tok in ("pass", "pwd", "token", "secret", "key", "auth", "csrf", "admin", "role", "debug", "node")
    )


def _extrair_rota_de_arg_http(arg_raw: str) -> Optional[str]:
    """
    Extrai uma rota REST/HTTP válida do primeiro argumento de chamadas `.get/.post/.put/.delete/.patch`
    ou `fetch(...)`, lidando com template literals (`` `${this.hostServer}/rest/user/login` ``) e
    concatenações (`this.hostServer + "/api/Users/" + id`), descartando chamadas de Map/Headers/DOM.
    """
    bruto = str(arg_raw or "").strip()
    if not bruto:
        return None
    for m_frag in _RE_JS_STRING_FRAGMENT.finditer(bruto):
        val = m_frag.group("val").strip()
        if not val:
            continue
        # Remove interpolação de host/base inicial em template literal (`${this.hostServer}/api/...`)
        val_norm = re.sub(r"^\$\{[^}]{1,80}\}(?=/)", "", val)
        # Normaliza interpolações de parâmetros internos (`${id}` -> `{param}`)
        val_norm = _RE_JS_TEMPLATE_VAR.sub("{param}", val_norm)
        if not val_norm or val_norm.startswith("//"):
            continue
        if "://" in val_norm:
            parsed = urllib.parse.urlparse(val_norm)
            val_norm = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        if not val_norm.startswith("/"):
            low_rel = val_norm.lower()
            if any(low_rel.startswith(p.lstrip("/")) for p in _PREFIXOS_API_CONHECIDOS if p.endswith("/")):
                val_norm = "/" + val_norm
            else:
                continue
        sem_q = val_norm.split("?", 1)[0]
        if sem_q in ("/", "/{param}") or len(sem_q) < 3:
            continue
        if any(sem_q.lower().endswith(ext) for ext in _EXTENSOES_ESTATICAS_IGNORAR):
            continue
        if any(ch in sem_q for ch in (" ", "\t", "\r", "\n", "<", ">", "\\", "*", '"', "'", "`")):
            continue
        # Aceita se começa com prefixo de API/web conhecido ou se é caminho estruturado de 2+ segmentos
        low_sq = sem_q.lower()
        if any(low_sq.startswith(p) for p in _PREFIXOS_API_CONHECIDOS) or (
            sem_q.count("/") >= 2 and re.fullmatch(r"/[A-Za-z0-9._~/{}:-]{2,140}", sem_q)
        ):
            return val_norm[:180]
    return None


def _normalizar_url_js_e_query(raw_url: str) -> Tuple[str, Tuple[str, ...]]:
    """Separa caminho/URL limpo e nomes de query parameters sem incluir valores sensíveis."""
    bruto = str(raw_url or "").strip()
    if not bruto:
        return "", ()
    bruto = bruto.split("#", 1)[0].strip()
    if not bruto or any(ch in bruto for ch in ("\r", "\n", "\x00")):
        return "", ()
    parsed = urllib.parse.urlparse(bruto)
    params: List[str] = []
    if parsed.query:
        for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            kn = str(k or "").strip()[:64]
            if kn and kn not in params:
                params.append(kn)
    if parsed.scheme in ("http", "https", "ws", "wss"):
        rota = bruto[:200]
    else:
        caminho = parsed.path or "/"
        if not caminho.startswith("/"):
            caminho = "/" + caminho
        rota = f"{caminho}?{parsed.query}" if parsed.query else caminho
        rota = rota[:200]
    return rota, tuple(params[:16])


@dataclass(frozen=True)
class EndpointJSExtraido:
    """Endpoint/rota de API extraído estaticamente de JavaScript já coletado."""

    rota: str
    metodo_inferido: str
    origem_pagina: str
    contexto: str
    parametros_query: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rota": self.rota,
            "metodo_inferido": self.metodo_inferido,
            "origem_pagina": self.origem_pagina,
            "contexto": self.contexto,
            "parametros_query": list(self.parametros_query),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "EndpointJSExtraido":
        return cls(
            rota=str(raw.get("rota", "")),
            metodo_inferido=str(raw.get("metodo_inferido", "GET")).upper(),
            origem_pagina=str(raw.get("origem_pagina", "/")),
            contexto=str(raw.get("contexto", "literal")),
            parametros_query=tuple(str(x) for x in raw.get("parametros_query", ())),
        )


@dataclass(frozen=True)
class ParametroEntradaWeb:
    """Parâmetro de entrada descoberto em formulário, link, redirect ou chamada JS."""

    nome: str
    origem: str
    tipo_campo: str
    rota_destino: str
    sensivel: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nome": self.nome,
            "origem": self.origem,
            "tipo_campo": self.tipo_campo,
            "rota_destino": self.rota_destino,
            "sensivel": bool(self.sensivel),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ParametroEntradaWeb":
        return cls(
            nome=str(raw.get("nome", "")),
            origem=str(raw.get("origem", "form_input")),
            tipo_campo=str(raw.get("tipo_campo", "text")),
            rota_destino=str(raw.get("rota_destino", "/")),
            sensivel=bool(raw.get("sensivel", False)),
        )


@dataclass(frozen=True)
class ComentarioDevWeb:
    """Comentário relevante extraído de HTML, JS ou CSS."""

    origem_pagina: str
    linguagem: str
    categoria: str
    trecho: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "origem_pagina": self.origem_pagina,
            "linguagem": self.linguagem,
            "categoria": self.categoria,
            "trecho": self.trecho,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ComentarioDevWeb":
        return cls(
            origem_pagina=str(raw.get("origem_pagina", "/")),
            linguagem=str(raw.get("linguagem", "html")),
            categoria=str(raw.get("categoria", "desenvolvimento")),
            trecho=str(raw.get("trecho", "")),
        )


@dataclass(frozen=True)
class SegredoExpostoRedigido:
    """Indício de chave/token exposto no lado cliente, armazenado estritamente redigido."""

    tipo: str
    origem_pagina: str
    chave_contexto: str
    valor_redigido: str
    tamanho: int
    sha256_prefix: str
    severidade: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tipo": self.tipo,
            "origem_pagina": self.origem_pagina,
            "chave_contexto": self.chave_contexto,
            "valor_redigido": self.valor_redigido,
            "tamanho": int(self.tamanho),
            "sha256_prefix": self.sha256_prefix,
            "severidade": self.severidade,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "SegredoExpostoRedigido":
        return cls(
            tipo=str(raw.get("tipo", "TOKEN")),
            origem_pagina=str(raw.get("origem_pagina", "/")),
            chave_contexto=str(raw.get("chave_contexto", "")),
            valor_redigido=str(raw.get("valor_redigido", "***")),
            tamanho=int(raw.get("tamanho", 0)),
            sha256_prefix=str(raw.get("sha256_prefix", "")),
            severidade=str(raw.get("severidade", "ALTA")),
        )


def _decodificar_segmento_jwt_b64url(seg: str) -> Optional[Dict[str, Any]]:
    """Decodifica com segurança um segmento base64url de JWT (header ou payload) em dict JSON."""
    bruto = str(seg or "").strip()
    if not bruto or len(bruto) > 8192:
        return None
    pad = "=" * ((4 - (len(bruto) % 4)) % 4)
    try:
        dec = base64.urlsafe_b64decode((bruto + pad).encode("ascii"))
        obj = json.loads(dec.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None


def inspecionar_jwt_passivo(token_raw: str, origem_pagina: str = "/") -> Optional[Dict[str, Any]]:
    """
    Inspeciona passivamente header e payload de um JWT (base64url) sinalizando algoritmo
    fraco (`none`, `HS256`/`HS384`/`HS512`), ausência de `exp` e nomes de claims expostas,
    mantendo estritamente a redação OPSEC da Regra 4 (nunca armazena token cru nem valores).
    """
    tok = str(token_raw or "").strip()
    partes = tok.split(".")
    if len(partes) != 3:
        return None
    hdr = _decodificar_segmento_jwt_b64url(partes[0])
    pay = _decodificar_segmento_jwt_b64url(partes[1])
    if hdr is None or pay is None:
        return None
    alg = str(hdr.get("alg", "") or "").strip()
    typ = str(hdr.get("typ", "JWT") or "JWT").strip()
    alg_low = alg.lower()
    assinatura_vazia = len(partes[2].strip()) == 0
    alg_critico = (alg_low == "none") or assinatura_vazia
    alg_fraco = alg_critico or (alg_low in ("hs256", "hs384", "hs512", ""))
    sem_exp = "exp" not in pay

    claims_nomes: List[str] = []
    for k in sorted(pay.keys()):
        ks = str(k).strip()
        if ks.lower() in _JWT_CLAIMS_INTERESSE:
            claims_nomes.append(ks)
            if ks.lower() == "data" and isinstance(pay.get(k), dict):
                for sub_k in sorted(pay[k].keys()):
                    sub_ks = str(sub_k).strip()
                    if sub_ks.lower() in _JWT_CLAIMS_INTERESSE:
                        claims_nomes.append(f"data.{sub_ks}")
    red, tam, sha_pref = _redigir_valor(tok)
    severidade = "CRITICA" if alg_critico else ("ALTA" if alg_fraco or sem_exp else "MEDIA")
    return {
        "origem_pagina": str(origem_pagina or "/"),
        "alg": alg or "ausente",
        "typ": typ,
        "alg_critico": bool(alg_critico),
        "alg_fraco": bool(alg_fraco),
        "assinatura_vazia": bool(assinatura_vazia),
        "sem_exp": bool(sem_exp),
        "claims_expostas": claims_nomes[:16],
        "severidade": severidade,
        "valor_redigido": red,
        "tamanho": tam,
        "sha256_prefix": sha_pref,
    }


@dataclass(frozen=True)
class RelatorioFluxoWebProfundo:
    """Relatório consolidado da Camada de Análise Profunda Web (0 requisições extras)."""

    paginas_analisadas: int
    endpoints_js: Tuple[EndpointJSExtraido, ...] = ()
    parametros_entrada: Tuple[ParametroEntradaWeb, ...] = ()
    formularios_detalhados: Tuple[Dict[str, Any], ...] = ()
    comentarios_dev: Tuple[ComentarioDevWeb, ...] = ()
    referencias_css: Tuple[str, ...] = ()
    segredos_redigidos: Tuple[SegredoExpostoRedigido, ...] = ()
    referencias_loopback_ou_internas: Tuple[str, ...] = ()
    achados_profundos: Tuple[str, ...] = ()
    rotas_spa: Tuple[str, ...] = ()
    jwts_inspecionados: Tuple[Dict[str, Any], ...] = ()
    headers_informativos: Tuple[Dict[str, str], ...] = ()
    bundles_js_analisados: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "paginas_analisadas": int(self.paginas_analisadas),
            "endpoints_js": [e.to_dict() for e in self.endpoints_js],
            "parametros_entrada": [p.to_dict() for p in self.parametros_entrada],
            "formularios_detalhados": [dict(f) for f in self.formularios_detalhados],
            "comentarios_dev": [c.to_dict() for c in self.comentarios_dev],
            "referencias_css": list(self.referencias_css),
            "segredos_redigidos": [s.to_dict() for s in self.segredos_redigidos],
            "referencias_loopback_ou_internas": list(self.referencias_loopback_ou_internas),
            "achados_profundos": list(self.achados_profundos),
            "rotas_spa": list(self.rotas_spa),
            "jwts_inspecionados": [dict(j) for j in self.jwts_inspecionados],
            "headers_informativos": [dict(h) for h in self.headers_informativos],
            "bundles_js_analisados": list(self.bundles_js_analisados),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "RelatorioFluxoWebProfundo":
        return cls(
            paginas_analisadas=int(raw.get("paginas_analisadas", 0)),
            endpoints_js=tuple(
                e if isinstance(e, EndpointJSExtraido) else EndpointJSExtraido.from_dict(e)
                for e in raw.get("endpoints_js", ())
                if isinstance(e, (EndpointJSExtraido, Mapping))
            ),
            parametros_entrada=tuple(
                p if isinstance(p, ParametroEntradaWeb) else ParametroEntradaWeb.from_dict(p)
                for p in raw.get("parametros_entrada", ())
                if isinstance(p, (ParametroEntradaWeb, Mapping))
            ),
            formularios_detalhados=tuple(
                dict(f) for f in raw.get("formularios_detalhados", ()) if isinstance(f, Mapping)
            ),
            comentarios_dev=tuple(
                c if isinstance(c, ComentarioDevWeb) else ComentarioDevWeb.from_dict(c)
                for c in raw.get("comentarios_dev", ())
                if isinstance(c, (ComentarioDevWeb, Mapping))
            ),
            referencias_css=tuple(str(x) for x in raw.get("referencias_css", ())),
            segredos_redigidos=tuple(
                s if isinstance(s, SegredoExpostoRedigido) else SegredoExpostoRedigido.from_dict(s)
                for s in raw.get("segredos_redigidos", ())
                if isinstance(s, (SegredoExpostoRedigido, Mapping))
            ),
            referencias_loopback_ou_internas=tuple(
                str(x) for x in raw.get("referencias_loopback_ou_internas", ())
            ),
            achados_profundos=tuple(str(x) for x in raw.get("achados_profundos", ())),
            rotas_spa=tuple(str(x) for x in raw.get("rotas_spa", ())),
            jwts_inspecionados=tuple(
                dict(j) for j in raw.get("jwts_inspecionados", ()) if isinstance(j, Mapping)
            ),
            headers_informativos=tuple(
                {str(k): str(v) for k, v in h.items()}
                for h in raw.get("headers_informativos", ())
                if isinstance(h, Mapping)
            ),
            bundles_js_analisados=tuple(str(x) for x in raw.get("bundles_js_analisados", ())),
        )


class _ParserHTMLProfundo(html.parser.HTMLParser):
    """Parser HTML passivo que captura scripts inline, estilos, forms detalhados, links e comentários."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts_inline: List[str] = []
        self.styles_inline: List[str] = []
        self.style_attrs: List[str] = []
        self.stylesheets_href: List[str] = []
        self.links: List[str] = []
        self.comentarios: List[str] = []
        self.formularios: List[Dict[str, Any]] = []
        self._em_script = False
        self._em_style = False
        self._buf_script: List[str] = []
        self._buf_style: List[str] = []
        self._form_atual: Optional[Dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = {str(k).lower(): ("" if v is None else str(v)) for k, v in attrs}

        style_inline = attr_map.get("style", "").strip()
        if style_inline:
            self.style_attrs.append(style_inline)

        if tag_l == "script":
            src = attr_map.get("src", "").strip()
            if not src:
                self._em_script = True
                self._buf_script = []
        elif tag_l == "style":
            self._em_style = True
            self._buf_style = []
        elif tag_l == "link":
            rel = attr_map.get("rel", "").strip().lower()
            href = attr_map.get("href", "").strip()
            if href and "stylesheet" in rel:
                self.stylesheets_href.append(href)
        elif tag_l == "a":
            href = attr_map.get("href", "").strip()
            if href:
                self.links.append(href)
        elif tag_l == "form":
            if self._form_atual is not None:
                self.formularios.append(self._form_atual)
            self._form_atual = {
                "action": attr_map.get("action", "").strip(),
                "metodo": (attr_map.get("method", "GET").strip() or "GET").upper(),
                "tem_upload": "multipart/form-data" in attr_map.get("enctype", "").lower(),
                "tem_password": False,
                "tem_hidden": False,
                "campos": [],
            }
        elif tag_l in ("input", "textarea", "select"):
            tipo = (
                attr_map.get("type", "text").strip().lower()
                if tag_l == "input"
                else tag_l
            )
            nome = attr_map.get("name", "").strip() or attr_map.get("id", "").strip()
            placeholder = attr_map.get("placeholder", "").strip()[:60]
            val_presente = bool(attr_map.get("value", "").strip())
            campo_info = {
                "nome": nome[:64],
                "tipo": tipo[:24],
                "placeholder": placeholder,
                "value_presente": val_presente,
            }
            if self._form_atual is not None:
                if tipo == "password":
                    self._form_atual["tem_password"] = True
                elif tipo == "hidden":
                    self._form_atual["tem_hidden"] = True
                elif tipo == "file":
                    self._form_atual["tem_upload"] = True
                if len(self._form_atual["campos"]) < 24:
                    self._form_atual["campos"].append(campo_info)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "script" and self._em_script:
            corpo = "".join(self._buf_script).strip()
            if corpo:
                self.scripts_inline.append(corpo)
            self._em_script = False
            self._buf_script = []
        elif tag_l == "style" and self._em_style:
            corpo = "".join(self._buf_style).strip()
            if corpo:
                self.styles_inline.append(corpo)
            self._em_style = False
            self._buf_style = []
        elif tag_l == "form" and self._form_atual is not None:
            self.formularios.append(self._form_atual)
            self._form_atual = None

    def handle_data(self, data: str) -> None:
        if self._em_script:
            self._buf_script.append(data)
        elif self._em_style:
            self._buf_style.append(data)

    def handle_comment(self, data: str) -> None:
        txt = " ".join(data.split()).strip()
        if txt:
            self.comentarios.append(txt[:280])

    def close(self) -> None:
        super().close()
        if self._em_script and self._buf_script:
            corpo = "".join(self._buf_script).strip()
            if corpo:
                self.scripts_inline.append(corpo)
            self._em_script = False
            self._buf_script = []
        if self._em_style and self._buf_style:
            corpo = "".join(self._buf_style).strip()
            if corpo:
                self.styles_inline.append(corpo)
            self._em_style = False
            self._buf_style = []
        if self._form_atual is not None:
            self.formularios.append(self._form_atual)
            self._form_atual = None


class AnalisadorFluxoWebPassivo:
    """
    Motor incremental e 100% passivo de extração de fluxo web (HTML/CSS/JS).
    Alimentado durante a varredura web existente sem enviar um único pacote extra ao alvo.
    """

    def __init__(
        self,
        *,
        alvo_host: str = "",
        porta_alvo: Optional[int] = None,
    ) -> None:
        self._alvo_host_canon, self._alvo_eh_loopback = _normalizar_host_alvo_fluxo(alvo_host)
        self._porta_alvo: Optional[int] = (
            int(porta_alvo)
            if (porta_alvo is not None and not isinstance(porta_alvo, bool) and 1 <= int(porta_alvo) <= 65535)
            else None
        )
        self._paginas_analisadas: int = 0
        self._endpoints_js: List[EndpointJSExtraido] = []
        self._chaves_ep_js: Set[Tuple[str, str, str]] = set()
        self._rotas_js_explicitas: Set[Tuple[str, str]] = set()
        self._parametros: List[ParametroEntradaWeb] = []
        self._chaves_param: Set[Tuple[str, str, str, str]] = set()
        self._formularios: List[Dict[str, Any]] = []
        self._chaves_form: Set[Tuple[str, str, str]] = set()
        self._comentarios: List[ComentarioDevWeb] = []
        self._chaves_com: Set[Tuple[str, str, str]] = set()
        self._refs_css: List[str] = []
        self._segredos: List[SegredoExpostoRedigido] = []
        self._chaves_seg: Set[Tuple[str, str, str]] = set()
        self._refs_internas: List[str] = []
        self._rotas_spa: List[str] = []
        self._jwts_inspecionados: List[Dict[str, Any]] = []
        self._chaves_jwt: Set[Tuple[str, str]] = set()
        self._headers_info: List[Dict[str, str]] = []
        self._chaves_hdr_info: Set[Tuple[str, str]] = set()
        self._bundles_js_analisados: List[str] = []

    def _registrar_rota_spa(self, rota_raw: str) -> None:
        bruto = str(rota_raw or "").strip().strip("'\"`")
        if not bruto:
            return
        if "*" in bruto:
            return
        if bruto.startswith("/#/"):
            sub = bruto[3:].strip("/")
        elif bruto.startswith("#/"):
            sub = bruto[2:].strip("/")
        else:
            sub = bruto.strip("/")
        if not sub or len(sub) < 2 or len(sub) > 72:
            return
        sub_low = sub.lower()
        if sub_low in _SPA_RUIDO_EXATO or any(sub_low.endswith(ext) for ext in _EXTENSOES_ESTATICAS_IGNORAR):
            return
        if any(ch in sub for ch in (" ", "\t", "\r", "\n", ",", ";", "{", "}", "(", ")", "<", ">", "\\", "$", "*", "?", "=")):
            return
        if "//" in sub or ".." in sub:
            return
        if sub_low.startswith(("assets/", "node_modules/", "http:", "https:", "mailto:", "api/", "rest/", "b2b/", "ftp/", "engine.io", "socket.io")):
            return
        if not re.search(r"[a-zA-Z]{2,}", sub):
            return
        rota_norm = f"/#/{sub}"
        if rota_norm not in self._rotas_spa and len(self._rotas_spa) < _MAX_ROTAS_SPA:
            self._rotas_spa.append(rota_norm)

    def _registrar_header_informativo(self, nome: str, valor: str, origem: str) -> None:
        nm = str(nome or "").strip()
        vl = str(valor or "").strip()[:180]
        if not nm or not vl:
            return
        chave = (nm.lower(), vl.lower())
        if chave not in self._chaves_hdr_info and len(self._headers_info) < _MAX_HEADERS_INFO:
            self._chaves_hdr_info.add(chave)
            self._headers_info.append({"header": nm, "valor": vl, "origem": origem})
        # Se o valor do header contiver rota SPA (`/#/jobs`) ou API (`/rest/...`, `/api/...`), indexa também
        for m_spa in _RE_SPA_HASH_ROTA.finditer(vl):
            self._registrar_rota_spa(m_spa.group(1))
        if vl.startswith("/") and not vl.startswith("/#/") and len(vl) <= 100 and " " not in vl:
            if any(vl.lower().startswith(p) for p in ("/api", "/rest", "/admin", "/graphql", "/ftp", "/metrics", "/swagger", "/openapi")):
                self._registrar_endpoint_js(vl, "GET", origem, f"header:{nm}")

    def _eh_ref_interna_proprio_alvo(self, match_str: str) -> bool:
        """
        Retorna True quando a referência interna/loopback capturada corresponde ao próprio
        servidor alvo (ex.: IP próprio no `<address>` do Apache ou URL absoluta do mesmo host),
        evitando falso positivo em `[WEB-REF-INTERNA]`. Mantém detecção para IPs RFC1918
        distintos, portas internas diferentes e loopback quando o alvo não for loopback.
        """
        if not self._alvo_host_canon:
            return False
        ref_host, ref_port = _separar_host_porta_ref_interna(match_str)
        if not ref_host:
            return False
        eh_mesmo_host = (ref_host == self._alvo_host_canon) or (
            self._alvo_eh_loopback and ref_host in _LOOPBACK_HOSTS
        )
        if not eh_mesmo_host:
            return False
        if self._porta_alvo is None:
            return (not self._alvo_eh_loopback) or (ref_port is None)
        return (ref_port is None) or (ref_port == self._porta_alvo)

    def _url_pertence_ao_alvo(self, url_raw: str) -> bool:
        """
        Retorna True somente se a URL for relativa ou pertencer ao mesmo host/origin do alvo,
        impedindo que links para domínios externos (ex.: `manpages.debian.org`) contaminem
        `[WEB-PARAM-SENSIVEL]`.
        """
        bruto = str(url_raw or "").strip()
        if not bruto:
            return False
        parsed = urllib.parse.urlparse(bruto)
        scheme = str(parsed.scheme or "").strip().lower()
        if scheme and scheme not in ("http", "https", "ws", "wss"):
            return False
        if not parsed.netloc:
            return True
        link_host = str(parsed.hostname or "").strip().lower().rstrip(".")
        if not link_host or not self._alvo_host_canon:
            return False
        mesmo_host = (link_host == self._alvo_host_canon) or (
            self._alvo_eh_loopback and link_host in _LOOPBACK_HOSTS
        )
        if not mesmo_host:
            return False
        try:
            link_port = parsed.port
        except ValueError:
            return False
        if self._porta_alvo is not None and link_port is not None and int(link_port) != int(self._porta_alvo):
            return False
        return True

    def _registrar_ref_interna(self, texto: str, origem: str) -> None:
        for m in _RE_REF_INTERNA.finditer(texto):
            tok = m.group(0)
            if self._eh_ref_interna_proprio_alvo(tok):
                continue
            ref = f"{origem}: {tok}"
            if ref not in self._refs_internas and len(self._refs_internas) < _MAX_REFS_INTERNAS:
                self._refs_internas.append(ref)

    def _registrar_parametro(
        self,
        nome: str,
        origem: str,
        tipo_campo: str,
        rota_destino: str,
    ) -> None:
        nm = str(nome or "").strip()[:64]
        if not nm:
            return
        rota_base = str(rota_destino or "/").split("?", 1)[0][:140] or "/"
        chave = (nm.lower(), origem, tipo_campo.lower(), rota_base)
        if chave in self._chaves_param or len(self._parametros) >= _MAX_PARAMETROS:
            return
        self._chaves_param.add(chave)
        self._parametros.append(
            ParametroEntradaWeb(
                nome=nm,
                origem=origem,
                tipo_campo=tipo_campo.lower(),
                rota_destino=rota_base,
                sensivel=_eh_parametro_sensivel(nm, tipo_campo),
            )
        )

    def _registrar_endpoint_js(
        self,
        raw_url: str,
        metodo: str,
        origem_pagina: str,
        contexto: str,
    ) -> None:
        rota, params_q = _normalizar_url_js_e_query(raw_url)
        if not rota or rota == "/":
            return
        met_u = str(metodo or "GET").strip().upper()
        chave_rota = (rota, origem_pagina)
        if contexto in ("literal", "js_bundle_api") and chave_rota in self._rotas_js_explicitas:
            return
        chave = (rota, met_u, origem_pagina)
        if chave not in self._chaves_ep_js and len(self._endpoints_js) < _MAX_ENDPOINTS_JS:
            self._chaves_ep_js.add(chave)
            if contexto not in ("literal", "js_bundle_api"):
                self._rotas_js_explicitas.add(chave_rota)
            self._endpoints_js.append(
                EndpointJSExtraido(
                    rota=rota,
                    metodo_inferido=met_u,
                    origem_pagina=origem_pagina,
                    contexto=contexto,
                    parametros_query=params_q,
                )
            )
        if self._url_pertence_ao_alvo(raw_url):
            for qp in params_q:
                self._registrar_parametro(qp, "query_js", "query", rota)

    def _registrar_comentario(self, trecho_raw: str, origem_pagina: str, linguagem: str) -> None:
        cat = _classificar_comentario(trecho_raw)
        if cat is None:
            return
        trecho_limpo = _sanitizar_trecho_sem_segredos(trecho_raw, limite=180)
        chave = (origem_pagina, linguagem, trecho_limpo[:80].lower())
        if chave in self._chaves_com or len(self._comentarios) >= _MAX_COMENTARIOS:
            return
        self._chaves_com.add(chave)
        self._comentarios.append(
            ComentarioDevWeb(
                origem_pagina=origem_pagina,
                linguagem=linguagem,
                categoria=cat,
                trecho=trecho_limpo,
            )
        )

    def _registrar_segredo(
        self,
        *,
        tipo: str,
        origem_pagina: str,
        chave_contexto: str,
        valor_bruto: str,
        severidade: str,
    ) -> None:
        if tipo != "PRIVATE_KEY" and _eh_placeholder_segredo(valor_bruto):
            return
        red, tam, sha_pref = _redigir_valor(valor_bruto)
        chave = (tipo, origem_pagina, sha_pref)
        if chave in self._chaves_seg or len(self._segredos) >= _MAX_SEGREDOS:
            return
        self._chaves_seg.add(chave)
        self._segredos.append(
            SegredoExpostoRedigido(
                tipo=tipo,
                origem_pagina=origem_pagina,
                chave_contexto=str(chave_contexto or tipo)[:64],
                valor_redigido=red,
                tamanho=tam,
                sha256_prefix=sha_pref,
                severidade=severidade,
            )
        )

    def _varrer_segredos_texto(self, texto: str, origem_pagina: str) -> None:
        if not texto:
            return
        for m in _RE_JWT.finditer(texto):
            tok_jwt = m.group(1)
            info_jwt = inspecionar_jwt_passivo(tok_jwt, origem_pagina=origem_pagina)
            if info_jwt is None:
                continue
            self._registrar_segredo(
                tipo="JWT",
                origem_pagina=origem_pagina,
                chave_contexto=f"jwt:{info_jwt.get('alg', '?')}",
                valor_bruto=tok_jwt,
                severidade=str(info_jwt.get("severidade", "ALTA")),
            )
            chave_j = (origem_pagina, str(info_jwt.get("sha256_prefix", "")))
            if chave_j not in self._chaves_jwt and len(self._jwts_inspecionados) < _MAX_JWTS:
                self._chaves_jwt.add(chave_j)
                self._jwts_inspecionados.append(info_jwt)
        for m in _RE_AWS_KEY.finditer(texto):
            self._registrar_segredo(
                tipo="AWS_ACCESS_KEY",
                origem_pagina=origem_pagina,
                chave_contexto="aws_akia",
                valor_bruto=m.group(1),
                severidade="CRITICA",
            )
        for m in _RE_GITHUB_TOK.finditer(texto):
            self._registrar_segredo(
                tipo="GITHUB_TOKEN",
                origem_pagina=origem_pagina,
                chave_contexto="github_pat",
                valor_bruto=m.group(1),
                severidade="CRITICA",
            )
        for m in _RE_PRIVATE_KEY.finditer(texto):
            self._registrar_segredo(
                tipo="PRIVATE_KEY",
                origem_pagina=origem_pagina,
                chave_contexto="pem_private_key",
                valor_bruto=m.group(1),
                severidade="CRITICA",
            )
        for m in _RE_BEARER.finditer(texto):
            self._registrar_segredo(
                tipo="BEARER_TOKEN",
                origem_pagina=origem_pagina,
                chave_contexto="bearer",
                valor_bruto=m.group(1),
                severidade="ALTA",
            )
        for m in _RE_ATRIB_SEGREDO.finditer(texto):
            self._registrar_segredo(
                tipo="TOKEN_ATRIBUIDO",
                origem_pagina=origem_pagina,
                chave_contexto=m.group("chave"),
                valor_bruto=m.group("val"),
                severidade="ALTA",
            )

    def _analisar_js(self, codigo: str, origem_pagina: str) -> None:
        if not codigo:
            return
        # Em bundles JS minificados grandes (>260 KiB), limita lexer de comentários aos primeiros 256 KiB
        # mantendo varredura completa por regex C-engine para endpoints, rotas SPA e segredos.
        amostra_com = codigo[:262_144] if len(codigo) > 262_144 else codigo
        for com in _extrair_comentarios_js(amostra_com):
            self._registrar_comentario(com, origem_pagina, "js")
            self._registrar_ref_interna(com, origem_pagina)

        for m in _RE_SOURCEMAP.finditer(codigo):
            ref = f"sourcemap:{m.group(1)[:140]}"
            if ref not in self._refs_css and len(self._refs_css) < _MAX_REFS_CSS:
                self._refs_css.append(ref)

        for m in _RE_JS_FETCH.finditer(codigo):
            opts = m.group("opts") or ""
            m_met = _RE_OPT_METHOD.search(opts)
            met = m_met.group(1).upper() if m_met else "GET"
            self._registrar_endpoint_js(m.group("url"), met, origem_pagina, "fetch")

        for m in _RE_JS_FETCH_EXPR.finditer(codigo):
            rota_fx = _extrair_rota_de_arg_http(m.group("arg1") or "")
            if rota_fx:
                opts = m.group("opts") or ""
                m_met = _RE_OPT_METHOD.search(opts)
                met = m_met.group(1).upper() if m_met else "GET"
                self._registrar_endpoint_js(rota_fx, met, origem_pagina, "fetch")

        for m in _RE_JS_AXIOS_METODO.finditer(codigo):
            self._registrar_endpoint_js(m.group("url"), m.group("method").upper(), origem_pagina, "axios")

        for m in _RE_JS_AXIOS_OBJ.finditer(codigo):
            opts = m.group("opts") or ""
            m_url = _RE_OPT_URL.search(opts)
            if m_url:
                m_met = _RE_OPT_METHOD.search(opts)
                met = m_met.group(1).upper() if m_met else "GET"
                self._registrar_endpoint_js(m_url.group("url"), met, origem_pagina, "axios")

        for m in _RE_JS_XHR_OPEN.finditer(codigo):
            self._registrar_endpoint_js(m.group("url"), m.group("method").upper(), origem_pagina, "xhr")

        for m in _RE_JS_JQUERY_SHORT.finditer(codigo):
            met = "POST" if m.group("method").lower() == "post" else "GET"
            self._registrar_endpoint_js(m.group("url"), met, origem_pagina, "jquery")

        for m in _RE_JS_JQUERY_AJAX.finditer(codigo):
            opts = m.group("opts") or ""
            m_url = _RE_OPT_URL.search(opts)
            if m_url:
                m_met = _RE_OPT_METHOD.search(opts)
                met = m_met.group(1).upper() if m_met else "GET"
                self._registrar_endpoint_js(m_url.group("url"), met, origem_pagina, "jquery_ajax")

        for m in _RE_JS_HTTP_METHOD_CALL.finditer(codigo):
            rota_hc = _extrair_rota_de_arg_http(m.group("arg1") or "")
            if rota_hc:
                self._registrar_endpoint_js(rota_hc, m.group("method").upper(), origem_pagina, "http_client")

        for m in _RE_JS_WEBSOCKET.finditer(codigo):
            self._registrar_endpoint_js(m.group("url"), "WS", origem_pagina, "websocket")

        for m in _RE_JS_ROTA_LITERAL.finditer(codigo):
            url_l = m.group("url")
            if not any(url_l.split("?", 1)[0].lower().endswith(ext) for ext in _EXTENSOES_ESTATICAS_IGNORAR):
                self._registrar_endpoint_js(url_l, "GET", origem_pagina, "literal")

        for m in _RE_JS_ROTA_RELATIVA_API.finditer(codigo):
            url_r = "/" + m.group("url").lstrip("/")
            if not any(url_r.split("?", 1)[0].lower().endswith(ext) for ext in _EXTENSOES_ESTATICAS_IGNORAR):
                self._registrar_endpoint_js(url_r, "GET", origem_pagina, "js_bundle_api")

        for m in _RE_SPA_HASH_ROTA.finditer(codigo):
            self._registrar_rota_spa(m.group(1))

        for m in _RE_SPA_ROUTER_PATH.finditer(codigo):
            self._registrar_rota_spa(m.group(1))

        self._registrar_ref_interna(codigo, origem_pagina)
        self._varrer_segredos_texto(codigo, origem_pagina)

    def _analisar_css(self, codigo: str, origem_pagina: str) -> None:
        if not codigo:
            return
        for m in _RE_CSS_COMMENT.finditer(codigo):
            trecho = " ".join(m.group(1).split()).strip()
            if trecho:
                self._registrar_comentario(trecho, origem_pagina, "css")
                self._registrar_ref_interna(trecho, origem_pagina)
        for m in _RE_CSS_URL.finditer(codigo):
            alvo_u = m.group(1).strip()
            if alvo_u and not alvo_u.lower().startswith("data:"):
                ref = f"css_url:{alvo_u[:140]}"
                if ref not in self._refs_css and len(self._refs_css) < _MAX_REFS_CSS:
                    self._refs_css.append(ref)
        for m in _RE_CSS_IMPORT.finditer(codigo):
            ref = f"css_import:{m.group(1).strip()[:140]}"
            if ref not in self._refs_css and len(self._refs_css) < _MAX_REFS_CSS:
                self._refs_css.append(ref)
        for m in _RE_SOURCEMAP.finditer(codigo):
            ref = f"sourcemap:{m.group(1).strip()[:140]}"
            if ref not in self._refs_css and len(self._refs_css) < _MAX_REFS_CSS:
                self._refs_css.append(ref)

    def alimentar_resposta(
        self,
        *,
        caminho: str,
        status_http: int,
        content_type: str = "",
        headers: Sequence[Tuple[str, str]] = (),
        corpo_texto: str = "",
    ) -> None:
        """Consome em RAM uma resposta já baixada pelo crawler (zero requisições extras)."""
        status_int = int(status_http or 0)
        if status_int <= 0 or status_int in (404, 410):
            return
        self._paginas_analisadas += 1
        origem = str(caminho or "/").strip() or "/"
        ct_low = str(content_type or "").lower()
        caminho_sem_q = origem.split("?", 1)[0].lower()

        # Query params presentes na própria URL visitada
        parsed_orig = urllib.parse.urlparse(origem)
        if parsed_orig.query:
            for k, _ in urllib.parse.parse_qsl(parsed_orig.query, keep_blank_values=True):
                self._registrar_parametro(k, "url_atual", "query", origem)

        # Query params em cabeçalho Location, tokens, JWTs e headers informativos customizados
        for hk, hv in headers:
            hkl = str(hk or "").strip().lower()
            hvs = str(hv or "").strip()
            if hkl == "location" and "?" in hvs and self._url_pertence_ao_alvo(hvs):
                p_loc = urllib.parse.urlparse(hvs)
                for k, _ in urllib.parse.parse_qsl(p_loc.query, keep_blank_values=True):
                    self._registrar_parametro(k, "query_redirect", "query", hvs)
            if hkl in ("authorization", "x-api-key", "x-auth-token", "x-access-token") and hvs:
                self._registrar_segredo(
                    tipo="HEADER_TOKEN",
                    origem_pagina=origem,
                    chave_contexto=hk,
                    valor_bruto=hvs.replace("Bearer ", "").strip(),
                    severidade="ALTA",
                )
            if hvs and "eyj" in hvs.lower():
                self._varrer_segredos_texto(hvs, f"{origem}#header:{hk}")
            if hkl in _HEADERS_CUSTOM_INFORMATIVOS and hvs:
                self._registrar_header_informativo(hk, hvs, origem)

        if not corpo_texto:
            return

        eh_html = ("html" in ct_low) or ("<html" in corpo_texto[:400].lower()) or ("<form" in corpo_texto[:600].lower())
        eh_js = ("javascript" in ct_low) or ("ecmascript" in ct_low) or caminho_sem_q.endswith(".js")
        eh_css = ("text/css" in ct_low) or caminho_sem_q.endswith(".css")

        if eh_html:
            parser = _ParserHTMLProfundo()
            try:
                parser.feed(corpo_texto)
                parser.close()
            except Exception as exc:
                logger.debug("[FLUXO-WEB] Falha não-fatal no parser HTML em %s: %s", origem, exc)

            for com in parser.comentarios:
                self._registrar_comentario(com, origem, "html")
                self._registrar_ref_interna(com, origem)
                self._varrer_segredos_texto(com, origem)

            for href in parser.links:
                if "?" in href and self._url_pertence_ao_alvo(href):
                    p_lnk = urllib.parse.urlparse(href)
                    for k, _ in urllib.parse.parse_qsl(p_lnk.query, keep_blank_values=True):
                        self._registrar_parametro(k, "query_link", "query", href)

            for ss_href in parser.stylesheets_href:
                ref_ss = f"stylesheet:{ss_href[:140]}"
                if ref_ss not in self._refs_css and len(self._refs_css) < _MAX_REFS_CSS:
                    self._refs_css.append(ref_ss)

            for frm in parser.formularios:
                act = str(frm.get("action") or origem).strip() or origem
                met = str(frm.get("metodo") or "GET").upper()
                chave_f = (origem, act, met)
                if chave_f not in self._chaves_form and len(self._formularios) < _MAX_FORMULARIOS:
                    self._chaves_form.add(chave_f)
                    self._formularios.append(
                        {
                            "origem_pagina": origem,
                            "action": act[:180],
                            "metodo": met,
                            "tem_password": bool(frm.get("tem_password")),
                            "tem_hidden": bool(frm.get("tem_hidden")),
                            "tem_upload": bool(frm.get("tem_upload")),
                            "campos": list(frm.get("campos") or ()),
                        }
                    )
                act_mesmo_alvo = self._url_pertence_ao_alvo(act)
                if "?" in act and act_mesmo_alvo:
                    p_act = urllib.parse.urlparse(act)
                    for k, _ in urllib.parse.parse_qsl(p_act.query, keep_blank_values=True):
                        self._registrar_parametro(k, "query_link", "query", act)
                if act_mesmo_alvo:
                    for cmp_f in frm.get("campos") or ():
                        if isinstance(cmp_f, Mapping):
                            self._registrar_parametro(
                                str(cmp_f.get("nome", "")),
                                "form_input",
                                str(cmp_f.get("tipo", "text")),
                                act,
                            )

            for sc_inline in parser.scripts_inline:
                self._analisar_js(sc_inline, origem)

            for st_inline in parser.styles_inline:
                self._analisar_css(st_inline, origem)
            for st_attr in parser.style_attrs:
                self._analisar_css(st_attr, origem)

            self._registrar_ref_interna(corpo_texto, origem)
            self._varrer_segredos_texto(corpo_texto, origem)

        elif eh_js:
            if origem not in self._bundles_js_analisados and len(self._bundles_js_analisados) < 40:
                self._bundles_js_analisados.append(origem)
            self._analisar_js(corpo_texto, origem)

        elif eh_css:
            self._analisar_css(corpo_texto, origem)
            self._registrar_ref_interna(corpo_texto, origem)

        else:
            # JSON, texto ou XML: extrai rotas de API literais, rotas SPA, refs internas e tokens redigidos
            if "json" in ct_low:
                for m in _RE_JS_ROTA_LITERAL.finditer(corpo_texto):
                    self._registrar_endpoint_js(m.group("url"), "GET", origem, "json_literal")
                for m in _RE_JS_ROTA_RELATIVA_API.finditer(corpo_texto):
                    self._registrar_endpoint_js("/" + m.group("url").lstrip("/"), "GET", origem, "json_literal")
                for m in _RE_SPA_HASH_ROTA.finditer(corpo_texto):
                    self._registrar_rota_spa(m.group(1))
            self._registrar_ref_interna(corpo_texto, origem)
            self._varrer_segredos_texto(corpo_texto, origem)

    def consolidar(self) -> RelatorioFluxoWebProfundo:
        """Consolida o relatório imutável e sintetiza achados de alto sinal (sem segredos crus)."""
        achados: List[str] = []

        for ep in self._endpoints_js[:12]:
            q_txt = f" params={list(ep.parametros_query)}" if ep.parametros_query else ""
            msg = (
                f"[WEB-JS-ENDPOINT-OCULTO] {ep.metodo_inferido} {ep.rota} "
                f"(via {ep.contexto} em {ep.origem_pagina}{q_txt})"
            )
            if msg not in achados and len(achados) < _MAX_ACHADOS:
                achados.append(msg)

        for jw in self._jwts_inspecionados[:6]:
            claims_txt = ",".join(jw.get("claims_expostas") or ()) or "-"
            flags_j: List[str] = []
            if jw.get("alg_critico"):
                flags_j.append("alg=NONE/sem_assinatura")
            elif jw.get("alg_fraco"):
                flags_j.append(f"alg_fraco={jw.get('alg')}")
            if jw.get("sem_exp"):
                flags_j.append("sem_exp")
            flags_str = f" [{' '.join(flags_j)}]" if flags_j else ""
            msg = (
                f"[WEB-JWT-PASSIVO] Token JWT em {jw.get('origem_pagina', '/')} "
                f"(alg={jw.get('alg', '?')}, claims=[{claims_txt}]{flags_str}; "
                f"redigido={jw.get('valor_redigido', '***')}, sha256={jw.get('sha256_prefix', '')})"
            )
            if msg not in achados and len(achados) < _MAX_ACHADOS:
                achados.append(msg)

        for seg in self._segredos[:10]:
            msg = (
                f"[WEB-TOKEN-EXPOSTO] {seg.tipo} ({seg.chave_contexto}) em {seg.origem_pagina}: "
                f"{seg.valor_redigido} (len={seg.tamanho}, sha256={seg.sha256_prefix})"
            )
            if msg not in achados and len(achados) < _MAX_ACHADOS:
                achados.append(msg)

        if self._rotas_spa:
            amostra_spa = ", ".join(self._rotas_spa[:8])
            msg = f"[WEB-SPA-ROTA] {len(self._rotas_spa)} rota(s) SPA extraída(s): {amostra_spa}"
            if msg not in achados and len(achados) < _MAX_ACHADOS:
                achados.append(msg)

        for hi in self._headers_info[:6]:
            hdr_nm = hi.get("header", "")
            hdr_vl = hi.get("valor", "")
            if hdr_nm.lower() in ("x-recruiting", "x-powered-by", "x-generator", "x-aspnet-version", "access-control-allow-origin"):
                msg = f"[WEB-HEADER-INFORMATIVO] {hdr_nm}: {hdr_vl} (em {hi.get('origem', '/')})"
                if msg not in achados and len(achados) < _MAX_ACHADOS:
                    achados.append(msg)

        params_sens = [p for p in self._parametros if p.sensivel]
        if params_sens:
            amostra = ", ".join(f"{p.nome}({p.tipo_campo}->{p.rota_destino})" for p in params_sens[:6])
            msg = f"[WEB-PARAM-SENSIVEL] {len(params_sens)} parâmetro(s) sensível(is): {amostra}"
            if len(achados) < _MAX_ACHADOS:
                achados.append(msg)

        if self._refs_internas:
            msg = f"[WEB-REF-INTERNA] {len(self._refs_internas)} referência(s) interna/loopback: {'; '.join(self._refs_internas[:3])}"
            if len(achados) < _MAX_ACHADOS:
                achados.append(msg)

        if self._comentarios:
            c0 = self._comentarios[0]
            msg = f"[WEB-COMENTARIO-DEV] {len(self._comentarios)} comentário(s) relevante(s) (ex.: [{c0.linguagem}/{c0.categoria}] {c0.trecho[:110]})"
            if len(achados) < _MAX_ACHADOS:
                achados.append(msg)

        return RelatorioFluxoWebProfundo(
            paginas_analisadas=self._paginas_analisadas,
            endpoints_js=tuple(self._endpoints_js),
            parametros_entrada=tuple(self._parametros),
            formularios_detalhados=tuple(self._formularios),
            comentarios_dev=tuple(self._comentarios),
            referencias_css=tuple(self._refs_css),
            segredos_redigidos=tuple(self._segredos),
            referencias_loopback_ou_internas=tuple(self._refs_internas),
            achados_profundos=tuple(achados),
            rotas_spa=tuple(self._rotas_spa),
            jwts_inspecionados=tuple(self._jwts_inspecionados),
            headers_informativos=tuple(self._headers_info),
            bundles_js_analisados=tuple(self._bundles_js_analisados),
        )


__all__ = [
    "AnalisadorFluxoWebPassivo",
    "ComentarioDevWeb",
    "EndpointJSExtraido",
    "ParametroEntradaWeb",
    "RelatorioFluxoWebProfundo",
    "SegredoExpostoRedigido",
    "inspecionar_jwt_passivo",
]
