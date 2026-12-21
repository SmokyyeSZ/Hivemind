"""
========================================================================================
HIVEMIND — REDATOR OPSEC CANÔNICO (PORTS & ADAPTERS — REGRA 4 — Sprint 0 Eixo 2)
Arquivo: Core/opsec_redactor.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Responsabilidades:
- Consolidar as 6 famílias independentes de redação OPSEC (`logger_operacional`,
  `motor_host_declarativo`, `validacao_controlada`, `sentinela_vigilia`,
  `analisador_fluxo_web`, `analisador_servidor`) sob um único protocolo explícito
  (`OpsecRedactor`) e motor canônico (`OpsecRedactorCanonico`);
- Garantir idempotência estrita (`f(f(x)) == f(x)`), preservação de diretivas técnicas
  legítimas (`NOPASSWD:` de `sudoers`, `PWD=`/`OLDPWD=`) e neutralização consistente de
  PEM private keys, JWTs, Bearer/Basic, Cookies, credenciais em URLs, hashes `/etc/shadow`,
  chaves cloud (`AKIA*`, `ASIA*`, `ghp_*`, `github_pat_*`, `sk-*`), flags CLI sensíveis
  (`--senha-ssh`, `--password`), variáveis de ambiente e pares `k=v`/`k:v`;
- 100% Python stdlib, ZERO imports de `sqlite3`, ML, LLM ou qualquer módulo de `Core.*`
  (compatível com o orçamento `< 30 MB` RSS e auditoria AST da `SentinelaVigilia`).
========================================================================================
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Protocol, Sequence, Tuple, runtime_checkable

# ---------------------------------------------------------------------------
# Padrões compilados canônicos (fonte única de verdade — Regra 4)
# ---------------------------------------------------------------------------

_RE_PEM_BLOCO_COMPLETO = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_RE_PEM_BLOCO_TRUNCADO = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\r\n]+(?:[A-Za-z0-9+/=]{16,}|Proc-Type:[^\r\n]*|DEK-Info:[^\r\n]*))*"
)
_RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_RE_AUTH_HEADER_INLINE = re.compile(
    r"(?i)(Authorization\s*:\s*(?:Bearer|Basic)\s+)([^\s\"'\r\n]+)"
)
_RE_BEARER_BASIC = re.compile(r"(?i)\b(Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{6,})")
_RE_URL_CRED = re.compile(
    r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]{1,64}:)([^/\s@]{2,128})(@)"
)
_RE_SHADOW_HASH = re.compile(r"\$[1256y]\$(?:rounds=\d+\$)?[A-Za-z0-9./$]{12,}")
_RE_AWS_KEY_ID = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")
_RE_CLOUD_TOKENS = re.compile(
    r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|gho_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
_RE_CLI_SENHA_FLAG = re.compile(
    r"(--senha-ssh|--senha|--password|--passphrase)(\s*[:=]\s*|\s+)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)",
    re.IGNORECASE,
)
_RE_ENV_VAR_EXPLICITA = re.compile(
    r"\b(SSH_ASKPASS|SSH_PASS|HIVEMIND_SSH_PASS|API_KEY|AUTH_TOKEN|ACCESS_TOKEN|SECRET_KEY|AWS_SECRET_ACCESS_KEY)"
    r"\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)",
    re.IGNORECASE,
)
_RE_COOKIE_INLINE = re.compile(r"(?i)((?:set-)?cookie\"?\s*[:=]\s*\"?)([^\"'\r\n}]{3,})")
_RE_EMAIL = re.compile(
    r"\b([A-Za-z0-9._%+-]{2})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"
)
_RE_ENV_LINHA_SEGREDO = re.compile(
    r"(?im)^(\s*(?:export\s+)?(?!(?:OLD)?PWD\s*=)[A-Za-z_][A-Za-z0-9_.-]*"
    r"(?:PASSWORD|PASSWD|[_-]PWD|SECRET|TOKEN|API[_-]?KEY|APIKEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CREDENTIAL)"
    r"[A-Za-z0-9_.-]*\s*=\s*)(.+)$"
)
_RE_KV_INLINE_SEGREDO = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(\"?(?!(?:OLD)?PWD\"?\s*[:=])(?!NOPASSWD\"?\s*:)"
    r"[A-Za-z0-9_.-]*(?:PASSWORD|PASSWD|PASSPHRASE|SENHA|[_-]PWD|SECRET|TOKEN|API[_-]?KEY|APIKEY|"
    r"PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH[_-]?TOKEN|SESSION[_-]?ID|CREDENTIAL|JWT)"
    r"[A-Za-z0-9_.-]*\"?\s*[:=]\s*['\"]?)"
    r"((?:Bearer|Basic)\s+\[[A-Z0-9_]*REDIGID[OA](?:_OPSEC)?\]|\[[A-Z0-9_]*RED(?:IGID[OA]|ACTED)(?:_OPSEC)?\]|[^\s'\",;&}\]]{2,})(['\"]?)"
)

_MARCADORES_CONHECIDOS: frozenset[str] = frozenset(
    {
        "[REDIGIDO_OPSEC]",
        "[JWT_REDIGIDO_OPSEC]",
        "[TOKEN_REDIGIDO_OPSEC]",
        "[CHAVE_PRIVADA_REDIGIDA_OPSEC]",
        "[HASH_SHADOW_REDIGIDO_OPSEC]",
        "[AWS_KEY_REDIGIDO_OPSEC]",
        "[CHAVE_REDIGIDA_OPSEC]",
        "[COOKIE_REDIGIDO_OPSEC]",
        "[REDIGIDO]",
        "[REDACTED]",
        "[JWT_REDIGIDO]",
        "[TOKEN_REDIGIDO]",
        "[COOKIE_REDIGIDO]",
        "[CHAVE_REDIGIDA]",
    }
)

_RE_AUTH_MARCADOR = re.compile(
    r"^(?:Bearer|Basic)\s+(\[[A-Z0-9_]*(?:REDIGID[OA]|REDACTED)(?:_OPSEC)?\])$",
    re.IGNORECASE,
)
_RE_PREFIXO_MARCADOR_COM_PIPE = re.compile(
    r"^(\[[A-Z0-9_]*(?:REDIGID[OA]|REDACTED)(?:_OPSEC)?\])(\s*\|\s*.*)$"
)

_HEADERS_SENSIVEIS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-session-token",
    }
)

_TOKENS_CHAVE_DICT_SENSIVEL: Tuple[str, ...] = (
    "senha",
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "access_token",
    "auth_token",
    "askpass",
    "credential",
)

_TOKENS_CHAVE_DICT_ESTRITO: Tuple[str, ...] = _TOKENS_CHAVE_DICT_SENSIVEL + ("token",)

_PLACEHOLDERS_EXATOS: frozenset[str] = frozenset(
    {
        "placeholder",
        "changeme",
        "example",
        "your_api_key",
        "your-api-key",
        "example_key",
        "example_token",
        "none",
        "null",
        "true",
        "false",
    }
)


def _valor_ja_redigido(valor: str) -> bool:
    """Retorna True somente quando o valor inteiro já é um marcador OPSEC conhecido."""
    v = str(valor or "").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        v = v[1:-1].strip()
    if v in _MARCADORES_CONHECIDOS:
        return True
    m_auth = _RE_AUTH_MARCADOR.fullmatch(v)
    return bool(m_auth and m_auth.group(1) in _MARCADORES_CONHECIDOS)


@runtime_checkable
class OpsecRedactor(Protocol):
    """Porta explícita de redação OPSEC (Regra 4) — Ports & Adapters."""

    def redigir_texto(
        self,
        texto: Any,
        *,
        segredos_extras: Sequence[str] = (),
        limite: Optional[int] = None,
        colapsar_linhas: bool = False,
        colapsar_espacos: bool = False,
        mascarar_email: bool = False,
        mascarar_cookie_inline: bool = False,
    ) -> str: ...

    def redigir_estrutura(
        self,
        obj: Any,
        *,
        segredos_extras: Sequence[str] = (),
        limite_str: Optional[int] = None,
        mascarar_email: bool = False,
        mascarar_cookie_inline: bool = False,
    ) -> Any: ...

    def redigir_cabecalhos(
        self,
        headers: Mapping[str, str],
        *,
        segredos_extras: Sequence[str] = (),
    ) -> Tuple[Tuple[str, str], ...]: ...

    def redigir_canary(self, valor: str) -> str: ...

    def redigir_valor_curto(self, valor: str) -> Tuple[str, int, str]: ...

    def redigir_comando_curl(self, cmd: str) -> str: ...


class OpsecRedactorCanonico:
    """
    Implementação canônica e idempotente (`f(f(x)) == f(x)`) de `OpsecRedactor` (Regra 4).

    Permite parametrizar os marcadores por perfil de saída para manter 100% de
    retrocompatibilidade com os consumidores existentes, compartilhando uma única
    engine de regexes, proteção de `NOPASSWD:`/`PWD=` e redação recursiva.
    """

    def __init__(
        self,
        *,
        marcador_generico: str = "[REDIGIDO_OPSEC]",
        marcador_jwt: str = "[JWT_REDIGIDO_OPSEC]",
        marcador_token: str = "[TOKEN_REDIGIDO_OPSEC]",
        marcador_pem: str = "[CHAVE_PRIVADA_REDIGIDA_OPSEC]",
        marcador_shadow: str = "[HASH_SHADOW_REDIGIDO_OPSEC]",
        marcador_aws: str = "[AWS_KEY_REDIGIDO_OPSEC]",
        marcador_cloud: str = "[CHAVE_REDIGIDA_OPSEC]",
        marcador_cookie: str = "[COOKIE_REDIGIDO_OPSEC]",
        min_len_segredo_extra: int = 2,
        chaves_dict_sensiveis: Tuple[str, ...] = _TOKENS_CHAVE_DICT_SENSIVEL,
        truncamento_min_chars: int = 12,
        mascarar_env_multilinha: bool = True,
    ) -> None:
        self.marcador_generico = str(marcador_generico)
        self.marcador_jwt = str(marcador_jwt)
        self.marcador_token = str(marcador_token)
        self.marcador_pem = str(marcador_pem)
        self.marcador_shadow = str(marcador_shadow)
        self.marcador_aws = str(marcador_aws)
        self.marcador_cloud = str(marcador_cloud)
        self.marcador_cookie = str(marcador_cookie)
        self.min_len_segredo_extra = max(2, int(min_len_segredo_extra))
        self.chaves_dict_sensiveis = tuple(chaves_dict_sensiveis)
        self.truncamento_min_chars = max(8, int(truncamento_min_chars))
        self.mascarar_env_multilinha = bool(mascarar_env_multilinha)

    def _subst_env_linha(self, m: re.Match[str]) -> str:
        prefixo = m.group(1)
        val = m.group(2)
        if _valor_ja_redigido(val):
            return m.group(0)
        m_pipe = _RE_PREFIXO_MARCADOR_COM_PIPE.match(val.strip())
        if m_pipe and m_pipe.group(1) in _MARCADORES_CONHECIDOS:
            marc = m_pipe.group(1)
            resto = m_pipe.group(2)
            partes_sep = re.split(r"(\s*\|\s*)", resto)
            out_partes: List[str] = []
            for idx_p, seg in enumerate(partes_sep):
                if idx_p % 2 == 1:
                    out_partes.append(seg)
                else:
                    out_partes.append(_RE_ENV_LINHA_SEGREDO.sub(self._subst_env_linha, seg))
            return f"{prefixo}{marc}{''.join(out_partes)}"
        return f"{prefixo}{self.marcador_generico}"

    def _subst_kv_inline(self, m: re.Match[str]) -> str:
        val = m.group(2)
        if _valor_ja_redigido(val):
            return m.group(0)
        if val.strip().lower() in _PLACEHOLDERS_EXATOS:
            return m.group(0)
        return f"{m.group(1)}{self.marcador_generico}{m.group(3) or ''}"

    def _subst_auth_inline(self, m: re.Match[str]) -> str:
        if _valor_ja_redigido(m.group(2)):
            return m.group(0)
        return f"{m.group(1)}{self.marcador_token}"

    def _subst_bearer_basic(self, m: re.Match[str]) -> str:
        if _valor_ja_redigido(m.group(2)):
            return m.group(0)
        return f"{m.group(1)} {self.marcador_token}"

    def _subst_cookie_inline(self, m: re.Match[str]) -> str:
        corpo = m.group(2).strip()
        if _valor_ja_redigido(corpo):
            return m.group(0)
        if "=" in corpo and self.marcador_cookie in corpo:
            return m.group(0)
        return f"{m.group(1)}{self.marcador_cookie}"

    def redigir_segredos_literais(self, texto: str, segredos_extras: Iterable[str] = ()) -> str:
        s = str(texto or "")
        if not s or not segredos_extras:
            return s
        itens = sorted(
            {
                str(seg).strip()
                for seg in segredos_extras
                if seg and len(str(seg).strip()) >= self.min_len_segredo_extra
            },
            key=len,
            reverse=True,
        )
        for seg in itens:
            if seg in s:
                s = s.replace(seg, self.marcador_generico)
        return s

    def redigir_texto(
        self,
        texto: Any,
        *,
        segredos_extras: Sequence[str] = (),
        limite: Optional[int] = None,
        colapsar_linhas: bool = False,
        colapsar_espacos: bool = False,
        mascarar_email: bool = False,
        mascarar_cookie_inline: bool = False,
    ) -> str:
        s = str(texto if texto is not None else "")
        if not s:
            return ""
        if colapsar_espacos:
            s = " ".join(s.split()).strip()
            if not s:
                return ""

        # 1. Segredos literais conhecidos da sessão primeiro (evita vazamento parcial)
        if segredos_extras:
            s = self.redigir_segredos_literais(s, segredos_extras)

        # 2. Blocos criptográficos e credenciais estruturadas (Bearer/Authorization antes de JWT genérico)
        s = _RE_PEM_BLOCO_COMPLETO.sub(self.marcador_pem, s)
        s = _RE_PEM_BLOCO_TRUNCADO.sub(self.marcador_pem, s)
        s = _RE_AUTH_HEADER_INLINE.sub(self._subst_auth_inline, s)
        s = _RE_BEARER_BASIC.sub(self._subst_bearer_basic, s)
        s = _RE_JWT.sub(self.marcador_jwt, s)
        s = _RE_URL_CRED.sub(
            lambda m: m.group(0)
            if _valor_ja_redigido(m.group(2))
            else f"{m.group(1)}{self.marcador_generico}{m.group(3)}",
            s,
        )
        s = _RE_SHADOW_HASH.sub(self.marcador_shadow, s)

        # 3. Flags CLI e variáveis explícitas
        s = _RE_CLI_SENHA_FLAG.sub(
            lambda m: m.group(0)
            if _valor_ja_redigido(m.group(0).split()[-1])
            else f"{m.group(1)}{m.group(2)}{self.marcador_generico}",
            s,
        )
        s = _RE_ENV_VAR_EXPLICITA.sub(
            lambda m: m.group(0)
            if _valor_ja_redigido(m.group(0).split("=", 1)[1])
            else f"{m.group(1)}={self.marcador_generico}",
            s,
        )

        # 4. Cookies inline (quando habilitado no perfil web/vigília)
        if mascarar_cookie_inline:
            s = _RE_COOKIE_INLINE.sub(self._subst_cookie_inline, s)

        # 5. Linhas ENV / pares KV genéricos (idempotentes, preservando NOPASSWD: e PWD=)
        if self.mascarar_env_multilinha:
            s = _RE_ENV_LINHA_SEGREDO.sub(self._subst_env_linha, s)
        s = _RE_KV_INLINE_SEGREDO.sub(self._subst_kv_inline, s)

        # 6. Chaves cloud e e-mails opcionais
        s = _RE_AWS_KEY_ID.sub(self.marcador_aws, s)
        s = _RE_CLOUD_TOKENS.sub(self.marcador_cloud, s)
        if mascarar_email:
            s = _RE_EMAIL.sub(r"\1***@\2", s)

        # 7. Formatação e limite de tamanho
        if colapsar_linhas and not colapsar_espacos:
            s = " | ".join(ln.strip() for ln in s.splitlines() if ln.strip())
        if limite is not None and limite > 0 and len(s) > limite:
            return s[: max(self.truncamento_min_chars, limite - 3)] + "..."
        return s

    def redigir_cabecalhos(
        self,
        headers: Mapping[str, str],
        *,
        segredos_extras: Sequence[str] = (),
    ) -> Tuple[Tuple[str, str], ...]:
        out: List[Tuple[str, str]] = []
        for k, v in (headers or {}).items():
            ks = str(k or "").strip()
            vs = str(v or "").strip()
            if not ks:
                continue
            kl = ks.lower()
            if kl in ("authorization", "proxy-authorization"):
                pref = vs.split(" ", 1)[0] if " " in vs else "Bearer"
                out.append((ks, f"{pref} {self.marcador_token}"))
            elif kl in ("cookie", "set-cookie"):
                nomes_ck = [p.split("=", 1)[0].strip() for p in vs.split(";") if "=" in p]
                if nomes_ck:
                    out.append((ks, "; ".join(f"{n}={self.marcador_cookie}" for n in nomes_ck[:6])))
                else:
                    out.append((ks, self.marcador_cookie))
            elif kl in _HEADERS_SENSIVEIS or any(
                tok in kl for tok in ("token", "secret", "key", "auth", "session")
            ):
                out.append((ks, self.marcador_generico))
            else:
                out.append(
                    (
                        ks,
                        self.redigir_texto(
                            vs,
                            segredos_extras=segredos_extras,
                            limite=120,
                            colapsar_espacos=True,
                            mascarar_email=True,
                            mascarar_cookie_inline=True,
                        ),
                    )
                )
        return tuple(out)

    def redigir_estrutura(
        self,
        obj: Any,
        *,
        segredos_extras: Sequence[str] = (),
        limite_str: Optional[int] = None,
        mascarar_email: bool = False,
        mascarar_cookie_inline: bool = False,
        colapsar_espacos: bool = False,
        tratar_headers_dict: bool = True,
    ) -> Any:
        if isinstance(obj, str):
            return self.redigir_texto(
                obj,
                segredos_extras=segredos_extras,
                limite=limite_str,
                colapsar_espacos=colapsar_espacos,
                mascarar_email=mascarar_email,
                mascarar_cookie_inline=mascarar_cookie_inline,
            )
        if isinstance(obj, Mapping):
            out: Dict[str, Any] = {}
            for k, v in obj.items():
                ks = str(k)
                kl = ks.lower()
                if tratar_headers_dict and kl == "headers" and isinstance(v, Mapping):
                    out[ks] = {
                        hk: hv
                        for hk, hv in self.redigir_cabecalhos(
                            {str(a): str(b) for a, b in v.items()},
                            segredos_extras=segredos_extras,
                        )
                    }
                elif kl in ("authorization", "proxy-authorization"):
                    vs = str(v or "").strip()
                    pref = vs.split(" ", 1)[0] if " " in vs else "Bearer"
                    out[ks] = f"{pref} {self.marcador_token}" if vs else v
                elif kl in ("cookie", "set-cookie"):
                    out[ks] = self.marcador_cookie if v not in (None, "") else v
                elif kl in _HEADERS_SENSIVEIS or any(
                    tok in kl for tok in self.chaves_dict_sensiveis
                ):
                    out[ks] = self.marcador_generico if v not in (None, "") else v
                else:
                    out[ks] = self.redigir_estrutura(
                        v,
                        segredos_extras=segredos_extras,
                        limite_str=limite_str,
                        mascarar_email=mascarar_email,
                        mascarar_cookie_inline=mascarar_cookie_inline,
                        colapsar_espacos=colapsar_espacos,
                        tratar_headers_dict=tratar_headers_dict,
                    )
            return out
        if isinstance(obj, (list, tuple)):
            return [
                self.redigir_estrutura(
                    it,
                    segredos_extras=segredos_extras,
                    limite_str=limite_str,
                    mascarar_email=mascarar_email,
                    mascarar_cookie_inline=mascarar_cookie_inline,
                    colapsar_espacos=colapsar_espacos,
                    tratar_headers_dict=tratar_headers_dict,
                )
                for it in obj
            ]
        if isinstance(obj, (int, float, bool)) or obj is None:
            return obj
        return self.redigir_texto(
            str(obj),
            segredos_extras=segredos_extras,
            limite=limite_str,
            colapsar_espacos=colapsar_espacos,
            mascarar_email=mascarar_email,
            mascarar_cookie_inline=mascarar_cookie_inline,
        )

    def redigir_canary(self, valor: str) -> str:
        """Redige o token canary preservando prefixo e sufixo curtos para exibição segura."""
        s = str(valor or "").strip()
        if len(s) <= 18:
            return s[:6] + "***" if s else ""
        return f"{s[:16]}...{s[-4:]}"

    def redigir_valor_curto(self, valor: str) -> Tuple[str, int, str]:
        """Retorna `(valor_redigido, tamanho, sha256_prefix_8)` sem preservar o segredo completo."""
        bruto = str(valor or "")
        tam = len(bruto)
        digest = hashlib.sha256(bruto.encode("utf-8", errors="replace")).hexdigest()[:8]
        if tam >= 12:
            red = f"{bruto[:4]}...{bruto[-4:]}"
        elif tam >= 8:
            red = f"{bruto[:2]}...{bruto[-2:]}"
        else:
            red = "***"
        return red, tam, digest

    def redigir_comando_curl(self, cmd: str) -> str:
        """Redige comandos `curl` reprodutíveis preservando nomes de cookies e opções seguras."""
        s = " ".join(str(cmd or "").split()).strip()
        if not s:
            return ""
        # Preserva nomes de cookies em `-H 'Cookie: a=1; b=2'` antes da redação geral
        re_curl_ck = re.compile(r"(?i)((?:Cookie|Set-Cookie)\s*:\s*)([^\"'\r\n]+)")

        def _red_cookie(m: re.Match[str]) -> str:
            pref = m.group(1)
            corpo = m.group(2)
            if self.marcador_cookie in corpo:
                return m.group(0)
            pares = [p.split("=", 1)[0].strip() for p in corpo.split(";") if "=" in p]
            if pares:
                return pref + "; ".join(f"{n}={self.marcador_cookie}" for n in pares[:6])
            return pref + self.marcador_cookie

        s = re_curl_ck.sub(_red_cookie, s)
        return self.redigir_texto(
            s,
            colapsar_espacos=True,
            mascarar_email=True,
            mascarar_cookie_inline=False,
        )


# ---------------------------------------------------------------------------
# Instância canônica + perfis leves de compatibilidade (0 código duplicado)
# ---------------------------------------------------------------------------

OPSEC_REDACTOR_CANONICO = OpsecRedactorCanonico()

OPSEC_REDACTOR_LOGS = OpsecRedactorCanonico(
    marcador_generico="[REDACTED]",
    marcador_jwt="[REDACTED]",
    marcador_token="[REDACTED]",
    marcador_pem="[REDACTED]",
    marcador_shadow="[REDACTED]",
    marcador_aws="[REDACTED]",
    marcador_cloud="[REDACTED]",
    marcador_cookie="[REDACTED]",
    min_len_segredo_extra=2,
    chaves_dict_sensiveis=("senha", "password", "passphrase", "secret", "api_key", "askpass"),
    mascarar_env_multilinha=False,
)

OPSEC_REDACTOR_WEB = OpsecRedactorCanonico(
    marcador_generico="[REDIGIDO]",
    marcador_jwt="[JWT_REDIGIDO]",
    marcador_token="[TOKEN_REDIGIDO]",
    marcador_pem="[CHAVE_PRIVADA_REDIGIDA_OPSEC]",
    marcador_shadow="[HASH_SHADOW_REDIGIDO_OPSEC]",
    marcador_aws="[CHAVE_REDIGIDA]",
    marcador_cloud="[CHAVE_REDIGIDA]",
    marcador_cookie="[COOKIE_REDIGIDO]",
    min_len_segredo_extra=4,
    chaves_dict_sensiveis=(
        "password",
        "passwd",
        "pwd",
        "secret",
        "api_key",
        "private_key",
        "access_token",
        "auth_token",
    ),
    truncamento_min_chars=8,
    mascarar_env_multilinha=False,
)

OPSEC_REDACTOR_VIGILIA = OpsecRedactorCanonico(
    marcador_generico="[REDIGIDO]",
    marcador_jwt="[JWT_REDIGIDO]",
    marcador_token="[TOKEN_REDIGIDO]",
    marcador_pem="[CHAVE_PRIVADA_REDIGIDA_OPSEC]",
    marcador_shadow="[HASH_SHADOW_REDIGIDO_OPSEC]",
    marcador_aws="[CHAVE_REDIGIDA]",
    marcador_cloud="[CHAVE_REDIGIDA]",
    marcador_cookie="[COOKIE_REDIGIDO]",
    min_len_segredo_extra=4,
    chaves_dict_sensiveis=_TOKENS_CHAVE_DICT_ESTRITO,
    truncamento_min_chars=8,
    mascarar_env_multilinha=False,
)


__all__ = [
    "OPSEC_REDACTOR_CANONICO",
    "OPSEC_REDACTOR_LOGS",
    "OPSEC_REDACTOR_VIGILIA",
    "OPSEC_REDACTOR_WEB",
    "OpsecRedactor",
    "OpsecRedactorCanonico",
]
