"""
Core/motor_host_declarativo.py — Motor Declarativo de Host (ADR-041 — Etapa 2).

Implementa 100% em biblioteca padrão Python (`stdlib`, zero mocks) o motor declarativo
somente leitura de auditoria de postura e vetores de escalação de privilégio (LPE) em Linux:

1. **Validador Anti-Injeção Fail-Closed (`validar_esquema_sonda_host` / `validar_argv_sonda_host`):**
   - Exige `argv` estruturado como lista de strings não-vazias (nunca `shell=True` nem string única).
   - Allowlist estrita de binários somente leitura (`id`, `uname`, `find`, `getcap`, `ls`, `stat`,
     `cat`, `ss`, `ps`, `systemctl`, `crontab`, `env`, `sudo` restrito estritamente a `-n -l`).
   - Rejeita metacaracteres de shell, traversal (`..`), flags perigosas (`find -exec`/`-delete`/`-ok`,
     `env` com argumentos/subcomandos, `crontab -e`/`-r`, `systemctl start`/`stop`), regex inválidas
     ou propensas a ReDoS e timeouts fora de `[0.5, 15.0]`.
2. **Governança Fail-Closed (`HostProbeRunner`):**
   - Usa `avaliar_politica_fail_closed` (`Core/policy_engine.py`) em todas as entradas e execuções.
   - Zero flags públicas de bypass; disciplina de cota sem dupla contagem (`rate_limit_por_min=1`).
   - Executa estritamente via `TerminalToolHarness` (local) ou transporte SSH validado do
     `ConectorInternoServidor` (remoto), sem jamais invocar `subprocess.run` fora da fronteira.
3. **Provas Criptográficas SHA-256 & Redação OPSEC Obrigatória (Regra 4):**
   - `redigir_evidencia_host_opsec` redige chaves privadas PEM, JWTs, credenciais `AWS_SECRET_ACCESS_KEY`,
     `AKIA*`, `PASSWORD=`/`SECRET=`/`TOKEN=`/`API_KEY=`, `Bearer`/`Basic` e hashes de `/etc/shadow`
     antes de compor amostra, trace ou serialização JSON.
   - Calcula `sha256_evidencia` determinístico (64 hex chars) sobre a evidência redigida.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import re
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

try:
    from Core.policy_engine import (
        MOTIVO_ERRO_AVALIACAO_POLITICA,
        MOTIVO_POLICY_ENGINE_AUSENTE,
        PolicyEngine,
        avaliar_politica_fail_closed,
    )
    from Core.terminal_harness import (
        CausaErroTerminal,
        ResultadoExecucaoTerminal,
        TerminalToolHarness,
    )
except ImportError:
    from policy_engine import (  # type: ignore
        MOTIVO_ERRO_AVALIACAO_POLITICA,
        MOTIVO_POLICY_ENGINE_AUSENTE,
        PolicyEngine,
        avaliar_politica_fail_closed,
    )
    from terminal_harness import (  # type: ignore
        CausaErroTerminal,
        ResultadoExecucaoTerminal,
        TerminalToolHarness,
    )

logger = logging.getLogger("Hivemind.MotorHostDeclarativo")

DIRETORIO_SONDAS_HOST_PADRAO: Path = Path(__file__).resolve().parent / "sondas_host_declarativas"
DIRETORIO_SONDAS_HOST_DECLARATIVAS: Path = DIRETORIO_SONDAS_HOST_PADRAO

TIMEOUT_HOST_MIN_S: float = 0.5
TIMEOUT_HOST_MAX_S: float = 15.0
MAX_ARGV_ITENS: int = 32
MAX_ARG_LEN: int = 240
MAX_REGEX_LEN: int = 280
MAX_LINHAS_EVIDENCIA: int = 12
MAX_CHARS_LINHA_EVIDENCIA: int = 220
MAX_CHARS_AMOSTRA_EVIDENCIA: int = 420

SEVERIDADES_HOST_PERMITIDAS: Tuple[str, ...] = ("CRITICA", "ALTA", "MEDIA", "BAIXA", "INFO")
CATEGORIAS_EVIDENCIA_HOST_PERMITIDAS: Tuple[str, ...] = (
    "POSTURA_VERIFICADA",
    "POC_VALIDADA",
    "IMPACTO_CONFIRMADO",
)
CATEGORIAS_LPE_PERMITIDAS: Tuple[str, ...] = (
    "PRIVILEGIOS_SESSAO",
    "SUID_SGID",
    "CAPABILITIES",
    "SUDOERS",
    "PERSISTENCIA_AGENDADA",
    "SOCKETS_E_PERMISSOES",
    "PATH_GRAVAVEL",
    "EXPOSICAO_CREDENCIAIS",
    "POSTURA_SISTEMA",
)

BINARIOS_HOST_ALLOWLIST: frozenset[str] = frozenset(
    {
        "id",
        "uname",
        "find",
        "getcap",
        "ls",
        "stat",
        "cat",
        "ss",
        "ps",
        "systemctl",
        "crontab",
        "env",
        "sudo",
    }
)

# Allowlist interna estrita de utilitários de administração instalados em `/usr/sbin` ou `/sbin`
# (ausentes do PATH padrão de sessões SSH não-login ou distros pré-usr-merge). Nunca relaxa
# `validar_argv_sonda_host()` para receitas JSON.
_BINARIOS_FALLBACK_SBIN_SSH: frozenset[str] = frozenset({"getcap"})
_MAPA_FALLBACKS_SBIN_SSH: Dict[str, Tuple[str, ...]] = {
    "getcap": ("/usr/sbin/getcap", "/sbin/getcap"),
}
_MAPA_FALLBACK_SBIN_SSH: Dict[str, str] = {
    k: v[0] for k, v in _MAPA_FALLBACKS_SBIN_SSH.items()
}

_MARCADORES_ERRO_TRANSPORTE_SSH: Tuple[str, ...] = (
    "no matching host key type",
    "no matching key exchange",
    "no matching cipher",
    "no matching mac",
    "unable to negotiate",
    "permission denied (publickey",
    "permission denied (password",
    "permission denied (keyboard-interactive",
    "permission denied, please",
    "too many authentication failures",
    "host key verification failed",
    "connection refused",
    "connection timed out",
    "connection closed by",
    "connection reset by peer",
    "kex_exchange_identification",
    "no route to host",
    "network is unreachable",
    "could not resolve hostname",
    "name or service not known",
    "temporary failure in name resolution",
    "ssh_askpass",
    "authentication failed",
)

_MARCADORES_ALGORITMO_SSH_LEGADO: Tuple[str, ...] = (
    "no matching host key type",
    "unable to negotiate",
    "no matching key exchange",
    "no matching cipher",
    "no matching mac",
)

_MARCADORES_REJEICAO_FLAG_SUDO_LEGADO: Tuple[str, ...] = (
    "usage: sudo",
    "illegal option",
    "invalid option",
    "unrecognized option",
    "unknown option",
)

_METACARACTERES_SHELL_PROIBIDOS: Tuple[str, ...] = (
    "\x00",
    "\r",
    "\n",
    ";",
    "&&",
    "||",
    "|",
    "&",
    "`",
    "$(",
    "$",
    ">",
    "<",
    "(",
    ")",
    "{",
    "}",
    "\\",
    "'",
    '"',
)

_FIND_FLAGS_PERIGOSAS: frozenset[str] = frozenset(
    {
        "-exec",
        "-execdir",
        "-ok",
        "-okdir",
        "-delete",
        "-fprint",
        "-fprint0",
        "-fprintf",
        "-fls",
    }
)
_FIND_FLAGS_PERMITIDAS: frozenset[str] = frozenset(
    {
        "-xdev",
        "-mount",
        "-maxdepth",
        "-mindepth",
        "-type",
        "-perm",
        "-name",
        "-iname",
        "-path",
        "-writable",
        "-readable",
        "-executable",
        "-user",
        "-group",
        "-nouser",
        "-nogroup",
        "-size",
        "-print",
        "-ls",
        "-L",
        "-H",
        "-P",
        "-not",
        "-and",
        "-or",
        "-a",
        "-o",
    }
)
_FIND_FLAGS_COM_VALOR: frozenset[str] = frozenset(
    {
        "-maxdepth",
        "-mindepth",
        "-type",
        "-perm",
        "-name",
        "-iname",
        "-path",
        "-user",
        "-group",
        "-size",
    }
)
_SYSTEMCTL_SUBCOMANDOS_RO: frozenset[str] = frozenset(
    {"list-units", "list-timers", "list-unit-files", "status", "cat", "show"}
)
_SYSTEMCTL_FLAGS_RO: frozenset[str] = frozenset(
    {"--no-pager", "--no-legend", "--all", "--full", "--plain"}
)
_CAT_CAMINHOS_SENSIVEIS_BLOQUEADOS: frozenset[str] = frozenset(
    {"/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-", "/proc/kcore"}
)

_RE_ID_SONDA_HOST = re.compile(r"^[a-zA-Z0-9._:-]{3,64}$")
_RE_BINARIO_LIMPO = re.compile(r"^[a-z0-9._-]{1,32}$")
_RE_MITRE_TECNICA = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_RE_REDOS_ANINHADO = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\d*\})")
_RE_FLAG_CURTA_LS = re.compile(r"^-[laAdn1hFL]{1,8}$")
_RE_FLAG_CURTA_SS = re.compile(r"^-[tulpanx46He]{1,8}$")
_RE_PS_ARG_SEGURO = re.compile(r"^[A-Za-z0-9,._=-]{1,64}$")
_RE_STAT_FORMATO_SEGURO = re.compile(r"^[A-Za-z0-9%:,._/ -]{1,64}$")
_RE_SYSTEMCTL_OPT_VALOR = re.compile(r"^--(?:type|state|property)=[A-Za-z0-9,._:-]{1,64}$")

# Regexes de redação OPSEC (Regra 4)
_RE_PEM_BLOCO_COMPLETO = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_RE_PEM_CABECALHO = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_RE_PEM_RODAPE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_RE_PEM_BLOCO_TRUNCADO = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\r\n]+(?:[A-Za-z0-9+/=]{16,}|Proc-Type:[^\r\n]*|DEK-Info:[^\r\n]*))*"
)
_RE_JWT_OPSEC = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")
_RE_AUTH_HEADER_OPSEC = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_RE_AWS_KEY_ID_OPSEC = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")
_RE_URL_CRED_OPSEC = re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]{1,64}:)([^/\s@]{2,128})(@)")
_RE_SHADOW_HASH_OPSEC = re.compile(r"\$[1256y]\$(?:rounds=\d+\$)?[A-Za-z0-9./$]{12,}")
_MARCADORES_OPSEC_EXATOS: frozenset[str] = frozenset(
    {
        "[REDIGIDO_OPSEC]",
        "[JWT_REDIGIDO_OPSEC]",
        "[TOKEN_REDIGIDO_OPSEC]",
        "[CHAVE_PRIVADA_REDIGIDA_OPSEC]",
        "[HASH_SHADOW_REDIGIDO_OPSEC]",
        "[AWS_KEY_REDIGIDO_OPSEC]",
    }
)
_RE_AUTH_MARCADOR_OPSEC = re.compile(
    r"^(?:Bearer|Basic)\s+(\[[A-Z0-9_]*REDIGID[OA]_OPSEC\])$",
    re.IGNORECASE,
)
_RE_PREFIXO_MARCADOR_COM_PIPE = re.compile(
    r"^(\[[A-Z0-9_]*REDIGID[OA]_OPSEC\])(\s*\|\s*.*)$"
)
_RE_ENV_LINHA_SEGREDO = re.compile(
    r"(?im)^(\s*(?:export\s+)?(?!(?:OLD)?PWD\s*=)[A-Za-z_][A-Za-z0-9_.-]*"
    r"(?:PASSWORD|PASSWD|[_-]PWD|SECRET|TOKEN|API[_-]?KEY|APIKEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CREDENTIAL)"
    r"[A-Za-z0-9_.-]*\s*=\s*)(.+)$"
)
_RE_KV_INLINE_SEGREDO = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(\"?(?!(?:OLD)?PWD\"?\s*[:=])(?!NOPASSWD\"?\s*:)"
    r"[A-Za-z0-9_.-]*(?:PASSWORD|PASSWD|[_-]PWD|SECRET|TOKEN|API[_-]?KEY|APIKEY|"
    r"PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CREDENTIAL)[A-Za-z0-9_.-]*\"?\s*[:=]\s*['\"]?)"
    r"((?:Bearer|Basic)\s+\[[A-Z0-9_]*REDIGID[OA]_OPSEC\]|\[[A-Z0-9_]*REDIGID[OA]_OPSEC\]|[^\s'\",;}\]]{2,})(['\"]?)"
)


def _valor_ja_redigido_opsec(valor: str) -> bool:
    """Retorna True somente quando o valor inteiro já é um marcador OPSEC canônico."""
    v = str(valor or "").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        v = v[1:-1].strip()
    if v in _MARCADORES_OPSEC_EXATOS:
        return True
    m_auth = _RE_AUTH_MARCADOR_OPSEC.fullmatch(v)
    return bool(m_auth and m_auth.group(1) in _MARCADORES_OPSEC_EXATOS)


def _substituir_env_linha_opsec(m: re.Match[str]) -> str:
    prefixo = m.group(1)
    val = m.group(2)
    if _valor_ja_redigido_opsec(val):
        return m.group(0)
    m_pipe = _RE_PREFIXO_MARCADOR_COM_PIPE.match(val.strip())
    if m_pipe and m_pipe.group(1) in _MARCADORES_OPSEC_EXATOS:
        marc = m_pipe.group(1)
        resto = m_pipe.group(2)
        partes_sep = re.split(r"(\s*\|\s*)", resto)
        out_partes: List[str] = []
        for idx_p, seg in enumerate(partes_sep):
            if idx_p % 2 == 1:
                out_partes.append(seg)
            else:
                out_partes.append(_RE_ENV_LINHA_SEGREDO.sub(_substituir_env_linha_opsec, seg))
        return f"{prefixo}{marc}{''.join(out_partes)}"
    return f"{prefixo}[REDIGIDO_OPSEC]"


def _substituir_kv_inline_opsec(m: re.Match[str]) -> str:
    if _valor_ja_redigido_opsec(m.group(2)):
        return m.group(0)
    return f"{m.group(1)}[REDIGIDO_OPSEC]{m.group(3) or ''}"


def calcular_sha256_evidencia_host(texto: str) -> str:
    """Calcula digest SHA-256 hexadecimal determinístico (64 chars) sobre texto UTF-8."""
    return hashlib.sha256(str(texto or "").encode("utf-8", errors="replace")).hexdigest()


def redigir_evidencia_host_opsec(
    texto: str,
    *,
    limite: Optional[int] = None,
    colapsar_linhas: bool = False,
) -> str:
    """
    Aplica redação OPSEC obrigatória (Regra 4) sobre qualquer amostra, linha de saída ou
    detalhe de sonda de host antes de armazenar em memória de prova ou serializar em JSON.

    Garante idempotência estrita (`f(f(x)) == f(x)`), preserva diretivas `NOPASSWD:` de
    `sudoers` e marcadores já redigidos (`[JWT_REDIGIDO_OPSEC]`, `[REDIGIDO_OPSEC]`, etc.).

    Remove/mascara:
    - Blocos de chave privada PEM (`-----BEGIN ... PRIVATE KEY-----`) completos ou truncados;
    - Tokens JWT (`eyJ...`);
    - Cabeçalhos `Bearer`/`Basic`;
    - Chaves AWS (`AKIA*`, `ASIA*`, `AWS_SECRET_ACCESS_KEY=...`);
    - Atribuições sensíveis (`PASSWORD=`, `SECRET=`, `TOKEN=`, `API_KEY=`, `PRIVATE_KEY=`, etc.);
    - Credenciais embutidas em URLs (`proto://user:pass@host`);
    - Hashes criptográficos de `/etc/shadow` (`$6$`, `$y$`, `$5$`, `$2b$`, `$1$`).
    """
    s = str(texto or "")
    if not s:
        return ""
    s = _RE_PEM_BLOCO_COMPLETO.sub("[CHAVE_PRIVADA_REDIGIDA_OPSEC]", s)
    s = _RE_PEM_BLOCO_TRUNCADO.sub("[CHAVE_PRIVADA_REDIGIDA_OPSEC]", s)
    s = _RE_JWT_OPSEC.sub("[JWT_REDIGIDO_OPSEC]", s)
    s = _RE_AUTH_HEADER_OPSEC.sub(r"\1 [TOKEN_REDIGIDO_OPSEC]", s)
    s = _RE_URL_CRED_OPSEC.sub(
        lambda m: m.group(0) if _valor_ja_redigido_opsec(m.group(2)) else f"{m.group(1)}[REDIGIDO_OPSEC]{m.group(3)}",
        s,
    )
    s = _RE_SHADOW_HASH_OPSEC.sub("[HASH_SHADOW_REDIGIDO_OPSEC]", s)
    s = _RE_ENV_LINHA_SEGREDO.sub(_substituir_env_linha_opsec, s)
    s = _RE_KV_INLINE_SEGREDO.sub(_substituir_kv_inline_opsec, s)
    s = _RE_AWS_KEY_ID_OPSEC.sub("[AWS_KEY_REDIGIDO_OPSEC]", s)
    if colapsar_linhas:
        s = " | ".join(ln.strip() for ln in s.splitlines() if ln.strip())
    if limite is not None and limite > 0 and len(s) > limite:
        return s[: max(12, limite - 3)] + "..."
    return s


def _contem_metacaractere_shell(valor: str) -> Optional[str]:
    for token in _METACARACTERES_SHELL_PROIBIDOS:
        if token in valor:
            return token
    for ch in valor:
        if ord(ch) < 32 or ord(ch) == 127:
            return "<CTRL>"
    return None


def _contem_path_traversal(valor: str) -> bool:
    norm = valor.replace("\\", "/")
    if norm == ".." or norm.startswith("../") or norm.endswith("/..") or "/../" in norm:
        return True
    return any(seg == ".." for seg in norm.split("/"))


def _validar_regex_segura(padrao: Any, campo: str, erros: List[str]) -> str:
    if padrao is None or padrao == "":
        return ""
    if not isinstance(padrao, str):
        erros.append(f"{campo} deve ser string")
        return ""
    p = padrao.strip()
    if not p:
        return ""
    if "\x00" in p or len(p) > MAX_REGEX_LEN:
        erros.append(f"{campo} excede {MAX_REGEX_LEN} chars ou contem byte NUL")
        return ""
    if _RE_REDOS_ANINHADO.search(p):
        erros.append(f"{campo} rejeitada por risco de backtracking catastrofico (ReDoS)")
        return ""
    try:
        re.compile(p)
    except re.error as exc_re:
        erros.append(f"{campo} invalida: {exc_re}")
        return ""
    return p


def _validar_args_por_binario(binario: str, args: Tuple[str, ...], erros: List[str]) -> None:
    """Valida regras estritas de modo somente leitura específicas por binário allowlisted."""
    if binario == "env":
        if args and args != ("-0",):
            erros.append("binario 'env' aceita somente ['env'] ou ['env', '-0'] (proibido executar subcomandos)")
        return

    if binario == "sudo":
        if args not in (("-n", "-l"), ("-l", "-n")):
            erros.append("binario 'sudo' restrito estritamente a ['sudo', '-n', '-l'] nao-interativo")
        return

    if binario == "crontab":
        if args != ("-l",):
            erros.append("binario 'crontab' restrito estritamente a ['crontab', '-l'] somente leitura")
        return

    if binario == "id":
        flags_id = {"-u", "-g", "-G", "-n", "-a", "-Z"}
        for a in args:
            if a not in flags_id:
                erros.append(f"argumento nao permitido para 'id': {a!r}")
        return

    if binario == "uname":
        flags_uname = {"-a", "-s", "-n", "-r", "-v", "-m", "-p", "-i", "-o"}
        for a in args:
            if a not in flags_uname:
                erros.append(f"argumento nao permitido para 'uname': {a!r}")
        return

    if binario == "find":
        caminhos = 0
        idx = 0
        while idx < len(args):
            a = args[idx]
            al = a.lower()
            if al in _FIND_FLAGS_PERIGOSAS or any(al.startswith(f"{fp}=") for fp in _FIND_FLAGS_PERIGOSAS):
                erros.append(f"flag perigosa proibida em 'find': {a!r}")
                idx += 1
                continue
            if a == "+" or a == "{}":
                erros.append(f"token de execucao proibido em 'find': {a!r}")
                idx += 1
                continue
            if a.startswith("-"):
                if a not in _FIND_FLAGS_PERMITIDAS:
                    erros.append(f"flag fora da allowlist somente leitura de 'find': {a!r}")
                    idx += 1
                    continue
                if a in _FIND_FLAGS_COM_VALOR:
                    if idx + 1 >= len(args):
                        erros.append(f"flag 'find' {a!r} exige valor")
                        break
                    val = args[idx + 1]
                    if a in ("-maxdepth", "-mindepth"):
                        if not val.isdigit() or int(val) > 6:
                            erros.append(f"valor de {a} em 'find' deve ser inteiro 0..6: {val!r}")
                    elif a == "-type":
                        if not re.fullmatch(r"[fdlscbp](?:,[fdlscbp])*", val):
                            erros.append(f"valor de -type invalido em 'find': {val!r}")
                    elif a == "-perm":
                        if not re.fullmatch(r"[-/]?[0-7]{3,4}|[-/]?[ugoa]*[+=][rwxstXugo,]+", val):
                            erros.append(f"valor de -perm invalido em 'find': {val!r}")
                    idx += 2
                    continue
                idx += 1
                continue
            if not a.startswith("/"):
                erros.append(f"caminho de busca em 'find' deve ser absoluto: {a!r}")
            caminhos += 1
            idx += 1
        if caminhos < 1:
            erros.append("'find' exige ao menos um caminho absoluto de busca")
        return

    if binario == "getcap":
        caminhos_gc = 0
        for a in args:
            if a.startswith("-"):
                if a not in ("-r", "-v", "-n"):
                    erros.append(f"flag nao permitida para 'getcap': {a!r}")
            else:
                if not a.startswith("/"):
                    erros.append(f"caminho em 'getcap' deve ser absoluto: {a!r}")
                caminhos_gc += 1
        if caminhos_gc < 1 or caminhos_gc > 8:
            erros.append("'getcap' exige de 1 a 8 caminhos absolutos")
        return

    if binario == "ls":
        caminhos_ls = 0
        for a in args:
            if a.startswith("-"):
                if not _RE_FLAG_CURTA_LS.fullmatch(a):
                    erros.append(f"flag nao permitida para 'ls': {a!r}")
            else:
                if not a.startswith("/"):
                    erros.append(f"caminho em 'ls' deve ser absoluto: {a!r}")
                caminhos_ls += 1
        if caminhos_ls > 12:
            erros.append("'ls' aceita no maximo 12 caminhos")
        return

    if binario == "stat":
        caminhos_st = 0
        idx = 0
        while idx < len(args):
            a = args[idx]
            if a in ("-L", "-t"):
                idx += 1
                continue
            if a in ("-c", "--format"):
                if idx + 1 >= len(args):
                    erros.append(f"flag 'stat' {a!r} exige string de formato")
                    break
                fmt = args[idx + 1]
                if not _RE_STAT_FORMATO_SEGURO.fullmatch(fmt):
                    erros.append(f"formato 'stat' fora do padrao seguro: {fmt!r}")
                idx += 2
                continue
            if a.startswith("--format="):
                fmt = a.split("=", 1)[1]
                if not _RE_STAT_FORMATO_SEGURO.fullmatch(fmt):
                    erros.append(f"formato 'stat' fora do padrao seguro: {fmt!r}")
                idx += 1
                continue
            if a.startswith("-"):
                erros.append(f"flag nao permitida para 'stat': {a!r}")
                idx += 1
                continue
            if not a.startswith("/"):
                erros.append(f"caminho em 'stat' deve ser absoluto: {a!r}")
            caminhos_st += 1
            idx += 1
        if caminhos_st < 1 or caminhos_st > 16:
            erros.append("'stat' exige de 1 a 16 caminhos absolutos")
        return

    if binario == "cat":
        caminhos_cat = 0
        for a in args:
            if a == "-n":
                continue
            if a == "-" or a.startswith("-"):
                erros.append(f"flag/stdin nao permitido para 'cat': {a!r}")
                continue
            if not a.startswith("/"):
                erros.append(f"caminho em 'cat' deve ser absoluto: {a!r}")
                continue
            if os.path.normpath(a) in _CAT_CAMINHOS_SENSIVEIS_BLOQUEADOS:
                erros.append(f"leitura direta de {a!r} via 'cat' proibida (use 'stat' para permissoes)")
                continue
            caminhos_cat += 1
        if caminhos_cat < 1 or caminhos_cat > 8:
            erros.append("'cat' exige de 1 a 8 caminhos absolutos")
        return

    if binario == "ss":
        if not args:
            erros.append("'ss' exige flags de listagem somente leitura")
            return
        for a in args:
            if not _RE_FLAG_CURTA_SS.fullmatch(a):
                erros.append(f"argumento nao permitido para 'ss': {a!r}")
        return

    if binario == "ps":
        if not args:
            erros.append("'ps' exige argumentos de listagem somente leitura")
            return
        for a in args:
            if not _RE_PS_ARG_SEGURO.fullmatch(a):
                erros.append(f"argumento nao permitido para 'ps': {a!r}")
        return

    if binario == "systemctl":
        if not args:
            erros.append("'systemctl' exige subcomando somente leitura")
            return
        sub = args[0]
        if sub not in _SYSTEMCTL_SUBCOMANDOS_RO:
            erros.append(f"subcomando 'systemctl' fora da allowlist somente leitura: {sub!r}")
            return
        for a in args[1:]:
            if a in _SYSTEMCTL_FLAGS_RO or _RE_SYSTEMCTL_OPT_VALOR.fullmatch(a):
                continue
            if a.startswith("-"):
                erros.append(f"flag nao permitida para 'systemctl': {a!r}")
            elif not re.fullmatch(r"[A-Za-z0-9._@:-]{1,96}", a):
                erros.append(f"unidade 'systemctl' invalida: {a!r}")


def validar_argv_sonda_host(argv: Any) -> Tuple[Optional[Tuple[str, ...]], Tuple[str, ...]]:
    """
    Valida estritamente (fail-closed) um vetor `argv` de sonda declarativa de host.
    Retorna `(argv_tupla, ())` quando válido ou `(None, erros)` quando rejeitado.
    """
    erros: List[str] = []
    if isinstance(argv, str):
        return None, ("argv deve ser lista de strings, nunca string crua de shell",)
    if not isinstance(argv, (list, tuple)) or not argv:
        return None, ("argv obrigatorio como lista nao-vazia de strings",)
    if len(argv) > MAX_ARGV_ITENS:
        return None, (f"argv excede limite de {MAX_ARGV_ITENS} itens",)

    tokens: List[str] = []
    for idx, item in enumerate(argv):
        if not isinstance(item, str):
            erros.append(f"argv[{idx}] deve ser string (recebido {type(item).__name__})")
            continue
        if not item or not item.strip():
            erros.append(f"argv[{idx}] vazio ou apenas espacos")
            continue
        if len(item) > MAX_ARG_LEN:
            erros.append(f"argv[{idx}] excede {MAX_ARG_LEN} chars")
            continue
        meta = _contem_metacaractere_shell(item)
        if meta is not None:
            erros.append(f"argv[{idx}] contem metacaractere proibido {meta!r}: {item!r}")
            continue
        if _contem_path_traversal(item):
            erros.append(f"argv[{idx}] contem path traversal ('..') proibido: {item!r}")
            continue
        tokens.append(item)

    if erros or not tokens:
        return None, tuple(erros or ("argv invalido",))

    binario = tokens[0]
    if "/" in binario or "\\" in binario or not _RE_BINARIO_LIMPO.fullmatch(binario):
        erros.append(f"binario argv[0] deve ser nome canonico simples sem caminho: {binario!r}")
    elif binario not in BINARIOS_HOST_ALLOWLIST:
        erros.append(f"binario '{binario}' fora da BINARIOS_HOST_ALLOWLIST somente leitura")
    else:
        _validar_args_por_binario(binario, tuple(tokens[1:]), erros)

    if erros:
        return None, tuple(erros)
    return tuple(tokens), ()


def resolver_caminhos_fallback_sbin_ssh(argv_canonico: Sequence[str]) -> Tuple[Tuple[str, ...], ...]:
    """
    Resolve, de forma estritamente fail-closed, os caminhos ordenados de fallback
    (`/usr/sbin/<bin>`, `/sbin/<bin>`) para utilitários na allowlist interna
    `_BINARIOS_FALLBACK_SBIN_SSH` (ex.: `getcap` em SSH não-login ou distros pré-usr-merge),
    revalidando primeiro `argv_canonico` por `validar_argv_sonda_host`.
    """
    argv_ok, _ = validar_argv_sonda_host(argv_canonico)
    if argv_ok is None:
        return ()
    bin_base = argv_ok[0]
    if bin_base not in _BINARIOS_FALLBACK_SBIN_SSH:
        return ()
    caminhos = _MAPA_FALLBACKS_SBIN_SSH.get(bin_base, ())
    return tuple((c_fixo, *argv_ok[1:]) for c_fixo in caminhos if c_fixo)


def resolver_caminho_fallback_sbin_ssh(argv_canonico: Sequence[str]) -> Optional[Tuple[str, ...]]:
    """
    Resolve, de forma estritamente fail-closed, o primeiro fallback `/usr/sbin/<bin>` para
    utilitários na allowlist interna `_BINARIOS_FALLBACK_SBIN_SSH` (retrocompatível ADR-042).
    """
    cands = resolver_caminhos_fallback_sbin_ssh(argv_canonico)
    return cands[0] if cands else None


def resolver_argv_fallback_sudo_legado(argv_canonico: Sequence[str]) -> Optional[Tuple[str, ...]]:
    """
    Resolve, de forma fail-closed, o fallback `('sudo', '-l')` exclusivamente a partir da
    receita validada `sudo -n -l` (ou `sudo -l -n`) para suporte a Sudo legado (1.7.x).
    """
    argv_ok, _ = validar_argv_sonda_host(argv_canonico)
    if argv_ok is None:
        return None
    if argv_ok in (("sudo", "-n", "-l"), ("sudo", "-l", "-n")):
        return ("sudo", "-l")
    return None


def _eh_rejeicao_flag_sudo_legado(
    spec: "SondaHostSpec",
    res_term: ResultadoExecucaoTerminal,
) -> bool:
    """Identifica rejeição de flag `-n` por Sudo legado (ex.: Sudo 1.7.4p4 em Debian 6)."""
    if spec.argv not in (("sudo", "-n", "-l"), ("sudo", "-l", "-n")):
        return False
    if getattr(res_term, "bloqueado_por_politica", False) or res_term.timed_out:
        return False
    if res_term.returncode in (None, 0, 127, 255):
        return False
    combinado = f"{res_term.stderr or ''}\n{res_term.stdout or ''}".lower()
    return any(m in combinado for m in _MARCADORES_REJEICAO_FLAG_SUDO_LEGADO)


def _classificar_erro_transporte_ssh(
    res_term: ResultadoExecucaoTerminal,
    *,
    ssh_legado: bool = False,
) -> Tuple[bool, bool, str]:
    """
    Classifica falhas de transporte/handshake/autenticação OpenSSH (`rc=255` ou erro explícito
    do cliente `ssh`), redigindo a saída sob Regra 4 OPSEC e anexando dica acionável de
    `--ssh-legado` quando houver incompatibilidade de algoritmo legado.
    """
    err_raw = (res_term.stderr or "").strip()
    out_raw = (res_term.stdout or "").strip()
    err_low = err_raw.lower()
    comb_low = f"{err_low}\n{out_raw.lower()}"

    eh_ssh_local_ausente = (
        res_term.causa == CausaErroTerminal.BINARY_NOT_FOUND
        and "não localizado no path" in err_low
        and "ssh" in err_low
    )
    eh_marcador_ssh = any(m in comb_low for m in _MARCADORES_ERRO_TRANSPORTE_SSH)
    eh_erro_transporte = (
        res_term.returncode == 255
        or res_term.causa == CausaErroTerminal.NET_REFUSED_OR_DROP
        or eh_ssh_local_ausente
        or eh_marcador_ssh
    )
    if not eh_erro_transporte:
        return False, False, ""

    eh_algoritmo_legado = any(m in comb_low for m in _MARCADORES_ALGORITMO_SSH_LEGADO) or (
        "ssh-rsa" in comb_low and (res_term.returncode == 255 or "offer" in comb_low)
    )
    linhas_err_uteis = [
        ln.strip()
        for ln in (err_raw or "").splitlines()
        if ln.strip() and not ln.strip().lower().startswith("warning: permanently added ")
    ]
    fonte_diag = "\n".join(linhas_err_uteis) if linhas_err_uteis else (err_raw or out_raw)
    diag = redigir_evidencia_host_opsec(fonte_diag, limite=180, colapsar_linhas=True)
    if not diag:
        diag = f"Falha de transporte/autenticacao SSH (rc={res_term.returncode})"
    if eh_algoritmo_legado and not ssh_legado:
        diag = f"{diag} | Dica: alvo SSH legado detectado; reexecute com --ssh-legado."
    return True, eh_algoritmo_legado, diag


@dataclass(frozen=True)
class SondaHostSpec:
    """Contrato imutável e validado de uma sonda declarativa de postura/LPE de host."""

    id: str
    descricao: str
    categoria_lpe: str
    severidade: str
    vetor: str
    tecnica_mitre: str
    argv: Tuple[str, ...]
    timeout_s: float = 4.0
    categoria_evidencia: str = "POSTURA_VERIFICADA"
    regex_evidencia: str = ""
    regex_evidencias: Tuple[str, ...] = ()
    substrings_evidencia: Tuple[str, ...] = ()
    ignorar_caixa: bool = True
    baseline_excluir_basenames: Tuple[str, ...] = ()
    baseline_excluir_substrings: Tuple[str, ...] = ()
    baseline_excluir_regex: str = ""
    codigos_saida_aceitos: Tuple[int, ...] = (0, 1)
    min_linhas_match: int = 1
    origem: str = "catalogo_host_base"
    ativo: bool = True

    def to_dict(self) -> Dict[str, Any]:
        criterios: Dict[str, Any] = {
            "ignorar_caixa": bool(self.ignorar_caixa),
            "codigos_saida_aceitos": [int(c) for c in self.codigos_saida_aceitos],
            "min_linhas_match": int(self.min_linhas_match),
        }
        if self.regex_evidencia:
            criterios["regex_evidencia"] = self.regex_evidencia
        if self.regex_evidencias:
            criterios["regex_evidencias"] = list(self.regex_evidencias)
        if self.substrings_evidencia:
            criterios["substrings_evidencia"] = list(self.substrings_evidencia)
        if self.baseline_excluir_basenames:
            criterios["baseline_excluir_basenames"] = list(self.baseline_excluir_basenames)
        if self.baseline_excluir_substrings:
            criterios["baseline_excluir_substrings"] = list(self.baseline_excluir_substrings)
        if self.baseline_excluir_regex:
            criterios["baseline_excluir_regex"] = self.baseline_excluir_regex
        return {
            "id": self.id,
            "descricao": self.descricao,
            "categoria_lpe": self.categoria_lpe,
            "categoria_evidencia": self.categoria_evidencia,
            "severidade": self.severidade,
            "vetor": self.vetor,
            "tecnica_mitre": self.tecnica_mitre,
            "argv": list(self.argv),
            "timeout_s": float(self.timeout_s),
            "criterios": criterios,
            "origem": self.origem,
            "ativo": bool(self.ativo),
        }


def validar_esquema_sonda_host(raw: Any) -> Tuple[Optional[SondaHostSpec], Tuple[str, ...]]:
    """
    Valida estritamente (fail-closed) uma receita JSON declarativa de host antes de qualquer
    execução. Retorna `(SondaHostSpec, ())` ou `(None, erros)`.
    """
    erros: List[str] = []
    if not isinstance(raw, Mapping):
        return None, ("especificacao de sonda host deve ser um objeto JSON",)

    # Bloqueia explicitamente tentativas de ativar shell ou enviar comando em string crua
    if raw.get("shell") is not None and raw.get("shell") is not False:
        erros.append("campo 'shell' proibido (execucao via shell=True e terminantemente vedada)")
    for campo_proibido in ("comando", "command", "cmd", "script"):
        if campo_proibido in raw:
            erros.append(f"campo '{campo_proibido}' proibido; use exclusivamente lista estruturada 'argv'")

    s_id = str(raw.get("id", "") or "").strip()
    if not _RE_ID_SONDA_HOST.fullmatch(s_id):
        erros.append("id invalido (esperado ^[a-zA-Z0-9._:-]{3,64}$)")

    desc = str(raw.get("descricao", "") or "").strip()
    if not desc or len(desc) > 240:
        erros.append("descricao obrigatoria (1..240 chars)")

    cat_lpe = str(raw.get("categoria_lpe", "") or "").strip().upper()
    if cat_lpe not in CATEGORIAS_LPE_PERMITIDAS:
        erros.append(f"categoria_lpe invalida: {cat_lpe!r}")

    cat_ev = str(raw.get("categoria_evidencia", "POSTURA_VERIFICADA") or "POSTURA_VERIFICADA").strip().upper()
    if cat_ev not in CATEGORIAS_EVIDENCIA_HOST_PERMITIDAS:
        erros.append(f"categoria_evidencia invalida: {cat_ev!r}")

    sev = str(raw.get("severidade", "MEDIA") or "MEDIA").strip().upper()
    if sev not in SEVERIDADES_HOST_PERMITIDAS:
        erros.append(f"severidade invalida: {sev!r}")

    vetor = str(raw.get("vetor", s_id) or s_id).strip()[:64]
    if not vetor or _contem_metacaractere_shell(vetor) is not None:
        erros.append(f"vetor invalido: {vetor!r}")

    mitre = str(raw.get("tecnica_mitre", "") or "").strip().upper()
    if mitre and not _RE_MITRE_TECNICA.fullmatch(mitre):
        erros.append(f"tecnica_mitre invalida: {mitre!r}")

    argv_norm, erros_argv = validar_argv_sonda_host(raw.get("argv"))
    erros.extend(erros_argv)

    timeout_raw = raw.get("timeout_s", 4.0)
    timeout_norm = 4.0
    if isinstance(timeout_raw, bool) or not isinstance(timeout_raw, (int, float)):
        erros.append(f"timeout_s invalido: {timeout_raw!r}")
    else:
        t_val = float(timeout_raw)
        if not math.isfinite(t_val) or not (TIMEOUT_HOST_MIN_S <= t_val <= TIMEOUT_HOST_MAX_S):
            erros.append(
                f"timeout_s fora da faixa segura [{TIMEOUT_HOST_MIN_S}, {TIMEOUT_HOST_MAX_S}]: {timeout_raw!r}"
            )
        else:
            timeout_norm = t_val

    crit_raw = raw.get("criterios")
    if not isinstance(crit_raw, Mapping):
        erros.append("criterios obrigatorio como objeto JSON")
        crit_raw = {}

    regex_unica = _validar_regex_segura(crit_raw.get("regex_evidencia", ""), "criterios.regex_evidencia", erros)

    regex_lista_in = crit_raw.get("regex_evidencias", ())
    regex_lista: List[str] = []
    if regex_lista_in not in (None, (), []):
        if not isinstance(regex_lista_in, (list, tuple)) or len(regex_lista_in) > 12:
            erros.append("criterios.regex_evidencias deve ser lista com ate 12 expressoes")
        else:
            for i_rx, item_rx in enumerate(regex_lista_in):
                v_rx = _validar_regex_segura(item_rx, f"criterios.regex_evidencias[{i_rx}]", erros)
                if v_rx:
                    regex_lista.append(v_rx)

    def _validar_lista_strings(val: Any, campo: str, max_itens: int = 40) -> Tuple[str, ...]:
        if val in (None, (), []):
            return ()
        if not isinstance(val, (list, tuple)):
            erros.append(f"{campo} deve ser lista de strings")
            return ()
        if len(val) > max_itens:
            erros.append(f"{campo} excede {max_itens} itens")
            return ()
        out_l: List[str] = []
        for idx_s, it in enumerate(val):
            if not isinstance(it, str) or not it.strip() or "\x00" in it:
                erros.append(f"{campo}[{idx_s}] deve ser string nao-vazia sem NUL")
            else:
                out_l.append(it.strip()[:120])
        return tuple(out_l)

    subs_ev = _validar_lista_strings(crit_raw.get("substrings_evidencia"), "criterios.substrings_evidencia", 20)
    base_bins = _validar_lista_strings(
        crit_raw.get("baseline_excluir_basenames"), "criterios.baseline_excluir_basenames", 64
    )
    base_subs = _validar_lista_strings(
        crit_raw.get("baseline_excluir_substrings"), "criterios.baseline_excluir_substrings", 40
    )
    base_rx = _validar_regex_segura(
        crit_raw.get("baseline_excluir_regex", ""), "criterios.baseline_excluir_regex", erros
    )

    if not (regex_unica or regex_lista or subs_ev):
        erros.append(
            "criterios exige ao menos um matcher concreto (regex_evidencia, regex_evidencias ou substrings_evidencia)"
        )

    codigos_raw = crit_raw.get("codigos_saida_aceitos", (0, 1))
    codigos_norm: List[int] = []
    if not isinstance(codigos_raw, (list, tuple)) or not codigos_raw:
        erros.append("criterios.codigos_saida_aceitos deve ser lista nao-vazia de inteiros 0..255")
    else:
        for rc in codigos_raw[:16]:
            if isinstance(rc, bool) or not isinstance(rc, int) or not (0 <= rc <= 255):
                erros.append(f"criterios.codigos_saida_aceitos invalido: {rc!r}")
            else:
                codigos_norm.append(int(rc))

    min_linhas_raw = crit_raw.get("min_linhas_match", 1)
    min_linhas = 1
    if isinstance(min_linhas_raw, bool) or not isinstance(min_linhas_raw, int) or not (1 <= min_linhas_raw <= 100):
        erros.append(f"criterios.min_linhas_match invalido (1..100): {min_linhas_raw!r}")
    else:
        min_linhas = int(min_linhas_raw)

    ignorar_caixa_raw = crit_raw.get("ignorar_caixa", True)
    if not isinstance(ignorar_caixa_raw, bool):
        erros.append("criterios.ignorar_caixa deve ser booleano")
        ignorar_caixa = True
    else:
        ignorar_caixa = ignorar_caixa_raw

    ativo_raw = raw.get("ativo", True)
    if not isinstance(ativo_raw, bool):
        erros.append("ativo deve ser booleano")
        ativo = True
    else:
        ativo = ativo_raw

    origem = str(raw.get("origem", "catalogo_host_base") or "catalogo_host_base").strip()[:48]

    if erros or argv_norm is None:
        return None, tuple(erros)

    return (
        SondaHostSpec(
            id=s_id,
            descricao=desc,
            categoria_lpe=cat_lpe,
            categoria_evidencia=cat_ev,
            severidade=sev,
            vetor=vetor,
            tecnica_mitre=mitre,
            argv=argv_norm,
            timeout_s=timeout_norm,
            regex_evidencia=regex_unica,
            regex_evidencias=tuple(regex_lista),
            substrings_evidencia=subs_ev,
            ignorar_caixa=ignorar_caixa,
            baseline_excluir_basenames=base_bins,
            baseline_excluir_substrings=base_subs,
            baseline_excluir_regex=base_rx,
            codigos_saida_aceitos=tuple(codigos_norm),
            min_linhas_match=min_linhas,
            origem=origem,
            ativo=ativo,
        ),
        (),
    )


def carregar_catalogo_sondas_host(
    diretorio: Optional[Path] = None,
    *,
    sonda_ids: Optional[Sequence[str]] = None,
    incluir_inativas: bool = False,
    nythral_ml: Optional[Any] = None,
) -> Tuple[Tuple[SondaHostSpec, ...], Tuple[str, ...]]:
    """
    Carrega e valida estritamente (fail-closed) todas as receitas `.json` do catálogo de host.
    Propaga eventuais erros de esquema para `nythral_ml` quando acoplada (opcional).
    """
    pasta = Path(diretorio) if diretorio is not None else DIRETORIO_SONDAS_HOST_PADRAO
    if not pasta.is_dir():
        return (), (f"Diretorio de catalogo de sondas host inexistente: {pasta}",)

    filtro_ids = {str(sid).strip() for sid in (sonda_ids or ()) if str(sid).strip()} or None
    specs: List[SondaHostSpec] = []
    erros: List[str] = []
    ids_vistos: set[str] = set()

    for arq in sorted(pasta.glob("*.json")):
        try:
            with open(arq, "r", encoding="utf-8") as f:
                dados = json.load(f)
        except (OSError, json.JSONDecodeError) as exc_j:
            erros.append(f"{arq.name}: erro ao ler/decodificar JSON ({exc_j})")
            _notificar_nythral_sonda_host(
                nythral_ml,
                sonda_id=arq.stem,
                categoria_lpe="POSTURA_SISTEMA",
                erro_esquema=True,
            )
            continue

        spec, errs_spec = validar_esquema_sonda_host(dados)
        if spec is None:
            s_id_err = str(dados.get("id", arq.stem)) if isinstance(dados, Mapping) else arq.stem
            erros.append(f"{arq.name}: esquema invalido ({'; '.join(errs_spec)})")
            _notificar_nythral_sonda_host(
                nythral_ml,
                sonda_id=s_id_err,
                categoria_lpe=(
                    str(dados.get("categoria_lpe", "POSTURA_SISTEMA"))
                    if isinstance(dados, Mapping)
                    else "POSTURA_SISTEMA"
                ),
                erro_esquema=True,
            )
            continue

        if spec.id in ids_vistos:
            erros.append(f"{arq.name}: id duplicado no catalogo ({spec.id!r})")
            continue
        ids_vistos.add(spec.id)

        if not incluir_inativas and not spec.ativo:
            continue
        if filtro_ids is not None and spec.id not in filtro_ids:
            continue
        specs.append(spec)

    return tuple(specs), tuple(erros)


def construir_assinatura_nythral_host(sonda_id: str, categoria_lpe: str) -> Dict[str, Any]:
    """
    Constrói assinatura estrutural inequívoca (`metodo="HOST"`, prefixo `host_`) para
    registrar sondas declarativas de host na `MotorMLFerramentasNythral` sem qualquer
    colisão com sondas Web HTTP (`GET`/`POST`/etc.) e sem duplicação `host_host_`.
    """
    cat_slug = (
        re.sub(r"[^a-z0-9_]+", "_", str(categoria_lpe or "postura").strip().lower()).strip("_")
        or "postura"
    )
    while cat_slug.startswith("host_"):
        cat_slug = cat_slug[5:].lstrip("_")
    cat_slug = (cat_slug[:35].rstrip("_")) or "postura"

    sid_slug = (
        re.sub(r"[^a-z0-9_]+", "_", str(sonda_id or "sonda").strip().lower()).strip("_")
        or "sonda"
    )
    while sid_slug.startswith("host_"):
        sid_slug = sid_slug[5:].lstrip("_")
    sid_slug = (sid_slug[:35].rstrip("_")) or "sonda"

    return {
        "metodo": "HOST",
        "eh_multistep": False,
        "usa_response_diff": False,
        "usa_extracao_var": False,
        "tipo_criterio": f"host_{cat_slug}",
        "classe_rota": f"host_{sid_slug}",
        "usa_autenticacao": False,
    }


def _notificar_nythral_sonda_host(
    nythral_ml: Optional[Any],
    *,
    sonda_id: str,
    categoria_lpe: str,
    prova_confirmada: bool = False,
    erro_esquema: bool = False,
    negacao_politica: bool = False,
) -> None:
    """Gancho opcional e seguro para registrar telemetria de sonda host na Nythral (nunca quebra se None)."""
    if nythral_ml is None:
        return
    motor_ny = getattr(nythral_ml, "ml_ferramentas", nythral_ml)
    reg_fn = getattr(motor_ny, "registrar_resultado_sonda_padrao", None)
    if not callable(reg_fn):
        return
    assinatura = construir_assinatura_nythral_host(sonda_id=sonda_id, categoria_lpe=categoria_lpe)
    try:
        reg_fn(
            assinatura,
            prova_confirmada=bool(prova_confirmada),
            erro_esquema=bool(erro_esquema),
            negacao_politica=bool(negacao_politica),
            status_http=0,
        )
    except Exception as exc_ny:
        logger.debug("[HOST-DECLARATIVO] Falha ao reportar telemetria para Nythral: %s", exc_ny)


@dataclass(frozen=True)
class ProvaHostVerificada:
    """Prova imutável, verificável e OPSEC-redigida de achado declarativo de host (Regra 4)."""

    prova_id: str
    sonda_id: str
    categoria_lpe: str
    categoria_evidencia: str
    severidade: str
    vetor: str
    tecnica_mitre: str
    alvo: str
    modo_execucao: str
    comando_sanitizado: str
    returncode: int
    amostra_evidencia: str
    linhas_evidencia: Tuple[str, ...]
    total_matches: int
    sha256_evidencia: str
    verificada: bool
    coletado_em: str

    @property
    def evidencia_sha256(self) -> str:
        return self.sha256_evidencia

    def to_dict(self) -> Dict[str, Any]:
        return {
            "prova_id": self.prova_id,
            "sonda_id": self.sonda_id,
            "categoria_lpe": self.categoria_lpe,
            "categoria_evidencia": self.categoria_evidencia,
            "severidade": self.severidade,
            "vetor": self.vetor,
            "tecnica_mitre": self.tecnica_mitre,
            "alvo": self.alvo,
            "modo_execucao": self.modo_execucao,
            "comando_sanitizado": self.comando_sanitizado,
            "returncode": int(self.returncode),
            "amostra_evidencia": self.amostra_evidencia,
            "linhas_evidencia": list(self.linhas_evidencia),
            "total_matches": int(self.total_matches),
            "sha256_evidencia": self.sha256_evidencia,
            "verificada": bool(self.verificada),
            "coletado_em": self.coletado_em,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ProvaHostVerificada":
        return cls(
            prova_id=str(raw.get("prova_id", "")),
            sonda_id=str(raw.get("sonda_id", "")),
            categoria_lpe=str(raw.get("categoria_lpe", "POSTURA_SISTEMA")),
            categoria_evidencia=str(raw.get("categoria_evidencia", "POSTURA_VERIFICADA")),
            severidade=str(raw.get("severidade", "MEDIA")),
            vetor=str(raw.get("vetor", "")),
            tecnica_mitre=str(raw.get("tecnica_mitre", "")),
            alvo=str(raw.get("alvo", "local")),
            modo_execucao=str(raw.get("modo_execucao", "LOCAL_OS")),
            comando_sanitizado=str(raw.get("comando_sanitizado", "")),
            returncode=int(raw.get("returncode", 0) or 0),
            amostra_evidencia=str(raw.get("amostra_evidencia", "")),
            linhas_evidencia=tuple(str(x) for x in raw.get("linhas_evidencia", ())),
            total_matches=int(raw.get("total_matches", 0) or 0),
            sha256_evidencia=str(raw.get("sha256_evidencia", raw.get("evidencia_sha256", ""))),
            verificada=bool(raw.get("verificada", False)),
            coletado_em=str(raw.get("coletado_em", "")),
        )


@dataclass(frozen=True)
class ResultadoExecucaoSondaHost:
    """Resultado determinístico da avaliação de uma única sonda declarativa de host."""

    sonda_id: str
    alvo: str
    modo_execucao: str
    permitido_politica: bool
    motivo_politica: str
    executada: bool
    confirmada: bool
    status: str  # CONFIRMADA | SEM_ACHADO | BLOQUEADA_POLITICA | ESQUEMA_INVALIDO | BINARIO_AUSENTE | ERRO_CONEXAO_SSH | ERRO_EXECUCAO
    returncode: Optional[int]
    duracao_ms: float
    prova: Optional[ProvaHostVerificada]
    detalhe: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sonda_id": self.sonda_id,
            "alvo": self.alvo,
            "modo_execucao": self.modo_execucao,
            "permitido_politica": bool(self.permitido_politica),
            "motivo_politica": self.motivo_politica,
            "executada": bool(self.executada),
            "confirmada": bool(self.confirmada),
            "status": self.status,
            "returncode": int(self.returncode) if self.returncode is not None else None,
            "duracao_ms": round(float(self.duracao_ms), 2),
            "prova": self.prova.to_dict() if self.prova is not None else None,
            "detalhe": self.detalhe,
        }


@dataclass(frozen=True)
class ResultadoMotorHostDeclarativo:
    """Resumo agregado de uma execução de catálogo no `HostProbeRunner`."""

    alvo: str
    modo_execucao: str
    permitido_politica: bool
    motivo_politica: str
    provas: Tuple[ProvaHostVerificada, ...]
    resultados_sondas: Tuple[ResultadoExecucaoSondaHost, ...]
    sondas_carregadas: int
    sondas_executadas: int
    processos_executados: int
    sondas_bloqueadas_politica: int
    sondas_binario_ausente: int
    esquemas_invalidos: int
    erros: Tuple[str, ...]
    duracao_ms: float
    sondas_erro_conexao: int = 0

    @property
    def total_provas_verificadas(self) -> int:
        return sum(1 for p in self.provas if p.verificada and len(p.sha256_evidencia) == 64)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alvo": self.alvo,
            "modo_execucao": self.modo_execucao,
            "permitido_politica": bool(self.permitido_politica),
            "motivo_politica": self.motivo_politica,
            "provas": [p.to_dict() for p in self.provas],
            "total_provas_verificadas": self.total_provas_verificadas,
            "resultados_sondas": [r.to_dict() for r in self.resultados_sondas],
            "sondas_carregadas": int(self.sondas_carregadas),
            "sondas_executadas": int(self.sondas_executadas),
            "processos_executados": int(self.processos_executados),
            "sondas_bloqueadas_politica": int(self.sondas_bloqueadas_politica),
            "sondas_binario_ausente": int(self.sondas_binario_ausente),
            "sondas_erro_conexao": int(self.sondas_erro_conexao),
            "esquemas_invalidos": int(self.esquemas_invalidos),
            "erros": list(self.erros),
            "duracao_ms": round(float(self.duracao_ms), 2),
        }

    def resumo_compacto(self) -> Dict[str, Any]:
        """Retorna resumo estruturado leve próprio para anexar em `PosturaInternaSnapshot`."""
        return {
            "alvo": self.alvo,
            "modo_execucao": self.modo_execucao,
            "permitido_politica": bool(self.permitido_politica),
            "motivo_politica": self.motivo_politica,
            "sondas_carregadas": int(self.sondas_carregadas),
            "sondas_executadas": int(self.sondas_executadas),
            "processos_executados": int(self.processos_executados),
            "total_provas_verificadas": self.total_provas_verificadas,
            "sondas_bloqueadas_politica": int(self.sondas_bloqueadas_politica),
            "sondas_binario_ausente": int(self.sondas_binario_ausente),
            "sondas_erro_conexao": int(self.sondas_erro_conexao),
            "esquemas_invalidos": int(self.esquemas_invalidos),
            "erros": list(self.erros[:16]),
            "duracao_ms": round(float(self.duracao_ms), 2),
        }


def _linha_excluida_por_baseline(linha: str, spec: SondaHostSpec, rx_base: Optional[re.Pattern[str]]) -> bool:
    ln = linha.strip()
    if not ln:
        return True
    if spec.baseline_excluir_basenames:
        # Extrai token de caminho (primeiro ou último campo iniciando com '/')
        cand_paths = [tok for tok in ln.split() if tok.startswith("/")]
        for cp in cand_paths:
            base = os.path.basename(cp.rstrip("/")).strip()
            if base in spec.baseline_excluir_basenames:
                return True
        if os.path.basename(ln.rstrip("/")) in spec.baseline_excluir_basenames:
            return True
    if spec.baseline_excluir_substrings:
        ln_cmp = ln.lower() if spec.ignorar_caixa else ln
        for sub in spec.baseline_excluir_substrings:
            sub_cmp = sub.lower() if spec.ignorar_caixa else sub
            if sub_cmp in ln_cmp:
                return True
    if rx_base is not None and rx_base.search(ln):
        return True
    return False


def _avaliar_saida_sonda_host(
    spec: SondaHostSpec,
    stdout_bruto: str,
) -> Tuple[Tuple[str, ...], int]:
    """
    Aplica filtros de baseline e matchers determinísticos sobre o stdout bruto em RAM,
    retornando exclusivamente as linhas casadas JÁ redigidas por `redigir_evidencia_host_opsec`.
    """
    if not stdout_bruto or not stdout_bruto.strip():
        return (), 0

    flags_re = re.IGNORECASE if spec.ignorar_caixa else 0
    rx_list: List[re.Pattern[str]] = []
    if spec.regex_evidencia:
        rx_list.append(re.compile(spec.regex_evidencia, flags_re))
    for rx_s in spec.regex_evidencias:
        rx_list.append(re.compile(rx_s, flags_re))
    rx_base = re.compile(spec.baseline_excluir_regex, flags_re) if spec.baseline_excluir_regex else None

    linhas_casadas_redigidas: List[str] = []
    total_matches = 0
    dentro_pem = False
    for ln in stdout_bruto.splitlines():
        ln_s = ln.strip()
        if not ln_s:
            continue
        if dentro_pem:
            if _RE_PEM_RODAPE.search(ln_s):
                dentro_pem = False
            continue
        if _RE_PEM_CABECALHO.search(ln_s):
            dentro_pem = not bool(_RE_PEM_RODAPE.search(ln_s))
            if not _linha_excluida_por_baseline(ln_s, spec, rx_base):
                casou_pem = any(rx.search(ln_s) for rx in rx_list)
                if not casou_pem and spec.substrings_evidencia:
                    ln_cmp = ln_s.lower() if spec.ignorar_caixa else ln_s
                    casou_pem = any(
                        (sub.lower() if spec.ignorar_caixa else sub) in ln_cmp
                        for sub in spec.substrings_evidencia
                    )
                if casou_pem:
                    total_matches += 1
                    if (
                        "[CHAVE_PRIVADA_REDIGIDA_OPSEC]" not in linhas_casadas_redigidas
                        and len(linhas_casadas_redigidas) < MAX_LINHAS_EVIDENCIA
                    ):
                        linhas_casadas_redigidas.append("[CHAVE_PRIVADA_REDIGIDA_OPSEC]")
            continue

        if _linha_excluida_por_baseline(ln_s, spec, rx_base):
            continue
        casou = False
        for rx in rx_list:
            if rx.search(ln_s):
                casou = True
                break
        if not casou and spec.substrings_evidencia:
            ln_cmp = ln_s.lower() if spec.ignorar_caixa else ln_s
            for sub in spec.substrings_evidencia:
                sub_cmp = sub.lower() if spec.ignorar_caixa else sub
                if sub_cmp in ln_cmp:
                    casou = True
                    break
        if casou:
            total_matches += 1
            if len(linhas_casadas_redigidas) < MAX_LINHAS_EVIDENCIA:
                ln_limpa = redigir_evidencia_host_opsec(
                    ln_s,
                    limite=MAX_CHARS_LINHA_EVIDENCIA,
                    colapsar_linhas=True,
                )
                if ln_limpa and ln_limpa not in linhas_casadas_redigidas:
                    linhas_casadas_redigidas.append(ln_limpa)

    if total_matches < spec.min_linhas_match:
        return (), total_matches

    return tuple(linhas_casadas_redigidas), total_matches


def _construir_prova_host(
    spec: SondaHostSpec,
    *,
    alvo: str,
    modo_execucao: str,
    returncode: int,
    linhas_evidencia_redigidas: Tuple[str, ...],
    total_matches: int,
    comando_executado: Optional[Sequence[str]] = None,
) -> ProvaHostVerificada:
    """Constrói `ProvaHostVerificada` imutável com `sha256_evidencia` determinístico e Regra 4."""
    argv_cmd = tuple(comando_executado) if comando_executado else spec.argv
    comando_sanitizado = redigir_evidencia_host_opsec(" ".join(argv_cmd), limite=240, colapsar_linhas=True)
    amostra_redigida = redigir_evidencia_host_opsec(
        " | ".join(linhas_evidencia_redigidas),
        limite=MAX_CHARS_AMOSTRA_EVIDENCIA,
        colapsar_linhas=True,
    )
    payload_canonico = json.dumps(
        {
            "sonda_id": spec.id,
            "categoria_lpe": spec.categoria_lpe,
            "severidade": spec.severidade,
            "vetor": spec.vetor,
            "alvo": alvo,
            "modo_execucao": modo_execucao,
            "comando_sanitizado": comando_sanitizado,
            "returncode": int(returncode),
            "amostra_evidencia": amostra_redigida,
            "linhas_evidencia": list(linhas_evidencia_redigidas),
            "total_matches": int(total_matches),
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    sha256_ev = calcular_sha256_evidencia_host(payload_canonico)
    prova_id = f"host-{spec.id}-{sha256_ev[:12]}"
    agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return ProvaHostVerificada(
        prova_id=prova_id,
        sonda_id=spec.id,
        categoria_lpe=spec.categoria_lpe,
        categoria_evidencia=spec.categoria_evidencia,
        severidade=spec.severidade,
        vetor=spec.vetor,
        tecnica_mitre=spec.tecnica_mitre,
        alvo=alvo,
        modo_execucao=modo_execucao,
        comando_sanitizado=comando_sanitizado,
        returncode=int(returncode),
        amostra_evidencia=amostra_redigida,
        linhas_evidencia=linhas_evidencia_redigidas,
        total_matches=int(total_matches),
        sha256_evidencia=sha256_ev,
        verificada=True,
        coletado_em=agora,
    )


class HostProbeRunner:
    """
    Executor declarativo fail-closed de sondas de postura/LPE em Linux (ADR-041 Etapa 2).

    Invariantes de segurança:
    - Exige `PolicyEngine` ativo e válido em toda avaliação; `None`, objeto sem `.avaliar`,
      porta booleana, exceção SQLite real ou `DENY` abortam com **0 processos** executados.
    - Zero flags públicas de bypass.
    - Toda execução local passa pelo `TerminalToolHarness` e toda execução remota passa
      pelo transporte SSH validado do `ConectorInternoServidor` (nunca `shell=True`).
    - Disciplina estrita de cota (`consumir_cota=False` em pré-cheques; 1 único débito
      por sonda executada).
    """

    def __init__(
        self,
        policy_engine: Optional[PolicyEngine],
        *,
        harness: Optional[TerminalToolHarness] = None,
        conector_ssh: Optional[Any] = None,
        diretorio_sondas: Optional[Path] = None,
        nome_ferramenta: str = "host_declarativo",
        timeout_padrao_s: float = 4.0,
        nythral_ml: Optional[Any] = None,
    ) -> None:
        self.policy_engine = policy_engine
        self._harness_externo = harness
        self._harness_interno: Optional[TerminalToolHarness] = None
        self.conector_ssh = conector_ssh
        self.diretorio_sondas: Path = (
            Path(diretorio_sondas) if diretorio_sondas is not None else DIRETORIO_SONDAS_HOST_PADRAO
        )
        self.nome_ferramenta: str = str(nome_ferramenta or "host_declarativo").strip() or "host_declarativo"
        self.timeout_padrao_s: float = max(
            TIMEOUT_HOST_MIN_S, min(TIMEOUT_HOST_MAX_S, float(timeout_padrao_s))
        )
        self.nythral_ml = nythral_ml

    def _obter_harness(self) -> TerminalToolHarness:
        if self._harness_externo is not None:
            return self._harness_externo
        if self._harness_interno is None:
            self._harness_interno = TerminalToolHarness(policy_engine=self.policy_engine)
        else:
            self._harness_interno.policy_engine = self.policy_engine
        return self._harness_interno

    def _avaliar_politica(
        self,
        *,
        alvo_recurso: str,
        ferramenta: str,
        porta: Optional[int],
        consumir_cota: bool,
        acao_auditoria: str,
        origem: str,
    ) -> Tuple[bool, str, Optional[Any]]:
        return avaliar_politica_fail_closed(
            self.policy_engine,
            alvo_recurso=alvo_recurso,
            ferramenta=ferramenta,
            porta=porta,
            modo="cli",
            consumir_cota=consumir_cota,
            auditar_negacao=True,
            acao_auditoria=acao_auditoria,
            origem=origem,
        )

    def executar_sonda(
        self,
        spec_ou_raw: Any,
        *,
        alvo_recurso: str = "local",
        porta: Optional[int] = None,
        ssh_config: Optional[Any] = None,
        consumir_cota: bool = True,
        nythral_ml: Optional[Any] = None,
    ) -> ResultadoExecucaoSondaHost:
        """Executa uma única sonda declarativa de host sob governança fail-closed."""
        t0 = time.perf_counter()
        ny_eff = nythral_ml if nythral_ml is not None else self.nythral_ml
        modo_exec = "SSH_BATCHMODE" if ssh_config is not None else "LOCAL_OS"

        # 1. Validação fail-closed do contrato/esquema antes de qualquer decisão ou spawn
        if isinstance(spec_ou_raw, SondaHostSpec):
            argv_ok, errs_argv = validar_argv_sonda_host(spec_ou_raw.argv)
            if argv_ok is None:
                _notificar_nythral_sonda_host(
                    ny_eff,
                    sonda_id=spec_ou_raw.id,
                    categoria_lpe=spec_ou_raw.categoria_lpe,
                    erro_esquema=True,
                )
                return ResultadoExecucaoSondaHost(
                    sonda_id=spec_ou_raw.id,
                    alvo=str(alvo_recurso or "local"),
                    modo_execucao=modo_exec,
                    permitido_politica=False,
                    motivo_politica="ESQUEMA_INVALIDO",
                    executada=False,
                    confirmada=False,
                    status="ESQUEMA_INVALIDO",
                    returncode=None,
                    duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    prova=None,
                    detalhe=redigir_evidencia_host_opsec("; ".join(errs_argv), limite=240, colapsar_linhas=True),
                )
            spec = spec_ou_raw
        else:
            spec_val, errs_val = validar_esquema_sonda_host(spec_ou_raw)
            if spec_val is None:
                s_id_err = (
                    str(spec_ou_raw.get("id", "sonda_invalida"))
                    if isinstance(spec_ou_raw, Mapping)
                    else "sonda_invalida"
                )
                _notificar_nythral_sonda_host(
                    ny_eff,
                    sonda_id=s_id_err,
                    categoria_lpe="POSTURA_SISTEMA",
                    erro_esquema=True,
                )
                return ResultadoExecucaoSondaHost(
                    sonda_id=s_id_err,
                    alvo=str(alvo_recurso or "local"),
                    modo_execucao=modo_exec,
                    permitido_politica=False,
                    motivo_politica="ESQUEMA_INVALIDO",
                    executada=False,
                    confirmada=False,
                    status="ESQUEMA_INVALIDO",
                    returncode=None,
                    duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    prova=None,
                    detalhe=redigir_evidencia_host_opsec("; ".join(errs_val), limite=240, colapsar_linhas=True),
                )
            spec = spec_val

        # Normaliza alvo/porta efetivos preservando validação de porta booleana no PDP
        porta_eff: Optional[int] = porta
        alvo_eff = str(alvo_recurso or "local").strip() or "local"
        if ssh_config is not None:
            if porta_eff is None:
                porta_eff = getattr(ssh_config, "porta", 22)
            host_ssh = str(getattr(ssh_config, "host", "") or "").strip()
            usr_ssh = str(getattr(ssh_config, "usuario", "") or "").strip()
            if host_ssh:
                alvo_eff = (
                    f"{usr_ssh}@{host_ssh}:{porta_eff}" if usr_ssh else f"{host_ssh}:{porta_eff}"
                )

        ferr_exec = "ssh" if ssh_config is not None else spec.argv[0]

        # 2. Pré-cheque fail-closed da ferramenta do motor (`consumir_cota=False`)
        ok_runner, mot_runner, dec_runner = self._avaliar_politica(
            alvo_recurso=alvo_eff,
            ferramenta=self.nome_ferramenta,
            porta=porta_eff,
            consumir_cota=False,
            acao_auditoria="SONDA_HOST_DECLARATIVA_BLOQUEADA",
            origem=f"HostProbeRunner.executar_sonda:{spec.id}:runner",
        )
        if not ok_runner:
            _notificar_nythral_sonda_host(
                ny_eff,
                sonda_id=spec.id,
                categoria_lpe=spec.categoria_lpe,
                negacao_politica=True,
            )
            return ResultadoExecucaoSondaHost(
                sonda_id=spec.id,
                alvo=alvo_eff,
                modo_execucao=modo_exec,
                permitido_politica=False,
                motivo_politica=mot_runner,
                executada=False,
                confirmada=False,
                status="BLOQUEADA_POLITICA",
                returncode=None,
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                prova=None,
                detalhe=f"Bloqueada pelo PolicyEngine ({self.nome_ferramenta}): {mot_runner}",
            )

        # 3. Pré-cheque fail-closed do binário específico (`consumir_cota=False`)
        ok_bin, mot_bin, dec_bin = self._avaliar_politica(
            alvo_recurso=alvo_eff,
            ferramenta=ferr_exec,
            porta=porta_eff,
            consumir_cota=False,
            acao_auditoria="SONDA_HOST_DECLARATIVA_BLOQUEADA",
            origem=f"HostProbeRunner.executar_sonda:{spec.id}:binario",
        )
        if not ok_bin:
            _notificar_nythral_sonda_host(
                ny_eff,
                sonda_id=spec.id,
                categoria_lpe=spec.categoria_lpe,
                negacao_politica=True,
            )
            return ResultadoExecucaoSondaHost(
                sonda_id=spec.id,
                alvo=alvo_eff,
                modo_execucao=modo_exec,
                permitido_politica=False,
                motivo_politica=mot_bin,
                executada=False,
                confirmada=False,
                status="BLOQUEADA_POLITICA",
                returncode=None,
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                prova=None,
                detalhe=f"Bloqueada pelo PolicyEngine ({ferr_exec}): {mot_bin}",
            )

        # 4. Preparação de transporte (local ou SSH governado via ConectorInternoServidor)
        ask_dir: Optional[str] = None
        env_exec: Optional[Dict[str, str]] = None
        argv_exec: Tuple[str, ...] = spec.argv
        argv_remoto_efetivo: Tuple[str, ...] = spec.argv
        timeout_exec = float(spec.timeout_s or self.timeout_padrao_s)

        try:
            if ssh_config is not None:
                conector = self.conector_ssh
                montar_fn = getattr(conector, "montar_argv_ssh_comando_validado", None)
                if conector is None or not callable(montar_fn):
                    return ResultadoExecucaoSondaHost(
                        sonda_id=spec.id,
                        alvo=alvo_eff,
                        modo_execucao=modo_exec,
                        permitido_politica=False,
                        motivo_politica="TRANSPORTE_SSH_INDISPONIVEL",
                        executada=False,
                        confirmada=False,
                        status="ERRO_EXECUCAO",
                        returncode=None,
                        duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                        prova=None,
                        detalhe="Execucao remota exige ConectorInternoServidor com transporte SSH validado.",
                    )
                argv_exec = tuple(montar_fn(ssh_config, spec.argv))
                timeout_exec = max(timeout_exec, float(getattr(ssh_config, "connect_timeout_s", 5)) + 2.0)
                resolver_pw = getattr(conector, "_resolver_senha_ssh", None)
                criar_ask = getattr(conector, "_criar_askpass_efemero", None)
                if callable(resolver_pw) and callable(criar_ask):
                    senha_eff = resolver_pw(ssh_config)
                    if senha_eff is not None:
                        ask_dir, ask_script = criar_ask(senha_eff)
                        env_exec = {
                            "SSH_ASKPASS": ask_script,
                            "SSH_ASKPASS_REQUIRE": "force",
                            "DISPLAY": "hivemind:0",
                        }

            # 5. Disciplina de cota única (evita dupla contagem entre motor e binário)
            consumir_no_harness = bool(consumir_cota)
            if consumir_cota:
                regra_r = getattr(dec_runner, "regra_aplicada", None)
                regra_b = getattr(dec_bin, "regra_aplicada", None)
                rate_r = int(getattr(dec_runner, "rate_limit_efetivo", 0) or 0)
                rate_b = int(getattr(dec_bin, "rate_limit_efetivo", 0) or 0)
                if regra_r != regra_b and rate_r > 0 and rate_b == 0:
                    ok_cota_r, mot_cota_r, _ = self._avaliar_politica(
                        alvo_recurso=alvo_eff,
                        ferramenta=self.nome_ferramenta,
                        porta=porta_eff,
                        consumir_cota=True,
                        acao_auditoria="SONDA_HOST_DECLARATIVA_BLOQUEADA",
                        origem=f"HostProbeRunner.executar_sonda:{spec.id}:cota_runner",
                    )
                    if not ok_cota_r:
                        return ResultadoExecucaoSondaHost(
                            sonda_id=spec.id,
                            alvo=alvo_eff,
                            modo_execucao=modo_exec,
                            permitido_politica=False,
                            motivo_politica=mot_cota_r,
                            executada=False,
                            confirmada=False,
                            status="BLOQUEADA_POLITICA",
                            returncode=None,
                            duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            prova=None,
                            detalhe=f"Cota excedida ({self.nome_ferramenta}): {mot_cota_r}",
                        )
                    consumir_no_harness = False

            harness = self._obter_harness()
            conector_fb = self.conector_ssh
            montar_sbin_fn = getattr(
                conector_fb, "montar_argv_ssh_fallback_sbin_validado", None
            )
            montar_sudo_fn = getattr(
                conector_fb, "montar_argv_ssh_fallback_sudo_legado_validado", None
            )
            fallbacks_sbin = (
                resolver_caminhos_fallback_sbin_ssh(spec.argv)
                if spec.argv[0] in _BINARIOS_FALLBACK_SBIN_SSH
                else ()
            )
            argv_sudo_fb = resolver_argv_fallback_sudo_legado(spec.argv)

            elegivel_retry_sbin_ssh = bool(
                ssh_config is not None
                and callable(montar_sbin_fn)
                and bool(fallbacks_sbin)
            )
            elegivel_retry_sudo = bool(
                argv_sudo_fb is not None
                and (ssh_config is None or callable(montar_sudo_fn))
            )
            elegivel_retry_controlado = elegivel_retry_sbin_ssh or elegivel_retry_sudo

            # Quando elegível a retry controlado (`/usr/sbin` -> `/sbin` em SSH ou `sudo -l` legado),
            # adia o débito único da cota para o desfecho final da sonda (evita falso
            # `RATE_LIMIT_EXCEDIDO` sob `rate_limit_por_min=1` sem relaxar o PDP fail-closed).
            consumir_tentativa_1 = False if elegivel_retry_controlado else consumir_no_harness
            res_term: ResultadoExecucaoTerminal = harness.executar_comando(
                argv_exec,
                timeout_s=timeout_exec,
                env_extra=env_exec,
                alvo_recurso=alvo_eff,
                porta=porta_eff,
                consumir_cota=consumir_tentativa_1,
                ferramenta_politica=ferr_exec,
                modo_politica="cli",
            )
            eh_err_ssh_t1 = (
                ssh_config is not None
                and _classificar_erro_transporte_ssh(
                    res_term,
                    ssh_legado=bool(getattr(ssh_config, "ssh_legado", False)),
                )[0]
            )
            if (
                elegivel_retry_controlado
                and not getattr(res_term, "bloqueado_por_politica", False)
                and not eh_err_ssh_t1
            ):
                precisa_retry_sbin = (
                    elegivel_retry_sbin_ssh
                    and (
                        res_term.causa == CausaErroTerminal.BINARY_NOT_FOUND
                        or res_term.returncode == 127
                    )
                    and "não localizado no path" not in (res_term.stderr or "").lower()
                )
                if precisa_retry_sbin and callable(montar_sbin_fn):
                    for idx_fb, argv_fb in enumerate(fallbacks_sbin):
                        argv_tent = tuple(
                            montar_sbin_fn(ssh_config, spec.argv, indice_fallback=idx_fb)
                        )
                        res_retry = harness.executar_comando(
                            argv_tent,
                            timeout_s=timeout_exec,
                            env_extra=env_exec,
                            alvo_recurso=alvo_eff,
                            porta=porta_eff,
                            consumir_cota=False,
                            ferramenta_politica=ferr_exec,
                            modo_politica="cli",
                        )
                        res_term = res_retry
                        if getattr(res_term, "bloqueado_por_politica", False):
                            break
                        if _classificar_erro_transporte_ssh(
                            res_term,
                            ssh_legado=bool(getattr(ssh_config, "ssh_legado", False)),
                        )[0]:
                            break
                        if (
                            res_term.causa != CausaErroTerminal.BINARY_NOT_FOUND
                            and res_term.returncode != 127
                        ):
                            argv_remoto_efetivo = argv_fb
                            break
                elif elegivel_retry_sudo and argv_sudo_fb is not None and _eh_rejeicao_flag_sudo_legado(spec, res_term):
                    if ssh_config is not None and callable(montar_sudo_fn):
                        argv_sudo_exec = tuple(montar_sudo_fn(ssh_config, spec.argv))
                        res_sudo_fb = harness.executar_comando(
                            argv_sudo_exec,
                            timeout_s=timeout_exec,
                            env_extra=env_exec,
                            alvo_recurso=alvo_eff,
                            porta=porta_eff,
                            consumir_cota=False,
                            ferramenta_politica=ferr_exec,
                            modo_politica="cli",
                        )
                    else:
                        res_sudo_fb = harness.executar_comando(
                            argv_sudo_fb,
                            timeout_s=timeout_exec,
                            env_extra=None,
                            alvo_recurso=alvo_eff,
                            porta=porta_eff,
                            consumir_cota=False,
                            ferramenta_politica=ferr_exec,
                            modo_politica="cli",
                            preservar_argv_sudo=True,
                        )
                    res_term = res_sudo_fb
                    if (
                        not getattr(res_term, "bloqueado_por_politica", False)
                        and not res_term.timed_out
                        and (
                            ssh_config is None
                            or not _classificar_erro_transporte_ssh(
                                res_term,
                                ssh_legado=bool(getattr(ssh_config, "ssh_legado", False)),
                            )[0]
                        )
                    ):
                        argv_remoto_efetivo = argv_sudo_fb

            if (
                elegivel_retry_controlado
                and consumir_no_harness
                and not getattr(res_term, "bloqueado_por_politica", False)
            ):
                self._avaliar_politica(
                    alvo_recurso=alvo_eff,
                    ferramenta=ferr_exec,
                    porta=porta_eff,
                    consumir_cota=True,
                    acao_auditoria="SONDA_HOST_DECLARATIVA_BLOQUEADA",
                    origem=f"HostProbeRunner.executar_sonda:{spec.id}:cota_binario",
                )
        except ValueError as exc_val:
            return ResultadoExecucaoSondaHost(
                sonda_id=spec.id,
                alvo=alvo_eff,
                modo_execucao=modo_exec,
                permitido_politica=False,
                motivo_politica="VALIDACAO_TRANSPORTE_REJEITADA",
                executada=False,
                confirmada=False,
                status="ESQUEMA_INVALIDO",
                returncode=None,
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                prova=None,
                detalhe=redigir_evidencia_host_opsec(str(exc_val), limite=240, colapsar_linhas=True),
            )
        finally:
            if ask_dir is not None and self.conector_ssh is not None:
                limpar_ask = getattr(self.conector_ssh, "_limpar_askpass_efemero", None)
                if callable(limpar_ask):
                    limpar_ask(ask_dir)

        lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if getattr(res_term, "bloqueado_por_politica", False):
            mot_h = str(getattr(res_term, "motivo_politica", "") or "NEGADO_POR_POLITICA")
            _notificar_nythral_sonda_host(
                ny_eff,
                sonda_id=spec.id,
                categoria_lpe=spec.categoria_lpe,
                negacao_politica=True,
            )
            return ResultadoExecucaoSondaHost(
                sonda_id=spec.id,
                alvo=alvo_eff,
                modo_execucao=modo_exec,
                permitido_politica=False,
                motivo_politica=mot_h,
                executada=False,
                confirmada=False,
                status="BLOQUEADA_POLITICA",
                returncode=res_term.returncode,
                duracao_ms=lat_ms,
                prova=None,
                detalhe=f"Bloqueada pelo TerminalToolHarness: {mot_h}",
            )

        if ssh_config is not None:
            eh_err_ssh, _, diag_ssh = _classificar_erro_transporte_ssh(
                res_term,
                ssh_legado=bool(getattr(ssh_config, "ssh_legado", False)),
            )
            if eh_err_ssh:
                return ResultadoExecucaoSondaHost(
                    sonda_id=spec.id,
                    alvo=alvo_eff,
                    modo_execucao=modo_exec,
                    permitido_politica=True,
                    motivo_politica=mot_bin,
                    executada=False,
                    confirmada=False,
                    status="ERRO_CONEXAO_SSH",
                    returncode=res_term.returncode,
                    duracao_ms=lat_ms,
                    prova=None,
                    detalhe=diag_ssh,
                )

        if res_term.causa == CausaErroTerminal.BINARY_NOT_FOUND:
            return ResultadoExecucaoSondaHost(
                sonda_id=spec.id,
                alvo=alvo_eff,
                modo_execucao=modo_exec,
                permitido_politica=True,
                motivo_politica=mot_bin,
                executada=False,
                confirmada=False,
                status="BINARIO_AUSENTE",
                returncode=res_term.returncode,
                duracao_ms=lat_ms,
                prova=None,
                detalhe=f"Binario opcional ausente no host: '{spec.argv[0]}'",
            )

        if res_term.causa == CausaErroTerminal.TIMEOUT_OR_STALL:
            return ResultadoExecucaoSondaHost(
                sonda_id=spec.id,
                alvo=alvo_eff,
                modo_execucao=modo_exec,
                permitido_politica=True,
                motivo_politica=mot_bin,
                executada=True,
                confirmada=False,
                status="ERRO_EXECUCAO",
                returncode=res_term.returncode,
                duracao_ms=lat_ms,
                prova=None,
                detalhe=f"Timeout ({timeout_exec:.1f}s) ao executar '{spec.id}'",
            )

        if res_term.returncode not in spec.codigos_saida_aceitos:
            _notificar_nythral_sonda_host(
                ny_eff,
                sonda_id=spec.id,
                categoria_lpe=spec.categoria_lpe,
                prova_confirmada=False,
            )
            det_rc = redigir_evidencia_host_opsec(
                (res_term.stderr or "").strip(), limite=180, colapsar_linhas=True
            )
            return ResultadoExecucaoSondaHost(
                sonda_id=spec.id,
                alvo=alvo_eff,
                modo_execucao=modo_exec,
                permitido_politica=True,
                motivo_politica=mot_bin,
                executada=True,
                confirmada=False,
                status="SEM_ACHADO",
                returncode=res_term.returncode,
                duracao_ms=lat_ms,
                prova=None,
                detalhe=f"Encerrado com rc={res_term.returncode} (nao confirmado){f': {det_rc}' if det_rc else ''}",
            )

        linhas_ev, total_matches = _avaliar_saida_sonda_host(spec, res_term.stdout or "")
        if not linhas_ev or total_matches < spec.min_linhas_match:
            _notificar_nythral_sonda_host(
                ny_eff,
                sonda_id=spec.id,
                categoria_lpe=spec.categoria_lpe,
                prova_confirmada=False,
            )
            return ResultadoExecucaoSondaHost(
                sonda_id=spec.id,
                alvo=alvo_eff,
                modo_execucao=modo_exec,
                permitido_politica=True,
                motivo_politica=mot_bin,
                executada=True,
                confirmada=False,
                status="SEM_ACHADO",
                returncode=res_term.returncode,
                duracao_ms=lat_ms,
                prova=None,
                detalhe="Nenhuma evidencia fora da baseline detectada.",
            )

        prova = _construir_prova_host(
            spec,
            alvo=alvo_eff,
            modo_execucao=modo_exec,
            returncode=int(res_term.returncode),
            linhas_evidencia_redigidas=linhas_ev,
            total_matches=total_matches,
            comando_executado=argv_remoto_efetivo,
        )
        _notificar_nythral_sonda_host(
            ny_eff,
            sonda_id=spec.id,
            categoria_lpe=spec.categoria_lpe,
            prova_confirmada=True,
        )
        return ResultadoExecucaoSondaHost(
            sonda_id=spec.id,
            alvo=alvo_eff,
            modo_execucao=modo_exec,
            permitido_politica=True,
            motivo_politica=mot_bin,
            executada=True,
            confirmada=True,
            status="CONFIRMADA",
            returncode=res_term.returncode,
            duracao_ms=lat_ms,
            prova=prova,
            detalhe=f"Confirmado ({total_matches} ocorrencia(s), sha256={prova.sha256_evidencia[:16]})",
        )

    def executar_catalogo(
        self,
        *,
        alvo_recurso: str = "local",
        porta: Optional[int] = None,
        ssh_config: Optional[Any] = None,
        diretorio: Optional[Path] = None,
        sonda_ids: Optional[Sequence[str]] = None,
        specs_explicitas: Optional[Sequence[Any]] = None,
        nythral_ml: Optional[Any] = None,
        callback_progresso: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> ResultadoMotorHostDeclarativo:
        """
        Executa um catálogo de sondas declarativas de host sob governança estritamente fail-closed.
        Pré-valida a política da sessão antes de carregar/executar qualquer processo.
        """
        t0 = time.perf_counter()
        ny_eff = nythral_ml if nythral_ml is not None else self.nythral_ml
        modo_exec = "SSH_BATCHMODE" if ssh_config is not None else "LOCAL_OS"

        porta_eff: Optional[int] = porta
        alvo_eff = str(alvo_recurso or "local").strip() or "local"
        if ssh_config is not None:
            if porta_eff is None:
                porta_eff = getattr(ssh_config, "porta", 22)
            host_ssh = str(getattr(ssh_config, "host", "") or "").strip()
            usr_ssh = str(getattr(ssh_config, "usuario", "") or "").strip()
            if host_ssh:
                alvo_eff = (
                    f"{usr_ssh}@{host_ssh}:{porta_eff}" if usr_ssh else f"{host_ssh}:{porta_eff}"
                )

        # Portão fail-closed de entrada (`consumir_cota=False`) antes de qualquer I/O de processo
        ok_sessao, mot_sessao, _ = self._avaliar_politica(
            alvo_recurso=alvo_eff,
            ferramenta=self.nome_ferramenta,
            porta=porta_eff,
            consumir_cota=False,
            acao_auditoria="CATALOGO_HOST_DECLARATIVO_BLOQUEADO",
            origem="HostProbeRunner.executar_catalogo",
        )
        if not ok_sessao:
            return ResultadoMotorHostDeclarativo(
                alvo=alvo_eff,
                modo_execucao=modo_exec,
                permitido_politica=False,
                motivo_politica=mot_sessao,
                provas=(),
                resultados_sondas=(),
                sondas_carregadas=0,
                sondas_executadas=0,
                processos_executados=0,
                sondas_bloqueadas_politica=0,
                sondas_binario_ausente=0,
                esquemas_invalidos=0,
                erros=(f"Catalogo host vetado pelo PolicyEngine: {mot_sessao}",),
                duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        erros_gerais: List[str] = []
        esquemas_invalidos = 0
        itens_exec: List[Any] = []

        if specs_explicitas is not None:
            itens_exec = list(specs_explicitas)
        else:
            pasta_cat = Path(diretorio) if diretorio is not None else self.diretorio_sondas
            specs_cat, errs_cat = carregar_catalogo_sondas_host(
                pasta_cat,
                sonda_ids=sonda_ids,
                nythral_ml=ny_eff,
            )
            itens_exec = list(specs_cat)
            if errs_cat:
                erros_gerais.extend(errs_cat)
                esquemas_invalidos += len(errs_cat)

        provas: List[ProvaHostVerificada] = []
        resultados: List[ResultadoExecucaoSondaHost] = []
        sondas_executadas = 0
        processos_executados = 0
        sondas_bloqueadas = 0
        sondas_bin_ausente = 0
        sondas_erro_conexao = 0
        total_itens = len(itens_exec)

        def _emitir_prog(payload_p: Dict[str, Any]) -> None:
            if callback_progresso is None:
                return
            try:
                callback_progresso(payload_p)
            except Exception as exc_cb:
                logger.debug("[HOST-DECLARATIVO] Callback de progresso ignorado: %s", exc_cb)

        for idx_item, item in enumerate(itens_exec, start=1):
            sid_item = (
                item.id
                if isinstance(item, SondaHostSpec)
                else (str(item.get("id", f"sonda_{idx_item}")) if isinstance(item, Mapping) else f"sonda_{idx_item}")
            )
            _emitir_prog({
                "evento": "inicio",
                "indice": idx_item,
                "total": total_itens,
                "sonda_id": sid_item,
                "alvo": alvo_eff,
                "modo": modo_exec,
            })
            res_s = self.executar_sonda(
                item,
                alvo_recurso=alvo_recurso,
                porta=porta,
                ssh_config=ssh_config,
                consumir_cota=True,
                nythral_ml=ny_eff,
            )
            resultados.append(res_s)
            _emitir_prog({
                "evento": "fim",
                "indice": idx_item,
                "total": total_itens,
                "sonda_id": res_s.sonda_id,
                "status": res_s.status,
                "confirmada": bool(res_s.confirmada),
                "returncode": res_s.returncode,
                "duracao_ms": res_s.duracao_ms,
                "alvo": alvo_eff,
                "modo": modo_exec,
            })
            if res_s.status == "ESQUEMA_INVALIDO":
                esquemas_invalidos += 1
                erros_gerais.append(f"[{res_s.sonda_id}] esquema invalido: {res_s.detalhe}")
            elif res_s.status == "BLOQUEADA_POLITICA":
                sondas_bloqueadas += 1
                erros_gerais.append(f"[{res_s.sonda_id}] bloqueada: {res_s.motivo_politica}")
            elif res_s.status == "ERRO_CONEXAO_SSH":
                sondas_erro_conexao += 1
                processos_executados += 1
                erros_gerais.append(f"[{res_s.sonda_id}] erro conexao SSH: {res_s.detalhe}")
                # Fail-fast de transporte: aborta o lote se nenhuma sonda conseguiu conectar
                if ssh_config is not None and sondas_executadas == 0 and idx_item < total_itens:
                    restantes = total_itens - idx_item
                    erros_gerais.append(
                        f"Fail-fast transporte SSH: lote interrompido apos erro na sonda "
                        f"'{res_s.sonda_id}' ({restantes} sonda(s) restantes nao executadas)."
                    )
                    break
            elif res_s.status == "BINARIO_AUSENTE":
                sondas_bin_ausente += 1
            elif res_s.executada:
                sondas_executadas += 1
                processos_executados += 1
                if res_s.confirmada and res_s.prova is not None:
                    provas.append(res_s.prova)

        return ResultadoMotorHostDeclarativo(
            alvo=alvo_eff,
            modo_execucao=modo_exec,
            permitido_politica=True,
            motivo_politica=mot_sessao,
            provas=tuple(provas),
            resultados_sondas=tuple(resultados),
            sondas_carregadas=len(itens_exec),
            sondas_executadas=sondas_executadas,
            processos_executados=processos_executados,
            sondas_bloqueadas_politica=sondas_bloqueadas,
            sondas_binario_ausente=sondas_bin_ausente,
            sondas_erro_conexao=sondas_erro_conexao,
            esquemas_invalidos=esquemas_invalidos,
            erros=tuple(erros_gerais),
            duracao_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )


__all__ = [
    "BINARIOS_HOST_ALLOWLIST",
    "CATEGORIAS_EVIDENCIA_HOST_PERMITIDAS",
    "CATEGORIAS_LPE_PERMITIDAS",
    "DIRETORIO_SONDAS_HOST_DECLARATIVAS",
    "DIRETORIO_SONDAS_HOST_PADRAO",
    "HostProbeRunner",
    "MOTIVO_ERRO_AVALIACAO_POLITICA",
    "MOTIVO_POLICY_ENGINE_AUSENTE",
    "ProvaHostVerificada",
    "ResultadoExecucaoSondaHost",
    "ResultadoMotorHostDeclarativo",
    "SEVERIDADES_HOST_PERMITIDAS",
    "SondaHostSpec",
    "TIMEOUT_HOST_MAX_S",
    "TIMEOUT_HOST_MIN_S",
    "calcular_sha256_evidencia_host",
    "carregar_catalogo_sondas_host",
    "construir_assinatura_nythral_host",
    "redigir_evidencia_host_opsec",
    "resolver_argv_fallback_sudo_legado",
    "resolver_caminho_fallback_sbin_ssh",
    "resolver_caminhos_fallback_sbin_ssh",
    "validar_argv_sonda_host",
    "validar_esquema_sonda_host",
]
