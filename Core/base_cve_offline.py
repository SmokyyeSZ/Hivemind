"""
Core/base_cve_offline.py — Motor Determinístico de Correlação de Versões & Base CVE Offline (ADR-027).

Implementação 100% Python stdlib, air-gapped (zero chamadas de rede), persistida em SQLite WAL
(`cve_catalogo_offline` e `dossie_cves_correlacionadas`) e submetida estritamente à Regra 4:
- Nunca inventa nem infere CVE sem match real de produto + versão numérica na base offline;
- Nunca lê prosa livre do LLM (`dossie.sintese_llm`) como evidência primária;
- Suporta comparações semânticas multi-branch, sufixo portable `pN` (OpenSSH), sufixo alfabético
  (OpenSSL), tags de backport de distribuição (`Ubuntu`, `Debian`, `el8`/`el9`, `alpine`) com
  classificação explícita `EXATA_UPSTREAM` vs `POTENCIAL_BACKPORT_DISTRO`;
- Suporta importação local air-gapped (`importar_json_local`) nos formatos HIVEMIND e NVD JSON 2.0,
  e consulta estritamente somente-leitura (`?mode=ro`).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

logger = logging.getLogger("Hivemind.BaseCVEOffline")

_RE_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_RE_VERSAO_BASE = re.compile(
    r"^(?:\d+:)?(?P<maj>\d+)(?:\.(?P<min>\d+))?(?:\.(?P<pat>\d+))?"
    r"(?:(?P<pflag>p)(?P<pnum>\d+)|(?P<lflag>[a-z]{1,2})(?=$|[^a-zA-Z0-9]))?",
    re.IGNORECASE,
)
_RE_TAG_DISTRO = re.compile(
    r"(?:ubuntu[^\s,;)]*|debian(?:[\s-][0-9A-Za-z.+~_-]+)?|deb\d+u\d+|~deb\d+|~bpo\d+|"
    r"\.el\d+(?:_\d+)?|amzn\d+|alpine\d*|fc\d+|suse\d*)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SoftwareDetectado:
    """Par `(produto_canonico, versao)` extraído deterministicamente de banner/serviço real."""

    produto_canonico: str
    versao_raw: str
    versao_normalizada: str
    distro_tag: str = ""
    porta: int = 0
    proto: str = "tcp"
    origem_evidencia: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "produto_canonico": self.produto_canonico,
            "versao_raw": self.versao_raw,
            "versao_normalizada": self.versao_normalizada,
            "distro_tag": self.distro_tag,
            "porta": int(self.porta),
            "proto": self.proto,
            "origem_evidencia": self.origem_evidencia,
        }


@dataclass(frozen=True)
class EntradaCVEOffline:
    """Entrada estruturada do catálogo offline de vulnerabilidades (NVD/MITRE verificável)."""

    cve_id: str
    produto: str
    aliases: Tuple[str, ...]
    faixas: Tuple[Dict[str, str], ...]
    cvss_v3: float
    severidade: str
    cwe: str
    resumo: str
    referencias: Tuple[str, ...]
    fonte: str = "seed_curado_airgap"
    atualizado_em: str = "2026-12-02"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "produto": self.produto,
            "aliases": list(self.aliases),
            "faixas": [dict(f) for f in self.faixas],
            "cvss_v3": round(float(self.cvss_v3), 1),
            "severidade": self.severidade,
            "cwe": self.cwe,
            "resumo": self.resumo,
            "referencias": list(self.referencias),
            "fonte": self.fonte,
            "atualizado_em": self.atualizado_em,
        }


@dataclass(frozen=True)
class MatchCVEOffline:
    """Correlação determinística entre evidência real coletada e entrada da Base CVE Offline."""

    cve_id: str
    produto: str
    versao_detectada: str
    porta: int
    proto: str
    origem_evidencia: str
    confianca_match: str  # "EXATA_UPSTREAM" | "POTENCIAL_BACKPORT_DISTRO"
    cvss_v3: float
    severidade: str
    cwe: str
    resumo: str
    faixa_casada: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "produto": self.produto,
            "versao_detectada": self.versao_detectada,
            "porta": int(self.porta),
            "proto": self.proto,
            "origem_evidencia": self.origem_evidencia,
            "confianca_match": self.confianca_match,
            "cvss_v3": round(float(self.cvss_v3), 1),
            "severidade": self.severidade,
            "cwe": self.cwe,
            "resumo": self.resumo,
            "faixa_casada": self.faixa_casada,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "MatchCVEOffline":
        return cls(
            cve_id=str(raw.get("cve_id", "")),
            produto=str(raw.get("produto", "")),
            versao_detectada=str(raw.get("versao_detectada", "")),
            porta=int(raw.get("porta", 0)),
            proto=str(raw.get("proto", "tcp")),
            origem_evidencia=str(raw.get("origem_evidencia", "")),
            confianca_match=str(raw.get("confianca_match", "EXATA_UPSTREAM")),
            cvss_v3=float(raw.get("cvss_v3", 0.0)),
            severidade=str(raw.get("severidade", "MEDIA")),
            cwe=str(raw.get("cwe", "")),
            resumo=str(raw.get("resumo", "")),
            faixa_casada=str(raw.get("faixa_casada", "")),
        )


SEED_CVES_AIRGAP_VERIFICAVEIS: Tuple[EntradaCVEOffline, ...] = (
    # --- nginx ---
    EntradaCVEOffline(
        cve_id="CVE-2021-23017",
        produto="nginx",
        aliases=("nginx",),
        faixas=({"min_inc": "0.6.18", "max_exc": "1.20.1"},),
        cvss_v3=7.7,
        severidade="ALTA",
        cwe="CWE-193",
        resumo="Off-by-one no resolvedor DNS do nginx permitindo sobrescrita de 1 byte na heap.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2021-23017",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2022-41741",
        produto="nginx",
        aliases=("nginx",),
        faixas=({"min_inc": "1.1.3", "max_exc": "1.22.1"},),
        cvss_v3=7.8,
        severidade="ALTA",
        cwe="CWE-787",
        resumo="Corrupção de memória no módulo ngx_http_mp4_module ao processar arquivo MP4 malformado.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2022-41741",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2022-41742",
        produto="nginx",
        aliases=("nginx",),
        faixas=({"min_inc": "1.0.7", "max_exc": "1.22.1"},),
        cvss_v3=7.1,
        severidade="ALTA",
        cwe="CWE-125",
        resumo="Leitura fora dos limites em ngx_http_mp4_module levando a vazamento de memória ou crash.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2022-41742",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2023-44487",
        produto="nginx",
        aliases=("nginx",),
        faixas=({"min_inc": "1.9.5", "max_exc": "1.25.3"},),
        cvss_v3=7.5,
        severidade="ALTA",
        cwe="CWE-400",
        resumo="HTTP/2 Rapid Reset permitindo exaustão de recursos e negação de serviço remota.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2023-44487",),
    ),
    # --- Apache HTTP Server ---
    EntradaCVEOffline(
        cve_id="CVE-2021-41773",
        produto="apache_httpd",
        aliases=("apache_httpd", "apache", "apache2", "httpd", "apache httpd"),
        faixas=({"eq": "2.4.49"},),
        cvss_v3=7.5,
        severidade="ALTA",
        cwe="CWE-22",
        resumo="Path traversal e exposição de arquivos fora do DocumentRoot no Apache HTTP Server 2.4.49.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2021-41773",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2023-25690",
        produto="apache_httpd",
        aliases=("apache_httpd", "apache", "apache2", "httpd", "apache httpd"),
        faixas=({"min_inc": "2.4.0", "max_inc": "2.4.55"},),
        cvss_v3=9.8,
        severidade="CRITICA",
        cwe="CWE-113",
        resumo="HTTP Request Smuggling via RewriteRule/ProxyPassMatch em configurações mod_proxy do Apache.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2023-25690",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2023-27522",
        produto="apache_httpd",
        aliases=("apache_httpd", "apache", "apache2", "httpd", "apache httpd"),
        faixas=({"min_inc": "2.4.0", "max_inc": "2.4.55"},),
        cvss_v3=7.5,
        severidade="ALTA",
        cwe="CWE-113",
        resumo="HTTP Response Smuggling no módulo mod_proxy_uwsgi do Apache HTTP Server.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2023-27522",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2024-38476",
        produto="apache_httpd",
        aliases=("apache_httpd", "apache", "apache2", "httpd", "apache httpd"),
        faixas=({"min_inc": "2.4.0", "max_inc": "2.4.59"},),
        cvss_v3=9.8,
        severidade="CRITICA",
        cwe="CWE-829",
        resumo="Confusão de handler via resposta de backend maliciosa em mod_proxy podendo causar SSRF/vazamento.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2024-38476",),
    ),
    # --- OpenSSH ---
    EntradaCVEOffline(
        cve_id="CVE-2024-6387",
        produto="openssh",
        aliases=("openssh", "openssh-server", "openssh_server", "openssh-client", "sshd"),
        faixas=({"min_inc": "8.5p1", "max_exc": "9.8p1"},),
        cvss_v3=8.1,
        severidade="ALTA",
        cwe="CWE-362",
        resumo="regreSSHion: condição de corrida em signal handler do sshd (glibc) permitindo RCE não autenticado.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2024-6387",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2023-38408",
        produto="openssh",
        aliases=("openssh", "openssh-server", "openssh_server", "openssh-client", "sshd"),
        faixas=({"min_inc": "5.5p1", "max_exc": "9.3p2"},),
        cvss_v3=9.8,
        severidade="CRITICA",
        cwe="CWE-427",
        resumo="Execução remota de código via encaminhamento de ssh-agent com suporte PKCS#11.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2023-38408",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2023-48795",
        produto="openssh",
        aliases=("openssh", "openssh-server", "openssh_server", "openssh-client", "sshd"),
        faixas=({"min_inc": "0.0", "max_exc": "9.6p1"},),
        cvss_v3=5.9,
        severidade="MEDIA",
        cwe="CWE-354",
        resumo="Terrapin: truncamento de prefixo no handshake SSH degradando extensões de segurança.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2023-48795",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2023-51385",
        produto="openssh",
        aliases=("openssh", "openssh-server", "openssh_server", "openssh-client", "sshd"),
        faixas=({"min_inc": "0.0", "max_exc": "9.6p1"},),
        cvss_v3=6.5,
        severidade="MEDIA",
        cwe="CWE-88",
        resumo="Injeção de comandos de SO via metacaracteres de shell em nomes de usuário/host com ProxyCommand.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2023-51385",),
    ),
    # --- Redis ---
    EntradaCVEOffline(
        cve_id="CVE-2022-24735",
        produto="redis",
        aliases=("redis", "redis-server", "redis_server", "redis_version"),
        faixas=({"min_inc": "2.6.0", "max_exc": "6.2.7"},),
        cvss_v3=7.0,
        severidade="ALTA",
        cwe="CWE-863",
        resumo="Injeção no ambiente sandbox Lua do Redis permitindo execução de código em outro usuário.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2022-24735",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2024-31449",
        produto="redis",
        aliases=("redis", "redis-server", "redis_server", "redis_version"),
        faixas=(
            {"min_inc": "2.8.18", "max_exc": "6.2.16"},
            {"min_inc": "7.0.0", "max_exc": "7.2.6"},
            {"min_inc": "7.4.0", "max_exc": "7.4.1"},
        ),
        cvss_v3=7.0,
        severidade="ALTA",
        cwe="CWE-787",
        resumo="Stack buffer overflow na biblioteca bit do Lua no Redis podendo levar a execução remota.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2024-31449",),
    ),
    # --- OpenSSL ---
    EntradaCVEOffline(
        cve_id="CVE-2022-3602",
        produto="openssl",
        aliases=("openssl",),
        faixas=({"min_inc": "3.0.0", "max_exc": "3.0.7"},),
        cvss_v3=7.5,
        severidade="ALTA",
        cwe="CWE-787",
        resumo="Buffer overrun de 4 bytes na verificação de endereço de e-mail em certificados X.509.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2022-3602",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2023-0286",
        produto="openssl",
        aliases=("openssl",),
        faixas=(
            {"min_inc": "1.0.2", "max_exc": "1.0.2zg"},
            {"min_inc": "1.1.1", "max_exc": "1.1.1t"},
            {"min_inc": "3.0.0", "max_exc": "3.0.8"},
        ),
        cvss_v3=7.4,
        severidade="ALTA",
        cwe="CWE-843",
        resumo="Type confusion em X.400 address (GENERAL_NAME) durante verificação de CRL X.509.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2023-0286",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2024-5535",
        produto="openssl",
        aliases=("openssl",),
        faixas=(
            {"min_inc": "1.1.1", "max_exc": "1.1.1za"},
            {"min_inc": "3.0.0", "max_exc": "3.0.15"},
            {"min_inc": "3.1.0", "max_exc": "3.1.7"},
            {"min_inc": "3.2.0", "max_exc": "3.2.3"},
            {"min_inc": "3.3.0", "max_exc": "3.3.2"},
        ),
        cvss_v3=5.3,
        severidade="MEDIA",
        cwe="CWE-125",
        resumo="Leitura fora dos limites em SSL_select_next_proto com buffer cliente vazio.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2024-5535",),
    ),
    # --- Werkzeug / PostgreSQL / MySQL / PHP / vsftpd ---
    EntradaCVEOffline(
        cve_id="CVE-2024-34069",
        produto="werkzeug",
        aliases=("werkzeug",),
        faixas=({"min_inc": "0.1.0", "max_exc": "3.0.3"},),
        cvss_v3=7.5,
        severidade="ALTA",
        cwe="CWE-94",
        resumo="Execução remota de código no debugger interativo Werkzeug quando exposto com proteção fraca.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2024-34069",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2023-39417",
        produto="postgresql",
        aliases=("postgresql", "postgres", "postgresql-server"),
        faixas=({"min_inc": "11.0", "max_exc": "15.4"},),
        cvss_v3=8.8,
        severidade="ALTA",
        cwe="CWE-89",
        resumo="Injeção SQL em scripts de extensão PostgreSQL via substituição @extowner@/@extschema@.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2023-39417",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2023-22084",
        produto="mysql",
        aliases=("mysql", "mysql-server", "mysqld"),
        faixas=({"min_inc": "8.0.0", "max_inc": "8.0.34"},),
        cvss_v3=4.9,
        severidade="MEDIA",
        cwe="CWE-400",
        resumo="Vulnerabilidade no componente InnoDB do MySQL Server permitindo negação de serviço.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2023-22084",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2024-4577",
        produto="php",
        aliases=("php", "php-fpm", "php-cli"),
        faixas=(
            {"min_inc": "8.1.0", "max_exc": "8.1.29"},
            {"min_inc": "8.2.0", "max_exc": "8.2.20"},
            {"min_inc": "8.3.0", "max_exc": "8.3.8"},
        ),
        cvss_v3=9.8,
        severidade="CRITICA",
        cwe="CWE-78",
        resumo="Injeção de argumentos em PHP-CGI no Windows via conversão best-fit de caracteres Unicode.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2024-4577",),
    ),
    EntradaCVEOffline(
        cve_id="CVE-2011-2523",
        produto="vsftpd",
        aliases=("vsftpd",),
        faixas=({"eq": "2.3.4"},),
        cvss_v3=9.8,
        severidade="CRITICA",
        cwe="CWE-506",
        resumo="Backdoor na distribuição comprometida vsftpd 2.3.4 abrindo shell na porta 6200.",
        referencias=("https://nvd.nist.gov/vuln/detail/CVE-2011-2523",),
    ),
)


def _letras_openssl_para_int(letras: str) -> int:
    """Converte sufixo de patch OpenSSL (`a`..`z`, `za`..`zz`) para inteiro monotônico."""
    s = str(letras or "").strip().lower()
    if not s or not s.isalpha():
        return 0
    if len(s) == 1:
        return (ord(s[0]) - ord("a")) + 1
    if len(s) == 2 and s[0] == "z":
        return 26 + (ord(s[1]) - ord("a")) + 1
    val = 0
    for ch in s:
        val = val * 26 + ((ord(ch) - ord("a")) + 1)
    return val


def normalizar_versao_semantica(versao_raw: str) -> Optional[Tuple[int, int, int, int]]:
    """
    Converte string de versão em tupla comparável `(major, minor, patch, subpatch)`.
    Suporta `1.18.0-lab1`, `8.9p1`, `1:8.9p1-3ubuntu0.6`, `1.1.1t`, `15.4`, etc.
    Retorna `None` se não houver componente numérico válido.
    """
    txt = str(versao_raw or "").strip()
    if not txt:
        return None
    m = _RE_VERSAO_BASE.match(txt)
    if not m:
        return None
    maj = int(m.group("maj"))
    mn = int(m.group("min")) if m.group("min") is not None else 0
    pat = int(m.group("pat")) if m.group("pat") is not None else 0
    sub = 0
    if m.group("pnum") is not None:
        sub = int(m.group("pnum"))
    elif m.group("lflag") is not None:
        sub = _letras_openssl_para_int(m.group("lflag"))
    return (maj, mn, pat, sub)


def comparar_versoes_semantica(v1: str, v2: str) -> int:
    """Compara semanticamente `v1` e `v2` retornando `-1`, `0` ou `1`."""
    t1 = normalizar_versao_semantica(v1)
    t2 = normalizar_versao_semantica(v2)
    if t1 is None or t2 is None:
        raise ValueError(f"Versão inválida para comparação semântica: {v1!r} vs {v2!r}")
    if t1 < t2:
        return -1
    if t1 > t2:
        return 1
    return 0


def formatar_faixa_legivel(faixa: Mapping[str, str]) -> str:
    """Formata uma faixa de versões em notação compacta e legível."""
    if faixa.get("eq"):
        return f"== {faixa['eq']}"
    partes: List[str] = []
    if faixa.get("min_inc"):
        partes.append(f">= {faixa['min_inc']}")
    elif faixa.get("min_exc"):
        partes.append(f"> {faixa['min_exc']}")
    if faixa.get("max_inc"):
        partes.append(f"<= {faixa['max_inc']}")
    elif faixa.get("max_exc"):
        partes.append(f"< {faixa['max_exc']}")
    return " e ".join(partes) if partes else "*"


def versao_na_faixa(versao: str, faixa: Mapping[str, str]) -> bool:
    """Verifica deterministicamente se `versao` cai dentro de uma faixa de CVE."""
    tv = normalizar_versao_semantica(versao)
    if tv is None:
        return False
    if "eq" in faixa and faixa["eq"]:
        teq = normalizar_versao_semantica(faixa["eq"])
        return teq is not None and tv == teq

    possui_limite = False
    if "min_inc" in faixa and faixa["min_inc"]:
        tmi = normalizar_versao_semantica(faixa["min_inc"])
        if tmi is None or tv < tmi:
            return False
        possui_limite = True
    if "min_exc" in faixa and faixa["min_exc"]:
        tme = normalizar_versao_semantica(faixa["min_exc"])
        if tme is None or tv <= tme:
            return False
        possui_limite = True
    if "max_inc" in faixa and faixa["max_inc"]:
        tmx = normalizar_versao_semantica(faixa["max_inc"])
        if tmx is None or tv > tmx:
            return False
        possui_limite = True
    if "max_exc" in faixa and faixa["max_exc"]:
        tmxe = normalizar_versao_semantica(faixa["max_exc"])
        if tmxe is None or tv >= tmxe:
            return False
        possui_limite = True
    return possui_limite


def _construir_mapa_aliases(entradas: Sequence[EntradaCVEOffline]) -> Dict[str, str]:
    mapa: Dict[str, str] = {}
    for ent in entradas:
        prod = str(ent.produto).strip().lower()
        if not prod:
            continue
        mapa[prod] = prod
        for al in ent.aliases:
            al_l = str(al or "").strip().lower()
            if al_l:
                mapa[al_l] = prod
    return mapa


def _detectar_tag_distro_contexto(trecho_apos_versao: str, texto_linha: str = "") -> str:
    m1 = _RE_TAG_DISTRO.search(trecho_apos_versao[:64])
    if m1:
        return m1.group(0).strip()
    m2 = _RE_TAG_DISTRO.search(texto_linha[:140])
    if m2:
        return m2.group(0).strip()
    return ""


def _extrair_versao_canonica_str(raw: str) -> str:
    """Extrai parte limpa upstream (ex.: `1:8.9p1-3ubuntu0.6` -> `8.9p1`, `1.18.0-lab1` -> `1.18.0`)."""
    s = str(raw or "").strip()
    m = _RE_VERSAO_BASE.match(s)
    if not m:
        return ""
    partes = [m.group("maj")]
    if m.group("min") is not None:
        partes.append(m.group("min"))
    if m.group("pat") is not None:
        partes.append(m.group("pat"))
    base = ".".join(partes)
    if m.group("pnum") is not None:
        return f"{base}p{m.group('pnum')}"
    if m.group("lflag") is not None:
        return f"{base}{m.group('lflag').lower()}"
    return base


def extrair_software_versoes_texto(
    texto: str,
    *,
    porta: int = 0,
    proto: str = "tcp",
    origem_evidencia: str = "",
    alias_map: Optional[Mapping[str, str]] = None,
) -> Tuple[SoftwareDetectado, ...]:
    """
    Extrai deterministicamente `(produto_canonico, versao)` de banners, headers HTTP,
    saída `nmap -sV`, pacotes `dpkg/pacman/rpm` e banners TCP passivos.

    Regra 4 estrita: ignora qualquer banner sem versão numérica ou produto fora do mapa de aliases.
    """
    if not texto or not str(texto).strip():
        return ()
    mapa = dict(alias_map) if alias_map is not None else _construir_mapa_aliases(SEED_CVES_AIRGAP_VERIFICAVEIS)
    if not mapa:
        return ()

    # Ordena aliases do mais longo ao mais curto para evitar match parcial antes de "apache httpd"
    aliases_ord = sorted(mapa.keys(), key=lambda x: (-len(x), x))
    padrao_aliases = "|".join(re.escape(a) for a in aliases_ord)
    regex_match = re.compile(
        rf"(?<![A-Za-z0-9_])(?P<prod>{padrao_aliases})"
        rf"(?:[\s/_:=+-]+(?:httpd[\s/_-]+|server[\s/_-]+|key-value\s+store[\s/_-]+)?)"
        rf"(?P<ver>(?:\d+:)?\d+\.\d+(?:\.\d+)?(?:p\d+|[a-z]{{1,2}}(?![A-Za-z0-9]))?(?:[._~+-][A-Za-z0-9._~+-]{{1,32}})?)",
        re.IGNORECASE,
    )

    achados: List[SoftwareDetectado] = []
    vistos: set[Tuple[str, str, int, str]] = set()
    for linha in str(texto).splitlines():
        ln = linha.strip()
        if not ln:
            continue
        for m in regex_match.finditer(ln):
            prod_raw = m.group("prod").strip().lower()
            prod_can = mapa.get(prod_raw)
            if not prod_can:
                continue
            ver_raw = m.group("ver").strip().rstrip(",;)")
            ver_norm = _extrair_versao_canonica_str(ver_raw)
            if not ver_norm or normalizar_versao_semantica(ver_norm) is None:
                continue
            cauda = ln[m.end() : m.end() + 64]
            distro = _detectar_tag_distro_contexto(ver_raw + " " + cauda, ln)
            chave = (prod_can, ver_norm, int(porta), distro.lower())
            if chave in vistos:
                continue
            vistos.add(chave)
            achados.append(
                SoftwareDetectado(
                    produto_canonico=prod_can,
                    versao_raw=ver_raw[:64],
                    versao_normalizada=ver_norm,
                    distro_tag=distro[:48],
                    porta=int(porta),
                    proto=str(proto or "tcp").lower(),
                    origem_evidencia=str(origem_evidencia or "")[:120],
                )
            )
    return tuple(achados)


def extrair_softwares_dossie(
    dossie: Any,
    *,
    alias_map: Optional[Mapping[str, str]] = None,
) -> Tuple[SoftwareDetectado, ...]:
    """
    Extrai todas as evidências reais `(produto, versao)` de um `DossieServidorAlvo`,
    excluindo estritamente prosa livre (`dossie.sintese_llm`, Regra 4).
    """
    if dossie is None:
        return ()
    mapa = dict(alias_map) if alias_map is not None else _construir_mapa_aliases(SEED_CVES_AIRGAP_VERIFICAVEIS)
    coletados: List[SoftwareDetectado] = []
    vistos: set[Tuple[str, str, int, str, str]] = set()

    def _adicionar(itens: Sequence[SoftwareDetectado]) -> None:
        for it in itens:
            ch = (it.produto_canonico, it.versao_normalizada, int(it.porta), it.proto, it.distro_tag.lower())
            if ch not in vistos:
                vistos.add(ch)
                coletados.append(it)

    # 1) Superfície externa (nmap -sV, headers HTTP Server/X-Powered-By, TLS, banners)
    for ep in getattr(dossie, "superficie_externa", ()) or ():
        porta_ep = int(getattr(ep, "porta", 0) or 0)
        proto_ep = str(getattr(ep, "proto", "tcp") or "tcp").lower()
        orig_ep = f"externo:{proto_ep}/{porta_ep}"
        blocos_ep: List[str] = []
        serv = str(getattr(ep, "servico", "") or "").strip()
        ver = str(getattr(ep, "versao", "") or "").strip()
        ban = str(getattr(ep, "banner", "") or "").strip()
        if serv and ver:
            blocos_ep.append(f"{serv} {ver}")
        if ver:
            blocos_ep.append(ver)
        if ban:
            blocos_ep.append(ban)
        for st_w in getattr(ep, "stack_web", ()) or ():
            blocos_ep.append(str(st_w))
        for tls_i in getattr(ep, "detalhes_tls", ()) or ():
            blocos_ep.append(str(tls_i))
        sw = getattr(ep, "superficie_web_resumo", None)
        if isinstance(sw, Mapping):
            for st_sw in sw.get("stack_detectada", ()) or ():
                blocos_ep.append(str(st_sw))
        if blocos_ep:
            _adicionar(
                extrair_software_versoes_texto(
                    "\n".join(blocos_ep),
                    porta=porta_ep,
                    proto=proto_ep,
                    origem_evidencia=orig_ep,
                    alias_map=mapa,
                )
            )

    # 2) Correlação Externa x Interna (incluindo banners passivos de LOOPBACK_OCULTO, ex.: redis/6.2.6)
    corr = getattr(dossie, "correlacao", None)
    if corr is not None:
        for nome_grupo, lista_ach in (
            ("loopback_oculto", getattr(corr, "loopback_ocultos", ()) or ()),
            ("exposto", getattr(corr, "expostos", ()) or ()),
            ("filtrado", getattr(corr, "filtrados", ()) or ()),
        ):
            for ach in lista_ach:
                p_ach = int(getattr(ach, "porta", 0) or 0)
                pr_ach = str(getattr(ach, "proto", "tcp") or "tcp").lower()
                txt_ach = "\n".join(
                    s
                    for s in (
                        str(getattr(ach, "servico_externo", "") or ""),
                        str(getattr(ach, "motivo", "") or ""),
                        str(getattr(ach, "processo_interno", "") or ""),
                    )
                    if s.strip()
                )
                if txt_ach:
                    _adicionar(
                        extrair_software_versoes_texto(
                            txt_ach,
                            porta=p_ach,
                            proto=pr_ach,
                            origem_evidencia=f"{nome_grupo}:{pr_ach}/{p_ach}",
                            alias_map=mapa,
                        )
                    )

    # 3) Postura interna (pacotes instalados e versão nginx)
    post = getattr(dossie, "postura_interna", None)
    if post is not None:
        linhas_pkg: List[str] = []
        for pk in getattr(post, "pacotes_versoes", ()) or ():
            linhas_pkg.append(str(pk))
        for nx in getattr(post, "nginx_config_resumo", ()) or ():
            linhas_pkg.append(str(nx))
        if linhas_pkg:
            _adicionar(
                extrair_software_versoes_texto(
                    "\n".join(linhas_pkg),
                    porta=0,
                    proto="local",
                    origem_evidencia="postura_interna:pacotes",
                    alias_map=mapa,
                )
            )

    return tuple(coletados)


def _severidade_de_cvss(cvss: float, raw: str = "") -> str:
    raw_u = str(raw or "").strip().upper()
    mapa = {
        "CRITICAL": "CRITICA",
        "CRITICA": "CRITICA",
        "HIGH": "ALTA",
        "ALTA": "ALTA",
        "MEDIUM": "MEDIA",
        "MEDIA": "MEDIA",
        "LOW": "BAIXA",
        "BAIXA": "BAIXA",
    }
    if raw_u in mapa:
        return mapa[raw_u]
    if cvss >= 9.0:
        return "CRITICA"
    if cvss >= 7.0:
        return "ALTA"
    if cvss >= 4.0:
        return "MEDIA"
    return "BAIXA"


def _parsear_entradas_nvd_ou_hivemind(payload: Any, fonte_padrao: str) -> Tuple[List[EntradaCVEOffline], int]:
    """Converte payload JSON local (formato HIVEMIND ou subset NVD JSON 2.0) em entradas validadas."""
    agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entradas: List[EntradaCVEOffline] = []
    ignorados = 0

    itens_hivemind: Optional[Sequence[Any]] = None
    if isinstance(payload, list):
        itens_hivemind = payload
    elif isinstance(payload, Mapping) and isinstance(payload.get("cves"), list):
        itens_hivemind = payload["cves"]

    if itens_hivemind is not None:
        for item in itens_hivemind:
            if not isinstance(item, Mapping):
                ignorados += 1
                continue
            cve_id = str(item.get("cve_id") or item.get("id") or "").strip().upper()
            produto = str(item.get("produto") or item.get("product") or "").strip().lower()
            faixas_raw = item.get("faixas") or item.get("ranges") or []
            if not _RE_CVE_ID.match(cve_id) or not produto or not isinstance(faixas_raw, list) or not faixas_raw:
                ignorados += 1
                continue
            faixas_ok: List[Dict[str, str]] = []
            for fx in faixas_raw:
                if isinstance(fx, Mapping):
                    fx_limpa = {
                        str(k): str(v).strip()
                        for k, v in fx.items()
                        if str(k) in ("min_inc", "min_exc", "max_inc", "max_exc", "eq") and str(v or "").strip()
                    }
                    if fx_limpa:
                        faixas_ok.append(fx_limpa)
            if not faixas_ok:
                ignorados += 1
                continue
            aliases_raw = item.get("aliases") or [produto]
            aliases = tuple(
                dict.fromkeys([produto, *(str(a).strip().lower() for a in aliases_raw if str(a or "").strip())])
            )
            cvss = float(item.get("cvss_v3", item.get("cvss", 0.0)) or 0.0)
            sev = _severidade_de_cvss(cvss, str(item.get("severidade", item.get("severity", ""))))
            cwe = str(item.get("cwe", "")).strip()[:32]
            resumo = str(item.get("resumo", item.get("description", ""))).strip()[:400] or f"{cve_id} em {produto}"
            refs = tuple(str(r).strip()[:200] for r in (item.get("referencias") or item.get("references") or ()) if str(r or "").strip())
            entradas.append(
                EntradaCVEOffline(
                    cve_id=cve_id,
                    produto=produto,
                    aliases=aliases,
                    faixas=tuple(faixas_ok),
                    cvss_v3=round(max(0.0, min(10.0, cvss)), 1),
                    severidade=sev,
                    cwe=cwe,
                    resumo=resumo,
                    referencias=refs,
                    fonte=str(item.get("fonte", fonte_padrao)).strip() or fonte_padrao,
                    atualizado_em=str(item.get("atualizado_em", agora)).strip() or agora,
                )
            )
        return entradas, ignorados

    # Subset NVD JSON 2.0 (`{"vulnerabilities": [{"cve": {...}}]}`)
    if isinstance(payload, Mapping) and isinstance(payload.get("vulnerabilities"), list):
        for wrapper in payload["vulnerabilities"]:
            if not isinstance(wrapper, Mapping):
                ignorados += 1
                continue
            cve_obj = wrapper.get("cve")
            if not isinstance(cve_obj, Mapping):
                ignorados += 1
                continue
            cve_id = str(cve_obj.get("id", "")).strip().upper()
            if not _RE_CVE_ID.match(cve_id):
                ignorados += 1
                continue

            resumo = ""
            for desc in cve_obj.get("descriptions") or ():
                if isinstance(desc, Mapping) and str(desc.get("value", "")).strip():
                    lang = str(desc.get("lang", "")).lower()
                    if lang in ("pt", "pt-br", "en") or not resumo:
                        resumo = str(desc["value"]).strip()[:400]
                        if lang in ("pt", "pt-br"):
                            break

            cvss = 0.0
            sev_raw = ""
            metrics = cve_obj.get("metrics") if isinstance(cve_obj.get("metrics"), Mapping) else {}
            for m_key in ("cvssMetricV31", "cvssMetricV30"):
                m_list = metrics.get(m_key)
                if isinstance(m_list, list) and m_list and isinstance(m_list[0], Mapping):
                    cdata = m_list[0].get("cvssData")
                    if isinstance(cdata, Mapping):
                        cvss = float(cdata.get("baseScore", 0.0) or 0.0)
                        sev_raw = str(cdata.get("baseSeverity", ""))
                        break

            cwe = ""
            for wk in cve_obj.get("weaknesses") or ():
                if isinstance(wk, Mapping):
                    for d_w in wk.get("description") or ():
                        if isinstance(d_w, Mapping) and str(d_w.get("value", "")).startswith("CWE-"):
                            cwe = str(d_w["value"]).strip()[:32]
                            break
                if cwe:
                    break

            refs = tuple(
                str(r.get("url", "")).strip()[:200]
                for r in (cve_obj.get("references") or ())[:5]
                if isinstance(r, Mapping) and str(r.get("url", "")).strip()
            )

            # Extrai produto e faixas a partir de configurations[].nodes[].cpeMatch[]
            por_produto: Dict[str, List[Dict[str, str]]] = {}
            for cfg in cve_obj.get("configurations") or ():
                if not isinstance(cfg, Mapping):
                    continue
                for nd in cfg.get("nodes") or ():
                    if not isinstance(nd, Mapping):
                        continue
                    for cm in nd.get("cpeMatch") or ():
                        if not isinstance(cm, Mapping) or not bool(cm.get("vulnerable", True)):
                            continue
                        crit = str(cm.get("criteria", "")).strip()
                        partes_cpe = crit.split(":")
                        if len(partes_cpe) < 6:
                            continue
                        prod_cpe = partes_cpe[4].strip().lower()
                        ver_cpe = partes_cpe[5].strip()
                        if not prod_cpe or prod_cpe in ("*", "-"):
                            continue
                        fx: Dict[str, str] = {}
                        if cm.get("versionStartIncluding"):
                            fx["min_inc"] = str(cm["versionStartIncluding"]).strip()
                        elif cm.get("versionStartExcluding"):
                            fx["min_exc"] = str(cm["versionStartExcluding"]).strip()
                        if cm.get("versionEndIncluding"):
                            fx["max_inc"] = str(cm["versionEndIncluding"]).strip()
                        elif cm.get("versionEndExcluding"):
                            fx["max_exc"] = str(cm["versionEndExcluding"]).strip()
                        if not fx and ver_cpe not in ("*", "-", ""):
                            fx["eq"] = ver_cpe
                        if fx:
                            por_produto.setdefault(prod_cpe, []).append(fx)

            if not por_produto:
                ignorados += 1
                continue

            # Registra o primeiro produto principal (NVD 1 CVE -> 1 chave primária cve_id)
            prod_princ, faixas_princ = next(iter(por_produto.items()))
            aliases_nvd = tuple(dict.fromkeys([prod_princ, prod_princ.replace("_", "-")]))
            entradas.append(
                EntradaCVEOffline(
                    cve_id=cve_id,
                    produto=prod_princ,
                    aliases=aliases_nvd,
                    faixas=tuple(faixas_princ),
                    cvss_v3=round(max(0.0, min(10.0, cvss)), 1),
                    severidade=_severidade_de_cvss(cvss, sev_raw),
                    cwe=cwe,
                    resumo=resumo or f"{cve_id} em {prod_princ}",
                    referencias=refs,
                    fonte=fonte_padrao,
                    atualizado_em=agora,
                )
            )
        return entradas, ignorados

    raise ValueError(
        "Formato JSON inválido para importação CVE offline (esperado lista, {'cves': [...]} ou NVD JSON 2.0 {'vulnerabilities': [...]})."
    )


def _row_para_entrada_cve(row: Tuple[Any, ...]) -> Optional[EntradaCVEOffline]:
    try:
        aliases_l = json.loads(str(row[2]))
        faixas_l = json.loads(str(row[3]))
        refs_l = json.loads(str(row[8]))
        return EntradaCVEOffline(
            cve_id=str(row[0]),
            produto=str(row[1]),
            aliases=tuple(str(a) for a in aliases_l),
            faixas=tuple(dict(f) for f in faixas_l if isinstance(f, Mapping)),
            cvss_v3=float(row[4] or 0.0),
            severidade=str(row[5]),
            cwe=str(row[6] or ""),
            resumo=str(row[7] or ""),
            referencias=tuple(str(r) for r in refs_l),
            fonte=str(row[9] or "seed_curado_airgap"),
            atualizado_em=str(row[10] or ""),
        )
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        logger.debug("[CVE-OFFLINE] Registro ignorado por JSON inválido: %s", exc)
        return None


def _carregar_catalogo_de_conexao_ro(conn_ro: Optional[sqlite3.Connection]) -> Tuple[EntradaCVEOffline, ...]:
    """Lê catálogo da conexão SQLite `?mode=ro` ou recorre ao seed curado em memória se tabela ausente."""
    if conn_ro is None:
        return SEED_CVES_AIRGAP_VERIFICAVEIS
    tabs = {
        str(r[0])
        for r in conn_ro.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    if "cve_catalogo_offline" not in tabs:
        return SEED_CVES_AIRGAP_VERIFICAVEIS
    rows = conn_ro.execute(
        """
        SELECT cve_id, produto, aliases_json, faixas_json, cvss_v3, severidade,
               cwe, resumo, referencias_json, fonte, atualizado_em
        FROM cve_catalogo_offline
        ORDER BY cvss_v3 DESC, cve_id ASC
        """
    ).fetchall()
    if not rows:
        return SEED_CVES_AIRGAP_VERIFICAVEIS
    entradas: List[EntradaCVEOffline] = []
    for r in rows:
        ent = _row_para_entrada_cve(r)
        if ent is not None:
            entradas.append(ent)
    return tuple(entradas) if entradas else SEED_CVES_AIRGAP_VERIFICAVEIS


def correlacionar_softwares_contra_catalogo(
    softwares: Sequence[SoftwareDetectado],
    catalogo: Sequence[EntradaCVEOffline],
) -> Tuple[MatchCVEOffline, ...]:
    """Cruza lista de `SoftwareDetectado` contra o catálogo offline com zero alucinações (Regra 4)."""
    if not softwares or not catalogo:
        return ()
    por_prod: Dict[str, List[EntradaCVEOffline]] = {}
    for ent in catalogo:
        por_prod.setdefault(ent.produto.lower(), []).append(ent)

    matches: List[MatchCVEOffline] = []
    vistos: set[Tuple[str, str, int, str]] = set()
    for sw in softwares:
        candidatos = por_prod.get(sw.produto_canonico.lower(), ())
        if not candidatos:
            continue
        confianca = "POTENCIAL_BACKPORT_DISTRO" if sw.distro_tag else "EXATA_UPSTREAM"
        for ent in candidatos:
            faixa_hit: Optional[str] = None
            for fx in ent.faixas:
                if versao_na_faixa(sw.versao_normalizada, fx):
                    faixa_hit = formatar_faixa_legivel(fx)
                    break
            if faixa_hit is None:
                continue
            chave = (ent.cve_id, sw.produto_canonico, int(sw.porta), sw.versao_normalizada)
            if chave in vistos:
                continue
            vistos.add(chave)
            matches.append(
                MatchCVEOffline(
                    cve_id=ent.cve_id,
                    produto=ent.produto,
                    versao_detectada=sw.versao_raw or sw.versao_normalizada,
                    porta=int(sw.porta),
                    proto=sw.proto,
                    origem_evidencia=sw.origem_evidencia,
                    confianca_match=confianca,
                    cvss_v3=ent.cvss_v3,
                    severidade=ent.severidade,
                    cwe=ent.cwe,
                    resumo=ent.resumo,
                    faixa_casada=faixa_hit,
                )
            )
    matches.sort(key=lambda m: (-float(m.cvss_v3), m.cve_id, int(m.porta)))
    return tuple(matches)


class BaseCVEOffline:
    """
    Repositório SQLite WAL e motor de correlação de CVEs 100% offline / air-gapped.
    """

    def __init__(self, db_gateway: Optional[Any] = None, *, popular_seed: bool = True) -> None:
        self.db_gateway = db_gateway
        if self.db_gateway is not None:
            self._garantir_tabelas()
            if popular_seed:
                self._garantir_seed_inicial()

    def _garantir_tabelas(self) -> None:
        if self.db_gateway is None:
            return
        with self.db_gateway.transacao_escrita() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cve_catalogo_offline (
                    cve_id            TEXT PRIMARY KEY,
                    produto           TEXT NOT NULL,
                    aliases_json      TEXT NOT NULL CHECK(json_valid(aliases_json)),
                    faixas_json       TEXT NOT NULL CHECK(json_valid(faixas_json)),
                    cvss_v3           REAL NOT NULL DEFAULT 0.0,
                    severidade        TEXT NOT NULL,
                    cwe               TEXT NOT NULL DEFAULT '',
                    resumo            TEXT NOT NULL,
                    referencias_json  TEXT NOT NULL CHECK(json_valid(referencias_json)),
                    fonte             TEXT NOT NULL DEFAULT 'seed_curado_airgap',
                    atualizado_em     TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_cve_offline_produto
                ON cve_catalogo_offline(produto)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dossie_cves_correlacionadas (
                    id                INTEGER PRIMARY KEY AUTOINCREMENT,
                    dossie_id         INTEGER NOT NULL,
                    cve_id            TEXT NOT NULL,
                    produto           TEXT NOT NULL,
                    versao_detectada  TEXT NOT NULL,
                    porta             INTEGER NOT NULL DEFAULT 0,
                    proto             TEXT NOT NULL DEFAULT 'tcp',
                    origem_evidencia  TEXT NOT NULL,
                    confianca_match   TEXT NOT NULL,
                    cvss_v3           REAL NOT NULL DEFAULT 0.0,
                    severidade        TEXT NOT NULL,
                    resumo            TEXT NOT NULL,
                    criado_em         TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_dossie_cves_did
                ON dossie_cves_correlacionadas(dossie_id)
                """
            )

    def _garantir_seed_inicial(self) -> None:
        if self.db_gateway is None:
            return
        with self.db_gateway.transacao_escrita() as conn:
            for ent in SEED_CVES_AIRGAP_VERIFICAVEIS:
                conn.execute(
                    """
                    INSERT INTO cve_catalogo_offline (
                        cve_id, produto, aliases_json, faixas_json, cvss_v3, severidade,
                        cwe, resumo, referencias_json, fonte, atualizado_em
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        produto = excluded.produto,
                        aliases_json = excluded.aliases_json,
                        faixas_json = excluded.faixas_json,
                        cvss_v3 = excluded.cvss_v3,
                        severidade = excluded.severidade,
                        cwe = excluded.cwe,
                        resumo = excluded.resumo,
                        referencias_json = excluded.referencias_json,
                        atualizado_em = excluded.atualizado_em
                    WHERE cve_catalogo_offline.fonte = 'seed_curado_airgap'
                    """,
                    (
                        ent.cve_id,
                        ent.produto,
                        json.dumps(list(ent.aliases), ensure_ascii=False, separators=(",", ":")),
                        json.dumps([dict(f) for f in ent.faixas], ensure_ascii=False, separators=(",", ":")),
                        float(ent.cvss_v3),
                        ent.severidade,
                        ent.cwe,
                        ent.resumo,
                        json.dumps(list(ent.referencias), ensure_ascii=False, separators=(",", ":")),
                        ent.fonte,
                        ent.atualizado_em,
                    ),
                )

    def carregar_catalogo(self) -> Tuple[EntradaCVEOffline, ...]:
        if self.db_gateway is None:
            return SEED_CVES_AIRGAP_VERIFICAVEIS
        return self.db_gateway.executar_leitura(_carregar_catalogo_de_conexao_ro)

    def importar_payload_dict(
        self,
        payload: Any,
        *,
        fonte: str = "import_local:web",
        origem_rotulo: str = "payload_json",
    ) -> Dict[str, Any]:
        """Importa CVEs a partir de um payload JSON já parseado (HIVEMIND ou NVD JSON 2.0) sob WAL."""
        if self.db_gateway is None:
            raise RuntimeError("db_gateway obrigatório para importar entradas CVE no SQLite WAL.")
        fonte_norm = str(fonte or "import_local:web").strip() or "import_local:web"
        entradas, ignorados = _parsear_entradas_nvd_ou_hivemind(payload, fonte_padrao=fonte_norm)

        with self.db_gateway.transacao_escrita() as conn:
            for ent in entradas:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO cve_catalogo_offline (
                        cve_id, produto, aliases_json, faixas_json, cvss_v3, severidade,
                        cwe, resumo, referencias_json, fonte, atualizado_em
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ent.cve_id,
                        ent.produto,
                        json.dumps(list(ent.aliases), ensure_ascii=False, separators=(",", ":")),
                        json.dumps([dict(f) for f in ent.faixas], ensure_ascii=False, separators=(",", ":")),
                        float(ent.cvss_v3),
                        ent.severidade,
                        ent.cwe,
                        ent.resumo,
                        json.dumps(list(ent.referencias), ensure_ascii=False, separators=(",", ":")),
                        ent.fonte,
                        ent.atualizado_em,
                    ),
                )
            row_tot = conn.execute("SELECT COUNT(*) FROM cve_catalogo_offline").fetchone()
            total_cat = int(row_tot[0] or 0) if row_tot is not None else len(entradas)

        return {
            "arquivo": str(origem_rotulo),
            "fonte": fonte_norm,
            "importados": len(entradas),
            "ignorados": ignorados,
            "total_catalogo": total_cat,
            "cves_importadas": [e.cve_id for e in entradas],
        }

    def importar_json_local(self, caminho_arquivo: str | os.PathLike[str]) -> Dict[str, Any]:
        """Importa CVEs de um arquivo JSON local (HIVEMIND ou NVD JSON 2.0) sob transação WAL."""
        if self.db_gateway is None:
            raise RuntimeError("db_gateway obrigatório para importar entradas CVE no SQLite WAL.")
        caminho_p = Path(os.path.abspath(os.path.expanduser(str(caminho_arquivo))))
        if not caminho_p.is_file():
            raise FileNotFoundError(f"Arquivo JSON CVE offline não encontrado: {caminho_p}")
        raw_txt = caminho_p.read_text(encoding="utf-8")
        payload = json.loads(raw_txt)
        fonte_arq = f"import_local:{caminho_p.name}"
        return self.importar_payload_dict(payload, fonte=fonte_arq, origem_rotulo=str(caminho_p))

    def correlacionar_texto(
        self,
        texto: str,
        *,
        porta: int = 0,
        proto: str = "tcp",
        origem_evidencia: str = "texto",
    ) -> Tuple[MatchCVEOffline, ...]:
        catalogo = self.carregar_catalogo()
        alias_map = _construir_mapa_aliases(catalogo)
        softwares = extrair_software_versoes_texto(
            texto,
            porta=porta,
            proto=proto,
            origem_evidencia=origem_evidencia,
            alias_map=alias_map,
        )
        return correlacionar_softwares_contra_catalogo(softwares, catalogo)

    def correlacionar_dossie(self, dossie: Any) -> Tuple[MatchCVEOffline, ...]:
        catalogo = self.carregar_catalogo()
        alias_map = _construir_mapa_aliases(catalogo)
        softwares = extrair_softwares_dossie(dossie, alias_map=alias_map)
        return correlacionar_softwares_contra_catalogo(softwares, catalogo)

    def correlacionar_e_persistir_dossie(
        self,
        dossie_id: int,
        dossie: Any,
        *,
        conn: Optional[sqlite3.Connection] = None,
    ) -> Tuple[MatchCVEOffline, ...]:
        """Correlaciona e persiste os matches reais do dossiê em `dossie_cves_correlacionadas`."""
        if conn is not None:
            catalogo = _carregar_catalogo_de_conexao_ro(conn)
            alias_map = _construir_mapa_aliases(catalogo)
            softwares = extrair_softwares_dossie(dossie, alias_map=alias_map)
            matches = correlacionar_softwares_contra_catalogo(softwares, catalogo)
        else:
            matches = self.correlacionar_dossie(dossie)
        if self.db_gateway is None and conn is None:
            return matches
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        def _gravar(c: sqlite3.Connection) -> None:
            c.execute("DELETE FROM dossie_cves_correlacionadas WHERE dossie_id = ?", (int(dossie_id),))
            for m in matches:
                c.execute(
                    """
                    INSERT INTO dossie_cves_correlacionadas (
                        dossie_id, cve_id, produto, versao_detectada, porta, proto,
                        origem_evidencia, confianca_match, cvss_v3, severidade, resumo, criado_em
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        int(dossie_id),
                        m.cve_id,
                        m.produto,
                        m.versao_detectada,
                        int(m.porta),
                        m.proto,
                        m.origem_evidencia,
                        m.confianca_match,
                        float(m.cvss_v3),
                        m.severidade,
                        m.resumo,
                        agora,
                    ),
                )

        if conn is not None:
            _gravar(conn)
        elif self.db_gateway is not None:
            with self.db_gateway.transacao_escrita() as c_tx:
                _gravar(c_tx)
        return matches

    def listar_cves_dossie(self, dossie_id: int) -> Tuple[MatchCVEOffline, ...]:
        if self.db_gateway is None:
            return ()

        def _ler(conn: sqlite3.Connection) -> Tuple[MatchCVEOffline, ...]:
            rows = conn.execute(
                """
                SELECT cve_id, produto, versao_detectada, porta, proto, origem_evidencia,
                       confianca_match, cvss_v3, severidade, resumo
                FROM dossie_cves_correlacionadas
                WHERE dossie_id = ?
                ORDER BY cvss_v3 DESC, cve_id ASC
                """,
                (int(dossie_id),),
            ).fetchall()
            return tuple(
                MatchCVEOffline(
                    cve_id=str(r[0]),
                    produto=str(r[1]),
                    versao_detectada=str(r[2]),
                    porta=int(r[3] or 0),
                    proto=str(r[4] or "tcp"),
                    origem_evidencia=str(r[5] or ""),
                    confianca_match=str(r[6] or "EXATA_UPSTREAM"),
                    cvss_v3=float(r[7] or 0.0),
                    severidade=str(r[8] or "MEDIA"),
                    cwe="",
                    resumo=str(r[9] or ""),
                )
                for r in rows
            )

        return self.db_gateway.executar_leitura(_ler)

    def obter_status(self) -> Dict[str, Any]:
        if self.db_gateway is None:
            return self.obter_status_somente_leitura(None)
        return self.db_gateway.executar_leitura(self.obter_status_somente_leitura)

    def buscar(self, termo: str = "", versao: str = "") -> Dict[str, Any]:
        if self.db_gateway is None:
            return self.buscar_somente_leitura(termo=termo, versao=versao, conn_ro=None)
        return self.db_gateway.executar_leitura(
            lambda conn: self.buscar_somente_leitura(termo=termo, versao=versao, conn_ro=conn)
        )

    @staticmethod
    def correlacionar_dossie_em_memoria(dossie: Any) -> Tuple[MatchCVEOffline, ...]:
        """Correlação pura em memória usando o seed verificável (zero escrita SQLite)."""
        alias_map = _construir_mapa_aliases(SEED_CVES_AIRGAP_VERIFICAVEIS)
        softwares = extrair_softwares_dossie(dossie, alias_map=alias_map)
        return correlacionar_softwares_contra_catalogo(softwares, SEED_CVES_AIRGAP_VERIFICAVEIS)

    @staticmethod
    def correlacionar_dossie_somente_leitura(
        dossie: Any,
        conn_ro: Optional[sqlite3.Connection] = None,
    ) -> Tuple[MatchCVEOffline, ...]:
        """Correlaciona um dossiê sobre `?mode=ro` sem abrir escrita no banco."""
        catalogo = _carregar_catalogo_de_conexao_ro(conn_ro)
        alias_map = _construir_mapa_aliases(catalogo)
        softwares = extrair_softwares_dossie(dossie, alias_map=alias_map)
        return correlacionar_softwares_contra_catalogo(softwares, catalogo)

    @staticmethod
    def obter_status_somente_leitura(conn_ro: Optional[sqlite3.Connection] = None) -> Dict[str, Any]:
        """Retorna estatísticas do catálogo offline em modo estritamente somente-leitura."""
        catalogo = _carregar_catalogo_de_conexao_ro(conn_ro)
        por_produto: Dict[str, int] = {}
        por_severidade: Dict[str, int] = {}
        fontes: Dict[str, int] = {}
        for ent in catalogo:
            por_produto[ent.produto] = por_produto.get(ent.produto, 0) + 1
            por_severidade[ent.severidade] = por_severidade.get(ent.severidade, 0) + 1
            fontes[ent.fonte] = fontes.get(ent.fonte, 0) + 1

        total_correlacoes = 0
        tabela_presente = False
        if conn_ro is not None:
            tabs = {
                str(r[0])
                for r in conn_ro.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            tabela_presente = "cve_catalogo_offline" in tabs
            if "dossie_cves_correlacionadas" in tabs:
                row_c = conn_ro.execute("SELECT COUNT(*) FROM dossie_cves_correlacionadas").fetchone()
                total_correlacoes = int(row_c[0] or 0) if row_c is not None else 0

        return {
            "air_gap": True,
            "tabela_sqlite_presente": tabela_presente,
            "total_cves": len(catalogo),
            "produtos_cobertos": sorted(por_produto.keys()),
            "por_produto": dict(sorted(por_produto.items())),
            "por_severidade": dict(sorted(por_severidade.items())),
            "fontes": dict(sorted(fontes.items())),
            "total_correlacoes_dossies": total_correlacoes,
        }

    @staticmethod
    def buscar_somente_leitura(
        *,
        termo: str = "",
        versao: str = "",
        conn_ro: Optional[sqlite3.Connection] = None,
    ) -> Dict[str, Any]:
        """Busca CVEs por CVE-ID, produto, alias ou texto e opcionalmente testa versão exata."""
        catalogo = _carregar_catalogo_de_conexao_ro(conn_ro)
        termo_l = str(termo or "").strip().lower()
        ver_s = str(versao or "").strip()

        # Se `termo` já vier no formato "produto/versao" ou "produto versao" e `versao` vazio, extrai
        if termo_l and not ver_s:
            alias_map = _construir_mapa_aliases(catalogo)
            sws = extrair_software_versoes_texto(termo, alias_map=alias_map, origem_evidencia="cli_search")
            if sws:
                matches_dir = correlacionar_softwares_contra_catalogo(sws, catalogo)
                return {
                    "consulta": termo,
                    "versao_avaliada": sws[0].versao_normalizada,
                    "softwares_detectados": [s.to_dict() for s in sws],
                    "matches_versao": [m.to_dict() for m in matches_dir],
                    "resultados": [m.to_dict() for m in matches_dir],
                    "total": len(matches_dir),
                }

        filtradas: List[EntradaCVEOffline] = []
        for ent in catalogo:
            if not termo_l:
                filtradas.append(ent)
                continue
            bate_termo = (
                termo_l in ent.cve_id.lower()
                or termo_l in ent.produto.lower()
                or any(termo_l in al.lower() for al in ent.aliases)
                or termo_l in ent.resumo.lower()
                or termo_l in ent.cwe.lower()
            )
            if bate_termo:
                filtradas.append(ent)

        if ver_s:
            ver_norm = _extrair_versao_canonica_str(ver_s)
            distro = _detectar_tag_distro_contexto(ver_s, ver_s)
            confianca = "POTENCIAL_BACKPORT_DISTRO" if distro else "EXATA_UPSTREAM"
            matches_v: List[MatchCVEOffline] = []
            for ent in filtradas:
                if not ver_norm:
                    continue
                for fx in ent.faixas:
                    if versao_na_faixa(ver_norm, fx):
                        matches_v.append(
                            MatchCVEOffline(
                                cve_id=ent.cve_id,
                                produto=ent.produto,
                                versao_detectada=ver_s,
                                porta=0,
                                proto="tcp",
                                origem_evidencia="cli_search",
                                confianca_match=confianca,
                                cvss_v3=ent.cvss_v3,
                                severidade=ent.severidade,
                                cwe=ent.cwe,
                                resumo=ent.resumo,
                                faixa_casada=formatar_faixa_legivel(fx),
                            )
                        )
                        break
            matches_v.sort(key=lambda m: (-float(m.cvss_v3), m.cve_id))
            return {
                "consulta": termo,
                "versao_avaliada": ver_norm or ver_s,
                "matches_versao": [m.to_dict() for m in matches_v],
                "resultados": [m.to_dict() for m in matches_v],
                "total": len(matches_v),
            }

        return {
            "consulta": termo,
            "versao_avaliada": "",
            "resultados": [e.to_dict() for e in filtradas],
            "total": len(filtradas),
        }


__all__ = [
    "BaseCVEOffline",
    "EntradaCVEOffline",
    "MatchCVEOffline",
    "SEED_CVES_AIRGAP_VERIFICAVEIS",
    "SoftwareDetectado",
    "comparar_versoes_semantica",
    "correlacionar_softwares_contra_catalogo",
    "extrair_software_versoes_texto",
    "extrair_softwares_dossie",
    "formatar_faixa_legivel",
    "normalizar_versao_semantica",
    "versao_na_faixa",
]
