#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Core/analisador_servidor.py — Núcleo Dual-Mode (Externo + Interno) Stdlib-Only do Projeto HIVEMIND.

Fornece:
- Catálogo imutável `_SONDAS_INTERNAS_ALLOWLIST` (proibindo comandos arbitrários via SSH);
- Validadores anti-injection e DTOs congelados para conexão SSH batch-mode, superfície externa,
  postura interna do sistema operacional e correlação determinística Externa x Interna;
- `ConectorInternoServidor` para coleta dual-mode (`LOCAL_OS` em loopback e `SSH_BATCHMODE`
  via OpenSSH nativo com multiplexação POSIX `ControlMaster` privada `0o700` `< 100 B`);
- Parsers determinísticos stdlib (`nmap`, `tcp_sonda`, `curl`/HTTP headers, `ss -tulpn`,
  `netstat -ano` multi-idioma, `tasklist /FO CSV /NH`);
- `CorrelatorExternoInterno` para partição disjunta (`expostos`, `loopback_ocultos`,
  `filtrados`, `nat_ou_efemeros`), alertas CIS/ATT&CK e `risco_score` auditável.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.terminal_harness import CausaErroTerminal, ResultadoExecucaoTerminal, TerminalToolHarness

logger = logging.getLogger("hivemind.analisador_servidor")

_METACARACTERES_PROIBIDOS_SSH: Tuple[str, ...] = (
    "\x00",
    "\r",
    "\n",
    ";",
    "|",
    "&",
    "$",
    "`",
    "<",
    ">",
    "(",
    ")",
    "{",
    "}",
    '"',
    "'",
    "\\",
    "!",
    "*",
    "?",
)

_RE_USUARIO_SSH = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,63}$")
_RE_HOST_SSH = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")
_RE_HOST_INICIO_DIGITO = re.compile(r"^[0-9A-Za-z._:-]+$")

_OPCOES_O_PROIBIDAS_SSH: frozenset[str] = frozenset({
    "proxycommand",
    "localcommand",
    "permitlocalcommand",
    "remotecommand",
    "knownhostscommand",
    "pkcs11provider",
    "securitykeyprovider",
})

_FLAGS_PROIBIDAS_SSH: frozenset[str] = frozenset({
    "-F",
    "-I",
    "-L",
    "-R",
    "-D",
    "-W",
    "-J",
})

_PORTAS_ADMINISTRATIVAS_CRITICAS: frozenset[int] = frozenset({
    22,
    23,
    2375,
    3306,
    5432,
    6379,
    27017,
    11434,
})

_FAMILIAS_PRODUTO_CONCORRENTES: Tuple[Tuple[str, frozenset[str]], ...] = (
    ("nginx", frozenset({"nginx"})),
    ("apache", frozenset({"apache2", "httpd"})),
    ("openssh", frozenset({"sshd", "ssh"})),
    ("dropbear", frozenset({"dropbear"})),
    ("redis", frozenset({"redis-server", "redis"})),
    ("postgres", frozenset({"postgres", "postmaster"})),
    ("mysql", frozenset({"mysqld", "mariadbd"})),
    ("ollama", frozenset({"ollama"})),
)


@dataclass(frozen=True)
class SondaInternaSpec:
    """Especificação imutável de uma sonda diagnóstica interna autorizada."""

    probe_id: str
    argv: Tuple[str, ...]
    plataforma: str  # "posix" | "win32" | "ambos"
    criticidade: str
    timeout_s: float
    requer_root_opcional: bool
    tecnica_mitre: str


_SONDAS_INTERNAS_ALLOWLIST: Dict[str, SondaInternaSpec] = {
    "uname": SondaInternaSpec(
        probe_id="uname",
        argv=("uname", "-a"),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1082",
    ),
    "os_release": SondaInternaSpec(
        probe_id="os_release",
        argv=("cat", "/etc/os-release"),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1082",
    ),
    "id": SondaInternaSpec(
        probe_id="id",
        argv=("id",),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1087",
    ),
    "sudo_list": SondaInternaSpec(
        probe_id="sudo_list",
        argv=("sudo", "-n", "-l"),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1548.003",
    ),
    "ss_listen": SondaInternaSpec(
        probe_id="ss_listen",
        argv=("ss", "-tulpn"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=4.0,
        requer_root_opcional=True,
        tecnica_mitre="T1049",
    ),
    "netstat_listen": SondaInternaSpec(
        probe_id="netstat_listen",
        argv=("netstat", "-tuln"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=4.0,
        requer_root_opcional=False,
        tecnica_mitre="T1049",
    ),
    "ip_addr": SondaInternaSpec(
        probe_id="ip_addr",
        argv=("ip", "-4", "addr"),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1016",
    ),
    "ip_route": SondaInternaSpec(
        probe_id="ip_route",
        argv=("ip", "-4", "route"),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1016",
    ),
    "ps_procs": SondaInternaSpec(
        probe_id="ps_procs",
        argv=("ps", "-eo", "pid,ppid,user,comm"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=4.0,
        requer_root_opcional=False,
        tecnica_mitre="T1057",
    ),
    "df_disk": SondaInternaSpec(
        probe_id="df_disk",
        argv=("df", "-P", "-h"),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1082",
    ),
    "win_netstat": SondaInternaSpec(
        probe_id="win_netstat",
        argv=("netstat", "-ano"),
        plataforma="win32",
        criticidade="MEDIA",
        timeout_s=5.0,
        requer_root_opcional=False,
        tecnica_mitre="T1049",
    ),
    "win_tasklist": SondaInternaSpec(
        probe_id="win_tasklist",
        argv=("tasklist", "/FO", "CSV", "/NH"),
        plataforma="win32",
        criticidade="MEDIA",
        timeout_s=5.0,
        requer_root_opcional=False,
        tecnica_mitre="T1057",
    ),
    "win_whoami": SondaInternaSpec(
        probe_id="win_whoami",
        argv=("whoami", "/priv"),
        plataforma="win32",
        criticidade="BAIXA",
        timeout_s=4.0,
        requer_root_opcional=False,
        tecnica_mitre="T1087",
    ),
    "systemd_services": SondaInternaSpec(
        probe_id="systemd_services",
        argv=("systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1007",
    ),
    "systemd_timers": SondaInternaSpec(
        probe_id="systemd_timers",
        argv=("systemctl", "list-timers", "--all", "--no-pager", "--no-legend"),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1053.006",
    ),
    "cron_sys": SondaInternaSpec(
        probe_id="cron_sys",
        argv=("cat", "/etc/crontab"),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1053.003",
    ),
    "ip_neigh": SondaInternaSpec(
        probe_id="ip_neigh",
        argv=("ip", "-4", "neigh", "show"),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1016",
    ),
    "etc_hosts": SondaInternaSpec(
        probe_id="etc_hosts",
        argv=("cat", "/etc/hosts"),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1016",
    ),
    "firewall_nft": SondaInternaSpec(
        probe_id="firewall_nft",
        argv=("nft", "list", "ruleset"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=3.0,
        requer_root_opcional=True,
        tecnica_mitre="T1518.001",
    ),
    "firewall_iptables": SondaInternaSpec(
        probe_id="firewall_iptables",
        argv=("iptables", "-S"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=3.0,
        requer_root_opcional=True,
        tecnica_mitre="T1518.001",
    ),
    "firewall_ufw": SondaInternaSpec(
        probe_id="firewall_ufw",
        argv=("ufw", "status", "verbose"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=3.0,
        requer_root_opcional=True,
        tecnica_mitre="T1518.001",
    ),
    "containers_docker": SondaInternaSpec(
        probe_id="containers_docker",
        argv=("docker", "ps", "-a", "--no-trunc"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=3.0,
        requer_root_opcional=True,
        tecnica_mitre="T1613",
    ),
    "suid_bins": SondaInternaSpec(
        probe_id="suid_bins",
        argv=("find", "/usr/bin", "/bin", "/usr/sbin", "-xdev", "-perm", "-4000", "-type", "f"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=5.0,
        requer_root_opcional=False,
        tecnica_mitre="T1548.001",
    ),
    "caps_bins": SondaInternaSpec(
        probe_id="caps_bins",
        argv=("getcap", "-r", "/usr/bin", "/bin"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=4.0,
        requer_root_opcional=False,
        tecnica_mitre="T1548",
    ),
}

_MAPA_COMANDO_REMOTO_PROBE: Dict[str, str] = {
    " ".join(spec.argv): probe_id for probe_id, spec in _SONDAS_INTERNAS_ALLOWLIST.items()
}

_SONDAS_PADRAO_POSIX: Tuple[str, ...] = (
    "uname",
    "os_release",
    "id",
    "sudo_list",
    "ss_listen",
    "netstat_listen",
    "ip_addr",
    "ip_route",
    "ps_procs",
    "df_disk",
    "systemd_services",
    "systemd_timers",
    "cron_sys",
    "ip_neigh",
    "etc_hosts",
    "firewall_nft",
    "firewall_iptables",
    "firewall_ufw",
    "containers_docker",
    "suid_bins",
    "caps_bins",
)

_SONDAS_PADRAO_WIN32: Tuple[str, ...] = (
    "win_whoami",
    "win_tasklist",
    "win_netstat",
)


@dataclass(frozen=True)
class ConfigConexaoSSH:
    """Parâmetros imutáveis para coleta interna autenticada via OpenSSH BatchMode."""

    host: str
    usuario: str = ""
    porta: int = 22
    chave_privada: Optional[str] = None
    hostkey_policy: str = "accept-new"
    connect_timeout_s: int = 5
    usar_control_master: bool = True
    known_hosts_file: Optional[str] = None


@dataclass(frozen=True)
class EndpointExterno:
    """Serviço/porta observado a partir da superfície externa."""

    proto: str
    porta: int
    servico: str = ""
    versao: str = ""
    banner: str = ""
    origem_ferramenta: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "proto": self.proto,
            "porta": int(self.porta),
            "servico": self.servico,
            "versao": self.versao,
            "banner": self.banner,
            "origem_ferramenta": self.origem_ferramenta,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "EndpointExterno":
        return cls(
            proto=str(raw.get("proto", "tcp")),
            porta=int(raw.get("porta", 0)),
            servico=str(raw.get("servico", "")),
            versao=str(raw.get("versao", "")),
            banner=str(raw.get("banner", "")),
            origem_ferramenta=str(raw.get("origem_ferramenta", "")),
        )


@dataclass(frozen=True)
class SocketInterno:
    """Socket passivo observado internamente no sistema operacional."""

    proto: str
    porta: int
    ip_bind: str
    escopo_bind: str  # "LOOPBACK" | "WILDCARD" | "INTERFACE"
    estado: str
    pid: Optional[int] = None
    processo: str = ""
    usuario: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "proto": self.proto,
            "porta": int(self.porta),
            "ip_bind": self.ip_bind,
            "escopo_bind": self.escopo_bind,
            "estado": self.estado,
            "pid": int(self.pid) if self.pid is not None else None,
            "processo": self.processo,
            "usuario": self.usuario,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "SocketInterno":
        pid_raw = raw.get("pid")
        return cls(
            proto=str(raw.get("proto", "tcp")),
            porta=int(raw.get("porta", 0)),
            ip_bind=str(raw.get("ip_bind", "")),
            escopo_bind=str(raw.get("escopo_bind", "INTERFACE")),
            estado=str(raw.get("estado", "LISTEN")),
            pid=int(pid_raw) if pid_raw is not None else None,
            processo=str(raw.get("processo", "")),
            usuario=str(raw.get("usuario", "")),
        )


@dataclass(frozen=True)
class PosturaInternaSnapshot:
    """Retrato estruturado do estado interno do servidor/hospedeiro."""

    modo_coleta: str
    status_coleta: str
    sistema_operacional: str
    kernel: str
    usuario_atual: str
    uid_ou_priv: str
    sudo_nopasswd: Optional[bool]
    regras_sudo_resumo: Tuple[str, ...]
    sockets: Tuple[SocketInterno, ...]
    processos_resumo: Tuple[Dict[str, str], ...]
    interfaces_resumo: Tuple[str, ...]
    rotas_resumo: Tuple[str, ...]
    erros_nao_fatais: Tuple[str, ...]
    latencia_total_ms: float
    servicos_systemd: Tuple[str, ...] = ()
    cron_e_timers: Tuple[str, ...] = ()
    vizinhos_rede: Tuple[str, ...] = ()
    hosts_locais: Tuple[str, ...] = ()
    firewall_resumo: Tuple[str, ...] = ()
    containers_resumo: Tuple[str, ...] = ()
    suid_e_caps: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "modo_coleta": self.modo_coleta,
            "status_coleta": self.status_coleta,
            "sistema_operacional": self.sistema_operacional,
            "kernel": self.kernel,
            "usuario_atual": self.usuario_atual,
            "uid_ou_priv": self.uid_ou_priv,
            "sudo_nopasswd": self.sudo_nopasswd,
            "regras_sudo_resumo": list(self.regras_sudo_resumo),
            "sockets": [s.to_dict() for s in self.sockets],
            "processos_resumo": [dict(p) for p in self.processos_resumo],
            "interfaces_resumo": list(self.interfaces_resumo),
            "rotas_resumo": list(self.rotas_resumo),
            "erros_nao_fatais": list(self.erros_nao_fatais),
            "latencia_total_ms": float(self.latencia_total_ms),
            "servicos_systemd": list(self.servicos_systemd),
            "cron_e_timers": list(self.cron_e_timers),
            "vizinhos_rede": list(self.vizinhos_rede),
            "hosts_locais": list(self.hosts_locais),
            "firewall_resumo": list(self.firewall_resumo),
            "containers_resumo": list(self.containers_resumo),
            "suid_e_caps": list(self.suid_e_caps),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "PosturaInternaSnapshot":
        return cls(
            modo_coleta=str(raw.get("modo_coleta", "LOCAL_OS")),
            status_coleta=str(raw.get("status_coleta", "INDISPONIVEL")),
            sistema_operacional=str(raw.get("sistema_operacional", "")),
            kernel=str(raw.get("kernel", "")),
            usuario_atual=str(raw.get("usuario_atual", "")),
            uid_ou_priv=str(raw.get("uid_ou_priv", "")),
            sudo_nopasswd=raw.get("sudo_nopasswd"),
            regras_sudo_resumo=tuple(str(x) for x in raw.get("regras_sudo_resumo", ())),
            sockets=tuple(SocketInterno.from_dict(s) for s in raw.get("sockets", ())),
            processos_resumo=tuple(dict(p) for p in raw.get("processos_resumo", ())),
            interfaces_resumo=tuple(str(x) for x in raw.get("interfaces_resumo", ())),
            rotas_resumo=tuple(str(x) for x in raw.get("rotas_resumo", ())),
            erros_nao_fatais=tuple(str(x) for x in raw.get("erros_nao_fatais", ())),
            latencia_total_ms=float(raw.get("latencia_total_ms", 0.0)),
            servicos_systemd=tuple(str(x) for x in raw.get("servicos_systemd", ())),
            cron_e_timers=tuple(str(x) for x in raw.get("cron_e_timers", ())),
            vizinhos_rede=tuple(str(x) for x in raw.get("vizinhos_rede", ())),
            hosts_locais=tuple(str(x) for x in raw.get("hosts_locais", ())),
            firewall_resumo=tuple(str(x) for x in raw.get("firewall_resumo", ())),
            containers_resumo=tuple(str(x) for x in raw.get("containers_resumo", ())),
            suid_e_caps=tuple(str(x) for x in raw.get("suid_e_caps", ())),
        )


@dataclass(frozen=True)
class AchadoCorrelacao:
    """Elemento individual classificado pela matriz Externa x Interna."""

    categoria: str  # "EXPOSTO" | "LOOPBACK_OCULTO" | "FILTRADO" | "NAT_OU_EFEMERO"
    proto: str
    porta: int
    servico_externo: str
    processo_interno: str
    pid: Optional[int]
    ip_bind: str
    escopo_bind: str
    severidade: str
    motivo: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "categoria": self.categoria,
            "proto": self.proto,
            "porta": int(self.porta),
            "servico_externo": self.servico_externo,
            "processo_interno": self.processo_interno,
            "pid": int(self.pid) if self.pid is not None else None,
            "ip_bind": self.ip_bind,
            "escopo_bind": self.escopo_bind,
            "severidade": self.severidade,
            "motivo": self.motivo,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "AchadoCorrelacao":
        pid_raw = raw.get("pid")
        return cls(
            categoria=str(raw.get("categoria", "")),
            proto=str(raw.get("proto", "tcp")),
            porta=int(raw.get("porta", 0)),
            servico_externo=str(raw.get("servico_externo", "")),
            processo_interno=str(raw.get("processo_interno", "")),
            pid=int(pid_raw) if pid_raw is not None else None,
            ip_bind=str(raw.get("ip_bind", "")),
            escopo_bind=str(raw.get("escopo_bind", "")),
            severidade=str(raw.get("severidade", "BAIXA")),
            motivo=str(raw.get("motivo", "")),
        )


@dataclass(frozen=True)
class ResultadoCorrelacao:
    """Partição disjunta da superfície Externa x Interna e score auditável de risco."""

    expostos: Tuple[AchadoCorrelacao, ...]
    loopback_ocultos: Tuple[AchadoCorrelacao, ...]
    filtrados: Tuple[AchadoCorrelacao, ...]
    nat_ou_efemeros: Tuple[AchadoCorrelacao, ...]
    alertas_hardening: Tuple[str, ...]
    fatores_risco: Tuple[Tuple[str, float, str], ...]
    risco_score: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "expostos": [a.to_dict() for a in self.expostos],
            "loopback_ocultos": [a.to_dict() for a in self.loopback_ocultos],
            "filtrados": [a.to_dict() for a in self.filtrados],
            "nat_ou_efemeros": [a.to_dict() for a in self.nat_ou_efemeros],
            "alertas_hardening": list(self.alertas_hardening),
            "fatores_risco": [[str(k), float(v), str(d)] for k, v, d in self.fatores_risco],
            "risco_score": float(self.risco_score),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ResultadoCorrelacao":
        fatores: List[Tuple[str, float, str]] = []
        for item in raw.get("fatores_risco", ()):
            if isinstance(item, (list, tuple)) and len(item) >= 3:
                fatores.append((str(item[0]), float(item[1]), str(item[2])))
        return cls(
            expostos=tuple(AchadoCorrelacao.from_dict(a) for a in raw.get("expostos", ())),
            loopback_ocultos=tuple(
                AchadoCorrelacao.from_dict(a) for a in raw.get("loopback_ocultos", ())
            ),
            filtrados=tuple(AchadoCorrelacao.from_dict(a) for a in raw.get("filtrados", ())),
            nat_ou_efemeros=tuple(
                AchadoCorrelacao.from_dict(a) for a in raw.get("nat_ou_efemeros", ())
            ),
            alertas_hardening=tuple(str(x) for x in raw.get("alertas_hardening", ())),
            fatores_risco=tuple(fatores),
            risco_score=float(raw.get("risco_score", 0.0)),
        )


@dataclass(frozen=True)
class DossieServidorAlvo:
    """Dossiê completo consolidado da análise Externa + Interna + Correlação + LLM."""

    id: Optional[int]
    alvo_canonico: str
    modo_interno: str
    host_ssh: str
    status_externo: str
    status_interno: str
    superficie_externa: Tuple[EndpointExterno, ...]
    postura_interna: PosturaInternaSnapshot
    correlacao: ResultadoCorrelacao
    sintese_llm: str
    modelo_llm: str
    risco_score: float
    paranoia_media: float
    passos_executados: int
    criado_em: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": int(self.id) if self.id is not None else None,
            "alvo_canonico": self.alvo_canonico,
            "modo_interno": self.modo_interno,
            "host_ssh": self.host_ssh,
            "status_externo": self.status_externo,
            "status_interno": self.status_interno,
            "superficie_externa": [e.to_dict() for e in self.superficie_externa],
            "postura_interna": self.postura_interna.to_dict(),
            "correlacao": self.correlacao.to_dict(),
            "sintese_llm": self.sintese_llm,
            "modelo_llm": self.modelo_llm,
            "risco_score": float(self.risco_score),
            "paranoia_media": float(self.paranoia_media),
            "passos_executados": int(self.passos_executados),
            "criado_em": self.criado_em,
        }


def postura_indisponivel_padrao(
    modo_coleta: str = "INDISPONIVEL",
    status_coleta: str = "INDISPONIVEL",
    erro: str = "",
) -> PosturaInternaSnapshot:
    """Cria um snapshot interno neutro e honesto quando a coleta não pôde ocorrer."""
    return PosturaInternaSnapshot(
        modo_coleta=modo_coleta,
        status_coleta=status_coleta,
        sistema_operacional="",
        kernel="",
        usuario_atual="",
        uid_ou_priv="",
        sudo_nopasswd=None,
        regras_sudo_resumo=(),
        sockets=(),
        processos_resumo=(),
        interfaces_resumo=(),
        rotas_resumo=(),
        erros_nao_fatais=(erro,) if erro else (),
        latencia_total_ms=0.0,
    )


_METACARACTERES_PROIBIDOS_CAMINHO_SSH: Tuple[str, ...] = tuple(
    ch for ch in _METACARACTERES_PROIBIDOS_SSH if ch != "\\"
)


def _conter_metacaractere_proibido(
    valor: str,
    *,
    permitir_separador_windows: bool = False,
) -> Optional[str]:
    lista = (
        _METACARACTERES_PROIBIDOS_CAMINHO_SSH
        if permitir_separador_windows
        else _METACARACTERES_PROIBIDOS_SSH
    )
    for ch in lista:
        if ch in valor:
            return ch
    if any(ord(c) < 32 for c in valor):
        return "<CTRL>"
    return None


def _conter_metacaractere_caminho_proibido(valor: str) -> Optional[str]:
    return _conter_metacaractere_proibido(valor, permitir_separador_windows=True)


def _normalizar_host_ssh_bruto(host_bruto: str) -> str:
    txt = str(host_bruto or "").strip()
    if txt.startswith("[") and txt.endswith("]"):
        txt = txt[1:-1].strip()
    return txt


def _validar_caminho_local_ssh(
    raw: Optional[str],
    rotulo_erro: str,
    *,
    exigir_arquivo: bool = False,
) -> Optional[str]:
    if raw is None or not str(raw).strip():
        return None
    cand = str(raw).strip()
    if cand.startswith("-") or _conter_metacaractere_caminho_proibido(cand) is not None:
        raise ValueError(f"{rotulo_erro} inseguro: {cand!r}")
    expandido = os.path.expanduser(cand)
    if _conter_metacaractere_caminho_proibido(expandido) is not None:
        raise ValueError(f"{rotulo_erro} expandido inseguro: {cand!r}")
    if exigir_arquivo and not os.path.isfile(expandido):
        raise ValueError(f"Arquivo de chave privada SSH não encontrado: {cand!r}")
    return os.path.abspath(expandido) if exigir_arquivo else expandido


def validar_spec_conexao_ssh(cfg: ConfigConexaoSSH) -> ConfigConexaoSSH:
    """
    Valida estritamente todos os parâmetros de `ConfigConexaoSSH` antes de compor `argv`.

    Rejeita metacaracteres de shell, NUL, `-` inicial (option injection em host/usuário/chave),
    portas fora de `1..65535`, políticas de hostkey fora da whitelist e chaves inexistentes.
    """
    if not isinstance(cfg, ConfigConexaoSSH):
        raise ValueError("ConfigConexaoSSH inválida.")

    host_bruto = str(cfg.host or "").strip()
    meta_h = _conter_metacaractere_proibido(host_bruto)
    if meta_h is not None or any(c.isspace() for c in host_bruto):
        raise ValueError(f"Host SSH inválido/inseguro: {host_bruto!r}")
    host_limpo = _normalizar_host_ssh_bruto(host_bruto)
    if not host_limpo or host_limpo.startswith("-"):
        raise ValueError(f"Host SSH vazio ou com prefixo '-' proibido: {host_bruto!r}")

    eh_ip = False
    try:
        ipaddress.ip_address(host_limpo.split("%", 1)[0])
        eh_ip = True
    except ValueError:
        eh_ip = False
    if not eh_ip and _RE_HOST_SSH.fullmatch(host_limpo) is None:
        raise ValueError(f"Host SSH fora do padrão hostname/IP permitido: {host_limpo!r}")

    usuario_limpo = str(cfg.usuario or "").strip()
    if usuario_limpo:
        if _conter_metacaractere_proibido(usuario_limpo) is not None or any(
            c.isspace() for c in usuario_limpo
        ):
            raise ValueError(f"Usuário SSH contém caracteres inseguros: {usuario_limpo!r}")
        if usuario_limpo.startswith("-") or _RE_USUARIO_SSH.fullmatch(usuario_limpo) is None:
            raise ValueError(f"Usuário SSH inválido: {usuario_limpo!r}")

    if isinstance(cfg.porta, bool) or not isinstance(cfg.porta, int) or not (1 <= cfg.porta <= 65535):
        raise ValueError(f"Porta SSH fora da faixa 1..65535: {cfg.porta!r}")

    if cfg.hostkey_policy not in ("accept-new", "yes", "no"):
        raise ValueError(f"hostkey_policy SSH inválida: {cfg.hostkey_policy!r}")

    if (
        isinstance(cfg.connect_timeout_s, bool)
        or not isinstance(cfg.connect_timeout_s, int)
        or not (1 <= cfg.connect_timeout_s <= 30)
    ):
        raise ValueError(f"connect_timeout_s fora de 1..30s: {cfg.connect_timeout_s!r}")

    chave_limpa = _validar_caminho_local_ssh(
        cfg.chave_privada,
        "Caminho de chave privada SSH",
        exigir_arquivo=True,
    )
    kh_limpo = _validar_caminho_local_ssh(
        cfg.known_hosts_file,
        "Caminho known_hosts_file",
        exigir_arquivo=False,
    )

    return ConfigConexaoSSH(
        host=host_limpo,
        usuario=usuario_limpo,
        porta=cfg.porta,
        chave_privada=chave_limpa,
        hostkey_policy=cfg.hostkey_policy,
        connect_timeout_s=cfg.connect_timeout_s,
        usar_control_master=bool(cfg.usar_control_master),
        known_hosts_file=kh_limpo,
    )


def validar_argv_ssh_seguro(
    argv: Sequence[str],
    exigir_sonda_allowlist: bool = True,
) -> Tuple[str, ...]:
    """
    PEP determinística pré-spawn para qualquer vetor `argv` destinado ao binário `ssh`.

    Bloqueia `-o ProxyCommand`, `-o LocalCommand`, `-o PermitLocalCommand`, `-F`, `-I`,
    encaminhamentos `-L`/`-R`/`-D`/`-W`/`-J`, metacaracteres e comandos remotos fora de
    `_SONDAS_INTERNAS_ALLOWLIST`.
    """
    if not isinstance(argv, (list, tuple)) or len(argv) < 2:
        raise ValueError("argv SSH deve conter ao menos o binário e alvo/parâmetros.")

    tokens = tuple(str(t) for t in argv)
    bin_base = os.path.basename(tokens[0]).lower()
    if bin_base.endswith(".exe"):
        bin_base = bin_base[:-4]
    if bin_base != "ssh":
        raise ValueError(f"Binário inesperado em argv SSH: {tokens[0]!r}")

    opcoes_caminho_o = ("userknownhostsfile", "controlpath", "identityfile")

    def _validar_opcao_o(op_val: str) -> None:
        chave_op, sep_op, val_op = op_val.partition("=")
        chave_op_l = chave_op.strip().lower()
        if _conter_metacaractere_proibido(chave_op) is not None:
            raise ValueError(f"Metacaractere proibido em chave de opção '-o': {op_val!r}")
        if chave_op_l in _OPCOES_O_PROIBIDAS_SSH:
            raise ValueError(f"Opção OpenSSH perigosa proibida (-o {chave_op_l}): {op_val!r}")
        if sep_op and chave_op_l in opcoes_caminho_o:
            if _conter_metacaractere_caminho_proibido(val_op) is not None:
                raise ValueError(f"Metacaractere proibido em caminho da opção '-o': {op_val!r}")
        elif _conter_metacaractere_proibido(op_val) is not None:
            raise ValueError(f"Metacaractere proibido em opção '-o': {op_val!r}")

    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]

        if tok == "-i":
            if idx + 1 >= len(tokens):
                raise ValueError("Flag SSH '-i' sem caminho de chave.")
            if exigir_sonda_allowlist and idx + 1 >= len(tokens) - 1:
                raise ValueError("Flag SSH '-i' não pode ocupar o comando remoto final.")
            path_i = tokens[idx + 1]
            if not path_i or path_i.startswith("-") or _conter_metacaractere_caminho_proibido(path_i) is not None:
                raise ValueError(f"Caminho de chave inválido em '-i': {path_i!r}")
            idx += 2
            continue

        if tok.startswith("-i") and len(tok) > 2:
            path_i = tok[2:]
            if not path_i or path_i.startswith("-") or _conter_metacaractere_caminho_proibido(path_i) is not None:
                raise ValueError(f"Caminho de chave inválido em '{tok!r}'.")
            idx += 1
            continue

        if _conter_metacaractere_proibido(tok) is not None and not (tok.startswith("-o") and len(tok) > 2):
            raise ValueError(f"Metacaractere proibido em argumento SSH: {tok!r}")

        if tok in _FLAGS_PROIBIDAS_SSH or any(
            tok.startswith(f_proib) and len(tok) > len(f_proib) for f_proib in _FLAGS_PROIBIDAS_SSH
        ):
            raise ValueError(f"Flag SSH de execução/configuração local proibida: {tok!r}")

        if tok == "-o":
            if idx + 1 >= len(tokens):
                raise ValueError("Flag SSH '-o' sem valor.")
            if exigir_sonda_allowlist and idx + 1 >= len(tokens) - 1:
                raise ValueError("Flag SSH '-o' não pode ocupar o comando remoto final.")
            _validar_opcao_o(tokens[idx + 1])
            idx += 2
            continue

        if tok.startswith("-o") and len(tok) > 2:
            _validar_opcao_o(tok[2:])

        idx += 1

    if exigir_sonda_allowlist:
        cmd_remoto = tokens[-1].strip()
        if cmd_remoto not in _MAPA_COMANDO_REMOTO_PROBE:
            raise ValueError(
                f"Comando remoto SSH fora da allowlist _SONDAS_INTERNAS_ALLOWLIST: {cmd_remoto!r}"
            )

    return tokens


def classificar_escopo_bind(ip_bruto: str) -> Tuple[str, str]:
    """
    Normaliza um endereço de bind (`[::1]`, `::ffff:127.0.0.1`, `127.0.0.1%lo`, `*`) e
    retorna `(ip_normalizado, escopo)` onde `escopo in {"LOOPBACK", "WILDCARD", "INTERFACE"}`.
    """
    s = str(ip_bruto or "").strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1].strip()
    if "%" in s:
        s = s.split("%", 1)[0].strip()

    if s in ("", "*"):
        return ("*", "WILDCARD")
    if s in ("0.0.0.0", "::", "0:0:0:0:0:0:0:0"):
        return ("::" if "::" in s or s == "0:0:0:0:0:0:0:0" else "0.0.0.0", "WILDCARD")

    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return (s, "INTERFACE")

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_unspecified:
        return (str(addr), "WILDCARD")
    if addr.is_loopback:
        return (str(addr), "LOOPBACK")
    return (str(addr), "INTERFACE")


def parsear_saida_nmap(texto: str) -> Tuple[EndpointExterno, ...]:
    """Extrai `EndpointExterno` da saída tabular padrão do utilitário `nmap`."""
    resultados: Dict[Tuple[str, int], EndpointExterno] = {}
    re_linha = re.compile(
        r"^\s*(\d{1,5})/(tcp|udp)\s+(open(?:\|filtered)?)\s+(\S+)(?:\s+(.*))?$",
        re.IGNORECASE,
    )
    for linha in str(texto or "").splitlines():
        m = re_linha.match(linha)
        if not m:
            continue
        porta = int(m.group(1))
        if not (1 <= porta <= 65535):
            continue
        proto = m.group(2).lower()
        servico = m.group(4).strip()
        versao = (m.group(5) or "").strip()
        chave = (proto, porta)
        cand = EndpointExterno(
            proto=proto,
            porta=porta,
            servico=servico,
            versao=versao,
            banner=versao,
            origem_ferramenta="nmap",
        )
        existente = resultados.get(chave)
        if existente is None or len(cand.versao) > len(existente.versao):
            resultados[chave] = cand
    return tuple(resultados[k] for k in sorted(resultados))


def parsear_saida_tcp_sonda(
    texto: str,
    porta_padrao: Optional[int] = None,
) -> Tuple[EndpointExterno, ...]:
    """Extrai `EndpointExterno` de saídas JSON (`tcp_sonda`), banners TCP ou probes Python/nc."""
    bruto = str(texto or "").strip()
    if not bruto:
        return ()

    resultados: Dict[Tuple[str, int], EndpointExterno] = {}

    def _registrar(proto: str, porta: int, servico: str, versao: str, banner: str) -> None:
        if not (1 <= porta <= 65535):
            return
        chave = (proto.lower(), int(porta))
        cand = EndpointExterno(
            proto=chave[0],
            porta=chave[1],
            servico=servico.strip(),
            versao=versao.strip(),
            banner=banner.strip()[:256],
            origem_ferramenta="tcp_sonda",
        )
        ant = resultados.get(chave)
        if ant is None or len(cand.banner) > len(ant.banner):
            resultados[chave] = cand

    for linha in bruto.splitlines():
        lin = linha.strip()
        if not lin.startswith("{"):
            continue
        try:
            obj = json.loads(lin)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            porta_obj = obj.get("porta", obj.get("port", porta_padrao))
            status_obj = str(obj.get("status", "")).upper()
            if status_obj in ("ERROR", "CLOSED", "REFUSED", "TIMEOUT"):
                continue
            if porta_obj is not None and str(porta_obj).isdigit():
                p_int = int(porta_obj)
                banner_obj = str(obj.get("banner", obj.get("versao", "")) or "")
                servico_obj = str(obj.get("servico", "") or "")
                versao_obj = str(obj.get("versao", "") or "")
                _registrar("tcp", p_int, servico_obj, versao_obj, banner_obj)

    low_all = bruto.lower()
    indicadores_fechado = (
        "connection refused",
        "timed out",
        "errno 111",
        "winerror 10061",
        "name or service not known",
    )
    if any(ind in low_all for ind in indicadores_fechado) and "open" not in low_all and "http/" not in low_all:
        return tuple(resultados[k] for k in sorted(resultados))

    re_porta_explicita = re.compile(
        r"(?:porta|port)\s*[:=]\s*(\d{1,5})|(\d{1,5})/(tcp|udp)\s+open",
        re.IGNORECASE,
    )
    for linha in bruto.splitlines():
        m_ep = re_porta_explicita.search(linha)
        if m_ep:
            p_str = m_ep.group(1) or m_ep.group(2)
            proto_ep = (m_ep.group(3) or "tcp").lower()
            p_int = int(p_str)
            _registrar(proto_ep, p_int, "", "", linha.strip())

    # Banners HTTP ou SSH em sonda direta com porta conhecida
    m_srv_http = re.search(r"(?im)^server:\s*(.+)$", bruto)
    m_status_http = re.search(r"(?im)^(HTTP/[0-9.]+\s+\d{3}[^\r\n]*)", bruto)
    m_ssh = re.search(r"(SSH-[0-9.]+-[^\s\r\n]+)", bruto)
    if porta_padrao is not None and 1 <= int(porta_padrao) <= 65535:
        p_ref = int(porta_padrao)
        if m_status_http or m_srv_http:
            srv_v = m_srv_http.group(1).strip() if m_srv_http else ""
            st_v = m_status_http.group(1).strip() if m_status_http else srv_v
            _registrar("tcp", p_ref, "http", srv_v, st_v)
        elif m_ssh:
            banner_ssh = m_ssh.group(1).strip()
            _registrar("tcp", p_ref, "ssh", banner_ssh, banner_ssh)
        elif not resultados and ("open" in low_all or "ok" in low_all or "banner" in low_all):
            primeira = bruto.splitlines()[0].strip()
            _registrar("tcp", p_ref, "", "", primeira)

    return tuple(resultados[k] for k in sorted(resultados))


def parsear_saida_http_cabecalhos(texto: str, porta: int = 80) -> Tuple[EndpointExterno, ...]:
    """Extrai `EndpointExterno` a partir de cabeçalhos HTTP retornados por `curl -I` / `curl -i`."""
    bruto = str(texto or "")
    if not bruto.strip() or not (1 <= int(porta) <= 65535):
        return ()

    status_linhas = re.findall(r"(?im)^(HTTP/[0-9.]+\s+\d{3}[^\r\n]*)", bruto)
    server_hdrs = re.findall(r"(?im)^server:\s*([^\r\n]+)", bruto)
    x_powered = re.findall(r"(?im)^x-powered-by:\s*([^\r\n]+)", bruto)
    if not status_linhas and not server_hdrs:
        return ()

    versao_partes = []
    if server_hdrs:
        versao_partes.append(server_hdrs[-1].strip())
    if x_powered:
        versao_partes.append(x_powered[-1].strip())
    versao = " ".join(versao_partes).strip()
    banner = status_linhas[-1].strip() if status_linhas else versao
    servico = "https" if int(porta) in (443, 8443) else "http"
    return (
        EndpointExterno(
            proto="tcp",
            porta=int(porta),
            servico=servico,
            versao=versao,
            banner=banner,
            origem_ferramenta="curl",
        ),
    )


def _split_host_porta_socket(endereco: str) -> Optional[Tuple[str, int]]:
    txt = str(endereco or "").strip()
    if ":" not in txt:
        return None
    ip_parte, porta_parte = txt.rsplit(":", 1)
    if not porta_parte.isdigit():
        return None
    porta = int(porta_parte)
    if not (1 <= porta <= 65535):
        return None
    return ip_parte, porta


def parsear_saida_ss_tulpn(texto: str) -> Tuple[SocketInterno, ...]:
    """
    Extrai `SocketInterno` passivos (`LISTEN`/`UNCONN`) da saída real de `ss -tulpn` / `ss -tuln`.

    Suporta ausência da coluna `users:(...)` (usuário sem root), IPv4, IPv6 `[::]:porta`,
    IPv4-mapped `::ffff:127.0.0.1`, escopos `%iface` e wildcard `*:porta`.
    """
    sockets: List[SocketInterno] = []
    vistos: set[Tuple[str, str, int]] = set()
    re_proc = re.compile(r'users:\(\("([^"]+)"\s*,\s*pid=(\d+)')

    for linha in str(texto or "").splitlines():
        partes = linha.split()
        if len(partes) < 5:
            continue
        netid = partes[0].lower()
        if netid not in ("tcp", "tcp6", "udp", "udp6"):
            continue
        estado = partes[1].upper()
        if estado not in ("LISTEN", "UNCONN"):
            continue
        if not (partes[2].isdigit() and partes[3].isdigit()):
            continue

        parsed_addr = _split_host_porta_socket(partes[4])
        if parsed_addr is None:
            continue
        ip_raw, porta = parsed_addr
        ip_norm, escopo = classificar_escopo_bind(ip_raw)
        proto = "tcp" if netid.startswith("tcp") else "udp"

        pid: Optional[int] = None
        processo = ""
        m_proc = re_proc.search(linha)
        if m_proc:
            processo = m_proc.group(1).strip()
            pid = int(m_proc.group(2))

        chave = (proto, ip_norm, porta)
        if chave in vistos:
            continue
        vistos.add(chave)
        sockets.append(
            SocketInterno(
                proto=proto,
                porta=porta,
                ip_bind=ip_norm,
                escopo_bind=escopo,
                estado=estado,
                pid=pid,
                processo=processo,
            )
        )
    return tuple(sockets)


def parsear_saida_tasklist_csv(
    texto: str,
) -> Tuple[Dict[int, str], Tuple[Dict[str, str], ...]]:
    """Extrai mapa `pid -> nome_imagem` e resumo de processos de `tasklist /FO CSV /NH`."""
    mapa: Dict[int, str] = {}
    resumo: List[Dict[str, str]] = []
    if not str(texto or "").strip():
        return mapa, ()

    leitor = csv.reader(io.StringIO(str(texto)))
    for row in leitor:
        if len(row) < 2:
            continue
        nome = str(row[0]).strip()
        pid_txt = str(row[1]).strip().replace(".", "").replace(",", "")
        if not pid_txt.isdigit() or not nome:
            continue
        pid = int(pid_txt)
        mapa[pid] = nome
        resumo.append({"pid": str(pid), "user": "", "comm": nome})
    return mapa, tuple(resumo)


def parsear_saida_netstat_ano(
    texto: str,
    pid_map: Optional[Mapping[int, str]] = None,
) -> Tuple[SocketInterno, ...]:
    """
    Extrai `SocketInterno` passivos de `netstat -ano` (Windows PT-BR/EN-US) e `netstat -tuln` (Linux).

    Filtra estritamente por padrão estrutural independente de idioma dos cabeçalhos, mantendo
    apenas sockets TCP em escuta (`LISTENING`/`OUVINDO`/`LISTEN`/`ESCUTANDO`) e sockets UDP
    passivos (endereço remoto wildcard `*:*` / `0.0.0.0:*` / `[::]:*` / `:::*`).
    """
    sockets: List[SocketInterno] = []
    vistos: set[Tuple[str, str, int]] = set()
    estados_tcp_passivos = frozenset({"LISTENING", "OUVINDO", "LISTEN", "ESCUTANDO"})
    remotos_udp_passivos = frozenset({"*:*", "0.0.0.0:*", "[::]:*", ":::*", "*.*"})

    for linha in str(texto or "").splitlines():
        partes = linha.split()
        if len(partes) < 4:
            continue
        proto_raw = partes[0].lower()
        if proto_raw not in ("tcp", "tcp6", "udp", "udp6"):
            continue
        proto = "tcp" if proto_raw.startswith("tcp") else "udp"

        ip_raw = ""
        porta = 0
        estado = ""
        pid: Optional[int] = None
        processo = ""

        # Formato Linux netstat -tuln/-tulnp: proto Recv-Q Send-Q Local Foreign [State] [PID/prog]
        if partes[1].isdigit() and partes[2].isdigit() and len(partes) >= 5:
            parsed_addr = _split_host_porta_socket(partes[3])
            if parsed_addr is None:
                continue
            ip_raw, porta = parsed_addr
            remoto = partes[4]
            if proto == "tcp":
                if len(partes) < 6 or partes[5].upper() not in estados_tcp_passivos:
                    continue
                estado = "LISTEN"
                pid_tok = partes[6] if len(partes) >= 7 else ""
            else:
                if remoto not in remotos_udp_passivos:
                    continue
                estado = "UNCONN"
                pid_tok = partes[5] if len(partes) >= 6 else ""
            if "/" in pid_tok:
                p_num, p_cmd = pid_tok.split("/", 1)
                if p_num.isdigit():
                    pid = int(p_num)
                processo = p_cmd.strip().rstrip(":")
        else:
            # Formato Win32 netstat -ano: proto Local Foreign [State] PID
            parsed_addr = _split_host_porta_socket(partes[1])
            if parsed_addr is None:
                continue
            ip_raw, porta = parsed_addr
            remoto = partes[2]
            if proto == "tcp":
                if len(partes) < 5:
                    continue
                est_up = partes[3].upper()
                if est_up not in estados_tcp_passivos:
                    continue
                if not partes[4].isdigit():
                    continue
                estado = "LISTEN"
                pid = int(partes[4])
            else:
                if remoto not in remotos_udp_passivos:
                    continue
                pid_cand = partes[-1]
                if not pid_cand.isdigit():
                    continue
                estado = "UNCONN"
                pid = int(pid_cand)

        if pid is not None and not processo and pid_map is not None:
            processo = str(pid_map.get(pid, ""))

        ip_norm, escopo = classificar_escopo_bind(ip_raw)
        chave = (proto, ip_norm, porta)
        if chave in vistos:
            continue
        vistos.add(chave)
        sockets.append(
            SocketInterno(
                proto=proto,
                porta=porta,
                ip_bind=ip_norm,
                escopo_bind=escopo,
                estado=estado,
                pid=pid,
                processo=processo,
            )
        )

    return tuple(sockets)


def _parsear_ps_posix(texto: str) -> Tuple[Dict[int, Tuple[str, str]], Tuple[Dict[str, str], ...]]:
    mapa: Dict[int, Tuple[str, str]] = {}
    resumo: List[Dict[str, str]] = []
    for idx, linha in enumerate(str(texto or "").splitlines()):
        partes = linha.split(None, 3)
        if len(partes) < 4:
            continue
        if idx == 0 and partes[0].upper() == "PID":
            continue
        if not partes[0].isdigit():
            continue
        pid = int(partes[0])
        usuario = partes[2].strip()
        comm = partes[3].strip()
        mapa[pid] = (usuario, comm)
        resumo.append({"pid": str(pid), "ppid": partes[1], "user": usuario, "comm": comm})
    return mapa, tuple(resumo)


def _mesclar_sockets_com_enriquecimento(
    sockets_lista: Sequence[SocketInterno],
    mapa_ps_posix: Mapping[int, Tuple[str, str]],
) -> Tuple[SocketInterno, ...]:
    escolhidos: Dict[Tuple[str, str, int], SocketInterno] = {}
    for sock in sockets_lista:
        usuario = sock.usuario
        processo = sock.processo
        if sock.pid is not None and sock.pid in mapa_ps_posix:
            u_ps, c_ps = mapa_ps_posix[sock.pid]
            if not usuario:
                usuario = u_ps
            if not processo:
                processo = c_ps
        norm = SocketInterno(
            proto=sock.proto,
            porta=sock.porta,
            ip_bind=sock.ip_bind,
            escopo_bind=sock.escopo_bind,
            estado=sock.estado,
            pid=sock.pid,
            processo=processo,
            usuario=usuario,
        )
        chave = (norm.proto, norm.ip_bind, norm.porta)
        ant = escolhidos.get(chave)
        if ant is None:
            escolhidos[chave] = norm
        else:
            score_novo = int(norm.pid is not None) + int(bool(norm.processo)) + int(bool(norm.usuario))
            score_ant = int(ant.pid is not None) + int(bool(ant.processo)) + int(bool(ant.usuario))
            if score_novo > score_ant:
                escolhidos[chave] = norm
    return tuple(escolhidos[k] for k in sorted(escolhidos))


class ConectorInternoServidor:
    """Coletor dual-mode (`LOCAL_OS` e `SSH_BATCHMODE`) governado por allowlist e `PolicyEngine`."""

    def __init__(
        self,
        harness: TerminalToolHarness,
        policy_engine: Optional[PolicyEngine] = None,
    ) -> None:
        self.harness = harness
        self.policy_engine = policy_engine

    def montar_argv_ssh(
        self,
        cfg: ConfigConexaoSSH,
        probe_id: str,
        control_path: Optional[str] = None,
        ssh_bin: str = "ssh",
    ) -> Tuple[str, ...]:
        """Monta `argv` estático OpenSSH BatchMode estritamente a partir de `_SONDAS_INTERNAS_ALLOWLIST`."""
        if probe_id not in _SONDAS_INTERNAS_ALLOWLIST:
            raise ValueError(f"Sonda interna '{probe_id}' fora da allowlist _SONDAS_INTERNAS_ALLOWLIST.")

        cfg_v = validar_spec_conexao_ssh(cfg)
        spec = _SONDAS_INTERNAS_ALLOWLIST[probe_id]
        cmd_remoto = " ".join(spec.argv)

        argv: List[str] = [
            str(ssh_bin or "ssh").strip(),
            "-n",
            "-T",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "BatchMode=yes",
            "-o",
            "NumberOfPasswordPrompts=0",
            "-o",
            f"ConnectTimeout={cfg_v.connect_timeout_s}",
            "-o",
            f"StrictHostKeyChecking={cfg_v.hostkey_policy}",
        ]
        if cfg_v.known_hosts_file:
            argv.extend(["-o", f"UserKnownHostsFile={cfg_v.known_hosts_file}"])
        if cfg_v.chave_privada:
            argv.extend(["-o", "IdentitiesOnly=yes", "-i", cfg_v.chave_privada])

        if control_path and sys.platform != "win32":
            ctrl_bytes = len(control_path.encode("utf-8"))
            if ctrl_bytes < 100 and _conter_metacaractere_caminho_proibido(control_path) is None:
                argv.extend([
                    "-o",
                    "ControlMaster=auto",
                    "-o",
                    "ControlPersist=30",
                    "-o",
                    f"ControlPath={control_path}",
                ])
            else:
                argv.extend(["-o", "ControlMaster=no"])
        else:
            argv.extend(["-o", "ControlMaster=no"])

        argv.extend(["-p", str(cfg_v.porta)])
        destino = f"{cfg_v.usuario}@{cfg_v.host}" if cfg_v.usuario else cfg_v.host
        argv.append(destino)
        argv.append(cmd_remoto)

        return validar_argv_ssh_seguro(argv, exigir_sonda_allowlist=True)

    @staticmethod
    def _criar_dir_privado_socket_ssh() -> Tuple[Optional[str], Optional[str]]:
        """
        Cria diretório privado `0o700` via `$XDG_RUNTIME_DIR` ou `tempfile.gettempdir()`
        sem caminhos fixos em `/tmp`, validando limite POSIX `sun_path < 100` bytes.
        """
        candidatos_base: List[str] = []
        for cand in (os.environ.get("XDG_RUNTIME_DIR", "").strip(), tempfile.gettempdir()):
            if cand and os.path.isdir(cand) and cand not in candidatos_base:
                candidatos_base.append(cand)
        if not candidatos_base:
            candidatos_base.append(tempfile.gettempdir())

        for base_dir in candidatos_base:
            try:
                dir_priv = tempfile.mkdtemp(prefix="hm_ssh_", dir=base_dir)
                os.chmod(dir_priv, 0o700)
                cand_ctrl = os.path.join(dir_priv, "cm.sock")
                if len(cand_ctrl.encode("utf-8")) < 100:
                    return dir_priv, cand_ctrl
                shutil.rmtree(dir_priv, ignore_errors=True)
            except OSError as exc:
                logger.debug("[SSH-CTRL] Ignorando base '%s' para socket SSH: %s", base_dir, exc)
        logger.warning(
            "[SSH-CTRL] Nenhum diretório curto (< 100 bytes) disponível; desativando ControlMaster."
        )
        return None, None

    @staticmethod
    def _eh_alvo_local(alvo: str) -> bool:
        limpo = str(alvo or "").strip().lower()
        if "@" in limpo:
            limpo = limpo.rsplit("@", 1)[1].strip()
        if limpo.startswith("[") and "]" in limpo:
            limpo = limpo[1 : limpo.index("]")].strip()
        elif limpo.count(":") == 1 and limpo.split(":", 1)[1].isdigit():
            limpo = limpo.split(":", 1)[0].strip()
        return limpo in ("", "local", "localhost", "127.0.0.1", "::1")

    @staticmethod
    def _eh_erro_transporte_ssh(probe_id: str, res: ResultadoExecucaoTerminal) -> bool:
        # 1. Exit code 255 é o código de protocolo/autenticação/transporte exclusivo do cliente ssh
        if res.returncode == 255:
            return True
        # 2. Timeout de conexão SSH ou recusa/queda de rede direta no cliente
        if res.causa in (CausaErroTerminal.TIMEOUT_OR_STALL, CausaErroTerminal.NET_REFUSED_OR_DROP):
            return True
        # 3. Binário do cliente local ssh ausente no PATH
        if res.causa == CausaErroTerminal.BINARY_NOT_FOUND:
            err_l = (res.stderr or "").lower()
            return "não localizado no path" in err_l or ("not found" in err_l and "ssh" in err_l and len(res.comando) <= 1)
        # 4. Falha de permissão de autenticação SSH (handshake de chaves/senhas falhou)
        if res.causa == CausaErroTerminal.PERMISSION_DENIED:
            err_l = (res.stderr or "").lower()
            marcadores_ssh = (
                "permission denied (publickey",
                "permission denied (password",
                "permission denied, please",
                "host key verification",
                "too many authentication",
            )
            return any(m in err_l for m in marcadores_ssh)
        return False

    def coletar_postura_interna(
        self,
        alvo_canonico: str,
        ssh_config: Optional[ConfigConexaoSSH] = None,
        probe_ids: Optional[Sequence[str]] = None,
        consumir_cota_sessao: bool = True,
    ) -> PosturaInternaSnapshot:
        """
        Coleta o estado interno do sistema operacional por `LOCAL_OS` ou `SSH_BATCHMODE`.

        Avalia política de sessão única no `PolicyEngine` (`PermissionError` se vetada), verifica
        `DENY` específico por sonda sem dupla contagem de rate-limit (`consumir_cota=False`),
        gerencia ciclo completo do socket `ControlMaster` em POSIX (`0o700`, `< 100 B`) e aplica
        curto-circuito imediato diante de falhas fatais de handshake SSH.
        """
        t0 = time.perf_counter()

        cfg_validada: Optional[ConfigConexaoSSH] = None
        if ssh_config is not None:
            cfg_validada = validar_spec_conexao_ssh(ssh_config)
            modo_coleta = "SSH_BATCHMODE"
            alvo_sessao = (
                f"{cfg_validada.usuario}@{cfg_validada.host}:{cfg_validada.porta}"
                if cfg_validada.usuario
                else f"{cfg_validada.host}:{cfg_validada.porta}"
            )
            ferr_sessao = "ssh"
            porta_sessao: Optional[int] = cfg_validada.porta
        else:
            modo_coleta = "LOCAL_OS"
            alvo_sessao = str(alvo_canonico or "local").strip() or "local"
            ferr_sessao = "conector_interno"
            porta_sessao = None

        if self.policy_engine is not None:
            dec_sessao = self.policy_engine.avaliar(
                alvo_recurso=alvo_sessao,
                ferramenta=ferr_sessao,
                porta=porta_sessao,
                modo="cli",
                consumir_cota=consumir_cota_sessao,
            )
            if not dec_sessao.permitido:
                raise PermissionError(f"Coleta interna vetada pelo PolicyEngine: {dec_sessao.motivo}")
            if cfg_validada is not None and alvo_canonico and alvo_canonico.strip() != cfg_validada.host:
                dec_alvo = self.policy_engine.avaliar(
                    alvo_recurso=alvo_canonico,
                    ferramenta=ferr_sessao,
                    modo="cli",
                    consumir_cota=False,
                )
                if not dec_alvo.permitido:
                    raise PermissionError(
                        f"Alvo '{alvo_canonico}' vetado pelo PolicyEngine: {dec_alvo.motivo}"
                    )

        if cfg_validada is None and not self._eh_alvo_local(alvo_sessao):
            return postura_indisponivel_padrao(
                modo_coleta="SEM_SSH",
                status_coleta="SEM_CREDENCIAL_SSH",
                erro=(
                    f"Alvo remoto '{alvo_canonico}' requer --ssh [usuario@]host para coleta "
                    "interna autenticada."
                ),
            )

        if probe_ids is not None:
            sondas_exec: List[str] = []
            for pid in probe_ids:
                p_str = str(pid).strip()
                if p_str not in _SONDAS_INTERNAS_ALLOWLIST:
                    raise ValueError(
                        f"Sonda interna '{p_str}' fora da allowlist _SONDAS_INTERNAS_ALLOWLIST."
                    )
                sondas_exec.append(p_str)
        elif cfg_validada is not None:
            sondas_exec = list(_SONDAS_PADRAO_POSIX)
        elif sys.platform == "win32":
            sondas_exec = list(_SONDAS_PADRAO_WIN32)
        else:
            sondas_exec = list(_SONDAS_PADRAO_POSIX)

        ctrl_dir: Optional[str] = None
        ctrl_path: Optional[str] = None
        if (
            cfg_validada is not None
            and cfg_validada.usar_control_master
            and sys.platform != "win32"
        ):
            ctrl_dir, ctrl_path = self._criar_dir_privado_socket_ssh()

        saidas: Dict[str, ResultadoExecucaoTerminal] = {}
        erros_nao_fatais: List[str] = []
        status_curto: Optional[str] = None
        sucessos = 0

        try:
            for probe_id in sondas_exec:
                if (
                    probe_ids is None
                    and probe_id == "netstat_listen"
                    and "ss_listen" in saidas
                    and saidas["ss_listen"].returncode == 0
                    and saidas["ss_listen"].stdout.strip()
                ):
                    continue
                if (
                    probe_ids is None
                    and probe_id in ("firewall_iptables", "firewall_ufw")
                    and "firewall_nft" in saidas
                    and saidas["firewall_nft"].returncode == 0
                    and saidas["firewall_nft"].stdout.strip()
                ):
                    continue
                spec = _SONDAS_INTERNAS_ALLOWLIST[probe_id]
                if cfg_validada is None and spec.plataforma not in (
                    "ambos",
                    "win32" if sys.platform == "win32" else "posix",
                ):
                    continue

                if self.policy_engine is not None:
                    dec_sonda = self.policy_engine.avaliar(
                        alvo_recurso=alvo_sessao,
                        ferramenta=spec.argv[0],
                        modo="cli",
                        consumir_cota=False,
                    )
                    if (not dec_sonda.permitido) and dec_sonda.efeito_aplicado == EfeitoPolitica.DENY:
                        erros_nao_fatais.append(
                            f"[POLICY-DENY] Sonda '{probe_id}' ({spec.argv[0]}) vetada por regra '{dec_sonda.regra_aplicada}'."
                        )
                        continue

                if cfg_validada is not None:
                    argv_exec: Tuple[str, ...] = self.montar_argv_ssh(
                        cfg_validada,
                        probe_id,
                        control_path=ctrl_path,
                    )
                    timeout_exec = max(float(spec.timeout_s), float(cfg_validada.connect_timeout_s) + 2.0)
                else:
                    argv_exec = spec.argv
                    timeout_exec = float(spec.timeout_s)

                res = self.harness.executar_comando(
                    argv_exec,
                    timeout_s=timeout_exec,
                    alvo_recurso=alvo_sessao,
                    verificar_politica=False,
                )
                saidas[probe_id] = res

                if res.causa == CausaErroTerminal.SUCESSO and res.returncode == 0:
                    sucessos += 1
                    continue

                if cfg_validada is not None and self._eh_erro_transporte_ssh(probe_id, res):
                    err_resumo = (res.stderr or res.stdout or res.causa.value).strip().replace("\n", " ")[:240]
                    erros_nao_fatais.append(
                        f"[SSH-{res.causa.value}] Curto-circuito na sonda '{probe_id}' (rc={res.returncode}): {err_resumo}"
                    )
                    status_curto = (
                        "PERMISSION_DENIED"
                        if res.causa == CausaErroTerminal.PERMISSION_DENIED
                        else "INDISPONIVEL"
                    )
                    break

                err_txt = (res.stderr or "").strip().replace("\n", " ")[:200]
                erros_nao_fatais.append(
                    f"[{probe_id}] não-fatal ({res.causa.value}, rc={res.returncode}): {err_txt or 'sem saída'}"
                )
        finally:
            if ctrl_path is not None and cfg_validada is not None and os.path.exists(ctrl_path):
                destino = f"{cfg_validada.usuario}@{cfg_validada.host}" if cfg_validada.usuario else cfg_validada.host
                cmd_exit = (
                    "ssh",
                    "-S",
                    ctrl_path,
                    "-O",
                    "exit",
                    "-p",
                    str(cfg_validada.porta),
                    destino,
                )
                try:
                    self.harness.executar_comando(
                        cmd_exit,
                        timeout_s=2.0,
                        alvo_recurso=alvo_sessao,
                        verificar_politica=False,
                    )
                except OSError as exc_exit:
                    logger.warning("[SSH-CTRL] Erro ao encerrar ControlMaster '%s': %s", ctrl_path, exc_exit)
            if ctrl_dir is not None:
                try:
                    shutil.rmtree(ctrl_dir)
                except OSError as exc_rm:
                    logger.warning("[SSH-CTRL] Falha ao remover diretório '%s': %s", ctrl_dir, exc_rm)

        lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if status_curto is not None and sucessos == 0:
            return PosturaInternaSnapshot(
                modo_coleta=modo_coleta,
                status_coleta=status_curto,
                sistema_operacional="",
                kernel="",
                usuario_atual="",
                uid_ou_priv="",
                sudo_nopasswd=None,
                regras_sudo_resumo=(),
                sockets=(),
                processos_resumo=(),
                interfaces_resumo=(),
                rotas_resumo=(),
                erros_nao_fatais=tuple(erros_nao_fatais),
                latencia_total_ms=lat_ms,
            )

        sistema_operacional = "Windows" if (cfg_validada is None and sys.platform == "win32") else "Linux"
        kernel = ""
        usuario_atual = ""
        uid_ou_priv = ""
        sudo_nopasswd: Optional[bool] = None
        regras_sudo: List[str] = []
        interfaces: List[str] = []
        rotas: List[str] = []
        sockets_coletados: List[SocketInterno] = []
        mapa_ps_posix: Dict[int, Tuple[str, str]] = {}
        processos_resumo: Tuple[Dict[str, str], ...] = ()
        pid_map_win: Dict[int, str] = {}

        if "uname" in saidas and saidas["uname"].returncode == 0:
            kernel = saidas["uname"].stdout.strip().splitlines()[0] if saidas["uname"].stdout.strip() else ""
            if kernel:
                sistema_operacional = kernel.split()[0]

        if "os_release" in saidas and saidas["os_release"].returncode == 0:
            m_pretty = re.search(r'(?m)^PRETTY_NAME="?([^"\n]+)"?', saidas["os_release"].stdout)
            if m_pretty:
                sistema_operacional = m_pretty.group(1).strip()

        if "id" in saidas and saidas["id"].returncode == 0:
            id_txt = saidas["id"].stdout.strip()
            uid_ou_priv = id_txt
            m_usr = re.search(r"uid=\d+\(([^)]+)\)", id_txt)
            if m_usr:
                usuario_atual = m_usr.group(1).strip()

        if "sudo_list" in saidas:
            res_sudo = saidas["sudo_list"]
            if res_sudo.returncode == 0:
                sudo_nopasswd = "NOPASSWD" in res_sudo.stdout.upper()
                regras_sudo = [ln.strip() for ln in res_sudo.stdout.splitlines() if ln.strip()][:20]
            else:
                sudo_nopasswd = False

        if "ip_addr" in saidas and saidas["ip_addr"].returncode == 0:
            for ln in saidas["ip_addr"].stdout.splitlines():
                ln_s = ln.strip()
                if "inet " in ln_s or re.match(r"^\d+:\s+", ln_s):
                    interfaces.append(ln_s)

        if "ip_route" in saidas and saidas["ip_route"].returncode == 0:
            rotas = [ln.strip() for ln in saidas["ip_route"].stdout.splitlines() if ln.strip()][:20]

        if "ps_procs" in saidas and saidas["ps_procs"].returncode == 0:
            mapa_ps_posix, processos_resumo = _parsear_ps_posix(saidas["ps_procs"].stdout)

        if "ss_listen" in saidas and saidas["ss_listen"].returncode == 0 and saidas["ss_listen"].stdout.strip():
            sockets_coletados.extend(parsear_saida_ss_tulpn(saidas["ss_listen"].stdout))

        if "netstat_listen" in saidas and saidas["netstat_listen"].returncode == 0 and saidas["netstat_listen"].stdout.strip():
            sockets_coletados.extend(parsear_saida_netstat_ano(saidas["netstat_listen"].stdout))

        if "win_whoami" in saidas and saidas["win_whoami"].returncode == 0:
            wh_txt = saidas["win_whoami"].stdout.strip()
            for ln in wh_txt.splitlines():
                ln_s = ln.strip()
                if "\\" in ln_s and not usuario_atual:
                    usuario_atual = ln_s.split()[0]
                    break
            privs = [
                ln.strip().split()[0]
                for ln in wh_txt.splitlines()
                if ln.strip().startswith("Se")
            ]
            uid_ou_priv = f"privs={','.join(privs[:8])}" if privs else wh_txt[:120]

        if "win_tasklist" in saidas and saidas["win_tasklist"].returncode == 0 and saidas["win_tasklist"].stdout.strip():
            pid_map_win, processos_resumo = parsear_saida_tasklist_csv(saidas["win_tasklist"].stdout)

        if "win_netstat" in saidas and saidas["win_netstat"].returncode == 0 and saidas["win_netstat"].stdout.strip():
            sockets_coletados.extend(
                parsear_saida_netstat_ano(saidas["win_netstat"].stdout, pid_map=pid_map_win)
            )
        elif "win_netstat" in saidas and saidas["win_netstat"].returncode == 0 and not saidas["win_netstat"].stdout.strip():
            erros_nao_fatais.append("[win_netstat] Saída vazia (AppContainer/ambiente restrito).")

        servicos_systemd: List[str] = []
        cron_e_timers: List[str] = []
        vizinhos_rede: List[str] = []
        hosts_locais: List[str] = []
        firewall_resumo: List[str] = []
        containers_resumo: List[str] = []
        suid_e_caps: List[str] = []

        if "systemd_services" in saidas and saidas["systemd_services"].returncode == 0:
            for ln in saidas["systemd_services"].stdout.splitlines():
                ln_s = ln.strip()
                if ln_s:
                    servicos_systemd.append(ln_s.split()[0] if ln_s.split() else ln_s)
            servicos_systemd = servicos_systemd[:30]

        if "systemd_timers" in saidas and saidas["systemd_timers"].returncode == 0:
            for ln in saidas["systemd_timers"].stdout.splitlines():
                ln_s = ln.strip()
                if ln_s:
                    cron_e_timers.append(f"[timer] {ln_s}")
        if "cron_sys" in saidas and saidas["cron_sys"].returncode == 0:
            for ln in saidas["cron_sys"].stdout.splitlines():
                ln_s = ln.strip()
                if ln_s and not ln_s.startswith("#"):
                    cron_e_timers.append(f"[cron] {ln_s}")
        cron_e_timers = cron_e_timers[:30]

        if "ip_neigh" in saidas and saidas["ip_neigh"].returncode == 0:
            vizinhos_rede = [ln.strip() for ln in saidas["ip_neigh"].stdout.splitlines() if ln.strip()][:25]

        if "etc_hosts" in saidas and saidas["etc_hosts"].returncode == 0:
            hosts_locais = [ln.strip() for ln in saidas["etc_hosts"].stdout.splitlines() if ln.strip() and not ln.strip().startswith("#")][:25]

        if "firewall_nft" in saidas and saidas["firewall_nft"].returncode == 0 and saidas["firewall_nft"].stdout.strip():
            firewall_resumo = [f"[nft] {ln.strip()}" for ln in saidas["firewall_nft"].stdout.splitlines() if ln.strip()][:25]
        elif "firewall_iptables" in saidas and saidas["firewall_iptables"].returncode == 0 and saidas["firewall_iptables"].stdout.strip():
            firewall_resumo = [f"[iptables] {ln.strip()}" for ln in saidas["firewall_iptables"].stdout.splitlines() if ln.strip()][:25]
        elif "firewall_ufw" in saidas and saidas["firewall_ufw"].returncode == 0 and saidas["firewall_ufw"].stdout.strip():
            firewall_resumo = [f"[ufw] {ln.strip()}" for ln in saidas["firewall_ufw"].stdout.splitlines() if ln.strip()][:25]

        if "containers_docker" in saidas and saidas["containers_docker"].returncode == 0 and saidas["containers_docker"].stdout.strip():
            containers_resumo = [ln.strip() for ln in saidas["containers_docker"].stdout.splitlines() if ln.strip()][:20]

        for probe_k, tag_k in (("suid_bins", "[suid]"), ("caps_bins", "[cap]")):
            if probe_k in saidas:
                res_k = saidas[probe_k]
                if res_k.returncode in (0, 1) and not self._eh_erro_transporte_ssh(probe_k, res_k):
                    for ln in res_k.stdout.splitlines():
                        ln_s = ln.strip()
                        if ln_s.startswith("/"):
                            suid_e_caps.append(f"{tag_k} {ln_s}")
        suid_e_caps = suid_e_caps[:30]

        sockets_finais = _mesclar_sockets_com_enriquecimento(sockets_coletados, mapa_ps_posix)

        if status_curto is not None:
            status_coleta = status_curto
        elif sucessos == 0:
            status_coleta = "INDISPONIVEL"
        elif erros_nao_fatais:
            status_coleta = "PARCIAL"
        else:
            status_coleta = "OK"

        return PosturaInternaSnapshot(
            modo_coleta=modo_coleta,
            status_coleta=status_coleta,
            sistema_operacional=sistema_operacional,
            kernel=kernel,
            usuario_atual=usuario_atual,
            uid_ou_priv=uid_ou_priv,
            sudo_nopasswd=sudo_nopasswd,
            regras_sudo_resumo=tuple(regras_sudo),
            sockets=sockets_finais,
            processos_resumo=processos_resumo[:64],
            interfaces_resumo=tuple(interfaces[:32]),
            rotas_resumo=tuple(rotas),
            erros_nao_fatais=tuple(erros_nao_fatais),
            latencia_total_ms=lat_ms,
            servicos_systemd=tuple(servicos_systemd),
            cron_e_timers=tuple(cron_e_timers),
            vizinhos_rede=tuple(vizinhos_rede),
            hosts_locais=tuple(hosts_locais),
            firewall_resumo=tuple(firewall_resumo),
            containers_resumo=tuple(containers_resumo),
            suid_e_caps=tuple(suid_e_caps),
        )


def _identificar_familia_texto(texto: str) -> Optional[str]:
    low = str(texto or "").lower()
    for familia, termos in _FAMILIAS_PRODUTO_CONCORRENTES:
        if any(t in low for t in termos):
            return familia
    return None


def _detectar_incongruencia_banner_processo(
    ext: EndpointExterno,
    sock: SocketInterno,
) -> Optional[str]:
    proc_txt = sock.processo.strip()
    banner_txt = f"{ext.versao} {ext.banner}".strip()
    if not proc_txt or not banner_txt:
        return None
    fam_ext = _identificar_familia_texto(banner_txt)
    fam_int = _identificar_familia_texto(proc_txt)
    if fam_ext is not None and fam_int is not None and fam_ext != fam_int:
        return (
            f"[BANNER-PROCESSO-INCONGRUENCIA] Porta {ext.porta}/{ext.proto}: banner externo sugere "
            f"'{fam_ext}' ({banner_txt[:60]}), mas processo interno real é '{proc_txt}'."
        )
    return None


def _prioridade_socket_para_correlacao(sock: SocketInterno) -> Tuple[int, int]:
    escopo_ord = {"WILDCARD": 3, "INTERFACE": 2, "LOOPBACK": 1}.get(sock.escopo_bind, 0)
    return (escopo_ord, int(sock.pid is not None))


class CorrelatorExternoInterno:
    """
    Correlaciona superfície externa observada com postura interna real do sistema operacional,
    produzindo 4 conjuntos disjuntos, alertas CIS/ATT&CK objetivos e `risco_score` auditável.
    """

    @staticmethod
    def correlacionar(
        externos: Sequence[EndpointExterno],
        postura: PosturaInternaSnapshot,
    ) -> ResultadoCorrelacao:
        mapa_ext: Dict[Tuple[str, int], EndpointExterno] = {}
        for ext in externos:
            chave = (ext.proto.lower(), int(ext.porta))
            ant = mapa_ext.get(chave)
            if ant is None or len(ext.versao) > len(ant.versao):
                mapa_ext[chave] = ext

        mapa_int_por_porta: Dict[Tuple[str, int], List[SocketInterno]] = {}
        for sock in postura.sockets:
            chave = (sock.proto.lower(), int(sock.porta))
            mapa_int_por_porta.setdefault(chave, []).append(sock)

        expostos: List[AchadoCorrelacao] = []
        loopback_ocultos: List[AchadoCorrelacao] = []
        filtrados: List[AchadoCorrelacao] = []
        nat_ou_efemeros: List[AchadoCorrelacao] = []
        alertas: List[str] = []
        fatores: List[Tuple[str, float, str]] = []

        # 1. Endpoints externos -> EXPOSTO (quando há socket interno) ou NAT_OU_EFEMERO
        for chave in sorted(mapa_ext):
            ext = mapa_ext[chave]
            lista_sock = mapa_int_por_porta.get(chave, [])
            srv_rotulo = ext.servico or ext.versao or ext.banner or ext.origem_ferramenta
            if lista_sock:
                sock_melhor = max(lista_sock, key=_prioridade_socket_para_correlacao)
                if ext.porta in _PORTAS_ADMINISTRATIVAS_CRITICAS or sock_melhor.usuario == "root":
                    sev = "ALTA"
                else:
                    sev = "MEDIA"
                motivo = (
                    f"Endpoint observado externamente ({srv_rotulo or 'desconhecido'}) "
                    f"correlacionado ao bind {sock_melhor.ip_bind}:{sock_melhor.porta} "
                    f"({sock_melhor.processo or 'pid=' + str(sock_melhor.pid or '?')})."
                )
                expostos_item = AchadoCorrelacao(
                    categoria="EXPOSTO",
                    proto=ext.proto,
                    porta=ext.porta,
                    servico_externo=srv_rotulo,
                    processo_interno=sock_melhor.processo,
                    pid=sock_melhor.pid,
                    ip_bind=sock_melhor.ip_bind,
                    escopo_bind=sock_melhor.escopo_bind,
                    severidade=sev,
                    motivo=motivo,
                )
                expostos.append(expostos_item)
                if sock_melhor.escopo_bind == "WILDCARD" and (
                    sock_melhor.usuario == "root"
                    or ext.porta in _PORTAS_ADMINISTRATIVAS_CRITICAS
                ):
                    alerta_wc = (
                        f"[CIS/WILDCARD-EXPOSTO] Porta {ext.porta}/{ext.proto} "
                        f"(proc={sock_melhor.processo or '?'}, user={sock_melhor.usuario or '?'}) "
                        f"em escuta wildcard {sock_melhor.ip_bind} acessível externamente."
                    )
                    alertas.append(alerta_wc)
                    fatores.append((f"wildcard_exposto:{ext.proto}/{ext.porta}", 0.12, alerta_wc))
                alerta_inc = _detectar_incongruencia_banner_processo(ext, sock_melhor)
                if alerta_inc is not None:
                    alertas.append(alerta_inc)
                    fatores.append((f"incongruencia:{ext.proto}/{ext.porta}", 0.15, alerta_inc))
            else:
                motivo_nat = (
                    "Porta observada externamente sem socket passivo correspondente na postura interna "
                    "(NAT/DNAT/proxy ou serviço efêmero)."
                    if postura.sockets
                    else "Porta observada externamente sem confirmação de socket interno (coleta interna sem sockets)."
                )
                nat_ou_efemeros.append(
                    AchadoCorrelacao(
                        categoria="NAT_OU_EFEMERO",
                        proto=ext.proto,
                        porta=ext.porta,
                        servico_externo=srv_rotulo,
                        processo_interno="",
                        pid=None,
                        ip_bind="",
                        escopo_bind="",
                        severidade="MEDIA",
                        motivo=motivo_nat,
                    )
                )

        # 2. Sockets internos sem correspondência externa -> LOOPBACK_OCULTO ou FILTRADO
        sockets_nao_pareados: List[SocketInterno] = []
        for chave in sorted(mapa_int_por_porta):
            if chave in mapa_ext:
                continue
            sockets_nao_pareados.extend(mapa_int_por_porta[chave])

        for sock in sockets_nao_pareados:
            if sock.escopo_bind == "LOOPBACK":
                sev_lb = "MEDIA" if sock.porta in _PORTAS_ADMINISTRATIVAS_CRITICAS else "BAIXA"
                loopback_ocultos.append(
                    AchadoCorrelacao(
                        categoria="LOOPBACK_OCULTO",
                        proto=sock.proto,
                        porta=sock.porta,
                        servico_externo="",
                        processo_interno=sock.processo,
                        pid=sock.pid,
                        ip_bind=sock.ip_bind,
                        escopo_bind=sock.escopo_bind,
                        severidade=sev_lb,
                        motivo=(
                            f"Serviço interno ligado apenas a loopback ({sock.ip_bind}:{sock.porta}); "
                            "invisível na varredura externa direta."
                        ),
                    )
                )
            else:
                sev_fl = "ALTA" if sock.porta in _PORTAS_ADMINISTRATIVAS_CRITICAS else "MEDIA"
                filtrados.append(
                    AchadoCorrelacao(
                        categoria="FILTRADO",
                        proto=sock.proto,
                        porta=sock.porta,
                        servico_externo="",
                        processo_interno=sock.processo,
                        pid=sock.pid,
                        ip_bind=sock.ip_bind,
                        escopo_bind=sock.escopo_bind,
                        severidade=sev_fl,
                        motivo=(
                            f"Socket em escuta {sock.escopo_bind} ({sock.ip_bind}:{sock.porta}) não "
                            "alcançado externamente (provável filtro de firewall/ACL)."
                        ),
                    )
                )

        # 3. Alertas CIS / MITRE ATT&CK objetivos e fatores de risco auditáveis
        if postura.sudo_nopasswd is True:
            alerta_sudo = (
                "[ATT&CK T1548.003] Usuário atual possui regra sudo NOPASSWD ativa — "
                "elevação não interativa possível após comprometimento."
            )
            alertas.append(alerta_sudo)
            fatores.append(("sudo_nopasswd", 0.30, alerta_sudo))

        for ach in expostos:
            peso_exp = 0.22 if ach.porta in _PORTAS_ADMINISTRATIVAS_CRITICAS else 0.10
            desc_exp = (
                f"Porta administrativa exposta {ach.proto}/{ach.porta}"
                if ach.porta in _PORTAS_ADMINISTRATIVAS_CRITICAS
                else f"Serviço exposto {ach.proto}/{ach.porta}"
            )
            fatores.append((f"exposto:{ach.proto}/{ach.porta}", peso_exp, desc_exp))

        for sock in postura.sockets:
            if sock.escopo_bind == "WILDCARD" and (
                sock.usuario == "root" or sock.porta in _PORTAS_ADMINISTRATIVAS_CRITICAS
            ):
                if (sock.proto, sock.porta) not in mapa_ext:
                    alerta_priv = (
                        f"[CIS/PRIVILEGED-WILDCARD] Listener wildcard interno {sock.ip_bind}:{sock.porta}/"
                        f"{sock.proto} (proc={sock.processo or '?'}, user={sock.usuario or '?'}) depende apenas de firewall."
                    )
                    alertas.append(alerta_priv)
                    fatores.append((f"wildcard_interno:{sock.proto}/{sock.porta}", 0.08, alerta_priv))

        if loopback_ocultos:
            peso_lb = round(min(0.15, 0.03 * len(loopback_ocultos)), 4)
            fatores.append(
                (
                    "loopback_ocultos",
                    peso_lb,
                    f"{len(loopback_ocultos)} serviço(s) interno(s) oculto(s) em loopback (superfície pós-acesso/SSRF).",
                )
            )

        if nat_ou_efemeros:
            peso_nat = round(min(0.16, 0.08 * len(nat_ou_efemeros)), 4)
            fatores.append(
                (
                    "nat_ou_efemeros",
                    peso_nat,
                    f"{len(nat_ou_efemeros)} porta(s) externa(s) sem socket interno pareado (NAT/proxy/efêmero).",
                )
            )

        if postura.containers_resumo:
            alerta_cnt = f"[ATT&CK T1613] {len(postura.containers_resumo)} container(s) Docker/OCI detectado(s) no hospedeiro."
            alertas.append(alerta_cnt)
            fatores.append(("containers_ativos", 0.10, alerta_cnt))

        suid_incomuns = [
            s for s in postura.suid_e_caps
            if not any(padrao in s for padrao in (
                "/su", "/sudo", "/passwd", "/mount", "/umount", "/chsh", "/chfn",
                "/newgrp", "/pkexec", "/fusermount", "/gpasswd"
            ))
        ]
        if suid_incomuns:
            alerta_suid = f"[ATT&CK T1548.001] {len(suid_incomuns)} binário(s) SUID/cap incomum(ns) detectado(s) fora da lista mínima POSIX."
            alertas.append(alerta_suid)
            fatores.append(("suid_incomuns", 0.15, alerta_suid))

        tem_wildcard = any(s.escopo_bind == "WILDCARD" for s in postura.sockets)
        so_low = postura.sistema_operacional.lower()
        eh_linux_real = (
            bool(so_low)
            and "windows" not in so_low
            and (
                "linux" in so_low
                or any(
                    distro in so_low
                    for distro in (
                        "arch",
                        "ubuntu",
                        "debian",
                        "fedora",
                        "kali",
                        "rhel",
                        "centos",
                        "alpine",
                        "suse",
                        "manjaro",
                        "mint",
                        "rocky",
                        "alma",
                    )
                )
                or bool(postura.servicos_systemd or postura.suid_e_caps)
            )
        )
        if tem_wildcard and not postura.firewall_resumo and eh_linux_real:
            alerta_fw = "[CIS/FIREWALL-INEXISTENTE] Listeners wildcard detectados sem regras de firewall (nft/iptables/ufw) ativas."
            alertas.append(alerta_fw)
            fatores.append(("firewall_ausente", 0.12, alerta_fw))

        if postura.status_coleta in ("PERMISSION_DENIED", "INDISPONIVEL", "SEM_CREDENCIAL_SSH"):
            alertas.append(
                f"[POSTURA-INTERNA-{postura.status_coleta}] Análise interna indisponível/negada; "
                "correlação parcial apenas com dados externos."
            )

        soma_risco = sum(peso for _, peso, _ in fatores)
        risco_score = round(min(1.0, max(0.0, soma_risco)), 4)

        return ResultadoCorrelacao(
            expostos=tuple(expostos),
            loopback_ocultos=tuple(loopback_ocultos),
            filtrados=tuple(filtrados),
            nat_ou_efemeros=tuple(nat_ou_efemeros),
            alertas_hardening=tuple(alertas),
            fatores_risco=tuple(fatores),
            risco_score=risco_score,
        )


def _sanitizar_segmento_arquivo(valor: str, padrao: str = "alvo") -> str:
    txt = re.sub(r"[^A-Za-z0-9._-]+", "_", str(valor or "").strip()).strip("._-")
    return (txt or padrao)[:80]


def _sanitizar_celula_md(valor: Any, limite: int = 180) -> str:
    txt = str(valor if valor is not None else "").replace("\r", " ").replace("\n", " ")
    txt = txt.replace("|", "\\|").strip()
    if len(txt) > limite:
        return txt[:limite] + "..."
    return txt or "-"


def resolver_diretorio_vault_hivemind(vault_dir: Optional[str] = None) -> Path:
    """Resolve o diretório canônico do Vault Obsidian do HIVEMIND sem criar caminhos em `/tmp` fixo."""
    if vault_dir and str(vault_dir).strip():
        return Path(os.path.abspath(os.path.expanduser(str(vault_dir).strip())))
    raiz_repo = Path(__file__).resolve().parent.parent
    return (raiz_repo.parent / "Vault_HIVEMIND").resolve()


def formatar_dossie_obsidian_md(
    dossie: DossieServidorAlvo,
    tags_extras: Sequence[str] = (),
) -> str:
    """
    Formata `DossieServidorAlvo` em Obsidian Flavored Markdown válido (frontmatter YAML,
    `[[wikilinks]]`, callouts de risco e matriz Externa x Interna sem alterações no SQLite).
    """
    corr = dossie.correlacao
    post = dossie.postura_interna
    alvo_safe = _sanitizar_segmento_arquivo(dossie.alvo_canonico, "servidor")
    data_iso = (
        str(dossie.criado_em).split()[0]
        if str(dossie.criado_em or "").strip()
        else "2026-11-22"
    )
    tags: List[str] = [
        "hivemind/dossie",
        f"modo/{_sanitizar_segmento_arquivo(dossie.modo_interno.lower(), 'local')}",
    ]
    if float(dossie.risco_score) >= 0.70:
        tags.append("risco/critico")
    elif float(dossie.risco_score) >= 0.40:
        tags.append("risco/alto")
    elif float(dossie.risco_score) > 0.0:
        tags.append("risco/moderado")
    else:
        tags.append("risco/baixo")
    for t_ex in tags_extras:
        t_clean = re.sub(r"[^A-Za-z0-9_/-]+", "-", str(t_ex).strip()).strip("-/")
        if t_clean and t_clean not in tags:
            tags.append(t_clean)

    callout_tipo = (
        "danger"
        if dossie.risco_score >= 0.70
        else ("warning" if dossie.risco_score >= 0.40 else "info")
    )

    linhas: List[str] = [
        "---",
        f"title: {json.dumps(f'Dossiê #{dossie.id or 0} — {dossie.alvo_canonico}', ensure_ascii=False)}",
        f"dossie_id: {int(dossie.id) if dossie.id is not None else 0}",
        f"alvo: {json.dumps(dossie.alvo_canonico, ensure_ascii=False)}",
        f"modo_interno: {json.dumps(dossie.modo_interno, ensure_ascii=False)}",
        f"host_ssh: {json.dumps(dossie.host_ssh or '', ensure_ascii=False)}",
        f"status_externo: {json.dumps(dossie.status_externo, ensure_ascii=False)}",
        f"status_interno: {json.dumps(dossie.status_interno, ensure_ascii=False)}",
        f"risco_score: {float(dossie.risco_score):.4f}",
        f"paranoia_media: {float(dossie.paranoia_media):.4f}",
        f"passos_executados: {int(dossie.passos_executados)}",
        f"modelo_llm: {json.dumps(dossie.modelo_llm, ensure_ascii=False)}",
        f"date: {json.dumps(data_iso, ensure_ascii=False)}",
        "tags:",
    ]
    for tg in tags:
        linhas.append(f"  - {tg}")
    linhas.extend([
        "---",
        "",
        f"# Dossiê #{dossie.id or '-'} — `{_sanitizar_celula_md(dossie.alvo_canonico)}`",
        "",
        f"> [!{callout_tipo}] Resumo Operacional (`risco_score={dossie.risco_score:.2f}`)",
        f"> - **Alvo:** `{_sanitizar_celula_md(dossie.alvo_canonico)}` | **Modo Interno:** `{dossie.modo_interno}` (`{dossie.status_interno}`)",
        f"> - **Superfície Externa:** `{dossie.status_externo}` ({len(dossie.superficie_externa)} endpoint(s)) | **Sockets Internos:** {len(post.sockets)}",
        f"> - **Referências:** [[00_INDEX_CORTEX]] | [[Arch_Linux_Hardened]] | [[Alvo_{alvo_safe}]]",
        "",
        "## 1. Postura Interna do Hospedeiro",
        f"- **SO / Kernel:** `{_sanitizar_celula_md(post.sistema_operacional or '?')}` — `{_sanitizar_celula_md(post.kernel or '?')}`",
        f"- **Usuário / Privilégios:** `{_sanitizar_celula_md(post.usuario_atual or '?')}` (`sudo_nopasswd={post.sudo_nopasswd}`)",
        f"- **Serviços / Timers:** `{len(post.servicos_systemd)} serviços ativos`, `{len(post.cron_e_timers)} cron/timers`",
        f"- **Firewall / Rede:** `{len(post.firewall_resumo)} regras`, `{len(post.vizinhos_rede)} vizinhos ARP`",
        f"- **Containers / SUID:** `{len(post.containers_resumo)} containers`, `{len(post.suid_e_caps)} SUID/caps`",
        f"- **Latência Coleta Interna:** `{post.latencia_total_ms:.1f} ms`",
        "",
        "## 2. Correlação Externa × Interna (`E × I`)",
        "",
        f"### Superfície Exposta (`E ∩ I` — {len(corr.expostos)})",
        "| Proto/Porta | Serviço Externo | Bind Interno | Escopo | Processo (PID) | Severidade |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    if corr.expostos:
        for a in corr.expostos:
            linhas.append(
                f"| `{a.proto}/{a.porta}` | {_sanitizar_celula_md(a.servico_externo)} | "
                f"`{_sanitizar_celula_md(a.ip_bind)}` | `{_sanitizar_celula_md(a.escopo_bind)}` | "
                f"`{_sanitizar_celula_md(a.processo_interno)}` (`{a.pid}`) | **{a.severidade}** |"
            )
    else:
        linhas.append("| - | (nenhum) | - | - | - | - |")

    linhas.extend([
        "",
        f"### Serviços Loopback Ocultos (`I_loopback \\ E` — {len(corr.loopback_ocultos)})",
        "| Proto/Porta | Bind | Processo (PID) | Severidade |",
        "| :--- | :--- | :--- | :--- |",
    ])
    if corr.loopback_ocultos:
        for a in corr.loopback_ocultos:
            linhas.append(
                f"| `{a.proto}/{a.porta}` | `{_sanitizar_celula_md(a.ip_bind)}` | "
                f"`{_sanitizar_celula_md(a.processo_interno)}` (`{a.pid}`) | **{a.severidade}** |"
            )
    else:
        linhas.append("| - | (nenhum) | - | - |")

    linhas.extend([
        "",
        f"### Filtrados ({len(corr.filtrados)}) & NAT/Efêmeros ({len(corr.nat_ou_efemeros)})",
    ])
    for a in corr.filtrados:
        linhas.append(
            f"- **FILTRADO** `{a.proto}/{a.porta}` em `{_sanitizar_celula_md(a.ip_bind)}` "
            f"(`{_sanitizar_celula_md(a.escopo_bind)}`, proc=`{_sanitizar_celula_md(a.processo_interno)}`) — {_sanitizar_celula_md(a.motivo)}"
        )
    for a in corr.nat_ou_efemeros:
        linhas.append(
            f"- **NAT/EFÊMERO** `{a.proto}/{a.porta}` ({_sanitizar_celula_md(a.servico_externo)}) — {_sanitizar_celula_md(a.motivo)}"
        )
    if not corr.filtrados and not corr.nat_ou_efemeros:
        linhas.append("- Nenhum item filtrado ou NAT/efêmero registrado.")

    linhas.extend(["", "## 3. Alertas de Hardening & Fatores de Risco"])
    if corr.alertas_hardening:
        for al in corr.alertas_hardening:
            linhas.append(f"- `{_sanitizar_celula_md(al, 240)}`")
    else:
        linhas.append("- Nenhum alerta crítico registrado.")
    for nome_f, peso_f, desc_f in corr.fatores_risco:
        linhas.append(f"- **+{peso_f:.2f}** (`{_sanitizar_celula_md(nome_f)}`): {_sanitizar_celula_md(desc_f, 220)}")

    if post.erros_nao_fatais:
        linhas.extend(["", "## 4. Notas & Limitações da Coleta Interna"])
        for err in post.erros_nao_fatais:
            linhas.append(f"- `{_sanitizar_celula_md(err, 240)}`")

    linhas.extend([
        "",
        f"## 5. Síntese Executiva (`{_sanitizar_celula_md(dossie.modelo_llm)}`)",
        "",
        "```text",
        str(dossie.sintese_llm or "").replace("```", "'''").strip() or "(sem síntese)",
        "```",
        "",
    ])
    return "\n".join(linhas)


def exportar_dossie_obsidian_md(
    dossie: DossieServidorAlvo,
    pasta_vault: Optional[str] = None,
    tags_extras: Sequence[str] = (),
) -> Path:
    """Exporta `DossieServidorAlvo` para nota `.md` estruturada em `<Vault_HIVEMIND>/Servidores/`."""
    raiz_vault = resolver_diretorio_vault_hivemind(pasta_vault).resolve()
    pasta_servidores = (raiz_vault / "Servidores").resolve()
    pasta_servidores.mkdir(parents=True, exist_ok=True)

    alvo_safe = _sanitizar_segmento_arquivo(dossie.alvo_canonico, "servidor")
    sufixo_id = f"{int(dossie.id):04d}" if dossie.id is not None else "0000"
    nome_arquivo = f"Dossie_{sufixo_id}_{alvo_safe}.md"
    destino = (pasta_servidores / nome_arquivo).resolve()
    if destino.parent != pasta_servidores:
        raise ValueError(f"Caminho de exportação fora da pasta Servidores do Vault: {destino}")

    conteudo = formatar_dossie_obsidian_md(dossie, tags_extras=tags_extras)
    with open(destino, "w", encoding="utf-8", newline="\n") as f:
        f.write(conteudo)
    return destino
