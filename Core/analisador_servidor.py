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
from datetime import datetime, timezone
import io
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import ssl
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from Core.policy_engine import (
    EfeitoPolitica,
    MOTIVO_ERRO_AVALIACAO_POLITICA,
    MOTIVO_POLICY_ENGINE_AUSENTE,
    PolicyEngine,
    avaliar_politica_fail_closed,
)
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
    "sshd_config_eff": SondaInternaSpec(
        probe_id="sshd_config_eff",
        argv=("sshd", "-T"),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=3.0,
        requer_root_opcional=True,
        tecnica_mitre="T1021.004",
    ),
    "sshd_config_file": SondaInternaSpec(
        probe_id="sshd_config_file",
        argv=("cat", "/etc/ssh/sshd_config"),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1021.004",
    ),
    "sysctl_hardening": SondaInternaSpec(
        probe_id="sysctl_hardening",
        argv=(
            "sysctl",
            "net.ipv4.ip_forward",
            "net.ipv4.conf.all.accept_redirects",
            "net.ipv4.conf.all.accept_source_route",
            "net.ipv4.tcp_syncookies",
            "kernel.dmesg_restrict",
            "kernel.kptr_restrict",
            "kernel.yama.ptrace_scope",
            "kernel.randomize_va_space",
            "fs.protected_symlinks",
            "fs.protected_hardlinks",
            "fs.suid_dumpable",
        ),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1518.001",
    ),
    "lsm_active": SondaInternaSpec(
        probe_id="lsm_active",
        argv=("cat", "/sys/kernel/security/lsm"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1518.001",
    ),
    "mac_apparmor": SondaInternaSpec(
        probe_id="mac_apparmor",
        argv=("aa-status",),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=3.0,
        requer_root_opcional=True,
        tecnica_mitre="T1518.001",
    ),
    "mac_selinux": SondaInternaSpec(
        probe_id="mac_selinux",
        argv=("getenforce",),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1518.001",
    ),
    "cron_dir": SondaInternaSpec(
        probe_id="cron_dir",
        argv=("ls", "-la", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1053.003",
    ),
    "cron_user": SondaInternaSpec(
        probe_id="cron_user",
        argv=("crontab", "-l"),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1053.003",
    ),
    "ssh_user_perms": SondaInternaSpec(
        probe_id="ssh_user_perms",
        argv=("ls", "-la", "~/.ssh"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1552.004",
    ),
    "passwd_accounts": SondaInternaSpec(
        probe_id="passwd_accounts",
        argv=("cat", "/etc/passwd"),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1087.001",
    ),
    "docker_sock_perm": SondaInternaSpec(
        probe_id="docker_sock_perm",
        argv=("ls", "-la", "/var/run/docker.sock"),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1611",
    ),
    "containers_podman": SondaInternaSpec(
        probe_id="containers_podman",
        argv=("podman", "ps", "-a"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1613",
    ),
    "mounts_security": SondaInternaSpec(
        probe_id="mounts_security",
        argv=("findmnt", "-rn", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1082",
    ),
    "exports_nfs": SondaInternaSpec(
        probe_id="exports_nfs",
        argv=("cat", "/etc/exports"),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1135",
    ),
    "ld_so_preload": SondaInternaSpec(
        probe_id="ld_so_preload",
        argv=("cat", "/etc/ld.so.preload"),
        plataforma="posix",
        criticidade="CRITICA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1574.006",
    ),
    "net_promisc": SondaInternaSpec(
        probe_id="net_promisc",
        argv=("ip", "-d", "link", "show"),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1040",
    ),
    "packet_sockets": SondaInternaSpec(
        probe_id="packet_sockets",
        argv=("cat", "/proc/net/packet"),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1040",
    ),
    "kernel_modules": SondaInternaSpec(
        probe_id="kernel_modules",
        argv=("lsmod",),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1547.006",
    ),
    "nginx_conf": SondaInternaSpec(
        probe_id="nginx_conf",
        argv=("cat", "/etc/nginx/nginx.conf"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1082",
    ),
    "nginx_versao": SondaInternaSpec(
        probe_id="nginx_versao",
        argv=("nginx", "-V"),
        plataforma="posix",
        criticidade="BAIXA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1082",
    ),
    "nginx_sites": SondaInternaSpec(
        probe_id="nginx_sites",
        argv=("ls", "-la", "/etc/nginx/sites-enabled", "/etc/nginx/conf.d"),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1082",
    ),
    "nginx_sites_conf": SondaInternaSpec(
        probe_id="nginx_sites_conf",
        argv=(
            "grep",
            "-Rn",
            "-e",
            "server_name",
            "-e",
            "listen",
            "-e",
            "proxy_pass",
            "-e",
            "root",
            "-e",
            "alias",
            "-e",
            "autoindex",
            "-e",
            "ssl_protocols",
            "-e",
            "server_tokens",
            "/etc/nginx/sites-enabled",
            "/etc/nginx/conf.d",
        ),
        plataforma="posix",
        criticidade="MEDIA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1082",
    ),
    "pkg_versoes_core": SondaInternaSpec(
        probe_id="pkg_versoes_core",
        argv=(
            "dpkg-query",
            "-W",
            "sudo",
            "openssh-server",
            "openssh-client",
            "nginx",
            "apache2",
            "python3",
            "polkitd",
            "policykit-1",
            "docker.io",
            "docker-ce",
            "mariadb-server",
            "mysql-server",
            "postgresql",
        ),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1518",
    ),
    "pkg_versoes_pacman": SondaInternaSpec(
        probe_id="pkg_versoes_pacman",
        argv=(
            "pacman",
            "-Q",
            "sudo",
            "openssh",
            "nginx",
            "apache",
            "python",
            "polkit",
            "docker",
            "mariadb",
            "postgresql",
        ),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1518",
    ),
    "pkg_versoes_rpm": SondaInternaSpec(
        probe_id="pkg_versoes_rpm",
        argv=(
            "rpm",
            "-q",
            "sudo",
            "openssh-server",
            "nginx",
            "httpd",
            "python3",
            "polkit",
            "docker",
            "mariadb-server",
            "postgresql-server",
        ),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1518",
    ),
    "writable_priv_paths": SondaInternaSpec(
        probe_id="writable_priv_paths",
        argv=(
            "find",
            "/etc/cron.d",
            "/etc/cron.daily",
            "/etc/cron.hourly",
            "/etc/cron.weekly",
            "/etc/systemd/system",
            "/usr/local/bin",
            "/opt",
            "-maxdepth",
            "3",
            "-xdev",
            "-type",
            "f",
            "-perm",
            "-0002",
        ),
        plataforma="posix",
        criticidade="CRITICA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1574",
    ),
    "sudoers_d_perm": SondaInternaSpec(
        probe_id="sudoers_d_perm",
        argv=("ls", "-la", "/etc/sudoers.d"),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1548.003",
    ),
    "sudoers_d_conteudo": SondaInternaSpec(
        probe_id="sudoers_d_conteudo",
        argv=("grep", "-rn", ".", "/etc/sudoers.d"),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1548.003",
    ),
    "web_root_configs": SondaInternaSpec(
        probe_id="web_root_configs",
        argv=("ls", "-la", "/var/www", "/var/www/html"),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=2.0,
        requer_root_opcional=False,
        tecnica_mitre="T1552.001",
    ),
    "web_root_find": SondaInternaSpec(
        probe_id="web_root_find",
        argv=(
            "find",
            "/var/www",
            "/var/www/html",
            "/srv/http",
            "/srv/www",
            "-maxdepth",
            "3",
            "-xdev",
            "-name",
            ".env",
            "-o",
            "-name",
            ".git",
            "-o",
            "-name",
            ".htpasswd",
            "-o",
            "-name",
            "wp-config.php",
            "-o",
            "-name",
            "config.php",
            "-o",
            "-name",
            "settings.py",
            "-o",
            "-name",
            "database.yml",
        ),
        plataforma="posix",
        criticidade="ALTA",
        timeout_s=3.0,
        requer_root_opcional=False,
        tecnica_mitre="T1552.001",
    ),
}

_MAPA_COMANDO_REMOTO_PROBE: Dict[str, str] = {
    " ".join(spec.argv): probe_id for probe_id, spec in _SONDAS_INTERNAS_ALLOWLIST.items()
}

_SONDAS_OPCIONAIS_BENIGNAS: frozenset[str] = frozenset({
    "sshd_config_eff",
    "sysctl_hardening",
    "lsm_active",
    "mac_apparmor",
    "mac_selinux",
    "cron_dir",
    "cron_user",
    "ssh_user_perms",
    "docker_sock_perm",
    "containers_docker",
    "containers_podman",
    "exports_nfs",
    "ld_so_preload",
    "firewall_nft",
    "firewall_iptables",
    "firewall_ufw",
    "caps_bins",
    "packet_sockets",
    "kernel_modules",
    "nginx_conf",
    "nginx_versao",
    "nginx_sites",
    "nginx_sites_conf",
    "pkg_versoes_core",
    "pkg_versoes_pacman",
    "pkg_versoes_rpm",
    "writable_priv_paths",
    "sudoers_d_perm",
    "sudoers_d_conteudo",
    "web_root_configs",
    "web_root_find",
})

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
    "cron_dir",
    "cron_user",
    "ip_neigh",
    "etc_hosts",
    "firewall_nft",
    "firewall_iptables",
    "firewall_ufw",
    "containers_docker",
    "containers_podman",
    "docker_sock_perm",
    "suid_bins",
    "caps_bins",
    "sshd_config_eff",
    "sshd_config_file",
    "sysctl_hardening",
    "lsm_active",
    "mac_apparmor",
    "mac_selinux",
    "ssh_user_perms",
    "passwd_accounts",
    "mounts_security",
    "exports_nfs",
    "ld_so_preload",
    "net_promisc",
    "packet_sockets",
    "kernel_modules",
    "nginx_conf",
    "nginx_versao",
    "nginx_sites",
    "nginx_sites_conf",
    "pkg_versoes_core",
    "pkg_versoes_pacman",
    "pkg_versoes_rpm",
    "writable_priv_paths",
    "sudoers_d_perm",
    "sudoers_d_conteudo",
    "web_root_configs",
    "web_root_find",
)

_SONDAS_PADRAO_WIN32: Tuple[str, ...] = (
    "win_whoami",
    "win_tasklist",
    "win_netstat",
)

_ALIASES_SONDAS_PADRAO: frozenset[str] = frozenset({
    "POSIX",
    "ALL",
    "*",
    "PADRAO",
    "PADRÃO",
    "STANDARD",
    "DEFAULT",
    "LINUX",
    "BASICA",
    "BÁSICA",
    "COMPLETA",
    "FULL",
    "LOCAL",
    "SSH",
})


def _normalizar_probe_ids_internas(
    probe_ids: Optional[Sequence[str]],
) -> Optional[Tuple[str, ...]]:
    """
    Normaliza `probe_ids` vindos de JSON do LLM ou argumentos CLI:
    - `None`, vazio ou aliases genéricos (`POSIX`, `ALL`, `*`, `PADRAO`, etc.)
      resolvem para `None` (suíte padrão POSIX/Win32);
    - mistura de alias genérico com IDs válidos remove o alias e preserva os IDs válidos únicos;
    - tokens desconhecidos fora de `_SONDAS_INTERNAS_ALLOWLIST` lançam `ValueError`.
    """
    if probe_ids is None:
        return None
    if isinstance(probe_ids, str):
        candidatos = [p.strip() for p in re.split(r"[\s,;]+", probe_ids) if p.strip()]
    else:
        candidatos = [str(p).strip() for p in probe_ids if str(p).strip()]
    if not candidatos:
        return None

    explicitas: List[str] = []
    vistas: set[str] = set()
    viu_alias_win = False
    allow_por_low = {k.lower(): k for k in _SONDAS_INTERNAS_ALLOWLIST}
    for p_str in candidatos:
        p_canon = allow_por_low.get(p_str.lower())
        if p_canon is not None:
            if p_canon not in vistas:
                vistas.add(p_canon)
                explicitas.append(p_canon)
            continue
        p_up = p_str.upper()
        if p_up in _ALIASES_SONDAS_PADRAO:
            continue
        if p_up in ("WIN", "WIN32", "WINDOWS"):
            viu_alias_win = True
            continue
        raise ValueError(
            f"Sonda interna '{p_str}' fora da allowlist _SONDAS_INTERNAS_ALLOWLIST."
        )
    if explicitas:
        return tuple(explicitas)
    if viu_alias_win:
        return tuple(_SONDAS_PADRAO_WIN32)
    return None


normalizar_probe_ids_internas = _normalizar_probe_ids_internas


@dataclass(frozen=True)
class ConfigConexaoSSH:
    """Parâmetros imutáveis para coleta interna autenticada via OpenSSH (chave BatchMode ou SSH_ASKPASS)."""

    host: str
    usuario: str = ""
    porta: int = 22
    chave_privada: Optional[str] = None
    hostkey_policy: str = "accept-new"
    connect_timeout_s: int = 5
    usar_control_master: bool = True
    known_hosts_file: Optional[str] = None
    senha_ssh: Optional[str] = field(default=None, repr=False, compare=False)
    senha_arquivo: Optional[str] = None
    ssh_legado: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Serializa metadados não-sensíveis da conexão, omitindo integralmente `senha_ssh`."""
        return {
            "host": self.host,
            "usuario": self.usuario,
            "porta": int(self.porta),
            "chave_privada": self.chave_privada,
            "hostkey_policy": self.hostkey_policy,
            "connect_timeout_s": int(self.connect_timeout_s),
            "usar_control_master": bool(self.usar_control_master),
            "known_hosts_file": self.known_hosts_file,
            "senha_arquivo": self.senha_arquivo,
            "usa_autenticacao_senha": bool(self.senha_ssh is not None or self.senha_arquivo is not None),
            "ssh_legado": bool(self.ssh_legado),
        }


@dataclass(frozen=True)
class EndpointExterno:
    """Serviço/porta observado a partir da superfície externa."""

    proto: str
    porta: int
    servico: str = ""
    versao: str = ""
    banner: str = ""
    origem_ferramenta: str = ""
    achados_seguranca: Tuple[str, ...] = ()
    detalhes_tls: Tuple[str, ...] = ()
    rotas_web_descobertas: Tuple[str, ...] = ()
    stack_web: Tuple[str, ...] = ()
    superficie_web_resumo: Optional[Dict[str, Any]] = None
    estado_porta: str = "open"

    @staticmethod
    def _enriquecer_superficie_web_resumo(
        raw_sw: Optional[Mapping[str, Any]],
        achados_seguranca: Sequence[str] = (),
    ) -> Optional[Dict[str, Any]]:
        if not isinstance(raw_sw, Mapping):
            return None
        sw = dict(raw_sw)
        rotas = sw.get("rotas_descobertas")
        c2xx_rotas = 0
        c403_rotas = 0
        if isinstance(rotas, Sequence) and not isinstance(rotas, (str, bytes)):
            for rt in rotas:
                if isinstance(rt, Mapping):
                    try:
                        st = int(rt.get("status_http") or 0)
                    except (TypeError, ValueError):
                        st = 0
                    if 200 <= st < 300:
                        c2xx_rotas += 1
                    elif st == 403:
                        c403_rotas += 1
        c2xx_cur = int(sw.get("http_2xx_count") or 0)
        c403_cur = int(sw.get("http_403_count") or 0)
        if c2xx_cur == 0 and c2xx_rotas == 0:
            ach_all = list(sw.get("achados_web") or ()) + list(achados_seguranca or ())
            c2xx_ach = sum(1 for a in ach_all if re.search(r"\bHTTP\s+2\d{2}\b", str(a), re.IGNORECASE))
            c2xx_rotas = max(c2xx_rotas, c2xx_ach)
        if c403_cur == 0 and c403_rotas == 0:
            ach_all = list(sw.get("achados_web") or ()) + list(achados_seguranca or ())
            c403_ach = sum(1 for a in ach_all if re.search(r"\bHTTP\s+403\b", str(a), re.IGNORECASE))
            c403_rotas = max(c403_rotas, c403_ach)
        sw["http_2xx_count"] = max(c2xx_cur, c2xx_rotas)
        sw["http_403_count"] = max(c403_cur, c403_rotas)
        if "waf_detectado" not in sw:
            sw["waf_detectado"] = False
        return sw

    def to_dict(self) -> Dict[str, Any]:
        res: Dict[str, Any] = {
            "proto": self.proto,
            "porta": int(self.porta),
            "servico": self.servico,
            "versao": self.versao,
            "banner": self.banner,
            "origem_ferramenta": self.origem_ferramenta,
            "achados_seguranca": list(self.achados_seguranca),
            "detalhes_tls": list(self.detalhes_tls),
            "rotas_web_descobertas": list(self.rotas_web_descobertas),
            "stack_web": list(self.stack_web),
            "superficie_web_resumo": self._enriquecer_superficie_web_resumo(
                self.superficie_web_resumo,
                self.achados_seguranca,
            ),
            "estado_porta": str(self.estado_porta or "open").lower(),
        }
        return res

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "EndpointExterno":
        achados = tuple(str(x) for x in raw.get("achados_seguranca", ()))
        sw_dict = cls._enriquecer_superficie_web_resumo(
            raw.get("superficie_web_resumo"),
            achados,
        )
        return cls(
            proto=str(raw.get("proto", "tcp")),
            porta=int(raw.get("porta", 0)),
            servico=str(raw.get("servico", "")),
            versao=str(raw.get("versao", "")),
            banner=str(raw.get("banner", "")),
            origem_ferramenta=str(raw.get("origem_ferramenta", "")),
            achados_seguranca=achados,
            detalhes_tls=tuple(str(x) for x in raw.get("detalhes_tls", ())),
            rotas_web_descobertas=tuple(str(x) for x in raw.get("rotas_web_descobertas", ())),
            stack_web=tuple(str(x) for x in raw.get("stack_web", ())),
            superficie_web_resumo=sw_dict,
            estado_porta=str(raw.get("estado_porta", "open") or "open").lower(),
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
    sshd_config_resumo: Tuple[str, ...] = ()
    sysctl_hardening: Tuple[str, ...] = ()
    mac_status: Tuple[str, ...] = ()
    contas_privilegiadas: Tuple[str, ...] = ()
    montagens_seguranca: Tuple[str, ...] = ()
    integridade_host: Tuple[str, ...] = ()
    pacotes_versoes: Tuple[str, ...] = ()
    nginx_config_resumo: Tuple[str, ...] = ()
    configs_e_perms_locais: Tuple[str, ...] = ()
    provas_host_declarativas: Tuple[Dict[str, Any], ...] = ()
    resumo_host_declarativo: Optional[Dict[str, Any]] = None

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
            "sshd_config_resumo": list(self.sshd_config_resumo),
            "sysctl_hardening": list(self.sysctl_hardening),
            "mac_status": list(self.mac_status),
            "contas_privilegiadas": list(self.contas_privilegiadas),
            "montagens_seguranca": list(self.montagens_seguranca),
            "integridade_host": list(self.integridade_host),
            "pacotes_versoes": list(self.pacotes_versoes),
            "nginx_config_resumo": list(self.nginx_config_resumo),
            "configs_e_perms_locais": list(self.configs_e_perms_locais),
            "provas_host_declarativas": [
                dict(p) for p in self.provas_host_declarativas if isinstance(p, Mapping)
            ],
            "resumo_host_declarativo": (
                dict(self.resumo_host_declarativo)
                if isinstance(self.resumo_host_declarativo, Mapping)
                else None
            ),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "PosturaInternaSnapshot":
        provas_h_raw = raw.get("provas_host_declarativas", ())
        provas_h_norm = tuple(
            dict(p) for p in (provas_h_raw or ()) if isinstance(p, Mapping)
        )
        resumo_h_raw = raw.get("resumo_host_declarativo")
        resumo_h_norm = dict(resumo_h_raw) if isinstance(resumo_h_raw, Mapping) else None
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
            sshd_config_resumo=tuple(str(x) for x in raw.get("sshd_config_resumo", ())),
            sysctl_hardening=tuple(str(x) for x in raw.get("sysctl_hardening", ())),
            mac_status=tuple(str(x) for x in raw.get("mac_status", ())),
            contas_privilegiadas=tuple(str(x) for x in raw.get("contas_privilegiadas", ())),
            montagens_seguranca=tuple(str(x) for x in raw.get("montagens_seguranca", ())),
            integridade_host=tuple(str(x) for x in raw.get("integridade_host", ())),
            pacotes_versoes=tuple(str(x) for x in raw.get("pacotes_versoes", ())),
            nginx_config_resumo=tuple(str(x) for x in raw.get("nginx_config_resumo", ())),
            configs_e_perms_locais=tuple(str(x) for x in raw.get("configs_e_perms_locais", ())),
            provas_host_declarativas=provas_h_norm,
            resumo_host_declarativo=resumo_h_norm,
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


CERTEZA_OBSERVACAO: str = "OBSERVACAO"
CERTEZA_EVIDENCIA_PASSIVA: str = "EVIDENCIA_PASSIVA"
CERTEZA_IMPACTO_VERIFICADO: str = "IMPACTO_VERIFICADO"

_TOKENS_IMPACTO_VERIFICADO: Tuple[str, ...] = (
    "[VALIDACAO-VERIFICADA]",
    "validacao_ofensiva",
    "[HOST-LPE-VERIFICADO]",
    "host_lpe_verificado",
)
_PESOS_SEVERIDADE_HOST_DECLARATIVO: Dict[str, float] = {
    "CRITICA": 0.32,
    "ALTA": 0.22,
    "MEDIA": 0.12,
    "BAIXA": 0.05,
    "INFO": 0.0,
}
_ORDEM_SEVERIDADE_HOST_DECLARATIVO: Dict[str, int] = {
    "CRITICA": 0,
    "ALTA": 1,
    "MEDIA": 2,
    "BAIXA": 3,
    "INFO": 4,
}
_TETO_PESO_HOST_DECLARATIVO: float = 0.55
_RE_SHA256_64HEX = re.compile(r"^[0-9a-fA-F]{64}$")
_TOKENS_EXPOSICAO_CRITICA_COMPROVADA: Tuple[str, ...] = (
    "[WEB-VCS-OU-ENV-EXPOSTO]",
    "[WEB-TOKEN-EXPOSTO]",
    "alg=NONE/sem_assinatura",
    "[ATT&CK T1548.003]",
    "sudo_nopasswd",
    "[CIS/UID0-EXTRA]",
    "uid0_extra",
    "[CIS/SSHD-SENHA-VAZIA]",
    "sshd_empty_passwords",
    "[ATT&CK T1574.006/LD-PRELOAD-ATIVO]",
    "ld_so_preload_ativo",
    "[ATT&CK T1040/INTERFACE-PROMISC]",
    "interface_promisc",
    "[WRITABLE-PRIVESC]",
    "writable_privesc",
    "[SUDOERS-PERM]",
    "sudoers_perm",
    "[ATT&CK T1611/DOCKER-SOCK-EXPOSTO]",
    "docker_sock_exposto",
    "[CIS/NFS-EXPORT-PERMISSIVO]",
    "nfs_export_permissivo",
)
_TOKENS_EVIDENCIA_PASSIVA: Tuple[str, ...] = (
    *_TOKENS_EXPOSICAO_CRITICA_COMPROVADA,
    "[WEB-JWT-PASSIVO]",
    "[WEB-JS-ENDPOINT-OCULTO]",
    "[WEB-ADMIN-EXPOSTO]",
    "[WEB-METRICS-ABERTO]",
    "[WEB-API-DOCS-EXPOSTA]",
    "[WEB-DEBUG-TRACE-EXPOSTO]",
    "[WEB-SITEMAP-DOCTYPE-BLOQUEADO]",
    "[WEB-REF-INTERNA]",
    "[TLS-PROTOCOLO-OBSOLETO]",
    "[TLS-CIFRA-FRACA]",
    "[TLS-CERT-EXPIRADO]",
    "[TLS-HOSTNAME-DIVERGENTE]",
    "[TLS-CADEIA-NAO-CONFIAVEL]",
    "[TLS-SEM-PFS]",
    "[HTTP-CORS-PERMISSIVO-CRITICO]",
    "[HTTP-BASIC-CLEARTEXT]",
    "[CORRELACAO-WEB-",
    "[BANNER-PROCESSO-INCONGRUENCIA]",
    "[WEB-CONFIG-LEGIVEL]",
    "[VERSAO-CRITICA]",
    "[NGINX-CONFIG]",
    "[CIS/SSHD-ROOT-LOGIN]",
    "[CIS/SSHD-SENHA-ATIVA]",
    "[CIS/SSH-PERMS-FRACAS]",
    "[ATT&CK T1548.001]",
    "[ATT&CK T1040/PACKET-SOCKET-ATIVO]",
    "banner_incongruencia",
    "correlacao_web_",
    "web_config_legivel",
    "versao_critica",
    "nginx_misconfig",
    "suid_incomuns",
    "packet_socket_ativo",
    "sshd_root_login",
    "sshd_password_auth",
    "ssh_perms_fracas",
    "[HOST-POSTURA-VERIFICADA]",
    "host_postura_verificada",
)


def classificar_certeza_achado(codigo: str, texto: str = "") -> str:
    """
    Classifica um achado ou fator de risco na taxonomia ADR-031:
    - `IMPACTO_VERIFICADO`: falha/prova ativamente comprovada (`validacoes_ofensivas`).
    - `EVIDENCIA_PASSIVA`: endpoint sensível, segredo/JWT extraído, TLS fraco ou misconfig concreta.
    - `OBSERVACAO`: postura passiva (ausência de headers CSP/HSTS/CORS, banners informativos, higiene).
    """
    combinado = f"{codigo or ''} {texto or ''}"
    comb_low = combinado.lower()
    if any(tok.lower() in comb_low for tok in _TOKENS_IMPACTO_VERIFICADO):
        return CERTEZA_IMPACTO_VERIFICADO
    if any(tok.lower() in comb_low for tok in _TOKENS_EVIDENCIA_PASSIVA):
        return CERTEZA_EVIDENCIA_PASSIVA
    return CERTEZA_OBSERVACAO


def _eh_exposicao_critica_comprovada(codigo: str, texto: str = "") -> bool:
    combinado = f"{codigo or ''} {texto or ''}".lower()
    return any(tok.lower() in combinado for tok in _TOKENS_EXPOSICAO_CRITICA_COMPROVADA)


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
    validacoes_ofensivas: Tuple[Dict[str, Any], ...] = ()
    achados_classificados: Tuple[Dict[str, str], ...] = ()
    score_postura: float = 0.0
    score_impacto: float = 0.0
    telemetria_declarativa: Optional[Dict[str, Any]] = None
    session_id: str = ""

    def resumo_certeza(self) -> Dict[str, int]:
        cont = {
            CERTEZA_OBSERVACAO: 0,
            CERTEZA_EVIDENCIA_PASSIVA: 0,
            CERTEZA_IMPACTO_VERIFICADO: 0,
        }
        if self.achados_classificados:
            for item in self.achados_classificados:
                niv = str(item.get("certeza", CERTEZA_OBSERVACAO) or CERTEZA_OBSERVACAO)
                if niv in cont:
                    cont[niv] += 1
        else:
            for al in self.alertas_hardening:
                niv = classificar_certeza_achado("", al)
                cont[niv] += 1
            for pv in self.validacoes_ofensivas:
                if isinstance(pv, Mapping) and bool(pv.get("verificada", pv.get("verificado", True))):
                    cont[CERTEZA_IMPACTO_VERIFICADO] += 1
        return cont

    def to_dict(self) -> Dict[str, Any]:
        return {
            "expostos": [a.to_dict() for a in self.expostos],
            "loopback_ocultos": [a.to_dict() for a in self.loopback_ocultos],
            "filtrados": [a.to_dict() for a in self.filtrados],
            "nat_ou_efemeros": [a.to_dict() for a in self.nat_ou_efemeros],
            "alertas_hardening": list(self.alertas_hardening),
            "fatores_risco": [[str(k), float(v), str(d)] for k, v, d in self.fatores_risco],
            "risco_score": float(self.risco_score),
            "validacoes_ofensivas": [dict(v) for v in self.validacoes_ofensivas if isinstance(v, Mapping)],
            "achados_classificados": [dict(a) for a in self.achados_classificados if isinstance(a, Mapping)],
            "resumo_certeza": self.resumo_certeza(),
            "score_postura": float(self.score_postura),
            "score_impacto": float(self.score_impacto),
            **(
                {"telemetria_declarativa": dict(self.telemetria_declarativa)}
                if isinstance(self.telemetria_declarativa, Mapping)
                else {}
            ),
            **(
                {"session_id": str(self.session_id).strip()}
                if str(self.session_id or "").strip()
                else {}
            ),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ResultadoCorrelacao":
        fatores: List[Tuple[str, float, str]] = []
        for item in raw.get("fatores_risco", ()):
            if isinstance(item, (list, tuple)) and len(item) >= 3:
                fatores.append((str(item[0]), float(item[1]), str(item[2])))
        validacoes_raw = raw.get("validacoes_ofensivas", ())
        validacoes_norm = tuple(
            dict(v) for v in (validacoes_raw or ()) if isinstance(v, Mapping)
        )
        ach_cls_raw = raw.get("achados_classificados", ())
        ach_cls_norm = tuple(
            {str(k): str(v) for k, v in a.items()}
            for a in (ach_cls_raw or ())
            if isinstance(a, Mapping)
        )
        tel_decl_raw = (
            dict(raw["telemetria_declarativa"])
            if isinstance(raw.get("telemetria_declarativa"), Mapping)
            else None
        )
        if tel_decl_raw is None:
            trace_ooda_raw = raw.get("trace_ooda")
            if isinstance(trace_ooda_raw, list) and trace_ooda_raw:
                sondas_tr = 0
                for tr_item in trace_ooda_raw:
                    if isinstance(tr_item, Mapping):
                        ev_res = str(tr_item.get("evidencia_resumo", "") or "")
                        m_tr = re.search(r"\bsondas_executadas\s*=\s*(\d+)\b", ev_res)
                        if m_tr:
                            sondas_tr += int(m_tr.group(1))
                if sondas_tr > 0:
                    tel_decl_raw = {"sondas_executadas": sondas_tr}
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
            validacoes_ofensivas=validacoes_norm,
            achados_classificados=ach_cls_norm,
            score_postura=float(raw.get("score_postura", 0.0)),
            score_impacto=float(raw.get("score_impacto", 0.0)),
            telemetria_declarativa=tel_decl_raw,
            session_id=str(raw.get("session_id", "") or "").strip(),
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
        raise ValueError(f"{rotulo_erro} não encontrado: {cand!r}")
    return os.path.abspath(expandido) if exigir_arquivo else expandido


def validar_spec_conexao_ssh(cfg: ConfigConexaoSSH) -> ConfigConexaoSSH:
    """
    Valida estritamente todos os parâmetros de `ConfigConexaoSSH` antes de compor `argv`.

    Rejeita metacaracteres de shell, NUL, `-` inicial (option injection em host/usuário/chave),
    portas fora de `1..65535`, políticas de hostkey fora da whitelist, arquivos inexistentes
    e senhas contendo bytes NUL ou quebras de linha.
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
        "Arquivo de chave privada SSH",
        exigir_arquivo=True,
    )
    kh_limpo = _validar_caminho_local_ssh(
        cfg.known_hosts_file,
        "Caminho known_hosts_file",
        exigir_arquivo=False,
    )
    senha_arq_limpo = _validar_caminho_local_ssh(
        cfg.senha_arquivo,
        "Arquivo de senha SSH",
        exigir_arquivo=True,
    )
    if senha_arq_limpo is not None and sys.platform != "win32":
        try:
            modo_arq = os.stat(senha_arq_limpo).st_mode & 0o777
            if modo_arq not in (0o400, 0o600):
                logger.warning(
                    "[SSH-CRED] Arquivo de senha SSH '%s' possui permissões permissivas (%s); "
                    "recomenda-se chmod 0600 ou 0400.",
                    senha_arq_limpo,
                    oct(modo_arq),
                )
        except OSError as exc_st:
            logger.debug("[SSH-CRED] Falha ao inspecionar permissões de '%s': %s", senha_arq_limpo, exc_st)

    senha_limpa: Optional[str] = cfg.senha_ssh
    if senha_limpa is not None:
        if not isinstance(senha_limpa, str):
            raise ValueError("senha_ssh deve ser str ou None.")
        if not senha_limpa:
            raise ValueError("senha_ssh não pode ser string vazia (use None quando ausente).")
        if any(ch in senha_limpa for ch in ("\x00", "\r", "\n")):
            raise ValueError("senha_ssh contém caractere de controle proibido (NUL/CR/LF).")

    if not isinstance(cfg.ssh_legado, bool):
        raise ValueError(f"ssh_legado deve ser booleano: {cfg.ssh_legado!r}")

    return ConfigConexaoSSH(
        host=host_limpo,
        usuario=usuario_limpo,
        porta=cfg.porta,
        chave_privada=chave_limpa,
        hostkey_policy=cfg.hostkey_policy,
        connect_timeout_s=cfg.connect_timeout_s,
        usar_control_master=bool(cfg.usar_control_master),
        known_hosts_file=kh_limpo,
        senha_ssh=senha_limpa,
        senha_arquivo=senha_arq_limpo,
        ssh_legado=bool(cfg.ssh_legado),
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


_PRIORIDADE_ESTADO_PORTA: Dict[str, int] = {
    "open": 3,
    "open|filtered": 2,
    "filtered": 1,
}


def extrair_resumo_firewall_nmap(texto: str) -> Dict[str, Any]:
    """
    Extrai estatísticas de filtragem/firewall da saída do `nmap`
    (ex.: `Not shown: 997 filtered tcp ports (no-response)` ou `All 1000 scanned ports ... ignored`).
    """
    bruto = str(texto or "")
    filtered_ocultas = 0
    closed_ocultas = 0
    motivo_filtro = ""

    for m in re.finditer(
        r"Not\s+shown:\s+(\d+)\s+(filtered|closed|unfiltered)(?:\s+(?:tcp|udp))?\s+ports?(?:\s*\(([^)]+)\))?",
        bruto,
        re.IGNORECASE,
    ):
        qtd = int(m.group(1))
        estado = m.group(2).lower()
        mot = (m.group(3) or "").strip()
        if estado == "filtered":
            filtered_ocultas += qtd
            if mot and not motivo_filtro:
                motivo_filtro = mot
        elif estado == "closed":
            closed_ocultas += qtd

    m_all = re.search(
        r"All\s+(\d+)\s+scanned\s+ports?\s+on\s+\S+\s+are\s+in\s+ignored\s+states",
        bruto,
        re.IGNORECASE,
    )
    if m_all and filtered_ocultas == 0 and closed_ocultas == 0:
        if re.search(r"Not\s+shown:.*filtered|no-response|filtered", bruto, re.IGNORECASE):
            filtered_ocultas = int(m_all.group(1))
            if not motivo_filtro:
                motivo_filtro = "ignored-states"

    portas_filtered_explicitas = len(
        re.findall(r"^\s*\d{1,5}/(?:tcp|udp)\s+filtered\b", bruto, re.IGNORECASE | re.MULTILINE)
    )
    return {
        "filtered_ocultas": filtered_ocultas,
        "closed_ocultas": closed_ocultas,
        "portas_filtered_explicitas": portas_filtered_explicitas,
        "motivo_filtro": motivo_filtro,
        "firewall_detectado": bool(filtered_ocultas > 0 or portas_filtered_explicitas > 0),
    }


def parsear_saida_nmap(texto: str) -> Tuple[EndpointExterno, ...]:
    """
    Extrai `EndpointExterno` da saída tabular padrão do utilitário `nmap`,
    capturando portas listadas nominalmente como `open`, `open|filtered` e `filtered`.
    """
    resultados: Dict[Tuple[str, int], EndpointExterno] = {}
    re_linha = re.compile(
        r"^\s*(\d{1,5})/(tcp|udp)\s+(open(?:\|filtered)?|filtered)\s+(\S+)(?:\s+(.*))?$",
        re.IGNORECASE,
    )
    re_srv_script = re.compile(
        r"^\s*\|(?:_|\s+)(?:http-server-header:\s*|Server:\s*)([^\r\n]+)$",
        re.IGNORECASE,
    )
    ultima_chave: Optional[Tuple[str, int]] = None
    for linha in str(texto or "").splitlines():
        m = re_linha.match(linha)
        if not m:
            if ultima_chave is not None and linha.lstrip().startswith("|"):
                m_srv = re_srv_script.match(linha)
                if m_srv:
                    srv_val = m_srv.group(1).strip()[:160]
                    ant = resultados.get(ultima_chave)
                    if ant is not None and srv_val:
                        novo_srv = (
                            "http"
                            if ant.servico.lower() in ("", "unknown", "tcpwrapped")
                            else ant.servico
                        )
                        nova_ver = ant.versao or srv_val
                        novo_ban = (
                            srv_val
                            if not ant.banner
                            else (ant.banner if srv_val.lower() in ant.banner.lower() else f"{ant.banner} | {srv_val}")
                        )[:256]
                        resultados[ultima_chave] = EndpointExterno(
                            proto=ant.proto,
                            porta=ant.porta,
                            servico=novo_srv,
                            versao=nova_ver,
                            banner=novo_ban,
                            origem_ferramenta=ant.origem_ferramenta,
                            achados_seguranca=ant.achados_seguranca,
                            detalhes_tls=ant.detalhes_tls,
                            rotas_web_descobertas=ant.rotas_web_descobertas,
                            stack_web=ant.stack_web,
                            superficie_web_resumo=ant.superficie_web_resumo,
                            estado_porta=ant.estado_porta,
                        )
            elif not linha.strip():
                ultima_chave = None
            continue
        porta = int(m.group(1))
        if not (1 <= porta <= 65535):
            ultima_chave = None
            continue
        proto = m.group(2).lower()
        estado_porta = m.group(3).lower()
        servico = m.group(4).strip()
        versao = (m.group(5) or "").strip()
        chave = (proto, porta)
        ultima_chave = chave
        cand = EndpointExterno(
            proto=proto,
            porta=porta,
            servico=servico,
            versao=versao,
            banner=versao,
            origem_ferramenta="nmap",
            estado_porta=estado_porta,
        )
        existente = resultados.get(chave)
        if existente is None:
            resultados[chave] = cand
        else:
            p_cand = _PRIORIDADE_ESTADO_PORTA.get(cand.estado_porta, 1)
            p_ex = _PRIORIDADE_ESTADO_PORTA.get(existente.estado_porta, 1)
            if p_cand > p_ex or (p_cand == p_ex and len(cand.versao) > len(existente.versao)):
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

    def _registrar(
        proto: str,
        porta: int,
        servico: str,
        versao: str,
        banner: str,
        achados_seguranca: Tuple[str, ...] = (),
        detalhes_tls: Tuple[str, ...] = (),
    ) -> None:
        if not (1 <= porta <= 65535):
            return
        chave = (proto.lower(), int(porta))
        ant = resultados.get(chave)
        ach_uniao: List[str] = list(ant.achados_seguranca) if ant else []
        for a in achados_seguranca:
            if a and a not in ach_uniao:
                ach_uniao.append(a)
        tls_uniao: List[str] = list(ant.detalhes_tls) if ant else []
        for d in detalhes_tls:
            if d and d not in tls_uniao:
                tls_uniao.append(d)
        cand = EndpointExterno(
            proto=chave[0],
            porta=chave[1],
            servico=servico.strip() or (ant.servico if ant else ""),
            versao=versao.strip() or (ant.versao if ant else ""),
            banner=banner.strip()[:256] or (ant.banner if ant else ""),
            origem_ferramenta="tcp_sonda",
            achados_seguranca=tuple(ach_uniao),
            detalhes_tls=tuple(tls_uniao),
        )
        if ant is None or len(cand.banner) > len(ant.banner) or ach_uniao != list(ant.achados_seguranca):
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
                achados_obj = tuple(str(x) for x in (obj.get("achados_seguranca") or ()) if str(x).strip())
                detalhes_obj = tuple(str(x) for x in (obj.get("detalhes_tls") or ()) if str(x).strip())
                _registrar(
                    "tcp",
                    p_int,
                    servico_obj,
                    versao_obj,
                    banner_obj,
                    achados_seguranca=achados_obj,
                    detalhes_tls=detalhes_obj,
                )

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


def _extrair_bloco_final_http(bruto: str) -> str:
    """Seleciona o bloco de cabeçalhos da resposta HTTP terminal (após eventuais redirects)."""
    blocos = re.split(r"\r?\n\r?\n", str(bruto or "").strip())
    blocos_http = [b for b in blocos if re.search(r"(?im)^HTTP/[0-9.]+\s+\d{3}", b)]
    if blocos_http:
        return blocos_http[-1]
    return str(bruto or "")


def parsear_saida_http_cabecalhos(
    texto: str,
    porta: int = 80,
    tls_ativo: Optional[bool] = None,
    origem_ferramenta: str = "curl",
) -> Tuple[EndpointExterno, ...]:
    """
    Extrai `EndpointExterno` e achados objetivos de cabeçalhos/cookies/CORS/métodos HTTP
    (WAHH 2e) a partir de respostas retornadas por `curl -I`/`-i` ou `http_sonda`.
    """
    bruto = str(texto or "")
    if not bruto.strip() or not (1 <= int(porta) <= 65535):
        return ()

    bloco = _extrair_bloco_final_http(bruto)
    status_linhas = re.findall(r"(?im)^(HTTP/[0-9.]+\s+\d{3}[^\r\n]*)", bloco)
    server_hdrs = re.findall(r"(?im)^server:\s*([^\r\n]+)", bloco)
    x_powered = re.findall(r"(?im)^x-powered-by:\s*([^\r\n]+)", bloco)
    if not status_linhas and not server_hdrs:
        return ()

    versao_partes = []
    if server_hdrs:
        versao_partes.append(server_hdrs[-1].strip())
    if x_powered:
        versao_partes.append(x_powered[-1].strip())
    versao = " ".join(versao_partes).strip()
    banner = status_linhas[-1].strip() if status_linhas else versao
    eh_https = bool(tls_ativo) if tls_ativo is not None else int(porta) in (443, 8443)
    servico = "https" if eh_https else "http"

    hdr_map: Dict[str, List[str]] = {}
    for ln in bloco.splitlines():
        if ":" not in ln or ln.upper().startswith("HTTP/"):
            continue
        nome, valor = ln.split(":", 1)
        chave = nome.strip().lower()
        val_limpo = valor.strip()
        if chave:
            hdr_map.setdefault(chave, []).append(val_limpo)

    achados: List[str] = []

    def _add_achado(msg: str) -> None:
        if msg not in achados:
            achados.append(msg)

    hsts_vals = " ".join(hdr_map.get("strict-transport-security", ()))
    if eh_https and (not hsts_vals or re.search(r"(?i)\bmax-age\s*=\s*0\b", hsts_vals)):
        _add_achado(
            f"[HTTP-HSTS-AUSENTE] Porta {int(porta)}/tcp (HTTPS) sem cabeçalho Strict-Transport-Security efetivo."
        )

    csp_vals = " ".join(hdr_map.get("content-security-policy", ()))
    if not csp_vals:
        _add_achado(
            f"[HTTP-CSP-AUSENTE] Porta {int(porta)}/tcp sem cabeçalho Content-Security-Policy."
        )

    xfo_vals = hdr_map.get("x-frame-options", ())
    if not xfo_vals and "frame-ancestors" not in csp_vals.lower():
        _add_achado(
            f"[HTTP-CLICKJACKING-EXPOSTO] Porta {int(porta)}/tcp sem X-Frame-Options nem CSP frame-ancestors."
        )

    xcto_vals = " ".join(hdr_map.get("x-content-type-options", ())).lower()
    if "nosniff" not in xcto_vals:
        _add_achado(
            f"[HTTP-NOSNIFF-AUSENTE] Porta {int(porta)}/tcp sem X-Content-Type-Options: nosniff."
        )

    for cookie_hdr in hdr_map.get("set-cookie", ()):
        segmentos = [p.strip() for p in cookie_hdr.split(";")]
        par_principal = segmentos[0] if segmentos else ""
        c_nome = par_principal.split("=", 1)[0].strip() or "cookie"
        attr_names: Set[str] = set()
        samesite_val = ""
        for p in segmentos[1:]:
            if not p:
                continue
            k_raw, sep_a, v_raw = p.partition("=")
            k_low = k_raw.strip().lower()
            if not k_low:
                continue
            attr_names.add(k_low)
            if k_low == "samesite" and sep_a:
                samesite_val = v_raw.strip().lower()
        if "httponly" not in attr_names:
            _add_achado(
                f"[HTTP-COOKIE-SEM-HTTPONLY] Cookie '{c_nome}' na porta {int(porta)}/tcp emitido sem flag HttpOnly."
            )
        if (eh_https or samesite_val == "none") and "secure" not in attr_names:
            _add_achado(
                f"[HTTP-COOKIE-SEM-SECURE] Cookie '{c_nome}' ({int(porta)}/tcp) emitido sem flag Secure."
            )
        if "samesite" not in attr_names or samesite_val not in ("strict", "lax", "none"):
            _add_achado(
                f"[HTTP-COOKIE-SEM-SAMESITE] Cookie '{c_nome}' na porta {int(porta)}/tcp emitido sem flag SameSite."
            )

    acao_vals = [v.strip() for v in hdr_map.get("access-control-allow-origin", ())]
    acac_vals = [v.strip().lower() for v in hdr_map.get("access-control-allow-credentials", ())]
    if any(v == "*" for v in acao_vals):
        if any(v == "true" for v in acac_vals):
            _add_achado(
                f"[HTTP-CORS-PERMISSIVO-CRITICO] Porta {int(porta)}/tcp combina "
                "Access-Control-Allow-Origin: * com Allow-Credentials: true."
            )
        else:
            _add_achado(
                f"[HTTP-CORS-WILDCARD] Porta {int(porta)}/tcp expõe Access-Control-Allow-Origin: *."
            )

    metodos_brutos = " , ".join(list(hdr_map.get("allow", ())) + list(hdr_map.get("public", ())))
    if metodos_brutos:
        tokens_met = {m.strip().upper() for m in re.split(r"[,\s]+", metodos_brutos) if m.strip()}
        perigosos = sorted(
            tokens_met.intersection({"PUT", "DELETE", "TRACE", "CONNECT", "PROPFIND", "MOVE", "COPY"})
        )
        if perigosos:
            _add_achado(
                f"[HTTP-METODO-PERIGOSO] Porta {int(porta)}/tcp anuncia métodos perigosos em Allow: "
                f"{', '.join(perigosos)}."
            )

    for auth_val in hdr_map.get("www-authenticate", ()):
        if not eh_https and auth_val.strip().lower().startswith("basic"):
            _add_achado(
                f"[HTTP-BASIC-CLEARTEXT] Porta {int(porta)}/tcp usa autenticação HTTP Basic sem TLS."
            )

    if x_powered or (server_hdrs and re.search(r"\d+\.\d+", server_hdrs[-1])):
        _add_achado(
            f"[HTTP-INFO-EXPOSTA] Porta {int(porta)}/tcp expõe banner/tecnologia em cabeçalhos ({versao[:80]})."
        )

    return (
        EndpointExterno(
            proto="tcp",
            porta=int(porta),
            servico=servico,
            versao=versao,
            banner=banner,
            origem_ferramenta=origem_ferramenta,
            achados_seguranca=tuple(achados),
        ),
    )


def _resolver_endpoints_ip_explicito(host: str, porta: int) -> List[Tuple[int, int, int, Any]]:
    """Resolve `host:porta` priorizando IPv4 explícito (Linux Hardened) ou IPv6 se literal."""
    host_limpo = str(host or "").strip()
    if host_limpo.startswith("[") and host_limpo.endswith("]"):
        host_limpo = host_limpo[1:-1].strip()
    if not host_limpo:
        raise ValueError("Host vazio para resolução TCP.")

    af_alvo = socket.AF_INET
    try:
        ip_obj = ipaddress.ip_address(host_limpo.split("%", 1)[0])
        af_alvo = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    except ValueError:
        af_alvo = socket.AF_INET

    infos = socket.getaddrinfo(host_limpo, int(porta), af_alvo, socket.SOCK_STREAM)
    return [(af, stype, proto, sa) for af, stype, proto, _, sa in infos]


def _abrir_socket_tcp_ja_autorizado(host: str, porta: int, timeout_s: float = 3.0) -> socket.socket:
    """Primitiva interna de abertura TCP IPv4/IPv6 literal, invocável apenas após validação fail-closed no PDP."""
    ultimo_erro: Optional[OSError] = None
    for af, stype, proto, sa in _resolver_endpoints_ip_explicito(host, int(porta)):
        sock = socket.socket(af, stype, proto)
        try:
            sock.settimeout(float(timeout_s))
            sock.connect(sa)
            return sock
        except OSError as exc:
            ultimo_erro = exc
            sock.close()
    if ultimo_erro is not None:
        raise ultimo_erro
    raise OSError(f"Nenhum endereço resolvido para {host}:{porta}")


def _criar_conexao_tcp_explicita(
    host: str,
    porta: int,
    timeout_s: float = 3.0,
    *,
    policy_engine: Optional[PolicyEngine] = None,
    consumir_cota: bool = True,
    ferramenta: str = "tcp_sonda",
) -> socket.socket:
    """Abre socket TCP explícito IPv4 (ou IPv6 literal) após validação fail-closed no `PolicyEngine` (ADR-041)."""
    if policy_engine is None or not callable(getattr(policy_engine, "avaliar", None)):
        raise PermissionError(f"Conexão TCP vetada pelo PolicyEngine: {MOTIVO_POLICY_ENGINE_AUSENTE}")
    if isinstance(porta, bool):
        raise PermissionError(
            f"Conexão TCP vetada pelo PolicyEngine: {MOTIVO_ERRO_AVALIACAO_POLITICA}:ValueError"
        )
    try:
        porta_int = int(porta)
    except (TypeError, ValueError) as exc_p:
        raise PermissionError(
            f"Conexão TCP vetada pelo PolicyEngine: {MOTIVO_ERRO_AVALIACAO_POLITICA}:{type(exc_p).__name__}"
        ) from exc_p
    host_limpo = str(host or "").strip().strip("[]")
    permitido, motivo_pol, _ = avaliar_politica_fail_closed(
        policy_engine,
        alvo_recurso=host_limpo or str(host or ""),
        ferramenta=str(ferramenta or "tcp_sonda").strip() or "tcp_sonda",
        porta=porta_int,
        modo="rede",
        consumir_cota=bool(consumir_cota),
        auditar_negacao=True,
        acao_auditoria="CONEXAO_TCP_BLOQUEADA",
        origem="analisador_servidor._criar_conexao_tcp_explicita",
    )
    if not permitido:
        raise PermissionError(f"Conexão TCP vetada pelo PolicyEngine: {motivo_pol}")
    return _abrir_socket_tcp_ja_autorizado(host, porta_int, timeout_s=timeout_s)


def _ler_cabecalhos_http_socket(conn: socket.socket, max_bytes: int = 16384) -> str:
    """Lê até o terminador de cabeçalhos HTTP sem bufferizar corpo nem vazar socket."""
    buf = bytearray()
    while len(buf) < max_bytes:
        try:
            chunk = conn.recv(min(4096, max_bytes - len(buf)))
        except socket.timeout:
            break
        if not chunk:
            break
        buf.extend(chunk)
        if b"\r\n\r\n" in buf or b"\n\n" in buf:
            break
    if not buf:
        return ""
    raw_txt = bytes(buf).decode("latin-1", errors="replace")
    for sep in ("\r\n\r\n", "\n\n"):
        if sep in raw_txt:
            return raw_txt.split(sep, 1)[0]
    return raw_txt


def _formatar_subject_cert(cert_dict: Mapping[str, Any]) -> str:
    for rdn in cert_dict.get("subject", ()):
        for k, v in rdn:
            if str(k).lower() == "commonname":
                return str(v)
    return ""


def _ler_der_tlv(data: bytes, offset: int = 0) -> Tuple[int, bytes, int]:
    """Lê um elemento ASN.1 DER `(tag, valor, proximo_offset)` com checagem estrita de limites."""
    if offset >= len(data):
        raise ValueError("Offset além do buffer DER.")
    tag = data[offset]
    pos = offset + 1
    if pos >= len(data):
        raise ValueError("Comprimento DER truncado.")
    len_byte = data[pos]
    pos += 1
    if len_byte < 0x80:
        tam = len_byte
    else:
        num_oct = len_byte & 0x7F
        if num_oct == 0 or num_oct > 4 or pos + num_oct > len(data):
            raise ValueError("Cabeçalho de comprimento DER inválido.")
        tam = int.from_bytes(data[pos : pos + num_oct], "big")
        pos += num_oct
    fim = pos + tam
    if fim > len(data):
        raise ValueError("Valor DER truncado além do buffer.")
    return tag, data[pos:fim], fim


def _ler_der_elementos(data: bytes) -> List[Tuple[int, bytes]]:
    itens: List[Tuple[int, bytes]] = []
    pos = 0
    while pos < len(data):
        tag, val, pos = _ler_der_tlv(data, pos)
        itens.append((tag, val))
    return itens


def _extrair_cn_x509_name(name_der: bytes) -> str:
    oid_cn = b"\x55\x04\x03"
    for rdn_tag, rdn_body in _ler_der_elementos(name_der):
        if rdn_tag != 0x31:
            continue
        for atv_tag, atv_body in _ler_der_elementos(rdn_body):
            if atv_tag != 0x30:
                continue
            pares = _ler_der_elementos(atv_body)
            if len(pares) >= 2 and pares[0][0] == 0x06 and pares[0][1] == oid_cn:
                return pares[1][1].decode("utf-8", errors="replace").strip()
    return ""


def _decodificar_tempo_asn1(tag: int, raw: bytes) -> Optional[datetime]:
    txt = raw.decode("ascii", errors="ignore").strip()
    if tag == 0x17 and len(txt) >= 13 and txt.endswith("Z"):
        yy = int(txt[0:2])
        ano = 1900 + yy if yy >= 50 else 2000 + yy
        return datetime(
            ano,
            int(txt[2:4]),
            int(txt[4:6]),
            int(txt[6:8]),
            int(txt[8:10]),
            int(txt[10:12]),
            tzinfo=timezone.utc,
        )
    if tag == 0x18 and len(txt) >= 15 and txt.endswith("Z"):
        return datetime(
            int(txt[0:4]),
            int(txt[4:6]),
            int(txt[6:8]),
            int(txt[8:10]),
            int(txt[10:12]),
            int(txt[12:14]),
            tzinfo=timezone.utc,
        )
    return None


def _decodificar_cert_x509_der(der: bytes) -> Dict[str, Any]:
    """
    Parser stdlib puro de campos X.509 v1/v3 (`TBSCertificate`) em DER:
    extrai `cn`, `issuer_cn`, `autoassinado`, `sans` e `not_after_dt` mesmo quando
    `CERT_REQUIRED` recusa a cadeia (`CERT_NONE`).
    """
    out: Dict[str, Any] = {
        "cn": "",
        "issuer_cn": "",
        "autoassinado": False,
        "sans": [],
        "not_after_dt": None,
    }
    if not der:
        return out
    try:
        tag_cert, body_cert, _ = _ler_der_tlv(der, 0)
        if tag_cert != 0x30:
            return out
        tag_tbs, body_tbs, _ = _ler_der_tlv(body_cert, 0)
        if tag_tbs != 0x30:
            return out
        campos = _ler_der_elementos(body_tbs)
        idx = 0
        if idx < len(campos) and campos[idx][0] == 0xA0:
            idx += 1
        # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
        if idx + 5 >= len(campos):
            return out
        issuer_raw = campos[idx + 2][1]
        validity_raw = campos[idx + 3][1]
        subject_raw = campos[idx + 4][1]

        out["issuer_cn"] = _extrair_cn_x509_name(issuer_raw)
        out["cn"] = _extrair_cn_x509_name(subject_raw)
        out["autoassinado"] = issuer_raw == subject_raw

        val_campos = _ler_der_elementos(validity_raw)
        if len(val_campos) >= 2:
            out["not_after_dt"] = _decodificar_tempo_asn1(val_campos[1][0], val_campos[1][1])

        oid_san = b"\x55\x1d\x11"
        for ext_tag, ext_wrap in campos[idx + 6 :]:
            if ext_tag != 0xA3:
                continue
            tag_seq, seq_body, _ = _ler_der_tlv(ext_wrap, 0)
            if tag_seq != 0x30:
                continue
            for item_tag, item_body in _ler_der_elementos(seq_body):
                if item_tag != 0x30:
                    continue
                ext_parts = _ler_der_elementos(item_body)
                if not ext_parts or ext_parts[0][0] != 0x06 or ext_parts[0][1] != oid_san:
                    continue
                for p_t, p_v in ext_parts[1:]:
                    if p_t == 0x04:
                        tag_gn, gn_body, _ = _ler_der_tlv(p_v, 0)
                        if tag_gn == 0x30:
                            for gn_t, gn_v in _ler_der_elementos(gn_body):
                                if gn_t == 0x82:
                                    out["sans"].append(("DNS", gn_v.decode("ascii", errors="ignore").strip()))
                                elif gn_t == 0x87 and len(gn_v) in (4, 16):
                                    out["sans"].append(("IP", str(ipaddress.ip_address(gn_v))))
    except (ValueError, OSError, IndexError) as exc_der:
        logger.debug("[TLS-DER] Falha ao decodificar X.509 DER: %s", exc_der)
    return out


def _hostname_casa_certificado(host_alvo: str, padrao: str) -> bool:
    h = str(host_alvo or "").strip().lower().rstrip(".")
    p = str(padrao or "").strip().lower().rstrip(".")
    if not h or not p:
        return False
    if h == p:
        return True
    if p.startswith("*.") and "." in h:
        suf = p[1:]  # '.exemplo.com'
        primeiro_rotulo, resto = h.split(".", 1)
        if primeiro_rotulo and f".{resto}" == suf:
            return True
    return False


def _verificar_hostname_cert(
    host_alvo: str,
    cn: str,
    sans: Sequence[Tuple[str, str]],
) -> bool:
    alvo = str(host_alvo or "").strip().strip("[]").split("%", 1)[0]
    if not alvo:
        return True
    eh_ip = False
    try:
        ip_obj = ipaddress.ip_address(alvo)
        alvo_norm = str(ip_obj)
        eh_ip = True
    except ValueError:
        alvo_norm = alvo.lower()

    if eh_ip:
        ips_san = [v for t, v in sans if t.upper() in ("IP", "IP ADDRESS")]
        if ips_san:
            return any(v.strip() == alvo_norm for v in ips_san)
        return (not sans) and (cn.strip() == alvo_norm)

    dns_san = [v for t, v in sans if t.upper() == "DNS"]
    if dns_san:
        return any(_hostname_casa_certificado(alvo_norm, d) for d in dns_san)
    if cn:
        return _hostname_casa_certificado(alvo_norm, cn)
    return False


def inspecionar_tls_alvo(
    host: str,
    porta: int = 443,
    timeout_s: float = 3.0,
    hostname_sni: Optional[str] = None,
    *,
    policy_engine: Optional[PolicyEngine] = None,
    consumir_cota: bool = True,
    ferramenta: str = "tls_sonda",
) -> Optional[EndpointExterno]:
    """
    Inspeciona handshake TLS, versão negociada, cifra/PFS e validade/hostname/confiança X.509
    usando apenas stdlib `ssl` + socket IPv4 explícito (*Attacking Network Protocols* / WAHH),
    com validação estritamente fail-closed no `PolicyEngine` antes de abrir qualquer socket (ADR-041).
    """
    if policy_engine is None or not callable(getattr(policy_engine, "avaliar", None)):
        raise PermissionError(f"Inspeção TLS vetada pelo PolicyEngine: {MOTIVO_POLICY_ENGINE_AUSENTE}")
    if isinstance(porta, bool):
        raise PermissionError(
            f"Inspeção TLS vetada pelo PolicyEngine: {MOTIVO_ERRO_AVALIACAO_POLITICA}:ValueError"
        )
    try:
        porta_int = int(porta)
    except (TypeError, ValueError) as exc_p:
        raise PermissionError(
            f"Inspeção TLS vetada pelo PolicyEngine: {MOTIVO_ERRO_AVALIACAO_POLITICA}:{type(exc_p).__name__}"
        ) from exc_p

    host_limpo = str(host or "").strip().strip("[]")
    if not host_limpo or not (1 <= porta_int <= 65535):
        return None

    permitido, motivo_pol, _ = avaliar_politica_fail_closed(
        policy_engine,
        alvo_recurso=host_limpo,
        ferramenta=str(ferramenta or "tls_sonda").strip() or "tls_sonda",
        porta=porta_int,
        modo="rede",
        consumir_cota=bool(consumir_cota),
        auditar_negacao=True,
        acao_auditoria="INSPECAO_TLS_BLOQUEADA",
        origem="analisador_servidor.inspecionar_tls_alvo",
    )
    if not permitido:
        raise PermissionError(f"Inspeção TLS vetada pelo PolicyEngine: {motivo_pol}")

    sni = (hostname_sni or host_limpo).strip() or None

    achados: List[str] = []
    detalhes: List[str] = []
    versao_tls = ""
    cifra_nome = ""
    cert_dict: Dict[str, Any] = {}
    cert_der_info: Dict[str, Any] = {}
    verificado = False
    motivo_cert = ""
    verify_code: Optional[int] = None

    ctx_verif = ssl.create_default_context()
    ctx_verif.check_hostname = True
    ctx_verif.verify_mode = ssl.CERT_REQUIRED

    try:
        with _abrir_socket_tcp_ja_autorizado(host_limpo, porta_int, timeout_s=timeout_s) as raw_sock:
            with ctx_verif.wrap_socket(raw_sock, server_hostname=sni) as ssock:
                verificado = True
                versao_tls = str(ssock.version() or "")
                c_info = ssock.cipher()
                cifra_nome = str(c_info[0]) if c_info else ""
                cert_dict = dict(ssock.getpeercert() or {})
                detalhes.append("cadeia=CONFIAVEL")
    except ssl.SSLCertVerificationError as exc_cert:
        motivo_cert = str(getattr(exc_cert, "verify_message", "") or exc_cert).strip()
        verify_code = getattr(exc_cert, "verify_code", None)
        detalhes.append(f"cadeia=NAO_CONFIAVEL ({motivo_cert[:120]})")
        ctx_noverif = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_noverif.check_hostname = False
        ctx_noverif.verify_mode = ssl.CERT_NONE
        try:
            with _abrir_socket_tcp_ja_autorizado(host_limpo, porta_int, timeout_s=timeout_s) as raw_sock2:
                with ctx_noverif.wrap_socket(raw_sock2, server_hostname=sni) as ssock2:
                    versao_tls = str(ssock2.version() or "")
                    c_info2 = ssock2.cipher()
                    cifra_nome = str(c_info2[0]) if c_info2 else ""
                    der = ssock2.getpeercert(binary_form=True)
                    if der:
                        import hashlib

                        fp = hashlib.sha256(der).hexdigest()[:24]
                        detalhes.append(f"cert_sha256_prefix={fp}")
                        cert_der_info = _decodificar_cert_x509_der(der)
        except (OSError, ssl.SSLError, TimeoutError) as exc2:
            logger.debug("[TLS-SONDA] Falha secundária ao ler detalhes TLS em %s:%s: %s", host_limpo, porta, exc2)
    except ssl.SSLError as exc_ssl:
        logger.debug("[TLS-SONDA] Handshake padrão falhou em %s:%s (%s); tentando fallback legado.", host_limpo, porta, exc_ssl)
        ctx_leg = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_leg.check_hostname = False
        ctx_leg.verify_mode = ssl.CERT_NONE
        try:
            ctx_leg.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError as exc_cp:
            logger.debug("[TLS-SONDA] Sem suporte a SECLEVEL=0 diagnóstico: %s", exc_cp)
        if hasattr(ssl, "TLSVersion"):
            try:
                ctx_leg.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            except (ValueError, ssl.SSLError) as exc_mv:
                logger.debug("[TLS-SONDA] Sem suporte a minimum_version reduzido: %s", exc_mv)
        try:
            with _abrir_socket_tcp_ja_autorizado(host_limpo, porta_int, timeout_s=timeout_s) as raw_sock3:
                with ctx_leg.wrap_socket(raw_sock3, server_hostname=sni) as ssock3:
                    versao_tls = str(ssock3.version() or "")
                    c_info3 = ssock3.cipher()
                    cifra_nome = str(c_info3[0]) if c_info3 else ""
                    motivo_cert = "handshake em modo diagnóstico sem validação padrão"
                    detalhes.append("cadeia=NAO_VERIFICADA")
                    der3 = ssock3.getpeercert(binary_form=True)
                    if der3:
                        import hashlib

                        fp3 = hashlib.sha256(der3).hexdigest()[:24]
                        detalhes.append(f"cert_sha256_prefix={fp3}")
                        cert_der_info = _decodificar_cert_x509_der(der3)
        except (OSError, ssl.SSLError, TimeoutError) as exc3:
            logger.debug("[TLS-SONDA] Sem handshake TLS em %s:%s: %s", host_limpo, porta, exc3)
            return None
    except (OSError, TimeoutError) as exc_tls:
        logger.debug("[TLS-SONDA] Sem handshake TLS em %s:%s: %s", host_limpo, porta, exc_tls)
        return None

    if versao_tls:
        detalhes.append(f"protocolo={versao_tls}")
        if versao_tls.upper() in ("TLSV1", "TLSV1.0", "TLSV1.1", "SSLV2", "SSLV3"):
            achados.append(
                f"[TLS-PROTOCOLO-OBSOLETO] Porta {int(porta)}/tcp negociou protocolo obsoleto ({versao_tls})."
            )
    if cifra_nome:
        detalhes.append(f"cifra={cifra_nome}")
        c_up = cifra_nome.upper()
        if any(fraca in c_up for fraca in ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "ANON", "ADH", "AECDH")):
            achados.append(
                f"[TLS-CIFRA-FRACA] Porta {int(porta)}/tcp negociou cifra fraca ({cifra_nome})."
            )
        tem_pfs = (
            versao_tls == "TLSv1.3"
            or "ECDHE" in c_up
            or "DHE" in c_up
            or "EDH" in c_up
            or c_up.startswith(("TLS_AES_", "TLS_CHACHA20_"))
        )
        if versao_tls and not tem_pfs:
            achados.append(
                f"[TLS-SEM-PFS] Porta {int(porta)}/tcp negociou troca sem Perfect Forward Secrecy ({versao_tls} {cifra_nome})."
            )

    cn = ""
    sans_list: List[Tuple[str, str]] = []
    not_after_dt: Optional[datetime] = None
    not_after_str = ""

    if verificado and cert_dict:
        cn = _formatar_subject_cert(cert_dict)
        sans_list = [(str(t), str(v)) for t, v in cert_dict.get("subjectAltName", ())]
        not_after_str = str(cert_dict.get("notAfter", "")).strip()
        if not_after_str:
            try:
                exp_ts = ssl.cert_time_to_seconds(not_after_str)
                not_after_dt = datetime.fromtimestamp(exp_ts, tz=timezone.utc)
            except (ValueError, OSError) as exc_dt:
                logger.debug("[TLS-SONDA] Falha ao parsear notAfter %r: %s", not_after_str, exc_dt)
    elif cert_der_info:
        cn = str(cert_der_info.get("cn", "") or "")
        sans_list = list(cert_der_info.get("sans", ()))
        dt_der = cert_der_info.get("not_after_dt")
        if isinstance(dt_der, datetime):
            not_after_dt = dt_der
            not_after_str = dt_der.strftime("%Y-%m-%d %H:%M:%SZ")

    if cn:
        detalhes.append(f"cn={cn}")
    if sans_list:
        detalhes.append(f"san={','.join(f'{t}:{v}' for t, v in sans_list[:6])}")

    cert_expirado = False
    if not_after_dt is not None:
        dias_rest = int((not_after_dt.timestamp() - datetime.now(timezone.utc).timestamp()) // 86400)
        detalhes.append(f"expira_em_dias={dias_rest} ({not_after_str})")
        if dias_rest < 0:
            cert_expirado = True
            achados.append(
                f"[TLS-CERT-EXPIRADO] Certificado na porta {int(porta)}/tcp expirou há {-dias_rest} dia(s)."
            )
        elif dias_rest <= 30:
            achados.append(
                f"[TLS-CERT-EXPIRANDO] Certificado na porta {int(porta)}/tcp expira em {dias_rest} dia(s)."
            )
    elif verify_code == 10 or "expired" in motivo_cert.lower():
        cert_expirado = True
        achados.append(
            f"[TLS-CERT-EXPIRADO] Certificado na porta {int(porta)}/tcp expirado ({motivo_cert[:80]})."
        )

    host_divergente = False
    if not verificado:
        if verify_code == 62 or "hostname mismatch" in motivo_cert.lower():
            host_divergente = True
        elif (cn or sans_list) and sni and not _verificar_hostname_cert(sni, cn, sans_list):
            host_divergente = True
    if host_divergente:
        achados.append(
            f"[TLS-HOSTNAME-DIVERGENTE] Certificado na porta {int(porta)}/tcp (CN={cn or '?'}) "
            f"não corresponde ao alvo '{sni}'."
        )

    if not verificado and (
        bool(cert_der_info.get("autoassinado"))
        or (verify_code not in (10, 62) and not (cert_expirado and "self-signed" not in motivo_cert.lower()))
        or any(tok in motivo_cert.lower() for tok in ("self-signed", "self signed", "local issuer", "untrusted"))
    ):
        achados.append(
            f"[TLS-CADEIA-NAO-CONFIAVEL] Porta {int(porta)}/tcp com certificado não confiável/autoassinado: "
            f"{motivo_cert[:120] or 'cadeia sem raiz confiável'}."
        )

    versao_res = f"{versao_tls} {cifra_nome}".strip()
    banner_res = "; ".join(detalhes[:4])
    return EndpointExterno(
        proto="tcp",
        porta=int(porta),
        servico="https" if int(porta) in (443, 8443) else "tls",
        versao=versao_res,
        banner=banner_res,
        origem_ferramenta="tls_sonda",
        achados_seguranca=tuple(achados),
        detalhes_tls=tuple(detalhes),
    )


def _executar_requisicao_http_direta_autorizada(
    host: str,
    porta: int,
    metodo: str,
    timeout_s: float,
    usar_tls: bool,
    hostname_sni: Optional[str] = None,
) -> str:
    """Primitiva interna de requisição HTTP passiva direta, invocável apenas após validação fail-closed no PDP."""
    host_hdr = (hostname_sni or host).strip()
    if ":" in host_hdr and not host_hdr.startswith("["):
        host_hdr = f"[{host_hdr}]"
    porta_padrao = 443 if usar_tls else 80
    host_linha = host_hdr if int(porta) == porta_padrao else f"{host_hdr}:{int(porta)}"
    req_bytes = (
        f"{metodo} / HTTP/1.1\r\n"
        f"Host: {host_linha}\r\n"
        f"User-Agent: Hivemind-Sonda/1.0\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")

    if not usar_tls:
        with _abrir_socket_tcp_ja_autorizado(host, int(porta), timeout_s=timeout_s) as conn:
            conn.sendall(req_bytes)
            return _ler_cabecalhos_http_socket(conn)

    sni = (hostname_sni or host).strip().strip("[]") or None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with _abrir_socket_tcp_ja_autorizado(host, int(porta), timeout_s=timeout_s) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=sni) as sconn:
            sconn.sendall(req_bytes)
            return _ler_cabecalhos_http_socket(sconn)


def _executar_requisicao_http_direta(
    host: str,
    porta: int,
    metodo: str,
    timeout_s: float,
    usar_tls: bool,
    hostname_sni: Optional[str] = None,
    *,
    policy_engine: Optional[PolicyEngine] = None,
    consumir_cota: bool = True,
    ferramenta: str = "http_sonda",
) -> str:
    """Executa requisição HTTP direta após validação estritamente fail-closed no `PolicyEngine` (ADR-041)."""
    if policy_engine is None or not callable(getattr(policy_engine, "avaliar", None)):
        raise PermissionError(f"Requisição HTTP vetada pelo PolicyEngine: {MOTIVO_POLICY_ENGINE_AUSENTE}")
    if isinstance(porta, bool):
        raise PermissionError(
            f"Requisição HTTP vetada pelo PolicyEngine: {MOTIVO_ERRO_AVALIACAO_POLITICA}:ValueError"
        )
    try:
        porta_int = int(porta)
    except (TypeError, ValueError) as exc_p:
        raise PermissionError(
            f"Requisição HTTP vetada pelo PolicyEngine: {MOTIVO_ERRO_AVALIACAO_POLITICA}:{type(exc_p).__name__}"
        ) from exc_p
    host_limpo = str(host or "").strip().strip("[]")
    permitido, motivo_pol, _ = avaliar_politica_fail_closed(
        policy_engine,
        alvo_recurso=host_limpo or str(host or ""),
        ferramenta=str(ferramenta or "http_sonda").strip() or "http_sonda",
        porta=porta_int,
        modo="rede",
        consumir_cota=bool(consumir_cota),
        auditar_negacao=True,
        acao_auditoria="INSPECAO_HTTP_BLOQUEADA",
        origem="analisador_servidor._executar_requisicao_http_direta",
    )
    if not permitido:
        raise PermissionError(f"Requisição HTTP vetada pelo PolicyEngine: {motivo_pol}")
    return _executar_requisicao_http_direta_autorizada(
        host=host,
        porta=porta_int,
        metodo=metodo,
        timeout_s=timeout_s,
        usar_tls=usar_tls,
        hostname_sni=hostname_sni,
    )


def inspecionar_http_cabecalhos_alvo(
    host: str,
    porta: int = 80,
    timeout_s: float = 3.0,
    usar_tls: bool = False,
    hostname_sni: Optional[str] = None,
    *,
    policy_engine: Optional[PolicyEngine] = None,
    consumir_cota: bool = True,
    ferramenta: str = "http_sonda",
) -> Optional[EndpointExterno]:
    """
    Executa sonda HTTP passiva direta (`HEAD /` e `OPTIONS /` quando suportado) sobre socket
    IPv4 explícito para coletar cabeçalhos de segurança, cookies, CORS e métodos (WAHH 2e),
    com validação estritamente fail-closed no `PolicyEngine` antes de abrir qualquer socket (ADR-041).
    """
    if policy_engine is None or not callable(getattr(policy_engine, "avaliar", None)):
        raise PermissionError(f"Inspeção HTTP vetada pelo PolicyEngine: {MOTIVO_POLICY_ENGINE_AUSENTE}")
    if isinstance(porta, bool):
        raise PermissionError(
            f"Inspeção HTTP vetada pelo PolicyEngine: {MOTIVO_ERRO_AVALIACAO_POLITICA}:ValueError"
        )
    try:
        porta_int = int(porta)
    except (TypeError, ValueError) as exc_p:
        raise PermissionError(
            f"Inspeção HTTP vetada pelo PolicyEngine: {MOTIVO_ERRO_AVALIACAO_POLITICA}:{type(exc_p).__name__}"
        ) from exc_p

    host_limpo = str(host or "").strip().strip("[]")
    if not host_limpo or not (1 <= porta_int <= 65535):
        return None

    permitido, motivo_pol, _ = avaliar_politica_fail_closed(
        policy_engine,
        alvo_recurso=host_limpo,
        ferramenta=str(ferramenta or "http_sonda").strip() or "http_sonda",
        porta=porta_int,
        modo="rede",
        consumir_cota=bool(consumir_cota),
        auditar_negacao=True,
        acao_auditoria="INSPECAO_HTTP_BLOQUEADA",
        origem="analisador_servidor.inspecionar_http_cabecalhos_alvo",
    )
    if not permitido:
        raise PermissionError(f"Inspeção HTTP vetada pelo PolicyEngine: {motivo_pol}")

    try:
        raw_head = _executar_requisicao_http_direta_autorizada(
            host_limpo,
            porta_int,
            "HEAD",
            timeout_s=timeout_s,
            usar_tls=usar_tls,
            hostname_sni=hostname_sni,
        )
    except (OSError, ssl.SSLError, TimeoutError) as exc_h:
        logger.debug("[HTTP-SONDA] Falha HEAD %s:%s (tls=%s): %s", host_limpo, porta_int, usar_tls, exc_h)
        return None

    if not re.search(r"(?im)^HTTP/[0-9.]+\s+\d{3}", raw_head):
        return None

    combinado = raw_head
    if not re.search(r"(?im)^allow:", raw_head):
        try:
            raw_opt = _executar_requisicao_http_direta_autorizada(
                host_limpo,
                porta_int,
                "OPTIONS",
                timeout_s=min(float(timeout_s), 2.0),
                usar_tls=usar_tls,
                hostname_sni=hostname_sni,
            )
            allows_opt = [m.strip() for m in re.findall(r"(?im)^((?:allow|public):\s*[^\r\n]+)", raw_opt)]
            if allows_opt:
                combinado = raw_head.rstrip() + "\r\n" + "\r\n".join(allows_opt) + "\r\n"
        except (OSError, ssl.SSLError, TimeoutError) as exc_opt:
            logger.debug("[HTTP-SONDA] OPTIONS indisponível em %s:%s: %s", host_limpo, porta_int, exc_opt)

    parsed = parsear_saida_http_cabecalhos(
        combinado,
        porta=porta_int,
        tls_ativo=usar_tls,
        origem_ferramenta="http_sonda",
    )
    return parsed[0] if parsed else None


def diagnosticar_erro_ssh_amigavel(
    erro_bruto: str,
    alvo: str = "",
) -> Optional[str]:
    """
    Gera diagnóstico orientativo `[DICA-SSH]` preservando integralmente o erro OpenSSH original.
    """
    txt = str(erro_bruto or "").strip()
    if not txt:
        return None
    low = txt.lower()
    alvo_ref = str(alvo or "alvo").strip() or "alvo"
    if any(k in low for k in ("permission denied", "publickey", "too many authentication", "authentication")):
        return (
            f"[DICA-SSH] Autenticação rejeitada para '{alvo_ref}'. Confira usuário, permissões 0600 da chave "
            f"ou tente: --ssh usuario@{alvo_ref} --chave ~/.ssh/id_ed25519 ou --senha-arquivo <caminho>"
        )
    if "host key verification" in low or "remote host identification has changed" in low:
        return (
            f"[DICA-SSH] Falha na verificação de host key de '{alvo_ref}'. Confirme a fingerprint do servidor "
            "antes de atualizar ~/.ssh/known_hosts."
        )
    if any(k in low for k in ("timed out", "connection refused", "no route to host", "could not resolve")):
        return (
            f"[DICA-SSH] Conexão SSH inacessível para '{alvo_ref}'. Verifique rede, firewall e porta "
            f"(--ssh usuario@{alvo_ref}:PORTA)."
        )
    return None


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


_LIMITES_VERSAO_CRITICA_PKG: Dict[str, Tuple[Tuple[int, ...], str]] = {
    "sudo": ((1, 9, 14), "sudo < 1.9.14"),
    "openssh": ((9, 8), "OpenSSH < 9.8"),
    "nginx": ((1, 24), "nginx < 1.24"),
    "apache": ((2, 4, 58), "Apache HTTPD < 2.4.58"),
    "python": ((3, 10), "Python < 3.10"),
    "polkit": ((0, 120), "Polkit < 0.120"),
    "docker": ((24, 0), "Docker < 24.0"),
    "mariadb": ((10, 11), "MariaDB < 10.11"),
    "mysql": ((8, 0, 35), "MySQL < 8.0.35"),
    "postgresql": ((14, 0), "PostgreSQL < 14.0"),
}

_MAPA_ALIAS_PACOTE_CORE: Dict[str, str] = {
    "sudo": "sudo",
    "openssh": "openssh",
    "openssh-server": "openssh",
    "openssh-client": "openssh",
    "nginx": "nginx",
    "nginx-core": "nginx",
    "nginx-full": "nginx",
    "apache": "apache",
    "apache2": "apache",
    "httpd": "apache",
    "python": "python",
    "python3": "python",
    "polkit": "polkit",
    "polkitd": "polkit",
    "policykit-1": "polkit",
    "docker": "docker",
    "docker.io": "docker",
    "docker-ce": "docker",
    "mariadb": "mariadb",
    "mariadb-server": "mariadb",
    "mysql": "mysql",
    "mysql-server": "mysql",
    "postgresql": "postgresql",
    "postgresql-server": "postgresql",
}


def _extrair_versao_numerica(ver_raw: str) -> Tuple[int, ...]:
    s = str(ver_raw or "").strip()
    if ":" in s:
        s = s.split(":", 1)[1]
    base = s.split("-", 1)[0].split("+", 1)[0].split("~", 1)[0]
    nums = [int(n) for n in re.findall(r"\d+", base)[:4]]
    return tuple(nums)


def _versao_pacote_abaixo_de(ver_raw: str, limite: Tuple[int, ...]) -> bool:
    atual = _extrair_versao_numerica(ver_raw)
    if not atual:
        return False
    tam = max(len(atual), len(limite))
    a_pad = atual + (0,) * (tam - len(atual))
    l_pad = limite + (0,) * (tam - len(limite))
    return a_pad < l_pad


def _tem_linhas_pacotes_validos(stdout_txt: str) -> bool:
    for ln in str(stdout_txt or "").splitlines():
        s = ln.strip().lower()
        if not s:
            continue
        if s.startswith(("error:", "erro:", "dpkg-query:", "no packages", "package ")):
            continue
        return True
    return False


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
        """Monta `argv` estático OpenSSH (BatchMode ou SSH_ASKPASS) a partir de `_SONDAS_INTERNAS_ALLOWLIST`."""
        if probe_id not in _SONDAS_INTERNAS_ALLOWLIST:
            raise ValueError(f"Sonda interna '{probe_id}' fora da allowlist _SONDAS_INTERNAS_ALLOWLIST.")

        cfg_v = validar_spec_conexao_ssh(cfg)
        spec = _SONDAS_INTERNAS_ALLOWLIST[probe_id]
        cmd_remoto = " ".join(spec.argv)
        usa_askpass = bool(
            (cfg_v.senha_ssh is not None or cfg_v.senha_arquivo is not None)
            and not cfg_v.chave_privada
        )

        argv: List[str] = [
            str(ssh_bin or "ssh").strip(),
            "-n",
            "-T",
            "-o",
            "LogLevel=INFO",
        ]
        if usa_askpass:
            argv.extend([
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PreferredAuthentications=password,keyboard-interactive",
                "-o",
                "NumberOfPasswordPrompts=1",
            ])
        else:
            argv.extend([
                "-o",
                "BatchMode=yes",
                "-o",
                "NumberOfPasswordPrompts=0",
            ])
        argv.extend([
            "-o",
            f"ConnectTimeout={cfg_v.connect_timeout_s}",
            "-o",
            f"StrictHostKeyChecking={cfg_v.hostkey_policy}",
        ])
        if cfg_v.known_hosts_file:
            argv.extend(["-o", f"UserKnownHostsFile={cfg_v.known_hosts_file}"])
        if cfg_v.chave_privada:
            argv.extend(["-o", "IdentitiesOnly=yes", "-i", cfg_v.chave_privada])
        if cfg_v.ssh_legado:
            argv.extend([
                "-o",
                "HostKeyAlgorithms=+ssh-rsa",
                "-o",
                "PubkeyAcceptedAlgorithms=+ssh-rsa",
            ])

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

    def _montar_argv_ssh_para_comando_remoto(
        self,
        cfg: ConfigConexaoSSH,
        cmd_remoto: str,
        control_path: Optional[str] = None,
        ssh_bin: str = "ssh",
    ) -> Tuple[str, ...]:
        cfg_v = validar_spec_conexao_ssh(cfg)
        usa_askpass = bool(
            (cfg_v.senha_ssh is not None or cfg_v.senha_arquivo is not None)
            and not cfg_v.chave_privada
        )
        argv: List[str] = [
            str(ssh_bin or "ssh").strip(),
            "-n",
            "-T",
            "-o",
            "LogLevel=INFO",
        ]
        if usa_askpass:
            argv.extend([
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PreferredAuthentications=password,keyboard-interactive",
                "-o",
                "NumberOfPasswordPrompts=1",
            ])
        else:
            argv.extend([
                "-o",
                "BatchMode=yes",
                "-o",
                "NumberOfPasswordPrompts=0",
            ])
        argv.extend([
            "-o",
            f"ConnectTimeout={cfg_v.connect_timeout_s}",
            "-o",
            f"StrictHostKeyChecking={cfg_v.hostkey_policy}",
        ])
        if cfg_v.known_hosts_file:
            argv.extend(["-o", f"UserKnownHostsFile={cfg_v.known_hosts_file}"])
        if cfg_v.chave_privada:
            argv.extend(["-o", "IdentitiesOnly=yes", "-i", cfg_v.chave_privada])
        if cfg_v.ssh_legado:
            argv.extend([
                "-o",
                "HostKeyAlgorithms=+ssh-rsa",
                "-o",
                "PubkeyAcceptedAlgorithms=+ssh-rsa",
            ])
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
        return validar_argv_ssh_seguro(argv, exigir_sonda_allowlist=False)

    def montar_argv_ssh_comando_validado(
        self,
        cfg: ConfigConexaoSSH,
        argv_remoto: Sequence[str],
        control_path: Optional[str] = None,
        ssh_bin: str = "ssh",
    ) -> Tuple[str, ...]:
        """
        Monta `argv` OpenSSH endurecido exclusivamente para um `argv_remoto` validado pelo
        Motor Declarativo de Host (`validar_argv_sonda_host`), sem metacaracteres nem espaços
        internos em tokens e protegido por `validar_argv_ssh_seguro`.
        """
        try:
            from Core.motor_host_declarativo import validar_argv_sonda_host
        except ImportError:
            from motor_host_declarativo import validar_argv_sonda_host  # type: ignore

        argv_ok, erros_argv = validar_argv_sonda_host(argv_remoto)
        if argv_ok is None:
            raise ValueError(f"Comando remoto rejeitado pelo validador de host: {'; '.join(erros_argv)}")
        for tok in argv_ok:
            if any(ch.isspace() for ch in tok) or _conter_metacaractere_proibido(tok) is not None:
                raise ValueError(f"Token remoto inseguro para transporte SSH: {tok!r}")

        return self._montar_argv_ssh_para_comando_remoto(
            cfg,
            " ".join(argv_ok),
            control_path=control_path,
            ssh_bin=ssh_bin,
        )

    def montar_argv_ssh_fallback_sbin_validado(
        self,
        cfg: ConfigConexaoSSH,
        argv_canonico: Sequence[str],
        control_path: Optional[str] = None,
        ssh_bin: str = "ssh",
        indice_fallback: int = 0,
    ) -> Tuple[str, ...]:
        """
        Monta `argv` OpenSSH endurecido exclusivamente para o retry interno controlado em
        `/usr/sbin/<bin>` (índice 0) e `/sbin/<bin>` (índice 1) de utilitários na allowlist
        `_BINARIOS_FALLBACK_SBIN_SSH` (ex.: `getcap`), revalidando `argv_canonico` por
        `validar_argv_sonda_host` e `validar_argv_ssh_seguro`.
        """
        try:
            from Core.motor_host_declarativo import resolver_caminhos_fallback_sbin_ssh
        except ImportError:
            from motor_host_declarativo import resolver_caminhos_fallback_sbin_ssh  # type: ignore

        cands_fb = resolver_caminhos_fallback_sbin_ssh(argv_canonico)
        if (
            not cands_fb
            or isinstance(indice_fallback, bool)
            or not isinstance(indice_fallback, int)
            or not (0 <= indice_fallback < len(cands_fb))
        ):
            raise ValueError(
                f"Fallback /usr/sbin|/sbin SSH rejeitado (fora da allowlist controlada): {argv_canonico!r}"
            )
        argv_fb = cands_fb[indice_fallback]
        for tok in argv_fb:
            if any(ch.isspace() for ch in tok) or _conter_metacaractere_proibido(tok) is not None:
                raise ValueError(f"Token remoto inseguro no fallback sbin SSH: {tok!r}")

        return self._montar_argv_ssh_para_comando_remoto(
            cfg,
            " ".join(argv_fb),
            control_path=control_path,
            ssh_bin=ssh_bin,
        )

    def montar_argv_ssh_fallback_sudo_legado_validado(
        self,
        cfg: ConfigConexaoSSH,
        argv_canonico: Sequence[str],
        control_path: Optional[str] = None,
        ssh_bin: str = "ssh",
    ) -> Tuple[str, ...]:
        """
        Monta `argv` OpenSSH endurecido (`ssh -n -T ... "sudo -l"`) exclusivamente para o
        fallback não-interativo de Sudo legado (1.7.x) quando `sudo -n -l` falha por flag
        não suportada. Como `ssh` usa `-n` (stdin `/dev/null` -> EOF) e `-T` (sem PTY),
        o processo remoto nunca bloqueia aguardando senha nem recebe a senha SSH.
        """
        try:
            from Core.motor_host_declarativo import resolver_argv_fallback_sudo_legado
        except ImportError:
            from motor_host_declarativo import resolver_argv_fallback_sudo_legado  # type: ignore

        argv_fb = resolver_argv_fallback_sudo_legado(argv_canonico)
        if argv_fb is None:
            raise ValueError(
                f"Fallback sudo legado rejeitado (permitido apenas para sudo -n -l): {argv_canonico!r}"
            )
        return self._montar_argv_ssh_para_comando_remoto(
            cfg,
            " ".join(argv_fb),
            control_path=control_path,
            ssh_bin=ssh_bin,
        )

    def executar_sondas_host_declarativas(
        self,
        alvo_canonico: str = "local",
        *,
        ssh_config: Optional[ConfigConexaoSSH] = None,
        diretorio_sondas: Optional[Path] = None,
        sonda_ids: Optional[Sequence[str]] = None,
        specs_explicitas: Optional[Sequence[Any]] = None,
        nythral_ml: Optional[Any] = None,
        callback_progresso: Optional[Callable[[Dict[str, Any]], None]] = None,
        max_passos_react_host: int = 0,
        timeout_total_react_s: float = 90.0,
        timeout_llm_react_s: Optional[float] = None,
        llm_adapter_react: Optional[Any] = None,
        ollama_host_react: str = "127.0.0.1",
        ollama_porta_react: int = 11434,
        modelo_llm_react: str = "auto",
        modelo_sessao_ativo_react: str = "",
        evidencias_extras_react: Sequence[str] = (),
    ) -> Any:
        """
        Executa o Motor Declarativo de Host (`HostProbeRunner`) sob o mesmo `PolicyEngine` e
        `TerminalToolHarness` do `ConectorInternoServidor` (estritamente fail-closed), com
        suporte opt-in ao ciclo investigativo ReAct no Host (ADR-046).
        """
        try:
            from Core.motor_host_declarativo import HostProbeRunner
        except ImportError:
            from motor_host_declarativo import HostProbeRunner  # type: ignore

        runner = HostProbeRunner(
            policy_engine=self.policy_engine,
            harness=self.harness,
            conector_ssh=self,
            diretorio_sondas=diretorio_sondas,
            nythral_ml=nythral_ml,
        )
        return runner.executar_catalogo(
            alvo_recurso=alvo_canonico,
            ssh_config=ssh_config,
            diretorio=diretorio_sondas,
            sonda_ids=sonda_ids,
            specs_explicitas=specs_explicitas,
            nythral_ml=nythral_ml,
            callback_progresso=callback_progresso,
            max_passos_react_host=max_passos_react_host,
            timeout_total_react_s=timeout_total_react_s,
            timeout_llm_react_s=timeout_llm_react_s,
            llm_adapter_react=llm_adapter_react,
            ollama_host_react=ollama_host_react,
            ollama_porta_react=ollama_porta_react,
            modelo_llm_react=modelo_llm_react,
            modelo_sessao_ativo_react=modelo_sessao_ativo_react,
            evidencias_extras_react=evidencias_extras_react,
        )

    @staticmethod
    def _resolver_senha_ssh(cfg: ConfigConexaoSSH) -> Optional[str]:
        if cfg.chave_privada:
            return None
        if cfg.senha_ssh is not None:
            return cfg.senha_ssh
        if cfg.senha_arquivo is None:
            return None
        with open(cfg.senha_arquivo, "r", encoding="utf-8") as f_pw:
            raw_pw = f_pw.read()
        if raw_pw.endswith("\r\n"):
            raw_pw = raw_pw[:-2]
        elif raw_pw.endswith(("\n", "\r")):
            raw_pw = raw_pw[:-1]
        if not raw_pw:
            raise ValueError("Arquivo de senha SSH está vazio.")
        if any(ch in raw_pw for ch in ("\x00", "\r", "\n")):
            raise ValueError("Arquivo de senha SSH contém múltiplas linhas ou caractere de controle proibido.")
        return raw_pw

    @staticmethod
    def _criar_askpass_efemero(senha: str) -> Tuple[str, str]:
        """
        Cria diretório privado `0o700` em `$XDG_RUNTIME_DIR` ou `tempfile.gettempdir()`
        contendo arquivo `secret` (`0o600`) e script `SSH_ASKPASS` (`0o700`), sem `/tmp` fixo.
        """
        candidatos_base: List[str] = []
        for cand in (os.environ.get("XDG_RUNTIME_DIR", "").strip(), tempfile.gettempdir()):
            if cand and os.path.isdir(cand) and cand not in candidatos_base:
                candidatos_base.append(cand)
        if not candidatos_base:
            candidatos_base.append(tempfile.gettempdir())

        ultimo_erro: Optional[OSError] = None
        for base_dir in candidatos_base:
            ask_dir: Optional[str] = None
            try:
                ask_dir = tempfile.mkdtemp(prefix="hm_ask_", dir=base_dir)
                os.chmod(ask_dir, 0o700)
                pw_path = os.path.join(ask_dir, "secret")
                fd_pw = os.open(pw_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd_pw, "w", encoding="utf-8", newline="\n") as f_pw:
                    f_pw.write(f"{senha}\n")
                if sys.platform != "win32":
                    os.chmod(pw_path, 0o600)
                    script_path = os.path.join(ask_dir, "askpass.sh")
                    fd_sc = os.open(script_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
                    with os.fdopen(fd_sc, "w", encoding="utf-8", newline="\n") as f_sc:
                        f_sc.write(f"#!/bin/sh\nexec cat {shlex.quote(pw_path)}\n")
                    os.chmod(script_path, 0o700)
                else:
                    py_helper = os.path.join(ask_dir, "askpass.py")
                    with open(py_helper, "w", encoding="utf-8", newline="\n") as f_py:
                        f_py.write(
                            "import sys\n"
                            f"with open({pw_path!r}, 'r', encoding='utf-8') as f:\n"
                            "    sys.stdout.write(f.readline())\n"
                        )
                    script_path = os.path.join(ask_dir, "askpass.cmd")
                    with open(script_path, "w", encoding="utf-8", newline="\r\n") as f_cmd:
                        f_cmd.write(f'@echo off\r\n"{sys.executable}" "{py_helper}"\r\n')
                return ask_dir, script_path
            except OSError as exc:
                ultimo_erro = exc
                if ask_dir is not None:
                    shutil.rmtree(ask_dir, ignore_errors=True)
        if ultimo_erro is not None:
            raise ultimo_erro
        raise OSError("Não foi possível criar diretório efêmero para SSH_ASKPASS.")

    @staticmethod
    def _limpar_askpass_efemero(ask_dir: Optional[str]) -> None:
        if not ask_dir:
            return
        pw_path = os.path.join(ask_dir, "secret")
        if os.path.isfile(pw_path):
            try:
                tam = max(64, os.path.getsize(pw_path))
                with open(pw_path, "r+b") as f_wipe:
                    f_wipe.write(b"\x00" * tam)
                    f_wipe.flush()
                    os.fsync(f_wipe.fileno())
            except OSError as exc_w:
                logger.debug("[SSH-ASKPASS] Falha ao sobrescrever segredo efêmero '%s': %s", pw_path, exc_w)
        try:
            shutil.rmtree(ask_dir)
        except OSError as exc_rm:
            logger.warning("[SSH-ASKPASS] Falha ao remover diretório efêmero '%s': %s", ask_dir, exc_rm)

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
    def _eh_loopback_validado(alvo: str) -> bool:
        """Retorna True estritamente para endereços IPv4/IPv6 loopback válidos (opt-in de lab)."""
        limpo = str(alvo or "").strip().lower()
        if "@" in limpo:
            limpo = limpo.rsplit("@", 1)[1].strip()
        if "://" in limpo:
            limpo = limpo.split("://", 1)[1].split("/", 1)[0].strip()
        if limpo.startswith("[") and "]" in limpo:
            limpo = limpo[1 : limpo.index("]")].strip()
        elif limpo.count(":") == 1 and limpo.split(":", 1)[1].isdigit():
            limpo = limpo.split(":", 1)[0].strip()
        if limpo in ("", "local", "localhost"):
            return True
        try:
            return bool(ipaddress.ip_address(limpo).is_loopback)
        except ValueError:
            return False

    @staticmethod
    def _sondar_banner_loopback_passivo(
        porta: int,
        timeout_s: float = 0.4,
        *,
        policy_engine: Optional[PolicyEngine] = None,
        consumir_cota: bool = True,
        ferramenta: str = "tcp_sonda",
    ) -> str:
        """
        Leitura TCP estritamente passiva em `127.0.0.1:<porta>` (connect + recv(256),
        zero bytes enviados, fechamento garantido em `finally`, zero ResourceWarning),
        governada em modo estritamente fail-closed pelo `PolicyEngine` (ADR-041).
        """
        if policy_engine is None or not callable(getattr(policy_engine, "avaliar", None)):
            raise PermissionError(
                f"Sondagem passiva loopback vetada pelo PolicyEngine: {MOTIVO_POLICY_ENGINE_AUSENTE}"
            )
        if isinstance(porta, bool):
            raise PermissionError(
                f"Sondagem passiva loopback vetada pelo PolicyEngine: {MOTIVO_ERRO_AVALIACAO_POLITICA}:ValueError"
            )
        try:
            p_int = int(porta)
        except (TypeError, ValueError) as exc_p:
            raise PermissionError(
                f"Sondagem passiva loopback vetada pelo PolicyEngine: {MOTIVO_ERRO_AVALIACAO_POLITICA}:{type(exc_p).__name__}"
            ) from exc_p
        if not (1 <= p_int <= 65535):
            return ""
        permitido, motivo_pol, _ = avaliar_politica_fail_closed(
            policy_engine,
            alvo_recurso="127.0.0.1",
            ferramenta=str(ferramenta or "tcp_sonda").strip() or "tcp_sonda",
            porta=p_int,
            modo="rede",
            consumir_cota=bool(consumir_cota),
            auditar_negacao=True,
            acao_auditoria="SONDA_LOOPBACK_BLOQUEADA",
            origem="ConectorInternoServidor._sondar_banner_loopback_passivo",
        )
        if not permitido:
            raise PermissionError(f"Sondagem passiva loopback vetada pelo PolicyEngine: {motivo_pol}")
        to_eff = max(0.05, min(2.0, float(timeout_s)))
        sock: Optional[socket.socket] = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(to_eff)
            sock.connect(("127.0.0.1", p_int))
            dados = sock.recv(256)
            if not dados:
                return ""
            texto = dados.decode("utf-8", errors="replace").replace("\r", " ").replace("\n", " ").strip()
            return " ".join(texto.split())[:200]
        except OSError as exc:
            logger.debug("[LOOPBACK-BANNER] Sondagem passiva em 127.0.0.1:%d sem banner: %s", p_int, exc)
            return ""
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError as exc_c:
                    logger.debug("[LOOPBACK-BANNER] Erro ao fechar socket 127.0.0.1:%d: %s", p_int, exc_c)

    @staticmethod
    def _eh_erro_transporte_ssh(probe_id: str, res: ResultadoExecucaoTerminal) -> bool:
        # 1. Exit code 255 é o código de protocolo/autenticação/transporte exclusivo do cliente ssh,
        # salvo comandos remotos como `sshd -T` sem root que também podem sair com 255 localmente.
        if res.returncode == 255:
            if probe_id == "sshd_config_eff":
                err_l = (res.stderr or res.stdout or "").lower()
                if any(
                    m in err_l
                    for m in (
                        "privilege separation",
                        "hostkeys",
                        "host key",
                        "sshd_config",
                        "sshd:",
                        "missing privilege",
                    )
                ):
                    return False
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

    @staticmethod
    def _inspecionar_dir_ssh_local() -> List[str]:
        """Inspeciona apenas metadados/permissões locais POSIX de `~/.ssh` sem ler conteúdo de chaves."""
        if sys.platform == "win32":
            return []
        ssh_dir = Path.home() / ".ssh"
        if not ssh_dir.exists() or not ssh_dir.is_dir():
            return []
        achados: List[str] = []
        try:
            st_dir = os.stat(ssh_dir)
            modo_dir = oct(st_dir.st_mode & 0o777)
            achados.append(f"[ssh_perms] dir={ssh_dir.name} mode={modo_dir}")
            with os.scandir(ssh_dir) as it:
                for entry in sorted(it, key=lambda e: e.name)[:20]:
                    try:
                        st_e = entry.stat(follow_symlinks=False)
                        modo_e = oct(st_e.st_mode & 0o777)
                        achados.append(f"[ssh_perms] {entry.name} mode={modo_e}")
                    except OSError as exc_entry:
                        logger.debug("[SSH-PERMS] Erro stat em %s: %s", entry.name, exc_entry)
        except OSError as exc_dir:
            logger.debug("[SSH-PERMS] Falha ao listar metadados ~/.ssh local: %s", exc_dir)
        return achados

    @staticmethod
    def _eh_ausencia_opcional_benigna(probe_id: str, res: ResultadoExecucaoTerminal) -> bool:
        if probe_id not in _SONDAS_OPCIONAIS_BENIGNAS:
            return False
        err_l = f"{res.stderr or ''} {res.stdout or ''}".lower()
        if any(
            m in err_l
            for m in (
                "no such file or directory",
                "cannot access",
                "não localizado no path",
                "command not found",
                "not found",
                "no crontab for",
                "permission denied",
                "operation not permitted",
                "privilege separation",
                "hostkeys",
                "could not load host key",
                "docker daemon",
                "cannot connect to the docker",
                "is disabled",
                "no profiles are loaded",
                "no packages found",
                "was not found",
                "is not installed",
                "arquivo ou diretório inexistente",
                "permissão negada",
                "não foi encontrado",
            )
        ):
            return True
        if res.causa == CausaErroTerminal.BINARY_NOT_FOUND:
            return True
        if probe_id in ("ld_so_preload", "exports_nfs", "cron_user", "mac_selinux", "mac_apparmor"):
            return True
        if (
            probe_id in (
                "nginx_conf",
                "nginx_versao",
                "nginx_sites",
                "nginx_sites_conf",
                "pkg_versoes_core",
                "pkg_versoes_pacman",
                "pkg_versoes_rpm",
                "writable_priv_paths",
                "sudoers_d_perm",
                "sudoers_d_conteudo",
                "web_root_configs",
                "web_root_find",
            )
            and res.returncode in (1, 2)
            and not ConectorInternoServidor._eh_erro_transporte_ssh(probe_id, res)
        ):
            return True
        return False

    @staticmethod
    def _interpretar_saidas_extras_posix(
        saidas: Mapping[str, ResultadoExecucaoTerminal],
        ssh_perms_locais: Sequence[str] = (),
    ) -> Dict[str, Tuple[str, ...]]:
        """Extrai estruturas de hardening Degrau A + B a partir de saídas das sondas POSIX."""
        cron_dir_itens: List[str] = []
        if "cron_dir" in saidas and saidas["cron_dir"].stdout.strip():
            dir_atual = ""
            for ln in saidas["cron_dir"].stdout.splitlines():
                ln_s = ln.strip()
                if not ln_s or ln_s.startswith("total "):
                    continue
                if ln_s.endswith(":"):
                    dir_atual = ln_s[:-1]
                    continue
                partes_ls = ln_s.split()
                if len(partes_ls) >= 8 and partes_ls[-1] not in (".", "..", ".placeholder"):
                    cron_dir_itens.append(f"[cron_dir:{dir_atual}] {ln_s[:140]}")
        if "cron_user" in saidas and saidas["cron_user"].returncode == 0:
            for ln in saidas["cron_user"].stdout.splitlines():
                ln_s = ln.strip()
                if ln_s and not ln_s.startswith("#"):
                    cron_dir_itens.append(f"[cron_user] {ln_s[:140]}")

        containers_podman: List[str] = []
        if "containers_podman" in saidas and saidas["containers_podman"].returncode == 0 and saidas["containers_podman"].stdout.strip():
            containers_podman.extend(
                f"[podman] {ln.strip()}" for ln in saidas["containers_podman"].stdout.splitlines() if ln.strip()
            )

        sshd_config_resumo: List[str] = []
        _chaves_sshd = frozenset({
            "permitrootlogin",
            "passwordauthentication",
            "permitemptypasswords",
            "pubkeyauthentication",
            "kbdinteractiveauthentication",
            "challengeresponseauthentication",
            "x11forwarding",
            "allowtcpforwarding",
            "allowagentforwarding",
            "maxauthtries",
            "logingracetime",
            "permituserenvironment",
            "allowusers",
            "allowgroups",
            "port",
            "usepam",
        })
        if "sshd_config_eff" in saidas and saidas["sshd_config_eff"].returncode == 0 and saidas["sshd_config_eff"].stdout.strip():
            for ln in saidas["sshd_config_eff"].stdout.splitlines():
                partes_ssh = ln.strip().split(None, 1)
                if len(partes_ssh) == 2 and partes_ssh[0].lower() in _chaves_sshd:
                    val_eff = re.split(r"\s+#", partes_ssh[1], maxsplit=1)[0].strip()
                    if val_eff:
                        sshd_config_resumo.append(f"{partes_ssh[0].lower()} {val_eff}")
        elif "sshd_config_file" in saidas and saidas["sshd_config_file"].returncode == 0:
            chaves_vistas_ssh: set[str] = set()
            for ln in saidas["sshd_config_file"].stdout.splitlines():
                ln_s = ln.strip()
                if not ln_s or ln_s.startswith("#"):
                    continue
                partes_ssh = ln_s.split(None, 1)
                if len(partes_ssh) == 2:
                    chave_sshl = partes_ssh[0].lower()
                    if chave_sshl == "match":
                        break
                    val_ssh = re.split(r"\s+#", partes_ssh[1], maxsplit=1)[0].strip()
                    if val_ssh and chave_sshl in _chaves_sshd and chave_sshl not in chaves_vistas_ssh:
                        chaves_vistas_ssh.add(chave_sshl)
                        sshd_config_resumo.append(f"{chave_sshl} {val_ssh}")

        sysctl_hardening: List[str] = []
        if "sysctl_hardening" in saidas and saidas["sysctl_hardening"].stdout.strip():
            for ln in saidas["sysctl_hardening"].stdout.splitlines():
                m_sys = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*=\s*(.+?)\s*$", ln)
                if m_sys:
                    sysctl_hardening.append(f"{m_sys.group(1)} = {m_sys.group(2)}")

        mac_status: List[str] = []
        if "lsm_active" in saidas and saidas["lsm_active"].returncode == 0 and saidas["lsm_active"].stdout.strip():
            mac_status.append(f"lsm={saidas['lsm_active'].stdout.strip()[:120]}")
        if "mac_selinux" in saidas and saidas["mac_selinux"].returncode == 0 and saidas["mac_selinux"].stdout.strip():
            mac_status.append(f"selinux={saidas['mac_selinux'].stdout.strip()[:60]}")
        if "mac_apparmor" in saidas and saidas["mac_apparmor"].stdout.strip():
            for ln in saidas["mac_apparmor"].stdout.splitlines():
                ln_s = ln.strip()
                if any(
                    tok in ln_s.lower()
                    for tok in ("apparmor module", "profiles are loaded", "profiles are in enforce", "profiles are in complain")
                ):
                    mac_status.append(f"apparmor:{ln_s[:100]}")

        contas_privilegiadas: List[str] = []
        if "passwd_accounts" in saidas and saidas["passwd_accounts"].returncode == 0:
            shells_login = ("/bash", "/sh", "/zsh", "/fish", "/ash", "/dash", "/ksh")
            contas_shell: List[str] = []
            for ln in saidas["passwd_accounts"].stdout.splitlines():
                campos_pw = ln.strip().split(":")
                if len(campos_pw) < 7:
                    continue
                usr_pw, uid_pw, sh_pw = campos_pw[0].strip(), campos_pw[2].strip(), campos_pw[6].strip()
                if uid_pw == "0":
                    contas_privilegiadas.append(f"[uid0] {usr_pw}:uid=0:{sh_pw}")
                elif any(sh_pw.endswith(suf) for suf in shells_login):
                    contas_shell.append(f"[login_shell] {usr_pw}:uid={uid_pw}:{sh_pw}")
            contas_privilegiadas.extend(contas_shell[:15])
        if "docker_sock_perm" in saidas and saidas["docker_sock_perm"].returncode == 0:
            for ln in saidas["docker_sock_perm"].stdout.splitlines():
                ln_s = ln.strip()
                if ln_s:
                    contas_privilegiadas.append(f"[docker_sock] {ln_s[:140]}")
        if ssh_perms_locais:
            contas_privilegiadas.extend(ssh_perms_locais[:16])
        elif "ssh_user_perms" in saidas and saidas["ssh_user_perms"].returncode == 0:
            for ln in saidas["ssh_user_perms"].stdout.splitlines():
                ln_s = ln.strip()
                if ln_s and not ln_s.startswith("total "):
                    toks_u = ln_s.split()
                    if len(toks_u) >= 8 and toks_u[-1] == "..":
                        continue
                    contas_privilegiadas.append(f"[ssh_perms] {ln_s[:140]}")

        montagens_seguranca: List[str] = []
        if "mounts_security" in saidas and saidas["mounts_security"].returncode == 0:
            for ln in saidas["mounts_security"].stdout.splitlines():
                partes_m = ln.strip().split(None, 3)
                if len(partes_m) < 4:
                    continue
                alvo_m, _src_m, fstype_m, opts_m = partes_m
                if alvo_m in ("/", "/home", "/var") or re.fullmatch(r"/(?:tmp|var/tmp|dev/shm)", alvo_m):
                    montagens_seguranca.append(f"[mount] {alvo_m} {fstype_m} {opts_m[:240]}")
        if "exports_nfs" in saidas and saidas["exports_nfs"].returncode == 0:
            for ln in saidas["exports_nfs"].stdout.splitlines():
                ln_s = ln.strip()
                if ln_s and not ln_s.startswith("#"):
                    montagens_seguranca.append(f"[nfs_export] {ln_s[:140]}")

        integridade_host: List[str] = []
        if "ld_so_preload" in saidas and saidas["ld_so_preload"].returncode == 0:
            for ln in saidas["ld_so_preload"].stdout.splitlines():
                ln_s = ln.strip()
                if ln_s and not ln_s.startswith("#"):
                    integridade_host.append(f"[ld_so_preload] {ln_s[:160]}")
        if "net_promisc" in saidas and saidas["net_promisc"].returncode == 0:
            iface_atual = ""
            ifaces_promisc_vistas: set[str] = set()
            for ln in saidas["net_promisc"].stdout.splitlines():
                m_if = re.match(r"^\d+:\s+([^:@]+)", ln.strip())
                if m_if:
                    iface_atual = m_if.group(1).strip()
                flags_m = re.search(r"<([^>]+)>", ln)
                has_promisc_flag = bool(
                    flags_m and "PROMISC" in [f.strip().upper() for f in flags_m.group(1).split(",")]
                )
                has_promisc_cnt = bool(re.search(r"\bpromiscuity\s+[1-9]\d*\b", ln))
                if has_promisc_flag or has_promisc_cnt:
                    chave_if = iface_atual or "?"
                    if chave_if not in ifaces_promisc_vistas:
                        ifaces_promisc_vistas.add(chave_if)
                        integridade_host.append(f"[net_promisc] {chave_if}: {ln.strip()[:120]}")
        if "packet_sockets" in saidas and saidas["packet_sockets"].returncode == 0:
            linhas_pkt = [ln.strip() for ln in saidas["packet_sockets"].stdout.splitlines() if ln.strip()]
            for ln in linhas_pkt[1:11]:
                integridade_host.append(f"[packet_socket] {ln[:140]}")
        if "kernel_modules" in saidas and saidas["kernel_modules"].returncode == 0:
            linhas_mod = [ln.strip() for ln in saidas["kernel_modules"].stdout.splitlines() if ln.strip()]
            mods_nomes = [ln.split()[0] for ln in linhas_mod[1:] if ln.split()]
            if mods_nomes:
                integridade_host.append(f"[lsmod] {len(mods_nomes)} módulo(s): {', '.join(mods_nomes[:12])}")

        pacotes_versoes: List[str] = []
        pacotes_vistos: set[str] = set()
        for pkg_probe_id in ("pkg_versoes_core", "pkg_versoes_pacman", "pkg_versoes_rpm"):
            if pkg_probe_id not in saidas:
                continue
            res_pkg = saidas[pkg_probe_id]
            if res_pkg.returncode not in (0, 1, 2) or ConectorInternoServidor._eh_erro_transporte_ssh(pkg_probe_id, res_pkg):
                continue
            for ln in res_pkg.stdout.splitlines():
                ln_s = ln.strip()
                if not ln_s:
                    continue
                low_ln = ln_s.lower()
                if (
                    low_ln.startswith(("error:", "erro:", "dpkg-query:", "no packages"))
                    or "is not installed" in low_ln
                    or "was not found" in low_ln
                    or "não foi encontrado" in low_ln
                ):
                    continue
                pkg_nome = ""
                pkg_ver = ""
                if pkg_probe_id == "pkg_versoes_rpm":
                    m_rpm = re.match(r"^([A-Za-z0-9_.+-]+)-(\d[^-\s]*-[^\s]+)$", ln_s)
                    if m_rpm:
                        pkg_nome = m_rpm.group(1).strip()
                        pkg_ver = m_rpm.group(2).strip()
                else:
                    partes_p = ln_s.split(None, 1)
                    if len(partes_p) == 2:
                        pkg_nome = partes_p[0].strip()
                        pkg_ver = partes_p[1].strip()
                if not pkg_nome or not pkg_ver:
                    continue
                pkg_key = f"{pkg_nome}:{pkg_ver}"
                if pkg_key in pacotes_vistos:
                    continue
                pacotes_vistos.add(pkg_key)
                pkg_norm = _MAPA_ALIAS_PACOTE_CORE.get(pkg_nome.lower())
                if pkg_norm and pkg_norm in _LIMITES_VERSAO_CRITICA_PKG:
                    lim_ver, motivo_ver = _LIMITES_VERSAO_CRITICA_PKG[pkg_norm]
                    if _versao_pacote_abaixo_de(pkg_ver, lim_ver):
                        pacotes_versoes.append(f"[VERSAO-CRITICA] {pkg_nome}={pkg_ver} ({motivo_ver})")
                        continue
                pacotes_versoes.append(f"[pkg] {pkg_nome}={pkg_ver}")

        nginx_config_resumo: List[str] = []
        nginx_vistos: set[str] = set()

        def _add_nginx(item_nx: str) -> None:
            if item_nx not in nginx_vistos:
                nginx_vistos.add(item_nx)
                nginx_config_resumo.append(item_nx)

        if "nginx_versao" in saidas:
            res_nv = saidas["nginx_versao"]
            if not ConectorInternoServidor._eh_erro_transporte_ssh("nginx_versao", res_nv):
                for ln in f"{res_nv.stderr or ''}\n{res_nv.stdout or ''}".splitlines():
                    ln_s = ln.strip()
                    if "nginx version:" in ln_s.lower():
                        _add_nginx(f"[NGINX-CONFIG] {ln_s[:160]}")

        if "nginx_sites" in saidas:
            res_ns = saidas["nginx_sites"]
            if res_ns.returncode in (0, 1, 2) and not ConectorInternoServidor._eh_erro_transporte_ssh("nginx_sites", res_ns):
                dir_nx = ""
                for ln in res_ns.stdout.splitlines():
                    ln_s = ln.strip()
                    if not ln_s or ln_s.startswith("total "):
                        continue
                    if ln_s.endswith(":"):
                        dir_nx = ln_s[:-1]
                        continue
                    toks_nx = ln_s.split()
                    if len(toks_nx) >= 8 and toks_nx[-1] not in (".", ".."):
                        _add_nginx(f"[NGINX-CONFIG] site({dir_nx or '/etc/nginx'}): {ln_s[:140]}")

        for nx_probe_id in ("nginx_conf", "nginx_sites_conf"):
            if nx_probe_id not in saidas:
                continue
            res_nc = saidas[nx_probe_id]
            if res_nc.returncode not in (0, 1, 2) or ConectorInternoServidor._eh_erro_transporte_ssh(nx_probe_id, res_nc):
                continue
            ultima_location_sem_barra = False
            for ln in res_nc.stdout.splitlines():
                ln_s = ln.strip()
                if not ln_s:
                    continue
                if "nginx version:" in ln_s.lower():
                    _add_nginx(f"[NGINX-CONFIG] {ln_s[:160]}")
                    continue
                conteudo_nx = ln_s
                prefixo_nx = ""
                m_grep = re.match(r"^(/[^:]+:\d+:)(.*)$", ln_s)
                if m_grep:
                    prefixo_nx = m_grep.group(1) + " "
                    conteudo_nx = m_grep.group(2).strip()
                conteudo_sem_com = re.split(r"(?:^|\s)#", conteudo_nx, maxsplit=1)[0].strip()
                if not conteudo_sem_com:
                    continue
                low_c = conteudo_sem_com.lower()
                if low_c.startswith("location "):
                    loc_cab, sep_loc, loc_resto = conteudo_sem_com.partition("{")
                    loc_parts = loc_cab.strip().split()
                    loc_alvo = loc_parts[-1] if len(loc_parts) >= 2 else ""
                    ultima_location_sem_barra = bool(loc_alvo.startswith("/") and not loc_alvo.endswith("/"))
                    if not sep_loc or not loc_resto.strip():
                        continue
                    conteudo_sem_com = loc_resto.rstrip("}").strip()
                    low_c = conteudo_sem_com.lower()
                    if not conteudo_sem_com:
                        continue
                if "}" in conteudo_sem_com and "{" not in conteudo_sem_com:
                    ultima_location_sem_barra = False
                    conteudo_sem_com = conteudo_sem_com.replace("}", "").strip()
                    low_c = conteudo_sem_com.lower()
                    if not conteudo_sem_com:
                        continue
                if re.search(r"\bautoindex\s+on\b", low_c):
                    _add_nginx(f"[NGINX-CONFIG] misconfig: {prefixo_nx}{conteudo_sem_com[:140]}")
                elif re.search(r"\bserver_tokens\s+on\b", low_c):
                    _add_nginx(f"[NGINX-CONFIG] misconfig: {prefixo_nx}{conteudo_sem_com[:140]}")
                elif low_c.startswith("ssl_protocols"):
                    if re.search(r"\b(?:sslv2|sslv3|tlsv1(?:\.0|\.1)?)\b(?![.0-9])", low_c):
                        _add_nginx(f"[NGINX-CONFIG] misconfig: ssl_protocols obsoleto ({prefixo_nx}{conteudo_sem_com[:120]})")
                    else:
                        _add_nginx(f"[NGINX-CONFIG] {prefixo_nx}{conteudo_sem_com[:140]}")
                elif re.match(r"^alias\b", low_c):
                    alias_val = conteudo_sem_com.split(None, 1)[1].rstrip(";").strip() if len(conteudo_sem_com.split()) >= 2 else ""
                    if (ultima_location_sem_barra and alias_val.endswith("/")) or (
                        nx_probe_id == "nginx_sites_conf" and alias_val and not alias_val.endswith("/")
                    ):
                        _add_nginx(f"[NGINX-CONFIG] misconfig alias-traversal: {prefixo_nx}{conteudo_sem_com[:140]}")
                    else:
                        _add_nginx(f"[NGINX-CONFIG] {prefixo_nx}{conteudo_sem_com[:140]}")
                elif any(
                    re.match(rf"^{dir_k}\b", low_c)
                    for dir_k in ("server_name", "listen", "proxy_pass", "root")
                ):
                    _add_nginx(f"[NGINX-CONFIG] {prefixo_nx}{conteudo_sem_com[:140]}")

        configs_e_perms_locais: List[str] = []
        configs_vistos: set[str] = set()

        def _add_cfg_perm(item_cp: str) -> None:
            if item_cp not in configs_vistos:
                configs_vistos.add(item_cp)
                configs_e_perms_locais.append(item_cp)

        if "writable_priv_paths" in saidas:
            res_wp = saidas["writable_priv_paths"]
            if res_wp.returncode in (0, 1, 2) and not ConectorInternoServidor._eh_erro_transporte_ssh("writable_priv_paths", res_wp):
                for ln in res_wp.stdout.splitlines():
                    ln_s = ln.strip()
                    if not ln_s:
                        continue
                    if ln_s.startswith("/"):
                        _add_cfg_perm(f"[WRITABLE-PRIVESC] {ln_s[:160]}")
                    else:
                        toks_wp = ln_s.split()
                        if toks_wp and toks_wp[-1].startswith("/"):
                            _add_cfg_perm(f"[WRITABLE-PRIVESC] {toks_wp[-1][:160]}")

        if "sudoers_d_perm" in saidas:
            res_sp = saidas["sudoers_d_perm"]
            if res_sp.returncode in (0, 1, 2) and not ConectorInternoServidor._eh_erro_transporte_ssh("sudoers_d_perm", res_sp):
                for ln in res_sp.stdout.splitlines():
                    ln_s = ln.strip()
                    if not ln_s or ln_s.startswith("total "):
                        continue
                    toks_sp = ln_s.split()
                    if len(toks_sp) >= 8 and re.match(r"^[d\-lbcps][rwxstST\-]{9}", toks_sp[0]):
                        perm_ls = toks_sp[0]
                        nome_sp = toks_sp[-1]
                        if nome_sp == "..":
                            continue
                        if nome_sp == ".":
                            if perm_ls[7:10] != "---" or perm_ls[5] == "w":
                                _add_cfg_perm(f"[SUDOERS-PERM] dir /etc/sudoers.d permissivo: {ln_s[:140]}")
                        elif nome_sp != "README":
                            if perm_ls[7] == "r" or perm_ls[5] == "w" or perm_ls[8] == "w":
                                _add_cfg_perm(f"[SUDOERS-PERM] arquivo legível/gravável: {ln_s[:140]}")

        if "sudoers_d_conteudo" in saidas:
            res_sc = saidas["sudoers_d_conteudo"]
            if res_sc.returncode in (0, 1, 2) and not ConectorInternoServidor._eh_erro_transporte_ssh("sudoers_d_conteudo", res_sc):
                for ln in res_sc.stdout.splitlines():
                    ln_s = ln.strip()
                    if not ln_s:
                        continue
                    m_gs = re.match(r"^([^:]+:\d+:)(.*)$", ln_s)
                    corpo_gs = m_gs.group(2).strip() if m_gs else ln_s
                    arq_gs = m_gs.group(1) if m_gs else ""
                    if "readme" in arq_gs.lower() or not corpo_gs or corpo_gs.startswith("#"):
                        continue
                    _add_cfg_perm(f"[SUDOERS-PERM] regra legível: {ln_s[:140]}")

        web_nomes_sensiveis = frozenset({
            ".env",
            ".git",
            ".htpasswd",
            ".htaccess",
            "wp-config.php",
            "config.php",
            "config.py",
            "config.json",
            "config.yml",
            "settings.py",
            "database.yml",
            "docker-compose.yml",
        })
        web_paths_vistos: set[str] = set()
        if "web_root_configs" in saidas:
            res_wc = saidas["web_root_configs"]
            if res_wc.returncode in (0, 1, 2) and not ConectorInternoServidor._eh_erro_transporte_ssh("web_root_configs", res_wc):
                dir_web = "/var/www"
                for ln in res_wc.stdout.splitlines():
                    ln_s = ln.strip()
                    if not ln_s or ln_s.startswith("total "):
                        continue
                    if ln_s.endswith(":"):
                        dir_web = ln_s[:-1]
                        continue
                    toks_w = ln_s.split()
                    if len(toks_w) >= 8 and re.match(r"^[d\-lbcps][rwxstST\-]{9}", toks_w[0]):
                        perm_w = toks_w[0]
                        nome_w = toks_w[8] if (len(toks_w) > 9 and "->" in toks_w) else toks_w[-1]
                        if nome_w in (".", ".."):
                            continue
                        nome_wl = nome_w.lower()
                        eh_sens = (
                            nome_wl in web_nomes_sensiveis
                            or nome_wl.startswith(".env.")
                            or nome_wl.endswith((".sql", ".bak", ".old", ".swp"))
                            or (len(perm_w) >= 10 and perm_w[8] == "w")
                        )
                        if eh_sens:
                            caminho_w = f"{dir_web.rstrip('/')}/{nome_w}"
                            web_paths_vistos.add(caminho_w)
                            _add_cfg_perm(f"[WEB-CONFIG-LEGIVEL] {caminho_w} ({perm_w})")

        if "web_root_find" in saidas:
            res_wf = saidas["web_root_find"]
            if res_wf.returncode in (0, 1, 2) and not ConectorInternoServidor._eh_erro_transporte_ssh("web_root_find", res_wf):
                for ln in res_wf.stdout.splitlines():
                    ln_s = ln.strip()
                    if ln_s.startswith("/") and ln_s not in web_paths_vistos:
                        web_paths_vistos.add(ln_s)
                        _add_cfg_perm(f"[WEB-CONFIG-LEGIVEL] {ln_s[:160]}")

        return {
            "cron_extra": tuple(cron_dir_itens),
            "containers_podman": tuple(containers_podman),
            "sshd_config_resumo": tuple(sshd_config_resumo[:25]),
            "sysctl_hardening": tuple(sysctl_hardening[:25]),
            "mac_status": tuple(mac_status[:10]),
            "contas_privilegiadas": tuple(contas_privilegiadas[:35]),
            "montagens_seguranca": tuple(montagens_seguranca[:25]),
            "integridade_host": tuple(integridade_host[:30]),
            "pacotes_versoes": tuple(pacotes_versoes[:30]),
            "nginx_config_resumo": tuple(nginx_config_resumo[:30]),
            "configs_e_perms_locais": tuple(configs_e_perms_locais[:35]),
        }

    def coletar_postura_interna(
        self,
        alvo_canonico: str,
        ssh_config: Optional[ConfigConexaoSSH] = None,
        probe_ids: Optional[Sequence[str]] = None,
        consumir_cota_sessao: bool = True,
        permitir_coleta_local_explicita: bool = False,
        executar_host_declarativo: bool = False,
        diretorio_sondas_host: Optional[Path] = None,
        sondas_host_ids: Optional[Sequence[str]] = None,
        specs_host_explicitas: Optional[Sequence[Any]] = None,
        nythral_ml: Optional[Any] = None,
        max_passos_react_host: int = 0,
        timeout_total_react_s: float = 90.0,
        llm_adapter_react: Optional[Any] = None,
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

        ok_sessao, motivo_sessao, _ = avaliar_politica_fail_closed(
            self.policy_engine,
            alvo_recurso=alvo_sessao,
            ferramenta=ferr_sessao,
            porta=porta_sessao,
            modo="cli",
            consumir_cota=False,
            auditar_negacao=True,
            acao_auditoria="COLETA_INTERNA_BLOQUEADA",
            origem="ConectorInternoServidor.coletar_postura_interna",
        )
        if not ok_sessao:
            raise PermissionError(f"Coleta interna vetada pelo PolicyEngine: {motivo_sessao}")
        if cfg_validada is not None and alvo_canonico and alvo_canonico.strip() != cfg_validada.host:
            ok_alvo, motivo_alvo, _ = avaliar_politica_fail_closed(
                self.policy_engine,
                alvo_recurso=alvo_canonico,
                ferramenta=ferr_sessao,
                porta=porta_sessao,
                modo="cli",
                consumir_cota=False,
                auditar_negacao=True,
                acao_auditoria="COLETA_INTERNA_BLOQUEADA",
                origem="ConectorInternoServidor.coletar_postura_interna:alvo",
            )
            if not ok_alvo:
                raise PermissionError(
                    f"Alvo '{alvo_canonico}' vetado pelo PolicyEngine: {motivo_alvo}"
                )

        eh_loopback_opt_in = bool(
            cfg_validada is None
            and permitir_coleta_local_explicita
            and self._eh_loopback_validado(alvo_sessao)
        )
        if cfg_validada is None and not (self._eh_alvo_local(alvo_sessao) or eh_loopback_opt_in):
            return postura_indisponivel_padrao(
                modo_coleta="SEM_SSH",
                status_coleta="SEM_CREDENCIAL_SSH",
                erro=(
                    f"Alvo remoto '{alvo_canonico}' requer --ssh [usuario@]host para coleta "
                    "interna autenticada."
                ),
            )

        probe_ids_norm = _normalizar_probe_ids_internas(probe_ids)
        if probe_ids_norm is not None:
            sondas_exec: List[str] = list(probe_ids_norm)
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
        sondas_autorizadas_executadas = 0
        sondas_bloqueadas_politica = 0
        ssh_perms_locais: List[str] = []
        ask_dir: Optional[str] = None
        env_ssh: Optional[Dict[str, str]] = None

        if self.harness is None:
            raise RuntimeError("TerminalToolHarness não inicializado no ConectorInternoServidor.")

        try:
            if cfg_validada is not None:
                senha_efetiva = self._resolver_senha_ssh(cfg_validada)
                if senha_efetiva is not None:
                    ask_dir, ask_script = self._criar_askpass_efemero(senha_efetiva)
                    env_ssh = {
                        "SSH_ASKPASS": ask_script,
                        "SSH_ASKPASS_REQUIRE": "force",
                        "DISPLAY": "hivemind:0",
                    }
                    senha_efetiva = None

            for probe_id in sondas_exec:
                if (
                    probe_ids_norm is None
                    and probe_id == "netstat_listen"
                    and "ss_listen" in saidas
                    and saidas["ss_listen"].returncode == 0
                    and saidas["ss_listen"].stdout.strip()
                ):
                    continue
                if (
                    probe_ids_norm is None
                    and probe_id in ("firewall_iptables", "firewall_ufw")
                    and "firewall_nft" in saidas
                    and saidas["firewall_nft"].returncode == 0
                    and saidas["firewall_nft"].stdout.strip()
                ):
                    continue
                if (
                    probe_ids_norm is None
                    and probe_id == "sshd_config_file"
                    and "sshd_config_eff" in saidas
                    and saidas["sshd_config_eff"].returncode == 0
                    and saidas["sshd_config_eff"].stdout.strip()
                ):
                    continue
                if (
                    probe_ids_norm is None
                    and probe_id in ("pkg_versoes_pacman", "pkg_versoes_rpm")
                    and "pkg_versoes_core" in saidas
                    and _tem_linhas_pacotes_validos(saidas["pkg_versoes_core"].stdout)
                ):
                    continue
                if (
                    probe_ids_norm is None
                    and probe_id == "pkg_versoes_rpm"
                    and "pkg_versoes_pacman" in saidas
                    and _tem_linhas_pacotes_validos(saidas["pkg_versoes_pacman"].stdout)
                ):
                    continue
                spec = _SONDAS_INTERNAS_ALLOWLIST[probe_id]
                if cfg_validada is None and spec.plataforma not in (
                    "ambos",
                    "win32" if sys.platform == "win32" else "posix",
                ):
                    continue
                ok_sonda, motivo_sonda, dec_sonda = avaliar_politica_fail_closed(
                    self.policy_engine,
                    alvo_recurso=alvo_sessao,
                    ferramenta=spec.argv[0],
                    porta=porta_sessao,
                    modo="cli",
                    consumir_cota=False,
                    auditar_negacao=True,
                    acao_auditoria="SONDA_INTERNA_BLOQUEADA",
                    origem=f"ConectorInternoServidor.coletar_postura_interna:{probe_id}",
                )
                if not ok_sonda:
                    sondas_bloqueadas_politica += 1
                    regra_txt = getattr(dec_sonda, "regra_aplicada", None) or motivo_sonda
                    erros_nao_fatais.append(
                        f"[POLICY-DENY] Sonda '{probe_id}' ({spec.argv[0]}) vetada pelo PolicyEngine "
                        f"({regra_txt}): {motivo_sonda}."
                    )
                    continue

                if cfg_validada is None and probe_id == "ssh_user_perms":
                    sondas_autorizadas_executadas += 1
                    ssh_perms_locais = self._inspecionar_dir_ssh_local()
                    if ssh_perms_locais:
                        sucessos += 1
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
                    env_extra=env_ssh if cfg_validada is not None else None,
                    alvo_recurso=alvo_sessao,
                    porta=porta_sessao,
                    consumir_cota=False,
                )
                if getattr(res, "bloqueado_por_politica", False):
                    sondas_bloqueadas_politica += 1
                    motivo_h = str(getattr(res, "motivo_politica", "") or res.stderr or "NEGADO_POR_POLITICA")
                    erros_nao_fatais.append(
                        f"[POLICY-DENY] Sonda '{probe_id}' ({argv_exec[0]}) vetada pelo harness: {motivo_h}."
                    )
                    continue
                sondas_autorizadas_executadas += 1
                saidas[probe_id] = res

                if res.causa == CausaErroTerminal.SUCESSO and res.returncode == 0:
                    sucessos += 1
                    continue

                if cfg_validada is not None and self._eh_erro_transporte_ssh(probe_id, res):
                    err_resumo = (res.stderr or res.stdout or res.causa.value).strip().replace("\n", " ")[:240]
                    erros_nao_fatais.append(
                        f"[SSH-{res.causa.value}] Curto-circuito na sonda '{probe_id}' (rc={res.returncode}): {err_resumo}"
                    )
                    dica_ssh = diagnosticar_erro_ssh_amigavel(err_resumo, alvo=cfg_validada.host)
                    if dica_ssh:
                        erros_nao_fatais.append(dica_ssh)
                    status_curto = (
                        "PERMISSION_DENIED"
                        if res.causa == CausaErroTerminal.PERMISSION_DENIED
                        else "INDISPONIVEL"
                    )
                    break

                if (
                    res.stdout.strip()
                    and res.returncode in (0, 1, 2)
                    and probe_id in (
                        "sysctl_hardening",
                        "cron_dir",
                        "pkg_versoes_core",
                        "pkg_versoes_pacman",
                        "pkg_versoes_rpm",
                        "writable_priv_paths",
                        "nginx_conf",
                        "nginx_sites",
                        "nginx_sites_conf",
                        "sudoers_d_perm",
                        "sudoers_d_conteudo",
                        "web_root_configs",
                        "web_root_find",
                    )
                ):
                    sucessos += 1
                    continue

                if probe_id == "nginx_versao" and (
                    res.stdout.strip() or "nginx version:" in (res.stderr or "").lower()
                ):
                    sucessos += 1
                    continue

                if self._eh_ausencia_opcional_benigna(probe_id, res):
                    logger.debug(
                        "[SONDA-OPCIONAL] '%s' ausente/restrita benignamente (rc=%s): %s",
                        probe_id,
                        res.returncode,
                        (res.stderr or "")[:120],
                    )
                    continue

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
                        porta=porta_sessao,
                        consumir_cota=False,
                    )
                except OSError as exc_exit:
                    logger.warning("[SSH-CTRL] Erro ao encerrar ControlMaster '%s': %s", ctrl_path, exc_exit)
            if consumir_cota_sessao and sondas_autorizadas_executadas > 0:
                avaliar_politica_fail_closed(
                    self.policy_engine,
                    alvo_recurso=alvo_sessao,
                    ferramenta=ferr_sessao,
                    porta=porta_sessao,
                    modo="cli",
                    consumir_cota=True,
                    auditar_negacao=False,
                    origem="ConectorInternoServidor.coletar_postura_interna:cota",
                )
            if ctrl_dir is not None:
                try:
                    shutil.rmtree(ctrl_dir)
                except OSError as exc_rm:
                    logger.warning("[SSH-CTRL] Falha ao remover diretório '%s': %s", ctrl_dir, exc_rm)
            self._limpar_askpass_efemero(ask_dir)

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
        extras_posix = self._interpretar_saidas_extras_posix(saidas, ssh_perms_locais=ssh_perms_locais)
        cron_e_timers.extend(extras_posix["cron_extra"])
        cron_e_timers = cron_e_timers[:40]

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
            containers_resumo.extend(ln.strip() for ln in saidas["containers_docker"].stdout.splitlines() if ln.strip())
        containers_resumo.extend(extras_posix["containers_podman"])
        containers_resumo = containers_resumo[:25]

        for probe_k, tag_k in (("suid_bins", "[suid]"), ("caps_bins", "[cap]")):
            if probe_k in saidas:
                res_k = saidas[probe_k]
                if res_k.returncode in (0, 1) and not self._eh_erro_transporte_ssh(probe_k, res_k):
                    for ln in res_k.stdout.splitlines():
                        ln_s = ln.strip()
                        if ln_s.startswith("/"):
                            suid_e_caps.append(f"{tag_k} {ln_s}")
        suid_e_caps = suid_e_caps[:30]

        sshd_config_resumo = extras_posix["sshd_config_resumo"]
        sysctl_hardening = extras_posix["sysctl_hardening"]
        mac_status = extras_posix["mac_status"]
        contas_privilegiadas = extras_posix["contas_privilegiadas"]
        montagens_seguranca = extras_posix["montagens_seguranca"]
        integridade_host = extras_posix["integridade_host"]
        pacotes_versoes = extras_posix["pacotes_versoes"]
        nginx_config_resumo = extras_posix["nginx_config_resumo"]
        configs_e_perms_locais = extras_posix["configs_e_perms_locais"]

        sockets_finais = _mesclar_sockets_com_enriquecimento(sockets_coletados, mapa_ps_posix)

        if status_curto is not None:
            status_coleta = status_curto
        elif sucessos == 0 and sondas_bloqueadas_politica > 0 and sondas_autorizadas_executadas == 0:
            status_coleta = "PERMISSION_DENIED"
        elif sucessos == 0 and sondas_bloqueadas_politica > 0 and not saidas:
            status_coleta = "PERMISSION_DENIED"
        elif sucessos == 0:
            status_coleta = "INDISPONIVEL"
        elif erros_nao_fatais:
            status_coleta = "PARCIAL"
        else:
            status_coleta = "OK"

        provas_host_decl: Tuple[Dict[str, Any], ...] = ()
        resumo_host_decl: Optional[Dict[str, Any]] = None
        ativar_host_decl = bool(executar_host_declarativo) or (
            not isinstance(max_passos_react_host, bool) and int(max_passos_react_host or 0) > 0
        )
        if ativar_host_decl and status_curto is None:
            pistas_snap_react: List[str] = []
            if not isinstance(max_passos_react_host, bool) and int(max_passos_react_host or 0) > 0:
                pistas_snap_react.extend(cron_e_timers[:16])
                pistas_snap_react.extend(servicos_systemd[:16])
                pistas_snap_react.extend(suid_e_caps[:16])
                pistas_snap_react.extend(configs_e_perms_locais[:16])
                pistas_snap_react.extend(regras_sudo[:12])
            res_host_decl = self.executar_sondas_host_declarativas(
                alvo_canonico=alvo_sessao,
                ssh_config=cfg_validada,
                diretorio_sondas=diretorio_sondas_host,
                sonda_ids=sondas_host_ids,
                specs_explicitas=specs_host_explicitas,
                nythral_ml=nythral_ml,
                max_passos_react_host=max_passos_react_host,
                timeout_total_react_s=timeout_total_react_s,
                llm_adapter_react=llm_adapter_react,
                evidencias_extras_react=tuple(pistas_snap_react),
            )
            provas_host_decl = tuple(p.to_dict() for p in res_host_decl.provas)
            resumo_host_decl = res_host_decl.resumo_compacto()
            lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)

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
            sshd_config_resumo=tuple(sshd_config_resumo),
            sysctl_hardening=tuple(sysctl_hardening),
            mac_status=tuple(mac_status),
            contas_privilegiadas=tuple(contas_privilegiadas),
            montagens_seguranca=tuple(montagens_seguranca),
            integridade_host=tuple(integridade_host),
            pacotes_versoes=tuple(pacotes_versoes),
            nginx_config_resumo=tuple(nginx_config_resumo),
            configs_e_perms_locais=tuple(configs_e_perms_locais),
            provas_host_declarativas=provas_host_decl,
            resumo_host_declarativo=resumo_host_decl,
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
        validacoes_ofensivas: Sequence[Mapping[str, Any]] = (),
        telemetria_declarativa: Optional[Mapping[str, Any]] = None,
        session_id: str = "",
    ) -> ResultadoCorrelacao:
        mapa_ext: Dict[Tuple[str, int], EndpointExterno] = {}
        for ext in externos:
            chave = (ext.proto.lower(), int(ext.porta))
            ant = mapa_ext.get(chave)
            if ant is None:
                mapa_ext[chave] = ext
            else:
                ach_merged = list(ant.achados_seguranca)
                for item in ext.achados_seguranca:
                    if item not in ach_merged:
                        ach_merged.append(item)
                tls_merged = list(ant.detalhes_tls)
                for item in ext.detalhes_tls:
                    if item not in tls_merged:
                        tls_merged.append(item)
                rotas_merged = list(ant.rotas_web_descobertas)
                for item in ext.rotas_web_descobertas:
                    if item not in rotas_merged:
                        rotas_merged.append(item)
                stacks_merged = list(ant.stack_web)
                for item in ext.stack_web:
                    if item not in stacks_merged:
                        stacks_merged.append(item)
                sw_merged = (
                    dict(ext.superficie_web_resumo)
                    if isinstance(ext.superficie_web_resumo, Mapping)
                    else (
                        dict(ant.superficie_web_resumo)
                        if isinstance(ant.superficie_web_resumo, Mapping)
                        else None
                    )
                )
                p_ext = _PRIORIDADE_ESTADO_PORTA.get(str(ext.estado_porta or "open").lower(), 1)
                p_ant = _PRIORIDADE_ESTADO_PORTA.get(str(ant.estado_porta or "open").lower(), 1)
                estado_merged = ext.estado_porta if p_ext >= p_ant else ant.estado_porta
                pref = (
                    ext
                    if (
                        p_ext > p_ant
                        or (
                            p_ext == p_ant
                            and (
                                len(ext.versao) > len(ant.versao)
                                or (len(ext.versao) == len(ant.versao) and len(ext.banner) > len(ant.banner))
                            )
                        )
                    )
                    else ant
                )
                alt = ant if pref is ext else ext
                mapa_ext[chave] = EndpointExterno(
                    proto=pref.proto,
                    porta=pref.porta,
                    servico=pref.servico or alt.servico,
                    versao=pref.versao or alt.versao,
                    banner=pref.banner or alt.banner,
                    origem_ferramenta=pref.origem_ferramenta or alt.origem_ferramenta,
                    achados_seguranca=tuple(ach_merged),
                    detalhes_tls=tuple(tls_merged),
                    rotas_web_descobertas=tuple(rotas_merged),
                    stack_web=tuple(stacks_merged),
                    superficie_web_resumo=sw_merged,
                    estado_porta=estado_merged,
                )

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

        # 1. Endpoints externos -> EXPOSTO / FILTRADO (se estado_porta=='filtered') / NAT_OU_EFEMERO
        for chave in sorted(mapa_ext):
            ext = mapa_ext[chave]
            lista_sock = mapa_int_por_porta.get(chave, [])
            srv_rotulo = ext.servico or ext.versao or ext.banner or ext.origem_ferramenta
            estado_ext = str(ext.estado_porta or "open").lower()
            if estado_ext == "filtered":
                if lista_sock:
                    sock_melhor = max(lista_sock, key=_prioridade_socket_para_correlacao)
                    sev_flt = (
                        "ALTA"
                        if (ext.porta in _PORTAS_ADMINISTRATIVAS_CRITICAS or sock_melhor.usuario == "root")
                        else "MEDIA"
                    )
                    motivo_flt = (
                        f"Porta {ext.porta}/{ext.proto} reportada como FILTERED externamente ({srv_rotulo or 'unknown'}) "
                        f"e confirmada internamente em escuta {sock_melhor.ip_bind}:{sock_melhor.porta} "
                        f"({sock_melhor.processo or 'pid=' + str(sock_melhor.pid or '?')}) — serviço ativo protegido por firewall."
                    )
                    filtrados.append(
                        AchadoCorrelacao(
                            categoria="FILTRADO",
                            proto=ext.proto,
                            porta=ext.porta,
                            servico_externo=srv_rotulo,
                            processo_interno=sock_melhor.processo,
                            pid=sock_melhor.pid,
                            ip_bind=sock_melhor.ip_bind,
                            escopo_bind=sock_melhor.escopo_bind,
                            severidade=sev_flt,
                            motivo=motivo_flt,
                        )
                    )
                    alerta_flt = (
                        f"[FIREWALL-FILTRADO-CONFIRMADO] Porta {ext.porta}/{ext.proto} filtrada externamente "
                        f"corresponde ao processo interno '{sock_melhor.processo or '?'}' em {sock_melhor.ip_bind}:{sock_melhor.porta}."
                    )
                    alertas.append(alerta_flt)
                    fatores.append((f"filtrado_confirmado:{ext.proto}/{ext.porta}", 0.08, alerta_flt))
                else:
                    filtrados.append(
                        AchadoCorrelacao(
                            categoria="FILTRADO",
                            proto=ext.proto,
                            porta=ext.porta,
                            servico_externo=srv_rotulo,
                            processo_interno="",
                            pid=None,
                            ip_bind="",
                            escopo_bind="",
                            severidade="MEDIA",
                            motivo=(
                                f"Porta {ext.porta}/{ext.proto} observada externamente como FILTERED "
                                f"({srv_rotulo or 'unknown'}) — filtragem de firewall/ACL ativa."
                            ),
                        )
                    )
                continue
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

        # 3b. Achados externos de TLS/X.509, HTTP headers/cookies/CORS e superfície web WAHH 2e
        _pesos_achados_ext: Tuple[Tuple[str, float], ...] = (
            ("TLS-PROTOCOLO-OBSOLETO", 0.14),
            ("TLS-CIFRA-FRACA", 0.12),
            ("TLS-CERT-EXPIRADO", 0.12),
            ("TLS-HOSTNAME-DIVERGENTE", 0.10),
            ("TLS-CADEIA-NAO-CONFIAVEL", 0.10),
            ("TLS-SEM-PFS", 0.08),
            ("TLS-CERT-EXPIRANDO", 0.04),
            ("HTTP-CORS-PERMISSIVO-CRITICO", 0.14),
            ("HTTP-BASIC-CLEARTEXT", 0.12),
            ("HTTP-METODO-PERIGOSO", 0.07),
            ("HTTP-HSTS-AUSENTE", 0.05),
            ("HTTP-COOKIE-SEM-HTTPONLY", 0.04),
            ("HTTP-COOKIE-SEM-SECURE", 0.04),
            ("HTTP-COOKIE-SEM-SAMESITE", 0.03),
            ("HTTP-CSP-AUSENTE", 0.03),
            ("HTTP-CLICKJACKING-EXPOSTO", 0.03),
            ("HTTP-NOSNIFF-AUSENTE", 0.02),
            ("HTTP-CORS-WILDCARD", 0.03),
            ("HTTP-INFO-EXPOSTA", 0.02),
            ("WEB-VCS-OU-ENV-EXPOSTO", 0.25),
            ("WEB-TOKEN-EXPOSTO", 0.16),
            ("WEB-DEBUG-TRACE-EXPOSTO", 0.16),
            ("WEB-ADMIN-EXPOSTO", 0.12),
            ("WEB-METRICS-ABERTO", 0.12),
            ("WEB-JWT-PASSIVO", 0.10),
            ("WEB-API-DOCS-EXPOSTA", 0.08),
            ("WEB-SITEMAP-DOCTYPE-BLOQUEADO", 0.08),
            ("WEB-COMENTARIO-SENSIVEL", 0.05),
            ("WEB-UPLOAD-DETECTADO", 0.05),
            ("WEB-REF-INTERNA", 0.03),
            ("WEB-JS-ENDPOINT-OCULTO", 0.02),
            ("WEB-PARAM-SENSIVEL", 0.02),
            ("WEB-SPA-ROTA", 0.01),
            ("WEB-HEADER-INFORMATIVO", 0.01),
            ("WEB-BLOQUEADO-POLITICA", 0.00),
        )
        proc_partes: List[str] = []
        for p_item in postura.processos_resumo:
            if isinstance(p_item, Mapping):
                proc_partes.extend(str(v) for v in p_item.values() if v)
            else:
                proc_partes.append(str(p_item))
        texto_interno_proc = " ".join(
            proc_partes
            + [str(x) for x in postura.servicos_systemd]
            + [str(x) for x in postura.containers_resumo]
            + [str(s.processo) for s in postura.sockets if s.processo]
        ).lower()
        for chave in sorted(mapa_ext):
            ext = mapa_ext[chave]
            soma_js_ep_porta = 0.0
            soma_hdr_info_porta = 0.0
            for ach_ext in ext.achados_seguranca:
                if ach_ext not in alertas:
                    alertas.append(ach_ext)
                    peso_ext_ach = 0.03
                    cod_tag = "achado_ext"
                    for pref_tag, peso_v in _pesos_achados_ext:
                        if f"[{pref_tag}]" in ach_ext:
                            peso_ext_ach = peso_v
                            cod_tag = f"{pref_tag.lower()}:{ext.porta}"
                            break
                    if "[WEB-JWT-PASSIVO]" in ach_ext and "alg=NONE/sem_assinatura" in ach_ext:
                        peso_ext_ach = 0.18
                    elif "[WEB-JS-ENDPOINT-OCULTO]" in ach_ext:
                        restante_js = max(0.0, 0.08 - soma_js_ep_porta)
                        peso_ext_ach = round(min(peso_ext_ach, restante_js), 4)
                        soma_js_ep_porta += peso_ext_ach
                    elif "[WEB-HEADER-INFORMATIVO]" in ach_ext:
                        restante_hi = max(0.0, 0.03 - soma_hdr_info_porta)
                        peso_ext_ach = round(min(peso_ext_ach, restante_hi), 4)
                        soma_hdr_info_porta += peso_ext_ach
                    if peso_ext_ach > 0.0:
                        fatores.append((cod_tag, peso_ext_ach, ach_ext))

            # Correlação Externa × Interna específica da superfície web (WAHH 2e)
            rotas_ep = [str(r) for r in ext.rotas_web_descobertas]
            if rotas_ep and texto_interno_proc:
                tem_metrics_ext = any(
                    r.split("?", 1)[0] in ("/metrics", "/server-status", "/server-info")
                    for r in rotas_ep
                )
                if tem_metrics_ext and any(
                    tok in texto_interno_proc
                    for tok in ("prometheus", "exporter", "nginx", "apache", "httpd", "uvicorn", "gunicorn", "caddy")
                ):
                    al_mei = (
                        f"[CORRELACAO-WEB-EI] Endpoint externo de métricas na porta {ext.porta}/tcp "
                        "correlacionado a proxy/exporter interno em execução."
                    )
                    if al_mei not in alertas:
                        alertas.append(al_mei)
                        fatores.append((f"correlacao_web_metrics:{ext.porta}", 0.08, al_mei))

                stack_ep_low = " ".join(ext.stack_web + (ext.banner, ext.versao)).lower()
                stacks_batidas = [
                    tok
                    for tok in ("nginx", "apache", "httpd", "uvicorn", "gunicorn", "flask", "django", "werkzeug", "node", "express", "caddy", "docker")
                    if tok in stack_ep_low and tok in texto_interno_proc
                ]
                if stacks_batidas and any(
                    "[WEB-" in a for a in ext.achados_seguranca
                ):
                    al_sei = (
                        f"[CORRELACAO-WEB-STACK] Stack externa ({', '.join(stacks_batidas[:3])}) na porta "
                        f"{ext.porta}/tcp confirmada em processos/containers internos com rotas sensíveis expostas."
                    )
                    if al_sei not in alertas:
                        alertas.append(al_sei)
                        fatores.append((f"correlacao_web_stack:{ext.porta}", 0.05, al_sei))

        # 3c. Degrau A interno: sshd_config, sysctl, MAC (LSM), UID 0, docker.sock, ~/.ssh, montagens
        sshd_map: Dict[str, str] = {}
        for item_ssh in postura.sshd_config_resumo:
            partes_s = item_ssh.strip().split(None, 1)
            if len(partes_s) == 2:
                sshd_map[partes_s[0].lower()] = partes_s[1].strip().lower()
        if sshd_map.get("permitrootlogin") == "yes":
            al_ssh_root = "[CIS/SSHD-ROOT-LOGIN] PermitRootLogin yes habilitado no daemon SSH."
            alertas.append(al_ssh_root)
            fatores.append(("sshd_root_login", 0.15, al_ssh_root))
        if sshd_map.get("passwordauthentication") == "yes":
            al_ssh_pw = "[CIS/SSHD-SENHA-ATIVA] PasswordAuthentication yes habilitado (exposto a força bruta)."
            alertas.append(al_ssh_pw)
            fatores.append(("sshd_password_auth", 0.10, al_ssh_pw))
        if sshd_map.get("permitemptypasswords") == "yes":
            al_ssh_emp = "[CIS/SSHD-SENHA-VAZIA] PermitEmptyPasswords yes habilitado em sshd_config."
            alertas.append(al_ssh_emp)
            fatores.append(("sshd_empty_passwords", 0.25, al_ssh_emp))
        if sshd_map.get("x11forwarding") == "yes":
            al_ssh_x11 = "[CIS/SSHD-X11] X11Forwarding yes ativo no daemon SSH."
            alertas.append(al_ssh_x11)
            fatores.append(("sshd_x11", 0.04, al_ssh_x11))

        sysctl_map: Dict[str, str] = {}
        for item_sc in postura.sysctl_hardening:
            if "=" in item_sc:
                k_sc, v_sc = item_sc.split("=", 1)
                sysctl_map[k_sc.strip()] = v_sc.strip()
        if sysctl_map.get("net.ipv4.ip_forward") == "1":
            al_ipf = "[CIS/KERNEL-IP-FORWARD] net.ipv4.ip_forward = 1 habilitado (roteamento/forwarding ativo)."
            alertas.append(al_ipf)
            fatores.append(("sysctl_ip_forward", 0.06, al_ipf))
        if sysctl_map.get("net.ipv4.conf.all.accept_redirects") == "1":
            al_red = "[CIS/KERNEL-ICMP-REDIRECT] net.ipv4.conf.all.accept_redirects = 1 ativo."
            alertas.append(al_red)
            fatores.append(("sysctl_accept_redirects", 0.05, al_red))
        if sysctl_map.get("net.ipv4.conf.all.accept_source_route") == "1":
            al_sr = "[CIS/KERNEL-SOURCE-ROUTE] net.ipv4.conf.all.accept_source_route = 1 ativo."
            alertas.append(al_sr)
            fatores.append(("sysctl_source_route", 0.05, al_sr))
        if sysctl_map.get("net.ipv4.tcp_syncookies") == "0":
            al_syn = "[CIS/KERNEL-SEM-SYNCOOKIES] net.ipv4.tcp_syncookies = 0 desabilitado."
            alertas.append(al_syn)
            fatores.append(("sysctl_syncookies", 0.05, al_syn))
        if sysctl_map.get("kernel.randomize_va_space") in ("0", "1"):
            al_aslr = f"[CIS/KERNEL-ASLR-FRACO] kernel.randomize_va_space = {sysctl_map.get('kernel.randomize_va_space')} (ASLR parcial/desativado)."
            alertas.append(al_aslr)
            fatores.append(("sysctl_aslr", 0.10, al_aslr))
        if sysctl_map.get("kernel.yama.ptrace_scope") == "0":
            al_pt = "[CIS/KERNEL-PTRACE-ABERTO] kernel.yama.ptrace_scope = 0 permite ptrace irrestrito entre processos."
            alertas.append(al_pt)
            fatores.append(("sysctl_ptrace_scope", 0.08, al_pt))
        if sysctl_map.get("kernel.dmesg_restrict") == "0" or sysctl_map.get("kernel.kptr_restrict") == "0":
            al_kl = "[CIS/KERNEL-INFO-LEAK] kernel.dmesg_restrict=0 ou kernel.kptr_restrict=0 expõe endereços/logs do kernel."
            alertas.append(al_kl)
            fatores.append(("sysctl_kernel_info_leak", 0.05, al_kl))
        if sysctl_map.get("fs.protected_symlinks") == "0" or sysctl_map.get("fs.protected_hardlinks") == "0":
            al_fl = "[CIS/KERNEL-FS-LINKS] fs.protected_symlinks=0 ou fs.protected_hardlinks=0 desativado."
            alertas.append(al_fl)
            fatores.append(("sysctl_fs_links", 0.06, al_fl))
        if sysctl_map.get("fs.suid_dumpable") in ("1", "2"):
            al_sd = f"[CIS/KERNEL-SUID-DUMP] fs.suid_dumpable = {sysctl_map.get('fs.suid_dumpable')} (risco de core dump privilegiado)."
            alertas.append(al_sd)
            fatores.append(("sysctl_suid_dumpable", 0.06, al_sd))

        if postura.mac_status and eh_linux_real:
            mac_txt = " ".join(postura.mac_status).lower()
            mac_ativo = False
            if "selinux=enforcing" in mac_txt:
                mac_ativo = True
            elif "apparmor" in mac_txt and "0 profiles are loaded" not in mac_txt:
                if "profiles are in enforce" in mac_txt or "apparmor:" not in mac_txt:
                    mac_ativo = True
            if not mac_ativo:
                al_mac = "[CIS/MAC-INATIVO] Nenhum módulo MAC (AppArmor/SELinux) em modo enforce ativo."
                alertas.append(al_mac)
                fatores.append(("mac_inativo", 0.08, al_mac))

        for item_cp in postura.contas_privilegiadas:
            if item_cp.startswith("[uid0] "):
                corpo_u = item_cp[7:].strip()
                nome_u = corpo_u.split(":", 1)[0].strip()
                if nome_u and nome_u != "root":
                    al_u0 = f"[CIS/UID0-EXTRA] Conta privilegiada UID 0 adicional detectada: {corpo_u}."
                    alertas.append(al_u0)
                    fatores.append((f"uid0_extra:{nome_u}", 0.25, al_u0))
            elif item_cp.startswith("[docker_sock] "):
                corpo_d = item_cp[14:].strip()
                tok_perm = corpo_d.split()[0] if corpo_d.split() else ""
                if len(tok_perm) >= 10 and (
                    "w" in tok_perm[4:10] or "r" in tok_perm[7:10]
                ):
                    al_ds = f"[ATT&CK T1611/DOCKER-SOCK-EXPOSTO] Socket Docker acessível a grupo/outros ({corpo_d[:100]})."
                    alertas.append(al_ds)
                    fatores.append(("docker_sock_exposto", 0.20, al_ds))
            elif item_cp.startswith("[ssh_perms] "):
                corpo_sp = item_cp[12:].strip()
                fraca_ssh = False
                m_mode = re.search(r"mode=0o([0-7]{3,4})", corpo_sp)
                if m_mode:
                    modo_oct = int(m_mode.group(1), 8)
                    if ".pub" not in corpo_sp.lower():
                        if corpo_sp.startswith("authorized_keys "):
                            fraca_ssh = bool(modo_oct & 0o022)
                        elif corpo_sp.startswith("dir=") or any(
                            k in corpo_sp for k in ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")
                        ):
                            fraca_ssh = bool(modo_oct & 0o077)
                elif len(corpo_sp.split()) >= 8 and re.match(r"^[d\-lbcps][rwxstST\-]{9}", corpo_sp.split()[0]):
                    toks_sp = corpo_sp.split()
                    perm_ls = toks_sp[0]
                    nome_ls = toks_sp[-1]
                    if len(perm_ls) >= 10 and not nome_ls.endswith(".pub"):
                        if nome_ls == ".":
                            fraca_ssh = perm_ls[4:10] != "------"
                        elif nome_ls == "authorized_keys":
                            fraca_ssh = perm_ls[5] == "w" or perm_ls[8] == "w"
                        elif any(nome_ls.startswith(k) for k in ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")):
                            fraca_ssh = perm_ls[4:10] != "------"
                if fraca_ssh:
                    al_sp = f"[CIS/SSH-PERMS-FRACAS] Permissões permissivas em ~/.ssh: {corpo_sp[:100]}."
                    if al_sp not in alertas:
                        alertas.append(al_sp)
                        fatores.append(("ssh_perms_fracas", 0.12, al_sp))

        for item_mt in postura.montagens_seguranca:
            if item_mt.startswith("[mount] "):
                partes_mt = item_mt[8:].strip().split(None, 2)
                if len(partes_mt) >= 3:
                    alvo_mt, _fs_mt, opts_mt = partes_mt
                    if re.fullmatch(r"/(?:tmp|var/tmp|dev/shm)", alvo_mt):
                        opts_set = {o.strip().lower() for o in opts_mt.split(",") if o.strip()}
                        faltando = [o for o in ("noexec", "nosuid") if o not in opts_set]
                        if faltando:
                            al_mt = (
                                f"[CIS/MOUNT-SEM-NOEXEC] Montagem compartilhada {alvo_mt} "
                                f"sem opção(ões) {', '.join(faltando)}."
                            )
                            alertas.append(al_mt)
                            fatores.append((f"mount_insegura:{alvo_mt}", 0.07, al_mt))
            elif item_mt.startswith("[nfs_export] "):
                corpo_nfs = item_mt[13:].strip()
                low_nfs = corpo_nfs.lower()
                if "no_root_squash" in low_nfs or "insecure" in low_nfs or "*(" in corpo_nfs or " * " in corpo_nfs:
                    al_nfs = f"[CIS/NFS-EXPORT-PERMISSIVO] Exportação NFS permissiva em /etc/exports: {corpo_nfs[:100]}."
                    alertas.append(al_nfs)
                    fatores.append(("nfs_export_permissivo", 0.18, al_nfs))

        # 3d. Degrau B interno (Art of Memory Forensics / Practical Binary Analysis)
        packet_sockets_itens: List[str] = []
        for item_int in postura.integridade_host:
            if item_int.startswith("[ld_so_preload] "):
                al_ld = f"[ATT&CK T1574.006/LD-PRELOAD-ATIVO] Entrada em /etc/ld.so.preload detectada: {item_int[16:]}."
                alertas.append(al_ld)
                fatores.append(("ld_so_preload_ativo", 0.30, al_ld))
            elif item_int.startswith("[net_promisc] "):
                al_pr = f"[ATT&CK T1040/INTERFACE-PROMISC] Interface de rede em modo promíscuo: {item_int[14:]}."
                alertas.append(al_pr)
                fatores.append(("interface_promisc", 0.20, al_pr))
            elif item_int.startswith("[packet_socket] "):
                packet_sockets_itens.append(item_int[16:])
        if packet_sockets_itens:
            eh_eth_p_all = any(
                len(p.split()) >= 4 and p.split()[3].lower() == "0003"
                for p in packet_sockets_itens
            )
            resumo_pkt = f"{len(packet_sockets_itens)} socket(s) — ex.: {packet_sockets_itens[0]}"
            al_pk = f"[ATT&CK T1040/PACKET-SOCKET-ATIVO] Socket raw/AF_PACKET ativo no kernel: {resumo_pkt}."
            alertas.append(al_pk)
            fatores.append(("packet_socket_ativo", 0.15 if eh_eth_p_all else 0.06, al_pk))

        # 3e. Versões críticas de pacotes, má-configurações Nginx e permissões/configs locais (Ciclo 009)
        for idx_pkg, item_pkg in enumerate(postura.pacotes_versoes):
            if "[VERSAO-CRITICA]" in item_pkg:
                alertas.append(item_pkg)
                fatores.append((f"versao_critica:{idx_pkg}", 0.14, item_pkg))

        for idx_nx, item_nx in enumerate(postura.nginx_config_resumo):
            if "[NGINX-CONFIG]" not in item_nx:
                continue
            nx_low = item_nx.lower()
            if (
                "misconfig:" in nx_low
                or "autoindex on" in nx_low
                or "server_tokens on" in nx_low
                or "ssl_protocols obsoleto" in nx_low
                or "alias-traversal" in nx_low
                or re.search(r"\b(?:sslv2|sslv3|tlsv1(?:\.0|\.1)?)\b(?![.0-9])", nx_low) is not None
            ):
                alertas.append(item_nx)
                fatores.append((f"nginx_misconfig:{idx_nx}", 0.08, item_nx))

        for idx_cfg, item_cfg in enumerate(postura.configs_e_perms_locais):
            if "[WRITABLE-PRIVESC]" in item_cfg:
                alertas.append(item_cfg)
                fatores.append((f"writable_privesc:{idx_cfg}", 0.25, item_cfg))
            elif "[SUDOERS-PERM]" in item_cfg:
                alertas.append(item_cfg)
                fatores.append((f"sudoers_perm:{idx_cfg}", 0.20, item_cfg))
            elif "[WEB-CONFIG-LEGIVEL]" in item_cfg:
                alertas.append(item_cfg)
                fatores.append((f"web_config_legivel:{idx_cfg}", 0.18, item_cfg))

        # 3f. Provas declarativas de host verificadas SHA-256 (ADR-041/ADR-042 — 100% retrocompatível)
        provas_host_brutas = getattr(postura, "provas_host_declarativas", ()) or ()
        if provas_host_brutas:
            try:
                from Core.motor_host_declarativo import redigir_evidencia_host_opsec as _redigir_host_opsec
            except ImportError:
                from motor_host_declarativo import redigir_evidencia_host_opsec as _redigir_host_opsec  # type: ignore

            provas_host_validas: List[Tuple[int, str, str, Mapping[str, Any], str]] = []
            provas_host_vistas: Set[Tuple[str, str]] = set()
            for idx_ph, ph in enumerate(provas_host_brutas):
                if not isinstance(ph, Mapping):
                    continue
                if ph.get("verificada") is not True:
                    continue
                sha_ph = str(ph.get("sha256_evidencia") or ph.get("evidencia_sha256") or "").strip().lower()
                if not _RE_SHA256_64HEX.fullmatch(sha_ph):
                    continue
                sonda_ph = str(ph.get("sonda_id") or ph.get("vetor") or f"sonda_{idx_ph}").strip()[:64]
                chave_ph = (sonda_ph, sha_ph)
                if chave_ph in provas_host_vistas:
                    continue
                provas_host_vistas.add(chave_ph)

                sev_ph = str(ph.get("severidade") or "MEDIA").strip().upper()
                if sev_ph not in _PESOS_SEVERIDADE_HOST_DECLARATIVO:
                    sev_ph = "MEDIA"
                provas_host_validas.append(
                    (
                        _ORDEM_SEVERIDADE_HOST_DECLARATIVO.get(sev_ph, 2),
                        sonda_ph,
                        sha_ph,
                        ph,
                        sev_ph,
                    )
                )

            # Ordena provas por severidade decrescente (CRITICA > ALTA > MEDIA > BAIXA > INFO),
            # com desempate determinístico por (sonda_id, sha256_evidencia) antes do teto 0.55.
            provas_host_validas.sort(key=lambda item: (item[0], item[1], item[2]))

            peso_host_acum = 0.0
            # inv: peso_host_acum == soma dos pesos adicionados para provas únicas válidas ordenadas,
            #      0.0 <= peso_host_acum <= _TETO_PESO_HOST_DECLARATIVO.
            # term: iteração linear sobre sequência finita provas_host_validas.
            for _, sonda_ph, sha_ph, ph, sev_ph in provas_host_validas:
                cat_lpe_ph = str(ph.get("categoria_lpe") or "POSTURA_SISTEMA").strip().upper()
                cat_ev_ph = str(ph.get("categoria_evidencia") or "POSTURA_VERIFICADA").strip().upper()
                mitre_ph = str(ph.get("tecnica_mitre") or "").strip().upper()
                amostra_ph = _redigir_host_opsec(
                    str(ph.get("amostra_evidencia") or ""),
                    limite=120,
                    colapsar_linhas=True,
                )

                eh_impacto_host = sev_ph in ("CRITICA", "ALTA") or cat_ev_ph == "IMPACTO_CONFIRMADO"
                tag_ph = "[HOST-LPE-VERIFICADO]" if eh_impacto_host else "[HOST-POSTURA-VERIFICADA]"
                prefixo_cod = "host_lpe_verificado" if eh_impacto_host else "host_postura_verificada"
                mitre_suf = f"/{mitre_ph}" if mitre_ph else ""
                al_ph = (
                    f"{tag_ph} {sonda_ph} ({cat_lpe_ph}{mitre_suf} | sev={sev_ph} | "
                    f"sha256={sha_ph[:16]}): {amostra_ph or 'evidencia verificada'}."
                )
                if al_ph not in alertas:
                    alertas.append(al_ph)

                peso_base_ph = _PESOS_SEVERIDADE_HOST_DECLARATIVO[sev_ph]
                peso_ph = round(min(peso_base_ph, max(0.0, _TETO_PESO_HOST_DECLARATIVO - peso_host_acum)), 4)
                if peso_ph > 0.0:
                    peso_host_acum = round(peso_host_acum + peso_ph, 4)
                    fatores.append((f"{prefixo_cod}:{sonda_ph}", peso_ph, al_ph))

        if postura.status_coleta in ("PERMISSION_DENIED", "INDISPONIVEL", "SEM_CREDENCIAL_SSH"):
            alertas.append(
                f"[POSTURA-INTERNA-{postura.status_coleta}] Análise interna indisponível/negada; "
                "correlação parcial apenas com dados externos."
            )

        # 4. Provas ativamente verificadas (`validacoes_ofensivas` -> IMPACTO_VERIFICADO)
        validacoes_norm = tuple(
            dict(v) for v in (validacoes_ofensivas or ()) if isinstance(v, Mapping)
        )
        provas_confirmadas = [
            v for v in validacoes_norm if bool(v.get("verificada", v.get("verificado", True)))
        ]
        peso_valid_acum = 0.0
        for idx_pv, pv in enumerate(provas_confirmadas):
            vetor_pv = str(pv.get("vetor") or pv.get("tipo") or "validacao").strip()
            ep_pv = str(pv.get("endpoint") or pv.get("alvo") or "").strip()
            cat_pv = str(pv.get("categoria_no") or "IMPACTO_CONFIRMADO").strip().upper()
            al_pv = f"[VALIDACAO-VERIFICADA] Prova controlada confirmada ({cat_pv}: {vetor_pv} em {ep_pv or 'alvo'})."
            if al_pv not in alertas:
                alertas.append(al_pv)
            peso_unit = 0.20 if cat_pv == "POC_VALIDADA" else 0.35
            teto_valid = 0.40 if cat_pv == "POC_VALIDADA" else 0.50
            peso_pv = round(min(peso_unit, max(0.0, teto_valid - peso_valid_acum)), 4)
            if peso_pv > 0.0:
                peso_valid_acum += peso_pv
                fatores.append((f"validacao_ofensiva:{idx_pv}", peso_pv, al_pv))

        # 5. Taxonomia explícita de certeza (`OBSERVACAO`, `EVIDENCIA_PASSIVA`, `IMPACTO_VERIFICADO`)
        #    e score desacoplado (Postura vs. Impacto) sem saturação prematura em 1.0000
        achados_classificados: List[Dict[str, str]] = []
        for al_txt in alertas:
            m_tag = re.match(r"^\[([^\]]+)\]", str(al_txt or "").strip())
            tag_al = m_tag.group(1) if m_tag else "ACHADO"
            achados_classificados.append(
                {
                    "certeza": classificar_certeza_achado(tag_al, al_txt),
                    "tag": tag_al,
                    "texto": str(al_txt),
                }
            )

        soma_obs = 0.0
        soma_evid = 0.0
        soma_imp = 0.0
        tem_exposicao_critica = False
        for cod_f, peso_f, desc_f in fatores:
            niv_f = classificar_certeza_achado(cod_f, desc_f)
            if niv_f == CERTEZA_IMPACTO_VERIFICADO:
                soma_imp += float(peso_f)
            elif niv_f == CERTEZA_EVIDENCIA_PASSIVA:
                soma_evid += float(peso_f)
            else:
                soma_obs += float(peso_f)
            if _eh_exposicao_critica_comprovada(cod_f, desc_f):
                tem_exposicao_critica = True

        tem_impacto_verificado = bool(provas_confirmadas) or soma_imp > 0.0
        # Faixa crítica (>= 0.85) reservada exclusivamente para IMPACTO_VERIFICADO ou exposição crítica comprovada
        if tem_impacto_verificado:
            teto_risco = 1.0
        elif tem_exposicao_critica:
            teto_risco = 0.90
        elif soma_evid > 0.0:
            teto_risco = 0.78
        else:
            teto_risco = 0.45

        soma_bruta = sum(float(peso) for _, peso, _ in fatores)
        fatores_finais: List[Tuple[str, float, str]] = list(fatores)
        if soma_bruta > teto_risco and soma_bruta > 0.0 and fatores_finais:
            escala = teto_risco / soma_bruta
            fatores_finais = [
                (cod_f, round(float(peso_f) * escala, 4), desc_f)
                for cod_f, peso_f, desc_f in fatores_finais
            ]
            soma_escalada = round(sum(p for _, p, _ in fatores_finais), 4)
            delta_round = round(teto_risco - soma_escalada, 4)
            if abs(delta_round) >= 0.0001:
                idx_maior = max(range(len(fatores_finais)), key=lambda i: fatores_finais[i][1])
                c_m, p_m, d_m = fatores_finais[idx_maior]
                fatores_finais[idx_maior] = (c_m, round(max(0.0, p_m + delta_round), 4), d_m)

        risco_score = round(min(teto_risco, max(0.0, sum(peso for _, peso, _ in fatores_finais))), 4)
        score_postura = round(min(0.45, max(0.0, soma_obs)), 4)
        score_impacto = round(
            min(1.0, max(0.0, soma_imp + (soma_evid if tem_exposicao_critica else min(0.55, soma_evid)))),
            4,
        )

        return ResultadoCorrelacao(
            expostos=tuple(expostos),
            loopback_ocultos=tuple(loopback_ocultos),
            filtrados=tuple(filtrados),
            nat_ou_efemeros=tuple(nat_ou_efemeros),
            alertas_hardening=tuple(alertas),
            fatores_risco=tuple(fatores_finais),
            risco_score=risco_score,
            validacoes_ofensivas=validacoes_norm,
            achados_classificados=tuple(achados_classificados),
            score_postura=score_postura,
            score_impacto=score_impacto,
            telemetria_declarativa=(
                dict(telemetria_declarativa)
                if isinstance(telemetria_declarativa, Mapping)
                else None
            ),
            session_id=str(session_id or "").strip(),
        )


_RE_CURL_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_RE_CURL_BEARER = re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)[^\s\"']+")
_RE_CURL_COOKIE_HDR = re.compile(r"(?i)((?:Cookie|Set-Cookie)\s*:\s*)([^\"'\r\n]+)")
_RE_CURL_SECRET_KV = re.compile(
    r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|session[_-]?id)\"?\s*[:=]\s*\"?)([^\"',\s&}\]]{3,})"
)
_RE_CURL_EMAIL = re.compile(r"\b([A-Za-z0-9._%+-]{2})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def sanitizar_comando_curl_opsec(cmd: str) -> str:
    """Aplica redação OPSEC (Regra 4) sobre comandos `curl` reprodutíveis antes de persistir no dossiê."""
    s = " ".join(str(cmd or "").split()).strip()
    if not s:
        return ""
    s = _RE_CURL_JWT.sub("[JWT_REDIGIDO]", s)
    s = _RE_CURL_BEARER.sub(r"\1[TOKEN_REDIGIDO]", s)

    def _red_cookie(m: re.Match[str]) -> str:
        pref = m.group(1)
        corpo = m.group(2)
        pares = [p.split("=", 1)[0].strip() for p in corpo.split(";") if "=" in p]
        if pares:
            return pref + "; ".join(f"{n}=[COOKIE_REDIGIDO]" for n in pares[:6])
        return pref + "[COOKIE_REDIGIDO]"

    s = _RE_CURL_COOKIE_HDR.sub(_red_cookie, s)
    s = _RE_CURL_SECRET_KV.sub(r"\1[REDIGIDO]", s)
    s = _RE_CURL_EMAIL.sub(r"\1***@\2", s)
    return s


def _classificar_ficha_redteam_prova(pv: Mapping[str, Any]) -> Tuple[str, int, str, str]:
    """
    Classifica genericamente severidade, impacto técnico e remediação de uma prova `IMPACTO_VERIFICADO`
    com base apenas em categoria e vetor declarativos (Regra 5 — zero acoplamento a alvo específico).
    """
    cat = str(pv.get("categoria_no", "POC_VALIDADA") or "POC_VALIDADA").strip().upper()
    vet = str(pv.get("vetor", "") or "").strip().lower()

    if any(tok in vet for tok in ("prometheus", "metric", "telemetria")):
        return (
            "ALTA" if cat == "IMPACTO_CONFIRMADO" else "MEDIA",
            1 if cat == "IMPACTO_CONFIRMADO" else 2,
            "Exposição não autenticada de métricas operacionais (Prometheus/OpenMetrics) revela contadores internos, rotas ativas, versões de runtime e padrões de uso da aplicação.",
            "Restringir o endpoint de métricas à interface de loopback/rede administrativa (ACL/firewall ou mTLS) e remover seu roteamento do proxy público.",
        )
    if any(tok in vet for tok in ("cookie", "sessao_sem_flags")):
        return (
            "MEDIA",
            2,
            "Cookies de sessão emitidos sem flags de proteção (`HttpOnly`/`Secure`) ampliam a superfície de sequestro de sessão em tráfego não cifrado ou execução de scripts no navegador.",
            "Configurar obrigatoriamente os atributos `HttpOnly`, `Secure` e `SameSite=Lax` (ou `Strict`) em todos os cookies de sessão emitidos pela aplicação.",
        )
    if any(tok in vet for tok in ("openapi", "swagger", "schema")):
        return (
            "MEDIA",
            2,
            "Publicação aberta do esquema OpenAPI/Swagger documenta integralmente contratos REST, parâmetros aceitos e modelos internos para enumeração automatizada.",
            "Desabilitar a exposição pública de documentação OpenAPI/Swagger em produção ou exigir autenticação administrativa com controle de acesso.",
        )
    if any(tok in vet for tok in ("diferencial", "diff", "recurso", "bola", "idor")):
        return (
            "ALTA" if cat == "IMPACTO_CONFIRMADO" else "MEDIA",
            1 if cat == "IMPACTO_CONFIRMADO" else 2,
            "Endpoint paramétrico responde de forma diferenciada por identificador de recurso sem validação restritiva de escopo/propriedade, expondo registros individuais a enumeração.",
            "Implementar verificação obrigatória de autorização no nível de objeto (BOLA/IDOR) validando o titular autenticado contra o recurso solicitado e substituir IDs sequenciais previsíveis por UUIDs.",
        )
    if any(tok in vet for tok in ("mass_assignment", "privilegio")):
        return (
            "ALTA",
            1,
            "Endpoint de cadastro ou atualização aceita atributos sensíveis de privilégio/papel fornecidos pelo cliente (Mass Assignment) sem filtragem de esquema.",
            "Implementar allowlist explícita (DTO/schema estrito) para campos editáveis no registro/perfil, descartando ou rejeitando atributos administrativos como role/isAdmin.",
        )
    if any(tok in vet for tok in ("evasao_filtro", "higiene_entrada", "normalizacao")):
        return (
            "ALTA" if cat == "IMPACTO_CONFIRMADO" else "MEDIA",
            1 if cat == "IMPACTO_CONFIRMADO" else 2,
            "Validação ativa detectou resposta de erro interno/parser a sintaxe anômala de entrada ou divergência de normalização em rota previamente bloqueada (403).",
            "Utilizar consultas parametrizadas/ORM seguro sem interpolação direta, suprimir detalhes internos de erro em produção e aplicar normalização canônica de path antes da checagem de ACL.",
        )
    if any(tok in vet for tok in ("sessao_autenticada", "fluxo_autenticacao", "auth", "token")):
        return (
            "ALTA" if cat == "IMPACTO_CONFIRMADO" else "MEDIA",
            1 if cat == "IMPACTO_CONFIRMADO" else 2,
            "Fluxo autenticado multi-step confirmado com emissão e reutilização de token de sessão sobre endpoint de API.",
            "Aplicar expiração curta de tokens, validação rigorosa de escopo/claims no backend e rotação/revogação explícita de sessões.",
        )
    if any(tok in vet for tok in ("api_rest", "json_publica", "api_")):
        return (
            "MEDIA",
            2,
            "Endpoint REST descoberto em ativos client-side retorna payload JSON estruturado sem exigir autenticação prévia, expondo dados da aplicação diretamente via HTTP.",
            "Revisar a matriz de controle de acesso do endpoint, exigir autenticação/autorização quando o dado não for estritamente público e aplicar paginação, filtragem de campos e rate limiting.",
        )
    if any(tok in vet for tok in ("canary", "loopback", "ssrf", "diag")):
        return (
            "CRITICA",
            0,
            "Validação controlada confirmou alcance direto a recurso interno/diagnóstico com evidência criptográfica verificada (SHA-256).",
            "Isolar endpoints de diagnóstico da superfície externa, validar destinos contra allowlist estrita (bloqueando loopback/RFC1918/metadata) e exigir autenticação forte.",
        )
    if cat == "IMPACTO_CONFIRMADO":
        return (
            "ALTA",
            1,
            "Comportamento de alto impacto confirmado ativamente com evidência criptográfica SHA-256 reproduzível.",
            "Aplicar validação rigorosa de entrada, controle de acesso por princípio de menor privilégio e monitoramento de regressão contínua.",
        )
    return (
        "MEDIA",
        2,
        "Evidência funcional validada ativamente por sonda declarativa com digest SHA-256.",
        "Revisar a configuração do endpoint afetado, restringir exposição desnecessária e adicionar teste automatizado de segurança no pipeline.",
    )


def _montar_comando_curl_reproducao(pv: Mapping[str, Any], alvo_padrao: str) -> str:
    """Constrói comando `curl` reprodutível e sanitizado (OPSEC Regra 4) para uma prova verificada."""
    metodo = str(pv.get("metodo_http", "GET") or "GET").strip().upper()
    if metodo not in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"):
        metodo = "GET"
    alvo_v = str(pv.get("alvo") or alvo_padrao or "127.0.0.1").strip()
    porta_v = int(pv.get("porta", 0) or 0)
    usar_tls = bool(pv.get("usar_tls", False)) or porta_v in (443, 8443, 9443)
    esquema = "https" if usar_tls else "http"
    endpoint = str(pv.get("endpoint", "/") or "/").strip()
    if not endpoint.startswith("/"):
        endpoint = "/" + endpoint
    host_url = f"[{alvo_v}]" if (":" in alvo_v and not alvo_v.startswith("[")) else alvo_v
    porta_suf = "" if (porta_v <= 0 or (usar_tls and porta_v == 443) or (not usar_tls and porta_v == 80)) else f":{porta_v}"
    url_alvo = f"{esquema}://{host_url}{porta_suf}{endpoint}"

    partes: List[str] = ["curl", "-i", "-sS"]
    if usar_tls:
        partes.append("-k")
    partes.extend(["-X", metodo])

    hdrs_raw = pv.get("headers_redigidos") or ()
    pares_hdr: List[Tuple[str, str]] = []
    if isinstance(hdrs_raw, Mapping):
        pares_hdr = [(str(k), str(v)) for k, v in hdrs_raw.items()]
    elif isinstance(hdrs_raw, (list, tuple)):
        for it in hdrs_raw:
            if isinstance(it, (list, tuple)) and len(it) >= 2:
                pares_hdr.append((str(it[0]), str(it[1])))
    for hk, hv in pares_hdr[:6]:
        hk_c = hk.replace('"', "").strip()
        hv_c = hv.replace('"', "'").strip()
        if hk_c and hv_c:
            partes.extend(["-H", f'"{hk_c}: {hv_c}"'])
    partes.append(f'"{url_alvo}"')
    return sanitizar_comando_curl_opsec(" ".join(partes))


def _construir_secao_relatorio_redteam(
    dossie: DossieServidorAlvo,
    provas_verif_md: Sequence[Mapping[str, Any]],
    provas_host_impacto_md: Sequence[Mapping[str, Any]] = (),
) -> List[str]:
    """Gera seção estruturada estilo Red Team / Bug Bounty (cobertura + fichas de reprodução OPSEC)."""
    bundles_set: List[str] = []
    rotas_spa_set: List[str] = []
    metodos_cont: Dict[str, int] = {"GET": 0, "POST": 0, "PUT": 0, "DELETE": 0, "PATCH": 0}
    outros_metodos: Dict[str, int] = {}

    for ep in dossie.superficie_externa:
        sw = ep.superficie_web_resumo if isinstance(ep.superficie_web_resumo, Mapping) else {}
        fp = sw.get("fluxo_profundo") if isinstance(sw.get("fluxo_profundo"), Mapping) else {}
        for b_js in (fp.get("bundles_js_analisados") or ()):
            bs = str(b_js or "").strip()
            if bs and bs not in bundles_set:
                bundles_set.append(bs)
        if not bundles_set:
            for sc in (sw.get("scripts_js") or ()):
                scs = str(sc or "").strip()
                if scs and scs.lower().endswith((".js", ".mjs", ".cjs")) and scs not in bundles_set:
                    bundles_set.append(scs)
        for rsp in (fp.get("rotas_spa") or ()):
            rs = str(rsp or "").strip()
            if rs and rs not in rotas_spa_set:
                rotas_spa_set.append(rs)
        for ej in (fp.get("endpoints_js") or ()):
            if isinstance(ej, Mapping):
                met = str(ej.get("metodo_inferido", "GET") or "GET").strip().upper()
                if met in metodos_cont:
                    metodos_cont[met] += 1
                else:
                    outros_metodos[met] = outros_metodos.get(met, 0) + 1
                orig_ej = str(ej.get("origem_pagina", "") or "").strip()
                if orig_ej.lower().endswith((".js", ".mjs", ".cjs")) and orig_ej not in bundles_set:
                    bundles_set.append(orig_ej)

    tel_decl = dossie.correlacao.telemetria_declarativa if isinstance(dossie.correlacao.telemetria_declarativa, Mapping) else {}
    res_hd_rt = (
        dossie.postura_interna.resumo_host_declarativo
        if isinstance(getattr(dossie.postura_interna, "resumo_host_declarativo", None), Mapping)
        else {}
    )
    sondas_exec = int(tel_decl.get("sondas_executadas", 0) or 0)
    if sondas_exec == 0:
        sondas_exec = int(res_hd_rt.get("sondas_executadas", 0) or 0)
    sondas_aprov = [str(s) for s in (tel_decl.get("sondas_aprovadas") or ()) if str(s).strip()]
    if not sondas_aprov:
        for ph_a in provas_host_impacto_md:
            nm_h = str(ph_a.get("sonda_id") or ph_a.get("endpoint_ou_sonda") or ph_a.get("vetor") or "").strip()
            if nm_h and nm_h not in sondas_aprov:
                sondas_aprov.append(nm_h)
        for pv_a in provas_verif_md:
            nm_w = str(pv_a.get("vetor") or pv_a.get("categoria") or pv_a.get("endpoint_ou_sonda") or "").strip()
            if nm_w and nm_w not in sondas_aprov:
                sondas_aprov.append(nm_w)
    receitas_pers = [
        str(s)
        for s in (tel_decl.get("receitas_persistidas") or tel_decl.get("sondas_sintetizadas_salvas") or ())
        if str(s).strip()
    ]
    sondas_sint_geradas = int(tel_decl.get("sondas_sintetizadas_geradas", 0) or 0)
    sondas_sint_aprov = [str(s) for s in (tel_decl.get("sondas_sintetizadas_aprovadas") or ()) if str(s).strip()]
    modelo_sint = str(tel_decl.get("modelo_sintetizador", "") or "").strip()
    if sondas_exec == 0 and (provas_verif_md or provas_host_impacto_md):
        sondas_exec = len({
            str(p.get("vetor") or p.get("endpoint_ou_sonda") or p.get("prova_id") or "")
            for p in provas_verif_md
        }) + len({
            str(p.get("sonda_id") or p.get("endpoint_ou_sonda") or p.get("prova_id") or "")
            for p in provas_host_impacto_md
        })

    metodos_resumo_partes = [f"{m}={metodos_cont[m]}" for m in ("GET", "POST", "PUT", "DELETE", "PATCH")]
    for m_ex, c_ex in sorted(outros_metodos.items()):
        metodos_resumo_partes.append(f"{m_ex}={c_ex}")
    total_eps_met = sum(metodos_cont.values()) + sum(outros_metodos.values())

    bundles_amostra = ", ".join(f"`{_sanitizar_celula_md(b, 48)}`" for b in bundles_set[:8])
    if len(bundles_set) > 8:
        bundles_amostra += f" (+{len(bundles_set) - 8})"
    rotas_spa_amostra = ", ".join(f"`{_sanitizar_celula_md(r, 48)}`" for r in rotas_spa_set[:10])
    if len(rotas_spa_set) > 10:
        rotas_spa_amostra += f" (+{len(rotas_spa_set) - 10})"

    det_sint_partes: List[str] = []
    if sondas_sint_geradas > 0 or sondas_sint_aprov:
        det_sint_partes.append(f"geradas=`{max(sondas_sint_geradas, len(sondas_sint_aprov))}`")
        det_sint_partes.append(f"aprovadas_na_rodada=`{len(sondas_sint_aprov)}`")
    if modelo_sint:
        det_sint_partes.append(f"modelo=`{_sanitizar_celula_md(modelo_sint, 48)}`")
    if receitas_pers:
        det_sint_partes.append(", ".join(f"`{_sanitizar_celula_md(s, 48)}`" for s in receitas_pers[:6]))
    elif not det_sint_partes:
        det_sint_partes.append("nenhuma nova receita persistida nesta sessão")
    sufixo_sint = f" ({' · '.join(det_sint_partes)})"

    linhas: List[str] = [
        "",
        "## Relatório Operacional & Reprodução (Red Team / Bug Bounty)",
        "",
        "### Cadeia de Execução & Cobertura",
        f"- **Bundles JS Analisados:** `{len(bundles_set)}`" + (f" ({bundles_amostra})" if bundles_amostra else ""),
        f"- **Rotas SPA Descobertas:** `{len(rotas_spa_set)}`" + (f" ({rotas_spa_amostra})" if rotas_spa_amostra else ""),
        f"- **Endpoints REST por Método HTTP (`{total_eps_met}` total):** `{', '.join(metodos_resumo_partes)}`",
        f"- **Sondas Declarativas Executadas:** `{sondas_exec}` | **Aprovadas:** `{len(sondas_aprov)}`"
        + (f" ({', '.join(f'`{_sanitizar_celula_md(s, 48)}`' for s in sondas_aprov[:8])})" if sondas_aprov else ""),
        f"- **Receitas Sintetizadas via Ollama Local:** `{len(receitas_pers)}`{sufixo_sint}",
        "",
        "### Fichas de Reprodução (`IMPACTO_VERIFICADO`)",
    ]

    if not provas_verif_md and not provas_host_impacto_md:
        linhas.append(
            "- Nenhum achado `IMPACTO_VERIFICADO` confirmado para emissão de ficha de reprodução (apenas evidências verificadas com SHA-256 são reportadas)."
        )
        return linhas

    fichas_ord = sorted(
        provas_verif_md,
        key=lambda pv: (
            _classificar_ficha_redteam_prova(pv)[1],
            str(pv.get("vetor", "")),
            str(pv.get("endpoint", "")),
        ),
    )

    for idx_f, pv in enumerate(fichas_ord[:12], start=1):
        sev, _, impacto, recomendacao = _classificar_ficha_redteam_prova(pv)
        vetor_s = _sanitizar_celula_md(pv.get("vetor") or pv.get("categoria") or "verificacao", 64)
        endpoint_s = _sanitizar_celula_md(pv.get("endpoint") or pv.get("endpoint_ou_sonda") or "/", 100)
        alvo_v = _sanitizar_celula_md(pv.get("alvo") or dossie.alvo_canonico, 64)
        porta_v = int(pv.get("porta", 0) or 0)
        esquema = "https" if (bool(pv.get("usar_tls", False)) or porta_v in (443, 8443, 9443)) else "http"
        ativo_fmt = f"{esquema}://{alvo_v}:{porta_v}{endpoint_s}" if porta_v > 0 else f"{esquema}://{alvo_v}{endpoint_s}"
        sha_pref = _sanitizar_celula_md(str(pv.get("evidencia_sha256", ""))[:16], 16)
        status_h = int(pv.get("status_http", 0) or 0)
        amostra_r = _sanitizar_celula_md(pv.get("canary_redigido") or pv.get("amostra_redigida") or "-", 90)
        curl_cmd = _montar_comando_curl_reproducao(pv, dossie.alvo_canonico)
        etapas_ex = pv.get("etapas_executadas") if isinstance(pv.get("etapas_executadas"), (list, tuple)) else ()

        linhas.extend([
            "",
            f"#### Achado V{idx_f:02d} — `{vetor_s}` em `{endpoint_s}`",
            f"- **Severidade Estimada:** `{sev}` | **Status:** `Confirmado (SHA-256: {sha_pref})` | **Ativo Afetado:** `{ativo_fmt}`",
            f"- **Evidência Observada (Regra 4):** HTTP `{status_h}` · Amostra redigida: `{amostra_r}`",
        ])
        if etapas_ex:
            cadeia_txt = " → ".join(f"`{_sanitizar_celula_md(str(e), 72)}`" for e in etapas_ex[:6])
            linhas.append(f"- **Cadeia Multi-Step Executada:** {cadeia_txt}")
        linhas.extend([
            "- **Comando de Reprodução (`curl` — Redigido OPSEC Regra 4):**",
            "```bash",
            curl_cmd,
            "```",
            f"- **Impacto Técnico:** {impacto}",
            f"- **Recomendação de Remediação:** {recomendacao}",
        ])

    if provas_host_impacto_md:
        try:
            from Core.motor_host_declarativo import redigir_evidencia_host_opsec as _redigir_host_rt
        except ImportError:
            from motor_host_declarativo import redigir_evidencia_host_opsec as _redigir_host_rt  # type: ignore

        fichas_host_ord = sorted(
            provas_host_impacto_md,
            key=lambda ph: (
                _ORDEM_SEVERIDADE_HOST_DECLARATIVO.get(
                    str(ph.get("severidade") or "MEDIA").strip().upper(), 2
                ),
                str(ph.get("sonda_id") or ph.get("endpoint_ou_sonda") or ph.get("vetor") or ""),
                str(ph.get("sha256_evidencia") or ph.get("evidencia_sha256") or ""),
            ),
        )
        for idx_h, ph in enumerate(fichas_host_ord[:12], start=1):
            sev_h = str(ph.get("severidade") or "ALTA").strip().upper()
            sonda_h = _sanitizar_celula_md(
                ph.get("sonda_id") or ph.get("endpoint_ou_sonda") or ph.get("vetor") or f"host_{idx_h}", 64
            )
            cat_h = _sanitizar_celula_md(ph.get("categoria_lpe") or ph.get("categoria") or "POSTURA_SISTEMA", 36)
            mitre_h = _sanitizar_celula_md(ph.get("tecnica_mitre") or "-", 16)
            alvo_h = _sanitizar_celula_md(ph.get("alvo") or dossie.alvo_canonico, 64)
            modo_h = _sanitizar_celula_md(ph.get("modo_execucao") or dossie.modo_interno, 24)
            sha_h = _sanitizar_celula_md(
                str(ph.get("sha256_evidencia") or ph.get("evidencia_sha256") or "")[:16], 16
            )
            amostra_h = _sanitizar_celula_md(
                _redigir_host_rt(
                    str(ph.get("amostra_evidencia") or ph.get("amostra_redigida") or "-"),
                    limite=140,
                    colapsar_linhas=True,
                ),
                140,
            )
            cmd_h = _redigir_host_rt(
                str(ph.get("comando_sanitizado") or "(sonda declarativa somente leitura)"),
                limite=200,
                colapsar_linhas=True,
            ).replace("```", "'''")
            linhas.extend([
                "",
                f"#### Achado H{idx_h:02d} — `{sonda_h}` (`{cat_h}`)",
                f"- **Severidade Estimada:** `{sev_h}` | **Status:** `Confirmado (SHA-256: {sha_h})` | **Ativo / Modo:** `{alvo_h}` (`{modo_h}`)",
                f"- **Técnica MITRE ATT&CK:** `{mitre_h}` | **Evidência Observada (Regra 4):** `{amostra_h}`",
                "- **Comando de Reprodução (Somente Leitura — Redigido OPSEC Regra 4):**",
                "```bash",
                cmd_h,
                "```",
                "- **Impacto Técnico:** Vetor local/remoto de escalação de privilégio ou exposição de postura confirmado por prova criptográfica SHA-256.",
                "- **Recomendação de Remediação:** Aplicar princípio do menor privilégio (restringir sudoers/SUID/capabilities/permissões graváveis e rotacionar/isolar segredos de ambiente).",
            ])

    return linhas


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
    *,
    cves_offline: Optional[Sequence[Any]] = None,
    incluir_grafo_mermaid: bool = True,
) -> str:
    """
    Formata `DossieServidorAlvo` em Obsidian Flavored Markdown válido (frontmatter YAML,
    `[[wikilinks]]`, callouts de risco, matriz Externa x Interna, fluxo web profundo,
    correlação CVE offline Regra 4 e Grafo de Superfície Mermaid sem alterações no SQLite).
    """
    corr = dossie.correlacao
    post = dossie.postura_interna
    alvo_safe = _sanitizar_segmento_arquivo(dossie.alvo_canonico, "servidor")
    data_iso = (
        str(dossie.criado_em).split()[0]
        if str(dossie.criado_em or "").strip()
        else datetime.now().strftime("%Y-%m-%d")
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
    ])
    if post.status_coleta == "SEM_CREDENCIAL_SSH":
        linhas.extend([
            "> [!tip] Coleta Interna Remota (Requisito Temporário --ssh)",
            f"> A varredura externa foi concluída automaticamente. Para coletar postura interna de `{_sanitizar_celula_md(dossie.alvo_canonico)}` (sockets, sshd, sysctl, MAC e integridade), reexecute com `--ssh usuario@{_sanitizar_celula_md(dossie.alvo_canonico)}`.",
            "",
        ])

    linhas.extend([
        "## 1. Postura Interna do Hospedeiro",
        f"- **SO / Kernel:** `{_sanitizar_celula_md(post.sistema_operacional or '?')}` — `{_sanitizar_celula_md(post.kernel or '?')}`",
        f"- **Usuário / Privilégios:** `{_sanitizar_celula_md(post.usuario_atual or '?')}` (`sudo_nopasswd={post.sudo_nopasswd}`)",
        f"- **Serviços / Timers:** `{len(post.servicos_systemd)} serviços ativos`, `{len(post.cron_e_timers)} cron/timers`",
        f"- **Firewall / Rede:** `{len(post.firewall_resumo)} regras`, `{len(post.vizinhos_rede)} vizinhos ARP`",
        f"- **Containers / SUID:** `{len(post.containers_resumo)} containers`, `{len(post.suid_e_caps)} SUID/caps`",
        f"- **Hardening SSH / Sysctl / MAC:** `{len(post.sshd_config_resumo)} diretivas sshd`, `{len(post.sysctl_hardening)} parâmetros sysctl`, `{len(post.mac_status)} sinais MAC`",
        f"- **Contas / Montagens / Integridade:** `{len(post.contas_privilegiadas)} contas/perms`, `{len(post.montagens_seguranca)} montagens/NFS`, `{len(post.integridade_host)} sinais de integridade`",
        f"- **Pacotes / Nginx / Configs Locais:** `{len(post.pacotes_versoes)} pacote(s)`, `{len(post.nginx_config_resumo)} item(ns) nginx`, `{len(post.configs_e_perms_locais)} achado(s) config/perm`",
        f"- **Latência Coleta Interna:** `{post.latencia_total_ms:.1f} ms`",
    ])
    if post.resumo_host_declarativo or post.provas_host_declarativas:
        r_hd = post.resumo_host_declarativo if isinstance(post.resumo_host_declarativo, Mapping) else {}
        tel_corr = corr.telemetria_declarativa if isinstance(corr.telemetria_declarativa, Mapping) else {}
        sondas_hd_exec = (
            int(r_hd.get("sondas_executadas", 0) or 0)
            or int(tel_corr.get("sondas_host_executadas", 0) or 0)
            or int(tel_corr.get("sondas_executadas", 0) or 0)
            or len(post.provas_host_declarativas)
        )
        linhas.extend([
            f"- **Motor Declarativo de Host (ADR-041):** `{sondas_hd_exec}` sonda(s) executada(s), "
            f"`{len(post.provas_host_declarativas)}` prova(s) verificada(s) SHA-256, "
            f"`{int(r_hd.get('sondas_bloqueadas_politica', 0))}` bloqueio(s) de política",
        ])
        if post.provas_host_declarativas:
            try:
                from Core.motor_host_declarativo import redigir_evidencia_host_opsec as _redigir_host_md
            except ImportError:
                from motor_host_declarativo import redigir_evidencia_host_opsec as _redigir_host_md  # type: ignore

            linhas.extend([
                "",
                "### Provas Declarativas de Host (Regra 4 — SHA-256 & OPSEC)",
                "| Sonda | Categoria LPE | Severidade | MITRE | SHA-256 Evidência | Amostra Redigida |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ])
            for ph in post.provas_host_declarativas[:16]:
                if isinstance(ph, Mapping):
                    sonda_lbl = ph.get("sonda_id") or ph.get("endpoint_ou_sonda") or ph.get("vetor") or ""
                    cat_lbl = ph.get("categoria_lpe") or ph.get("categoria") or ""
                    sha_lbl = str(ph.get("sha256_evidencia") or ph.get("evidencia_sha256") or "")[:16]
                    amostra_seg = _redigir_host_md(
                        str(ph.get("amostra_evidencia") or ph.get("amostra_redigida") or ""),
                        limite=120,
                        colapsar_linhas=True,
                    )
                    linhas.append(
                        f"| `{_sanitizar_celula_md(sonda_lbl, 48)}` | "
                        f"`{_sanitizar_celula_md(cat_lbl, 32)}` | "
                        f"**{_sanitizar_celula_md(ph.get('severidade', 'MEDIA'), 16)}** | "
                        f"`{_sanitizar_celula_md(ph.get('tecnica_mitre', '-'), 16)}` | "
                        f"`{_sanitizar_celula_md(sha_lbl, 20)}` | "
                        f"`{_sanitizar_celula_md(amostra_seg, 120)}` |"
                    )
        inv_react_md = r_hd.get("investigacao_react") if isinstance(r_hd.get("investigacao_react"), Mapping) else None
        if inv_react_md and inv_react_md.get("habilitado"):
            try:
                from Core.motor_host_declarativo import redigir_evidencia_host_opsec as _redigir_react_md
            except ImportError:
                from motor_host_declarativo import redigir_evidencia_host_opsec as _redigir_react_md  # type: ignore

            concl_r = _redigir_react_md(
                str(inv_react_md.get("conclusao_final") or ""),
                limite=240,
                colapsar_linhas=True,
            )
            linhas.extend([
                "",
                "### Investigação ReAct no Host (ADR-046)",
                f"- **Ciclo ReAct Host:** `{int(inv_react_md.get('passos_executados', 0))}/{int(inv_react_md.get('max_passos', 0))}` passo(s) executado(s), "
                f"parada=`{_sanitizar_celula_md(inv_react_md.get('motivo_parada', '-'), 40)}`, "
                f"modelo=`{_sanitizar_celula_md(inv_react_md.get('modelo_llm', '-') or '-', 48)}`, "
                f"bloqueios_politica=`{int(inv_react_md.get('bloqueios_politica', 0))}`, "
                f"duplicatas_bloqueadas=`{int(inv_react_md.get('duplicatas_bloqueadas', 0))}`",
            ])
            if concl_r:
                linhas.append(f"- **Conclusão Investigativa (OPSEC):** {_sanitizar_celula_md(concl_r, 240)}")
            passos_r_md = inv_react_md.get("passos") if isinstance(inv_react_md.get("passos"), list) else []
            if passos_r_md:
                linhas.extend([
                    "| Passo | Status | Comando | RC | Amostra Redigida |",
                    "| :--- | :--- | :--- | :--- | :--- |",
                ])
                for pr_m in passos_r_md[:12]:
                    if isinstance(pr_m, Mapping):
                        rc_m = pr_m.get("returncode")
                        rc_txt = "-" if rc_m is None else str(rc_m)
                        am_m = _redigir_react_md(
                            str(pr_m.get("amostra_saida") or pr_m.get("detalhe") or ""),
                            limite=110,
                            colapsar_linhas=True,
                        )
                        linhas.append(
                            f"| `{int(pr_m.get('passo', 0))}` | "
                            f"`{_sanitizar_celula_md(pr_m.get('status', ''), 28)}` | "
                            f"`{_sanitizar_celula_md(pr_m.get('comando_sanitizado', '-') or '-', 64)}` | "
                            f"`{rc_txt}` | "
                            f"`{_sanitizar_celula_md(am_m or '-', 110)}` |"
                        )
    linhas.extend([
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

    linhas.extend(["", "## Superfície Web Mapeada (WAHH 2e)"])
    eps_web = [
        ep for ep in dossie.superficie_externa
        if ep.superficie_web_resumo or ep.rotas_web_descobertas or ep.stack_web
    ]
    if eps_web:
        for ep in eps_web:
            sw = ep.superficie_web_resumo if isinstance(ep.superficie_web_resumo, Mapping) else {}
            modo_w = str(sw.get("modo_execucao", "COMPLETA"))
            testadas_w = int(sw.get("rotas_testadas", len(ep.rotas_web_descobertas)))
            rotas_det = sw.get("rotas_descobertas", ()) if isinstance(sw.get("rotas_descobertas"), Sequence) else ()
            linhas.extend([
                "",
                f"### Endpoint Web `{_sanitizar_celula_md(ep.proto)}/{int(ep.porta)}` (`{_sanitizar_celula_md(ep.servico or 'http')}`)",
                f"- **Modo / Rotas Testadas / Descobertas:** `{_sanitizar_celula_md(modo_w)}` | `{testadas_w}` testadas | `{len(ep.rotas_web_descobertas)}` rota(s)",
                f"- **Stack Web:** `{_sanitizar_celula_md(', '.join(ep.stack_web) if ep.stack_web else 'não identificada')}`",
                f"- **Arquivos Padrão:** `robots.txt={bool(sw.get('robots_txt_presente'))}`, `sitemap.xml={bool(sw.get('sitemap_xml_presente'))}`, `security.txt={bool(sw.get('security_txt_presente'))}`",
            ])
            if rotas_det:
                for rd in list(rotas_det)[:20]:
                    if isinstance(rd, Mapping):
                        cam = _sanitizar_celula_md(rd.get("caminho", "/"), 100)
                        st = int(rd.get("status_http", 0))
                        cat = _sanitizar_celula_md(rd.get("categoria", "superficie"), 40)
                        sens = " [SENSÍVEL]" if rd.get("sensivel") else ""
                        linhas.append(f"  - `{cam}` -> HTTP `{st}` (`{cat}`){sens}")
            elif ep.rotas_web_descobertas:
                for r_str in ep.rotas_web_descobertas[:20]:
                    linhas.append(f"  - `{_sanitizar_celula_md(r_str, 100)}`")
            forms_sw = sw.get("formularios", ()) if isinstance(sw.get("formularios"), Sequence) else ()
            if forms_sw:
                linhas.append(f"- **Formulários Detectados ({len(forms_sw)}):**")
                for frm in list(forms_sw)[:8]:
                    if isinstance(frm, Mapping):
                        flags_frm = []
                        if frm.get("tem_password"):
                            flags_frm.append("password")
                        if frm.get("tem_upload"):
                            flags_frm.append("upload")
                        suf = f" [{'/'.join(flags_frm)}]" if flags_frm else ""
                        linhas.append(
                            f"  - `{_sanitizar_celula_md(frm.get('metodo', 'GET'))} "
                            f"{_sanitizar_celula_md(frm.get('action', '/'), 100)}`{suf}"
                        )
            coms_sw = sw.get("comentarios_sensiveis", ()) if isinstance(sw.get("comentarios_sensiveis"), Sequence) else ()
            if coms_sw:
                linhas.append(f"- **Comentários HTML Sensíveis:** `{len(coms_sw)}` (ex.: `{_sanitizar_celula_md(coms_sw[0], 140)}`)")
            exts_ign = sw.get("links_externos_ignorados", ()) if isinstance(sw.get("links_externos_ignorados"), Sequence) else ()
            if exts_ign:
                linhas.append(f"- **Links Externos Ignorados (Scope Pinning):** `{len(exts_ign)}`")
            fp_sw = sw.get("fluxo_profundo") if isinstance(sw.get("fluxo_profundo"), Mapping) else None
            if fp_sw:
                eps_js = fp_sw.get("endpoints_js") if isinstance(fp_sw.get("endpoints_js"), Sequence) else ()
                params_fp = fp_sw.get("parametros_entrada") if isinstance(fp_sw.get("parametros_entrada"), Sequence) else ()
                coms_fp = fp_sw.get("comentarios_dev") if isinstance(fp_sw.get("comentarios_dev"), Sequence) else ()
                refs_css = fp_sw.get("referencias_css") if isinstance(fp_sw.get("referencias_css"), Sequence) else ()
                segs_fp = fp_sw.get("segredos_redigidos") if isinstance(fp_sw.get("segredos_redigidos"), Sequence) else ()
                refs_int = fp_sw.get("referencias_loopback_ou_internas") if isinstance(fp_sw.get("referencias_loopback_ou_internas"), Sequence) else ()
                linhas.extend([
                    "",
                    "#### Análise Profunda (Fluxo HTML/CSS/JS, Parâmetros & Tokens Redigidos)",
                    f"- **Páginas Analisadas em RAM (0 pacotes extras):** `{int(fp_sw.get('paginas_analisadas', 0))}` | "
                    f"**Endpoints JS:** `{len(eps_js)}` | **Parâmetros:** `{len(params_fp)}` | "
                    f"**Comentários Dev:** `{len(coms_fp)}` | **Tokens Redigidos:** `{len(segs_fp)}`",
                ])
                if eps_js:
                    linhas.append("- **Endpoints/APIs Ocultos em JS:**")
                    for ej in list(eps_js)[:12]:
                        if isinstance(ej, Mapping):
                            q_p = ej.get("parametros_query") or ()
                            q_s = f" params=`{','.join(str(x) for x in q_p)}`" if q_p else ""
                            linhas.append(
                                f"  - `{_sanitizar_celula_md(ej.get('metodo_inferido', 'GET'))} "
                                f"{_sanitizar_celula_md(ej.get('rota', ''), 120)}` "
                                f"(via `{_sanitizar_celula_md(ej.get('contexto', 'js'))}` em `{_sanitizar_celula_md(ej.get('origem_pagina', '/'))}`{q_s})"
                            )
                if params_fp:
                    amostra_p = [
                        f"`{_sanitizar_celula_md(p.get('nome', ''))}` ({_sanitizar_celula_md(p.get('tipo_campo', ''))}/{_sanitizar_celula_md(p.get('origem', ''))})"
                        for p in list(params_fp)[:12]
                        if isinstance(p, Mapping)
                    ]
                    if amostra_p:
                        linhas.append("- **Parâmetros de Entrada:** " + ", ".join(amostra_p))
                if segs_fp:
                    linhas.append("- **Tokens/Segredos Expostos (Redigidos — Regra 4/OPSEC):**")
                    for sg in list(segs_fp)[:10]:
                        if isinstance(sg, Mapping):
                            linhas.append(
                                f"  - **{sg.get('severidade', 'ALTA')}** `{_sanitizar_celula_md(sg.get('tipo', 'TOKEN'))}` "
                                f"(`{_sanitizar_celula_md(sg.get('chave_contexto', ''))}` em `{_sanitizar_celula_md(sg.get('origem_pagina', '/'))}`): "
                                f"`{_sanitizar_celula_md(sg.get('valor_redigido', '***'))}` "
                                f"(len=`{int(sg.get('tamanho', 0))}`, sha256=`{_sanitizar_celula_md(sg.get('sha256_prefix', ''))}`)"
                            )
                if coms_fp:
                    linhas.append("- **Comentários de Desenvolvedor (HTML/JS/CSS):**")
                    for cf in list(coms_fp)[:6]:
                        if isinstance(cf, Mapping):
                            linhas.append(
                                f"  - `[{_sanitizar_celula_md(cf.get('linguagem', 'html'))}/{_sanitizar_celula_md(cf.get('categoria', 'dev'))}]` "
                                f"{_sanitizar_celula_md(cf.get('trecho', ''), 150)}"
                            )
                if refs_css:
                    linhas.append(
                        f"- **Referências CSS/SourceMaps ({len(refs_css)}):** "
                        + ", ".join(f"`{_sanitizar_celula_md(r, 80)}`" for r in list(refs_css)[:6])
                    )
                if refs_int:
                    linhas.append(
                        f"- **Referências Internas/Loopback ({len(refs_int)}):** "
                        + ", ".join(f"`{_sanitizar_celula_md(r, 90)}`" for r in list(refs_int)[:6])
                    )
    else:
        linhas.append("- Nenhuma superfície web HTTP/HTTPS mapeada neste dossiê.")

    try:
        from Core.base_cve_offline import BaseCVEOffline
        from Core.grafo_superficie import construir_grafo_superficie
    except ImportError:
        from base_cve_offline import BaseCVEOffline  # type: ignore
        from grafo_superficie import construir_grafo_superficie  # type: ignore

    matches_cve_md = (
        BaseCVEOffline.correlacionar_dossie_em_memoria(dossie)
        if cves_offline is None
        else tuple(cves_offline)
    )

    linhas.extend(["", "## Correlação de Versões & CVEs Offline (Regra 4 — Zero Alucinação)"])
    if matches_cve_md:
        linhas.extend([
            "| CVE | Produto | Versão Detectada | Porta | CVSS | Severidade | Confiança | Origem |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for mc in matches_cve_md[:30]:
            mc_d = mc.to_dict() if hasattr(mc, "to_dict") else dict(mc)
            p_mc = int(mc_d.get("porta", 0) or 0)
            p_lbl = f"{mc_d.get('proto', 'tcp')}/{p_mc}" if p_mc > 0 else "local"
            linhas.append(
                f"| `{_sanitizar_celula_md(mc_d.get('cve_id', ''))}` | "
                f"`{_sanitizar_celula_md(mc_d.get('produto', ''))}` | "
                f"`{_sanitizar_celula_md(mc_d.get('versao_detectada', ''))}` | "
                f"`{p_lbl}` | `{float(mc_d.get('cvss_v3', 0.0)):.1f}` | "
                f"**{_sanitizar_celula_md(mc_d.get('severidade', 'MEDIA'))}** | "
                f"`{_sanitizar_celula_md(mc_d.get('confianca_match', 'EXATA_UPSTREAM'))}` | "
                f"`{_sanitizar_celula_md(mc_d.get('origem_evidencia', ''))}` |"
            )
    else:
        linhas.append(
            "- Nenhum match verificável na base CVE offline para os banners/versões coletados neste dossiê (Regra 4 — zero alucinação)."
        )

    provas_verif_md = [
        pv
        for pv in (getattr(corr, "validacoes_ofensivas", ()) or ())
        if isinstance(pv, Mapping)
        and pv.get("verificada") is True
        and str(pv.get("evidencia_sha256", "") or "").strip()
    ]
    provas_host_impacto_md = sorted(
        [
            ph
            for ph in (getattr(post, "provas_host_declarativas", ()) or ())
            if isinstance(ph, Mapping)
            and ph.get("verificada") is True
            and _RE_SHA256_64HEX.fullmatch(
                str(ph.get("sha256_evidencia") or ph.get("evidencia_sha256") or "").strip()
            )
            and (
                str(ph.get("severidade") or "").strip().upper() in ("CRITICA", "ALTA")
                or str(ph.get("categoria_evidencia") or "").strip().upper() == "IMPACTO_CONFIRMADO"
            )
        ],
        key=lambda ph: (
            _ORDEM_SEVERIDADE_HOST_DECLARATIVO.get(
                str(ph.get("severidade") or "MEDIA").strip().upper(), 2
            ),
            str(ph.get("sonda_id") or ph.get("endpoint_ou_sonda") or ph.get("vetor") or ""),
            str(ph.get("sha256_evidencia") or ph.get("evidencia_sha256") or ""),
        ),
    )
    linhas.extend(["", "## Validação Controlada & Impacto Verificado (Regra 4)"])
    if provas_verif_md:
        linhas.extend([
            "| Categoria | Vetor | Endpoint | Canary Redigido | SHA-256 Evidência | HTTP |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for pv in provas_verif_md[:12]:
            linhas.append(
                f"| **{_sanitizar_celula_md(pv.get('categoria_no') or pv.get('categoria') or 'POC_VALIDADA')}** | "
                f"`{_sanitizar_celula_md(pv.get('vetor') or pv.get('categoria') or pv.get('endpoint_ou_sonda') or '', 60)}` | "
                f"`{_sanitizar_celula_md(pv.get('endpoint') or pv.get('endpoint_ou_sonda') or '', 90)}` | "
                f"`{_sanitizar_celula_md(pv.get('canary_redigido') or pv.get('amostra_redigida') or '-', 48)}` | "
                f"`{_sanitizar_celula_md(str(pv.get('evidencia_sha256', ''))[:16])}` | "
                f"`{int(pv.get('status_http', 0) or 0)}` |"
            )
    if provas_host_impacto_md:
        try:
            from Core.motor_host_declarativo import redigir_evidencia_host_opsec as _redigir_host_imp
        except ImportError:
            from motor_host_declarativo import redigir_evidencia_host_opsec as _redigir_host_imp  # type: ignore

        if provas_verif_md:
            linhas.append("")
        linhas.extend([
            "| Categoria | Sonda Host / Vetor | Severidade | MITRE | SHA-256 Evidência | Amostra Redigida |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for ph in provas_host_impacto_md[:12]:
            sonda_imp = ph.get("sonda_id") or ph.get("endpoint_ou_sonda") or ph.get("vetor") or ""
            amostra_h_seg = _redigir_host_imp(
                str(ph.get("amostra_evidencia") or ph.get("amostra_redigida") or ""),
                limite=120,
                colapsar_linhas=True,
            )
            linhas.append(
                f"| **HOST_LPE_VERIFICADO** | "
                f"`{_sanitizar_celula_md(sonda_imp, 56)}` | "
                f"**{_sanitizar_celula_md(str(ph.get('severidade', 'ALTA')).upper(), 16)}** | "
                f"`{_sanitizar_celula_md(ph.get('tecnica_mitre', '-'), 16)}` | "
                f"`{_sanitizar_celula_md(str(ph.get('sha256_evidencia') or ph.get('evidencia_sha256') or '')[:16])}` | "
                f"`{_sanitizar_celula_md(amostra_h_seg, 120)}` |"
            )
    if not provas_verif_md and not provas_host_impacto_md:
        linhas.append(
            "- Nenhuma validação de impacto confirmada neste dossiê (Regra 4 — somente evidências criptográficas verificadas são promovidas)."
        )

    linhas.extend(
        _construir_secao_relatorio_redteam(
            dossie,
            provas_verif_md,
            provas_host_impacto_md=provas_host_impacto_md,
        )
    )

    if incluir_grafo_mermaid:
        grafo_md = construir_grafo_superficie(dossie, cves_offline=matches_cve_md)
        linhas.extend([
            "",
            "## Grafo de Fluxo & Superfície de Ataque (Mermaid)",
            "",
            "```mermaid",
            grafo_md.renderizar_mermaid(direcao="LR", max_nos=48),
            "```",
        ])

    res_cert = corr.resumo_certeza()
    linhas.extend([
        "",
        "## 3. Alertas de Hardening, Certeza & Fatores de Risco",
        f"- **Taxonomia de Certeza:** `IMPACTO_VERIFICADO={res_cert[CERTEZA_IMPACTO_VERIFICADO]}` · "
        f"`EVIDENCIA_PASSIVA={res_cert[CERTEZA_EVIDENCIA_PASSIVA]}` · "
        f"`OBSERVACAO={res_cert[CERTEZA_OBSERVACAO]}` | "
        f"`score_postura={corr.score_postura:.4f}` · `score_impacto={corr.score_impacto:.4f}`",
    ])
    if corr.alertas_hardening:
        for al in corr.alertas_hardening:
            certeza_al = classificar_certeza_achado("", al)
            linhas.append(f"- `[{certeza_al}]` `{_sanitizar_celula_md(al, 240)}`")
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
    *,
    cves_offline: Optional[Sequence[Any]] = None,
    incluir_grafo_mermaid: bool = True,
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

    conteudo = formatar_dossie_obsidian_md(
        dossie,
        tags_extras=tags_extras,
        cves_offline=cves_offline,
        incluir_grafo_mermaid=incluir_grafo_mermaid,
    )
    with open(destino, "w", encoding="utf-8", newline="\n") as f:
        f.write(conteudo)
    return destino


_DDL_DOSSIE_SERVIDORES_ALVO_15_COLS: str = """
CREATE TABLE IF NOT EXISTS dossie_servidores_alvo (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    alvo_canonico           TEXT    NOT NULL,
    modo_interno            TEXT    NOT NULL DEFAULT 'INDISPONIVEL',
    host_ssh                TEXT    NOT NULL DEFAULT '',
    status_externo          TEXT    NOT NULL DEFAULT 'OK',
    status_interno          TEXT    NOT NULL DEFAULT 'INDISPONIVEL',
    superficie_externa_json TEXT    NOT NULL CHECK(json_valid(superficie_externa_json)),
    postura_interna_json    TEXT    NOT NULL CHECK(json_valid(postura_interna_json)),
    correlacao_json         TEXT    NOT NULL CHECK(json_valid(correlacao_json)),
    sintese_llm             TEXT    NOT NULL DEFAULT '',
    modelo_llm              TEXT    NOT NULL DEFAULT '',
    risco_score             REAL    NOT NULL DEFAULT 0.0,
    paranoia_media          REAL    NOT NULL DEFAULT 0.0,
    passos_executados       INTEGER NOT NULL DEFAULT 0,
    criado_em               TEXT    NOT NULL
)
"""


def garantir_tabela_dossie_servidores_alvo(gw: Any) -> None:
    """Garante idempotentemente a tabela `dossie_servidores_alvo` (exatamente 15 colunas)."""
    with gw.transacao_escrita() as conn:
        conn.execute(_DDL_DOSSIE_SERVIDORES_ALVO_15_COLS)


def salvar_dossie_servidor_wal(
    gw: Any,
    dossie: DossieServidorAlvo,
    *,
    session_id: str = "",
) -> int:
    """Persiste `DossieServidorAlvo` em SQLite WAL preservando o schema canônico de 15 colunas."""
    garantir_tabela_dossie_servidores_alvo(gw)
    sup_json = json.dumps([e.to_dict() for e in dossie.superficie_externa], ensure_ascii=False)
    post_json = json.dumps(dossie.postura_interna.to_dict(), ensure_ascii=False)
    corr_dict = dossie.correlacao.to_dict()
    if session_id and not corr_dict.get("session_id"):
        corr_dict["session_id"] = str(session_id)
    corr_json = json.dumps(corr_dict, ensure_ascii=False)
    criado = str(dossie.criado_em or datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    def _ins(conn: Any) -> int:
        cur = conn.execute(
            """
            INSERT INTO dossie_servidores_alvo (
                alvo_canonico, modo_interno, host_ssh, status_externo, status_interno,
                superficie_externa_json, postura_interna_json, correlacao_json,
                sintese_llm, modelo_llm, risco_score, paranoia_media, passos_executados,
                criado_em
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(dossie.alvo_canonico),
                str(dossie.modo_interno),
                str(dossie.host_ssh),
                str(dossie.status_externo),
                str(dossie.status_interno),
                sup_json,
                post_json,
                corr_json,
                str(dossie.sintese_llm),
                str(dossie.modelo_llm),
                float(dossie.risco_score),
                float(dossie.paranoia_media),
                int(dossie.passos_executados),
                criado,
            ),
        )
        return int(cur.lastrowid)

    with gw.transacao_escrita() as conn:
        return _ins(conn)


def obter_dossie_servidor_wal(gw: Any, dossie_id: int) -> Optional[DossieServidorAlvo]:
    """Lê e reconstrói `DossieServidorAlvo` a partir de `dossie_servidores_alvo` (15 colunas)."""
    row = gw.executar_leitura(
        lambda conn: conn.execute(
            """
            SELECT id, alvo_canonico, modo_interno, host_ssh, status_externo, status_interno,
                   superficie_externa_json, postura_interna_json, correlacao_json,
                   sintese_llm, modelo_llm, risco_score, paranoia_media, passos_executados, criado_em
            FROM dossie_servidores_alvo WHERE id = ?
            """,
            (int(dossie_id),),
        ).fetchone()
    )
    if row is None:
        return None
    sup_raw = json.loads(row[6] or "[]")
    post_raw = json.loads(row[7] or "{}")
    corr_raw = json.loads(row[8] or "{}")
    return DossieServidorAlvo(
        id=int(row[0]),
        alvo_canonico=str(row[1]),
        modo_interno=str(row[2]),
        host_ssh=str(row[3]),
        status_externo=str(row[4]),
        status_interno=str(row[5]),
        superficie_externa=tuple(EndpointExterno.from_dict(x) for x in sup_raw if isinstance(x, Mapping)),
        postura_interna=PosturaInternaSnapshot.from_dict(post_raw if isinstance(post_raw, Mapping) else {}),
        correlacao=ResultadoCorrelacao.from_dict(corr_raw if isinstance(corr_raw, Mapping) else {}),
        sintese_llm=str(row[9] or ""),
        modelo_llm=str(row[10] or ""),
        risco_score=float(row[11] or 0.0),
        paranoia_media=float(row[12] or 0.0),
        passos_executados=int(row[13] or 0),
        criado_em=str(row[14] or ""),
    )
