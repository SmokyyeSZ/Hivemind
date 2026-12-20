"""
Sentinela de Vigília Residente da Colônia HIVEMIND (ADR-038).

Responsabilidades:
- Monitoramento 100% passivo do ecossistema local sem root e compatível com Arch Hardened
  (`yama.ptrace_scope=1`, `io_uring_disabled=2`, `UMask=0077`):
  - Leitura direta de `/proc/net/tcp`, `/proc/net/tcp6` e `/proc/net/arp` (zero `fork/exec`, `< 1 ms`);
  - Leitura opcional da Docker Engine API via `/var/run/docker.sock` (`http.client.HTTPConnection`
    sobre `socket.AF_UNIX`) com degradação graciosa se o socket estiver ausente ou sem permissão;
- Detecção determinística de deltas entre ciclos (`NOVA_PORTA_LISTEN`, `PORTA_ENCERRADA`,
  `CONTAINER_LAB_DETECTADO`, `CONTAINER_ENCERRADO`, `ANOMALIA_CONEXOES_TCP`, `NOVO_VIZINHO_ARP`,
  `VIZINHO_ARP_REMOVIDO`);
- Persistência estritamente isolada do banco SQLite (`ZERO` escrita no `hivemind.db`, zero
  contenção `SQLITE_BUSY`):
  - Snapshot atômico em `Artefatos_Lab/vigilia_estado.json` (`.part` no mesmo diretório +
    `os.replace`, permissão `0600`);
  - Log rotacionado de eventos em `Logs_Operacionais/vigilia_eventos.jsonl` (`0600`, redação
    OPSEC Regra 4);
- Footprint mínimo (`< 26 MB` RSS): 100% Python `stdlib`, zero import de `sqlite3`, `MotherMind`,
  motores `ml_*` ou adaptadores LLM;
- Zero ação ofensiva automática: apenas observa, registra deltas e fornece contexto passivo
  read-only para `status --vivo` e para o `DespachanteCirurgico`.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import http.client
import json
import logging
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

logger = logging.getLogger("Hivemind.SentinelaVigilia")

VERSAO_ESQUEMA_VIGILIA: str = "adr-038.v1"
INTERVALO_PADRAO_S: float = 5.0
MAX_BYTES_LOG_PADRAO: int = 2 * 1024 * 1024
MAX_BACKUPS_LOG_PADRAO: int = 3
LIMIAR_CONEXOES_TCP_ABSOLUTO_PADRAO: int = 128
LIMIAR_DELTA_CONEXOES_TCP_PADRAO: int = 32
LIMITE_ULTIMOS_EVENTOS_SNAPSHOT: int = 20
MAX_BYTES_RESPOSTA_DOCKER: int = 1024 * 1024
NOME_UNIT_SYSTEMD: str = "hivemind-vigilia.service"

RAIZ_PROJETO: Path = Path(__file__).resolve().parent.parent
CAMINHO_ESTADO_PADRAO: Path = RAIZ_PROJETO / "Artefatos_Lab" / "vigilia_estado.json"
CAMINHO_LOG_EVENTOS_PADRAO: Path = RAIZ_PROJETO / "Logs_Operacionais" / "vigilia_eventos.jsonl"
CAMINHO_PID_PADRAO: Path = RAIZ_PROJETO / "Artefatos_Lab" / "sentinela_vigilia.pid"

CAMINHO_PROC_NET_TCP_PADRAO: Path = Path("/proc/net/tcp")
CAMINHO_PROC_NET_TCP6_PADRAO: Path = Path("/proc/net/tcp6")
CAMINHO_PROC_NET_ARP_PADRAO: Path = Path("/proc/net/arp")
CAMINHO_DOCKER_SOCK_PADRAO: Path = Path("/var/run/docker.sock")

EVENTOS_VIGILIA_VALIDOS = frozenset(
    {
        "NOVA_PORTA_LISTEN",
        "PORTA_ENCERRADA",
        "CONTAINER_LAB_DETECTADO",
        "CONTAINER_ENCERRADO",
        "ANOMALIA_CONEXOES_TCP",
        "NOVO_VIZINHO_ARP",
        "VIZINHO_ARP_REMOVIDO",
    }
)

# Redação OPSEC autocontida (Regra 4) — sem importar módulos pesados da colônia
_RE_JWT_REDACAO = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_RE_BEARER_REDACAO = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_RE_COOKIE_INLINE_REDACAO = re.compile(r"(?i)((?:set-)?cookie\"?\s*[:=]\s*\"?)([^\"'\r\n}]{3,})")
_RE_SEGREDO_KV_REDACAO = re.compile(
    r"(?i)(\"?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|jwt|private[_-]?key)\"?\s*[:=]\s*\"?)([^\"',\s}\]]{4,})(\"?)?"
)
_RE_EMAIL_REDACAO = re.compile(r"\b([A-Za-z0-9._%+-]{2})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_RE_CHAVES_NUVEM_REDACAO = re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b")
_CHAVES_DICT_SENSIVEIS: Tuple[str, ...] = (
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "private_key",
    "credential",
)


def _agora_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso_utc(texto: str) -> Optional[datetime]:
    s = str(texto or "").strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(s[:26], fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def redigir_texto_opsec_vigilia(texto: str, limite: int = 240) -> str:
    """Aplica redação OPSEC (Regra 4) sobre textos antes de gravar snapshots ou eventos."""
    s = " ".join(str(texto or "").split()).strip()
    if not s:
        return ""
    s = _RE_JWT_REDACAO.sub("[JWT_REDIGIDO]", s)
    s = _RE_BEARER_REDACAO.sub(r"\1 [TOKEN_REDIGIDO]", s)
    s = _RE_COOKIE_INLINE_REDACAO.sub(r"\1[COOKIE_REDIGIDO]", s)
    s = _RE_SEGREDO_KV_REDACAO.sub(lambda m: f"{m.group(1)}[REDIGIDO]{m.group(3) or ''}", s)
    s = _RE_CHAVES_NUVEM_REDACAO.sub("[CHAVE_REDIGIDA]", s)
    s = _RE_EMAIL_REDACAO.sub(r"\1***@\2", s)
    if len(s) > limite:
        return s[: max(8, limite - 3)] + "..."
    return s


def redigir_estrutura_opsec_vigilia(obj: Any, *, limite_str: int = 240) -> Any:
    """Aplica redação OPSEC recursiva (Regra 4) em estruturas JSON de vigília."""
    if isinstance(obj, str):
        return redigir_texto_opsec_vigilia(obj, limite=limite_str)
    if isinstance(obj, Mapping):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            kl = ks.lower()
            if any(tok in kl for tok in _CHAVES_DICT_SENSIVEIS):
                out[ks] = "[REDIGIDO]" if v not in (None, "") else v
            else:
                out[ks] = redigir_estrutura_opsec_vigilia(v, limite_str=limite_str)
        return out
    if isinstance(obj, (list, tuple)):
        return [redigir_estrutura_opsec_vigilia(it, limite_str=limite_str) for it in obj]
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return redigir_texto_opsec_vigilia(str(obj), limite=limite_str)


def obter_rss_mb_processo(pid: Optional[int] = None) -> Optional[float]:
    """Lê `VmRSS` diretamente de `/proc/<pid>/status` em Python puro (zero `psutil`, zero `fork/exec`)."""
    pid_alvo = int(pid) if pid is not None else os.getpid()
    if pid_alvo <= 0:
        return None
    caminho = Path(f"/proc/{pid_alvo}/status")
    if not caminho.is_file():
        return None
    try:
        with open(caminho, "r", encoding="utf-8", errors="replace") as fh:
            for linha in fh:
                if linha.startswith("VmRSS:"):
                    partes = linha.split()
                    if len(partes) >= 2 and partes[1].isdigit():
                        return round(int(partes[1]) / 1024.0, 2)
                    break
    except OSError as exc:
        logger.debug("[VIGILIA] Falha ao ler VmRSS de PID=%s: %s", pid_alvo, exc)
    return None


def _garantir_diretorio_restrito(diretorio: Path) -> None:
    if not diretorio.exists():
        diretorio.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(diretorio, 0o700)
        except OSError as exc:
            logger.debug("[VIGILIA] chmod 0700 ignorado em %s: %s", diretorio, exc)


def gravar_json_atomico_0600(caminho: Path | str, dados: Mapping[str, Any]) -> Path:
    """Grava JSON redigido OPSEC de forma atômica (`.part` no mesmo diretório + `os.replace`, `0600`)."""
    destino = Path(caminho)
    _garantir_diretorio_restrito(destino.parent)
    dados_seg = redigir_estrutura_opsec_vigilia(dict(dados), limite_str=320)
    payload = (json.dumps(dados_seg, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    part_path = destino.parent / f".{destino.name}.{os.getpid()}.{time.monotonic_ns()}.part"
    fd: Optional[int] = None
    try:
        fd = os.open(str(part_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fd = None
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(part_path, 0o600)
        except OSError as exc_ch:
            logger.debug("[VIGILIA] chmod 0600 ignorado em %s: %s", part_path, exc_ch)
        os.replace(str(part_path), str(destino))
        try:
            os.chmod(destino, 0o600)
        except OSError as exc_ch2:
            logger.debug("[VIGILIA] chmod 0600 final ignorado em %s: %s", destino, exc_ch2)
    except OSError:
        if fd is not None:
            try:
                os.close(fd)
            except OSError as exc_cl:
                logger.debug("[VIGILIA] Fechamento fd após erro ignorado: %s", exc_cl)
        try:
            if part_path.exists():
                part_path.unlink()
        except OSError as exc_un:
            logger.debug("[VIGILIA] Limpeza .part ignorada: %s", exc_un)
        raise
    return destino


def _gravar_texto_atomico_0600(caminho: Path | str, texto: str) -> Path:
    destino = Path(caminho)
    _garantir_diretorio_restrito(destino.parent)
    payload = str(texto).encode("utf-8")
    part_path = destino.parent / f".{destino.name}.{os.getpid()}.{time.monotonic_ns()}.part"
    fd: Optional[int] = None
    try:
        fd = os.open(str(part_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fd = None
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(part_path, 0o600)
        except OSError as exc_ch:
            logger.debug("[VIGILIA] chmod 0600 ignorado em %s: %s", part_path, exc_ch)
        os.replace(str(part_path), str(destino))
        try:
            os.chmod(destino, 0o600)
        except OSError as exc_ch2:
            logger.debug("[VIGILIA] chmod 0600 final ignorado em %s: %s", destino, exc_ch2)
    except OSError:
        if fd is not None:
            try:
                os.close(fd)
            except OSError as exc_cl:
                logger.debug("[VIGILIA] Fechamento fd texto ignorado: %s", exc_cl)
        try:
            if part_path.exists():
                part_path.unlink()
        except OSError as exc_un:
            logger.debug("[VIGILIA] Limpeza .part texto ignorada: %s", exc_un)
        raise
    return destino


def anexar_eventos_jsonl_rotacionado(
    log_path: Path | str,
    eventos: Sequence[Mapping[str, Any]],
    *,
    max_bytes: int = MAX_BYTES_LOG_PADRAO,
    max_backups: int = MAX_BACKUPS_LOG_PADRAO,
) -> int:
    """Anexa eventos OPSEC-redigidos em JSONL com rotação automática por tamanho e permissão `0600`."""
    if not eventos:
        return 0
    destino = Path(log_path)
    _garantir_diretorio_restrito(destino.parent)

    linhas_bytes: List[bytes] = []
    for ev in eventos:
        ev_seg = redigir_estrutura_opsec_vigilia(dict(ev), limite_str=280)
        linhas_bytes.append(
            (json.dumps(ev_seg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        )
    bloco = b"".join(linhas_bytes)
    teto_bytes = max(256, int(max_bytes))
    n_backups = max(1, int(max_backups))

    if destino.is_file():
        try:
            tam_atual = destino.stat().st_size
        except OSError:
            tam_atual = 0
        if tam_atual > 0 and (tam_atual + len(bloco)) > teto_bytes:
            for idx in range(n_backups, 0, -1):
                src = destino if idx == 1 else Path(f"{destino}.{idx - 1}")
                dst = Path(f"{destino}.{idx}")
                if src.is_file():
                    if idx == n_backups and dst.exists():
                        try:
                            dst.unlink()
                        except OSError as exc_rm:
                            logger.debug("[VIGILIA] Remoção backup antigo ignorada: %s", exc_rm)
                    os.replace(str(src), str(dst))
                    try:
                        os.chmod(dst, 0o600)
                    except OSError as exc_cm:
                        logger.debug("[VIGILIA] chmod backup ignorado: %s", exc_cm)

    fd = os.open(str(destino), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "ab") as fh:
        fh.write(bloco)
        fh.flush()
        os.fsync(fh.fileno())
    try:
        os.chmod(destino, 0o600)
    except OSError as exc_cl:
        logger.debug("[VIGILIA] chmod 0600 JSONL ignorado: %s", exc_cl)
    return len(linhas_bytes)


# ---------------------------------------------------------------------------
# 1. Sensores Passivos Ultra-Leves (/proc/net + /var/run/docker.sock)
# ---------------------------------------------------------------------------

def _classificar_escopo_ip(ip: str) -> Tuple[str, bool, bool]:
    """Retorna `(escopo_bind, loopback_estrito, acessivel_loopback)`."""
    s = str(ip or "").strip().lower()
    if s.startswith("127.") or s == "::1" or s.startswith("::ffff:127."):
        return "loopback", True, True
    if s in ("0.0.0.0", "::", "::ffff:0.0.0.0"):
        return "wildcard", False, True
    return "interface", False, False


def _normalizar_alvo_loopback(ip: str, porta: int) -> str:
    s = str(ip or "").strip()
    if s in ("0.0.0.0", "", "::ffff:0.0.0.0"):
        return f"127.0.0.1:{int(porta)}"
    if s.startswith("::ffff:"):
        return f"{s[7:]}:{int(porta)}"
    if s == "::":
        return f"[::1]:{int(porta)}"
    if ":" in s:
        return f"[{s}]:{int(porta)}"
    return f"{s}:{int(porta)}"


def decodificar_endereco_proc_tcp(addr_hex: str, ipv6: bool = False) -> Tuple[str, int]:
    """Decodifica `HHHHHHHH:PPPP` (`/proc/net/tcp`) ou 32-hex+porta (`/proc/net/tcp6`)."""
    bruto = str(addr_hex or "").strip()
    if ":" not in bruto:
        raise ValueError(f"Endereço /proc/net inválido: {addr_hex!r}")
    ip_hex, porta_hex = bruto.split(":", 1)
    porta = int(porta_hex, 16)
    if ipv6:
        if len(ip_hex) != 32:
            raise ValueError(f"Endereço IPv6 /proc/net/tcp6 inválido: {addr_hex!r}")
        palavras = [int(ip_hex[i : i + 8], 16) for i in range(0, 32, 8)]
        raw_ip = struct.pack("=4I", *palavras)
        ip = socket.inet_ntop(socket.AF_INET6, raw_ip)
    else:
        if len(ip_hex) != 8:
            raise ValueError(f"Endereço IPv4 /proc/net/tcp inválido: {addr_hex!r}")
        raw_ip = struct.pack("=I", int(ip_hex, 16))
        ip = socket.inet_ntop(socket.AF_INET, raw_ip)
    return ip, porta


def ler_sensor_proc_tcp(
    caminho: Path | str = CAMINHO_PROC_NET_TCP_PADRAO,
    *,
    ipv6: bool = False,
) -> Dict[str, Any]:
    """Lê `/proc/net/tcp` ou `/proc/net/tcp6` sem `fork/exec`, extraindo sockets `0A` (LISTEN) e `01` (ESTABLISHED)."""
    t0 = time.perf_counter()
    proto = "tcp6" if ipv6 else "tcp"
    arq = Path(caminho)
    if not arq.is_file():
        return {
            "disponivel": False,
            "protocolo": proto,
            "latencia_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "portas_listen": [],
            "conexoes_estabelecidas_total": 0,
            "conexoes_estabelecidas_loopback": 0,
            "conexoes_estabelecidas_externas": 0,
            "erro": "arquivo_ausente",
        }

    portas_listen: List[Dict[str, Any]] = []
    vistas: set[Tuple[str, int, str]] = set()
    estab_total = 0
    estab_loop = 0
    estab_ext = 0
    try:
        with open(arq, "r", encoding="utf-8", errors="replace") as fh:
            next(fh, None)  # cabeçalho
            for linha in fh:
                cols = linha.split()
                if len(cols) < 4:
                    continue
                estado = cols[3].upper()
                if estado == "0A":
                    try:
                        ip_loc, porta_loc = decodificar_endereco_proc_tcp(cols[1], ipv6=ipv6)
                    except ValueError as exc_d:
                        logger.debug("[VIGILIA] Linha %s inválida ignorada: %s", proto, exc_d)
                        continue
                    chave = (ip_loc, porta_loc, proto)
                    if chave in vistas:
                        continue
                    vistas.add(chave)
                    escopo, loop_estrito, acess_loop = _classificar_escopo_ip(ip_loc)
                    uid = int(cols[7]) if len(cols) > 7 and cols[7].isdigit() else -1
                    inode = str(cols[9]) if len(cols) > 9 else ""
                    portas_listen.append(
                        {
                            "ip": ip_loc,
                            "porta": int(porta_loc),
                            "protocolo": proto,
                            "escopo_bind": escopo,
                            "loopback_estrito": loop_estrito,
                            "acessivel_loopback": acess_loop,
                            "alvo_loopback": _normalizar_alvo_loopback(ip_loc, porta_loc) if acess_loop else "",
                            "uid": uid,
                            "inode": inode,
                        }
                    )
                elif estado == "01":
                    estab_total += 1
                    try:
                        ip_loc, _ = decodificar_endereco_proc_tcp(cols[1], ipv6=ipv6)
                        ip_rem, _ = decodificar_endereco_proc_tcp(cols[2], ipv6=ipv6)
                        _, loc_loop, _ = _classificar_escopo_ip(ip_loc)
                        _, rem_loop, _ = _classificar_escopo_ip(ip_rem)
                        if loc_loop and rem_loop:
                            estab_loop += 1
                        else:
                            estab_ext += 1
                    except ValueError:
                        estab_ext += 1
    except OSError as exc:
        return {
            "disponivel": False,
            "protocolo": proto,
            "latencia_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "portas_listen": [],
            "conexoes_estabelecidas_total": 0,
            "conexoes_estabelecidas_loopback": 0,
            "conexoes_estabelecidas_externas": 0,
            "erro": redigir_texto_opsec_vigilia(str(exc), limite=120),
        }

    portas_listen.sort(key=lambda item: (int(item["porta"]), str(item["ip"]), str(item["protocolo"])))
    return {
        "disponivel": True,
        "protocolo": proto,
        "latencia_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "portas_listen": portas_listen,
        "conexoes_estabelecidas_total": estab_total,
        "conexoes_estabelecidas_loopback": estab_loop,
        "conexoes_estabelecidas_externas": estab_ext,
        "erro": None,
    }


def ler_sensor_proc_arp(caminho: Path | str = CAMINHO_PROC_NET_ARP_PADRAO) -> Dict[str, Any]:
    """Lê tabela ARP local em `/proc/net/arp` ignorando entradas incompletas (`0x0`/MAC zerado)."""
    t0 = time.perf_counter()
    arq = Path(caminho)
    if not arq.is_file():
        return {
            "disponivel": False,
            "latencia_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "vizinhos": [],
            "erro": "arquivo_ausente",
        }
    vizinhos: List[Dict[str, str]] = []
    vistos: set[Tuple[str, str, str]] = set()
    try:
        with open(arq, "r", encoding="utf-8", errors="replace") as fh:
            next(fh, None)  # cabeçalho
            for linha in fh:
                cols = linha.split()
                if len(cols) < 6:
                    continue
                ip, flags, mac, iface = cols[0], cols[2], cols[3].lower(), cols[5]
                if flags == "0x0" or mac == "00:00:00:00:00:00":
                    continue
                chave = (ip, mac, iface)
                if chave in vistos:
                    continue
                vistos.add(chave)
                vizinhos.append(
                    {
                        "ip": ip,
                        "mac": mac,
                        "flags": flags,
                        "interface": iface,
                    }
                )
    except OSError as exc:
        return {
            "disponivel": False,
            "latencia_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "vizinhos": [],
            "erro": redigir_texto_opsec_vigilia(str(exc), limite=120),
        }
    vizinhos.sort(key=lambda item: (item["interface"], item["ip"]))
    return {
        "disponivel": True,
        "latencia_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "vizinhos": vizinhos,
        "erro": None,
    }


class _ConexaoHTTPUnix(http.client.HTTPConnection):
    """Conexão `http.client.HTTPConnection` nativa sobre `socket.AF_UNIX` (100% stdlib)."""

    def __init__(self, socket_path: str, timeout: float = 1.5) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = str(socket_path)

    def connect(self) -> None:
        if not hasattr(socket, "AF_UNIX"):
            raise OSError("AF_UNIX indisponível nesta plataforma")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


def ler_sensor_docker_unix(
    socket_path: Path | str = CAMINHO_DOCKER_SOCK_PADRAO,
    *,
    timeout_s: float = 1.5,
) -> Dict[str, Any]:
    """Consulta passivamente `GET /containers/json` via Unix socket Docker com degradação graciosa."""
    t0 = time.perf_counter()
    sock_p = Path(socket_path)
    if not sock_p.exists():
        return {
            "disponivel": False,
            "motivo": "socket_ausente",
            "latencia_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "containers": [],
            "erro": None,
        }

    conn: Optional[_ConexaoHTTPUnix] = None
    try:
        conn = _ConexaoHTTPUnix(str(sock_p), timeout=max(0.2, float(timeout_s)))
        conn.request(
            "GET",
            "/containers/json",
            headers={"Host": "localhost", "Accept": "application/json", "Connection": "close"},
        )
        resp = conn.getresponse()
        raw = resp.read(MAX_BYTES_RESPOSTA_DOCKER).decode("utf-8", errors="replace")
        if resp.status != 200:
            return {
                "disponivel": False,
                "motivo": f"http_{resp.status}",
                "latencia_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                "containers": [],
                "erro": f"Docker HTTP {resp.status}",
            }
        itens = json.loads(raw) if raw else []
        if not isinstance(itens, list):
            itens = []
    except PermissionError as exc_p:
        return {
            "disponivel": False,
            "motivo": "sem_permissao",
            "latencia_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "containers": [],
            "erro": redigir_texto_opsec_vigilia(str(exc_p), limite=120),
        }
    except FileNotFoundError:
        return {
            "disponivel": False,
            "motivo": "socket_ausente",
            "latencia_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "containers": [],
            "erro": None,
        }
    except (OSError, http.client.HTTPException, ValueError, TypeError) as exc:
        return {
            "disponivel": False,
            "motivo": "erro_leitura",
            "latencia_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "containers": [],
            "erro": redigir_texto_opsec_vigilia(str(exc), limite=120),
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError as exc_cl:
                logger.debug("[VIGILIA] Fechamento socket Docker ignorado: %s", exc_cl)

    containers: List[Dict[str, Any]] = []
    for item in itens:
        if not isinstance(item, Mapping):
            continue
        cid = str(item.get("Id") or "").strip()[:12]
        nomes = item.get("Names") if isinstance(item.get("Names"), list) else []
        nome_raw = str(nomes[0] if nomes else cid).lstrip("/")
        nome = redigir_texto_opsec_vigilia(nome_raw, limite=80)
        imagem = redigir_texto_opsec_vigilia(str(item.get("Image") or ""), limite=120)
        estado = str(item.get("State") or "").strip().lower()[:32]
        status_txt = redigir_texto_opsec_vigilia(str(item.get("Status") or ""), limite=80)
        try:
            criado_ts = int(item.get("Created") or 0)
        except (TypeError, ValueError):
            criado_ts = 0

        portas_norm: List[Dict[str, Any]] = []
        alvos_loop: List[str] = []
        vistos_p: set[Tuple[str, int, int, str]] = set()
        for p_item in (item.get("Ports") or []):
            if not isinstance(p_item, Mapping):
                continue
            pub_raw = p_item.get("PublicPort")
            priv_raw = p_item.get("PrivatePort")
            if pub_raw is None:
                continue
            try:
                pub_p = int(pub_raw)
                priv_p = int(priv_raw) if priv_raw is not None else pub_p
            except (TypeError, ValueError):
                continue
            ip_p = str(p_item.get("IP") or "0.0.0.0").strip()
            tipo_p = str(p_item.get("Type") or "tcp").strip().lower()
            chave_p = (ip_p, pub_p, priv_p, tipo_p)
            if chave_p in vistos_p:
                continue
            vistos_p.add(chave_p)
            portas_norm.append(
                {
                    "ip": ip_p,
                    "porta_publica": pub_p,
                    "porta_privada": priv_p,
                    "tipo": tipo_p,
                }
            )
            _, _, acess_l = _classificar_escopo_ip(ip_p)
            if acess_l and tipo_p == "tcp":
                alvo_l = _normalizar_alvo_loopback(ip_p, pub_p)
                if alvo_l not in alvos_loop:
                    alvos_loop.append(alvo_l)

        portas_norm.sort(key=lambda x: (x["porta_publica"], x["ip"]))
        containers.append(
            {
                "id_curto": cid,
                "nome": nome,
                "imagem": imagem,
                "estado": estado,
                "status_texto": status_txt,
                "criado_ts": criado_ts,
                "portas": portas_norm,
                "alvos_loopback": sorted(alvos_loop),
            }
        )

    containers.sort(key=lambda c: (-int(c["criado_ts"]), str(c["nome"])))
    return {
        "disponivel": True,
        "motivo": "ok",
        "latencia_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "containers": containers,
        "erro": None,
    }


# ---------------------------------------------------------------------------
# 2. Ciclo de Vigília, Detecção de Deltas & Snapshot Atômico Zero-WAL
# ---------------------------------------------------------------------------

def _correlacionar_ecossistemas_loopback(
    portas_listen: Sequence[Mapping[str, Any]],
    containers: Sequence[Mapping[str, Any]],
    *,
    agora_iso: str,
    deteccoes_previas: Mapping[str, str],
) -> List[Dict[str, Any]]:
    """Correlaciona passivamente portas em escuta e containers publicados em loopback (Regra 5 agnóstica)."""
    portas_tcp_loop: Dict[int, Mapping[str, Any]] = {}
    for p in portas_listen:
        if bool(p.get("acessivel_loopback")):
            porta_i = int(p.get("porta", 0) or 0)
            if porta_i > 0 and porta_i not in portas_tcp_loop:
                portas_tcp_loop[porta_i] = p

    ecossistemas: List[Dict[str, Any]] = []
    alvos_vistos: set[str] = set()
    portas_cobertas_docker: set[int] = set()

    for c in containers:
        for p_dk in (c.get("portas") or []):
            if not isinstance(p_dk, Mapping):
                continue
            if str(p_dk.get("tipo") or "tcp").lower() != "tcp":
                continue
            ip_p = str(p_dk.get("ip") or "0.0.0.0")
            pub_p = int(p_dk.get("porta_publica", 0) or 0)
            if pub_p <= 0:
                continue
            _, _, acess_l = _classificar_escopo_ip(ip_p)
            if not acess_l:
                continue
            alvo = _normalizar_alvo_loopback(ip_p, pub_p)
            if alvo in alvos_vistos:
                continue
            alvos_vistos.add(alvo)
            portas_cobertas_docker.add(pub_p)
            origem = "docker+tcp" if pub_p in portas_tcp_loop else "docker"
            ecossistemas.append(
                {
                    "alvo": alvo,
                    "ip": "127.0.0.1" if ip_p in ("0.0.0.0", "127.0.0.1", "") else ip_p,
                    "porta": pub_p,
                    "origem": origem,
                    "container_nome": str(c.get("nome") or ""),
                    "container_id": str(c.get("id_curto") or ""),
                    "imagem": str(c.get("imagem") or ""),
                    "primeira_deteccao_em": str(deteccoes_previas.get(alvo) or agora_iso),
                }
            )

    for p in portas_listen:
        if not bool(p.get("acessivel_loopback")):
            continue
        porta_i = int(p.get("porta", 0) or 0)
        if porta_i <= 0 or porta_i in portas_cobertas_docker:
            continue
        alvo = str(p.get("alvo_loopback") or _normalizar_alvo_loopback(str(p.get("ip") or "127.0.0.1"), porta_i))
        if alvo in alvos_vistos:
            continue
        alvos_vistos.add(alvo)
        ecossistemas.append(
            {
                "alvo": alvo,
                "ip": str(p.get("ip") or "127.0.0.1"),
                "porta": porta_i,
                "origem": "tcp_loopback",
                "container_nome": "",
                "container_id": "",
                "imagem": "",
                "primeira_deteccao_em": str(deteccoes_previas.get(alvo) or agora_iso),
            }
        )

    # Prioriza ecossistemas com container primeiro (mais recentes primeiro), depois TCP loopback puro
    dock_grp = sorted(
        [e for e in ecossistemas if e["origem"].startswith("docker")],
        key=lambda e: (e["primeira_deteccao_em"], -int(e["porta"])),
        reverse=True,
    )
    tcp_grp = sorted(
        [e for e in ecossistemas if not e["origem"].startswith("docker")],
        key=lambda e: (e["primeira_deteccao_em"], -int(e["porta"])),
        reverse=True,
    )
    return dock_grp + tcp_grp


def projetar_sinais_ambientais_vigilia(
    snapshot: Mapping[str, Any],
    eventos: Sequence[Mapping[str, Any]] = (),
) -> List[Dict[str, Any]]:
    """
    Projeta o estado passivo de `SentinelaVigilia` (`vigilia_estado.json` + deltas) em
    registros estigmérgicos ambientais canônicos (100% stdlib, zero `sqlite3`) para
    ingestão em `hivemind_cortex.db :: estigmergia_sinais` pela `MemoriaColetiva`.

    Cada registro contém:
      - `escopo`: `"ambiente:local"`
      - `categoria`: `"servico_local" | "container_lab" | "anomalia_rede" | "vizinho_rede"`
      - `chave`: identificador determinístico estável
      - `conteudo`: metadados redigidos OPSEC (Regra 4)
      - `intensidade`, `taxa_evaporacao_h`, `remover` (`True` para recursos encerrados)
    """
    sinais: List[Dict[str, Any]] = []
    chaves_ativas: set[Tuple[str, str]] = set()
    rede = snapshot.get("rede") if isinstance(snapshot.get("rede"), Mapping) else {}
    portas_l = rede.get("portas_listen") if isinstance(rede.get("portas_listen"), list) else []
    containers = snapshot.get("containers") if isinstance(snapshot.get("containers"), list) else []
    vizinhos = rede.get("vizinhos_arp") if isinstance(rede.get("vizinhos_arp"), list) else []

    for p in portas_l[:48]:
        if not isinstance(p, Mapping):
            continue
        ip_p = str(p.get("ip") or "127.0.0.1").strip()
        porta_i = int(p.get("porta", 0) or 0)
        proto_p = str(p.get("protocolo") or "tcp").strip().lower()
        if porta_i <= 0:
            continue
        chv = f"listen:{proto_p}:{ip_p}:{porta_i}"
        chaves_ativas.add(("servico_local", chv))
        sinais.append(
            {
                "escopo": "ambiente:local",
                "categoria": "servico_local",
                "chave": chv,
                "conteudo": redigir_estrutura_opsec_vigilia(
                    {
                        "ip": ip_p,
                        "porta": porta_i,
                        "protocolo": proto_p,
                        "escopo_bind": str(p.get("escopo_bind") or ""),
                        "alvo_loopback": str(p.get("alvo_loopback") or ""),
                    },
                    limite_str=160,
                ),
                "intensidade": 0.90 if bool(p.get("acessivel_loopback")) else 0.70,
                "taxa_evaporacao_h": 0.25,
                "remover": False,
            }
        )

    for c in containers[:24]:
        if not isinstance(c, Mapping):
            continue
        cid = str(c.get("id_curto") or "").strip()
        cnome = str(c.get("nome") or cid).strip().lstrip("/")
        if not cnome:
            continue
        chv = f"container:{cnome}"
        chaves_ativas.add(("container_lab", chv))
        sinais.append(
            {
                "escopo": "ambiente:local",
                "categoria": "container_lab",
                "chave": chv,
                "conteudo": redigir_estrutura_opsec_vigilia(
                    {
                        "id_curto": cid,
                        "nome": cnome,
                        "imagem": str(c.get("imagem") or ""),
                        "estado": str(c.get("estado") or ""),
                        "alvos_loopback": list(c.get("alvos_loopback") or [])[:6],
                    },
                    limite_str=180,
                ),
                "intensidade": 0.95,
                "taxa_evaporacao_h": 0.20,
                "remover": False,
            }
        )

    for v in vizinhos[:16]:
        if not isinstance(v, Mapping):
            continue
        ip_v = str(v.get("ip") or "").strip()
        iface_v = str(v.get("interface") or "net").strip()
        if not ip_v:
            continue
        chv = f"arp:{iface_v}:{ip_v}"
        chaves_ativas.add(("vizinho_rede", chv))
        sinais.append(
            {
                "escopo": "ambiente:local",
                "categoria": "vizinho_rede",
                "chave": chv,
                "conteudo": redigir_estrutura_opsec_vigilia(
                    {"ip": ip_v, "interface": iface_v}, limite_str=120
                ),
                "intensidade": 0.55,
                "taxa_evaporacao_h": 0.35,
                "remover": False,
            }
        )

    evs_fontes = list(eventos) if eventos else list(snapshot.get("ultimos_eventos") or [])
    for ev in evs_fontes[-20:]:
        if not isinstance(ev, Mapping):
            continue
        tipo = str(ev.get("tipo") or "").upper()
        dados = ev.get("dados") if isinstance(ev.get("dados"), Mapping) else {}
        if tipo == "PORTA_ENCERRADA":
            ip_e = str(dados.get("ip") or "127.0.0.1").strip()
            porta_e = int(dados.get("porta", 0) or 0)
            proto_e = str(dados.get("protocolo") or "tcp").strip().lower()
            chv_e = f"listen:{proto_e}:{ip_e}:{porta_e}"
            if porta_e > 0 and ("servico_local", chv_e) not in chaves_ativas:
                sinais.append(
                    {
                        "escopo": "ambiente:local",
                        "categoria": "servico_local",
                        "chave": chv_e,
                        "conteudo": {"motivo": "PORTA_ENCERRADA"},
                        "intensidade": 0.0,
                        "taxa_evaporacao_h": 2.0,
                        "remover": True,
                    }
                )
        elif tipo == "CONTAINER_ENCERRADO":
            cnome_e = str(dados.get("nome") or dados.get("id_curto") or "").strip().lstrip("/")
            chv_ce = f"container:{cnome_e}"
            if cnome_e and ("container_lab", chv_ce) not in chaves_ativas:
                sinais.append(
                    {
                        "escopo": "ambiente:local",
                        "categoria": "container_lab",
                        "chave": chv_ce,
                        "conteudo": {"motivo": "CONTAINER_ENCERRADO"},
                        "intensidade": 0.0,
                        "taxa_evaporacao_h": 2.0,
                        "remover": True,
                    }
                )
        elif tipo == "ANOMALIA_CONEXOES_TCP":
            sinais.append(
                {
                    "escopo": "ambiente:local",
                    "categoria": "anomalia_rede",
                    "chave": "tcp_estabelecidas:pico",
                    "conteudo": redigir_estrutura_opsec_vigilia(dict(dados), limite_str=160),
                    "intensidade": 1.20,
                    "taxa_evaporacao_h": 0.50,
                    "remover": False,
                }
            )
    return sinais


class SentinelaVigilia:
    """
    Organismo residente 100% passivo de observação de rede/containers (ADR-038).

    Nunca abre nem escreve em `hivemind.db`; grava exclusivamente em `vigilia_estado.json`
    (atômico, `0600`) e `vigilia_eventos.jsonl` (rotacionado, `0600`, OPSEC Regra 4).
    """

    def __init__(
        self,
        *,
        estado_path: Optional[Path | str] = None,
        log_path: Optional[Path | str] = None,
        pid_path: Optional[Path | str] = None,
        proc_net_tcp: Path | str = CAMINHO_PROC_NET_TCP_PADRAO,
        proc_net_tcp6: Path | str = CAMINHO_PROC_NET_TCP6_PADRAO,
        proc_net_arp: Path | str = CAMINHO_PROC_NET_ARP_PADRAO,
        docker_sock: Path | str = CAMINHO_DOCKER_SOCK_PADRAO,
        intervalo_s: float = INTERVALO_PADRAO_S,
        max_bytes_log: int = MAX_BYTES_LOG_PADRAO,
        max_backups_log: int = MAX_BACKUPS_LOG_PADRAO,
        limiar_conexoes_tcp_absoluto: int = LIMIAR_CONEXOES_TCP_ABSOLUTO_PADRAO,
        limiar_delta_conexoes_tcp: int = LIMIAR_DELTA_CONEXOES_TCP_PADRAO,
        timeout_docker_s: float = 1.5,
        hidratar_estado_anterior: bool = True,
        on_deltas_callback: Optional[Callable[[Sequence[Mapping[str, Any]], Mapping[str, Any]], None]] = None,
    ) -> None:
        self.estado_path = Path(estado_path) if estado_path is not None else CAMINHO_ESTADO_PADRAO
        self.log_path = Path(log_path) if log_path is not None else CAMINHO_LOG_EVENTOS_PADRAO
        self.pid_path = Path(pid_path) if pid_path is not None else CAMINHO_PID_PADRAO
        self.proc_net_tcp = Path(proc_net_tcp)
        self.proc_net_tcp6 = Path(proc_net_tcp6)
        self.proc_net_arp = Path(proc_net_arp)
        self.docker_sock = Path(docker_sock)
        self.intervalo_s = max(0.2, float(intervalo_s))
        self.max_bytes_log = max(256, int(max_bytes_log))
        self.max_backups_log = max(1, int(max_backups_log))
        self.limiar_conexoes_tcp_absoluto = max(2, int(limiar_conexoes_tcp_absoluto))
        self.limiar_delta_conexoes_tcp = max(2, int(limiar_delta_conexoes_tcp))
        self.timeout_docker_s = max(0.2, float(timeout_docker_s))
        self._on_deltas_callback = on_deltas_callback

        self._iniciado_mono = time.monotonic()
        self._iniciado_iso = _agora_utc_iso()
        self._ciclos_executados = 0
        self._parar_evento = threading.Event()
        self._estado_anterior: Optional[Dict[str, Any]] = None
        self._ultimos_eventos: List[Dict[str, Any]] = []
        self._deteccoes_previas: Dict[str, str] = {}

        if hidratar_estado_anterior and self.estado_path.is_file():
            self._hidratar_snapshot_disco()

    def _hidratar_snapshot_disco(self) -> None:
        try:
            bruto = json.loads(self.estado_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(bruto, dict) and isinstance(bruto.get("rede"), dict):
                self._estado_anterior = bruto
                evs = bruto.get("ultimos_eventos")
                if isinstance(evs, list):
                    self._ultimos_eventos = [dict(e) for e in evs if isinstance(e, Mapping)][
                        -LIMITE_ULTIMOS_EVENTOS_SNAPSHOT:
                    ]
                for ec in (bruto.get("ecossistemas_loopback") or []):
                    if isinstance(ec, Mapping) and ec.get("alvo") and ec.get("primeira_deteccao_em"):
                        self._deteccoes_previas[str(ec["alvo"])] = str(ec["primeira_deteccao_em"])
        except (OSError, json.JSONDecodeError, TypeError) as exc:
            logger.debug("[VIGILIA] Snapshot anterior ignorado na hidratação: %s", exc)

    def coletar_leitura_sensores(self) -> Dict[str, Any]:
        """Executa uma leitura passiva completa de todos os sensores configurados."""
        agora_iso = _agora_utc_iso()
        tcp4 = ler_sensor_proc_tcp(self.proc_net_tcp, ipv6=False)
        tcp6 = ler_sensor_proc_tcp(self.proc_net_tcp6, ipv6=True)
        arp = ler_sensor_proc_arp(self.proc_net_arp)
        dk = ler_sensor_docker_unix(self.docker_sock, timeout_s=self.timeout_docker_s)

        portas_listen = [*tcp4["portas_listen"], *tcp6["portas_listen"]]
        portas_listen.sort(key=lambda item: (int(item["porta"]), str(item["ip"]), str(item["protocolo"])))
        portas_loopback = [p for p in portas_listen if bool(p.get("acessivel_loopback"))]

        estab_total = int(tcp4["conexoes_estabelecidas_total"]) + int(tcp6["conexoes_estabelecidas_total"])
        estab_loop = int(tcp4["conexoes_estabelecidas_loopback"]) + int(tcp6["conexoes_estabelecidas_loopback"])
        estab_ext = int(tcp4["conexoes_estabelecidas_externas"]) + int(tcp6["conexoes_estabelecidas_externas"])

        containers = list(dk["containers"])
        ecossistemas = _correlacionar_ecossistemas_loopback(
            portas_listen,
            containers,
            agora_iso=agora_iso,
            deteccoes_previas=self._deteccoes_previas,
        )
        self._deteccoes_previas = {
            str(e["alvo"]): str(e["primeira_deteccao_em"])
            for e in ecossistemas
            if e.get("alvo")
        }

        return {
            "coletado_em": agora_iso,
            "sensores": {
                "proc_net_tcp": {
                    "disponivel": bool(tcp4["disponivel"]),
                    "latencia_ms": float(tcp4["latencia_ms"]),
                    "erro": tcp4["erro"],
                },
                "proc_net_tcp6": {
                    "disponivel": bool(tcp6["disponivel"]),
                    "latencia_ms": float(tcp6["latencia_ms"]),
                    "erro": tcp6["erro"],
                },
                "proc_net_arp": {
                    "disponivel": bool(arp["disponivel"]),
                    "latencia_ms": float(arp["latencia_ms"]),
                    "erro": arp["erro"],
                },
                "docker_sock": {
                    "disponivel": bool(dk["disponivel"]),
                    "motivo": str(dk["motivo"]),
                    "latencia_ms": float(dk["latencia_ms"]),
                    "erro": dk["erro"],
                },
            },
            "rede": {
                "portas_listen": portas_listen,
                "portas_loopback": portas_loopback,
                "conexoes_estabelecidas_total": estab_total,
                "conexoes_estabelecidas_loopback": estab_loop,
                "conexoes_estabelecidas_externas": estab_ext,
                "vizinhos_arp": list(arp["vizinhos"]),
            },
            "containers": containers,
            "ecossistemas_loopback": ecossistemas,
        }

    def detectar_deltas(
        self,
        anterior: Optional[Mapping[str, Any]],
        atual: Mapping[str, Any],
    ) -> List[Dict[str, Any]]:
        """Compara a leitura atual contra o ciclo anterior e gera eventos estruturados de delta."""
        ts = str(atual.get("coletado_em") or _agora_utc_iso())
        eventos: List[Dict[str, Any]] = []
        rede_at = atual.get("rede") if isinstance(atual.get("rede"), Mapping) else {}
        estab_at = int(rede_at.get("conexoes_estabelecidas_total", 0) or 0)

        if anterior is None:
            if estab_at >= self.limiar_conexoes_tcp_absoluto:
                eventos.append(
                    {
                        "ts": ts,
                        "tipo": "ANOMALIA_CONEXOES_TCP",
                        "severidade": "alerta",
                        "dados": {
                            "estabelecidas_atual": estab_at,
                            "estabelecidas_anterior": 0,
                            "delta": estab_at,
                            "limiar_absoluto": self.limiar_conexoes_tcp_absoluto,
                            "motivo": "limiar_absoluto_excedido",
                        },
                    }
                )
            return eventos

        rede_ant = anterior.get("rede") if isinstance(anterior.get("rede"), Mapping) else {}
        estab_ant = int(rede_ant.get("conexoes_estabelecidas_total", 0) or 0)

        # 1) Portas TCP LISTEN (abertura e fechamento)
        def _mapa_portas(rede: Mapping[str, Any]) -> Dict[Tuple[str, int, str], Mapping[str, Any]]:
            out: Dict[Tuple[str, int, str], Mapping[str, Any]] = {}
            for p in (rede.get("portas_listen") or []):
                if isinstance(p, Mapping):
                    chave = (str(p.get("ip") or ""), int(p.get("porta", 0) or 0), str(p.get("protocolo") or "tcp"))
                    out[chave] = p
            return out

        p_ant = _mapa_portas(rede_ant)
        p_at = _mapa_portas(rede_at)
        for chave in sorted(set(p_at) - set(p_ant), key=lambda c: (c[1], c[0], c[2])):
            info = p_at[chave]
            eventos.append(
                {
                    "ts": ts,
                    "tipo": "NOVA_PORTA_LISTEN",
                    "severidade": "info",
                    "dados": {
                        "ip": info.get("ip"),
                        "porta": int(info.get("porta", 0) or 0),
                        "protocolo": info.get("protocolo"),
                        "escopo_bind": info.get("escopo_bind"),
                        "alvo_loopback": info.get("alvo_loopback", ""),
                    },
                }
            )
        for chave in sorted(set(p_ant) - set(p_at), key=lambda c: (c[1], c[0], c[2])):
            info = p_ant[chave]
            eventos.append(
                {
                    "ts": ts,
                    "tipo": "PORTA_ENCERRADA",
                    "severidade": "info",
                    "dados": {
                        "ip": info.get("ip"),
                        "porta": int(info.get("porta", 0) or 0),
                        "protocolo": info.get("protocolo"),
                        "escopo_bind": info.get("escopo_bind"),
                    },
                }
            )

        # 2) Containers Docker (detecção e encerramento)
        def _mapa_containers(snap: Mapping[str, Any]) -> Dict[str, Mapping[str, Any]]:
            out: Dict[str, Mapping[str, Any]] = {}
            for c in (snap.get("containers") or []):
                if isinstance(c, Mapping) and c.get("id_curto"):
                    out[str(c["id_curto"])] = c
            return out

        c_ant = _mapa_containers(anterior)
        c_at = _mapa_containers(atual)
        for cid in sorted(set(c_at) - set(c_ant)):
            info = c_at[cid]
            eventos.append(
                {
                    "ts": ts,
                    "tipo": "CONTAINER_LAB_DETECTADO",
                    "severidade": "info",
                    "dados": {
                        "id_curto": cid,
                        "nome": info.get("nome", ""),
                        "imagem": info.get("imagem", ""),
                        "estado": info.get("estado", ""),
                        "alvos_loopback": list(info.get("alvos_loopback") or []),
                        "portas": list(info.get("portas") or []),
                    },
                }
            )
        for cid in sorted(set(c_ant) - set(c_at)):
            info = c_ant[cid]
            eventos.append(
                {
                    "ts": ts,
                    "tipo": "CONTAINER_ENCERRADO",
                    "severidade": "info",
                    "dados": {
                        "id_curto": cid,
                        "nome": info.get("nome", ""),
                        "imagem": info.get("imagem", ""),
                    },
                }
            )

        # 3) Vizinhos ARP
        def _mapa_arp(rede: Mapping[str, Any]) -> Dict[Tuple[str, str], Mapping[str, Any]]:
            out: Dict[Tuple[str, str], Mapping[str, Any]] = {}
            for v in (rede.get("vizinhos_arp") or []):
                if isinstance(v, Mapping) and v.get("ip"):
                    out[(str(v.get("interface") or ""), str(v.get("ip") or ""))] = v
            return out

        a_ant = _mapa_arp(rede_ant)
        a_at = _mapa_arp(rede_at)
        for chave in sorted(set(a_at) - set(a_ant)):
            info = a_at[chave]
            eventos.append(
                {
                    "ts": ts,
                    "tipo": "NOVO_VIZINHO_ARP",
                    "severidade": "info",
                    "dados": {
                        "ip": info.get("ip"),
                        "mac": info.get("mac"),
                        "interface": info.get("interface"),
                    },
                }
            )
        for chave in sorted(set(a_ant) - set(a_at)):
            info = a_ant[chave]
            eventos.append(
                {
                    "ts": ts,
                    "tipo": "VIZINHO_ARP_REMOVIDO",
                    "severidade": "info",
                    "dados": {
                        "ip": info.get("ip"),
                        "mac": info.get("mac"),
                        "interface": info.get("interface"),
                    },
                }
            )

        # 4) Anomalia de conexões TCP estabelecidas (pico abrupto ou acima do teto)
        delta_estab = estab_at - estab_ant
        pico_delta = delta_estab >= self.limiar_delta_conexoes_tcp
        cruzou_teto = (
            estab_at >= self.limiar_conexoes_tcp_absoluto
            and (estab_ant < self.limiar_conexoes_tcp_absoluto or delta_estab > 0)
        )
        if pico_delta or cruzou_teto:
            eventos.append(
                {
                    "ts": ts,
                    "tipo": "ANOMALIA_CONEXOES_TCP",
                    "severidade": "alerta",
                    "dados": {
                        "estabelecidas_atual": estab_at,
                        "estabelecidas_anterior": estab_ant,
                        "delta": delta_estab,
                        "limiar_absoluto": self.limiar_conexoes_tcp_absoluto,
                        "limiar_delta": self.limiar_delta_conexoes_tcp,
                        "motivo": "pico_delta_conexoes" if pico_delta else "limiar_absoluto_excedido",
                    },
                }
            )

        return eventos

    def _montar_snapshot(
        self,
        leitura: Mapping[str, Any],
        *,
        ativo_daemon: bool,
        encerrado_em: Optional[str] = None,
    ) -> Dict[str, Any]:
        snap: Dict[str, Any] = {
            "versao_esquema": VERSAO_ESQUEMA_VIGILIA,
            "modo": "PASSIVO_OBSERVADOR",
            "pid": os.getpid(),
            "ativo": bool(ativo_daemon),
            "iniciado_em": self._iniciado_iso,
            "atualizado_em": str(leitura.get("coletado_em") or _agora_utc_iso()),
            "uptime_s": round(max(0.0, time.monotonic() - self._iniciado_mono), 2),
            "intervalo_s": round(self.intervalo_s, 2),
            "ciclos_executados": int(self._ciclos_executados),
            "rss_mb": obter_rss_mb_processo(),
            "sensores": dict(leitura.get("sensores") or {}),
            "rede": dict(leitura.get("rede") or {}),
            "containers": list(leitura.get("containers") or []),
            "ecossistemas_loopback": list(leitura.get("ecossistemas_loopback") or []),
            "ultimos_eventos": list(self._ultimos_eventos[-LIMITE_ULTIMOS_EVENTOS_SNAPSHOT:]),
        }
        if encerrado_em:
            snap["encerrado_em"] = encerrado_em
        return redigir_estrutura_opsec_vigilia(snap, limite_str=320)

    def ciclo_unico(self, *, ativo_daemon: bool = False) -> Dict[str, Any]:
        """Executa 1 varredura passiva, registra deltas em JSONL e grava `vigilia_estado.json` atomicamente."""
        leitura = self.coletar_leitura_sensores()
        self._ciclos_executados += 1
        eventos = self.detectar_deltas(self._estado_anterior, leitura)
        if eventos:
            anexar_eventos_jsonl_rotacionado(
                self.log_path,
                eventos,
                max_bytes=self.max_bytes_log,
                max_backups=self.max_backups_log,
            )
            evs_red = [redigir_estrutura_opsec_vigilia(e, limite_str=240) for e in eventos]
            self._ultimos_eventos = (self._ultimos_eventos + evs_red)[-LIMITE_ULTIMOS_EVENTOS_SNAPSHOT:]

        snapshot = self._montar_snapshot(leitura, ativo_daemon=ativo_daemon)
        gravar_json_atomico_0600(self.estado_path, snapshot)
        self._estado_anterior = snapshot
        if self._on_deltas_callback is not None:
            try:
                self._on_deltas_callback(list(eventos), snapshot)
            except Exception as exc_cb:
                logger.debug("[VIGILIA] Callback on_deltas_callback ignorou exceção: %s", exc_cb)
        return snapshot

    def solicitar_parada(self) -> None:
        self._parar_evento.set()

    def executar_daemon(
        self,
        *,
        max_ciclos: Optional[int] = None,
        escrever_pid: bool = True,
        instalar_sinais: bool = True,
    ) -> Dict[str, Any]:
        """Executa o loop contínuo de vigília com encerramento limpo em `SIGTERM`/`SIGINT`."""
        self._parar_evento.clear()
        sinais_antigos: Dict[int, Any] = {}
        if instalar_sinais and threading.current_thread() is threading.main_thread():
            def _tratar_parada(_signum: int, _frame: Any) -> None:
                self._parar_evento.set()

            for nome_sig in ("SIGTERM", "SIGINT"):
                sig_val = getattr(signal, nome_sig, None)
                if sig_val is not None:
                    sinais_antigos[int(sig_val)] = signal.getsignal(sig_val)
                    signal.signal(sig_val, _tratar_parada)

        if escrever_pid:
            _gravar_texto_atomico_0600(self.pid_path, f"{os.getpid()}\n")

        ultimo_snap: Dict[str, Any] = {}
        ciclos_n = 0
        try:
            while not self._parar_evento.is_set():
                ultimo_snap = self.ciclo_unico(ativo_daemon=True)
                ciclos_n += 1
                if max_ciclos is not None and ciclos_n >= int(max_ciclos):
                    break
                if self._parar_evento.wait(timeout=self.intervalo_s):
                    break
        except KeyboardInterrupt:
            self._parar_evento.set()
        finally:
            if ultimo_snap:
                ultimo_snap["ativo"] = False
                ultimo_snap["encerrado_em"] = _agora_utc_iso()
                ultimo_snap["uptime_s"] = round(max(0.0, time.monotonic() - self._iniciado_mono), 2)
                try:
                    gravar_json_atomico_0600(self.estado_path, ultimo_snap)
                except OSError as exc_end:
                    logger.debug("[VIGILIA] Atualização final de encerramento ignorada: %s", exc_end)
            if escrever_pid and self.pid_path.is_file():
                try:
                    conteudo_pid = self.pid_path.read_text(encoding="utf-8", errors="replace").strip()
                    if conteudo_pid == str(os.getpid()):
                        self.pid_path.unlink()
                except OSError as exc_pid:
                    logger.debug("[VIGILIA] Remoção PID file ignorada: %s", exc_pid)
            for sig_int, handler_ant in sinais_antigos.items():
                try:
                    signal.signal(sig_int, handler_ant)
                except (ValueError, OSError) as exc_s:
                    logger.debug("[VIGILIA] Restauração de sinal ignorada: %s", exc_s)
        return ultimo_snap


# ---------------------------------------------------------------------------
# 3. Controle de Processo, systemd --user & Leitores Read-Only (< 1 ms)
# ---------------------------------------------------------------------------

def _ler_pid_arquivo(pid_path: Path) -> Optional[int]:
    if not pid_path.is_file():
        return None
    try:
        bruto = pid_path.read_text(encoding="utf-8", errors="replace").strip()
        if bruto.isdigit():
            val = int(bruto)
            return val if val > 0 else None
    except OSError as exc:
        logger.debug("[VIGILIA] Falha ao ler PID file %s: %s", pid_path, exc)
    return None


def _pid_sentinela_esta_vivo(pid: Optional[int]) -> bool:
    """Confirma de forma segura se `pid` está ativo, não-zumbi e pertence à `sentinela_vigilia`."""
    if pid is None or pid <= 0:
        return False
    stat_p = Path(f"/proc/{pid}/stat")
    if stat_p.is_file():
        try:
            txt_stat = stat_p.read_text(encoding="utf-8", errors="replace")
            pos_rp = txt_stat.rfind(")")
            if pos_rp != -1:
                campos_pos = txt_stat[pos_rp + 1 :].split()
                if campos_pos and campos_pos[0] == "Z":
                    return False
        except OSError as exc_st:
            logger.debug("[VIGILIA] Leitura /proc/%s/stat ignorada: %s", pid, exc_st)
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except OSError:
        return False

    cmdline_p = Path(f"/proc/{pid}/cmdline")
    if cmdline_p.is_file():
        try:
            cmd_txt = cmdline_p.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace")
            if cmd_txt.strip() and pid != os.getpid():
                return "sentinela_vigilia" in cmd_txt
        except OSError as exc_cm:
            logger.debug("[VIGILIA] Leitura /proc/%s/cmdline ignorada: %s", pid, exc_cm)
    return True


def ler_estado_vigilia_readonly(
    estado_path: Optional[Path | str] = None,
    pid_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """
    Lê `vigilia_estado.json` e `sentinela_vigilia.pid` estritamente em modo somente leitura (< 1 ms).
    Nunca cria nem altera arquivos nem abre `hivemind.db`.
    """
    ep = Path(estado_path) if estado_path is not None else CAMINHO_ESTADO_PADRAO
    pp = Path(pid_path) if pid_path is not None else CAMINHO_PID_PADRAO

    pid_arquivo = _ler_pid_arquivo(pp)
    daemon_ativo = _pid_sentinela_esta_vivo(pid_arquivo)
    rss_daemon = obter_rss_mb_processo(pid_arquivo) if daemon_ativo else None

    snapshot: Optional[Dict[str, Any]] = None
    erro_leitura: Optional[str] = None
    if ep.is_file():
        try:
            obj = json.loads(ep.read_text(encoding="utf-8", errors="replace"))
            if isinstance(obj, dict):
                snapshot = obj
        except (OSError, json.JSONDecodeError) as exc:
            erro_leitura = redigir_texto_opsec_vigilia(str(exc), limite=120)

    if snapshot is None:
        return {
            "versao_esquema": VERSAO_ESQUEMA_VIGILIA,
            "snapshot_disponivel": False,
            "daemon_ativo": daemon_ativo,
            "pid_daemon": pid_arquivo if daemon_ativo else None,
            "rss_mb": rss_daemon,
            "estado_path": str(ep),
            "pid_path": str(pp),
            "atualizado_em": "",
            "idade_snapshot_s": None,
            "ciclos_executados": 0,
            "portas_listen_qtd": 0,
            "portas_loopback_qtd": 0,
            "conexoes_estabelecidas_total": 0,
            "vizinhos_arp_qtd": 0,
            "containers_ativos": 0,
            "sensores": {},
            "ecossistemas_loopback": [],
            "containers": [],
            "ultimos_eventos": [],
            "erro": erro_leitura,
        }

    rede = snapshot.get("rede") if isinstance(snapshot.get("rede"), Mapping) else {}
    portas_l = rede.get("portas_listen") if isinstance(rede.get("portas_listen"), list) else []
    portas_lb = rede.get("portas_loopback") if isinstance(rede.get("portas_loopback"), list) else []
    viz_arp = rede.get("vizinhos_arp") if isinstance(rede.get("vizinhos_arp"), list) else []
    containers = snapshot.get("containers") if isinstance(snapshot.get("containers"), list) else []
    ecos = snapshot.get("ecossistemas_loopback") if isinstance(snapshot.get("ecossistemas_loopback"), list) else []
    eventos = snapshot.get("ultimos_eventos") if isinstance(snapshot.get("ultimos_eventos"), list) else []

    dt_at = _parse_iso_utc(str(snapshot.get("atualizado_em") or ""))
    idade_s: Optional[float] = None
    if dt_at is not None:
        idade_s = round(max(0.0, (datetime.now(timezone.utc) - dt_at).total_seconds()), 1)

    pid_efetivo = pid_arquivo if daemon_ativo else (
        int(snapshot["pid"]) if isinstance(snapshot.get("pid"), int) else None
    )
    rss_efetivo = rss_daemon if rss_daemon is not None else snapshot.get("rss_mb")

    return {
        "versao_esquema": str(snapshot.get("versao_esquema") or VERSAO_ESQUEMA_VIGILIA),
        "snapshot_disponivel": True,
        "daemon_ativo": daemon_ativo,
        "pid_daemon": pid_efetivo if daemon_ativo else None,
        "ultimo_pid": pid_efetivo,
        "rss_mb": rss_efetivo,
        "uptime_s": snapshot.get("uptime_s", 0.0),
        "intervalo_s": snapshot.get("intervalo_s", INTERVALO_PADRAO_S),
        "estado_path": str(ep),
        "pid_path": str(pp),
        "atualizado_em": str(snapshot.get("atualizado_em") or ""),
        "idade_snapshot_s": idade_s,
        "ciclos_executados": int(snapshot.get("ciclos_executados", 0) or 0),
        "portas_listen_qtd": len(portas_l),
        "portas_loopback_qtd": len(portas_lb),
        "conexoes_estabelecidas_total": int(rede.get("conexoes_estabelecidas_total", 0) or 0),
        "vizinhos_arp_qtd": len(viz_arp),
        "containers_ativos": len(containers),
        "sensores": dict(snapshot.get("sensores") or {}),
        "ecossistemas_loopback": ecos[:12],
        "containers": containers[:12],
        "ultimos_eventos": eventos[-8:],
        "erro": erro_leitura,
    }


def construir_contexto_passivo_vigilia(
    estado_path: Optional[Path | str] = None,
    *,
    max_alvos: int = 6,
) -> Dict[str, Any]:
    """
    Constrói resumo compacto read-only (< 1 ms) dos ecossistemas/containers ativos em loopback
    para enriquecer o prompt do `DespachanteCirurgico` sem nenhuma escrita ou ação ofensiva.
    """
    st = ler_estado_vigilia_readonly(estado_path=estado_path)
    if not st["snapshot_disponivel"]:
        return {
            "disponivel": False,
            "daemon_ativo": bool(st["daemon_ativo"]),
            "texto_compacto": "",
            "alvos_loopback": [],
            "containers_ativos": [],
        }

    ecos = st.get("ecossistemas_loopback") if isinstance(st.get("ecossistemas_loopback"), list) else []
    selecionados = [e for e in ecos if isinstance(e, Mapping) and e.get("alvo")][: max(1, int(max_alvos))]
    partes: List[str] = []
    alvos_out: List[str] = []
    for e in selecionados:
        alvo = str(e["alvo"])
        alvos_out.append(alvo)
        cnome = str(e.get("container_nome") or "").strip()
        img = str(e.get("imagem") or "").strip()
        if cnome:
            partes.append(f"{alvo} (container={cnome}, img={img})" if img else f"{alvo} (container={cnome})")
        else:
            partes.append(f"{alvo} ({e.get('origem') or 'tcp'})")

    texto = (
        f"Contexto passivo Vigilia (loopback ativos): {'; '.join(partes)}"
        if partes
        else ""
    )
    return {
        "disponivel": bool(partes),
        "daemon_ativo": bool(st["daemon_ativo"]),
        "atualizado_em": str(st.get("atualizado_em") or ""),
        "texto_compacto": redigir_texto_opsec_vigilia(texto, limite=360),
        "alvos_loopback": alvos_out,
        "containers_ativos": [
            {
                "nome": str(c.get("nome") or ""),
                "imagem": str(c.get("imagem") or ""),
                "alvos_loopback": list(c.get("alvos_loopback") or []),
            }
            for c in (st.get("containers") or [])[:6]
            if isinstance(c, Mapping)
        ],
    }


def iniciar_daemon_vigilia(
    *,
    estado_path: Optional[Path | str] = None,
    log_path: Optional[Path | str] = None,
    pid_path: Optional[Path | str] = None,
    intervalo_s: float = INTERVALO_PADRAO_S,
    proc_net_tcp: Optional[Path | str] = None,
    proc_net_tcp6: Optional[Path | str] = None,
    proc_net_arp: Optional[Path | str] = None,
    docker_sock: Optional[Path | str] = None,
    aguardar_pronto_s: float = 3.0,
) -> Dict[str, Any]:
    """Inicia a Sentinela em background (reparentada, zero zumbis, zero imports pesados, RSS < 26 MB)."""
    ep = Path(estado_path) if estado_path is not None else CAMINHO_ESTADO_PADRAO
    lp = Path(log_path) if log_path is not None else CAMINHO_LOG_EVENTOS_PADRAO
    pp = Path(pid_path) if pid_path is not None else CAMINHO_PID_PADRAO

    pid_existente = _ler_pid_arquivo(pp)
    if _pid_sentinela_esta_vivo(pid_existente):
        return {
            "iniciado": False,
            "ja_ativo": True,
            "daemon_ativo": True,
            "pid": pid_existente,
            "rss_mb": obter_rss_mb_processo(pid_existente),
            "estado_path": str(ep),
            "log_path": str(lp),
            "pid_path": str(pp),
        }

    cmd_daemon: List[str] = [
        sys.executable,
        "-m",
        "Core.sentinela_vigilia",
        "run",
        "--intervalo",
        f"{max(0.2, float(intervalo_s)):.3f}",
        "--estado-path",
        str(ep),
        "--log-path",
        str(lp),
        "--pid-path",
        str(pp),
    ]
    if proc_net_tcp is not None:
        cmd_daemon.extend(["--proc-tcp", str(proc_net_tcp)])
    if proc_net_tcp6 is not None:
        cmd_daemon.extend(["--proc-tcp6", str(proc_net_tcp6)])
    if proc_net_arp is not None:
        cmd_daemon.extend(["--proc-arp", str(proc_net_arp)])
    if docker_sock is not None:
        cmd_daemon.extend(["--docker-sock", str(docker_sock)])

    # Lançador intermediário curto: evita ResourceWarning de Popen aberto e reparenta o daemon a PID 1
    script_desacoplar = (
        "import subprocess, sys; "
        "p = subprocess.Popen(sys.argv[1:], start_new_session=True, "
        "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True); "
        "print(p.pid)"
    )
    proc_launch = subprocess.run(
        [sys.executable, "-c", script_desacoplar, *cmd_daemon],
        cwd=str(RAIZ_PROJETO),
        capture_output=True,
        text=True,
        timeout=5.0,
        check=True,
    )
    pid_str = (proc_launch.stdout or "").strip().splitlines()
    pid_novo = int(pid_str[-1]) if pid_str and pid_str[-1].isdigit() else None

    prazo = time.monotonic() + max(0.3, float(aguardar_pronto_s))
    pid_confirmado: Optional[int] = None
    while time.monotonic() < prazo:
        pid_f = _ler_pid_arquivo(pp)
        if pid_f is not None and _pid_sentinela_esta_vivo(pid_f) and ep.is_file():
            pid_confirmado = pid_f
            break
        time.sleep(0.05)

    pid_final = pid_confirmado or pid_novo
    vivo = _pid_sentinela_esta_vivo(pid_final)
    return {
        "iniciado": vivo,
        "ja_ativo": False,
        "daemon_ativo": vivo,
        "pid": pid_final if vivo else None,
        "rss_mb": obter_rss_mb_processo(pid_final) if vivo else None,
        "intervalo_s": round(max(0.2, float(intervalo_s)), 2),
        "estado_path": str(ep),
        "log_path": str(lp),
        "pid_path": str(pp),
    }


def parar_daemon_vigilia(
    *,
    pid_path: Optional[Path | str] = None,
    estado_path: Optional[Path | str] = None,
    timeout_s: float = 5.0,
) -> Dict[str, Any]:
    """Encerra de forma segura o daemon da Sentinela via `SIGTERM` validando identidade do PID."""
    pp = Path(pid_path) if pid_path is not None else CAMINHO_PID_PADRAO
    ep = Path(estado_path) if estado_path is not None else CAMINHO_ESTADO_PADRAO

    pid = _ler_pid_arquivo(pp)
    if pid is None:
        return {
            "parado": True,
            "ja_inativo": True,
            "pid": None,
            "sinal": None,
            "pid_path": str(pp),
        }

    if not _pid_sentinela_esta_vivo(pid):
        try:
            pp.unlink(missing_ok=True)
        except OSError as exc_u:
            logger.debug("[VIGILIA] Remoção PID obsoleto ignorada: %s", exc_u)
        return {
            "parado": True,
            "ja_inativo": True,
            "pid_obsoleto_removido": True,
            "pid": pid,
            "sinal": None,
            "pid_path": str(pp),
        }

    sig_term = getattr(signal, "SIGTERM", signal.SIGINT)
    try:
        os.kill(pid, sig_term)
    except ProcessLookupError as exc_pl:
        logger.debug("[VIGILIA] Processo PID=%s já encerrado antes do SIGTERM: %s", pid, exc_pl)

    prazo = time.monotonic() + max(0.5, float(timeout_s))
    while time.monotonic() < prazo:
        if not _pid_sentinela_esta_vivo(pid):
            break
        time.sleep(0.05)

    ainda_vivo = _pid_sentinela_esta_vivo(pid)
    if not ainda_vivo:
        try:
            pp.unlink(missing_ok=True)
        except OSError as exc_u2:
            logger.debug("[VIGILIA] Remoção final PID file ignorada: %s", exc_u2)
        if ep.is_file():
            try:
                snap = json.loads(ep.read_text(encoding="utf-8", errors="replace"))
                if isinstance(snap, dict) and snap.get("ativo"):
                    snap["ativo"] = False
                    snap["encerrado_em"] = _agora_utc_iso()
                    gravar_json_atomico_0600(ep, snap)
            except (OSError, json.JSONDecodeError) as exc_s:
                logger.debug("[VIGILIA] Atualização snapshot pós-stop ignorada: %s", exc_s)

    return {
        "parado": not ainda_vivo,
        "ja_inativo": False,
        "pid": pid,
        "sinal": "SIGTERM",
        "pid_path": str(pp),
    }


def gerar_conteudo_unit_systemd(
    *,
    raiz_projeto: Optional[Path | str] = None,
    python_exec: Optional[str] = None,
    intervalo_s: float = INTERVALO_PADRAO_S,
    estado_path: Optional[Path | str] = None,
    log_path: Optional[Path | str] = None,
    pid_path: Optional[Path | str] = None,
) -> str:
    """Gera unit file hardened para `systemd --user` sem exigir privilégios `root`."""
    raiz = Path(raiz_projeto).resolve() if raiz_projeto is not None else RAIZ_PROJETO
    py_bin = str(python_exec or sys.executable)
    inter = max(0.5, float(intervalo_s))
    ep = Path(estado_path).resolve() if estado_path is not None else (raiz / "Artefatos_Lab" / "vigilia_estado.json")
    lp = Path(log_path).resolve() if log_path is not None else (raiz / "Logs_Operacionais" / "vigilia_eventos.jsonl")
    pp = Path(pid_path).resolve() if pid_path is not None else (raiz / "Artefatos_Lab" / "sentinela_vigilia.pid")

    exec_cmd = (
        f"{py_bin} -m Core.sentinela_vigilia run "
        f"--intervalo {inter:.1f} "
        f"--estado-path {ep} "
        f"--log-path {lp} "
        f"--pid-path {pp}"
    )
    return (
        "[Unit]\n"
        "Description=HIVEMIND Sentinela de Vigilia Residente (Passivo Zero-WAL — ADR-038)\n"
        "After=network.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"WorkingDirectory={raiz}\n"
        f"ExecStart={exec_cmd}\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "Nice=15\n"
        "MemoryMax=64M\n"
        "CPUQuota=10%\n"
        "UMask=0077\n"
        "NoNewPrivileges=yes\n"
        "PrivateTmp=yes\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def instalar_unit_systemd_usuario(
    *,
    unit_dir: Optional[Path | str] = None,
    intervalo_s: float = INTERVALO_PADRAO_S,
    raiz_projeto: Optional[Path | str] = None,
    python_exec: Optional[str] = None,
    estado_path: Optional[Path | str] = None,
    log_path: Optional[Path | str] = None,
    pid_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Grava o unit file seguro em `~/.config/systemd/user/hivemind-vigilia.service` (sem `sudo`)."""
    destino_dir = (
        Path(unit_dir).expanduser().resolve()
        if unit_dir is not None
        else (Path.home() / ".config" / "systemd" / "user")
    )
    destino_dir.mkdir(parents=True, exist_ok=True)
    unit_path = destino_dir / NOME_UNIT_SYSTEMD
    conteudo = gerar_conteudo_unit_systemd(
        raiz_projeto=raiz_projeto,
        python_exec=python_exec,
        intervalo_s=intervalo_s,
        estado_path=estado_path,
        log_path=log_path,
        pid_path=pid_path,
    )
    _gravar_texto_atomico_0600(unit_path, conteudo)
    return {
        "instalado": True,
        "unit_name": NOME_UNIT_SYSTEMD,
        "unit_path": str(unit_path),
        "comandos_ativacao": [
            "systemctl --user daemon-reload",
            f"systemctl --user enable --now {NOME_UNIT_SYSTEMD}",
            f"systemctl --user status {NOME_UNIT_SYSTEMD}",
        ],
    }


def formatar_status_vigilia_terminal(estado: Mapping[str, Any]) -> str:
    """Formata o status da Sentinela de Vigília para leitura clara no terminal."""
    ativo_lbl = "ATIVA" if estado.get("daemon_ativo") else "INATIVA"
    pid_lbl = estado.get("pid_daemon") or estado.get("ultimo_pid") or "-"
    rss = estado.get("rss_mb")
    rss_lbl = f"{float(rss):.1f}MB" if isinstance(rss, (int, float)) else "-"
    idade = estado.get("idade_snapshot_s")
    idade_lbl = f"{float(idade):.1f}s" if isinstance(idade, (int, float)) else "-"

    if not estado.get("snapshot_disponivel"):
        return (
            f"[VIGILIA] Estado={ativo_lbl} | PID={pid_lbl} | RSS={rss_lbl} | "
            f"Snapshot=AUSENTE ({estado.get('estado_path', '-')})\n"
            "  Execute `python3 main.py vigilia ciclo` ou `python3 main.py vigilia start --daemon`."
        )

    linhas: List[str] = [
        f"[VIGILIA] Estado={ativo_lbl} | PID={pid_lbl} | RSS={rss_lbl} | "
        f"Ciclos={estado.get('ciclos_executados', 0)} | Atualizado={estado.get('atualizado_em') or '-'} (idade={idade_lbl})",
        f"  Rede       : LISTEN={estado.get('portas_listen_qtd', 0)} (loopback={estado.get('portas_loopback_qtd', 0)}) | "
        f"TCP_ESTAB={estado.get('conexoes_estabelecidas_total', 0)} | ARP={estado.get('vizinhos_arp_qtd', 0)} | "
        f"Containers={estado.get('containers_ativos', 0)}",
    ]
    ecos = estado.get("ecossistemas_loopback") if isinstance(estado.get("ecossistemas_loopback"), list) else []
    if ecos:
        itens_ec: List[str] = []
        for e in ecos[:6]:
            if not isinstance(e, Mapping):
                continue
            alvo = str(e.get("alvo") or "")
            cn = str(e.get("container_nome") or "").strip()
            itens_ec.append(f"{alvo}({cn})" if cn else alvo)
        linhas.append(f"  Loopback   : {', '.join(itens_ec)}")
    evs = estado.get("ultimos_eventos") if isinstance(estado.get("ultimos_eventos"), list) else []
    if evs:
        ult = evs[-1] if isinstance(evs[-1], Mapping) else {}
        linhas.append(
            f"  Últ. Evento: {ult.get('tipo', '-')} em {ult.get('ts', '-')} (total_recentes={len(evs)})"
        )
    return "\n".join(linhas)


def executar_comando_vigilia_console(
    rest: Sequence[str],
    *,
    estado_path: Optional[Path | str] = None,
    log_path: Optional[Path | str] = None,
    pid_path: Optional[Path | str] = None,
) -> Tuple[bool, str, Tuple[str, ...]]:
    """Cola enxuta para slash command `/vigilia [status|ciclo]` no console soberano."""
    args_l = [str(a).strip().lower() for a in (rest or ()) if str(a).strip()]
    sub = args_l[0] if args_l and not args_l[0].startswith("-") else "status"
    usar_json = "--json" in args_l
    try:
        if sub == "ciclo":
            sent = SentinelaVigilia(
                estado_path=estado_path,
                log_path=log_path,
                pid_path=pid_path,
            )
            sent.ciclo_unico(ativo_daemon=False)
        elif sub != "status":
            return (
                False,
                "[VIGILIA] Uso no console: /vigilia [status|ciclo] [--json] (para daemon, use CLI `main.py vigilia start --daemon`).",
                (),
            )
        st = ler_estado_vigilia_readonly(estado_path=estado_path, pid_path=pid_path)
        if usar_json:
            return True, "[VIGILIA JSON]", (json.dumps(st, ensure_ascii=False, indent=2),)
        partes = formatar_status_vigilia_terminal(st).splitlines()
        return True, partes[0], tuple(partes[1:])
    except (OSError, ValueError) as exc:
        return False, f"[VIGILIA-ERRO] {exc}", ()


def _executar_cli_standalone(argv: Optional[Sequence[str]] = None) -> int:
    """Entrypoint leve direto (`python3 -m Core.sentinela_vigilia`) — zero import de `main.py`/SQLite/ML."""
    parser = argparse.ArgumentParser(
        prog="sentinela_vigilia",
        description="HIVEMIND Sentinela de Vigília Residente (Passivo Zero-WAL — ADR-038)",
    )
    sub = parser.add_subparsers(dest="acao", required=True)

    for nome in ("run", "ciclo", "status"):
        p = sub.add_parser(nome)
        p.add_argument("--intervalo", type=float, default=INTERVALO_PADRAO_S)
        p.add_argument("--estado-path", default=None)
        p.add_argument("--log-path", default=None)
        p.add_argument("--pid-path", default=None)
        p.add_argument("--proc-tcp", default=str(CAMINHO_PROC_NET_TCP_PADRAO))
        p.add_argument("--proc-tcp6", default=str(CAMINHO_PROC_NET_TCP6_PADRAO))
        p.add_argument("--proc-arp", default=str(CAMINHO_PROC_NET_ARP_PADRAO))
        p.add_argument("--docker-sock", default=str(CAMINHO_DOCKER_SOCK_PADRAO))
        p.add_argument("--max-ciclos", type=int, default=None)
        p.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.acao == "status":
        st = ler_estado_vigilia_readonly(estado_path=args.estado_path, pid_path=args.pid_path)
        if args.json:
            print(json.dumps(st, ensure_ascii=False, indent=2))
        else:
            print(formatar_status_vigilia_terminal(st))
        return 0

    sent = SentinelaVigilia(
        estado_path=args.estado_path,
        log_path=args.log_path,
        pid_path=args.pid_path,
        proc_net_tcp=args.proc_tcp,
        proc_net_tcp6=args.proc_tcp6,
        proc_net_arp=args.proc_arp,
        docker_sock=args.docker_sock,
        intervalo_s=args.intervalo,
    )
    if args.acao == "ciclo":
        snap = sent.ciclo_unico(ativo_daemon=False)
        if args.json:
            print(json.dumps(snap, ensure_ascii=False, indent=2))
        else:
            print(formatar_status_vigilia_terminal(ler_estado_vigilia_readonly(args.estado_path, args.pid_path)))
        return 0

    sent.executar_daemon(max_ciclos=args.max_ciclos, escrever_pid=True, instalar_sinais=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(_executar_cli_standalone())
