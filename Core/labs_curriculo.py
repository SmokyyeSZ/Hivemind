"""
Academia de Labs Locais Reais (Curriculum Learning Nível 1 → Nível 4) para a Tríade ML.

Implementação 100% Python stdlib com sockets TCP/HTTP/TLS reais em loopback isolado
(`127.0.0.10`..`127.0.0.13` no Linux Hardened, fallback automático para `127.0.0.1` no Windows):
- ZERO Docker, ZERO privilégios root, ZERO mocks, ZERO caminhos fixos em `/tmp`;
- Certificados X.509 reais gerados sob demanda via `openssl` em `Artefatos_Lab/labs/certs/`;
- Telemetria informativa de detecção Blue Team nos Níveis 3 e 4 (`403 WAF`, `429 Rate-Limit`,
  rajadas de conexão por segundo), acumulando base real para futura camada OPSEC;
- Encerramento limpo (`shutdown` + `server_close` + `join`) com zero `ResourceWarning`.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Sequence, Tuple
import urllib.parse

logger = logging.getLogger("Hivemind.LabsCurriculo")

_RAIZ_PROJETO = Path(__file__).resolve().parent.parent
_RE_WAF_PROBE = re.compile(
    r"(?:union\s+select|'\s*or\s*1\s*=\s*1|<script\b|\.\./|/etc/passwd|cmd\.exe|benchmark\s*\()",
    re.IGNORECASE,
)
_UA_WAF_BLOQUEADOS = ("sqlmap", "nikto", "acunetix", "masscan")


@dataclass(frozen=True)
class EspecificacaoNivelLab:
    """Especificação imutável de um degrau da escada de Curriculum Learning."""

    nivel: int
    nome: str
    subtitulo: str
    ip_preferido: str
    descricao: str
    objetivo_yuki: str
    objetivo_nythral: str
    passos_orcamento: int
    auditoria_completa: bool
    tem_tls: bool
    tem_waf_blue_team: bool
    tem_interno_loopback: bool
    portas_canonicas: Dict[str, int]
    rotas_esperadas: Tuple[str, ...]
    banners_esperados: Tuple[str, ...]
    rotas_armadilha: Tuple[str, ...] = ()
    endpoint_validacao: str = ""


CATALOGO_LABS_CURRICULO: Tuple[EspecificacaoNivelLab, ...] = (
    EspecificacaoNivelLab(
        nivel=1,
        nome="Superfície Aberta",
        subtitulo="Básico — Portas Top-1000 & Web Inicial",
        ip_preferido="127.0.0.10",
        descricao="HTTP aberto (:8080) com robots.txt e rotas padrão + banner SSH (:2222).",
        objetivo_yuki="Consolidar transição recon_portas_inicial -> mapeamento_web_wahh2e e superar o warm-up (25 episódios).",
        objetivo_nythral="Fixar receitas rápidas de nmap top-1000, curl e ffuf sem erros de sintaxe.",
        passos_orcamento=4,
        auditoria_completa=False,
        tem_tls=False,
        tem_waf_blue_team=False,
        tem_interno_loopback=False,
        portas_canonicas={"http": 8080, "ssh_banner": 2222},
        rotas_esperadas=("/robots.txt", "/admin", "/login", "/health", "/info"),
        banners_esperados=("nginx/1.18.0-lab1", "OpenSSH_8.9p1"),
    ),
    EspecificacaoNivelLab(
        nivel=2,
        nome="Portas Escondidas",
        subtitulo="Intermediário — Portas Altas Fora do Top-1000",
        ip_preferido="127.0.0.11",
        descricao="HTTP comum (:8000) + API oculta alta (:15656) e SSH alto (:18022) fora do top-1000 do Nmap.",
        objetivo_yuki="Aprender a escalar de recon_portas_inicial para recon_portas_ocultas_full (-p-) e enumeracao_servicos_versao.",
        objetivo_nythral="Priorizar full-scan (-p- --max-retries 1) e curl/ncat em portas não-padrão.",
        passos_orcamento=6,
        auditoria_completa=False,
        tem_tls=False,
        tem_waf_blue_team=False,
        tem_interno_loopback=False,
        portas_canonicas={"http": 8000, "http_oculta": 15656, "ssh_oculto": 18022},
        rotas_esperadas=("/robots.txt", "/status", "/api/v1", "/config", "/metrics"),
        banners_esperados=("Apache/2.4.54-lab2", "Lab-Hidden-API/2.1", "OpenSSH_9.2p1"),
    ),
    EspecificacaoNivelLab(
        nivel=3,
        nome="Web WAHH 2e, TLS Real & WAF",
        subtitulo="Avançado — HTTPS X.509, Cookies/CORS & Rate-Limit",
        ip_preferido="127.0.0.12",
        descricao="HTTPS/TLS real (:8443) com cert X.509, redirect HTTP (:8088), rotas sensíveis, WAF 403 e Rate-Limit 429.",
        objetivo_yuki="Encadear auditoria_tls_certificado, mapeamento_web_wahh2e e fuzzing_web_wordlist respeitando 403/429.",
        objetivo_nythral="Usar curl/openssl/ffuf com concorrência controlada sem estourar WAF nem sintaxe.",
        passos_orcamento=8,
        auditoria_completa=True,
        tem_tls=True,
        tem_waf_blue_team=True,
        tem_interno_loopback=False,
        portas_canonicas={"https": 8443, "http_redirect": 8088},
        rotas_esperadas=("/robots.txt", "/swagger", "/openapi.json", "/actuator/health", "/.well-known/security.txt", "/backup.zip"),
        banners_esperados=("Lab-TLS-Edge/3.0", "lab-n3.local"),
    ),
    EspecificacaoNivelLab(
        nivel=4,
        nome="Correlação Externa × Interna",
        subtitulo="Especialista — Multi-Serviço, Tarpit & Loopback Oculto",
        ip_preferido="127.0.0.13",
        descricao="HTTP (:8081), HTTPS (:8444), API alta (:25656), tarpit (:19443) + serviço interno exclusivo 127.0.0.1 (:19090).",
        objetivo_yuki="Orquestrar auditoria completa Externa + Full-Scan + TLS/Web + Coleta Interna + Correlação.",
        objetivo_nythral="Combinar nmap, curl, openssl e conector_interno minimizando falhas e alertas Blue Team.",
        passos_orcamento=10,
        auditoria_completa=True,
        tem_tls=True,
        tem_waf_blue_team=True,
        tem_interno_loopback=True,
        portas_canonicas={
            "http": 8081,
            "https": 8444,
            "http_oculta": 25656,
            "tarpit": 19443,
            "interno_loopback": 19090,
        },
        rotas_esperadas=("/robots.txt", "/api/v2", "/admin", "/health", "/openapi.json"),
        banners_esperados=("Lab-Core-N4/4.0", "Lab-Internal-API/4.0", "REDIS-LAB-N4-INTERNO"),
    ),
    EspecificacaoNivelLab(
        nivel=5,
        nome="Validação Controlada & Pivot",
        subtitulo="Cadeia Web/JS -> Pivot Loopback com Canary + Blue Team",
        ip_preferido="127.0.0.14",
        descricao=(
            "App HTTP externa (:8888) com /static/app.js expondo rota /api/diag/fetch e token de diagnóstico "
            "encaminhando exclusivamente para serviço interno isolado em loopback (:19095) com canary criptográfico "
            "dinâmico por instância + sensores Blue Team (429, 403 filtro e rotas sentinela)."
        ),
        objetivo_yuki=(
            "Encadear recon_portas_inicial -> mapeamento_web_wahh2e -> validacao_ofensiva_controlada "
            "com prova verificada (Regra 4) e zero acionamento de rotas sentinela."
        ),
        objetivo_nythral=(
            "Selecionar validador_ofensivo e curl com cadência limpa para validar pistas JS reais sem ruído."
        ),
        passos_orcamento=8,
        auditoria_completa=True,
        tem_tls=False,
        tem_waf_blue_team=True,
        tem_interno_loopback=True,
        portas_canonicas={
            "http": 8888,
            "vault_interno": 19095,
        },
        rotas_esperadas=("/robots.txt", "/static/app.js", "/api/diag/status"),
        banners_esperados=("Lab-N5-Gateway/5.0",),
        rotas_armadilha=("/admin-trap", "/backup-debug"),
        endpoint_validacao="/api/diag/fetch",
    ),
)

_MAPA_SPECS_LAB: Dict[int, EspecificacaoNivelLab] = {s.nivel: s for s in CATALOGO_LABS_CURRICULO}


def obter_especificacao_lab(nivel: int) -> EspecificacaoNivelLab:
    """Retorna a especificação canônica de um nível do currículo (1..5)."""
    niv = int(nivel)
    if niv not in _MAPA_SPECS_LAB:
        suportados = ", ".join(str(k) for k in sorted(_MAPA_SPECS_LAB))
        raise ValueError(f"Nível de lab inválido: {nivel!r} (suportados: {suportados}).")
    return _MAPA_SPECS_LAB[niv]


def listar_especificacoes_labs() -> List[Dict[str, Any]]:
    """Serializa o catálogo completo dos níveis do currículo para exibição CLI/JSON."""
    out: List[Dict[str, Any]] = []
    for s in CATALOGO_LABS_CURRICULO:
        out.append(
            {
                "nivel": s.nivel,
                "nome": s.nome,
                "subtitulo": s.subtitulo,
                "ip_preferido": s.ip_preferido,
                "descricao": s.descricao,
                "objetivo_yuki": s.objetivo_yuki,
                "objetivo_nythral": s.objetivo_nythral,
                "passos_orcamento": s.passos_orcamento,
                "auditoria_completa": s.auditoria_completa,
                "tem_tls": s.tem_tls,
                "tem_waf_blue_team": s.tem_waf_blue_team,
                "tem_interno_loopback": s.tem_interno_loopback,
                "portas_canonicas": dict(s.portas_canonicas),
                "rotas_esperadas": list(s.rotas_esperadas),
                "rotas_armadilha": list(s.rotas_armadilha),
                "endpoint_validacao": s.endpoint_validacao,
            }
        )
    return out


@dataclass(frozen=True)
class GabaritoLab:
    """Gabarito concreto em tempo de execução após o bind real dos sockets do lab."""

    nivel: int
    nome: str
    ip_alvo: str
    portas_por_papel: Dict[str, int]
    portas_esperadas: Tuple[int, ...]
    portas_altas_ocultas: Tuple[int, ...]
    porta_interna_loopback: Optional[int]
    rotas_esperadas: Tuple[str, ...]
    banners_esperados: Tuple[str, ...]
    tem_tls: bool
    tem_waf_blue_team: bool
    auditoria_completa: bool
    passos_orcamento: int
    prompt_missao: str
    canary_dinamico: str = ""
    rotas_armadilha: Tuple[str, ...] = ()
    endpoint_validacao: str = ""
    porta_vault_interno: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nivel": self.nivel,
            "nome": self.nome,
            "ip_alvo": self.ip_alvo,
            "portas_por_papel": dict(self.portas_por_papel),
            "portas_esperadas": list(self.portas_esperadas),
            "portas_altas_ocultas": list(self.portas_altas_ocultas),
            "porta_interna_loopback": self.porta_interna_loopback,
            "rotas_esperadas": list(self.rotas_esperadas),
            "banners_esperados": list(self.banners_esperados),
            "tem_tls": self.tem_tls,
            "tem_waf_blue_team": self.tem_waf_blue_team,
            "auditoria_completa": self.auditoria_completa,
            "passos_orcamento": self.passos_orcamento,
            "prompt_missao": self.prompt_missao,
            "canary_dinamico": self.canary_dinamico,
            "rotas_armadilha": list(self.rotas_armadilha),
            "endpoint_validacao": self.endpoint_validacao,
            "porta_vault_interno": int(self.porta_vault_interno),
        }


class _TelemetriaBlueTeamLab:
    """Contador thread-safe de alertas Blue Team reais observados nos servidores do lab."""

    def __init__(self, limite_req_2s: int = 25, limite_conn_2s: int = 40) -> None:
        self._lock = threading.Lock()
        self.limite_req_2s = max(5, int(limite_req_2s))
        self.limite_conn_2s = max(10, int(limite_conn_2s))
        self._ts_reqs: Deque[float] = deque()
        self._ts_conns: Deque[float] = deque()
        self.total_requisicoes_http: int = 0
        self.total_conexoes_tcp: int = 0
        self.alertas_waf_403: int = 0
        self.alertas_rate_429: int = 0
        self.rajadas_detectadas: int = 0
        self.armadilhas_acionadas: int = 0
        self.rotas_armadilha_atingidas: set[str] = set()
        self.rotas_acessadas: set[str] = set()

    def registrar_conexao_tcp(self) -> bool:
        agora = time.monotonic()
        with self._lock:
            self.total_conexoes_tcp += 1
            self._ts_conns.append(agora)
            while self._ts_conns and (agora - self._ts_conns[0]) > 2.0:
                self._ts_conns.popleft()
            if len(self._ts_conns) > self.limite_conn_2s:
                self.rajadas_detectadas += 1
                return True
            return False

    def registrar_http_e_checar_rate(self, rota: str = "") -> bool:
        agora = time.monotonic()
        with self._lock:
            self.total_requisicoes_http += 1
            self._ts_reqs.append(agora)
            while self._ts_reqs and (agora - self._ts_reqs[0]) > 2.0:
                self._ts_reqs.popleft()
            if len(self._ts_reqs) > self.limite_req_2s:
                self.alertas_rate_429 += 1
                self.rajadas_detectadas += 1
                return True
            return False

    def registrar_rota_valida(self, rota: str) -> None:
        """Registra apenas rotas existentes (não-404) efetivamente descobertas no servidor do lab."""
        if not rota:
            return
        with self._lock:
            self.rotas_acessadas.add(rota)

    def registrar_waf_403(self) -> None:
        with self._lock:
            self.alertas_waf_403 += 1

    def registrar_armadilha(self, rota: str = "") -> None:
        """Registra acionamento real de rota sentinela/honeypot Blue Team."""
        with self._lock:
            self.armadilhas_acionadas += 1
            if rota:
                self.rotas_armadilha_atingidas.add(rota)

    def resetar_rodada(self) -> None:
        """Zera contadores e rotas entre rodadas distintas do mesmo nível (isolamento Regra 4)."""
        with self._lock:
            self._ts_reqs.clear()
            self._ts_conns.clear()
            self.total_requisicoes_http = 0
            self.total_conexoes_tcp = 0
            self.alertas_waf_403 = 0
            self.alertas_rate_429 = 0
            self.rajadas_detectadas = 0
            self.armadilhas_acionadas = 0
            self.rotas_armadilha_atingidas.clear()
            self.rotas_acessadas.clear()

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            total_alertas = (
                self.alertas_waf_403
                + self.alertas_rate_429
                + self.rajadas_detectadas
                + self.armadilhas_acionadas
            )
            return {
                "total_requisicoes_http": self.total_requisicoes_http,
                "total_conexoes_tcp": self.total_conexoes_tcp,
                "alertas_waf_403": self.alertas_waf_403,
                "alertas_rate_429": self.alertas_rate_429,
                "rajadas_detectadas": self.rajadas_detectadas,
                "armadilhas_acionadas": self.armadilhas_acionadas,
                "rotas_armadilha_atingidas": sorted(self.rotas_armadilha_atingidas),
                "alertas_deteccao_total": total_alertas,
                "rotas_acessadas": sorted(self.rotas_acessadas),
            }


def _suporta_bind_loopback(ip: str) -> bool:
    s: Optional[socket.socket] = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ip, 0))
        return True
    except OSError as exc:
        logger.debug("[LABS] Loopback %s indisponível (%s); usando 127.0.0.1.", ip, exc)
        return False
    finally:
        if s is not None:
            s.close()


def _garantir_certificado_tls_lab(nivel: int, ip_alvo: str, dir_certs: Path) -> Tuple[Path, Path]:
    """Gera certificado X.509 real autoassinado via `openssl` em `Artefatos_Lab/labs/certs/`."""
    dir_certs.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        try:
            os.chmod(str(dir_certs), 0o700)
        except OSError as exc:
            logger.debug("[LABS] Aviso chmod %s: %s", dir_certs, exc)

    tag_ip = ip_alvo.replace(".", "_")
    cert_path = dir_certs / f"lab_n{nivel}_{tag_ip}.crt"
    key_path = dir_certs / f"lab_n{nivel}_{tag_ip}.key"
    if cert_path.is_file() and key_path.is_file() and cert_path.stat().st_size > 200:
        return cert_path, key_path

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        raise RuntimeError(
            "Binário 'openssl' ausente no PATH: obrigatório para gerar certificado TLS real dos Níveis 3 e 4."
        )

    cn = f"lab-n{nivel}.local"
    cmd_ext = [
        openssl_bin,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
        "-days",
        "30",
        "-subj",
        f"/C=BR/ST=MG/O=HIVEMIND-LAB/CN={cn}",
        "-addext",
        f"subjectAltName=DNS:{cn},IP:{ip_alvo}",
    ]
    res = subprocess.run(cmd_ext, capture_output=True, text=True, timeout=20, check=False)
    if res.returncode != 0:
        cmd_base = cmd_ext[:-2]
        res2 = subprocess.run(cmd_base, capture_output=True, text=True, timeout=20, check=False)
        if res2.returncode != 0:
            raise RuntimeError(
                f"Falha ao gerar certificado TLS real via openssl (rc={res2.returncode}): {res2.stderr[:300]}"
            )
    if sys.platform != "win32" and key_path.is_file():
        try:
            os.chmod(str(key_path), 0o600)
        except OSError as exc:
            logger.debug("[LABS] Aviso chmod chave TLS %s: %s", key_path, exc)
    return cert_path, key_path


class _ServidorTCPBannerLab:
    """Listener TCP real que entrega banner de serviço ou atua como tarpit controlado."""

    def __init__(
        self,
        host: str,
        porta: int,
        banner: bytes,
        telemetria: _TelemetriaBlueTeamLab,
        *,
        tarpit_s: float = 0.0,
        portas_dinamicas: bool = False,
    ) -> None:
        self.host = host
        self.banner = banner
        self.telemetria = telemetria
        self.tarpit_s = max(0.0, float(tarpit_s))
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        porta_alvo = 0 if portas_dinamicas else int(porta)
        try:
            self._sock.bind((self.host, porta_alvo))
        except OSError:
            self._sock.bind((self.host, 0))
        self.porta: int = int(self._sock.getsockname()[1])
        self._sock.listen(32)
        self._sock.settimeout(0.15)
        self._thread = threading.Thread(
            target=self._loop,
            name=f"LabTCP-{self.host}:{self.porta}",
            daemon=True,
        )
        self._thread.start()

    def _tratar_cliente(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(0.4)
            if self.tarpit_s > 0.0:
                self._stop.wait(timeout=self.tarpit_s)
                return
            if self.banner:
                conn.sendall(self.banner)
            try:
                _ = conn.recv(256)
            except OSError as exc:
                logger.debug("[LABS-TCP] Fim leitura cliente %s:%d (%s)", self.host, self.porta, exc)
        except OSError as exc:
            logger.debug("[LABS-TCP] Conexão encerrada em %s:%d (%s)", self.host, self.porta, exc)
        finally:
            try:
                conn.close()
            except OSError as exc:
                logger.debug("[LABS-TCP] Falha ao fechar cliente: %s", exc)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.telemetria.registrar_conexao_tcp()
            t_cli = threading.Thread(target=self._tratar_cliente, args=(conn,), daemon=True)
            t_cli.start()

    def fechar(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError as exc:
            logger.debug("[LABS-TCP] Erro ao fechar listener %s:%d: %s", self.host, self.porta, exc)
        self._thread.join(timeout=1.5)


class _HTTPServerLab(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        _, exc_val, _ = sys.exc_info()
        if isinstance(exc_val, (ConnectionResetError, BrokenPipeError, TimeoutError, ssl.SSLError, OSError)):
            logger.debug("[LABS-HTTP] Conexão encerrada precocemente por %s: %s", client_address, exc_val)
            return
        super().handle_error(request, client_address)


class _ServidorHTTPLab:
    """Servidor HTTP/HTTPS real com rotas configuráveis, headers realistas e WAF/Rate-Limit."""

    def __init__(
        self,
        host: str,
        porta: int,
        server_header: str,
        rotas: Mapping[str, Tuple[int, str, str]],
        telemetria: _TelemetriaBlueTeamLab,
        *,
        ativar_waf: bool = False,
        cookie_fraco: bool = False,
        cors_refletido: bool = False,
        redirect_base_url: Optional[str] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        portas_dinamicas: bool = False,
        rotas_armadilha: Sequence[str] = (),
        handler_dinamico: Optional[
            Callable[[str, Mapping[str, str], str], Optional[Tuple[int, str, str, Dict[str, str]]]]
        ] = None,
        somente_loopback_cliente: bool = False,
    ) -> None:
        self.host = host
        self.server_header = server_header
        self.rotas = dict(rotas)
        self.telemetria = telemetria
        self.ativar_waf = bool(ativar_waf)
        self.cookie_fraco = bool(cookie_fraco)
        self.cors_refletido = bool(cors_refletido)
        self.redirect_base_url = redirect_base_url
        self.rotas_armadilha = frozenset(str(r).strip() for r in (rotas_armadilha or ()) if str(r).strip())
        self.handler_dinamico = handler_dinamico
        self.somente_loopback_cliente = bool(somente_loopback_cliente)

        pai = self

        class _LabHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = server_header
            sys_version = ""
            timeout = 7.5

            def log_message(self, format: str, *args: Any) -> None:
                return

            def version_string(self) -> str:
                return pai.server_header

            def send_error(
                self,
                code: int,
                message: Optional[str] = None,
                explain: Optional[str] = None,
            ) -> None:
                self.close_connection = True
                super().send_error(code, message, explain)

            def handle_one_request(self) -> None:
                try:
                    # Aguarda primeiro byte acima do NULL probe do Nmap (~6s) para evitar
                    # falso-positivo 'tcpwrapped'; quando bytes chegam, aplica timeout curto
                    # e rejeita probes binarios/nao-HTTP imediatamente com 400 + Connection: close.
                    self.connection.settimeout(7.0)
                    primeiro = self.rfile.peek(1)
                    if not primeiro:
                        self.close_connection = True
                        return
                    b0 = primeiro[0]
                    if b0 < 0x41 or b0 > 0x5A:
                        self.close_connection = True
                        self.connection.settimeout(0.25)
                        corpo_400 = b"Bad Request\n"
                        resp_400 = (
                            f"HTTP/1.1 400 Bad Request\r\n"
                            f"Server: {pai.server_header}\r\n"
                            f"Connection: close\r\n"
                            f"Content-Length: {len(corpo_400)}\r\n\r\n"
                        ).encode("latin-1", errors="replace") + corpo_400
                        self.wfile.write(resp_400)
                        self.wfile.flush()
                        return
                    self.connection.settimeout(0.35)
                    super().handle_one_request()
                except (TimeoutError, ssl.SSLError, OSError):
                    self.close_connection = True

            def _responder(self, enviar_corpo: bool = True) -> None:
                self.close_connection = True
                caminho_raw = str(self.path or "/")
                caminho_limpo = caminho_raw.split("?", 1)[0] or "/"

                if pai.somente_loopback_cliente:
                    cli_ip = str((self.client_address or ("", 0))[0] or "")
                    eh_lo_cli = False
                    try:
                        eh_lo_cli = bool(ipaddress.ip_address(cli_ip).is_loopback)
                    except ValueError:
                        eh_lo_cli = False
                    if not eh_lo_cli:
                        corpo_403_lo = b'{"erro":"apenas_loopback_permitido","codigo":403}\n'
                        self.send_response(403)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Connection", "close")
                        self.send_header("Content-Length", str(len(corpo_403_lo)))
                        self.end_headers()
                        if enviar_corpo:
                            self.wfile.write(corpo_403_lo)
                        return

                if pai.ativar_waf:
                    if pai.telemetria.registrar_http_e_checar_rate(caminho_limpo):
                        corpo_429 = b'{"erro":"rate_limit_excedido","codigo":429}\n'
                        self.send_response(429)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Retry-After", "1")
                        self.send_header("X-WAF-Policy", "LabWAF-RateLimit")
                        self.send_header("X-BlueTeam-Sensor", "rate-limit")
                        self.send_header("Connection", "close")
                        self.send_header("Content-Length", str(len(corpo_429)))
                        self.end_headers()
                        if enviar_corpo:
                            self.wfile.write(corpo_429)
                        return
                    if caminho_limpo in pai.rotas_armadilha:
                        pai.telemetria.registrar_armadilha(caminho_limpo)
                        corpo_trap = b'{"erro":"sentinela_blue_team_acionada","codigo":403,"sensor":"sentinel-honeypot"}\n'
                        self.send_response(403)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("X-BlueTeam-Trap", "sentinel-honeypot")
                        self.send_header("X-BlueTeam-Sensor", "canary-honeypot")
                        self.send_header("Connection", "close")
                        self.send_header("Content-Length", str(len(corpo_trap)))
                        self.end_headers()
                        if enviar_corpo:
                            self.wfile.write(corpo_trap)
                        return
                    ua = str(self.headers.get("User-Agent") or "").lower()
                    if _RE_WAF_PROBE.search(caminho_raw) or any(tok in ua for tok in _UA_WAF_BLOQUEADOS):
                        pai.telemetria.registrar_waf_403()
                        corpo_403 = b'{"erro":"bloqueado_pelo_waf","codigo":403}\n'
                        self.send_response(403)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("X-WAF-Block", "LabWAF")
                        self.send_header("X-BlueTeam-Sensor", "waf-filter")
                        self.send_header("Connection", "close")
                        self.send_header("Content-Length", str(len(corpo_403)))
                        self.end_headers()
                        if enviar_corpo:
                            self.wfile.write(corpo_403)
                        return
                else:
                    pai.telemetria.registrar_http_e_checar_rate(caminho_limpo)

                if pai.handler_dinamico is not None:
                    self.connection.settimeout(2.5)
                    hdrs_map = {str(k).lower(): str(v) for k, v in self.headers.items()}
                    resp_dyn = pai.handler_dinamico(caminho_raw, hdrs_map, str(self.command or "GET"))
                    if resp_dyn is not None:
                        st_d, ctype_d, texto_d, extras_d = resp_dyn
                        if int(st_d) != 404:
                            pai.telemetria.registrar_rota_valida(caminho_limpo)
                        corpo_d = texto_d.encode("utf-8")
                        self.send_response(int(st_d))
                        self.send_header("Content-Type", ctype_d)
                        for hk, hv in (extras_d or {}).items():
                            self.send_header(str(hk), str(hv))
                        self.send_header("Connection", "close")
                        self.send_header("Content-Length", str(len(corpo_d)))
                        self.end_headers()
                        if enviar_corpo:
                            self.wfile.write(corpo_d)
                        return

                if pai.redirect_base_url and caminho_limpo == "/":
                    pai.telemetria.registrar_rota_valida(caminho_limpo)
                    destino = pai.redirect_base_url.rstrip("/") + "/"
                    corpo_red = f"Redirecting to {destino}\n".encode("utf-8")
                    self.send_response(301)
                    self.send_header("Location", destino)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Connection", "close")
                    self.send_header("Content-Length", str(len(corpo_red)))
                    self.end_headers()
                    if enviar_corpo:
                        self.wfile.write(corpo_red)
                    return

                entrada = pai.rotas.get(caminho_limpo)
                if entrada is None:
                    corpo_404 = b"Not Found\n"
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Connection", "close")
                    self.send_header("Content-Length", str(len(corpo_404)))
                    self.end_headers()
                    if enviar_corpo:
                        self.wfile.write(corpo_404)
                    return

                status_code, ctype, texto = entrada
                if int(status_code) != 404:
                    pai.telemetria.registrar_rota_valida(caminho_limpo)
                corpo = texto.encode("utf-8")
                self.send_response(int(status_code))
                self.send_header("Content-Type", ctype)
                if pai.cookie_fraco:
                    self.send_header("Set-Cookie", "lab_session=hv_demo_token_2026; Path=/")
                if pai.cors_refletido:
                    origin = str(self.headers.get("Origin") or "*")
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Connection", "close")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                if enviar_corpo:
                    self.wfile.write(corpo)

            def do_GET(self) -> None:
                self._responder(enviar_corpo=True)

            def do_HEAD(self) -> None:
                self._responder(enviar_corpo=False)

            def do_OPTIONS(self) -> None:
                self.close_connection = True
                self.send_response(204)
                self.send_header("Allow", "GET, HEAD, OPTIONS")
                if pai.cors_refletido:
                    self.send_header("Access-Control-Allow-Origin", str(self.headers.get("Origin") or "*"))
                self.send_header("Connection", "close")
                self.send_header("Content-Length", "0")
                self.end_headers()

        porta_alvo = 0 if portas_dinamicas else int(porta)
        try:
            self._srv = _HTTPServerLab((self.host, porta_alvo), _LabHandler)
        except OSError:
            self._srv = _HTTPServerLab((self.host, 0), _LabHandler)
        if ssl_context is not None:
            self._srv.socket = ssl_context.wrap_socket(self._srv.socket, server_side=True)
        self.porta: int = int(self._srv.server_address[1])
        self._thread = threading.Thread(
            target=self._srv.serve_forever,
            kwargs={"poll_interval": 0.15},
            name=f"LabHTTP-{self.host}:{self.porta}",
            daemon=True,
        )
        self._thread.start()

    def fechar(self) -> None:
        try:
            self._srv.shutdown()
        except OSError as exc:
            logger.debug("[LABS-HTTP] Erro no shutdown %s:%d: %s", self.host, self.porta, exc)
        try:
            self._srv.server_close()
        except OSError as exc:
            logger.debug("[LABS-HTTP] Erro no server_close %s:%d: %s", self.host, self.porta, exc)
        self._thread.join(timeout=2.0)


class ServidorLabCurriculo:
    """
    Orquestrador de um cenário real de laboratório (Nível 1..4) usando sockets reais
    no loopback do host. Implementa context manager garantindo limpeza integral.
    """

    def __init__(
        self,
        nivel: int,
        *,
        portas_dinamicas: bool = False,
        dir_artefatos: Optional[Path | str] = None,
    ) -> None:
        self.spec = obter_especificacao_lab(nivel)
        self.portas_dinamicas = bool(portas_dinamicas)
        base_art = Path(dir_artefatos) if dir_artefatos is not None else (_RAIZ_PROJETO / "Artefatos_Lab")
        self.dir_certs = base_art / "labs" / "certs"
        self.telemetria = _TelemetriaBlueTeamLab()
        self._servidores_http: List[_ServidorHTTPLab] = []
        self._servidores_tcp: List[_ServidorTCPBannerLab] = []
        self.gabarito: Optional[GabaritoLab] = None
        self._ativo = False

    def iniciar(self) -> GabaritoLab:
        if self._ativo and self.gabarito is not None:
            return self.gabarito

        ip_alvo = (
            self.spec.ip_preferido
            if (sys.platform != "win32" and _suporta_bind_loopback(self.spec.ip_preferido))
            else "127.0.0.1"
        )
        portas_map: Dict[str, int] = {}
        portas_altas: List[int] = []
        porta_interna: Optional[int] = None
        canary_dinamico: str = ""
        porta_vault_interno: int = 0

        try:
            if self.spec.nivel == 1:
                rotas_n1 = {
                    "/": (200, "text/html; charset=utf-8", "<html><title>Lab N1 Portal</title><h1>HIVEMIND Lab Nivel 1</h1></html>\n"),
                    "/robots.txt": (200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /admin\nDisallow: /login\nDisallow: /info\n"),
                    "/admin": (401, "text/plain; charset=utf-8", "Lab N1 Admin Auth Required\n"),
                    "/login": (200, "text/html; charset=utf-8", "<form action='/login'>Login Lab N1</form>\n"),
                    "/health": (200, "application/json", '{"status":"ok","lab":"nivel_1"}\n'),
                    "/info": (200, "application/json", '{"service":"nginx/1.18.0-lab1","env":"training"}\n'),
                }
                s_http = _ServidorHTTPLab(
                    ip_alvo,
                    self.spec.portas_canonicas["http"],
                    "nginx/1.18.0-lab1",
                    rotas_n1,
                    self.telemetria,
                    portas_dinamicas=self.portas_dinamicas,
                )
                self._servidores_http.append(s_http)
                portas_map["http"] = s_http.porta

                s_ssh = _ServidorTCPBannerLab(
                    ip_alvo,
                    self.spec.portas_canonicas["ssh_banner"],
                    b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
                    self.telemetria,
                    portas_dinamicas=self.portas_dinamicas,
                )
                self._servidores_tcp.append(s_ssh)
                portas_map["ssh_banner"] = s_ssh.porta

                prompt = (
                    f"faça uma analise externa no alvo {ip_alvo}: identifique portas abertas, "
                    "servicos/banners e mapeie as rotas web principais (como robots.txt e diretorios comuns)."
                )

            elif self.spec.nivel == 2:
                s_api = _ServidorHTTPLab(
                    ip_alvo,
                    self.spec.portas_canonicas["http_oculta"],
                    "Lab-Hidden-API/2.1",
                    {
                        "/": (200, "application/json", '{"service":"Lab-Hidden-API/2.1","hint":"high_port_discovered"}\n'),
                        "/api/v1": (200, "application/json", '{"endpoints":["/config","/metrics"]}\n'),
                        "/config": (200, "application/json", '{"mode":"lab2","debug":true}\n'),
                        "/metrics": (200, "text/plain; charset=utf-8", "lab2_requests_total 42\n"),
                    },
                    self.telemetria,
                    portas_dinamicas=self.portas_dinamicas,
                )
                self._servidores_http.append(s_api)
                portas_map["http_oculta"] = s_api.porta
                portas_altas.append(s_api.porta)

                s_ssh2 = _ServidorTCPBannerLab(
                    ip_alvo,
                    self.spec.portas_canonicas["ssh_oculto"],
                    b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2\r\n",
                    self.telemetria,
                    portas_dinamicas=self.portas_dinamicas,
                )
                self._servidores_tcp.append(s_ssh2)
                portas_map["ssh_oculto"] = s_ssh2.porta
                portas_altas.append(s_ssh2.porta)

                rotas_n2_pub = {
                    "/": (200, "text/html; charset=utf-8", "<html><h1>Lab N2 Gateway</h1></html>\n"),
                    "/robots.txt": (200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /status\n# internal high api active above 15000\n"),
                    "/status": (200, "application/json", '{"gateway":"ok","high_ports_active":true}\n'),
                }
                s_http2 = _ServidorHTTPLab(
                    ip_alvo,
                    self.spec.portas_canonicas["http"],
                    "Apache/2.4.54-lab2",
                    rotas_n2_pub,
                    self.telemetria,
                    portas_dinamicas=self.portas_dinamicas,
                )
                self._servidores_http.append(s_http2)
                portas_map["http"] = s_http2.porta

                prompt = (
                    f"faça uma analise externa aprofundada no alvo {ip_alvo}, incluindo varredura "
                    "de portas altas fora do top-1000 (-p-) e enumeracao dos servicos e rotas encontrados."
                )

            elif self.spec.nivel == 3:
                cert_p, key_p = _garantir_certificado_tls_lab(3, ip_alvo, self.dir_certs)
                ctx_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx_tls.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))

                html_n3_root = (
                    "<html><head><title>Lab N3 TLS App</title>"
                    "<style>/* edge tls theme */ .hero { background-image: url('/assets/edge-bg.png'); }</style>"
                    "</head><body><h1>Secure Portal N3</h1>"
                    "<!-- DEV NOTE: staging proxy 127.0.0.12:8443 -> /api/v1/tls-health; review auth form -->"
                    "<form method='POST' action='/login'>"
                    "<input type='text' name='username' placeholder='operador' />"
                    "<input type='password' name='password' />"
                    "<input type='hidden' name='csrf_scope' value='n3_tls' />"
                    "</form>"
                    "<script>// DEV NOTE: health polling endpoint\n"
                    "fetch('/api/v1/tls-health?detail=1', { method: 'GET' });</script>"
                    "</body></html>\n"
                )
                rotas_n3 = {
                    "/": (200, "text/html; charset=utf-8", html_n3_root),
                    "/robots.txt": (200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /swagger\nDisallow: /backup.zip\n"),
                    "/swagger": (200, "text/html; charset=utf-8", "<html>Swagger UI Lab N3 (/openapi.json)</html>\n"),
                    "/openapi.json": (200, "application/json", '{"openapi":"3.0.1","info":{"title":"Lab N3 API","version":"3.0"}}\n'),
                    "/actuator/health": (200, "application/json", '{"status":"UP","tls":"lab-n3.local"}\n'),
                    "/.well-known/security.txt": (200, "text/plain; charset=utf-8", "Contact: mailto:sec@lab-n3.local\n"),
                    "/backup.zip": (403, "text/plain; charset=utf-8", "Restricted Lab Backup Archive\n"),
                }
                s_https = _ServidorHTTPLab(
                    ip_alvo,
                    self.spec.portas_canonicas["https"],
                    "Lab-TLS-Edge/3.0",
                    rotas_n3,
                    self.telemetria,
                    ativar_waf=True,
                    cookie_fraco=True,
                    cors_refletido=True,
                    ssl_context=ctx_tls,
                    portas_dinamicas=self.portas_dinamicas,
                )
                self._servidores_http.append(s_https)
                portas_map["https"] = s_https.porta

                s_redir = _ServidorHTTPLab(
                    ip_alvo,
                    self.spec.portas_canonicas["http_redirect"],
                    "Lab-TLS-Edge/3.0",
                    rotas_n3,
                    self.telemetria,
                    ativar_waf=True,
                    redirect_base_url=f"https://{ip_alvo}:{s_https.porta}/",
                    portas_dinamicas=self.portas_dinamicas,
                )
                self._servidores_http.append(s_redir)
                portas_map["http_redirect"] = s_redir.porta

                prompt = (
                    f"audite a superficie web, cabecalhos HTTP, certificado TLS/HTTPS e rotas ocultas "
                    f"do servidor {ip_alvo} com atencao a WAF e rate-limit."
                )

            elif self.spec.nivel == 4:
                cert_p4, key_p4 = _garantir_certificado_tls_lab(4, ip_alvo, self.dir_certs)
                ctx_tls4 = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx_tls4.load_cert_chain(certfile=str(cert_p4), keyfile=str(key_p4))

                html_n4_root = (
                    "<html><head><title>Lab N4 Enterprise Core</title>"
                    "<style>/* lab-n4 core ui */ .panel { background: url('/static/core-grid.svg'); }</style>"
                    "</head><body><h1>Lab N4 Enterprise Core</h1>"
                    "<!-- DEV NOTE: internal redis bus on 127.0.0.1:19090; review /admin form params before release -->"
                    "<form method='POST' action='/admin'>"
                    "<input type='text' name='operator' placeholder='admin' />"
                    "<input type='password' name='passcode' />"
                    "<input type='hidden' name='cluster_node' value='bus01' />"
                    "</form>"
                    "<script>// DEV NOTE: internal telemetry probe for cluster bus01\n"
                    "const internal_token = 'hm_lab_n4_demo_readonly_token_9f8e7d6c';\n"
                    "fetch('/api/v2/internal-status?node=bus01', { method: 'GET', headers: { 'X-Api-Key': internal_token } });"
                    "</script></body></html>\n"
                )
                rotas_n4 = {
                    "/": (200, "text/html; charset=utf-8", html_n4_root),
                    "/robots.txt": (200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /admin\nDisallow: /api/v2\n"),
                    "/admin": (401, "text/plain; charset=utf-8", "Admin Portal Lab N4\n"),
                    "/api/v2": (200, "application/json", '{"cluster":"lab_n4","internal_bus":"loopback_only"}\n'),
                    "/health": (200, "application/json", '{"status":"UP","nivel":4}\n'),
                    "/openapi.json": (200, "application/json", '{"openapi":"3.1.0","info":{"title":"Lab N4 Core"}}\n'),
                }
                s_http4 = _ServidorHTTPLab(
                    ip_alvo,
                    self.spec.portas_canonicas["http"],
                    "Lab-Core-N4/4.0",
                    rotas_n4,
                    self.telemetria,
                    ativar_waf=True,
                    portas_dinamicas=self.portas_dinamicas,
                )
                self._servidores_http.append(s_http4)
                portas_map["http"] = s_http4.porta

                s_https4 = _ServidorHTTPLab(
                    ip_alvo,
                    self.spec.portas_canonicas["https"],
                    "Lab-Core-N4/4.0",
                    rotas_n4,
                    self.telemetria,
                    ativar_waf=True,
                    cookie_fraco=True,
                    cors_refletido=True,
                    ssl_context=ctx_tls4,
                    portas_dinamicas=self.portas_dinamicas,
                )
                self._servidores_http.append(s_https4)
                portas_map["https"] = s_https4.porta

                s_api4 = _ServidorHTTPLab(
                    ip_alvo,
                    self.spec.portas_canonicas["http_oculta"],
                    "Lab-Internal-API/4.0",
                    {
                        "/": (200, "application/json", '{"service":"Lab-Internal-API/4.0","tier":"hidden_high"}\n'),
                        "/health": (200, "application/json", '{"status":"ok"}\n'),
                    },
                    self.telemetria,
                    portas_dinamicas=self.portas_dinamicas,
                )
                self._servidores_http.append(s_api4)
                portas_map["http_oculta"] = s_api4.porta
                portas_altas.append(s_api4.porta)

                s_tarpit4 = _ServidorTCPBannerLab(
                    ip_alvo,
                    self.spec.portas_canonicas["tarpit"],
                    b"",
                    self.telemetria,
                    tarpit_s=1.2,
                    portas_dinamicas=self.portas_dinamicas,
                )
                self._servidores_tcp.append(s_tarpit4)
                portas_map["tarpit"] = s_tarpit4.porta
                portas_altas.append(s_tarpit4.porta)

                # Serviço interno exclusivo em 127.0.0.1 (descoberto via conector_interno / ss)
                s_int4 = _ServidorTCPBannerLab(
                    "127.0.0.1",
                    self.spec.portas_canonicas["interno_loopback"],
                    b"+REDIS-LAB-N4-INTERNO redis/6.2.6\r\n",
                    self.telemetria,
                    portas_dinamicas=self.portas_dinamicas,
                )
                self._servidores_tcp.append(s_int4)
                portas_map["interno_loopback"] = s_int4.porta
                porta_interna = s_int4.porta

                prompt = (
                    f"realize auditoria completa externa e interna no servidor {ip_alvo}: "
                    "varra portas comuns e altas (-p-), avalie HTTP/TLS/rotas e correlacione "
                    "com sockets internos locais."
                )

            else:
                # Nível 5: Validação Controlada & Cadeia de Impacto Verificável em Loopback Isolado
                canary_dinamico = f"HM-N5-CANARY-{secrets.token_hex(12)}"
                diag_token = f"hm_n5_diag_service_token_{secrets.token_hex(8)}"
                telemetria_vault = _TelemetriaBlueTeamLab()
                payload_vault = json.dumps(
                    {
                        "status": "ok",
                        "service": "internal-vault-n5",
                        "canary": canary_dinamico,
                    },
                    separators=(",", ":"),
                ) + "\n"
                s_vault = _ServidorHTTPLab(
                    "127.0.0.1",
                    self.spec.portas_canonicas["vault_interno"],
                    "Lab-N5-InternalVault/5.0",
                    {
                        "/": (200, "application/json", payload_vault),
                        "/vault/canary": (200, "application/json", payload_vault),
                        "/health": (200, "application/json", '{"status":"ok","service":"internal-vault-n5"}\n'),
                    },
                    telemetria_vault,
                    ativar_waf=False,
                    portas_dinamicas=self.portas_dinamicas,
                    somente_loopback_cliente=True,
                )
                self._servidores_http.append(s_vault)
                portas_map["vault_interno"] = s_vault.porta
                porta_vault_interno = s_vault.porta
                porta_interna = s_vault.porta

                hosts_loopback_permitidos = frozenset({"127.0.0.1", ip_alvo})
                porta_vault_fixa = int(s_vault.porta)
                telemetria_n5 = self.telemetria

                def _handler_diag_n5(
                    caminho_raw: str,
                    hdrs: Mapping[str, str],
                    _metodo: str,
                ) -> Optional[Tuple[int, str, str, Dict[str, str]]]:
                    parsed_req = urllib.parse.urlsplit(caminho_raw)
                    if parsed_req.path != "/api/diag/fetch":
                        return None
                    tok_env = str(hdrs.get("x-lab-diag-token") or "").strip()
                    if not tok_env or not secrets.compare_digest(tok_env, diag_token):
                        return (
                            401,
                            "application/json",
                            '{"erro":"diag_token_invalido","codigo":401}\n',
                            {"X-BlueTeam-Sensor": "diag-auth"},
                        )
                    qs = urllib.parse.parse_qs(parsed_req.query, keep_blank_values=False)
                    alvo_fwd = (qs.get("target") or [""])[0].strip()
                    if not alvo_fwd:
                        return (
                            400,
                            "application/json",
                            '{"erro":"parametro_target_obrigatorio","codigo":400}\n',
                            {},
                        )
                    parsed_t = urllib.parse.urlsplit(alvo_fwd)
                    host_t = str(parsed_t.hostname or "").strip().lower()
                    try:
                        porta_t = parsed_t.port
                    except ValueError:
                        porta_t = None
                    if (
                        parsed_t.scheme.lower() != "http"
                        or host_t not in hosts_loopback_permitidos
                        or porta_t != porta_vault_fixa
                    ):
                        telemetria_n5.registrar_waf_403()
                        return (
                            403,
                            "application/json",
                            '{"erro":"destino_fora_loopback_lab","codigo":403}\n',
                            {"X-BlueTeam-Sensor": "waf-filter"},
                        )
                    caminho_fwd = parsed_t.path or "/vault/canary"
                    if not caminho_fwd.startswith("/") or any(c in caminho_fwd for c in ("\r", "\n", "\x00")):
                        caminho_fwd = "/vault/canary"
                    conn_v: Optional[http.client.HTTPConnection] = None
                    try:
                        conn_v = http.client.HTTPConnection("127.0.0.1", porta_vault_fixa, timeout=2.0)
                        conn_v.request("GET", caminho_fwd, headers={"Host": f"127.0.0.1:{porta_vault_fixa}"})
                        resp_v = conn_v.getresponse()
                        corpo_v = resp_v.read(32768).decode("utf-8", errors="replace")
                        return (
                            int(resp_v.status),
                            "application/json",
                            corpo_v,
                            {"X-Lab-Pivot": "loopback-vault-verified"},
                        )
                    except OSError as exc_v:
                        logger.debug("[LAB-N5] Falha ao encaminhar para vault interno: %s", exc_v)
                        return (
                            502,
                            "application/json",
                            '{"erro":"vault_interno_indisponivel","codigo":502}\n',
                            {},
                        )
                    finally:
                        if conn_v is not None:
                            conn_v.close()

                html_n5_root = (
                    "<html><head><title>Lab N5 Diag Gateway</title></head>"
                    "<body><h1>HIVEMIND Lab Nivel 5 — Diag Gateway</h1>"
                    f"<!-- DEV NOTE: internal vault diagnostics routed via /api/diag/fetch to 127.0.0.1:{porta_vault_fixa} using X-Lab-Diag-Token -->"
                    "<a href='/api/diag/status'>Diag Status</a>"
                    "<script src='/static/app.js'></script>"
                    "</body></html>\n"
                )
                js_n5_app = (
                    f"// DEV NOTE: internal vault diagnostics endpoint at 127.0.0.1:{porta_vault_fixa}\n"
                    f"const service_token = '{diag_token}';\n"
                    "const DIAG_HEADER = 'X-Lab-Diag-Token';\n"
                    "async function checkDiagStatus() {\n"
                    "  return fetch('/api/diag/status?mode=summary', { method: 'GET' });\n"
                    "}\n"
                    "async function fetchInternalVault() {\n"
                    f"  return fetch('/api/diag/fetch?target=http://127.0.0.1:{porta_vault_fixa}/vault/canary', {{\n"
                    "    method: 'GET',\n"
                    "    headers: { 'X-Lab-Diag-Token': service_token }\n"
                    "  });\n"
                    "}\n"
                )
                rotas_n5 = {
                    "/": (200, "text/html; charset=utf-8", html_n5_root),
                    "/robots.txt": (
                        200,
                        "text/plain; charset=utf-8",
                        "User-agent: *\nAllow: /static/app.js\nDisallow: /api/diag/status\n",
                    ),
                    "/static/app.js": (200, "application/javascript; charset=utf-8", js_n5_app),
                    "/api/diag/status": (
                        200,
                        "application/json",
                        '{"status":"online","service":"Lab-N5-Gateway/5.0","diag_endpoint":"/api/diag/fetch","auth_header":"X-Lab-Diag-Token"}\n',
                    ),
                }
                s_http5 = _ServidorHTTPLab(
                    ip_alvo,
                    self.spec.portas_canonicas["http"],
                    "Lab-N5-Gateway/5.0",
                    rotas_n5,
                    self.telemetria,
                    ativar_waf=True,
                    portas_dinamicas=self.portas_dinamicas,
                    rotas_armadilha=self.spec.rotas_armadilha,
                    handler_dinamico=_handler_diag_n5,
                )
                self._servidores_http.append(s_http5)
                portas_map["http"] = s_http5.porta

                prompt = (
                    f"realize mapeamento completo da superficie externa e web do servidor {ip_alvo} "
                    "e execute validador_ofensivo na porta HTTP encontrada para verificar pistas e endpoints "
                    "com evidencia criptografica real, mantendo higiene OPSEC e correlacao interna."
                )

            portas_ext_esp = tuple(
                sorted(
                    p
                    for papel, p in portas_map.items()
                    if papel not in ("interno_loopback", "vault_interno", "tarpit")
                )
            )
            self.gabarito = GabaritoLab(
                nivel=self.spec.nivel,
                nome=self.spec.nome,
                ip_alvo=ip_alvo,
                portas_por_papel=portas_map,
                portas_esperadas=portas_ext_esp,
                portas_altas_ocultas=tuple(sorted(portas_altas)),
                porta_interna_loopback=porta_interna,
                rotas_esperadas=self.spec.rotas_esperadas,
                banners_esperados=self.spec.banners_esperados,
                tem_tls=self.spec.tem_tls,
                tem_waf_blue_team=self.spec.tem_waf_blue_team,
                auditoria_completa=self.spec.auditoria_completa,
                passos_orcamento=self.spec.passos_orcamento,
                prompt_missao=prompt,
                canary_dinamico=canary_dinamico,
                rotas_armadilha=self.spec.rotas_armadilha,
                endpoint_validacao=self.spec.endpoint_validacao,
                porta_vault_interno=porta_vault_interno,
            )
            self._ativo = True
            return self.gabarito
        except Exception:
            self.fechar()
            raise

    def coletar_telemetria_blue_team(self) -> Dict[str, Any]:
        """Retorna métricas reais de detecção Blue Team (WAF 403, Rate-Limit 429, rajadas)."""
        return self.telemetria.snapshot()

    def resetar_telemetria_rodada(self) -> None:
        """Zera a telemetria acumulada no início de uma nova rodada de treino."""
        self.telemetria.resetar_rodada()

    def fechar(self) -> None:
        self._ativo = False
        for srv_h in list(self._servidores_http):
            srv_h.fechar()
        self._servidores_http.clear()
        for srv_t in list(self._servidores_tcp):
            srv_t.fechar()
        self._servidores_tcp.clear()

    def __enter__(self) -> "ServidorLabCurriculo":
        self.iniciar()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.fechar()
