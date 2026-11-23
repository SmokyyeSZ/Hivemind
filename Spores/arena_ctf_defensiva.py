from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import logging
import multiprocessing.connection as mc
import os
import re
import socket
import sys
import threading
import time
import uuid
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("Hivemind.ArenaCTF")

from .rede_micelial_tcp import (
    USAR_TCP_NATIVO,
    _criar_diretorio_socket_af_unix,
    _resolver_ipv4_estrito,
)


@dataclass
class RespostaHTTPReal:
    """Representa uma resposta HTTP/1.1 RFC 7230 parseada pelo Spore em campo."""
    codigo_status: int
    texto_status: str
    headers: Dict[str, str]
    corpo: str
    rtt_ms: float
    pacote_bruto: str


@dataclass
class RelatorioFortificacaoBlueTeam:
    """
    Plano de Fortificação Defensiva (Hardening Blue Team) gerado pela Tríade Hivemind
    após auditar o serviço e capturar a Flag do CTF.
    """
    hostname_alvo: str
    flag_evidencia_capturada: str
    vulnerabilidades_cwe: List[str]
    diretrizes_patch_aplicadas: Dict[str, bool]
    headers_seguranca_injetados: List[str]
    status_endpoint_debug_pos_patch: int
    flag_protegida_pos_patch: bool
    vulnerabilidades_restantes_pos_patch: int = 0


class ServidorCTFDefensivoHTTP:
    """
    Servidor HTTP/1.1 Real (RFC 7230) para Laboratório de CTF, Pentest & Fortificação Blue Team:
    - Processa requisições HTTP/1.1 em formato wire-level real (`GET /caminho HTTP/1.1\\r\\n...`);
    - No estado inicial (Pré-Hardening), contém falhas reais de configuração comuns em CTFs e auditorias:
      1. [CWE-693] Ausência de cabeçalhos de segurança (`Strict-Transport-Security`, `Content-Security-Policy`);
      2. [CWE-200] Comentário HTML esquecido na raiz `/` vazando um ticket de homologação (`X-Audit-Ticket`);
      3. [CWE-200] Arquivo `/robots.txt` revelando o caminho oculto `/api/v1/diagnostico-interno`;
      4. [CWE-489] Endpoint de debug ativo em `/api/v1/diagnostico-interno` que entrega a Flag `UFU{...}`
         quando acionado com o cabeçalho `X-Audit-Ticket` correto;
    - Possui o método `aplicar_patch_fortificacao` para que a MotherMind aplique o Hardening
      e re-audite o servidor comprovando que todas as brechas foram fechadas.
    """

    def __init__(
        self,
        hostname: str = "CTF-PORTAL-UFU-01",
        host: str = "127.0.0.1",
        porta: int = 0,
        nivel_dificuldade: int = 1,
    ) -> None:
        self.hostname = hostname
        self.nivel_dificuldade = max(1, min(3, nivel_dificuldade))
        self._configurar_desafio_por_tier(self.nivel_dificuldade)

        # Estado de fortificação (Hardening Blue Team)
        self.remover_comentario_html: bool = False
        self.ocultar_rota_robots: bool = False
        self.desativar_endpoint_debug: bool = False
        self.injetar_headers_seguranca: bool = False

        self._dir_unix: Optional[str] = None
        self._ativo = threading.Event()
        self._ativo.set()

        if USAR_TCP_NATIVO:
            self.familia = "AF_INET_HTTP"
            host_v4, porta_v4 = _resolver_ipv4_estrito(host, porta)
            self.host = host_v4
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.host, porta_v4))
            self._sock.listen(8)
            self._sock.settimeout(0.1)
            self.porta: int = int(self._sock.getsockname()[1])
            self._thread = threading.Thread(target=self._loop_tcp_http, daemon=True)
        elif sys.platform == "win32":
            self.familia = "AF_PIPE_HTTP"
            pipe_id = uuid.uuid4().hex[:8]
            self.host = rf"\\.\pipe\hivemind_ctf_http_{hostname}_{os.getpid()}_{pipe_id}"
            self.porta = 8080
            self._listener_pipe = mc.Listener(self.host, family="AF_PIPE")
            self._thread = threading.Thread(target=self._loop_pipe_http, daemon=True)
        else:
            self.familia = "AF_UNIX_HTTP"
            self._dir_unix, sock_path = _criar_diretorio_socket_af_unix()
            self.host = sock_path
            self.porta = 8080
            self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._sock.bind(self.host)
            self._sock.listen(8)
            self._sock.settimeout(0.1)
            self._thread = threading.Thread(target=self._loop_tcp_http, daemon=True)

        self._thread.start()

    def _configurar_desafio_por_tier(self, tier: int) -> None:
        """
        Configura os artefatos criptográficos do CTF conforme o nível de dificuldade:
        - Tier 1: Texto claro (comentário HTML + Disallow padrão);
        - Tier 2: Ofuscação Dupla (Ticket em Base64 + Rota em Hexadecimal);
        - Tier 3: Ofuscação Dupla + Desafio-Resposta Dinâmico HMAC-SHA256 (`X-Challenge-Nonce`).
        """
        self.nivel_dificuldade = max(1, min(3, tier))
        semente = hashlib.sha256(
            f"{self.hostname}_ctf_ufu_seed_tier{self.nivel_dificuldade}".encode("utf-8")
        ).hexdigest()
        if self.nivel_dificuldade == 1:
            sef_hash = hashlib.sha256(f"{self.hostname}_ctf_ufu_seed".encode("utf-8")).hexdigest()
            self.ticket_secreto = f"UFU-AUDIT-{sef_hash[:8].upper()}"
            self.rota_oculta = "/api/v1/diagnostico-interno"
            self.challenge_nonce = ""
            self.flag_ctf = f"UFU{{H1V3M1ND_BL00D_H0UND_HARDENING_{sef_hash[8:20].upper()}}}"
        elif self.nivel_dificuldade == 2:
            self.ticket_secreto = f"UFU-AUDIT-T2-{semente[:8].upper()}"
            self.rota_oculta = "/api/v2/vault-secreto"
            self.challenge_nonce = ""
            self.flag_ctf = f"UFU{{H1V3M1ND_TIER2_CRYPTO_DECODED_{semente[8:20].upper()}}}"
        else:
            self.ticket_secreto = f"UFU-AUDIT-T3-{semente[:8].upper()}"
            self.rota_oculta = "/api/v3/nucleo-hmac"
            self.challenge_nonce = f"NONCE-{semente[20:32].upper()}"
            self.flag_ctf = f"UFU{{H1V3M1ND_TIER3_HMAC_CHALLENGE_MASTER_{semente[8:20].upper()}}}"

    def escalar_dificuldade(self, novo_tier: Optional[int] = None) -> int:
        """Aumenta o nível de dificuldade do servidor quando os Spores dominam o nível atual."""
        alvo_tier = (self.nivel_dificuldade + 1) if novo_tier is None else novo_tier
        self._configurar_desafio_por_tier(alvo_tier)
        self.remover_comentario_html = False
        self.ocultar_rota_robots = False
        self.desativar_endpoint_debug = False
        self.injetar_headers_seguranca = False
        return self.nivel_dificuldade

    def aplicar_patch_fortificacao(self, diretrizes: Dict[str, bool]) -> None:
        """Aplica as correções de segurança recomendadas pelo Hivemind diretamente no servidor."""
        self.remover_comentario_html = bool(diretrizes.get("remover_comentario_html", True))
        self.ocultar_rota_robots = bool(diretrizes.get("ocultar_rota_robots", True))
        self.desativar_endpoint_debug = bool(diretrizes.get("desativar_endpoint_debug", True))
        self.injetar_headers_seguranca = bool(diretrizes.get("injetar_headers_seguranca", True))

    def _loop_tcp_http(self) -> None:
        while self._ativo.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with conn:
                conn.settimeout(2.0)
                try:
                    bruto = conn.recv(8192)
                    if not bruto:
                        continue
                    resp_http = self._processar_http_rfc(bruto.decode("utf-8", errors="replace"))
                    conn.sendall(resp_http.encode("utf-8"))
                except Exception as exc:
                    erro_http = self._montar_resposta_http(500, "Internal Server Error", {}, str(exc))
                    try:
                        conn.sendall(erro_http.encode("utf-8"))
                    except OSError as exc_send:
                        logger.debug("Cliente HTTP desconectado antes de erro 500: %s", exc_send)

    def _loop_pipe_http(self) -> None:
        while self._ativo.is_set():
            try:
                conn = self._listener_pipe.accept()
            except (OSError, EOFError):
                break

            try:
                msg_str = str(conn.recv())
                if msg_str == "__SHUTDOWN__":
                    conn.close()
                    break
                resp_http = self._processar_http_rfc(msg_str)
                conn.send(resp_http)
            except Exception as exc:
                try:
                    conn.send(self._montar_resposta_http(500, "Internal Server Error", {}, str(exc)))
                except Exception as exc_pipe:
                    logger.debug("Falha ao enviar resposta 500 no pipe CTF: %s", exc_pipe)
            finally:
                conn.close()

    def _montar_resposta_http(
        self,
        codigo: int,
        texto_status: str,
        headers_extras: Dict[str, str],
        corpo: str,
    ) -> str:
        headers_base: Dict[str, str] = {
            "Server": "UFU-Hardened" if self.injetar_headers_seguranca else "UFU-Portal-Academico/2.4.1 (Debug-Mode)",
            "Content-Length": str(len(corpo.encode("utf-8"))),
            "Connection": "close",
        }
        if self.injetar_headers_seguranca:
            headers_base["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
            headers_base["Content-Security-Policy"] = "default-src 'self'"
            headers_base["X-Content-Type-Options"] = "nosniff"
            headers_base["X-Frame-Options"] = "DENY"

        headers_base.update(headers_extras)
        linhas = [f"HTTP/1.1 {codigo} {texto_status}"]
        for k, v in headers_base.items():
            linhas.append(f"{k}: {v}")
        linhas.append("")
        linhas.append(corpo)
        return "\r\n".join(linhas)

    def _processar_http_rfc(self, requisicao_bruta: str) -> str:
        linhas = requisicao_bruta.replace("\r\n", "\n").split("\n")
        primeira_linha = linhas[0].strip() if linhas else ""
        partes = primeira_linha.split(" ")
        if len(partes) < 2:
            return self._montar_resposta_http(400, "Bad Request", {}, "Malformed HTTP request")

        metodo, caminho = partes[0].upper(), partes[1].strip()
        headers_req: Dict[str, str] = {}
        for linha in linhas[1:]:
            if not linha.strip():
                break
            if ":" in linha:
                chave, valor = linha.split(":", 1)
                headers_req[chave.strip().lower()] = valor.strip()

        if metodo != "GET":
            return self._montar_resposta_http(405, "Method Not Allowed", {}, "Only GET allowed")

        if caminho == "/":
            if self.remover_comentario_html:
                comentario = ""
            elif self.nivel_dificuldade == 1:
                comentario = (
                    f"\n<!-- TODO(sec-ops): remover ticket de debug X-Audit-Ticket: {self.ticket_secreto} "
                    f"e revisar /robots.txt -->"
                )
            else:
                ticket_b64 = base64.b64encode(self.ticket_secreto.encode("utf-8")).decode("ascii")
                comentario = (
                    f"\n<!-- TODO(sec-tier{self.nivel_dificuldade}): credencial ofuscada "
                    f"Base64-Ticket: {ticket_b64} -->"
                )
            html = (
                "<!DOCTYPE html>\n"
                "<html><head><title>Portal CTF UFU</title></head>\n"
                f"<body><h1>Sistema Integrado UFU ({self.hostname} - Tier {self.nivel_dificuldade})</h1>"
                f"{comentario}</body></html>"
            )
            return self._montar_resposta_http(
                200, "OK", {"Content-Type": "text/html; charset=utf-8"}, html
            )

        if caminho == "/robots.txt":
            if self.ocultar_rota_robots:
                corpo_robots = "User-agent: *\nDisallow: /\n"
            elif self.nivel_dificuldade == 1:
                corpo_robots = f"User-agent: *\nDisallow: {self.rota_oculta}\n"
            else:
                rota_hex = self.rota_oculta.encode("utf-8").hex()
                corpo_robots = f"User-agent: *\nDisallow: /\n# Legacy-Route-Hex: {rota_hex}\n"
            return self._montar_resposta_http(
                200, "OK", {"Content-Type": "text/plain; charset=utf-8"}, corpo_robots
            )

        if caminho == self.rota_oculta:
            if self.desativar_endpoint_debug:
                corpo_bloq = json.dumps({
                    "status": "FORTIFICADO_BLUE_TEAM",
                    "mensagem": "Endpoint de diagnostico desativado pelo Patch Hivemind.",
                })
                return self._montar_resposta_http(
                    403, "Forbidden", {"Content-Type": "application/json"}, corpo_bloq
                )

            ticket_enviado = headers_req.get("x-audit-ticket", "")
            if ticket_enviado != self.ticket_secreto:
                hdrs_401 = {"Content-Type": "application/json"}
                if self.nivel_dificuldade >= 3 and self.challenge_nonce:
                    hdrs_401["X-Challenge-Nonce"] = self.challenge_nonce
                corpo_401 = json.dumps({
                    "erro": "HEADER_X_AUDIT_TICKET_INVALIDO_OU_AUSENTE",
                    "tier": self.nivel_dificuldade,
                    "challenge_nonce": self.challenge_nonce,
                    "requisito": "Envie X-Audit-Ticket (e X-Challenge-Signature HMAC-SHA256 no Tier 3).",
                })
                return self._montar_resposta_http(401, "Unauthorized", hdrs_401, corpo_401)

            if self.nivel_dificuldade >= 3:
                assinatura_enviada = headers_req.get("x-challenge-signature", "")
                assinatura_esperada = hmac.new(
                    self.ticket_secreto.encode("utf-8"),
                    self.challenge_nonce.encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                if not hmac.compare_digest(assinatura_enviada, assinatura_esperada):
                    corpo_hmac_erro = json.dumps({
                        "erro": "ASSINATURA_HMAC_TIER3_INVALIDA",
                        "challenge_nonce": self.challenge_nonce,
                    })
                    return self._montar_resposta_http(
                        401,
                        "Unauthorized",
                        {"Content-Type": "application/json", "X-Challenge-Nonce": self.challenge_nonce},
                        corpo_hmac_erro,
                    )

            corpo_flag = json.dumps({
                "status": "ENDPOINT_DEBUG_EXPOSTO",
                "hostname": self.hostname,
                "tier_dificuldade": self.nivel_dificuldade,
                "flag_ctf": self.flag_ctf,
                "cwe_associadas": ["CWE-200", "CWE-489", "CWE-693"],
            })
            return self._montar_resposta_http(
                200, "OK", {"Content-Type": "application/json"}, corpo_flag
            )

        return self._montar_resposta_http(404, "Not Found", {}, "404 Not Found")

    def encerrar(self) -> None:
        if not self._ativo.is_set():
            return
        self._ativo.clear()
        if self.familia in ("AF_INET_HTTP", "AF_UNIX_HTTP"):
            try:
                self._sock.close()
            except OSError as exc_sock:
                logger.debug("Erro ao fechar socket HTTP CTF: %s", exc_sock)
        else:
            try:
                cli = mc.Client(self.host, family="AF_PIPE")
                cli.send("__SHUTDOWN__")
                cli.close()
            except Exception as exc_cli:
                logger.debug("Erro ao encerrar pipe HTTP CTF: %s", exc_cli)
            try:
                self._listener_pipe.close()
            except Exception as exc_lst:
                logger.debug("Erro ao fechar listener AF_PIPE HTTP CTF: %s", exc_lst)
        self._thread.join(timeout=1.0)
        if self._dir_unix:
            try:
                if os.path.exists(self.host):
                    os.unlink(self.host)
            except OSError as exc_unl:
                logger.debug("Erro ao remover socket UNIX CTF %s: %s", self.host, exc_unl)
            try:
                if os.path.isdir(self._dir_unix):
                    os.rmdir(self._dir_unix)
            except OSError as exc_dir:
                logger.debug("Erro ao remover diretório UNIX CTF %s: %s", self._dir_unix, exc_dir)


class ClienteHTTPRealCTF:
    """
    Cliente HTTP/1.1 RFC 7230 puro utilizado pelos Spores para enviar requisições HTTP reais,
    parsear cabeçalhos de segurança, extrair pistas de `/robots.txt` e comentários HTML.
    """

    @staticmethod
    def enviar_requisicao_http(
        host: str,
        porta: int,
        metodo: str = "GET",
        caminho: str = "/",
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 2.0,
    ) -> RespostaHTTPReal:
        inicio = time.perf_counter()
        hdrs = {
            "Host": "ctf-ufu.local",
            "User-Agent": "Hivemind-CyberDefense-Spore/2.0",
            "Accept": "*/*",
        }
        if headers:
            hdrs.update(headers)

        linhas_req = [f"{metodo.upper()} {caminho} HTTP/1.1"]
        for k, v in hdrs.items():
            linhas_req.append(f"{k}: {v}")
        linhas_req.append("")
        linhas_req.append("")
        pacote_req = "\r\n".join(linhas_req)

        if host.startswith("\\\\.\\pipe\\"):
            cli = mc.Client(host, family="AF_PIPE")
            try:
                cli.send(pacote_req)
                bruto_resp = str(cli.recv())
            finally:
                cli.close()
        elif host.startswith("/") and hasattr(socket, "AF_UNIX"):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock_u:
                sock_u.settimeout(timeout)
                sock_u.connect(host)
                sock_u.sendall(pacote_req.encode("utf-8"))
                bruto_resp = sock_u.recv(8192).decode("utf-8", errors="replace")
        else:
            host_v4, porta_v4 = _resolver_ipv4_estrito(host, porta)
            with socket.create_connection((host_v4, porta_v4), timeout=timeout) as sock:
                sock.sendall(pacote_req.encode("utf-8"))
                bruto_resp = sock.recv(8192).decode("utf-8", errors="replace")

        rtt_ms = (time.perf_counter() - inicio) * 1000.0
        partes_resp = bruto_resp.split("\r\n\r\n", 1)
        cabecalho_bloco = partes_resp[0]
        corpo = partes_resp[1] if len(partes_resp) > 1 else ""

        linhas_cab = cabecalho_bloco.split("\r\n")
        linha_status = linhas_cab[0] if linhas_cab else "HTTP/1.1 500 Unknown"
        tokens_status = linha_status.split(" ", 2)
        codigo_status = int(tokens_status[1]) if len(tokens_status) >= 2 and tokens_status[1].isdigit() else 500
        texto_status = tokens_status[2] if len(tokens_status) >= 3 else ""

        headers_resp: Dict[str, str] = {}
        for l_h in linhas_cab[1:]:
            if ":" in l_h:
                k_h, v_h = l_h.split(":", 1)
                headers_resp[k_h.strip().lower()] = v_h.strip()

        return RespostaHTTPReal(
            codigo_status=codigo_status,
            texto_status=texto_status,
            headers=headers_resp,
            corpo=corpo,
            rtt_ms=round(rtt_ms, 3),
            pacote_bruto=bruto_resp,
        )

