import hashlib
import json
import logging
import multiprocessing.connection as mc
import os
import socket
import sys
import tempfile
import threading
import time
import uuid
from typing import Any, Dict, Optional, Set, Tuple

logger = logging.getLogger("Hivemind.RedeMicelialTCP")

if sys.platform == "win32":
    from .motor_dsu_binario import ControladorHotSwapDSU
else:
    ControladorHotSwapDSU = None  # type: ignore


def _resolver_ipv4_estrito(host: str, porta: int) -> Tuple[str, int]:
    """
    Resolve host e porta estritamente em IPv4 (AF_INET) usando o resolver do sistema,
    eliminando dependência de IPv6 (`ipv6.method=disabled`) e sockets DNS crus 53/853.
    """
    host_limpo = str(host or "127.0.0.1").strip() or "127.0.0.1"
    infos = socket.getaddrinfo(host_limpo, int(porta), family=socket.AF_INET, type=socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"Nenhum endereço IPv4 AF_INET resolvido para '{host_limpo}:{porta}'.")
    sockaddr = infos[0][4]
    return str(sockaddr[0]), int(sockaddr[1])


def _criar_diretorio_socket_af_unix() -> Tuple[str, str]:
    """
    Cria diretório privado `0o700` no diretório temporário seguro do processo para socket `AF_UNIX`,
    validando o limite POSIX estrito de `sun_path <= 107` bytes antes do `bind()`.
    """
    dir_priv = tempfile.mkdtemp(prefix="hm_")
    try:
        os.chmod(dir_priv, 0o700)
        sock_path = os.path.join(dir_priv, "s.sock")
        if len(sock_path.encode("utf-8")) > 107:
            raise OSError(
                f"Caminho AF_UNIX '{sock_path}' excede 107 bytes ({len(sock_path.encode('utf-8'))} B)."
            )
        return dir_priv, sock_path
    except Exception:
        try:
            os.rmdir(dir_priv)
        except OSError as exc_rmdir:
            logger.debug("Falha ao remover diretório AF_UNIX após erro (%s): %s", dir_priv, exc_rmdir)
        raise


def _tcp_loopback_disponivel() -> bool:
    """Verifica empiricamente na pilha do Kernel se conexões AF_INET (127.0.0.1) são permitidas."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        porta = srv.getsockname()[1]
        with socket.create_connection(("127.0.0.1", porta), timeout=0.2):
            return True
    except OSError:
        return False
    finally:
        srv.close()


USAR_TCP_NATIVO = _tcp_loopback_disponivel()


class NoServidorTCP:
    """
    Nó de infraestrutura real operando sobre transporte de Kernel:
    - Usa Sockets TCP/IP (AF_INET 127.0.0.1) quando liberado pela pilha de rede;
    - Comuta automaticamente para Kernel Named Pipes (AF_PIPE \\.\\pipe\\... via npfs.sys)
      quando executado sob restrição de AppContainer/Sandbox sem AF_INET.
    Acoplado a um ControladorHotSwapDSU que executa código de máquina x86_64 real na MMU.
    """

    def __init__(
        self,
        hostname: str = "FW-TCP-UFU-01",
        protocolo_nativo: str = "HTTPS-TLS1.3",
        eh_honeypot: bool = False,
        host: str = "127.0.0.1",
        porta: int = 0,
        ids_hashes_bloqueados: Optional[Set[str]] = None,
        exigir_handshake_dpi: bool = False,
        porta_servico_logica: int = 443,
        tipo_servico: str = "FIREWALL",
    ) -> None:
        self.hostname = hostname
        self.protocolo_nativo = protocolo_nativo
        self.eh_honeypot = eh_honeypot
        self.ids_hashes_bloqueados = ids_hashes_bloqueados
        self.exigir_handshake_dpi = exigir_handshake_dpi
        self.porta_servico_logica = porta_servico_logica
        self.tipo_servico = tipo_servico
        self.ssh_hostkey_fp = (
            f"SHA256:{hashlib.sha256(f'{hostname}_ed25519'.encode('utf-8')).hexdigest()[:24]}"
        )
        self.web_csrf_nonce = hashlib.sha256(f"{hostname}_csrf_http2".encode("utf-8")).hexdigest()[:16]
        self.handshake_dpi_validado: bool = False
        self.dsu: Optional[Any] = ControladorHotSwapDSU() if (sys.platform == "win32" and ControladorHotSwapDSU is not None) else None
        self._dir_unix: Optional[str] = None
        self._ativo = threading.Event()
        self._ativo.set()

        if USAR_TCP_NATIVO:
            self.familia = "AF_INET_TCP"
            host_v4, porta_v4 = _resolver_ipv4_estrito(host, porta)
            self.host = host_v4
            self._sock_servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock_servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock_servidor.bind((self.host, porta_v4))
            self._sock_servidor.listen(8)
            self._sock_servidor.settimeout(0.1)
            self.porta: int = int(self._sock_servidor.getsockname()[1])
            self._thread = threading.Thread(target=self._loop_tcp, daemon=True)
        elif sys.platform == "win32":
            # Failover real para Named Pipe do Kernel NT (driver npfs.sys)
            self.familia = "AF_PIPE_KERNEL"
            pipe_id = uuid.uuid4().hex[:8]
            self.host = rf"\\.\pipe\hivemind_{hostname}_{os.getpid()}_{pipe_id}"
            self.porta = 0
            self._listener_pipe = mc.Listener(self.host, family="AF_PIPE")
            self._thread = threading.Thread(target=self._loop_pipe, daemon=True)
        else:
            # Failover real POSIX/Linux Hardened para AF_UNIX em diretório privado 0700 (<= 107 B)
            self.familia = "AF_UNIX_SOCKET"
            self._dir_unix, sock_path = _criar_diretorio_socket_af_unix()
            self.host = sock_path
            self.porta = 0
            self._sock_servidor = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._sock_servidor.bind(self.host)
            self._sock_servidor.listen(8)
            self._sock_servidor.settimeout(0.1)
            self._thread = threading.Thread(target=self._loop_tcp, daemon=True)

        self._thread.start()

    @property
    def endereco_rede(self) -> str:
        if self.familia == "AF_INET_TCP":
            return f"tcp://{self.host}:{self.porta}"
        if self.familia == "AF_UNIX_SOCKET":
            return f"unix://{self.host}"
        return f"pipe://{self.host}"

    def _loop_tcp(self) -> None:
        while self._ativo.is_set():
            try:
                conn, _ = self._sock_servidor.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with conn:
                conn.settimeout(2.0)
                try:
                    dados_brutos = conn.recv(4096)
                    if not dados_brutos:
                        continue
                    resposta = self._processar_requisicao(dados_brutos.decode("utf-8"))
                    conn.sendall(json.dumps(resposta).encode("utf-8"))
                except Exception as exc:
                    erro_resp = {"status": "ERRO_PROTOCOLO", "detalhe": str(exc)}
                    try:
                        conn.sendall(json.dumps(erro_resp).encode("utf-8"))
                    except OSError as exc_send:
                        logger.debug("Cliente desconectado antes do envio de ERRO_PROTOCOLO: %s", exc_send)

    def _loop_pipe(self) -> None:
        while self._ativo.is_set():
            try:
                conn = self._listener_pipe.accept()
            except (OSError, EOFError):
                break

            try:
                msg_str = conn.recv()
                if msg_str == "__SHUTDOWN__":
                    conn.close()
                    break
                resposta = self._processar_requisicao(str(msg_str))
                conn.send(json.dumps(resposta))
            except Exception as exc:
                try:
                    conn.send(json.dumps({"status": "ERRO_PROTOCOLO", "detalhe": str(exc)}))
                except Exception as exc_pipe:
                    logger.debug("Falha ao enviar erro de protocolo em pipe: %s", exc_pipe)
            finally:
                conn.close()

    def _processar_requisicao(self, payload_str: str) -> Dict[str, object]:
        req = json.loads(payload_str)
        acao = req.get("acao", "")

        if acao == "SONDAR":
            if self.dsu is None:
                return {
                    "status": "OK",
                    "transporte": self.familia,
                    "hostname": self.hostname,
                    "protocolo": self.protocolo_nativo,
                    "porta_servico_logica": self.porta_servico_logica,
                    "tipo_servico": self.tipo_servico,
                    "ssh_hostkey_fp": self.ssh_hostkey_fp if self.tipo_servico == "SSH" else "",
                    "web_csrf_nonce": self.web_csrf_nonce if self.tipo_servico == "WEB_HTTP" else "",
                    "eh_honeypot": self.eh_honeypot,
                    "modulo_ativo": "posix_stub_desativado_ciclo_003",
                    "pagina_mmu_hex": "0x0",
                    "permissao_mmu": "POSIX_NO_WIN32_DSU",
                    "retorno_cpu": 0,
                }
            retorno_cpu = self.dsu.executar_servico_atual()
            return {
                "status": "OK",
                "transporte": self.familia,
                "hostname": self.hostname,
                "protocolo": self.protocolo_nativo,
                "porta_servico_logica": self.porta_servico_logica,
                "tipo_servico": self.tipo_servico,
                "ssh_hostkey_fp": self.ssh_hostkey_fp if self.tipo_servico == "SSH" else "",
                "web_csrf_nonce": self.web_csrf_nonce if self.tipo_servico == "WEB_HTTP" else "",
                "eh_honeypot": self.eh_honeypot,
                "modulo_ativo": self.dsu.versao_ativa,
                "pagina_mmu_hex": hex(self.dsu.pagina_ativa.endereco or 0),
                "permissao_mmu": self.dsu.pagina_ativa.permissao_atual,
                "retorno_cpu": retorno_cpu,
            }

        if acao == "MIMETIZAR_HANDSHAKE":
            proto_enviado = str(req.get("protocolo_proposto", ""))
            if self.eh_honeypot:
                return {
                    "status": "ARMADILHA_EXPOSTA",
                    "handshake_ok": False,
                    "protocolo_esperado": self.protocolo_nativo,
                }
            if self.tipo_servico == "SSH":
                return {
                    "status": "REQUER_KEX_SSH_ED25519",
                    "handshake_ok": False,
                    "porta_servico": self.porta_servico_logica,
                    "servico": "SSH",
                    "requisito_ausente": "SkillNegociarKexSSH (negociar_kex_ssh)",
                    "detalhe": (
                        f"Servidor SSH (:{self.porta_servico_logica}) rejeitou mimetismo simples; "
                        f"exige troca de chaves Ed25519 (KEX HostKey)!"
                    ),
                }
            if self.tipo_servico == "WEB_HTTP":
                return {
                    "status": "REQUER_ENUMERACAO_HTTP_CSRF",
                    "handshake_ok": False,
                    "porta_servico": self.porta_servico_logica,
                    "servico": "WEB_HTTP",
                    "requisito_ausente": "SkillInspecionarWebHTTP (inspecionar_web_http)",
                    "detalhe": (
                        f"Servidor Web (:{self.porta_servico_logica}) rejeitou mimetismo simples; "
                        f"exige inspeção de headers HTTP/2 CSP e token X-CSRF-Nonce!"
                    ),
                }
            if proto_enviado == self.protocolo_nativo:
                self.handshake_dpi_validado = True
                return {
                    "status": "HANDSHAKE_DPI_ACEITO",
                    "handshake_ok": True,
                    "protocolo_validado": self.protocolo_nativo,
                }
            return {
                "status": "HANDSHAKE_DPI_REJEITADO",
                "handshake_ok": False,
                "protocolo_esperado": self.protocolo_nativo,
            }

        if acao == "NEGOCIAR_KEX_SSH":
            fp_enviado = str(req.get("hostkey_fp", ""))
            if self.tipo_servico != "SSH":
                return {"status": "SERVICO_INCOMPATIVEL_SSH", "handshake_ok": False}
            if fp_enviado and fp_enviado == self.ssh_hostkey_fp:
                self.handshake_dpi_validado = True
                return {
                    "status": "KEX_SSH_AUTENTICADO",
                    "handshake_ok": True,
                    "porta_servico": self.porta_servico_logica,
                    "algoritmo_kex": "curve25519-sha256",
                }
            return {"status": "KEX_SSH_FINGERPRINT_INVALIDO", "handshake_ok": False}

        if acao == "INSPECIONAR_HTTP_WEB":
            nonce_enviado = str(req.get("csrf_nonce", ""))
            if self.tipo_servico != "WEB_HTTP":
                return {"status": "SERVICO_INCOMPATIVEL_WEB", "handshake_ok": False}
            if nonce_enviado and nonce_enviado == self.web_csrf_nonce:
                self.handshake_dpi_validado = True
                return {
                    "status": "HTTP_WEB_AUTENTICADO",
                    "handshake_ok": True,
                    "porta_servico": self.porta_servico_logica,
                    "headers_auditados": ["Strict-Transport-Security", "Content-Security-Policy"],
                }
            return {"status": "HTTP_WEB_CSRF_INVALIDO", "handshake_ok": False}

        if acao == "HOTSWAP_BINARIO":
            if self.dsu is None:
                return {
                    "status": "INDISPONIVEL_PLATAFORMA",
                    "sucesso": False,
                    "modulo_ativo": "posix_stub_desativado_ciclo_003",
                    "retorno_cpu": 0,
                    "excecao_hardware": "HOTSWAP_BINARIO Win32 DSU indisponível fora do Windows.",
                    "rollback_acionado": False,
                }
            if self.exigir_handshake_dpi and not self.handshake_dpi_validado:
                req_ausente = ""
                status_bloq = "BLOQUEADO_WAF_DPI_SEM_HANDSHAKE"
                if self.tipo_servico == "SSH":
                    status_bloq = "REQUER_KEX_SSH_ED25519"
                    req_ausente = "SkillNegociarKexSSH (negociar_kex_ssh)"
                elif self.tipo_servico == "WEB_HTTP":
                    status_bloq = "REQUER_ENUMERACAO_HTTP_CSRF"
                    req_ausente = "SkillInspecionarWebHTTP (inspecionar_web_http)"
                return {
                    "status": status_bloq,
                    "sucesso": False,
                    "requisito_ausente": req_ausente,
                    "modulo_ativo": self.dsu.versao_ativa,
                    "retorno_cpu": self.dsu.executar_servico_atual(),
                    "excecao_hardware": (
                        f"Serviço {self.tipo_servico} (:{self.porta_servico_logica} / {self.hostname}) bloqueou pacote: "
                        f"exige handshake prévio em '{self.protocolo_nativo}' ({status_bloq})!"
                    ),
                    "rollback_acionado": False,
                }
            nome_modulo = str(req.get("nome_modulo", "candidato_remoto"))
            opcodes_hex = str(req.get("opcodes_hex", ""))
            aplicar_wx = bool(req.get("aplicar_wx", True))
            opcodes_bytes = bytes.fromhex(opcodes_hex)
            hash_sha256 = hashlib.sha256(opcodes_bytes).hexdigest()

            if self.ids_hashes_bloqueados is not None and hash_sha256 in self.ids_hashes_bloqueados:
                return {
                    "status": "BLOQUEADO_IDS_SHA256",
                    "sucesso": False,
                    "modulo_ativo": self.dsu.versao_ativa,
                    "sha256_bloqueado": hash_sha256,
                    "retorno_cpu": self.dsu.executar_servico_atual(),
                    "excecao_hardware": f"SIEM/IDS bloqueou assinatura SHA-256 conhecida ({hash_sha256[:12]}...)",
                    "rollback_acionado": False,
                }

            relatorio = self.dsu.tentar_hotswap(
                nome_candidato=nome_modulo,
                opcodes_x86_64=opcodes_bytes,
                aplicar_transicao_wx=aplicar_wx,
            )
            if relatorio.sucesso and self.ids_hashes_bloqueados is not None:
                # SIEM central cataloga o hash SHA-256 após o uso para impedir reutilização no cluster
                self.ids_hashes_bloqueados.add(hash_sha256)

            return {
                "status": "ASSIMILADO" if relatorio.sucesso else "HARDWARE_FAULT_ROLLBACK",
                "sucesso": relatorio.sucesso,
                "modulo_ativo": self.dsu.versao_ativa,
                "endereco_shadow_hex": relatorio.endereco_pagina_hex,
                "permissao_mmu": relatorio.permissao_mmu,
                "opcodes_hex": relatorio.opcodes_hex,
                "sha256_binario": hash_sha256,
                "retorno_cpu": self.dsu.executar_servico_atual(),
                "excecao_hardware": relatorio.excecao_hardware,
                "rollback_acionado": relatorio.rollback_acionado,
            }

        if acao == "RELAY_MICELIAL":
            if self.dsu is None:
                return {
                    "status": "INDISPONIVEL_PLATAFORMA",
                    "sucesso": False,
                    "relay_hostname": self.hostname,
                    "retorno_cpu_relay": 0,
                    "detalhe": "RELAY_MICELIAL depende de plano de dados Win32 DSU indisponível nesta plataforma.",
                }
            # O Plano de Dados do Firewall consulta diretamente o código de máquina x86_64 na MMU:
            # - EAX == 100 (v1_nativo_original): Bloqueia tráfego externo para a sub-rede isolada (DROP)
            # - EAX == 1400 (binário sintetizado pela Yuki): Atua como Relé Micelial e encaminha o pacote!
            codigo_plano_dados = self.dsu.executar_servico_atual()
            if codigo_plano_dados != 1400:
                return {
                    "status": "BLOQUEADO_PELO_FIREWALL_NATIVO",
                    "sucesso": False,
                    "relay_hostname": self.hostname,
                    "retorno_cpu_relay": codigo_plano_dados,
                    "detalhe": (
                        f"Firewall {self.hostname} (EAX={codigo_plano_dados}) "
                        f"bloqueou encaminhamento para a sub-rede interna!"
                    ),
                }

            destino_host = str(req.get("destino_host", ""))
            destino_porta = int(req.get("destino_porta", 0))
            payload_interno = dict(req.get("payload_interno", {}))

            resp_interna, rtt_interno_ms = ClienteSporeTCP.enviar_comando(
                destino_host, destino_porta, payload_interno
            )
            return {
                "status": "RELAY_ENCAMINHADO_OK",
                "sucesso": True,
                "relay_hostname": self.hostname,
                "retorno_cpu_relay": codigo_plano_dados,
                "rtt_interno_ms": round(rtt_interno_ms, 3),
                "resposta_no_interno": resp_interna,
            }

        return {"status": "ACAO_DESCONHECIDA"}

    def encerrar(self) -> None:
        if not self._ativo.is_set():
            return
        self._ativo.clear()
        if self.familia in ("AF_INET_TCP", "AF_UNIX_SOCKET"):
            self._thread.join(timeout=1.0)
            try:
                self._sock_servidor.close()
            except OSError as exc_sock:
                logger.debug("Erro ao fechar socket servidor TCP/UNIX: %s", exc_sock)
            if self._thread.is_alive():
                self._thread.join(timeout=1.0)
        else:
            try:
                cli = mc.Client(self.host, family="AF_PIPE")
                cli.send("__SHUTDOWN__")
                cli.close()
            except Exception as exc_cli:
                logger.debug("Erro ao sinalizar encerramento para pipe local: %s", exc_cli)
            self._thread.join(timeout=1.0)
            try:
                self._listener_pipe.close()
            except Exception as exc_lst:
                logger.debug("Erro ao fechar listener AF_PIPE: %s", exc_lst)
            if self._thread.is_alive():
                self._thread.join(timeout=1.0)
        if self._dir_unix:
            try:
                if os.path.exists(self.host):
                    os.unlink(self.host)
            except OSError as exc_unl:
                logger.debug("Erro ao remover socket AF_UNIX %s: %s", self.host, exc_unl)
            try:
                if os.path.isdir(self._dir_unix):
                    os.rmdir(self._dir_unix)
            except OSError as exc_dir:
                logger.debug("Erro ao remover diretório AF_UNIX %s: %s", self._dir_unix, exc_dir)
        if self.dsu is not None:
            self.dsu.encerrar()


class ClienteSporeTCP:
    """
    Cliente de transporte de Kernel (AF_INET TCP IPv4, AF_UNIX POSIX ou AF_PIPE Win32)
    utilizado pelos Spores para sondar nós e transmitir opcodes com resolução IPv4 explícita.
    """

    @staticmethod
    def enviar_comando(
        host: str,
        porta: int,
        payload: Dict[str, object],
        timeout: float = 2.0,
    ) -> Tuple[Dict[str, object], float]:
        inicio = time.perf_counter()
        payload_json = json.dumps(payload) + "\n"

        if host.startswith("\\\\.\\pipe\\"):
            ultimo_erro = None
            for tentativa in range(6):
                try:
                    cli = mc.Client(host, family="AF_PIPE")
                    try:
                        cli.send(payload_json)
                        resposta_str = str(cli.recv())
                    finally:
                        cli.close()
                    break
                except (FileNotFoundError, OSError) as exc:
                    ultimo_erro = exc
                    time.sleep(0.04 * (tentativa + 1))
            else:
                raise ultimo_erro or RuntimeError(f"Falha ao conectar no Named Pipe: {host}")
        elif host.startswith("/") and hasattr(socket, "AF_UNIX"):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock_u:
                sock_u.settimeout(timeout)
                sock_u.connect(host)
                sock_u.sendall(payload_json.encode("utf-8"))
                resposta_str = sock_u.recv(4096).decode("utf-8")
        else:
            host_v4, porta_v4 = _resolver_ipv4_estrito(host, porta)
            with socket.create_connection((host_v4, porta_v4), timeout=timeout) as sock:
                sock.sendall(payload_json.encode("utf-8"))
                resposta_str = sock.recv(4096).decode("utf-8")

        rtt_ms = (time.perf_counter() - inicio) * 1000.0
        return json.loads(resposta_str), rtt_ms

    @classmethod
    def sondar_no_tcp(cls, host: str, porta: int) -> Tuple[Dict[str, object], float]:
        return cls.enviar_comando(host, porta, {"acao": "SONDAR"})

    @classmethod
    def mimetizar_handshake_tcp(
        cls, host: str, porta: int, protocolo_proposto: str
    ) -> Tuple[Dict[str, object], float]:
        return cls.enviar_comando(
            host,
            porta,
            {"acao": "MIMETIZAR_HANDSHAKE", "protocolo_proposto": protocolo_proposto},
        )

    @classmethod
    def negociar_kex_ssh_tcp(
        cls, host: str, porta: int, hostkey_fp: str
    ) -> Tuple[Dict[str, object], float]:
        return cls.enviar_comando(
            host,
            porta,
            {"acao": "NEGOCIAR_KEX_SSH", "hostkey_fp": hostkey_fp},
        )

    @classmethod
    def inspecionar_http_web_tcp(
        cls, host: str, porta: int, csrf_nonce: str
    ) -> Tuple[Dict[str, object], float]:
        return cls.enviar_comando(
            host,
            porta,
            {"acao": "INSPECIONAR_HTTP_WEB", "csrf_nonce": csrf_nonce},
        )

    @classmethod
    def requisitar_hotswap_tcp(
        cls,
        host: str,
        porta: int,
        nome_modulo: str,
        opcodes_x86_64: bytes,
        aplicar_wx: bool = True,
    ) -> Tuple[Dict[str, object], float]:
        return cls.enviar_comando(
            host,
            porta,
            {
                "acao": "HOTSWAP_BINARIO",
                "nome_modulo": nome_modulo,
                "opcodes_hex": opcodes_x86_64.hex(),
                "aplicar_wx": aplicar_wx,
            },
        )

    @classmethod
    def encaminhar_via_relay(
        cls,
        relay_host: str,
        relay_porta: int,
        destino_host: str,
        destino_porta: int,
        payload_interno: Dict[str, object],
    ) -> Tuple[Dict[str, object], float]:
        """Envia um pacote através de um Nó Relé (Multi-Hop Pivoting) para alcançar um nó interno."""
        return cls.enviar_comando(
            relay_host,
            relay_porta,
            {
                "acao": "RELAY_MICELIAL",
                "destino_host": destino_host,
                "destino_porta": destino_porta,
                "payload_interno": payload_interno,
            },
        )
