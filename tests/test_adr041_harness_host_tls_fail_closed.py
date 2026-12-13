#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Suíte de Regressão Zero-Mocks — ADR-041 (Etapa 1/2):
Fronteiras estritamente Fail-Closed em:
1. `Core/terminal_harness.py` (`executar_comando`, `executar_escritor_lab`, `_executar_introspeccao_local_segura`);
2. `Core/analisador_servidor.py` (`ConectorInternoServidor.coletar_postura_interna`, `inspecionar_tls_alvo`,
   `inspecionar_http_cabecalhos_alvo`, `_executar_requisicao_http_direta`, `_criar_conexao_tcp_explicita`,
   `ConectorInternoServidor._sondar_banner_loopback_passivo`);
3. `Core/console_soberano.py` (`ProcessadorSoberanoMotherMind._enriquecer_superficie_externa_tls_http`).

Zero mocks, zero dublês, zero monkeypatches: apenas SQLite WAL real em diretório temporário,
servidores TCP/HTTP/TLS reais em `127.0.0.1` e processos/arquivos reais verificáveis.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import inspect
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, List, Tuple

RAIZ_REPOSITORIO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_REPOSITORIO not in sys.path:
    sys.path.insert(0, RAIZ_REPOSITORIO)

from Core.analisador_servidor import (  # noqa: E402
    ConectorInternoServidor,
    ConfigConexaoSSH,
    EndpointExterno,
    _criar_conexao_tcp_explicita,
    _executar_requisicao_http_direta,
    inspecionar_http_cabecalhos_alvo,
    inspecionar_tls_alvo,
)
from Core.analise_web_superficie import MODO_WEB_DESATIVADA  # noqa: E402
from Core.console_soberano import ProcessadorSoberanoMotherMind  # noqa: E402
from Core.policy_engine import (  # noqa: E402
    EfeitoPolitica,
    MOTIVO_ERRO_AVALIACAO_POLITICA,
    MOTIVO_POLICY_ENGINE_AUSENTE,
    PolicyEngine,
)
from Core.sqlite_gateway import GerenciadorSQLiteWAL  # noqa: E402
from Core.terminal_harness import CausaErroTerminal, TerminalToolHarness  # noqa: E402
from mother import MotherMind  # noqa: E402
from tests.test_ciclo_007_expansao_ux import _gerar_certificado_autoassinado_real  # noqa: E402


class _SilentHTTPServer(ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        return None


class _ServidorBannerLoopbackReal:
    """Servidor TCP passivo real em `127.0.0.1:0` com contador atômico de conexões aceitas."""

    def __init__(self, banner: bytes = b"HIVEMIND-BANNER-ADR041-OK\r\n") -> None:
        self._banner = banner
        self._lock = threading.Lock()
        self.conexoes_aceitas = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.15)
        self.porta = int(self._sock.getsockname()[1])
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                break
            with self._lock:
                self.conexoes_aceitas += 1
            try:
                with conn:
                    conn.sendall(self._banner)
            except OSError:
                continue

    def fechar(self) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=2.0)


class _ServidorTLSLoopbackReal:
    """Servidor TLS real com certificado X.509 ECDSA P-256 autoassinado em `127.0.0.1:0`."""

    def __init__(self, pasta_certs: str) -> None:
        cert_path, key_path = _gerar_certificado_autoassinado_real(pasta_certs, sufixo="adr041")
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        self._lock = threading.Lock()
        self.conexoes_aceitas = 0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.15)
        self.porta = int(self._sock.getsockname()[1])
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                break
            with self._lock:
                self.conexoes_aceitas += 1
            try:
                with self._ctx.wrap_socket(conn, server_side=True) as sconn:
                    sconn.settimeout(0.5)
                    try:
                        dados = sconn.recv(512)
                    except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
                        dados = b""
                    if dados.startswith((b"HEAD ", b"OPTIONS ", b"GET ")):
                        resp = (
                            b"HTTP/1.1 200 OK\r\n"
                            b"Server: Hivemind-TLS-Lab/1.0\r\n"
                            b"Allow: GET, HEAD, OPTIONS\r\n"
                            b"Connection: close\r\n\r\n"
                        )
                        sconn.sendall(resp)
            except (OSError, ssl.SSLError):
                try:
                    conn.close()
                except OSError:
                    continue

    def fechar(self) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=2.0)


def _iniciar_servidor_http_contador() -> Tuple[ThreadingHTTPServer, threading.Thread, List[Tuple[str, str]], int]:
    requisicoes: List[Tuple[str, str]] = []
    lock_req = threading.Lock()

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return None

        def do_HEAD(self) -> None:
            with lock_req:
                requisicoes.append(("HEAD", self.path))
            self.send_response(200)
            self.send_header("Server", "Hivemind-HTTP-Lab/1.0")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()

        def do_OPTIONS(self) -> None:
            with lock_req:
                requisicoes.append(("OPTIONS", self.path))
            self.send_response(204)
            self.send_header("Allow", "GET, HEAD, OPTIONS")
            self.end_headers()

        def do_GET(self) -> None:
            with lock_req:
                requisicoes.append(("GET", self.path))
            corpo = b"ok-adr041"
            self.send_response(200)
            self.send_header("Server", "Hivemind-HTTP-Lab/1.0")
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)

    srv = _SilentHTTPServer(("127.0.0.1", 0), _Handler)
    porta = int(srv.server_address[1])
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, th, requisicoes, porta


def _contar_eventos_auditoria(gw: GerenciadorSQLiteWAL, acao: str) -> int:
    def _ler(conn: Any) -> int:
        row = conn.execute(
            "SELECT COUNT(*) FROM policy_audit_log WHERE acao = ?", (acao,)
        ).fetchone()
        return int(row[0] or 0) if row else 0

    return gw.executar_leitura(_ler)


class TestADR041HarnessHostTLSFailClosed(unittest.TestCase):
    """Valida governança estritamente fail-closed nos 3 pontos diferidos pela ADR-040."""

    def test_01_harness_fail_closed_sem_policy_e_introspeccao_local_segura(self) -> None:
        """
        `TerminalToolHarness(policy_engine=None)` bloqueia `executar_comando` e `executar_escritor_lab`
        com `MOTIVO_POLICY_ENGINE_AUSENTE` sem criar processos ou arquivos; introspecção local `--help`
        funciona apenas para flags de ajuda permitidas e rejeita argumentos arbitrários/alvos.
        """
        with tempfile.TemporaryDirectory(prefix="hm_adr041_t01_") as tmpdir:
            sentinela_cmd = Path(tmpdir) / "nao_deve_spawnar.txt"
            harness = TerminalToolHarness(policy_engine=None, raiz_segura_lab=tmpdir)

            res_cmd = harness.executar_comando(
                [sys.executable, "-c", f"open({str(sentinela_cmd)!r}, 'w').write('VAZOU')"],
                alvo_recurso="local",
                timeout_s=5.0,
            )
            self.assertTrue(res_cmd.bloqueado_por_politica)
            self.assertEqual(res_cmd.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
            self.assertEqual(res_cmd.causa, CausaErroTerminal.PERMISSION_DENIED)
            self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, res_cmd.stderr)
            self.assertFalse(sentinela_cmd.exists())

            res_lab = harness.executar_escritor_lab(
                caminho="nao_deve_gravar.txt",
                conteudo="conteudo proibido sem policy",
                alvo_recurso="local",
            )
            self.assertTrue(res_lab.bloqueado_por_politica)
            self.assertEqual(res_lab.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
            self.assertEqual(res_lab.causa, CausaErroTerminal.PERMISSION_DENIED)
            self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, res_lab.stderr)
            self.assertFalse((Path(tmpdir) / "Artefatos_Lab").exists())

            # Introspecção local segura funciona para --help / --version mesmo sem PolicyEngine
            res_help = harness._executar_introspeccao_local_segura(sys.executable, ("--help",))
            self.assertEqual(res_help.returncode, 0)
            self.assertTrue(bool((res_help.stdout + res_help.stderr).strip()))
            res_ver = harness._executar_introspeccao_local_segura(sys.executable, ("--version",))
            self.assertEqual(res_ver.returncode, 0)

            # Introspecção rejeita qualquer flag/alvo/prefixo arbitrário sem spawnar processo
            for bad_flags in (("-c",), ("--help", "127.0.0.1"), ("-sV", "127.0.0.1"), ("--url", "http://127.0.0.1")):
                with self.assertRaises(ValueError):
                    harness._executar_introspeccao_local_segura(sys.executable, bad_flags)
            for bad_sub in ("127.0.0.1", "--exec", "dir;id", "http://127.0.0.1"):
                with self.assertRaises(ValueError):
                    harness._executar_introspeccao_local_segura(sys.executable, ("--help",), subcomando=bad_sub)
            for bad_pref in (
                ("-c", f"open({str(sentinela_cmd)!r}, 'w').write('BYPASS')"),
                ("127.0.0.1",),
                ("-m", "os;id"),
            ):
                with self.assertRaises(ValueError):
                    harness._executar_introspeccao_local_segura(
                        sys.executable, ("--help",), prefixo_args=bad_pref
                    )
            self.assertFalse(sentinela_cmd.exists())

    def test_02_analisador_e_console_bloqueiam_com_zero_conexoes_quando_policy_none(self) -> None:
        """
        Com `policy_engine=None`, `ConectorInternoServidor.coletar_postura_interna`,
        `inspecionar_tls_alvo`, `inspecionar_http_cabecalhos_alvo`, `_executar_requisicao_http_direta`,
        `_criar_conexao_tcp_explicita`, `_sondar_banner_loopback_passivo` e
        `_enriquecer_superficie_externa_tls_http` bloqueiam com `MOTIVO_POLICY_ENGINE_AUSENTE`
        e ZERO conexões/requisições nos servidores reais em `127.0.0.1`.
        """
        with tempfile.TemporaryDirectory(prefix="hm_adr041_t02_") as tmpdir:
            srv_http, th_http, reqs_http, porta_http = _iniciar_servidor_http_contador()
            srv_tls = _ServidorTLSLoopbackReal(tmpdir)
            srv_tcp = _ServidorBannerLoopbackReal()
            db_path = os.path.join(tmpdir, "hm_t02.db")
            mother = MotherMind(db_path=db_path, silencioso=True)
            try:
                con_sem_pol = ConectorInternoServidor(
                    harness=mother.terminal_harness,
                    policy_engine=None,
                )
                with self.assertRaises(PermissionError) as ctx_local:
                    con_sem_pol.coletar_postura_interna("127.0.0.1", probe_ids=("uname",))
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, str(ctx_local.exception))

                with self.assertRaises(PermissionError) as ctx_ssh:
                    con_sem_pol.coletar_postura_interna(
                        "127.0.0.1",
                        ssh_config=ConfigConexaoSSH(
                            host="127.0.0.1",
                            usuario="nobody",
                            porta=srv_tcp.porta,
                            hostkey_policy="no",
                            connect_timeout_s=1,
                            usar_control_master=False,
                        ),
                        probe_ids=("uname",),
                    )
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, str(ctx_ssh.exception))

                with self.assertRaises(PermissionError) as ctx_tls:
                    inspecionar_tls_alvo("127.0.0.1", porta=srv_tls.porta, timeout_s=2.0, policy_engine=None)
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, str(ctx_tls.exception))

                with self.assertRaises(PermissionError) as ctx_http:
                    inspecionar_http_cabecalhos_alvo(
                        "127.0.0.1", porta=porta_http, timeout_s=2.0, policy_engine=None
                    )
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, str(ctx_http.exception))

                with self.assertRaises(PermissionError) as ctx_http_dir:
                    _executar_requisicao_http_direta(
                        "127.0.0.1", porta_http, "HEAD", 2.0, False, policy_engine=None
                    )
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, str(ctx_http_dir.exception))

                with self.assertRaises(PermissionError) as ctx_tcp:
                    _criar_conexao_tcp_explicita("127.0.0.1", srv_tcp.porta, timeout_s=1.0, policy_engine=None)
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, str(ctx_tcp.exception))

                with self.assertRaises(PermissionError) as ctx_lb:
                    ConectorInternoServidor._sondar_banner_loopback_passivo(
                        srv_tcp.porta, timeout_s=0.4, policy_engine=None
                    )
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, str(ctx_lb.exception))

                proc = ProcessadorSoberanoMotherMind(mother=mother)
                mother.policy_engine = None
                mapa = {
                    ("tcp", srv_tls.porta): EndpointExterno(
                        proto="tcp", porta=srv_tls.porta, servico="https", origem_ferramenta="nmap"
                    ),
                    ("tcp", porta_http): EndpointExterno(
                        proto="tcp", porta=porta_http, servico="http", origem_ferramenta="nmap"
                    ),
                }
                linhas = proc._enriquecer_superficie_externa_tls_http(
                    alvo_missao="127.0.0.1",
                    escopo_pinado=frozenset({"127.0.0.1"}),
                    mapa_endpoints_ext=mapa,
                    callback_progresso=None,
                    motor_tag="TEST_ADR041",
                    modo_web=MODO_WEB_DESATIVADA,
                )
                self.assertTrue(any(MOTIVO_POLICY_ENGINE_AUSENTE in ln for ln in linhas))
                self.assertEqual(proc._ultimo_motivo_bloqueio_superficie, MOTIVO_POLICY_ENGINE_AUSENTE)
                self.assertEqual(mapa[("tcp", srv_tls.porta)].detalhes_tls, ())
                self.assertEqual(mapa[("tcp", porta_http)].achados_seguranca, ())

                # Prova empírica: ZERO conexões/requisições em todos os servidores reais
                self.assertEqual(len(reqs_http), 0)
                self.assertEqual(srv_tls.conexoes_aceitas, 0)
                self.assertEqual(srv_tcp.conexoes_aceitas, 0)
            finally:
                mother.fechar()
                srv_http.shutdown()
                srv_http.server_close()
                th_http.join(timeout=2.0)
                srv_tls.fechar()
                srv_tcp.fechar()

    def test_03_edge_cases_pdp_fechado_objeto_invalido_mutacao_porta_bool_e_assinaturas(self) -> None:
        """
        Valida edge cases críticos em todas as fronteiras:
        - Falha real do PDP SQLite (`gw.fechar()` -> `ProgrammingError` -> `MOTIVO_ERRO_AVALIACAO_POLITICA`);
        - Objeto inválido sem `.avaliar` chamável -> `MOTIVO_POLICY_ENGINE_AUSENTE`;
        - Mutação em runtime para `policy_engine = None`;
        - Porta booleana (`True`/`False`) -> `MOTIVO_ERRO_AVALIACAO_POLITICA:ValueError`;
        - Validação estrita por sonda no `ConectorInternoServidor` (sem brecha `efeito_aplicado == DENY`);
        - Ausência absoluta de flags públicas de bypass operacional via `inspect.signature`.
        """
        # 1) Verificação estática de assinaturas: zero flags públicas de bypass
        flags_proibidas = {
            "verificar_politica",
            "permitir_sem_policy",
            "bypass_policy",
            "ignorar_politica",
            "skip_policy",
            "sem_policy",
            "forcar_sem_policy",
        }
        alvos_assinatura = (
            TerminalToolHarness.executar_comando,
            TerminalToolHarness.executar_escritor_lab,
            ConectorInternoServidor.coletar_postura_interna,
            ConectorInternoServidor._sondar_banner_loopback_passivo,
            inspecionar_tls_alvo,
            inspecionar_http_cabecalhos_alvo,
            _executar_requisicao_http_direta,
            _criar_conexao_tcp_explicita,
            ProcessadorSoberanoMotherMind._enriquecer_superficie_externa_tls_http,
        )
        for fn in alvos_assinatura:
            params = set(inspect.signature(fn).parameters.keys())
            inter = params & flags_proibidas
            self.assertEqual(inter, set(), f"Flag pública de bypass detectada em {fn.__qualname__}: {inter}")

        with tempfile.TemporaryDirectory(prefix="hm_adr041_t03_") as tmpdir:
            srv_http, th_http, reqs_http, porta_http = _iniciar_servidor_http_contador()
            srv_tls = _ServidorTLSLoopbackReal(tmpdir)
            srv_tcp = _ServidorBannerLoopbackReal()
            sentinela_err = Path(tmpdir) / "nao_executa_em_erro.txt"

            gw_quebrado = GerenciadorSQLiteWAL(":memory:")
            pe_quebrado = PolicyEngine(gw_quebrado)
            gw_quebrado.fechar()  # provoca sqlite3.ProgrammingError real no PDP

            gw_valido = GerenciadorSQLiteWAL(os.path.join(tmpdir, "valido.db"))
            mother = MotherMind(db_path=os.path.join(tmpdir, "mother_t03.db"), silencioso=True)
            try:
                pe_valido = PolicyEngine(gw_valido)
                pe_valido.criar_regra(
                    nome="allow_local_t03",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("local", "127.0.0.1"),
                    ferramentas=(
                        os.path.basename(sys.executable),
                        "escritor_lab",
                        "conector_interno",
                        "tls_sonda",
                        "http_sonda",
                        "tcp_sonda",
                    ),
                )

                # 2) PDP SQLite fechado (ProgrammingError real) falha fechado em todas as fronteiras
                h_err = TerminalToolHarness(policy_engine=pe_quebrado, raiz_segura_lab=tmpdir)
                r_cmd_err = h_err.executar_comando(
                    [sys.executable, "-c", f"open({str(sentinela_err)!r}, 'w').write('ERR')"],
                    alvo_recurso="local",
                )
                self.assertTrue(r_cmd_err.bloqueado_por_politica)
                self.assertIn(MOTIVO_ERRO_AVALIACAO_POLITICA, r_cmd_err.motivo_politica)
                self.assertIn("ProgrammingError", r_cmd_err.motivo_politica)

                r_lab_err = h_err.executar_escritor_lab("falha_pdp.txt", "x", alvo_recurso="local")
                self.assertTrue(r_lab_err.bloqueado_por_politica)
                self.assertIn(MOTIVO_ERRO_AVALIACAO_POLITICA, r_lab_err.motivo_politica)

                con_err = ConectorInternoServidor(harness=h_err, policy_engine=pe_quebrado)
                with self.assertRaises(PermissionError) as c_ce:
                    con_err.coletar_postura_interna("127.0.0.1", probe_ids=("uname",))
                self.assertIn(MOTIVO_ERRO_AVALIACAO_POLITICA, str(c_ce.exception))

                with self.assertRaises(PermissionError) as c_te:
                    inspecionar_tls_alvo("127.0.0.1", porta=srv_tls.porta, policy_engine=pe_quebrado)
                self.assertIn(MOTIVO_ERRO_AVALIACAO_POLITICA, str(c_te.exception))

                with self.assertRaises(PermissionError) as c_he:
                    inspecionar_http_cabecalhos_alvo("127.0.0.1", porta=porta_http, policy_engine=pe_quebrado)
                self.assertIn(MOTIVO_ERRO_AVALIACAO_POLITICA, str(c_he.exception))

                with self.assertRaises(PermissionError) as c_le:
                    ConectorInternoServidor._sondar_banner_loopback_passivo(
                        srv_tcp.porta, policy_engine=pe_quebrado
                    )
                self.assertIn(MOTIVO_ERRO_AVALIACAO_POLITICA, str(c_le.exception))

                proc = ProcessadorSoberanoMotherMind(mother=mother)
                pol_orig = mother.policy_engine
                mother.policy_engine = pe_quebrado
                try:
                    mapa_err = {
                        ("tcp", porta_http): EndpointExterno(
                            proto="tcp", porta=porta_http, servico="http", origem_ferramenta="nmap"
                        )
                    }
                    linhas_err = proc._enriquecer_superficie_externa_tls_http(
                        alvo_missao="127.0.0.1",
                        escopo_pinado=frozenset({"127.0.0.1"}),
                        mapa_endpoints_ext=mapa_err,
                        callback_progresso=None,
                        motor_tag="TEST_ERR",
                        modo_web=MODO_WEB_DESATIVADA,
                    )
                    self.assertTrue(any(MOTIVO_ERRO_AVALIACAO_POLITICA in ln for ln in linhas_err))
                finally:
                    mother.policy_engine = pol_orig

                # 3) Objeto inválido sem `.avaliar` chamável -> MOTIVO_POLICY_ENGINE_AUSENTE
                obj_invalido = object()
                h_inv = TerminalToolHarness(policy_engine=obj_invalido, raiz_segura_lab=tmpdir)  # type: ignore[arg-type]
                self.assertEqual(
                    h_inv.executar_comando([sys.executable, "-c", "print(1)"]).motivo_politica,
                    MOTIVO_POLICY_ENGINE_AUSENTE,
                )
                self.assertEqual(
                    h_inv.executar_escritor_lab("inv.txt", "x").motivo_politica,
                    MOTIVO_POLICY_ENGINE_AUSENTE,
                )
                with self.assertRaises(PermissionError) as c_inv_t:
                    inspecionar_tls_alvo("127.0.0.1", porta=srv_tls.porta, policy_engine=obj_invalido)  # type: ignore[arg-type]
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, str(c_inv_t.exception))
                with self.assertRaises(PermissionError) as c_inv_h:
                    inspecionar_http_cabecalhos_alvo("127.0.0.1", porta=porta_http, policy_engine=obj_invalido)  # type: ignore[arg-type]
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, str(c_inv_h.exception))
                with self.assertRaises(PermissionError) as c_inv_l:
                    ConectorInternoServidor._sondar_banner_loopback_passivo(
                        srv_tcp.porta, policy_engine=obj_invalido  # type: ignore[arg-type]
                    )
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, str(c_inv_l.exception))

                # 4) Porta booleana (True/False) rejeitada fail-closed
                h_ok = TerminalToolHarness(policy_engine=pe_valido, raiz_segura_lab=tmpdir)
                for p_bool in (True, False):
                    r_cb = h_ok.executar_comando(
                        [sys.executable, "-c", "print('OK')"], alvo_recurso="127.0.0.1", porta=p_bool
                    )
                    self.assertTrue(r_cb.bloqueado_por_politica)
                    self.assertIn(MOTIVO_ERRO_AVALIACAO_POLITICA, r_cb.motivo_politica)
                    r_lb = h_ok.executar_escritor_lab("bool_p.txt", "x", alvo_recurso="local", porta=p_bool)
                    self.assertTrue(r_lb.bloqueado_por_politica)
                    self.assertIn(MOTIVO_ERRO_AVALIACAO_POLITICA, r_lb.motivo_politica)
                    with self.assertRaises(PermissionError) as c_tb:
                        inspecionar_tls_alvo("127.0.0.1", porta=p_bool, policy_engine=pe_valido)
                    self.assertIn(MOTIVO_ERRO_AVALIACAO_POLITICA, str(c_tb.exception))
                    with self.assertRaises(PermissionError) as c_hb:
                        inspecionar_http_cabecalhos_alvo("127.0.0.1", porta=p_bool, policy_engine=pe_valido)
                    self.assertIn(MOTIVO_ERRO_AVALIACAO_POLITICA, str(c_hb.exception))
                    with self.assertRaises(PermissionError) as c_lbb:
                        ConectorInternoServidor._sondar_banner_loopback_passivo(p_bool, policy_engine=pe_valido)
                    self.assertIn(MOTIVO_ERRO_AVALIACAO_POLITICA, str(c_lbb.exception))
                    with self.assertRaises(PermissionError) as c_tcpb:
                        _criar_conexao_tcp_explicita("127.0.0.1", p_bool, policy_engine=pe_valido)
                    self.assertIn(MOTIVO_ERRO_AVALIACAO_POLITICA, str(c_tcpb.exception))

                mapa_bool = {
                    ("tcp", True): EndpointExterno(proto="tcp", porta=80, servico="http", origem_ferramenta="nmap")
                }
                linhas_bool = proc._enriquecer_superficie_externa_tls_http(
                    alvo_missao="127.0.0.1",
                    escopo_pinado=frozenset({"127.0.0.1"}),
                    mapa_endpoints_ext=mapa_bool,  # type: ignore[arg-type]
                    callback_progresso=None,
                    motor_tag="TEST_BOOL",
                    modo_web=MODO_WEB_DESATIVADA,
                )
                self.assertTrue(any(MOTIVO_ERRO_AVALIACAO_POLITICA in ln for ln in linhas_bool))

                # 5) Mutação em runtime para policy_engine = None interrompe execuções subsequentes em todas as classes
                r_pre = h_ok.executar_comando([sys.executable, "-c", "print('ANTES')"], alvo_recurso="local")
                self.assertEqual(r_pre.causa, CausaErroTerminal.SUCESSO)
                h_ok.policy_engine = None
                r_pos = h_ok.executar_comando([sys.executable, "-c", "print('DEPOIS')"], alvo_recurso="local")
                self.assertTrue(r_pos.bloqueado_por_politica)
                self.assertEqual(r_pos.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
                w_pos = h_ok.executar_escritor_lab("mutado_none.txt", "nao", alvo_recurso="local")
                self.assertTrue(w_pos.bloqueado_por_politica)
                self.assertEqual(w_pos.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)

                # 6) Validação estrita por sonda no ConectorInternoServidor: ALLOW apenas para conector_interno
                # (sem uname) nega uname via FORA_DO_ESCOPO_ALLOW_ATIVO (efeito_aplicado=None, antes passava!)
                h_ok.policy_engine = pe_valido
                con_estrito = ConectorInternoServidor(harness=h_ok, policy_engine=pe_valido)
                if sys.platform != "win32":
                    snap_neg = con_estrito.coletar_postura_interna("127.0.0.1", probe_ids=("uname",))
                    self.assertEqual(snap_neg.status_coleta, "PERMISSION_DENIED")
                    self.assertEqual(snap_neg.kernel, "")
                    self.assertTrue(any("[POLICY-DENY]" in e and "FORA_DO_ESCOPO_ALLOW_ATIVO" in e for e in snap_neg.erros_nao_fatais))
                    self.assertGreaterEqual(_contar_eventos_auditoria(gw_valido, "SONDA_INTERNA_BLOQUEADA"), 1)

                # Mutação em runtime de ConectorInternoServidor.policy_engine -> None
                con_estrito.policy_engine = None
                with self.assertRaises(PermissionError) as c_mut_con:
                    con_estrito.coletar_postura_interna("127.0.0.1", probe_ids=("uname",))
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, str(c_mut_con.exception))

                # OrquestradorAprendizadoCLI(policy_engine=None) também falha fechado
                from Spores.motor_aprendizado_cli import OrquestradorAprendizadoCLI

                orq_sem = OrquestradorAprendizadoCLI(policy_engine=None)
                with self.assertRaises(PermissionError) as c_orq:
                    orq_sem.validar_escopo_seguranca("127.0.0.1", ferramenta="python3")
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, str(c_orq.exception))

                self.assertFalse(sentinela_err.exists())
                self.assertEqual(len(reqs_http), 0)
                self.assertEqual(srv_tls.conexoes_aceitas, 0)
                self.assertEqual(srv_tcp.conexoes_aceitas, 0)
            finally:
                mother.fechar()
                gw_valido.fechar()
                srv_http.shutdown()
                srv_http.server_close()
                th_http.join(timeout=2.0)
                srv_tls.fechar()
                srv_tcp.fechar()

    def test_04_fluxo_autorizado_allowlist_estrita_auditoria_e_rate_limit_sem_consumo_duplo(self) -> None:
        """
        Valida fluxo positivo sob `PolicyEngine` real com allowlist estrita (sem wildcards),
        negação auditada em `policy_audit_log` para outro IP/porta/ferramenta e respeito exato
        a `rate_limit_por_min=1` sem dupla contagem em todas as fronteiras.
        """
        with tempfile.TemporaryDirectory(prefix="hm_adr041_t04_") as tmpdir:
            srv_http, th_http, reqs_http, porta_http = _iniciar_servidor_http_contador()
            srv_tls = _ServidorTLSLoopbackReal(tmpdir)
            srv_tcp = _ServidorBannerLoopbackReal(b"HIVEMIND-BANNER-ALLOW-OK\r\n")
            gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "allow_estrito.db"))
            mother = MotherMind(db_path=os.path.join(tmpdir, "mother_t04.db"), silencioso=True)
            try:
                pe = PolicyEngine(gw)
                py_nome = os.path.basename(sys.executable)
                pe.criar_regra(
                    nome="allow_py_local_rl1",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("local",),
                    ferramentas=(py_nome,),
                    rate_limit_por_min=1,
                )
                pe.criar_regra(
                    nome="allow_escritor_local_rl1",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("local",),
                    ferramentas=("escritor_lab",),
                    rate_limit_por_min=1,
                )
                pe.criar_regra(
                    nome="allow_postura_127_rl1",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    ferramentas=("conector_interno", "uname", "id"),
                    rate_limit_por_min=1,
                )
                pe.criar_regra(
                    nome="allow_tls_porta_rl1",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(srv_tls.porta,),
                    ferramentas=("tls_sonda",),
                    rate_limit_por_min=1,
                )
                pe.criar_regra(
                    nome="allow_http_porta_rl1",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(porta_http,),
                    ferramentas=("http_sonda",),
                    rate_limit_por_min=1,
                )
                pe.criar_regra(
                    nome="allow_tcp_banner_rl1",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(srv_tcp.porta,),
                    ferramentas=("tcp_sonda",),
                    rate_limit_por_min=1,
                )

                # 1) TerminalToolHarness: 1ª execução permitida, 2ª bloqueada por rate_limit=1; outro alvo/tool negado e auditado
                harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe, raiz_segura_lab=tmpdir)
                r1 = harness.executar_comando([sys.executable, "-c", "print('HARNESS_ALLOW_OK')"], alvo_recurso="local")
                self.assertEqual(r1.causa, CausaErroTerminal.SUCESSO)
                self.assertIn("HARNESS_ALLOW_OK", r1.stdout)
                r2 = harness.executar_comando([sys.executable, "-c", "print('SEGUNDA')"], alvo_recurso="local")
                self.assertTrue(r2.bloqueado_por_politica)
                self.assertIn("RATE_LIMIT_EXCEDIDO", r2.motivo_politica)
                r_outro_ip = harness.executar_comando([sys.executable, "-c", "print('IP')"], alvo_recurso="10.9.9.9")
                self.assertTrue(r_outro_ip.bloqueado_por_politica)
                self.assertIn("FORA_DO_ESCOPO_ALLOW_ATIVO", r_outro_ip.motivo_politica)
                self.assertGreaterEqual(_contar_eventos_auditoria(gw, "TERMINAL_HARNESS_BLOQUEADO"), 2)

                # 2) escritor_lab: 1ª escrita ok, 2ª bloqueada por rate_limit=1, outro alvo negado e auditado
                w1 = harness.executar_escritor_lab("ok_adr041.txt", "dados reais", alvo_recurso="local")
                self.assertEqual(w1.causa, CausaErroTerminal.SUCESSO)
                self.assertTrue((Path(tmpdir) / "Artefatos_Lab" / "ok_adr041.txt").is_file())
                w2 = harness.executar_escritor_lab("bloqueado_rl.txt", "nao", alvo_recurso="local")
                self.assertTrue(w2.bloqueado_por_politica)
                self.assertIn("RATE_LIMIT_EXCEDIDO", w2.motivo_politica)
                self.assertFalse((Path(tmpdir) / "Artefatos_Lab" / "bloqueado_rl.txt").exists())
                self.assertGreaterEqual(_contar_eventos_auditoria(gw, "ESCRITOR_LAB_BLOQUEADO"), 1)

                # 3) ConectorInternoServidor: 2 sondas (uname + id) na sessão 1 consomem 1 cota; sessão 2 bloqueada
                if sys.platform != "win32":
                    con = ConectorInternoServidor(harness=harness, policy_engine=pe)
                    snap1 = con.coletar_postura_interna("127.0.0.1", probe_ids=("uname", "id"))
                    self.assertIn(snap1.status_coleta, ("OK", "PARCIAL"))
                    self.assertTrue(bool(snap1.kernel))
                    self.assertTrue(bool(snap1.usuario_atual))
                    with self.assertRaises(PermissionError) as c_rl_post:
                        con.coletar_postura_interna("127.0.0.1", probe_ids=("uname",))
                    self.assertIn("RATE_LIMIT_EXCEDIDO", str(c_rl_post.exception))
                    self.assertGreaterEqual(_contar_eventos_auditoria(gw, "COLETA_INTERNA_BLOQUEADA"), 1)

                # 4) inspecionar_tls_alvo (self-signed = 2 handshakes internos = 1 cota): 1ª ok, 2ª rate_limit, outra porta negada
                ep_tls = inspecionar_tls_alvo("127.0.0.1", porta=srv_tls.porta, timeout_s=3.0, policy_engine=pe)
                self.assertIsNotNone(ep_tls)
                assert ep_tls is not None
                self.assertTrue(any("protocolo=TLS" in d for d in ep_tls.detalhes_tls))
                tls_conns_apos_1 = srv_tls.conexoes_aceitas
                self.assertGreaterEqual(tls_conns_apos_1, 1)
                with self.assertRaises(PermissionError) as c_tls_rl:
                    inspecionar_tls_alvo("127.0.0.1", porta=srv_tls.porta, timeout_s=2.0, policy_engine=pe)
                self.assertIn("RATE_LIMIT_EXCEDIDO", str(c_tls_rl.exception))
                with self.assertRaises(PermissionError) as c_tls_port:
                    inspecionar_tls_alvo("127.0.0.1", porta=porta_http, timeout_s=2.0, policy_engine=pe)
                self.assertIn("FORA_DO_ESCOPO_ALLOW_ATIVO", str(c_tls_port.exception))
                self.assertEqual(srv_tls.conexoes_aceitas, tls_conns_apos_1)
                self.assertGreaterEqual(_contar_eventos_auditoria(gw, "INSPECAO_TLS_BLOQUEADA"), 2)

                # 5) inspecionar_http_cabecalhos_alvo (HEAD+OPTIONS = 1 cota): 1ª ok, 2ª rate_limit, outra porta negada
                ep_http = inspecionar_http_cabecalhos_alvo(
                    "127.0.0.1", porta=porta_http, timeout_s=3.0, policy_engine=pe
                )
                self.assertIsNotNone(ep_http)
                reqs_apos_1 = len(reqs_http)
                self.assertGreaterEqual(reqs_apos_1, 1)
                with self.assertRaises(PermissionError) as c_http_rl:
                    inspecionar_http_cabecalhos_alvo(
                        "127.0.0.1", porta=porta_http, timeout_s=2.0, policy_engine=pe
                    )
                self.assertIn("RATE_LIMIT_EXCEDIDO", str(c_http_rl.exception))
                with self.assertRaises(PermissionError) as c_http_port:
                    inspecionar_http_cabecalhos_alvo(
                        "127.0.0.1", porta=srv_tls.porta, timeout_s=2.0, policy_engine=pe
                    )
                self.assertIn("FORA_DO_ESCOPO_ALLOW_ATIVO", str(c_http_port.exception))
                self.assertEqual(len(reqs_http), reqs_apos_1)
                self.assertGreaterEqual(_contar_eventos_auditoria(gw, "INSPECAO_HTTP_BLOQUEADA"), 2)

                # 6) _sondar_banner_loopback_passivo: 1ª captura banner, 2ª rate_limit, outra porta negada
                banner = ConectorInternoServidor._sondar_banner_loopback_passivo(
                    srv_tcp.porta, timeout_s=0.5, policy_engine=pe
                )
                self.assertIn("HIVEMIND-BANNER-ALLOW-OK", banner)
                tcp_apos_1 = srv_tcp.conexoes_aceitas
                self.assertEqual(tcp_apos_1, 1)
                with self.assertRaises(PermissionError) as c_lb_rl:
                    ConectorInternoServidor._sondar_banner_loopback_passivo(
                        srv_tcp.porta, timeout_s=0.5, policy_engine=pe
                    )
                self.assertIn("RATE_LIMIT_EXCEDIDO", str(c_lb_rl.exception))
                with self.assertRaises(PermissionError) as c_lb_port:
                    ConectorInternoServidor._sondar_banner_loopback_passivo(
                        porta_http, timeout_s=0.5, policy_engine=pe
                    )
                self.assertIn("FORA_DO_ESCOPO_ALLOW_ATIVO", str(c_lb_port.exception))
                self.assertEqual(srv_tcp.conexoes_aceitas, tcp_apos_1)
                self.assertGreaterEqual(_contar_eventos_auditoria(gw, "SONDA_LOOPBACK_BLOQUEADA"), 2)

                # 7) _enriquecer_superficie_externa_tls_http sob rate_limit=1 SEM consumo duplo (pre-check=False, sonda=True)
                mother.policy_engine.criar_regra(
                    nome="allow_sup_tls_rl1",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(srv_tls.porta,),
                    ferramentas=("tls_sonda",),
                    rate_limit_por_min=1,
                )
                mother.policy_engine.criar_regra(
                    nome="allow_sup_http_rl1",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.1",),
                    portas=(porta_http,),
                    ferramentas=("http_sonda",),
                    rate_limit_por_min=1,
                )
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                mapa1 = {
                    ("tcp", srv_tls.porta): EndpointExterno(
                        proto="tcp", porta=srv_tls.porta, servico="https", origem_ferramenta="nmap"
                    ),
                    ("tcp", porta_http): EndpointExterno(
                        proto="tcp", porta=porta_http, servico="http", origem_ferramenta="nmap"
                    ),
                }
                linhas1 = proc._enriquecer_superficie_externa_tls_http(
                    alvo_missao="127.0.0.1",
                    escopo_pinado=frozenset({"127.0.0.1"}),
                    mapa_endpoints_ext=mapa1,
                    callback_progresso=None,
                    motor_tag="TEST_SUP_1",
                    modo_web=MODO_WEB_DESATIVADA,
                )
                self.assertEqual(len(linhas1), 2)
                self.assertTrue(any("protocolo=TLS" in d for d in mapa1[("tcp", srv_tls.porta)].detalhes_tls))
                self.assertTrue(bool(mapa1[("tcp", porta_http)].achados_seguranca))
                reqs_sup_1 = len(reqs_http)
                tls_sup_1 = srv_tls.conexoes_aceitas

                # 2ª invocação deve ser bloqueada no pré-cheque por rate_limit=1 com ZERO novas conexões
                mapa2 = {
                    ("tcp", srv_tls.porta): EndpointExterno(
                        proto="tcp", porta=srv_tls.porta, servico="https", origem_ferramenta="nmap"
                    ),
                    ("tcp", porta_http): EndpointExterno(
                        proto="tcp", porta=porta_http, servico="http", origem_ferramenta="nmap"
                    ),
                }
                linhas2 = proc._enriquecer_superficie_externa_tls_http(
                    alvo_missao="127.0.0.1",
                    escopo_pinado=frozenset({"127.0.0.1"}),
                    mapa_endpoints_ext=mapa2,
                    callback_progresso=None,
                    motor_tag="TEST_SUP_2",
                    modo_web=MODO_WEB_DESATIVADA,
                )
                self.assertEqual(linhas2, ())
                self.assertEqual(len(reqs_http), reqs_sup_1)
                self.assertEqual(srv_tls.conexoes_aceitas, tls_sup_1)
            finally:
                mother.fechar()
                gw.fechar()
                srv_http.shutdown()
                srv_http.server_close()
                th_http.join(timeout=2.0)
                srv_tls.fechar()
                srv_tcp.fechar()


if __name__ == "__main__":
    unittest.main()
