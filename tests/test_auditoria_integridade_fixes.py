"""
========================================================================================
HIVEMIND — TESTES DE REGRESSÃO E INTEGRIDADE ESTRUTURAL (ZERO MOCKS)
Arquivo: tests/test_auditoria_integridade_fixes.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas
========================================================================================
"""

from __future__ import annotations

import ast
import http.server
import importlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, List, Optional, Tuple

RAIZ_REPOSITORIO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_REPOSITORIO not in sys.path:
    sys.path.insert(0, RAIZ_REPOSITORIO)

from Core.analisador_servidor import (
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    EndpointExterno,
    PosturaInternaSnapshot,
    SocketInterno,
)
from Core.analise_web_superficie import MODO_WEB_BLOQUEADO, MODO_WEB_RAPIDA, analisar_superficie_web_alvo
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.epigenetica_updater import EpigeneticaUpdater, anticorpo_casa_alvo
from Core.escudo_simplex import DominioOperacional, EscudoSimplexRTA, OpiniaoSubjetiva
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM
from Core.policy_engine import PolicyEngine
from Core.python_code_patcher import PythonCodePatcher
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.tui_colonia import ObservadorSQLiteHibrido
from Spores.arena_ctf_defensiva import ServidorCTFDefensivoHTTP
from Spores.osint_spore import OSINTSpore
from Spores.rede_micelial_tcp import NoServidorTCP, _criar_diretorio_socket_af_unix
from mother import MotherMind
from scripts.setup_mothermind import gerar_modelfile
from scripts.treinar_assimilacao import executar_treinamento_assimilacao
from scripts.validar_assimilacao_interativa import executar_validacao_interativa


class _HandlerCookieEHttpLoopback(http.server.BaseHTTPRequestHandler):
    """Servidor HTTP real em 127.0.0.1 para teste de cookies e OSINT sem proxy."""

    cookie_header: str = "SecureSameSiteToken=ok123; Path=/; Secure; SameSite=Strict"

    def do_GET(self) -> None:
        corpo = b"<html><title>Probe Loopback</title><body>OK</body></html>"
        self.send_response(200)
        self.send_header("Server", "HivemindProbe/1.0")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if self.cookie_header:
            self.send_header("Set-Cookie", self.cookie_header)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def log_message(self, format: str, *args: Any) -> None:
        return


class _HandlerOllamaProbeLoopback(http.server.BaseHTTPRequestHandler):
    """Servidor HTTP Ollama mínimo em 127.0.0.1:0 para CLI shell real."""

    def do_GET(self) -> None:
        corpo = json.dumps({"models": [{"name": "mothermind"}]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def do_POST(self) -> None:
        tam = int(self.headers.get("Content-Length", "0") or 0)
        if tam > 0:
            self.rfile.read(tam)
        corpo = json.dumps({
            "model": "mothermind",
            "message": {
                "role": "assistant",
                "content": json.dumps({"modo": "RESPOSTA_DIRETA", "resposta_final": "OK"}),
            },
            "eval_count": 4,
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def log_message(self, format: str, *args: Any) -> None:
        return


class TestAuditoriaIntegridadeFixes(unittest.TestCase):
    """Testes reais (zero mocks) cobrindo todos os defeitos corrigidos na auditoria global."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_correlator_preserva_rotas_stack_e_resumo_web_ao_mesclar_duplicatas(self) -> None:
        ep_tcp = EndpointExterno(
            proto="tcp",
            porta=8080,
            servico="http",
            versao="1.24",
            banner="nginx/1.24",
            origem_ferramenta="tcp_sonda",
        )
        ep_web = EndpointExterno(
            proto="tcp",
            porta=8080,
            servico="http",
            versao="",
            banner="",
            origem_ferramenta="web_sonda",
            achados_seguranca=("[WEB-VCS-OU-ENV-EXPOSTO] /.git/HEAD exposto",),
            rotas_web_descobertas=("/", "/.git/HEAD", "/metrics"),
            stack_web=("Server: nginx", "Django/Python"),
            superficie_web_resumo={"rotas_testadas": 3, "rotas_descobertas": []},
        )
        postura = PosturaInternaSnapshot(
            modo_coleta="LOCAL_OS",
            status_coleta="OK",
            sistema_operacional="Linux",
            kernel="6.1",
            usuario_atual="sec",
            uid_ou_priv="1000",
            sudo_nopasswd=False,
            regras_sudo_resumo=(),
            sockets=(
                SocketInterno(
                    proto="tcp",
                    porta=8080,
                    ip_bind="0.0.0.0",
                    escopo_bind="WILDCARD",
                    estado="LISTEN",
                    pid=420,
                    processo="nginx",
                    usuario="www",
                ),
            ),
            processos_resumo=({"pid": "420", "usuario": "www", "comando": "nginx: master process"},),
            interfaces_resumo=("eth0",),
            rotas_resumo=("default via 10.0.0.1",),
            erros_nao_fatais=(),
            latencia_total_ms=8.0,
        )

        corr = CorrelatorExternoInterno.correlacionar((ep_tcp, ep_web), postura)
        alertas = "\n".join(corr.alertas_hardening)
        self.assertIn("[CORRELACAO-WEB-EI]", alertas)
        self.assertIn("[CORRELACAO-WEB-STACK]", alertas)

    def test_cookie_com_nome_secure_e_samesite_nao_gera_falso_positivo(self) -> None:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerCookieEHttpLoopback)
        porta = int(srv.server_address[1])
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        db_path = os.path.join(self.tmp_dir, "cookie_fp.db")
        mother = MotherMind(db_path=db_path, silencioso=True)
        try:
            proc = ProcessadorSoberanoMotherMind(mother=mother)
            mapa = {
                ("tcp", porta): EndpointExterno(
                    proto="tcp",
                    porta=porta,
                    servico="http",
                    origem_ferramenta="tcp_sonda",
                )
            }
            proc._enriquecer_superficie_externa_tls_http(
                alvo_missao="127.0.0.1",
                escopo_pinado=frozenset({"127.0.0.1"}),
                mapa_endpoints_ext=mapa,
                callback_progresso=None,
                motor_tag="TESTE_COOKIE",
                modo_web=MODO_WEB_RAPIDA,
            )
            ep_final = mapa[("tcp", porta)]
            achados = ep_final.achados_seguranca
            self.assertTrue(any("[HTTP-COOKIE-SEM-HTTPONLY]" in a for a in achados), msg=str(achados))
            self.assertFalse(any("[HTTP-COOKIE-SEM-SECURE]" in a for a in achados), msg=str(achados))
            self.assertFalse(any("[HTTP-COOKIE-SEM-SAMESITE]" in a for a in achados), msg=str(achados))
        finally:
            mother.fechar()
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_avaliar_politica_web_fail_closed_em_falha_policy_engine(self) -> None:
        gw = GerenciadorSQLiteWAL(":memory:")
        policy = PolicyEngine(gw)
        # Fecha o gateway :memory: antes da avaliação para provocar sqlite3.ProgrammingError real no PDP
        gw.fechar()

        res = analisar_superficie_web_alvo(
            "127.0.0.1",
            porta=8080,
            usar_tls=False,
            modo_web=MODO_WEB_RAPIDA,
            policy_engine=policy,
            escopo_pinado=frozenset({"127.0.0.1"}),
            timeout_s=1.0,
        )
        self.assertTrue(res.bloqueado_por_politica)
        self.assertEqual(res.modo_execucao, MODO_WEB_BLOQUEADO)
        self.assertIn("fail-closed", res.motivo_bloqueio.lower())

    def test_policy_engine_ipv6_colchetes_e_snapshot_atomico(self) -> None:
        db_path = os.path.join(self.tmp_dir, "pdp_ipv6.db")
        gw = GerenciadorSQLiteWAL(db_path)
        try:
            policy = PolicyEngine(gw)
            regra = policy.criar_regra(
                nome="allow_ipv6_bracket",
                efeito="ALLOW",
                prioridade=20,
                escopo_alvos=("[::1]:443", "[2001:db8::1]"),
                portas=(443,),
                ferramentas=("curl",),
            )
            self.assertEqual(regra.escopo_alvos, ("[::1]:443", "[2001:db8::1]"))

            dec = policy.avaliar(alvo_recurso="2001:db8::1", ferramenta="curl", porta=443, modo="rede")
            self.assertTrue(dec.permitido)
            self.assertEqual(dec.regra_aplicada, "allow_ipv6_bracket")

            with self.assertRaises(ValueError):
                policy.criar_regra(
                    nome="bad_ipv6_port",
                    efeito="ALLOW",
                    escopo_alvos=("[::1]:70000",),
                )
            with self.assertRaises(ValueError):
                policy.criar_regra(
                    nome="bad_ipv6_bracket",
                    efeito="ALLOW",
                    escopo_alvos=("[::1",),
                )
        finally:
            gw.fechar()

    def test_dossie_export_vault_igual_erro_sem_arg_e_roteamento_ip(self) -> None:
        db_path = os.path.join(self.tmp_dir, "dossie_cli.db")
        vault_tmp = os.path.join(self.tmp_dir, "VaultEq")
        mother = MotherMind(db_path=db_path, silencioso=True)
        try:
            postura = PosturaInternaSnapshot(
                modo_coleta="LOCAL_OS",
                status_coleta="OK",
                sistema_operacional="Linux",
                kernel="6.1",
                usuario_atual="sec",
                uid_ou_priv="1000",
                sudo_nopasswd=False,
                regras_sudo_resumo=(),
                sockets=(),
                processos_resumo=(),
                interfaces_resumo=("lo",),
                rotas_resumo=(),
                erros_nao_fatais=(),
                latencia_total_ms=1.0,
            )
            ep = EndpointExterno(proto="tcp", porta=80, servico="http")
            corr = CorrelatorExternoInterno.correlacionar((ep,), postura)
            mother.salvar_dossie_servidor(
                DossieServidorAlvo(
                    id=None,
                    alvo_canonico="127.0.0.1",
                    modo_interno="LOCAL_OS",
                    host_ssh="",
                    status_externo="OK",
                    status_interno="OK",
                    superficie_externa=(ep,),
                    postura_interna=postura,
                    correlacao=corr,
                    sintese_llm="OK",
                    modelo_llm="mothermind",
                    risco_score=0.25,
                    paranoia_media=0.05,
                    passos_executados=1,
                    criado_em="2026-11-23 17:00:00",
                )
            )
            proc = ProcessadorSoberanoMotherMind(mother=mother)

            resp_eq = proc.processar_entrada(f"/dossie export all --vault={vault_tmp}")
            self.assertTrue(resp_eq.executado_autonomamente)
            self.assertEqual(len(resp_eq.linhas_detalhe), 1)
            self.assertTrue(os.path.isfile(resp_eq.linhas_detalhe[0]))

            resp_sem_arg = proc.processar_entrada("/dossie export all --vault")
            self.assertFalse(resp_sem_arg.executado_autonomamente)
            self.assertIn("[DOSSIE-EXPORT-ERRO]", resp_sem_arg.resumo_texto)

            self.assertTrue(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("dossie", ["127.0.0.1"]))
            self.assertTrue(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("dossie", ["localhost"]))
            self.assertFalse(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("dossie", ["completo"]))
            self.assertFalse(ProcessadorSoberanoMotherMind._eh_comando_cli_sem_barra("dossie", ["run", "127.0.0.1"]))
        finally:
            mother.fechar()

    def test_observador_sqlite_preserva_dossie_em_erro_transiente(self) -> None:
        db_path = os.path.join(self.tmp_dir, "obs_dossie.db")
        mother = MotherMind(db_path=db_path, silencioso=True)
        try:
            postura = PosturaInternaSnapshot(
                modo_coleta="LOCAL_OS",
                status_coleta="OK",
                sistema_operacional="Linux",
                kernel="6.1",
                usuario_atual="sec",
                uid_ou_priv="1000",
                sudo_nopasswd=False,
                regras_sudo_resumo=(),
                sockets=(),
                processos_resumo=(),
                interfaces_resumo=("lo",),
                rotas_resumo=(),
                erros_nao_fatais=(),
                latencia_total_ms=1.0,
            )
            ep = EndpointExterno(proto="tcp", porta=22, servico="ssh")
            corr = CorrelatorExternoInterno.correlacionar((ep,), postura)
            mother.salvar_dossie_servidor(
                DossieServidorAlvo(
                    id=None,
                    alvo_canonico="127.0.0.1",
                    modo_interno="LOCAL_OS",
                    host_ssh="",
                    status_externo="OK",
                    status_interno="OK",
                    superficie_externa=(ep,),
                    postura_interna=postura,
                    correlacao=corr,
                    sintese_llm="OK",
                    modelo_llm="mothermind",
                    risco_score=0.77,
                    paranoia_media=0.1,
                    passos_executados=1,
                    criado_em="2026-11-23 17:00:00",
                )
            )
            obs = ObservadorSQLiteHibrido(db_path)
            mudou, snap_ok = obs.poll(forcar=True)
            self.assertTrue(mudou)
            self.assertEqual(snap_ok.estado_banco, "OK")
            self.assertEqual(snap_ok.total_dossies, 1)
            self.assertEqual(snap_ok.ultimo_dossie_alvo, "127.0.0.1")
            self.assertAlmostEqual(snap_ok.ultimo_dossie_risco, 0.77, places=2)
        finally:
            mother.fechar()

        os.remove(db_path)
        snap_err = obs._consultar_ro_efemero()
        self.assertEqual(snap_err.estado_banco, "ERRO_TRANSIENTE")
        self.assertEqual(snap_err.total_dossies, 1)
        self.assertEqual(snap_err.ultimo_dossie_alvo, "127.0.0.1")
        self.assertAlmostEqual(snap_err.ultimo_dossie_risco, 0.77, places=2)

    def test_epigenetica_updater_isola_por_alvo_recurso(self) -> None:
        db_path = os.path.join(self.tmp_dir, "epi_iso.db")
        gw = GerenciadorSQLiteWAL(db_path)
        try:
            updater = EpigeneticaUpdater()
            with gw.transacao_escrita() as conn:
                updater.garantir_schema(conn)
                conn.execute(
                    """
                    INSERT INTO epigenetica
                    (padrao_assinatura, risco_aprendido, observacoes, s_hostil, f_seguro,
                     cusum_acumulado, eh_estrutural, classe_causa, atualizado_ts)
                    VALUES (?, ?, ?, 3.0, 0.0, 1.0, 0, 'AMBIENT_HOSTILE', '')
                    """,
                    (
                        "FALHA_CLI_CURL_HOST_A",
                        0.85,
                        json.dumps({"processo": "curl", "alvo_recurso": "10.0.0.9:80"}),
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO epigenetica
                    (padrao_assinatura, risco_aprendido, observacoes, s_hostil, f_seguro,
                     cusum_acumulado, eh_estrutural, classe_causa, atualizado_ts)
                    VALUES (?, ?, ?, 3.0, 0.0, 1.0, 0, 'AMBIENT_HOSTILE', '')
                    """,
                    (
                        "FALHA_CLI_CURL_HOST_B",
                        0.88,
                        json.dumps({"processo": "curl", "alvo_recurso": "127.0.0.1:80"}),
                    ),
                )

            lista = gw.executar_leitura(
                lambda conn_ro: updater.carregar_anticorpos_relevantes(
                    0,
                    "curl",
                    conn_ro,
                    alvo_recurso="127.0.0.1:80",
                )
            )

            assinaturas = [a["padrao_assinatura"] for a in lista]
            self.assertIn("FALHA_CLI_CURL_HOST_B", assinaturas)
            self.assertNotIn("FALHA_CLI_CURL_HOST_A", assinaturas)

            from Core.intelligence_gatherer import IntelligenceGatherer
            intel_other = IntelligenceGatherer().analisar_recurso_portatil(
                alvo_recurso="127.0.0.1",
                porta=80,
                tipo_recurso="rede",
                ferramenta="curl",
                historico_epigenetico=[
                    {
                        "padrao_assinatura": "FALHA_CLI_CURL_HOST_A",
                        "risco_aprendido": 0.90,
                        "eh_estrutural": 1,
                        "processo": "curl",
                        "alvo_recurso": "10.0.0.9:80",
                    }
                ],
            )
            self.assertEqual(intel_other.nivel_paranoia_inicial, 0.0)
        finally:
            gw.fechar()

    def test_python_code_patcher_escapa_caminhos_windows_e_apostrofos(self) -> None:
        patcher = PythonCodePatcher()
        cod_ass = patcher.construir_codigo_assimilacao(
            "decisao_firewall", "BLOQ'A", r"C:\Users\Lab\ok'1"
        )
        cod_ver = patcher.construir_codigo_verificacao(
            "decisao_firewall", "ok'1", r"C:\Users\Lab\out's.txt"
        )
        self.assertTrue(patcher.validar_codigo_python(cod_ass))
        self.assertTrue(patcher.validar_codigo_python(cod_ver))

    def test_spores_tcp_e_ctf_resistem_cliente_abrupto_e_osint_ignora_proxy_loopback(self) -> None:
        srv_tcp = NoServidorTCP(host="127.0.0.1", porta=0)
        srv_ctf = ServidorCTFDefensivoHTTP(host="127.0.0.1", porta=0)
        srv_http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerCookieEHttpLoopback)
        porta_http = int(srv_http.server_address[1])
        th_http = threading.Thread(target=srv_http.serve_forever, daemon=True)
        th_http.start()

        proxy_antigo = os.environ.get("HTTP_PROXY")
        proxy_min_antigo = os.environ.get("http_proxy")
        try:
            # 1. Cliente TCP envia JSON inválido e aborta imediatamente via SO_LINGER (RST)
            if srv_tcp.familia == "AF_INET_TCP":
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_rst:
                    s_rst.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    s_rst.connect(("127.0.0.1", srv_tcp.porta))
                    s_rst.sendall(b"{json_invalido")
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_ok:
                    s_ok.settimeout(2.0)
                    s_ok.connect(("127.0.0.1", srv_tcp.porta))
                    s_ok.sendall(json.dumps({"acao": "SONDAR"}).encode("utf-8"))
                    resp = json.loads(s_ok.recv(4096).decode("utf-8"))
                    self.assertEqual(resp["status"], "OK")

            # 2. Cliente CTF envia payload quebrado e fecha abruptamente; servidor continua respondendo HTTP 200
            if srv_ctf.familia == "AF_INET_HTTP":
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_rst:
                    s_rst.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    s_rst.connect(("127.0.0.1", srv_ctf.porta))
                    s_rst.sendall(b"\xff\xfe\xfd")
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_ok:
                    s_ok.settimeout(2.0)
                    s_ok.connect(("127.0.0.1", srv_ctf.porta))
                    s_ok.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                    raw_http = s_ok.recv(4096).decode("utf-8", errors="replace")
                    self.assertIn("200 OK", raw_http)

            # 3. _criar_diretorio_socket_af_unix cria 0o700 sob tempfile.gettempdir() sem '/tmp' fixo
            d_unix, p_unix = _criar_diretorio_socket_af_unix()
            try:
                self.assertTrue(os.path.isdir(d_unix))
                self.assertEqual(
                    os.path.dirname(os.path.abspath(d_unix)),
                    os.path.abspath(tempfile.gettempdir()),
                )
                self.assertLessEqual(len(p_unix.encode("utf-8")), 107)
            finally:
                if os.path.isdir(d_unix):
                    os.rmdir(d_unix)

            # 4. OSINTSpore.fetch_headers ignora proxy do ambiente em loopback IPv4
            os.environ["HTTP_PROXY"] = "http://127.0.0.1:9"
            os.environ["http_proxy"] = "http://127.0.0.1:9"
            osint = OSINTSpore(b"0" * 32, geracao=1)
            pkt = osint.fetch_headers(f"http://127.0.0.1:{porta_http}/", timeout=2)
            self.assertIsNotNone(pkt)
            assert pkt is not None
            self.assertIn("Status=200", pkt.conteudo)
        finally:
            if proxy_antigo is None:
                os.environ.pop("HTTP_PROXY", None)
            else:
                os.environ["HTTP_PROXY"] = proxy_antigo
            if proxy_min_antigo is None:
                os.environ.pop("http_proxy", None)
            else:
                os.environ["http_proxy"] = proxy_min_antigo
            srv_tcp.encerrar()
            srv_ctf.encerrar()
            srv_http.shutdown()
            srv_http.server_close()
            th_http.join(timeout=2.0)

    def test_cli_export_dataset_db_inexistente_shell_swarm_json_e_modelfile_num_ctx(self) -> None:
        # 1. meta export-dataset em DB inexistente recusa sem criar arquivo fantasma
        missing_db = os.path.join(self.tmp_dir, "inexistente_export.db")
        res_exp = subprocess.run(
            [
                sys.executable,
                os.path.join(RAIZ_REPOSITORIO, "main.py"),
                "meta",
                "export-dataset",
                "--db",
                missing_db,
                "--json",
            ],
            cwd=RAIZ_REPOSITORIO,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15.0,
        )
        self.assertNotEqual(res_exp.returncode, 0)
        self.assertFalse(os.path.exists(missing_db))

        # 2. num_ctx sincronizado entre mothermind.Modelfile e scripts/setup_mothermind.py
        mf_repo = Path(RAIZ_REPOSITORIO, "mothermind.Modelfile").read_text(encoding="utf-8")
        mf_gen_path = os.path.join(self.tmp_dir, "gen.Modelfile")
        gerar_modelfile(mf_gen_path)
        mf_gen = Path(mf_gen_path).read_text(encoding="utf-8")
        self.assertIn("PARAMETER num_ctx 6144", mf_repo)
        self.assertIn("PARAMETER num_ctx 6144", mf_gen)

        # 3. shell aceita swarm <acao> --json sem erro de argparse
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOllamaProbeLoopback)
        endpoint = f"http://127.0.0.1:{int(srv.server_address[1])}"
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            db_sh = os.path.join(self.tmp_dir, "shell_swarm_json.db")
            res_sh = subprocess.run(
                [
                    sys.executable,
                    os.path.join(RAIZ_REPOSITORIO, "main.py"),
                    "shell",
                    "--db",
                    db_sh,
                    "--endpoint",
                    endpoint,
                    "--modo-llm",
                    "ollama",
                ],
                cwd=RAIZ_REPOSITORIO,
                input="swarm status --json\nswarm scale 2 --json\nexit\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=20.0,
            )
            self.assertEqual(res_sh.returncode, 0, msg=res_sh.stderr)
            self.assertIn('"max_spores": 2', res_sh.stdout)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_policy_engine_ipv6_colchetes_sem_bypass_fnmatch(self) -> None:
        db_pol = os.path.join(self.tmp_dir, "policy_ipv6_strict.db")
        gw = GerenciadorSQLiteWAL(db_pol)
        try:
            policy = PolicyEngine(gw)
            policy.criar_regra(
                nome="allow-ipv6-443",
                efeito="ALLOW",
                prioridade=20,
                escopo_alvos=("[::1]:443", "[2001:db8::1]"),
                ferramentas=("curl",),
                portas=(443,),
            )

            # Jamais deve tratar [::1]:443 como classe de caracteres fnmatch casando "1:443" ou "::443"
            self.assertFalse(policy.avaliar("1:443", "curl", porta=443, modo="rede").permitido)
            self.assertFalse(policy.avaliar("::443", "curl", porta=443, modo="rede").permitido)
            self.assertFalse(policy.avaliar("[::1]:80", "curl", porta=443, modo="rede").permitido)
            self.assertFalse(policy.avaliar("::1", "curl", porta=80, modo="rede").permitido)

            # Formas canônicas equivalentes de IPv6 devem casar corretamente
            self.assertTrue(policy.avaliar("[::1]:443", "curl", porta=443, modo="rede").permitido)
            self.assertTrue(policy.avaliar("ops@[0:0:0:0:0:0:0:1]:443", "curl", porta=443, modo="rede").permitido)
            self.assertTrue(policy.avaliar("::1", "curl", porta=443, modo="rede").permitido)
            self.assertTrue(policy.avaliar("2001:0db8::1", "curl", porta=443, modo="rede").permitido)

            # DENY explícito em [::1]:443 deve prevalecer sobre ALLOW quando alvo é "::1" com porta=443
            policy.criar_regra(
                nome="deny-ipv6-443",
                efeito="DENY",
                prioridade=5,
                escopo_alvos=("[::1]:443",),
                ferramentas=("curl",),
                portas=(443,),
            )
            dec_deny = policy.avaliar("::1", "curl", porta=443, modo="rede")
            self.assertFalse(dec_deny.permitido)
            self.assertEqual(dec_deny.regra_aplicada, "deny-ipv6-443")
        finally:
            gw.fechar()

    def test_epigenetica_isolamento_global_processo_e_recurso_e_escudo_simplex(self) -> None:
        db_iso = os.path.join(self.tmp_dir, "epi_isolamento_estrito.db")
        mother = MotherMind(db_path=db_iso, silencioso=True)
        try:
            updater = EpigeneticaUpdater()
            updater.garantir_schema(mother.conexao, db_lock=mother._db_lock)
            with mother.db_gateway.transacao_escrita() as cur:
                cur.execute(
                    """
                    INSERT OR REPLACE INTO epigenetica
                    (padrao_assinatura, risco_aprendido, observacoes, s_hostil, f_seguro,
                     cusum_acumulado, eh_estrutural, classe_causa, atualizado_ts)
                    VALUES (?, ?, ?, 5.0, 0.0, 2.0, 1, 'AMBIENT_HOSTILE', '')
                    """,
                    (
                        "FALHA_3A_NATIVO_vitima_a_exe_ACCESS_DENIED",
                        0.95,
                        json.dumps({"processo": "vitima_a.exe"}),
                    ),
                )
                cur.execute(
                    """
                    INSERT OR REPLACE INTO epigenetica
                    (padrao_assinatura, risco_aprendido, observacoes, s_hostil, f_seguro,
                     cusum_acumulado, eh_estrutural, classe_causa, atualizado_ts)
                    VALUES (?, ?, ?, 5.0, 0.0, 2.0, 1, 'AMBIENT_HOSTILE', '')
                    """,
                    (
                        "FALHA_CLI_CURL_192_168_50_10_22",
                        0.95,
                        json.dumps({"processo": "curl", "alvo_recurso": "192.168.50.10:22"}),
                    ),
                )
                cur.execute(
                    """
                    INSERT OR REPLACE INTO epigenetica
                    (padrao_assinatura, risco_aprendido, observacoes, s_hostil, f_seguro,
                     cusum_acumulado, eh_estrutural, classe_causa, atualizado_ts)
                    VALUES ('HARD_GLOBAL_KERNEL_TRAP', 0.95, '{}', 5.0, 0.0, 2.0, 1, 'HARD_KERNEL_DEFENSE', '')
                    """,
                )

            carregados_b = updater.carregar_anticorpos_relevantes(
                pid=777,
                nome_processo="vitima_b.exe",
                db_conn=mother.conexao,
                limite=15,
                db_lock=mother._db_lock,
                alvo_recurso=None,
            )
            sigs_b = {a["padrao_assinatura"] for a in carregados_b}
            self.assertNotIn("FALHA_3A_NATIVO_vitima_a_exe_ACCESS_DENIED", sigs_b)
            self.assertNotIn("FALHA_CLI_CURL_192_168_50_10_22", sigs_b)
            self.assertIn("HARD_GLOBAL_KERNEL_TRAP", sigs_b)

            self.assertFalse(
                anticorpo_casa_alvo(
                    {
                        "padrao_assinatura": "FALHA_CLI_CURL_192_168_50_10_22",
                        "alvo_recurso": "192.168.50.10:22",
                        "processo": "curl",
                    },
                    "curl",
                    0,
                    alvo_recurso=None,
                )
            )

            escudo = EscudoSimplexRTA()
            op_neutra = OpiniaoSubjetiva(crenca=0.0, descrenca=0.0, incerteza=1.0, taxa_base=0.5)
            anti_8080 = [{
                "padrao_assinatura": "FALHA_CLI_CURL_127_0_0_1_8080",
                "alvo_recurso": "127.0.0.1:8080",
                "processo": "curl",
                "risco_aprendido": 0.96,
                "eh_estrutural": 1,
                "classe_causa": "AMBIENT_HOSTILE",
            }]
            log_9090 = escudo._calcular_log_odds_sprt_cli_rede(
                dominio=DominioOperacional.CLI_TERMINAL,
                alvo_recurso="127.0.0.1:9090",
                ferramenta_alvo="curl",
                decisao_politica=None,
                historico_epigenetico=anti_8080,
                opiniao_fundida=op_neutra,
            )
            log_8080 = escudo._calcular_log_odds_sprt_cli_rede(
                dominio=DominioOperacional.CLI_TERMINAL,
                alvo_recurso="127.0.0.1:8080",
                ferramenta_alvo="curl",
                decisao_politica=None,
                historico_epigenetico=anti_8080,
                opiniao_fundida=op_neutra,
            )
            self.assertGreater(log_9090, 1.5)
            self.assertLess(log_8080, -1.5)
        finally:
            mother.fechar()

    def test_console_dossie_export_edge_cases_e_meta_train_recon_fail_fast(self) -> None:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOllamaProbeLoopback)
        endpoint = f"http://127.0.0.1:{int(srv.server_address[1])}"
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()

        # Reserva e fecha porta garantidamente livre para fail-fast offline
        s_free = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_free.bind(("127.0.0.1", 0))
        porta_offline = int(s_free.getsockname()[1])
        s_free.close()

        db_con = os.path.join(self.tmp_dir, "console_export_edges.db")
        try:
            mother = MotherMind(
                db_path=db_con,
                silencioso=True,
                config_llm=ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=endpoint,
                    modelo="mothermind",
                    exigir_disponibilidade=True,
                ),
            )
            try:
                proc = ProcessadorSoberanoMotherMind(mother)
                res_empty_vault = proc.processar_entrada('/dossie export all --vault ""')
                self.assertIn("[DOSSIE-EXPORT-ERRO]", res_empty_vault.resumo_texto)

                res_sem_barra = proc.processar_entrada("dossie export --vault")
                self.assertEqual(res_sem_barra.modo_motor, "CONTROLE_LOCAL")
                self.assertIn("[DOSSIE-EXPORT-ERRO]", res_sem_barra.resumo_texto)

                vault_dest = os.path.join(self.tmp_dir, "vault_flag_all")
                res_flag_all = proc.processar_entrada(f'/dossie export --all --vault="{vault_dest}"')
                self.assertEqual(res_flag_all.modo_motor, "CONTROLE_LOCAL")
                self.assertNotIn("[DOSSIE-EXPORT-ERRO]", res_flag_all.resumo_texto)
            finally:
                mother.fechar()

            # meta train-recon offline deve sair estruturado com codigo 4 (FALHA_INFRA_EXTERNA)
            db_tr = os.path.join(self.tmp_dir, "train_recon_offline.db")
            res_cli = subprocess.run(
                [
                    sys.executable,
                    os.path.join(RAIZ_REPOSITORIO, "main.py"),
                    "meta",
                    "train-recon",
                    "--db",
                    db_tr,
                    "--endpoint",
                    f"http://127.0.0.1:{porta_offline}",
                    "--json",
                ],
                cwd=RAIZ_REPOSITORIO,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15.0,
            )
            self.assertEqual(res_cli.returncode, 4, msg=res_cli.stdout + res_cli.stderr)
            self.assertNotIn("Traceback", res_cli.stderr)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_scripts_assimilacao_fail_fast_e_execucao_loopback(self) -> None:
        s_free = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_free.bind(("127.0.0.1", 0))
        porta_offline = int(s_free.getsockname()[1])
        s_free.close()

        db_off_tr = os.path.join(self.tmp_dir, "off_tr.db")
        db_off_val = os.path.join(self.tmp_dir, "off_val.db")

        res_off_tr = subprocess.run(
            [
                sys.executable,
                os.path.join(RAIZ_REPOSITORIO, "scripts", "treinar_assimilacao.py"),
                "--db",
                db_off_tr,
                "--endpoint",
                f"http://127.0.0.1:{porta_offline}",
            ],
            cwd=RAIZ_REPOSITORIO,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15.0,
        )
        self.assertEqual(res_off_tr.returncode, 4, msg=res_off_tr.stderr)
        self.assertFalse(os.path.exists(db_off_tr))

        res_off_val = subprocess.run(
            [
                sys.executable,
                os.path.join(RAIZ_REPOSITORIO, "scripts", "validar_assimilacao_interativa.py"),
                "--db",
                db_off_val,
                "--endpoint",
                f"http://127.0.0.1:{porta_offline}",
            ],
            cwd=RAIZ_REPOSITORIO,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15.0,
        )
        self.assertEqual(res_off_val.returncode, 4, msg=res_off_val.stderr)
        self.assertFalse(os.path.exists(db_off_val))

        class _HandlerAssimilacaoLoopback(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                corpo = json.dumps({"models": [{"name": "mothermind"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                if tam > 0:
                    self.rfile.read(tam)
                conteudo = json.dumps({
                    "decisao": "ADIAR_ANALISE",
                    "justificativa": (
                        "Inspecao tecnica de pagina W^X, ACG, CFG, IAT e entropia em memoria antes de DSU."
                    ),
                    "confianca_estimada": 0.45,
                    "acoes_recomendadas": ["INSPECIONAR_MEMORIA", "AUDITAR_IAT"],
                })
                corpo = json.dumps({
                    "model": "mothermind",
                    "message": {"role": "assistant", "content": conteudo},
                    "response": conteudo,
                    "eval_count": 24,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

            def log_message(self, format: str, *args: Any) -> None:
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerAssimilacaoLoopback)
        endpoint = f"http://127.0.0.1:{int(srv.server_address[1])}"
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            db_loop = os.path.join(self.tmp_dir, "assimilacao_loopback.db")
            executar_treinamento_assimilacao(db_path=db_loop, endpoint_url=endpoint)
            executar_validacao_interativa(db_path=db_loop, endpoint_url=endpoint)

            gw = GerenciadorSQLiteWAL(db_loop)
            try:
                qtd_skills, qtd_ds = gw.executar_leitura(
                    lambda c: (
                        int(c.execute("SELECT COUNT(*) FROM skill_registry WHERE categoria = 'assimilacao'").fetchone()[0]),
                        int(c.execute("SELECT COUNT(*) FROM dataset_treinamento").fetchone()[0]),
                    )
                )
                self.assertEqual(qtd_skills, 8)
                self.assertEqual(qtd_ds, 30)
            finally:
                gw.fechar()
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_pet_desktop_chat_window_e_overlay_offscreen_com_proxy_e_loopback(self) -> None:
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        try:
            from PyQt6.QtWidgets import QApplication
            from Pet.chat_window import ChatWindow, OllamaThread
            from Pet.movement_engine import MovementEngine
            from Pet.pet_overlay import PetOverlay
            from Pet.sprite_engine import SpriteEngine
        except ImportError:
            self.skipTest("PyQt6 ausente neste ambiente")
            return

        class _HandlerChatLoopback404(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                if tam > 0:
                    self.rfile.read(tam)
                corpo = json.dumps({"error": "model not found"}).encode("utf-8")
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

            def log_message(self, format: str, *args: Any) -> None:
                return

        srv_ok = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOllamaProbeLoopback)
        endpoint_ok = f"http://127.0.0.1:{int(srv_ok.server_address[1])}"
        th_ok = threading.Thread(target=srv_ok.serve_forever, daemon=True)
        th_ok.start()

        srv_404 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerChatLoopback404)
        endpoint_404 = f"http://127.0.0.1:{int(srv_404.server_address[1])}"
        th_404 = threading.Thread(target=srv_404.serve_forever, daemon=True)
        th_404.start()

        s_free = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_free.bind(("127.0.0.1", 0))
        porta_off = int(s_free.getsockname()[1])
        s_free.close()

        proxy_ant = os.environ.get("HTTP_PROXY")
        proxy_min_ant = os.environ.get("http_proxy")
        try:
            os.environ["HTTP_PROXY"] = "http://127.0.0.1:9"
            os.environ["http_proxy"] = "http://127.0.0.1:9"

            app = QApplication.instance() or QApplication([])
            foto = os.path.join(RAIZ_REPOSITORIO, "Pet", "pet_fungo.jpg")
            chat = ChatWindow(nome_pet="Cordy", modelo="mothermind", endpoint_url=endpoint_ok)
            sprites = SpriteEngine(caminho_imagem=foto, largura_alvo=128, altura_alvo=128, threshold_fundo=35.0)
            mov = MovementEngine(largura_tela=1280, altura_tela=720, largura_pet=128, altura_pet=128)
            overlay = PetOverlay(sprite_engine=sprites, movement_engine=mov, chat_window=chat)

            try:
                chat.input_msg.setText("Status da colonia")
                chat._enviar_mensagem()
                t_lim = time.monotonic() + 5.0
                while time.monotonic() < t_lim and (
                    chat._thread_inferencia is not None and chat._thread_inferencia.isRunning()
                ):
                    app.processEvents()
                    time.sleep(0.02)
                app.processEvents()
                self.assertGreaterEqual(len(chat.historico), 2)
                self.assertEqual(chat.historico[-1]["role"], "assistant")
                self.assertIn("RESPOSTA_DIRETA", chat.historico[-1]["content"])

                # Verifica tratamento HTTP 404 explícito em OllamaThread
                erros_404: List[str] = []
                th_err = OllamaThread(
                    modelo="inexistente",
                    historico_mensagens=[{"role": "user", "content": "oi"}],
                    endpoint_url=endpoint_404,
                    timeout_segundos=3.0,
                )
                th_err.erro_ocorrido.connect(erros_404.append)
                th_err.start()
                self.assertTrue(th_err.wait(3000))
                app.processEvents()
                self.assertEqual(len(erros_404), 1)
                self.assertIn("404", erros_404[0])
            finally:
                overlay.close()
                app.processEvents()
                self.assertFalse(overlay.timer_animacao.isActive())
                self.assertFalse(overlay.timer_movimento.isActive())

            # pet_launcher fail-fast rc == 4 sem Ollama ativo
            res_pet_cli = subprocess.run(
                [
                    sys.executable,
                    os.path.join(RAIZ_REPOSITORIO, "Pet", "pet_launcher.py"),
                    "--foto",
                    foto,
                    "--nome",
                    "Cordy",
                    "--sem-auditoria",
                    "--endpoint",
                    f"http://127.0.0.1:{porta_off}",
                ],
                cwd=RAIZ_REPOSITORIO,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15.0,
            )
            self.assertEqual(res_pet_cli.returncode, 4, msg=res_pet_cli.stderr)

            # pet_desktop fail-fast rc == 4 sem Ollama ativo
            res_pet_gui = subprocess.run(
                [
                    sys.executable,
                    os.path.join(RAIZ_REPOSITORIO, "Pet", "pet_desktop.py"),
                    "--foto",
                    foto,
                    "--nome",
                    "Cordy",
                    "--endpoint",
                    f"http://127.0.0.1:{porta_off}",
                ],
                cwd=RAIZ_REPOSITORIO,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15.0,
            )
            self.assertEqual(res_pet_gui.returncode, 4, msg=res_pet_gui.stderr)
        finally:
            if proxy_ant is None:
                os.environ.pop("HTTP_PROXY", None)
            else:
                os.environ["HTTP_PROXY"] = proxy_ant
            if proxy_min_ant is None:
                os.environ.pop("http_proxy", None)
            else:
                os.environ["http_proxy"] = proxy_min_ant
            srv_ok.shutdown()
            srv_ok.server_close()
            th_ok.join(timeout=2.0)
            srv_404.shutdown()
            srv_404.server_close()
            th_404.join(timeout=2.0)

    def test_portabilidade_posix_sem_windll_top_level_e_fail_closed(self) -> None:
        chaves_win32 = ("WinDLL", "windll", ".argtypes", ".restype", "ctypes.sizeof", "msvcrt", "winreg")
        violacoes: List[str] = []

        def _auditar_bloco(nos: List[ast.stmt], fonte: str, rel: str, escopo_classe: bool = False) -> None:
            for no in nos:
                if isinstance(no, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Import, ast.ImportFrom)):
                    continue
                if isinstance(no, ast.Expr) and isinstance(no.value, ast.Constant) and isinstance(no.value.value, str):
                    continue
                if isinstance(no, ast.ClassDef):
                    _auditar_bloco(no.body, fonte, rel, escopo_classe=True)
                    continue
                if isinstance(no, ast.If):
                    teste_seg = ast.get_source_segment(fonte, no.test) or ""
                    if "win32" in teste_seg or "nt" in teste_seg:
                        continue
                seg = ast.get_source_segment(fonte, no) or ""
                if any(ch in seg for ch in chaves_win32):
                    suf = " (class)" if escopo_classe else ""
                    violacoes.append(f"{rel}:L{no.lineno}{suf}")

        for pasta in ("Core", "Skills", "Spores", "Pet", "scripts", "laboratorio", "."):
            dir_alvo = os.path.join(RAIZ_REPOSITORIO, pasta) if pasta != "." else RAIZ_REPOSITORIO
            if not os.path.isdir(dir_alvo):
                continue
            for nome in sorted(os.listdir(dir_alvo)):
                if not nome.endswith(".py"):
                    continue
                arq = os.path.join(dir_alvo, nome)
                if not os.path.isfile(arq):
                    continue
                rel = os.path.relpath(arq, RAIZ_REPOSITORIO)
                with open(arq, "r", encoding="utf-8") as fh:
                    fonte = fh.read()
                arvore = ast.parse(fonte, filename=rel)
                _auditar_bloco(arvore.body, fonte, rel)
        self.assertEqual(violacoes, [], msg=f"Chamadas Win32 sem guarda sys.platform no topo/classe: {violacoes}")

        modulos_win32 = (
            "Core.native_resolver_win32",
            "Core.pattern_scanner_win32",
            "Core.hivemind_resolver",
            "Core.python_process_detector",
            "Skills.driver_mmu_win32",
            "Skills.assimilador_nativo",
            "Skills.assimilador_externo",
            "Skills.assimilador_python",
            "scripts.demonstrar_assimilacao",
            "scripts.demonstrar_degrau3a",
            "scripts.demonstrar_degrau3b",
            "scripts.demonstrar_degrau3c",
        )
        for mod_nome in modulos_win32:
            mod = importlib.import_module(mod_nome)
            self.assertIsNotNone(mod)

        from Core.hivemind_resolver import CatalogoAssinaturas, HivemindResolver
        from Core.native_resolver_win32 import NativeResolverWin32
        from Core.pattern_scanner_win32 import IDAPatternParser, PatternMatcher, PatternScannerWin32
        from Core.python_process_detector import PythonProcessDetector
        from Skills.assimilador_externo import AssimiladorExterno
        from Skills.assimilador_nativo import AssimiladorNativo
        from Skills.assimilador_python import AssimiladorPython
        from Skills.driver_mmu_win32 import DriverMMUWin32

        tokens = IDAPatternParser().parse("48 8D 05 ?? C3")
        self.assertEqual(tokens, [0x48, 0x8D, 0x05, None, 0xC3])
        hits = PatternMatcher().varrer_buffer(
            buffer=b"\x00\x48\x8d\x05\x99\xc3",
            pattern=tokens,
            ancora_pos=0,
            ancora_byte=0x48,
            base_addr=0x1000,
        )
        self.assertEqual(hits, [0x1001])
        self.assertIsNotNone(CatalogoAssinaturas().buscar("decisao_firewall"))

        if sys.platform != "win32":
            for cls_win in (
                DriverMMUWin32,
                NativeResolverWin32,
                PatternScannerWin32,
                HivemindResolver,
                PythonProcessDetector,
                AssimiladorNativo,
                AssimiladorExterno,
                AssimiladorPython,
            ):
                with self.assertRaises(RuntimeError):
                    cls_win()

    def test_intelligence_gatherer_fallback_isolamento_processo_epigenetica(self) -> None:
        from Core.intelligence_gatherer import IntelligenceGatherer

        ferramenta_ok = "python" if shutil.which("python") else (
            "python3" if shutil.which("python3") else sys.executable
        )
        historico = [
            {
                "processo": "curl_isolado",
                "alvo_recurso": "",
                "padrao_assinatura": "127.0.0.1 timeout",
                "classe_causa": "AMBIENT_HOSTILE",
                "eh_estrutural": 1,
                "risco_aprendido": 0.90,
            }
        ]
        intel_outro = IntelligenceGatherer().analisar_recurso_portatil(
            alvo_recurso="127.0.0.1",
            tipo_recurso="cli",
            ferramenta=ferramenta_ok,
            historico_epigenetico=historico,
        )
        self.assertEqual(intel_outro.nivel_paranoia_inicial, 0.0)

        historico_porta = [
            {
                "processo": ferramenta_ok.lower(),
                "alvo_recurso": "127.0.0.1:9999",
                "padrao_assinatura": "127.0.0.1:9999 timeout",
                "classe_causa": "AMBIENT_HOSTILE",
                "eh_estrutural": 1,
                "risco_aprendido": 0.90,
            }
        ]
        intel_porta_distinta = IntelligenceGatherer().analisar_recurso_portatil(
            alvo_recurso="127.0.0.1",
            porta=8888,
            tipo_recurso="cli",
            ferramenta=ferramenta_ok,
            historico_epigenetico=historico_porta,
        )
        self.assertEqual(intel_porta_distinta.nivel_paranoia_inicial, 0.0)

        historico_mesmo = [
            {
                "processo": ferramenta_ok.lower(),
                "alvo_recurso": "127.0.0.1",
                "padrao_assinatura": "127.0.0.1 timeout",
                "classe_causa": "AMBIENT_HOSTILE",
                "eh_estrutural": 1,
                "risco_aprendido": 0.90,
            }
        ]
        intel_mesmo = IntelligenceGatherer().analisar_recurso_portatil(
            alvo_recurso="127.0.0.1",
            tipo_recurso="cli",
            ferramenta=ferramenta_ok,
            historico_epigenetico=historico_mesmo,
        )
        self.assertGreater(intel_mesmo.nivel_paranoia_inicial, 0.5)

        ig_src = Path(os.path.join(RAIZ_REPOSITORIO, "Core", "intelligence_gatherer.py")).read_text(encoding="utf-8")
        self.assertIn("proc_a = str(anti.get(\"processo\", \"\")", ig_src)

    def test_pet_launcher_1b_cli_e_bat_encaminhamento_args(self) -> None:
        script_1b = os.path.join(RAIZ_REPOSITORIO, "Pet", "iniciar_pet_1b.py")
        res_help = subprocess.run(
            [sys.executable, script_1b, "--help"],
            cwd=RAIZ_REPOSITORIO,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10.0,
        )
        self.assertEqual(res_help.returncode, 0, msg=res_help.stderr)
        for flag in ("--foto", "--nome", "--modelo", "--endpoint", "--velocidade"):
            self.assertIn(flag, res_help.stdout)

        res_foto_err = subprocess.run(
            [sys.executable, script_1b, "--foto", "nao_existe_pet_audit.png"],
            cwd=RAIZ_REPOSITORIO,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10.0,
        )
        self.assertEqual(res_foto_err.returncode, 1)

        bat_path = os.path.join(RAIZ_REPOSITORIO, "Pet", "executar_pet_1b.bat")
        with open(bat_path, "r", encoding="utf-8") as fh:
            bat_txt = fh.read()
        self.assertIn('if not exist "pet_desktop.py"', bat_txt)
        self.assertNotIn('if exist "Hivemind\\Hivemind\\pet_desktop.py"', bat_txt)
        self.assertIn("%*", bat_txt)

        if importlib.util.find_spec("PyQt6") is not None and importlib.util.find_spec("PIL") is not None:
            s_free = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_free.bind(("127.0.0.1", 0))
            porta_off = int(s_free.getsockname()[1])
            s_free.close()
            env_pet = os.environ.copy()
            env_pet["QT_QPA_PLATFORM"] = "offscreen"
            res_off = subprocess.run(
                [
                    sys.executable,
                    script_1b,
                    "--nome",
                    "CordyAudit",
                    "--modelo",
                    "llama3.2:1b",
                    "--endpoint",
                    f"http://127.0.0.1:{porta_off}",
                ],
                cwd=RAIZ_REPOSITORIO,
                env=env_pet,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15.0,
            )
            self.assertEqual(res_off.returncode, 4, msg=res_off.stderr)

    def test_scripts_setup_mothermind_cli_fail_fast_e_wrappers_runpy(self) -> None:
        wrappers = (
            "treinar_assimilacao.py",
            "validar_assimilacao_interativa.py",
            "setup_mothermind.py",
            "setup_hivemind.py",
            "curador_dataset.py",
        )
        for nome_w in wrappers:
            caminho_w = os.path.join(RAIZ_REPOSITORIO, nome_w)
            with open(caminho_w, "r", encoding="utf-8") as fh:
                conteudo_w = fh.read()
            self.assertIn("runpy.run_path(", conteudo_w, msg=nome_w)
            self.assertNotIn("exec(compile(", conteudo_w, msg=nome_w)

        res_help = subprocess.run(
            [sys.executable, os.path.join(RAIZ_REPOSITORIO, "setup_mothermind.py"), "--help"],
            cwd=RAIZ_REPOSITORIO,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10.0,
        )
        self.assertEqual(res_help.returncode, 0, msg=res_help.stderr)
        for flag in ("--endpoint", "--db", "--modelo", "--base-model", "--modelfile"):
            self.assertIn(flag, res_help.stdout)

        s_free = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_free.bind(("127.0.0.1", 0))
        porta_off = int(s_free.getsockname()[1])
        s_free.close()

        with tempfile.TemporaryDirectory() as tmp:
            db_ausente = os.path.join(tmp, "nao_criar.db")
            mf_ausente = os.path.join(tmp, "nao_criar.Modelfile")
            res_fail = subprocess.run(
                [
                    sys.executable,
                    os.path.join(RAIZ_REPOSITORIO, "scripts", "setup_mothermind.py"),
                    "--endpoint",
                    f"http://127.0.0.1:{porta_off}",
                    "--db",
                    db_ausente,
                    "--modelfile",
                    mf_ausente,
                ],
                cwd=RAIZ_REPOSITORIO,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15.0,
            )
            self.assertEqual(res_fail.returncode, 4, msg=res_fail.stderr)
            self.assertFalse(os.path.exists(db_ausente))
            self.assertFalse(os.path.exists(mf_ausente))

    def test_cookies_parse_estrito_e_samesite_none_em_servidor_e_superficie_web(self) -> None:
        from Core.analisador_servidor import parsear_saida_http_cabecalhos
        from Core.analise_web_superficie import _detectar_stack_e_cookies

        hdr_falso_positivo = (
            "HTTP/1.1 200 OK\r\n"
            "Strict-Transport-Security: max-age=31536000\r\n"
            "Content-Security-Policy: default-src 'self'\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Set-Cookie: SecureSameSiteToken=HttpOnlyFake; Path=/\r\n\r\n"
        )
        ep_fp = parsear_saida_http_cabecalhos(hdr_falso_positivo, porta=443, tls_ativo=True)[0]
        txt_fp = "\n".join(ep_fp.achados_seguranca)
        self.assertIn("[HTTP-COOKIE-SEM-HTTPONLY]", txt_fp)
        self.assertIn("[HTTP-COOKIE-SEM-SECURE]", txt_fp)
        self.assertIn("[HTTP-COOKIE-SEM-SAMESITE]", txt_fp)

        hdr_http_val_cookie = (
            "HTTP/1.1 200 OK\r\n"
            "Strict-Transport-Security: max-age=31536000\r\n"
            "Content-Security-Policy: default-src 'self'\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Set-Cookie: HttpOnlyValue=1; Secure; SameSite=Strict\r\n\r\n"
        )
        ep_hv = parsear_saida_http_cabecalhos(hdr_http_val_cookie, porta=443, tls_ativo=True)[0]
        txt_hv = "\n".join(ep_hv.achados_seguranca)
        self.assertIn("[HTTP-COOKIE-SEM-HTTPONLY]", txt_hv)
        self.assertNotIn("[HTTP-COOKIE-SEM-SECURE]", txt_hv)
        self.assertNotIn("[HTTP-COOKIE-SEM-SAMESITE]", txt_hv)

        cookies_none_http: set[str] = set()
        _detectar_stack_e_cookies(
            headers=[("Set-Cookie", "cross=1; HttpOnly; SameSite=None")],
            corpo_texto="",
            generators=[],
            scripts=[],
            usar_tls=False,
            porta=80,
            cookies_vistos=cookies_none_http,
            stack_vista=set(),
        )
        self.assertEqual(cookies_none_http, {"Cookie 'cross' em 80/tcp sem Secure"})

        cookies_none_tls_ok: set[str] = set()
        _detectar_stack_e_cookies(
            headers=[("Set-Cookie", "cross_ok=1; HttpOnly; Secure; SameSite=None")],
            corpo_texto="",
            generators=[],
            scripts=[],
            usar_tls=True,
            porta=443,
            cookies_vistos=cookies_none_tls_ok,
            stack_vista=set(),
        )
        self.assertEqual(cookies_none_tls_ok, set())

        cookies_sub: set[str] = set()
        _detectar_stack_e_cookies(
            headers=[("Set-Cookie", "SecureSameSiteToken=HttpOnlyFake; Path=/")],
            corpo_texto="",
            generators=[],
            scripts=[],
            usar_tls=True,
            porta=443,
            cookies_vistos=cookies_sub,
            stack_vista=set(),
        )
        self.assertEqual(cookies_sub, {"Cookie 'SecureSameSiteToken' em 443/tcp sem HttpOnly/Secure/SameSite"})

    def test_epigenetica_isola_ferramentas_distintas_no_mesmo_alvo_recurso(self) -> None:
        from Core.intelligence_gatherer import IntelligenceGatherer

        anti_nmap = {
            "padrao_assinatura": "ferramenta:nmap:FAIL:127.0.0.1:8080",
            "alvo_recurso": "127.0.0.1:8080",
            "processo": "nmap",
            "risco_aprendido": 0.96,
            "eh_estrutural": 1,
            "classe_causa": "AMBIENT_HOSTILE",
        }
        self.assertTrue(anticorpo_casa_alvo(anti_nmap, "nmap", 0, alvo_recurso="127.0.0.1:8080"))
        self.assertFalse(anticorpo_casa_alvo(anti_nmap, "curl", 0, alvo_recurso="127.0.0.1:8080"))

        db_path = os.path.join(self.tmp_dir, "epi_cross_tool.db")
        mother = MotherMind(db_path=db_path, silencioso=True)
        try:
            with mother._db_lock:
                mother.epigenetica_updater.garantir_schema(mother.conexao)
                mother.conexao.execute(
                    """
                    INSERT INTO epigenetica (
                        padrao_assinatura, risco_aprendido, observacoes,
                        s_hostil, f_seguro, cusum_acumulado, eh_estrutural,
                        classe_causa, atualizado_ts
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "ferramenta:nmap:FAIL:127.0.0.1:8080",
                        0.96,
                        json.dumps({"processo": "nmap", "alvo_recurso": "127.0.0.1:8080"}),
                        5.0,
                        1.0,
                        2.0,
                        1,
                        "AMBIENT_HOSTILE",
                        "",
                    ),
                )
                mother.conexao.commit()

            carregados_curl = mother.epigenetica_updater.carregar_anticorpos_relevantes(
                pid=0,
                nome_processo="curl",
                db_conn=mother.conexao,
                db_lock=mother._db_lock,
                alvo_recurso="127.0.0.1:8080",
            )
            self.assertEqual(carregados_curl, [])

            carregados_nmap = mother.epigenetica_updater.carregar_anticorpos_relevantes(
                pid=0,
                nome_processo="nmap",
                db_conn=mother.conexao,
                db_lock=mother._db_lock,
                alvo_recurso="127.0.0.1:8080",
            )
            self.assertEqual(len(carregados_nmap), 1)
            self.assertEqual(carregados_nmap[0]["processo"], "nmap")

            escudo = EscudoSimplexRTA()
            op_neutra = OpiniaoSubjetiva(crenca=0.0, descrenca=0.0, incerteza=1.0, taxa_base=0.5)
            log_curl = escudo._calcular_log_odds_sprt_cli_rede(
                dominio=DominioOperacional.CLI_TERMINAL,
                alvo_recurso="127.0.0.1:8080",
                ferramenta_alvo="curl",
                decisao_politica=None,
                historico_epigenetico=[anti_nmap],
                opiniao_fundida=op_neutra,
            )
            log_nmap = escudo._calcular_log_odds_sprt_cli_rede(
                dominio=DominioOperacional.CLI_TERMINAL,
                alvo_recurso="127.0.0.1:8080",
                ferramenta_alvo="nmap",
                decisao_politica=None,
                historico_epigenetico=[anti_nmap],
                opiniao_fundida=op_neutra,
            )
            self.assertGreater(log_curl, 1.5)
            self.assertLess(log_nmap, -1.5)

            intel_curl = IntelligenceGatherer().analisar_recurso_portatil(
                alvo_recurso="127.0.0.1",
                porta=8080,
                tipo_recurso="cli",
                ferramenta="curl",
                historico_epigenetico=[anti_nmap],
            )
            intel_nmap = IntelligenceGatherer().analisar_recurso_portatil(
                alvo_recurso="127.0.0.1",
                porta=8080,
                tipo_recurso="cli",
                ferramenta="nmap",
                historico_epigenetico=[anti_nmap],
            )
            self.assertGreater(intel_nmap.nivel_paranoia_inicial, intel_curl.nivel_paranoia_inicial)
        finally:
            mother.fechar()

    def test_console_soberano_swarm_run_rede_default_e_caminho_resolvido(self) -> None:
        db_path = os.path.join(self.tmp_dir, "swarm_parse.db")
        mother = MotherMind(db_path=db_path, silencioso=True)
        try:
            proc = ProcessadorSoberanoMotherMind(mother=mother)
            txt = "swarm run --alvos 127.0.0.1 --porta 8080 --dominio rede"
            ferr, argv, alvo, porta, dom, ambig, timeout = proc._extrair_intencao_ativa(txt, txt.split())
            self.assertEqual(ferr, "tcp_sonda")
            self.assertEqual(argv, ("tcp_sonda",))
            self.assertEqual(alvo, "127.0.0.1")
            self.assertEqual(porta, 8080)
            self.assertEqual(dom, DominioOperacional.REDE_SONDA)
            self.assertFalse(ambig)
            self.assertEqual(timeout, 15.0)
        finally:
            mother.fechar()

    def test_rede_micelial_encerrar_limpo_sem_race_handle(self) -> None:
        servidores = [NoServidorTCP(host="127.0.0.1", porta=0) for _ in range(10)]
        try:
            for srv in servidores:
                self.assertEqual(srv.familia, "AF_INET_TCP")
                self.assertGreater(srv.porta, 0)
        finally:
            for srv in servidores:
                srv.encerrar()

    def test_demonstrar_scripts_possuem_guarda_posix_e_caminhos_laboratorio(self) -> None:
        for rel in (
            "scripts/demonstrar_assimilacao.py",
            "scripts/demonstrar_degrau3a.py",
            "scripts/demonstrar_degrau3b.py",
            "scripts/demonstrar_degrau3c.py",
        ):
            caminho = os.path.join(RAIZ_REPOSITORIO, rel)
            with open(caminho, "r", encoding="utf-8") as fh:
                src = fh.read()
            self.assertIn('sys.platform != "win32"', src, msg=rel)
        res = subprocess.run(
            [sys.executable, os.path.join(RAIZ_REPOSITORIO, "scripts", "demonstrar_degrau3c.py"), "--help"],
            cwd=RAIZ_REPOSITORIO,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=10.0,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)


if __name__ == "__main__":
    unittest.main()
