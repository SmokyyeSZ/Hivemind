"""
Testes de regressão zero-mocks da ADR-025 (Desbloqueio & Graduação Lab Nível 3):
1. Isolamento de estado SPRT/HAC de campo entre rodadas de Lab preservando HAC de delírio sináptico;
2. Pré-teste T2 e paranoia=0.0 de `tcp_sonda` com argv de 1, 2 e 3 tokens (bloqueando injection);
3. Execução real de `tcp_sonda` em `_executar_onda_paralela_spores` sem chave `porta` nem `dominio='rede'`;
4. Enriquecimento dual-porta Lab N3 (HTTP :8088 com banner 'Lab-TLS-Edge/3.0' + HTTPS :8443 X.509 + WAF/429);
5. Prioridade de leads de `robots.txt` na fila BFS e backoff RFC 9110 `Retry-After` sob HTTP 429;
6. Higiene de templates Nythral (`ncat -w 2`, `tcp_sonda`, `ffuf` sem URL duplicada e pré-requisitos exatos).
"""

from __future__ import annotations

import http.server
from pathlib import Path
import socket
import tempfile
import threading
import unittest

from Core.analisador_servidor import EndpointExterno
from Core.analise_web_superficie import MODO_WEB_COMPLETA, analisar_superficie_web_alvo
from Core.console_soberano import PassoPlanoCognitivo, ProcessadorSoberanoMotherMind
from Core.escudo_simplex import DominioOperacional
from Core.intelligence_gatherer import SinaisCampoAlvo
from Core.labs_curriculo import ServidorLabCurriculo
from Core.ml_nythral_ferramentas import (
    ContextoFerramentaML,
    MotorMLFerramentasNythral,
    _normalizar_template_args,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import CausaErroTerminal
from mother import MotherMind


class TestADR025HACIsolamentoTcpSondaEWebTLSWAF(unittest.TestCase):
    """Suite 100% real (zero mocks) validando as correções da ADR-025."""

    def test_01_reset_campo_limpa_hac_de_campo_e_preserva_delirio_sinaptico(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr025_hac_") as tmp:
            mother = MotherMind(db_path=str(Path(tmp) / "hm.db"), silencioso=True)
            try:
                # 1) Sinais 429 reais em campo no alvo Lab N3 acionam HAC de campo
                for _ in range(4):
                    mother.registrar_telemetria_campo(
                        "127.0.0.12:8443",
                        SinaisCampoAlvo(
                            chave_recurso="127.0.0.12:8443",
                            http_status=429,
                            http_429_count=1,
                            sucesso_limpo=False,
                            detalhe="web:/signin",
                        ),
                    )
                mother.registrar_telemetria_campo(
                    "10.9.9.9:80",
                    SinaisCampoAlvo(
                        chave_recurso="10.9.9.9:80",
                        http_status=200,
                        sucesso_limpo=True,
                        detalhe="web:/",
                    ),
                )
                self.assertTrue(mother.escudo_rta.modo_contingencia_hac)
                self.assertIsNotNone(mother.escudo_rta.obter_estado_campo_sprt("127.0.0.12:8443"))

                # 2) Reset isolado por prefixo limpa 127.0.0.12 + HAC de campo, mantendo 10.9.9.9
                removidos = mother.resetar_estado_campo_sessao_isolada("127.0.0.12")
                self.assertGreaterEqual(removidos, 1)
                self.assertFalse(mother.escudo_rta.modo_contingencia_hac)
                self.assertIsNone(mother.escudo_rta.obter_estado_campo_sprt("127.0.0.12:8443"))
                self.assertIsNotNone(mother.escudo_rta.obter_estado_campo_sprt("10.9.9.9:80"))

                # 3) HAC originado por delírio sináptico NUNCA é limpo pelo reset de campo
                mother.escudo_rta.registrar_fechamento_ciclo(sucesso=False, delirio_detectado=True)
                self.assertTrue(mother.escudo_rta.modo_contingencia_hac)
                mother.resetar_estado_campo_sessao_isolada("127.0.0.12")
                self.assertTrue(mother.escudo_rta.modo_contingencia_hac)
            finally:
                mother.fechar()

    def test_02_tcp_sonda_passa_t2_e_paranoia_zero_com_argv_1_2_3_tokens_e_bloqueia_injecao(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr025_t2_") as tmp:
            mother = MotherMind(db_path=str(Path(tmp) / "hm.db"), silencioso=True)
            proc = ProcessadorSoberanoMotherMind(mother=mother)
            try:
                casos_ok = (
                    ("tcp_sonda",),
                    ("tcp_sonda", "8088"),
                    ("tcp_sonda", "127.0.0.12:8088"),
                    ("tcp_sonda", "127.0.0.12", "8088"),
                    ("tcp_sonda", "-p", "8088"),
                )
                for argv_cand in casos_ok:
                    pre = proc.executar_pre_testes_passivos(
                        ferramenta="tcp_sonda",
                        argv=argv_cand,
                        alvo_recurso="127.0.0.12",
                        porta=8088,
                        dominio=DominioOperacional.REDE_SONDA,
                    )
                    self.assertTrue(pre.t2_binario_ok, f"Falha T2 binário para {argv_cand}: {pre.t2_motivo}")
                    self.assertTrue(pre.t2_cadastrado_registry, f"Falha T2 registry para {argv_cand}")
                    self.assertTrue(pre.t2_anti_injection_ok, f"Falha T2 PEP para {argv_cand}")
                    self.assertEqual(pre.t4_paranoia, 0.0, f"Paranoia indevida para {argv_cand}: {pre.t4_motivo}")
                    self.assertGreaterEqual(pre.t4_confianca_sprt, 0.85, f"SPRT baixo para {argv_cand}: {pre.t4_motivo}")
                    self.assertEqual(proc._avaliar_motivos_retencao(pre, "tcp_sonda"), [])

                # Injeção de metacaracteres continua rigorosamente vetada pelo PEP
                pre_inj = proc.executar_pre_testes_passivos(
                    ferramenta="tcp_sonda",
                    argv=("tcp_sonda", "8088;id"),
                    alvo_recurso="127.0.0.12",
                    porta=8088,
                    dominio=DominioOperacional.REDE_SONDA,
                )
                self.assertFalse(pre_inj.t2_anti_injection_ok)
                self.assertFalse(pre_inj.t2_binario_ok)
            finally:
                mother.fechar()

    def test_03_onda_paralela_spores_tcp_sonda_infere_porta_de_args_e_veta_sem_porta(self) -> None:
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_sock.bind(("127.0.0.1", 0))
        porta_srv = int(srv_sock.getsockname()[1])
        srv_sock.listen(8)
        srv_sock.settimeout(0.2)
        stop_ev = threading.Event()

        def _servir_banner() -> None:
            while not stop_ev.is_set():
                try:
                    conn, _ = srv_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.sendall(b"SSH-2.0-LabADR025Banner\r\n")
                except OSError:
                    conn.close()
                    continue
                conn.close()

        t_srv = threading.Thread(target=_servir_banner, daemon=True)
        t_srv.start()

        with tempfile.TemporaryDirectory(prefix="hm_adr025_onda_") as tmp:
            mother = MotherMind(db_path=str(Path(tmp) / "hm.db"), silencioso=True)
            proc = ProcessadorSoberanoMotherMind(mother=mother)
            try:
                # 1) Onda com tcp_sonda passando porta só em args=["<porta>"] e dominio="cli"
                passo_ok = PassoPlanoCognitivo(
                    passo_idx=1,
                    modo="EXECUTAR_ONDA",
                    ferramenta="tcp_sonda",
                    args=(),
                    alvo_recurso="127.0.0.1",
                    porta=None,
                    dominio=DominioOperacional.CLI_TERMINAL,
                    justificativa="Sonda paralela ADR-025",
                    resposta_final="",
                    deseja_mais_passos=False,
                    tarefas_paralelas=(
                        {
                            "ferramenta": "tcp_sonda",
                            "alvo": "127.0.0.1",
                            "args": [str(porta_srv)],
                            "dominio": "cli",
                        },
                    ),
                )
                ret_ok: list = []
                res_onda, lin_onda, eps_onda, veto_onda = proc._executar_onda_paralela_spores(
                    passo=passo_ok,
                    escopo_pinado=frozenset({"127.0.0.1", "localhost", "local"}),
                    harness=mother.terminal_harness,
                    motor_tag="TEST_ADR025",
                    retencoes_out=ret_ok,
                )
                self.assertIsNone(veto_onda)
                self.assertEqual(ret_ok, [], f"Retenção inesperada na onda tcp_sonda: {ret_ok}")
                self.assertEqual(len(res_onda), 1)
                self.assertEqual(res_onda[0].causa, CausaErroTerminal.SUCESSO)
                self.assertIn(("tcp", porta_srv), eps_onda)
                self.assertIn("LabADR025Banner", eps_onda[("tcp", porta_srv)].banner)

                # 2) Onda com tcp_sonda SEM porta emite PREREQ-VETO limpo (sem retenção T2/BINARY_NOT_FOUND)
                passo_sem_p = PassoPlanoCognitivo(
                    passo_idx=2,
                    modo="EXECUTAR_ONDA",
                    ferramenta="tcp_sonda",
                    args=(),
                    alvo_recurso="127.0.0.1",
                    porta=None,
                    dominio=DominioOperacional.REDE_SONDA,
                    justificativa="Sonda sem porta",
                    resposta_final="",
                    deseja_mais_passos=False,
                    tarefas_paralelas=(
                        {"ferramenta": "tcp_sonda", "alvo": "127.0.0.1", "args": []},
                    ),
                )
                ret_sp: list = []
                res_sp, lin_sp, _, veto_sp = proc._executar_onda_paralela_spores(
                    passo=passo_sem_p,
                    escopo_pinado=frozenset({"127.0.0.1", "localhost", "local"}),
                    harness=mother.terminal_harness,
                    motor_tag="TEST_ADR025",
                    retencoes_out=ret_sp,
                )
                self.assertIsNone(veto_sp)
                self.assertEqual(res_sp, [])
                self.assertEqual(ret_sp, [])
                self.assertTrue(any("[ONDA-PREREQ-VETO]" in ln and "TCP_SONDA-PREREQ" in ln for ln in lin_sp))
            finally:
                mother.fechar()
                stop_ev.set()
                srv_sock.close()
                t_srv.join(timeout=2.0)

    def test_04_enriquecimento_dual_porta_lab_n3_tls_http_waf_sem_ssl_falso_nem_hac(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr025_n3_") as tmp:
            tmp_art = Path(tmp) / "Artefatos_Lab"
            mother = MotherMind(db_path=str(Path(tmp) / "hm.db"), silencioso=True)
            proc = ProcessadorSoberanoMotherMind(mother=mother)
            try:
                with ServidorLabCurriculo(3, portas_dinamicas=True, dir_artefatos=tmp_art) as lab:
                    gab = lab.gabarito
                    assert gab is not None
                    p_http = gab.portas_por_papel["http_redirect"]
                    p_https = gab.portas_por_papel["https"]
                    mapa = {
                        ("tcp", p_http): EndpointExterno(
                            proto="tcp",
                            porta=p_http,
                            servico="radan-http?",
                            versao="Lab-TLS-Edge/3.0",
                            banner="Lab-TLS-Edge/3.0",
                            origem_ferramenta="nmap",
                        ),
                        ("tcp", p_https): EndpointExterno(
                            proto="tcp",
                            porta=p_https,
                            servico="ssl/https-alt?",
                            versao="Lab-TLS-Edge/3.0",
                            banner="Lab-TLS-Edge/3.0",
                            origem_ferramenta="nmap",
                        ),
                    }
                    proc._enriquecer_superficie_externa_tls_http(
                        alvo_missao=gab.ip_alvo,
                        escopo_pinado=frozenset({gab.ip_alvo}),
                        mapa_endpoints_ext=mapa,
                        callback_progresso=None,
                        motor_tag="TEST_ADR025_N3",
                        modo_web=MODO_WEB_COMPLETA,
                    )

                    ep_h = mapa[("tcp", p_http)]
                    ep_s = mapa[("tcp", p_https)]
                    sw_h = ep_h.superficie_web_resumo or {}
                    sw_s = ep_s.superficie_web_resumo or {}

                    # HTTP :8088 NÃO é confundido com TLS apesar de Server: Lab-TLS-Edge/3.0
                    self.assertFalse(bool(sw_h.get("usar_tls")))
                    self.assertEqual(sw_h.get("erros_nao_fatais"), [])
                    self.assertGreater(int(sw_h.get("rotas_testadas", 0)), 30)

                    # HTTPS :8443 extrai certificado X.509 real e audita sem recuo/HAC
                    self.assertTrue(bool(sw_s.get("usar_tls")))
                    self.assertEqual(sw_s.get("erros_nao_fatais"), [])
                    self.assertTrue(any("lab-n3.local" in d for d in ep_s.detalhes_tls))
                    self.assertFalse(mother.escudo_rta.modo_contingencia_hac)

                    # Todas as 6 rotas esperadas do Lab N3 foram tocadas e descobertas
                    blue = lab.coletar_telemetria_blue_team()
                    rotas_srv = set(blue.get("rotas_acessadas") or ())
                    for rota_esp in gab.rotas_esperadas:
                        self.assertIn(rota_esp, rotas_srv, f"Rota {rota_esp} ausente em {rotas_srv}")
            finally:
                mother.fechar()

    def test_05_robots_prioridade_frente_fila_e_retry_after_429_transiente(self) -> None:
        estado_srv = {"hits_segredo": 0}

        class _HandlerRobots429(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                self.close_connection = True
                if self.path == "/robots.txt":
                    corpo = b"User-agent: *\nDisallow: /segredo-prioritario\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Connection", "close")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                if self.path == "/segredo-prioritario":
                    estado_srv["hits_segredo"] += 1
                    if estado_srv["hits_segredo"] == 1:
                        corpo = b"Rate limit transiente\n"
                        self.send_response(429)
                        self.send_header("Retry-After", "0.4")
                        self.send_header("Connection", "close")
                        self.send_header("Content-Length", str(len(corpo)))
                        self.end_headers()
                        self.wfile.write(corpo)
                        return
                    corpo = b'{"ok":true,"segredo":"encontrado"}\n'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Connection", "close")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                if self.path == "/":
                    corpo = b"<html><title>LabRobots</title>OK</html>\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Connection", "close")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                corpo = b"Not Found\n"
                self.send_response(404)
                self.send_header("Connection", "close")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerRobots429)
        porta = int(srv.server_address[1])
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            with tempfile.TemporaryDirectory(prefix="hm_adr025_web_") as tmp_pe:
                gw_pe = GerenciadorSQLiteWAL(str(Path(tmp_pe) / "policy_adr025.db"))
                try:
                    pe = PolicyEngine(gw_pe)
                    pe.criar_regra(
                        nome=f"allow_web_adr025_{porta}",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(porta,),
                        ferramentas=("web_sonda",),
                    )
                    # Limite baixo (8 rotas << 61): só encontra /segredo-prioritario se robots.txt entrar na frente da fila
                    # e o 429 transiente for re-enfileirado após Retry-After.
                    res = analisar_superficie_web_alvo(
                        "127.0.0.1",
                        porta=porta,
                        usar_tls=False,
                        modo_web=MODO_WEB_COMPLETA,
                        policy_engine=pe,
                        timeout_s=2.0,
                        max_rotas_override=10,
                    )
                    caminhos = {r.caminho for r in res.rotas_descobertas}
                    self.assertIn("/robots.txt", caminhos)
                    self.assertIn("/segredo-prioritario", caminhos)
                    self.assertGreaterEqual(estado_srv["hits_segredo"], 2)
                finally:
                    gw_pe.fechar()
        finally:
            srv.shutdown()
            srv.server_close()
            t_srv.join(timeout=2.0)

    def test_06_nythral_higiene_templates_ncat_tcp_sonda_ffuf_e_prerequisitos(self) -> None:
        # 1) ncat -w 2 15656 NÃO vira -w {wordlist} nem congela porta 15656
        self.assertEqual(
            _normalizar_template_args("ncat", ["-v", "-z", "-w", "2", "127.0.0.11", "15656"]),
            ("-v", "-z", "-w", "2"),
        )
        # 2) ffuf com URL posicional duplicada limpa o duplicado e mantém {wordlist}
        self.assertEqual(
            _normalizar_template_args(
                "ffuf",
                [
                    "-w",
                    "Artefatos_Lab/wordlists/web_padrao.txt",
                    "-u",
                    "http://127.0.0.11:15656/FUZZ",
                    "-mc",
                    "200,403",
                    "-t",
                    "10",
                    "http://127.0.0.11:15656/",
                ],
            ),
            ("-w", "{wordlist}", "-u", "http://{alvo}/FUZZ", "-mc", "200,403", "-t", "10"),
        )
        # 3) tcp_sonda não congela porta numérica no template
        self.assertEqual(_normalizar_template_args("tcp_sonda", ["127.0.0.11", "8000"]), ())
        self.assertEqual(_normalizar_template_args("tcp_sonda", ["8000"]), ())

        with tempfile.TemporaryDirectory(prefix="hm_adr025_nyth_") as tmp:
            gw = GerenciadorSQLiteWAL(str(Path(tmp) / "hm.db"))
            try:
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                ctx_com_porta = ContextoFerramentaML(
                    alvo_remoto_priv=1.0,
                    portas_conhecidas=2,
                    tem_wordlist=False,
                )
                # Promove uma receita ncat com -w 3 (timeout) -> NÃO exige requer_wordlist
                res_nc = nyth.registrar_execucao_real(
                    ferramenta="ncat",
                    args_usados=["-v", "-z", "-w", "3", "127.0.0.11", "18022"],
                    ctx=ctx_com_porta,
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=50.0,
                    evidencias_novas=1,
                )
                rid_nc = res_nc["receita_id"]
                self.assertTrue(rid_nc)
                rec_nc = nyth._receitas[rid_nc]
                self.assertEqual(rec_nc.args_template, ("-v", "-z", "-w", "3"))
                self.assertNotIn("requer_wordlist", rec_nc.prerequisitos)

                # tcp_sonda promovida/registrada continua exigindo requer_porta_conhecida
                nyth.registrar_execucao_real(
                    ferramenta="tcp_sonda",
                    args_usados=["8000"],
                    ctx=ctx_com_porta,
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=15.0,
                    evidencias_novas=1,
                )
                ctx_sem_porta = ContextoFerramentaML(alvo_remoto_priv=1.0, portas_conhecidas=0)
                self.assertIsNone(nyth.recomendar_receita("tcp_sonda", ctx_sem_porta, alvo="127.0.0.12"))
            finally:
                gw.fechar()


if __name__ == "__main__":
    unittest.main()
