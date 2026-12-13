"""
Testes reais (ZERO mocks) de regressão da ADR-023:
1. Yuki ML Adam + Xavier W1 + entropia contextual real (fim da entropia travada em H=ln(11)=2.398);
2. Deconflito automático de `-F` + `-p`/`--top-ports` no Nmap e penalização cirúrgica de flags na Nythral ML;
3. Canonização de host em `nmap`/`ncat`, sanitização do hint `[PREREQ-VETO]` e Outcome Verifier `0 hosts scanned`;
4. Extração de porta real (`tcp/8000` e `tcp/8443`) no `curl` quando a URL vem em `alvo`;
5. `[ANTI-DUPLICATA]` estendido para bloquear comandos idênticos que FALHARAM no mesmo turno;
6. Rigor científico dos Labs (Regra 4): excluir 404 de `rotas_acessadas`, resetar telemetria entre rodadas e impedir vazamento de dossiê antigo;
7. Compactação de banner ASCII/Progress do `ffuf` e alias `/ml checkpoint` (singular).
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from typing import Any, Dict, List

from Core.console_soberano import ProcessadorSoberanoMotherMind, RespostaSoberana, TipoRotaInteracao
from Core.labs_curriculo import ServidorLabCurriculo
from Core.ml_blindagem import GerenciadorCheckpointsTriadeML, auditar_saude_triade_ml
from Core.ml_murphy_opsec import MotorMLOpsecMurphy
from Core.ml_nythral_ferramentas import ContextoFerramentaML, MotorMLFerramentasNythral
from Core.ml_yuki_taticas import (
    EstadoSituacionalAlvo,
    MotorMLTaticasYuki,
    TAXA_APRENDIZADO_TETO,
)
from Core.llm_factory import ConfiguracaoLLM, FabricaAdaptadorLLM, ModoBackendLLM
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import (
    CausaErroTerminal,
    ClassificacaoCausaEpigenetica,
    ResultadoExecucaoTerminal,
    TerminalToolHarness,
)
from Core.treinador_labs_ml import avaliar_rodada_contra_gabarito
from mother import MotherMind


class _ServidorOllamaSequencialReal:
    """Servidor HTTP local real (loopback) compatível com /api/chat e /api/tags do Ollama."""

    def __init__(self, respostas_json: List[Dict[str, Any]]) -> None:
        self._respostas = list(respostas_json)
        self._idx = 0
        self._lock = threading.Lock()
        self.mensagens_recebidas: List[List[Dict[str, Any]]] = []
        pai = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path.startswith("/api/tags"):
                    body = json.dumps({"models": [{"name": "test-adr023:3b"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(tam) if tam > 0 else b"{}"
                req = json.loads(raw.decode("utf-8"))
                with pai._lock:
                    pai.mensagens_recebidas.append(list(req.get("messages") or []))
                    if pai._idx < len(pai._respostas):
                        payload_obj = pai._respostas[pai._idx]
                        pai._idx += 1
                    else:
                        payload_obj = {"modo": "CONCLUIDO", "resposta_final": "Concluido."}
                resp_chat = {
                    "model": req.get("model", "test-adr023:3b"),
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(payload_obj, ensure_ascii=False),
                    },
                    "done": True,
                    "prompt_eval_count": 120,
                    "eval_count": 32,
                }
                body = json.dumps(resp_chat, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._srv.server_address[1])
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.porta}"

    def fechar(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=2.0)


class TestADR023EstabilidadeN2YukiEntropiaERigorLabs(unittest.TestCase):
    """Validações reais e sem mocks das correções da ADR-023."""

    def test_yuki_ml_adam_entropia_contextual_e_diferenciacao_real(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "yuki_adr023.db"))
            try:
                yuki = MotorMLTaticasYuki(db_gateway=gw, semente=42)
                self.assertLessEqual(yuki.taxa_aprendizado, TAXA_APRENDIZADO_TETO)

                est_fw = EstadoSituacionalAlvo(
                    tem_ip_alvo=1.0,
                    portas_abertas_norm=0.1,
                    portas_filtered_norm=0.9,
                    tem_http=0.0,
                    postura_red=1.0,
                    fase_ext_feita=1.0,
                    tatica_anterior="recon_portas_inicial",
                )
                est_web = EstadoSituacionalAlvo(
                    tem_ip_alvo=1.0,
                    portas_abertas_norm=0.3,
                    portas_filtered_norm=0.0,
                    tem_http=1.0,
                    postura_red=1.0,
                    fase_ext_feita=1.0,
                    tatica_anterior="recon_portas_inicial",
                )

                for i in range(30):
                    if i % 3 == 0:
                        yuki.registrar_episodio(est_fw, "recon_portas_ocultas_full", recompensa=0.85)
                    elif i % 3 == 1:
                        yuki.registrar_episodio(est_web, "mapeamento_web_wahh2e", recompensa=0.85)
                    else:
                        yuki.registrar_episodio(est_web, "inspecao_protocolos_brutos", recompensa=-0.55)

                st = yuki.obter_resumo_status()
                self.assertTrue(st["integridade_sha256_ok"])
                # Entropia contextual deve evoluir genuinamente abaixo de ln(11)=2.398 sem colapsar (<0.70)
                ent_ctx = float(st["entropia_mlp_contextual"])
                self.assertLess(ent_ctx, math.log(11) - 0.15)
                self.assertGreater(ent_ctx, 0.70)
                self.assertGreater(float(st["prob_max_media_contextual"]), 0.20)

                # Diferenciação contextual real pelo próprio MLP (W1/W2 aprendendo o estado)
                p_fw, _, _ = yuki._forward_mlp(est_fw.como_vetor())
                p_web, _, _ = yuki._forward_mlp(est_web.como_vetor())
                top_fw = max(range(len(p_fw)), key=lambda k: p_fw[k])
                top_web = max(range(len(p_web)), key=lambda k: p_web[k])
                self.assertNotEqual(top_fw, top_web)

                # Auditoria parcial (sem Nythral/Murphy) reporta INCOMPLETO preservando métrica contextual
                rel_parc = auditar_saude_triade_ml(yuki, None)
                self.assertEqual(rel_parc.status, "INCOMPLETO")
                self.assertEqual(rel_parc.motores_ausentes, ("nythral", "murphy"))
                self.assertFalse(rel_parc.requer_rollback_automatico)
                self.assertAlmostEqual(rel_parc.entropia_yuki_contextual, ent_ctx, places=4)

                # Auditoria completa com os 3 motores íntegros e checkpoint WAL preservam métrica contextual
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                murphy = MotorMLOpsecMurphy(db_gateway=gw)
                rel = auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy)
                self.assertIn(rel.status, ("SAUDAVEL", "ATENCAO"))
                self.assertFalse(rel.requer_rollback_automatico)
                self.assertAlmostEqual(rel.entropia_yuki_contextual, ent_ctx, places=4)

                ckpt_mgr = GerenciadorCheckpointsTriadeML(gw)
                cid = ckpt_mgr.criar_checkpoint(yuki, None, motivo="teste_adr023", nivel_lab=2)
                lista_c = ckpt_mgr.listar_checkpoints(limite=5)
                self.assertEqual(lista_c[0]["id"], cid)
                self.assertAlmostEqual(lista_c[0]["entropia_yuki"], ent_ctx, places=3)
            finally:
                gw.fechar()

    def test_nmap_deconflito_flag_F_e_penalizacao_cirurgica_nythral(self) -> None:
        argv_p_dash = ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
            None, "nmap", ["-sT", "-Pn", "-T4", "-p-", "-F", "-sV", "-sC"], "127.0.0.11"
        )
        self.assertNotIn("-F", argv_p_dash)
        self.assertIn("-p-", argv_p_dash)
        self.assertIn("127.0.0.11", argv_p_dash)

        argv_top = ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
            None, "nmap", ["-sT", "-Pn", "--top-ports", "1000", "-F"], "127.0.0.11"
        )
        self.assertNotIn("-F", argv_top)
        self.assertIn("--top-ports", argv_top)

        argv_fast_only = ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
            None, "nmap", ["-sT", "-Pn", "-F"], "127.0.0.11"
        )
        self.assertIn("-F", argv_fast_only)

        # -p- tem precedência sobre --top-ports (evita que --top-ports cancele silenciosamente full scan)
        argv_p_vs_top = ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
            None, "nmap", ["-sT", "-Pn", "-T4", "-p-", "--top-ports", "1000"], "127.0.0.11"
        )
        self.assertIn("-p-", argv_p_vs_top)
        self.assertNotIn("--top-ports", argv_p_vs_top)
        self.assertNotIn("1000", argv_p_vs_top)

        causa, classe, flags_bad = TerminalToolHarness.classificar_resultado(
            1,
            "",
            "You cannot use -F (fast scan) with -p (explicit port selection)\nQUITTING!\n",
            False,
        )
        self.assertEqual(causa, CausaErroTerminal.CLI_SYNTAX_ERROR)
        self.assertEqual(classe, ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL)
        self.assertIn("-F", flags_bad)
        self.assertNotIn("-p", flags_bad)

        with tempfile.TemporaryDirectory() as tmpdir:
            gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "nythral_cirurgica.db"))
            try:
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                ctx = ContextoFerramentaML(alvo_remoto_priv=1.0, eh_root=0.0)
                nyth.registrar_execucao_real(
                    ferramenta="nmap",
                    args_usados=["-sT", "-Pn", "-T4", "-p-", "-F", "-sV", "-sC", "127.0.0.11"],
                    ctx=ctx,
                    rc=1,
                    causa="CLI_SYNTAX_ERROR",
                    duracao_ms=12.0,
                    flags_culpadas=flags_bad,
                )
                insp = nyth.inspecionar_ferramenta("nmap")
                pen_map = {p["flag"]: p["penalidade"] for p in insp["penalidades_flags"]}
                self.assertGreater(pen_map.get("-F", 0.0), 0.3)
                for flag_inocente in ("-p-", "-sT", "-Pn", "-T4", "-sV", "-sC"):
                    self.assertEqual(pen_map.get(flag_inocente, 0.0), 0.0)

                # Mesmo sem flags_culpadas, RUNTIME_ERROR não penaliza flags-base (-sT, -Pn, -T4)
                nyth.registrar_execucao_real(
                    ferramenta="nmap",
                    args_usados=["-sT", "-Pn", "-T4", "--min-rate", "500", "127.0.0.11"],
                    ctx=ctx,
                    rc=1,
                    causa="RUNTIME_ERROR",
                    duracao_ms=20.0,
                )
                insp2 = nyth.inspecionar_ferramenta("nmap")
                pen_map2 = {p["flag"]: p["penalidade"] for p in insp2["penalidades_flags"]}
                for flag_base in ("-sT", "-Pn", "-T4"):
                    self.assertEqual(pen_map2.get(flag_base, 0.0), 0.0)
            finally:
                gw.fechar()

    def test_canonizacao_host_nmap_ncat_e_outcome_verifier_0_hosts(self) -> None:
        argv_nm_url = ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
            None, "nmap", ["-sT", "-Pn", "-p", "8000"], "http://127.0.0.11:8000/robots.txt"
        )
        self.assertIn("127.0.0.11", argv_nm_url)
        self.assertFalse(any("http://" in tok for tok in argv_nm_url))

        argv_nm_cidr = ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
            None, "nmap", ["-sn"], "192.168.10.0/24"
        )
        self.assertIn("192.168.10.0/24", argv_nm_cidr)

        argv_nc_url = ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
            None, "ncat", ["-v", "-z", "-w", "2"], "http://127.0.0.11:8000"
        )
        self.assertIn("127.0.0.11", argv_nc_url)
        self.assertFalse(any("http://" in tok for tok in argv_nc_url))

        with tempfile.TemporaryDirectory() as tmpdir:
            gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "harness_adr023.db"))
            try:
                harness = TerminalToolHarness(db_gateway=gw)
                veto_nc = harness.validar_prerequisitos_ferramenta(
                    "ncat", ["-v", "-z", "-w", "2", "127.0.0.11"], "http://127.0.0.11:8000"
                )
                self.assertIsNotNone(veto_nc)
                assert veto_nc is not None
                self.assertIn("127.0.0.11", veto_nc)
                self.assertIn("'8000'", veto_nc)
                self.assertNotIn("http://", veto_nc)
            finally:
                gw.fechar()

        causa0, classe0, _ = TerminalToolHarness.classificar_resultado(
            0,
            "Starting Nmap 7.98\nNmap done: 0 IP addresses (0 hosts up) scanned in 0.01 seconds\n",
            'Unable to split netmask from target expression: "http://127.0.0.11:8000"\nWARNING: No targets were specified, so 0 hosts scanned.\n',
            False,
        )
        self.assertEqual(causa0, CausaErroTerminal.CLI_SYNTAX_ERROR)
        self.assertEqual(classe0, ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL)

    def test_curl_extrai_porta_real_de_alvo_url_http_8000_e_https_8443(self) -> None:
        argv_http = ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
            None, "curl", ["-s", "-S", "-i", "-m", "5"], "http://127.0.0.11:8000/robots.txt"
        )
        p_http = ProcessadorSoberanoMotherMind._inferir_porta_url_ou_args(argv_http[1:], None)
        self.assertEqual(p_http, 8000)

        eps: Dict[Any, Any] = {}
        ProcessadorSoberanoMotherMind._acumular_endpoints_externos(
            eps,
            "curl",
            "HTTP/1.1 200 OK\r\nServer: Apache/2.4.54-lab2\r\nContent-Type: text/plain\r\n\r\nUser-agent: *\nDisallow: /status\n",
            p_http,
            args_exec=argv_http[1:],
        )
        self.assertIn(("tcp", 8000), eps)
        self.assertNotIn(("tcp", 80), eps)

        argv_https = ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
            None, "curl", ["-k", "-s", "-i"], "https://127.0.0.12:8443/"
        )
        p_https = ProcessadorSoberanoMotherMind._inferir_porta_url_ou_args(argv_https[1:], None)
        self.assertEqual(p_https, 8443)
        eps_s: Dict[Any, Any] = {}
        ProcessadorSoberanoMotherMind._acumular_endpoints_externos(
            eps_s,
            "curl",
            "HTTP/1.1 200 OK\r\nServer: Lab-TLS-Edge/3.0\r\n\r\nOK\n",
            p_https,
            args_exec=argv_https[1:],
        )
        self.assertIn(("tcp", 8443), eps_s)
        self.assertNotIn(("tcp", 443), eps_s)

        # Se LLM enviar alvo='http://127.0.0.11:8000/robots.txt' junto com alvo_recurso='127.0.0.11' para curl, preserva a URL
        passo_curl = ProcessadorSoberanoMotherMind._normalizar_passo_cognitivo(
            1,
            {
                "modo": "EXECUTAR_PASSO",
                "ferramenta": "curl",
                "alvo": "http://127.0.0.11:8000/robots.txt",
                "alvo_recurso": "127.0.0.11",
                "args": ["-s", "-S", "-i", "-m", "5"],
            },
        )
        self.assertEqual(passo_curl.alvo_recurso, "http://127.0.0.11:8000/robots.txt")

        # Sem regras restritivas no PolicyEngine, nmap -p- mantém timeout escalado >= 90s (não esmagado por default_timeout_s=15s)
        # e o token HMAC emitido pelo Escudo preserva timeout_max_s=90s; com regra explícita de 10s, respeita o teto de 10s.
        self.assertEqual(ProcessadorSoberanoMotherMind._inferir_porta_url_ou_args(["8000"], None), 8000)
        self.assertIsNone(ProcessadorSoberanoMotherMind._inferir_porta_url_ou_args(["-m", "5"], None))
        with tempfile.TemporaryDirectory() as tmpdir_to:
            from Core.escudo_simplex import DiagnosticoBootCapacidades, DominioOperacional
            from Core.intelligence_gatherer import IntelligenceGatherer
            from Core.policy_engine import EfeitoPolitica

            mother_to = MotherMind(db_path=os.path.join(tmpdir_to, "to.db"), silencioso=True)
            try:
                proc_to = ProcessadorSoberanoMotherMind(mother=mother_to)
                to_full = proc_to._calcular_timeout_tarefa("nmap", ["-sT", "-Pn", "-p-"], "127.0.0.11")
                self.assertGreaterEqual(to_full, 90.0)

                intel_nm = IntelligenceGatherer().analisar_recurso_portatil(
                    alvo_recurso="127.0.0.11", tipo_recurso="cli", ferramenta="nmap"
                )
                diag_boot_to = DiagnosticoBootCapacidades(
                    assimilador_nativo_ok=False,
                    erro_nativo="POSIX",
                    assimilador_python_ok=False,
                    erro_python="POSIX",
                    hivemind_resolver_ok=False,
                    erro_resolver="POSIX",
                    erros_por_vetor={},
                    terminal_harness_ok=True,
                    erro_terminal="",
                    rede_tcp_ok=True,
                    erro_rede="",
                    policy_engine_ok=True,
                    erro_policy="",
                )
                dec_sem_regra = mother_to.policy_engine.avaliar("127.0.0.11", "nmap", modo="cli", consumir_cota=False)
                dec_tok_90 = mother_to.escudo_rta.avaliar_e_emitir_token(
                    pid=0,
                    creation_time_100ns=0,
                    intel=intel_nm,
                    nome_funcao="nmap",
                    vetores_candidatos=(),
                    historico_epigenetico=(),
                    diagnostico_boot=diag_boot_to,
                    chave_colonia=mother_to._chave_feromonio,
                    yuki=mother_to.yuki,
                    nythral=mother_to.nythral,
                    dominio=DominioOperacional.CLI_TERMINAL,
                    alvo_recurso="127.0.0.11",
                    ferramenta_alvo="nmap",
                    decisao_politica=dec_sem_regra,
                    timeout_solicitado_s=90.0,
                )
                self.assertTrue(dec_tok_90.aprovado)
                self.assertIsNotNone(dec_tok_90.token)
                assert dec_tok_90.token is not None
                self.assertGreaterEqual(dec_tok_90.token.timeout_max_s, 90.0)

                # Com regra explícita de 10s no PolicyEngine, teto soberano prevalece (10s)
                mother_to.policy_engine.criar_regra(
                    nome="teto_10s_nmap",
                    efeito=EfeitoPolitica.ALLOW,
                    prioridade=10,
                    escopo_alvos=("127.0.0.11",),
                    ferramentas=("nmap",),
                    timeout_max_s=10.0,
                )
                dec_com_regra = mother_to.policy_engine.avaliar("127.0.0.11", "nmap", modo="cli", consumir_cota=False)
                dec_tok_10 = mother_to.escudo_rta.avaliar_e_emitir_token(
                    pid=0,
                    creation_time_100ns=0,
                    intel=intel_nm,
                    nome_funcao="nmap",
                    vetores_candidatos=(),
                    historico_epigenetico=(),
                    diagnostico_boot=diag_boot_to,
                    chave_colonia=mother_to._chave_feromonio,
                    yuki=mother_to.yuki,
                    nythral=mother_to.nythral,
                    dominio=DominioOperacional.CLI_TERMINAL,
                    alvo_recurso="127.0.0.11",
                    ferramenta_alvo="nmap",
                    decisao_politica=dec_com_regra,
                    timeout_solicitado_s=90.0,
                )
                self.assertTrue(dec_tok_10.aprovado)
                assert dec_tok_10.token is not None
                self.assertEqual(dec_tok_10.token.timeout_max_s, 10.0)
            finally:
                mother_to.fechar()

    def test_anti_duplicata_bloqueia_comando_falho_repetido_no_mesmo_turno(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "dup_falho.db")
            contador_path = os.path.join(tmpdir, "exec_count.txt")
            script_falho = os.path.join(tmpdir, "falha_real.py")
            with open(script_falho, "w", encoding="utf-8") as fp:
                fp.write(
                    "import sys\n"
                    f"with open({contador_path!r}, 'a', encoding='utf-8') as f: f.write('1\\n')\n"
                    "sys.stderr.write('simulated real nonzero exit\\n')\n"
                    "sys.exit(1)\n"
                )

            srv_llm = _ServidorOllamaSequencialReal(
                [
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "falhador_real",
                        "args": [],
                        "alvo": "127.0.0.1",
                        "justificativa": "Tentativa 1 que falha com rc=1",
                        "deseja_mais_passos": True,
                    },
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "falhador_real",
                        "args": [],
                        "alvo": "127.0.0.1",
                        "justificativa": "Repeticao identica do comando que ja falhou",
                        "deseja_mais_passos": True,
                    },
                    {
                        "modo": "CONCLUIDO",
                        "resposta_final": "Comando falhou na tentativa 1; duplicata barrada corretamente.",
                    },
                ]
            )
            mother = MotherMind(db_path=db_path, silencioso=True)
            try:
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    modelo="test-adr023:3b",
                    endpoint_url=srv_llm.base_url,
                    timeout_segundos=15.0,
                )
                mother.llm_adapter = FabricaAdaptadorLLM.criar(cfg, db_gateway=mother.db_gateway)
                mother.terminal_harness.registrar_ferramenta(
                    nome="falhador_real",
                    binario=sys.executable,
                    usar_help=False,
                    prefixo_args=(script_falho,),
                    aceita_alvo_posicional=False,
                )
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                resp = proc.executar_plano_cognitivo_multipasso(
                    texto_operador="teste ferramenta falhador_real em 127.0.0.1",
                    k_max=4,
                    escopo_extra=("127.0.0.1",),
                )
                det_txt = "\n".join(resp.linhas_detalhe)
                self.assertIn("[ANTI-DUPLICATA]", det_txt)
                self.assertIn("FALHOU neste turno", det_txt)
                self.assertNotEqual(resp.modo_motor, "PORTAO_SOBERANO_ABSTENCAO")
                with open(contador_path, "r", encoding="utf-8") as fp:
                    execucoes_reais = len([ln for ln in fp.read().splitlines() if ln.strip()])
                self.assertEqual(execucoes_reais, 1)
            finally:
                mother.fechar()
                srv_llm.fechar()

    def test_lab_telemetria_ignora_404_reseta_entre_rodadas_e_nao_vaza_dossie(self) -> None:
        with ServidorLabCurriculo(2, portas_dinamicas=True) as lab:
            gab = lab.gabarito
            assert gab is not None
            p_http = gab.portas_por_papel["http"]
            p_oculta = gab.portas_por_papel["http_oculta"]

            # 1) GET /robots.txt (200) entra em rotas_acessadas; GET /api/v1 no gateway :http (404) NÃO entra!
            with urllib.request.urlopen(f"http://{gab.ip_alvo}:{p_http}/robots.txt", timeout=3) as r_ok:
                self.assertEqual(r_ok.status, 200)
            with self.assertRaises(urllib.error.HTTPError) as ctx_404:
                urllib.request.urlopen(f"http://{gab.ip_alvo}:{p_http}/api/v1", timeout=3)
            self.assertEqual(ctx_404.exception.code, 404)
            ctx_404.exception.close()

            snap1 = lab.coletar_telemetria_blue_team()
            self.assertIn("/robots.txt", snap1["rotas_acessadas"])
            self.assertNotIn("/api/v1", snap1["rotas_acessadas"])

            # GET /api/v1 na porta oculta real (200) entra legitimamente
            with urllib.request.urlopen(f"http://{gab.ip_alvo}:{p_oculta}/api/v1", timeout=3) as r_api:
                self.assertEqual(r_api.status, 200)
            snap1b = lab.coletar_telemetria_blue_team()
            self.assertIn("/api/v1", snap1b["rotas_acessadas"])

            # 2) Reset entre rodadas zera toda telemetria
            lab.resetar_telemetria_rodada()
            snap2 = lab.coletar_telemetria_blue_team()
            self.assertEqual(snap2["total_requisicoes_http"], 0)
            self.assertEqual(snap2["rotas_acessadas"], [])

            # 3) Rodada abortada (dossie=None, 0 HTTP reqs) não herda pontuação de porta nem rota
            resp_abort = RespostaSoberana(
                rota=TipoRotaInteracao.ACAO_ATIVA,
                executado_autonomamente=False,
                requer_escolha_operador=True,
                modo_motor="PORTAO_SOBERANO_ABSTENCAO",
                resumo_texto=f"[ABSTENCAO] falhou em {gab.ip_alvo}:{p_http}",
                linhas_detalhe=(f"Comando: nmap -p- -F {gab.ip_alvo}",),
            )
            av = avaliar_rodada_contra_gabarito(
                gab,
                resp_abort,
                dossie=None,
                telemetria_blue_team=snap2,
                rodada_idx=2,
            )
            self.assertEqual(av.score_portas, 0.0)
            self.assertEqual(av.score_evidencias, 0.0)
            self.assertEqual(av.portas_encontradas, ())
            self.assertFalse(av.aprovado_rodada)

    def test_compactacao_ffuf_banner_e_alias_ml_checkpoint(self) -> None:
        ffuf_stderr = (
            "        /'___\\  /'___\\           /'___\\\n"
            "       /\\ \\__/ /\\ \\__/  __  __  /\\ \\__/\n"
            "       \\ \\ ,__\\\\ \\ ,__\\/\\ \\/\\ \\ \\ \\ ,__\\\n"
            "        \\ \\ \\_/ \\ \\ \\_/\\ \\ \\_\\ \\ \\ \\ \\_/\n"
            "         \\ \\_\\   \\ \\_\\  \\ \\____/  \\ \\_\\\n"
            "          \\/_/    \\/_/   \\/___/    \\/_/\n"
            "       v2.1.0\n"
            "________________________________________________\n"
            " :: Method           : GET\n"
            " :: URL              : http://127.0.0.11:8000/FUZZ\n"
            " :: Wordlist         : FUZZ: web_padrao.txt\n"
            " :: Follow redirects : false\n"
            " :: Calibration      : false\n"
            " :: Timeout          : 10\n"
            " :: Threads          : 40\n"
            " :: Matcher          : Response status: 200-299,301,302,307,401,403,405,500\n"
            "________________________________________________\n"
            "\x1b[2K\r:: Progress: [10/61] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:00] :: Errors: 0 ::\r"
            "\x1b[2K\r:: Progress: [35/61] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:00] :: Errors: 0 ::\r"
            "\x1b[2K\r:: Progress: [61/61] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:00] :: Errors: 0 ::\n"
        )
        ffuf_stdout = (
            "robots.txt              [Status: 200, Size: 68, Words: 9, Lines: 4, Duration: 2ms]\n"
            "status                  [Status: 200, Size: 42, Words: 1, Lines: 2, Duration: 1ms]\n"
        )
        res_ffuf = ResultadoExecucaoTerminal(
            binario="ffuf",
            comando=("ffuf", "-w", "web_padrao.txt", "-u", "http://127.0.0.11:8000/FUZZ"),
            returncode=0,
            stdout=ffuf_stdout,
            stderr=ffuf_stderr,
            duracao_ms=110.0,
            causa=CausaErroTerminal.SUCESSO,
            classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
            timed_out=False,
            arvore_encerrada_limpa=True,
            flags_invalidas_detectadas=(),
        )
        obs = ProcessadorSoberanoMotherMind._formatar_observacao_nao_confiavel("ffuf", res_ffuf)
        self.assertIn("robots.txt", obs)
        self.assertIn("status", obs)
        self.assertIn(":: URL", obs)
        self.assertIn("Progress: [61/61]", obs)
        self.assertIn("Errors: 0", obs)
        self.assertNotIn("/'___\\", obs)
        self.assertNotIn("Progress: [10/61]", obs)
        self.assertNotIn("Progress: [35/61]", obs)

        with tempfile.TemporaryDirectory() as tmpdir:
            mother = MotherMind(db_path=os.path.join(tmpdir, "alias_ckpt.db"), silencioso=True)
            try:
                GerenciadorCheckpointsTriadeML(mother.db_gateway).criar_checkpoint(
                    mother.yuki.ml_taticas, mother.nythral.ml_ferramentas, motivo="teste_alias", nivel_lab=1
                )
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                resp_sg = proc._executar_comando_ml(["checkpoint"])
                self.assertIn("Checkpoints WAL disponíveis", resp_sg.resumo_texto)
                self.assertTrue(any("teste_alias" in ln for ln in resp_sg.linhas_detalhe))
            finally:
                mother.fechar()


if __name__ == "__main__":
    unittest.main()
