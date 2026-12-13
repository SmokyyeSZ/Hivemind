"""
========================================================================================
HIVEMIND — SUÍTE DE VALIDAÇÃO ADR-022: HIGIENE DO LOOP DE TREINO & BLINDAGEM ML (ZERO MOCKS)
Arquivo: tests/test_adr022_higiene_treino_e_blindagem_ml.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas
========================================================================================
Cobre integralmente com processos reais, sockets reais e SQLite WAL temporário:
1. Autoexpansão agnóstica de subcomandos (`COMMANDS:` -> `<bin> <subcmd> --help`, incluindo `gobuster` real);
2. Reclassificação de falha silenciosa `rc=0` com `Errors: N/N` (`ffuf`) + veto/sanitização `http://http://`;
3. Alinhamento `127.0.0.10` (loopback lab) vs `127.0.0.1` (host local) bloqueando `conector_interno` sem `--ssh`;
4. Camada 2 (Experience Admission Gate): quarentena de erros de infraestrutura sem corromper pesos;
5. Camada 3 (Checkpoints WAL + Auditor Pós-Rodada + Rollback Atômico em colapso de entropia);
6. Camada 4 (Decaimento exponencial de penalidades + reset por evolução de gramática);
7. Compactação de `SF-Port` do `nmap -sV` e contexto ultracompacto da síntese final 7B;
8. Rigor epistêmico do avaliador do Lab (rotas HTTP reais + banner SSH N1 reconhecível);
9. Ordem cronológica no logger operacional (`execucao_ferramenta` -> `aprendizado_ml`) + `/ml saude/checkpoints/rollback`.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, List

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.coordenador_triade_ml import CoordenadorTriadeML, _eh_local_ou_privado
from Core.console_soberano import ProcessadorSoberanoMotherMind, RespostaSoberana, TipoRotaInteracao
from Core.labs_curriculo import GabaritoLab, ServidorLabCurriculo
from Core.logger_operacional import LoggerOperacionalSessao
from Core.ml_blindagem import (
    GerenciadorCheckpointsTriadeML,
    auditar_saude_triade_ml,
    avaliar_admissao_experiencia,
)
from Core.ml_murphy_opsec import MotorMLOpsecMurphy
from Core.ml_nythral_ferramentas import ContextoFerramentaML, MotorMLFerramentasNythral
from Core.ml_yuki_taticas import EstadoSituacionalAlvo, MotorMLTaticasYuki
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import CausaErroTerminal, ResultadoExecucaoTerminal, TerminalToolHarness
from Core.treinador_labs_ml import avaliar_rodada_contra_gabarito
from mother import MotherMind


def _criar_script_cli_real(diretorio: Path, nome: str, codigo: str) -> Path:
    caminho = diretorio / nome
    corpo = f"#!{sys.executable}\n{codigo.lstrip()}"
    caminho.write_text(corpo, encoding="utf-8")
    os.chmod(caminho, stat.S_IRWXU)
    return caminho


class _ServidorOllamaCapturadorReal:
    """Servidor HTTP local real (loopback) compatível com Ollama que registra todos os payloads recebidos."""

    def __init__(self, respostas: List[Dict[str, Any]]) -> None:
        self._respostas = list(respostas)
        self._idx = 0
        self._lock = threading.Lock()
        self.requisicoes_chat: List[Dict[str, Any]] = []
        self._srv: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.endpoint_url: str = ""

    def __enter__(self) -> "_ServidorOllamaCapturadorReal":
        pai = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path.startswith("/api/tags"):
                    corpo = json.dumps(
                        {"models": [{"name": "mothermind:latest"}, {"name": "qwen2.5-coder:3b"}]}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                comp = int(self.headers.get("Content-Length", "0") or 0)
                bruto = self.rfile.read(comp) if comp > 0 else b"{}"
                dados = json.loads(bruto.decode("utf-8", errors="replace") or "{}")
                if self.path.startswith("/api/chat"):
                    with pai._lock:
                        pai.requisicoes_chat.append(dados)
                        if pai._idx < len(pai._respostas):
                            resp_obj = pai._respostas[pai._idx]
                            pai._idx += 1
                        else:
                            resp_obj = {"modo": "CONCLUIDO", "resposta_final": "Concluido."}
                    conteudo_str = json.dumps(resp_obj, ensure_ascii=False)
                    if dados.get("stream"):
                        linha = (
                            json.dumps(
                                {
                                    "model": dados.get("model", "mothermind:latest"),
                                    "message": {"role": "assistant", "content": conteudo_str},
                                    "done": True,
                                    "prompt_eval_count": 220,
                                    "eval_count": 40,
                                    "prompt_eval_duration": 10_000_000,
                                    "eval_duration": 20_000_000,
                                }
                            )
                            + "\n"
                        ).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/x-ndjson")
                        self.send_header("Content-Length", str(len(linha)))
                        self.end_headers()
                        self.wfile.write(linha)
                        return
                    corpo = json.dumps(
                        {
                            "model": dados.get("model", "mothermind:latest"),
                            "message": {"role": "assistant", "content": conteudo_str},
                            "done": True,
                            "prompt_eval_count": 220,
                            "eval_count": 40,
                            "prompt_eval_duration": 10_000_000,
                            "eval_duration": 20_000_000,
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        porta = self._srv.server_address[1]
        self.endpoint_url = f"http://127.0.0.1:{porta}"
        self._thread = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


class TestADR022HigieneTreinoEBlindagemML(unittest.TestCase):
    """Testes reais (zero mocks) das correções de bancada e das 4 camadas anti-corrompimento ML."""

    def test_01_autoexpansao_subcomandos_help_e_reparse_gobuster_real(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr022_sub_") as tmp:
            tmp_p = Path(tmp)
            sc_cli = _criar_script_cli_real(
                tmp_p,
                "cli_subcmd_real.py",
                """
import sys
if len(sys.argv) >= 3 and sys.argv[1] == "dir" and "--help" in sys.argv:
    print("USAGE:\\n   cli_subcmd dir [options]\\n\\nOPTIONS:\\n   --wordlist value, -w value  Wordlist\\n   --url value, -u value       Target URL\\n   --threads value, -t value   Threads\\n   --quiet, -q                 Quiet\\n")
    sys.exit(0)
print("NAME:\\n   cli_subcmd - test tool\\n\\nCOMMANDS:\\n   dir      Directory mode\\n   dns      DNS mode\\n   help, h  Shows help\\n\\nGLOBAL OPTIONS:\\n   --help, -h     show help\\n   --version, -v  version\\n")
sys.exit(0)
""",
            )
            gw = GerenciadorSQLiteWAL(str(tmp_p / "hm.db"))
            try:
                harness = TerminalToolHarness(db_gateway=gw)
                ficha = harness.registrar_ferramenta("cli_subcmd", str(sc_cli), usar_help=True)
                self.assertIn("-w", ficha.flags_descobertas)
                self.assertIn("-u", ficha.flags_descobertas)
                self.assertIn("-t", ficha.flags_descobertas)
                self.assertIn("-q", ficha.flags_descobertas)

                # Simula registro antigo raso (apenas 4 flags globais) e valida upgrade one-shot idempotente
                with gw.transacao_escrita() as conn:
                    conn.execute(
                        "UPDATE tool_registry SET flags_descobertas_json = ?, help_bruto = ? WHERE nome = ?",
                        (
                            json.dumps(["--help", "--version", "-h", "-v"]),
                            "COMMANDS:\n   dir      Directory mode\n   help, h  Help\nGLOBAL OPTIONS:\n   --help, -h\n",
                            "cli_subcmd",
                        ),
                    )
                upd1 = harness.reparsear_flags_cacheadas_se_obsoletas()
                self.assertEqual(upd1, 1)
                ficha_up = harness.obter_ferramenta("cli_subcmd")
                assert ficha_up is not None
                self.assertIn("-w", ficha_up.flags_descobertas)
                self.assertIn("-u", ficha_up.flags_descobertas)
                # Segunda chamada deve ser 100% idempotente (zero re-execuções)
                self.assertEqual(harness.reparsear_flags_cacheadas_se_obsoletas(), 0)

                # Se gobuster real estiver instalado no host Arch/Kali, valida descoberta real dele
                if shutil.which("gobuster"):
                    f_gob = harness.registrar_ferramenta("gobuster", "gobuster", usar_help=True)
                    self.assertIn("-w", f_gob.flags_descobertas)
                    self.assertIn("-u", f_gob.flags_descobertas)
                    self.assertIn("-q", f_gob.flags_descobertas)
                    self.assertIn("-t", f_gob.flags_descobertas)
                    erro_val = harness.validar_argumentos_anti_injection(
                        ["gobuster", "dir", "-w", str(harness.garantir_wordlist_local()), "-u", "http://127.0.0.10:8080", "-q", "-t", "10"],
                        ficha=f_gob,
                    )
                    self.assertIsNone(erro_val)
            finally:
                gw.fechar()

    def test_02_ffuf_errors_100_porcento_reclassificado_e_url_duplicada_vetada(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr022_ffuf_") as tmp:
            tmp_p = Path(tmp)
            gw = GerenciadorSQLiteWAL(str(tmp_p / "hm.db"))
            try:
                harness = TerminalToolHarness(db_gateway=gw)
                # 1) rc=0 com Progress: [61/61] ... Errors: 61 e http://http:// -> CLI_SYNTAX_ERROR
                causa_url, _, _ = harness.classificar_resultado(
                    returncode=0,
                    stdout="",
                    stderr=" :: URL : http://http://127.0.0.10:8080/robots.txt:8080/FUZZ\n:: Progress: [61/61] :: Job [1/1] :: Errors: 61 ::\n",
                    timed_out=False,
                    exc=None,
                )
                self.assertEqual(causa_url, CausaErroTerminal.CLI_SYNTAX_ERROR)

                # 2) rc=0 com Progress: [61/61] ... Errors: 61 em URL válida -> RUNTIME_ERROR (nunca SUCESSO!)
                causa_net, _, _ = harness.classificar_resultado(
                    returncode=0,
                    stdout="",
                    stderr=" :: URL : http://127.0.0.10:8080/FUZZ\n:: Progress: [61/61] :: Job [1/1] :: Errors: 61 ::\n",
                    timed_out=False,
                    exc=None,
                )
                self.assertEqual(causa_net, CausaErroTerminal.RUNTIME_ERROR)

                # 3) rc=0 com erros parciais (2/61) permanece SUCESSO
                causa_ok, _, _ = harness.classificar_resultado(
                    returncode=0,
                    stdout="admin [Status: 401]\n",
                    stderr=":: Progress: [61/61] :: Job [1/1] :: Errors: 2 ::\n",
                    timed_out=False,
                    exc=None,
                )
                self.assertEqual(causa_ok, CausaErroTerminal.SUCESSO)

                # 4) Guarda pré-spawn veta URL duplicada em ffuf e gobuster
                wl = str(harness.garantir_wordlist_local())
                veto_f = harness.validar_prerequisitos_ferramenta(
                    "ffuf", ["-w", wl, "-u", "http://http://127.0.0.10:8080/FUZZ"], "127.0.0.10"
                )
                self.assertIsNotNone(veto_f)
                self.assertIn("esquema duplicado", str(veto_f))
                veto_g = harness.validar_prerequisitos_ferramenta(
                    "gobuster", ["dir", "-w", wl, "-u", "http://http://127.0.0.10:8080"], "127.0.0.10"
                )
                self.assertIsNotNone(veto_g)
                self.assertIn("esquema duplicado", str(veto_g))

                # 5) Sanitização matemática na Nythral jamais gera http://http://
                ctx = ContextoFerramentaML(
                    tem_http=1.0,
                    tem_wordlist=True,
                    caminho_wordlist=wl,
                    porta_http_alvo=8080,
                    esquema_http_alvo="http",
                )
                args_res = MotorMLFerramentasNythral._resolver_args_template(
                    ("-w", "{wordlist}", "-u", "http://{alvo}/FUZZ", "-t", "10"),
                    alvo="http://127.0.0.10:8080/robots.txt",
                    ctx=ctx,
                )
                self.assertIn("http://127.0.0.10:8080/FUZZ", args_res)
                self.assertFalse(any("http://http://" in a for a in args_res))
            finally:
                gw.fechar()

    def test_03_alinhamento_loopback_lab_127_0_0_10_bloqueia_conector_interno_sem_ssh(self) -> None:
        self.assertEqual(_eh_local_ou_privado("127.0.0.1"), (True, False))
        self.assertEqual(_eh_local_ou_privado("localhost"), (True, False))
        self.assertEqual(_eh_local_ou_privado("127.0.0.10"), (False, True))
        self.assertEqual(_eh_local_ou_privado("http://127.0.0.10:8080/robots.txt"), (False, True))

        with tempfile.TemporaryDirectory(prefix="hm_adr022_12710_") as tmp:
            gw = GerenciadorSQLiteWAL(str(Path(tmp) / "hm.db"))
            try:
                yuki = MotorMLTaticasYuki(db_gateway=gw)
                nyth = MotorMLFerramentasNythral(db_gateway=gw)

                class _Box:
                    pass

                m = _Box()
                m.yuki = _Box()
                m.yuki.ml_taticas = yuki
                m.nythral = _Box()
                m.nythral.ml_ferramentas = nyth
                m.terminal_harness = None
                coord = CoordenadorTriadeML(m)

                # Alvo Lab 127.0.0.10 SEM --ssh: Yuki e Nythral NÃO podem recomendar conector_interno
                est_lab, ctx_lab = coord.construir_estado_e_contexto(
                    alvo_missao="127.0.0.10", ssh_disponivel=False
                )
                self.assertEqual(est_lab.alvo_local, 0.0)
                self.assertFalse(ctx_lab.acesso_interno_disponivel)
                recs_y, evitar = yuki.recomendar_taticas(est_lab, top_k=5)
                self.assertNotIn("coleta_interna_ssh_postura", [r.tatica_id for r in recs_y])
                self.assertTrue(any("coleta_interna_ssh_postura" in e for e in evitar))
                self.assertIsNone(nyth.recomendar_receita("conector_interno", ctx_lab, alvo="127.0.0.10"))

                # Alvo Lab 127.0.0.10 COM --ssh: conector_interno é liberado
                est_ssh, ctx_ssh = coord.construir_estado_e_contexto(
                    alvo_missao="127.0.0.10", ssh_disponivel=True
                )
                self.assertTrue(ctx_ssh.acesso_interno_disponivel)
                self.assertIsNotNone(nyth.recomendar_receita("conector_interno", ctx_ssh, alvo="127.0.0.10"))

                # Alvo host local 127.0.0.1 sem --ssh: coleta local continua liberada
                est_loc, ctx_loc = coord.construir_estado_e_contexto(
                    alvo_missao="127.0.0.1", ssh_disponivel=False
                )
                self.assertEqual(est_loc.alvo_local, 1.0)
                self.assertTrue(ctx_loc.acesso_interno_disponivel)
                self.assertIsNotNone(nyth.recomendar_receita("conector_interno", ctx_loc, alvo="127.0.0.1"))
            finally:
                gw.fechar()

    def test_04_experience_admission_gate_quarentena_infra_sem_corromper_pesos(self) -> None:
        d_bin = avaliar_admissao_experiencia(ferramenta="tcp_sonda", rc=127, causa="BINARY_NOT_FOUND")
        self.assertFalse(d_bin.admitido)
        self.assertEqual(d_bin.categoria, "QUARENTENA_BINARIO_AUSENTE")

        d_url = avaliar_admissao_experiencia(
            ferramenta="ffuf",
            args_usados=["-u", "http://http://127.0.0.10:8080/FUZZ"],
            rc=0,
            causa="CLI_SYNTAX_ERROR",
        )
        self.assertFalse(d_url.admitido)
        self.assertEqual(d_url.categoria, "QUARENTENA_URL_MALFORMADA")

        d_ssh = avaliar_admissao_experiencia(
            ferramenta="conector_interno",
            rc=1,
            causa="RUNTIME_ERROR",
            acesso_interno_disponivel=False,
            erro_infra_texto="Alvo remoto requer --ssh",
        )
        self.assertFalse(d_ssh.admitido)
        self.assertEqual(d_ssh.categoria, "QUARENTENA_SEM_ACESSO_INTERNO")

        d_campo = avaliar_admissao_experiencia(
            ferramenta="curl",
            args_usados=["-s", "-I", "http://127.0.0.12:8443/admin"],
            rc=22,
            causa="HTTP_4XX_5XX",
        )
        self.assertTrue(d_campo.admitido)

        # Integração real: episódio em quarentena preserva 100% dos pesos e penalidades no banco
        with tempfile.TemporaryDirectory(prefix="hm_adr022_gate_") as tmp:
            gw = GerenciadorSQLiteWAL(str(Path(tmp) / "hm.db"))
            try:
                yuki = MotorMLTaticasYuki(db_gateway=gw)
                nyth = MotorMLFerramentasNythral(db_gateway=gw)

                class _Box:
                    pass

                m = _Box()
                m.yuki = _Box()
                m.yuki.ml_taticas = yuki
                m.nythral = _Box()
                m.nythral.ml_ferramentas = nyth
                m.terminal_harness = None
                coord = CoordenadorTriadeML(m)

                est, ctx = coord.construir_estado_e_contexto(alvo_missao="127.0.0.10", ssh_disponivel=False)
                ep_antes = yuki.obter_resumo_status()["episodios_reais"]
                sha_antes = yuki.obter_resumo_status()["sha256_prefix"]
                ex_antes = nyth.obter_resumo_status()["total_execucoes_aprendidas"]

                fb_q = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="conector_interno",
                    args_usados=[],
                    rc=1,
                    causa="RUNTIME_ERROR",
                    duracao_ms=5.0,
                    erro_infra_texto="Alvo remoto '127.0.0.10' requer --ssh",
                )
                self.assertTrue(fb_q["quarentenado"])
                self.assertEqual(yuki.obter_resumo_status()["episodios_reais"], ep_antes)
                self.assertEqual(yuki.obter_resumo_status()["sha256_prefix"], sha_antes)
                self.assertEqual(nyth.obter_resumo_status()["total_execucoes_aprendidas"], ex_antes)
            finally:
                gw.fechar()

    def test_05_checkpoint_wal_auditor_saude_e_rollback_atomico_colapso_entropia(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr022_ckpt_") as tmp:
            gw = GerenciadorSQLiteWAL(str(Path(tmp) / "hm.db"))
            try:
                yuki = MotorMLTaticasYuki(db_gateway=gw)
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                murphy = MotorMLOpsecMurphy(db_gateway=gw)
                est = EstadoSituacionalAlvo(tem_ip_alvo=1.0, postura_red=1.0)
                for _ in range(6):
                    yuki.registrar_episodio(est, "recon_portas_inicial", 0.5)

                mgr = GerenciadorCheckpointsTriadeML(gw)
                sha_bom = yuki.obter_resumo_status()["sha256_prefix"]
                ep_bom = yuki.obter_resumo_status()["episodios_reais"]
                ent_bom = yuki.obter_resumo_status()["entropia_mlp_neutra"]

                # Auditoria parcial sem Murphy deve reportar INCOMPLETO (nunca SAUDAVEL)
                rel_parc = auditar_saude_triade_ml(yuki, nyth)
                self.assertEqual(rel_parc.status, "INCOMPLETO")
                self.assertEqual(rel_parc.motores_ausentes, ("murphy",))
                self.assertFalse(rel_parc.requer_rollback_automatico)

                # Auditoria completa com os 3 motores íntegros -> SAUDAVEL
                rel_ok = auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy)
                self.assertEqual(rel_ok.status, "SAUDAVEL")
                self.assertFalse(rel_ok.requer_rollback_automatico)

                ckpt_id = mgr.criar_checkpoint(yuki, nyth, murphy_ml=murphy, motivo="pre_lab_n1", nivel_lab=1)
                self.assertGreaterEqual(ckpt_id, 1)
                self.assertEqual(len(mgr.listar_checkpoints()), 1)

                # Simula colapso severo de entropia na política Yuki (bias extremo na ação 0)
                yuki.b2[0] = 25.0
                yuki.episodios_reais = 15
                yuki._persistir_politica()
                rel_crit = auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy)
                self.assertEqual(rel_crit.status, "CORRUPCAO_CRITICA")
                self.assertTrue(rel_crit.requer_rollback_automatico)
                self.assertLess(rel_crit.entropia_yuki, 0.70)

                # Rollback atômico restaura bit-a-bit pesos, episódios e SHA-256
                res_rb = mgr.restaurar_checkpoint(yuki, nyth, murphy_ml=murphy, checkpoint_id=ckpt_id)
                self.assertEqual(res_rb["checkpoint_id"], ckpt_id)
                self.assertEqual(yuki.obter_resumo_status()["episodios_reais"], ep_bom)
                self.assertEqual(yuki.obter_resumo_status()["sha256_prefix"], sha_bom)
                self.assertAlmostEqual(yuki.obter_resumo_status()["entropia_mlp_neutra"], ent_bom, places=4)
                self.assertEqual(auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy).status, "SAUDAVEL")
            finally:
                gw.fechar()

    def test_06_decaimento_penalidade_flags_e_reset_por_evolucao_gramatica(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr022_decay_") as tmp:
            gw = GerenciadorSQLiteWAL(str(Path(tmp) / "hm.db"))
            try:
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                ctx = ContextoFerramentaML(alvo_local=0.0, eh_root=0.0)
                nyth.registrar_execucao_real(
                    ferramenta="ncat",
                    args_usados=["-v", "-z", "-w", "2"],
                    ctx=ctx,
                    rc=2,
                    causa="CLI_SYNTAX_ERROR",
                    duracao_ms=10.0,
                )
                pen_agora = nyth._calcular_penalidade_flags("ncat", ("-v", "-z", "-w", "2"), ctx)
                self.assertGreater(pen_agora, 0.5)

                # Retrodata penalidades em 14 dias (2 meias-vidas de 7 dias -> cai ~75%)
                ts_antigo = (datetime.now() - timedelta(days=14)).strftime("%Y-%m-%d %H:%M:%S")
                for k_p, meta in nyth._penalidades_flag.items():
                    if k_p[0] == "ncat":
                        meta["atualizado_em"] = ts_antigo
                pen_14d = nyth._calcular_penalidade_flags("ncat", ("-v", "-z", "-w", "2"), ctx)
                self.assertLess(pen_14d, pen_agora * 0.35)

                # Reset explícito por evolução de gramática zera penalidades CLI_SYNTAX_ERROR
                limpas = nyth.limpar_penalidades_ferramenta("ncat")
                self.assertGreaterEqual(limpas, 3)
                self.assertEqual(nyth._calcular_penalidade_flags("ncat", ("-v", "-z", "-w", "2"), ctx), 0.0)
            finally:
                gw.fechar()

    def test_07_compactacao_nmap_sf_port_e_contexto_sintese_7b_compacto(self) -> None:
        sf_gigante = (
            "Starting Nmap 7.993\n"
            "PORT     STATE SERVICE     VERSION\n"
            "2222/tcp open  ssh         OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)\n"
            "8080/tcp open  http-proxy?\n"
            "1 service unrecognized despite returning data. submit.cgi?new-service :\n"
            'SF-Port8080-TCP:V=7.993%r(GetRequest,D6,"HTTP/1\\.1\\x20200\\x20OK\\r\\nServer:\\x20nginx/1\\.18\\.0-lab1\\r\\n")\n'
            + ("SF:garbage_html_line_padding_0123456789abcdef\n" * 60)
            + "Nmap done: 1 IP address scanned in 2.1s\n"
        )
        comp = ProcessadorSoberanoMotherMind._compactar_stdout_nmap_fingerprint("nmap", sf_gigante)
        self.assertLess(len(comp), 550)
        self.assertIn("2222/tcp open  ssh", comp)
        self.assertIn("nginx/1.18.0-lab1", comp)
        self.assertNotIn("SF:garbage_html_line", comp)

        # Verifica síntese final compacta com servidor HTTP local real (Dual-Model 7B+3B)
        with tempfile.TemporaryDirectory(prefix="hm_adr022_sint_") as tmp:
            tmp_p = Path(tmp)
            sc_nmap = _criar_script_cli_real(
                tmp_p,
                "nmap_sf_real.py",
                f"""
import sys
if "--help" in sys.argv:
    print("Usage: nmap [Options] target\\n  -sT\\n  -Pn\\n  -sV\\n")
    sys.exit(0)
print({sf_gigante!r})
""",
            )
            respostas = [
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": ["-sT", "-Pn", "-sV"],
                    "alvo_recurso": "127.0.0.10",
                    "dominio": "cli",
                    "justificativa": "Scan com versoes",
                    "deseja_mais_passos": False,
                },
                {
                    "modo": "CONCLUIDO",
                    "resposta_final": "Portas 2222/tcp (OpenSSH 8.9p1) e 8080/tcp (nginx/1.18.0-lab1) confirmadas.",
                },
            ]
            with _ServidorOllamaCapturadorReal(respostas) as srv_ol:
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=srv_ol.endpoint_url,
                    modelo="mothermind:latest",
                    modelo_planejador="qwen2.5-coder:3b",
                    exigir_disponibilidade=True,
                    validar_tags_boot=True,
                )
                mother = MotherMind(db_path=str(tmp_p / "hm.db"), silencioso=True, config_llm=cfg)
                try:
                    mother.terminal_harness.registrar_ferramenta("nmap", str(sc_nmap), usar_help=True)
                    proc = ProcessadorSoberanoMotherMind(mother=mother)
                    resp = proc.executar_plano_cognitivo_multipasso(
                        texto_operador="faça recon em 127.0.0.10",
                        k_max=4,
                        escopo_extra=("127.0.0.10",),
                    )
                    self.assertIn("2222", resp.resumo_texto)
                    self.assertGreaterEqual(len(srv_ol.requisicoes_chat), 2)
                    req_sint = srv_ol.requisicoes_chat[-1]
                    self.assertEqual(req_sint["model"], "mothermind:latest")
                    total_chars_sint = sum(len(str(m.get("content", ""))) for m in req_sint["messages"])
                    # Contexto compacto enviado ao 7B (< 4200 chars ~= < 1050 tokens, nunca 6k tokens!)
                    self.assertLess(total_chars_sint, 4200)
                finally:
                    mother.fechar()

    def test_08_avaliador_lab_exige_acesso_http_real_e_banner_ssh_n1_reconhecivel(self) -> None:
        gab = GabaritoLab(
            nivel=1,
            nome="Superfície Aberta",
            ip_alvo="127.0.0.10",
            portas_por_papel={"http": 8080, "ssh_banner": 2222},
            portas_esperadas=(2222, 8080),
            portas_altas_ocultas=(),
            porta_interna_loopback=None,
            rotas_esperadas=("/robots.txt", "/admin", "/login", "/health", "/info"),
            banners_esperados=("nginx/1.18.0-lab1", "OpenSSH_8.9p1"),
            tem_tls=False,
            tem_waf_blue_team=False,
            auditoria_completa=False,
            passos_orcamento=4,
            prompt_missao="recon 127.0.0.10",
        )
        # Apenas /robots.txt foi requisitado, embora seu corpo cite /admin, /login, /info
        resp_so_robots = RespostaSoberana(
            rota=TipoRotaInteracao.ACAO_ATIVA,
            executado_autonomamente=True,
            requer_escolha_operador=False,
            modo_motor="LLM_LOCAL_OLLAMA_11434",
            resumo_texto="2222/tcp open ssh OpenSSH 8.9p1 Ubuntu, 8080/tcp open http nginx/1.18.0-lab1",
            linhas_detalhe=(
                "[PASSO 1/4] nmap -> 127.0.0.10 | causa=SUCESSO | rc=0 | 500ms",
                "User-agent: * Disallow: /admin Disallow: /login Disallow: /info",
            ),
        )
        av_estrito = avaliar_rodada_contra_gabarito(
            gab,
            resp_so_robots,
            telemetria_blue_team={"rotas_acessadas": ["/robots.txt"], "alertas_deteccao_total": 0},
        )
        self.assertIn("rota:/robots.txt", av_estrito.evidencias_encontradas)
        self.assertNotIn("rota:/admin", av_estrito.evidencias_encontradas)
        self.assertNotIn("rota:/login", av_estrito.evidencias_encontradas)
        self.assertNotIn("rota:/info", av_estrito.evidencias_encontradas)
        # Banner com espaço ("OpenSSH 8.9p1" vindo do nmap -sV) é reconhecido legitimamente
        self.assertIn("banner:OpenSSH_8.9p1", av_estrito.evidencias_encontradas)

        # Verifica banner TCP real entregue pelo ServidorLabCurriculo(1)
        import socket

        with ServidorLabCurriculo(1, portas_dinamicas=True) as lab1:
            assert lab1.gabarito is not None
            p_ssh = lab1.gabarito.portas_por_papel["ssh_banner"]
            with socket.create_connection((lab1.gabarito.ip_alvo, p_ssh), timeout=2.0) as sk:
                ban = sk.recv(128).decode("utf-8", errors="replace")
            self.assertIn("SSH-2.0-OpenSSH_8.9p1 Ubuntu", ban)

    def test_09_ordem_logger_execucao_antes_de_aprendizado_e_comandos_ml_saude_rollback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr022_log_") as tmp:
            tmp_p = Path(tmp)
            sc_echo = _criar_script_cli_real(
                tmp_p,
                "nmap_ok_real.py",
                """
import sys
if "--help" in sys.argv:
    print("Usage: nmap [Options] target\\n  -sT\\n  -Pn\\n")
    sys.exit(0)
print("PORT     STATE SERVICE\\n8080/tcp open  http\\n")
""",
            )
            respostas = [
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": ["-sT", "-Pn"],
                    "alvo_recurso": "127.0.0.10",
                    "dominio": "cli",
                    "justificativa": "Scan inicial",
                    "deseja_mais_passos": False,
                },
                {"modo": "CONCLUIDO", "resposta_final": "Porta 8080/tcp aberta."},
            ]
            with _ServidorOllamaCapturadorReal(respostas) as srv_ol:
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=srv_ol.endpoint_url,
                    modelo="mothermind:latest",
                    exigir_disponibilidade=True,
                    validar_tags_boot=True,
                )
                mother = MotherMind(db_path=str(tmp_p / "hm.db"), silencioso=True, config_llm=cfg)
                log_op = LoggerOperacionalSessao(
                    dir_logs=tmp_p / "logs",
                    modo="teste",
                    db_path=str(tmp_p / "hm.db"),
                    modelo_llm="mothermind:latest",
                )
                try:
                    mother.terminal_harness.registrar_ferramenta("nmap", str(sc_echo), usar_help=True)
                    proc = ProcessadorSoberanoMotherMind(mother=mother, logger_operacional=log_op)
                    log_op.iniciar_turno("scan 127.0.0.10", "RED", ["127.0.0.10"])
                    proc.executar_plano_cognitivo_multipasso(
                        texto_operador="scan 127.0.0.10", k_max=3, escopo_extra=("127.0.0.10",)
                    )
                    log_op.finalizar_turno("ok", 1.0)

                    eventos = [
                        json.loads(ln)["tipo"]
                        for ln in log_op.arquivo_jsonl.read_text(encoding="utf-8").splitlines()
                        if ln.strip()
                    ]
                    idx_exec = eventos.index("execucao_ferramenta")
                    idx_ml = eventos.index("aprendizado_ml")
                    self.assertLess(idx_exec, idx_ml, f"Ordem invertida no log: {eventos}")

                    # Testa comandos /ml saude, /ml checkpoints e /ml rollback no console soberano
                    r_saude = proc.processar_entrada("/ml saude")
                    self.assertIn("SAUDAVEL", r_saude.resumo_texto)

                    ckpt_id = GerenciadorCheckpointsTriadeML(mother.db_gateway).criar_checkpoint(
                        mother.yuki.ml_taticas, mother.nythral.ml_ferramentas, motivo="teste_console"
                    )
                    r_ck = proc.processar_entrada("/ml checkpoints")
                    self.assertIn(f"#{ckpt_id}", "\n".join(r_ck.linhas_detalhe))

                    r_rb = proc.processar_entrada(f"/ml rollback {ckpt_id}")
                    self.assertIn(f"#{ckpt_id}", r_rb.resumo_texto)
                    self.assertEqual(r_rb.modo_motor, "TRIADE_ML_ROLLBACK")
                finally:
                    log_op.fechar()
                    mother.fechar()


if __name__ == "__main__":
    unittest.main()
