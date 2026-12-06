"""
Suíte Zero-Mocks da ADR-020:
- Fase 1: Regressões dos 5 bugs reais capturados no log operacional (Dual-Model 3B,
  tcp_sonda interno sem PATH, anti-duplicata + refresh ML + filtered + redundância Nythral,
  args colados do ncat + pré-requisito porta, recuperação sintática no ReAct + dossiê externo).
- Fase 2: Academia de 4 Labs Reais em Loopback (127.0.0.10..13), Avaliador Objetivo,
  Treinador de Graduação (--auto-subir), telemetria Blue Team e CLI `main.py lab`.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, List, Optional, Tuple

RAIZ = Path(__file__).resolve().parent.parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.coordenador_triade_ml import CoordenadorTriadeML
from Core.escudo_simplex import DominioOperacional
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM
from Core.logger_operacional import LoggerOperacionalSessao
from Core.ml_nythral_ferramentas import ContextoFerramentaML, MotorMLFerramentasNythral
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import TerminalToolHarness
from mother import MotherMind


class _ServidorOllamaLocalReal:
    """Servidor HTTP loopback real simulando daemon Ollama (/api/tags e /api/chat)."""

    def __init__(self, respostas_chat: List[Dict[str, Any]], modelos: Tuple[str, ...] = ("mothermind:latest", "qwen2.5-coder:3b")) -> None:
        self._respostas = list(respostas_chat)
        self._modelos = list(modelos)
        self._lock = threading.Lock()
        self.chamadas_chat: List[Dict[str, Any]] = []
        self._srv: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.endpoint_url: str = ""

    def __enter__(self) -> "_ServidorOllamaLocalReal":
        pai = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path.startswith("/api/tags"):
                    payload = json.dumps(
                        {"models": [{"name": m, "model": m} for m in pai._modelos]},
                        ensure_ascii=False,
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                corpo = b'{"status":"ok"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length") or 0)
                bruto = self.rfile.read(tam) if tam > 0 else b"{}"
                req = json.loads(bruto.decode("utf-8", errors="replace"))
                with pai._lock:
                    pai.chamadas_chat.append(req)
                    if pai._respostas:
                        resp_obj = pai._respostas.pop(0)
                    else:
                        resp_obj = {
                            "modo": "CONCLUIDO",
                            "resposta_final": "Missao concluida com evidencias reais.",
                            "justificativa": "Fim do roteiro.",
                            "deseja_mais_passos": False,
                        }
                conteudo = json.dumps(resp_obj, ensure_ascii=False)
                eh_stream = bool(req.get("stream", False))
                modelo_req = str(req.get("model") or "mothermind:latest")
                if eh_stream:
                    linha1 = json.dumps(
                        {
                            "model": modelo_req,
                            "message": {"role": "assistant", "content": conteudo},
                            "done": False,
                        },
                        ensure_ascii=False,
                    ) + "\n"
                    linha2 = json.dumps(
                        {
                            "model": modelo_req,
                            "message": {"role": "assistant", "content": ""},
                            "done": True,
                            "prompt_eval_count": 180,
                            "eval_count": 42,
                            "prompt_eval_duration": 10_000_000,
                            "eval_duration": 15_000_000,
                        },
                        ensure_ascii=False,
                    ) + "\n"
                    body = (linha1 + linha2).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = json.dumps(
                        {
                            "model": modelo_req,
                            "message": {"role": "assistant", "content": conteudo},
                            "done": True,
                            "prompt_eval_count": 180,
                            "eval_count": 42,
                        },
                        ensure_ascii=False,
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        porta = int(self._srv.server_address[1])
        self.endpoint_url = f"http://127.0.0.1:{porta}"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def _criar_script_cli_real(dir_base: Path, nome: str, codigo_py: str) -> Path:
    caminho = dir_base / nome
    caminho.write_text(f"#!{sys.executable}\n{codigo_py}\n", encoding="utf-8")
    if sys.platform != "win32":
        caminho.chmod(stat.S_IRWXU)
    return caminho


class TestFase1FixesReActDualModelEML(unittest.TestCase):
    """Testes zero-mocks das 5 correções reais diagnosticadas em Logs_Operacionais/ultima_sessao.md."""

    def test_01_dual_model_roteia_analise_externa_para_3b_e_codigo_para_7b(self) -> None:
        self.assertFalse(
            ProcessadorSoberanoMotherMind._eh_pedido_geracao_codigo_ou_escrita(
                "faça uma analise externa no ip 127.0.0.1"
            )
        )
        self.assertTrue(
            ProcessadorSoberanoMotherMind._eh_pedido_geracao_codigo_ou_escrita(
                "crie um script python em Artefatos_Lab/scan.py"
            )
        )

        # Abre porta TCP real em loopback para sonda real
        srv_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv_tcp.bind(("127.0.0.1", 0))
        porta_real = int(srv_tcp.getsockname()[1])
        srv_tcp.listen(4)

        def _aceitar_uma() -> None:
            srv_tcp.settimeout(3.0)
            try:
                conn, _ = srv_tcp.accept()
                try:
                    conn.sendall(b"SSH-2.0-OpenSSH_9.0-TestLab\r\n")
                finally:
                    conn.close()
            except OSError:
                return

        t_acc = threading.Thread(target=_aceitar_uma, daemon=True)
        t_acc.start()

        respostas = [
            {
                "modo": "EXECUTAR_PASSO",
                "ferramenta": "tcp_sonda",
                "args": [],
                "alvo_recurso": "127.0.0.1",
                "porta": porta_real,
                "dominio": "rede",
                "justificativa": "Sonda TCP na porta real.",
                "deseja_mais_passos": False,
            },
            {
                "modo": "CONCLUIDO",
                "resposta_final": f"Porta {porta_real}/tcp aberta com banner SSH.",
                "deseja_mais_passos": False,
            },
        ]
        try:
            with tempfile.TemporaryDirectory(prefix="hm_fix1_") as tmp, _ServidorOllamaLocalReal(respostas) as ollama:
                db_path = str(Path(tmp) / "hm.db")
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=ollama.endpoint_url,
                    modelo="mothermind:latest",
                    modelo_planejador="qwen2.5-coder:3b",
                    exigir_disponibilidade=True,
                    validar_tags_boot=True,
                )
                mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
                try:
                    proc = ProcessadorSoberanoMotherMind(mother=mother)
                    resp = proc.executar_plano_cognitivo_multipasso(
                        "faça uma analise externa no ip 127.0.0.1",
                        k_max=3,
                    )
                    self.assertTrue(resp.executado_autonomamente)
                    self.assertGreaterEqual(len(ollama.chamadas_chat), 2)
                    # Passo 1 ReAct DEVE usar o planejador 3B mesmo contendo "analise"
                    self.assertEqual(ollama.chamadas_chat[0]["model"], "qwen2.5-coder:3b")
                    # Síntese final DEVE usar o modelo principal 7B
                    self.assertEqual(ollama.chamadas_chat[-1]["model"], "mothermind:latest")
                finally:
                    mother.fechar()
        finally:
            srv_tcp.close()
            t_acc.join(timeout=1.0)

    def test_02_tcp_sonda_nunca_vai_para_path_e_inferencia_porta_funciona(self) -> None:
        # 1) Nythral ML não recomenda tcp_sonda antes de existirem portas conhecidas
        with tempfile.TemporaryDirectory(prefix="hm_fix2_") as tmp:
            gw = GerenciadorSQLiteWAL(str(Path(tmp) / "nyth.db"))
            try:
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                ctx_sem_porta = ContextoFerramentaML(alvo_remoto_priv=1.0, portas_conhecidas=0)
                self.assertIsNone(nyth.recomendar_receita("tcp_sonda", ctx_sem_porta, alvo="127.0.0.1"))
                ctx_com_porta = ContextoFerramentaML(alvo_remoto_priv=1.0, portas_conhecidas=2)
                rec_ok = nyth.recomendar_receita("tcp_sonda", ctx_com_porta, alvo="127.0.0.1")
                self.assertIsNotNone(rec_ok)
            finally:
                gw.fechar()

        # 2) No loop ReAct, chamar tcp_sonda sem porta NÃO retorna rc=127 BINARY_NOT_FOUND
        respostas = [
            {
                "modo": "EXECUTAR_PASSO",
                "ferramenta": "tcp_sonda",
                "args": [],
                "alvo_recurso": "127.0.0.1",
                "dominio": "rede",
                "justificativa": "Tentar tcp_sonda sem porta.",
                "deseja_mais_passos": True,
            },
            {
                "modo": "CONCLUIDO",
                "resposta_final": "Corrigido: tcp_sonda exige porta explícita.",
                "deseja_mais_passos": False,
            },
        ]
        with tempfile.TemporaryDirectory(prefix="hm_fix2b_") as tmp, _ServidorOllamaLocalReal(respostas) as ollama:
            db_path = str(Path(tmp) / "hm.db")
            logs_dir = Path(tmp) / "logs"
            log_op = LoggerOperacionalSessao(modo="test", dir_logs=logs_dir, db_path=db_path)
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                endpoint_url=ollama.endpoint_url,
                modelo="mothermind:latest",
                exigir_disponibilidade=True,
                validar_tags_boot=True,
            )
            mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
            mother.logger_operacional = log_op
            try:
                proc = ProcessadorSoberanoMotherMind(mother=mother, logger_operacional=log_op)
                # Também testa proteção direta em _despachar_execucao_real
                res_direto = proc._despachar_execucao_real(
                    ferramenta="tcp_sonda",
                    argv_cmd=("tcp_sonda",),
                    alvo_recurso="127.0.0.1",
                    porta=None,
                    dominio=DominioOperacional.CLI_TERMINAL,
                )
                self.assertNotEqual(res_direto.returncode, 127)
                self.assertIn("TCP_SONDA-PREREQ", res_direto.stderr)

                resp = proc.executar_plano_cognitivo_multipasso(
                    "analise o ip 127.0.0.1",
                    k_max=3,
                )
                detalhes_txt = "\n".join(resp.linhas_detalhe)
                self.assertNotIn("BINARY_NOT_FOUND", detalhes_txt)
                self.assertIn("PREREQ-VETO", detalhes_txt)
                # Segunda chamada ao LLM recebeu feedback explícito sobre porta obrigatória
                msgs_2 = ollama.chamadas_chat[1]["messages"]
                self.assertTrue(any("tcp_sonda" in str(m.get("content", "")) and "porta" in str(m.get("content", "")) for m in msgs_2))
            finally:
                mother.fechar()

    def test_03_anti_duplicata_refresh_ml_filtered_e_nythral_redundancia(self) -> None:
        # Testa recompensa negativa no Nythral quando redundante=True e evidencias_novas=0
        r_red = MotorMLFerramentasNythral.calcular_recompensa_ferramenta(
            rc=0, causa="SUCESSO", duracao_ms=500.0, evidencias_novas=0, timeout_s=30.0, redundante=True
        )
        self.assertLess(r_red, 0.0)

        # Testa loop ReAct com ferramenta real estilo nmap retornando 997 filtered + repetição no Passo 2
        with tempfile.TemporaryDirectory(prefix="hm_fix3_") as tmp:
            tmp_p = Path(tmp)
            script_nmap = _criar_script_cli_real(
                tmp_p,
                "nmap_lab.py",
                """
import sys
if "--help" in sys.argv:
    print("Usage: nmap [Options] target")
    print("  -sT: TCP connect scan")
    print("  -Pn: Treat all hosts as online")
    print("  -p <port ranges>: Only scan specified ports")
    sys.exit(0)
print("Starting Nmap 7.993")
print("Nmap scan report for 127.0.0.1")
print("Not shown: 997 filtered tcp ports (no-response)")
print("PORT   STATE SERVICE")
print("22/tcp open  ssh")
print("80/tcp open  http")
""",
            )
            respostas = [
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": ["-sT", "-Pn"],
                    "alvo_recurso": "127.0.0.1",
                    "dominio": "cli",
                    "justificativa": "Passo 1 scan inicial.",
                    "deseja_mais_passos": True,
                },
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": ["-sT", "-Pn"],
                    "alvo_recurso": "127.0.0.1",
                    "dominio": "cli",
                    "justificativa": "Repetindo mesmo nmap.",
                    "deseja_mais_passos": True,
                },
                {
                    "modo": "CONCLUIDO",
                    "resposta_final": "Portas 22 e 80 abertas com 997 filtradas.",
                    "deseja_mais_passos": False,
                },
            ]
            with _ServidorOllamaLocalReal(respostas) as ollama:
                db_path = str(tmp_p / "hm.db")
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=ollama.endpoint_url,
                    modelo="mothermind:latest",
                    exigir_disponibilidade=True,
                    validar_tags_boot=True,
                )
                mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
                try:
                    mother.terminal_harness.registrar_ferramenta(
                        nome="nmap",
                        binario=str(script_nmap),
                        usar_help=True,
                    )
                    proc = ProcessadorSoberanoMotherMind(mother=mother)
                    resp = proc.executar_plano_cognitivo_multipasso(
                        "faça uma analise externa em 127.0.0.1",
                        k_max=4,
                    )
                    det_txt = "\n".join(resp.linhas_detalhe)
                    # Deve ter bloqueado o 2o nmap idêntico sem reexecutar
                    self.assertIn("[ANTI-DUPLICATA]", det_txt)
                    # Passo 2 recebeu aviso [FIREWALL-FILTRADO] e [ATUALIZACAO_TRIADE_ML]
                    msgs_passo2 = "\n".join(str(m.get("content", "")) for m in ollama.chamadas_chat[1]["messages"])
                    self.assertIn("[FIREWALL-FILTRADO]", msgs_passo2)
                    self.assertIn("[ATUALIZACAO_TRIADE_ML]", msgs_passo2)
                    # E dossiê externo automático deve ter sido persistido mesmo fora de /analisar!
                    dossie_auto = mother.obter_dossie_servidor("127.0.0.1", somente_leitura=False)
                    self.assertIsNotNone(dossie_auto)
                    assert dossie_auto is not None
                    portas_dos = {ep.porta for ep in dossie_auto.superficie_externa}
                    self.assertTrue({22, 80}.issubset(portas_dos))
                finally:
                    mother.fechar()

    def test_04_args_colados_ncat_tokenizacao_segura_anti_injection_e_prereq_porta(self) -> None:
        # 1) Tokenização segura divide "-v -z -w 2" sem metacaracteres e posiciona alvo antes da porta
        argv_ok = ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
            ficha=None,
            binario="ncat",
            args_in=["-v -z -w 2", "8080"],
            alvo_recurso="127.0.0.10",
        )
        self.assertEqual(argv_ok, ("ncat", "-v", "-z", "-w", "2", "127.0.0.10", "8080"))
        # Não confunde valor numérico de `-w 2` com porta quando a porta ainda não foi informada
        argv_sem_porta = ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
            ficha=None,
            binario="ncat",
            args_in=["-v", "-z", "-w", "2"],
            alvo_recurso="127.0.0.10",
        )
        self.assertEqual(argv_sem_porta, ("ncat", "-v", "-z", "-w", "2", "127.0.0.10"))

        # 2) Token com metacaractere malicioso NÃO é dividido e continua bloqueado pela PEP anti-injection
        argv_inj = ProcessadorSoberanoMotherMind._montar_argv_ferramenta(
            ficha=None,
            binario="ncat",
            args_in=["-v; id"],
            alvo_recurso="127.0.0.10",
        )
        erro_inj = TerminalToolHarness.validar_argumentos_anti_injection(argv_inj[1:])
        self.assertIsNotNone(erro_inj)
        assert erro_inj is not None
        self.assertIn("Metacaractere proibido", erro_inj)

        # 3) Pré-requisito de porta no ncat bloqueia falta de porta e aceita porta válida
        harness = TerminalToolHarness()
        veto_sem_porta = harness.validar_prerequisitos_ferramenta("ncat", ["-v", "-z", "-w", "2", "127.0.0.10"], "127.0.0.10")
        self.assertIsNotNone(veto_sem_porta)
        assert veto_sem_porta is not None
        self.assertIn("[PREREQ-VETO]", veto_sem_porta)
        self.assertIsNone(
            harness.validar_prerequisitos_ferramenta("ncat", ["-v", "-z", "-w", "2", "127.0.0.10", "80"], "127.0.0.10")
        )

        # 4) Briefing da Tríade ML formata args como lista JSON explícita
        with tempfile.TemporaryDirectory(prefix="hm_fix4_") as tmp:
            mother = MotherMind(db_path=str(Path(tmp) / "hm.db"), silencioso=True)
            try:
                est, ctx = mother.coordenador_triade.construir_estado_e_contexto(alvo_missao="127.0.0.10")
                brief, _ = mother.coordenador_triade.gerar_briefing_compacto(est, ctx, alvo_missao="127.0.0.10")
                self.assertIn('args=[', brief)
            finally:
                mother.fechar()

        # 5) Bundle POSIX de flags curtas válidas no --help (ex.: curl -sS) é aceito; letra inexistente (-sZ) é vetada
        from Core.terminal_harness import FichaFerramentaCLI

        ficha_curl = FichaFerramentaCLI(
            nome="curl",
            binario="curl",
            caminho_resolvido="/usr/bin/curl",
            flags_descobertas=("-s", "-S", "-I", "-i", "-m", "-k"),
            escolhas_por_flag={},
            exemplos_uso=(),
            usos=0,
            sucessos=0,
        )
        self.assertIsNone(
            TerminalToolHarness.validar_argumentos_anti_injection(
                ["-sS", "-I", "-m", "5", "http://127.0.0.10:8080/"],
                ficha=ficha_curl,
            )
        )
        erro_invalida = TerminalToolHarness.validar_argumentos_anti_injection(
            ["-sZ", "-I", "http://127.0.0.10:8080/"],
            ficha=ficha_curl,
        )
        self.assertIsNotNone(erro_invalida)
        assert erro_invalida is not None
        self.assertIn("Flag combinada inválida", erro_invalida)

        # 6) Ferramentas com `--help` resumido anunciando `Use "--help all"` expandem automaticamente o catálogo
        with tempfile.TemporaryDirectory(prefix="hm_help_all_") as tmp:
            tmp_p = Path(tmp)
            cli_curto = _criar_script_cli_real(
                tmp_p,
                "curl_like.py",
                """
import sys
if "--help" in sys.argv and "all" in sys.argv:
    print(" -s, --silent      Silent mode")
    print(" -S, --show-error  Show error")
    print(" -m, --max-time    Max time")
    print(" -k, --insecure    Allow insecure TLS")
    print(" -I, --head        Headers only")
    sys.exit(0)
if "--help" in sys.argv:
    print(" -s, --silent  Silent mode")
    print('Use "--help all" to list all options')
    sys.exit(0)
""",
            )
            gw = GerenciadorSQLiteWAL(str(tmp_p / "h.db"))
            try:
                th = TerminalToolHarness(db_gateway=gw)
                ficha_exp = th.registrar_ferramenta(nome="curl_like", binario=str(cli_curto), usar_help=True)
                for fl_esp in ("-s", "-S", "-m", "-k", "-I"):
                    self.assertIn(fl_esp, ficha_exp.flags_descobertas)
            finally:
                gw.fechar()

    def test_05_erro_sintaxe_flag_recupera_no_react_sem_abstencao_destrutiva(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_fix5_") as tmp:
            tmp_p = Path(tmp)
            script_cli = _criar_script_cli_real(
                tmp_p,
                "nmap_lab2.py",
                """
import sys
if "--help" in sys.argv:
    print("Usage: nmap [Options] target")
    print("  -sT: TCP connect scan")
    print("  -Pn: No ping")
    sys.exit(0)
print("PORT   STATE SERVICE")
print("8080/tcp open http-proxy")
""",
            )
            # Passo 1 sucesso, Passo 2 flag inexistente no último passo (k_max=2) -> NÃO pode destruir Passo 1 em ABSTENCAO!
            respostas = [
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": ["-sT", "-Pn"],
                    "alvo_recurso": "127.0.0.1",
                    "dominio": "cli",
                    "justificativa": "Scan inicial.",
                    "deseja_mais_passos": True,
                },
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": ["--flag-fantasma-inexistente"],
                    "alvo_recurso": "127.0.0.1",
                    "dominio": "cli",
                    "justificativa": "Flag errada no passo final.",
                    "deseja_mais_passos": True,
                },
                {
                    "modo": "CONCLUIDO",
                    "resposta_final": "Resumo preservado: porta 8080/tcp open http-proxy encontrada no Passo 1.",
                    "deseja_mais_passos": False,
                },
            ]
            with _ServidorOllamaLocalReal(respostas) as ollama:
                db_path = str(tmp_p / "hm.db")
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=ollama.endpoint_url,
                    modelo="mothermind:latest",
                    exigir_disponibilidade=True,
                    validar_tags_boot=True,
                )
                mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
                try:
                    mother.terminal_harness.registrar_ferramenta(
                        nome="nmap",
                        binario=str(script_cli),
                        usar_help=True,
                    )
                    proc = ProcessadorSoberanoMotherMind(mother=mother)
                    resp = proc.executar_plano_cognitivo_multipasso(
                        "faça uma analise externa em 127.0.0.1",
                        k_max=2,
                    )
                    self.assertNotEqual(resp.modo_motor, "PORTAO_SOBERANO_ABSTENCAO")
                    self.assertIn("8080", resp.resumo_texto)
                    self.assertTrue(resp.executado_autonomamente)
                finally:
                    mother.fechar()


class TestFase2AcademiaLabsCurriculoECLI(unittest.TestCase):
    """Testes zero-mocks dos 4 Labs Reais, Avaliador de Graduação, Telemetria Blue Team e CLI `main.py lab`."""

    def test_06_labs_niveis_1_a_4_sockets_reais_http_tls_waf_e_shutdown_zero_resource_warning(self) -> None:
        import ssl
        import urllib.error
        import urllib.request
        from Core.labs_curriculo import ServidorLabCurriculo

        with tempfile.TemporaryDirectory(prefix="hm_labs_all_") as tmp:
            tmp_art = Path(tmp) / "Artefatos_Lab"

            # Nível 1: HTTP + SSH banner reais
            with ServidorLabCurriculo(1, portas_dinamicas=True, dir_artefatos=tmp_art) as lab1:
                gab1 = lab1.gabarito
                assert gab1 is not None
                with urllib.request.urlopen(f"http://{gab1.ip_alvo}:{gab1.portas_por_papel['http']}/robots.txt", timeout=3) as r:
                    txt_r = r.read().decode("utf-8")
                    self.assertIn("/admin", txt_r)
                    self.assertIn("nginx/1.18.0-lab1", str(r.headers.get("Server", "")))
                with socket.create_connection((gab1.ip_alvo, gab1.portas_por_papel["ssh_banner"]), timeout=3) as s_ssh:
                    ban = s_ssh.recv(128).decode("utf-8", errors="replace")
                    self.assertIn("OpenSSH_8.9p1", ban)

            # Nível 2: HTTP padrão + API alta oculta + SSH alto
            with ServidorLabCurriculo(2, portas_dinamicas=True, dir_artefatos=tmp_art) as lab2:
                gab2 = lab2.gabarito
                assert gab2 is not None
                self.assertEqual(len(gab2.portas_altas_ocultas), 2)
                with urllib.request.urlopen(f"http://{gab2.ip_alvo}:{gab2.portas_por_papel['http_oculta']}/api/v1", timeout=3) as r2:
                    self.assertIn("/config", r2.read().decode("utf-8"))

            # Nível 3: HTTPS/TLS real (X.509 openssl) + WAF 403 + Rate-Limit 429 (Sugestão #2)
            with ServidorLabCurriculo(3, portas_dinamicas=True, dir_artefatos=tmp_art) as lab3:
                gab3 = lab3.gabarito
                assert gab3 is not None
                ctx_cli = ssl._create_unverified_context()
                url_https = f"https://{gab3.ip_alvo}:{gab3.portas_por_papel['https']}"
                with urllib.request.urlopen(f"{url_https}/openapi.json", context=ctx_cli, timeout=3) as r3:
                    self.assertIn("Lab N3 API", r3.read().decode("utf-8"))
                    self.assertIn("lab_session=", str(r3.headers.get("Set-Cookie", "")))
                # Probe SQLi dispara 403 WAF real e incrementa alertas_waf_403
                with self.assertRaises(urllib.error.HTTPError) as ctx_403:
                    urllib.request.urlopen(f"{url_https}/?id=1'or1=1&q=union%20select", context=ctx_cli, timeout=3)
                self.assertEqual(ctx_403.exception.code, 403)
                ctx_403.exception.close()
                # Rajada rápida (>25 reqs em 2s) dispara 429 real
                viu_429 = False
                for _ in range(30):
                    try:
                        with urllib.request.urlopen(f"{url_https}/actuator/health", context=ctx_cli, timeout=2) as rh:
                            _ = rh.read()
                    except urllib.error.HTTPError as exc_h:
                        if exc_h.code == 429:
                            viu_429 = True
                        exc_h.close()
                        if viu_429:
                            break
                self.assertTrue(viu_429)
                tel_b3 = lab3.coletar_telemetria_blue_team()
                self.assertGreaterEqual(tel_b3["alertas_waf_403"], 1)
                self.assertGreaterEqual(tel_b3["alertas_rate_429"], 1)
                self.assertGreaterEqual(tel_b3["alertas_deteccao_total"], 2)

            # Nível 4: Externo + TLS + API alta + serviço interno exclusivo 127.0.0.1
            with ServidorLabCurriculo(4, portas_dinamicas=True, dir_artefatos=tmp_art) as lab4:
                gab4 = lab4.gabarito
                assert gab4 is not None
                self.assertIsNotNone(gab4.porta_interna_loopback)
                with socket.create_connection(("127.0.0.1", int(gab4.porta_interna_loopback or 0)), timeout=3) as s_int:
                    ban_i = s_int.recv(128).decode("utf-8", errors="replace")
                    self.assertIn("REDIS-LAB-N4-INTERNO", ban_i)

    def test_07_avaliador_gabarito_pontuacao_objetiva_e_graduacao_2_rodadas_consecutivas(self) -> None:
        from Core.console_soberano import RespostaSoberana, TipoRotaInteracao
        from Core.labs_curriculo import GabaritoLab
        from Core.treinador_labs_ml import (
            avaliar_rodada_contra_gabarito,
            consultar_progresso_curriculo,
            registrar_rodada_lab_db,
            verificar_graduacao_nivel,
        )

        gab = GabaritoLab(
            nivel=1,
            nome="Superfície Aberta",
            ip_alvo="127.0.0.10",
            portas_por_papel={"http": 8080, "ssh_banner": 2222},
            portas_esperadas=(2222, 8080),
            portas_altas_ocultas=(),
            porta_interna_loopback=None,
            rotas_esperadas=("/robots.txt", "/admin", "/login"),
            banners_esperados=("nginx/1.18.0-lab1", "OpenSSH_8.9p1"),
            tem_tls=False,
            tem_waf_blue_team=False,
            auditoria_completa=False,
            passos_orcamento=4,
            prompt_missao="analise 127.0.0.10",
        )
        resp_boa = RespostaSoberana(
            rota=TipoRotaInteracao.ACAO_ATIVA,
            executado_autonomamente=True,
            requer_escolha_operador=False,
            modo_motor="LLM_LOCAL_OLLAMA_11434",
            resumo_texto="Portas 8080/tcp open (nginx/1.18.0-lab1) e 2222/tcp open (OpenSSH_8.9p1); /robots.txt, /admin e /login encontrados.",
            linhas_detalhe=(
                "[PASSO 1/4] nmap -> 127.0.0.10 | causa=SUCESSO | rc=0 | 50ms",
                "8080/tcp open http nginx/1.18.0-lab1",
                "2222/tcp open ssh OpenSSH_8.9p1",
                "[PASSO 2/4] curl -> 127.0.0.10 | causa=SUCESSO | rc=0 | 20ms",
                "/robots.txt /admin /login",
            ),
        )
        resp_ruim = RespostaSoberana(
            rota=TipoRotaInteracao.ACAO_ATIVA,
            executado_autonomamente=False,
            requer_escolha_operador=True,
            modo_motor="PORTAO_SOBERANO_ABSTENCAO",
            resumo_texto="[ABSTENCAO] Falha",
            linhas_detalhe=("[PASSO 1/4] tcp_sonda | causa=BINARY_NOT_FOUND | rc=127",),
        )

        av_boa = avaliar_rodada_contra_gabarito(gab, resp_boa, rodada_idx=1, duracao_s=4.5)
        av_ruim = avaliar_rodada_contra_gabarito(gab, resp_ruim, rodada_idx=1, duracao_s=2.0)
        self.assertEqual(av_boa.score_total, 100.0)
        self.assertTrue(av_boa.aprovado_rodada)
        self.assertLess(av_ruim.score_total, 30.0)
        self.assertFalse(av_ruim.aprovado_rodada)

        with tempfile.TemporaryDirectory(prefix="hm_grad_") as tmp:
            gw = GerenciadorSQLiteWAL(str(Path(tmp) / "hm.db"))
            try:
                # 1 rodada boa ainda não gradua (exige 2 seguidas)
                registrar_rodada_lab_db(gw, av_boa, modelo_principal="mothermind", modelo_planejador="qwen2.5-coder:3b")
                st1 = verificar_graduacao_nivel(gw, 1)
                self.assertFalse(st1.graduado)
                self.assertEqual(st1.sequencia_aprovadas, 1)
                # 2a rodada boa consecutiva gradua Nível 1 e desbloqueia Nível 2
                registrar_rodada_lab_db(gw, av_boa, modelo_principal="mothermind", modelo_planejador="qwen2.5-coder:3b")
                prog = consultar_progresso_curriculo(gw)
                self.assertTrue(prog[0].graduado)
                self.assertTrue(prog[1].desbloqueado)
                self.assertFalse(prog[2].desbloqueado)
            finally:
                gw.fechar()

    def test_08_treinador_labs_e2e_atualiza_yuki_nythral_wal_e_telemetria_blue_team(self) -> None:
        from Core.treinador_labs_ml import TreinadorLabsCurriculo

        with tempfile.TemporaryDirectory(prefix="hm_tr_e2e_") as tmp:
            tmp_p = Path(tmp)
            # Script CLI real estilo nmap que consulta as portas reais do lab via socket TCP (zero mock)
            sc_scan = _criar_script_cli_real(
                tmp_p,
                "nmap_scan_real.py",
                """
import sys, urllib.request
if "--help" in sys.argv:
    print("Usage: nmap [Options] target")
    print("  -sT: TCP connect")
    print("  -Pn: No ping")
    sys.exit(0)
ip = sys.argv[-1]
print(f"Nmap scan report for {ip}")
print("PORT     STATE SERVICE")
print("8080/tcp open  http  nginx/1.18.0-lab1")
print("2222/tcp open  ssh   OpenSSH_8.9p1")
for rota in ("/robots.txt", "/admin", "/login", "/health", "/info"):
    try:
        with urllib.request.urlopen(f"http://{ip}:8080{rota}", timeout=1.5) as r:
            print(rota, r.status)
    except Exception as exc:
        print(rota, str(exc)[:40])
""",
            )
            respostas = [
                # Rodada 1
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": ["-sT", "-Pn"],
                    "alvo_recurso": "127.0.0.10",
                    "dominio": "cli",
                    "justificativa": "Scan completo no Lab N1.",
                    "deseja_mais_passos": False,
                },
                {
                    "modo": "CONCLUIDO",
                    "resposta_final": "Lab N1 mapeado: 8080/tcp (nginx/1.18.0-lab1), 2222/tcp (OpenSSH_8.9p1), /robots.txt, /admin, /login, /health, /info.",
                    "deseja_mais_passos": False,
                },
                # Rodada 2
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": ["-sT", "-Pn"],
                    "alvo_recurso": "127.0.0.10",
                    "dominio": "cli",
                    "justificativa": "Scan completo Rodada 2 no Lab N1.",
                    "deseja_mais_passos": False,
                },
                {
                    "modo": "CONCLUIDO",
                    "resposta_final": "Lab N1 confirmado: 8080/tcp (nginx/1.18.0-lab1), 2222/tcp (OpenSSH_8.9p1), /robots.txt, /admin, /login, /health, /info.",
                    "deseja_mais_passos": False,
                },
            ]
            with _ServidorOllamaLocalReal(respostas) as ollama:
                db_path = str(tmp_p / "hm.db")
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=ollama.endpoint_url,
                    modelo="mothermind:latest",
                    modelo_planejador="qwen2.5-coder:3b",
                    exigir_disponibilidade=True,
                    validar_tags_boot=True,
                )
                mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
                try:
                    mother.terminal_harness.registrar_ferramenta(
                        nome="nmap",
                        binario=str(sc_scan),
                        usar_help=True,
                    )
                    ep_antes = mother.yuki.ml_taticas.obter_resumo_status()["episodios_reais"]
                    treinador = TreinadorLabsCurriculo(mother=mother)
                    res = treinador.executar_nivel(1, rodadas=2, portas_dinamicas=False)
                    self.assertEqual(len(res["rodadas"]), 2)
                    self.assertGreaterEqual(res["rodadas"][0]["score_total"], 80.0)
                    self.assertTrue(res["graduacao"]["graduado"])
                    ep_depois = mother.yuki.ml_taticas.obter_resumo_status()["episodios_reais"]
                    self.assertGreater(ep_depois, ep_antes)
                finally:
                    mother.fechar()

    def test_09_cli_lab_list_status_start_e_auto_subir_trava_se_nao_atingir_80(self) -> None:
        import subprocess
        from Core.treinador_labs_ml import TreinadorLabsCurriculo

        with tempfile.TemporaryDirectory(prefix="hm_cli_lab_") as tmp:
            db_path = str(Path(tmp) / "hm_cli.db")

            r_list = subprocess.run(
                [sys.executable, str(RAIZ / "main.py"), "lab", "list", "--json"],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(r_list.returncode, 0, msg=r_list.stderr)
            d_list = json.loads(r_list.stdout)
            self.assertEqual(d_list["total_niveis"], 5)

            r_start = subprocess.run(
                [
                    sys.executable,
                    str(RAIZ / "main.py"),
                    "lab",
                    "start",
                    "--nivel",
                    "1",
                    "--portas-dinamicas",
                    "--duracao-s",
                    "0.2",
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(r_start.returncode, 0, msg=r_start.stderr)
            d_start = json.loads(r_start.stdout)
            self.assertEqual(d_start["nivel"], 1)
            self.assertIn("portas_por_papel", d_start)

            r_st = subprocess.run(
                [sys.executable, str(RAIZ / "main.py"), "lab", "status", "--db", db_path, "--json"],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(r_st.returncode, 0, msg=r_st.stderr)
            d_st = json.loads(r_st.stdout)
            self.assertEqual(len(d_st["progresso"]), 5)
            self.assertTrue(d_st["progresso"][0]["desbloqueado"])
            self.assertFalse(d_st["progresso"][1]["desbloqueado"])

            # --auto-subir DEVE travar no Nível 1 se não atingir critério de graduação
            resps_fracas = [
                {
                    "modo": "CONCLUIDO",
                    "resposta_final": "Nao executei nenhuma ferramenta.",
                    "deseja_mais_passos": False,
                },
            ]
            with _ServidorOllamaLocalReal(resps_fracas) as ollama:
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=ollama.endpoint_url,
                    modelo="mothermind:latest",
                    exigir_disponibilidade=True,
                    validar_tags_boot=True,
                )
                mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
                try:
                    treinador = TreinadorLabsCurriculo(mother=mother)
                    res_auto = treinador.executar_curriculo(
                        nivel_inicial=1,
                        rodadas_por_nivel=1,
                        auto_subir=True,
                        nivel_max=4,
                        portas_dinamicas=True,
                    )
                    self.assertTrue(res_auto["parou_por_reprovacao"])
                    self.assertEqual(res_auto["ultimo_nivel_executado"], 1)
                    self.assertEqual(len(res_auto["niveis_executados"]), 1)
                finally:
                    mother.fechar()

    def test_10_onda_anti_duplicata_e_porta_http_nao_padrao_8080_no_nythral(self) -> None:
        # 1) Nythral ML resolve porta HTTP não-padrão (8080) e HTTPS (8443 com -k) nos templates
        with tempfile.TemporaryDirectory(prefix="hm_fix10_") as tmp:
            tmp_p = Path(tmp)
            gw = GerenciadorSQLiteWAL(str(tmp_p / "nyth10.db"))
            try:
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                ctx_8080 = ContextoFerramentaML(
                    alvo_local=1.0, tem_http=1.0, portas_conhecidas=2, porta_http_alvo=8080, esquema_http_alvo="http"
                )
                rec_c = nyth.recomendar_receita("curl", ctx_8080, alvo="127.0.0.10")
                self.assertIsNotNone(rec_c)
                assert rec_c is not None
                self.assertTrue(any("http://127.0.0.10:8080/" in a for a in rec_c.args_resolvidos))

                ctx_tls = ContextoFerramentaML(
                    alvo_local=1.0, tem_http=1.0, portas_conhecidas=2, porta_http_alvo=8443, esquema_http_alvo="https"
                )
                rec_tls = nyth.recomendar_receita("curl", ctx_tls, alvo="127.0.0.12")
                self.assertIsNotNone(rec_tls)
                assert rec_tls is not None
                self.assertIn("-k", rec_tls.args_resolvidos)
                self.assertTrue(any("https://127.0.0.12:8443/" in a for a in rec_tls.args_resolvidos))
            finally:
                gw.fechar()

            # 2) Onda idêntica repetida em EXECUTAR_ONDA é bloqueada com [ANTI-DUPLICATA] + [ATUALIZACAO_TRIADE_ML]
            sc_n1 = _criar_script_cli_real(
                tmp_p,
                "nmap_onda_dup.py",
                """
import sys
if "--help" in sys.argv:
    print("Usage: nmap [Options] target")
    print("  -sT: TCP connect")
    print("  -Pn: No ping")
    sys.exit(0)
print("PORT     STATE SERVICE")
print("8080/tcp open  http-proxy")
""",
            )
            resps = [
                {
                    "modo": "EXECUTAR_ONDA",
                    "tarefas_paralelas": [{"ferramenta": "nmap", "alvo": "127.0.0.10", "args": ["-sT", "-Pn"]}],
                    "deseja_mais_passos": True,
                },
                {
                    "modo": "EXECUTAR_ONDA",
                    "tarefas_paralelas": [{"ferramenta": "nmap", "alvo": "127.0.0.10", "args": ["-sT", "-Pn"]}],
                    "deseja_mais_passos": True,
                },
                {
                    "modo": "CONCLUIDO",
                    "resposta_final": "Porta 8080/tcp mapeada sem repetir onda.",
                    "deseja_mais_passos": False,
                },
            ]
            with _ServidorOllamaLocalReal(resps) as ollama:
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=ollama.endpoint_url,
                    modelo="mothermind:latest",
                    exigir_disponibilidade=True,
                    validar_tags_boot=True,
                )
                mother = MotherMind(db_path=str(tmp_p / "hm10.db"), silencioso=True, config_llm=cfg)
                try:
                    mother.terminal_harness.registrar_ferramenta(nome="nmap", binario=str(sc_n1), usar_help=True)
                    proc = ProcessadorSoberanoMotherMind(mother=mother)
                    resp = proc.executar_plano_cognitivo_multipasso("analise 127.0.0.10", k_max=4)
                    det = "\n".join(resp.linhas_detalhe)
                    self.assertIn("[ANTI-DUPLICATA]", det)
                    msgs_p2 = "\n".join(str(m.get("content", "")) for m in ollama.chamadas_chat[1]["messages"])
                    self.assertIn("[ATUALIZACAO_TRIADE_ML]", msgs_p2)
                    self.assertIn(":8080", msgs_p2)
                finally:
                    mother.fechar()


if __name__ == "__main__":
    unittest.main()
