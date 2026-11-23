"""Suíte de validação ponta-a-ponta do Ciclo 008 (Currículo Técnico & Análise Web WAHH 2e).

Valida com servidores HTTP reais em loopback, banco SQLite WAL temporário
e Zero Mocks:
1. Catálogo curricular dos 17 PDFs (16 SHA-256 únicos, status por ciclo, AES-128),
   `main.py meta curriculo --json` e `/especialidades` no console soberano.
2. Analisador de superfície web WAHH 2e (COMPLETA vs RAPIDA vs DESATIVADA vs wordlist),
   crawling same-origin, formulários, comentários HTML, stack traces, cookies e alertas.
3. Proteção contra XXE em sitemap.xml, descarte de soft-404 e Target Scope Pinning.
4. Governança CRUD `PolicyEngine` (`web_sonda`) e parâmetros dinâmicos `colony_runtime_config`
   (`web_max_rotas_crawl`, `web_profundidade_crawl`) via `/policy config-set|config-get`.
5. Correlação E×I web (`[CORRELACAO-WEB-EI]`, `[CORRELACAO-WEB-STACK]`), persistência WAL,
   retrocompatibilidade `EndpointExterno.from_dict`, exportação Obsidian e `/dossie 1 --secao web`.
6. Invariante de 12 skills no boot, `sincronizar_especialidades()`, exportação ChatML,
   KV cache estático de `_construir_system_prompt_react()` e fluxo E2E `/analisar` com Ollama real.
"""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from Core.academia_recon import AcademiaReconMotherMind  # noqa: E402
from Core.analisador_servidor import (  # noqa: E402
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    EndpointExterno,
    PosturaInternaSnapshot,
    SocketInterno,
    exportar_dossie_obsidian_md,
)
from Core.analise_web_superficie import (  # noqa: E402
    MODO_WEB_BLOQUEADO,
    MODO_WEB_COMPLETA,
    MODO_WEB_DESATIVADA,
    MODO_WEB_RAPIDA,
    analisar_superficie_web_alvo,
    resumir_web_para_llm_e_q4,
)
from Core.console_soberano import ProcessadorSoberanoMotherMind  # noqa: E402
from Core.especialidades_catalogo import (  # noqa: E402
    CATALOGO_LIVROS_ACERVO,
    STATUS_BLOQUEADO_ENCRYPT,
    STATUS_DUPLICATA,
    STATUS_IMPLEMENTADO,
    listar_catalogo_livros,
    resumo_curriculo,
)
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM  # noqa: E402
from Core.policy_engine import EfeitoPolitica  # noqa: E402
from mother import MotherMind  # noqa: E402


class TestCiclo008AnaliseWebECurriculo(unittest.TestCase):
    """Testes integrados reais do Ciclo 008 com Zero Mocks e zero ResourceWarning."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "ciclo008.db")

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    @staticmethod
    def _iniciar_servidor_http(handler_cls: type[http.server.BaseHTTPRequestHandler]) -> tuple[http.server.ThreadingHTTPServer, int, threading.Thread]:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        porta = int(srv.server_address[1])
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        return srv, porta, th

    @staticmethod
    def _encerrar_servidor_http(srv: http.server.ThreadingHTTPServer, th: threading.Thread) -> None:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2.0)

    def _iniciar_ollama_loopback(
        self,
        *,
        porta_alvo_web: int,
    ) -> tuple[http.server.ThreadingHTTPServer, int, threading.Thread, Dict[str, Any]]:
        estado: Dict[str, Any] = {"turnos": 0, "prompts_usuario": []}

        class _HandlerOllamaCiclo008(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                if self.path == "/api/tags":
                    raw = json.dumps({"models": [{"name": "mothermind"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0"))
                corpo = self.rfile.read(tam)
                req_json = json.loads(corpo.decode("utf-8"))
                msgs = req_json.get("messages", [])
                if msgs:
                    estado["prompts_usuario"].append(str(msgs[-1].get("content", "")))
                estado["turnos"] += 1

                if estado["turnos"] == 1:
                    plano = {
                        "modo": "EXECUTAR_ONDA",
                        "tipo_missao": "AUDITORIA_COMPLETA_SERVIDOR",
                        "fase_missao": "FASE_EXTERNA",
                        "tarefas_paralelas": [
                            {
                                "ferramenta": "tcp_sonda",
                                "alvo": "127.0.0.1",
                                "porta": int(porta_alvo_web),
                                "dominio": "rede",
                            }
                        ],
                        "justificativa": "Sondar serviço web autorizado no loopback.",
                        "deseja_mais_passos": False,
                    }
                else:
                    plano = {
                        "modo": "CONCLUIDO",
                        "resposta_final": "Análise externa, superfície web WAHH 2e e postura interna concluídas.",
                        "deseja_mais_passos": False,
                    }
                raw = json.dumps(
                    {
                        "model": "mothermind",
                        "message": {"role": "assistant", "content": json.dumps(plano)},
                        "done": True,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv, porta, th = self._iniciar_servidor_http(_HandlerOllamaCiclo008)
        return srv, porta, th, estado

    def test_1_catalogo_livros_curriculo_e_comando_especialidades(self) -> None:
        """Valida inventário SHA-256 dos 17 livros, CLI `meta curriculo --json` e `/especialidades`."""
        self.assertEqual(len(CATALOGO_LIVROS_ACERVO), 17)
        hashes = {spec.sha256 for spec in CATALOGO_LIVROS_ACERVO}
        self.assertEqual(len(hashes), 16)
        self.assertTrue(all(len(h) == 64 for h in hashes))

        wahh = [s for s in CATALOGO_LIVROS_ACERVO if s.id_livro == "LIVRO-01-WAHH-2E"][0]
        self.assertEqual(wahh.status, STATUS_IMPLEMENTADO)
        self.assertEqual(wahh.ciclo_alvo, "Ciclo 008")

        thp3 = [s for s in CATALOGO_LIVROS_ACERVO if s.id_livro == "LIVRO-17-HACKER-PLAYBOOK-3"][0]
        self.assertEqual(thp3.status, STATUS_BLOQUEADO_ENCRYPT)
        self.assertEqual(thp3.paginas, 0)

        sem_dups = listar_catalogo_livros(incluir_duplicatas=False)
        self.assertEqual(len(sem_dups), 14)
        self.assertTrue(all(s.status != STATUS_DUPLICATA for s in sem_dups))

        res = resumo_curriculo()
        self.assertEqual(res["total_arquivos_catalogados"], 17)
        self.assertEqual(res["total_hashes_unicos"], 16)
        self.assertEqual(res["implementados"], 1)
        self.assertEqual(res["bloqueados_encrypt"], 1)

        proc_cli = subprocess.run(
            [sys.executable, str(REPO_ROOT / "main.py"), "meta", "curriculo", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15.0,
        )
        self.assertEqual(proc_cli.returncode, 0, msg=proc_cli.stderr)
        dados_cli = json.loads(proc_cli.stdout)
        self.assertEqual(dados_cli["total_arquivos_catalogados"], 17)
        self.assertEqual(dados_cli["implementados"], 1)

        mother = MotherMind(db_path=self.db_path, silencioso=True)
        try:
            proc_sob = ProcessadorSoberanoMotherMind(mother=mother)
            resp_esp = proc_sob.processar_entrada("/especialidades")
            self.assertTrue(resp_esp.executado_autonomamente)
            txt_esp = "\n".join(resp_esp.linhas_detalhe)
            self.assertIn("LIVRO-01-WAHH-2E", txt_esp)
            self.assertIn("[IMPLEMENTADO]", txt_esp)
            self.assertIn("[BLOQUEADO]", txt_esp)
        finally:
            mother.fechar()

    def test_2_analise_web_superficie_completa_rapida_sem_web_e_wordlist(self) -> None:
        """Valida descoberta completa WAHH 2e, formulários, comentários, debug traces e modos."""
        rotas_requisitadas: List[str] = []

        class _HandlerWebLabCiclo008(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                rotas_requisitadas.append(self.path)
                if self.path == "/":
                    html_root = (
                        "<html><head><title>Portal Lab</title>"
                        "<meta name='generator' content='WordPress 6.4'></head>"
                        "<body>"
                        "<!-- TODO: debug internal 10.10.0.5 -->"
                        "<form action='/upload' method='POST' enctype='multipart/form-data'>"
                        "<input type='file' name='arquivo'><input type='password' name='pin'>"
                        "</form>"
                        "<a href='/painel-interno'>Interno</a>"
                        "<a href='https://externo-fora.invalid/exfil'>Fora</a>"
                        "<script src='/static/app.js'></script>"
                        "</body></html>"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Server", "nginx/1.24.0")
                    self.send_header("Set-Cookie", "SESSIONID=abc123; Path=/")
                    self.send_header("Content-Length", str(len(html_root)))
                    self.end_headers()
                    self.wfile.write(html_root)
                elif self.path == "/robots.txt":
                    raw = b"User-agent: *\nDisallow: /segredo-robots\nSitemap: /sitemap.xml\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif self.path == "/sitemap.xml":
                    raw = (
                        b"<?xml version='1.0' encoding='UTF-8'?>"
                        b"<urlset><url><loc>/descoberta-sitemap</loc></url>"
                        b"<url><loc>http://terceiro.invalid/externo</loc></url></urlset>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "application/xml")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif self.path == "/.git/HEAD":
                    raw = b"ref: refs/heads/main\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif self.path == "/metrics":
                    raw = b"# HELP http_requests_total Total\nhttp_requests_total 42\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif self.path == "/swagger.json":
                    raw = b'{"openapi": "3.0.1", "paths": {"/api/v1/users": {}}}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif self.path == "/admin":
                    raw = b"<html><title>Admin</title><h1>Painel Admin</h1></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif self.path == "/painel-interno":
                    raw = b"<html><body>Traceback (most recent call last):\n  File 'app.py'</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif self.path in ("/segredo-robots", "/descoberta-sitemap", "/rota-custom-wl", "/upload"):
                    raw = b"<html><body>OK</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif self.path == "/static/app.js":
                    raw = b"console.log('ok');"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        srv, porta, th = self._iniciar_servidor_http(_HandlerWebLabCiclo008)
        try:
            comp = analisar_superficie_web_alvo(
                "127.0.0.1",
                porta=porta,
                modo_web=MODO_WEB_COMPLETA,
                rotas_extras=("/rota-custom-wl",),
                escopo_pinado=frozenset({"127.0.0.1"}),
            )
            caminhos = {r.caminho for r in comp.rotas_descobertas}
            for esperado in (
                "/",
                "/robots.txt",
                "/sitemap.xml",
                "/.git/HEAD",
                "/metrics",
                "/swagger.json",
                "/admin",
                "/painel-interno",
                "/segredo-robots",
                "/descoberta-sitemap",
                "/rota-custom-wl",
            ):
                self.assertIn(esperado, caminhos, msg=f"Rota esperada ausente: {esperado}")

            self.assertTrue(comp.robots_txt_presente)
            self.assertTrue(comp.sitemap_xml_presente)
            self.assertTrue(any(f.tem_upload and f.tem_password for f in comp.formularios))
            self.assertTrue(any("10.10.0.5" in c for c in comp.comentarios_sensiveis))
            self.assertTrue(any("Python Traceback" in d for d in comp.debug_traces))
            self.assertTrue(any("SESSIONID" in ck for ck in comp.cookies_inseguros))
            self.assertIn("Meta-Generator: WordPress 6.4", comp.stack_detectada)
            self.assertIn("/static/app.js", comp.scripts_js)
            self.assertTrue(any("externo-fora.invalid" in u for u in comp.links_externos_ignorados))
            self.assertTrue(any("terceiro.invalid" in u for u in comp.links_externos_ignorados))

            achados_str = "\n".join(comp.achados_web)
            for tag in (
                "[WEB-VCS-OU-ENV-EXPOSTO]",
                "[WEB-METRICS-ABERTO]",
                "[WEB-API-DOCS-EXPOSTA]",
                "[WEB-ADMIN-EXPOSTO]",
                "[WEB-DEBUG-TRACE-EXPOSTO]",
                "[WEB-COMENTARIO-SENSIVEL]",
                "[WEB-UPLOAD-DETECTADO]",
            ):
                self.assertIn(tag, achados_str)

            resumo_llm = resumir_web_para_llm_e_q4(comp, limite_chars=400)
            self.assertLessEqual(len(resumo_llm), 400)
            self.assertIn("MODO=COMPLETA".lower(), resumo_llm.lower())

            # Modo RAPIDA reduz número de requisições e foca rotas críticas
            rap = analisar_superficie_web_alvo("127.0.0.1", porta=porta, modo_web=MODO_WEB_RAPIDA)
            self.assertEqual(rap.modo_execucao, MODO_WEB_RAPIDA)
            self.assertLess(rap.rotas_testadas, comp.rotas_testadas)
            self.assertIn("/.git/HEAD", {r.caminho for r in rap.rotas_descobertas})

            # Modo DESATIVADA não gera tráfego HTTP algum
            antes_off = len(rotas_requisitadas)
            off = analisar_superficie_web_alvo("127.0.0.1", porta=porta, modo_web=MODO_WEB_DESATIVADA)
            self.assertEqual(off.modo_execucao, MODO_WEB_DESATIVADA)
            self.assertEqual(off.rotas_testadas, 0)
            self.assertEqual(len(rotas_requisitadas), antes_off)
        finally:
            self._encerrar_servidor_http(srv, th)

    def test_3_protecao_xxe_soft404_e_scope_pinning(self) -> None:
        """Valida proteção contra DOCTYPE/ENTITY em sitemap, descarte de soft-404 e Scope Pinning."""
        class _HandlerXXESoft404(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                if self.path == "/sitemap.xml":
                    raw = (
                        b"<?xml version='1.0'?>"
                        b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]>"
                        b"<urlset><url><loc>/vazamento</loc></url></urlset>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "application/xml")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                # Catch-all SPA soft-404 devolvendo HTTP 200 idêntico em todas as demais rotas
                raw_spa = b"<html><body><div id='app'>SPA Catch-All Shell</div></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw_spa)))
                self.end_headers()
                self.wfile.write(raw_spa)

        srv, porta, th = self._iniciar_servidor_http(_HandlerXXESoft404)
        try:
            res = analisar_superficie_web_alvo(
                "127.0.0.1",
                porta=porta,
                escopo_pinado=frozenset({"127.0.0.1"}),
            )
            self.assertTrue(any("[WEB-SITEMAP-DOCTYPE-BLOQUEADO]" in a for a in res.achados_web))
            caminhos = {r.caminho for r in res.rotas_descobertas}
            self.assertNotIn("/vazamento", caminhos)
            self.assertNotIn("/.git/HEAD", caminhos)
            self.assertNotIn("/metrics", caminhos)
            self.assertNotIn("/admin", caminhos)
            self.assertFalse(any("[WEB-VCS-OU-ENV-EXPOSTO]" in a for a in res.achados_web))

            # Target Scope Pinning rejeita alvo fora do escopo antes de abrir qualquer socket
            vetado = analisar_superficie_web_alvo(
                "198.51.100.77",
                porta=porta,
                escopo_pinado=frozenset({"127.0.0.1"}),
            )
            self.assertTrue(vetado.bloqueado_por_politica)
            self.assertEqual(vetado.modo_execucao, MODO_WEB_BLOQUEADO)
            self.assertEqual(vetado.rotas_testadas, 0)
        finally:
            self._encerrar_servidor_http(srv, th)

    def test_4_policy_engine_web_sonda_e_colony_runtime_config_dinamico(self) -> None:
        """Valida regra DENY para web_sonda e chaves dinâmicas em colony_runtime_config."""
        requisicoes: List[str] = []

        class _HandlerWebCfg(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                requisicoes.append(self.path)
                raw = b"<html><body><a href='/sub1'>1</a><a href='/sub2'>2</a></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv, porta, th = self._iniciar_servidor_http(_HandlerWebCfg)
        mother = MotherMind(db_path=self.db_path, silencioso=True)
        try:
            pe = mother.policy_engine
            cfg_padrao = pe.obter_config_colonia()
            self.assertEqual(cfg_padrao.web_max_rotas_crawl, 0)
            self.assertEqual(cfg_padrao.web_profundidade_crawl, 0)

            with self.assertRaises(ValueError):
                pe.atualizar_config_colonia(web_max_rotas_crawl=-1)

            # Atualiza dinamicamente via Mini-Terminal Soberano (/policy config-set)
            proc = ProcessadorSoberanoMotherMind(mother=mother)
            r_set = proc.processar_entrada(
                "/policy config-set --web-max-rotas-crawl 4 --web-profundidade-crawl 1"
            )
            self.assertTrue(r_set.executado_autonomamente)
            r_get = proc.processar_entrada("/policy config-get")
            self.assertIn("web_max_rotas_crawl=4", "\n".join(r_get.linhas_detalhe))

            res_lim = analisar_superficie_web_alvo(
                "127.0.0.1",
                porta=porta,
                policy_engine=pe,
                escopo_pinado=frozenset({"127.0.0.1"}),
            )
            self.assertLessEqual(res_lim.rotas_testadas, 4)

            # Regra CRUD DENY bloqueia web_sonda sem enviar requisições HTTP
            pe.criar_regra(
                nome="deny_web_sonda_lab",
                efeito=EfeitoPolitica.DENY,
                escopo_alvos=("127.0.0.1",),
                portas=(porta,),
                ferramentas=("web_sonda",),
            )
            qtd_antes = len(requisicoes)
            res_deny = analisar_superficie_web_alvo(
                "127.0.0.1",
                porta=porta,
                policy_engine=pe,
                escopo_pinado=frozenset({"127.0.0.1"}),
            )
            self.assertTrue(res_deny.bloqueado_por_politica)
            self.assertEqual(res_deny.modo_execucao, MODO_WEB_BLOQUEADO)
            self.assertEqual(len(requisicoes), qtd_antes)
            self.assertTrue(any("[WEB-BLOQUEADO-POLITICA]" in a for a in res_deny.achados_web))
        finally:
            mother.fechar()
            self._encerrar_servidor_http(srv, th)

    def test_5_correlacao_ei_web_wal_obsidian_e_secao_dossie(self) -> None:
        """Valida correlação E×I web, retrocompatibilidade, persistência WAL, Obsidian e `--secao`."""
        # Retrocompatibilidade com JSON antigo sem os novos campos web
        ep_legado = EndpointExterno.from_dict({"proto": "tcp", "porta": 22, "servico": "ssh"})
        self.assertEqual(ep_legado.rotas_web_descobertas, ())
        self.assertEqual(ep_legado.stack_web, ())
        self.assertIsNone(ep_legado.superficie_web_resumo)

        ep_web = EndpointExterno(
            proto="tcp",
            porta=8080,
            servico="http",
            versao="nginx 1.24",
            banner="Server: nginx/1.24.0",
            origem_ferramenta="web_sonda",
            achados_seguranca=(
                "[WEB-VCS-OU-ENV-EXPOSTO] /.git/HEAD exposto",
                "[WEB-METRICS-ABERTO] /metrics exposto",
            ),
            rotas_web_descobertas=("/", "/.git/HEAD", "/metrics"),
            stack_web=("Server: nginx/1.24.0",),
            superficie_web_resumo={
                "alvo": "127.0.0.1",
                "porta": 8080,
                "usar_tls": False,
                "modo_execucao": "COMPLETA",
                "rotas_testadas": 10,
                "rotas_descobertas": [
                    {"caminho": "/", "status_http": 200, "categoria": "superficie", "sensivel": False},
                    {"caminho": "/.git/HEAD", "status_http": 200, "categoria": "vcs_ou_segredo", "sensivel": True},
                    {"caminho": "/metrics", "status_http": 200, "categoria": "metricas_telemetria", "sensivel": True},
                ],
                "formularios": [
                    {"pagina_origem": "/", "action": "/upload", "metodo": "POST", "tem_upload": True, "tem_password": True}
                ],
                "stack_detectada": ["Server: nginx/1.24.0"],
                "rotas_sensiveis_confirmadas": ["/.git/HEAD", "/metrics"],
                "achados_web": [
                    "[WEB-VCS-OU-ENV-EXPOSTO] /.git/HEAD exposto",
                    "[WEB-METRICS-ABERTO] /metrics exposto",
                ],
            },
        )
        postura = PosturaInternaSnapshot(
            modo_coleta="SSH_BATCHMODE",
            status_coleta="OK",
            sistema_operacional="Ubuntu 24.04",
            kernel="6.8.0",
            usuario_atual="sec",
            uid_ou_priv="uid=1000(sec)",
            sudo_nopasswd=False,
            regras_sudo_resumo=(),
            sockets=(
                SocketInterno(proto="tcp", porta=8080, ip_bind="0.0.0.0", escopo_bind="WILDCARD", estado="LISTEN", pid=400, processo="nginx", usuario="www-data"),
                SocketInterno(proto="tcp", porta=9100, ip_bind="127.0.0.1", escopo_bind="LOOPBACK", estado="LISTEN", pid=401, processo="node_exporter", usuario="prom"),
            ),
            processos_resumo=(
                {"pid": "400", "usuario": "www-data", "comando": "nginx: master process"},
                {"pid": "401", "usuario": "prom", "comando": "prometheus_node_exporter --web.listen-address=127.0.0.1:9100"},
            ),
            interfaces_resumo=("eth0",),
            rotas_resumo=("default via 10.0.0.1",),
            erros_nao_fatais=(),
            latencia_total_ms=15.0,
        )

        corr = CorrelatorExternoInterno.correlacionar((ep_web,), postura)
        alertas_txt = "\n".join(corr.alertas_hardening)
        self.assertIn("[WEB-VCS-OU-ENV-EXPOSTO]", alertas_txt)
        self.assertIn("[WEB-METRICS-ABERTO]", alertas_txt)
        self.assertIn("[CORRELACAO-WEB-EI]", alertas_txt)
        self.assertIn("[CORRELACAO-WEB-STACK]", alertas_txt)
        self.assertGreaterEqual(corr.risco_score, 0.45)

        mother = MotherMind(db_path=self.db_path, silencioso=True)
        try:
            dossie = DossieServidorAlvo(
                id=None,
                alvo_canonico="127.0.0.1",
                modo_interno="SSH_BATCHMODE",
                host_ssh="127.0.0.1",
                status_externo="OK",
                status_interno="OK",
                superficie_externa=(ep_web,),
                postura_interna=postura,
                correlacao=corr,
                sintese_llm="Síntese web validada.",
                modelo_llm="mothermind",
                risco_score=corr.risco_score,
                paranoia_media=0.1,
                passos_executados=2,
                criado_em="2026-11-23 15:00:00",
            )
            did = mother.salvar_dossie_servidor(dossie)
            lido = mother.obter_dossie_servidor(str(did))
            self.assertIsNotNone(lido)
            assert lido is not None
            self.assertEqual(lido.superficie_externa[0].rotas_web_descobertas, ("/", "/.git/HEAD", "/metrics"))
            self.assertIsNotNone(lido.superficie_externa[0].superficie_web_resumo)

            vault_tmp = os.path.join(self.tmpdir.name, "VaultTest")
            arq_md = exportar_dossie_obsidian_md(lido, pasta_vault=vault_tmp)
            md_txt = arq_md.read_text(encoding="utf-8")
            self.assertIn("## Superfície Web Mapeada (WAHH 2e)", md_txt)
            self.assertIn("/.git/HEAD", md_txt)
            self.assertIn("Hardening SSH / Sysctl / MAC", md_txt)

            proc = ProcessadorSoberanoMotherMind(mother=mother)
            self.assertTrue(proc._eh_comando_cli_sem_barra("dossie", [str(did), "--secao", "web"]))
            self.assertFalse(proc._eh_comando_cli_sem_barra("dossie", [str(did), "tem", "alerta?"]))

            resp_sec = proc.processar_entrada(f"/dossie {did} --secao web")
            self.assertTrue(resp_sec.executado_autonomamente)
            sec_txt = "\n".join(resp_sec.linhas_detalhe)
            self.assertIn("SECAO WEB (WAHH 2e)", sec_txt)
            self.assertIn("/.git/HEAD", sec_txt)

            proc_show = subprocess.run(
                [sys.executable, str(REPO_ROOT / "main.py"), "dossie", "show", str(did), "--secao", "web", "--db", self.db_path],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15.0,
            )
            self.assertEqual(proc_show.returncode, 0, msg=proc_show.stderr)
            self.assertIn("SECAO WEB (WAHH 2e)", proc_show.stdout)
        finally:
            mother.fechar()

    def test_6_e2e_skills_kv_cache_e_analisar_loopback_com_ollama_real(self) -> None:
        """Valida seed de 12 skills no boot, sincronizar_especialidades, ChatML, KV cache e /analisar."""
        class _HandlerWebE2ECiclo008(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def do_GET(self) -> None:
                if self.path == "/":
                    raw = b"<html><title>E2E App</title><body><a href='/painel'>Painel</a></body></html>"
                elif self.path == "/.env":
                    raw = b"DB_PASS=lab_secret\nAPP_ENV=staging\n"
                elif self.path == "/painel":
                    raw = b"<html><body>Painel OK</body></html>"
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Server", "HivemindLabHTTP/1.0")
                self.send_header("Content-Type", "text/html" if self.path != "/.env" else "text/plain")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv_web, porta_web, th_web = self._iniciar_servidor_http(_HandlerWebE2ECiclo008)
        srv_oll, porta_oll, th_oll, estado_oll = self._iniciar_ollama_loopback(porta_alvo_web=porta_web)

        cfg_llm = ConfiguracaoLLM(
            modo=ModoBackendLLM.OLLAMA,
            endpoint_url=f"http://127.0.0.1:{porta_oll}",
            modelo="mothermind",
            timeout_segundos=5.0,
            exigir_disponibilidade=True,
            validar_tags_boot=True,
        )
        mother = MotherMind(db_path=self.db_path, silencioso=True, config_llm=cfg_llm)
        try:
            # 1. Seed inicial do boot preserva exatamente 12 skills canônicas
            self.assertEqual(len(mother.skill_registry.listar_skills()), 12)

            # 2. Sincronização de especialidades adiciona 4 skills analise_web + exporta ChatML
            academia = AcademiaReconMotherMind(mother=mother)
            sync_res = academia.sincronizar_ambiente()
            self.assertEqual(sync_res["skills_especialidades_sincronizadas"], 4)
            web_skills = mother.skill_registry.buscar_por_categoria("analise_web", limite=10)
            self.assertEqual(len(web_skills), 4)

            chatml_path = os.path.join(self.tmpdir.name, "ciclo008_chatml.jsonl")
            qtd_chatml = academia.exportar_dataset_chatml(chatml_path)
            self.assertGreaterEqual(qtd_chatml, 10)
            chatml_txt = Path(chatml_path).read_text(encoding="utf-8")
            self.assertIn("web_mapeamento_superficie_wahh2e", chatml_txt)

            # 3. KV cache estático permanece byte-idêntico
            proc = ProcessadorSoberanoMotherMind(mother=mother)
            sys_a = proc._construir_system_prompt_react(linhas_estado=("A",), escopo_pinado=frozenset({"127.0.0.1"}), k_max=4)
            sys_b = proc._construir_system_prompt_react(linhas_estado=("B", "C"), escopo_pinado=frozenset({"10.0.0.1"}), k_max=10)
            self.assertEqual(sys_a, sys_b)
            self.assertIn('"probes_internas": []', sys_a)

            # 4. Garante que tcp_sonda existe no TerminalToolHarness (ou usa python loopback se ausente)
            if "tcp_sonda" not in {f.nome for f in mother.terminal_harness.listar_ferramentas()}:
                mother.terminal_harness.verificar_catalogo_inicial_rapido()

            # 5. Wordlist customizada e execução E2E /analisar 127.0.0.1
            wl_path = os.path.join(self.tmpdir.name, "rotas_wl.txt")
            Path(wl_path).write_text("/painel\n# comentario\n", encoding="utf-8")

            self.assertTrue(proc._eh_comando_cli_sem_barra("analisar", ["127.0.0.1", "--web-wordlist", wl_path]))
            resp = proc.processar_entrada(f"/analisar 127.0.0.1 --web-wordlist {wl_path}")
            self.assertTrue(resp.executado_autonomamente)

            dossies = mother.listar_dossies_servidor(limite=5)
            self.assertGreaterEqual(len(dossies), 1)
            ultimo = dossies[0]
            ep0 = next((e for e in ultimo.superficie_externa if int(e.porta) == porta_web), None)
            self.assertIsNotNone(ep0, msg=f"Endpoints salvos: {ultimo.superficie_externa}")
            assert ep0 is not None
            self.assertIsNotNone(ep0.superficie_web_resumo)
            self.assertIn("/.env", ep0.rotas_web_descobertas)
            self.assertTrue(any("[WEB-VCS-OU-ENV-EXPOSTO]" in a for a in ep0.achados_seguranca))
            self.assertTrue(any("SUPERFICIE_WEB:" in p for p in estado_oll["prompts_usuario"]))

            # 6. Modo --sem-web via /analisar não executa coleta web
            estado_oll["turnos"] = 0
            resp_sem_web = proc.processar_entrada("/analisar 127.0.0.1 --sem-web")
            self.assertTrue(resp_sem_web.executado_autonomamente)
            dos_sem = mother.listar_dossies_servidor(limite=5)[0]
            ep_sem = next((e for e in dos_sem.superficie_externa if int(e.porta) == porta_web), None)
            self.assertIsNotNone(ep_sem)
            assert ep_sem is not None
            self.assertIsNone(ep_sem.superficie_web_resumo)

            # 7. Linguagem natural 'analise rapida' ativa modo RAPIDA
            estado_oll["turnos"] = 0
            resp_rap_nl = proc.executar_plano_cognitivo_multipasso(
                texto_operador="faca analise rapida em 127.0.0.1",
                escopo_extra=("127.0.0.1",),
                auditoria_completa_servidor=True,
            )
            self.assertTrue(resp_rap_nl.executado_autonomamente)
            dos_rap = mother.listar_dossies_servidor(limite=5)[0]
            ep_rap = next((e for e in dos_rap.superficie_externa if int(e.porta) == porta_web), None)
            self.assertIsNotNone(ep_rap)
            assert ep_rap is not None
            self.assertIsNotNone(ep_rap.superficie_web_resumo)
            assert ep_rap.superficie_web_resumo is not None
            self.assertEqual(ep_rap.superficie_web_resumo.get("modo_execucao"), MODO_WEB_RAPIDA)

            # 8. AcademiaRecon missao 'mapeamento_web'
            estado_oll["turnos"] = 0
            res_acad_web = academia.executar_missao("mapeamento_web", alvo="127.0.0.1")
            self.assertTrue(res_acad_web["sucesso"])
        finally:
            mother.fechar()
            self._encerrar_servidor_http(srv_oll, th_oll)
            self._encerrar_servidor_http(srv_web, th_web)


if __name__ == "__main__":
    unittest.main()
