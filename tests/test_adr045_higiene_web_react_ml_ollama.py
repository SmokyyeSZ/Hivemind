"""
Testes zero-mocks da ADR-045 — Higiene Web, Alinhamento ReAct/ML e Reuso de Modelo Ollama.

Cobre de ponta a ponta (100% Python stdlib, servidores HTTP reais em 127.0.0.1,
SQLite WAL real em diretório temporário e CLI/subprocesso real):
1. Higiene do `fluxo_profundo` (`Core/analisador_fluxo_web.py` + `Core/analise_web_superficie.py`):
   - Ignora respostas HTTP 404/410 em `paginas_analisadas`, referências e parâmetros;
   - Exclui IP/host canônico do próprio alvo em `[WEB-REF-INTERNA]` preservando IPs RFC1918
     distintos e loopback quando o alvo não é loopback;
   - Filtra domínios externos em `[WEB-PARAM-SENSIVEL]` mantendo rotas relativas e mesmo host.
2. Escopo de porta isolada explícito + `[ANTI-DUPLICATA]` pós-reescrita (`Core/console_soberano.py`):
   - Contexto inicial ReAct explicita trava de porta sem alterar `_construir_system_prompt_react()`;
   - Reescrita de `nmap -p-` para `-sV -p <porta>` dispara `[ANTI-DUPLICATA]` antes de executar
     subprocesso redundante e orienta avanço para descoberta web.
3. Higiene de `evidencias_novas` e recompensas da Tríade ML:
   - `curl` com `HTTP 404 Not Found` retorna `evidencias_novas == 0`, `r_yuki <= 0`, `r_nythral <= 0`;
   - Deduplicação real de sessão: `nmap` repetido com mesmo serviço/versão retorna `evidencias_novas == 0`
     e recompensas não-positivas.
4. Priorização de descoberta web antes de `validador_ofensivo` + visibilidade de superfície no ReAct:
   - Com 0 rotas web mapeadas, Yuki bloqueia/relega `validacao_ofensiva_controlada` abaixo de
     `mapeamento_web_wahh2e` / `fuzzing_web_wordlist` mesmo após treino intenso no MLP;
   - Leitura HTTP de `/` e `/robots.txt` extrai `<title>` e entradas `Disallow:`, atualiza
     `rotas_web_descobertas`, emite `[SUPERFICIE_HTTP_OBSERVADA]` e libera `validacao_ofensiva_controlada`.
5. Reuso do modelo já carregado no `SintetizadorSondasOllama` (`Core/validacao_controlada.py`):
   - Prioridade: override explícito (`env`/`explicito`) > `modelo_sessao_ativo` > `/api/ps` (`api_ps_carregado`)
     > `/api/tags` (`api_tags_leve`), registrando `origem_modelo` em `trace_sintetizador` e preservando
     `_SYSTEM_PROMPT_SINTESE` e orçamento `<= 2490` chars.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.analisador_fluxo_web import AnalisadorFluxoWebPassivo
from Core.analisador_servidor import EndpointExterno
from Core.analise_web_superficie import (
    MODO_WEB_RAPIDA,
    analisar_superficie_web_alvo,
)
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.coordenador_triade_ml import CoordenadorTriadeML
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM
from Core.ml_murphy_opsec import MotorMLOpsecMurphy
from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
from Core.ml_yuki_taticas import EstadoSituacionalAlvo, MotorMLTaticasYuki
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import (
    MAX_PROMPT_SINTETIZADOR_CHARS,
    SintetizadorSondasOllama,
    consultar_modelos_carregados_ollama,
    selecionar_modelo_leve_ollama,
)
from mother import MotherMind


class _ServidorHTTPApacheSimulado:
    """Servidor HTTP real em loopback reproduzindo Apache 2.4.18 com 404, rodapé e links externos."""

    def __init__(self) -> None:
        self.reqs: List[str] = []
        reqs_ref = self.reqs
        self_ref = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                self.close_connection = True
                caminho = str(self.path or "/")
                reqs_ref.append(caminho)
                porta_local = int(self_ref.porta)
                if caminho == "/":
                    html_doc = (
                        "<!DOCTYPE html><html><head><title>Apache2 Ubuntu Default Page</title></head><body>"
                        "<h1>It works!</h1>"
                        '<a href="http://manpages.debian.org/cgi-bin/man.cgi?query=apache2">Manpages</a>'
                        '<a href="https://docs.externo.example/search?token=ext123&amp;id=9">Docs Externas</a>'
                        '<a href="/busca?query=interna">Busca Local</a>'
                        f'<a href="http://127.0.0.1:{porta_local}/conta?id=42">Conta Mesmo Host</a>'
                        "<!-- backend interno 10.99.88.77:6379 -->"
                        f"<address>Apache/2.4.18 (Ubuntu) Server at 127.0.0.1 Port {porta_local}</address>"
                        "</body></html>"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Server", "Apache/2.4.18 (Ubuntu)")
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html_doc)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(html_doc)
                    return

                if caminho == "/robots.txt":
                    rb = b"User-agent: *\nDisallow: /openemr-5_0_1_3\nDisallow: /painel-interno\n"
                    self.send_response(200)
                    self.send_header("Server", "Apache/2.4.18 (Ubuntu)")
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(rb)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(rb)
                    return

                if caminho == "/openemr-5_0_1_3":
                    pg = b"<html><head><title>OpenEMR Login</title></head><body>OK</body></html>"
                    self.send_response(200)
                    self.send_header("Server", "Apache/2.4.18 (Ubuntu)")
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(pg)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(pg)
                    return

                # 404 realista estilo Apache com rodapé repetindo IP do próprio servidor e link externo
                html_404 = (
                    "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">"
                    "<html><head><title>404 Not Found</title></head><body>"
                    "<h1>Not Found</h1>"
                    f"<p>The requested URL {caminho} was not found on this server.</p>"
                    '<a href="http://manpages.debian.org/cgi-bin/man.cgi?query=404help">Help</a>'
                    f"<hr><address>Apache/2.4.18 (Ubuntu) Server at 127.0.0.1 Port {porta_local}</address>"
                    "</body></html>"
                ).encode("utf-8")
                self.send_response(404)
                self.send_header("Server", "Apache/2.4.18 (Ubuntu)")
                self.send_header("Content-Type", "text/html; charset=iso-8859-1")
                self.send_header("Content-Length", str(len(html_404)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(html_404)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._thr = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)

    def __enter__(self) -> "_ServidorHTTPApacheSimulado":
        self._thr.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thr.join(timeout=3.0)


class _ServidorOllamaPSLoopback:
    """Servidor HTTP local real simulando `/api/ps`, `/api/tags` e `/api/chat` do Ollama."""

    def __init__(self, *, modelos_ps: Sequence[Dict[str, Any]] = ()) -> None:
        self.modelos_ps: List[Dict[str, Any]] = list(modelos_ps)
        self.ps_reqs: int = 0
        self.tags_reqs: int = 0
        self.chat_payloads: List[Dict[str, Any]] = []
        srv_ref = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                self.close_connection = True
                if self.path.startswith("/api/ps"):
                    srv_ref.ps_reqs += 1
                    body = json.dumps({"models": srv_ref.modelos_ps}).encode("utf-8")
                    self.send_response(200)
                elif self.path.startswith("/api/tags"):
                    srv_ref.tags_reqs += 1
                    body = json.dumps(
                        {
                            "models": [
                                {"name": "mothermind:latest", "size": 4_900_000_000},
                                {"name": "qwen2.5-coder:3b", "size": 1_930_000_000},
                            ]
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                else:
                    body = b"{}"
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                self.close_connection = True
                tam = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(tam).decode("utf-8", errors="replace") if tam > 0 else "{}"
                payload = json.loads(raw) if raw else {}
                srv_ref.chat_payloads.append(payload)
                resp_json = {
                    "sondas": [
                        {
                            "id": "adr045_api_verif",
                            "descricao": "Verifica rota real de status JSON",
                            "categoria_evidencia": "POC_VALIDADA",
                            "vetor": "api_json_verificado",
                            "metodo": "GET",
                            "path_template": "/api/status",
                            "headers": {"Accept": "application/json"},
                            "criterios": {
                                "status_esperado": [200],
                                "content_type_esperado": "application/json",
                                "regex_corpo": '"status"\\s*:',
                                "exigir_diferenca_soft404": True,
                            },
                        }
                    ]
                }
                envelope = json.dumps(
                    {"message": {"role": "assistant", "content": json.dumps(resp_json, separators=(",", ":"))}},
                    ensure_ascii=False,
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(envelope)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(envelope)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._thr = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)

    def __enter__(self) -> "_ServidorOllamaPSLoopback":
        self._thr.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thr.join(timeout=3.0)


class _ServidorOllamaReActLoopback:
    """Servidor HTTP local real simulando `/api/tags`, `/api/ps` e `/api/chat` para o loop ReAct."""

    def __init__(self, respostas: Sequence[Dict[str, Any]], *, modelo: str = "mothermind:latest") -> None:
        self._respostas = list(respostas)
        self.modelo = modelo
        self.chamadas_chat: List[Dict[str, Any]] = []
        srv_ref = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                self.close_connection = True
                if self.path.startswith("/api/tags"):
                    body = json.dumps(
                        {"models": [{"name": srv_ref.modelo, "size": 4_900_000_000}]}
                    ).encode("utf-8")
                    self.send_response(200)
                elif self.path.startswith("/api/ps"):
                    body = json.dumps(
                        {"models": [{"name": srv_ref.modelo, "size": 4_900_000_000}]}
                    ).encode("utf-8")
                    self.send_response(200)
                else:
                    body = b"{}"
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                self.close_connection = True
                tam = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(tam).decode("utf-8", errors="replace") if tam > 0 else "{}"
                payload = json.loads(raw) if raw else {}
                srv_ref.chamadas_chat.append(payload)
                resp_obj = (
                    dict(srv_ref._respostas.pop(0))
                    if srv_ref._respostas
                    else {"modo": "CONCLUIDO", "resposta_final": "Missao concluida.", "deseja_mais_passos": False}
                )
                envelope = json.dumps(
                    {
                        "message": {
                            "role": "assistant",
                            "content": json.dumps(resp_obj, ensure_ascii=False),
                        }
                    },
                    ensure_ascii=False,
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(envelope)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(envelope)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self.endpoint_url = f"http://127.0.0.1:{self.porta}"
        self._thr = threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)

    def __enter__(self) -> "_ServidorOllamaReActLoopback":
        self._thr.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thr.join(timeout=3.0)


def _criar_script_cli_executavel(diretorio: Path, nome: str, codigo: str) -> Path:
    arq = diretorio / nome
    arq.write_text("#!/usr/bin/env python3\n" + codigo.lstrip(), encoding="utf-8")
    arq.chmod(arq.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return arq


class TestADR045HigieneWebReActMLOllama(unittest.TestCase):
    """Validação integral zero-mocks dos 5 entregáveis da ADR-045."""

    def test_01_higiene_fluxo_profundo_404_alvo_proprio_e_links_externos(self) -> None:
        # 1a. Teste unitário direto com alvo remoto RFC1918 (cenário Simple CTF 10.65.176.80:80)
        analisador = AnalisadorFluxoWebPassivo(alvo_host="10.65.176.80", porta_alvo=80)
        for idx in range(10):
            analisador.alimentar_resposta(
                caminho=f"/inexistente_{idx}",
                status_http=404,
                content_type="text/html; charset=iso-8859-1",
                corpo_texto=(
                    '<html><body><a href="http://manpages.debian.org/cgi-bin/man.cgi?query=404">x</a>'
                    "<address>Apache/2.4.18 (Ubuntu) Server at 10.65.176.80 Port 80</address></body></html>"
                ),
            )
        analisador.alimentar_resposta(
            caminho="/removida",
            status_http=410,
            content_type="text/html",
            corpo_texto="<html><body>Gone at 10.65.176.80</body></html>",
        )
        rel_vazio = analisador.consolidar()
        self.assertEqual(rel_vazio.paginas_analisadas, 0)
        self.assertEqual(rel_vazio.referencias_loopback_ou_internas, ())
        self.assertEqual(rel_vazio.parametros_entrada, ())

        # Alimenta resposta 200 válida contendo: próprio IP, link externo, link relativo, link mesmo host e IPs internos distintos
        analisador.alimentar_resposta(
            caminho="/",
            status_http=200,
            content_type="text/html; charset=utf-8",
            corpo_texto=(
                "<html><body>"
                '<a href="http://manpages.debian.org/cgi-bin/man.cgi?query=apache2">manual</a>'
                '<a href="//cdn.externo.net/lib?token=abc">cdn</a>'
                '<a href="/pesquisa?query=local">busca</a>'
                '<a href="http://10.65.176.80/conta?id=10">conta</a>'
                "<!-- upstream 10.65.176.99:5432 e loopback 127.0.0.1:6379 / localhost / ::1 -->"
                "<address>Apache/2.4.18 (Ubuntu) Server at 10.65.176.80 Port 80</address>"
                "</body></html>"
            ),
        )
        rel = analisador.consolidar()
        self.assertEqual(rel.paginas_analisadas, 1)

        refs = list(rel.referencias_loopback_ou_internas)
        self.assertFalse(
            any("10.65.176.80" in r for r in refs),
            msg=f"Próprio IP do alvo vazou em [WEB-REF-INTERNA]: {refs}",
        )
        self.assertTrue(any("10.65.176.99:5432" in r for r in refs), msg=f"IP interno distinto faltando: {refs}")
        self.assertTrue(any("127.0.0.1:6379" in r for r in refs), msg=f"Loopback faltando para alvo remoto: {refs}")
        self.assertTrue(any("localhost" in r for r in refs), msg=f"localhost faltando para alvo remoto: {refs}")
        self.assertTrue(any("::1" in r for r in refs), msg=f"::1 faltando para alvo remoto: {refs}")

        rotas_params = [p.rota_destino for p in rel.parametros_entrada]
        self.assertFalse(
            any("manpages.debian.org" in rp or "cdn.externo.net" in rp for rp in rotas_params),
            msg=f"Link externo contaminou parametros_entrada: {rel.parametros_entrada}",
        )
        self.assertIn("/pesquisa", rotas_params)
        self.assertIn("http://10.65.176.80/conta", rotas_params)

        # 1b. Teste ponta a ponta contra servidor HTTP real em 127.0.0.1 com várias rotas 404
        with _ServidorHTTPApacheSimulado() as srv:
            with tempfile.TemporaryDirectory(prefix="hm_adr045_t01_") as tmp:
                gw = GerenciadorSQLiteWAL(os.path.join(tmp, "policy.db"))
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome=f"allow_web_adr045_{srv.porta}",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(srv.porta,),
                        ferramentas=("web_sonda",),
                    )
                    resumo = analisar_superficie_web_alvo(
                        "127.0.0.1",
                        srv.porta,
                        usar_tls=False,
                        modo_web=MODO_WEB_RAPIDA,
                        policy_engine=pe,
                        max_rotas_override=12,
                        profundidade_override=1,
                        timeout_s=2.0,
                    )
                finally:
                    gw.fechar()

            self.assertGreaterEqual(resumo.rotas_testadas, 6)
            fp = resumo.fluxo_profundo
            self.assertIsInstance(fp, dict)
            assert fp is not None
            # Páginas 404 NÃO devem entrar em paginas_analisadas (apenas /, /robots.txt, /openemr-5_0_1_3)
            self.assertLessEqual(int(fp["paginas_analisadas"]), 3)
            self.assertGreaterEqual(int(fp["paginas_analisadas"]), 2)

            refs_e2e = list(fp["referencias_loopback_ou_internas"])
            self.assertTrue(any("10.99.88.77:6379" in r for r in refs_e2e))
            self.assertFalse(
                any(r.endswith(": 127.0.0.1") or f"127.0.0.1:{srv.porta}" in r for r in refs_e2e),
                msg=f"Próprio servidor 127.0.0.1 vazou no rodapé Apache: {refs_e2e}",
            )

            params_e2e = list(fp["parametros_entrada"])
            self.assertFalse(
                any("manpages.debian.org" in str(p.get("rota_destino", "")) or "docs.externo.example" in str(p.get("rota_destino", "")) for p in params_e2e),
                msg=f"Domínios externos vazaram em parametros_entrada: {params_e2e}",
            )
            self.assertTrue(any(p.get("nome") == "query" and p.get("rota_destino") == "/busca" for p in params_e2e))
            self.assertTrue(any(p.get("nome") == "id" and "/conta" in str(p.get("rota_destino", "")) for p in params_e2e))

    def test_02_porta_isolada_no_contexto_e_anti_duplicata_pos_reescrita(self) -> None:
        # Invariante do system prompt preservado intacto (ADR-008/040/043)
        sys_prompt = ProcessadorSoberanoMotherMind._construir_system_prompt_react(None)
        self.assertEqual(len(sys_prompt), 1666)
        self.assertEqual(
            hashlib.sha256(sys_prompt.encode("utf-8")).hexdigest(),
            "2d20aa393ec87176ae63ab3135b63d7a4e444f3f1570c22dd4d65a776dcbd2e4",
        )

        # Contexto inicial ReAct explicita trava de porta isolada
        msg_ini = ProcessadorSoberanoMotherMind._construir_mensagem_inicial_react(
            texto_operador="analise 127.0.0.1:8080",
            escopo_pinado=frozenset({"127.0.0.1"}),
            auditoria_completa=True,
            porta_alvo_explicita=8080,
        )
        self.assertIn("TRAVA DE PORTA ISOLADA", msg_ini)
        self.assertIn("8080/tcp", msg_ini)
        self.assertIn("NAO sugira nmap -p-", msg_ini)

        # Loop ReAct real com nmap reescrito (-p- -> -sV -p 8080) bloqueado por [ANTI-DUPLICATA]
        with tempfile.TemporaryDirectory(prefix="hm_adr045_t02_") as tmp:
            tmp_p = Path(tmp)
            db_path = str(tmp_p / "hivemind_t02.db")
            contador_path = tmp_p / "nmap_exec_count.txt"
            script_nmap = _criar_script_cli_executavel(
                tmp_p,
                "nmap_lab_bin.py",
                f"""
import pathlib, sys
if "--help" in sys.argv:
    print("Usage: nmap [Options] target")
    print("  -sV: Probe open ports to determine service/version info")
    print("  -sT: TCP connect scan")
    print("  -Pn: Treat all hosts as online")
    print("  -p <port ranges>: Only scan specified ports")
    print("  --max-retries <tries>: Caps number of port scan probe retransmissions")
    print("  --min-rate <number>: Send packets no slower than <number> per second")
    sys.exit(0)
p = pathlib.Path({str(contador_path)!r})
n = int(p.read_text(encoding="utf-8").strip()) if p.exists() else 0
p.write_text(str(n + 1), encoding="utf-8")
print("Starting Nmap 7.95")
print("Nmap scan report for 127.0.0.1")
print("PORT     STATE SERVICE VERSION")
print("8080/tcp open  http    Apache httpd 2.4.18 ((Ubuntu))")
""",
            )
            respostas_react = [
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": ["-sV", "-p", "8080"],
                    "alvo_recurso": "127.0.0.1",
                    "porta": 8080,
                    "dominio": "cli",
                    "deseja_mais_passos": True,
                    "justificativa": "Identificar servico na porta 8080",
                },
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": ["-sT", "-Pn", "-p-", "--max-retries", "1", "--min-rate", "500"],
                    "alvo_recurso": "127.0.0.1",
                    "porta": None,
                    "dominio": "cli",
                    "deseja_mais_passos": True,
                    "justificativa": "Tentar varredura completa -p- redundante",
                },
                {
                    "modo": "CONCLUIDO",
                    "resposta_final": "Varredura encerrada apos aviso anti-duplicata.",
                    "deseja_mais_passos": False,
                },
            ]
            with _ServidorOllamaReActLoopback(respostas_react) as ollama:
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=ollama.endpoint_url,
                    modelo="mothermind:latest",
                    exigir_disponibilidade=True,
                    validar_tags_boot=True,
                )
                mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
                try:
                    mother.policy_engine.criar_regra(
                        nome="allow_adr045_t02",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(8080,),
                        ferramentas=("nmap", "curl", "web_sonda"),
                    )
                    mother.terminal_harness.registrar_ferramenta(
                        nome="nmap",
                        binario=str(script_nmap),
                        usar_help=True,
                    )
                    proc = ProcessadorSoberanoMotherMind(mother)
                    resp = proc.executar_plano_cognitivo_multipasso(
                        "analise 127.0.0.1:8080",
                        k_max=4,
                        auditoria_completa_servidor=True,
                        porta_alvo_explicita=8080,
                        modo_web="DESATIVADA",
                    )
                    self.assertEqual(
                        int(contador_path.read_text(encoding="utf-8").strip()),
                        1,
                        msg="nmap pós-reescrita deveria ter sido bloqueado por [ANTI-DUPLICATA] antes de rodar 2x.",
                    )
                    det_txt = "\n".join(resp.linhas_detalhe)
                    self.assertIn("[ANTI-DUPLICATA]", det_txt)
                    self.assertIn("curl", det_txt)
                    self.assertNotIn("ex.: nmap -sT -Pn -p-", det_txt)
                    # Prompt entregue no Passo 1 explicitou a trava de porta isolada
                    msgs_p1 = "\n".join(str(m.get("content", "")) for m in ollama.chamadas_chat[0]["messages"])
                    self.assertIn("TRAVA DE PORTA ISOLADA", msgs_p1)
                    # Prompt entregue no Passo 3 após veto [ANTI-DUPLICATA] trouxe orientação web
                    msgs_p3 = "\n".join(str(m.get("content", "")) for m in ollama.chamadas_chat[2]["messages"])
                    self.assertIn("[ANTI-DUPLICATA]", msgs_p3)
                    self.assertIn("[ATUALIZACAO_TRIADE_ML]", msgs_p3)
                finally:
                    mother.fechar()

    def test_03_evidencias_novas_http_404_e_dedup_sessao_recompensas_ml(self) -> None:
        # 3a. HTTP 404 do curl não produz evidências novas nem recompensa positiva
        stdout_404 = (
            "HTTP/1.1 404 Not Found\r\n"
            "Date: Sun, 13 Dec 2026 19:06:33 GMT\r\n"
            "Server: Apache/2.4.18 (Ubuntu)\r\n"
            "Content-Type: text/html; charset=iso-8859-1\r\n"
            "\r\n"
            "<html><head><title>404 Not Found</title></head><body>Not Found</body></html>"
        )
        info_404 = ProcessadorSoberanoMotherMind._analisar_resposta_http_cli(
            "curl",
            stdout_404,
            ("-s", "-S", "-i", "-m", "5", "http://10.65.176.80/static/app.js"),
        )
        self.assertTrue(info_404["eh_http_404_sem_evidencia"])
        self.assertEqual(info_404["status_http"], 404)

        eps_curl_404: Dict[Tuple[str, int], EndpointExterno] = {}
        ProcessadorSoberanoMotherMind._acumular_endpoints_externos(
            eps_curl_404,
            "curl",
            stdout_404,
            80,
            args_exec=("-s", "-S", "-i", "-m", "5", "http://10.65.176.80/static/app.js"),
        )
        self.assertEqual(eps_curl_404, {})

        n_open_404, n_filt_404, n_ban_404 = ProcessadorSoberanoMotherMind._contabilizar_evidencias_ineditas_passo(
            {},
            {
                ("tcp", 80): EndpointExterno(
                    proto="tcp",
                    porta=80,
                    servico="http",
                    versao="Apache/2.4.18 (Ubuntu)",
                    banner="HTTP/1.1 404 Not Found",
                    origem_ferramenta="curl",
                )
            },
            http_404_sem_evidencia=True,
        )
        self.assertEqual((n_open_404, n_filt_404, n_ban_404), (0, 0, 0))

        # 3b. Deduplicação real de evidências em sessão para nmap repetido
        stdout_nmap = (
            "Nmap scan report for 10.65.176.80\n"
            "PORT   STATE SERVICE VERSION\n"
            "80/tcp open  http    Apache httpd 2.4.18 ((Ubuntu))\n"
        )
        eps_p1: Dict[Tuple[str, int], EndpointExterno] = {}
        ProcessadorSoberanoMotherMind._acumular_endpoints_externos(eps_p1, "nmap", stdout_nmap, 80)
        o1, f1, b1 = ProcessadorSoberanoMotherMind._contabilizar_evidencias_ineditas_passo({}, eps_p1)
        self.assertEqual((o1, f1, b1), (1, 0, 1))

        eps_p2: Dict[Tuple[str, int], EndpointExterno] = {}
        ProcessadorSoberanoMotherMind._acumular_endpoints_externos(eps_p2, "nmap", stdout_nmap, 80)
        o2, f2, b2 = ProcessadorSoberanoMotherMind._contabilizar_evidencias_ineditas_passo(eps_p1, eps_p2)
        self.assertEqual((o2, f2, b2), (0, 0, 0))

        # 3c. Recompensas reais na Tríade ML (Yuki + Nythral) sobre SQLite WAL real
        with tempfile.TemporaryDirectory(prefix="hm_adr045_t03_") as tmp:
            gw = GerenciadorSQLiteWAL(os.path.join(tmp, "triade_t03.db"))
            try:
                yuki = MotorMLTaticasYuki(db_gateway=gw)
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                murp = MotorMLOpsecMurphy(db_gateway=gw)

                class _Holder:
                    pass

                h = _Holder()
                h.yuki = type("_Y", (), {"ml_taticas": yuki})()
                h.nythral = type("_N", (), {"ml_ferramentas": nyth})()
                h.murphy = type("_M", (), {"ml_opsec": murp})()
                coord = CoordenadorTriadeML(h)

                est, ctx = coord.construir_estado_e_contexto(
                    alvo_missao="10.65.176.80",
                    mapa_endpoints_ext=eps_p1,
                    tatica_anterior="enumeracao_servicos_versao",
                    taticas_executadas=("enumeracao_servicos_versao",),
                    porta_alvo_explicita=80,
                )
                fb_404 = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="curl",
                    args_usados=("-s", "-S", "-i", "-m", "5", "http://10.65.176.80/static/app.js"),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=120.0,
                    novos_banners_ou_rotas=1,  # Mesmo se passado >0, http_erro_404 zera
                    http_erro_404=True,
                )
                self.assertEqual(int(fb_404["detalhes"]["evidencias_novas"]), 0)
                self.assertLessEqual(float(fb_404["r_yuki"]), 0.0)
                self.assertLessEqual(float(fb_404["r_nythral"]), 0.0)

                fb_nmap_dup = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="nmap",
                    args_usados=("-sT", "-Pn", "-sV", "-p", "80", "10.65.176.80"),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=500.0,
                    novas_portas_open=o2,
                    novas_portas_filtered=f2,
                    novos_banners_ou_rotas=b2,
                )
                self.assertEqual(int(fb_nmap_dup["detalhes"]["evidencias_novas"]), 0)
                self.assertLessEqual(float(fb_nmap_dup["r_yuki"]), 0.0)
                self.assertLessEqual(float(fb_nmap_dup["r_nythral"]), 0.0)
            finally:
                gw.fechar()

    def test_04_priorizacao_descoberta_web_antes_validador_e_superficie_react(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr045_t04_") as tmp:
            gw = GerenciadorSQLiteWAL(os.path.join(tmp, "triade_t04.db"))
            try:
                yuki = MotorMLTaticasYuki(db_gateway=gw)
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                murp = MotorMLOpsecMurphy(db_gateway=gw)

                # Treina MLP intensamente em validacao_ofensiva_controlada (simulando histórico maduro do Simple CTF)
                est_treino = EstadoSituacionalAlvo(
                    tem_ip_alvo=1.0,
                    portas_abertas_norm=0.1,
                    tem_http=1.0,
                    postura_red=1.0,
                    fase_ext_feita=1.0,
                    tem_superficie_web_mapeada=True,
                )
                for _ in range(30):
                    yuki.registrar_episodio(
                        est_treino,
                        "validacao_ofensiva_controlada",
                        recompensa=0.95,
                        tatica_anterior="enumeracao_servicos_versao",
                    )
                self.assertGreaterEqual(yuki.obter_peso_mlp(), 0.65)

                class _Holder:
                    pass

                h = _Holder()
                h.yuki = type("_Y", (), {"ml_taticas": yuki})()
                h.nythral = type("_N", (), {"ml_ferramentas": nyth})()
                h.murphy = type("_M", (), {"ml_opsec": murp})()
                coord = CoordenadorTriadeML(h)

                # Fase A: apenas porta 80 descoberta pelo nmap, ZERO rotas web mapeadas
                mapa_sem_rotas: Dict[Tuple[str, int], EndpointExterno] = {
                    ("tcp", 80): EndpointExterno(
                        proto="tcp",
                        porta=80,
                        servico="http",
                        versao="Apache httpd 2.4.18 ((Ubuntu))",
                        banner="Apache httpd 2.4.18 ((Ubuntu))",
                        origem_ferramenta="nmap",
                        estado_porta="open",
                    )
                }
                est_a, ctx_a = coord.construir_estado_e_contexto(
                    alvo_missao="10.65.176.80",
                    mapa_endpoints_ext=mapa_sem_rotas,
                    tatica_anterior="enumeracao_servicos_versao",
                    taticas_executadas=("enumeracao_servicos_versao",),
                    porta_alvo_explicita=80,
                )
                self.assertFalse(est_a.tem_superficie_web_mapeada)
                self.assertTrue(est_a.escopo_porta_isolada)

                recs_a, evitar_a = yuki.recomendar_taticas(est_a, top_k=3)
                ids_a = [r.tatica_id for r in recs_a]
                self.assertTrue(ids_a)
                self.assertIn(ids_a[0], ("mapeamento_web_wahh2e", "fuzzing_web_wordlist"))
                self.assertNotIn("validacao_ofensiva_controlada", ids_a)
                self.assertIn("validacao_ofensiva_controlada:sem_superficie_web_mapeada", evitar_a)
                self.assertIn("recon_portas_ocultas_full:porta_isolada", evitar_a)

                brief_a, payload_a = coord.gerar_briefing_compacto(
                    est_a, ctx_a, alvo_missao="10.65.176.80", top_k=3
                )
                self.assertIn("mapeamento_web_wahh2e", brief_a)
                ny_curl = [n for n in payload_a["nythral"] if n["ferramenta"] == "curl"]
                self.assertTrue(ny_curl)
                self.assertIn(
                    ny_curl[0]["receita_id"],
                    ("curl:headers_http", "curl:cabecalhos_http", "curl:robots_e_corpo"),
                )

                # Fase B: curl lê `/` e `/robots.txt` -> título e Disallow ficam visíveis e liberam validação
                stdout_raiz = (
                    "HTTP/1.1 200 OK\r\n"
                    "Server: Apache/2.4.18 (Ubuntu)\r\n"
                    "Content-Type: text/html; charset=utf-8\r\n\r\n"
                    "<html><head><title>Apache2 Ubuntu Default Page</title></head><body>It works</body></html>"
                )
                stdout_robots = (
                    "HTTP/1.1 200 OK\r\n"
                    "Server: Apache/2.4.18 (Ubuntu)\r\n"
                    "Content-Type: text/plain\r\n\r\n"
                    "User-agent: *\nDisallow: /openemr-5_0_1_3\nDisallow: /simple\n"
                )
                info_raiz = ProcessadorSoberanoMotherMind._analisar_resposta_http_cli(
                    "curl", stdout_raiz, ("-s", "-S", "-i", "http://10.65.176.80/")
                )
                info_rb = ProcessadorSoberanoMotherMind._analisar_resposta_http_cli(
                    "curl", stdout_robots, ("-s", "-S", "-i", "http://10.65.176.80/robots.txt")
                )
                self.assertEqual(info_raiz["titulo_html"], "Apache2 Ubuntu Default Page")
                self.assertIn("/openemr-5_0_1_3", info_rb["rotas_robots"])
                self.assertIn("/simple", info_rb["rotas_robots"])

                mapa_com_rotas = dict(mapa_sem_rotas)
                ProcessadorSoberanoMotherMind._acumular_endpoints_externos(
                    mapa_com_rotas, "curl", stdout_raiz, 80, args_exec=("-i", "http://10.65.176.80/")
                )
                ProcessadorSoberanoMotherMind._acumular_endpoints_externos(
                    mapa_com_rotas, "curl", stdout_robots, 80, args_exec=("-i", "http://10.65.176.80/robots.txt")
                )
                rotas_ep = mapa_com_rotas[("tcp", 80)].rotas_web_descobertas
                self.assertIn("/", rotas_ep)
                self.assertIn("/robots.txt", rotas_ep)
                self.assertIn("/openemr-5_0_1_3", rotas_ep)

                resumo_raiz = ProcessadorSoberanoMotherMind._formatar_resumo_superficie_http_passo(info_raiz, ("/",))
                resumo_rb = ProcessadorSoberanoMotherMind._formatar_resumo_superficie_http_passo(
                    info_rb, ("/robots.txt", "/openemr-5_0_1_3", "/simple")
                )
                self.assertIn("[SUPERFICIE_HTTP_OBSERVADA]", resumo_raiz)
                self.assertIn("Apache2 Ubuntu Default Page", resumo_raiz)
                self.assertIn("[SUPERFICIE_HTTP_OBSERVADA]", resumo_rb)
                self.assertIn("/openemr-5_0_1_3", resumo_rb)

                est_b, _ = coord.construir_estado_e_contexto(
                    alvo_missao="10.65.176.80",
                    mapa_endpoints_ext=mapa_com_rotas,
                    tatica_anterior="mapeamento_web_wahh2e",
                    taticas_executadas=("enumeracao_servicos_versao", "mapeamento_web_wahh2e"),
                    porta_alvo_explicita=80,
                )
                self.assertTrue(est_b.tem_superficie_web_mapeada)
                recs_b, evitar_b = yuki.recomendar_taticas(est_b, top_k=3)
                self.assertIn("validacao_ofensiva_controlada", [r.tatica_id for r in recs_b])
                self.assertNotIn("validacao_ofensiva_controlada:sem_superficie_web_mapeada", evitar_b)
            finally:
                gw.fechar()

    def test_05_reuso_modelo_ollama_sessao_api_ps_override_e_fallback_tags(self) -> None:
        # Invariante do system prompt do sintetizador e teto 2490 preservados
        sys_sint = SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE
        self.assertEqual(len(sys_sint), 1709)
        self.assertEqual(
            hashlib.sha256(sys_sint.encode("utf-8")).hexdigest(),
            "f246a657d7d29c2aec87eeec24e3186fa9ecd19d5062e3fdfa834f20b0e1af67",
        )
        self.assertEqual(MAX_PROMPT_SINTETIZADOR_CHARS, 2490)

        env_ant = os.environ.get("HIVEMIND_MODELO_SINTETIZADOR")
        try:
            os.environ.pop("HIVEMIND_MODELO_SINTETIZADOR", None)
            with _ServidorOllamaPSLoopback(
                modelos_ps=[{"name": "mothermind:latest", "size": 4_900_000_000}]
            ) as srv:
                # 1) Consulta direta de /api/ps
                carregados = consultar_modelos_carregados_ollama("127.0.0.1", srv.porta, timeout_s=2.0)
                self.assertEqual(carregados, ("mothermind:latest",))

                # 2) Modelo ativo da sessão passado pelo chamador -> reuso imediato sem trocar para qwen2.5-coder:3b
                sint_sess = SintetizadorSondasOllama(
                    ollama_host="127.0.0.1",
                    ollama_porta=srv.porta,
                    modelo="auto",
                    modelo_sessao_ativo="mothermind:latest",
                    auto_selecionar_modelo=True,
                )
                specs_s, n_inv_s, errs_s = sint_sess.propor_sondas({"endpoints_js": ["/api/status"]}, timeout_s=5.0)
                self.assertEqual(n_inv_s, 0)
                self.assertEqual(errs_s, ())
                self.assertEqual(len(specs_s), 1)
                self.assertEqual(sint_sess.modelo, "mothermind:latest")
                self.assertEqual(sint_sess.ultimo_trace_sintese["modelo_escolhido"], "mothermind:latest")
                self.assertEqual(sint_sess.ultimo_trace_sintese["origem_modelo"], "modelo_sessao_ativo")
                self.assertEqual(srv.chat_payloads[-1]["model"], "mothermind:latest")
                self.assertLessEqual(sint_sess.ultimo_prompt_chars, MAX_PROMPT_SINTETIZADOR_CHARS)

                # 3) Sem modelo_sessao_ativo, mas /api/ps tem mothermind:latest residente -> reusa via api_ps_carregado
                sint_ps = SintetizadorSondasOllama(
                    ollama_host="127.0.0.1",
                    ollama_porta=srv.porta,
                    modelo="auto",
                    auto_selecionar_modelo=True,
                )
                specs_ps, n_inv_ps, errs_ps = sint_ps.propor_sondas({"endpoints_js": ["/api/status"]}, timeout_s=5.0)
                self.assertEqual(n_inv_ps, 0)
                self.assertEqual(errs_ps, ())
                self.assertEqual(len(specs_ps), 1)
                self.assertEqual(sint_ps.modelo, "mothermind:latest")
                self.assertEqual(sint_ps.ultimo_trace_sintese["origem_modelo"], "api_ps_carregado")
                self.assertEqual(srv.chat_payloads[-1]["model"], "mothermind:latest")

                # 4) Override explícito via variável de ambiente prevalece sobre modelo_sessao_ativo e /api/ps
                os.environ["HIVEMIND_MODELO_SINTETIZADOR"] = "qwen2.5-coder:3b"
                mod_ov, orig_ov = selecionar_modelo_leve_ollama(
                    "127.0.0.1",
                    srv.porta,
                    modelo_sessao_ativo="mothermind:latest",
                )
                self.assertEqual(mod_ov, "qwen2.5-coder:3b")
                self.assertEqual(orig_ov, "env")
                os.environ.pop("HIVEMIND_MODELO_SINTETIZADOR", None)

                # 5) Override explícito via parâmetro `modelo` com auto_selecionar_modelo=False
                sint_exp = SintetizadorSondasOllama(
                    ollama_host="127.0.0.1",
                    ollama_porta=srv.porta,
                    modelo="qwen2.5-coder:3b",
                    modelo_sessao_ativo="mothermind:latest",
                    auto_selecionar_modelo=False,
                )
                sint_exp.propor_sondas({"endpoints_js": ["/api/status"]}, timeout_s=5.0)
                self.assertEqual(sint_exp.modelo, "qwen2.5-coder:3b")
                self.assertEqual(sint_exp.ultimo_trace_sintese["origem_modelo"], "explicito")
                self.assertEqual(srv.chat_payloads[-1]["model"], "qwen2.5-coder:3b")

                # 6) Quando /api/ps está vazio e sem modelo_sessao_ativo -> fallback para /api/tags (api_tags_leve)
                srv.modelos_ps = []
                sint_tags = SintetizadorSondasOllama(
                    ollama_host="127.0.0.1",
                    ollama_porta=srv.porta,
                    modelo="auto",
                    auto_selecionar_modelo=True,
                )
                sint_tags.propor_sondas({"endpoints_js": ["/api/status"]}, timeout_s=5.0)
                self.assertEqual(sint_tags.modelo, "qwen2.5-coder:3b")
                self.assertEqual(sint_tags.ultimo_trace_sintese["origem_modelo"], "api_tags_leve")
                self.assertEqual(srv.chat_payloads[-1]["model"], "qwen2.5-coder:3b")
        finally:
            if env_ant is None:
                os.environ.pop("HIVEMIND_MODELO_SINTETIZADOR", None)
            else:
                os.environ["HIVEMIND_MODELO_SINTETIZADOR"] = env_ant

    def test_06_react_ponta_a_ponta_superficie_http_e_reuso_modelo_pos_enriquecimento(self) -> None:
        """Valida em loop ReAct real: leitura de `/` e `/robots.txt` visível no contexto e reuso de modelo no sintetizador."""
        env_ant = os.environ.get("HIVEMIND_MODELO_SINTETIZADOR")
        try:
            os.environ.pop("HIVEMIND_MODELO_SINTETIZADOR", None)
            with _ServidorHTTPApacheSimulado() as srv_http, tempfile.TemporaryDirectory(prefix="hm_adr045_t06_") as tmp:
                tmp_p = Path(tmp)
                db_path = str(tmp_p / "hivemind_t06.db")
                script_curl = _criar_script_cli_executavel(
                    tmp_p,
                    "curl_lab_bin.py",
                    """
import http.client, sys, urllib.parse
if "--help" in sys.argv:
    print("Usage: curl [options...] <url>")
    print("  -s: Silent mode")
    print("  -S: Show error")
    print("  -i: Include protocol response headers")
    print("  -m <seconds>: Maximum time allowed")
    sys.exit(0)
url = next((a for a in sys.argv[1:] if "://" in a), "")
p = urllib.parse.urlparse(url)
conn = http.client.HTTPConnection(p.hostname or "127.0.0.1", p.port or 80, timeout=3.0)
try:
    conn.request("GET", p.path or "/", headers={"Connection": "close"})
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", errors="replace")
    sys.stdout.write(f"HTTP/1.1 {resp.status} {resp.reason}\\r\\n")
    for k, v in resp.getheaders():
        sys.stdout.write(f"{k}: {v}\\r\\n")
    sys.stdout.write("\\r\\n" + body)
finally:
    conn.close()
""",
                )
                respostas_react = [
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "curl",
                        "args": ["-s", "-S", "-i", "-m", "5", f"http://127.0.0.1:{srv_http.porta}/robots.txt"],
                        "alvo_recurso": "127.0.0.1",
                        "porta": srv_http.porta,
                        "dominio": "cli",
                        "deseja_mais_passos": True,
                        "justificativa": "Ler robots.txt para descobrir rotas reais",
                    },
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "curl",
                        "args": ["-s", "-S", "-i", "-m", "5", f"http://127.0.0.1:{srv_http.porta}/"],
                        "alvo_recurso": "127.0.0.1",
                        "porta": srv_http.porta,
                        "dominio": "cli",
                        "deseja_mais_passos": True,
                        "justificativa": "Ler pagina inicial e titulo da aplicacao",
                    },
                    {
                        "modo": "CONCLUIDO",
                        "resposta_final": "Superficie HTTP inicial mapeada.",
                        "deseja_mais_passos": False,
                    },
                ]
                with _ServidorOllamaReActLoopback(respostas_react, modelo="mothermind:latest") as ollama:
                    cfg = ConfiguracaoLLM(
                        modo=ModoBackendLLM.OLLAMA,
                        endpoint_url=ollama.endpoint_url,
                        modelo="mothermind:latest",
                        exigir_disponibilidade=True,
                        validar_tags_boot=True,
                    )
                    mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
                    try:
                        mother.policy_engine.criar_regra(
                            nome="allow_adr045_t06",
                            efeito=EfeitoPolitica.ALLOW,
                            escopo_alvos=("127.0.0.1",),
                            portas=(srv_http.porta,),
                            ferramentas=("curl", "web_sonda", "validador_ofensivo"),
                        )
                        mother.terminal_harness.registrar_ferramenta(
                            nome="curl",
                            binario=str(script_curl),
                            usar_help=True,
                        )
                        proc = ProcessadorSoberanoMotherMind(mother)
                        proc.executar_plano_cognitivo_multipasso(
                            f"analise 127.0.0.1:{srv_http.porta}",
                            k_max=4,
                            auditoria_completa_servidor=True,
                            porta_alvo_explicita=srv_http.porta,
                            modo_web="DESATIVADA",
                        )
                        # Passo 2 (após /robots.txt) viu rotas Disallow em [SUPERFICIE_HTTP_OBSERVADA]
                        msgs_p2 = "\n".join(str(m.get("content", "")) for m in ollama.chamadas_chat[1]["messages"])
                        self.assertIn("[SUPERFICIE_HTTP_OBSERVADA]", msgs_p2)
                        self.assertIn("/openemr-5_0_1_3", msgs_p2)
                        # Passo 3 (após /) viu título da página
                        msgs_p3 = "\n".join(str(m.get("content", "")) for m in ollama.chamadas_chat[2]["messages"])
                        self.assertIn("Apache2 Ubuntu Default Page", msgs_p3)

                        # Validação declarativa pós-enriquecimento reutiliza o modelo ativo da sessão (mothermind:latest)
                        mapa_ep = {
                            ("tcp", srv_http.porta): EndpointExterno(
                                proto="tcp",
                                porta=srv_http.porta,
                                servico="http",
                                versao="Apache/2.4.18 (Ubuntu)",
                                banner="HTTP/1.1 200 OK",
                                origem_ferramenta="curl",
                                rotas_web_descobertas=("/", "/robots.txt", "/openemr-5_0_1_3"),
                                superficie_web_resumo={
                                    "rotas_descobertas": [{"caminho": "/openemr-5_0_1_3", "status_http": 200}],
                                    "achados_web": [],
                                    "fluxo_profundo": {"endpoints_js": [], "rotas_spa": []},
                                },
                                estado_porta="open",
                            )
                        }
                        linhas_val = proc._executar_validacao_declarativa_pos_enriquecimento(
                            alvo_missao="127.0.0.1",
                            mapa_endpoints_ext=mapa_ep,
                            modo_web="RAPIDA",
                            postura_missao="RED",
                            coord_triade=mother.coordenador_triade,
                            log_op=None,
                            adapter_llm=mother.llm_adapter,
                        )
                        self.assertTrue(
                            any("modelo_sint=mothermind:latest" in ln for ln in linhas_val),
                            msg=f"Esperado reuso de mothermind:latest na validação pós-enriquecimento: {linhas_val}",
                        )
                        tel_decl = proc._obter_telemetria_declarativa_alvo("127.0.0.1")
                        trace_s = (tel_decl or {}).get("trace_sintetizador") or {}
                        self.assertEqual(trace_s.get("modelo_escolhido"), "mothermind:latest")
                        self.assertEqual(trace_s.get("origem_modelo"), "modelo_sessao_ativo")
                    finally:
                        mother.fechar()
        finally:
            if env_ant is None:
                os.environ.pop("HIVEMIND_MODELO_SINTETIZADOR", None)
            else:
                os.environ["HIVEMIND_MODELO_SINTETIZADOR"] = env_ant

    def test_07_progresso_react_timeout_returncode_none_sem_typeerror_e_json_valido(self) -> None:
        """Hotfix pós-ADR-044/045: TIMEOUT_OR_STALL (returncode=None) com callback_progresso não levanta TypeError."""
        with tempfile.TemporaryDirectory(prefix="hm_adr045_t07_") as tmp:
            tmp_p = Path(tmp)
            db_path = str(tmp_p / "hivemind_t07.db")
            script_lento = _criar_script_cli_executavel(
                tmp_p,
                "ffuf_timeout_lab.py",
                """
import sys, time
if "--help" in sys.argv:
    print("Usage: ffuf [options]")
    print("  -u: Target URL")
    print("  -w: Wordlist file path")
    sys.exit(0)
time.sleep(10.0)
""",
            )
            respostas_react = [
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "ffuf_lento",
                    "args": ["-u", "http://127.0.0.1:8080/FUZZ"],
                    "alvo_recurso": "127.0.0.1",
                    "porta": 8080,
                    "dominio": "cli",
                    "deseja_mais_passos": True,
                    "justificativa": "Testar ferramenta que estoura timeout com returncode=None",
                },
                {
                    "modo": "CONCLUIDO",
                    "resposta_final": "Fluxo finalizado normalmente apos timeout.",
                    "deseja_mais_passos": False,
                },
            ]
            eventos_obs: List[Dict[str, Any]] = []
            linhas_stderr_fmt: List[str] = []

            def _cb_progresso_real(ev: Any) -> None:
                meta = getattr(ev, "metadados_react", None) or {}
                if str(meta.get("fase") or "").upper() == "OBSERVATION":
                    eventos_obs.append(dict(meta))
                    rc_raw = meta.get("rc", "?")
                    rc_txt = "None" if rc_raw is None else str(rc_raw)
                    causa_txt = str(meta.get("causa") or "OK")
                    dur_v = float(meta.get("duracao_ms") or 0.0)
                    linhas_stderr_fmt.append(
                        f"[dossie:run] [PASSO {meta.get('passo')}/{meta.get('k_max')}] "
                        f"{meta.get('ferramenta')} -> rc={rc_txt} status={causa_txt} ({dur_v:.1f}ms)"
                    )

            with _ServidorOllamaReActLoopback(respostas_react, modelo="mothermind:latest") as ollama:
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=ollama.endpoint_url,
                    modelo="mothermind:latest",
                    exigir_disponibilidade=True,
                    validar_tags_boot=True,
                )
                mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
                try:
                    mother.policy_engine.criar_regra(
                        nome="allow_adr045_t07_timeout",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(8080,),
                        ferramentas=("ffuf_lento",),
                        timeout_max_s=1.0,
                    )
                    mother.terminal_harness.registrar_ferramenta(
                        nome="ffuf_lento",
                        binario=str(script_lento),
                        usar_help=True,
                    )
                    proc = ProcessadorSoberanoMotherMind(mother)
                    resp = proc.executar_plano_cognitivo_multipasso(
                        "analise 127.0.0.1:8080",
                        k_max=3,
                        callback_progresso=_cb_progresso_real,
                        auditoria_completa_servidor=True,
                        porta_alvo_explicita=8080,
                        modo_web="DESATIVADA",
                    )
                    self.assertEqual(len(eventos_obs), 1)
                    self.assertIsNone(eventos_obs[0]["rc"])
                    self.assertEqual(eventos_obs[0]["causa"], "TIMEOUT_OR_STALL")
                    self.assertTrue(any("rc=None status=TIMEOUT_OR_STALL" in ln for ln in linhas_stderr_fmt))
                    # Payload JSON da resposta serializa normalmente sem erro
                    payload_json = json.dumps(
                        {
                            "modo_motor": resp.modo_motor,
                            "resumo": resp.resumo_texto,
                            "observacoes": eventos_obs,
                        },
                        ensure_ascii=False,
                    )
                    dados_dec = json.loads(payload_json)
                    self.assertIsNone(dados_dec["observacoes"][0]["rc"])
                    self.assertEqual(dados_dec["observacoes"][0]["causa"], "TIMEOUT_OR_STALL")
                finally:
                    mother.fechar()


if __name__ == "__main__":
    unittest.main()
