#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tests/test_triade_ml_logs_e_nmap.py — Suíte Zero-Mocks da Evolução Tríade ML, Logs e Nmap.

Fase 1 validada neste módulo:
- Logger Operacional Unificado (`Core/logger_operacional.py`):
  criação atômica `0o700`/`0o600`, geração simultânea `.md` + `.jsonl` + ponteiros portáteis
  `ultima_sessao.*` + `indice_sessoes.jsonl`, redação obrigatória de segredos SSH/tokens,
  teto de 16 KB por saída e rotação automática de sessões.
- Nmap `filtered`/5656 e correlação (`Core/analisador_servidor.py`):
  `parsear_saida_nmap`, `extrair_resumo_firewall_nmap` e `CorrelatorExternoInterno.correlacionar`
  diferenciando portas `open` vs `filtered` confirmadas com socket interno.
- `TerminalToolHarness` (`Core/terminal_harness.py`):
  `reparsear_flags_cacheadas_se_obsoletas()` limpando `-p22`/`-p1-65535`/`-p80`/`-p1234` sem subprocesso,
  wordlist local compacta (`Artefatos_Lab/wordlists/web_padrao.txt`) e validação de pré-requisitos (`ffuf`/`gobuster`).
- `ProcessadorSoberanoMotherMind` (`Core/console_soberano.py`):
  normalização Nmap para full scan (`-p-` com `--max-retries 1` e ritmo respeitando PolicyEngine),
  anti-corte no Passo 1 quando Nmap retorna 0 portas open e persistência automática + cruzamento
  retroativo de dossiê em coletas internas SSH/local avulsas.
"""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, List

from Core.analisador_servidor import (
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    EndpointExterno,
    PosturaInternaSnapshot,
    SocketInterno,
    extrair_resumo_firewall_nmap,
    parsear_saida_nmap,
    postura_indisponivel_padrao,
)
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.logger_operacional import (
    LoggerOperacionalSessao,
    ler_sessao_operacional,
    listar_sessoes_operacionais,
)
from Core.ollama_adapter import OllamaAdapter
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import TerminalToolHarness
from mother import MotherMind


class _ServidorOllamaSequencial(http.server.ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, respostas_json: List[Dict[str, Any]]) -> None:
        self.respostas_json = list(respostas_json)
        self.chamadas: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        super().__init__(("127.0.0.1", 0), _HandlerOllamaSequencial)


class _HandlerOllamaSequencial(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        _ = (format, args)

    def do_GET(self) -> None:
        if self.path == "/api/tags":
            corpo = json.dumps({"models": [{"name": "mothermind:latest"}]}).encode("utf-8")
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
        raw = self.rfile.read(comp).decode("utf-8", errors="replace")
        try:
            req_obj = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            req_obj = {"raw": raw}

        srv: _ServidorOllamaSequencial = self.server  # type: ignore[assignment]
        with srv._lock:
            srv.chamadas.append(req_obj)
            if srv.respostas_json:
                resp_payload = srv.respostas_json.pop(0)
            else:
                resp_payload = {"modo": "CONCLUIDO", "resposta_final": "Concluido pelo servidor local."}

        if resp_payload.get("__simular_erro_http__"):
            self.send_response(503)
            self.end_headers()
            self.wfile.write(b"Indisponivel")
            return

        conteudo = json.dumps(resp_payload, ensure_ascii=False)
        eh_stream = bool(req_obj.get("stream", False))
        if eh_stream:
            chunk1 = json.dumps(
                {"model": "mothermind:latest", "message": {"role": "assistant", "content": conteudo}, "done": False}
            ) + "\n"
            chunk2 = json.dumps(
                {
                    "model": "mothermind:latest",
                    "message": {"role": "assistant", "content": ""},
                    "done": True,
                    "prompt_eval_count": 210,
                    "eval_count": 48,
                    "prompt_eval_duration": 15000000,
                    "eval_duration": 25000000,
                }
            ) + "\n"
            corpo = (chunk1 + chunk2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)
            return

        corpo = json.dumps(
            {
                "model": "mothermind:latest",
                "message": {"role": "assistant", "content": conteudo},
                "done": True,
                "prompt_eval_count": 210,
                "eval_count": 48,
                "prompt_eval_duration": 15000000,
                "eval_duration": 25000000,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)


class TestFase1LogsNmapHarnessESsh(unittest.TestCase):
    """Validação integral da Fase 1 (Logger, Nmap/5656, Harness/Wordlist, Anti-Corte e Dossiê SSH)."""

    def test_logger_operacional_redacao_16kb_permissoes_e_rotacao(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pasta_logs = Path(tmpdir) / "Logs_Operacionais"
            segredo = "SuperSenhaSSH!2026#XYZ"
            with LoggerOperacionalSessao(
                modo="ui",
                dir_logs=pasta_logs,
                max_sessoes=3,
                max_bytes_saida=16384,
                db_path="teste.db",
                modelo_llm="mothermind:latest",
            ) as log_op:
                log_op.registrar_segredo(segredo)
                turno = log_op.iniciar_turno(
                    entrada=f"/analisar 10.0.99.150 --ssh root@10.0.99.150 --senha-ssh {segredo}",
                    postura="RED",
                    escopo=["10.0.99.150"],
                    rota="REACT",
                )
                self.assertEqual(turno, 1)
                log_op.registrar_briefing_ml(
                    {"top_taticas": ["recon_portas_ocultas_full"]},
                    {"nmap": ["-sT", "-Pn", "-p-"]},
                )
                log_op.registrar_chamada_llm(
                    etapa="react_passo_1",
                    modelo="mothermind:latest",
                    metricas={"prompt_tok": 420, "eval_tok": 65, "wall_ms": 1200},
                    payload_resposta_raw={"modo": "EXECUTAR_PASSO", "ferramenta": "nmap", "senha": segredo},
                )
                saida_grande = ("A" * 24000) + f"\nAuthorization: Bearer tok_{segredo}\n"
                log_op.registrar_execucao_ferramenta(
                    ferramenta="nmap",
                    argv=["nmap", "-sT", "-Pn", "10.0.99.150", "--senha", segredo],
                    alvo="10.0.99.150",
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=520.5,
                    stdout=saida_grande,
                    stderr=f"SSH_ASKPASS=/caminho/secreto token={segredo}",
                    endpoints_extraidos=[EndpointExterno(proto="tcp", porta=5656, servico="unknown", estado_porta="filtered")],
                )
                log_op.registrar_coleta_ssh(
                    alvo="10.0.99.150",
                    modo="SSH_ASKPASS",
                    status="PARCIAL",
                    qtd_sockets=2,
                    sockets_resumo=[
                        SocketInterno("tcp", 22, "0.0.0.0", "WILDCARD", "LISTEN", 401, "sshd", "root"),
                        SocketInterno("tcp", 5656, "0.0.0.0", "WILDCARD", "LISTEN", 902, "secret_svc", "root"),
                    ],
                    erros=[f"stderr com senha={segredo}"],
                )
                log_op.registrar_aprendizado_ml(0.75, 0.82, {"receita": "nmap:full_evasivo"})
                log_op.registrar_veto_ou_erro("PREREQ_VETO", "ffuf", "wordlist ausente", {"secret": segredo})
                log_op.finalizar_turno("Auditoria concluida.", dossie_id=7, duracao_total_s=12.4)

                if sys.platform != "win32":
                    self.assertEqual(stat.S_IMODE(pasta_logs.stat().st_mode), 0o700)
                    self.assertEqual(stat.S_IMODE(log_op.arquivo_md.stat().st_mode), 0o600)
                    self.assertEqual(stat.S_IMODE(log_op.arquivo_jsonl.stat().st_mode), 0o600)
                    self.assertEqual(stat.S_IMODE(log_op.ponteiro_md.stat().st_mode), 0o600)

                md_txt = log_op.ponteiro_md.read_text(encoding="utf-8")
                jsonl_txt = log_op.ponteiro_jsonl.read_text(encoding="utf-8")
                self.assertNotIn(segredo, md_txt)
                self.assertNotIn(segredo, jsonl_txt)
                self.assertIn("[REDACTED]", md_txt)
                self.assertIn("[TRUNCADO: >16384B", md_txt)
                self.assertIn("5656", md_txt)
                self.assertIn("secret_svc", md_txt)

                eventos = [json.loads(ln) for ln in jsonl_txt.splitlines() if ln.strip()]
                tipos = {ev["tipo"] for ev in eventos}
                self.assertTrue(
                    {"sessao_inicio", "turno_inicio", "briefing_ml", "chamada_llm",
                     "execucao_ferramenta", "coleta_ssh", "aprendizado_ml", "veto_ou_erro", "turno_fim"}.issubset(tipos)
                )
                ev_tool = next(ev for ev in eventos if ev["tipo"] == "execucao_ferramenta")
                self.assertLessEqual(len(ev_tool["dados"]["stdout"].encode("utf-8")), 16384)

            # Testa rotação com max_sessoes=3 criando 4 sessões adicionais (total 5 -> restam 3)
            for idx in range(4):
                with LoggerOperacionalSessao(modo=f"m{idx}", dir_logs=pasta_logs, max_sessoes=3) as lg:
                    lg.iniciar_turno(f"turno {idx}")
                    lg.finalizar_turno("ok")

            sessoes = listar_sessoes_operacionais(pasta_logs)
            self.assertEqual(len(sessoes), 3)
            arqs_md = list(pasta_logs.glob("sessao_*.md"))
            arqs_jsonl = list(pasta_logs.glob("sessao_*.jsonl"))
            self.assertEqual(len(arqs_md), 3)
            self.assertEqual(len(arqs_jsonl), 3)

            cam_ult, conteudo_ult = ler_sessao_operacional(pasta_logs, seletor="ultima", formato="md")
            self.assertEqual(cam_ult.name, "ultima_sessao.md")
            self.assertIn("turno 3", conteudo_ult)

    def test_nmap_parse_filtered_5656_firewall_e_correlacao_interna(self) -> None:
        saida_nmap = (
            "Starting Nmap 7.95 ( https://nmap.org )\n"
            "Nmap scan report for 10.0.99.150\n"
            "Host is up (0.0021s latency).\n"
            "Not shown: 997 filtered tcp ports (no-response)\n"
            "PORT     STATE    SERVICE VERSION\n"
            "22/tcp   open     ssh     OpenSSH 9.6p1\n"
            "80/tcp   open     http    nginx 1.24.0\n"
            "5656/tcp filtered unknown\n"
        )
        eps = parsear_saida_nmap(saida_nmap)
        mapa = {(e.proto, e.porta): e for e in eps}
        self.assertIn(("tcp", 22), mapa)
        self.assertIn(("tcp", 80), mapa)
        self.assertIn(("tcp", 5656), mapa)
        self.assertEqual(mapa[("tcp", 22)].estado_porta, "open")
        self.assertEqual(mapa[("tcp", 5656)].estado_porta, "filtered")

        # Serialização retrocompatível
        ep_dict = mapa[("tcp", 5656)].to_dict()
        self.assertEqual(ep_dict["estado_porta"], "filtered")
        self.assertEqual(EndpointExterno.from_dict(ep_dict).estado_porta, "filtered")
        self.assertEqual(EndpointExterno.from_dict({"proto": "tcp", "porta": 80}).estado_porta, "open")

        fw = extrair_resumo_firewall_nmap(saida_nmap)
        self.assertTrue(fw["firewall_detectado"])
        self.assertEqual(fw["filtered_ocultas"], 997)
        self.assertEqual(fw["portas_filtered_explicitas"], 1)
        self.assertEqual(fw["motivo_filtro"], "no-response")

        postura = PosturaInternaSnapshot(
            modo_coleta="SSH_ASKPASS",
            status_coleta="OK",
            sistema_operacional="Linux",
            kernel="6.12",
            usuario_atual="lab",
            uid_ou_priv="uid=1000(lab)",
            sudo_nopasswd=False,
            regras_sudo_resumo=(),
            sockets=(
                SocketInterno("tcp", 22, "0.0.0.0", "WILDCARD", "LISTEN", 100, "sshd", "root"),
                SocketInterno("tcp", 80, "0.0.0.0", "WILDCARD", "LISTEN", 101, "nginx", "www-data"),
                SocketInterno("tcp", 5656, "0.0.0.0", "WILDCARD", "LISTEN", 777, "hidden_daemon", "root"),
            ),
            processos_resumo=(),
            interfaces_resumo=(),
            rotas_resumo=(),
            erros_nao_fatais=(),
            latencia_total_ms=120.0,
            firewall_resumo=("nftables active",),
        )
        corr = CorrelatorExternoInterno.correlacionar(eps, postura)
        portas_exp = {a.porta for a in corr.expostos}
        portas_flt = {a.porta for a in corr.filtrados}
        portas_nat = {a.porta for a in corr.nat_ou_efemeros}
        self.assertEqual(portas_exp, {22, 80})
        self.assertIn(5656, portas_flt)
        self.assertNotIn(5656, portas_exp)
        self.assertNotIn(5656, portas_nat)
        ach_5656 = next(a for a in corr.filtrados if a.porta == 5656)
        self.assertEqual(ach_5656.processo_interno, "hidden_daemon")
        self.assertTrue(any("[FIREWALL-FILTRADO-CONFIRMADO]" in al and "5656" in al for al in corr.alertas_hardening))

    def test_terminal_harness_reparse_flags_obsoletas_wordlist_e_prerequisitos(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "harness_test.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                harness = TerminalToolHarness(db_gateway=gw)
                help_nmap_real = (
                    "Nmap 7.95\n"
                    "SCAN TECHNIQUES:\n"
                    "  -sS/sT/sA/sW/sM: TCP SYN/Connect()/ACK/Window/Maimon scans\n"
                    "  -sV: Probe open ports to determine service/version info\n"
                    "  -Pn: Treat all hosts as online\n"
                    "  -p <port ranges>: Only scan specified ports (Ex: -p22; -p1-65535; -p80; -p1234)\n"
                    "  -T<0-5>: Set timing template\n"
                    "  --max-retries <tries>: Caps number of port scan probe retransmissions.\n"
                    "  --min-rate <number>: Send packets no slower than <number> per second\n"
                )
                with gw.transacao_escrita() as conn:
                    conn.execute(
                        """
                        INSERT INTO tool_registry (
                            nome, binario, caminho_resolvido, descricao,
                            flags_descobertas_json, escolhas_json, help_bruto,
                            prefixo_args_json, aceita_alvo_posicional, usos, sucessos, atualizado_em
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            "nmap",
                            "/usr/bin/nmap",
                            "/usr/bin/nmap",
                            "nmap legado poluido",
                            json.dumps(["-sT", "-Pn", "-p", "-p22", "-p1-65535", "-p80", "-p1234", "-T4"]),
                            "{}",
                            help_nmap_real,
                            "[]",
                            1,
                            9,
                            7,
                            "2026-11-22 10:00:00",
                        ),
                    )

                atualizadas = harness.reparsear_flags_cacheadas_se_obsoletas()
                self.assertEqual(atualizadas, 1)
                ficha = harness.obter_ferramenta("nmap")
                self.assertIsNotNone(ficha)
                assert ficha is not None
                for lixo in ("-p22", "-p1-65535", "-p80", "-p1234"):
                    self.assertNotIn(lixo, ficha.flags_descobertas)
                for valida in ("-sT", "-Pn", "-p", "-T4", "--max-retries", "--min-rate"):
                    self.assertIn(valida, ficha.flags_descobertas)
                self.assertEqual(ficha.usos, 9)
                self.assertEqual(ficha.sucessos, 7)

                # Idempotente na segunda chamada
                self.assertEqual(harness.reparsear_flags_cacheadas_se_obsoletas(), 0)

                # Wordlist local + validação de pré-requisitos ffuf/gobuster
                wl_local = harness.garantir_wordlist_local()
                self.assertTrue(wl_local.is_file())
                self.assertIn("admin", wl_local.read_text(encoding="utf-8"))

                err_ffuf_vazio = harness.validar_prerequisitos_ferramenta("ffuf", ["-u", "http://10.0.99.150"], "10.0.99.150")
                self.assertIsNotNone(err_ffuf_vazio)
                assert err_ffuf_vazio is not None
                self.assertIn("[PREREQ-VETO]", err_ffuf_vazio)
                self.assertIn("FUZZ", err_ffuf_vazio)

                ok_ffuf = harness.validar_prerequisitos_ferramenta(
                    "ffuf",
                    ["-w", str(wl_local), "-u", "http://10.0.99.150/FUZZ"],
                    "10.0.99.150",
                )
                self.assertIsNone(ok_ffuf)

                err_gob = harness.validar_prerequisitos_ferramenta("gobuster", ["dir", "-u", "http://10.0.99.150"], "10.0.99.150")
                self.assertIsNotNone(err_gob)
                self.assertIsNone(
                    harness.validar_prerequisitos_ferramenta(
                        "gobuster", ["dir", "-w", str(wl_local), "-u", "http://10.0.99.150"], "10.0.99.150"
                    )
                )
            finally:
                gw.fechar()

    def test_normalizacao_nmap_full_scan_e_respeito_policy(self) -> None:
        args_sem_pol = ProcessadorSoberanoMotherMind._normalizar_args_especificos_ferramenta(
            "nmap", ["-sS", "-sT", "-Pn", "-Pn", "-p-", "-T"]
        )
        self.assertEqual(args_sem_pol.count("-sT"), 1)
        self.assertEqual(args_sem_pol.count("-Pn"), 1)
        self.assertIn("-T4", args_sem_pol)
        self.assertIn("--min-rate", args_sem_pol)
        if not (hasattr(os, "geteuid") and os.geteuid() == 0):
            self.assertIn("--max-retries", args_sem_pol)

        args_com_pol = ProcessadorSoberanoMotherMind._normalizar_args_especificos_ferramenta(
            "nmap", ["-sT", "-p", "1-65535"], rate_limit_policy=60
        )
        self.assertNotIn("--min-rate", args_com_pol)
        self.assertIn("--max-rate", args_com_pol)
        self.assertEqual(args_com_pol[args_com_pol.index("--max-rate") + 1], "60")

    def test_anti_corte_passo1_nmap_vazio_e_dossie_retroativo_coleta_interna(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "fase1_e2e.db")
            pasta_logs = Path(tmpdir) / "Logs_Operacionais"

            # 1) Teste anti-corte Passo 1: Passo 1 executa nmap sintético que retorna 0 portas open e deseja_mais_passos=False;
            #    Processador NÃO corta no Passo 1 e injeta DIRETRIZ ANTI-CORTE PASSO 1 forçando Passo 2!
            script_nmap_vazio = os.path.join(tmpdir, "nmap_vazio.py")
            Path(script_nmap_vazio).write_text(
                "import sys\n"
                "print('Nmap scan report for 127.0.0.1')\n"
                "print('Not shown: 1000 filtered tcp ports (no-response)')\n",
                encoding="utf-8",
            )
            srv = _ServidorOllamaSequencial(
                respostas_json=[
                    {
                        "modo": "EXECUTAR_PASSO",
                        "tipo_missao": "AUDITORIA_COMPLETA_SERVIDOR",
                        "fase_missao": "FASE_EXTERNA",
                        "ferramenta": "nmap",
                        "args": [],
                        "alvo_recurso": "127.0.0.1",
                        "dominio": "cli",
                        "justificativa": "Scan inicial",
                        "deseja_mais_passos": False,
                    },
                    {
                        "modo": "CONCLUIDO",
                        "resposta_final": "Segundo estagio avaliado apos diretriz anti-corte.",
                    },
                    {
                        "modo": "CONCLUIDO",
                        "resposta_final": "Sintese final com correlacao.",
                    },
                ]
            )
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            adapter = OllamaAdapter(
                endpoint_url=f"http://127.0.0.1:{srv.server_port}",
                modelo="mothermind:latest",
                timeout_segundos=10.0,
            )
            mother = MotherMind(db_path=db_path, silencioso=True, llm_adapter=adapter)
            log_op = LoggerOperacionalSessao(modo="teste_fase1", dir_logs=pasta_logs, db_path=db_path)
            try:
                mother.logger_operacional = log_op
                mother.terminal_harness.registrar_ferramenta(
                    nome="nmap",
                    binario=sys.executable,
                    usar_help=False,
                    prefixo_args=(script_nmap_vazio,),
                    aceita_alvo_posicional=True,
                )
                proc = ProcessadorSoberanoMotherMind(mother=mother, logger_operacional=log_op)
                resp = proc.executar_plano_cognitivo_multipasso(
                    "Analise o servidor 127.0.0.1",
                    k_max=4,
                    escopo_extra=("127.0.0.1",),
                    auditoria_completa_servidor=True,
                    modo_web="DESATIVADA",
                )
                self.assertIn("[CORRELACAO EXTERNA x INTERNA]", resp.resumo_texto)
                # Deve ter havido pelo menos 2 chamadas ao LLM no loop (Passo 1 + Passo 2 após anti-corte)
                self.assertGreaterEqual(len(srv.chamadas), 2)
                msgs_passo2 = srv.chamadas[1].get("messages", [])
                self.assertTrue(
                    any("DIRETRIZ ANTI-CORTE PASSO 1" in str(m.get("content", "")) for m in msgs_passo2),
                    "Diretriz anti-corte Passo 1 deveria ter sido injetada quando Nmap retornou 0 portas open.",
                )

                # 2) Teste Sugestão #3: Dossiê prévio com porta 5656 filtered -> nova coleta interna avulsa
                #    sem Nmap novo e COM erro HTTP no passo 2 do LLM -> deve preservar dossiê e cruzar retroativamente!
                post_vazia = postura_indisponivel_padrao("LOCAL_OS", "NAO_EXECUTADA")
                dos_ext_prev = DossieServidorAlvo(
                    id=None,
                    alvo_canonico="127.0.0.1",
                    modo_interno="LOCAL_OS",
                    host_ssh="",
                    status_externo="OK",
                    status_interno="NAO_EXECUTADA",
                    superficie_externa=(
                        EndpointExterno(proto="tcp", porta=5656, servico="unknown", estado_porta="filtered"),
                    ),
                    postura_interna=post_vazia,
                    correlacao=CorrelatorExternoInterno.correlacionar(
                        (EndpointExterno(proto="tcp", porta=5656, servico="unknown", estado_porta="filtered"),),
                        post_vazia,
                    ),
                    sintese_llm="Previa externa 5656 filtered",
                    modelo_llm="teste",
                    risco_score=0.1,
                    paranoia_media=0.0,
                    passos_executados=1,
                    criado_em="2026-11-27 00:00:00",
                )
                id_prev = mother.salvar_dossie_servidor(dos_ext_prev)

                srv.respostas_json = [
                    {
                        "modo": "EXECUTAR_PASSO",
                        "fase_missao": "FASE_INTERNA",
                        "ferramenta": "conector_interno",
                        "probes_internas": ["uname", "id", "ss_listen"],
                        "alvo_recurso": "127.0.0.1",
                        "dominio": "cli",
                        "deseja_mais_passos": False,
                    },
                    {"__simular_erro_http__": True},
                    {"__simular_erro_http__": True},
                    {"__simular_erro_http__": True},
                    {"__simular_erro_http__": True},
                ]
                resp_int = proc.executar_plano_cognitivo_multipasso(
                    "Colete postura interna local em 127.0.0.1",
                    k_max=4,
                    escopo_extra=("127.0.0.1",),
                    auditoria_completa_servidor=False,
                    modo_web="DESATIVADA",
                )
                self.assertEqual(resp_int.modo_motor, "LLM_INDISPONIVEL")
                dossies_apos = mother.listar_dossies_servidor(limite=5, alvo_filtro="127.0.0.1")
                self.assertGreater(dossies_apos[0].id or 0, id_prev)
                self.assertEqual(dossies_apos[0].status_externo, "REAPROVEITADA_DOSSIE_ANTERIOR")
                self.assertTrue(
                    any(ep.porta == 5656 and ep.estado_porta == "filtered" for ep in dossies_apos[0].superficie_externa)
                )
            finally:
                mother.fechar()
                srv.shutdown()
                srv.server_close()
                th.join(timeout=2.0)


class TestFase2TriadeMLETokens(unittest.TestCase):
    """Validação integral da Fase 2: Nythral ML (teto 10 receitas), Yuki ML (warm-up 25/estabilidade) e Corte de Tokens."""

    def test_nythral_ml_linucb_convergencia_teto_10_receitas_e_persistencia_wal(self) -> None:
        from Core.ml_nythral_ferramentas import (
            ContextoFerramentaML,
            MAX_RECEITAS_ATIVAS_POR_FERRAMENTA,
            MotorMLFerramentasNythral,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "nythral_ml.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                motor = MotorMLFerramentasNythral(db_gateway=gw)
                ctx_fw = ContextoFerramentaML(
                    alvo_remoto_priv=1.0,
                    fw_filtrado=1.0,
                    tem_http=1.0,
                    eh_root=0.0,
                    tem_wordlist=False,
                )
                # Pré-requisito bloqueia ffuf quando tem_wordlist=False
                self.assertIsNone(motor.recomendar_receita("ffuf", ctx_fw, alvo="10.0.99.150"))

                # Penaliza receita rápida (sem descoberta / erro) e premia full_evasivo_filtrado
                for _ in range(6):
                    motor.registrar_execucao_real(
                        ferramenta="nmap",
                        args_usados=("-sT", "-Pn", "-T4", "--top-ports", "1000"),
                        ctx=ctx_fw,
                        rc=1,
                        causa="TIMEOUT_OR_STALL",
                        duracao_ms=30000.0,
                        evidencias_novas=0,
                        receita_id="nmap:rapido_top1000",
                    )
                    motor.registrar_execucao_real(
                        ferramenta="nmap",
                        args_usados=("-sT", "-Pn", "-p-", "--max-retries", "1", "--min-rate", "500"),
                        ctx=ctx_fw,
                        rc=0,
                        causa="SUCESSO",
                        duracao_ms=8500.0,
                        evidencias_novas=3,
                        receita_id="nmap:full_evasivo_filtrado",
                    )
                rec_escolhida = motor.recomendar_receita("nmap", ctx_fw, alvo="10.0.99.150")
                self.assertIsNotNone(rec_escolhida)
                assert rec_escolhida is not None
                self.assertEqual(rec_escolhida.receita_id, "nmap:full_evasivo_filtrado")

                # Poda por dominância estatística de Wilson (Opção B — Onda 2):
                # sem teto fixo artificial (MAX_RECEITAS_ATIVAS_POR_FERRAMENTA=None);
                # receitas novas com n < 5 permanecem ativas, enquanto receitas consistentemente
                # inferiores (UB(a) < LB(a*) com n >= 5) são arquivadas automaticamente.
                self.assertIsNone(MAX_RECEITAS_ATIVAS_POR_FERRAMENTA)
                for i in range(6):
                    motor.registrar_execucao_real(
                        ferramenta="sonda_custom",
                        args_usados=(f"--modo-{i}", "--json"),
                        ctx=ctx_fw,
                        rc=0,
                        causa="SUCESSO",
                        duracao_ms=float(8000 - i * 500),
                        evidencias_novas=3,
                        timeout_s=30.0,
                    )
                insp_ini = motor.inspecionar_ferramenta("sonda_custom")
                self.assertEqual(insp_ini["total_ativas"], 6)
                self.assertEqual(insp_ini["total_arquivadas"], 0)

                # Cria campeã robusta (7/7) e 2 receitas dominadas (0/6 cada) -> poda por dominância de Wilson
                rid_campea = insp_ini["receitas_ativas"][0]["receita_id"]
                rids_fracas = [insp_ini["receitas_ativas"][1]["receita_id"], insp_ini["receitas_ativas"][2]["receita_id"]]
                for _ in range(6):
                    motor.registrar_execucao_real(
                        ferramenta="sonda_custom",
                        args_usados=("--modo-0", "--json"),
                        ctx=ctx_fw,
                        rc=0,
                        causa="SUCESSO",
                        duracao_ms=1500.0,
                        evidencias_novas=4,
                        receita_id=rid_campea,
                    )
                for idx_f, rid_f in enumerate(rids_fracas, start=1):
                    for _ in range(6):
                        motor.registrar_execucao_real(
                            ferramenta="sonda_custom",
                            args_usados=(f"--modo-{idx_f}", "--json"),
                            ctx=ctx_fw,
                            rc=1,
                            causa="TIMEOUT_OR_STALL",
                            duracao_ms=25000.0,
                            evidencias_novas=0,
                            receita_id=rid_f,
                        )
                insp = motor.inspecionar_ferramenta("sonda_custom")
                self.assertEqual(insp["total_ativas"], 4)
                self.assertEqual(insp["total_arquivadas"], 2)

                # Recarga do SQLite WAL deve preservar estado exato
                motor2 = MotorMLFerramentasNythral(db_gateway=gw)
                insp2 = motor2.inspecionar_ferramenta("sonda_custom")
                self.assertEqual(insp2["total_ativas"], 4)
                self.assertEqual(insp2["total_arquivadas"], 2)
                rec2 = motor2.recomendar_receita("nmap", ctx_fw, alvo="10.0.99.150")
                self.assertIsNotNone(rec2)
                assert rec2 is not None
                self.assertEqual(rec2.receita_id, "nmap:full_evasivo_filtrado")
            finally:
                gw.fechar()

    def test_yuki_ml_warmup_25_estabilidade_entropia_clipping_e_sha256(self) -> None:
        from Core.ml_yuki_taticas import (
            EstadoSituacionalAlvo,
            MotorMLTaticasYuki,
            TAXA_APRENDIZADO_TETO,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "yuki_ml.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                # Mesmo tentando lr agressivo 0.5, trava obrigatória <= 0.01 é mantida
                yuki_ml = MotorMLTaticasYuki(db_gateway=gw, taxa_aprendizado=0.5)
                self.assertLessEqual(yuki_ml.taxa_aprendizado, TAXA_APRENDIZADO_TETO)
                self.assertEqual(yuki_ml.obter_peso_mlp(), 0.0)

                est_fw_web = EstadoSituacionalAlvo(
                    tem_ip_alvo=1.0,
                    portas_abertas_norm=0.2,
                    portas_filtered_norm=0.95,
                    tem_http=1.0,
                    tem_ssh=1.0,
                    tem_cred_ssh=0.0,
                    postura_red=1.0,
                    fase_ext_feita=1.0,
                    tem_wordlist=False,
                    tatica_anterior="recon_portas_inicial",
                )
                est_local = EstadoSituacionalAlvo(
                    tem_ip_alvo=1.0,
                    alvo_local=1.0,
                    tem_cred_ssh=0.0,
                    postura_red=1.0,
                    fase_ext_feita=1.0,
                    fase_int_feita=0.0,
                    tatica_anterior="recon_portas_inicial",
                )

                # Em cold-start (n=0), priors + Bayes dominam e bloqueiam fuzzing sem wordlist / ssh sem credencial
                top0, evitar0 = yuki_ml.recomendar_taticas(est_fw_web, top_k=3)
                self.assertTrue(any("fuzzing_web_wordlist" in e for e in evitar0))
                self.assertEqual(top0[0].peso_mlp_aplicado, 0.0)
                self.assertIn(top0[0].tatica_id, ("recon_portas_ocultas_full", "mapeamento_web_wahh2e"))

                # 30 episódios reais (passa pela rampa de warm-up de 25 episódios)
                for i in range(30):
                    if i % 2 == 0:
                        yuki_ml.registrar_episodio(
                            est_fw_web,
                            "recon_portas_ocultas_full",
                            recompensa=0.9,
                            tatica_anterior="recon_portas_inicial",
                        )
                    else:
                        yuki_ml.registrar_episodio(
                            est_local,
                            "coleta_interna_ssh_postura",
                            recompensa=0.95,
                            tatica_anterior="recon_portas_inicial",
                        )
                    if i == 4:
                        # No episódio 5 (n=5), priors ainda dominam sobre MLP (w_mlp < 0.2)
                        self.assertLess(yuki_ml.obter_peso_mlp(), 0.25)

                self.assertEqual(yuki_ml.obter_peso_mlp(), 0.70)
                status = yuki_ml.obter_resumo_status()
                self.assertTrue(status["integridade_sha256_ok"])
                # Regularização de entropia impede colapso determinístico em 1 única tática (H > 0.3 nats)
                self.assertGreater(status["entropia_mlp_neutra"], 0.3)

                top_fw_pos, _ = yuki_ml.recomendar_taticas(est_fw_web, top_k=3)
                top_loc_pos, _ = yuki_ml.recomendar_taticas(est_local, top_k=3)
                self.assertIn("recon_portas_ocultas_full", [r.tatica_id for r in top_fw_pos[:2]])
                self.assertIn("coleta_interna_ssh_postura", [r.tatica_id for r in top_loc_pos[:2]])

                # Adulteração no SQLite é detectada pelo SHA-256
                with gw.transacao_escrita() as conn:
                    conn.execute("UPDATE ml_yuki_politica SET baseline_recompensa = 99.0 WHERE id = 1")
                self.assertFalse(yuki_ml.verificar_integridade_persistida())
            finally:
                gw.fechar()

    def test_coordenador_triade_briefing_aprendizado_simultaneo_e_corte_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "triade_tokens.db")
            pasta_logs = Path(tmpdir) / "Logs_Operacionais"
            mother = MotherMind(db_path=db_path, silencioso=True)
            log_op = LoggerOperacionalSessao(modo="triade_test", dir_logs=pasta_logs, db_path=db_path)
            try:
                mother.logger_operacional = log_op
                proc = ProcessadorSoberanoMotherMind(mother=mother, logger_operacional=log_op)

                # System prompt ReAct estático <= 3400 chars e contém regras da Tríade + JSON mínimo
                sp = proc.obter_system_prompt_react_estatico()
                self.assertLessEqual(len(sp), 3400)
                self.assertIn("BRIEFING_TRIADE_ML", sp)
                self.assertIn('"probes_internas": []', sp)

                # Compactação de estado para LLM omite lista redundante de ferramentas
                _, linhas_full = proc._coletar_resumo_estado_real(compacto_para_llm=False)
                _, linhas_comp = proc._coletar_resumo_estado_real(compacto_para_llm=True)
                self.assertTrue(any("catalogo em system" in ln for ln in linhas_comp))
                self.assertLessEqual(sum(len(x) for x in linhas_comp), sum(len(x) for x in linhas_full) + 40)

                # Compactação de histórico remove chaves nulas/vazias
                obj_cheio = {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": ["-sT", "-Pn"],
                    "alvo_recurso": "10.0.99.150",
                    "porta": None,
                    "probes_internas": [],
                    "caminho": "",
                    "conteudo": "",
                    "justificativa": "Scan inicial",
                }
                compacto = proc._compactar_resposta_assistente_historico(obj_cheio)
                self.assertNotIn("caminho", compacto)
                self.assertNotIn("conteudo", compacto)
                self.assertNotIn("porta", compacto)
                self.assertLess(len(compacto), len(json.dumps(obj_cheio)))

                # Briefing compacto + feedback simultâneo Yuki ML & Nythral ML
                coord = mother.coordenador_triade
                est, ctx = coord.construir_estado_e_contexto(
                    alvo_missao="10.0.99.150",
                    mapa_endpoints_ext={
                        ("tcp", 80): EndpointExterno(proto="tcp", porta=80, servico="http", estado_porta="open"),
                        ("tcp", 5656): EndpointExterno(proto="tcp", porta=5656, servico="unknown", estado_porta="filtered"),
                    },
                    resumo_firewall_ext={"filtered_ocultas": 997, "firewall_detectado": True},
                    postura_missao="RED",
                )
                brief_txt, brief_payload = coord.gerar_briefing_compacto(est, ctx, alvo_missao="10.0.99.150")
                self.assertIn("[BRIEFING_TRIADE_ML]", brief_txt)
                self.assertLess(len(brief_txt), 500)
                self.assertTrue(brief_payload["yuki"])
                self.assertTrue(brief_payload["nythral"])

                fb = coord.registrar_feedback_execucao(
                    estado=est,
                    ctx=ctx,
                    ferramenta="nmap",
                    args_usados=("-sT", "-Pn", "-p-", "--max-retries", "1", "--min-rate", "500"),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=7200.0,
                    novas_portas_open=2,
                    novas_portas_filtered=1,
                    timeout_s=90.0,
                    logger_operacional=log_op,
                )
                self.assertGreater(fb["r_yuki"], 0.0)
                self.assertGreater(fb["r_nythral"], 0.0)
                self.assertEqual(mother.yuki.ml_taticas.episodios_reais, 1)
                self.assertGreaterEqual(mother.nythral.ml_ferramentas.obter_resumo_status()["total_execucoes_aprendidas"], 1)
                self.assertIn("aprendizado_ml", log_op.ponteiro_jsonl.read_text(encoding="utf-8"))
            finally:
                mother.fechar()


class TestFase3DualModelChunksCliEBootstrap(unittest.TestCase):
    """Validação integral da Fase 3: Dual-Model (#1), Full Scan Chunks (#2), CLI ml/logs (#4) e Bootstrap (#6)."""

    def test_dual_model_roteamento_planejador_e_aviso_max_loaded_models(self) -> None:
        from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM, aviso_dual_model_ollama

        aviso = aviso_dual_model_ollama("mothermind:latest", "qwen2.5-coder:3b")
        self.assertIsNotNone(aviso)
        assert aviso is not None
        self.assertIn("OLLAMA_MAX_LOADED_MODELS=2", aviso)
        self.assertIsNone(aviso_dual_model_ollama("mothermind", "mothermind:latest"))

        # Servidor HTTP único distinguindo chamadas ao modelo 3B (planejador) vs 7B (síntese)
        srv = _ServidorOllamaSequencial(
            respostas_json=[
                {
                    "modo": "EXECUTAR_PASSO",
                    "ferramenta": "nmap",
                    "args": [],
                    "alvo_recurso": "127.0.0.1",
                    "dominio": "cli",
                    "justificativa": "Scan inicial",
                    "deseja_mais_passos": False,
                },
                {
                    "modo": "CONCLUIDO",
                    "resposta_final": "Sintese final gerada pelo modelo principal.",
                },
            ]
        )
        # Aceita tanto mothermind:latest quanto qwen2.5-coder:3b no /api/tags
        orig_do_get = _HandlerOllamaSequencial.do_GET

        def _do_get_dual(handler: Any) -> None:
            if handler.path == "/api/tags":
                corpo = json.dumps(
                    {"models": [{"name": "mothermind:latest"}, {"name": "qwen2.5-coder:3b"}]}
                ).encode("utf-8")
                handler.send_response(200)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Content-Length", str(len(corpo)))
                handler.end_headers()
                handler.wfile.write(corpo)
                return
            orig_do_get(handler)

        class _HandlerDual(_HandlerOllamaSequencial):
            def do_GET(self) -> None:
                _do_get_dual(self)

        srv.RequestHandlerClass = _HandlerDual
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "dual.db")
            script_ok = os.path.join(tmpdir, "nmap_ok.py")
            Path(script_ok).write_text("print('22/tcp open ssh OpenSSH 9.6')\n", encoding="utf-8")
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                endpoint_url=f"http://127.0.0.1:{srv.server_port}",
                modelo="mothermind:latest",
                modelo_planejador="qwen2.5-coder:3b",
                timeout_segundos=10.0,
                exigir_disponibilidade=True,
                validar_tags_boot=True,
            )
            mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
            try:
                self.assertIsNotNone(mother.llm_adapter_planejador)
                self.assertIn("OLLAMA_MAX_LOADED_MODELS=2", str(mother.aviso_dual_model or ""))
                mother.terminal_harness.registrar_ferramenta(
                    nome="nmap",
                    binario=sys.executable,
                    usar_help=False,
                    prefixo_args=(script_ok,),
                    aceita_alvo_posicional=True,
                )
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                resp = proc.executar_plano_cognitivo_multipasso(
                    "Verifique portas em 127.0.0.1",
                    k_max=3,
                    escopo_extra=("127.0.0.1",),
                    auditoria_completa_servidor=False,
                )
                self.assertTrue(resp.executado_autonomamente)
                self.assertGreaterEqual(len(srv.chamadas), 2)
                # Passo 1 ReAct deve usar modelo planejador 3B; síntese final usa 7B mothermind
                self.assertEqual(srv.chamadas[0].get("model"), "qwen2.5-coder:3b")
                self.assertEqual(srv.chamadas[1].get("model"), "mothermind:latest")
            finally:
                mother.fechar()
                srv.shutdown()
                srv.server_close()
                th.join(timeout=2.0)

    def test_full_scan_paralelo_chunks_respeita_max_spores_e_rate_limit(self) -> None:
        from Core.ml_nythral_ferramentas import gerar_chunks_full_scan_paralelo

        chunks_4 = gerar_chunks_full_scan_paralelo("10.0.99.150", max_spores_policy=4, rate_limit_policy=0)
        self.assertEqual(len(chunks_4), 4)
        self.assertEqual(chunks_4[0]["faixa_portas"], "1-16384")
        self.assertEqual(chunks_4[3]["faixa_portas"], "49153-65535")
        self.assertIn("--min-rate", chunks_4[0]["args"])

        chunks_2_rate = gerar_chunks_full_scan_paralelo("10.0.99.150", max_spores_policy=2, rate_limit_policy=80)
        self.assertEqual(len(chunks_2_rate), 2)
        self.assertNotIn("--min-rate", chunks_2_rate[0]["args"])
        self.assertIn("--max-rate", chunks_2_rate[0]["args"])
        self.assertEqual(chunks_2_rate[0]["args"][chunks_2_rate[0]["args"].index("--max-rate") + 1], "40")

        chunks_1_lowrate = gerar_chunks_full_scan_paralelo("10.0.99.150", max_spores_policy=4, rate_limit_policy=12)
        self.assertEqual(len(chunks_1_lowrate), 1)
        self.assertEqual(chunks_1_lowrate[0]["faixa_portas"], "1-65535")

        # Execução real via ProcessadorSoberanoMotherMind respeitando PolicyEngine max_spores=2
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "chunks_e2e.db")
            script_chunk = os.path.join(tmpdir, "nmap_chunk.py")
            Path(script_chunk).write_text(
                "import sys\n"
                "args = ' '.join(sys.argv[1:])\n"
                "if '1-32768' in args:\n"
                "    print('22/tcp open ssh OpenSSH 9.6')\n"
                "    print('5656/tcp filtered unknown')\n"
                "else:\n"
                "    print('44444/tcp filtered unknown')\n",
                encoding="utf-8",
            )
            mother = MotherMind(db_path=db_path, silencioso=True)
            try:
                mother.policy_engine.atualizar_config_colonia(max_spores=2)
                mother.terminal_harness.registrar_ferramenta(
                    nome="nmap",
                    binario=sys.executable,
                    usar_help=False,
                    prefixo_args=(script_chunk,),
                    aceita_alvo_posicional=True,
                )
                with mother.db_gateway.transacao_escrita() as conn:
                    conn.execute(
                        "UPDATE tool_registry SET flags_descobertas_json = ? WHERE nome = 'nmap'",
                        (json.dumps(["-sT", "-Pn", "-p", "--max-retries", "--min-rate", "--max-rate"]),),
                    )
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                res_list, _, eps_map, veto = proc.executar_full_scan_paralelo_chunks(
                    alvo="127.0.0.1",
                    escopo_pinado=frozenset({"127.0.0.1"}),
                )
                self.assertIsNone(veto)
                self.assertEqual(len(res_list), 2)
                self.assertIn(("tcp", 22), eps_map)
                self.assertIn(("tcp", 5656), eps_map)
                self.assertEqual(eps_map[("tcp", 5656)].estado_porta, "filtered")
                self.assertIn(("tcp", 44444), eps_map)
            finally:
                mother.fechar()

    def test_cli_ml_logs_e_bootstrap_offline_treinar_triade(self) -> None:
        import subprocess

        raiz_repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        main_py = os.path.join(raiz_repo, "main.py")

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "cli_fase3.db")
            pasta_logs = Path(tmpdir) / "Logs_Operacionais"

            # Cria uma sessão de log para testar `main.py logs list/show`
            with LoggerOperacionalSessao(modo="cli_test", dir_logs=pasta_logs, db_path=db_path) as lg:
                lg.iniciar_turno("teste cli logs")
                lg.finalizar_turno("concluido")

            # 1) Bootstrap offline: main.py meta treinar-triade --db ... --json (0 tokens LLM)
            cp_boot = subprocess.run(
                [sys.executable, main_py, "meta", "treinar-triade", "--db", db_path, "--epocas", "1", "--json"],
                cwd=raiz_repo,
                capture_output=True,
                text=True,
                timeout=30.0,
            )
            self.assertEqual(cp_boot.returncode, 0, msg=cp_boot.stderr)
            dados_boot = json.loads(cp_boot.stdout)
            self.assertGreaterEqual(dados_boot["priors_curriculo_livros"], 17)
            self.assertTrue(dados_boot["yuki"]["integridade_sha256_ok"])

            # 2) main.py ml status --json e inspect --ferramenta nmap --json
            cp_st = subprocess.run(
                [sys.executable, main_py, "ml", "status", "--db", db_path, "--json"],
                cwd=raiz_repo,
                capture_output=True,
                text=True,
                timeout=20.0,
            )
            self.assertEqual(cp_st.returncode, 0, msg=cp_st.stderr)
            dados_st = json.loads(cp_st.stdout)
            self.assertGreaterEqual(dados_st["yuki"]["buffer_replay"], 17)
            self.assertEqual(dados_st["yuki"]["episodios_reais"], 0)
            self.assertEqual(dados_st["yuki"]["peso_mlp_atual"], 0.0)
            self.assertGreaterEqual(dados_st["nythral"]["receitas_ativas"], 5)

            cp_insp = subprocess.run(
                [sys.executable, main_py, "ml", "inspect", "--db", db_path, "--ferramenta", "nmap", "--json"],
                cwd=raiz_repo,
                capture_output=True,
                text=True,
                timeout=20.0,
            )
            self.assertEqual(cp_insp.returncode, 0, msg=cp_insp.stderr)
            dados_insp = json.loads(cp_insp.stdout)
            self.assertEqual(dados_insp["nythral_ferramenta"]["ferramenta"], "nmap")

            # 3) main.py logs list --json e logs show ultima --json
            cp_lg_ls = subprocess.run(
                [sys.executable, main_py, "logs", "list", "--dir", str(pasta_logs), "--json"],
                cwd=raiz_repo,
                capture_output=True,
                text=True,
                timeout=20.0,
            )
            self.assertEqual(cp_lg_ls.returncode, 0, msg=cp_lg_ls.stderr)
            self.assertEqual(json.loads(cp_lg_ls.stdout)["total"], 1)

            cp_lg_sh = subprocess.run(
                [sys.executable, main_py, "logs", "show", "ultima", "--dir", str(pasta_logs), "--json"],
                cwd=raiz_repo,
                capture_output=True,
                text=True,
                timeout=20.0,
            )
            self.assertEqual(cp_lg_sh.returncode, 0, msg=cp_lg_sh.stderr)
            self.assertIn("teste cli logs", json.loads(cp_lg_sh.stdout)["conteudo"])


if __name__ == "__main__":
    unittest.main()
