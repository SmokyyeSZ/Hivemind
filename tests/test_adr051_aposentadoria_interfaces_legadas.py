"""
========================================================================================
HIVEMIND — SUÍTE ZERO-MOCKS DA ADR-051 (APOSENTADORIA DE INTERFACES LEGADAS & MIGRAÇÃO)
Arquivo: tests/test_adr051_aposentadoria_interfaces_legadas.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Responsabilidades:
1. Preservar 100% da cobertura de regras de negócio previamente exercitadas dentro de
   `tests/test_tui_cockpit_v2.py` e `tests/test_interface_btop_e2e.py` (sem `CockpitColoniaTUI`):
   - `TelemetriaStream`, `IntelligenceGatherer.analisar_recurso_portatil` e
     `OrquestradorColoniaViva` (slots, resize, zero sockets PEP 578);
   - `ProcessadorSoberanoMotherMind` + `MotherMindConsoleWorker` (HTTP real loopback,
     dry-run T1 sob `rate_limit=1`, execução autônoma, 6 cenários de abstenção/deliberação,
     `policy_audit_log` e fail-closed `LLM_INDISPONIVEL`);
   - `PolicyEngine` CRUD via comandos soberanos, atalhos `/status`/`/spores`/`/pause`/`/resume`/`/spawn`,
     revalidação `EXECUTAR_EXPLICITO` sob `HAC=True`;
   - Comandos `/ml`, `/logs`, `/lab start`/`/lab stop` (socket TCP real) e `/lab treinar`
     via `MotherMindConsoleWorker` + Ollama local real.
2. Validar formalmente a aposentadoria limpa da ADR-051:
   - Remoção definitiva de `Core/tui_colonia.py`;
   - Rejeição (`RC=2`) em `main.py` para `shell`, `demo`, `ui`, `monitor`, `operar`, `recon`;
   - Preservação integral de todos os subcomandos ativos (`missao`, `web`/`studio`, `pedir`,
     `dossie`, `host-lpe`, `policy`, `tool`, `ml`, `cve`, `lab`, `db`, `logs`, `explicar`,
     `vigilia`, `status`, `swarm`, `meta`);
   - Auditoria AST global confirmando zero imports quebrados ou código morto de módulos/handlers removidos;
   - Preservação de `15` colunas em `dossie_servidores_alvo` e SHA-256 byte-exato dos system prompts.
========================================================================================
"""

from __future__ import annotations

import ast
import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, List

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.colonia_viva import OrquestradorColoniaViva, TarefaColonia  # noqa: E402
from Core.console_soberano import (  # noqa: E402
    MotherMindConsoleWorker,
    ProcessadorSoberanoMotherMind,
    TipoRotaInteracao,
)
from Core.escudo_simplex import DominioOperacional  # noqa: E402
from Core.intelligence_gatherer import IntelligenceGatherer  # noqa: E402
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM  # noqa: E402
from Core.logger_operacional import LoggerOperacionalSessao  # noqa: E402
from Core.ollama_adapter import OllamaAdapter  # noqa: E402
from Core.policy_engine import EfeitoPolitica  # noqa: E402
from Core.telemetria_stream import NivelTelemetria, TelemetriaStream  # noqa: E402
from Core.terminal_harness import CausaErroTerminal  # noqa: E402
from Core.validacao_controlada import SintetizadorSondasOllama  # noqa: E402
from Core.web_api_dados import obter_status_labs_ro  # noqa: E402
from main import construir_parser  # noqa: E402
from mother import MotherMind  # noqa: E402


class _HandlerOllamaLentoADR051(http.server.BaseHTTPRequestHandler):
    """Servidor HTTP local real simulando Ollama com latência controlada (~350ms)."""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/api/tags"):
            corpo = json.dumps({"models": [{"name": "mothermind"}]}).encode("utf-8")
            ctype = "application/json; charset=utf-8"
        else:
            corpo = b"Ollama is running"
            ctype = "text/plain; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def do_POST(self) -> None:  # noqa: N802
        tam = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(tam)
        time.sleep(0.35)
        payload = json.dumps(
            {
                "model": "mothermind",
                "message": {
                    "role": "assistant",
                    "content": "DELIBERACAO_LOOPBACK_REAL_OK: Estado auditado em modo somente leitura.",
                },
                "done": True,
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class _ServidorOllamaLabADR051:
    """Servidor HTTP local em 127.0.0.1 para /api/tags e /api/chat de treino de lab."""

    def __init__(self, respostas: List[Dict[str, Any]]) -> None:
        self._respostas = list(respostas)
        self._lock = threading.Lock()
        self._srv: http.server.ThreadingHTTPServer | None = None
        self._th: threading.Thread | None = None
        self.porta: int = 0

    @property
    def endpoint_url(self) -> str:
        return f"http://127.0.0.1:{self.porta}"

    def __enter__(self) -> "_ServidorOllamaLabADR051":
        parent = self

        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/api/tags"):
                    body = json.dumps({"models": [{"name": "mothermind:latest"}]}).encode("utf-8")
                else:
                    body = b"Ollama is running"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:  # noqa: N802
                cl = int(self.headers.get("Content-Length") or "0")
                if cl > 0:
                    _ = self.rfile.read(cl)
                with parent._lock:
                    obj = parent._respostas.pop(0) if parent._respostas else {
                        "modo": "CONCLUIDO",
                        "resposta_final": "Relatorio sintetico do Lab N1.",
                        "deseja_mais_passos": False,
                    }
                raw = json.dumps(
                    {
                        "model": "mothermind:latest",
                        "message": {"role": "assistant", "content": json.dumps(obj, ensure_ascii=False)},
                        "done": True,
                        "eval_count": 24,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.porta = int(self._srv.server_address[1])
        self._th = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._th.start()
        return self

    def __exit__(self, *_args: Any) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
        if self._th is not None:
            self._th.join(timeout=2.0)


class TestADR051AposentadoriaEMigracaoCore(unittest.TestCase):
    """Testes migrados do núcleo de negócios + verificação formal da remoção ADR-051."""

    def test_01_telemetria_paranoia_real_colonia_slots_e_zero_sockets_pep578(self) -> None:
        """Migrado de test_interface_btop_e2e.test_inv3 sem dependência da TUI aposentada."""
        ts_sil = TelemetriaStream(mostrar_no_terminal=True)
        ts_sil.configurar_modo_tui(True, limite_historico=500)
        ts_sil.iniciar()
        try:
            self.assertFalse(ts_sil.mostrar_no_terminal)
            self.assertIsNone(ts_sil._thread_stdin)
            for i in range(620):
                ts_sil.emitir(NivelTelemetria.INFO, f"evento-sil-{i}")
            time.sleep(0.15)
            ultimos = ts_sil.obter_ultimos_eventos(limite=600)
            self.assertEqual(len(ultimos), 500)
            self.assertIn("evento-sil-619", ultimos[-1].mensagem)
        finally:
            ts_sil.encerrar()

        intel_limpo = IntelligenceGatherer().analisar_recurso_portatil(
            "127.0.0.1", 8080, tipo_recurso="rede", ferramenta=sys.executable
        )
        intel_hostil = IntelligenceGatherer().analisar_recurso_portatil(
            "127.0.0.1",
            8080,
            tipo_recurso="rede",
            ferramenta="probe",
            historico_epigenetico=[
                {
                    "padrao_assinatura": "ferramenta:probe:NET_REFUSED_OR_DROP:127.0.0.1:8080",
                    "risco_aprendido": 0.85,
                    "classe_causa": "AMBIENT_HOSTILE",
                    "eh_estrutural": True,
                    "alvo_recurso": "127.0.0.1:8080",
                }
            ],
            circuit_breaker_aberto=True,
            modo_contingencia_hac=False,
        )
        self.assertGreater(intel_hostil.nivel_paranoia_inicial, 0.50)
        self.assertGreater(intel_hostil.nivel_paranoia_inicial, intel_limpo.nivel_paranoia_inicial)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "colonia_slots_migrado.db")
            mother = MotherMind(db_path=db_path, silencioso=True)
            ts_col = TelemetriaStream(mostrar_no_terminal=False, limite_historico=500)
            ts_col.configurar_modo_tui(True, limite_historico=500)
            ts_col.iniciar()
            mother.vincular_telemetria_stream(ts_col)
            orq = OrquestradorColoniaViva(mother, telemetria=ts_col)
            try:
                mother.policy_engine.atualizar_config_colonia(max_spores=6)
                orq.iniciar()
                tel_ini = orq.obter_telemetria()
                self.assertEqual(len(tel_ini.slots_spores), 6)
                self.assertEqual(tel_ini.spores_dormindo, 6)

                tarefas = [
                    TarefaColonia(
                        tarefa_id=f"slot-t-{i}",
                        ferramenta="python",
                        argv=(sys.executable, "-c", "import time; time.sleep(0.20); print('SLOT_OK')"),
                        alvo_recurso="127.0.0.1",
                        dominio=DominioOperacional.CLI_TERMINAL,
                        timeout_s=10.0,
                    )
                    for i in range(4)
                ]
                viu_exec = False
                res_holder: List[object] = []

                def _rodar() -> None:
                    res_holder.extend(orq.executar_lote(tarefas, timeout_lote_s=15.0))

                th = threading.Thread(target=_rodar, daemon=True)
                th.start()
                prazo = time.monotonic() + 5.0
                while th.is_alive() and time.monotonic() < prazo:
                    tel_m = orq.obter_telemetria()
                    if tel_m.spores_executando > 0 and any(s.estado == "EXECUTANDO" for s in tel_m.slots_spores):
                        viu_exec = True
                        break
                    time.sleep(0.02)
                th.join(timeout=15.0)

                self.assertTrue(viu_exec)
                self.assertEqual(len(res_holder), 4)
                self.assertEqual(orq.obter_telemetria().spores_executando, 0)

                self.assertEqual(orq.redimensionar_pool(3), 3)
                self.assertEqual([s.slot_id for s in orq.obter_telemetria().slots_spores], [0, 1, 2])

                # PEP 578: polling contínuo de telemetria gera 0 sockets
                eventos_rede: List[str] = []
                ativo = [True]

                def _hook(ev: str, _args: object) -> None:
                    if ativo[0] and ev in ("socket.__new__", "socket.connect", "socket.sendto", "socket.sendmsg"):
                        eventos_rede.append(ev)

                sys.addaudithook(_hook)
                try:
                    for _ in range(30):
                        _ = orq.obter_telemetria()
                finally:
                    ativo[0] = False
                self.assertEqual(eventos_rede, [])
            finally:
                orq.parar(aguardar_s=5.0)
                mother.vincular_telemetria_stream(None)
                ts_col.encerrar()
                mother.fechar()

    def test_02_portao_soberano_dry_run_abstencoes_policy_crud_e_veto_hac(self) -> None:
        """Migrado de test_interface_btop_e2e.test_inv4 + test_auditoria_01 sem CockpitColoniaTUI."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "soberano_migrado.db")
            script_probe = os.path.join(tmp, "cli_real_probe.py")
            Path(script_probe).write_text(
                "import argparse\n"
                "p = argparse.ArgumentParser()\n"
                "p.add_argument('--alvo', default='127.0.0.1')\n"
                "ns = p.parse_args()\n"
                "print(f'REAL_PROBE_OK:{ns.alvo}')\n",
                encoding="utf-8",
            )

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOllamaLentoADR051)
            port_http = int(srv.server_address[1])
            t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
            t_srv.start()

            adapter = OllamaAdapter(endpoint_url=f"http://127.0.0.1:{port_http}", modelo="mothermind", timeout_segundos=3.0)
            mother = MotherMind(db_path=db_path, silencioso=True, llm_adapter=adapter)
            ts = TelemetriaStream(mostrar_no_terminal=False, limite_historico=500)
            ts.configurar_modo_tui(True, limite_historico=500)
            ts.iniciar()
            mother.vincular_telemetria_stream(ts)
            orq = OrquestradorColoniaViva(mother, telemetria=ts)
            orq.iniciar()
            proc = ProcessadorSoberanoMotherMind(mother=mother, colonia=orq)
            worker = MotherMindConsoleWorker(proc)
            worker.iniciar()
            try:
                # 1. Worker assíncrono não bloqueante durante HTTP de 350ms
                self.assertTrue(worker.submeter("qual o status atual da colônia?"))
                respostas_txt: List[str] = []
                deadline = time.monotonic() + 4.0
                while time.monotonic() < deadline and not any("DELIBERACAO_LOOPBACK_REAL_OK" in t for t in respostas_txt):
                    for rw in worker.drenar_respostas():
                        if rw.resumo_texto:
                            respostas_txt.append(rw.resumo_texto)
                    time.sleep(0.02)
                self.assertTrue(any("DELIBERACAO_LOOPBACK_REAL_OK" in t for t in respostas_txt))

                # 2. Policy CRUD + LookupError + atalhos '/'
                self.assertIn("[POLICY-CREATE]", proc.processar_entrada("policy create --nome r_m --efeito ALLOW --alvos 127.0.0.1 --prioridade 50").resumo_texto)
                self.assertIn("[POLICY-UPDATE]", proc.processar_entrada("policy update r_m --prioridade 5 --alvos 127.0.0.1,10.0.0.1").resumo_texto)
                self.assertEqual(mother.policy_engine.obter_regra("r_m").prioridade, 5)
                self.assertIn("[POLICY-DISABLE]", proc.processar_entrada("policy disable r_m").resumo_texto)
                self.assertFalse(mother.policy_engine.obter_regra("r_m").ativa)
                self.assertIn("[POLICY-ENABLE]", proc.processar_entrada("policy enable r_m").resumo_texto)
                self.assertIn("[POLICY-DELETE]", proc.processar_entrada("policy delete r_m").resumo_texto)
                self.assertIsNone(mother.policy_engine.obter_regra("r_m"))
                self.assertIn("[POLICY-ERRO]", proc.processar_entrada("policy get 999999").resumo_texto)

                self.assertEqual(proc.processar_entrada("/status").rota, TipoRotaInteracao.CONSULTA_READONLY)
                self.assertEqual(proc.processar_entrada("/spores").rota, TipoRotaInteracao.CONSULTA_READONLY)
                proc.processar_entrada("/pause")
                self.assertTrue(orq.obter_telemetria().pausado)
                proc.processar_entrada("/resume")
                self.assertFalse(orq.obter_telemetria().pausado)
                proc.processar_entrada("/spawn 4")
                self.assertEqual(orq.obter_telemetria().max_spores, 4)

                # 3. Cadastro real + rate_limit=1 dry-run T1 + execução autônoma + abstenções
                ficha = mother.terminal_harness.registrar_ferramenta(
                    nome="cli_real_probe", binario=sys.executable, usar_help=True, prefixo_args=(script_probe,)
                )
                self.assertIn("--alvo", ficha.flags_descobertas)
                mother.policy_engine.criar_regra(
                    nome="allow_probe_rl1",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    ferramentas=["cli_real_probe"],
                    rate_limit_por_min=1,
                    prioridade=10,
                )
                mother.policy_engine.criar_regra(
                    nome="deny_proibido",
                    efeito=EfeitoPolitica.DENY,
                    escopo_alvos=["10.88.88.88"],
                    ferramentas=["*"],
                    prioridade=1,
                )
                for _ in range(5):
                    pre = proc.executar_pre_testes_passivos(
                        ferramenta="cli_real_probe",
                        argv=(sys.executable, script_probe, "--alvo", "127.0.0.1"),
                        alvo_recurso="127.0.0.1",
                    )
                    self.assertTrue(pre.t1_policy_ok and pre.t2_anti_injection_ok)

                resp_auto = proc.processar_entrada("tool run --nome cli_real_probe --alvo 127.0.0.1 -- --alvo 127.0.0.1")
                self.assertTrue(resp_auto.executado_autonomamente)
                self.assertEqual(resp_auto.resultado_execucao.causa, CausaErroTerminal.SUCESSO)
                self.assertIn("REAL_PROBE_OK:127.0.0.1", resp_auto.resultado_execucao.stdout)

                # DENY sem bypass + injection sem bypass
                resp_deny = proc.processar_entrada("tool run --nome cli_real_probe --alvo 10.88.88.88 -- --alvo 10.88.88.88")
                self.assertTrue(resp_deny.requer_escolha_operador)
                self.assertTrue(all(op.tipo_acao != "EXECUTAR_EXPLICITO" for op in resp_deny.deliberacao_pendente.opcoes))
                proc.processar_entrada("cancelar")

                resp_inj = proc.processar_entrada("tool run --nome cli_real_probe --alvo 127.0.0.1 -- --alvo 127.0.0.1;whoami")
                self.assertTrue(resp_inj.requer_escolha_operador)
                self.assertFalse(resp_inj.pre_testes.t2_anti_injection_ok)
                proc.processar_entrada("cancelar")

                # Revalidação estrita de EXECUTAR_EXPLICITO sob HAC=True
                mother.policy_engine.limpar_todas_regras()
                orq.pausar()
                resp_paus = proc.processar_entrada("tool run --nome cli_real_probe --alvo 127.0.0.1 -- --alvo 127.0.0.1")
                self.assertTrue(resp_paus.requer_escolha_operador)
                idx_expl = next(
                    (op.indice for op in resp_paus.deliberacao_pendente.opcoes if op.tipo_acao == "EXECUTAR_EXPLICITO"),
                    None,
                )
                self.assertIsNotNone(idx_expl)
                with mother._state_lock:
                    mother.escudo_rta.modo_contingencia_hac = True
                resp_veto_hac = proc.processar_entrada(str(idx_expl))
                self.assertFalse(resp_veto_hac.executado_autonomamente)
                self.assertIn("VETO-INVIOLAVEL", resp_veto_hac.resumo_texto)
            finally:
                worker.encerrar(timeout_s=3.0)
                orq.parar(aguardar_s=5.0)
                mother.vincular_telemetria_stream(None)
                ts.encerrar()
                mother.fechar()
                srv.shutdown()
                srv.server_close()
                t_srv.join(timeout=2.0)

            # Fail-closed explícito (LLM_INDISPONIVEL) contra porta fechada
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_tmp:
                s_tmp.bind(("127.0.0.1", 0))
                porta_off = int(s_tmp.getsockname()[1])
            ad_off = OllamaAdapter(endpoint_url=f"http://127.0.0.1:{porta_off}", modelo="mothermind", timeout_segundos=0.5)
            m_off = MotherMind(db_path=os.path.join(tmp, "off.db"), silencioso=True, llm_adapter=ad_off)
            try:
                r_off = m_off.processar_interacao_soberana("quantas castas temos?")
                self.assertEqual(r_off.modo_motor, "LLM_INDISPONIVEL")
                self.assertIn("[LLM-INDISPONIVEL]", r_off.resumo_texto)
            finally:
                m_off.fechar()

    def test_03_comandos_ml_logs_e_lab_start_stop_treinar_via_worker(self) -> None:
        """Migrado de test_tui_cockpit_v2.test_07 + test_08 sem CockpitColoniaTUI."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            db_path = str(tmp_p / "cmd_ml_lab.db")
            logs_dir = tmp_p / "logs"
            log_op = LoggerOperacionalSessao(modo="test_core", dir_logs=logs_dir, db_path=db_path)
            mother = MotherMind(db_path=db_path, silencioso=True)
            mother.logger_operacional = log_op
            try:
                proc = ProcessadorSoberanoMotherMind(mother=mother, logger_operacional=log_op)
                r_ml = proc.processar_entrada("/ml")
                self.assertTrue(r_ml.executado_autonomamente)
                self.assertIn("Yuki ML", "\n".join(r_ml.linhas_detalhe))
                self.assertIn("Nythral ML", "\n".join(r_ml.linhas_detalhe))

                r_insp = proc.processar_entrada("/ml inspect nmap")
                self.assertTrue(r_insp.executado_autonomamente)
                self.assertIn("nmap:rapido_top1000", "\n".join(r_insp.linhas_detalhe))

                r_logs = proc.processar_entrada("/logs list")
                self.assertIn("[LOGS]", r_logs.resumo_texto)

                r_start = proc.processar_entrada("/lab start 1 --portas-dinamicas")
                self.assertTrue(r_start.executado_autonomamente)
                est_lab = proc.obter_estado_lab_sessao()
                self.assertEqual(est_lab["nivel_ativo"], 1)
                ip_lab, porta_http = str(est_lab["ip"]), int(est_lab["portas"]["http"])
                with socket.create_connection((ip_lab, porta_http), timeout=2.0) as s_conn:
                    s_conn.sendall(b"GET /health HTTP/1.1\r\nHost: lab\r\nConnection: close\r\n\r\n")
                    self.assertIn("200 OK", s_conn.recv(1024).decode("utf-8", errors="replace"))

                r_stop = proc.processar_entrada("/lab stop")
                self.assertIn("encerrado", r_stop.resumo_texto)
                self.assertIsNone(proc.obter_estado_lab_sessao()["nivel_ativo"])
            finally:
                log_op.fechar()
                mother.fechar()

            # /lab treinar via MotherMindConsoleWorker + Ollama local real + leitura ?mode=ro
            respostas = [{"modo": "CONCLUIDO", "resposta_final": "Relatorio Lab N1.", "deseja_mais_passos": False}]
            with _ServidorOllamaLabADR051(respostas) as ollama:
                db_tr = str(tmp_p / "train_worker.db")
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=ollama.endpoint_url,
                    modelo="mothermind:latest",
                    exigir_disponibilidade=True,
                    validar_tags_boot=True,
                )
                m_tr = MotherMind(db_path=db_tr, silencioso=True, config_llm=cfg)
                col = OrquestradorColoniaViva(mother=m_tr)
                col.iniciar()
                worker = MotherMindConsoleWorker(ProcessadorSoberanoMotherMind(mother=m_tr, colonia=col))
                worker.iniciar()
                try:
                    self.assertTrue(worker.submeter("/lab treinar 1 1 --portas-dinamicas"))
                    vistos: List[str] = []
                    prazo = time.monotonic() + 20.0
                    while time.monotonic() < prazo:
                        for rw in worker.drenar_respostas():
                            if rw.resumo_texto:
                                vistos.append(rw.resumo_texto)
                            vistos.extend(rw.linhas_detalhe)
                        if any("LAB-TREINO-CONCLUIDO" in t for t in vistos):
                            break
                        time.sleep(0.05)
                    self.assertTrue(any("LAB-TREINO-CONCLUIDO" in t for t in vistos), f"Saída: {vistos}")
                    st_labs = obter_status_labs_ro(db_tr)
                    self.assertGreaterEqual(len(st_labs.get("niveis") or []), 4)
                finally:
                    worker.encerrar(timeout_s=2.0)
                    col.parar(aguardar_s=2.0)
                    m_tr.fechar()

    def test_04_remocao_interfaces_legadas_subcomandos_ativos_e_auditoria_ast(self) -> None:
        """Comprova remoção de Core/tui_colonia.py, rejeição RC=2 das CLIs aposentadas e 0 imports mortos."""
        # 1. Core/tui_colonia.py removido
        self.assertFalse((RAIZ_PROJETO / "Core" / "tui_colonia.py").exists())

        # 2. Subcomandos aposentados rejeitados com RC=2 no parser e via subprocesso
        parser = construir_parser()
        for cmd_aposentado in ("shell", "demo", "ui", "monitor", "operar", "recon"):
            with self.assertRaises(SystemExit) as cm:
                parser.parse_args([cmd_aposentado])
            self.assertEqual(cm.exception.code, 2, f"Subcomando aposentado '{cmd_aposentado}' ainda aceito!")

        proc_ui = subprocess.run(
            [sys.executable, str(RAIZ_PROJETO / "main.py"), "ui"],
            cwd=str(RAIZ_PROJETO),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc_ui.returncode, 2)

        # 3. Todos os subcomandos ativos preservados no parser
        subparsers_action = next(
            act for act in parser._actions if hasattr(act, "choices") and isinstance(act.choices, dict)
        )
        ativos = set(subparsers_action.choices.keys())
        esperados = {
            "missao",
            "web",
            "studio",
            "pedir",
            "dossie",
            "host-lpe",
            "policy",
            "tool",
            "ml",
            "cve",
            "lab",
            "db",
            "logs",
            "explicar",
            "vigilia",
            "status",
            "swarm",
            "meta",
        }
        self.assertTrue(esperados.issubset(ativos), f"Faltando subcomandos ativos: {esperados - ativos}")
        for rem in ("shell", "demo", "ui", "monitor", "operar", "recon"):
            self.assertNotIn(rem, ativos)

        # 4. Auditoria AST global: zero imports de módulos/símbolos removidos em todo o repositório
        simbolos_proibidos = {
            "CockpitColoniaTUI",
            "ObservadorSQLiteHibrido",
            "_cmd_shell",
            "_cmd_demo",
            "_cmd_ui",
            "_cmd_operar",
            "_cmd_recon",
            "_executar_warmup_shell",
        }
        alvos_py: List[Path] = []
        for raiz_rel in ("Core", "Spores", "tests"):
            for p in sorted((RAIZ_PROJETO / raiz_rel).rglob("*.py")):
                if "__pycache__" not in p.parts:
                    alvos_py.append(p)
        for arq_raiz in ("main.py", "mother.py"):
            alvos_py.append(RAIZ_PROJETO / arq_raiz)

        violacoes: List[str] = []
        for p in alvos_py:
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for a in node.names:
                        if "tui_colonia" in a.name:
                            violacoes.append(f"{p.relative_to(RAIZ_PROJETO)}:{node.lineno}: import {a.name}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if "tui_colonia" in mod:
                        violacoes.append(f"{p.relative_to(RAIZ_PROJETO)}:{node.lineno}: from {mod} import ...")
                    for a in node.names:
                        if a.name in simbolos_proibidos:
                            violacoes.append(f"{p.relative_to(RAIZ_PROJETO)}:{node.lineno}: import {a.name}")
        self.assertEqual(violacoes, [], f"Imports quebrados/mortos encontrados: {violacoes}")

    def test_05_invariantes_prompts_sha256_e_hivemind_db_integro(self) -> None:
        """Confirma SHA-256 byte-exato dos system prompts e 15 colunas em dossie_servidores_alvo."""
        sp_react = ProcessadorSoberanoMotherMind._construir_system_prompt_react(None)
        self.assertEqual(len(sp_react), 1666)
        self.assertEqual(
            hashlib.sha256(sp_react.encode("utf-8")).hexdigest(),
            "2d20aa393ec87176ae63ab3135b63d7a4e444f3f1570c22dd4d65a776dcbd2e4",
        )
        sp_sint = SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE
        self.assertEqual(len(sp_sint), 1709)
        self.assertEqual(
            hashlib.sha256(sp_sint.encode("utf-8")).hexdigest(),
            "f246a657d7d29c2aec87eeec24e3186fa9ecd19d5062e3fdfa834f20b0e1af67",
        )

        db_orig = RAIZ_PROJETO / "hivemind.db"
        self.assertTrue(db_orig.is_file())
        conn = sqlite3.connect(f"file:{db_orig}?mode=ro", uri=True)
        try:
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            cols = [r[1] for r in conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()]
            self.assertEqual(len(cols), 15)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
