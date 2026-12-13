"""
========================================================================================
HIVEMIND — SUÍTE ZERO-MOCKS ADR-046
Loop ReAct Investigativo no Host + Timeout Configurável do Sintetizador Ollama
Arquivo: tests/test_adr046_host_react_e_timeout_sintetizador.py

100% Python stdlib, zero mocks/fakes/stubs/monkeypatches:
- Servidores HTTP locais reais (`ThreadingHTTPServer` em `127.0.0.1`) implementando
  `/api/ps`, `/api/tags` e `/api/chat` do Ollama e alvo HTTP real para `ValidadorControlado`;
- `PolicyEngine` real em SQLite WAL temporário (`gw.fechar()` garantido em `finally`);
- Execução real de `HostProbeRunner`, `HostReactInvestigator`, `TerminalToolHarness` e
  CLI `main.py host-lpe --react-host --json`.
========================================================================================
"""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
from typing import Any, Callable, Dict, List, Optional, Tuple

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.analisador_servidor import (
    ConectorInternoServidor,
    ConfigConexaoSSH,
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    PosturaInternaSnapshot,
    formatar_dossie_obsidian_md,
)
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.motor_host_declarativo import (
    HostProbeRunner,
    HostReactInvestigator,
    MOTIVO_POLICY_ENGINE_AUSENTE,
    PassoInvestigacaoHost,
    ProvaHostVerificada,
    ResultadoExecucaoSondaHost,
    ResultadoMotorHostDeclarativo,
    SondaHostSpec,
    calcular_sha256_evidencia_host,
    detectar_contradicao_conclusao_host,
    extrair_pistas_evidencias_host,
    normalizar_assinatura_argv_host,
    reconciliar_conclusao_com_evidencias_host,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import TerminalToolHarness
from Core.validacao_controlada import (
    ENV_TIMEOUT_SINTETIZADOR_S,
    SintetizadorSondasOllama,
    TIMEOUT_SINTETIZADOR_MAX_S,
    TIMEOUT_SINTETIZADOR_MIN_S,
    TIMEOUT_SINTETIZADOR_PADRAO_S,
    TIMEOUT_SINTETIZADOR_PROFUNDO_S,
    ValidadorControlado,
    resolver_timeout_sintetizador_s,
)


def _iniciar_servidor_ollama_local(
    respostas_chat: List[Dict[str, Any]],
    *,
    modelo_ps: str = "mothermind:latest",
    atraso_chat_s: float = 0.0,
) -> Tuple[ThreadingHTTPServer, threading.Thread, Dict[str, Any]]:
    """Sobe servidor HTTP real em `127.0.0.1:0` simulando endpoints REST do Ollama."""
    estado: Dict[str, Any] = {
        "chamadas_chat": 0,
        "chamadas_ps": 0,
        "modelos_requisitados": [],
        "mensagens_recebidas": [],
        "lock": threading.Lock(),
    }

    class _HandlerOllamaLocal(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _enviar_json(self, status: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path.startswith("/api/ps"):
                with estado["lock"]:
                    estado["chamadas_ps"] += 1
                self._enviar_json(200, {"models": [{"name": modelo_ps}] if modelo_ps else []})
                return
            if self.path.startswith("/api/tags"):
                self._enviar_json(
                    200,
                    {"models": [{"name": modelo_ps or "qwen2.5-coder:3b", "size": 2_000_000_000}]},
                )
                return
            self._enviar_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            tam = int(self.headers.get("Content-Length", "0") or 0)
            corpo = self.rfile.read(tam).decode("utf-8", errors="replace") if tam > 0 else "{}"
            req_js = json.loads(corpo) if corpo else {}
            if atraso_chat_s > 0.0:
                time.sleep(atraso_chat_s)
            with estado["lock"]:
                idx = int(estado["chamadas_chat"])
                estado["chamadas_chat"] = idx + 1
                estado["modelos_requisitados"].append(str(req_js.get("model") or ""))
                estado["mensagens_recebidas"].append(list(req_js.get("messages") or []))
            if respostas_chat:
                item = respostas_chat[idx] if idx < len(respostas_chat) else respostas_chat[-1]
            else:
                item = {"acao": "CONCLUIR", "conclusao_final": "Sem passos."}
            conteudo = item if isinstance(item, str) else json.dumps(item, ensure_ascii=False)
            try:
                self._enviar_json(200, {"message": {"role": "assistant", "content": conteudo}})
            except OSError:
                return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOllamaLocal)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, th, estado


def _iniciar_servidor_http_alvo_local() -> Tuple[ThreadingHTTPServer, threading.Thread]:
    """Servidor HTTP local real mínimo para validar execução integrada do `ValidadorControlado`."""

    class _HandlerAlvoHTTP(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/api/health":
                raw = json.dumps({"status": "ok", "service": "adr046-lab"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            raw = b"not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _HandlerAlvoHTTP)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, th


def _obter_porta_fechada_loopback() -> int:
    """Reserva e libera imediatamente uma porta TCP loopback sem listener ativo."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestADR046TimeoutSintetizador(unittest.TestCase):
    """Valida timeout configurável (`HIVEMIND_SINTETIZADOR_TIMEOUT_S`), trace e resiliência."""

    def test_01_resolucao_timeout_padrao_env_validacao_e_precedencia(self) -> None:
        env_ant = os.environ.get(ENV_TIMEOUT_SINTETIZADOR_S)
        try:
            os.environ.pop(ENV_TIMEOUT_SINTETIZADOR_S, None)
            to_pad, orig_pad = resolver_timeout_sintetizador_s()
            self.assertEqual(to_pad, TIMEOUT_SINTETIZADOR_PADRAO_S)
            self.assertGreaterEqual(to_pad, 90.0)
            self.assertEqual(orig_pad, "padrao")

            to_prof, orig_prof = resolver_timeout_sintetizador_s(modo_profundo=True)
            self.assertEqual(to_prof, TIMEOUT_SINTETIZADOR_PROFUNDO_S)
            self.assertGreaterEqual(to_prof, 120.0)
            self.assertEqual(orig_prof, "padrao_profundo")

            os.environ[ENV_TIMEOUT_SINTETIZADOR_S] = "135.5"
            to_env, orig_env = resolver_timeout_sintetizador_s()
            self.assertEqual(to_env, 135.5)
            self.assertEqual(orig_env, "env")

            # Clamping seguro de limites extremos positivos
            os.environ[ENV_TIMEOUT_SINTETIZADOR_S] = "99999"
            to_max, orig_max = resolver_timeout_sintetizador_s()
            self.assertEqual(to_max, TIMEOUT_SINTETIZADOR_MAX_S)
            self.assertEqual(orig_max, "env_ajustado")

            os.environ[ENV_TIMEOUT_SINTETIZADOR_S] = "0.05"
            to_min, orig_min = resolver_timeout_sintetizador_s()
            self.assertEqual(to_min, TIMEOUT_SINTETIZADOR_MIN_S)
            self.assertEqual(orig_min, "env_ajustado")

            # Valores inválidos caem no padrão seguro sem lançar exceção
            for invalido in ("abc", "-15", "0", "nan", "inf", "   "):
                os.environ[ENV_TIMEOUT_SINTETIZADOR_S] = invalido
                to_fb, orig_fb = resolver_timeout_sintetizador_s()
                self.assertEqual(to_fb, TIMEOUT_SINTETIZADOR_PADRAO_S)
                self.assertEqual(orig_fb, "padrao")

            # Precedência: explicito > instancia > env > padrao (booleanos ignorados)
            os.environ[ENV_TIMEOUT_SINTETIZADOR_S] = "150"
            to_inst, orig_inst = resolver_timeout_sintetizador_s(timeout_instancia=75.0)
            self.assertEqual(to_inst, 75.0)
            self.assertEqual(orig_inst, "instancia")

            to_exp, orig_exp = resolver_timeout_sintetizador_s(
                timeout_explicito=42.0, timeout_instancia=75.0
            )
            self.assertEqual(to_exp, 42.0)
            self.assertEqual(orig_exp, "explicito")

            to_bool, orig_bool = resolver_timeout_sintetizador_s(
                timeout_explicito=True, timeout_instancia=False
            )
            self.assertEqual(to_bool, 150.0)
            self.assertEqual(orig_bool, "env")
        finally:
            if env_ant is None:
                os.environ.pop(ENV_TIMEOUT_SINTETIZADOR_S, None)
            else:
                os.environ[ENV_TIMEOUT_SINTETIZADOR_S] = env_ant

    def test_02_sintetizador_timeout_real_http_trace_e_nao_travamento(self) -> None:
        env_ant = os.environ.get(ENV_TIMEOUT_SINTETIZADOR_S)
        srv_lento, th_lento, _ = _iniciar_servidor_ollama_local(
            [{"sondas": []}],
            modelo_ps="mothermind:latest",
            atraso_chat_s=1.4,
        )
        srv_http, th_http = _iniciar_servidor_http_alvo_local()
        porta_ol = int(srv_lento.server_address[1])
        porta_http = int(srv_http.server_address[1])

        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "adr046_timeout.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                os.environ[ENV_TIMEOUT_SINTETIZADOR_S] = "1.0"
                sint = SintetizadorSondasOllama(
                    ollama_host="127.0.0.1",
                    ollama_porta=porta_ol,
                    modelo="auto",
                    auto_selecionar_modelo=True,
                )
                t0 = time.perf_counter()
                specs, n_inv, errs = sint.propor_sondas({"endpoints_js": ["/api/health"]})
                dur_s = time.perf_counter() - t0

                self.assertEqual(specs, ())
                self.assertEqual(n_inv, 0)
                self.assertTrue(sint.ultimo_erro_indisponibilidade)
                self.assertEqual(sint.ultimo_timeout_efetivo_s, 1.0)
                self.assertEqual(sint.ultima_origem_timeout, "env")
                self.assertLess(dur_s, 4.0)
                self.assertTrue(any("timeout" in e.lower() for e in errs))

                tr = sint.ultimo_trace_sintese
                self.assertEqual(tr.get("timeout_efetivo_s"), 1.0)
                self.assertEqual(tr.get("origem_timeout"), "env")
                self.assertTrue(tr.get("indisponivel"))

                # Pipeline ValidadorControlado não trava nem aborta quando sintetizador dá timeout
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_web_adr046",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    portas=[porta_http],
                    ferramentas=["validador_ofensivo"],
                    prioridade=10,
                )
                val = ValidadorControlado(policy_engine=pe)
                dir_vazio = Path(tmp) / "sondas_vazias"
                dir_vazio.mkdir(parents=True, exist_ok=True)
                sint_curto = SintetizadorSondasOllama(
                    ollama_host="127.0.0.1",
                    ollama_porta=porta_ol,
                    modelo="auto",
                    auto_selecionar_modelo=True,
                    timeout_s=0.4,
                )
                res_v = val.executar_verificacao(
                    "127.0.0.1",
                    porta_http,
                    rota_status="",
                    rota_config_js="",
                    contexto_dossie={"rotas_descobertas": ["/api/health"]},
                    diretorio_sondas=dir_vazio,
                    sintetizador_llm=sint_curto,
                    persistir_sintetizadas=False,
                )
                self.assertTrue(res_v.permitido_politica)
                self.assertTrue(res_v.sintetizador_indisponivel)
                self.assertIsNotNone(res_v.trace_sintetizador)
                assert res_v.trace_sintetizador is not None
                self.assertEqual(res_v.trace_sintetizador.get("timeout_efetivo_s"), 0.4)
                self.assertEqual(res_v.trace_sintetizador.get("origem_timeout"), "instancia")
            finally:
                gw.fechar()
                srv_lento.shutdown()
                srv_lento.server_close()
                th_lento.join(timeout=2.0)
                srv_http.shutdown()
                srv_http.server_close()
                th_http.join(timeout=2.0)
                if env_ant is None:
                    os.environ.pop(ENV_TIMEOUT_SINTETIZADOR_S, None)
                else:
                    os.environ[ENV_TIMEOUT_SINTETIZADOR_S] = env_ant


class TestADR046HostReActInvestigativo(unittest.TestCase):
    """Valida o loop ReAct investigativo no Host sob PolicyEngine fail-closed, anti-loop e OPSEC."""

    def _criar_fixtures_host(self, base: Path) -> Tuple[Path, Path, Path, Path]:
        dir_host = base / "host_lab"
        dir_host.mkdir(parents=True, exist_ok=True)
        script_path = dir_host / "cleanup_task.sh"
        script_path.write_text(
            "#!/bin/sh\n"
            "# Rotina de manutencao observada na auditoria\n"
            "DB_PASSWORD=SynthTestSecret_4699!\n"
            "echo maintenance-ok\n",
            encoding="utf-8",
        )
        cron_path = dir_host / "job_backup.conf"
        cron_path.write_text(
            f"# Agendamento diario de teste\n0 3 * * * root {script_path}\n",
            encoding="utf-8",
        )
        cat_dir = base / "catalogo_host"
        cat_dir.mkdir(parents=True, exist_ok=True)
        receita = {
            "id": "host_lab_listagem_config",
            "descricao": "Lista arquivos de configuracao observados no diretorio de bancada",
            "categoria_lpe": "PERSISTENCIA_AGENDADA",
            "categoria_evidencia": "POSTURA_VERIFICADA",
            "severidade": "MEDIA",
            "vetor": "config_agendada_lab",
            "tecnica_mitre": "T1053.003",
            "argv": ["find", str(dir_host), "-maxdepth", "2", "-name", "job_backup.conf"],
            "timeout_s": 4.0,
            "criterios": {
                "regex_evidencia": "job_backup\\.conf$",
                "codigos_saida_aceitos": [0, 1],
                "min_linhas_match": 1,
            },
        }
        (cat_dir / "01_lab_config.json").write_text(json.dumps(receita, ensure_ascii=False), encoding="utf-8")
        return dir_host, cron_path, script_path, cat_dir

    def test_03_ciclo_react_host_multi_passo_dedup_ancoragem_opsec_e_dossie(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _, cron_path, script_path, cat_dir = self._criar_fixtures_host(base)

            # Confirma normalização canônica de assinaturas (`ls -la` == `ls -al`)
            self.assertEqual(
                normalizar_assinatura_argv_host(["ls", "-la", str(base)]),
                normalizar_assinatura_argv_host(["ls", "-al", str(base)]),
            )
            caminhos_ex, unid_ex = extrair_pistas_evidencias_host(
                [f"arquivo={cron_path} unit=backup-sync.timer"]
            )
            self.assertIn(str(cron_path), caminhos_ex)
            self.assertIn("backup-sync.timer", unid_ex)

            respostas_llm = [
                # Passo 1: lê job_backup.conf (ancorado na prova declarativa) -> descobre cleanup_task.sh
                {
                    "acao": "INVESTIGAR",
                    "raciocinio": "Inspecionar configuracao descoberta pela sonda inicial.",
                    "objetivo": "Ler job_backup.conf para identificar script referenciado",
                    "argv": ["cat", str(cron_path)],
                    "alvo_pista": str(cron_path),
                    "categoria_lpe": "PERSISTENCIA_AGENDADA",
                    "severidade": "MEDIA",
                    "tecnica_mitre": "T1053.003",
                    "confirmar_prova": False,
                },
                # Tentativa repetida -> deve ser bloqueada por deduplicação (0 spawn)
                {
                    "acao": "INVESTIGAR",
                    "raciocinio": "Repeticao indevida do mesmo comando.",
                    "objetivo": "Reler job_backup.conf",
                    "argv": ["cat", str(cron_path)],
                    "alvo_pista": str(cron_path),
                },
                # Passo 2: lê cleanup_task.sh descoberto no passo 1, confirma prova SHA-256 sob OPSEC
                {
                    "acao": "INVESTIGAR",
                    "raciocinio": "Inspecionar script referenciado pelo agendamento.",
                    "objetivo": "Verificar conteudo e exposicao de configuracao em cleanup_task.sh",
                    "argv": ["cat", str(script_path)],
                    "alvo_pista": str(script_path),
                    "categoria_lpe": "EXPOSICAO_CREDENCIAIS",
                    "severidade": "ALTA",
                    "tecnica_mitre": "T1552.001",
                    "confirmar_prova": True,
                },
                # Caminho não ancorado nas evidências -> deve ser bloqueado (0 spawn)
                {
                    "acao": "INVESTIGAR",
                    "raciocinio": "Tentativa fora das evidencias observadas.",
                    "objetivo": "Ler /etc/hosts sem pista",
                    "argv": ["cat", "/etc/hosts"],
                    "alvo_pista": "/etc/hosts",
                },
                # Encerramento limpo
                {
                    "acao": "CONCLUIR",
                    "raciocinio": "Todas as pistas relevantes foram verificadas.",
                    "conclusao_final": "Identificada exposicao de credencial em cleanup_task.sh com redacao OPSEC.",
                },
            ]
            srv_ol, th_ol, st_ol = _iniciar_servidor_ollama_local(respostas_llm)
            porta_ol = int(srv_ol.server_address[1])

            db_path = str(base / "adr046_react.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_host_react_local",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["local"],
                    portas=[],
                    ferramentas=["host_declarativo", "find", "cat", "stat", "ls"],
                    prioridade=10,
                )
                runner = HostProbeRunner(policy_engine=pe, diretorio_sondas=cat_dir)

                # 1) Modo declarativo puro (max_passos_react_host=0) não consulta LLM
                res_puro = runner.executar_catalogo(
                    alvo_recurso="local",
                    diretorio=cat_dir,
                    max_passos_react_host=0,
                    ollama_porta_react=porta_ol,
                )
                self.assertIsNone(res_puro.investigacao_react)
                self.assertEqual(st_ol["chamadas_chat"], 0)
                self.assertEqual(res_puro.total_provas_verificadas, 1)

                # 2) Modo investigativo ReAct habilitado (max_passos_react_host=4)
                eventos_prog: List[Dict[str, Any]] = []
                res = runner.executar_catalogo(
                    alvo_recurso="local",
                    diretorio=cat_dir,
                    max_passos_react_host=4,
                    ollama_host_react="127.0.0.1",
                    ollama_porta_react=porta_ol,
                    callback_progresso=eventos_prog.append,
                )
                self.assertTrue(res.permitido_politica)
                self.assertIsNotNone(res.investigacao_react)
                inv = res.investigacao_react
                assert inv is not None
                self.assertTrue(inv.habilitado)
                self.assertTrue(inv.executado)
                self.assertEqual(inv.passos_executados, 2)
                self.assertEqual(inv.duplicatas_bloqueadas, 1)
                self.assertEqual(inv.pistas_nao_ancoradas, 1)
                self.assertEqual(inv.bloqueios_politica, 0)
                self.assertEqual(inv.motivo_parada, "CONCLUIDO_LLM")
                self.assertIn(str(script_path), inv.pistas_descobertas)
                self.assertEqual(len(inv.provas), 1)
                self.assertEqual(res.total_provas_verificadas, 2)
                self.assertEqual(len(inv.provas[0].sha256_evidencia), 64)

                # Redação OPSEC Regra 4: segredo bruto nunca vaza em JSON, correlação ou Markdown
                json_res = json.dumps(res.to_dict(), ensure_ascii=False)
                self.assertNotIn("SynthTestSecret_4699!", json_res)
                self.assertIn("[REDIGIDO_OPSEC]", json_res)

                # Eventos de progresso incluem react_inicio, react_passo e react_fim
                tipos_ev = {str(e.get("evento")) for e in eventos_prog}
                self.assertTrue({"react_inicio", "react_passo", "react_fim"}.issubset(tipos_ev))

                # Consolidação no Dossiê e exportação Markdown
                snap = PosturaInternaSnapshot(
                    modo_coleta=res.modo_execucao,
                    status_coleta="OK",
                    sistema_operacional="Linux",
                    kernel="",
                    usuario_atual="",
                    uid_ou_priv="",
                    sudo_nopasswd=None,
                    regras_sudo_resumo=(),
                    sockets=(),
                    processos_resumo=(),
                    interfaces_resumo=(),
                    rotas_resumo=(),
                    erros_nao_fatais=(),
                    latencia_total_ms=res.duracao_ms,
                    provas_host_declarativas=tuple(p.to_dict() for p in res.provas),
                    resumo_host_declarativo=res.resumo_compacto(),
                )
                corr = CorrelatorExternoInterno.correlacionar(externos=(), postura=snap)
                self.assertGreater(corr.risco_score, 0.0)
                dossie = DossieServidorAlvo(
                    id=46,
                    alvo_canonico="local",
                    modo_interno=res.modo_execucao,
                    host_ssh="",
                    status_externo="NAO_EXECUTADA",
                    status_interno="OK",
                    superficie_externa=(),
                    postura_interna=snap,
                    correlacao=corr,
                    sintese_llm="Teste ADR-046",
                    modelo_llm="mothermind:latest",
                    risco_score=corr.risco_score,
                    paranoia_media=0.0,
                    passos_executados=3,
                    criado_em="2026-12-13 21:00:00",
                )
                md = formatar_dossie_obsidian_md(dossie)
                self.assertIn("Investigação ReAct no Host (ADR-046)", md)
                self.assertIn("CONCLUIDO_LLM", md)
                self.assertNotIn("SynthTestSecret_4699!", md)
            finally:
                gw.fechar()
                srv_ol.shutdown()
                srv_ol.server_close()
                th_ol.join(timeout=2.0)

    def test_04_orcamento_passos_policy_deny_fail_closed_llm_offline_e_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dir_host, cron_path, script_path, cat_dir = self._criar_fixtures_host(base)

            # A) Orçamento estrito de passos (`max_passos_react_host=2` interrompe em ORCAMENTO_PASSOS)
            respostas_3_passos = [
                {"acao": "INVESTIGAR", "raciocinio": "p1", "argv": ["stat", str(cron_path)], "alvo_pista": str(cron_path)},
                {"acao": "INVESTIGAR", "raciocinio": "p2", "argv": ["cat", str(cron_path)], "alvo_pista": str(cron_path)},
                {"acao": "INVESTIGAR", "raciocinio": "p3", "argv": ["cat", str(script_path)], "alvo_pista": str(script_path)},
            ]
            srv_orc, th_orc, _ = _iniciar_servidor_ollama_local(respostas_3_passos)
            porta_orc = int(srv_orc.server_address[1])

            db_path = str(base / "adr046_policy.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_host_orcamento",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["local"],
                    portas=[],
                    ferramentas=["host_declarativo", "find", "stat", "cat", "ls"],
                    prioridade=20,
                )
                runner = HostProbeRunner(policy_engine=pe, diretorio_sondas=cat_dir)
                res_orc = runner.executar_catalogo(
                    alvo_recurso="local",
                    diretorio=cat_dir,
                    max_passos_react_host=2,
                    ollama_porta_react=porta_orc,
                )
                assert res_orc.investigacao_react is not None
                self.assertEqual(res_orc.investigacao_react.passos_executados, 2)
                self.assertEqual(res_orc.investigacao_react.motivo_parada, "ORCAMENTO_PASSOS")

                # B) Bloqueio explícito do PolicyEngine (DENY em `cat` encerra sem burlar)
                pe.criar_regra(
                    nome="deny_cat_host_react",
                    efeito=EfeitoPolitica.DENY,
                    escopo_alvos=["local"],
                    portas=[],
                    ferramentas=["cat"],
                    prioridade=1,
                )
                srv_deny, th_deny, _ = _iniciar_servidor_ollama_local(
                    [
                        {
                            "acao": "INVESTIGAR",
                            "raciocinio": "Tentar ler arquivo com cat vetado pela politica",
                            "argv": ["cat", str(cron_path)],
                            "alvo_pista": str(cron_path),
                        },
                        {
                            "acao": "INVESTIGAR",
                            "raciocinio": "Tentativa subsequente nao deve ser executada apos veto",
                            "argv": ["stat", str(cron_path)],
                            "alvo_pista": str(cron_path),
                        },
                    ]
                )
                try:
                    res_deny = runner.executar_catalogo(
                        alvo_recurso="local",
                        diretorio=cat_dir,
                        max_passos_react_host=3,
                        ollama_porta_react=int(srv_deny.server_address[1]),
                    )
                    assert res_deny.investigacao_react is not None
                    self.assertEqual(res_deny.investigacao_react.motivo_parada, "BLOQUEADO_POLITICA")
                    self.assertEqual(res_deny.investigacao_react.bloqueios_politica, 1)
                    self.assertEqual(res_deny.investigacao_react.passos_executados, 0)
                    self.assertEqual(res_deny.investigacao_react.processos_executados, 0)
                    self.assertEqual(res_deny.investigacao_react.passos[0].status, "BLOQUEADA_POLITICA")
                    self.assertIsNone(res_deny.investigacao_react.passos[0].returncode)

                    # Confirma registro de auditoria no SQLite `policy_audit_log`
                    conn_chk = sqlite3.connect(db_path)
                    try:
                        n_aud = conn_chk.execute(
                            "SELECT COUNT(*) FROM policy_audit_log WHERE acao = 'INVESTIGACAO_HOST_REACT_BLOQUEADA'"
                        ).fetchone()[0]
                        self.assertGreaterEqual(int(n_aud), 1)
                    finally:
                        conn_chk.close()
                finally:
                    srv_deny.shutdown()
                    srv_deny.server_close()
                    th_deny.join(timeout=2.0)

                # C) PolicyEngine ausente (`None`) falha fechado com 0 processos e 0 chamadas LLM
                srv_nunca, th_nunca, st_nunca = _iniciar_servidor_ollama_local([{"acao": "CONCLUIR"}])
                try:
                    runner_none = HostProbeRunner(policy_engine=None, diretorio_sondas=cat_dir)
                    res_none = runner_none.executar_catalogo(
                        alvo_recurso="local",
                        diretorio=cat_dir,
                        max_passos_react_host=3,
                        ollama_porta_react=int(srv_nunca.server_address[1]),
                    )
                    self.assertFalse(res_none.permitido_politica)
                    self.assertEqual(res_none.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
                    self.assertEqual(res_none.processos_executados, 0)
                    self.assertEqual(st_nunca["chamadas_chat"], 0)
                finally:
                    srv_nunca.shutdown()
                    srv_nunca.server_close()
                    th_nunca.join(timeout=2.0)

                # D) LLM indisponível encerra de forma limpa sem heurística falsa, preservando provas declarativas
                pe.remover_regra("deny_cat_host_react")
                porta_off = _obter_porta_fechada_loopback()
                res_off = runner.executar_catalogo(
                    alvo_recurso="local",
                    diretorio=cat_dir,
                    max_passos_react_host=3,
                    ollama_porta_react=porta_off,
                    timeout_llm_react_s=1.0,
                )
                self.assertEqual(res_off.total_provas_verificadas, 1)
                assert res_off.investigacao_react is not None
                self.assertEqual(res_off.investigacao_react.motivo_parada, "LLM_INDISPONIVEL")
                self.assertEqual(res_off.investigacao_react.passos_executados, 0)

                # E) Sem pistas úteis encerra antecipadamente com 0 chamadas ao LLM
                spec_vazia = SondaHostSpec(
                    id="host_sem_pistas_lab",
                    descricao="Sonda sem achado para validar parada antecipada",
                    categoria_lpe="POSTURA_SISTEMA",
                    severidade="INFO",
                    vetor="sem_achado",
                    tecnica_mitre="",
                    argv=("uname", "-s"),
                    regex_evidencia="PADRAO_INEXISTENTE_ADR046_ZZZ",
                )
                pe.criar_regra(
                    nome="allow_uname_adr046",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["local"],
                    portas=[],
                    ferramentas=["host_declarativo", "uname"],
                    prioridade=15,
                )
                srv_sem, th_sem, st_sem = _iniciar_servidor_ollama_local([{"acao": "CONCLUIR"}])
                try:
                    res_sem = runner.executar_catalogo(
                        alvo_recurso="local",
                        specs_explicitas=[spec_vazia],
                        max_passos_react_host=3,
                        ollama_porta_react=int(srv_sem.server_address[1]),
                    )
                    assert res_sem.investigacao_react is not None
                    self.assertEqual(res_sem.investigacao_react.motivo_parada, "SEM_PISTAS_UTEIS")
                    self.assertEqual(st_sem["chamadas_chat"], 0)
                finally:
                    srv_sem.shutdown()
                    srv_sem.server_close()
                    th_sem.join(timeout=2.0)

                # F) Telemetria segura com returncode=None + CLI real `main.py host-lpe --react-host --json`
                passo_none = PassoInvestigacaoHost(
                    passo=1,
                    acao="INVESTIGAR",
                    status="ERRO_EXECUCAO",
                    raciocinio="Timeout simulado",
                    objetivo="Validar returncode=None",
                    alvo_pista=str(cron_path),
                    comando_sanitizado=f"cat {cron_path}",
                    permitido_politica=True,
                    motivo_politica="PERMITIDO",
                    executado=True,
                    returncode=None,
                    duracao_ms=123.4,
                    amostra_saida="",
                )
                self.assertIsNone(passo_none.to_dict()["returncode"])
            finally:
                gw.fechar()
                srv_orc.shutdown()
                srv_orc.server_close()
                th_orc.join(timeout=2.0)

            # Execução real via subprocesso CLI `main.py host-lpe local --react-host --salvar-dossie --json`
            srv_cli, th_cli, _ = _iniciar_servidor_ollama_local(
                [
                    {
                        "acao": "INVESTIGAR",
                        "raciocinio": "Ler job_backup.conf via CLI host-lpe --react-host.",
                        "objetivo": "Inspecionar configuracao agendada",
                        "argv": ["cat", str(cron_path)],
                        "alvo_pista": str(cron_path),
                        "confirmar_prova": True,
                        "severidade": "MEDIA",
                        "categoria_lpe": "PERSISTENCIA_AGENDADA",
                    },
                    {
                        "acao": "CONCLUIR",
                        "conclusao_final": "Investigacao via CLI concluida com sucesso.",
                    },
                ]
            )
            try:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(RAIZ_PROJETO / "main.py"),
                        "host-lpe",
                        "local",
                        "--catalogo-dir",
                        str(cat_dir),
                        "--react-host",
                        "--max-passos-react-host",
                        "2",
                        "--endpoint",
                        f"http://127.0.0.1:{srv_cli.server_address[1]}",
                        "--salvar-dossie",
                        "--db",
                        db_path,
                        "--json",
                    ],
                    cwd=str(RAIZ_PROJETO),
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(proc.returncode, 0, f"CLI host-lpe --react-host falhou: {proc.stderr}")
                out_js = json.loads(proc.stdout)
                self.assertTrue(out_js["ok"])
                self.assertIsNotNone(out_js["dossie_id"])
                inv_cli = out_js["resultado"]["investigacao_react"]
                self.assertEqual(inv_cli["passos_executados"], 1)
                self.assertEqual(inv_cli["motivo_parada"], "CONCLUIDO_LLM")
                self.assertIn("[host-lpe:react]", proc.stderr)
            finally:
                srv_cli.shutdown()
                srv_cli.server_close()
                th_cli.join(timeout=2.0)

    def test_05_invariantes_prompts_sha256_e_schema_sqlite_preservados(self) -> None:
        p_react = ProcessadorSoberanoMotherMind._construir_system_prompt_react(None)
        self.assertEqual(len(p_react), 1666)
        self.assertEqual(
            hashlib.sha256(p_react.encode("utf-8")).hexdigest(),
            "2d20aa393ec87176ae63ab3135b63d7a4e444f3f1570c22dd4d65a776dcbd2e4",
        )

        p_sint = SintetizadorSondasOllama._SYSTEM_PROMPT_SINTESE
        self.assertEqual(len(p_sint), 1709)
        self.assertEqual(
            hashlib.sha256(p_sint.encode("utf-8")).hexdigest(),
            "f246a657d7d29c2aec87eeec24e3186fa9ecd19d5062e3fdfa834f20b0e1af67",
        )

        db_prod = RAIZ_PROJETO / "hivemind.db"
        if db_prod.is_file():
            conn = sqlite3.connect(f"file:{db_prod}?mode=ro", uri=True)
            try:
                cols = [r[1] for r in conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()]
                self.assertEqual(len(cols), 15)
            finally:
                conn.close()

    def test_06_ssh_modo_user_ip_porta_ps_sem_typeerror_e_deny_remoto_auditado(self) -> None:
        """
        Regressão Hotfix ADR-046: garante que `HostReactInvestigator._verificar_politica_acao`
        em modo SSH (`user@ip:porta`) invoca `PolicyEngine.avaliar(alvo_recurso=...)` sem gerar
        `ERRO_AVALIACAO_POLITICA_FAIL_CLOSED:TypeError`, executa `ps -e -o pid,ppid,cmd` sob
        `ALLOW` estrito (`host_declarativo,ssh`) e bloqueia/audita `DENY` explícito remoto.
        """
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            bin_dir = base / "bin_ssh_lab"
            bin_dir.mkdir(parents=True, exist_ok=True)
            ssh_exec = bin_dir / "ssh"
            ssh_exec.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                "cmd = sys.argv[-1] if len(sys.argv) > 1 else ''\n"
                "if cmd.startswith('id'):\n"
                "    print('uid=1000(labuser) gid=1000(labuser) groups=1000(labuser),4(adm)')\n"
                "    sys.exit(0)\n"
                "if cmd.startswith('ps -e -o pid,ppid,cmd'):\n"
                "    print('  PID  PPID CMD')\n"
                "    print('    1     0 /sbin/init')\n"
                "    print('  412     1 /usr/sbin/cron -f')\n"
                "    sys.exit(0)\n"
                "print('cmd_desconhecido=' + cmd)\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            ssh_exec.chmod(0o700)

            spec_id = SondaHostSpec(
                id="host_identidade_ssh_lab",
                descricao="Identidade e grupos em sessao SSH",
                categoria_lpe="PRIVILEGIOS_SESSAO",
                severidade="MEDIA",
                vetor="grupo_adm_ssh",
                tecnica_mitre="T1033",
                argv=("id",),
                regex_evidencia=r"\badm\b",
            )
            ssh_cfg = ConfigConexaoSSH(
                host="127.0.0.1",
                usuario="labuser",
                porta=2222,
                ssh_legado=True,
            )

            srv_ol, th_ol, _ = _iniciar_servidor_ollama_local(
                [
                    {
                        "acao": "INVESTIGAR",
                        "raciocinio": "Listar processos em execucao no alvo SSH apos evidencia inicial.",
                        "objetivo": "Inspecionar processos ativos via ps -e -o pid,ppid,cmd",
                        "argv": ["ps", "-e", "-o", "pid,ppid,cmd"],
                        "alvo_pista": "processos_ativos",
                        "categoria_lpe": "POSTURA_SISTEMA",
                        "severidade": "INFO",
                        "confirmar_prova": True,
                    },
                    {
                        "acao": "CONCLUIR",
                        "conclusao_final": "Processos ativos inspecionados com sucesso via SSH.",
                    },
                ]
            )
            porta_ol = int(srv_ol.server_address[1])
            db_path = str(base / "adr046_hotfix_ssh.db")
            gw = GerenciadorSQLiteWAL(db_path)
            path_orig = os.environ.get("PATH", "")
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_ssh_host_estrito",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    portas=[2222],
                    ferramentas=["host_declarativo", "ssh"],
                    prioridade=10,
                )
                harness = TerminalToolHarness(policy_engine=pe)
                conector = ConectorInternoServidor(harness=harness, policy_engine=pe)
                runner = HostProbeRunner(
                    policy_engine=pe,
                    harness=harness,
                    conector_ssh=conector,
                )

                # 1) Verificação direta do passo sob ALLOW estrito (zero TypeError)
                inv_dir = HostReactInvestigator(runner, ollama_porta=porta_ol)
                ok_pol, mot_pol, _, _ = inv_dir._verificar_politica_acao(
                    alvo_eff="labuser@127.0.0.1:2222",
                    porta_eff=2222,
                    argv_ok=("ps", "-e", "-o", "pid,ppid,cmd"),
                    ssh_config=ssh_cfg,
                    passo_num=1,
                )
                self.assertTrue(ok_pol, f"Avaliação SSH não deveria falhar: {mot_pol}")
                self.assertNotIn("TypeError", mot_pol)

                # 2) Execução ponta a ponta em modo SSH (`user@ip:porta`) com `ps -e -o pid,ppid,cmd`
                os.environ["PATH"] = f"{bin_dir}{os.pathsep}{path_orig}"
                try:
                    res = runner.executar_catalogo(
                        alvo_recurso="127.0.0.1",
                        ssh_config=ssh_cfg,
                        specs_explicitas=[spec_id],
                        max_passos_react_host=4,
                        ollama_porta_react=porta_ol,
                    )
                finally:
                    os.environ["PATH"] = path_orig

                self.assertTrue(res.permitido_politica)
                self.assertIsNotNone(res.investigacao_react)
                inv = res.investigacao_react
                assert inv is not None
                self.assertEqual(inv.bloqueios_politica, 0, f"Erros inesperados: {inv.erros}")
                self.assertEqual(inv.passos_executados, 1)
                self.assertEqual(inv.motivo_parada, "CONCLUIDO_LLM")
                self.assertEqual(inv.passos[0].status, "PROVA_CONFIRMADA")
                self.assertEqual(inv.passos[0].comando_sanitizado, "ps -e -o pid,ppid,cmd")
                self.assertIn("/usr/sbin/cron", inv.passos[0].amostra_saida)

                # 3) DENY explícito sobre o binário remoto `ps` continua fail-closed e audita no SQLite
                pe.criar_regra(
                    nome="deny_ps_remoto_ssh",
                    efeito=EfeitoPolitica.DENY,
                    escopo_alvos=["127.0.0.1"],
                    portas=[2222],
                    ferramentas=["ps"],
                    prioridade=1,
                )
                srv_deny, th_deny, _ = _iniciar_servidor_ollama_local(
                    [
                        {
                            "acao": "INVESTIGAR",
                            "raciocinio": "Tentar ps vetado por DENY explicito remoto.",
                            "argv": ["ps", "-e", "-o", "pid,ppid,cmd"],
                        }
                    ]
                )
                os.environ["PATH"] = f"{bin_dir}{os.pathsep}{path_orig}"
                try:
                    res_deny = runner.executar_catalogo(
                        alvo_recurso="127.0.0.1",
                        ssh_config=ssh_cfg,
                        specs_explicitas=[spec_id],
                        max_passos_react_host=2,
                        ollama_porta_react=int(srv_deny.server_address[1]),
                    )
                finally:
                    os.environ["PATH"] = path_orig
                    srv_deny.shutdown()
                    srv_deny.server_close()
                    th_deny.join(timeout=2.0)

                assert res_deny.investigacao_react is not None
                self.assertEqual(res_deny.investigacao_react.motivo_parada, "BLOQUEADO_POLITICA")
                self.assertEqual(res_deny.investigacao_react.bloqueios_politica, 1)
                self.assertEqual(res_deny.investigacao_react.passos_executados, 0)
                self.assertEqual(
                    res_deny.investigacao_react.passos[0].motivo_politica,
                    "NEGADO_POR_REGRA:deny_ps_remoto_ssh",
                )
                conn_aud = sqlite3.connect(db_path)
                try:
                    n_aud_rem = conn_aud.execute(
                        "SELECT COUNT(*) FROM policy_audit_log "
                        "WHERE acao = 'INVESTIGACAO_HOST_REACT_BLOQUEADA' "
                        "AND detalhe_json LIKE '%deny_ps_remoto_ssh%'"
                    ).fetchone()[0]
                    self.assertGreaterEqual(int(n_aud_rem), 1)
                finally:
                    conn_aud.close()
            finally:
                os.environ["PATH"] = path_orig
                gw.fechar()
                srv_ol.shutdown()
                srv_ol.server_close()
                th_ol.join(timeout=2.0)

    def test_07_contexto_factual_binarios_ausentes_e_guarda_conclusao_contraditoria(self) -> None:
        """
        Regressão Hotfix ADR-046b:
        1. O contexto entregue ao LLM lista explicitamente `sondas_confirmadas` e
           `binarios_ausentes_no_host` (removendo binários ausentes de `binarios_permitidos`);
        2. Tentativa do LLM de chamar binário já marcado como `BINARIO_AUSENTE` (`getcap`)
           é bloqueada sem desperdiçar processo/SSH;
        3. Tentativa de encerrar com `conclusao_final` negando achados já `CONFIRMADA`
           (ex.: negar SUID/SGID ou sudo com provas confirmadas) é interceptada e reconciliada
           fielmente às evidências reais, preservando frases positivas não-contraditórias.
        """
        prova_suid = ProvaHostVerificada(
            prova_id="host-suid-001",
            sonda_id="host_binarios_suid_sgid_anomalos",
            categoria_lpe="SUID_SGID",
            categoria_evidencia="POSTURA_VERIFICADA",
            severidade="ALTA",
            vetor="suid_anomalo",
            tecnica_mitre="T1548.001",
            alvo="labuser@127.0.0.1:2222",
            modo_execucao="SSH_BATCHMODE",
            comando_sanitizado="find /usr/bin -perm -4000",
            returncode=0,
            amostra_evidencia="/usr/bin/bsd-write",
            linhas_evidencia=("/usr/bin/bsd-write",),
            total_matches=1,
            sha256_evidencia=calcular_sha256_evidencia_host("suid:/usr/bin/bsd-write"),
            verificada=True,
            coletado_em="2026-12-13 22:25:00",
        )
        prova_sudo = ProvaHostVerificada(
            prova_id="host-sudo-002",
            sonda_id="host_regras_sudo_nao_interativo",
            categoria_lpe="SUDOERS",
            categoria_evidencia="IMPACTO_CONFIRMADO",
            severidade="CRITICA",
            vetor="sudo_nopasswd",
            tecnica_mitre="T1548.003",
            alvo="labuser@127.0.0.1:2222",
            modo_execucao="SSH_BATCHMODE",
            comando_sanitizado="sudo -l",
            returncode=0,
            amostra_evidencia="env_keep+=LD_PRELOAD | (root) NOPASSWD: /usr/bin/id",
            linhas_evidencia=("env_keep+=LD_PRELOAD", "(root) NOPASSWD: /usr/bin/id"),
            total_matches=2,
            sha256_evidencia=calcular_sha256_evidencia_host("sudo:nopasswd:ld_preload"),
            verificada=True,
            coletado_em="2026-12-13 22:25:01",
        )
        prova_passwd = ProvaHostVerificada(
            prova_id="host-perm-003",
            sonda_id="host_sockets_privilegiados_e_permissoes_criticas",
            categoria_lpe="SOCKETS_E_PERMISSOES",
            categoria_evidencia="IMPACTO_CONFIRMADO",
            severidade="CRITICA",
            vetor="passwd_gravavel",
            tecnica_mitre="T1222.002",
            alvo="labuser@127.0.0.1:2222",
            modo_execucao="SSH_BATCHMODE",
            comando_sanitizado="stat -c %a %U:%G %n /etc/passwd",
            returncode=0,
            amostra_evidencia="666 root:root /etc/passwd",
            linhas_evidencia=("666 root:root /etc/passwd",),
            total_matches=1,
            sha256_evidencia=calcular_sha256_evidencia_host("perm:/etc/passwd:666"),
            verificada=True,
            coletado_em="2026-12-13 22:25:02",
        )
        provas_base = (prova_suid, prova_sudo, prova_passwd)

        # 1) Verificação direta do detector e reconciliador de contradições
        c_suid, m_suid = detectar_contradicao_conclusao_host(
            "O sistema não possui binários SUID ou SGID que possam ser usados para obter privilégios elevados.",
            provas_base,
        )
        self.assertTrue(c_suid)
        self.assertIn("SUID_SGID", m_suid)

        c_sudo, m_sudo = detectar_contradicao_conclusao_host(
            "Não foram encontradas regras sudo vulneráveis no servidor.",
            provas_base,
        )
        self.assertTrue(c_sudo)
        self.assertIn("SUDOERS", m_sudo)

        c_glob, _ = detectar_contradicao_conclusao_host(
            "Nenhum achado relevante; sistema está limpo.",
            provas_base,
        )
        self.assertTrue(c_glob)

        # Expressões positivas legítimas ("sem senha", "nao-interativo", "nao ha mais pistas") não disparam falso positivo
        c_ok, _ = detectar_contradicao_conclusao_host(
            "Confirmado sudo sem senha (NOPASSWD) via sudo nao-interativo e /etc/passwd gravavel; nao ha mais pistas a investigar.",
            provas_base,
        )
        self.assertFalse(c_ok)
        txt_ok, foi_rec_ok, _ = reconciliar_conclusao_com_evidencias_host(
            "Confirmado sudo sem senha (NOPASSWD) via sudo nao-interativo e /etc/passwd gravavel.",
            provas_base,
        )
        self.assertFalse(foi_rec_ok)
        self.assertIn("NOPASSWD", txt_ok)

        # 2) Fluxo completo do HostReactInvestigator: contexto factual + bloqueio de `getcap` ausente + reconciliação
        res_base = ResultadoMotorHostDeclarativo(
            alvo="labuser@127.0.0.1:2222",
            modo_execucao="SSH_BATCHMODE",
            permitido_politica=True,
            motivo_politica="PERMITIDO_POR_REGRA:allow_ssh_estrito",
            provas=provas_base,
            resultados_sondas=(
                ResultadoExecucaoSondaHost(
                    sonda_id="host_binarios_suid_sgid_anomalos",
                    alvo="labuser@127.0.0.1:2222",
                    modo_execucao="SSH_BATCHMODE",
                    permitido_politica=True,
                    motivo_politica="PERMITIDO",
                    executada=True,
                    confirmada=True,
                    status="CONFIRMADA",
                    returncode=0,
                    duracao_ms=10.0,
                    prova=prova_suid,
                    detalhe="Confirmado SUID",
                ),
                ResultadoExecucaoSondaHost(
                    sonda_id="host_capabilities_linux_sensiveis",
                    alvo="labuser@127.0.0.1:2222",
                    modo_execucao="SSH_BATCHMODE",
                    permitido_politica=True,
                    motivo_politica="PERMITIDO",
                    executada=False,
                    confirmada=False,
                    status="BINARIO_AUSENTE",
                    returncode=127,
                    duracao_ms=5.0,
                    prova=None,
                    detalhe="Binario opcional ausente no host: 'getcap'",
                ),
                ResultadoExecucaoSondaHost(
                    sonda_id="host_regras_sudo_nao_interativo",
                    alvo="labuser@127.0.0.1:2222",
                    modo_execucao="SSH_BATCHMODE",
                    permitido_politica=True,
                    motivo_politica="PERMITIDO",
                    executada=True,
                    confirmada=True,
                    status="CONFIRMADA",
                    returncode=0,
                    duracao_ms=12.0,
                    prova=prova_sudo,
                    detalhe="Confirmado sudo",
                ),
                ResultadoExecucaoSondaHost(
                    sonda_id="host_sockets_privilegiados_e_permissoes_criticas",
                    alvo="labuser@127.0.0.1:2222",
                    modo_execucao="SSH_BATCHMODE",
                    permitido_politica=True,
                    motivo_politica="PERMITIDO",
                    executada=True,
                    confirmada=True,
                    status="CONFIRMADA",
                    returncode=0,
                    duracao_ms=8.0,
                    prova=prova_passwd,
                    detalhe="Confirmado /etc/passwd gravavel",
                ),
            ),
            sondas_carregadas=4,
            sondas_executadas=3,
            processos_executados=3,
            sondas_bloqueadas_politica=0,
            sondas_binario_ausente=1,
            esquemas_invalidos=0,
            erros=(),
            duracao_ms=35.0,
        )

        srv_ol, th_ol, st_ol = _iniciar_servidor_ollama_local(
            [
                # Tentativa 1: LLM tenta rodar getcap (já marcado BINARIO_AUSENTE) -> bloqueado com 0 spawn
                {
                    "acao": "INVESTIGAR",
                    "raciocinio": "Verificar capabilities em /usr/bin/bsd-write",
                    "argv": ["getcap", "/usr/bin/bsd-write"],
                    "alvo_pista": "/usr/bin/bsd-write",
                },
                # Tentativa 2: LLM tenta concluir contradizendo as provas confirmadas
                {
                    "acao": "CONCLUIR",
                    "raciocinio": "Encerrar investigacao.",
                    "conclusao_final": (
                        "O sistema não possui binários SUID ou SGID que possam ser usados "
                        "para obter privilégios elevados."
                    ),
                },
            ]
        )
        porta_ol = int(srv_ol.server_address[1])

        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "adr046b_fidelidade.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_ssh_adr046b",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    portas=[2222],
                    ferramentas=["host_declarativo", "ssh"],
                    prioridade=10,
                )
                harness = TerminalToolHarness(policy_engine=pe)
                conector = ConectorInternoServidor(harness=harness, policy_engine=pe)
                runner = HostProbeRunner(policy_engine=pe, harness=harness, conector_ssh=conector)
                inv_eng = HostReactInvestigator(runner, ollama_porta=porta_ol)
                ssh_cfg = ConfigConexaoSSH(
                    host="127.0.0.1",
                    usuario="labuser",
                    porta=2222,
                    ssh_legado=True,
                )
                res_react = inv_eng.investigar(
                    res_base,
                    alvo_recurso="127.0.0.1",
                    ssh_config=ssh_cfg,
                    max_passos=4,
                )

                # Verifica contexto factual entregue ao LLM na 1a chamada
                self.assertGreaterEqual(len(st_ol["mensagens_recebidas"]), 2)
                msg_u0 = st_ol["mensagens_recebidas"][0][1]["content"]
                self.assertIn("sondas_confirmadas", msg_u0)
                self.assertIn("host_binarios_suid_sgid_anomalos", msg_u0)
                self.assertIn("host_regras_sudo_nao_interativo", msg_u0)
                self.assertIn("host_sockets_privilegiados_e_permissoes_criticas", msg_u0)
                self.assertIn("binarios_ausentes_no_host", msg_u0)
                self.assertIn("host_capabilities_linux_sensiveis", msg_u0)
                self.assertIn("BINARIO_AUSENTE", msg_u0)

                # Extrai JSON do bloco <EVIDENCIA_HOST_NAO_CONFIAVEL> e confirma `getcap` fora de `binarios_permitidos`
                ini_j = msg_u0.index("{")
                fim_j = msg_u0.rindex("}") + 1
                ctx_env = json.loads(msg_u0[ini_j:fim_j])
                self.assertIn("getcap", ctx_env["binarios_ausentes_no_host"])
                self.assertNotIn("getcap", ctx_env["binarios_permitidos"])
                self.assertEqual(len(ctx_env["sondas_confirmadas"]), 3)

                # Passo com `getcap` ausente foi evitado com 0 processos executados
                self.assertEqual(res_react.binarios_ausentes_evitados, 1)
                self.assertEqual(res_react.processos_executados, 0)
                self.assertEqual(res_react.passos_executados, 0)
                self.assertEqual(res_react.passos[0].status, "BINARIO_AUSENTE")
                self.assertFalse(res_react.passos[0].executado)

                # Conclusão contraditória foi interceptada e reconciliada com os 3 achados reais
                self.assertEqual(res_react.motivo_parada, "CONCLUIDO_LLM")
                self.assertTrue(res_react.conclusao_reconciliada)
                self.assertNotIn("não possui binários SUID", res_react.conclusao_final)
                self.assertNotIn("nao possui binarios SUID", res_react.conclusao_final)
                self.assertIn("host_regras_sudo_nao_interativo", res_react.conclusao_final)
                self.assertIn("host_sockets_privilegiados_e_permissoes_criticas", res_react.conclusao_final)
                self.assertIn("host_binarios_suid_sgid_anomalos", res_react.conclusao_final)
            finally:
                gw.fechar()
                srv_ol.shutdown()
                srv_ol.server_close()
                th_ol.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
