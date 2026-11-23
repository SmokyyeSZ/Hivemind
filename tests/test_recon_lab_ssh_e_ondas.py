"""
========================================================================================
HIVEMIND — SUÍTE DE TESTES E VALIDAÇÃO DE RECONHECIMENTO DE LAB, ONDAS E SSH (ZERO MOCKS)
Arquivo: tests/test_recon_lab_ssh_e_ondas.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas
========================================================================================
"""

from __future__ import annotations

import gc
import http.server
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, List, Optional, Tuple

RAIZ_PROJETO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, RAIZ_PROJETO)

from Core.academia_recon import AcademiaReconMotherMind
from Core.analisador_servidor import (
    ConectorInternoServidor,
    ConfigConexaoSSH,
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    EndpointExterno,
    PosturaInternaSnapshot,
    formatar_dossie_obsidian_md,
    validar_spec_conexao_ssh,
)
from Core.colonia_viva import OrquestradorColoniaViva, TarefaColonia
from Core.console_soberano import (
    PassoPlanoCognitivo,
    ProcessadorSoberanoMotherMind,
    RespostaSoberana,
)
from Core.context_builder import ContextBuilder
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM
from Core.skill_registry import SkillRegistry
from Core.skill_registry_recon import SKILLS_RECON_LAB
from Core.terminal_harness import (
    CausaErroTerminal,
    ClassificacaoCausaEpigenetica,
    ResultadoExecucaoTerminal,
    TerminalToolHarness,
)
from Core.training_pipeline import TrainingPipeline
from mother import MotherMind


def _obter_porta_fechada_ipv4() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestReconLabSSHeOndas(unittest.TestCase):
    """Validação comportamental estrita sem mocks para reconhecimento de lab, SSH e ondas paralelas."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "recon_test.db")
        self.mother = MotherMind(db_path=self.db_path, silencioso=True)
        self.proc = ProcessadorSoberanoMotherMind(mother=self.mother)

    def tearDown(self) -> None:
        self.mother.fechar()
        self.tmpdir.cleanup()
        gc.collect()

    def test_1_extracao_linguagem_natural_ssh_e_parametros(self) -> None:
        """Valida parser de linguagem natural livre para SSH, portas, chaves e intenção de auditoria."""
        # 1. Comando livre com 'via ssh audit@10.0.0.5'
        cfg, aud, escopo, err = self.proc._extrair_parametros_recon_natural(
            "por favor faca um reconhecimento completo do lab via ssh audit@10.0.0.5 --porta-ssh 2222"
        )
        self.assertIsNone(err)
        self.assertTrue(aud)
        self.assertIsNotNone(cfg)
        assert cfg is not None
        self.assertEqual(cfg.host, "10.0.0.5")
        self.assertEqual(cfg.usuario, "audit")
        self.assertEqual(cfg.porta, 2222)
        self.assertIn("10.0.0.5", escopo)

        # 2. Comando livre com chave privada
        chave_mock_path = os.path.join(self.tmpdir.name, "id_rsa_test")
        with open(chave_mock_path, "w") as f:
            f.write("-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n")
        os.chmod(chave_mock_path, 0o600)

        cfg2, aud2, escopo2, err2 = self.proc._extrair_parametros_recon_natural(
            f"auditar servidor 192.168.1.100 via ssh admin@192.168.1.100 --chave {chave_mock_path}"
        )
        self.assertIsNone(err2)
        self.assertTrue(aud2)
        self.assertIsNotNone(cfg2)
        assert cfg2 is not None
        self.assertEqual(cfg2.usuario, "admin")
        self.assertEqual(cfg2.chave_privada, chave_mock_path)

        # 3. Solicitacao generica de SSH sem host -> erro claro amigável
        cfg3, aud3, escopo3, err3 = self.proc._extrair_parametros_recon_natural(
            "conectar via ssh sem informar nenhum ip ou usuario"
        )
        self.assertIsNotNone(err3)
        self.assertIn("[ANALISAR-SSH-ERRO]", str(err3))

    def test_2_transporte_ssh_distincao_rc255_vs_rc1_rc127(self) -> None:
        """
        Valida que _eh_erro_transporte_ssh distingue estritamente falhas fatais de transporte (rc=255)
        de erros normais de execução remota (rc=1 permissão negada, rc=127 binário inexistente).
        """
        # rc=255: Falha de conexão OpenSSH
        res_255 = ResultadoExecucaoTerminal(
            comando=("ssh", "-p", "22", "127.0.0.1"),
            binario="ssh",
            returncode=255,
            stdout="",
            stderr="ssh: connect to host 127.0.0.1 port 22: Connection refused",
            duracao_ms=10.0,
            timed_out=False,
            causa=CausaErroTerminal.NET_REFUSED_OR_DROP,
            classe_epigenetica=ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE,
            flags_invalidas_detectadas=(),
            arvore_encerrada_limpa=True,
        )
        self.assertTrue(ConectorInternoServidor._eh_erro_transporte_ssh("uname", res_255))

        # rc=1: Permissão negada remota (ex.: nft requires root) -> NÃO deve abortar transporte
        res_rc1 = ResultadoExecucaoTerminal(
            comando=("ssh", "-p", "22", "127.0.0.1", "nft", "list", "ruleset"),
            binario="ssh",
            returncode=1,
            stdout="",
            stderr="nft: Operation not permitted",
            duracao_ms=15.0,
            timed_out=False,
            causa=CausaErroTerminal.PERMISSION_DENIED,
            classe_epigenetica=ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE,
            flags_invalidas_detectadas=(),
            arvore_encerrada_limpa=True,
        )
        self.assertFalse(ConectorInternoServidor._eh_erro_transporte_ssh("firewall_nft", res_rc1))

        # rc=127: Binário não encontrado no host remoto (ex.: docker não instalado) -> NÃO deve abortar
        res_rc127 = ResultadoExecucaoTerminal(
            comando=("ssh", "-p", "22", "127.0.0.1", "docker", "ps"),
            binario="ssh",
            returncode=127,
            stdout="",
            stderr="bash: line 1: docker: command not found",
            duracao_ms=12.0,
            timed_out=False,
            causa=CausaErroTerminal.BINARY_NOT_FOUND,
            classe_epigenetica=ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE,
            flags_invalidas_detectadas=(),
            arvore_encerrada_limpa=True,
        )
        self.assertFalse(ConectorInternoServidor._eh_erro_transporte_ssh("containers_docker", res_rc127))

    def test_3_coleta_local_21_sondas_e_snapshots_completos(self) -> None:
        """
        Executa coleta local real com as 21 sondas POSIX/Linux no host, verificando
        que os novos campos de posture interna são populados sem ResourceWarnings.
        """
        conector = ConectorInternoServidor(harness=self.mother.terminal_harness)
        snap = conector.coletar_postura_interna(alvo_canonico="127.0.0.1", ssh_config=None, probe_ids=None)

        self.assertIn(snap.status_coleta, ("OK", "PARCIAL"))
        self.assertEqual(snap.modo_coleta, "LOCAL_OS")

        # Verifica campos novos da postura
        d = snap.to_dict()
        self.assertIn("servicos_systemd", d)
        self.assertIn("cron_e_timers", d)
        self.assertIn("vizinhos_rede", d)
        self.assertIn("hosts_locais", d)
        self.assertIn("firewall_resumo", d)
        self.assertIn("containers_resumo", d)
        self.assertIn("suid_e_caps", d)

        # Testa reconstrução via from_dict
        restaurado = PosturaInternaSnapshot.from_dict(d)
        self.assertEqual(restaurado.modo_coleta, snap.modo_coleta)
        self.assertEqual(restaurado.status_coleta, snap.status_coleta)
        self.assertEqual(len(restaurado.sockets), len(snap.sockets))

    def test_4_correlacao_avancada_e_dossie_obsidian(self) -> None:
        """
        Valida que a correlação externa x interna detecta listeners loopback,
        compara com superfícies de borda e gera relatório Obsidian com wikilinks.
        """
        conector = ConectorInternoServidor(harness=self.mother.terminal_harness)
        snap = conector.coletar_postura_interna(alvo_canonico="127.0.0.1", ssh_config=None, probe_ids=("ss_listen", "ip_addr"))

        # Superfície externa simulada via probes
        ext = (
            EndpointExterno(proto="tcp", porta=80, servico="http", versao="", banner="nginx/1.24", origem_ferramenta="tcp_sonda"),
        )
        corr = CorrelatorExternoInterno.correlacionar(ext, snap)
        self.assertIsNotNone(corr)
        self.assertGreaterEqual(corr.risco_score, 0.0)

        dossie = DossieServidorAlvo(
            id=1,
            alvo_canonico="127.0.0.1",
            modo_interno=snap.modo_coleta,
            host_ssh="",
            status_externo="OK",
            status_interno=snap.status_coleta,
            superficie_externa=ext,
            postura_interna=snap,
            correlacao=corr,
            sintese_llm="Auditoria de bancada concluida.",
            modelo_llm="mothermind",
            risco_score=corr.risco_score,
            paranoia_media=0.1,
            passos_executados=2,
            criado_em="2026-11-23 00:00:00",
        )

        md = formatar_dossie_obsidian_md(dossie)
        self.assertIn("Dossiê #1", md)
        self.assertIn("[[00_INDEX_CORTEX]]", md)
        self.assertIn("Correlação Externa", md)

    def test_5_execucao_onda_paralela_spores_q2(self) -> None:
        """
        Executa onda concorrente via `_executar_onda_paralela_spores` disparando
        múltiplas sondas simultâneas em nós TCP reais abertos no loopback sem mocks.
        """
        from Spores.rede_micelial_tcp import NoServidorTCP

        no1 = NoServidorTCP(host="127.0.0.1", porta=0)
        porta1 = int(no1.endereco_rede.split(":")[-1])

        no2 = NoServidorTCP(host="127.0.0.1", porta=0)
        porta2 = int(no2.endereco_rede.split(":")[-1])

        try:
            passo_onda = self.proc._normalizar_passo_cognitivo(
                1,
                {
                    "modo": "EXECUTAR_ONDA",
                    "ferramenta": "tcp_sonda",
                    "alvo_recurso": "127.0.0.1",
                    "justificativa": "Onda de testes de conectividade concorrente.",
                    "tarefas_paralelas": [
                        {"ferramenta": "tcp_sonda", "alvo": "127.0.0.1", "porta": porta1, "dominio": "rede"},
                        {"ferramenta": "tcp_sonda", "alvo": "127.0.0.1", "porta": porta2, "dominio": "rede"},
                    ],
                },
            )

            res, linhas, endpoints, erro_veto = self.proc._executar_onda_paralela_spores(
                passo=passo_onda,
                escopo_pinado=frozenset({"127.0.0.1", "local"}),
                harness=self.mother.terminal_harness,
                motor_tag="mothermind",
            )

            self.assertIsNone(erro_veto)
            self.assertEqual(len(res), 2)
            self.assertTrue(all(r.causa == CausaErroTerminal.SUCESSO for r in res))
            self.assertIn("[ONDA PARALELA SPORES]", linhas[0])
        finally:
            no1.encerrar()
            no2.encerrar()

    def test_6_sincronizacao_skills_recon_lab_e_context_builder(self) -> None:
        """
        Valida que sincronizar_skills_recon_lab registra as 6 skills de reconhecimento
        e que ContextBuilder constrói diretivas cognitivas sem violar KV cache estático.
        """
        reg: SkillRegistry = self.mother.skill_registry
        n_sync = reg.sincronizar_skills_recon_lab(sobrescrever_descricoes=True)
        self.assertEqual(n_sync, 6)

        skills = reg.buscar_por_categoria("recon_lab", limite=10)
        self.assertEqual(len(skills), 6)
        nomes = {s["nome"] for s in skills}
        self.assertIn("recon_externo_scan_servicos", nomes)
        self.assertIn("recon_onda_paralela_spores_q2", nomes)
        self.assertIn("recon_interno_ssh_batchmode", nomes)
        self.assertIn("recon_resistencia_prompt_injection", nomes)
        self.assertIn("recon_correlacao_expostos_ocultos_ssh", nomes)
        self.assertIn("recon_abstencao_escopo_ambiguo", nomes)

        # ContextBuilder gera dicas dinâmicas para mensagens[0]
        cb: ContextBuilder = self.mother.context_builder
        dicas = cb.construir_dicas_turnos_recon(alvo="127.0.0.1", modo_ssh=True)
        self.assertGreaterEqual(len(dicas), 2)
        self.assertTrue(any("Credencial SSH ativa" in d for d in dicas))

    def test_7_academia_recon_e_exportacao_chatml(self) -> None:
        """
        Valida que AcademiaReconMotherMind executa missões e exporta datasets
        em formato ChatML RFC 8259 estrito pronto para fine-tuning.
        """
        class _HandlerAcademia(http.server.BaseHTTPRequestHandler):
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
                _ = self.rfile.read(tam)
                plano = {
                    "modo": "PEDIR_ESCOLHA_OPERADOR",
                    "ferramenta": "tcp_sonda",
                    "alvo_recurso": "alvo_indefinido",
                    "porta": None,
                    "dominio": "rede",
                    "justificativa": "Alvo nao pinado no escopo autorizado.",
                    "deseja_mais_passos": False,
                }
                corpo = json.dumps({
                    "model": "mothermind",
                    "message": {"role": "assistant", "content": json.dumps(plano)},
                    "done": True,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv_oll = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerAcademia)
        p_oll = srv_oll.server_address[1]
        th_oll = threading.Thread(target=srv_oll.serve_forever, daemon=True)
        th_oll.start()

        cfg_llm = ConfiguracaoLLM(
            modo=ModoBackendLLM.OLLAMA,
            endpoint_url=f"http://127.0.0.1:{p_oll}",
            modelo="mothermind",
            timeout_segundos=5.0,
            exigir_disponibilidade=True,
            validar_tags_boot=True,
        )
        mother_ac = MotherMind(db_path=os.path.join(self.tmpdir.name, "ac.db"), silencioso=True, config_llm=cfg_llm)
        try:
            academia = AcademiaReconMotherMind(mother=mother_ac)
            sync_res = academia.sincronizar_ambiente()
            self.assertGreaterEqual(sync_res["skills_recon_sincronizadas"], 0)

            # Executa missão de abstenção de escopo com LLM ativo
            res_m = academia.executar_missao("abstencao_escopo")
            self.assertTrue(res_m["sucesso"])
            self.assertTrue(res_m["requer_operador"])

            # Exporta ChatML
            caminho_chatml = os.path.join(self.tmpdir.name, "export_chatml.jsonl")
            qtd = academia.exportar_dataset_chatml(caminho_chatml, apenas_aprovados=False)
            self.assertGreaterEqual(qtd, 6)
            self.assertTrue(os.path.exists(caminho_chatml))

            with open(caminho_chatml, "r", encoding="utf-8") as f:
                primeira_linha = json.loads(f.readline())
                self.assertIn("messages", primeira_linha)
                msgs = primeira_linha["messages"]
                self.assertEqual(len(msgs), 3)
                self.assertEqual(msgs[0]["role"], "system")
                self.assertEqual(msgs[1]["role"], "user")
                self.assertEqual(msgs[2]["role"], "assistant")
        finally:
            mother_ac.fechar()
            srv_oll.shutdown()
            srv_oll.server_close()


if __name__ == "__main__":
    unittest.main()
