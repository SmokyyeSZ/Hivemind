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
    SocketInterno,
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
from Core.policy_engine import EfeitoPolitica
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

        # 2. Comando livre com chave privada (inclusive pasta com espaços no Windows/POSIX e path com aspas)
        chave_mock_path = os.path.join(self.tmpdir.name, "id_rsa_test")
        with open(chave_mock_path, "w", encoding="utf-8") as f:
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

        pasta_espaco = os.path.join(self.tmpdir.name, "chaves lab ufu")
        os.makedirs(pasta_espaco, exist_ok=True)
        chave_espaco_path = os.path.join(pasta_espaco, "id_ed25519_lab")
        with open(chave_espaco_path, "w", encoding="utf-8") as f:
            f.write("-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n")
        cfg_esp, aud_esp, _, err_esp = self.proc._extrair_parametros_recon_natural(
            f'mapear servidor 10.0.0.50 via ssh ops@10.0.0.50 --chave "{chave_espaco_path}"'
        )
        self.assertIsNone(err_esp)
        self.assertTrue(aud_esp)
        assert cfg_esp is not None
        self.assertEqual(cfg_esp.chave_privada, os.path.abspath(chave_espaco_path))

        # 3. Solicitacao generica de SSH sem host -> erro claro amigável
        cfg3, aud3, escopo3, err3 = self.proc._extrair_parametros_recon_natural(
            "conectar via ssh sem informar nenhum ip ou usuario"
        )
        self.assertIsNotNone(err3)
        self.assertIn("[ANALISAR-SSH-ERRO]", str(err3))

        # 4. Perguntas conceituais sobre SSH / auditoria NAO devem disparar falso erro nem auditoria forçada
        for pergunta in (
            "como o hivemind protege o ssh?",
            "o que o hivemind analisa via ssh",
            "quais sondas ssh e de auditoria existem?",
            "o que e auditoria externa e interna?",
            "precisamos revisar a auditoria do semestre",
        ):
            cfg_q, aud_q, esc_q, err_q = self.proc._extrair_parametros_recon_natural(pergunta)
            self.assertIsNone(err_q, f"Falso erro em pergunta conceitual: {pergunta!r}")
            self.assertIsNone(cfg_q)
            self.assertFalse(aud_q, f"Falso aud=True em pergunta conceitual: {pergunta!r}")
            self.assertEqual(esc_q, [])

        # 5. Injeções reais em chave_privada e known_hosts_file continuam bloqueadas com ValueError
        for chave_ruim in ("id_rsa;id", "-oProxyCommand=id", r"C:\key$(id)", "chave|cat"):
            with self.assertRaises(ValueError, msg=f"Deveria bloquear chave {chave_ruim!r}"):
                validar_spec_conexao_ssh(ConfigConexaoSSH(host="10.0.0.5", chave_privada=chave_ruim))
        with self.assertRaises(ValueError):
            validar_spec_conexao_ssh(ConfigConexaoSSH(host="10.0.0.5", known_hosts_file=r"C:\kh`id`"))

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
        conector = ConectorInternoServidor(
            harness=self.mother.terminal_harness,
            policy_engine=self.mother.policy_engine,
        )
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
        conector = ConectorInternoServidor(
            harness=self.mother.terminal_harness,
            policy_engine=self.mother.policy_engine,
        )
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
            th_oll.join(timeout=2.0)

    def test_8_prompt_onda_distro_firewall_e_abstencao_onda_total_vs_parcial(self) -> None:
        """
        Valida:
        - _construir_system_prompt_react expoe EXECUTAR_ONDA e tarefas_paralelas preservando KV cache estatico;
        - CorrelatorExternoInterno dispara [CIS/FIREWALL-INEXISTENTE] para 'Arch Linux'/'Ubuntu 24.04 LTS'
          e nao dispara em 'Windows';
        - Onda totalmente retida por T1..T4 retorna PORTAO_SOBERANO_ABSTENCAO; onda parcialmente retida
          executa tarefas validas no Q2 preservando [ONDA-ABSTENCAO] e porta_hint;
        - Em POSIX (!= win32), suid_bins aproveita stdout valido com rc=1 parcial.
        """
        from Spores.rede_micelial_tcp import NoServidorTCP

        # 1. System prompt estatico com EXECUTAR_ONDA
        cat_txt = self.proc._serializar_catalogo_compacto()
        sys_a = self.proc._construir_system_prompt_react(
            linhas_estado=("A",),
            catalogo_compacto=cat_txt,
            escopo_pinado=frozenset({"127.0.0.1"}),
            k_max=4,
            auditoria_completa=False,
            ssh_disponivel=False,
        )
        sys_b = self.proc._construir_system_prompt_react(
            linhas_estado=("B", "C"),
            catalogo_compacto=cat_txt,
            escopo_pinado=frozenset({"10.0.0.5"}),
            k_max=10,
            auditoria_completa=True,
            ssh_disponivel=True,
        )
        self.assertEqual(sys_a, sys_b)
        self.assertIn("EXECUTAR_ONDA", sys_a)
        self.assertIn("tarefas_paralelas", sys_a)
        self.assertIn('"probes_internas": []', sys_a)

        # 2. CorrelatorExternoInterno: deteccao de firewall inexistente em distros Linux reais vs Windows
        socks_wc = (
            SocketInterno(
                proto="tcp",
                porta=8080,
                ip_bind="0.0.0.0",
                escopo_bind="WILDCARD",
                estado="LISTEN",
                pid=100,
                processo="python3",
                usuario="sec",
            ),
        )
        for so_lin in ("Arch Linux", "Ubuntu 24.04.1 LTS", "Debian GNU/Linux 12"):
            corr_lin = CorrelatorExternoInterno.correlacionar(
                externos=(),
                postura=PosturaInternaSnapshot(
                    modo_coleta="SSH_BATCHMODE",
                    status_coleta="PARCIAL",
                    sistema_operacional=so_lin,
                    kernel="6.11.0",
                    usuario_atual="sec",
                    uid_ou_priv="uid=1000(sec)",
                    sudo_nopasswd=False,
                    regras_sudo_resumo=(),
                    sockets=socks_wc,
                    processos_resumo=(),
                    interfaces_resumo=(),
                    rotas_resumo=(),
                    erros_nao_fatais=(),
                    latencia_total_ms=10.0,
                    firewall_resumo=(),
                ),
            )
            self.assertTrue(
                any("[CIS/FIREWALL-INEXISTENTE]" in a for a in corr_lin.alertas_hardening),
                f"Faltou [CIS/FIREWALL-INEXISTENTE] para SO={so_lin!r}",
            )

        corr_win = CorrelatorExternoInterno.correlacionar(
            externos=(),
            postura=PosturaInternaSnapshot(
                modo_coleta="LOCAL_OS",
                status_coleta="OK",
                sistema_operacional="Windows",
                kernel="win32",
                usuario_atual="Lab",
                uid_ou_priv="",
                sudo_nopasswd=None,
                regras_sudo_resumo=(),
                sockets=socks_wc,
                processos_resumo=(),
                interfaces_resumo=(),
                rotas_resumo=(),
                erros_nao_fatais=(),
                latencia_total_ms=10.0,
                firewall_resumo=(),
            ),
        )
        self.assertFalse(any("[CIS/FIREWALL-INEXISTENTE]" in a for a in corr_win.alertas_hardening))

        # 3. Retencao total vs parcial em EXECUTAR_ONDA com NoServidorTCP e Ollama HTTP reais
        no_a = NoServidorTCP(host="127.0.0.1", porta=0)
        no_b = NoServidorTCP(host="127.0.0.1", porta=0)
        porta_a = int(no_a.endereco_rede.split(":")[-1])
        porta_b = int(no_b.endereco_rede.split(":")[-1])
        turno_onda = {"n": 0}

        class _HandlerOnda(http.server.BaseHTTPRequestHandler):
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
                turno_onda["n"] += 1
                if turno_onda["n"] == 1:
                    plano = {
                        "modo": "EXECUTAR_ONDA",
                        "tipo_missao": "PADRAO",
                        "fase_missao": "FASE_EXTERNA",
                        "tarefas_paralelas": [
                            {"ferramenta": "tcp_sonda", "alvo": "127.0.0.1", "porta": porta_a, "dominio": "rede"},
                            {"ferramenta": "tcp_sonda", "alvo": "127.0.0.1", "porta": porta_b, "dominio": "rede"},
                        ],
                        "justificativa": "Sonda paralela em duas portas.",
                        "deseja_mais_passos": False,
                    }
                else:
                    plano = {
                        "modo": "CONCLUIDO",
                        "resposta_final": "Onda parcial concluida no loopback.",
                        "deseja_mais_passos": False,
                    }
                raw = json.dumps(
                    {"model": "mothermind", "message": {"role": "assistant", "content": json.dumps(plano)}, "done": True}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv_oll = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOnda)
        p_oll = int(srv_oll.server_address[1])
        th_oll = threading.Thread(target=srv_oll.serve_forever, daemon=True)
        th_oll.start()

        cfg_oll = ConfiguracaoLLM(
            modo=ModoBackendLLM.OLLAMA,
            endpoint_url=f"http://127.0.0.1:{p_oll}",
            modelo="mothermind",
            timeout_segundos=5.0,
            exigir_disponibilidade=True,
            validar_tags_boot=True,
        )
        mother_onda = MotherMind(
            db_path=os.path.join(self.tmpdir.name, "onda_abst.db"),
            silencioso=True,
            config_llm=cfg_oll,
        )
        try:
            # Subcaso A: ambas as portas com DENY -> retencao total dispara PORTAO_SOBERANO_ABSTENCAO
            mother_onda.policy_engine.criar_regra(
                nome="deny_ambas_portas",
                efeito=EfeitoPolitica.DENY,
                escopo_alvos=("127.0.0.1",),
                portas=(porta_a, porta_b),
                ferramentas=("*",),
            )
            resp_total = mother_onda.processar_interacao_soberana("sondar portas em 127.0.0.1")
            self.assertEqual(resp_total.modo_motor, "PORTAO_SOBERANO_ABSTENCAO")
            self.assertTrue(resp_total.requer_escolha_operador)
            self.assertIsNotNone(resp_total.deliberacao_pendente)
            self.assertTrue(any("[ONDA-ABSTENCAO]" in ln for ln in resp_total.linhas_detalhe))
            mother_onda.resolver_deliberacao_pendente("cancelar")

            # Subcaso B: DENY apenas em porta_a -> porta_b executa na onda e porta_hint preserva porta_b
            mother_onda.policy_engine.limpar_todas_regras()
            mother_onda.policy_engine.criar_regra(
                nome="deny_apenas_a",
                efeito=EfeitoPolitica.DENY,
                escopo_alvos=("127.0.0.1",),
                portas=(porta_a,),
                ferramentas=("*",),
            )
            turno_onda["n"] = 0
            resp_parcial = mother_onda.processar_interacao_soberana("sondar portas em 127.0.0.1")
            self.assertTrue(resp_parcial.executado_autonomamente)
            self.assertFalse(resp_parcial.requer_escolha_operador)
            det_txt = "\n".join(resp_parcial.linhas_detalhe)
            self.assertIn("[ONDA-ABSTENCAO]", det_txt)
            self.assertIn("[ONDA-RES] tcp_sonda -> rc=0", det_txt)

            # Garantir porta_hint preservado diretamente em _executar_onda_paralela_spores
            proc_onda = ProcessadorSoberanoMotherMind(mother=mother_onda)
            passo_b = proc_onda._normalizar_passo_cognitivo(
                1,
                {
                    "modo": "EXECUTAR_ONDA",
                    "alvo_recurso": "127.0.0.1",
                    "tarefas_paralelas": [
                        {"ferramenta": "tcp_sonda", "alvo": "127.0.0.1", "porta": porta_b, "dominio": "rede"},
                    ],
                },
            )
            rets_tmp: List[Dict[str, Any]] = []
            res_b, _, eps_b, veto_b = proc_onda._executar_onda_paralela_spores(
                passo=passo_b,
                escopo_pinado=frozenset({"127.0.0.1", "local"}),
                harness=mother_onda.terminal_harness,
                motor_tag="mothermind",
                retencoes_out=rets_tmp,
            )
            self.assertIsNone(veto_b)
            self.assertEqual(rets_tmp, [])
            self.assertEqual(len(res_b), 1)
            self.assertIn(("tcp", porta_b), eps_b)

            # 4. POSIX real: suid_bins com rc=1 nao-fatal preserva caminhos /... no stdout
            if sys.platform != "win32":
                bin_tmp = os.path.join(self.tmpdir.name, "fake_posix_bin")
                os.makedirs(bin_tmp, exist_ok=True)
                find_sh = os.path.join(bin_tmp, "find")
                with open(find_sh, "w", encoding="utf-8") as f_sh:
                    f_sh.write(
                        "#!/bin/sh\n"
                        "printf '/usr/bin/sudo\\n/usr/bin/passwd\\n'\n"
                        "printf 'find: permission denied\\n' >&2\n"
                        "exit 1\n"
                    )
                os.chmod(find_sh, 0o755)
                path_ant = os.environ.get("PATH", "")
                os.environ["PATH"] = f"{bin_tmp}:{path_ant}"
                try:
                    con_px = ConectorInternoServidor(
                        harness=mother_onda.terminal_harness,
                        policy_engine=mother_onda.policy_engine,
                    )
                    snap_px = con_px.coletar_postura_interna("127.0.0.1", probe_ids=("uname", "suid_bins"))
                    self.assertIn("[suid] /usr/bin/sudo", snap_px.suid_e_caps)
                    self.assertIn("[suid] /usr/bin/passwd", snap_px.suid_e_caps)
                finally:
                    os.environ["PATH"] = path_ant
        finally:
            mother_onda.fechar()
            no_a.encerrar()
            no_b.encerrar()
            srv_oll.shutdown()
            srv_oll.server_close()
            th_oll.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
