"""
========================================================================================
HIVEMIND — TESTES DE REGRESSÃO DA AUDITORIA GLOBAL DE BUGS E REGRAS (ZERO MOCKS)
Arquivo: tests/test_auditoria_fixes_ciclo_atual.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas
========================================================================================
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, List

RAIZ_REPOSITORIO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_REPOSITORIO not in sys.path:
    sys.path.insert(0, RAIZ_REPOSITORIO)

from Core.colonia_viva import OrquestradorColoniaViva, TarefaColonia  # noqa: E402
from Core.console_soberano import ProcessadorSoberanoMotherMind, TipoRotaInteracao  # noqa: E402
from Core.context_builder import ContextBuilder  # noqa: E402
from Core.escudo_simplex import DominioOperacional  # noqa: E402
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM  # noqa: E402
from Core.ollama_adapter import OllamaAdapter  # noqa: E402
from Core.policy_engine import EfeitoPolitica, PolicyEngine  # noqa: E402
from Core.skill_registry import SkillRegistry  # noqa: E402
from Core.sqlite_gateway import GerenciadorSQLiteWAL  # noqa: E402
from Core.telemetria_stream import TelemetriaStream  # noqa: E402
from Core.tui_colonia import CockpitColoniaTUI  # noqa: E402
from llm_adapter import LlamaCppAdapter  # noqa: E402
import main as hivemind_cli  # noqa: E402
from mother import MotherMind  # noqa: E402


class _ServidorOllamaConfigurable(http.server.BaseHTTPRequestHandler):
    """Servidor HTTP loopback real configurável por testes via atributos de subclasse."""

    modelos_tags: List[Dict[str, str]] = [{"name": "mothermind"}]
    captura_mensagens: List[Any] = []
    resposta_chat_raw: str = json.dumps({"modo": "RESPOSTA_DIRETA", "resposta_final": "OK"})

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        if self.path.startswith("/api/tags"):
            corpo = json.dumps({"models": self.modelos_tags}).encode("utf-8")
            ctype = "application/json; charset=utf-8"
        else:
            corpo = b"Ollama is running"
            ctype = "text/plain; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def do_POST(self) -> None:
        tam = int(self.headers.get("Content-Length", "0") or 0)
        bruto = self.rfile.read(tam).decode("utf-8", errors="replace") if tam > 0 else "{}"
        dados = json.loads(bruto) if bruto.strip() else {}
        self.captura_mensagens.append(dados)
        corpo = json.dumps(
            {
                "model": dados.get("model", "mothermind"),
                "message": {"role": "assistant", "content": self.resposta_chat_raw},
                "eval_count": 12,
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)


class TestAuditoriaFixesCicloAtual(unittest.TestCase):
    """Regressões reais (zero mocks) para bugs e violações corrigidos na auditoria."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_sintetizar_estrategia_llm_sem_categoria_usa_enum_valido(self) -> None:
        class _HandlerStrat(_ServidorOllamaConfigurable):
            captura_mensagens: List[Any] = []
            resposta_chat_raw = json.dumps(
                {
                    "decisao": "EXPANDIR_RECON",
                    "justificativa": "Superfície HTTP exposta justifica enumeração complementar.",
                    "confianca_estimada": 0.91,
                    "acoes_recomendadas": ["ENUMERAR_ROTAS"],
                }
            )

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerStrat)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        db_path = os.path.join(self.tmp_dir, "strat_fix.db")
        cfg = ConfiguracaoLLM(
            modo=ModoBackendLLM.OLLAMA,
            endpoint_url=f"http://127.0.0.1:{int(srv.server_address[1])}",
            modelo="mothermind",
            timeout_segundos=5.0,
            exigir_disponibilidade=True,
        )
        mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
        try:
            id_strat = mother.sintetizar_estrategia_llm({"alvo_id": "192.0.2.55"})
            self.assertIsNotNone(id_strat)
            row = mother.db_gateway.executar_leitura(
                lambda c: c.execute(
                    "SELECT categoria, alvo_id, confianca FROM estrategias WHERE id = ?",
                    (id_strat,),
                ).fetchone()
            )
            self.assertIsNotNone(row)
            assert row is not None
            self.assertEqual(row[0], "conhecimento")
            self.assertEqual(row[1], "192.0.2.55")
            self.assertGreater(float(row[2]), 0.85)
        finally:
            mother.fechar()
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_colonia_viva_extrai_epigenetica_real_e_isola_diretorio_genomas(self) -> None:
        db_path = os.path.join(self.tmp_dir, "sub_colonia", "col.db")
        mother = MotherMind(db_path=db_path, silencioso=True)
        orq: OrquestradorColoniaViva | None = None
        try:
            with mother.db_gateway.transacao_escrita() as cur:
                mother.epigenetica_updater.garantir_schema(mother.conexao)
                cur.execute(
                    """
                    INSERT OR REPLACE INTO epigenetica
                    (padrao_assinatura, risco_aprendido, observacoes, s_hostil, f_seguro,
                     cusum_acumulado, eh_estrutural, classe_causa, atualizado_ts)
                    VALUES (?, ?, '{}', 4.0, 0.0, 2.0, 1, 'AMBIENT_HOSTILE', '')
                    """,
                    ("SIG_REAL_WAF_429", 0.92),
                )

            orq = OrquestradorColoniaViva(mother=mother)
            self.assertEqual(
                orq._genoma_mgr.diretorio_base,
                (Path(db_path).resolve().parent / "Spores_Genoma").resolve(),
            )
            _, _, _, _, epi = orq._obter_motores_sintese()
            self.assertIn("SIG_REAL_WAF_429", epi)
            self.assertAlmostEqual(epi["SIG_REAL_WAF_429"], 0.92, places=3)
        finally:
            if orq is not None:
                orq.parar(aguardar_s=2.0)
            mother.fechar()

        # Quando MotherMind opera com :memory:, diretório temporário é criado e removido no parar()
        mother_mem = MotherMind(db_path=":memory:", silencioso=True)
        orq_mem = OrquestradorColoniaViva(mother=mother_mem)
        dir_mem = str(orq_mem._genoma_mgr.diretorio_base)
        try:
            self.assertTrue(os.path.isdir(dir_mem))
            self.assertNotEqual(
                Path(dir_mem).resolve(),
                (Path(RAIZ_REPOSITORIO) / "Spores_Genoma").resolve(),
            )
        finally:
            orq_mem.parar(aguardar_s=2.0)
            mother_mem.fechar()
        self.assertFalse(os.path.exists(dir_mem))

    def test_console_postura_persistente_defesa_ataque_e_escopo_vazio_sem_ip_lab(self) -> None:
        captura_reqs: List[Any] = []

        class _HandlerPostura(_ServidorOllamaConfigurable):
            captura_mensagens = captura_reqs
            resposta_chat_raw = json.dumps(
                {
                    "modo": "RESPOSTA_DIRETA",
                    "resposta_final": "Deliberação concluída conforme postura ativa.",
                    "deseja_mais_passos": False,
                }
            )

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerPostura)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        db_path = os.path.join(self.tmp_dir, "postura.db")
        cfg = ConfiguracaoLLM(
            modo=ModoBackendLLM.OLLAMA,
            endpoint_url=f"http://127.0.0.1:{int(srv.server_address[1])}",
            modelo="mothermind",
            timeout_segundos=5.0,
            exigir_disponibilidade=True,
        )
        stream = TelemetriaStream(mostrar_no_terminal=False)
        mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
        mother.vincular_telemetria_stream(stream)
        try:
            proc = ProcessadorSoberanoMotherMind(mother=mother)
            self.assertEqual(proc.obter_postura_sessao(), "RED")

            # /defesa sem argumentos muda postura de sessão para BLUE imediatamente
            r_def = proc.processar_entrada("/defesa")
            self.assertEqual(r_def.rota, TipoRotaInteracao.CONTROLE_LOCAL)
            self.assertTrue(r_def.executado_autonomamente)
            self.assertIn("[POSTURA] Modo BLUE", r_def.resumo_texto)
            self.assertEqual(proc.obter_postura_sessao(), "BLUE")

            # Turno livre seguinte herda BLUE (não reverte silenciosamente para RED)
            r_follow = proc.processar_entrada("quais prioridades de hardening devo seguir?")
            self.assertEqual(r_follow.rota, TipoRotaInteracao.CONSULTA_READONLY)
            ultima_u = str(captura_reqs[-1]["messages"][-1]["content"])
            self.assertIn("Postura da Missao: BLUE", ultima_u)

            # /ataque sem argumentos retorna para RED e persiste
            r_atk = proc.processar_entrada("/ataque")
            self.assertTrue(r_atk.executado_autonomamente)
            self.assertIn("[POSTURA] Modo RED", r_atk.resumo_texto)
            self.assertEqual(proc.obter_postura_sessao(), "RED")

            r_follow_red = proc.processar_entrada("resuma vetores de exposicao")
            self.assertEqual(r_follow_red.rota, TipoRotaInteracao.CONSULTA_READONLY)
            ultima_u_red = str(captura_reqs[-1]["messages"][-1]["content"])
            self.assertIn("Postura da Missao: RED", ultima_u_red)

            # Pedido NL de troca para defesa também persiste entre turnos
            proc.processar_entrada("mude para o modo defesa e comente a postura")
            self.assertEqual(proc.obter_postura_sessao(), "BLUE")
            proc.processar_entrada("continue analisando nossa superficie")
            self.assertIn("Postura da Missao: BLUE", str(captura_reqs[-1]["messages"][-1]["content"]))

            # Frase sem alvo IP/domínio nunca fabrica dossiê fantasma de 127.0.0.1
            proc.processar_entrada("/ataque")
            proc.processar_entrada("faca uma analise completa")
            self.assertEqual(mother.listar_dossies_servidor(limite=5), [])
        finally:
            stream.encerrar()
            mother.fechar()
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_ollama_raw_decode_ignora_chaves_posteriores_e_context_builder_db_virgem(self) -> None:
        # 1. JSONDecoder().raw_decode extrai primeiro objeto válido mesmo com chaves extras depois
        class _HandlerChavesExtras(_ServidorOllamaConfigurable):
            resposta_chat_raw = (
                '{"decisao": "MANTER_OBSERVACAO", "justificativa": "Primeiro bloco válido.", '
                '"confianca_estimada": 0.88, "acoes_recomendadas": ["SONDAR"]} '
                "(observacao adicional com chaves nao-JSON {nota: ignorar})"
            )

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerChavesExtras)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        adapter = OllamaAdapter(
            endpoint_url=f"http://127.0.0.1:{int(srv.server_address[1])}",
            modelo="mothermind",
            timeout_segundos=3.0,
            db_path=":memory:",
        )
        try:
            resp = adapter.inferir_homeostase({"paranoia": 0.1})
            self.assertFalse(resp.erro_ou_fallback)
            self.assertEqual(resp.decisao, "MANTER_OBSERVACAO")
            self.assertAlmostEqual(resp.confianca_estimada, 0.88, places=2)

            obj_direto = OllamaAdapter._extrair_objeto_json(
                'texto inicial {"modo": "RESPOSTA_DIRETA", "resposta_final": "ok"} fim {extra}'
            )
            self.assertIsNotNone(obj_direto)
            assert obj_direto is not None
            self.assertEqual(obj_direto["modo"], "RESPOSTA_DIRETA")

            # Garante também LlamaCppAdapter sem regressão de sintaxe
            llama_raw = LlamaCppAdapter(caminho_modelo_gguf="inexistente.gguf")
            self.assertIsNone(llama_raw._modelo_nativo)
            res_llama_ausente = llama_raw.inferir_homeostase({"paranoia": 0.1})
            self.assertTrue(res_llama_ausente.erro_ou_fallback)
            llama_raw.fechar()
        finally:
            adapter.fechar()
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

        # 2. ContextBuilder em DB virgem sem tabela historico_llm_inferencia retorna [] sem OperationalError
        conn_virgem = sqlite3.connect(":memory:")
        try:
            reg = SkillRegistry(conn_virgem)
            cb = ContextBuilder(conn_virgem, reg)
            analogas = cb._recuperar_decisoes_analogas("impasse")
            self.assertEqual(analogas, [])
        finally:
            conn_virgem.close()

    def test_boot_tags_vazio_fail_fast_pet_e_scripts_mais_tui_thread_discovery(self) -> None:
        # Servidor respondendo GET / 200 "Ollama is running", mas /api/tags {"models": []} -> DEVE recusar boot rc=4!
        class _HandlerTagsVazio(_ServidorOllamaConfigurable):
            modelos_tags: List[Dict[str, str]] = []

        srv_vazio = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerTagsVazio)
        th_v = threading.Thread(target=srv_vazio.serve_forever, daemon=True)
        th_v.start()
        endpoint_vazio = f"http://127.0.0.1:{int(srv_vazio.server_address[1])}"

        try:
            res_treinar = subprocess.run(
                [
                    sys.executable,
                    os.path.join(RAIZ_REPOSITORIO, "scripts", "treinar_assimilacao.py"),
                    "--db",
                    os.path.join(self.tmp_dir, "no_tr.db"),
                    "--endpoint",
                    endpoint_vazio,
                ],
                cwd=RAIZ_REPOSITORIO,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15.0,
            )
            self.assertEqual(res_treinar.returncode, 4, msg=res_treinar.stderr)

            foto = os.path.join(RAIZ_REPOSITORIO, "Pet", "pet_fungo.jpg")
            if importlib.util.find_spec("PIL") is not None:
                res_pet_cli = subprocess.run(
                    [
                        sys.executable,
                        os.path.join(RAIZ_REPOSITORIO, "Pet", "pet_launcher.py"),
                        "--foto",
                        foto,
                        "--nome",
                        "CordyTest",
                        "--sem-auditoria",
                        "--endpoint",
                        endpoint_vazio,
                    ],
                    cwd=RAIZ_REPOSITORIO,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=15.0,
                )
                self.assertEqual(res_pet_cli.returncode, 4, msg=res_pet_cli.stderr)
        finally:
            srv_vazio.shutdown()
            srv_vazio.server_close()
            th_v.join(timeout=2.0)

        # CockpitColoniaTUI registra _thread_discovery no objeto para limpeza/join controlado
        db_tui = os.path.join(self.tmp_dir, "tui_disc.db")
        mother = MotherMind(db_path=db_tui, silencioso=True)
        tui = CockpitColoniaTUI(db_path=db_tui, mother=mother, somente_observador=False)
        try:
            self.assertIsNone(tui._thread_discovery)
            tui._iniciar_autodescoberta_path_async()
            self.assertIsNotNone(tui._thread_discovery)
            assert tui._thread_discovery is not None
            tui._thread_discovery.join(timeout=30.0)
            self.assertFalse(tui._thread_discovery.is_alive())
        finally:
            mother.fechar()

    def test_auditoria_sem_alvo_bloqueia_conector_interno_e_remoto_cobra_fase_externa(self) -> None:
        sequencia_respostas: List[str] = []
        captura_reqs: List[Any] = []

        class _HandlerSequencial(_ServidorOllamaConfigurable):
            captura_mensagens = captura_reqs

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                bruto = self.rfile.read(tam).decode("utf-8", errors="replace") if tam > 0 else "{}"
                dados = json.loads(bruto) if bruto.strip() else {}
                self.captura_mensagens.append(dados)
                conteudo = (
                    sequencia_respostas.pop(0)
                    if sequencia_respostas
                    else json.dumps({"modo": "CONCLUIDO", "resposta_final": "Encerrado."})
                )
                corpo = json.dumps(
                    {
                        "model": dados.get("model", "mothermind"),
                        "message": {"role": "assistant", "content": conteudo},
                        "eval_count": 8,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerSequencial)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        db_path = os.path.join(self.tmp_dir, "escopo_nudge.db")
        cfg = ConfiguracaoLLM(
            modo=ModoBackendLLM.OLLAMA,
            endpoint_url=f"http://127.0.0.1:{int(srv.server_address[1])}",
            modelo="mothermind",
            timeout_segundos=5.0,
            exigir_disponibilidade=True,
        )
        mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
        try:
            proc = ProcessadorSoberanoMotherMind(mother=mother)

            # 1. Prompt sem alvo + LLM tentando conector_interno com alvo vazio -> SCOPE_VETO sem dossiê fantasma
            sequencia_respostas.append(
                json.dumps(
                    {
                        "modo": "EXECUTAR_PASSO",
                        "tipo_missao": "AUDITORIA_COMPLETA_SERVIDOR",
                        "ferramenta": "conector_interno",
                        "alvo_recurso": "",
                    }
                )
            )
            r_con = proc.processar_entrada("analise geral sem ip especificado")
            self.assertEqual(r_con.modo_motor, "SCOPE_VETO")
            self.assertFalse(r_con.executado_autonomamente)
            self.assertTrue(r_con.requer_escolha_operador)
            self.assertEqual(mother.listar_dossies_servidor(limite=5), [])

            # 2. Prompt sem alvo + RESPOSTA_DIRETA com tipo_missao AUDITORIA_COMPLETA_SERVIDOR -> não escalona auditoria
            sequencia_respostas.append(
                json.dumps(
                    {
                        "modo": "RESPOSTA_DIRETA",
                        "tipo_missao": "AUDITORIA_COMPLETA_SERVIDOR",
                        "resposta_final": "Informe o IP ou host desejado.",
                    }
                )
            )
            r_dir = proc.processar_entrada("faca uma analise completa")
            self.assertEqual(r_dir.rota, TipoRotaInteracao.CONSULTA_READONLY)
            self.assertEqual(mother.listar_dossies_servidor(limite=5), [])

            # 3. Alvo remoto sem --ssh + LLM respondendo RESPOSTA_DIRETA no passo 1 -> deve cobrar FASE_EXTERNA
            mother.policy_engine.criar_regra(
                nome="deny_probe_198_teste",
                efeito=EfeitoPolitica.DENY,
                escopo_alvos=("198.51.100.10",),
                ferramentas=("tcp_sonda",),
                prioridade=1,
            )
            captura_reqs.clear()
            sequencia_respostas.extend(
                [
                    json.dumps({"modo": "RESPOSTA_DIRETA", "resposta_final": "Tentando encerrar cedo."}),
                    json.dumps({"modo": "CONCLUIDO", "resposta_final": "Resumo após diretriz."}),
                ]
            )
            proc.processar_entrada("analise completa em 198.51.100.10")
            self.assertGreaterEqual(len(captura_reqs), 2)
            ultimo_prompt_turno2 = str(captura_reqs[1]["messages"][-1]["content"])
            self.assertIn("FASE_EXTERNA", ultimo_prompt_turno2)
        finally:
            mother.fechar()
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_sanitizacao_segredos_tui_llm_e_exclusao_mutua_ssh_natural_e_cli(self) -> None:
        # 1. TUI mascara senhas entre aspas, passphrase e passwd preservando --senha-arquivo
        entrada = (
            '/analisar 10.0.0.5 --ssh root@10.0.0.5 --senha "minha senha 123" '
            "passphrase='chave secreta' passwd=tok99 --senha-arquivo /seguro/pw.txt"
        )
        mascarada = CockpitColoniaTUI._mascarar_segredos_prompt(entrada)
        self.assertNotIn("minha senha 123", mascarada)
        self.assertNotIn("chave secreta", mascarada)
        self.assertNotIn("tok99", mascarada)
        self.assertIn("--senha-arquivo /seguro/pw.txt", mascarada)

        # 2. LlamaCppAdapter.sanitizar_contexto_llm mascara chaves de senha/password/askpass
        llama = LlamaCppAdapter(caminho_modelo_gguf="nao_existe.gguf")
        try:
            limpo = llama.sanitizar_contexto_llm(
                {
                    "senha_ssh": "segredoA",
                    "password": "segredoB",
                    "askpass_path": "/tmp_masked/ask",
                    "passwd": "segredoC",
                    "passphrase": "segredoD",
                    "alvo": "10.0.0.5",
                }
            )
            for k in ("senha_ssh", "password", "askpass_path", "passwd", "passphrase"):
                self.assertEqual(limpo[k], "[SANITIZED_CRYPTOGRAPHIC_KEY]")
            self.assertEqual(limpo["alvo"], "10.0.0.5")
        finally:
            llama.fechar()

        # 3. _extrair_parametros_recon_natural rejeita --senha + --senha-arquivo e registra segredo transiente
        db_path = os.path.join(self.tmp_dir, "ssh_nl.db")
        mother = MotherMind(db_path=db_path, silencioso=True)
        try:
            proc = ProcessadorSoberanoMotherMind(mother=mother)
            cfg_ssh, _aud, _ext, err_msg = proc._extrair_parametros_recon_natural(
                "analisar 10.0.0.5 via ssh root@10.0.0.5 --senha SegredoDuplo99 --senha-arquivo /caminho/pw.txt"
            )
            self.assertIsNone(cfg_ssh)
            self.assertIsNotNone(err_msg)
            assert err_msg is not None
            self.assertIn("ANALISAR-SSH-ERRO", err_msg)
            self.assertIn("SegredoDuplo99", proc._segredos_transientes)
        finally:
            mother.fechar()

        # 4. CLI dossie run e _parsear_ssh_cli suportam --senha / --senha-arquivo com validação
        parser = hivemind_cli.construir_parser()
        ns = parser.parse_args(
            ["dossie", "run", "10.0.0.5", "--ssh", "admin@10.0.0.5", "--senha", "PwCli123"]
        )
        self.assertEqual(ns.senha, "PwCli123")
        with self.assertRaises(ValueError):
            hivemind_cli._parsear_ssh_cli("admin@10.0.0.5", 22, None, senha_ssh="A", senha_arquivo="/tmp_a")
        with self.assertRaises(ValueError):
            hivemind_cli._parsear_ssh_cli(None, 22, None, senha_ssh="A")

    def test_colonia_viva_preserva_opcodes_sintetizados_ao_atualizar_sinapses_yuki(self) -> None:
        db_path = os.path.join(self.tmp_dir, "opcodes_yuki.db")
        mother = MotherMind(db_path=db_path, silencioso=True)
        orq: OrquestradorColoniaViva | None = None
        try:
            opcodes_orig = b"\x55\x48\x89\xe5\xc3"
            mother.salvar_sinapses_yuki(
                perfil="batedor",
                recorde=1.0,
                pesos=[[0.1, 0.2, 0.3, 0.4], [0.2, 0.1, 0.4, 0.3], [0.3, 0.4, 0.1, 0.2], [0.4, 0.3, 0.2, 0.1]],
                opcodes_sintetizados=opcodes_orig,
            )
            orq = OrquestradorColoniaViva(mother=mother)
            orq.iniciar()
            tarefa = TarefaColonia(
                tarefa_id="t_opcodes_preservados",
                ferramenta="echo",
                argv=("echo", "ok"),
                alvo_recurso="local",
                dominio=DominioOperacional.CLI_TERMINAL,
                casta="batedor",
                executor_campo=lambda _ctx: {
                    "sucesso": True,
                    "concluido": True,
                    "recompensa": 35.0,
                    "delta_paranoia": 0.0,
                    "prob_seguro": 0.96,
                    "prob_armadilha": 0.04,
                    "resumo": "Missao de campo concluida com recorde",
                },
            )
            resultados = orq.executar_lote([tarefa], timeout_lote_s=10.0)
            self.assertEqual(len(resultados), 1)
            self.assertEqual(resultados[0].returncode, 0)

            carregado = mother.carregar_sinapses_yuki("batedor")
            self.assertIsNotNone(carregado)
            assert carregado is not None
            self.assertGreaterEqual(carregado[0], 35.0)
            self.assertEqual(carregado[2], opcodes_orig)
        finally:
            if orq is not None:
                orq.parar(aguardar_s=2.0)
            mother.fechar()

    def test_parse_csv_tokens_rejeita_vazio_em_cli_e_console_soberano(self) -> None:
        from Core.console_soberano import _parse_csv_tokens as _parse_console_csv

        self.assertEqual(hivemind_cli._parse_csv_tokens(None), ())
        self.assertEqual(hivemind_cli._parse_csv_tokens(""), ())
        self.assertEqual(hivemind_cli._parse_csv_tokens(" ,  , "), ())
        self.assertEqual(hivemind_cli._parse_csv_tokens("127.0.0.1, local"), ("127.0.0.1", "local"))
        self.assertEqual(_parse_console_csv(""), ())
        self.assertEqual(_parse_console_csv(" , "), ())

        db_path = os.path.join(self.tmp_dir, "policy_csv.db")
        rc_bad_alvo = hivemind_cli.main(
            [
                "policy",
                "--db",
                db_path,
                "--json",
                "create",
                "--nome",
                "regra_vazia",
                "--efeito",
                "ALLOW",
                "--alvos",
                "",
            ]
        )
        self.assertEqual(rc_bad_alvo, int(hivemind_cli.CodigoSaidaCLI.ERRO_USO))

        rc_bad_tool = hivemind_cli.main(
            [
                "policy",
                "--db",
                db_path,
                "--json",
                "create",
                "--nome",
                "regra_tool_vazia",
                "--efeito",
                "ALLOW",
                "--ferramentas",
                " , ",
            ]
        )
        self.assertEqual(rc_bad_tool, int(hivemind_cli.CodigoSaidaCLI.ERRO_USO))

        mother = MotherMind(db_path=db_path, silencioso=True)
        try:
            self.assertEqual(mother.policy_engine.listar_regras(), [])
            proc = ProcessadorSoberanoMotherMind(mother=mother)

            r_ok = proc.processar_entrada("/policy create --nome allow_default --efeito ALLOW")
            self.assertTrue(r_ok.executado_autonomamente)
            regra_ok = mother.policy_engine.obter_regra("allow_default")
            self.assertIsNotNone(regra_ok)
            assert regra_ok is not None
            self.assertEqual(regra_ok.escopo_alvos, ("*",))

            r_bad_c = proc.processar_entrada('/policy create --nome fail_empty --efeito ALLOW --alvos ""')
            self.assertFalse(r_bad_c.executado_autonomamente)
            self.assertIn("[POLICY-ERRO]", r_bad_c.resumo_texto)

            r_bad_u = proc.processar_entrada('/policy update allow_default --ferramentas " , "')
            self.assertFalse(r_bad_u.executado_autonomamente)
            self.assertIn("[POLICY-ERRO]", r_bad_u.resumo_texto)
            self.assertEqual(mother.policy_engine.obter_regra("allow_default").ferramentas, ("*",))  # type: ignore[union-attr]
        finally:
            mother.fechar()

    def test_recon_natural_acentos_nl_postura_e_ciclo007_vs_resposta_direta(self) -> None:
        chamadas_req: List[Dict[str, Any]] = []
        respostas_seq: List[str] = []

        class _HandlerReconNL(_ServidorOllamaConfigurable):
            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                bruto = self.rfile.read(tam).decode("utf-8", errors="replace") if tam > 0 else "{}"
                dados = json.loads(bruto) if bruto.strip() else {}
                chamadas_req.append(dados)
                txt_resp = respostas_seq.pop(0) if respostas_seq else json.dumps(
                    {"modo": "RESPOSTA_DIRETA", "resposta_final": "Resposta NL padrão."}
                )
                corpo = json.dumps(
                    {
                        "model": dados.get("model", "mothermind"),
                        "message": {"role": "assistant", "content": txt_resp},
                        "eval_count": 10,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerReconNL)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        db_path = os.path.join(self.tmp_dir, "recon_acentos.db")
        cfg = ConfiguracaoLLM(
            modo=ModoBackendLLM.OLLAMA,
            endpoint_url=f"http://127.0.0.1:{int(srv.server_address[1])}",
            modelo="mothermind",
            timeout_segundos=5.0,
            exigir_disponibilidade=True,
        )
        mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
        try:
            proc = ProcessadorSoberanoMotherMind(mother=mother)

            # 1. Acentos em linguagem natural reconhecidos normalmente
            for frase in (
                "análise completa em 10.0.0.5",
                "análise rápida na superfície web de 10.0.0.5",
            ):
                ssh_c, aud_c, _ext_c, err_c = proc._extrair_parametros_recon_natural(frase)
                self.assertIsNone(ssh_c)
                self.assertTrue(aud_c, f"Falha ao detectar auditoria com acento em: {frase}")
                self.assertIsNone(err_c)

            ssh_faca, aud_faca, _ext_faca, err_faca = proc._extrair_parametros_recon_natural(
                "faça reconhecimento via ssh root@10.0.0.5"
            )
            self.assertIsNotNone(ssh_faca)
            assert ssh_faca is not None
            self.assertEqual(ssh_faca.usuario, "root")
            self.assertTrue(aud_faca)
            self.assertIsNone(err_faca)

            # 2. Frase NL iniciada por 'red'/'blue'/'defesa'/'ataque'/'analisar' vai ao LLM ativo, não ao parser CLI
            for frase_nl, trecho_esp in (
                ("red team vs blue team: qual a diferenca?", "RED vs BLUE"),
                ("defesa cibernetica", "DEFESA CIBERNETICA"),
                ("ataque lateral", "ATAQUE LATERAL"),
                ("analisar vulnerabilidades do sistema", "ANALISAR VULNERABILIDADES"),
            ):
                respostas_seq.append(
                    json.dumps({"modo": "RESPOSTA_DIRETA", "resposta_final": f"Explicacao: {trecho_esp}."})
                )
                r_nl = proc.processar_entrada(frase_nl)
                self.assertNotEqual(r_nl.modo_motor, "ACAO_SINTAXE")
                self.assertTrue(r_nl.modo_motor.startswith("LLM_LOCAL_"))
                self.assertIn(trecho_esp, r_nl.resumo_texto)
                self.assertEqual(proc.obter_postura_sessao(), "RED")

            # 3. CONCLUIDO + FASE_EXTERNA preserva exatamente 2 chamadas LLM (sem turno desperdiçado e sem sonda forçada)
            chamadas_req.clear()
            respostas_seq.extend(
                [
                    json.dumps(
                        {
                            "modo": "CONCLUIDO",
                            "tipo_missao": "AUDITORIA_COMPLETA_SERVIDOR",
                            "fase_missao": "FASE_EXTERNA",
                            "resposta_final": "Varredura externa concluída.",
                        }
                    ),
                    json.dumps({"modo": "CONCLUIDO", "resposta_final": "Síntese final."}),
                ]
            )
            r_c7 = proc.processar_entrada("/analisar 198.51.100.77")
            self.assertEqual(len(chamadas_req), 2)
            self.assertIsNone(r_c7.resultado_execucao)
            self.assertIn("[AVISO-SSH]", r_c7.resumo_texto)

            # 4. RESPOSTA_DIRETA em auditoria ainda dispara cobrança de FASE_EXTERNA antes de sintetizar
            chamadas_req.clear()
            respostas_seq.extend(
                [
                    json.dumps(
                        {
                            "modo": "RESPOSTA_DIRETA",
                            "tipo_missao": "AUDITORIA_COMPLETA_SERVIDOR",
                            "resposta_final": "Tentativa precoce sem sonda.",
                        }
                    ),
                    json.dumps(
                        {
                            "modo": "CONCLUIDO",
                            "tipo_missao": "AUDITORIA_COMPLETA_SERVIDOR",
                            "fase_missao": "FASE_EXTERNA",
                            "resposta_final": "Fase externa concluída após diretriz.",
                        }
                    ),
                    json.dumps({"modo": "CONCLUIDO", "resposta_final": "Síntese após cobrança."}),
                ]
            )
            proc.processar_entrada("/analisar 198.51.100.77")
            self.assertEqual(len(chamadas_req), 3)
            msgs_turno_2 = chamadas_req[1].get("messages", [])
            self.assertTrue(msgs_turno_2)
            self.assertIn("DIRETRIZ SOBERANA DE FASE", str(msgs_turno_2[-1].get("content", "")))
            self.assertIn("FASE_EXTERNA", str(msgs_turno_2[-1].get("content", "")))
        finally:
            mother.fechar()
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

    def test_pet_trocar_modelo_valida_tags_e_audit_bugs_adicionais(self) -> None:
        from Core.intelligence_gatherer import IntelligenceGatherer
        from Core.terminal_harness import CausaErroTerminal, TerminalToolHarness
        from Core.training_pipeline import TrainingPipeline
        from Pet.pet_terminal import trocar_modelo_adapter_validado
        from Spores.cerebro_neural import MicroCerebroSpore
        from yuki_e_nythral import HemisferioNythral, HemisferioYuki

        class _HandlerTagsPet(_ServidorOllamaConfigurable):
            modelos_tags = [{"name": "qwen2.5:3b"}, {"name": "mothermind:latest"}]

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerTagsPet)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        endpoint = f"http://127.0.0.1:{int(srv.server_address[1])}"
        adapter = OllamaAdapter(endpoint_url=endpoint, modelo="mothermind", timeout_segundos=3.0)
        try:
            ok_miss, msg_miss = trocar_modelo_adapter_validado(adapter, "qwen2.5:7b")
            self.assertFalse(ok_miss)
            self.assertIn("qwen2.5:7b", msg_miss)
            self.assertEqual(adapter.modelo, "mothermind")

            ok_hit, msg_hit = trocar_modelo_adapter_validado(adapter, "qwen2.5:3b")
            self.assertTrue(ok_hit)
            self.assertEqual(adapter.modelo, "qwen2.5:3b")
            self.assertIn("qwen2.5:3b", msg_hit)
        finally:
            adapter.fechar()
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2.0)

        # Validação estrita de tags no ChatWindow quando PyQt6 estiver instalado
        if importlib.util.find_spec("PyQt6") is not None:
            from Pet.chat_window import ChatWindow

            self.assertFalse(ChatWindow._modelo_casado_tags("qwen2.5:7b", ["qwen2.5:3b"]))
            self.assertTrue(ChatWindow._modelo_casado_tags("qwen2.5:3b", ["qwen2.5:3b"]))
            self.assertTrue(ChatWindow._modelo_casado_tags("mothermind", ["mothermind:latest"]))

        # 1. IntelligenceGatherer extrai host corretamente de URL e host:porta sem inflar paranoia
        ig = IntelligenceGatherer()
        rep_url = ig.analisar_recurso_portatil("http://127.0.0.1:8080/api", tipo_recurso="rede")
        self.assertEqual(rep_url.erro_reconhecimento, "")
        self.assertEqual(rep_url.nivel_paranoia_inicial, 0.0)

        # 2. PolicyEngine aplica rate limit mais restritivo entre múltiplas ALLOWs casadas
        db_rl = os.path.join(self.tmp_dir, "nested_sub", "multi_allow.db")
        gw = GerenciadorSQLiteWAL(db_rl)
        try:
            from Core.policy_engine import PolicyEngine

            pe = PolicyEngine(gw)
            pe.criar_regra(
                nome="allow_ampla",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=("127.0.0.1",),
                ferramentas=("curl",),
                prioridade=10,
                rate_limit_por_min=0,
            )
            pe.criar_regra(
                nome="allow_restrita",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=("127.0.0.1",),
                ferramentas=("curl",),
                prioridade=20,
                rate_limit_por_min=2,
            )
            d1 = pe.avaliar("127.0.0.1", ferramenta="curl", agora_monotonic=100.0)
            d2 = pe.avaliar("127.0.0.1", ferramenta="curl", agora_monotonic=100.1)
            d3 = pe.avaliar("127.0.0.1", ferramenta="curl", agora_monotonic=100.2)
            self.assertTrue(d1.permitido)
            self.assertEqual(d1.rate_limit_efetivo, 2)
            self.assertTrue(d2.permitido)
            self.assertFalse(d3.permitido)
            self.assertIn("RATE_LIMIT_EXCEDIDO:allow_restrita(2/min)", d3.motivo)

            # 3. TrainingPipeline.exportar_dataset e SkillRegistry.exportar_dataset_treinamento criam subdiretório ausente
            from Core.skill_registry import SkillRegistry

            tp = TrainingPipeline(gw.conexao, db_lock=gw.lock, db_gateway=gw)
            rid = tp.registrar_interacao("assimilacao", {"h": "ok"}, {"decisao": "OK"}, 0.9)
            tp.aprovar_interacao(rid)
            out_ds = os.path.join(self.tmp_dir, "exports_sub", "ds.jsonl")
            qtd = tp.exportar_dataset(out_ds, apenas_aprovados=True, formato="chatml")
            self.assertEqual(qtd, 1)
            self.assertTrue(os.path.isfile(out_ds))

            sr = SkillRegistry(gw.conexao, db_lock=gw.lock, db_gateway=gw)
            out_sr = os.path.join(self.tmp_dir, "skills_sub", "skills.jsonl")
            qtd_sr = sr.exportar_dataset_treinamento(out_sr, formato="jsonl")
            self.assertGreaterEqual(qtd_sr, 0)
            self.assertTrue(os.path.isfile(out_sr))

            # 4. GerenciadorSQLiteWAL + ObservadorSQLiteHibrido + OrquestradorColoniaViva com URIs file:
            from pathlib import Path
            from Core.colonia_viva import OrquestradorColoniaViva
            from Core.tui_colonia import ObservadorSQLiteHibrido

            uri_disk = Path(os.path.join(self.tmp_dir, "uri_nested", "uri_wal.db")).as_uri()
            gw_uri = GerenciadorSQLiteWAL(uri_disk)
            try:
                self.assertEqual(gw_uri.executar_leitura(lambda c_ro: c_ro.execute("SELECT 1").fetchone()), (1,))
            finally:
                gw_uri.fechar()

            obs_mem = ObservadorSQLiteHibrido("file::memory:?cache=shared")
            self.assertIsNone(obs_mem._ler_assinatura_stat())
            self.assertEqual(obs_mem._consultar_ro_efemero().estado_banco, "AGUARDANDO_BANCO")

            mother_mem_uri = MotherMind(db_path="file::memory:?cache=shared", silencioso=True)
            orq_mem_uri: OrquestradorColoniaViva | None = None
            try:
                orq_mem_uri = OrquestradorColoniaViva(mother_mem_uri)
                self.assertIsNotNone(orq_mem_uri._temp_genoma_dir)
                assert orq_mem_uri._temp_genoma_dir is not None
                self.assertTrue(os.path.isdir(orq_mem_uri._temp_genoma_dir))
            finally:
                if orq_mem_uri is not None:
                    orq_mem_uri.parar(aguardar_s=2.0)
                mother_mem_uri.fechar()

            # 5. TerminalToolHarness POSIX respeita timeout_s após EOF dos pipes sem falso timeout de 1s
            if sys.platform != "win32":
                pe_eof = PolicyEngine(gw)
                pe_eof.criar_regra(
                    nome="allow_python_eof_local",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("local",),
                    ferramentas=(os.path.basename(sys.executable),),
                )
                harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe_eof)
                res_ok_eof = harness.executar_comando(
                    [
                        sys.executable,
                        "-c",
                        "import sys, time; sys.stdout.close(); sys.stderr.close(); time.sleep(1.25)",
                    ],
                    timeout_s=4.0,
                    alvo_recurso="local",
                )
                self.assertFalse(res_ok_eof.timed_out)
                self.assertEqual(res_ok_eof.causa, CausaErroTerminal.SUCESSO)
                self.assertEqual(res_ok_eof.returncode, 0)

                res_to = harness.executar_comando(
                    [
                        sys.executable,
                        "-c",
                        "import sys, time; sys.stdout.close(); sys.stderr.close(); time.sleep(2.5)",
                    ],
                    timeout_s=0.5,
                    alvo_recurso="local",
                )
                self.assertTrue(res_to.timed_out)
                self.assertEqual(res_to.causa, CausaErroTerminal.TIMEOUT_OR_STALL)
        finally:
            gw.fechar()

        # 5. Guardas explícitas contra domínios vazios em MicroCerebroSpore e HemisferioNythral
        cerebro_vazio = MicroCerebroSpore(num_sensores=4, num_skills=0)
        with self.assertRaises(ValueError):
            cerebro_vazio.decidir_skill([0.0, 0.0, 0.0, 0.0], exploracao=1.0)

        with self.assertRaises(ValueError):
            HemisferioNythral().despachar_exercito_paralelo(
                "batedor", 0, [], b"k" * 32, 1, {}, HemisferioYuki()
            )


if __name__ == "__main__":
    unittest.main()
