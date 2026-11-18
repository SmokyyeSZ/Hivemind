"""
Suíte de Testes de Integração e Não-Regressão — HIVEMIND LLM ADAPTER
Arquivo: tests/test_llm_integration.py
Rigor: Sem mocks em produção. Isolamento completo em banco :memory:.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from mother import MotherMind, RegistroRecodificacaoAST
# HIVEMIND-ZERO-MOCK-PURGE: Substituição integral de MockLLMAdapterVeto por EpistemicPolicyAdapter
from llm_adapter import BaseLLMAdapter, EpistemicPolicyAdapter, LlamaCppAdapter, RespostaLLMEstruturada


class TesteIntegracaoLLMAdapter(unittest.TestCase):
    def setUp(self):
        self.mother_legada = MotherMind(db_path=":memory:", silencioso=True)

    def tearDown(self):
        self.mother_legada.fechar()

    def test_esquema_contem_tabela_auditoria_llm(self):
        cursor = self.mother_legada.cursor
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tabelas = {r[0] for r in cursor.fetchall()}
        self.assertIn("historico_llm_inferencia", tabelas)
        self.assertIn("estrategias", tabelas)
        self.assertIn("epigenetica", tabelas)
        self.assertIn("sinapses_yuki", tabelas)
        self.assertIn("historico_autorecodificacao", tabelas)
        self.assertIn("curriculo_dificuldade", tabelas)

    def test_pragmas_integridade_banco(self):
        # HIVEMIND-AUDIT-FIX-011: Validação estrita de PRAGMAs em memória e em arquivo físico
        integridade = self.mother_legada.cursor.execute("PRAGMA integrity_check").fetchone()[0]
        self.assertEqual(integridade, "ok")
        self.assertEqual(
            self.mother_legada.cursor.execute("PRAGMA foreign_keys").fetchone()[0], 1
        )
        # Em SQLite `:memory:`, o journal_mode permanece 'memory' (WAL indisponível em RAM pura)
        self.assertEqual(
            self.mother_legada.cursor.execute("PRAGMA journal_mode").fetchone()[0].lower(), "memory"
        )

        # Fixture temporário em disco para comprovar ativação real do modo WAL
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp_f:
            tmp_db_path = tmp_f.name
        try:
            mother_arquivo = MotherMind(db_path=tmp_db_path, silencioso=True)
            try:
                self.assertEqual(
                    mother_arquivo.cursor.execute("PRAGMA foreign_keys").fetchone()[0], 1
                )
                self.assertEqual(
                    mother_arquivo.cursor.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal"
                )
            finally:
                mother_arquivo.fechar()
        finally:
            if os.path.exists(tmp_db_path):
                os.unlink(tmp_db_path)

    def test_modo_legado_sem_adapter(self):
        homeo = self.mother_legada.executar_ciclo_homeostatico()
        self.assertEqual(homeo["modo"], "DETERMINISTICO_LEGADO")
        self.assertEqual(homeo["confianca"], 1.0)

        evidencias = self.mother_legada.avaliar_evidencias_bayesianas_assistida(
            alvo_contexto={"ip": "10.0.0.1"},
            evidencias_candidatas=["porta_80_aberta", "smb_ativo"],
        )
        self.assertEqual(evidencias, ["porta_80_aberta", "smb_ativo"])

        res_strat = self.mother_legada.sintetizar_estrategia_llm({"alvo_id": "test_tgt"})
        self.assertIsNone(res_strat)

    def test_sanitizacao_contexto_chaves_e_binarios(self):
        dados = {
            "chave_feromonio": b"supersecret32byteslongkey12345678",
            "token_acesso": "xyz123",
            "opcodes_hex": "4883ec284883c428c3",
            "status_operacional": "ativo",
            "nested": {
                "hmac_secret": "chave99",
                "parametro": 42,
            },
        }
        limpo = BaseLLMAdapter.sanitizar_contexto_llm(dados)
        self.assertEqual(limpo["chave_feromonio"], "[SANITIZED_CRYPTOGRAPHIC_KEY]")
        self.assertEqual(limpo["token_acesso"], "[SANITIZED_CRYPTOGRAPHIC_KEY]")
        self.assertEqual(limpo["opcodes_hex"], "[SANITIZED_BINARY_PAYLOAD]")
        self.assertEqual(limpo["status_operacional"], "ativo")
        self.assertEqual(limpo["nested"]["hmac_secret"], "[SANITIZED_CRYPTOGRAPHIC_KEY]")
        self.assertEqual(limpo["nested"]["parametro"], 42)

    def test_adapter_com_modelo_inexistente_executa_fallback_e_audita(self):
        # Validação de fidelidade de execução sem mocks: modelo ausente no host air-gapped
        adapter = LlamaCppAdapter(caminho_modelo_gguf="inexistente_na_raiz.gguf")
        mother_com_llm = MotherMind(db_path=":memory:", silencioso=True, llm_adapter=adapter)

        try:
            # 1. Homeostase com fallback
            res_homeo = mother_com_llm.executar_ciclo_homeostatico()
            self.assertEqual(res_homeo["modo"], "DETERMINISTICO_LEGADO")

            # 2. Verifica registro em historico_llm_inferencia
            registros = mother_com_llm.cursor.execute(
                "SELECT tipo_chamada, confianca FROM historico_llm_inferencia"
            ).fetchall()
            self.assertEqual(len(registros), 1)
            self.assertEqual(registros[0][0], "homeostase")
            self.assertEqual(registros[0][1], -1.0)
        finally:
            mother_com_llm.fechar()

    def test_veto_llm_impasse_impede_autorecodificacao_ast(self):
        # HIVEMIND-ZERO-MOCK-PURGE: Veto epistêmico via EpistemicPolicyAdapter (sem MockLLMAdapterVeto)
        import types
        adapter_epistemico = EpistemicPolicyAdapter()
        mother_veto = MotherMind(db_path=":memory:", silencioso=True, llm_adapter=adapter_epistemico)

        try:
            relatorio_impasse = types.SimpleNamespace(
                status_epistemico="ABORTO_REGRA_4_IMPASSE_REAL",
                causa_raiz="Gramática recusou comando: objetivo exige 'QUANTUM-TLS-99'",
                protocolo_faltante="QUANTUM-TLS-99",
                acao_humana_requerida="Intervenção do Operador",
            )

            # Executa a tentativa de resolução com protocolo não homologado (veto epistêmico)
            resultado = mother_veto.resolver_impasse_yuki_autonomo(relatorio_impasse)

            # Deve retornar None indicando veto e aborto
            self.assertIsNone(resultado)

            # Confirma que a tabela de patches AST não recebeu nenhuma mutação
            qtd_patches = mother_veto.cursor.execute(
                "SELECT COUNT(*) FROM historico_autorecodificacao"
            ).fetchone()[0]
            self.assertEqual(qtd_patches, 0, "Nenhum patch AST deve ser persistido sob veto do LLM.")

            # Confirma que a auditoria da decisão de veto foi devidamente registrada
            auditoria = mother_veto.cursor.execute(
                "SELECT tipo_chamada, resposta_raw FROM historico_llm_inferencia WHERE tipo_chamada = 'impasse'"
            ).fetchone()
            self.assertIsNotNone(auditoria)
            self.assertIn("EXECUTAR_FALLBACK_REGRA4", auditoria[1])
            self.assertIn("VETO_EPISTEMICO", auditoria[1])
        finally:
            mother_veto.fechar()

    def test_autorizacao_epistemica_protocolo_homologado_compila_ast(self):
        # HIVEMIND-ZERO-MOCK-PURGE: Validação positiva de autorização epistêmica e compilação AST real
        import importlib
        import types
        import Spores.motor_aprendizado_cli as mod_cli

        importlib.reload(mod_cli)
        adapter_epistemico = EpistemicPolicyAdapter()
        mother_auto = MotherMind(db_path=":memory:", silencioso=True, llm_adapter=adapter_epistemico)
        env_original = os.environ.get("HIVEMIND_MOTHER_AST_CHOICES")

        try:
            relatorio_impasse = types.SimpleNamespace(
                status_epistemico="ABORTO_REGRA_4_IMPASSE_REAL",
                causa_raiz="Gramática recusou comando: objetivo exige 'MTLS-STRICT'",
                protocolo_faltante="MTLS-STRICT",
                acao_humana_requerida="Intervenção do Operador",
            )

            registro = mother_auto.resolver_impasse_yuki_autonomo(relatorio_impasse)
            self.assertIsNotNone(registro)
            self.assertIsInstance(registro, RegistroRecodificacaoAST)
            self.assertTrue(registro.bytecode_compilado_ok)
            self.assertIn("MTLS-STRICT", registro.codigo_depois)

            qtd_patches = mother_auto.cursor.execute(
                "SELECT COUNT(*) FROM historico_autorecodificacao"
            ).fetchone()[0]
            self.assertEqual(qtd_patches, 1)
        finally:
            importlib.reload(mod_cli)
            if env_original is None:
                os.environ.pop("HIVEMIND_MOTHER_AST_CHOICES", None)
            else:
                os.environ["HIVEMIND_MOTHER_AST_CHOICES"] = env_original
            mother_auto.fechar()



if __name__ == "__main__":
    unittest.main()
