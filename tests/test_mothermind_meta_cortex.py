"""
========================================================================================
HIVEMIND — TESTES UNITÁRIOS DO META-CÓRTEX (SKILL REGISTRY, CONTEXT BUILDER, TRAINING PIPELINE)
Arquivo: tests/test_mothermind_meta_cortex.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas
========================================================================================
"""

import json
import os
import sqlite3
import tempfile
import unittest

from Core.context_builder import ContextBuilder
from Core.skill_registry import SkillRegistry
from Core.training_pipeline import TrainingPipeline


class TesteMetaCortexMotherMind(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test_hivemind.db")
        self.conn = sqlite3.connect(self.db_path)

        # Inicializa tabelas necessárias
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS historico_llm_inferencia (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                tipo_chamada TEXT NOT NULL,
                contexto_hash TEXT NOT NULL,
                resposta_raw TEXT NOT NULL,
                confianca REAL,
                tokens_gerados INTEGER,
                latencia_ms INTEGER
            )
        """)
        self.conn.commit()

        self.registry = SkillRegistry(self.conn)
        self.context_builder = ContextBuilder(self.conn, self.registry)
        self.pipeline = TrainingPipeline(self.conn)

    def tearDown(self):
        self.conn.close()
        self.tmp_dir.cleanup()

    def test_seed_inicial_skill_registry(self):
        """Verifica se as 4 skills fundacionais foram inseridas automaticamente."""
        skills_impasse = self.registry.buscar_por_categoria("impasse")
        skills_homeo = self.registry.buscar_por_categoria("homeostase")
        skills_bayes = self.registry.buscar_por_categoria("bayesiano")
        skills_strat = self.registry.buscar_por_categoria("estrategia")

        self.assertGreaterEqual(len(skills_impasse), 1)
        self.assertGreaterEqual(len(skills_homeo), 1)
        self.assertGreaterEqual(len(skills_bayes), 1)
        self.assertGreaterEqual(len(skills_strat), 1)

    def test_atualizacao_confianca_skill(self):
        """Verifica a média móvel cumulativa de confiança."""
        self.registry.atualizar_confianca("impasse_divergencia_sinaptica", 0.8)
        skills = self.registry.buscar_por_categoria("impasse")
        skill = [s for s in skills if s["nome"] == "impasse_divergencia_sinaptica"][0]
        self.assertEqual(skill["usos"], 2)
        # Media: (1.0 * 1 + 0.8) / 2 = 0.9
        self.assertAlmostEqual(skill["confianca_media"], 0.9, places=2)

    def test_construcao_contexto_impasse(self):
        """Verifica se o payload gerado contém schemas e diretivas de Regra 4."""
        ctx = self.context_builder.construir_contexto_impasse(
            divergencia_yin={"alerta": "Honeypot detectado"},
            divergencia_yang={"alerta": "Alvo exposto"},
            historico_epigenetico=[{"assinatura": "TAR_PIT", "risco": 0.9}],
        )
        self.assertEqual(ctx["tipo"], "impasse")
        self.assertIn("schema_resposta_esperado", ctx)
        self.assertIn("skills_relevantes", ctx)
        self.assertIn("Regra 4", ctx["instrucao"])

    def test_deduplicacao_e_registro_training_pipeline(self):
        """Verifica deduplicação criptográfica por hash SHA-256 no pipeline."""
        ctx = {"tipo": "impasse", "teste": "valor_1"}
        resp = {"decisao": "RESOLVER_IMPASSE", "confianca_estimada": 0.9}

        id1 = self.pipeline.registrar_interacao("impasse", ctx, resp, 0.9)
        id2 = self.pipeline.registrar_interacao("impasse", ctx, resp, 0.95)

        # Deve reutilizar o mesmo ID devido à colisão do SHA-256
        self.assertEqual(id1, id2)

        stats = self.pipeline.estatisticas()
        self.assertEqual(stats["total"], 1)
        self.assertEqual(stats["pendentes"], 1)

    def test_curadoria_e_exportacao_multiformato(self):
        """Verifica aprovação humana e exportação em JSONL, Alpaca e ChatML."""
        ctx = {"tipo": "estrategia", "alvo": "cluster_ufu"}
        resp = {"decisao": "EXECUTAR_RECON", "confianca_estimada": 0.92}
        id_reg = self.pipeline.registrar_interacao("estrategia", ctx, resp, 0.92)

        self.pipeline.aprovar_interacao(id_reg, anotacao="Aprovado pelo pesquisador")
        stats = self.pipeline.estatisticas()
        self.assertEqual(stats["aprovados"], 1)
        self.assertEqual(stats["pendentes"], 0)

        # Exportações
        caminho_jsonl = os.path.join(self.tmp_dir.name, "export.jsonl")
        caminho_alpaca = os.path.join(self.tmp_dir.name, "export_alpaca.json")
        caminho_chatml = os.path.join(self.tmp_dir.name, "export_chatml.jsonl")

        qtd_jsonl = self.pipeline.exportar_dataset(caminho_jsonl, formato="jsonl")
        qtd_alpaca = self.pipeline.exportar_dataset(caminho_alpaca, formato="alpaca")
        qtd_chatml = self.pipeline.exportar_dataset(caminho_chatml, formato="chatml")

        self.assertEqual(qtd_jsonl, 1)
        self.assertEqual(qtd_alpaca, 1)
        self.assertEqual(qtd_chatml, 1)

        with open(caminho_alpaca, "r", encoding="utf-8") as f:
            dados_alpaca = json.load(f)
            self.assertEqual(len(dados_alpaca), 1)
            self.assertIn("instruction", dados_alpaca[0])


if __name__ == "__main__":
    unittest.main()
