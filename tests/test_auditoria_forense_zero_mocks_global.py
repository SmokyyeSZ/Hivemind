"""
========================================================================================
HIVEMIND — AUDITORIA FORENSE AST GLOBAL (REGRA 1 & REGRA 9 — ZERO MOCKS / ZERO TEATRO)
Arquivo: tests/test_auditoria_forense_zero_mocks_global.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas
Rastreabilidade: # HIVEMIND-ZERO-MOCK-PURGE
========================================================================================
"""

from __future__ import annotations

import ast
import io
import os
import re
import tokenize
import unittest
from typing import List, Tuple

RAIZ_PROJETO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _coletar_arquivos_python(diretorio_base: str) -> List[str]:
    """Percorre recursivamente diretorio_base coletando todos os arquivos .py."""
    arquivos: List[str] = []
    for root, dirs, files in os.walk(diretorio_base):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", ".pytest_cache")]
        for nome in sorted(files):
            if nome.endswith(".py"):
                arquivos.append(os.path.join(root, nome))
    return sorted(arquivos)


# HIVEMIND-ZERO-MOCK-PURGE
class TestAuditoriaForenseZeroMocksGlobal(unittest.TestCase):
    """
    Scanner forense estático sobre a AST de 100% dos arquivos Python do repositório
    para garantir conformidade permanente com a Regra 1 (Zero Mocks/Monkeypatching)
    e Regra 9 (Zero Testes Teatrais).
    """

    MODULOS_MOCK_PROIBIDOS = frozenset(
        {
            "unittest.mock",
            "mock",
            "pytest_mock",
            "faker",
            "responses",
        }
    )

    SIMBOLOS_MOCK_PROIBIDOS = frozenset(
        {
            "MagicMock",
            "AsyncMock",
            "NonCallableMock",
            "PropertyMock",
            "patch",
        }
    )

    PREFIXOS_CLASSE_PROIBIDOS = ("Mock", "Fake", "Dummy", "Stub")

    def test_zero_imports_de_bibliotecas_mock_em_todo_o_repositorio(self) -> None:
        """Verifica que nenhum arquivo .py importa unittest.mock, MagicMock, @patch ou equivalentes."""
        arquivos = _coletar_arquivos_python(RAIZ_PROJETO)
        self.assertGreater(len(arquivos), 0)

        violacoes: List[str] = []
        for caminho in arquivos:
            rel = os.path.relpath(caminho, RAIZ_PROJETO)
            with open(caminho, "r", encoding="utf-8") as f:
                arvore = ast.parse(f.read(), filename=rel)

            for node in ast.walk(arvore):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        nome_mod = alias.name.strip()
                        if (
                            nome_mod in self.MODULOS_MOCK_PROIBIDOS
                            or nome_mod.startswith("unittest.mock")
                        ):
                            violacoes.append(f"{rel}:{node.lineno} -> import {nome_mod}")
                elif isinstance(node, ast.ImportFrom):
                    modulo = (node.module or "").strip()
                    if (
                        modulo in self.MODULOS_MOCK_PROIBIDOS
                        or modulo.startswith("unittest.mock")
                    ):
                        violacoes.append(f"{rel}:{node.lineno} -> from {modulo} import ...")
                    for alias in node.names:
                        if alias.name in self.SIMBOLOS_MOCK_PROIBIDOS:
                            violacoes.append(
                                f"{rel}:{node.lineno} -> import símbolo proibido '{alias.name}' de '{modulo}'"
                            )

        self.assertEqual(
            violacoes,
            [],
            f"Violações da Regra 1 (imports de mock detectados): {violacoes}",
        )

    def test_zero_classes_mock_fake_ou_stub_em_todo_o_repositorio(self) -> None:
        """Verifica que nenhuma classe declarada no repositório inicia com Mock, Fake, Dummy ou Stub."""
        arquivos = _coletar_arquivos_python(RAIZ_PROJETO)
        violacoes: List[str] = []

        for caminho in arquivos:
            rel = os.path.relpath(caminho, RAIZ_PROJETO)
            with open(caminho, "r", encoding="utf-8") as f:
                arvore = ast.parse(f.read(), filename=rel)

            for node in ast.walk(arvore):
                if isinstance(node, ast.ClassDef):
                    if node.name.startswith(self.PREFIXOS_CLASSE_PROIBIDOS):
                        violacoes.append(f"{rel}:{node.lineno} -> class {node.name}")

        self.assertEqual(
            violacoes,
            [],
            f"Violações da Regra 1 (classes Mock/Fake/Dummy/Stub detectadas): {violacoes}",
        )

    def test_zero_monkeypatching_de_importlib_find_spec_em_todo_o_repositorio(self) -> None:
        """Verifica que nenhum arquivo .py sobrescreve importlib.util.find_spec via atribuição."""
        arquivos = _coletar_arquivos_python(RAIZ_PROJETO)
        violacoes: List[str] = []

        for caminho in arquivos:
            rel = os.path.relpath(caminho, RAIZ_PROJETO)
            with open(caminho, "r", encoding="utf-8") as f:
                arvore = ast.parse(f.read(), filename=rel)

            for node in ast.walk(arvore):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Attribute) and target.attr == "find_spec":
                            violacoes.append(
                                f"{rel}:{node.lineno} -> monkeypatching de atributo '.find_spec'"
                            )

        self.assertEqual(
            violacoes,
            [],
            f"Violações da Regra 1 (monkeypatching de find_spec detectado): {violacoes}",
        )

    def test_todos_os_testes_possuem_assercoes_reais_e_nao_teatrais(self) -> None:
        """Verifica que todo método test_* em tests/test_*.py possui asserções reais e corpo concreto."""
        pasta_tests = os.path.join(RAIZ_PROJETO, "tests")
        arquivos_teste = [
            os.path.join(pasta_tests, f)
            for f in sorted(os.listdir(pasta_tests))
            if f.startswith("test_") and f.endswith(".py")
        ]
        self.assertGreater(len(arquivos_teste), 0)

        violacoes: List[str] = []
        total_metodos_teste = 0

        for caminho in arquivos_teste:
            rel = os.path.relpath(caminho, RAIZ_PROJETO)
            with open(caminho, "r", encoding="utf-8") as f:
                arvore = ast.parse(f.read(), filename=rel)

            for node in ast.walk(arvore):
                if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                    total_metodos_teste += 1
                    stmts_efetivos = [
                        stmt
                        for stmt in node.body
                        if not isinstance(stmt, ast.Pass)
                        and not (
                            isinstance(stmt, ast.Expr)
                            and isinstance(stmt.value, ast.Constant)
                            and isinstance(stmt.value.value, str)
                        )
                    ]
                    if not stmts_efetivos:
                        violacoes.append(f"{rel}:{node.lineno} -> {node.name} possui corpo vazio/pass")
                        continue

                    possui_assert = False
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Assert):
                            possui_assert = True
                            break
                        if isinstance(sub, ast.Call):
                            func = sub.func
                            if isinstance(func, ast.Attribute) and (
                                func.attr.startswith("assert") or func.attr == "fail"
                            ):
                                possui_assert = True
                                break

                    if not possui_assert:
                        violacoes.append(
                            f"{rel}:{node.lineno} -> {node.name} não possui nenhuma asserção real"
                        )

        self.assertGreaterEqual(total_metodos_teste, 110)
        self.assertEqual(
            violacoes,
            [],
            f"Violações da Regra 9 (testes sem asserções ou vazios): {violacoes}",
        )

    def test_zero_motores_simbolicos_ou_tabelas_verbos_fingindo_ia(self) -> None:
        """Verifica que nenhum módulo de produção contém CORTEX_SIMBOLICO_CAUSAL_NATIVO ou _VERBOS_ACAO_ATIVA."""
        arquivos = [
            p
            for p in _coletar_arquivos_python(RAIZ_PROJETO)
            if not os.path.relpath(p, RAIZ_PROJETO).startswith("tests")
        ]
        self.assertGreater(len(arquivos), 0)

        termos_proibidos = (
            "CORTEX_SIMBOLICO_" + "CAUSAL_NATIVO",
            "_VERBOS_" + "ACAO_ATIVA",
        )
        violacoes: List[str] = []
        for caminho in arquivos:
            rel = os.path.relpath(caminho, RAIZ_PROJETO)
            with open(caminho, "r", encoding="utf-8") as f:
                conteudo = f.read()
            for termo in termos_proibidos:
                if termo in conteudo:
                    violacoes.append(f"{rel} -> contém símbolo proibido '{termo}'")

        self.assertEqual(
            violacoes,
            [],
            f"Violações da Regra 9 (IA simbólica / if-else de verbos detectado): {violacoes}",
        )

    def test_zero_supressao_silenciosa_except_pass_nos_modulos_centrais(self) -> None:
        """Verifica que todos os módulos de produção possuem zero blocos 'except ...: pass'."""
        arquivos = [
            p
            for p in _coletar_arquivos_python(RAIZ_PROJETO)
            if not os.path.relpath(p, RAIZ_PROJETO).startswith("tests")
        ]
        self.assertGreater(len(arquivos), 0)

        violacoes: List[str] = []
        for caminho in arquivos:
            rel = os.path.relpath(caminho, RAIZ_PROJETO)
            with open(caminho, "r", encoding="utf-8") as f:
                arvore = ast.parse(f.read(), filename=rel)
            for node in ast.walk(arvore):
                if (
                    isinstance(node, ast.ExceptHandler)
                    and len(node.body) == 1
                    and isinstance(node.body[0], ast.Pass)
                ):
                    violacoes.append(f"{rel}:{node.lineno} -> except ...: pass proibido")

        self.assertEqual(
            violacoes,
            [],
            f"Violações da Regra 7/9 (supressão silenciosa except: pass): {violacoes}",
        )

    def test_artefatos_pipeline_possuem_frontmatter_yaml_obrigatorio(self) -> None:
        """Verifica que todo artefato de estágio (00_..05_*.md) em docs/pipeline/ciclos/* inicia com frontmatter YAML válido."""
        pasta_ciclos = os.path.join(RAIZ_PROJETO, "docs", "pipeline", "ciclos")
        if not os.path.isdir(pasta_ciclos):
            return
        prefixos_estagio = ("00_", "01_", "02_", "03_", "04_", "05_")
        chaves_obrigatorias = ("cycle_id:", "stage:", "author_role:", "status:", "based_on:", "updated_at:")
        violacoes: List[str] = []
        total_artefatos = 0
        for root, _, files in os.walk(pasta_ciclos):
            if os.path.abspath(root) == os.path.abspath(pasta_ciclos):
                continue
            for nome in sorted(files):
                if not (nome.endswith(".md") and nome.startswith(prefixos_estagio)):
                    continue
                total_artefatos += 1
                caminho = os.path.join(root, nome)
                rel = os.path.relpath(caminho, RAIZ_PROJETO)
                with open(caminho, "r", encoding="utf-8") as f:
                    conteudo = f.read(4096)
                if not conteudo.startswith("---\n"):
                    violacoes.append(f"{rel} -> não inicia com frontmatter YAML '---'")
                    continue
                fim_yaml = conteudo.find("\n---", 4)
                cabecalho = conteudo[: fim_yaml + 4] if fim_yaml != -1 else conteudo
                for chave in chaves_obrigatorias:
                    if chave not in cabecalho:
                        violacoes.append(f"{rel} -> chave YAML obrigatória ausente: {chave}")

        self.assertGreater(total_artefatos, 0)
        self.assertEqual(
            violacoes,
            [],
            f"Violações do PROTOCOLO.md (artefatos de ciclo fora do contrato YAML): {violacoes}",
        )

    def test_zero_caminhos_fixos_tmp_nos_modulos_centrais(self) -> None:
        """Verifica mecanicamente AGENTS.md: zero `dir='/tmp'` ou literais `'/tmp/...'` em produção."""
        arquivos = [
            p
            for p in _coletar_arquivos_python(RAIZ_PROJETO)
            if not os.path.relpath(p, RAIZ_PROJETO).startswith("tests")
        ]
        self.assertGreater(len(arquivos), 0)

        violacoes: List[str] = []
        for caminho in arquivos:
            rel = os.path.relpath(caminho, RAIZ_PROJETO)
            with open(caminho, "r", encoding="utf-8") as f:
                arvore = ast.parse(f.read(), filename=rel)
            for node in ast.walk(arvore):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if node.value == "/tmp" or node.value.startswith("/tmp/"):
                        violacoes.append(f"{rel}:{node.lineno} -> literal '/tmp' fixo proibido ({node.value!r})")

        self.assertEqual(
            violacoes,
            [],
            f"Violações de AGENTS.md (caminho fixo em /tmp em produção): {violacoes}",
        )

    def test_zero_comentarios_todo_ou_fixme_em_producao(self) -> None:
        """Verifica mecanicamente via tokenize que código de produção não contém comentários # TODO ou # FIXME."""
        arquivos = [
            p
            for p in _coletar_arquivos_python(RAIZ_PROJETO)
            if not os.path.relpath(p, RAIZ_PROJETO).startswith("tests")
        ]
        self.assertGreater(len(arquivos), 0)

        padrao_pendente = re.compile(r"\b(?:TODO|FIXME)\b", re.IGNORECASE)
        violacoes: List[str] = []
        for caminho in arquivos:
            rel = os.path.relpath(caminho, RAIZ_PROJETO)
            with open(caminho, "r", encoding="utf-8") as f:
                conteudo = f.read()
            try:
                for tok in tokenize.generate_tokens(io.StringIO(conteudo).readline):
                    if tok.type == tokenize.COMMENT and padrao_pendente.search(tok.string):
                        violacoes.append(f"{rel}:{tok.start[0]} -> {tok.string.strip()}")
            except tokenize.TokenError as exc:
                violacoes.append(f"{rel}: erro de tokenização Python ({exc})")

        self.assertEqual(
            violacoes,
            [],
            f"Violações da Regra 9/11 (comentários TODO/FIXME em produção): {violacoes}",
        )

    def test_zero_not_implemented_error_em_producao(self) -> None:
        """Verifica mecanicamente via AST que nenhum módulo de produção levanta `NotImplementedError` (Regra 9)."""
        arquivos = [
            p
            for p in _coletar_arquivos_python(RAIZ_PROJETO)
            if not os.path.relpath(p, RAIZ_PROJETO).startswith("tests")
        ]
        self.assertGreater(len(arquivos), 0)

        violacoes: List[str] = []
        for caminho in arquivos:
            rel = os.path.relpath(caminho, RAIZ_PROJETO)
            with open(caminho, "r", encoding="utf-8") as f:
                arvore = ast.parse(f.read(), filename=rel)
            for node in ast.walk(arvore):
                if isinstance(node, ast.Raise) and node.exc is not None:
                    alvo_exc = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
                    if isinstance(alvo_exc, ast.Name) and alvo_exc.id == "NotImplementedError":
                        violacoes.append(f"{rel}:{node.lineno} -> raise NotImplementedError proibido (Regra 9)")

        self.assertEqual(
            violacoes,
            [],
            f"Violações da Regra 9 (NotImplementedError em produção): {violacoes}",
        )


if __name__ == "__main__":
    unittest.main()
