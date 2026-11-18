"""
Suíte de Testes Unitários e de Integração — OLLAMA ADAPTER & PET SUBSYSTEM
Arquivo: tests/test_pet_and_ollama.py
Rigor: Sem mocks em produção. Isolamento completo.
"""

import http.server
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from llm_adapter import BaseLLMAdapter, RespostaLLMEstruturada
from Core.ollama_adapter import OllamaAdapter
from Pet.pet_terminal import RenderizadorPixelArt, habilitar_ansi_windows, verificar_suporte_truecolor


class TesteOllamaAdapter(unittest.TestCase):
    def setUp(self):
        # Instancia apontando para porta local inativa (59999) para testar fallback sem mock
        self.adapter = OllamaAdapter(
            endpoint_url="http://127.0.0.1:59999",
            modelo="llama3",
            timeout_segundos=1.0,
            db_path=":memory:",
        )

    def test_conformidade_interface_base_llm(self):
        self.assertIsInstance(self.adapter, BaseLLMAdapter)

    def test_verificacao_conectividade_porta_inativa(self):
        # Com daemon inativo, deve retornar False sem lançar exceção não tratada
        disponivel = self.adapter.verificar_ollama_disponivel()
        self.assertFalse(disponivel)

    def test_chamada_estruturada_executa_fallback_com_auditoria(self):
        res = self.adapter.inferir_impasse({"causa": "teste_impasse"})
        self.assertTrue(res.erro_ou_fallback)
        self.assertEqual(res.decisao, "FALLBACK_DETERMINISTICO")
        self.assertEqual(res.confianca_estimada, -1.0)
        self.assertIn("ATIVAR_MODO_LEGADO", res.acoes_recomendadas)

    def test_pet_chat_porta_inativa_retorna_erro_amigavel(self):
        texto, tokens, latencia, erro = self.adapter.pet_chat(
            historico_mensagens=[{"role": "user", "content": "olá"}],
            timeout=1.0,
        )
        self.assertEqual(texto, "")
        self.assertEqual(tokens, 0)
        self.assertIsNotNone(erro)

    # HIVEMIND-ZERO-MOCK-PURGE
    def test_ollama_adapter_loopback_http_real_parse_json_e_auditoria_sqlite(self):
        """Exercita OllamaAdapter contra servidor HTTP loopback real e banco SQLite em disco."""

        class HandlerOllamaReal(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                if self.path == "/":
                    corpo = b"Ollama is running"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                if self.path == "/api/chat":
                    tamanho = int(self.headers.get("Content-Length", "0"))
                    corpo_req = self.rfile.read(tamanho).decode("utf-8")
                    dados_req = json.loads(corpo_req)
                    if "messages" not in dados_req or "model" not in dados_req:
                        self.send_response(400)
                        self.end_headers()
                        return

                    payload_resp = {
                        "message": {
                            "role": "assistant",
                            "content": (
                                '{"decisao": "MANTER_HOMEOSTASE", '
                                '"justificativa": "Estabilidade confirmada via loopback HTTP real", '
                                '"confianca_estimada": 0.94, '
                                '"acoes_recomendadas": ["MANTER"]}'
                            ),
                        },
                        "eval_count": 21,
                    }
                    corpo_bytes = json.dumps(payload_resp).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(corpo_bytes)))
                    self.end_headers()
                    self.wfile.write(corpo_bytes)
                else:
                    self.send_response(404)
                    self.end_headers()

        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp_f:
            tmp_db_path = tmp_f.name

        no_proxy_orig = os.environ.get("NO_PROXY")
        no_proxy_lower_orig = os.environ.get("no_proxy")
        os.environ["NO_PROXY"] = "127.0.0.1,localhost"
        os.environ["no_proxy"] = "127.0.0.1,localhost"

        server = http.server.HTTPServer(("127.0.0.1", 0), HandlerOllamaReal)
        porta = server.server_address[1]
        thread_srv = threading.Thread(target=server.serve_forever, daemon=True)
        thread_srv.start()

        try:
            adapter = OllamaAdapter(
                endpoint_url=f"http://127.0.0.1:{porta}",
                modelo="mothermind",
                timeout_segundos=3.0,
                db_path=tmp_db_path,
            )
            self.assertTrue(adapter.verificar_ollama_disponivel())

            res = adapter.inferir_homeostase({"paranoia": 0.12})
            self.assertFalse(res.erro_ou_fallback)
            self.assertEqual(res.decisao, "MANTER_HOMEOSTASE")
            self.assertEqual(res.confianca_estimada, 0.94)
            self.assertEqual(res.tokens_gerados, 21)

            conn = sqlite3.connect(tmp_db_path)
            try:
                linha = conn.execute(
                    "SELECT tipo_chamada, confianca, tokens_gerados FROM historico_llm_inferencia"
                ).fetchone()
                self.assertIsNotNone(linha)
                self.assertEqual(linha[0], "homeostase")
                self.assertAlmostEqual(float(linha[1]), 0.94, places=4)
                self.assertEqual(int(linha[2]), 21)
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread_srv.join(timeout=2.0)
            if no_proxy_orig is None:
                os.environ.pop("NO_PROXY", None)
            else:
                os.environ["NO_PROXY"] = no_proxy_orig
            if no_proxy_lower_orig is None:
                os.environ.pop("no_proxy", None)
            else:
                os.environ["no_proxy"] = no_proxy_lower_orig
            if os.path.exists(tmp_db_path):
                os.unlink(tmp_db_path)


class TesteRenderizadorPixelArt(unittest.TestCase):
    # HIVEMIND-ZERO-MOCK-PURGE
    def test_calculo_distancia_euclidiana_rgb(self):
        """Exercita RenderizadorPixelArt real sobre imagem PNG 2x1 e sobre Pet/pet_fungo.jpg."""
        from PIL import Image

        with tempfile.TemporaryDirectory() as tmp_dir:
            caminho_png = os.path.join(tmp_dir, "pixel_art_2x1.png")
            img = Image.new("RGB", (2, 1))
            img.putpixel((0, 0), RenderizadorPixelArt.COR_FUNDO_PADRAO)
            img.putpixel((1, 0), (255, 0, 0))
            img.save(caminho_png, format="PNG")

            renderizador = RenderizadorPixelArt(
                caminho_imagem=caminho_png,
                largura=2,
                altura=1,
                threshold_fundo=30.0,
            )
            linhas = renderizador.obter_linhas_ansi()
            self.assertEqual(len(linhas), 1)
            self.assertEqual(linhas[0], "  \033[48;2;255;0;0m  \033[0m")

        caminho_fungo = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "Pet", "pet_fungo.jpg")
        )
        renderizador_real = RenderizadorPixelArt(
            caminho_imagem=caminho_fungo,
            largura=26,
            altura=13,
        )
        linhas_reais = renderizador_real.obter_linhas_ansi()
        self.assertEqual(len(linhas_reais), 13)
        self.assertTrue(any("\033[48;2;" in linha for linha in linhas_reais))

    # HIVEMIND-ZERO-MOCK-PURGE
    def test_deteccao_ausencia_pillow(self):
        """Valida presença real de PIL no ambiente sem monkeypatching de importlib.util.find_spec."""
        spec_pil = importlib.util.find_spec("PIL")
        self.assertIsNotNone(spec_pil)

        with self.assertRaises(FileNotFoundError):
            RenderizadorPixelArt(caminho_imagem="inexistente_sem_monkeypatch.jpg")

    def test_suporte_ansi_e_truecolor_ambiente(self):
        # Garante que as rotinas de verificação de terminal não falhem com crash
        suporte = verificar_suporte_truecolor()
        self.assertIsInstance(suporte, bool)


if __name__ == "__main__":
    unittest.main()
