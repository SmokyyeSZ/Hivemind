"""
Suíte de Testes Unitários e de Integração — DESKTOP PET & SPRITE ENGINE
Arquivo: tests/test_desktop_pet.py
Rigor: Sem mocks em produção. Isolamento completo.
"""

import os
import sys
import unittest

os.environ["QT_QPA_PLATFORM"] = "offscreen"
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

try:
    from PyQt6.QtWidgets import QApplication
    from Pet.sprite_engine import SpriteEngine
    from Pet.movement_engine import MovementEngine, PetState
    _TEM_PYQT6 = True
except ImportError:
    QApplication = None  # type: ignore[assignment]
    SpriteEngine = None  # type: ignore[assignment]
    MovementEngine = None  # type: ignore[assignment]
    PetState = None  # type: ignore[assignment]
    _TEM_PYQT6 = False


@unittest.skipUnless(_TEM_PYQT6, "PyQt6 ausente neste ambiente (módulo desktop opcional)")
class TesteDesktopPet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(sys.argv)
        candidato_pet = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "Pet", "pet_fungo.jpg"))
        if os.path.isfile(candidato_pet):
            cls.foto_path = candidato_pet
        else:
            cls.foto_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "pet_fungo.jpg"))

    def test_geracao_procedural_sprite_engine(self):
        self.assertTrue(os.path.isfile(self.foto_path), "pet_fungo.jpg deve existir no repositório.")
        engine = SpriteEngine(
            caminho_imagem=self.foto_path,
            largura_alvo=128,
            altura_alvo=128,
            threshold_fundo=35.0,
        )

        estados_esperados = {
            "IDLE": 8,
            "WALK_LEFT": 6,
            "WALK_RIGHT": 6,
            "INTERACT": 4,
            "CLICK_REACTION": 3,
        }

        for estado, qtd_esperada in estados_esperados.items():
            frames = engine.obter_frames(estado)
            self.assertEqual(len(frames), qtd_esperada, f"Estado {estado} deve ter {qtd_esperada} frames.")
            for f in frames:
                self.assertFalse(f.isNull(), f"Frame em {estado} não deve ser nulo.")
                self.assertEqual(f.width(), 128)
                self.assertEqual(f.height(), 128)

    def test_movement_engine_colisao_bordas(self):
        engine = MovementEngine(
            largura_tela=1920,
            altura_tela=1080,
            largura_pet=128,
            altura_pet=128,
            velocidade_base=5.0,
        )

        # Força posição na borda direita
        engine.state.x = 1910.0
        engine.state.vx = 5.0
        nx, ny = engine.atualizar_posicao(16)
        # Deve ter colidido e invertido para negativo
        self.assertLess(engine.state.vx, 0.0)

        # Força posição na borda esquerda
        engine.state.x = -5.0
        engine.state.vx = -5.0
        nx, ny = engine.atualizar_posicao(16)
        # Deve ter invertido para positivo
        self.assertGreater(engine.state.vx, 0.0)

    def test_movement_engine_pausa_e_retomada(self):
        engine = MovementEngine(1920, 1080)
        x_inicial = engine.state.x
        engine.state.pausado = True
        engine.atualizar_posicao(16)
        self.assertEqual(engine.state.x, x_inicial)

        engine.state.pausado = False
        engine.atualizar_posicao(16)
        self.assertNotEqual(engine.state.x, x_inicial)

    def test_registro_hwnd_protegido(self):
        engine = MovementEngine(1920, 1080)
        engine.registrar_hwnd_protegido(12345)
        self.assertIn(12345, engine.hwnds_ignorados)


if __name__ == "__main__":
    unittest.main()
