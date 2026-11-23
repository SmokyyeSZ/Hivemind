"""
========================================================================================
HIVEMIND — SUBSISTEMA DE JANELA OVERLAY TRANSPARENTE DO PET
Arquivo: Pet/pet_overlay.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. Janela Overlay Transparente: FramelessWindowHint | WindowStaysOnTopHint | Tool.
2. Dimensões Fixas: 128x128 pixels com WA_TranslucentBackground ativado.
3. Timers Desacoplados:
   - Animação (120ms ≈ 8 FPS pixel art).
   - Movimento e Física (16ms ≈ 60 FPS translacional).
4. Interatividade:
   - Clique esquerdo: Dispara reação de clique e foca a janela de chat.
   - Clique direito: Menu de contexto seguro (Abrir Chat, Pausar/Retomar, Encerrar).
========================================================================================
"""

from __future__ import annotations

import logging
from typing import Optional

from PyQt6.QtCore import QPoint, Qt, QTimer
from PyQt6.QtGui import QAction, QCloseEvent, QContextMenuEvent, QMouseEvent, QPainter
from PyQt6.QtWidgets import QApplication, QMenu, QWidget

from Pet.chat_window import ChatWindow
from Pet.movement_engine import MovementEngine
from Pet.sprite_engine import SpriteEngine

logger = logging.getLogger("Hivemind.PetOverlay")


class PetOverlay(QWidget):
    """
    Janela overlay transparente flutuante (Always-on-Top) que renderiza os sprites do Pet
    e orquestra as interações por clique do usuário com a área de trabalho.
    """

    def __init__(
        self,
        sprite_engine: SpriteEngine,
        movement_engine: MovementEngine,
        chat_window: ChatWindow,
    ) -> None:
        super().__init__()
        self.sprite_engine = sprite_engine
        self.movement_engine = movement_engine
        self.chat_window = chat_window

        self._configurar_janela()
        self._inicializar_timers()

        # Protege as janelas de serem minimizadas pelo próprio Pet
        try:
            self.movement_engine.registrar_hwnd_protegido(int(self.winId()))
            self.movement_engine.registrar_hwnd_protegido(int(self.chat_window.winId()))
        except Exception as exc_hwnd:
            logger.debug("Falha ao registrar HWNDs protegidos no MovementEngine: %s", exc_hwnd)

    def _configurar_janela(self) -> None:
        # Configura flags de transparência e sobreposição no desktop
        self.setWindowFlags(
            Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.Tool
            | Qt.WindowType.NoDropShadowWindowHint
        )
        # HIVEMIND-PET-FIX-BUG2: Opacidade total da janela e transparência de fundo sem stylesheets
        self.setWindowOpacity(1.0)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)
        self.setFixedSize(self.movement_engine.largura_pet, self.movement_engine.altura_pet)

        # Posicionamento inicial
        self.move(int(self.movement_engine.state.x), int(self.movement_engine.state.y))

    def _inicializar_timers(self) -> None:
        # 1. Loop de Animação de Sprites (120ms ≈ 8 FPS)
        self.timer_animacao = QTimer(self)
        self.timer_animacao.setInterval(120)
        self.timer_animacao.timeout.connect(self._on_tick_animacao)
        self.timer_animacao.start()

        # 2. Loop de Movimento Físico Suave (16ms ≈ 60 FPS)
        self.timer_movimento = QTimer(self)
        self.timer_movimento.setInterval(16)
        self.timer_movimento.timeout.connect(self._on_tick_movimento)
        self.timer_movimento.start()

    def _on_tick_animacao(self) -> None:
        estado = self.movement_engine.state.estado_atual
        frames = self.sprite_engine.obter_frames(estado)
        total_frames = len(frames)

        if total_frames == 0:
            return

        self.movement_engine.state.frame_idx = (self.movement_engine.state.frame_idx + 1) % total_frames

        # Transições automáticas de fim de ciclo de reação
        if estado == "CLICK_REACTION" and self.movement_engine.state.frame_idx == 0:
            self.movement_engine.state.estado_atual = "IDLE"
        elif estado == "INTERACT" and self.movement_engine.state.frame_idx == 0:
            self.movement_engine.state.estado_atual = "IDLE"

        self.update()

    def _on_tick_movimento(self) -> None:
        nx, ny = self.movement_engine.atualizar_posicao(16)
        self.move(nx, ny)
        self.movement_engine.tick_temporizadores(0.016)

    # HIVEMIND-PET-FIX-BUG2: Composição SourceOver e limpeza explícita de fundo transparente
    def paintEvent(self, event) -> None:
        """Renderiza o frame ativo pré-computado com transparência alpha nativa."""
        painter = QPainter(self)
        painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_SourceOver)
        painter.fillRect(self.rect(), Qt.GlobalColor.transparent)

        estado = self.movement_engine.state.estado_atual
        frames = self.sprite_engine.obter_frames(estado)

        if frames:
            idx = self.movement_engine.state.frame_idx % len(frames)
            painter.drawPixmap(0, 0, frames[idx])

        painter.end()

    # HIVEMIND-PET-FIX-BUG1: Hit-test manual por pixel com leitura de alpha (corpo inteiro)
    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Trata cliques diretos no corpo do Pet com filtragem por pixel alpha."""
        pos = event.position().toPoint()
        x, y = pos.x(), pos.y()

        estado = self.movement_engine.state.estado_atual
        frames = self.sprite_engine.obter_frames(estado)

        clique_valido = False
        if frames:
            idx = self.movement_engine.state.frame_idx % len(frames)
            qimg = frames[idx].toImage()
            if 0 <= x < qimg.width() and 0 <= y < qimg.height():
                alpha = qimg.pixelColor(x, y).alpha()
                if alpha > 10:
                    clique_valido = True

        if not clique_valido:
            # Pass-through: permite que cliques na área transparente alcancem a janela abaixo
            event.ignore()
            return

        if event.button() == Qt.MouseButton.LeftButton:
            self.movement_engine.state.estado_atual = "CLICK_REACTION"
            self.movement_engine.state.frame_idx = 0
            self.update()

            self.chat_window.show()
            self.chat_window.raise_()
            self.chat_window.activateWindow()
            event.accept()

        elif event.button() == Qt.MouseButton.RightButton:
            self._exibir_menu_contexto(event.globalPosition().toPoint())
            event.accept()

    def _exibir_menu_contexto(self, pos_global: QPoint) -> None:
        menu = QMenu(self)
        menu.setStyleSheet("""
            QMenu {
                background-color: #1a1a24;
                color: #ffffff;
                border: 1px solid #3d3d5c;
                padding: 4px;
            }
            QMenu::item:selected {
                background-color: #5c2387;
            }
        """)

        acao_chat = QAction("💬 Abrir Terminal de Chat", self)
        acao_chat.triggered.connect(lambda: (self.chat_window.show(), self.chat_window.activateWindow()))

        texto_pausa = "▶ Retomar Passeio" if self.movement_engine.state.pausado else "⏸ Pausar Movimento"
        acao_pausa = QAction(texto_pausa, self)
        acao_pausa.triggered.connect(self._alternar_pausa)

        acao_sair = QAction("❌ Encerrar Pet", self)
        acao_sair.triggered.connect(self._encerrar_pet)

        menu.addAction(acao_chat)
        menu.addAction(acao_pausa)
        menu.addSeparator()
        menu.addAction(acao_sair)

        menu.exec(pos_global)

    def _encerrar_pet(self) -> None:
        self.close()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def closeEvent(self, event: QCloseEvent) -> None:
        if hasattr(self, "timer_animacao") and self.timer_animacao is not None:
            self.timer_animacao.stop()
        if hasattr(self, "timer_movimento") and self.timer_movimento is not None:
            self.timer_movimento.stop()
        if hasattr(self, "chat_window") and self.chat_window is not None:
            self.chat_window.encerrar()
            self.chat_window.close()
        super().closeEvent(event)

    def _alternar_pausa(self) -> None:
        self.movement_engine.state.pausado = not self.movement_engine.state.pausado
        if self.movement_engine.state.pausado:
            self.movement_engine.state.estado_atual = "IDLE"
            self.movement_engine.state.vx = 0.0
            self.movement_engine.state.vy = 0.0
        else:
            self.movement_engine._sortear_nova_direcao()
