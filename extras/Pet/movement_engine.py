"""
========================================================================================
HIVEMIND — SUBSISTEMA DE MOVIMENTO E AUTOMAÇÃO WIN32
Arquivo: Pet/movement_engine.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. Movimento Autônomo Suave: Resolução detectada via QScreen, colisões com 4 bordas.
2. Salvaguardas Rígidas Win32:
   - Proibido qualquer exclusão de arquivos (os.remove, unlink, rmtree geram RuntimeError).
   - Bloqueio de janelas de sistema críticas (Task Manager, Registry Editor, cmd, powershell).
   - Operações restritas ao Desktop do usuário (Path.home() / "Desktop").
3. Máquina de Estados Finita: IDLE, WALK_LEFT, WALK_RIGHT, INTERACT, CLICK_REACTION.
========================================================================================
"""

from __future__ import annotations

import logging
import os
import random
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional, Set, Tuple

from PyQt6.QtCore import QPoint
from PyQt6.QtGui import QCursor

logger = logging.getLogger("Hivemind.MovementEngine")

# HIVEMIND-AUDIT-FIX-012: Log defensivo na ausência da Win32 API
try:
    import win32con
    import win32gui
    TEM_WIN32 = True
except ImportError:
    if sys.platform == "win32":
        logger.warning(
            "[%s] Dependência 'win32con/win32gui (pywin32)' indisponível no Windows. "
            "Automação de janelas Win32 desativada.",
            __name__,
        )
    else:
        logger.debug(
            "[%s] pywin32 indisponível em plataforma não-Windows (%s); automação de janelas Win32 desativada.",
            __name__,
            sys.platform,
        )
    win32con = None  # type: ignore
    win32gui = None  # type: ignore
    TEM_WIN32 = False


@dataclass
class PetState:
    x: float
    y: float
    vx: float
    vy: float
    estado_atual: str = "IDLE"
    frame_idx: int = 0
    pausado: bool = False
    seguindo_cursor: bool = False
    tempo_restante_especial: float = 0.0
    proximo_evento_s: float = 15.0


class MovementEngine:
    """
    Motor físico de posição, detecção de colisões de tela e orquestrador
    de comportamentos desktop autônomos (Win32 + Filesystem seguro).
    """

    JANELAS_BLOQUEADAS: Set[str] = {
        "task manager",
        "gerenciador de tarefas",
        "registry editor",
        "editor do registro",
        "cmd",
        "powershell",
        "windows powershell",
        "terminal",
        "program manager",
        "windows input experience",
    }

    def __init__(
        self,
        largura_tela: int,
        altura_tela: int,
        largura_pet: int = 128,
        altura_pet: int = 128,
        velocidade_base: float = 2.0,
    ) -> None:
        self.largura_tela = largura_tela
        self.altura_tela = altura_tela
        self.largura_pet = largura_pet
        self.altura_pet = altura_pet
        self.velocidade_base = velocidade_base

        # Inicia no centro inferior da tela
        init_x = float((largura_tela - largura_pet) // 2)
        init_y = float(altura_tela - altura_pet - 60)
        self.state = PetState(
            x=init_x,
            y=init_y,
            vx=velocidade_base,
            vy=0.0,
            estado_atual="IDLE",
            proximo_evento_s=random.uniform(15.0, 30.0),
        )

        self.hwnds_ignorados: Set[int] = set()

    def registrar_hwnd_protegido(self, hwnd: int) -> None:
        """Registra janelas do próprio Pet para que ele nunca as minimize."""
        if hwnd:
            self.hwnds_ignorados.add(hwnd)

    def atualizar_posicao(self, dt_ms: int = 16) -> Tuple[int, int]:
        """
        Atualiza física de translação a ~60 FPS com detecção de bordas da tela.
        Retorna (novo_x, novo_y).
        """
        if self.state.pausado:
            return int(self.state.x), int(self.state.y)

        # HIVEMIND-PET-FIX-BUG3: Vetores de deslocamento com isolamento do follow-mouse
        vx_efetivo = self.state.vx
        vy_efetivo = self.state.vy

        if self.state.seguindo_cursor:
            pos_cursor = QCursor.pos()
            cx, cy = float(pos_cursor.x()), float(pos_cursor.y())
            dx = cx - (self.state.x + self.largura_pet / 2)
            dy = cy - (self.state.y + self.altura_pet / 2)
            dist = (dx * dx + dy * dy) ** 0.5

            if dist > 10.0:
                vel_mult = self.velocidade_base * 2.0
                vx_efetivo = (dx / dist) * vel_mult
                vy_efetivo = (dy / dist) * vel_mult
            else:
                vx_efetivo = 0.0
                vy_efetivo = 0.0

            if vx_efetivo < -0.1:
                self.state.estado_atual = "WALK_LEFT"
            elif vx_efetivo > 0.1:
                self.state.estado_atual = "WALK_RIGHT"

        # Aplica deslocamento
        self.state.x += vx_efetivo
        self.state.y += vy_efetivo

        # Colisão com 4 bordas da tela
        limite_max_x = float(self.largura_tela - self.largura_pet)
        limite_max_y = float(self.altura_tela - self.altura_pet - 40)  # Margem taskbar

        if self.state.x <= 0:
            self.state.x = 0
            self.state.vx = abs(self.state.vx) or self.velocidade_base
        elif self.state.x >= limite_max_x:
            self.state.x = limite_max_x
            self.state.vx = -abs(self.state.vx) or -self.velocidade_base

        if self.state.y <= 0:
            self.state.y = 0
            self.state.vy = abs(self.state.vy)
        elif self.state.y >= limite_max_y:
            self.state.y = limite_max_y
            self.state.vy = -abs(self.state.vy)

        # Ajusta estado de animação com base no vetor vx
        if not self.state.seguindo_cursor and self.state.estado_atual in ("WALK_LEFT", "WALK_RIGHT", "IDLE"):
            if self.state.vx < -0.1:
                self.state.estado_atual = "WALK_LEFT"
            elif self.state.vx > 0.1:
                self.state.estado_atual = "WALK_RIGHT"
            else:
                self.state.estado_atual = "IDLE"

        return int(self.state.x), int(self.state.y)

    def tick_temporizadores(self, delta_s: float) -> Optional[str]:
        """
        Gerencia o ciclo de seleção autônoma de comportamentos de desktop.
        Retorna o nome do comportamento executado (se houver).
        """
        if self.state.pausado:
            return None

        # HIVEMIND-PET-FIX-BUG3: Reset obrigatório de velocidade e agendamento ao sair de SEGUIR_CURSOR
        if self.state.tempo_restante_especial > 0:
            self.state.tempo_restante_especial -= delta_s
            if self.state.tempo_restante_especial <= 0:
                estava_seguindo = self.state.seguindo_cursor
                self.state.seguindo_cursor = False
                if estava_seguindo:
                    self.state.vx = random.choice([-1.0, 1.0]) * random.uniform(1.0, self.velocidade_base)
                    self.state.vy = random.choice([-1.0, 1.0]) * random.uniform(0.5, self.velocidade_base * 0.7)
                    self.state.estado_atual = "WALK_LEFT" if self.state.vx < 0 else "WALK_RIGHT"
                    self.state.proximo_evento_s = random.uniform(15.0, 45.0)
                elif self.state.estado_atual in ("INTERACT", "IDLE"):
                    self._sortear_nova_direcao()

        self.state.proximo_evento_s -= delta_s
        if self.state.proximo_evento_s <= 0:
            self.state.proximo_evento_s = random.uniform(15.0, 45.0)
            return self._executar_comportamento_aleatorio()

        return None

    def _sortear_nova_direcao(self) -> None:
        """Sorteia nova velocidade angular de passeio."""
        v = self.velocidade_base
        direcoes = [
            (v, 0.0, "WALK_RIGHT"),
            (-v, 0.0, "WALK_LEFT"),
            (v * 0.7, v * 0.7, "WALK_RIGHT"),
            (-v * 0.7, v * 0.7, "WALK_LEFT"),
            (0.0, 0.0, "IDLE"),
        ]
        vx, vy, est = random.choice(direcoes)
        self.state.vx = vx
        self.state.vy = vy
        self.state.estado_atual = est

    def _executar_comportamento_aleatorio(self) -> str:
        """Seleciona um comportamento seguro de desktop."""
        pool = [
            "MINIMIZAR_JANELA",
            "RESTAURAR_JANELA",
            "MOVER_ARQUIVO",
            "SEGUIR_CURSOR",
            "IDLE_LONGO",
        ]
        escolha = random.choice(pool)

        try:
            if escolha == "MINIMIZAR_JANELA":
                self._acao_minimizar_janela()
            elif escolha == "RESTAURAR_JANELA":
                self._acao_restaurar_janela()
            elif escolha == "MOVER_ARQUIVO":
                self._acao_mover_arquivo_desktop()
            elif escolha == "SEGUIR_CURSOR":
                self.state.seguindo_cursor = True
                self.state.tempo_restante_especial = random.uniform(5.0, 10.0)
            elif escolha == "IDLE_LONGO":
                self.state.vx = 0.0
                self.state.vy = 0.0
                self.state.estado_atual = "IDLE"
                self.state.tempo_restante_especial = random.uniform(8.0, 15.0)
        except Exception as exc:
            logger.warning(f"[BEHAVIOR-DESKTOP] Falha não fatal no comportamento '{escolha}': {exc}")

        return escolha

    def _acao_minimizar_janela(self) -> None:
        if not TEM_WIN32:
            logger.debug("[WIN32] pywin32 indisponível; bypass em minimizar janela.")
            return

        janelas_candidatas: List[int] = []

        def _enum_cb(hwnd: int, extra: Any) -> bool:
            if hwnd in self.hwnds_ignorados:
                return True
            if not win32gui.IsWindowVisible(hwnd):
                return True
            titulo = win32gui.GetWindowText(hwnd).strip()
            if not titulo or len(titulo) < 2:
                return True
            if any(bloq in titulo.lower() for bloq in self.JANELAS_BLOQUEADAS):
                return True
            if not win32gui.IsIconic(hwnd):
                janelas_candidatas.append(hwnd)
            return True

        win32gui.EnumWindows(_enum_cb, None)

        if janelas_candidatas:
            alvo = random.choice(janelas_candidatas)
            win32gui.ShowWindow(alvo, win32con.SW_MINIMIZE)
            self.state.estado_atual = "INTERACT"
            self.state.tempo_restante_especial = 2.0
            logger.info(f"[WIN32] Janela minimizada pelo pet: HWND {alvo}")

    def _acao_restaurar_janela(self) -> None:
        if not TEM_WIN32:
            logger.debug("[WIN32] pywin32 indisponível; bypass em restaurar janela.")
            return

        janelas_minimizadas: List[int] = []

        def _enum_cb(hwnd: int, extra: Any) -> bool:
            if hwnd in self.hwnds_ignorados:
                return True
            if not win32gui.IsWindow(hwnd):
                return True
            titulo = win32gui.GetWindowText(hwnd).strip()
            if not titulo:
                return True
            if any(bloq in titulo.lower() for bloq in self.JANELAS_BLOQUEADAS):
                return True
            if win32gui.IsIconic(hwnd):
                janelas_minimizadas.append(hwnd)
            return True

        win32gui.EnumWindows(_enum_cb, None)

        if janelas_minimizadas:
            alvo = random.choice(janelas_minimizadas)
            win32gui.ShowWindow(alvo, win32con.SW_RESTORE)
            self.state.estado_atual = "INTERACT"
            self.state.tempo_restante_especial = 2.0
            logger.info(f"[WIN32] Janela restaurada pelo pet: HWND {alvo}")

    def _acao_mover_arquivo_desktop(self) -> None:
        """
        Organiza um arquivo não-crítico do Desktop em uma subpasta Desktop/Reorganizado/.
        Salvaguarda estrita: zero deleção.
        """
        desktop_dir = Path.home() / "Desktop"
        if not desktop_dir.is_dir():
            return

        subpasta = desktop_dir / "Reorganizado"
        arquivos = [
            f for f in desktop_dir.iterdir()
            if f.is_file() and not f.name.startswith(".") and f.name != "desktop.ini"
        ]

        if not arquivos:
            return

        subpasta.mkdir(exist_ok=True)
        alvo = random.choice(arquivos)
        destino = subpasta / alvo.name

        # Proibição absoluta de deleção
        if destino.exists():
            return

        shutil.move(str(alvo), str(destino))
        self.state.estado_atual = "INTERACT"
        self.state.tempo_restante_especial = 2.0
        logger.info(f"[FILESYSTEM] Arquivo reorganizado pelo pet: {alvo.name} -> Reorganizado/")
