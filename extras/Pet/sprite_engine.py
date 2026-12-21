"""
========================================================================================
HIVEMIND — SUBSISTEMA DE GERAÇÃO PROCEDURAL DE SPRITES
Arquivo: Pet/sprite_engine.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. Resampling NEAREST obrigatório: preserva estritamente a fidelidade pixel art.
2. Remoção Euclidiana de Fundo: Distância RGB de #1a1a2e (26, 26, 46) com threshold.
3. Pré-renderização: Todos os frames são gerados no __init__ e convertidos para QPixmap.
   Zero processamento de imagem em tempo de execução.
4. Estados suportados: IDLE (8 frames), WALK_LEFT (6), WALK_RIGHT (6),
   INTERACT (4) e CLICK_REACTION (3).
========================================================================================
"""

from __future__ import annotations

import importlib.util
import math
import os
from typing import Dict, List, Optional, Tuple

from PyQt6.QtGui import QImage, QPixmap


class SpriteEngine:
    """
    Carrega um frame base de pixel art, aplica remoção euclidiana de fundo e gera
    programaticamente todos os frames de animação convertidos em QPixmap para o PyQt6.
    """

    COR_FUNDO_PADRAO = (26, 26, 46)  # Paleta escura #1a1a2e

    def __init__(
        self,
        caminho_imagem: str,
        largura_alvo: int = 128,
        altura_alvo: int = 128,
        threshold_fundo: float = 35.0,
    ) -> None:
        self.caminho_imagem = caminho_imagem
        self.largura = largura_alvo
        self.altura = altura_alvo
        self.threshold_fundo = threshold_fundo
        self.frames_por_estado: Dict[str, List[QPixmap]] = {}

        self._validar_dependencias()
        self._gerar_todos_os_frames()

    def _validar_dependencias(self) -> None:
        if importlib.util.find_spec("PIL") is None:
            raise ImportError(
                "Pillow não está instalado no ambiente.\n"
                "Instale offline via: pip install Pillow --no-index --find-links /caminho/local"
            )
        if not os.path.isfile(self.caminho_imagem):
            raise FileNotFoundError(f"Arquivo de imagem não localizado: {self.caminho_imagem}")

    def _pil_para_qpixmap(self, pil_img) -> QPixmap:
        """Converte uma imagem PIL RGBA em QPixmap com fidelidade 32-bit."""
        from PIL import Image

        img_rgba = pil_img.convert("RGBA")
        dados = img_rgba.tobytes("raw", "RGBA")
        qimg = QImage(
            dados,
            img_rgba.width,
            img_rgba.height,
            QImage.Format.Format_RGBA8888,
        )
        return QPixmap.fromImage(qimg)

    def _gerar_todos_os_frames(self) -> None:
        from PIL import Image, ImageOps

        resample_mode = getattr(Image.Resampling, "NEAREST", Image.NEAREST)

        # 1. Carrega imagem e converte para RGBA
        with Image.open(self.caminho_imagem) as img_bruta:
            img_rgba = img_bruta.convert("RGBA")

            # 2. Remoção euclidiana de fundo
            r0, g0, b0 = self.COR_FUNDO_PADRAO
            pixels = img_rgba.load()
            w, h = img_rgba.size

            for y in range(h):
                for x in range(w):
                    r, g, b, a = pixels[x, y]
                    dist = math.sqrt((r - r0) ** 2 + (g - g0) ** 2 + (b - b0) ** 2)
                    if dist < self.threshold_fundo:
                        pixels[x, y] = (0, 0, 0, 0)

            # 3. Recorte pelo bounding box do personagem
            bbox = img_rgba.getbbox()
            if bbox:
                img_recortada = img_rgba.crop(bbox)
            else:
                img_recortada = img_rgba

            # 4. Redimensionamento mantendo aspect ratio dentro de 116x116 (margem para oscilações)
            rw, rh = img_recortada.size
            fator_escala = min(116.0 / rw, 116.0 / rh)
            nw = max(1, int(rw * fator_escala))
            nh = max(1, int(rh * fator_escala))

            img_base_redim = img_recortada.resize((nw, nh), resample=resample_mode)

            # Canvas base de 128x128
            frame_base = Image.new("RGBA", (self.largura, self.altura), (0, 0, 0, 0))
            offset_x = (self.largura - nw) // 2
            offset_y = (self.altura - nh) // 2
            frame_base.paste(img_base_redim, (offset_x, offset_y), img_base_redim)

        # 5. Geração Procedural dos Estados

        # --- IDLE (8 frames) ---
        frames_idle: List[QPixmap] = []
        for i in range(8):
            dy = int(3 * math.sin(i * math.pi / 4))
            canvas = Image.new("RGBA", (self.largura, self.altura), (0, 0, 0, 0))
            f_copia = frame_base.copy()

            # Pulsar dos olhos vermelhos a cada 4 frames
            if i % 4 in (1, 2):
                f_pix = f_copia.load()
                for py in range(self.altura):
                    for px in range(self.largura):
                        r, g, b, a = f_pix[px, py]
                        if a > 0 and r > 150 and g < 70 and b < 90:
                            # Aumenta brilho/saturação vermelha em 30%
                            f_pix[px, py] = (min(255, int(r * 1.3)), g, b, a)

            canvas.paste(f_copia, (0, dy), f_copia)
            frames_idle.append(self._pil_para_qpixmap(canvas))
        self.frames_por_estado["IDLE"] = frames_idle

        # --- WALK_LEFT (6 frames) ---
        frames_walk_l: List[QPixmap] = []
        for i in range(6):
            dy = int(2 * math.sin(i * math.pi / 3))
            rotacionada = frame_base.rotate(3, resample=resample_mode, expand=False)
            canvas = Image.new("RGBA", (self.largura, self.altura), (0, 0, 0, 0))
            canvas.paste(rotacionada, (0, dy), rotacionada)
            frames_walk_l.append(self._pil_para_qpixmap(canvas))
        self.frames_por_estado["WALK_LEFT"] = frames_walk_l

        # --- WALK_RIGHT (6 frames) ---
        frame_espelhado = ImageOps.mirror(frame_base)
        frames_walk_r: List[QPixmap] = []
        for i in range(6):
            dy = int(2 * math.sin(i * math.pi / 3))
            rotacionada = frame_espelhado.rotate(-3, resample=resample_mode, expand=False)
            canvas = Image.new("RGBA", (self.largura, self.altura), (0, 0, 0, 0))
            canvas.paste(rotacionada, (0, dy), rotacionada)
            frames_walk_r.append(self._pil_para_qpixmap(canvas))
        self.frames_por_estado["WALK_RIGHT"] = frames_walk_r

        # --- INTERACT (4 frames) ---
        frames_interact: List[QPixmap] = []
        deslocamentos_y = [0, 6, 3, 0]
        for idx, dy_interact in enumerate(deslocamentos_y):
            canvas = Image.new("RGBA", (self.largura, self.altura), (0, 0, 0, 0))
            f_interact = frame_base.copy()

            # Desloca tentáculos do topo (40% superior da imagem) 2px para cima
            topo_h = int(self.altura * 0.4)
            regiao_topo = f_interact.crop((0, 0, self.largura, topo_h))
            canvas.paste(f_interact, (0, dy_interact), f_interact)
            canvas.paste(regiao_topo, (0, max(0, dy_interact - 2)), regiao_topo)

            # Brilho nos olhos no pico de interação
            if idx in (1, 2):
                c_pix = canvas.load()
                for py in range(self.altura):
                    for px in range(self.largura):
                        r, g, b, a = c_pix[px, py]
                        if a > 0 and r > 140 and g < 75 and b < 95:
                            c_pix[px, py] = (min(255, int(r * 1.35)), g, b, a)

            frames_interact.append(self._pil_para_qpixmap(canvas))
        self.frames_por_estado["INTERACT"] = frames_interact

        # --- CLICK_REACTION (3 frames) ---
        frames_click: List[QPixmap] = []
        fatores_click = [1.10, 1.15, 1.00]
        for fator in fatores_click:
            canvas = Image.new("RGBA", (self.largura, self.altura), (0, 0, 0, 0))
            cw = int(self.largura * fator)
            ch = int(self.altura * fator)
            redim_click = frame_base.resize((cw, ch), resample=resample_mode)
            cx = (self.largura - cw) // 2
            cy = (self.altura - ch) // 2
            canvas.paste(redim_click, (cx, cy), redim_click)
            frames_click.append(self._pil_para_qpixmap(canvas))
        self.frames_por_estado["CLICK_REACTION"] = frames_click

    def obter_frames(self, estado: str) -> List[QPixmap]:
        """Retorna a lista de QPixmaps pré-computados para o estado requisitado."""
        return self.frames_por_estado.get(estado, self.frames_por_estado.get("IDLE", []))
