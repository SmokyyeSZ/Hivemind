"""
========================================================================================
HIVEMIND — MOTOR TUI ESTILO btop++ (PURE STDLIB), BRAILLE & OBSERVADOR SQLITE WAL
Arquivo: Core/tui_colonia.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. 100% Python Stdlib: zero dependências externas (`curses`, `rich`, `textual`, `PyQt6`,
   `tkinter`). Suporte nativo Truecolor 24-bit e fallback ANSI-256.
2. Paleta Tríade Imutável (`PaletaTriade`): Vantablack (`#050508`/`#08070d`), Yuki Roxo
   Meia-Noite (`#140a24`/`#4c1d95`/`#7e22ce`/`#d8b4fe`) e MotherMind Vermelho Carmesim
   (`#7f1d1d`/`#dc2626`/`#f87171`).
3. Renderização Diferencial (`CellGrid`): double-buffer sem `\033[2J\033[H`, envolvido
   por Synchronized Output `\033[?2026h...\033[?2026l`, desabilitando auto-wrap `\033[?7l`
   e nunca escrevendo na célula inferior direita `(linhas-1, colunas-1)`.
4. Entrada Não-Bloqueante & Guarda de Terminal (`ParserEntradaVT` + `TerminalRawGuard`):
   - Win32: `ctypes.WinDLL("kernel32", use_last_error=True)` tipado com `wintypes.HANDLE`
     e `wintypes.DWORD`, desativando `ENABLE_QUICK_EDIT_MODE` com `ENABLE_EXTENDED_FLAGS`;
     leitura somente quando `msvcrt.kbhit()` for verdadeiro (ESC timeout 35 ms).
   - POSIX: `os.read(fd, 1024)` sobre `selectors.DefaultSelector` (`EpollSelector`),
     `termios.TCSAFLUSH` e `SIGWINCH`/`SIGINT`/`SIGTERM` signal-safe (sem locks em handlers).
5. Observador SQLite Híbrido (`ObservadorSQLiteHibrido`): zero `PRAGMA data_version`,
   pré-filtro `os.stat` tolerando `.db-wal` ausente, conexões `?mode=ro` efêmeras
   (`timeout=0.15`) fechadas incondicionalmente em `finally`, sem criar `.db` fantasma.
========================================================================================
"""

from __future__ import annotations

import atexit
from collections import deque
import ctypes
from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import sqlite3
import sys
import textwrap
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, Deque, Dict, List, Optional, Sequence, Tuple
import unicodedata

if sys.platform == "win32":
    import ctypes.wintypes as wintypes
    import msvcrt
else:
    import fcntl
    import struct
    import termios
    import tty

logger = logging.getLogger("Hivemind.TUIColonia")


# ======================================================================================
# 1. PALETA TRÍADE 24-BIT & CONSTANTES WIN32 CONSOLE
# ======================================================================================

class PaletaTriade:
    """Paleta oficial da Tríade HIVEMIND (Vantablack / Yuki / MotherMind)."""

    VANTABLACK_BG: Tuple[int, int, int] = (5, 5, 8)        # #050508
    VANTABLACK_PANEL: Tuple[int, int, int] = (8, 7, 13)    # #08070d
    YUKI_BAR: Tuple[int, int, int] = (20, 10, 36)          # #140a24
    YUKI_BORDER: Tuple[int, int, int] = (76, 29, 149)      # #4c1d95
    YUKI_ACCENT: Tuple[int, int, int] = (126, 34, 206)     # #7e22ce
    YUKI_TEXT: Tuple[int, int, int] = (216, 180, 254)      # #d8b4fe
    MOTHER_DARK: Tuple[int, int, int] = (127, 29, 29)      # #7f1d1d
    MOTHER_CRIMSON: Tuple[int, int, int] = (220, 38, 38)   # #dc2626
    MOTHER_BRIGHT: Tuple[int, int, int] = (248, 113, 113)  # #f87171
    TEXT_MUTED: Tuple[int, int, int] = (148, 128, 178)
    TEXT_BRIGHT: Tuple[int, int, int] = (240, 232, 252)
    # Acentos semânticos sutis (aditivos — preservam integralmente os 11 tons base da Tríade)
    SEMANTIC_OK: Tuple[int, int, int] = (52, 211, 153)     # #34d399 esmeralda (OK / graduado / ativo)
    SEMANTIC_WARN: Tuple[int, int, int] = (251, 191, 36)   # #fbbf24 âmbar (aviso / 429 / warm-up / em treino)
    SEMANTIC_CYAN: Tuple[int, int, int] = (56, 189, 248)   # #38bdf8 ciano frio (Nythral ML / rede / comandos)
    BORDER_DIM: Tuple[int, int, int] = (48, 24, 92)        # #30185c divisória interna discreta


def _barra_progresso(fracao: float, largura: int = 10) -> str:
    """Renderiza micro-barra limpa 1 célula/char (`█`/`░`) sem depender de fontes Nerd."""
    w = max(1, int(largura))
    f = max(0.0, min(1.0, float(fracao)))
    cheios = int(round(f * w))
    cheios = max(0, min(w, cheios))
    return ("█" * cheios) + ("░" * (w - cheios))


STD_INPUT_HANDLE = 0xFFFFFFF6
STD_OUTPUT_HANDLE = 0xFFFFFFF5
ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
DISABLE_NEWLINE_AUTO_RETURN = 0x0008
ENABLE_QUICK_EDIT_MODE = 0x0040
ENABLE_EXTENDED_FLAGS = 0x0080
ENABLE_VIRTUAL_TERMINAL_INPUT = 0x0200
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

if sys.platform == "win32":
    _k32_console = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32_console.GetStdHandle.argtypes = [wintypes.DWORD]
    _k32_console.GetStdHandle.restype = wintypes.HANDLE
    _k32_console.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32_console.GetConsoleMode.restype = wintypes.BOOL
    _k32_console.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32_console.SetConsoleMode.restype = wintypes.BOOL
else:
    _k32_console = None


# ======================================================================================
# 2. SANITIZAÇÃO ANTI-ANSI-INJECTION & CELLGRID DIFERENCIAL
# ======================================================================================

_RE_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)")
_RE_DCS_APC = re.compile(r"\x1b[PX^_][^\x1b]*(?:\x1b\\|$)")
_RE_CSI = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_RE_ESC_2B = re.compile(r"\x1b[@-Z\\-_]")


def sanitizar_texto_tui(texto: str) -> str:
    """
    Neutraliza sequências ANSI/CSI/OSC/ESC, normaliza em NFC, substitui controles C0/C1
    por espaço, remove marcas combinantes (`Mn`/`Me`/`Cf`) e substitui caracteres de
    largura dupla East Asian (`W`/`F`) por `?` garantindo largura exata de 1 célula/char.
    """
    if not texto:
        return ""
    limpo = _RE_OSC.sub("", str(texto))
    limpo = _RE_DCS_APC.sub("", limpo)
    limpo = _RE_CSI.sub("", limpo)
    limpo = _RE_ESC_2B.sub("", limpo)
    limpo = limpo.replace("\x1b", "")
    limpo = unicodedata.normalize("NFC", limpo)

    saida: List[str] = []
    for ch in limpo:
        code = ord(ch)
        if code < 32 or (0x7F <= code <= 0x9F):
            saida.append(" ")
            continue
        cat = unicodedata.category(ch)
        if cat in ("Mn", "Me", "Cf", "Cc", "Cs"):
            if cat == "Cc":
                saida.append(" ")
            continue
        if unicodedata.east_asian_width(ch) in ("W", "F"):
            saida.append("?")
            continue
        saida.append(ch)
    return "".join(saida)


def quebrar_texto_multilinha(texto: str, largura: int) -> List[str]:
    """
    Preserva quebras de linha reais (`\\n`) ANTES da sanitização VT e aplica word-wrap
    estrito na largura em células (`max(1, largura)`), sem truncamento com reticências `…`.
    """
    larg_ef = max(1, int(largura))
    linhas_raw = str(texto or "").splitlines()
    if not linhas_raw:
        return [""]
    saida: List[str] = []
    for lin_raw in linhas_raw:
        lin = sanitizar_texto_tui(lin_raw)
        if not lin:
            saida.append("")
            continue
        wrapped = textwrap.wrap(
            lin,
            width=larg_ef,
            replace_whitespace=False,
            drop_whitespace=False,
            break_long_words=True,
            break_on_hyphens=False,
        )
        saida.extend(wrapped if wrapped else [""])
    return saida


def _rgb_para_ansi256(rgb: Tuple[int, int, int]) -> int:
    r, g, b = rgb
    ri = int(round((max(0, min(255, r)) / 255.0) * 5.0))
    gi = int(round((max(0, min(255, g)) / 255.0) * 5.0))
    bi = int(round((max(0, min(255, b)) / 255.0) * 5.0))
    return 16 + (36 * ri) + (6 * gi) + bi


@dataclass(frozen=True)
class CelulaTUI:
    """Unidade atômica do grid de renderização diferencial."""

    char: str
    fg: Tuple[int, int, int]
    bg: Tuple[int, int, int]
    negrito: bool = False
    sublinhado: bool = False


class CellGrid:
    """
    Motor de double-buffering terminal estilo btop++ com diff mínimo por célula,
    Synchronized Output (`?2026h`/`?2026l`), desativação de auto-wrap (`?7l`) e
    guarda explícita da célula inferior direita `(linhas-1, colunas-1)`.
    """

    def __init__(self, colunas: int, linhas: int, modo_cor: str = "truecolor") -> None:
        self.modo_cor = "ansi256" if str(modo_cor).lower() == "ansi256" else "truecolor"
        self.colunas: int = max(20, int(colunas))
        self.linhas: int = max(10, int(linhas))
        self._celula_padrao = CelulaTUI(
            char=" ",
            fg=PaletaTriade.YUKI_TEXT,
            bg=PaletaTriade.VANTABLACK_BG,
        )
        self._back: List[List[CelulaTUI]] = self._criar_matriz(self._celula_padrao)
        self._front: Optional[List[List[CelulaTUI]]] = None
        self._ultimas_coords_escritas: List[Tuple[int, int]] = []

    def _criar_matriz(self, celula: CelulaTUI) -> List[List[CelulaTUI]]:
        return [[celula for _ in range(self.colunas)] for _ in range(self.linhas)]

    def redimensionar(self, colunas: int, linhas: int) -> None:
        nc = max(20, int(colunas))
        nl = max(10, int(linhas))
        if nc == self.colunas and nl == self.linhas:
            return
        self.colunas = nc
        self.linhas = nl
        self._back = self._criar_matriz(self._celula_padrao)
        self._front = None

    def invalidar_front(self) -> None:
        self._front = None

    def limpar(self, bg: Tuple[int, int, int] = PaletaTriade.VANTABLACK_BG) -> None:
        cel = CelulaTUI(char=" ", fg=PaletaTriade.YUKI_TEXT, bg=bg)
        self._back = self._criar_matriz(cel)

    def _pode_escrever(self, x: int, y: int) -> bool:
        if x < 0 or y < 0 or x >= self.colunas or y >= self.linhas:
            return False
        if y == self.linhas - 1 and x == self.colunas - 1:
            return False
        return True

    def definir_celula(
        self,
        x: int,
        y: int,
        char: str,
        fg: Tuple[int, int, int],
        bg: Tuple[int, int, int],
        negrito: bool = False,
        sublinhado: bool = False,
    ) -> None:
        if not self._pode_escrever(x, y):
            return
        ch = char[0] if char else " "
        self._back[y][x] = CelulaTUI(
            char=ch, fg=fg, bg=bg, negrito=bool(negrito), sublinhado=bool(sublinhado)
        )

    def obter_celula(self, x: int, y: int) -> CelulaTUI:
        return self._back[y][x]

    def extrair_linhas_texto(self) -> List[str]:
        return ["".join(c.char for c in linha) for linha in self._back]

    def escrever_texto(
        self,
        x: int,
        y: int,
        texto: str,
        fg: Tuple[int, int, int],
        bg: Tuple[int, int, int],
        max_largura: int,
        negrito: bool = False,
        sublinhado: bool = False,
    ) -> None:
        if y < 0 or y >= self.linhas or max_largura <= 0 or x >= self.colunas:
            return
        inicio_x = max(0, int(x))
        limite_x = min(self.colunas, inicio_x + int(max_largura))
        if y == self.linhas - 1:
            limite_x = min(limite_x, self.colunas - 1)
        largura_util = limite_x - inicio_x
        if largura_util <= 0:
            return

        sanit = sanitizar_texto_tui(texto)
        if len(sanit) > largura_util:
            if largura_util >= 2:
                sanit = sanit[: largura_util - 1] + "…"
            else:
                sanit = sanit[:largura_util]

        linha = self._back[y]
        for idx, ch in enumerate(sanit):
            cx = inicio_x + idx
            if cx >= limite_x:
                break
            linha[cx] = CelulaTUI(
                char=ch, fg=fg, bg=bg, negrito=bool(negrito), sublinhado=bool(sublinhado)
            )

    def preencher_retangulo(
        self,
        x: int,
        y: int,
        largura: int,
        altura: int,
        bg: Tuple[int, int, int],
        fg: Tuple[int, int, int] = PaletaTriade.YUKI_TEXT,
    ) -> None:
        cel = CelulaTUI(char=" ", fg=fg, bg=bg)
        y_ini = max(0, int(y))
        y_fim = min(self.linhas, int(y) + int(altura))
        x_ini = max(0, int(x))
        x_fim = min(self.colunas, int(x) + int(largura))
        for cy in range(y_ini, y_fim):
            linha = self._back[cy]
            lim = x_fim - 1 if (cy == self.linhas - 1 and x_fim == self.colunas) else x_fim
            for cx in range(x_ini, max(x_ini, lim)):
                linha[cx] = cel

    def desenhar_caixa(
        self,
        x: int,
        y: int,
        largura: int,
        altura: int,
        titulo: str,
        cor_borda: Tuple[int, int, int],
        cor_titulo: Tuple[int, int, int],
        bg: Tuple[int, int, int],
    ) -> None:
        if largura < 2 or altura < 2:
            return
        x0 = max(0, int(x))
        y0 = max(0, int(y))
        x1 = min(self.colunas - 1, x0 + int(largura) - 1)
        y1 = min(self.linhas - 1, y0 + int(altura) - 1)
        if x1 <= x0 or y1 <= y0:
            return

        self.preencher_retangulo(x0, y0, (x1 - x0) + 1, (y1 - y0) + 1, bg=bg, fg=cor_titulo)

        self.definir_celula(x0, y0, "╭", cor_borda, bg)
        self.definir_celula(x1, y0, "╮", cor_borda, bg)
        self.definir_celula(x0, y1, "╰", cor_borda, bg)
        self.definir_celula(x1, y1, "╯", cor_borda, bg)

        for cx in range(x0 + 1, x1):
            self.definir_celula(cx, y0, "─", cor_borda, bg)
            self.definir_celula(cx, y1, "─", cor_borda, bg)

        for cy in range(y0 + 1, y1):
            self.definir_celula(x0, cy, "│", cor_borda, bg)
            self.definir_celula(x1, cy, "│", cor_borda, bg)

        if titulo:
            esp_tit = (x1 - x0) - 3
            if esp_tit >= 2:
                tit_clean = sanitizar_texto_tui(titulo)
                if len(tit_clean) > esp_tit:
                    tit_clean = tit_clean[: max(1, esp_tit - 1)] + "…"
                self.escrever_texto(
                    x0 + 2,
                    y0,
                    f" {tit_clean} ",
                    fg=cor_titulo,
                    bg=bg,
                    max_largura=(x1 - x0) - 2,
                    negrito=True,
                )

    def _sgr_para_celula(self, cel: CelulaTUI) -> str:
        partes: List[str] = ["0"]
        if cel.negrito:
            partes.append("1")
        if cel.sublinhado:
            partes.append("4")
        if self.modo_cor == "truecolor":
            fr, fg, fb = cel.fg
            br, bg, bb = cel.bg
            partes.append(f"38;2;{fr};{fg};{fb}")
            partes.append(f"48;2;{br};{bg};{bb}")
        else:
            partes.append(f"38;5;{_rgb_para_ansi256(cel.fg)}")
            partes.append(f"48;5;{_rgb_para_ansi256(cel.bg)}")
        return f"\033[{';'.join(partes)}m"

    def commit_diff(self) -> str:
        """
        Calcula o diff mínimo entre `_back` e `_front`, envolvendo o delta em
        Synchronized Output (`?2026h`..`?2026l`), desabilitando auto-wrap (`?7l`)
        e omitindo a célula `(linhas-1, colunas-1)` sem jamais emitir `\\033[2J\\033[H`.
        """
        mudancas: List[Tuple[int, int, CelulaTUI]] = []
        front = self._front
        for r in range(self.linhas):
            linha_b = self._back[r]
            linha_f = front[r] if (front is not None and r < len(front)) else None
            max_c = self.colunas - 1 if r == self.linhas - 1 else self.colunas
            for c in range(max_c):
                cel_b = linha_b[c]
                if linha_f is None or c >= len(linha_f) or linha_f[c] != cel_b:
                    mudancas.append((r, c, cel_b))

        self._ultimas_coords_escritas = [(r, c) for r, c, _ in mudancas]
        self._front = [linha[:] for linha in self._back]

        if not mudancas:
            return ""

        out: List[str] = ["\033[?2026h\033[?7l"]
        cur_r = -1
        cur_c = -1
        estilo_atual: Optional[Tuple[Tuple[int, int, int], Tuple[int, int, int], bool, bool]] = None

        for r, c, cel in mudancas:
            if r != cur_r or c != cur_c:
                out.append(f"\033[{r + 1};{c + 1}H")
            estilo = (cel.fg, cel.bg, cel.negrito, cel.sublinhado)
            if estilo != estilo_atual:
                out.append(self._sgr_para_celula(cel))
                estilo_atual = estilo
            out.append(cel.char)
            cur_r = r
            cur_c = c + 1

        out.append("\033[0m\033[?2026l")
        return "".join(out)


# ======================================================================================
# 3. RASTERIZADOR BRAILLE (U+2800..U+28FF)
# ======================================================================================

class RasterizadorBraille:
    """Plotador vetorial de séries temporais em subpixels Braille (2x4 pontos/célula)."""

    _MAPA_BITS: Tuple[Tuple[int, int, int, int], Tuple[int, int, int, int]] = (
        (0x01, 0x02, 0x04, 0x40),  # dx = 0 (coluna esquerda)
        (0x08, 0x10, 0x20, 0x80),  # dx = 1 (coluna direita)
    )

    @classmethod
    def plotar_series(
        cls,
        largura_celulas: int,
        altura_celulas: int,
        serie: Sequence[float],
        minimo: float = 0.0,
        maximo: float = 1.0,
    ) -> List[str]:
        w_cel = max(1, int(largura_celulas))
        h_cel = max(1, int(altura_celulas))
        px_w = w_cel * 2
        px_h = h_cel * 4

        mascaras = [[0 for _ in range(w_cel)] for _ in range(h_cel)]
        vals = [float(v) for v in serie]
        span = float(maximo) - float(minimo)
        if span <= 1e-12:
            span = 1.0

        if vals:
            n_vals = len(vals)
            for px in range(px_w):
                if n_vals == 1:
                    val = vals[0]
                else:
                    idx = int(round((px / max(1, px_w - 1)) * (n_vals - 1)))
                    idx = max(0, min(n_vals - 1, idx))
                    val = vals[idx]
                norm = max(0.0, min(1.0, (val - float(minimo)) / span))
                altura_dots = int(round(norm * px_h))
                if norm > 0.0 and altura_dots == 0:
                    altura_dots = 1
                col_cel = px // 2
                dx = px % 2
                for k in range(altura_dots):
                    py = (px_h - 1) - k
                    if py < 0:
                        break
                    row_cel = py // 4
                    dy = py % 4
                    mascaras[row_cel][col_cel] |= cls._MAPA_BITS[dx][dy]

        return ["".join(chr(0x2800 | m) for m in linha) for linha in mascaras]


# ======================================================================================
# 4. PARSER VT NÃO-BLOQUEANTE & GUARDA DE TERMINAL RAW (WIN32 + POSIX)
# ======================================================================================

@dataclass(frozen=True)
class EventoEntradaTUI:
    """Evento normalizado de teclado, mouse SGR, redimensionamento ou EOF."""

    tipo: str  # "CHAR" | "KEY" | "MOUSE" | "RESIZE" | "EOF"
    valor: str
    x: int = 0
    y: int = 0
    botao: int = 0


class ParserEntradaVT:
    """
    Máquina de estados VT100/xterm não-bloqueante com desambiguação de `ESC` solitário
    via timeout de 35 ms (`drenar_esc_expirado`), suporte a CSI setas/PageUp/PageDown/F1,
    teclas estendidas Win32 (`\\x00`/`\\xe0`) e mouse SGR (`\\x1b[<b;x;yM/m`).
    """

    _MAPA_WIN32_EXT: Dict[str, str] = {
        "H": "UP",
        "P": "DOWN",
        "K": "LEFT",
        "M": "RIGHT",
        "I": "PAGEUP",
        "Q": "PAGEDOWN",
        "G": "HOME",
        "O": "END",
        "S": "DELETE",
        ";": "F1",
        "<": "F2",
        "=": "F3",
        ">": "F4",
    }

    _MAPA_CSI_FINAL: Dict[str, str] = {
        "A": "UP",
        "B": "DOWN",
        "C": "RIGHT",
        "D": "LEFT",
        "H": "HOME",
        "F": "END",
    }

    _MAPA_CSI_TILDE: Dict[str, str] = {
        "1": "HOME",
        "3": "DELETE",
        "4": "END",
        "5": "PAGEUP",
        "6": "PAGEDOWN",
        "11": "F1",
        "12": "F2",
        "13": "F3",
        "14": "F4",
    }

    _MAPA_SS3: Dict[str, str] = {
        "\x1bOP": "F1",
        "\x1bOQ": "F2",
        "\x1bOR": "F3",
        "\x1bOS": "F4",
        "\x1bOH": "HOME",
        "\x1bOF": "END",
    }

    _RE_SGR_MOUSE = re.compile(r"^\x1b\[<(\d+);(\d+);(\d+)([Mm])$")

    def __init__(self, esc_timeout_s: float = 0.035) -> None:
        self.esc_timeout_s = max(0.005, float(esc_timeout_s))
        self._buf: str = ""
        self._buf_ts: float = 0.0
        self._aguardando_win32_ext: bool = False

    def alimentar(self, dados: str, agora_monotonic: float) -> List[EventoEntradaTUI]:
        eventos: List[EventoEntradaTUI] = []
        for ch in dados:
            if self._aguardando_win32_ext:
                self._aguardando_win32_ext = False
                nome_k = self._MAPA_WIN32_EXT.get(ch)
                if nome_k:
                    eventos.append(EventoEntradaTUI("KEY", nome_k))
                continue

            if self._buf:
                self._buf += ch
                if len(self._buf) == 2:
                    if ch in ("[", "O"):
                        continue
                    # ESC seguido de tecla normal -> emite ESC e processa ch
                    self._buf = ""
                    eventos.append(EventoEntradaTUI("KEY", "ESC"))
                    eventos.extend(self._processar_char_avulso(ch))
                    continue

                if self._buf.startswith("\x1bO"):
                    seq = self._buf
                    self._buf = ""
                    nome_ss3 = self._MAPA_SS3.get(seq)
                    if nome_ss3 is not None:
                        eventos.append(EventoEntradaTUI("KEY", nome_ss3))
                    else:
                        eventos.append(EventoEntradaTUI("KEY", "ESC"))
                    continue

                if self._buf.startswith("\x1b["):
                    code = ord(ch)
                    if 0x40 <= code <= 0x7E:
                        seq = self._buf
                        self._buf = ""
                        ev_csi = self._decodificar_csi(seq)
                        if ev_csi is not None:
                            eventos.append(ev_csi)
                    elif len(self._buf) > 32:
                        self._buf = ""
                        eventos.append(EventoEntradaTUI("KEY", "ESC"))
                    continue

                self._buf = ""
                continue

            if ch == "\x1b":
                self._buf = "\x1b"
                self._buf_ts = float(agora_monotonic)
                continue

            if ch in ("\x00", "\xe0") and sys.platform == "win32":
                self._aguardando_win32_ext = True
                continue

            eventos.extend(self._processar_char_avulso(ch))

        return eventos

    def _processar_char_avulso(self, ch: str) -> List[EventoEntradaTUI]:
        if ch == "\x01":
            return [EventoEntradaTUI("KEY", "CTRL_A")]
        if ch == "\x03":
            return [EventoEntradaTUI("KEY", "CTRL_C")]
        if ch == "\x04":
            return [EventoEntradaTUI("EOF", "EOF")]
        if ch == "\x05":
            return [EventoEntradaTUI("KEY", "CTRL_E")]
        if ch == "\x0b":
            return [EventoEntradaTUI("KEY", "CTRL_K")]
        if ch in ("\r", "\n"):
            return [EventoEntradaTUI("KEY", "ENTER")]
        if ch in ("\x08", "\x7f"):
            return [EventoEntradaTUI("KEY", "BACKSPACE")]
        if ch == "\t":
            return [EventoEntradaTUI("KEY", "TAB")]
        if ch == "\x15":
            return [EventoEntradaTUI("KEY", "CTRL_U")]
        if ch == "\x17":
            return [EventoEntradaTUI("KEY", "CTRL_W")]
        if ch == "\x0c":
            return [EventoEntradaTUI("KEY", "CTRL_L")]
        if ord(ch) >= 32:
            return [EventoEntradaTUI("CHAR", ch)]
        return []

    def _decodificar_csi(self, seq: str) -> Optional[EventoEntradaTUI]:
        m_mouse = self._RE_SGR_MOUSE.match(seq)
        if m_mouse:
            botao = int(m_mouse.group(1))
            mx = int(m_mouse.group(2))
            my = int(m_mouse.group(3))
            if botao == 64:
                return EventoEntradaTUI("MOUSE", "WHEEL_UP", x=mx, y=my, botao=64)
            if botao == 65:
                return EventoEntradaTUI("MOUSE", "WHEEL_DOWN", x=mx, y=my, botao=65)
            acao = "PRESS" if m_mouse.group(4) == "M" else "RELEASE"
            return EventoEntradaTUI("MOUSE", acao, x=mx, y=my, botao=botao)

        corpo = seq[2:]
        if corpo in self._MAPA_CSI_FINAL:
            return EventoEntradaTUI("KEY", self._MAPA_CSI_FINAL[corpo])
        if corpo.endswith("~"):
            num = corpo[:-1].split(";")[0]
            if num in self._MAPA_CSI_TILDE:
                return EventoEntradaTUI("KEY", self._MAPA_CSI_TILDE[num])
        return None

    def drenar_esc_expirado(self, agora_monotonic: float) -> List[EventoEntradaTUI]:
        if not self._buf:
            return []
        if (float(agora_monotonic) - self._buf_ts) >= self.esc_timeout_s:
            self._buf = ""
            return [EventoEntradaTUI("KEY", "ESC")]
        return []


class TerminalRawGuard:
    """
    Gerenciador de contexto idempotente para modo VT/Raw no Windows 11 e Linux/POSIX.
    - Signal-safe: handlers `SIGINT`/`SIGTERM`/`SIGWINCH` apenas alteram flags booleanas.
    - Restauração garantida em `__exit__` e `atexit` (mesmo sob exceção ou sinal).
    - Degrada silenciosamente para no-op quando stdin/stdout não estão em TTY real.
    """

    def __init__(
        self,
        habilitar_mouse: bool = True,
        ativar_alt_screen: bool = True,
        fd_in: Optional[int] = None,
        fd_out: Optional[int] = None,
        stream_out: Optional[Any] = None,
    ) -> None:
        self.habilitar_mouse = bool(habilitar_mouse)
        self.ativar_alt_screen = bool(ativar_alt_screen)
        self._fd_in = fd_in
        self._fd_out = fd_out
        self._stream_out = stream_out

        self._ativo: bool = False
        self._restaurado: bool = False
        self._sinal_interrupcao: bool = False
        self._sinal_resize: bool = False

        # Estado Win32 salvo
        self._win_h_in: Optional[int] = None
        self._win_h_out: Optional[int] = None
        self._win_orig_in: Optional[int] = None
        self._win_orig_out: Optional[int] = None

        # Estado POSIX salvo
        self._posix_fd_in: Optional[int] = None
        self._posix_orig_termios: Optional[Any] = None

        # Handlers de sinal originais
        self._orig_sigint: Optional[Any] = None
        self._orig_sigterm: Optional[Any] = None
        self._orig_sigwinch: Optional[Any] = None
        self._sinais_instalados: bool = False

    def sinal_interrupcao_recebido(self) -> bool:
        return self._sinal_interrupcao

    def consumir_sinal_resize(self) -> bool:
        if self._sinal_resize:
            self._sinal_resize = False
            return True
        return False

    def definir_mouse(self, habilitar: bool) -> None:
        """Ativa ou desativa captura de mouse SGR 1000/1006 em tempo real no TTY."""
        self.habilitar_mouse = bool(habilitar)
        if self._ativo:
            self._escrever_saida(
                "\033[?1000h\033[?1006h" if self.habilitar_mouse else "\033[?1006l\033[?1000l"
            )

    def _escrever_saida(self, seq: str) -> None:
        if not seq:
            return
        try:
            if self._fd_out is not None:
                os.write(self._fd_out, seq.encode("utf-8"))
            else:
                out = self._stream_out if self._stream_out is not None else sys.stdout
                out.write(seq)
                out.flush()
        except OSError as exc:
            logger.debug("[TUI-GUARD] Saída indisponível durante escrita VT: %s", exc)

    def _on_interrupcao(self, _signum: int, _frame: Any) -> None:
        self._sinal_interrupcao = True

    def _on_resize(self, _signum: int, _frame: Any) -> None:
        self._sinal_resize = True

    def _instalar_sinais(self) -> None:
        try:
            self._orig_sigint = signal.getsignal(signal.SIGINT)
            signal.signal(signal.SIGINT, self._on_interrupcao)
            if hasattr(signal, "SIGTERM"):
                self._orig_sigterm = signal.getsignal(signal.SIGTERM)
                signal.signal(signal.SIGTERM, self._on_interrupcao)
            if hasattr(signal, "SIGWINCH"):
                self._orig_sigwinch = signal.getsignal(signal.SIGWINCH)
                signal.signal(signal.SIGWINCH, self._on_resize)
            self._sinais_instalados = True
        except ValueError as exc:
            # Em threads secundárias `signal.signal` lança ValueError; degrada de forma limpa.
            logger.debug("[TUI-GUARD] Registro de sinais ignorado fora da thread principal: %s", exc)

    def _restaurar_sinais(self) -> None:
        if not self._sinais_instalados:
            return
        self._sinais_instalados = False
        try:
            if self._orig_sigint is not None:
                signal.signal(signal.SIGINT, self._orig_sigint)
            if self._orig_sigterm is not None and hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, self._orig_sigterm)
            if self._orig_sigwinch is not None and hasattr(signal, "SIGWINCH"):
                signal.signal(signal.SIGWINCH, self._orig_sigwinch)
        except ValueError as exc:
            logger.debug("[TUI-GUARD] Restauração de sinais ignorada: %s", exc)

    def __enter__(self) -> "TerminalRawGuard":
        self._restaurado = False
        self._sinal_interrupcao = False
        self._sinal_resize = False

        self._instalar_sinais()

        if sys.platform == "win32":
            if _k32_console is not None:
                h_in = _k32_console.GetStdHandle(wintypes.DWORD(STD_INPUT_HANDLE))
                h_out = _k32_console.GetStdHandle(wintypes.DWORD(STD_OUTPUT_HANDLE))
                mode_in = wintypes.DWORD(0)
                mode_out = wintypes.DWORD(0)
                ok_in = bool(
                    h_in
                    and h_in != INVALID_HANDLE_VALUE
                    and _k32_console.GetConsoleMode(h_in, ctypes.byref(mode_in))
                )
                ok_out = bool(
                    h_out
                    and h_out != INVALID_HANDLE_VALUE
                    and _k32_console.GetConsoleMode(h_out, ctypes.byref(mode_out))
                )
                if ok_in and ok_out:
                    self._win_h_in = int(h_in)
                    self._win_h_out = int(h_out)
                    self._win_orig_in = int(mode_in.value)
                    self._win_orig_out = int(mode_out.value)
                    novo_in = (
                        (self._win_orig_in & ~ENABLE_QUICK_EDIT_MODE)
                        | ENABLE_EXTENDED_FLAGS
                        | ENABLE_VIRTUAL_TERMINAL_INPUT
                    )
                    novo_out = (
                        self._win_orig_out
                        | ENABLE_VIRTUAL_TERMINAL_PROCESSING
                        | DISABLE_NEWLINE_AUTO_RETURN
                    )
                    _k32_console.SetConsoleMode(wintypes.HANDLE(self._win_h_in), wintypes.DWORD(novo_in))
                    _k32_console.SetConsoleMode(wintypes.HANDLE(self._win_h_out), wintypes.DWORD(novo_out))
                    self._ativo = True
        else:
            fd_in = self._fd_in
            if fd_in is None:
                try:
                    if sys.stdin.isatty() and sys.stdout.isatty():
                        fd_in = sys.stdin.fileno()
                except (OSError, ValueError):
                    fd_in = None
            if fd_in is not None and os.isatty(fd_in):
                try:
                    orig = termios.tcgetattr(fd_in)
                    self._posix_fd_in = fd_in
                    self._posix_orig_termios = orig
                    raw = list(orig)
                    # cbreak/raw preservando ISIG para SIGINT limpo ou processando Ctrl+C em bytes
                    tty.setraw(fd_in, when=termios.TCSAFLUSH)
                    self._ativo = True
                except (OSError, termios.error) as exc:
                    logger.debug("[TUI-GUARD] termios indisponível no fd %s: %s", fd_in, exc)

        if self._ativo:
            seqs = []
            if self.ativar_alt_screen:
                seqs.append("\033[?1049h")
            seqs.append("\033[?25l\033[?7l")
            if self.habilitar_mouse:
                seqs.append("\033[?1000h\033[?1006h")
            self._escrever_saida("".join(seqs))
            atexit.register(self.restaurar)

        return self

    def restaurar(self) -> None:
        if self._restaurado:
            return
        self._restaurado = True
        try:
            atexit.unregister(self.restaurar)
        except Exception as exc_unreg:
            logger.debug("[TUI-GUARD] Falha ao desregistrar atexit: %s", exc_unreg)

        if self._ativo:
            seqs = ["\033[?2026l\033[?1006l\033[?1000l\033[?7h\033[0m\033[?25h"]
            if self.ativar_alt_screen:
                seqs.append("\033[?1049l")
            self._escrever_saida("".join(seqs))

            if sys.platform == "win32" and _k32_console is not None:
                if self._win_h_in is not None and self._win_orig_in is not None:
                    _k32_console.SetConsoleMode(
                        wintypes.HANDLE(self._win_h_in), wintypes.DWORD(self._win_orig_in)
                    )
                if self._win_h_out is not None and self._win_orig_out is not None:
                    _k32_console.SetConsoleMode(
                        wintypes.HANDLE(self._win_h_out), wintypes.DWORD(self._win_orig_out)
                    )
            elif sys.platform != "win32":
                if self._posix_fd_in is not None and self._posix_orig_termios is not None:
                    try:
                        termios.tcsetattr(
                            self._posix_fd_in, termios.TCSAFLUSH, self._posix_orig_termios
                        )
                    except (OSError, termios.error) as exc:
                        logger.debug("[TUI-GUARD] Falha ao restaurar termios: %s", exc)
            self._ativo = False

        self._restaurar_sinais()

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.restaurar()


# ======================================================================================
# 5. OBSERVADOR SQLITE HÍBRIDO (?mode=ro EFÊMERO + os.stat + MARCAS D'ÁGUA SQL)
# ======================================================================================

@dataclass(frozen=True)
class SnapshotBancoExterno:
    """Instantâneo imutável coletado de `hivemind.db` via conexão `?mode=ro` efêmera."""

    estado_banco: str  # "OK" | "AGUARDANDO_BANCO" | "ERRO_TRANSIENTE"
    versao_politica: int = 0
    total_regras_ativas: int = 0
    max_spores_db: int = 10
    total_ferramentas: int = 0
    total_epigenetica: int = 0
    soma_risco_epigenetica: float = 0.0
    ultimos_audits: Tuple[Dict[str, Any], ...] = ()
    marca_dagua: Tuple[Any, ...] = ()
    total_dossies: int = 0
    ultimo_dossie_alvo: str = ""
    ultimo_dossie_risco: float = 0.0
    # Telemetria Tríade ML & Academia de Labs (lida via ?mode=ro efêmero quando tabelas existem)
    yuki_episodios: int = 0
    yuki_warmup: int = 25
    yuki_peso_mlp: float = 0.0
    yuki_top_tatica: str = ""
    nythral_receitas_ativas: int = 0
    nythral_execs: int = 0
    nythral_taxa_ok: float = 0.0
    nythral_top_tool: str = ""
    # Por nível: (nivel, melhor_score, seq_aprovadas, graduado, alertas_blue_nivel)
    labs_resumo: Tuple[Tuple[int, float, int, bool, int], ...] = ()
    labs_alertas_blue_total: int = 0


class ObservadorSQLiteHibrido:
    """
    Observador multi-workspace de `hivemind.db` sem `PRAGMA data_version` e sem reter
    conexões abertas (garantindo `busy == 0` no `checkpoint_truncar(estrito=True)`).
    """

    def __init__(
        self,
        db_path: str,
        intervalo_stat_s: float = 0.25,
        intervalo_reconciliacao_s: float = 1.5,
    ) -> None:
        self.db_path = str(db_path)
        self.intervalo_stat_s = max(0.02, float(intervalo_stat_s))
        self.intervalo_reconciliacao_s = max(0.1, float(intervalo_reconciliacao_s))

        self._ultimo_stat_ts: float = 0.0
        self._ultima_leitura_ts: float = 0.0
        self._ultima_assinatura_stat: Optional[Tuple[int, int, int, int]] = None
        self._ultimo_snapshot: SnapshotBancoExterno = SnapshotBancoExterno(
            estado_banco="AGUARDANDO_BANCO"
        )

    def _eh_db_memoria(self) -> bool:
        p = str(self.db_path or "").strip()
        return (
            not p
            or p == ":memory:"
            or p.startswith("file::memory:")
            or (p.startswith("file:") and "mode=memory" in p)
        )

    def _resolver_caminho_stat(self) -> Optional[str]:
        if self._eh_db_memoria():
            return None
        p = str(self.db_path).strip()
        if not p.startswith("file:"):
            return p
        parsed = urllib.parse.urlparse(p)
        if parsed.netloc not in ("", "localhost") or not parsed.path or parsed.path == ":memory:":
            return None
        return urllib.request.url2pathname(parsed.path) or None

    def _ler_assinatura_stat(self) -> Optional[Tuple[int, int, int, int]]:
        caminho_db = self._resolver_caminho_stat()
        if not caminho_db:
            return None
        try:
            st_db = os.stat(caminho_db)
        except FileNotFoundError:
            return None
        wal_path = f"{caminho_db}-wal"
        try:
            st_wal = os.stat(wal_path)
            wal_sig = (int(st_wal.st_mtime_ns), int(st_wal.st_size))
        except FileNotFoundError:
            wal_sig = (0, 0)
        return (int(st_db.st_mtime_ns), int(st_db.st_size), wal_sig[0], wal_sig[1])

    def _consultar_ro_efemero(self) -> SnapshotBancoExterno:
        if self._eh_db_memoria():
            return SnapshotBancoExterno(estado_banco="AGUARDANDO_BANCO")
        p = str(self.db_path).strip()
        if p.startswith("file:"):
            uri_ro = p if "mode=ro" in p else f"{p}{'&' if '?' in p else '?'}mode=ro"
        else:
            uri_ro = Path(os.path.abspath(p)).as_uri() + "?mode=ro"
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(uri_ro, uri=True, timeout=0.15, isolation_level=None)
            tabs = {
                str(r[0])
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }

            versao_pol = 0
            regras_ativas = 0
            max_id_regra = 0
            max_upd_regra = ""
            if "policy_rules" in tabs:
                row_pr = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(CASE WHEN ativa=1 THEN 1 ELSE 0 END), 0), "
                    "COALESCE(MAX(id), 0), COALESCE(MAX(atualizado_em), '') FROM policy_rules"
                ).fetchone()
                if row_pr:
                    regras_ativas = int(row_pr[1] or 0)
                    max_id_regra = int(row_pr[2] or 0)
                    max_upd_regra = str(row_pr[3] or "")
                    versao_pol = int(row_pr[0] or 0)

            max_spores_db = 10
            cfg_sig: Tuple[Tuple[str, str], ...] = ()
            if "colony_runtime_config" in tabs:
                rows_cfg = conn.execute(
                    "SELECT chave, valor FROM colony_runtime_config ORDER BY chave ASC"
                ).fetchall()
                cfg_map = {str(k): str(v) for k, v in rows_cfg}
                cfg_sig = tuple((str(k), str(v)) for k, v in rows_cfg)
                if "max_spores" in cfg_map and cfg_map["max_spores"].isdigit():
                    max_spores_db = int(cfg_map["max_spores"])
                if "versao_politica" in cfg_map and cfg_map["versao_politica"].isdigit():
                    versao_pol = int(cfg_map["versao_politica"])

            total_tools = 0
            max_upd_tool = ""
            if "tool_registry" in tabs:
                row_tl = conn.execute(
                    "SELECT COUNT(*), COALESCE(MAX(atualizado_em), '') FROM tool_registry"
                ).fetchone()
                if row_tl:
                    total_tools = int(row_tl[0] or 0)
                    max_upd_tool = str(row_tl[1] or "")

            total_epi = 0
            soma_risco_epi = 0.0
            if "epigenetica" in tabs:
                cols_ep = {
                    str(r[1])
                    for r in conn.execute("PRAGMA table_info(epigenetica)").fetchall()
                }
                if "risco_aprendido" in cols_ep:
                    row_ep = conn.execute(
                        "SELECT COUNT(*), COALESCE(SUM(risco_aprendido), 0.0) FROM epigenetica"
                    ).fetchone()
                elif "peso_risco" in cols_ep:
                    row_ep = conn.execute(
                        "SELECT COUNT(*), COALESCE(SUM(peso_risco), 0.0) FROM epigenetica"
                    ).fetchone()
                else:
                    row_ep = conn.execute(
                        "SELECT COUNT(*), 0.0 FROM epigenetica"
                    ).fetchone()
                if row_ep:
                    total_epi = int(row_ep[0] or 0)
                    soma_risco_epi = round(float(row_ep[1] or 0.0), 4)

            max_id_audit = 0
            audits: List[Dict[str, Any]] = []
            if "policy_audit_log" in tabs:
                cols_au = {
                    str(r[1])
                    for r in conn.execute("PRAGMA table_info(policy_audit_log)").fetchall()
                }
                if {"id", "timestamp", "acao", "detalhe_json"}.issubset(cols_au):
                    row_am = conn.execute(
                        "SELECT COALESCE(MAX(id), 0) FROM policy_audit_log"
                    ).fetchone()
                    max_id_audit = int(row_am[0] or 0) if row_am else 0
                    rows_au = conn.execute(
                        "SELECT id, timestamp, acao, detalhe_json "
                        "FROM policy_audit_log ORDER BY id DESC LIMIT 8"
                    ).fetchall()
                    for r_au in rows_au:
                        audits.append(
                            {
                                "id": int(r_au[0]),
                                "timestamp": str(r_au[1]),
                                "acao": str(r_au[2]),
                                "detalhe": str(r_au[3])[:160],
                            }
                        )

            total_dossies = 0
            max_id_dossie = 0
            ultimo_dossie_alvo = ""
            ultimo_dossie_risco = 0.0
            if "dossie_servidores_alvo" in tabs:
                row_dc = conn.execute(
                    "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM dossie_servidores_alvo"
                ).fetchone()
                if row_dc:
                    total_dossies = int(row_dc[0] or 0)
                    max_id_dossie = int(row_dc[1] or 0)
                if max_id_dossie > 0:
                    row_du = conn.execute(
                        "SELECT alvo_canonico, risco_score "
                        "FROM dossie_servidores_alvo ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                    if row_du:
                        ultimo_dossie_alvo = str(row_du[0] or "")
                        ultimo_dossie_risco = round(float(row_du[1] or 0.0), 4)

            yuki_episodios = 0
            yuki_warmup = 25
            yuki_peso_mlp = 0.0
            yuki_top_tatica = ""
            yuki_upd = ""
            if "ml_yuki_politica" in tabs:
                row_yk = conn.execute(
                    "SELECT episodios_reais, atualizado_em FROM ml_yuki_politica WHERE id = 1"
                ).fetchone()
                if row_yk:
                    yuki_episodios = int(row_yk[0] or 0)
                    yuki_upd = str(row_yk[1] or "")
                    yuki_peso_mlp = round(min(0.70, 0.70 * (float(yuki_episodios) / float(yuki_warmup))), 3)
            if "ml_yuki_experiencias" in tabs:
                row_ye = conn.execute(
                    "SELECT tatica_id FROM ml_yuki_experiencias ORDER BY id DESC LIMIT 1"
                ).fetchone()
                if row_ye:
                    yuki_top_tatica = str(row_ye[0] or "")

            nythral_receitas_ativas = 0
            nythral_execs = 0
            nythral_taxa_ok = 0.0
            nythral_top_tool = ""
            nythral_upd = ""
            if "ml_nythral_receitas" in tabs:
                row_ny = conn.execute(
                    "SELECT COALESCE(SUM(CASE WHEN ativa=1 THEN 1 ELSE 0 END), 0), "
                    "COALESCE(SUM(usos), 0), COALESCE(SUM(sucessos), 0), COALESCE(MAX(atualizado_em), '') "
                    "FROM ml_nythral_receitas"
                ).fetchone()
                if row_ny:
                    nythral_receitas_ativas = int(row_ny[0] or 0)
                    nythral_execs = int(row_ny[1] or 0)
                    ny_suc = int(row_ny[2] or 0)
                    nythral_upd = str(row_ny[3] or "")
                    nythral_taxa_ok = round(float(ny_suc) / float(nythral_execs), 3) if nythral_execs > 0 else 0.0
                row_nt = conn.execute(
                    "SELECT ferramenta FROM ml_nythral_receitas WHERE ativa=1 "
                    "ORDER BY usos DESC, recompensa_media DESC LIMIT 1"
                ).fetchone()
                if row_nt:
                    nythral_top_tool = str(row_nt[0] or "")

            labs_resumo_list: List[Tuple[int, float, int, bool, int]] = []
            labs_alertas_blue_total = 0
            max_id_lab = 0
            if "ml_labs_historico" in tabs:
                row_lm = conn.execute(
                    "SELECT COALESCE(MAX(id), 0) FROM ml_labs_historico"
                ).fetchone()
                max_id_lab = int(row_lm[0] or 0) if row_lm else 0
                rows_lab = conn.execute(
                    "SELECT nivel, score_total, erros_sintaxe_ou_binario, aprovado_rodada, alertas_deteccao_lab "
                    "FROM ml_labs_historico ORDER BY id DESC"
                ).fetchall()
                por_nivel: Dict[int, List[Tuple[float, int, int, int]]] = {1: [], 2: [], 3: [], 4: []}
                for r_lb in rows_lab:
                    nv = int(r_lb[0] or 0)
                    if nv in por_nivel:
                        por_nivel[nv].append(
                            (
                                float(r_lb[1] or 0.0),
                                int(r_lb[2] or 0),
                                int(r_lb[3] or 0),
                                int(r_lb[4] or 0),
                            )
                        )
                for nv in (1, 2, 3, 4):
                    hist_nv = por_nivel[nv]
                    if not hist_nv:
                        labs_resumo_list.append((nv, 0.0, 0, False, 0))
                        continue
                    melhor_sc = round(max(item[0] for item in hist_nv), 1)
                    alertas_nv = sum(item[3] for item in hist_nv)
                    labs_alertas_blue_total += alertas_nv
                    seq_nv = 0
                    for sc_i, err_i, apr_i, _ in hist_nv:
                        if sc_i >= 80.0 and err_i == 0 and apr_i == 1:
                            seq_nv += 1
                        else:
                            break
                    labs_resumo_list.append((nv, melhor_sc, seq_nv, seq_nv >= 2, alertas_nv))

            labs_resumo = tuple(labs_resumo_list)
            marca_dagua = (
                versao_pol,
                regras_ativas,
                max_id_regra,
                max_upd_regra,
                max_spores_db,
                cfg_sig,
                total_tools,
                max_upd_tool,
                total_epi,
                soma_risco_epi,
                max_id_audit,
                total_dossies,
                max_id_dossie,
                yuki_episodios,
                yuki_upd,
                nythral_receitas_ativas,
                nythral_execs,
                nythral_upd,
                max_id_lab,
            )
            return SnapshotBancoExterno(
                estado_banco="OK",
                versao_politica=versao_pol,
                total_regras_ativas=regras_ativas,
                max_spores_db=max_spores_db,
                total_ferramentas=total_tools,
                total_epigenetica=total_epi,
                soma_risco_epigenetica=soma_risco_epi,
                ultimos_audits=tuple(audits),
                marca_dagua=marca_dagua,
                total_dossies=total_dossies,
                ultimo_dossie_alvo=ultimo_dossie_alvo,
                ultimo_dossie_risco=ultimo_dossie_risco,
                yuki_episodios=yuki_episodios,
                yuki_warmup=yuki_warmup,
                yuki_peso_mlp=yuki_peso_mlp,
                yuki_top_tatica=yuki_top_tatica,
                nythral_receitas_ativas=nythral_receitas_ativas,
                nythral_execs=nythral_execs,
                nythral_taxa_ok=nythral_taxa_ok,
                nythral_top_tool=nythral_top_tool,
                labs_resumo=labs_resumo,
                labs_alertas_blue_total=labs_alertas_blue_total,
            )
        except (sqlite3.Error, OSError) as exc:
            logger.debug("[OBS-SQLITE] Erro transitório em leitura ?mode=ro: %s", exc)
            return SnapshotBancoExterno(
                estado_banco="ERRO_TRANSIENTE",
                versao_politica=self._ultimo_snapshot.versao_politica,
                total_regras_ativas=self._ultimo_snapshot.total_regras_ativas,
                max_spores_db=self._ultimo_snapshot.max_spores_db,
                total_ferramentas=self._ultimo_snapshot.total_ferramentas,
                total_epigenetica=self._ultimo_snapshot.total_epigenetica,
                soma_risco_epigenetica=self._ultimo_snapshot.soma_risco_epigenetica,
                ultimos_audits=self._ultimo_snapshot.ultimos_audits,
                marca_dagua=self._ultimo_snapshot.marca_dagua,
                total_dossies=self._ultimo_snapshot.total_dossies,
                ultimo_dossie_alvo=self._ultimo_snapshot.ultimo_dossie_alvo,
                ultimo_dossie_risco=self._ultimo_snapshot.ultimo_dossie_risco,
                yuki_episodios=self._ultimo_snapshot.yuki_episodios,
                yuki_warmup=self._ultimo_snapshot.yuki_warmup,
                yuki_peso_mlp=self._ultimo_snapshot.yuki_peso_mlp,
                yuki_top_tatica=self._ultimo_snapshot.yuki_top_tatica,
                nythral_receitas_ativas=self._ultimo_snapshot.nythral_receitas_ativas,
                nythral_execs=self._ultimo_snapshot.nythral_execs,
                nythral_taxa_ok=self._ultimo_snapshot.nythral_taxa_ok,
                nythral_top_tool=self._ultimo_snapshot.nythral_top_tool,
                labs_resumo=self._ultimo_snapshot.labs_resumo,
                labs_alertas_blue_total=self._ultimo_snapshot.labs_alertas_blue_total,
            )
        finally:
            if conn is not None:
                conn.close()

    def poll(
        self,
        agora_monotonic: Optional[float] = None,
        forcar: bool = False,
    ) -> Tuple[bool, SnapshotBancoExterno]:
        agora = float(time.monotonic() if agora_monotonic is None else agora_monotonic)
        if (
            not forcar
            and self._ultimo_stat_ts > 0.0
            and (agora - self._ultimo_stat_ts) < self.intervalo_stat_s
            and (agora - self._ultima_leitura_ts) < self.intervalo_reconciliacao_s
        ):
            return False, self._ultimo_snapshot

        self._ultimo_stat_ts = agora
        stat_sig = self._ler_assinatura_stat()
        if stat_sig is None:
            mudou = self._ultimo_snapshot.estado_banco != "AGUARDANDO_BANCO"
            self._ultima_assinatura_stat = None
            self._ultimo_snapshot = SnapshotBancoExterno(estado_banco="AGUARDANDO_BANCO")
            return mudou, self._ultimo_snapshot

        precisa_ler = (
            forcar
            or self._ultima_assinatura_stat is None
            or stat_sig != self._ultima_assinatura_stat
            or (agora - self._ultima_leitura_ts) >= self.intervalo_reconciliacao_s
        )
        if not precisa_ler:
            return False, self._ultimo_snapshot

        self._ultima_assinatura_stat = stat_sig
        self._ultima_leitura_ts = agora
        novo = self._consultar_ro_efemero()
        mudou = (
            novo.estado_banco != self._ultimo_snapshot.estado_banco
            or novo.marca_dagua != self._ultimo_snapshot.marca_dagua
        )
        self._ultimo_snapshot = novo
        return mudou, novo


# ======================================================================================
# 6. COCKPIT TUI ESTILO btop++ DA COLÔNIA HIVEMIND
# ======================================================================================

class CockpitColoniaTUI:
    """
    Cockpit operacional 4-quadrantes estilo `btop++` para o HIVEMIND:
    - Q1: Atividade da Colônia & Paranoia Epigenética (gráficos Braille 24-bit);
    - Q2: Slots individuais da Colônia Viva (`SlotSporeEstado`) & Circuit Breakers;
    - Q3: Stream unificado de Telemetria RAM + Auditoria WAL externa;
    - Q4: Mini-Terminal Soberano da MotherMind com prompt vivo e abstenção numerada.
    """

    def __init__(
        self,
        db_path: str = "hivemind.db",
        mother: Optional[Any] = None,
        colonia: Optional[Any] = None,
        telemetria: Optional[Any] = None,
        console_worker: Optional[Any] = None,
        observador_db: Optional[ObservadorSQLiteHibrido] = None,
        somente_observador: bool = False,
        fps: float = 20.0,
        habilitar_mouse: bool = True,
        modo_cor: str = "truecolor",
    ) -> None:
        self.db_path = str(db_path)
        self.mother = mother
        self.colonia = colonia
        self.telemetria = telemetria
        self.console_worker = console_worker
        self.somente_observador = bool(somente_observador)
        self.fps = max(5.0, min(30.0, float(fps)))
        self.habilitar_mouse = bool(habilitar_mouse)
        self.modo_cor = modo_cor

        self.observador_db = observador_db or ObservadorSQLiteHibrido(db_path=self.db_path)
        self._grid: Optional[CellGrid] = None
        self._parser_vt = ParserEntradaVT(esc_timeout_s=0.035)

        self._serie_atividade: Deque[float] = deque(maxlen=120)
        self._serie_paranoia: Deque[float] = deque(maxlen=120)
        self._ultima_assinatura_amostra: Optional[Tuple[Any, ...]] = None

        self._buffer_prompt: str = ""
        self._cursor_prompt: int = 0
        self._historico_comandos: List[str] = []
        self._idx_hist_cmd: int = -1
        self._scroll_q3: int = 0
        self._scroll_q4: int = 0
        self._quadrante_foco: int = 4
        self._modo_layout: str = "cockpit"  # "cockpit" (40/60 assimétrico) | "classico" (2x2)
        self._q4_expandido: bool = False
        self._mostrar_ajuda: bool = False
        self._encerrar_solicitado: bool = False
        self._vt_controles_pendentes: List[str] = []
        self._guard_ativo: Optional[TerminalRawGuard] = None
        self._descoberta_path_iniciada: bool = False
        self._thread_discovery: Optional[threading.Thread] = None
        self._preparacao_boot_lock = threading.Lock()
        self._preparacao_boot_ativa: bool = False
        self._preparacao_boot_concluida: bool = False
        self._preparacao_boot_thread: Optional[threading.Thread] = None
        self._avisos_boot_pendentes: Deque[Tuple[str, str]] = deque(maxlen=32)

        self._historico_mother: Deque[Tuple[str, str]] = deque(maxlen=400)
        self._deliberacao_ativa: Optional[Any] = None
        if self.somente_observador:
            self._historico_mother.append(
                ("INFO", "Modo Observador ativo (?mode=ro): zero escrita em hivemind.db.")
            )
            self._historico_mother.append(
                ("INFO", "Comandos RO: /ml | /lab | /logs | /status | /layout (F4) | /expand (F2) | F1")
            )
        else:
            adapter_boot = getattr(self.mother, "llm_adapter", None) if self.mother is not None else None
            adapter_plan = getattr(self.mother, "llm_adapter_planejador", None) if self.mother is not None else None
            diag_boot = getattr(adapter_boot, "ultimo_diagnostico_boot", None) if adapter_boot is not None else None
            if diag_boot is not None and getattr(diag_boot, "substituicao_automatica", False):
                self._historico_mother.append(
                    ("ALERT", f"[OLLAMA-BOOT] {diag_boot.mensagem_diagnostico}")
                )
            mod_p = str(getattr(adapter_boot, "modelo", "") or "mothermind")
            mod_pl = str(getattr(adapter_plan, "modelo", "") or "")
            tag_llm = f"Dual-Model ({mod_p} + {mod_pl})" if mod_pl else f"LLM ativo ({mod_p})"
            self._historico_mother.append(
                ("MOTHER", f"MotherMind pronta (LLM ativo). {tag_llm}")
            )
            self._historico_mother.append(
                ("INFO", "* Local/Ext: /analisar 127.0.0.1 ou <ip>")
            )
            self._historico_mother.append(
                ("INFO", "* Remoto: /analisar <ip> --ssh u@ip (versoes futuras)")
            )
            self._historico_mother.append(
                ("INFO", "* /lab /ml /logs /dossie /guia | F1 F2 F3 F4")
            )

    @property
    def _scroll_log(self) -> int:
        return self._scroll_q3

    @_scroll_log.setter
    def _scroll_log(self, valor: int) -> None:
        self._scroll_q3 = max(0, int(valor))

    @staticmethod
    def _geometria_quadrantes(
        colunas: int,
        linhas: int,
        q4_expandido: bool = False,
        modo_layout: str = "cockpit",
    ) -> Dict[int, Tuple[int, int, int, int]]:
        """
        Geometria pura única `(x, y, w, h)` para Q1..Q4 usada igualmente por render e hit-test.
        - `q4_expandido=True`: Q4 em tela cheia (`F2` / `/expand`).
        - `modo_layout="cockpit"` (padrão quando `cols >= 88` e `rows >= 18`): coluna esquerda ~40%
          empilhando Q1 (Braille + Tríade ML + Labs), Q2 (Spores) e Q3 (Telemetria limpa), e coluna
          direita ~60% em altura inteira dedicada ao Terminal Soberano Q4.
        - `modo_layout="classico"` (ou fallback em terminais compactos como `80x24`): grade 2x2
          reequilibrada (`40%` topo / `60%` base).
        """
        cols = max(20, int(colunas))
        rows = max(10, int(linhas))
        body_y = 1
        body_h = max(4, rows - 2)
        if q4_expandido:
            return {4: (0, body_y, cols, body_h)}
        usar_cockpit = str(modo_layout or "cockpit").lower() == "cockpit" and cols >= 88 and body_h >= 16
        if usar_cockpit:
            w_left = max(34, min(cols - 40, (cols * 40) // 100))
            w_right = max(20, cols - w_left)
            h_q1 = max(7, (body_h * 36) // 100)
            h_q2 = max(5, (body_h * 32) // 100)
            h_q3 = body_h - h_q1 - h_q2
            if h_q3 < 4:
                deficit = 4 - h_q3
                corte_q1 = min(deficit, max(0, h_q1 - 6))
                h_q1 -= corte_q1
                deficit -= corte_q1
                corte_q2 = min(deficit, max(0, h_q2 - 4))
                h_q2 -= corte_q2
                h_q3 = max(2, body_h - h_q1 - h_q2)
            return {
                1: (0, body_y, w_left, h_q1),
                2: (0, body_y + h_q1, w_left, h_q2),
                3: (0, body_y + h_q1 + h_q2, w_left, h_q3),
                4: (w_left, body_y, w_right, body_h),
            }
        h_top = max(2, (body_h * 40) // 100)
        h_bot = max(2, body_h - h_top)
        w_left = max(10, (cols * 46) // 100)
        w_right = max(10, cols - w_left)
        return {
            1: (0, body_y, w_left, h_top),
            2: (w_left, body_y, w_right, h_top),
            3: (0, body_y + h_top, w_left, h_bot),
            4: (w_left, body_y + h_top, w_right, h_bot),
        }

    def _alternar_layout(self, modo: Optional[str] = None) -> str:
        """Alterna entre layout `cockpit` (40/60 assimétrico) e `classico` (2x2)."""
        if modo is not None:
            m_norm = str(modo).strip().lower()
            if m_norm in ("cockpit", "assimetrico", "v2"):
                self._modo_layout = "cockpit"
            elif m_norm in ("classico", "classic", "2x2"):
                self._modo_layout = "classico"
        else:
            self._modo_layout = "classico" if self._modo_layout == "cockpit" else "cockpit"
        if self._q4_expandido:
            self._q4_expandido = False
        if self._grid is not None:
            self._grid.invalidar_front()
        rotulo = "COCKPIT (40/60 assimetrico)" if self._modo_layout == "cockpit" else "CLASSICO (2x2)"
        self._historico_mother.append(("INFO", f"[TUI-LAYOUT] Preset alterado para {rotulo}."))
        self._scroll_q4 = 0
        return self._modo_layout

    def _alternar_expandir_q4(self) -> None:
        self._q4_expandido = not self._q4_expandido
        if self._q4_expandido:
            self._quadrante_foco = 4
        if self._grid is not None:
            self._grid.invalidar_front()

    def _alternar_mouse(self) -> str:
        """Alterna captura de mouse VT SGR 1000/1006 sincronizada com `TerminalRawGuard`."""
        self.habilitar_mouse = not self.habilitar_mouse
        seq = "\033[?1000h\033[?1006h" if self.habilitar_mouse else "\033[?1006l\033[?1000l"
        if self._guard_ativo is not None and self._guard_ativo._ativo:
            self._guard_ativo.definir_mouse(self.habilitar_mouse)
        else:
            if self._guard_ativo is not None:
                self._guard_ativo.habilitar_mouse = self.habilitar_mouse
            self._vt_controles_pendentes.append(seq)
        estado = (
            "ATIVADA (clique/wheel TUI)"
            if self.habilitar_mouse
            else "DESATIVADA (selecao nativa de texto no terminal)"
        )
        self._historico_mother.append(("INFO", f"[TUI-MOUSE] Captura mouse VT {estado}."))
        self._scroll_q4 = 0
        return seq

    def drenar_controles_vt(self) -> str:
        """Retorna e limpa sequências VT pendentes (ex.: toggle de mouse F3 em modo headless)."""
        if not self._vt_controles_pendentes:
            return ""
        saida = "".join(self._vt_controles_pendentes)
        self._vt_controles_pendentes.clear()
        return saida

    def _iniciar_autodescoberta_path_async(self) -> None:
        """Dispara descoberta idempotente de ferramentas no $PATH em thread daemon sem travar boot."""
        if self.somente_observador or self.mother is None or self._descoberta_path_iniciada:
            return
        harness = getattr(self.mother, "terminal_harness", None)
        if harness is None or not hasattr(harness, "autodescobrir_ferramentas_path"):
            return
        self._descoberta_path_iniciada = True
        try:
            if hasattr(harness, "verificar_catalogo_inicial_rapido"):
                _ = harness.verificar_catalogo_inicial_rapido()
        except (sqlite3.Error, OSError, RuntimeError) as exc:
            logger.debug("[TUI-DISCOVERY] Leitura rápida de catálogo falhou: %s", exc)

        def _worker_discovery() -> None:
            try:
                harness.autodescobrir_ferramentas_path(aprender_help=True, timeout_help_s=1.5)
            except (sqlite3.Error, OSError, RuntimeError) as exc:
                logger.debug("[TUI-DISCOVERY] Autodescoberta $PATH interrompida: %s", exc)

        t_disc = threading.Thread(
            target=_worker_discovery,
            name="HivemindPathDiscovery",
            daemon=True,
        )
        self._thread_discovery = t_disc
        t_disc.start()

    def esta_preparando_boot(self) -> bool:
        """Indica se o preparo inicial de ferramentas + KV cache ainda bloqueia o prompt."""
        with self._preparacao_boot_lock:
            return self._preparacao_boot_ativa

    def _enfileirar_aviso_boot(self, tag: str, mensagem: str) -> None:
        with self._preparacao_boot_lock:
            self._avisos_boot_pendentes.append((tag, mensagem))

    def iniciar_preparacao_boot_async(self) -> bool:
        """
        Orquestra descoberta inicial do $PATH + prefill estático ReAct (KV cache) no boot,
        bloqueando digitação/envio no prompt até avisar o operador que os preparos terminaram.
        """
        if self.somente_observador or self.mother is None:
            return False
        adapter_boot = getattr(self.mother, "llm_adapter", None)
        if adapter_boot is None or not hasattr(adapter_boot, "aquecer_modelo_async"):
            self._iniciar_autodescoberta_path_async()
            return False

        with self._preparacao_boot_lock:
            if self._preparacao_boot_ativa or self._preparacao_boot_concluida:
                return False
            self._preparacao_boot_ativa = True
            self._avisos_boot_pendentes.append(
                (
                    "INFO",
                    "[BOOT] Preparando MotherMind: catalogando ferramentas e aquecendo KV cache (prompt bloqueado ate concluir)...",
                )
            )

        def _concluir_preparacao(ok: bool, msg: str) -> None:
            with self._preparacao_boot_lock:
                self._preparacao_boot_ativa = False
                self._preparacao_boot_concluida = True
                if ok:
                    self._avisos_boot_pendentes.append(
                        ("MOTHER", f"[PRONTO] {msg} Prompt liberado — pode digitar e enviar.")
                    )
                else:
                    self._avisos_boot_pendentes.append(
                        ("ALERT", f"[BOOT-AVISO] {msg} Prompt liberado.")
                    )

        def _worker_preparacao() -> None:
            try:
                self._iniciar_autodescoberta_path_async()
                t_disc = self._thread_discovery
                if t_disc is not None and t_disc.is_alive():
                    t_disc.join(timeout=8.0)

                prefill_msgs: Optional[List[Dict[str, str]]] = None
                proc = getattr(self.console_worker, "_processador", None) if self.console_worker is not None else None
                if proc is not None and hasattr(proc, "obter_system_prompt_react_estatico"):
                    try:
                        sys_estatico = str(proc.obter_system_prompt_react_estatico() or "").strip()
                        if sys_estatico:
                            prefill_msgs = [{"role": "system", "content": sys_estatico}]
                    except Exception as exc_sys:
                        logger.debug("[TUI-BOOT] Falha ao gerar prefixo ReAct para prefill: %s", exc_sys)

                concluido_cb = threading.Event()
                resultado_cb: List[Tuple[bool, str]] = []

                def _cb_done(ok: bool, msg: str) -> None:
                    resultado_cb.append((ok, msg))
                    concluido_cb.set()

                if hasattr(adapter_boot, "_resolver_timeout_warmup"):
                    base_warm_s = float(adapter_boot._resolver_timeout_warmup(bool(prefill_msgs)))
                else:
                    raw_warm_s = getattr(adapter_boot, "timeout_prefill_s", None)
                    if raw_warm_s is None:
                        raw_warm_s = getattr(adapter_boot, "timeout_segundos", 240.0)
                    base_warm_s = float(raw_warm_s if raw_warm_s is not None else 240.0)
                timeout_espera_warm = (
                    (base_warm_s + 10.0)
                    if base_warm_s >= 10.0
                    else max(base_warm_s + 10.0, 10.0)
                )

                iniciado = False
                try:
                    sig_warm = None
                    try:
                        import inspect as _insp
                        sig_warm = _insp.signature(adapter_boot.aquecer_modelo_async)
                    except (TypeError, ValueError):
                        sig_warm = None
                    aceita_prefill = (
                        sig_warm is not None
                        and (
                            "prefill_messages" in sig_warm.parameters
                            or any(p.kind == 4 for p in sig_warm.parameters.values())
                        )
                    )
                    if aceita_prefill:
                        iniciado = bool(
                            adapter_boot.aquecer_modelo_async(
                                prefill_messages=prefill_msgs,
                                callback_conclusao=_cb_done,
                            )
                        )
                    else:
                        iniciado = bool(adapter_boot.aquecer_modelo_async())
                        if iniciado:
                            aguardou_sem_prefill = (
                                bool(adapter_boot.aguardar_warmup(timeout_s=timeout_espera_warm))
                                if hasattr(adapter_boot, "aguardar_warmup")
                                else True
                            )
                            estado_sem_prefill = getattr(adapter_boot, "_warmup_sucesso", True)
                            warm_ok_sem_prefill = (
                                aguardou_sem_prefill
                                and (estado_sem_prefill is True)
                                and not bool(getattr(adapter_boot, "_fechado", False))
                            )
                            _cb_done(
                                warm_ok_sem_prefill,
                                (
                                    f"Modelo '{getattr(adapter_boot, 'modelo', 'mothermind')}' aquecido."
                                    if warm_ok_sem_prefill
                                    else f"Falha no aquecimento de '{getattr(adapter_boot, 'modelo', 'mothermind')}'."
                                ),
                            )
                except Exception as exc_warm:
                    _concluir_preparacao(False, f"Falha ao iniciar aquecimento: {exc_warm}")
                    return

                if iniciado:
                    concluido_cb.wait(timeout=timeout_espera_warm)
                    if resultado_cb:
                        _concluir_preparacao(resultado_cb[0][0], resultado_cb[0][1])
                    else:
                        _concluir_preparacao(False, "Timeout aguardando prefill de KV cache.")
                else:
                    aguardou_ok = True
                    if hasattr(adapter_boot, "esta_em_warmup") and adapter_boot.esta_em_warmup():
                        if hasattr(adapter_boot, "aguardar_warmup"):
                            aguardou_ok = bool(adapter_boot.aguardar_warmup(timeout_s=timeout_espera_warm))
                        else:
                            aguardou_ok = False
                    nome_mod_warm = getattr(adapter_boot, "modelo", "mothermind")
                    fechado_boot = bool(getattr(adapter_boot, "_fechado", False))
                    warmup_iniciado_boot = bool(getattr(adapter_boot, "_warmup_iniciado", True))
                    estado_warm = getattr(adapter_boot, "_warmup_sucesso", True)
                    warm_ok = (
                        aguardou_ok
                        and not fechado_boot
                        and warmup_iniciado_boot
                        and (estado_warm is True)
                    )
                    if warm_ok:
                        _concluir_preparacao(
                            True,
                            f"Modelo '{nome_mod_warm}' ja aquecido.",
                        )
                    elif fechado_boot:
                        _concluir_preparacao(
                            False,
                            f"Adaptador LLM '{nome_mod_warm}' fechado antes do aquecimento; prompt liberado com cautela.",
                        )
                    elif not aguardou_ok:
                        _concluir_preparacao(
                            False,
                            f"Timeout aguardando aquecimento em andamento de '{nome_mod_warm}'.",
                        )
                    else:
                        _concluir_preparacao(
                            False,
                            f"Aquecimento de '{nome_mod_warm}' falhou ou nao foi iniciado; prompt liberado com cautela.",
                        )
            except Exception as exc:
                _concluir_preparacao(False, f"Erro no preparo de boot: {exc}")

        t_prep = threading.Thread(
            target=_worker_preparacao,
            name="HivemindBootWarmup",
            daemon=True,
        )
        self._preparacao_boot_thread = t_prep
        t_prep.start()
        return True

    def _coletar_telemetria_atual(self) -> Tuple[Optional[Any], SnapshotBancoExterno, List[Any]]:
        avisos_novos: List[Tuple[str, str]] = []
        with self._preparacao_boot_lock:
            while self._avisos_boot_pendentes:
                avisos_novos.append(self._avisos_boot_pendentes.popleft())
        for tag_av, msg_av in avisos_novos:
            self._historico_mother.append((tag_av, msg_av))
            self._scroll_q4 = 0
        tel_col = self.colonia.obter_telemetria() if self.colonia is not None else None
        _, snap_db = self.observador_db.poll()
        eventos_stream = (
            self.telemetria.obter_ultimos_eventos(limite=80)
            if self.telemetria is not None and hasattr(self.telemetria, "obter_ultimos_eventos")
            else []
        )

        # Drena respostas prontas do worker assíncrono da MotherMind sem bloquear
        if self.console_worker is not None:
            for resp in self.console_worker.drenar_respostas():
                self._incorporar_resposta_mother(resp)

        # Atualiza séries Braille de forma determinística e sensível ao ciclo vivo dos Spores
        esc_snap = (
            self.mother.obter_telemetria_escudo()
            if self.mother is not None and hasattr(self.mother, "obter_telemetria_escudo")
            else None
        )
        if tel_col is not None:
            denom = max(1, int(tel_col.max_spores))
            ativ = min(1.0, float(tel_col.spores_executando) / float(denom))
            par = max(0.0, min(1.0, float(tel_col.paranoia_colonia)))
            if esc_snap is not None and (tel_col.spores_executando > 0 or getattr(esc_snap, "estado_rta", "") == "CAMPO_ATIVO"):
                par = max(par, max(0.0, min(1.0, float(getattr(esc_snap, "paranoia", 0.0)))))
            slots_sig = tuple(
                (
                    s.slot_id,
                    s.estado,
                    getattr(s, "fase_viva", ""),
                    getattr(s, "dna_curto", ""),
                    round(float(s.paranoia), 2),
                    round(float(getattr(s, "energia", 1.0)), 2),
                    getattr(s, "micro_decisao", ""),
                )
                for s in tel_col.slots_spores
            )
            ass_amostra: Tuple[Any, ...] = (
                tel_col.spores_executando,
                tel_col.concluidas,
                tel_col.falhas,
                round(par, 3),
                snap_db.marca_dagua,
                slots_sig,
                len(eventos_stream),
            )
        else:
            ativ = 0.0
            par = min(1.0, float(snap_db.soma_risco_epigenetica) / max(1.0, float(max(1, snap_db.total_epigenetica)))) if snap_db.total_epigenetica > 0 else 0.0
            if esc_snap is not None:
                par = max(par, max(0.0, min(1.0, float(getattr(esc_snap, "paranoia", 0.0)))))
            ass_amostra = (snap_db.estado_banco, snap_db.marca_dagua, round(par, 3))

        if not self._serie_atividade or ass_amostra != self._ultima_assinatura_amostra:
            self._serie_atividade.append(ativ)
            self._serie_paranoia.append(par)
            self._ultima_assinatura_amostra = ass_amostra

        return tel_col, snap_db, eventos_stream

    def _remover_streaming_heartbeat_q4(self) -> None:
        if any(tag == "STREAM_HB" for tag, _ in self._historico_mother):
            itens = [(t, m) for (t, m) in self._historico_mother if t != "STREAM_HB"]
            self._historico_mother.clear()
            self._historico_mother.extend(itens)

    def _incorporar_resposta_mother(self, resp: Any) -> None:
        eh_parcial = bool(getattr(resp, "eh_parcial", False))
        resumo_txt = str(getattr(resp, "resumo_texto", "") or "")
        detalhes = tuple(getattr(resp, "linhas_detalhe", ()) or ())
        if getattr(resp, "encerrar_ui", False):
            self._encerrar_solicitado = True
        if eh_parcial and not detalhes and (
            "raciocinando (" in resumo_txt or "elaborando resposta (" in resumo_txt
        ):
            substituiu = False
            for idx in range(len(self._historico_mother) - 1, -1, -1):
                if self._historico_mother[idx][0] == "STREAM_HB":
                    self._historico_mother[idx] = ("STREAM_HB", resumo_txt)
                    substituiu = True
                    break
            if not substituiu:
                self._historico_mother.append(("STREAM_HB", resumo_txt))
            self._scroll_q4 = 0
            return
        if not eh_parcial:
            self._remover_streaming_heartbeat_q4()
        if getattr(resp, "requer_escolha_operador", False):
            self._deliberacao_ativa = getattr(resp, "deliberacao_pendente", None)
            self._historico_mother.append(("ALERT", resumo_txt))
        else:
            if not eh_parcial:
                self._deliberacao_ativa = None
            tag_msg = "INFO" if eh_parcial else "MOTHER"
            self._historico_mother.append((tag_msg, resumo_txt))
        for linha in detalhes:
            self._historico_mother.append(("DETAIL", str(linha)))
        self._scroll_q4 = 0

    def processar_evento_entrada(self, ev: EventoEntradaTUI) -> None:
        if ev.tipo == "EOF":
            self._encerrar_solicitado = True
            return
        self._cursor_prompt = max(0, min(self._cursor_prompt, len(self._buffer_prompt)))
        if ev.tipo == "KEY":
            val = ev.valor
            if val == "CTRL_C":
                self._encerrar_solicitado = True
            elif val == "ESC":
                if self._mostrar_ajuda:
                    self._mostrar_ajuda = False
                else:
                    self._buffer_prompt = ""
                    self._cursor_prompt = 0
            elif val == "F1":
                self._mostrar_ajuda = not self._mostrar_ajuda
            elif val == "F2":
                self._alternar_expandir_q4()
            elif val == "F3":
                self._alternar_mouse()
            elif val == "F4":
                self._alternar_layout()
            elif val == "LEFT":
                if not self.esta_preparando_boot():
                    self._cursor_prompt = max(0, self._cursor_prompt - 1)
            elif val == "RIGHT":
                if not self.esta_preparando_boot():
                    self._cursor_prompt = min(len(self._buffer_prompt), self._cursor_prompt + 1)
            elif val in ("HOME", "CTRL_A"):
                if not self.esta_preparando_boot():
                    self._cursor_prompt = 0
            elif val in ("END", "CTRL_E"):
                if not self.esta_preparando_boot():
                    self._cursor_prompt = len(self._buffer_prompt)
            elif val == "BACKSPACE":
                if not self.esta_preparando_boot() and self._cursor_prompt > 0:
                    pos = self._cursor_prompt
                    self._buffer_prompt = self._buffer_prompt[: pos - 1] + self._buffer_prompt[pos:]
                    self._cursor_prompt = pos - 1
            elif val == "DELETE":
                if not self.esta_preparando_boot() and self._cursor_prompt < len(self._buffer_prompt):
                    pos = self._cursor_prompt
                    self._buffer_prompt = self._buffer_prompt[:pos] + self._buffer_prompt[pos + 1 :]
            elif val == "CTRL_K":
                if not self.esta_preparando_boot():
                    self._buffer_prompt = self._buffer_prompt[: self._cursor_prompt]
            elif val == "CTRL_W":
                if not self.esta_preparando_boot() and self._cursor_prompt > 0:
                    pos = self._cursor_prompt
                    esq = self._buffer_prompt[:pos].rstrip()
                    ult_esp = esq.rfind(" ")
                    novo_pos = 0 if ult_esp < 0 else (ult_esp + 1)
                    self._buffer_prompt = self._buffer_prompt[:novo_pos] + self._buffer_prompt[pos:]
                    self._cursor_prompt = novo_pos
            elif val == "CTRL_U":
                if not self.esta_preparando_boot():
                    self._buffer_prompt = ""
                    self._cursor_prompt = 0
            elif val == "CTRL_L":
                if self._grid is not None:
                    self._grid.invalidar_front()
            elif val == "PAGEUP":
                if self._q4_expandido or self._quadrante_foco == 4:
                    self._scroll_q4 = min(4000, self._scroll_q4 + 5)
                else:
                    self._scroll_q3 = min(4000, self._scroll_q3 + 5)
            elif val == "PAGEDOWN":
                if self._q4_expandido or self._quadrante_foco == 4:
                    self._scroll_q4 = max(0, self._scroll_q4 - 5)
                else:
                    self._scroll_q3 = max(0, self._scroll_q3 - 5)
            elif val == "UP":
                if not self.esta_preparando_boot() and self._historico_comandos:
                    if self._idx_hist_cmd < 0:
                        self._idx_hist_cmd = len(self._historico_comandos) - 1
                    elif self._idx_hist_cmd > 0:
                        self._idx_hist_cmd -= 1
                    self._buffer_prompt = self._historico_comandos[self._idx_hist_cmd]
                    self._cursor_prompt = len(self._buffer_prompt)
            elif val == "DOWN":
                if not self.esta_preparando_boot() and self._historico_comandos and self._idx_hist_cmd >= 0:
                    if self._idx_hist_cmd < len(self._historico_comandos) - 1:
                        self._idx_hist_cmd += 1
                        self._buffer_prompt = self._historico_comandos[self._idx_hist_cmd]
                    else:
                        self._idx_hist_cmd = -1
                        self._buffer_prompt = ""
                    self._cursor_prompt = len(self._buffer_prompt)
            elif val == "ENTER":
                if not self.esta_preparando_boot():
                    self._submeter_prompt_atual()
            elif val == "TAB":
                if not self._q4_expandido:
                    self._quadrante_foco = (self._quadrante_foco % 4) + 1
        elif ev.tipo == "CHAR":
            if self.esta_preparando_boot():
                return
            if ev.valor == "?" and not self._buffer_prompt:
                self._mostrar_ajuda = not self._mostrar_ajuda
            else:
                pos = self._cursor_prompt
                self._buffer_prompt = self._buffer_prompt[:pos] + ev.valor + self._buffer_prompt[pos:]
                self._cursor_prompt = pos + len(ev.valor)
        elif ev.tipo == "MOUSE":
            cols = self._grid.colunas if self._grid is not None else 120
            rows = self._grid.linhas if self._grid is not None else 40
            cx = int(ev.x) - 1
            cy = int(ev.y) - 1
            geoms = self._geometria_quadrantes(cols, rows, self._q4_expandido, self._modo_layout)
            quad_alvo: Optional[int] = None
            for q_id, (qx, qy, qw, qh) in geoms.items():
                if qx <= cx < (qx + qw) and qy <= cy < (qy + qh):
                    quad_alvo = q_id
                    break
            if ev.valor == "PRESS" and quad_alvo is not None:
                self._quadrante_foco = quad_alvo
            elif ev.valor == "WHEEL_UP":
                if self._q4_expandido or quad_alvo == 4:
                    self._scroll_q4 = min(4000, self._scroll_q4 + 3)
                elif quad_alvo == 3:
                    self._scroll_q3 = min(4000, self._scroll_q3 + 3)
            elif ev.valor == "WHEEL_DOWN":
                if self._q4_expandido or quad_alvo == 4:
                    self._scroll_q4 = max(0, self._scroll_q4 - 3)
                elif quad_alvo == 3:
                    self._scroll_q3 = max(0, self._scroll_q3 - 3)

    @staticmethod
    def _mascarar_segredos_prompt(texto: str) -> str:
        mascarado = re.sub(
            r'(--senha-ssh|--senha)\s*=\s*(?:"[^"]*"|\'[^\']*\'|[^\s"\',;]+)',
            r"\1=***",
            texto,
            flags=re.IGNORECASE,
        )
        mascarado = re.sub(
            r'(--senha-ssh|--senha)\s*(?::\s*|\s+)(?:"[^"]*"|\'[^\']*\'|[^\s"\',;]+)',
            r"\1 ***",
            mascarado,
            flags=re.IGNORECASE,
        )
        mascarado = re.sub(
            r'\b(senha|password|passphrase|passwd)\s*[:=]\s*(?:"[^"]*"|\'[^\']*\'|[^\s"\',;]+)',
            r"\1 ***",
            mascarado,
            flags=re.IGNORECASE,
        )
        mascarado = re.sub(
            r'\b(senha|password|passphrase|passwd)\s+(?!(?:arquivo|ssh|para|em|no|na|obrigatoria|nao|não|sem|correta|errada)\b)(?:"[^"]*"|\'[^\']*\'|[^\s"\',;]+)',
            r"\1 ***",
            mascarado,
            flags=re.IGNORECASE,
        )
        return mascarado

    def _submeter_prompt_atual(self) -> None:
        if self.esta_preparando_boot():
            return
        cmd = self._buffer_prompt.strip()
        self._buffer_prompt = ""
        self._cursor_prompt = 0
        self._idx_hist_cmd = -1
        if not cmd:
            return
        cmd_exib = self._mascarar_segredos_prompt(cmd)
        self._historico_comandos.append(cmd_exib)
        self._historico_mother.append(("USER", f"> {cmd_exib}"))
        self._scroll_q4 = 0

        partes_cmd = cmd.split()
        head_cmd = partes_cmd[0].lstrip("/").lower() if partes_cmd else ""
        args_cmd = partes_cmd[1:]
        low = cmd.lstrip("/").lower()

        if head_cmd in ("exit", "quit", "sair") and not args_cmd:
            self._encerrar_solicitado = True
            return
        if head_cmd in ("expand", "expandir", "full") and not args_cmd:
            self._alternar_expandir_q4()
            estado_exp = "EXPANDIDO (tela cheia)" if self._q4_expandido else "NORMAL"
            self._historico_mother.append(("INFO", f"[TUI-EXPAND] Quadrante 4 em modo {estado_exp}."))
            return
        if head_cmd in ("mouse", "selecao") and not args_cmd:
            self._alternar_mouse()
            return
        if head_cmd in ("layout", "preset"):
            self._alternar_layout(args_cmd[0] if args_cmd else None)
            return
        if head_cmd in ("clear", "limpar", "cls") and not args_cmd:
            self._historico_mother.clear()
            self._historico_mother.append(("INFO", "[TUI] Historico visual limpo (DB e Logs_Operacionais preservados)."))
            self._scroll_q4 = 0
            return

        if self.somente_observador or self.console_worker is None:
            if low in ("help", "?", "ajuda", "guia", "exemplos"):
                self._historico_mother.append(
                    (
                        "INFO",
                        "Modo Observador (?mode=ro): /help | /ml | /lab [list|status] | /logs [list|tail N] | "
                        "/especialidades | /status | /layout (F4) | /expand (F2) | /mouse (F3) | /clear | /quit",
                    )
                )
            elif low in ("especialidades", "curriculo"):
                try:
                    from Core.especialidades_catalogo import formatar_mapa_curricular
                except ImportError:
                    from especialidades_catalogo import formatar_mapa_curricular  # type: ignore
                for ln_esp in formatar_mapa_curricular().splitlines():
                    self._historico_mother.append(("INFO", ln_esp))
            elif head_cmd in ("status", "spores", "slots"):
                _, snap = self.observador_db.poll(forcar=True)
                self._historico_mother.append(
                    (
                        "INFO",
                        f"DB={snap.estado_banco} regras={snap.total_regras_ativas} "
                        f"tools={snap.total_ferramentas} epi={snap.total_epigenetica} max_spores={snap.max_spores_db}",
                    )
                )
            elif head_cmd == "ml":
                _, snap = self.observador_db.poll(forcar=True)
                self._historico_mother.append(("MOTHER", "[TRIADE-ML] Leitura ?mode=ro do banco SQLite:"))
                self._historico_mother.append(
                    (
                        "INFO",
                        f"  Yuki ML    : episodios={snap.yuki_episodios}/{snap.yuki_warmup} "
                        f"peso_mlp={snap.yuki_peso_mlp:.2f} ultima_tatica={snap.yuki_top_tatica or '-'}",
                    )
                )
                self._historico_mother.append(
                    (
                        "INFO",
                        f"  Nythral ML : ativas={snap.nythral_receitas_ativas} execs={snap.nythral_execs} "
                        f"taxa_ok={snap.nythral_taxa_ok * 100:.0f}% top_tool={snap.nythral_top_tool or '-'}",
                    )
                )
            elif head_cmd in ("lab", "labs"):
                sub_lab = args_cmd[0].lower() if args_cmd else "status"
                if sub_lab in ("start", "stop", "treinar", "train"):
                    self._historico_mother.append(
                        (
                            "ALERT",
                            "[LAB] Modo --somente-observador ativo: abra via `main.py ui` (sem --somente-observador) para iniciar ou treinar labs.",
                        )
                    )
                elif sub_lab == "list":
                    try:
                        from Core.labs_curriculo import CATALOGO_LABS_CURRICULO
                    except ImportError:
                        from labs_curriculo import CATALOGO_LABS_CURRICULO  # type: ignore
                    self._historico_mother.append(("MOTHER", "[ACADEMIA-LABS] 4 Niveis Progressivos (stdlib loopback):"))
                    for sp_lb in CATALOGO_LABS_CURRICULO:
                        self._historico_mother.append(
                            (
                                "INFO",
                                f"  N{sp_lb.nivel} {sp_lb.nome} | host={sp_lb.ip_preferido} | portas={dict(sp_lb.portas_canonicas)}",
                            )
                        )
                else:
                    _, snap = self.observador_db.poll(forcar=True)
                    self._historico_mother.append(("MOTHER", "[LAB-STATUS] Boletim read-only (?mode=ro):"))
                    res_labs = snap.labs_resumo or ((1, 0.0, 0, False, 0), (2, 0.0, 0, False, 0), (3, 0.0, 0, False, 0), (4, 0.0, 0, False, 0))
                    for nv, msc, sq, grd, ab in res_labs:
                        st_lbl = "[GRADUADO]" if grd else ("[EM_TREINO]" if msc > 0 else "[PENDENTE]")
                        self._historico_mother.append(
                            ("INFO", f"  N{nv} {st_lbl} melhor={msc:.1f}% seq={sq}/2 alertas_blue={ab}")
                        )
            elif head_cmd in ("logs", "log"):
                self._executar_logs_readonly_tui(args_cmd)
            else:
                self._historico_mother.append(
                    ("ALERT", "Modo --somente-observador ativo: execute sem essa flag para operar a MotherMind.")
                )
            return

        ok = self.console_worker.submeter(cmd)
        if not ok:
            self._historico_mother.append(
                ("ALERT", "Fila do Mini-Terminal Soberano saturada; aguarde processamento atual.")
            )

    def _executar_logs_readonly_tui(self, args_cmd: Sequence[str]) -> None:
        """Lê `Logs_Operacionais/` em modo somente leitura para `/logs` dentro do observador."""
        try:
            from Core.logger_operacional import ler_sessao_operacional, listar_sessoes_operacionais
        except ImportError:
            from logger_operacional import ler_sessao_operacional, listar_sessoes_operacionais  # type: ignore
        sub = args_cmd[0].lower() if args_cmd else "tail"
        try:
            if sub == "list":
                sessoes = listar_sessoes_operacionais()
                self._historico_mother.append(("MOTHER", f"[LOGS] {len(sessoes)} sessao(oes) recente(s):"))
                for s in sessoes[:12]:
                    self._historico_mother.append(
                        (
                            "INFO",
                            f"  {s.get('sessao_id', '?')} | modo={s.get('modo', '?')} | "
                            f"llm={s.get('modelo', '-')} | turnos={s.get('turnos', 0)}",
                        )
                    )
                if not sessoes:
                    self._historico_mother.append(("INFO", "  Nenhuma sessao gravada em Logs_Operacionais/."))
                return
            n_lin = 30
            seletor = "ultima"
            if sub in ("tail", "ultima", "show"):
                if len(args_cmd) >= 2 and args_cmd[1].isdigit():
                    n_lin = max(5, min(150, int(args_cmd[1])))
                elif len(args_cmd) >= 2:
                    seletor = args_cmd[1]
                    if len(args_cmd) >= 3 and args_cmd[2].isdigit():
                        n_lin = max(5, min(150, int(args_cmd[2])))
            elif sub.isdigit():
                n_lin = max(5, min(150, int(sub)))
            else:
                seletor = sub
            caminho, texto = ler_sessao_operacional(seletor=seletor, formato="md", linhas=n_lin)
            self._historico_mother.append(("MOTHER", f"[LOGS] {caminho.name} (ultimas {n_lin} linhas):"))
            for ln in texto.splitlines():
                self._historico_mother.append(("DETAIL", self._mascarar_segredos_prompt(ln)))
        except (FileNotFoundError, ValueError, OSError) as exc:
            self._historico_mother.append(("ALERT", f"[LOGS] {exc}"))

    def _obter_estado_lab_ativo(self) -> Dict[str, Any]:
        """Consulta estado leve do lab ativo na sessão (sem I/O pesado)."""
        proc = getattr(self.console_worker, "_processador", None) if self.console_worker is not None else None
        if proc is not None and hasattr(proc, "obter_estado_lab_sessao"):
            try:
                est = proc.obter_estado_lab_sessao()
                if isinstance(est, dict):
                    return est
            except Exception as exc:
                logger.debug("[TUI-LAB] Falha ao ler estado do lab na sessao: %s", exc)
        return {}

    def _obter_resumo_llm_header(self) -> str:
        """Retorna tag compacta do modelo LLM ativo (ex.: `7B+3B KV:85% 6.1t/s`)."""
        if self.somente_observador or self.mother is None:
            return "RO"
        adp = getattr(self.mother, "llm_adapter", None)
        adp_plan = getattr(self.mother, "llm_adapter_planejador", None)
        if adp is None:
            return "LLM:-"
        mod_p = str(getattr(adp, "modelo", "") or "7B")
        tag_p = "7B" if ("7b" in mod_p.lower() or "mothermind" in mod_p.lower()) else mod_p[:10]
        if adp_plan is not None:
            mod_pl = str(getattr(adp_plan, "modelo", "") or "3B")
            tag_pl = "3B" if "3b" in mod_pl.lower() else mod_pl[:8]
            base = f"{tag_p}+{tag_pl}"
        else:
            base = tag_p
        met = getattr(adp_plan, "ultima_metrica_inferencia", None) if adp_plan is not None else None
        if not isinstance(met, dict) or not met:
            met = getattr(adp, "ultima_metrica_inferencia", None)
        if isinstance(met, dict) and met:
            p_tok = int(met.get("prompt_eval_count", 0) or 0)
            c_tok = int(met.get("cached_tokens", 0) or 0)
            tok_s = float(met.get("tokens_por_segundo", 0.0) or 0.0)
            partes = [base]
            if p_tok > 0 and c_tok > 0:
                kv_pct = min(100, int(round((float(c_tok) / float(p_tok)) * 100.0)))
                partes.append(f"KV:{kv_pct}%")
            if tok_s > 0.0:
                partes.append(f"{tok_s:.1f}t/s")
            return " ".join(partes)
        return base

    def _desenhar_header(
        self,
        grid: CellGrid,
        tel_col: Optional[Any],
        snap_db: SnapshotBancoExterno,
    ) -> None:
        cols = grid.colunas
        grid.preencher_retangulo(0, 0, cols, 1, bg=PaletaTriade.YUKI_BAR, fg=PaletaTriade.YUKI_TEXT)

        est_lab = self._obter_estado_lab_ativo()
        lab_nv = est_lab.get("nivel_ativo")
        lab_modo = str(est_lab.get("modo", "") or "")

        if tel_col is not None:
            est_col = "PAUSADA" if tel_col.pausado else ("ATIVA" if tel_col.ativo else "PARADA")
            sp_txt = f"SPORES {tel_col.spores_executando}/{tel_col.max_spores}"
            par_txt = f"PAR {tel_col.paranoia_colonia:.2f}"
            sprt_txt = f"SPRT {tel_col.confianca_media_sprt:.2f}"
            hac_txt = "HAC:ATIVO" if tel_col.modo_contingencia_hac else "HAC:OK"
            hac_fg = PaletaTriade.MOTHER_BRIGHT if tel_col.modo_contingencia_hac else PaletaTriade.TEXT_BRIGHT
        else:
            est_col = "OBSERVADOR"
            sp_txt = f"SPORES-DB {snap_db.max_spores_db}"
            par_txt = f"EPI {snap_db.total_epigenetica}"
            sprt_txt = f"TOOLS {snap_db.total_ferramentas}"
            hac_txt = "RO"
            hac_fg = PaletaTriade.YUKI_TEXT

        llm_tag = self._obter_resumo_llm_header()
        titulo = " HIVEMIND "
        w_tit = min(len(titulo), cols)
        grid.escrever_texto(
            0, 0, titulo, fg=PaletaTriade.MOTHER_BRIGHT, bg=PaletaTriade.MOTHER_DARK, max_largura=w_tit, negrito=True
        )

        cursor_x = w_tit
        if lab_nv:
            lab_badge = f" LAB:N{lab_nv}{'*' if lab_modo == 'treino' else ''} "
            cor_lb = PaletaTriade.SEMANTIC_WARN if lab_modo == "treino" else PaletaTriade.SEMANTIC_OK
            w_lb = min(len(lab_badge), max(0, cols - cursor_x))
            if w_lb > 0:
                grid.escrever_texto(
                    cursor_x, 0, lab_badge, fg=cor_lb, bg=PaletaTriade.YUKI_BAR, max_largura=w_lb, negrito=True
                )
                cursor_x += w_lb

        preset_tag = (
            " [FULL] "
            if self._q4_expandido
            else (" [COCKPIT] " if self._modo_layout == "cockpit" else " [2x2] ")
        )
        w_preset = len(preset_tag) if cols >= 60 else 0
        larg_meio = max(0, cols - cursor_x - w_preset)

        seg_llm = f" {llm_tag} |" if llm_tag and llm_tag != "RO" else ""
        resumo = f" {est_col} |{seg_llm} {sp_txt} | {par_txt} | {sprt_txt} | DB:{snap_db.estado_banco} | {hac_txt}"
        grid.escrever_texto(
            cursor_x,
            0,
            resumo,
            fg=hac_fg,
            bg=PaletaTriade.YUKI_BAR,
            max_largura=larg_meio,
            negrito=False,
        )
        if w_preset > 0:
            grid.escrever_texto(
                cols - w_preset,
                0,
                preset_tag,
                fg=PaletaTriade.SEMANTIC_CYAN,
                bg=PaletaTriade.YUKI_BAR,
                max_largura=w_preset,
                negrito=True,
            )

    def _coletar_resumo_triade_ml(self, snap_db: SnapshotBancoExterno) -> Dict[str, Any]:
        """Lê estado ao vivo de Yuki ML e Nythral ML (fallback automático para Snapshot WAL ?mode=ro)."""
        yk_ep = snap_db.yuki_episodios
        yk_warm = max(1, snap_db.yuki_warmup)
        yk_peso = snap_db.yuki_peso_mlp
        yk_top = snap_db.yuki_top_tatica
        ny_ativas = snap_db.nythral_receitas_ativas
        ny_execs = snap_db.nythral_execs
        ny_ok = snap_db.nythral_taxa_ok
        ny_top = snap_db.nythral_top_tool
        saude_tag = "OK"

        if self.mother is not None:
            yk_ml = getattr(getattr(self.mother, "yuki", None), "ml_taticas", None)
            if yk_ml is not None and hasattr(yk_ml, "obter_resumo_status"):
                try:
                    ry = yk_ml.obter_resumo_status()
                    yk_ep = int(ry.get("episodios_reais", yk_ep) or 0)
                    yk_warm = max(1, int(ry.get("episodios_warmup", yk_warm) or 25))
                    yk_peso = float(ry.get("peso_mlp_atual", yk_peso) or 0.0)
                    sha_ok = bool(ry.get("integridade_sha256_ok", True))
                    pesos_fin = bool(ry.get("pesos_finitos", True))
                    ent_y = float(ry.get("entropia_mlp_neutra", 2.0) or 2.0)
                    if (not sha_ok) or (not pesos_fin) or (yk_ep >= 5 and ent_y < 0.70):
                        saude_tag = "CRIT"
                    elif yk_ep >= 5 and ent_y < 1.10:
                        saude_tag = "WARN"
                except Exception as exc:
                    logger.debug("[TUI-ML] Falha ao ler Yuki ML ao vivo: %s", exc)
            ny_ml = getattr(getattr(self.mother, "nythral", None), "ml_ferramentas", None)
            if ny_ml is not None and hasattr(ny_ml, "obter_resumo_status"):
                try:
                    rn = ny_ml.obter_resumo_status()
                    ny_ativas = int(rn.get("receitas_ativas", ny_ativas) or 0)
                    ny_execs = int(rn.get("total_execucoes_aprendidas", ny_execs) or 0)
                    ny_ok = float(rn.get("taxa_sucesso_global", ny_ok) or 0.0)
                    top_recs = rn.get("top_receitas") or []
                    if top_recs and isinstance(top_recs[0], dict):
                        ny_top = str(top_recs[0].get("ferramenta", ny_top) or ny_top)
                except Exception as exc:
                    logger.debug("[TUI-ML] Falha ao ler Nythral ML ao vivo: %s", exc)

        return {
            "yuki_ep": yk_ep,
            "yuki_warm": yk_warm,
            "yuki_peso": yk_peso,
            "yuki_top": yk_top,
            "nythral_ativas": ny_ativas,
            "nythral_execs": ny_execs,
            "nythral_ok": ny_ok,
            "nythral_top": ny_top,
            "saude_tag": saude_tag,
        }

    def _desenhar_q1_braille(
        self,
        grid: CellGrid,
        x: int,
        y: int,
        w: int,
        h: int,
        tel_col: Optional[Any],
        snap_db: SnapshotBancoExterno,
    ) -> None:
        borda = PaletaTriade.YUKI_ACCENT if self._quadrante_foco == 1 else PaletaTriade.YUKI_BORDER
        titulo_q1 = "1:BRAILLE · TRIADE ML · LABS" if w >= 34 else "1:ATIVIDADE & ML"
        grid.desenhar_caixa(
            x, y, w, h, titulo_q1, borda, PaletaTriade.YUKI_TEXT, PaletaTriade.VANTABLACK_PANEL
        )
        iw = max(1, w - 2)
        ih = max(1, h - 2)
        if ih < 2:
            return

        ativ_atual = self._serie_atividade[-1] if self._serie_atividade else 0.0
        par_atual = self._serie_paranoia[-1] if self._serie_paranoia else 0.0
        lat_txt = f"{tel_col.latencia_media_ms:.0f}ms" if tel_col is not None else "0ms"
        if iw < 38:
            kpi = f"Ativ:{ativ_atual * 100:.0f}% Par:{par_atual:.2f} Lat:{lat_txt} Pol:{snap_db.total_regras_ativas}"
        else:
            kpi = f"Ativ:{ativ_atual * 100:3.0f}%  Par:{par_atual:.2f}  Lat:{lat_txt}  Pol:{snap_db.total_regras_ativas}"
        grid.escrever_texto(
            x + 1, y + 1, kpi, fg=PaletaTriade.TEXT_BRIGHT, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw
        )

        # Reserva linhas inferiores para Tríade ML + Academia de Labs quando houver altura (>= 6 linhas úteis)
        linhas_rodape_ml = 4 if ih >= 7 else (3 if ih >= 5 else 0)
        altura_braille = max(0, ih - 1 - linhas_rodape_ml)
        cy = y + 2

        if altura_braille > 0:
            h_ativ = max(1, altura_braille // 2) if altura_braille >= 2 else 1
            h_par = max(0, altura_braille - h_ativ)
            linhas_ativ = RasterizadorBraille.plotar_series(iw, h_ativ, list(self._serie_atividade), 0.0, 1.0)
            for ln in linhas_ativ:
                if cy >= y + h - 1:
                    break
                grid.escrever_texto(
                    x + 1, cy, ln, fg=PaletaTriade.YUKI_ACCENT, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw
                )
                cy += 1
            if h_par > 0 and cy < y + h - 1:
                linhas_par = RasterizadorBraille.plotar_series(iw, h_par, list(self._serie_paranoia), 0.0, 1.0)
                cor_par = (
                    PaletaTriade.MOTHER_BRIGHT
                    if par_atual >= 0.70
                    else (PaletaTriade.SEMANTIC_WARN if par_atual >= 0.40 else PaletaTriade.MOTHER_CRIMSON)
                )
                for ln in linhas_par:
                    if cy >= y + h - 1:
                        break
                    grid.escrever_texto(
                        x + 1, cy, ln, fg=cor_par, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw
                    )
                    cy += 1

        if linhas_rodape_ml <= 0 or cy >= y + h - 1:
            return

        ml = self._coletar_resumo_triade_ml(snap_db)
        bar_w = 8 if iw >= 36 else 5
        if linhas_rodape_ml >= 4 and cy < y + h - 1:
            tag_s = str(ml.get("saude_tag", "OK") or "OK")
            pref_sep = f"── Triade ML [{tag_s}] "
            cor_sep = (
                PaletaTriade.MOTHER_BRIGHT
                if tag_s == "CRIT"
                else (PaletaTriade.SEMANTIC_WARN if tag_s == "WARN" else PaletaTriade.BORDER_DIM)
            )
            sep_txt = pref_sep + ("─" * max(0, iw - len(pref_sep)))
            grid.escrever_texto(
                x + 1, cy, sep_txt, fg=cor_sep, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw
            )
            cy += 1

        if cy < y + h - 1:
            frac_yk = min(1.0, float(ml["yuki_ep"]) / float(max(1, ml["yuki_warm"])))
            cor_yk = PaletaTriade.SEMANTIC_OK if ml["yuki_ep"] >= ml["yuki_warm"] else PaletaTriade.SEMANTIC_WARN
            bar_yk = _barra_progresso(frac_yk, bar_w)
            ln_yk = f"Yuki   [{bar_yk}] {ml['yuki_ep']}/{ml['yuki_warm']}ep MLP:{ml['yuki_peso'] * 100:2.0f}%"
            grid.escrever_texto(
                x + 1, cy, ln_yk, fg=cor_yk, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw
            )
            cy += 1

        if cy < y + h - 1:
            bar_ny = _barra_progresso(ml["nythral_ok"], bar_w)
            top_t = f" {ml['nythral_top']}" if ml["nythral_top"] and iw >= 38 else ""
            ln_ny = f"Nythral[{bar_ny}] {ml['nythral_ok'] * 100:3.0f}%ok {ml['nythral_ativas']}r{top_t}"
            grid.escrever_texto(
                x + 1, cy, ln_ny, fg=PaletaTriade.SEMANTIC_CYAN, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw
            )
            cy += 1

        if cy < y + h - 1:
            est_lab = self._obter_estado_lab_ativo()
            nv_ativo = est_lab.get("nivel_ativo")
            labs_r = snap_db.labs_resumo or ((1, 0.0, 0, False, 0), (2, 0.0, 0, False, 0), (3, 0.0, 0, False, 0), (4, 0.0, 0, False, 0))
            cx_lab = x + 1
            lim_x = x + 1 + iw
            lbl_lab = "Labs "
            grid.escrever_texto(
                cx_lab, cy, lbl_lab, fg=PaletaTriade.TEXT_MUTED, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=max(0, lim_x - cx_lab)
            )
            cx_lab += len(lbl_lab)
            for nv, msc, sq, grd, _ab in labs_r:
                if cx_lab >= lim_x:
                    break
                if nv == nv_ativo:
                    tok_l = f"N{nv}:ON "
                    cor_l = PaletaTriade.SEMANTIC_WARN
                elif grd:
                    tok_l = f"N{nv}:OK "
                    cor_l = PaletaTriade.SEMANTIC_OK
                elif msc > 0.0:
                    tok_l = f"N{nv}:{msc:.0f}% "
                    cor_l = PaletaTriade.SEMANTIC_WARN
                else:
                    tok_l = f"N{nv}:-- "
                    cor_l = PaletaTriade.TEXT_MUTED
                w_tok = min(len(tok_l), lim_x - cx_lab)
                grid.escrever_texto(
                    cx_lab,
                    cy,
                    tok_l,
                    fg=cor_l,
                    bg=PaletaTriade.VANTABLACK_PANEL,
                    max_largura=w_tok,
                    negrito=(grd or nv == nv_ativo),
                )
                cx_lab += w_tok
            if snap_db.labs_alertas_blue_total > 0 and (lim_x - cx_lab) >= 6:
                bt_txt = f"B:{snap_db.labs_alertas_blue_total}"
                grid.escrever_texto(
                    cx_lab,
                    cy,
                    bt_txt,
                    fg=PaletaTriade.MOTHER_BRIGHT,
                    bg=PaletaTriade.VANTABLACK_PANEL,
                    max_largura=lim_x - cx_lab,
                )

    def _desenhar_q2_slots(
        self,
        grid: CellGrid,
        x: int,
        y: int,
        w: int,
        h: int,
        tel_col: Optional[Any],
        snap_db: SnapshotBancoExterno,
    ) -> None:
        borda = PaletaTriade.YUKI_ACCENT if self._quadrante_foco == 2 else PaletaTriade.YUKI_BORDER
        grid.desenhar_caixa(
            x, y, w, h, "2:COLONIA SPORES & CB", borda, PaletaTriade.YUKI_TEXT, PaletaTriade.VANTABLACK_PANEL
        )
        iw = max(1, w - 2)
        cy = y + 1
        y_lim = y + h - 1

        if tel_col is not None:
            resumo_cb = (
                f"Fila:{tel_col.fila_pendente}/{tel_col.capacidade_fila} · "
                f"OK:{tel_col.concluidas} · Err:{tel_col.falhas} · CB:{len(tel_col.circuit_breakers_abertos)}"
            )
            cor_res = (
                PaletaTriade.MOTHER_BRIGHT
                if (tel_col.falhas > 0 or tel_col.circuit_breakers_abertos)
                else PaletaTriade.SEMANTIC_OK if tel_col.concluidas > 0 else PaletaTriade.TEXT_BRIGHT
            )
            grid.escrever_texto(
                x + 1, cy, resumo_cb, fg=cor_res, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw
            )
            cy += 1

            slots_lista = list(tel_col.slots_spores)
            slots_ativos_ou_rec: List[Any] = []
            slots_ociosos: List[Any] = []
            for s in slots_lista:
                fase_v = str(getattr(s, "fase_viva", "") or "")
                dna_s = str(getattr(s, "dna_curto", "") or "")
                eh_ocioso_puro = (
                    s.estado not in ("EXECUTANDO", "ERRO", "BLOQUEADO_POLICY", "PAUSADO")
                    and fase_v not in ("FORJA", "CAMPO", "OK", "MORTO")
                    and not dna_s
                    and not s.ferramenta
                )
                if eh_ocioso_puro:
                    slots_ociosos.append(s)
                else:
                    slots_ativos_ou_rec.append(s)

            reserva_rodape = (1 if slots_ociosos else 0) + (1 if tel_col.circuit_breakers_abertos else 0)
            espaco_sub = max(0, (y_lim - cy) - len(slots_ativos_ou_rec) - reserva_rodape)

            for slot in slots_ativos_ou_rec:
                if cy >= y_lim - reserva_rodape:
                    break
                fase_viva = str(getattr(slot, "fase_viva", "") or "")
                peso = str(getattr(slot, "peso_chassi", "") or "")
                p_lbl = {"LEVE": "L", "MEDIO": "M", "PESADO": "P"}.get(peso, "")
                dna = str(getattr(slot, "dna_curto", "") or "")
                en = float(getattr(slot, "energia", 1.0))
                par_s = float(getattr(slot, "paranoia", 0.0))
                rui_s = float(getattr(slot, "ruido", 0.0))
                mic = str(getattr(slot, "micro_decisao", "") or "")
                arq_g = str(getattr(slot, "arquivo_genoma", "") or "")

                if slot.estado == "EXECUTANDO":
                    cor_st = PaletaTriade.SEMANTIC_CYAN
                    base_b = (fase_viva[:5] if fase_viva and fase_viva != "OCIOSO" else "EXEC")
                    badge = f"{base_b}·{p_lbl}" if p_lbl else base_b
                elif fase_viva == "MORTO" or slot.estado in ("ERRO", "BLOQUEADO_POLICY"):
                    cor_st = PaletaTriade.MOTHER_BRIGHT
                    badge = "MORTO" if fase_viva == "MORTO" else slot.estado[:5]
                elif fase_viva == "OK":
                    cor_st = PaletaTriade.SEMANTIC_OK
                    badge = f"OK·{p_lbl}" if p_lbl else "OK"
                elif slot.estado == "PAUSADO":
                    cor_st = PaletaTriade.SEMANTIC_WARN
                    badge = "PAUS"
                else:
                    cor_st = PaletaTriade.YUKI_TEXT
                    badge = "OCIOSO"

                origem_n = slot.ferramenta or str(getattr(slot, "casta", "") or "spore")
                alvo_t = f"{origem_n}->{slot.alvo_recurso}" if slot.alvo_recurso else origem_n
                dna_part = f"{dna} " if dna else ""
                mic_part = f" {mic[:10]}" if (slot.estado == "EXECUTANDO" and mic) else ""
                slot_vivo_ou_retido = bool(slot.estado == "EXECUTANDO" or fase_viva in ("OK", "MORTO"))
                pode_sublinha = bool(arq_g and espaco_sub > 0 and (cy + 1) < (y_lim - reserva_rodape) and slot_vivo_ou_retido)
                gen_inline = (
                    f" [Spores_Genoma/{os.path.basename(arq_g)[:16]}]"
                    if (arq_g and slot_vivo_ou_retido and not pode_sublinha)
                    else ""
                )
                bar_en = _barra_progresso(en, 5)
                ln = (
                    f"S{slot.slot_id:02d} [{badge}] {dna_part}{alvo_t}{mic_part}{gen_inline} "
                    f"{bar_en} P={slot.confianca_sprt:.2f} {slot.ultima_latencia_ms:.0f}ms"
                )
                grid.escrever_texto(
                    x + 1, cy, ln, fg=cor_st, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw
                )
                cy += 1
                if pode_sublinha:
                    gen_base = os.path.basename(arq_g)
                    sub_ln = f"  └─ Spores_Genoma/{gen_base} Par:{par_s:.2f} Rui:{rui_s:.2f}".strip()
                    grid.escrever_texto(
                        x + 1, cy, sub_ln, fg=PaletaTriade.TEXT_MUTED, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw
                    )
                    cy += 1
                    espaco_sub -= 1

            # Agrupa todos os slots ociosos em 1 única linha limpa (preservando '[OCIOSO]')
            if slots_ociosos and cy < y_lim:
                ids_oc = [s.slot_id for s in slots_ociosos]
                faixa_id = (
                    f"S{ids_oc[0]:02d}"
                    if len(ids_oc) == 1
                    else f"S{min(ids_oc):02d}..S{max(ids_oc):02d}"
                )
                en_med = sum(float(getattr(s, "energia", 1.0)) for s in slots_ociosos) / float(len(slots_ociosos))
                sprt_med = sum(float(getattr(s, "confianca_sprt", 0.5)) for s in slots_ociosos) / float(len(slots_ociosos))
                ln_oc = (
                    f"{faixa_id} [OCIOSO] {len(slots_ociosos)}/{len(slots_lista)} dormentes · "
                    f"En:{en_med:.2f} · P={sprt_med:.2f}"
                )
                grid.escrever_texto(
                    x + 1, cy, ln_oc, fg=PaletaTriade.TEXT_MUTED, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw
                )
                cy += 1

            if cy < y_lim and tel_col.circuit_breakers_abertos:
                grid.escrever_texto(
                    x + 1,
                    cy,
                    f"CB ABERTO: {', '.join(tel_col.circuit_breakers_abertos)}",
                    fg=PaletaTriade.MOTHER_CRIMSON,
                    bg=PaletaTriade.VANTABLACK_PANEL,
                    max_largura=iw,
                    negrito=True,
                )
        else:
            cor_db = PaletaTriade.SEMANTIC_OK if snap_db.estado_banco == "OK" else PaletaTriade.SEMANTIC_WARN
            linhas_obs = [
                (cor_db, f"Banco: {snap_db.estado_banco} ({os.path.basename(self.db_path)})"),
                (PaletaTriade.YUKI_TEXT, f"Spores max: {snap_db.max_spores_db} · Policy: {snap_db.total_regras_ativas} (v{snap_db.versao_politica})"),
                (PaletaTriade.SEMANTIC_CYAN, f"ToolRegistry: {snap_db.total_ferramentas} ferramentas"),
                (PaletaTriade.YUKI_TEXT, f"Epigenetica: {snap_db.total_epigenetica} anticorpos (risco={snap_db.soma_risco_epigenetica:.2f})"),
                (
                    PaletaTriade.TEXT_BRIGHT,
                    (
                        f"Dossiês salvos: {snap_db.total_dossies} ({snap_db.ultimo_dossie_alvo} r={snap_db.ultimo_dossie_risco:.2f})"
                        if snap_db.ultimo_dossie_alvo
                        else f"Dossiês salvos: {snap_db.total_dossies}"
                    ),
                ),
            ]
            for cor_l, ln in linhas_obs:
                if cy >= y_lim:
                    break
                grid.escrever_texto(
                    x + 1, cy, ln, fg=cor_l, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw
                )
                cy += 1

    @classmethod
    def _formatar_evento_audit_wal(cls, au: Dict[str, Any]) -> Tuple[Tuple[int, int, int], str]:
        """Converte entrada de `policy_audit_log` em linha limpa humana (sem JSON cru truncado)."""
        ev_id = int(au.get("id", 0) or 0)
        acao_raw = str(au.get("acao", "AUDIT") or "AUDIT")
        acao_curta = (
            acao_raw.replace("MOTHER_AUTO_", "")
            .replace("MOTHER_DELIBERATION_", "DELIB_")
            .replace("MOTHER_", "")
            .replace("POLICY_", "POL_")
        )
        det_raw = str(au.get("detalhe", "") or "").strip()
        resumo = ""
        if det_raw.startswith("{"):
            parsed: Optional[Dict[str, Any]] = None
            try:
                obj = json.loads(det_raw)
                if isinstance(obj, dict):
                    parsed = obj
            except json.JSONDecodeError:
                parsed = None
            if parsed is not None:
                partes_p: List[str] = []
                for chave in (
                    "alvo",
                    "ferramenta",
                    "regra",
                    "tipo_acao",
                    "acao_escolhida",
                    "opcao_indice",
                    "motivo",
                    "entrada",
                    "comando",
                ):
                    val_c = parsed.get(chave)
                    if val_c not in (None, "", [], {}):
                        txt_c = str(val_c).strip()
                        if len(txt_c) > 64:
                            txt_c = txt_c[:61] + "..."
                        partes_p.append(f"op={txt_c}" if chave == "opcao_indice" else txt_c)
                        if len(partes_p) >= 2:
                            break
                resumo = " · ".join(partes_p)
            else:
                # JSON truncado em 160 chars no snapshot WAL -> extrai campos-chave sem chaves/aspas brutas
                campos_rx = re.findall(
                    r'"(?:alvo|ferramenta|regra|tipo_acao|acao_escolhida|motivo|entrada|deliberacao_id)"\s*:\s*"([^"]+)',
                    det_raw,
                )
                if campos_rx:
                    resumo = " · ".join(c.strip() for c in campos_rx[:2])
                else:
                    resumo = re.sub(r'[{}"\']+', "", det_raw).strip()
        else:
            resumo = det_raw

        resumo = cls._mascarar_segredos_prompt(resumo)
        if len(resumo) > 84:
            resumo = resumo[:81] + "..."

        if any(k in acao_raw for k in ("ABSTENTION", "DENY", "VETO", "BLOQ", "FALHA")):
            cor = PaletaTriade.MOTHER_BRIGHT
        elif any(k in acao_raw for k in ("RESOLVED", "ALLOW", "CREATE", "ENABLE")):
            cor = PaletaTriade.SEMANTIC_OK
        elif "DISPATCH" in acao_raw:
            cor = PaletaTriade.SEMANTIC_CYAN
        else:
            cor = PaletaTriade.TEXT_MUTED

        texto = f"[DB#{ev_id}] {acao_curta}: {resumo}" if resumo else f"[DB#{ev_id}] {acao_curta}"
        return cor, texto

    def _desenhar_q3_telemetria(
        self,
        grid: CellGrid,
        x: int,
        y: int,
        w: int,
        h: int,
        eventos_stream: Sequence[Any],
        snap_db: SnapshotBancoExterno,
    ) -> None:
        borda = PaletaTriade.YUKI_ACCENT if self._quadrante_foco == 3 else PaletaTriade.YUKI_BORDER
        titulo_q3 = (
            f"3:TELEMETRIA & AUDIT WAL [^{self._scroll_q3}]"
            if self._scroll_q3 > 0
            else "3:TELEMETRIA & AUDIT WAL"
        )
        grid.desenhar_caixa(
            x, y, w, h, titulo_q3, borda, PaletaTriade.YUKI_TEXT, PaletaTriade.VANTABLACK_PANEL
        )
        iw = max(1, w - 2)
        ih = max(1, h - 2)
        itens_brutos: List[Tuple[Tuple[int, int, int], str, str]] = []

        for au in reversed(snap_db.ultimos_audits):
            cor_au, txt_au = self._formatar_evento_audit_wal(au)
            chave_dedup = re.sub(r"^\[DB#\d+\]\s*", "", txt_au)
            itens_brutos.append((cor_au, txt_au, chave_dedup))

        for ev in eventos_stream:
            niv = str(getattr(getattr(ev, "nivel", None), "value", "INFO"))
            cor = PaletaTriade.YUKI_TEXT
            if niv in ("FALHA", "ABORT"):
                cor = PaletaTriade.MOTHER_BRIGHT
            elif niv in ("AVISO", "EPIGEN"):
                cor = PaletaTriade.SEMANTIC_WARN
            elif niv == "SUCESSO":
                cor = PaletaTriade.SEMANTIC_OK
            ts_short = str(getattr(ev, "timestamp", ""))[-8:]
            msg_ev = self._mascarar_segredos_prompt(str(getattr(ev, "mensagem", "")))
            itens_brutos.append((cor, f"[{ts_short}] {niv[:4]} {msg_ev}", f"{niv}:{msg_ev}"))

        # Colapsa eventos consecutivos idênticos com sufixo (xN) mantendo o ID/timestamp mais recente
        itens: List[Tuple[Tuple[int, int, int], str]] = []
        if itens_brutos:
            cur_cor, cur_txt, cur_chave = itens_brutos[0]
            cont = 1
            for cor_i, txt_i, ch_i in itens_brutos[1:]:
                if ch_i == cur_chave:
                    cur_cor, cur_txt = cor_i, txt_i
                    cont += 1
                else:
                    itens.append((cur_cor, f"{cur_txt} (x{cont})" if cont > 1 else cur_txt))
                    cur_cor, cur_txt, cur_chave = cor_i, txt_i, ch_i
                    cont = 1
            itens.append((cur_cor, f"{cur_txt} (x{cont})" if cont > 1 else cur_txt))
        else:
            itens.append((PaletaTriade.TEXT_MUTED, "Aguardando eventos da colonia ou mutacoes em hivemind.db..."))

        linhas_exp: List[Tuple[Tuple[int, int, int], str]] = []
        for cor, texto in itens:
            for sub_ln in quebrar_texto_multilinha(texto, iw):
                linhas_exp.append((cor, sub_ln))

        max_scroll = max(0, len(linhas_exp) - ih)
        if self._scroll_q3 > max_scroll:
            self._scroll_q3 = max_scroll
        fim = max(0, len(linhas_exp) - self._scroll_q3)
        ini = max(0, fim - ih)
        visiveis = linhas_exp[ini:fim]
        for idx, (cor, texto_ln) in enumerate(visiveis):
            if y + 1 + idx >= y + h - 1:
                break
            grid.escrever_texto(
                x + 1, y + 1 + idx, texto_ln, fg=cor, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw
            )

    @staticmethod
    def _estilizar_linha_q4(tag: str, txt: str, em_bloco_codigo: bool) -> Tuple[Tuple[int, int, int], bool]:
        """Define cor semântica e negrito para uma linha do Q4 preservando integridade textual."""
        s = txt.strip()
        if tag == "USER":
            return PaletaTriade.TEXT_BRIGHT, True
        if tag == "ALERT":
            return PaletaTriade.MOTHER_BRIGHT, True
        if tag == "STREAM_HB":
            return PaletaTriade.TEXT_MUTED, False
        if em_bloco_codigo or s.startswith(("```", "$ ", "python3 ", "python ", "/usr/bin/")):
            return PaletaTriade.SEMANTIC_CYAN, False
        if s.startswith(("# ", "## ", "### ")) or any(
            s.startswith(pref)
            for pref in ("[FASE ", "[CORRELACAO", "[LAB-", "[TRIADE-ML]", "[ACADEMIA-LABS]", "[DOSSIE")
        ):
            return PaletaTriade.TEXT_BRIGHT, True
        if any(tok in s for tok in ("[OK]", "[GRADUADO]", "[PRONTO]", "APROVADO")):
            return PaletaTriade.SEMANTIC_OK, True if "[PRONTO]" in s or "[GRADUADO]" in s else False
        if any(tok in s for tok in ("(Recomendado)", "[VETO]", "[SCOPE-VETO]", "[PREREQ-VETO]", "[ERRO", "CRITICO")):
            return PaletaTriade.MOTHER_BRIGHT, True
        if any(tok in s for tok in ("[AVISO]", "[REFORCO]", "[EM_TREINO]", "[BOOT]", "[SINTAXE_RECUPERADA]", "[ANTI-DUPLICATA]")):
            return PaletaTriade.SEMANTIC_WARN, False
        if tag == "MOTHER":
            return PaletaTriade.YUKI_TEXT, True
        if tag == "DETAIL":
            if s.startswith(("- ", "* ", "• ")):
                return PaletaTriade.YUKI_TEXT, False
            return PaletaTriade.TEXT_MUTED, False
        return PaletaTriade.YUKI_TEXT, False

    def _desenhar_q4_mothermind(
        self,
        grid: CellGrid,
        x: int,
        y: int,
        w: int,
        h: int,
    ) -> None:
        tem_pend = self._deliberacao_ativa is not None
        borda = (
            PaletaTriade.MOTHER_CRIMSON
            if tem_pend
            else (PaletaTriade.YUKI_ACCENT if (self._quadrante_foco == 4 or self._q4_expandido) else PaletaTriade.YUKI_BORDER)
        )
        base_tit = "4:MOTHERMIND [DELIBERACAO PENDENTE]" if tem_pend else "4:MINI-TERMINAL SOBERANO"
        sufixos: List[str] = []
        if self._q4_expandido:
            sufixos.append("FULL")
        if self._scroll_q4 > 0:
            sufixos.append(f"^{self._scroll_q4}")
        titulo = f"{base_tit} [{' '.join(sufixos)}]" if sufixos else base_tit
        cor_tit = PaletaTriade.MOTHER_BRIGHT if tem_pend else PaletaTriade.YUKI_TEXT
        grid.desenhar_caixa(x, y, w, h, titulo, borda, cor_tit, PaletaTriade.VANTABLACK_PANEL)

        iw = max(1, w - 2)
        ih = max(1, h - 2)
        if ih < 2:
            return

        # Linha de prompt fixa no rodapé interno do quadrante 4 com cursor navegável real
        y_prompt = y + h - 2
        proc_ativo = bool(self.console_worker is not None and self.console_worker.esta_processando())
        prep_boot = self.esta_preparando_boot()
        if proc_ativo:
            adapter = getattr(self.mother, "llm_adapter", None) if self.mother is not None else None
            prog = (
                adapter.obter_progresso_ativo()
                if adapter is not None and hasattr(adapter, "obter_progresso_ativo")
                else None
            )
            if isinstance(prog, tuple) and len(prog) == 2:
                elapsed_s = max(0.0, float(prog[0]))
                eval_tok = int(prog[1] or 0)
                prefixo = (
                    f"mother[{elapsed_s:.1f}s · {eval_tok}t]> "
                    if eval_tok > 0
                    else f"mother[{elapsed_s:.1f}s]> "
                )
            else:
                prefixo = "mother[...]> "
        elif prep_boot:
            prefixo = "mother[preparando KV cache... aguarde]> "
        else:
            prefixo = "mother> "

        buf = self._buffer_prompt
        cur = max(0, min(self._cursor_prompt, len(buf)))
        self._cursor_prompt = cur

        grid.preencher_retangulo(x + 1, y_prompt, iw, 1, bg=PaletaTriade.YUKI_BAR, fg=PaletaTriade.TEXT_BRIGHT)
        if prep_boot and not proc_ativo:
            texto_prompt = prefixo[-iw:] if len(prefixo) > iw else prefixo
            grid.escrever_texto(
                x + 1,
                y_prompt,
                texto_prompt,
                fg=PaletaTriade.TEXT_MUTED,
                bg=PaletaTriade.YUKI_BAR,
                max_largura=iw,
                negrito=True,
            )
        else:
            disp_buf = max(1, iw - len(prefixo) - 1)
            if len(buf) <= disp_buf:
                vis_buf = buf
                cur_vis = cur
            else:
                inicio_v = max(0, cur - disp_buf + 1)
                if inicio_v + disp_buf > len(buf):
                    inicio_v = max(0, len(buf) - disp_buf)
                vis_buf = buf[inicio_v : inicio_v + disp_buf]
                cur_vis = max(0, min(len(vis_buf), cur - inicio_v))

            if cur == len(buf):
                texto_prompt = f"{prefixo}{vis_buf}_"
                grid.escrever_texto(
                    x + 1,
                    y_prompt,
                    texto_prompt,
                    fg=PaletaTriade.TEXT_BRIGHT,
                    bg=PaletaTriade.YUKI_BAR,
                    max_largura=iw,
                    negrito=True,
                )
            else:
                texto_prompt = f"{prefixo}{vis_buf}"
                grid.escrever_texto(
                    x + 1,
                    y_prompt,
                    texto_prompt,
                    fg=PaletaTriade.TEXT_BRIGHT,
                    bg=PaletaTriade.YUKI_BAR,
                    max_largura=iw,
                    negrito=True,
                )
                cx_cur = x + 1 + len(prefixo) + cur_vis
                if (x + 1) <= cx_cur < (x + 1 + iw):
                    ch_cur = vis_buf[cur_vis] if cur_vis < len(vis_buf) else " "
                    grid.definir_celula(
                        cx_cur,
                        y_prompt,
                        ch_cur,
                        fg=PaletaTriade.VANTABLACK_BG,
                        bg=PaletaTriade.YUKI_TEXT,
                        negrito=True,
                    )

        # Histórico da conversa com word-wrap multi-linha real (zero '…') + realce semântico + scroll independente _scroll_q4
        linhas_log_disp = max(0, ih - 1)
        linhas_exp: List[Tuple[Tuple[int, int, int], bool, str]] = []
        em_codigo = False
        primeiro_item = True
        for tag, txt in self._historico_mother:
            if tag == "USER" and not primeiro_item and iw >= 12:
                linhas_exp.append((PaletaTriade.BORDER_DIM, False, "─" * min(iw, 64)))
            primeiro_item = False
            s_strip = str(txt or "").strip()
            eh_cerca = s_strip.startswith("```")
            cor, neg = self._estilizar_linha_q4(tag, str(txt or ""), em_codigo or eh_cerca)
            if eh_cerca:
                em_codigo = not em_codigo
            for sub_ln in quebrar_texto_multilinha(str(txt or ""), iw):
                linhas_exp.append((cor, neg, sub_ln))

        max_scroll = max(0, len(linhas_exp) - linhas_log_disp)
        if self._scroll_q4 > max_scroll:
            self._scroll_q4 = max_scroll
        fim = max(0, len(linhas_exp) - self._scroll_q4)
        ini = max(0, fim - linhas_log_disp)
        visiveis = linhas_exp[ini:fim]
        for idx, (cor, neg, texto_ln) in enumerate(visiveis):
            cy = y + 1 + idx
            if cy >= y_prompt:
                break
            grid.escrever_texto(
                x + 1, cy, texto_ln, fg=cor, bg=PaletaTriade.VANTABLACK_PANEL, max_largura=iw, negrito=neg
            )

    def _desenhar_modal_ajuda(self, grid: CellGrid) -> None:
        """Renderiza modal centralizado de atalhos e comandos `/` quando `F1`/`?` está ativo."""
        cols = grid.colunas
        rows = grid.linhas
        if cols < 56 or rows < 16:
            return
        mw = min(cols - 6, 78)
        linhas_modal: List[Tuple[Tuple[int, int, int], bool, str]] = [
            (PaletaTriade.TEXT_BRIGHT, True, "ATALHOS DE TECLADO"),
            (PaletaTriade.SEMANTIC_CYAN, False, "  F1 / ?          Abrir ou fechar este guia de ajuda"),
            (PaletaTriade.SEMANTIC_CYAN, False, "  F2 / /expand    Alternar Terminal Q4 em tela cheia"),
            (PaletaTriade.SEMANTIC_CYAN, False, "  F3 / /mouse     Alternar mouse VT vs selecao nativa"),
            (PaletaTriade.SEMANTIC_CYAN, False, "  F4 / /layout    Alternar preset COCKPIT (40/60) <-> 2x2"),
            (PaletaTriade.SEMANTIC_CYAN, False, "  Tab / Wheel     Trocar foco | PgUp/PgDn + Roda = Scroll Q3/Q4"),
            (PaletaTriade.SEMANTIC_CYAN, False, "  <- -> Home End  Navegar cursor | Del/Ctrl+W/Ctrl+K/Esc editar"),
            (PaletaTriade.BORDER_DIM, False, "─" * max(10, mw - 4)),
            (PaletaTriade.TEXT_BRIGHT, True, "COMANDOS DO COCKPIT"),
            (PaletaTriade.YUKI_TEXT, False, "  /analisar <ip>  Varredura externa + Web WAHH 2e (ou --ssh u@ip)"),
            (PaletaTriade.YUKI_TEXT, False, "  /lab [list|status|start N|stop|treinar N [R] [--auto-subir]]"),
            (PaletaTriade.YUKI_TEXT, False, "  /ml [status|inspect <t>|saude|checkpoints|rollback] Tríade ML"),
            (PaletaTriade.YUKI_TEXT, False, "  /logs [list | tail N | ultima]  Ler Logs_Operacionais recentes"),
            (PaletaTriade.YUKI_TEXT, False, "  /dossie [list | <id> | export]  Consultar/exportar dossies WAL"),
            (PaletaTriade.YUKI_TEXT, False, "  /clear | /status | /policy | /tools | /guia | /quit (Ctrl+C)"),
            (PaletaTriade.TEXT_MUTED, False, "Pressione ESC ou F1 para fechar."),
        ]
        mh = min(rows - 4, len(linhas_modal) + 2)
        mx = max(1, (cols - mw) // 2)
        my = max(1, (rows - mh) // 2)
        grid.desenhar_caixa(
            mx,
            my,
            mw,
            mh,
            "AJUDA · COCKPIT HIVEMIND (ESC/F1)",
            PaletaTriade.YUKI_ACCENT,
            PaletaTriade.TEXT_BRIGHT,
            PaletaTriade.YUKI_BAR,
        )
        iw = max(1, mw - 2)
        for idx, (cor_m, neg_m, txt_m) in enumerate(linhas_modal):
            cy = my + 1 + idx
            if cy >= my + mh - 1:
                break
            grid.escrever_texto(
                mx + 1, cy, txt_m, fg=cor_m, bg=PaletaTriade.YUKI_BAR, max_largura=iw, negrito=neg_m
            )

    def _desenhar_footer(self, grid: CellGrid) -> None:
        r = grid.linhas - 1
        cols = grid.colunas
        grid.preencher_retangulo(0, r, cols, 1, bg=PaletaTriade.YUKI_BAR, fg=PaletaTriade.YUKI_TEXT)
        mouse_tag = "ON" if self.habilitar_mouse else "OFF"
        if self._mostrar_ajuda:
            dica = (
                f" AJUDA: Enter | 1..4 | PgUp/Dn | F2:Full | F3:Mouse({mouse_tag}) | F4:Layout | Esc:Fechar | ^C:Sair"
                if cols >= 102
                else f" AJUDA: Enter PgUp/Dn F2:Full F3:Mouse({mouse_tag}) F4:Layout Esc ^C"
            )
        else:
            dica = (
                f" Enter:Enviar | Tab:Foco | PgUp/Dn:Scroll | F2:Full | F3:Mouse({mouse_tag}) | F4:Layout | F1:Ajuda | ^C:Sair"
                if cols >= 110
                else f" Enter Tab PgUp/Dn F2:Full F3:Mouse({mouse_tag}) F4:Layout F1:Ajuda ^C:Sair"
            )
        grid.escrever_texto(
            0, r, dica, fg=PaletaTriade.YUKI_TEXT, bg=PaletaTriade.YUKI_BAR, max_largura=max(1, cols - 1)
        )

    def renderizar_frame_em_buffer(self, colunas: int, linhas: int) -> Tuple[CellGrid, str]:
        """Ponto determinístico de renderização em RAM (usado pelo loop vivo e testes E2E)."""
        cols = max(20, int(colunas))
        rows = max(10, int(linhas))
        if self._grid is None:
            self._grid = CellGrid(cols, rows, modo_cor=self.modo_cor)
        else:
            self._grid.redimensionar(cols, rows)

        grid = self._grid
        grid.limpar(PaletaTriade.VANTABLACK_BG)
        tel_col, snap_db, eventos_stream = self._coletar_telemetria_atual()

        self._desenhar_header(grid, tel_col, snap_db)

        geoms = self._geometria_quadrantes(cols, rows, self._q4_expandido, self._modo_layout)
        if 1 in geoms:
            x1, y1, w1, h1 = geoms[1]
            self._desenhar_q1_braille(grid, x1, y1, w1, h1, tel_col, snap_db)
        if 2 in geoms:
            x2, y2, w2, h2 = geoms[2]
            self._desenhar_q2_slots(grid, x2, y2, w2, h2, tel_col, snap_db)
        if 3 in geoms:
            x3, y3, w3, h3 = geoms[3]
            self._desenhar_q3_telemetria(grid, x3, y3, w3, h3, eventos_stream, snap_db)
        if 4 in geoms:
            x4, y4, w4, h4 = geoms[4]
            self._desenhar_q4_mothermind(grid, x4, y4, w4, h4)
        if self._mostrar_ajuda:
            self._desenhar_modal_ajuda(grid)
        self._desenhar_footer(grid)

        delta = grid.commit_diff()
        controles_vt = self.drenar_controles_vt()
        if controles_vt:
            delta = controles_vt + delta
        return grid, delta

    @staticmethod
    def _stdin_eh_tty() -> bool:
        try:
            return bool(sys.stdin is not None and sys.stdin.isatty())
        except (OSError, ValueError):
            return False

    @staticmethod
    def _eh_tty_interativo() -> bool:
        try:
            return bool(
                sys.stdin is not None
                and sys.stdout is not None
                and sys.stdin.isatty()
                and sys.stdout.isatty()
            )
        except (OSError, ValueError):
            return False

    def _ler_entrada_nao_bloqueante(self, timeout_s: float) -> List[EventoEntradaTUI]:
        agora = time.monotonic()
        eventos: List[EventoEntradaTUI] = []
        if sys.platform == "win32":
            if not self._stdin_eh_tty():
                return [EventoEntradaTUI("EOF", "EOF")]
            chars: List[str] = []
            while msvcrt.kbhit():
                chars.append(msvcrt.getwch())
            if chars:
                eventos.extend(self._parser_vt.alimentar("".join(chars), agora))
            else:
                time.sleep(min(0.02, max(0.001, timeout_s)))
            eventos.extend(self._parser_vt.drenar_esc_expirado(time.monotonic()))
            return eventos

        # POSIX: selectors.DefaultSelector (EpollSelector) + os.read não-bloqueante
        try:
            fd_in = sys.stdin.fileno()
        except (OSError, ValueError):
            time.sleep(min(0.02, max(0.001, timeout_s)))
            return []
        sel = selectors.DefaultSelector()
        try:
            sel.register(fd_in, selectors.EVENT_READ)
            prontos = sel.select(timeout=max(0.001, min(0.02, timeout_s)))
            if prontos:
                bruto = os.read(fd_in, 1024)
                if not bruto:
                    eventos.append(EventoEntradaTUI("EOF", "EOF"))
                else:
                    texto_in = bruto.decode("utf-8", errors="replace")
                    eventos.extend(self._parser_vt.alimentar(texto_in, time.monotonic()))
            eventos.extend(self._parser_vt.drenar_esc_expirado(time.monotonic()))
            return eventos
        finally:
            sel.close()

    @staticmethod
    def _obter_geometria_terminal(
        colunas_fixas: Optional[int], linhas_fixas: Optional[int]
    ) -> Tuple[int, int]:
        if colunas_fixas is not None and linhas_fixas is not None:
            return max(20, int(colunas_fixas)), max(10, int(linhas_fixas))
        sz = shutil.get_terminal_size(fallback=(120, 40))
        c = int(colunas_fixas) if colunas_fixas is not None else sz.columns
        r = int(linhas_fixas) if linhas_fixas is not None else sz.lines
        return max(20, c), max(10, r)

    def executar_loop(
        self,
        max_frames_headless: Optional[int] = None,
        colunas_fixas: Optional[int] = None,
        linhas_fixas: Optional[int] = None,
    ) -> int:
        """Executa o cockpit em modo headless determinístico ou interativo 20–30 FPS."""
        if max_frames_headless is not None or not self._eh_tty_interativo():
            total = max(1, int(max_frames_headless)) if max_frames_headless is not None else 1
            cols, rows = self._obter_geometria_terminal(colunas_fixas or 120, linhas_fixas or 40)
            ultimo_grid: Optional[CellGrid] = None
            for _ in range(total):
                ultimo_grid, delta = self.renderizar_frame_em_buffer(cols, rows)
                if delta:
                    sys.stdout.write(delta)
            if ultimo_grid is not None:
                sys.stdout.write("\n")
                sys.stdout.flush()
            return 0

        periodo = 1.0 / self.fps
        if not self.somente_observador:
            self.iniciar_preparacao_boot_async()
        with TerminalRawGuard(
            habilitar_mouse=self.habilitar_mouse,
            ativar_alt_screen=True,
        ) as guard:
            self._guard_ativo = guard
            try:
                cols_ant, rows_ant = self._obter_geometria_terminal(colunas_fixas, linhas_fixas)
                while not self._encerrar_solicitado and not guard.sinal_interrupcao_recebido():
                    t0 = time.monotonic()

                    cols_now, rows_now = self._obter_geometria_terminal(colunas_fixas, linhas_fixas)
                    if guard.consumir_sinal_resize() or (cols_now, rows_now) != (cols_ant, rows_ant):
                        cols_ant, rows_ant = cols_now, rows_now
                        if self._grid is not None:
                            self._grid.redimensionar(cols_now, rows_now)

                    _, delta = self.renderizar_frame_em_buffer(cols_now, rows_now)
                    if delta:
                        sys.stdout.write(delta)
                        sys.stdout.flush()

                    restante = periodo - (time.monotonic() - t0)
                    evs = self._ler_entrada_nao_bloqueante(max(0.005, restante))
                    for ev in evs:
                        self.processar_evento_entrada(ev)

                    sobra = periodo - (time.monotonic() - t0)
                    if sobra > 0.002 and not self._encerrar_solicitado:
                        time.sleep(min(0.02, sobra))
            finally:
                self._guard_ativo = None
                proc_fin = (
                    getattr(self.console_worker, "_processador", None)
                    if self.console_worker is not None
                    else None
                )
                if proc_fin is not None and hasattr(proc_fin, "encerrar_lab_ativo"):
                    try:
                        proc_fin.encerrar_lab_ativo()
                    except Exception as exc_lab:
                        logger.debug("[TUI-LOOP] Falha ao encerrar lab ativo no teardown: %s", exc_lab)
                t_disc = self._thread_discovery
                if t_disc is not None and t_disc.is_alive():
                    t_disc.join(timeout=0.5)
                t_prep = self._preparacao_boot_thread
                if t_prep is not None and t_prep.is_alive():
                    t_prep.join(timeout=0.5)

        return 0
