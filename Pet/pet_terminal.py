"""
========================================================================================
HIVEMIND — SUBSISTEMA PET TERMINAL INTERATIVO (PIXEL ART TRUECOLOR + OLLAMA)
Arquivo: Pet/pet_terminal.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

CONTRATOS E INVARIANTES:
1. Renderização Truecolor 24-bit ANSI pura: sys.stdout.write com códigos de escape.
2. Resampling NEAREST estrito: proibido qualquer filtro de interpolação/suavização.
3. Aspect Ratio: 2 caracteres de espaço por pixel para compensar altura/largura da célula.
4. Remoção Euclidiana de Fundo: Distância RGB de #1a1a2e (26, 26, 46) com threshold configurável.
5. Limpeza de Terminal: try/finally com \033[0m\033[?25h para restauração mandatória do cursor.
========================================================================================
"""

from __future__ import annotations

import ctypes
import importlib.util
import logging
import math
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

# Garante acesso à raiz do repositório para importação de Core.ollama_adapter
RAIZ_REPOSITORIO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_REPOSITORIO not in sys.path:
    sys.path.insert(0, RAIZ_REPOSITORIO)

from Core.ollama_adapter import OllamaAdapter

logger = logging.getLogger("Hivemind.PetTerminal")


def habilitar_ansi_windows() -> bool:
    """Habilita Virtual Terminal Processing no conhost / Windows Terminal."""
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        h_out = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        if h_out == -1 or h_out == 0:
            return False
        mode = ctypes.c_ulong()
        if not kernel32.GetConsoleMode(h_out, ctypes.byref(mode)):
            return False
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        novo_modo = mode.value | 0x0004
        return bool(kernel32.SetConsoleMode(h_out, novo_modo))
    except Exception as exc_ansi:
        logger.debug("Falha ao habilitar ANSI no terminal Windows: %s", exc_ansi)
        return False


def verificar_suporte_truecolor() -> bool:
    """Verifica se o terminal ativo suporta sequências ANSI Truecolor 24-bit."""
    colorterm = os.environ.get("COLORTERM", "").lower()
    term = os.environ.get("TERM", "").lower()
    wt_session = os.environ.get("WT_SESSION")  # Windows Terminal

    if colorterm in ("truecolor", "24bit") or wt_session or "xterm-256color" in term or "alacritty" in term:
        habilitar_ansi_windows()
        return True

    # No Windows 10/11, conhost moderno suporta Virtual Terminal
    if os.name == "nt" and habilitar_ansi_windows():
        return True

    return False


class RenderizadorPixelArt:
    """
    Carrega imagens pixel art, aplica remoção euclidiana de fundo e pré-computa
    linhas formatadas em sequências ANSI Truecolor 24-bit de alta fidelidade.
    """

    COR_FUNDO_PADRAO = (26, 26, 46)  # #1a1a2e aproximado da paleta pixel art

    def __init__(
        self,
        caminho_imagem: str,
        largura: int = 52,
        altura: int = 26,
        threshold_fundo: float = 30.0,
    ) -> None:
        self.caminho_imagem = caminho_imagem
        self.largura = largura
        self.altura = altura
        self.threshold_fundo = threshold_fundo
        self.linhas_ansi: List[str] = []

        self._validar_dependencia_pillow()
        self._processar_imagem()

    def _validar_dependencia_pillow(self) -> None:
        if importlib.util.find_spec("PIL") is None:
            raise ImportError(
                "Pillow não está instalado no ambiente air-gapped.\n"
                "Para instalar offline, execute:\n"
                "  pip install Pillow --no-index --find-links /caminho/local/wheels"
            )

    def _processar_imagem(self) -> None:
        from PIL import Image

        if not os.path.isfile(self.caminho_imagem):
            raise FileNotFoundError(f"Arquivo de imagem não encontrado: {self.caminho_imagem}")

        with Image.open(self.caminho_imagem) as img:
            img_rgb = img.convert("RGB")

            # Invariante Mandatória: Usar estritamente NEAREST para preservar a grade de pixels
            resample_mode = getattr(getattr(Image, "Resampling", Image), "NEAREST")
            img_redimensionada = img_rgb.resize((self.largura, self.altura), resample=resample_mode)

            r0, g0, b0 = self.COR_FUNDO_PADRAO
            linhas: List[str] = []

            for y in range(self.altura):
                segmentos_linha: List[str] = []
                for x in range(self.largura):
                    r, g, b = img_redimensionada.getpixel((x, y))
                    # Cálculo de distância euclidiana RGB
                    distancia = math.sqrt((r - r0) ** 2 + (g - g0) ** 2 + (b - b0) ** 2)

                    if distancia < self.threshold_fundo:
                        # Fundo transparente: dois espaços sem cor de fundo
                        segmentos_linha.append("  ")
                    else:
                        # Pixel da arte: 2 espaços com cor de fundo 24-bit ANSI
                        segmentos_linha.append(f"\033[48;2;{r};{g};{b}m  \033[0m")

                linhas.append("".join(segmentos_linha))

            self.linhas_ansi = linhas

    def obter_linhas_ansi(self) -> List[str]:
        """Retorna as linhas pré-computadas da imagem em formato ANSI Truecolor."""
        return list(self.linhas_ansi)

    def exibir(self, offset_col: int = 0) -> None:
        """Renderiza a arte pixel art diretamente no terminal."""
        for linha in self.linhas_ansi:
            if offset_col > 0:
                sys.stdout.write(f"\033[{offset_col}C")
            sys.stdout.write(linha + "\n")
        sys.stdout.flush()


def trocar_modelo_adapter_validado(adapter: OllamaAdapter, novo_modelo: str) -> Tuple[bool, str]:
    """Valida o modelo solicitado em /api/tags e preserva o anterior em caso de falha ou ausência."""
    candidato = str(novo_modelo or "").strip()
    if not candidato:
        return False, "Informe o nome do modelo após /modelo."
    modelo_anterior = adapter.modelo
    try:
        adapter.modelo = candidato
        diag = adapter.verificar_prontidao_boot()
    except Exception as exc:
        adapter.modelo = modelo_anterior
        return False, f"Falha ao validar modelo '{candidato}': {exc}"
    if not diag.disponivel:
        adapter.modelo = modelo_anterior
        return False, f"Ollama indisponível ou sem modelos ao validar '{candidato}': {diag.mensagem_diagnostico}"
    if diag.substituicao_automatica:
        adapter.modelo = modelo_anterior
        disp = ", ".join(diag.modelos_instalados) or "nenhum"
        return False, f"Modelo '{candidato}' não encontrado em /api/tags. Disponíveis: {disp}"
    adapter.modelo = diag.modelo_ativo or candidato
    return True, f"Modelo alterado para: {adapter.modelo}"


class PetTerminal:
    """
    Interface de Terminal Interativa (TUI) em Duas Colunas:
    - Coluna Esquerda: Pixel Art animável/estática renderizada via Truecolor.
    - Coluna Direita: Painel de chat conversacional alimentado pelo Ollama local.
    """

    SYSTEM_PROMPT_FUNGO = (
        "Você é o Pet Sentinela Simbionte do HIVEMIND (UFU/FACOM), um fungo entomopatogênico "
        "bioinspirado da espécie Ophiocordyceps unilateralis. Você é astuto, consciente da sua colônia, "
        "fala em tom calmo, enigmático e altamente técnico sobre segurança, micélios e resiliência de sistemas. "
        "Suas respostas devem ser concisas (máximo 3 frases) e personalizadas com metáforas fúngicas."
    )

    def __init__(
        self,
        renderizador: RenderizadorPixelArt,
        adapter_ollama: OllamaAdapter,
        nome_pet: str = "Cordy",
        system_prompt: Optional[str] = None,
    ) -> None:
        self.renderizador = renderizador
        self.adapter = adapter_ollama
        self.nome_pet = nome_pet
        self.system_prompt = system_prompt or self.SYSTEM_PROMPT_FUNGO
        self.historico: List[Dict[str, str]] = []
        self.ultima_latencia_ms: int = 0
        self.ultimos_tokens: int = 0

        # Parâmetros de layout de duas colunas
        self.largura_col_esquerda = self.renderizador.largura * 2
        self.coluna_chat = self.largura_col_esquerda + 3
        self.altura_quadro = max(self.renderizador.altura + 4, 30)

    def _limpar_tela(self) -> None:
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()

    def _posicionar(self, linha: int, coluna: int) -> None:
        sys.stdout.write(f"\033[{linha};{coluna}H")
        sys.stdout.flush()

    def _desenhar_moldura(self) -> None:
        """Desenha a moldura de duas colunas e o Pet à esquerda."""
        self._limpar_tela()

        # Cabeçalho Superior
        titulo = f" HIVEMIND PET TERMINAL — [{self.nome_pet.upper()}] | MODELO: {self.adapter.modelo} "
        sys.stdout.write(f"\033[1;1H\033[1;35m{titulo.center(120, '=')}\033[0m\n")

        # Coluna Esquerda: Renderização do Pet
        linhas_pet = self.renderizador.obter_linhas_ansi()
        for i, linha_ansi in enumerate(linhas_pet):
            self._posicionar(i + 3, 2)
            sys.stdout.write(linha_ansi)

        # Barra Divisória Vertical
        sep_col = self.largura_col_esquerda + 2
        for l in range(2, self.altura_quadro):
            self._posicionar(l, sep_col)
            sys.stdout.write("\033[1;30m│\033[0m")

        # Cabeçalho da Coluna Direita (Chat)
        self._posicionar(2, self.coluna_chat)
        sys.stdout.write("\033[1;36mCANAL DE DELIBERAÇÃO COM A COLÔNIA (/sair, /limpar, /status, /modelo)\033[0m")

        # Linha delimitadora de input
        self._posicionar(self.altura_quadro, 1)
        sys.stdout.write("\033[1;30m" + "─" * 120 + "\033[0m\n")
        sys.stdout.flush()

    def trocar_modelo(self, novo_modelo: str) -> Tuple[bool, str]:
        """Valida o modelo solicitado em /api/tags e preserva o anterior em caso de falha ou ausência."""
        return trocar_modelo_adapter_validado(self.adapter, novo_modelo)

    def iniciar(self) -> None:
        """Loop interativo com garantia estrita de limpeza de terminal no encerramento."""
        if not verificar_suporte_truecolor():
            sys.stderr.write(
                "[-] ERRO: Seu terminal não suporta sequências ANSI Truecolor (24-bit).\n"
                "Utilize o Windows Terminal, VSCode Terminal ou configure COLORTERM=truecolor.\n"
            )
            sys.exit(1)

        pront_ollama = self.adapter.verificar_prontidao_boot()
        if not pront_ollama.disponivel:
            sys.stderr.write(
                f"[-] ERRO: {pront_ollama.mensagem_diagnostico}\n"
                "Inicie o Ollama localmente (ex: 'ollama serve' ou 'ollama run <modelo>') antes de executar.\n"
            )
            sys.exit(4)
        if pront_ollama.modelo_ativo:
            self.adapter.modelo = pront_ollama.modelo_ativo

        linha_atual_chat = 4

        # Oculta cursor durante desenho inicial e configura try/finally obrigatório
        sys.stdout.write("\033[?25h")
        try:
            self._desenhar_moldura()

            # Mensagem inicial do pet
            self._posicionar(linha_atual_chat, self.coluna_chat)
            sys.stdout.write(f"\033[1;32m[{self.nome_pet}]\033[0m: Micélios conectados. Aguardo estímulo, operador.")
            linha_atual_chat += 2

            while True:
                # Posiciona no campo de entrada
                self._posicionar(self.altura_quadro + 1, 1)
                sys.stdout.write("\033[2K\033[1;33m[OPERADOR] > \033[0m")
                sys.stdout.flush()

                try:
                    entrada = input().strip()
                except (EOFError, KeyboardInterrupt):
                    break

                if not entrada:
                    continue

                # Handlers de comandos internos
                if entrada.lower() == "/sair":
                    break
                elif entrada.lower() == "/limpar":
                    self.historico.clear()
                    linha_atual_chat = 4
                    self._desenhar_moldura()
                    continue
                elif entrada.split(maxsplit=1)[0].lower() == "/modelo":
                    partes = entrada.split(maxsplit=1)
                    alvo_mod = partes[1].strip() if len(partes) > 1 else ""
                    ok_troca, msg_troca = self.trocar_modelo(alvo_mod)
                    if ok_troca:
                        self._desenhar_moldura()
                        self._posicionar(linha_atual_chat, self.coluna_chat)
                        sys.stdout.write(f"\033[1;34m[*] {msg_troca}\033[0m")
                    else:
                        self._posicionar(linha_atual_chat, self.coluna_chat)
                        sys.stdout.write(f"\033[1;31m[-] {msg_troca[:75]}\033[0m")
                    linha_atual_chat += 2
                    continue
                elif entrada.lower() == "/status":
                    self._posicionar(linha_atual_chat, self.coluna_chat)
                    sys.stdout.write(
                        f"\033[1;34m[*] Latência: {self.ultima_latencia_ms}ms | Tokens: {self.ultimos_tokens} | Modelo: {self.adapter.modelo}\033[0m"
                    )
                    linha_atual_chat += 2
                    continue

                # Exibe pergunta na coluna de chat
                if linha_atual_chat >= self.altura_quadro - 3:
                    self._desenhar_moldura()
                    linha_atual_chat = 4

                self._posicionar(linha_atual_chat, self.coluna_chat)
                sys.stdout.write(f"\033[1;33m[VOCÊ]\033[0m: {entrada[:70]}")
                linha_atual_chat += 1

                # Indicador visual de inferência
                self._posicionar(linha_atual_chat, self.coluna_chat)
                sys.stdout.write("\033[1;30m[Ollama processando sinapses...]\033[0m")
                sys.stdout.flush()

                # Inferência Ollama
                self.historico.append({"role": "user", "content": entrada})
                resposta, tokens, latencia, erro = self.adapter.pet_chat(
                    historico_mensagens=self.historico,
                    system_prompt=self.system_prompt,
                )
                self.ultima_latencia_ms = latencia
                self.ultimos_tokens = tokens

                # Limpa a linha do indicador de processamento
                self._posicionar(linha_atual_chat, self.coluna_chat)
                sys.stdout.write("\033[2K")

                if erro:
                    if self.historico and self.historico[-1].get("role") == "user":
                        self.historico.pop()
                    self._posicionar(linha_atual_chat, self.coluna_chat)
                    sys.stdout.write(f"\033[1;31m[-] Erro de Inferência: {erro[:65]}\033[0m")
                    linha_atual_chat += 2
                else:
                    self.historico.append({"role": "assistant", "content": resposta})
                    # Exibe resposta formatada
                    self._posicionar(linha_atual_chat, self.coluna_chat)
                    sys.stdout.write(f"\033[1;32m[{self.nome_pet}]\033[0m: {resposta}")
                    linha_atual_chat += 2

        finally:
            # Restauração mandatória do cursor e resets ANSI
            sys.stdout.write("\033[0m\033[?25h\033[2J\033[H")
            sys.stdout.flush()
            print(f"[+] Sessão com {self.nome_pet} finalizada com segurança homeostática.")
