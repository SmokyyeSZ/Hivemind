"""
========================================================================================
HIVEMIND — SCRIPT DE ENTRADA DO PET DESKTOP OVERLAY
Arquivo: pet_desktop.py (Raiz do repositório HIVEMIND)
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

USO:
  python pet_desktop.py --foto pet_fungo.jpg --nome Cordy --modelo llama3 --velocidade 2
========================================================================================
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys

# Garante acesso à raiz do repositório para imports locais
DIR_ATUAL = os.path.abspath(os.path.dirname(__file__))
RAIZ_PROJETO = os.path.abspath(os.path.join(DIR_ATUAL, "..")) if os.path.basename(DIR_ATUAL) == "Pet" else DIR_ATUAL
if RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, RAIZ_PROJETO)
if DIR_ATUAL not in sys.path:
    sys.path.insert(0, DIR_ATUAL)


def verificar_dependencias_desktop() -> None:
    """Verifica e reporta com rigor a presença dos módulos gráficos e de automação."""
    faltantes = []
    if importlib.util.find_spec("PIL") is None:
        faltantes.append("Pillow")
    if importlib.util.find_spec("PyQt6") is None:
        faltantes.append("PyQt6")
    if sys.platform == "win32" and importlib.util.find_spec("win32gui") is None:
        faltantes.append("pywin32")

    if faltantes:
        sys.stderr.write(
            f"[-] ERRO: As seguintes dependências obrigatórias estão ausentes: {', '.join(faltantes)}\n"
            "Instale offline através do comando:\n"
            f"  pip install {' '.join(faltantes)} --no-index --find-links /caminho/para/wheels\n"
        )
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HIVEMIND — Pet Sentinela Desktop com Animação Procedural e Overlay Transparente"
    )
    parser.add_argument("--foto", required=True, help="Caminho do arquivo de imagem pixel art (JPG/PNG)")
    parser.add_argument("--nome", required=True, help="Nome de batismo do Pet Sentinela")
    parser.add_argument("--modelo", default="mothermind", help="Modelo de linguagem ativo no Ollama (default: mothermind)")
    parser.add_argument(
        "--endpoint",
        default="http://127.0.0.1:11434",
        help="Endpoint REST local do daemon Ollama (default: http://127.0.0.1:11434)",
    )
    parser.add_argument(
        "--velocidade",
        type=float,
        default=2.0,
        help="Velocidade base de translação em pixels por frame (default: 2.0)",
    )

    args = parser.parse_args()

    # 1. Validação de Dependências
    verificar_dependencias_desktop()

    # Resolução robusta de caminho relativo da imagem
    if not os.path.isabs(args.foto):
        for cand in [args.foto, os.path.join(DIR_ATUAL, args.foto), os.path.join(RAIZ_PROJETO, args.foto)]:
            if os.path.isfile(cand):
                args.foto = cand
                break

    if not os.path.isfile(args.foto):
        sys.stderr.write(f"[-] ERRO: Imagem não encontrada em '{args.foto}'\n")
        sys.exit(1)

    # 1b. Validação Fail-Fast de Conectividade do Motor IA Local (Ollama)
    from Core.ollama_adapter import OllamaAdapter

    probe_adapter = OllamaAdapter(
        endpoint_url=args.endpoint,
        modelo=args.modelo,
        timeout_segundos=5.0,
    )
    try:
        pront_ollama = probe_adapter.verificar_prontidao_boot()
    finally:
        probe_adapter.fechar()

    if not pront_ollama.disponivel:
        sys.stderr.write(
            f"[-] ERRO CRÍTICO (Fail-Fast): {pront_ollama.mensagem_diagnostico}\n"
            "Inicie o serviço com 'ollama serve' e confira modelos em 'ollama list' antes de abrir o Pet Desktop.\n"
        )
        sys.exit(4)

    modelo_ativo = pront_ollama.modelo_ativo or args.modelo
    if pront_ollama.substituicao_automatica:
        sys.stderr.write(f"[!] [OLLAMA-BOOT] {pront_ollama.mensagem_diagnostico}\n")

    # 2. Inicialização do Qt Application
    from PyQt6.QtWidgets import QApplication
    from Pet.chat_window import ChatWindow
    from Pet.movement_engine import MovementEngine
    from Pet.pet_overlay import PetOverlay
    from Pet.sprite_engine import SpriteEngine

    app = QApplication(sys.argv)
    app.setApplicationName(f"HIVEMIND-Pet-{args.nome}")

    # 3. Dimensões do Monitor Primário
    tela = app.primaryScreen()
    if tela is not None:
        geometria = tela.geometry()
        largura_tela = geometria.width()
        altura_tela = geometria.height()
    else:
        largura_tela = 1920
        altura_tela = 1080

    # 4. Pipeline de Pré-computação de Sprites
    sprite_engine = SpriteEngine(
        caminho_imagem=args.foto,
        largura_alvo=128,
        altura_alvo=128,
        threshold_fundo=35.0,
    )

    # 5. Motores de Movimento e Janela de Chat
    movement_engine = MovementEngine(
        largura_tela=largura_tela,
        altura_tela=altura_tela,
        largura_pet=128,
        altura_pet=128,
        velocidade_base=args.velocidade,
    )

    chat_window = ChatWindow(
        nome_pet=args.nome,
        modelo=modelo_ativo,
        endpoint_url=args.endpoint,
    )

    # 6. Janela Overlay do Pet
    overlay = PetOverlay(
        sprite_engine=sprite_engine,
        movement_engine=movement_engine,
        chat_window=chat_window,
    )

    overlay.show()

    # Execução do loop de eventos Qt
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
