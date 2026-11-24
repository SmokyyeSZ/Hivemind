"""
========================================================================================
HIVEMIND — LAUNCHER DO PET SENTINELA SIMBIONTE (OLLAMA + PIXEL ART)
Arquivo: pet_launcher.py (Raiz do repositório HIVEMIND)
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

USO:
  python pet_launcher.py --foto pet_fungo.jpg --nome Cordy --modelo llama3
========================================================================================
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys

# Adiciona a raiz ao path de importação
DIR_ATUAL = os.path.abspath(os.path.dirname(__file__))
RAIZ_PROJETO = os.path.abspath(os.path.join(DIR_ATUAL, "..")) if os.path.basename(DIR_ATUAL) == "Pet" else DIR_ATUAL
if RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, RAIZ_PROJETO)
if DIR_ATUAL not in sys.path:
    sys.path.insert(0, DIR_ATUAL)

from Core.ollama_adapter import OllamaAdapter
from Pet.pet_terminal import PetTerminal, RenderizadorPixelArt


def main() -> None:
    parser = argparse.ArgumentParser(
        description="HIVEMIND — Pet Terminal Simbionte em Pixel Art Truecolor 24-bit alimentado por Ollama"
    )
    parser.add_argument("--foto", required=True, help="Caminho do arquivo de imagem do pet (JPG/PNG)")
    parser.add_argument("--nome", required=True, help="Nome de batismo do Pet Simbionte")
    parser.add_argument("--modelo", default="mothermind", help="Nome do modelo local no Ollama (default: mothermind)")
    parser.add_argument(
        "--endpoint",
        default="http://127.0.0.1:11434",
        help="Endpoint REST local do Ollama (default: http://127.0.0.1:11434)",
    )
    parser.add_argument("--largura", type=int, default=52, help="Largura da renderização em caracteres (default: 52)")
    parser.add_argument("--altura", type=int, default=26, help="Altura da renderização em linhas (default: 26)")
    parser.add_argument(
        "--threshold-fundo",
        type=float,
        default=30.0,
        help="Limiar de distância euclidiana RGB para remoção do fundo escuro (default: 30.0)",
    )
    parser.add_argument(
        "--db",
        default="hivemind.db",
        help="Caminho do banco SQLite para auditoria forense das deliberações (default: hivemind.db)",
    )
    parser.add_argument(
        "--sem-auditoria",
        action="store_true",
        help="Desativa a gravação de auditoria em historico_llm_inferencia",
    )

    args = parser.parse_args()

    # 1. Validação de Dependência: Pillow
    if importlib.util.find_spec("PIL") is None:
        sys.stderr.write(
            "[-] ERRO CRÍTICO DE AMBIENTE: O módulo 'Pillow' não está instalado.\n"
            "Em ambiente air-gapped, instale a wheel localmente através do comando:\n"
            "  pip install Pillow --no-index --find-links /caminho/para/pasta_wheels\n"
        )
        sys.exit(1)

    # 2. Validação da Imagem
    if not os.path.isabs(args.foto):
        for cand in [args.foto, os.path.join(DIR_ATUAL, args.foto), os.path.join(RAIZ_PROJETO, args.foto)]:
            if os.path.isfile(cand):
                args.foto = cand
                break

    if not os.path.isfile(args.foto):
        sys.stderr.write(f"[-] ERRO: Arquivo de imagem não encontrado em: '{args.foto}'\n")
        sys.exit(1)

    # 3. Inicialização do Adaptador Ollama
    caminho_db = None
    if not args.sem_auditoria:
        if args.db and not os.path.isabs(args.db):
            cand_db = os.path.join(RAIZ_PROJETO, args.db)
            caminho_db = cand_db if os.path.isfile(cand_db) else args.db
        else:
            caminho_db = args.db
    adapter = OllamaAdapter(
        endpoint_url=args.endpoint,
        modelo=args.modelo,
        timeout_segundos=60.0,
        db_path=caminho_db,
    )
    try:
        # 4. Verificação de Prontidão Real (/api/tags + seleção automática de modelo)
        pront_ollama = adapter.verificar_prontidao_boot()
        if not pront_ollama.disponivel:
            sys.stderr.write(
                f"[-] ERRO (Fail-Fast): {pront_ollama.mensagem_diagnostico}\n"
                "Certifique-se de que o Ollama está em execução no host e possui modelos instalados.\n"
                "Comandos de validação:\n"
                "  ollama list\n"
                f"  ollama run {args.modelo}\n"
            )
            sys.exit(4)
        if pront_ollama.modelo_ativo:
            adapter.modelo = pront_ollama.modelo_ativo
        if pront_ollama.substituicao_automatica:
            sys.stderr.write(f"[!] [OLLAMA-BOOT] {pront_ollama.mensagem_diagnostico}\n")

        # 5. Pipeline de Renderização Pixel Art
        try:
            renderizador = RenderizadorPixelArt(
                caminho_imagem=args.foto,
                largura=args.largura,
                altura=args.altura,
                threshold_fundo=args.threshold_fundo,
            )
        except Exception as exc:
            sys.stderr.write(f"[-] ERRO ao processar imagem pixel art: {exc}\n")
            sys.exit(1)

        # 6. Inicialização do Terminal Interativo
        pet = PetTerminal(
            renderizador=renderizador,
            adapter_ollama=adapter,
            nome_pet=args.nome,
        )

        pet.iniciar()
    finally:
        adapter.fechar()


if __name__ == "__main__":
    main()
