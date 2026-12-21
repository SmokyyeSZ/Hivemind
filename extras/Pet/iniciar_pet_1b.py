"""
========================================================================================
HIVEMIND — INICIALIZADOR DIRETO DO PET SENTINELA (LLAMA 3.2 1B ULTRALEVE)
Arquivo: iniciar_pet_1b.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Executa o Pet Desktop com o modelo leve llama3.2:1b (inferência ágil em CPU).
Uso simples:
    python iniciar_pet_1b.py
========================================================================================
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

DIR_ATUAL = os.path.abspath(os.path.dirname(__file__))
if os.path.basename(DIR_ATUAL) == "Pet":
    DIR_PET = DIR_ATUAL
else:
    candidato_pet = os.path.join(DIR_ATUAL, "Pet")
    if os.path.isdir(candidato_pet):
        DIR_PET = candidato_pet
    else:
        candidato_sub = os.path.join(DIR_ATUAL, "Hivemind", "Hivemind", "Pet")
        DIR_PET = candidato_sub if os.path.isdir(candidato_sub) else DIR_ATUAL

FOTO_PADRAO = os.path.join(DIR_PET, "pet_fungo.jpg")
MODELO_PADRAO = "llama3.2:1b"
NOME_PADRAO = "Cordy"
ENDPOINT_PADRAO = "http://127.0.0.1:11434"
VELOCIDADE_PADRAO = "2"


def _construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="HIVEMIND — Inicializador do Pet Sentinela (Modo 1B Ultraleve)"
    )
    parser.add_argument(
        "--foto",
        default=FOTO_PADRAO,
        help=f"Caminho da imagem do pet (default: {os.path.basename(FOTO_PADRAO)})",
    )
    parser.add_argument(
        "--nome",
        default=NOME_PADRAO,
        help=f"Nome de batismo do Pet Sentinela (default: {NOME_PADRAO})",
    )
    parser.add_argument(
        "--modelo",
        default=MODELO_PADRAO,
        help=f"Modelo de linguagem no Ollama (default: {MODELO_PADRAO})",
    )
    parser.add_argument(
        "--endpoint",
        default=ENDPOINT_PADRAO,
        help=f"Endpoint REST local do Ollama (default: {ENDPOINT_PADRAO})",
    )
    parser.add_argument(
        "--velocidade",
        type=float,
        default=float(VELOCIDADE_PADRAO),
        help=f"Velocidade base de translação em px/frame (default: {VELOCIDADE_PADRAO})",
    )
    return parser


def _resolver_foto(caminho: str) -> str:
    if os.path.isabs(caminho):
        return caminho
    raiz = os.path.abspath(os.path.join(DIR_PET, ".."))
    for cand in (caminho, os.path.join(DIR_PET, caminho), os.path.join(raiz, caminho)):
        if os.path.isfile(cand):
            return os.path.abspath(cand)
    return caminho


def main() -> None:
    args = _construir_parser().parse_args()

    script_desktop = os.path.join(DIR_PET, "pet_desktop.py")
    if not os.path.isfile(script_desktop):
        sys.stderr.write(f"[-] ERRO: 'pet_desktop.py' não encontrado em {DIR_PET}\n")
        sys.exit(1)

    dir_trabalho = DIR_PET
    foto = _resolver_foto(str(args.foto))
    if not os.path.isfile(foto):
        sys.stderr.write(f"[-] ERRO: Imagem do pet não encontrada em: {foto}\n")
        sys.exit(1)

    velocidade_str = str(int(args.velocidade) if float(args.velocidade).is_integer() else args.velocidade)
    cmd = [
        sys.executable,
        script_desktop,
        "--foto",
        foto,
        "--nome",
        str(args.nome),
        "--modelo",
        str(args.modelo),
        "--endpoint",
        str(args.endpoint),
        "--velocidade",
        velocidade_str,
    ]

    print("=" * 68)
    print("  HIVEMIND — PET SENTINELA SIMBIONTE (MODO 1B ULTRALEVE)")
    print(f"  • Modelo LLM : {args.modelo} ({args.endpoint})")
    print(f"  • Sentinela  : {args.nome}")
    print(f"  • Imagem     : {os.path.basename(foto)}")
    print(f"  • Velocidade : {velocidade_str} px/frame")
    print("=" * 68)
    print("[*] Inicializando Pet na área de trabalho...")

    try:
        resultado = subprocess.run(cmd, cwd=dir_trabalho)
        sys.exit(resultado.returncode)
    except KeyboardInterrupt:
        print("\n[*] Pet encerrado pelo operador.")
        sys.exit(0)


if __name__ == "__main__":
    main()
