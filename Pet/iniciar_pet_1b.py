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
VELOCIDADE_PADRAO = "2"


def main() -> None:
    script_desktop = os.path.join(DIR_PET, "pet_desktop.py")
    if not os.path.isfile(script_desktop):
        sys.stderr.write(f"[-] ERRO: 'pet_desktop.py' não encontrado em {DIR_PET}\n")
        sys.exit(1)

    dir_trabalho = DIR_PET
    foto = FOTO_PADRAO
    if not os.path.isfile(foto):
        sys.stderr.write(f"[-] ERRO: Imagem do pet não encontrada em: {foto}\n")
        sys.exit(1)

    cmd = [
        sys.executable,
        script_desktop,
        "--foto",
        foto,
        "--nome",
        NOME_PADRAO,
        "--modelo",
        MODELO_PADRAO,
        "--velocidade",
        VELOCIDADE_PADRAO,
    ]

    print("=" * 68)
    print("  HIVEMIND — PET SENTINELA SIMBIONTE (MODO 1B ULTRALEVE)")
    print(f"  • Modelo LLM : {MODELO_PADRAO} (Ollama em loopback local)")
    print(f"  • Sentinela  : {NOME_PADRAO}")
    print(f"  • Imagem     : {os.path.basename(foto)}")
    print(f"  • Velocidade : {VELOCIDADE_PADRAO} px/frame")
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
