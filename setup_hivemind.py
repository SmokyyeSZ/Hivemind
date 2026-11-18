"""
========================================================================================
HIVEMIND — ALIAS DE SETUP (setup_hivemind.py -> setup_mothermind.py)
========================================================================================
"""

import os
import sys

DIR_ATUAL = os.path.abspath(os.path.dirname(__file__))
if DIR_ATUAL not in sys.path:
    sys.path.insert(0, DIR_ATUAL)

script_oficial = os.path.join(DIR_ATUAL, "scripts", "setup_mothermind.py")
if not os.path.isfile(script_oficial):
    script_oficial = os.path.join(DIR_ATUAL, "setup_mothermind.py")

if os.path.isfile(script_oficial):
    with open(script_oficial, "r", encoding="utf-8") as f:
        code = f.read()
    exec(compile(code, script_oficial, "exec"))
else:
    print(f"[-] Erro: Script oficial não localizado em {script_oficial}")
    sys.exit(1)
