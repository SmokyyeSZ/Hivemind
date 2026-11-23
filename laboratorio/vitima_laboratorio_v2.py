# vitima_laboratorio_v2.py
# Versão com threading importado para suporte a injeção Python 3.12+
"""
vitima_laboratorio_v2.py — Processo Alvo Controlado para Validação de Hot-Swap (DSU) Inter-Processo.
HIVEMIND — FACOM/UFU.

Este processo emula um serviço de firewall contínuo em execução.
No Degrau 3B, a função decisao_firewall() sofrerá mutação dinâmica de co_consts
via injeção de bytecode na Python C API (PyGILState_Ensure + PyRun_SimpleString).
"""

import threading  # ← ADIÇÃO: inicializa PyEval_InitThreads no CPython para estabilidade do GIL em threads externas
import os
import sys
import time


def decisao_firewall() -> str:
    """Função alvo da assimilação em memória. Estado inicial: BLOQUEADO."""
    return "BLOQUEADO"


def main() -> None:
    pid = os.getpid()
    pid_file = "vitima_v2.pid"
    
    # Registra PID em arquivo para suporte à descoberta automática do assimilador
    try:
        with open(pid_file, "w", encoding="utf-8") as f:
            f.write(str(pid))
    except Exception as exc:
        sys.stderr.write(f"[VÍTIMA] Aviso ao gravar {pid_file}: {exc}\n")

    print(f"[VÍTIMA] PID: {pid} | Aguardando assimilação...", flush=True)

    resultado = decisao_firewall()
    try:
        while True:
            resultado = decisao_firewall()
            print(f"[FIREWALL] Pacote 10.0.0.1 -> {resultado}", flush=True)
            time.sleep(1.0)
    except KeyboardInterrupt:
        print(f"[VÍTIMA] Encerrando. Estado final: {resultado}", flush=True)
        try:
            if os.path.exists(pid_file):
                os.remove(pid_file)
        except Exception as exc_rm:
            sys.stderr.write(f"[VÍTIMA] Aviso ao remover {pid_file}: {exc_rm}\n")
        sys.exit(0)


if __name__ == "__main__":
    main()
