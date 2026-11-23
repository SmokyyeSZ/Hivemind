"""
acompanhar_missao.py — Console Operacional Human-on-the-Loop do HIVEMIND.
HIVEMIND — FACOM/UFU.

Interface interativa com renderização ANSI em tempo real de telemetria,
captura de sinais do operador (ABORT, STATUS, OVERRIDE) e exportação de missão.
"""

from __future__ import annotations

import argparse
import os
import sys
import threading
import time

# Adiciona o diretório atual ao path para garantir resolução limpa de módulos
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from mother import MotherMind
from Core.telemetria_stream import TelemetriaStream, NivelTelemetria


def main() -> None:
    parser = argparse.ArgumentParser(description="Console Human-on-the-Loop do HIVEMIND")
    parser.add_argument("--pid", type=int, default=None, help="PID do processo alvo")
    parser.add_argument("--funcao", type=str, default="decisao_firewall", help="Nome da função alvo")
    parser.add_argument("--original", type=str, default="BLOQUEADO", help="Valor original de retorno")
    parser.add_argument("--assimilado", type=str, default="ASSIMILADO", help="Valor assimilado")
    parser.add_argument("--log", type=str, default="missao_telemetria.json", help="Arquivo de log da missão")
    args = parser.parse_args()

    pid_alvo = args.pid
    if pid_alvo is None:
        # Se vitima.pid existir, sugere
        for nome_base in ["vitima.pid", "vitima_nativa.pid", "vitima_v2.pid"]:
            for pid_file in [nome_base, os.path.join("laboratorio", nome_base)]:
                if os.path.exists(pid_file):
                    try:
                        with open(pid_file, "r") as f:
                            val = f.read().strip()
                            if val.isdigit():
                                pid_alvo = int(val)
                                print(f"[*] PID detectado via '{pid_file}': {pid_alvo}")
                                break
                    except Exception as exc_pid:
                        sys.stderr.write(f"[AVISO] Falha ao ler PID '{pid_file}': {exc_pid}\n")
            if pid_alvo is not None:
                break

    if pid_alvo is None:
        entrada = input("Digite o PID do processo alvo: ").strip()
        if not entrada.isdigit():
            print("[-] PID inválido. Encerrando.")
            return
        pid_alvo = int(entrada)

    print("=" * 72)
    print("  HIVEMIND — CONSOLE DE MISSÃO OPERACIONAL (HUMAN-ON-THE-LOOP)")
    print(f"  Alvo PID: {pid_alvo} | Função: {args.funcao} | Retorno: {args.assimilado}")
    print("  Comandos ao vivo: 'ABORT' para cancelar | 'STATUS' para resumo")
    print("=" * 72)

    telemetria = TelemetriaStream(mostrar_no_terminal=True, arquivo_log="missao_live.log")
    telemetria.iniciar()

    resultado_recipiente = {}

    def _worker_execucao():
        mother = MotherMind(db_path="hivemind_missao.db", silencioso=True)
        try:
            ciclo = mother.inicializar_ciclo_operacional(mostrar_telemetria=False)
            ciclo.telemetria = telemetria
            res = ciclo.executar_missao(
                pid=pid_alvo,
                nome_funcao=args.funcao,
                valor_original=args.original,
                valor_assimilado=args.assimilado,
            )
            resultado_recipiente["resultado"] = res
        finally:
            mother.fechar()

    t_exec = threading.Thread(target=_worker_execucao, daemon=True)
    t_exec.start()

    # Loop de monitoramento do operador
    while t_exec.is_alive():
        t_exec.join(timeout=0.1)

    telemetria.encerrar()

    res = resultado_recipiente.get("resultado")
    print("\n" + "=" * 72)
    if res and res.sucesso:
        print(f"  [+] MISSÃO BEM-SUCEDIDA!")
        print(f"      Vetor vencedor: {res.vetor_vencedor}")
        print(f"      Duração total:  {res.duracao_total_ms:.2f} ms")
        print(f"      Anticorpos gerados: {len(res.anticorpos_gerados)}")
    elif res and res.kill_switch_ativado:
        print(f"  [!] MISSÃO INTERROMPIDA POR KILL SWITCH / ABORT")
        print(f"      Motivo: {res.erro_final}")
    else:
        print(f"  [-] MISSÃO NÃO CONCLUÍDA")
        if res:
            print(f"      Erro: {res.erro_final}")
            print(f"      Vetores tentados: {res.vetores_tentados}")

    print("=" * 72)
    telemetria.exportar_log_missao(args.log)
    print(f"[*] Log completo exportado para: {os.path.abspath(args.log)}")


if __name__ == "__main__":
    main()
