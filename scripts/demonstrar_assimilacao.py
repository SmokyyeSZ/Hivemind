"""
demonstrar_assimilacao.py — Demonstração Interativa do Degrau 1 de Assimilação Inter-Processo.
HIVEMIND — FACOM/UFU.

Roteiro de demonstração executável para apresentação à banca e ao laboratório.
Executa o hot-swap não destrutivo do Degrau 1 validando a sobrevivência do processo alvo.
"""

import os
import sys
import time

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from Skills.assimilador_externo import AssimiladorExterno


def main() -> None:
    if sys.platform != "win32":
        sys.stderr.write("[-] ERRO: demonstrar_assimilacao.py requer Windows x64 (Win32 MMU).\n")
        sys.exit(1)

    print("=" * 75)
    print(" HIVEMIND — ASSIMILAÇÃO INTER-PROCESSO (DEGRAU 1: CONTROLE & W^X)")
    print(" Laboratório de Sistemas Distribuídos e Segurança — FACOM/UFU")
    print("=" * 75)

    assimilador = AssimiladorExterno()

    # Passo 1: Verificar se vitima_laboratorio.py está rodando
    pid_vitima = assimilador.localizar_pid("vitima_laboratorio")

    if not pid_vitima:
        print("\n[HIVEMIND] Processo vítima não detectado.")
        print("[HIVEMIND] Inicie a vítima em outro terminal: python laboratorio/vitima_laboratorio.py")
        print("[HIVEMIND] Pressione Enter quando o processo vítima estiver em execução...", end="")
        try:
            input()
        except EOFError as exc_eof:
            sys.stderr.write(f"[AVISO] Stdin fechado ({exc_eof}); prosseguindo auto-detecção.\n")
        pid_vitima = assimilador.localizar_pid("vitima_laboratorio")

    if not pid_vitima:
        # Permite entrada manual do PID caso a detecção heurística seja restrita pelo SO
        print("[HIVEMIND] Auto-detecção não localizou o PID automaticamente.")
        entrada = input("[HIVEMIND] Digite manualmente o PID exibido no terminal da vítima: ").strip()
        if entrada.isdigit():
            pid_vitima = int(entrada)
        else:
            print("[ERRO] PID inválido fornecido. Abortando demonstração.")
            sys.exit(1)

    print(f"\n[HIVEMIND] Alvo detectado com sucesso!")
    print(f"[HIVEMIND] PID da Vítima: {pid_vitima}")
    print("[HIVEMIND] Preparando injeção de Shadow Page com política W^X estrita...")

    bytecode = assimilador.construir_bytecode_degrau1()
    print(f"[HIVEMIND] Bytecode x86_64 a injetar: {bytecode.hex(' ')} (tamanho: {len(bytecode)} bytes)")
    print("[HIVEMIND] Executando ciclo DSU via DriverMMUWin32...")

    tempo_inicio = time.time()
    resultado = assimilador.assimilar(pid=pid_vitima, bytecode=bytecode)
    tempo_total = (time.time() - tempo_inicio) * 1000

    print("\n" + "-" * 75)
    print(" RELATÓRIO DE TELEMETRIA DO HOT-SWAP (DEGRAU 1)")
    print("-" * 75)
    print(f" Status da Operação        : {'SUCESSO' if resultado.sucesso else 'FALHA'}")
    print(f" PID do Alvo               : {resultado.pid_alvo}")
    print(f" Endereço da Shadow Page   : {hex(resultado.endereco_shadow_page)}")
    print(f" Bytes Transmitidos (WPM)  : {resultado.bytes_escritos} bytes")
    print(f" Latência do Ciclo MMU     : {tempo_total:.2f} ms")
    if resultado.erro:
        print(f" Mensagem de Erro          : {resultado.erro}")
    print("-" * 75)

    if resultado.sucesso:
        print("\n[HIVEMIND] Observe o terminal da vítima:")
        print("           O processo vítima continua imprimindo pacotes sem interrupção nem crash.")
        print("[HIVEMIND] Degrau 1 concluído. O processo sobreviveu à injeção.")
        print("[HIVEMIND] Degrau 3 (trampoline + redirecionamento de função) é o próximo passo.")
    else:
        print(f"\n[ERRO] Ocorreu uma falha durante o hot-swap: {resultado.erro}")
        sys.exit(1)


if __name__ == "__main__":
    main()
