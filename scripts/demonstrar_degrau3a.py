"""
demonstrar_degrau3a.py — Demonstração Interativa do Hot-Swap com Trampoline (Degrau 3A).
HIVEMIND — FACOM/UFU.

Roteiro de demonstração executável para apresentação à banca e ao laboratório.
Redireciona a função nativa decisao_firewall() para retornar 'ASSIMILADO' sem reiniciar o processo.
"""

import ctypes
import ctypes.wintypes as wintypes
import os
import sys
import time

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from Skills.assimilador_nativo import AssimiladorNativo
from Core.native_resolver_win32 import NativeResolverWin32


def main() -> None:
    if sys.platform != "win32":
        sys.stderr.write("[-] ERRO: demonstrar_degrau3a.py requer Windows x64 (Win32 MMU).\n")
        sys.exit(1)

    print("=" * 80)
    print(" HIVEMIND — HOT-SWAP NATIVO COM TRAMPOLINE (DEGRAU 3A: REDIRECIONAMENTO)")
    print(" Laboratório de Sistemas Distribuídos e Segurança — FACOM/UFU")
    print("=" * 80)

    pid_file = "vitima_nativa.pid"
    if not os.path.exists(pid_file):
        # HIVEMIND-BUG4-FIX: Correção de NameError (diretorio_raiz -> ROOT_DIR)
        cand_lab = os.path.join(ROOT_DIR, "laboratorio", "vitima_nativa.pid")
        if os.path.exists(cand_lab):
            pid_file = cand_lab

    resolver = NativeResolverWin32()

    # Passo 1: Verificar se vitima_nativa.pid existe e está ativo
    simbolo = None
    if os.path.exists(pid_file):
        try:
            simbolo = resolver.resolver_por_arquivo_pid(pid_file)
        except Exception:
            simbolo = None

    if not simbolo:
        print("\n[HIVEMIND] Processo 'vitima_nativa.exe' não detectado via arquivo de controle.")
        print("[HIVEMIND] Siga as etapas abaixo para preparar o alvo:")
        print("           1. Se necessário, compile: laboratorio\\compilar_vitima.bat")
        print("           2. Em outro terminal, execute: laboratorio\\vitima_nativa.exe")
        print("[HIVEMIND] Pressione Enter quando a vitima estiver em execucao...", end="")
        try:
            input()
        except EOFError as exc_eof:
            sys.stderr.write(f"[AVISO] Stdin fechado ({exc_eof}); prosseguindo.\n")

        if os.path.exists(pid_file):
            try:
                simbolo = resolver.resolver_por_arquivo_pid(pid_file)
            except Exception:
                simbolo = None

    if not simbolo:
        print("\n[HIVEMIND] Auto-descoberta via 'vitima_nativa.pid' nao obteve resposta.")
        pid_in = input("[HIVEMIND] Digite o PID da vitima nativa: ").strip()
        addr_in = input("[HIVEMIND] Digite o endereco da funcao (ex: 0x7ff6...): ").strip()
        if pid_in.isdigit() and addr_in:
            from Core.symbol_resolver_base import SimboloResolvido
            simbolo = SimboloResolvido(
                nome_funcao="decisao_firewall",
                pid_alvo=int(pid_in),
                endereco_virtual=int(addr_in, 16),
                tamanho_modulo=0,
                mecanismo="manual",
            )
        else:
            print("[ERRO] Parametros invalidos. Abortando.")
            sys.exit(1)

    print(f"\n[HIVEMIND] Alvo Nativo Identificado:")
    print(f"           PID Alvo             : {simbolo.pid_alvo}")
    print(f"           Função Alvo          : {simbolo.nome_funcao} @ {hex(simbolo.endereco_virtual)}")
    print(f"           Mecanismo Resolução  : {simbolo.mecanismo}")

    # Leitura dos bytes ANTES do patch
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    k32.ReadProcessMemory.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    h_proc = k32.OpenProcess(0x0010 | 0x0400, False, simbolo.pid_alvo)
    bytes_antes = (ctypes.c_char * 16)()
    lidos = ctypes.c_size_t()
    if h_proc:
        k32.ReadProcessMemory(h_proc, ctypes.c_void_p(simbolo.endereco_virtual), bytes_antes, 16, ctypes.byref(lidos))
        k32.CloseHandle(h_proc)

    print(f"           Opcodes Originais    : {bytes_antes.raw[:8].hex(' ')} ...")

    print("\n[HIVEMIND] Iniciando ciclo de Hot-Swap (Trampoline + Janela Atômica de Patch)...")
    assimilador = AssimiladorNativo(resolver=resolver)

    inicio = time.time()
    resultado = assimilador.assimilar_nativo(
        pid=simbolo.pid_alvo,
        string_assimilada="ASSIMILADO",
        caminho_pid_file=pid_file,
    )
    latencia_ms = (time.time() - inicio) * 1000

    # Leitura dos bytes DEPOIS do patch
    bytes_depois = (ctypes.c_char * 16)()
    h_proc = k32.OpenProcess(0x0010 | 0x0400, False, simbolo.pid_alvo)
    if h_proc:
        k32.ReadProcessMemory(h_proc, ctypes.c_void_p(simbolo.endereco_virtual), bytes_depois, 16, ctypes.byref(lidos))
        k32.CloseHandle(h_proc)

    print("\n" + "-" * 80)
    print(" RELATÓRIO DE TELEMETRIA DO HOT-SWAP NATIVO (DEGRAU 3A)")
    print("-" * 80)
    print(f" Status da Operação        : {'SUCESSO' if resultado.sucesso else 'FALHA'}")
    print(f" PID do Alvo               : {resultado.pid_alvo}")
    print(f" Endereço da Shadow Page   : {hex(resultado.endereco_shadow_page)}")
    print(f" Bytes do JMP Escrito      : {bytes_depois.raw[:resultado.bytes_escritos].hex(' ')}")
    print(f" Bytes Modificados         : {resultado.bytes_escritos} bytes")
    print(f" Latência do Patch Atômico : {latencia_ms:.2f} ms")
    if resultado.erro:
        print(f" Mensagem de Erro          : {resultado.erro}")
    print("-" * 80)

    if resultado.sucesso:
        print("\n[HIVEMIND] Verificação no Terminal da Vítima Nativa:")
        print("           Observe a transição em tempo real:")
        print("           [VÍTIMA NATIVA] Pacote 10.0.0.1 -> BLOQUEADO  (antes do patch)")
        print("           [VÍTIMA NATIVA] Pacote 10.0.0.1 -> ASSIMILADO (após o patch)")
        print("\n[HIVEMIND] Degrau 3A validado com êxito! O processo nativo sobreviveu e sua lógica")
        print("           foi reprogramada dinamicamente via inline hook e trampoline.")
    else:
        print(f"\n[ERRO] Falha durante a assimilação: {resultado.erro}")
        sys.exit(1)


if __name__ == "__main__":
    main()
