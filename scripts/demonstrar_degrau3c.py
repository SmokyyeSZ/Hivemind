"""
demonstrar_degrau3c.py — Demonstração Completa do Degrau 3C (Pattern Scan AOB + Assimilação).
HIVEMIND — FACOM/UFU.

Fluxo:
1. Localiza vitima_sem_simbolos.exe por --pid, via psapi.EnumProcesses ou spawn controlado.
2. Comprova que NativeResolverWin32 falha com SymbolNotFoundError (sem exports PE).
3. Localiza decisao_firewall() via PatternScannerWin32 / HivemindResolver (pattern_scan).
4. Inspeciona bytes do prólogo antes do patch via ReadProcessMemory.
5. Assimila via AssimiladorNativo(resolver=HivemindResolver()) sem alterar AssimiladorNativo.
6. Valida bytes pós-patch, sobrevivência (STILL_ACTIVE=259) e transição BLOQUEADO -> ASSIMILADO.
"""

import argparse
import ctypes
import ctypes.wintypes as wintypes
import logging
import os
import subprocess
import sys
import time
from typing import Optional

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from Core.hivemind_resolver import CatalogoAssinaturas, HivemindResolver
from Core.native_resolver_win32 import NativeResolverWin32
from Core.pattern_scanner_win32 import PatternScannerWin32
from Core.symbol_resolver_base import SymbolNotFoundError
from Skills.assimilador_nativo import AssimiladorNativo

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
STILL_ACTIVE = 259

if sys.platform == "win32":
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)

    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE

    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    kernel32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,
        ctypes.c_ulonglong,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.ReadProcessMemory.restype = wintypes.BOOL

    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL

    psapi.EnumProcesses.argtypes = [
        ctypes.POINTER(wintypes.DWORD),
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    psapi.EnumProcesses.restype = wintypes.BOOL

    psapi.GetModuleBaseNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.HMODULE,
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    psapi.GetModuleBaseNameW.restype = wintypes.DWORD
else:
    kernel32 = None
    psapi = None


def encontrar_pid_por_nome(nome_executavel: str) -> Optional[int]:
    """Localiza o PID do primeiro processo ativo cujo executável corresponde ao nome."""
    if kernel32 is None or psapi is None:
        return None
    max_pids = 4096
    pids_arr = (wintypes.DWORD * max_pids)()
    bytes_ret = wintypes.DWORD(0)

    if not psapi.EnumProcesses(pids_arr, ctypes.sizeof(pids_arr), ctypes.byref(bytes_ret)):
        return None

    total = bytes_ret.value // ctypes.sizeof(wintypes.DWORD)
    alvo_lower = nome_executavel.lower()
    buf_nome = ctypes.create_unicode_buffer(260)

    for i in range(total):
        pid = int(pids_arr[i])
        if pid == 0:
            continue
        h_proc = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not h_proc:
            continue
        try:
            tam = psapi.GetModuleBaseNameW(h_proc, None, buf_nome, 260)
            if tam > 0 and buf_nome.value.lower() == alvo_lower:
                return pid
        finally:
            kernel32.CloseHandle(h_proc)

    return None


def ler_bytes_remotos(pid: int, endereco: int, tamanho: int) -> bytes:
    """Lê 'tamanho' bytes no espaço de endereçamento do PID via ReadProcessMemory."""
    if kernel32 is None:
        return b""
    h_proc = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not h_proc:
        return b""
    try:
        buf = ctypes.create_string_buffer(tamanho)
        lidos = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(h_proc, endereco, buf, tamanho, ctypes.byref(lidos))
        return buf.raw[: lidos.value] if ok else b""
    finally:
        kernel32.CloseHandle(h_proc)


def verificar_processo_vivo(pid: int) -> tuple[bool, int]:
    """Consulta GetExitCodeProcess retornando (esta_ativo, exit_code)."""
    if kernel32 is None:
        return False, -1
    h_proc = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION, False, pid)
    if not h_proc:
        return False, -1
    try:
        exit_code = wintypes.DWORD(0)
        ok = kernel32.GetExitCodeProcess(h_proc, ctypes.byref(exit_code))
        if not ok:
            return False, -1
        return exit_code.value == STILL_ACTIVE, int(exit_code.value)
    finally:
        kernel32.CloseHandle(h_proc)


def executar_demonstracao(pid_arg: Optional[int], padrao_override: Optional[str]) -> int:
    """Executa o roteiro completo de validação do Degrau 3C."""
    nome_alvo = "vitima_sem_simbolos.exe"
    proc_filho: Optional[subprocess.Popen[str]] = None

    pid = pid_arg or encontrar_pid_por_nome(nome_alvo)
    if pid is None:
        exe_path = os.path.join(ROOT_DIR, "laboratorio", nome_alvo)
        if not os.path.exists(exe_path):
            exe_path = os.path.join(ROOT_DIR, nome_alvo)
        if not os.path.exists(exe_path):
            print(f"[ERRO] {nome_alvo} não está em execução e '{exe_path}' não existe.")
            print("       Execute compilar_sem_simbolos.bat no diretório laboratorio/ ou informe --pid.")
            return 1
        proc_filho = subprocess.Popen(
            [exe_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        pid = proc_filho.pid
        assert proc_filho.stdout is not None
        banner = proc_filho.stdout.readline().strip()
        antes = proc_filho.stdout.readline().strip()
        print(banner)
        print(antes)

    try:
        # 1. Confirmar falha do NativeResolverWin32 (ausência de exports PE)
        native_resolver = NativeResolverWin32()
        try:
            native_resolver.resolver_por_nome(pid, nome_alvo, "decisao_firewall")
            print("[AVISO] NativeResolverWin32 inesperadamente encontrou símbolo.")
        except SymbolNotFoundError as exc:
            print(f"[HIVEMIND] NativeResolverWin32: SymbolNotFoundError ({exc})")

        # 2. Localizar via PatternScannerWin32 / CatalogoAssinaturas
        scanner = PatternScannerWin32()
        catalogo = CatalogoAssinaturas()
        candidatos = (
            [padrao_override]
            if padrao_override
            else catalogo.buscar_candidatos("decisao_firewall")
        )

        simbolo = None
        for padrao in candidatos:
            try:
                simbolo = scanner.resolver_por_assinatura(
                    pid=pid,
                    padrao_ida=padrao,
                    nome_funcao="decisao_firewall",
                    modulo_hint=nome_alvo,
                )
                break
            except SymbolNotFoundError:
                continue

        if simbolo is None or scanner.ultima_telemetria is None:
            print("[ERRO] Nenhuma assinatura do catálogo localizou decisao_firewall.")
            return 1

        tel = scanner.ultima_telemetria
        mb_lidos = tel.bytes_lidos / (1024 * 1024)
        print(
            f"[HIVEMIND] PatternScannerWin32: varreu {tel.regioes_varridas} regiões executáveis..."
        )
        print(
            f"[HIVEMIND] Padrão encontrado em 0x{simbolo.endereco_virtual:X} "
            f"após leitura de {mb_lidos:.2f} MB ({tel.bytes_lidos} bytes) em {tel.tempo_segundos:.4f}s"
        )
        print(
            f"[HIVEMIND] decisao_firewall @ 0x{simbolo.endereco_virtual:X} "
            f"(mecanismo: {simbolo.mecanismo})"
        )

        # 3. Inspeção manual dos bytes antes do patch
        bytes_antes = ler_bytes_remotos(pid, simbolo.endereco_virtual, 16)
        print(f"[HIVEMIND] Prólogo original (ReadProcessMemory): {bytes_antes.hex(' ').upper()}")

        # 4. Assimilar usando HivemindResolver diretamente no AssimiladorNativo (sem modificá-lo)
        print("[HIVEMIND] Assimilação iniciada via AssimiladorNativo(HivemindResolver)...")
        hivemind_resolver = HivemindResolver(native=native_resolver, scanner=scanner, catalogo=catalogo)
        assimilador = AssimiladorNativo(resolver=hivemind_resolver)
        resultado = assimilador.assimilar_nativo(
            pid=pid,
            nome_modulo=nome_alvo,
            nome_funcao="decisao_firewall",
            string_assimilada="ASSIMILADO",
            usar_pid_file=False,
        )

        if not resultado.sucesso:
            print(f"[ERRO] Falha na assimilação: {resultado.erro}")
            return 1

        bytes_depois = ler_bytes_remotos(pid, simbolo.endereco_virtual, 16)
        print(
            f"[HIVEMIND] Patch aplicado ({resultado.bytes_escritos} bytes) -> "
            f"Shadow Page @ 0x{resultado.endereco_shadow_page:X}"
        )
        print(f"[HIVEMIND] Bytes após patch (ReadProcessMemory): {bytes_depois.hex(' ').upper()}")

        # 5. Validar sobrevivência e comportamento pós-assimilação
        vivo, exit_code = verificar_processo_vivo(pid)
        if proc_filho is not None and proc_filho.stdout is not None:
            # Aguarda próximo ciclo de Sleep(1000) após hot-swap para capturar saída nova
            time.sleep(1.1)
            depois_1 = proc_filho.stdout.readline().strip()
            depois_2 = proc_filho.stdout.readline().strip()
            print(f"{depois_1} <- processo vivo (STILL_ACTIVE={exit_code})")
            print(depois_2)
        else:
            status_txt = f"STILL_ACTIVE={exit_code}" if vivo else f"EXITED={exit_code}"
            print(f"[HIVEMIND] Confirmação de sobrevivência PID {pid}: vivo={vivo} ({status_txt})")

        return 0 if vivo else 1
    finally:
        if proc_filho is not None:
            if proc_filho.poll() is None:
                proc_filho.terminate()
                try:
                    proc_filho.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc_filho.kill()
                    try:
                        proc_filho.wait(timeout=2)
                    except subprocess.TimeoutExpired as exc_kill:
                        sys.stderr.write(f"[AVISO] Timeout ao encerrar proc_filho: {exc_kill}\n")
            if proc_filho.stdout is not None and not proc_filho.stdout.closed:
                proc_filho.stdout.close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Demonstração do Degrau 3C: Pattern Scan AOB sem exports + HivemindResolver."
    )
    parser.add_argument(
        "--pid",
        type=int,
        default=None,
        help="PID de vitima_sem_simbolos.exe já em execução (opcional; detecta ou inicia se omitido).",
    )
    parser.add_argument(
        "--padrao",
        type=str,
        default=None,
        help="Padrão IDA customizado para localizar decisao_firewall (opcional).",
    )
    args = parser.parse_args()

    if sys.platform != "win32":
        sys.stderr.write("[-] ERRO: demonstrar_degrau3c.py requer Windows x64 (Win32 MMU/AOB).\n")
        return 1

    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s:%(name)s:%(message)s",
    )
    return executar_demonstracao(args.pid, args.padrao)


if __name__ == "__main__":
    raise SystemExit(main())
