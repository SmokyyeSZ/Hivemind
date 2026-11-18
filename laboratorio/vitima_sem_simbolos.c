/*
 * vitima_sem_simbolos.c — Alvo não-cooperativo para validação de Pattern Scan (Degrau 3C)
 * HIVEMIND — FACOM/UFU
 *
 * Compilar (MinGW GCC):
 *   gcc -o vitima_sem_simbolos.exe vitima_sem_simbolos.c -m64 -O0 -fno-omit-frame-pointer -s
 * Compilar (MSVC x64):
 *   cl /nologo /Od /Oy- /utf-8 vitima_sem_simbolos.c /Fe:vitima_sem_simbolos.exe /link /DEBUG:NONE
 *
 * -s / /DEBUG:NONE: remove tabela de símbolos e debug; nenhuma função é exportada.
 */

#include <signal.h>
#include <stdio.h>
#include <windows.h>

static volatile sig_atomic_t em_execucao = 1;

static void tratar_sigint(int sinal) {
    (void)sinal;
    em_execucao = 0;
}

__declspec(noinline) const char* decisao_firewall(void) {
    return "BLOQUEADO";
}

int main(void) {
    DWORD pid = GetCurrentProcessId();
    signal(SIGINT, tratar_sigint);

    printf("[FIREWALL] PID: %lu | Iniciado.\n", (unsigned long)pid);
    fflush(stdout);

    while (em_execucao) {
        const char* status = decisao_firewall();
        printf("[VÍTIMA] Pacote 10.0.0.1 -> %s\n", status);
        fflush(stdout);
        Sleep(1000);
    }

    printf("[FIREWALL] PID: %lu | Encerrado por SIGINT.\n", (unsigned long)pid);
    fflush(stdout);
    return 0;
}
