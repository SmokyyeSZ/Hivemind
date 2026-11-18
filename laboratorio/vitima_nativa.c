/*
 * vitima_nativa.c — Alvo Nativo de Laboratório para Hot-Swap DSU (Degrau 3A)
 * HIVEMIND — FACOM/UFU
 *
 * Compilar com MinGW x64:
 *   gcc -o vitima_nativa.exe vitima_nativa.c -m64 -O0 -fno-omit-frame-pointer
 *
 * Parâmetros de compilação:
 * -O0: Sem otimização — garante prólogo previsível (push rbp; mov rbp, rsp)
 * -fno-omit-frame-pointer: Força presença explícita do frame pointer no prólogo
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <windows.h>

static volatile int g_executando = 1;

void tratar_sigint(int sig) {
    (void)sig;
    g_executando = 0;
}

/*
 * Função alvo do hot-swap. Retorna inicialmente a string "BLOQUEADO".
 * O Hivemind aplicará um inline hook com trampoline nesta função
 * para redirecionar seu retorno para "ASSIMILADO" sem encerrar o processo.
 */
__declspec(noinline) const char* decisao_firewall(void) {
    return "BLOQUEADO";
}

int main(void) {
    DWORD pid = GetCurrentProcessId();
    void* addr_func = (void*)decisao_firewall;

    signal(SIGINT, tratar_sigint);

    // Registra PID e endereço virtual de decisao_firewall para o assimilador
    FILE* f = fopen("vitima_nativa.pid", "w");
    if (f) {
        fprintf(f, "PID=%lu\nADDR=%p\n", pid, addr_func);
        fclose(f);
    }

    printf("[VÍTIMA NATIVA] PID: %lu | decisao_firewall @ %p\n", pid, addr_func);
    fflush(stdout);

    const char* resultado = decisao_firewall();
    while (g_executando) {
        resultado = decisao_firewall();
        printf("[VÍTIMA NATIVA] Pacote 10.0.0.1 -> %s\n", resultado);
        fflush(stdout);
        Sleep(1000);
    }

    printf("[VÍTIMA NATIVA] Encerrando. Estado final: %s\n", resultado);
    fflush(stdout);

    remove("vitima_nativa.pid");
    return 0;
}
