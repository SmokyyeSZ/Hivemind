# HIVEMIND — Alvos e Testbeds de Laboratório

Este diretório centraliza todos os alvos laboratoriais controlados utilizados para validação, testes unitários e demonstração dos vetores de Dynamic Software Updating (DSU) e assimilação inter-processo do HIVEMIND (Degraus 3A, 3B e 3C).

## Componentes

### 1. Degrau 3A — Assimilação Nativa C/C++ (`vitima_nativa.c`)
- **Alvo:** Processo nativo em C com prólogo de função determinístico (`push rbp; mov rbp, rsp`).
- **Função:** `decisao_firewall()` retornando `"BLOQUEADO"`.
- **Mecanismo:** Inline hook x64 com Shadow Page alocada em conformidade com W^X (`PAGE_EXECUTE_READ`), preservando registradores e executando trampoline de retorno.
- **Compilação:** `compilar_vitima.bat` (MinGW-w64 x64).

### 2. Degrau 3B — Assimilação Python C API (`vitima_laboratorio_v2.py`)
- **Alvo:** Processo Python 3 contínuo em execução.
- **Função:** `decisao_firewall()` emulando serviço de firewall.
- **Mecanismo:** Injeção remota na Python C API (`PyGILState_Ensure` + `PyRun_SimpleString`), mutando o objeto de código (`__code__.co_consts`) em runtime com o GIL estabilizado.
- **Execução:** `python vitima_laboratorio_v2.py`.

### 3. Degrau 3C — Pattern Scanner em Binário sem Símbolos (`vitima_sem_simbolos.c`, `vitima_sem_simbolos.exe`)
- **Alvo:** Binário x64 stripped, compilado sem símbolos (`-s` ou `/DEBUG:NONE`), sem exports na IAT/EAT.
- **Função:** `decisao_firewall()`.
- **Mecanismo:** AOB (Array of Bytes) pattern scanning via `ReadProcessMemory` varrendo a seção `.text`, cálculo do offset e hot-swap direto.
- **Compilação:** `compilar_sem_simbolos.bat` (GCC MinGW ou MSVC cl.exe).

### 4. Vítima Básica de Laboratório (`vitima_laboratorio.py`)
- Alvo controlado de referência utilizado nos testes unitários da suíte `test_assimilacao_interprocesso.py`.
