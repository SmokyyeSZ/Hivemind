---
cycle_id: "2026-11-17_unificacao_triade_chassi"
stage: "03_spec_dag"
author_role: "Chat 4 - Arquiteto de Rota & Especificação Formal"
status: "SPEC_FROZEN" # SPEC_FROZEN | NEED_RESEARCH | BLOCKED_ARCH
based_on:
  - ".ufu_project_rules.md"
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - "docs/pipeline/templates/03_spec_dag.md"
  - "docs/pipeline/ciclos/2026-11-17_unificacao_triade_chassi/00_briefing.md"
  - "docs/pipeline/ciclos/2026-11-17_unificacao_triade_chassi/01_pesquisa.md"
  - "docs/pipeline/ciclos/2026-11-17_unificacao_triade_chassi/02_filtro.md"
  - "mother.py"
  - "yuki_e_nythral.py"
  - "llm_adapter.py"
  - "Spores/spore_chassis.py"
  - "Spores/spore_base.py"
  - "Spores/spore_moldes.py"
  - "Spores/cerebro_neural.py"
  - "Spores/cortex_ia_local.py"
  - "Spores/cordyceps_spore.py"
  - "Core/ciclo_operacional.py"
  - "Core/vetor_selector.py"
  - "Core/epigenetica_updater.py"
  - "Core/intelligence_gatherer.py"
  - "Core/telemetria_stream.py"
  - "Core/context_builder.py"
  - "Core/skill_registry.py"
  - "Core/skill_registry_assimilacao.py"
  - "Core/training_pipeline.py"
  - "Core/hivemind_resolver.py"
  - "Core/payload_builder.py"
  - "Core/driver_mmu_base.py"
  - "Core/pattern_scanner_win32.py"
  - "Core/python_process_detector.py"
  - "Core/python_shellcode_builder.py"
  - "Core/python_code_patcher.py"
  - "Skills/skill_base.py"
  - "Skills/catalogo_skills.py"
  - "Skills/assimilador_nativo.py"
  - "Skills/assimilador_python.py"
  - "Skills/driver_mmu_win32.py"
  - "laboratorio/vitima_laboratorio_v2.py"
  - "laboratorio/vitima_nativa.c"
  - "laboratorio/vitima_sem_simbolos.c"
  - "tests/test_auditoria_forense_zero_mocks_global.py"
  - "tests/test_dsu_reversivel_e_cfg.py"
  - "tests/test_degrau3a_trampoline.py"
  - "tests/test_degrau3b_python.py"
  - "tests/test_integracao_mothermind.py"
  - "tests/test_human_on_the_loop_e_epigenetica.py"
  - "tests/test_hardening_x64_e_ciclo_nativo.py"
  - "tests/test_bugs_criticos.py"
  - "tests/test_hivemind.py"
  - "tests/test_llm_integration.py"
  - "tests/test_mothermind_meta_cortex.py"
  - "tests/test_pet_and_ollama.py"
  - "tests/test_assimilacao_interprocesso.py"
updated_at: "2026-11-17T20:15:00-03:00"
---

# Especificação Formal & Ordem no DAG — Unificação da Tríade (`MotherMind + Yuki + Nythral`), `SporeChassis` Polimórfico e Trava Bayesiana Supervisionada

## 1. Posição e Dependências no DAG (Regra 8 — Cadência)

- **Pré-requisitos já satisfeitos no repo (verificados nesta sessão em `Python 3.15.0` AMD64 / `SQLite 3.53.4`, `threadsafety=3`):**
  - Suíte baseline executada integralmente sem alterações: `116/116` testes reais passando (`Ran 116 tests in 36.665s - OK`).
  - Primitivas já validadas: HMAC-SHA256 de feromônio (`Spores/spore_moldes.py`, `mother.py`), `DriverMMUWin32` com política $W \oplus X$ (`0x40` rejeitado em `aplicar_wx`, `CFG_CALL_TARGET_INFO` 16B, `MEMORY_BASIC_INFORMATION` 48B), introspecção de 24 bytes de stubs `ntdll` (`Core/intelligence_gatherer.py`), pipeline HOTL `TelemetriaStream` (`Core/telemetria_stream.py`), `ContextBuilder` (`Core/context_builder.py`), `SkillRegistry` (`Core/skill_registry.py`) e `TrainingPipeline` (`Core/training_pipeline.py`).
  - Verificação empírica direta de ABI realizada antes do congelamento:
    - `C:\Python315\include\pystate.h` (L125–L144) e `python315.dll` exportam `PyGILState_Ensure`, `PyGILState_Release`, `PyInterpreterView_FromMain`, `PyThreadState_EnsureFromView`, `PyThreadState_Release`, `PyInterpreterView_Close` e `Py_IsFinalizing`; sonda ao vivo confirmou que `AssimiladorPython` assimila processo `Python 3.15.0` alvo sem `import threading` prévio.
    - Structs Win32 x64 validadas ao vivo: `THREADENTRY32` (`28` bytes), `FILETIME` (`8` bytes via `GetProcessTimes`), `CONTEXT` x64 (alinhado a `16` bytes, `1232` bytes, `ContextFlags` em `+0x30 = 0x00100001`, `Rsp` em `+0x98`, `Rip` em `+0xF8`).
    - `gcc` e `cl` ausentes do `PATH` neste host (portanto o harness multithread da PoC 2 não deve pressupor compilador C no `PATH`, devendo alocar função x64 real via `VirtualAlloc` + transição `PAGE_EXECUTE_READ` + `CreateThread` em subprocesso vivo, além de exercitar `laboratorio/vitima_sem_simbolos.exe`).

- **Sub-etapas ordenadas deste ciclo (DAG estrito — cada nó deve passar em execução real antes do próximo):**
  1. **Nó 1 (Obrigatório — PoCs Empíricas de Bancada de `02_filtro.md` Seção 4):**
     - **Nó 1.1 (`PoC 1`):** Execução comparativa real de `AssimiladorPython` (`PyGILState_Ensure` 81B vs. PEP 788 `PyInterpreterView_FromMain`/`PyThreadState_EnsureFromView`) contra processo `Python 3.15.0` vivo sem `import threading` e durante janela de finalização (`Py_Finalize` / `atexit`).
     - **Nó 1.2 (`PoC 2`):** Reprodução de alvo x64 nativo multithread chamando continuamente função hookada durante `assimilar_nativo` -> `desassimilar_nativo`, validando drenagem/quiescência por thread (`THREADENTRY32` + `GetThreadContext` `RIP` + `grace_ms`) sem `SuspendThread` global bloqueante, com zero `0xC0000005` e preservando retorno síncrono com `2` páginas `MEM_FREE` e ordem AST de `tests/test_dsu_reversivel_e_cfg.py`.
     - **Nó 1.3 (`PoC 3`):** Estresse SQLite WAL (`8–16` threads em `ThreadPoolExecutor`) em `Python 3.15.0` / `SQLite 3.53.4` medindo latência p95/p99, zero `SQLITE_BUSY`/`SQLITE_BUSY_SNAPSHOT` e ausência de *checkpoint starvation* (`-wal` limitado) em modo disco e modo `:memory:` serializado.
     - **Nó 1.4 (`PoC 4`):** Calibração empírica de $\lambda$, $\Delta_{\max}$, $(k, h)$ CUSUM, $\tau_{\text{div}}$, $K_{\text{estável}}$ e pesos *log-odds* $z_i$ do Escudo Simplex sobre o conjunto completo de cenários reais do repositório (`vitima_sem_simbolos.exe`, `vitima_laboratorio_v2.py`, ACG=1, CFG=1, `ACCESS_DENIED`, hooks 24B, `ALERTA_MORTE`, fallback LLM e delírio sináptico simulado por pesos fora de envelope em `Yuki`).
  2. **Nó 2 (Persistência WAL Concorrente, Migração Idempotente & Epigenética Beta/CUSUM):**
     - Criar `Core/sqlite_gateway.py`; evoluir `Core/epigenetica_updater.py`; remover `except Exception: pass` em `mother.py#L2077-L2089` com `DiagnosticoBootCapacidades`. Validar isoladamente com testes de estresse WAL e compatibilidade com schema legado de 3 colunas.
  3. **Nó 3 (Hardening de Baixo Nível Validado pelas PoCs 1 e 2):**
     - Atualizar `Core/python_process_detector.py`, `Core/python_shellcode_builder.py`, `Core/python_code_patcher.py`, `Skills/assimilador_python.py` (suporte PEP 788 aditivo mantendo 81B intacto e revisão de `AVISO_PYTHON_3_12_PLUS`).
     - Atualizar `Skills/driver_mmu_win32.py` e `Skills/assimilador_nativo.py` (`GetProcessTimes`, `aguardar_quiescencia_regiao` pré-`VirtualFreeEx`). Validar isoladamente contra `test_degrau3b_python.py`, `test_dsu_reversivel_e_cfg.py` e alvo multithread.
  4. **Nó 4 (Escudo Simplex-RTA, Espaço Bicameral Comum & Isolamento de Plano Lento):**
     - Criar `Core/escudo_simplex.py`; estender de forma aditiva `yuki_e_nythral.py` e `Core/vetor_selector.py`. Validar isoladamente vetos determinísticos (ACG, paranoia, delírio de `Yuki`, conflito $D_{\text{JS}}$ / subjetivo, fallback LLM $u=1.0$, histerese $K_{\text{estável}}$) sem *liveness collapse* em `vitima_sem_simbolos.exe`.
  5. **Nó 5 (Acoplamento `SporeChassis` Polimórfico Red/Blue + `CicloOperacional` + `MotherMind`):**
     - Estender `Spores/spore_chassis.py` (composição/loadout preservando `agir(NoVirtual)`), `Core/ciclo_operacional.py` (validação de `TokenCapacidadeMissao` + checagem anti-PID-reuse + caminho rápido livre de LLM/SQLite síncrono) e `mother.py` (`inicializar_ciclo_operacional`, `assimilar_alvo`, `reverter_alvo`, `orquestrar_missao_triade`, acoplando `SkillRegistry` e `ContextBuilder` no Plano Lento).
  6. **Nó 6 (Suíte Real E2E, Adversarial & Auditoria Global Zero-Mocks):**
     - Criar `tests/test_pocs_unificacao_bancada.py` e `tests/test_unificacao_triade_chassi.py`; rodar suíte integral (`tests/test_*.py`), incluindo `test_auditoria_forense_zero_mocks_global.py`.

---

## 2. Análise Preliminar de Pontos de Falha (Regra 13 — Chain of Thought)

| Risco / Modo de Falha (OS, Memória, Concorrência, EDR/CFG) | Mitigação Arquitetural Determinística | Comportamento em Caso de Falha (Fail-Closed / Aborto) |
| :--- | :--- | :--- |
| **1. Use-After-Free (`0xC0000005`) e *torn instruction* no rollback `Blue` (`desassimilar_nativo`) sob múltiplas threads no alvo** | Restauração do prólogo via `aplicar_patch_atomico` (`FlushInstructionCache`), seguida de `aguardar_quiescencia_regiao` verificando `Rip` de cada thread externa (pulando `GetCurrentThreadId()` se `pid == os.getpid()`) com suspensão individual de microssegundos (`OpenThread` -> `SuspendThread` -> `GetThreadContext` -> `finally: ResumeThread` -> `CloseHandle`) e janela `grace_ms` para drenar leitores da `addr_string_remota` antes de `liberar_pagina_remota`. Proibido suspender todas as threads simultaneamente. | Se alguma thread permanecer dentro `[shadow_page, shadow_page + 4096)` além de `timeout_ms`, ou se `VirtualFreeEx` falhar ou o processo terminar (`GetExitCodeProcess != 259`), retorna `ResultadoDesassimilacao(sucesso=False, ...)` expondo o estado real das páginas sem mascarar. |
| **2. Self-deadlock ao inspecionar threads quando `pid == os.getpid()`** | Em `aguardar_quiescencia_regiao`, comparar `entry.th32ThreadID == GetCurrentThreadId()` e pular a própria thread chamadora antes de `OpenThread`/`SuspendThread`. | Se `SuspendThread` retornar `(DWORD)-1` ou `OpenThread` falhar por thread recém-encerrada (`ERROR_INVALID_PARAMETER`), fechar handle no `finally` e não bloquear o chamador. |
| **3. TOCTOU de Reúso de PID / Ativação Tardia de ACG entre Plano Lento e Plano Rápido (CWE-367)** | Plano Lento captura `creation_time_100ns` via `GetProcessTimes` e embute em `TokenCapacidadeMissao` assinado com HMAC-SHA256 e `expira_monotonic_ns`. Plano Rápido revalida HMAC, TTL, `GetProcessTimes(pid) == token.processo_creation_time_100ns` e `GetProcessMitigationPolicy(ACG) == 0` imediatamente antes de qualquer escrita remota. | Qualquer divergência de HMAC, expiração de TTL, reúso de PID ou ACG tardio dispara aborto `VETOED_FAIL_CLOSED` antes de `VirtualAllocEx`/`WriteProcessMemory` e emite evento `ABORT` na `TelemetriaStream`. |
| **4. Violação $W \oplus X$, ACG (`ProcessDynamicCodePolicy`) e CFG (`ProcessControlFlowGuardPolicy`)** | Checagem prévia de `intel.acg_ativo` elimina vetores `3A`/`3B`/`3C` no Escudo Simplex antes de `OpenProcess` com acesso de escrita (evitando telemetria ETW-TI desnecessária). `DriverMMUWin32.aplicar_wx` mantém rejeição `0x40`. Quando `cfg_ativo=True`, `AssimiladorNativo` registra `offset_alvo=0` alinhado a 16B via `SetProcessValidCallTargets` e aborta se `CFGRegistrationError` ocorrer. | Sob ACG ativo em modo Red, o despacho transiciona para `REPORTAR_AO_OPERADOR` (`sucesso=False`). Sob `CFGRegistrationError`, `finally` libera páginas remotas e fecha handle determinísticamente. |
| **5. Deadlock de `PyGILState_Ensure` na finalização (`Py_Finalize`) ou builds modernos CPython 3.13–3.15+ (Vetor 3B)** | Manter `construir_shellcode()` em 81B para compatibilidade estrita; quando PoC 1 validar PEP 788 em `python315.dll`, o caminho `3.15+` usa `PyInterpreterView_FromMain()` -> checa `RAX != 0` -> `PyThreadState_EnsureFromView(view)` -> checa `RAX != 0` -> `PyRun_SimpleString` -> `PyThreadState_Release` -> `PyInterpreterView_Close` (tudo com `sub rsp, 0x28` e retorno limpo diferente de 0 em `NULL`). | Se `PyInterpreterView_FromMain` ou `PyThreadState_EnsureFromView` retornar `NULL` (interpretador encerrando), a thread remota aborta limpo retornando código `1` ou `2` sem invocar `Py_FatalError` e o `finally` de `AssimiladorPython` libera as páginas e fecha handles. |
| **6. Corrupção/Deadlock SQLite WAL (`SQLITE_BUSY` silencioso, *checkpoint starvation*, `:memory:` em múltiplas conexões)** | Modo `:memory:` estritamente serializado por `RLock` na conexão mestra (nunca abrir 2ª conexão `:memory:`). Modo disco usa escritor serializado por `RLock` com `BEGIN IMMEDIATE`, `busy_timeout=5000`, `synchronous=NORMAL`, `foreign_keys=ON` e leitores curtos (`Path.as_uri() + "?mode=ro"`, fechamento imediato em `finally`) + `PRAGMA wal_checkpoint(PASSIVE)` periódico. | Em `sqlite3.OperationalError` / `DatabaseError` após `busy_timeout`, executa `rollback()` seguro dentro do `RLock` e propaga erro tipado à telemetria — proibido silenciar. |
| **7. *Liveness Collapse* em alvos stripped (`vitima_sem_simbolos.exe`) vs. Delírio Sináptico / *Belief Poisoning*** | Calibração do SPRT em espaço *log-odds* usando evidências positivas independentes (runtime limpo, 0/8 hooks `ntdll`, ACG=0, assinatura AOB catalogada) para que alvos legítimos cruzem $P(H \mid E) \ge 0.85$ mesmo com heurística base `3C_aob = 0.75`. Classificação causal separa `TRANSIENT_LOCAL` (delta zero em `s_hostil`/CUSUM) de `AMBIENT_HOSTILE` (Beta + $\lambda$ + $\Delta$-cap + CUSUM) e `HARD_KERNEL_DEFENSE` (`ALERTA_MORTE` HMAC / ACG com bypass de *cold start*). | Se `Yuki` entrar em delírio, se $D_{\text{JS}} > \tau_{\text{div}}$ com incerteza baixa em ambos os hemisférios, ou se $P(H \mid E) < 0.85$, o escudo trava em `VETOED_FAIL_CLOSED` / `MODO_CONTINGENCIA_HAC` por $K_{\text{estável}}$ ciclos consecutivos limpos. |
| **8. Falha silenciosa de boot de capacidades (`except Exception: pass` em `mother.py#L2077-L2089`) ou bloqueio por LLM no Plano Rápido** | Capturar `(ImportError, OSError, RuntimeError)` explicitamente em `DiagnosticoBootCapacidades` e expor no `MotherMind` e no `EscudoSimplexRTA`. Proibir chamadas a `llm_adapter` e escrita SQLite síncrona durante a execução de `TokenCapacidadeMissao` no Plano Rápido. | Se `AssimiladorNativo` ou `AssimiladorPython` falhar no boot, o erro bruto é logado/emitido em telemetria e qualquer tentativa de despacho para o vetor afetado é vetada (`fail-closed`). Se LLM falhar/timeout, assume opinião subjetiva $(0, 0, 1.0)$ sem bloquear. |

---

## 3. Especificação Formal de Contratos (Regra 7 & Regra 12)

> *Sem código pronto de produção disfarçado; especificação rigorosa de tipos, layouts, assinaturas e máquinas de estado para execução exata pelo Chat 5.*

### 3.1 Arquivos Alvo (Criar / Alterar — Lista Fechada)
- **Criar:**
  - `Core/sqlite_gateway.py` (abstração `GerenciadorSQLiteWAL` thread-safe para `:memory:` e disco WAL).
  - `Core/escudo_simplex.py` (modelos de opinião, `TokenCapacidadeMissao`, `AdaptadorEspacoBicameral`, `EscudoSimplexRTA`, `DiagnosticoBootCapacidades`).
  - `tests/test_pocs_unificacao_bancada.py` (Nó 1 — PoCs 1 a 4 executáveis em hardware/runtime real).
  - `tests/test_unificacao_triade_chassi.py` (Nó 6 — suíte E2E real e adversarial da tríade unificada).
- **Alterar:**
  - `Core/epigenetica_updater.py` (métodos `garantir_schema`, `registrar_missao_completa`, `carregar_anticorpos_relevantes` + novos métodos Beta-Binomial/CUSUM e suporte a `db_lock`).
  - `Core/vetor_selector.py` (métodos `selecionar_vetores`, `_aplicar_anticorpos`, `_consultar_mothermind_llm` — suporte a modo sem LLM síncrono e leitura segura de `eh_estrutural`/`risco_aprendido`).
  - `Core/python_process_detector.py` (constante `AVISO_PYTHON_3_12_PLUS`, dataclass `PythonProcessInfo`, método `detectar` resolvendo exports PEP 788 opcionais).
  - `Core/python_shellcode_builder.py` (preservar `construir_shellcode` 81B; adicionar `construir_shellcode_pep788` e suporte condicional em `montar_shadow_page`).
  - `Core/python_code_patcher.py` (sincronizar `AVISO_PYTHON_3_12_PLUS`; revisar `TEMPLATE_ASSIMILAR_FUNCAO` somente se aprovado na PoC 1).
  - `Skills/driver_mmu_win32.py` (structs/assinaturas `THREADENTRY32`, `FILETIME`, `CONTEXT` x64, `GetProcessTimes`, `CreateToolhelp32Snapshot`, `Thread32First`/`Next`, `OpenThread`, `SuspendThread`, `ResumeThread`, `GetThreadContext`, métodos `obter_creation_time_processo` e `aguardar_quiescencia_regiao`).
  - `Skills/assimilador_nativo.py` (inserir `aguardar_quiescencia_regiao` em `desassimilar_nativo` estritamente entre `aplicar_patch_atomico` e `liberar_pagina_remota`; atualizar `ResultadoDesassimilacao`).
  - `Skills/assimilador_python.py` (seleção de shellcode PEP 788 quando suportado e validado pela PoC 1, preservando fallback 81B).
  - `Core/ciclo_operacional.py` (suporte a `token_capacidade` e `chave_feromonio` em `CicloOperacional`, revalidação pré-patch, `classe_causa` em `_gerar_anticorpo`, preservação da proibição AST de identificadores proibidos).
  - `Spores/spore_chassis.py` (preservar `__init__` e `agir(NoVirtual)`; adicionar `projetar_sensores_operacionais` e `executar_missao_operacional` polimórfico Red/Blue).
  - `yuki_e_nythral.py` (adicionar métodos de projeção operacional em `HemisferioYuki` e rastreamento/avaliação de vetores operacionais em `HemisferioNythral`).
  - `mother.py` (integrar `GerenciadorSQLiteWAL`, migração idempotente de `epigenetica`, `DiagnosticoBootCapacidades` sem `except: pass`, `EscudoSimplexRTA`, emissão de tokens e unificação em `inicializar_ciclo_operacional`, `assimilar_alvo`, `reverter_alvo`, `orquestrar_missao_triade`).

*(Nota de Restrição AST em `Core/ciclo_operacional.py` e `Core/epigenetica_updater.py`: conforme `tests/test_human_on_the_loop_e_epigenetica.py#L307-L326`, nenhum identificador `ast.Name` dentro desses dois arquivos pode se chamar `mock`, `MagicMock`, `AsyncMock` ou `patch`; usar nomes como `patch_dsu` ou `bytes_desvio`. Em todo o repositório, nenhuma classe pode iniciar com `Mock`, `Fake`, `Dummy` ou `Stub` por força de `tests/test_auditoria_forense_zero_mocks_global.py#L59`.)*

---

### 3.2 Estruturas de Dados, Layouts de Memória e Assinaturas

#### A. Estruturas Nativas Win32 x64 (`Skills/driver_mmu_win32.py`)
1. **`THREADENTRY32(ctypes.Structure)`** — Layout exato de `tlhelp32.h` (`sizeof == 28` bytes, validado em tempo de importação por `assert`):
   - `dwSize: wintypes.DWORD` (`4B`, offset `0x00`)
   - `cntUsage: wintypes.DWORD` (`4B`, offset `0x04`)
   - `th32ThreadID: wintypes.DWORD` (`4B`, offset `0x08`)
   - `th32OwnerProcessID: wintypes.DWORD` (`4B`, offset `0x0C`)
   - `tpBasePri: wintypes.LONG` (`4B`, offset `0x10`)
   - `tpDeltaPri: wintypes.LONG` (`4B`, offset `0x14`)
   - `dwFlags: wintypes.DWORD` (`4B`, offset `0x18`)
2. **Buffer `CONTEXT` x64 (`winnt.h` AMD64)** — Bloco de `1232` bytes alinhado obrigatoriamente em fronteira de `16` bytes (`aligned = (ctypes.addressof(raw_buf) + 15) & ~15` sobre buffer de `1248` bytes):
   - Offset `+0x30` (`DWORD`): `ContextFlags = 0x00100001` (`CONTEXT_AMD64 | CONTEXT_CONTROL`).
   - Offset `+0x98` (`uint64`): `Rsp`.
   - Offset `+0xF8` (`uint64`): `Rip`.
   - Constantes Win32 tipadas (`argtypes`/`restype` explícitos): `TH32CS_SNAPTHREAD = 0x00000004`, `THREAD_SUSPEND_RESUME = 0x0002`, `THREAD_GET_CONTEXT = 0x0008`, `THREAD_QUERY_INFORMATION = 0x0040`, `ERROR_INVALID_PARAMETER = 87`.
3. **`RelatorioQuiescencia(dataclass, frozen=True)`**:
   - `quiescente: bool`
   - `threads_verificadas: int`
   - `threads_em_regiao: int`
   - `iteracoes: int`
   - `tempo_espera_ms: float`
   - `observacao: str = ""`
4. **Métodos em `DriverMMUWin32`:**
   - `obter_creation_time_processo(self, pid: int) -> int`:
     - Pré-condição: `pid > 0`. Abre handle via `PROCESS_QUERY_LIMITED_INFORMATION (0x1000)`, chama `GetProcessTimes`, fecha handle no `finally`.
     - Pós-condição: retorna inteiro 64-bit `(dwHighDateTime << 32) | dwLowDateTime`. Lança `RuntimeError` com `GetLastError()` se falhar.
   - `aguardar_quiescencia_regiao(self, pid: int, endereco_base: int, tamanho: int = 4096, timeout_ms: int = 250, grace_ms: int = 20) -> RelatorioQuiescencia`:
     - Pré-condição: `pid > 0`, `endereco_base > 0`, `tamanho > 0`.
     - Pós-condição: nenhuma thread permanece suspensa após o retorno (garantia absoluta por `try/finally: ResumeThread` por thread individual e fechamento de todos os handles `h_snap`/`h_thread`).

#### B. Shellcode PEP 788 & CPython 3.15+ (`Core/python_process_detector.py`, `Core/python_shellcode_builder.py`, `Core/python_code_patcher.py`, `Skills/assimilador_python.py`)
1. **`PythonProcessInfo(dataclass, frozen=True)`** (compatibilidade aditiva):
   - Campos obrigatórios preservados: `pid: int`, `dll_name: str`, `dll_base: int`, `python_version: str`, `addr_gilstate_ensure: int`, `addr_pyrun_simplestring: int`, `addr_gilstate_release: int`.
   - Campos opcionais PEP 788 (`default = 0`): `addr_interpreter_view_from_main: int = 0`, `addr_threadstate_ensure_from_view: int = 0`, `addr_threadstate_release: int = 0`, `addr_interpreter_view_close: int = 0`, `addr_py_is_finalizing: int = 0`.
   - Propriedade auxiliar: `suporta_pep788: bool` (verdadeira quando os 4 ponteiros PEP 788 são `> 0`).
2. **`PythonShellcodeBuilder.construir_shellcode(...) -> bytes`**:
   - **Invariante inviolável:** assinatura e saída idênticas (`81` bytes exatos, `sub rsp, 0x28`, `ret`, `3` chamadas `call rax`) para manter `tests/test_degrau3b_python.py#L34-L66`.
3. **`PythonShellcodeBuilder.construir_shellcode_pep788(self, addr_view_from_main: int, addr_tstate_ensure_from_view: int, addr_pyrun_simplestring: int, addr_tstate_release: int, addr_view_close: int, addr_code_string: int) -> bytes`**:
   - Layout ABI Microsoft x64 (`sub rsp, 0x28` — 32B shadow space + 8B alinhamento de pilha antes de `CALL`, `0x28` restaurado no epílogo):
     1. `call PyInterpreterView_FromMain()` -> se `RAX == 0`, salta para retorno `EAX = 1`.
     2. Salva `view` em slot não-volátil (`rbx` preservado via `push rbx` no prólogo: notar paridade de pilha! Se usar `push rbx` (8B) + `sub rsp, 0x20` (32B) = `40` bytes de deslocamento total + `8B` retorno = `48` bytes múltiplo de `16`!).
     3. `mov rcx, rbx`; `call PyThreadState_EnsureFromView(view)` -> se `RAX == 0`, chama `PyInterpreterView_Close(rbx)` e retorna `EAX = 2`.
     4. Salva `token` em registrador não-volátil (`rsi`, com `push rsi` + `push rbx` + `sub rsp, 0x28`: `8+8+8(ret)+40 = 64` bytes múltiplo de `16`!), `mov rcx, addr_code_string`; `call PyRun_SimpleString(code)` -> preserva `r12d = eax` (ou retorna `3` se `eax != 0` ou `0` se `eax == 0` após liberar!).
     5. `mov rcx, rsi`; `call PyThreadState_Release(token)`.
     6. `mov rcx, rbx`; `call PyInterpreterView_Close(view)`.
     7. Restaura `rsi`, `rbx`, stack frame e retorna `EAX` (`0` sucesso, `1` view nula/finalizando, `2` tstate nulo, `3` `PyRun_SimpleString < 0`).
   - Tamanho estritamente `<= 256` bytes (cabe antes do offset `0x100` do `code_string_offset` na shadow page `montar_shadow_page`).

#### C. Persistência SQLite WAL & Schema Epigenético (`Core/sqlite_gateway.py`, `Core/epigenetica_updater.py`)
1. **`ModoBancoSQLite(Enum)`**: `MEMORIA = "memory"`, `DISCO_WAL = "wal"`.
2. **`GerenciadorSQLiteWAL`**:
   - `__init__(self, db_path: str, timeout_s: float = 5.0)`:
     - Abre `self.conexao = sqlite3.connect(db_path, timeout=timeout_s, check_same_thread=False)` e `self.cursor = self.conexao.cursor()`.
     - Cria `self.lock = threading.RLock()`.
     - Determina `self.modo = ModoBancoSQLite.MEMORIA` se `db_path == ":memory:"` ou `db_path.startswith("file::memory:")`, senão `DISCO_WAL`.
     - Aplica na conexão mestra: `PRAGMA busy_timeout = 5000;`, `PRAGMA foreign_keys = ON;`, `PRAGMA synchronous = NORMAL;`, e se `DISCO_WAL`: `PRAGMA journal_mode = WAL;`.
   - `transacao_escrita(self)` (context manager):
     - Adquire `self.lock`. Se `not self.conexao.in_transaction`, executa `BEGIN IMMEDIATE`. No exit limpo, executa `commit()`; em exceção, executa `rollback()` e relança a exceção (nunca suprime).
   - `executar_leitura(self, fn: Callable[[sqlite3.Connection], T]) -> T`:
     - Se `self.modo == MEMORIA`: adquire `self.lock`, executa `fn(self.conexao)` sem fechar a conexão.
     - Se `self.modo == DISCO_WAL`: abre conexão curta via `Path(os.path.abspath(self.db_path)).as_uri() + "?mode=ro"` com `uri=True, timeout=self.timeout_s`, executa `PRAGMA busy_timeout = 5000;`, `PRAGMA foreign_keys = ON;`, executa `fn(conn_ro)`, e no `finally` executa `conn_ro.rollback()` e `conn_ro.close()` (impedindo *checkpoint starvation* e travas de arquivo no Windows).
   - `checkpoint_passivo(self) -> Tuple[int, int, int]`: sob `self.lock` em modo `DISCO_WAL`, executa `PRAGMA wal_checkpoint(PASSIVE)` e retorna `(busy, log_frames, checkpointed_frames)`.
   - `fechar(self) -> None`: sob `self.lock`, se `DISCO_WAL` tenta `PRAGMA wal_checkpoint(TRUNCATE)` (ignorando apenas se houver leitores externos ativos sem erro silencioso de lógica) e fecha `self.conexao`.
3. **Extensão Idempotente da Tabela `epigenetica` (Preservando 3 Colunas Originais):**
   - Colunas originais preservadas intactas: `padrao_assinatura TEXT PRIMARY KEY`, `risco_aprendido REAL NOT NULL`, `observacoes TEXT NOT NULL`.
   - Colunas adicionadas via `PRAGMA table_info(epigenetica)` + `ALTER TABLE epigenetica ADD COLUMN ...`:
     - `s_hostil REAL DEFAULT 0.0`
     - `f_seguro REAL DEFAULT 0.0`
     - `cusum_acumulado REAL DEFAULT 0.0`
     - `eh_estrutural INTEGER DEFAULT 0`
     - `classe_causa TEXT DEFAULT 'AMBIENT_HOSTILE'`
     - `atualizado_ts TEXT DEFAULT ''`
4. **`ClassificacaoCausaEpigenetica(Enum)`**:
   - `TRANSIENT_LOCAL = "TRANSIENT_LOCAL"` (erros de importação/ambiente local, indisponibilidade transitória de módulo, timeout de socket local, `SyntaxError`).
   - `AMBIENT_HOSTILE = "AMBIENT_HOSTILE"` (`ACCESS_DENIED`, `CFG`, anomalia `DiagnosticoStub` 24B, falha repetida de hook).
   - `HARD_KERNEL_DEFENSE = "HARD_KERNEL_DEFENSE"` (`acg_ativo=True` via `GetProcessMitigationPolicy`, `ALERTA_MORTE` autenticado por HMAC).
5. **Contratos de Atualização em `EpigeneticaUpdater`** (parâmetros padrão calibrados na PoC 4; valores iniciais de referência $\alpha_0 = 1.0, \beta_0 = 1.0$, $\lambda \in [0.85, 0.98]$, $\Delta_{\max} \le 1.0$, CUSUM $(k, h)$):
   - `garantir_schema(self, db_conn: sqlite3.Connection, db_lock: Optional[threading.RLock] = None) -> None`
   - `registrar_sucesso_vetor(self, vetor: str, intel: Any, db_conn: sqlite3.Connection, db_lock: Optional[threading.RLock] = None) -> None` (aplica decaimento $\lambda \cdot s$ e incrementa $f \leftarrow \lambda \cdot f + 1.0$ para assinaturas compatíveis não marcadas como `HARD_KERNEL_DEFENSE`).
   - `registrar_missao_completa(self, resultado: Any, intel: Any, db_conn: sqlite3.Connection, training_pipeline: Optional[Any] = None, db_lock: Optional[threading.RLock] = None) -> None`:
     - Executa dentro de `db_lock` (se fornecido) com `BEGIN IMMEDIATE`.
     - Se `resultado.sucesso` for `True`: chama `registrar_sucesso_vetor`.
     - Para cada anticorpo em `resultado.anticorpos_gerados`:
       - Se `classe_causa == "TRANSIENT_LOCAL"`: **não** altera `s_hostil`, `cusum_acumulado` nem `risco_aprendido` acima de `0.69` (apenas registra log estruturado no `observacoes` se desejado, ou no `TrainingPipeline` — zero poluição de anticorpos!).
       - Se `classe_causa == "HARD_KERNEL_DEFENSE"`: marca `eh_estrutural = 1`, `risco_aprendido = 0.95`.
       - Se `classe_causa == "AMBIENT_HOSTILE"`: lê `(s_ant, f_ant, cusum_ant)`, aplica $s' = \lambda s_{\text{ant}} + \min(\Delta_{\max}, w_{\text{sev}})$, $f' = \lambda f_{\text{ant}}$, $C_t = \max(0, C_{t-1} + x_t - \mu_0 - k)$, calcula $R_{\text{post}} = \frac{s' + \alpha_0}{s' + f' + \alpha_0 + \beta_0}$; promove `eh_estrutural = 1` se $C_t \ge h$; grava `risco_aprendido = max(R_post, 0.92)` se `eh_estrutural == 1` senão `min(R_post, 0.89)`.
       - Compatibilidade estrita de legado: se o dicionário recebido **não** contiver a chave `"classe_causa"` e a assinatura ainda não existir na tabela (caso exato de `tests/test_human_on_the_loop_e_epigenetica.py#L184-L209`), preserva o valor `risco_estimado` inicial (limitado a `< 0.90` salvo `eh_estrutural=1`) e inicializa `(s_hostil, f_seguro)` consistentemente; atualizações subsequentes seguem a regra Beta/CUSUM.
   - `carregar_anticorpos_relevantes(...) -> List[Dict[str, Any]]`: inclui no dicionário retornado `eh_estrutural`, `s_hostil`, `f_seguro`, `cusum_acumulado` e `classe_causa` além dos campos já existentes (`padrao_assinatura`, `risco_aprendido`, ...).

#### D. Escudo Simplex-RTA, Espaço Bicameral & Token de Capacidade (`Core/escudo_simplex.py`, `yuki_e_nythral.py`, `Core/vetor_selector.py`)
1. **`ESPACO_ACOES_COMUM: Tuple[str, ...]`**: `("3A_nativo", "3B_python", "3C_aob", "BLUE_REVERTER", "REPORTAR_AO_OPERADOR")`.
2. **`ModoOperacaoSpore(Enum)`**:
   - `RED_ASSIMILAR = "RED_ASSIMILAR"`
   - `BLUE_CONTER_REVERTER = "BLUE_CONTER_REVERTER"`
3. **`DiagnosticoBootCapacidades(dataclass, frozen=True)`**:
   - `assimilador_nativo_ok: bool`, `erro_nativo: str`
   - `assimilador_python_ok: bool`, `erro_python: str`
   - `hivemind_resolver_ok: bool`, `erro_resolver: str`
   - `erros_por_vetor: Dict[str, str]`
4. **`OpiniaoSubjetiva(dataclass, frozen=True)`** (`[E8]`, `[E9]`):
   - `crenca: float` ($b \in [0, 1]$)
   - `descrenca: float` ($d \in [0, 1]$)
   - `incerteza: float` ($u \in [0, 1]$)
   - `taxa_base: float = 0.5` ($a_0 \in [0, 1]$)
   - Invariante validada em `__post_init__`: $|(b + d + u) - 1.0| \le 10^{-4}$ e $b, d, u \ge 0.0$.
   - Propriedade `probabilidade_projetada: float` $= b + a_0 \cdot u$.
5. **`PropostaHemisferio(dataclass, frozen=True)`**:
   - `emissor: str` (`"Yuki"` | `"Nythral"` | `"LLM"`)
   - `distribuicao: Dict[str, float]` (sobre `ESPACO_ACOES_COMUM`, $\sum P(a) = 1.0$)
   - `opiniao: OpiniaoSubjetiva`
   - `em_delirio: bool = False`
   - `norma_frobenius: float = 0.0`
   - `entropia_bits: float = 0.0`
6. **`TokenCapacidadeMissao(dataclass, frozen=True)`** (Fronteira Plano Lento $\to$ Plano Rápido):
   - `missao_id: str` (UUIDv4)
   - `pid_alvo: int`
   - `processo_creation_time_100ns: int` (`GetProcessTimes`)
   - `modo: ModoOperacaoSpore`
   - `nome_funcao: str`
   - `vetores_autorizados: Tuple[str, ...]` (imutável)
   - `probabilidade_posterior: float`
   - `divergencia_js: float`
   - `limiar_paranoia: float`
   - `emitido_monotonic_ns: int`
   - `expira_monotonic_ns: int`
   - `snapshot_anticorpos: Tuple[Tuple[str, float, bool], ...]` (`(assinatura, risco, eh_estrutural)`)
   - `assinatura_hmac: str` (HMAC-SHA256 sobre serialização canônica de todos os campos acima usando `MotherMind._chave_feromonio`).
   - Método `verificar_hmac(self, chave_colonia: bytes) -> bool` via `hmac.compare_digest`.
7. **`DecisaoEscudo(dataclass, frozen=True)`**:
   - `aprovado: bool`
   - `estado_rta: str` (`"APPROVED_FOR_DISPATCH"` | `"VETOED_FAIL_CLOSED"` | `"MODO_CONTINGENCIA_HAC"`)
   - `modo: ModoOperacaoSpore`
   - `vetores_autorizados: Tuple[str, ...]`
   - `probabilidade_posterior: float`
   - `log_odds_sprt: float`
   - `divergencia_js: float`
   - `opiniao_fundida: OpiniaoSubjetiva`
   - `motivos_veto: Tuple[str, ...]`
   - `token: Optional[TokenCapacidadeMissao] = None`
8. **`AdaptadorEspacoBicameral`**:
   - `projetar_yuki(yuki: Optional[HemisferioYuki], intel: IntelReport, modo: ModoOperacaoSpore, perfil: str = "assimilador") -> PropostaHemisferio`:
     - Se `yuki is None` ou perfil ausente em `yuki.cerebros_mestre` (*cold start*): retorna distribuição uniforme sobre vetores aplicáveis ao `modo` e `OpiniaoSubjetiva(0.0, 0.0, 1.0, 0.5)`.
     - Se perfil presente: projeta vetor de 4 sensores operacionais `[0.5, intel.nivel_paranoia_inicial - 0.40, (0.50 - 0.75) * 5.0, +1.5 se (intel.cfg_ativo or intel.acg_ativo or any(intel.hooks_ntdll.values())) else -0.5]`, computa ativações `tanh(W · x)` e verifica saúde: detecta delírio se houver saturação severa (`abs(w) >= 4.5`), norma Frobenius acima do limite homeostático, ou recorde negativo com peso excitatório em skill de ataque (`assimilar_no` positivo quando `recorde < 0`). Sob delírio: marca `em_delirio=True` e amplia descrença/incerteza.
   - `projetar_nythral(nythral: Optional[HemisferioNythral], vetores_candidatos: List[VetorPrioritizado], intel: IntelReport, modo: ModoOperacaoSpore) -> PropostaHemisferio`:
     - Usa estatísticas UCB1 operacionais de `HemisferioNythral` (novo registro `avaliar_vetores_operacionais`) combinadas aos scores estruturais de `vetores_candidatos`, aplicando máscara dura (`acg_ativo` zera `3A_nativo`/`3B_python`/`3C_aob` em modo Red) e normalizando via softmax em `ESPACO_ACOES_COMUM`.
   - `projetar_llm(resposta_llm: Optional[RespostaLLMEstruturada]) -> OpiniaoSubjetiva`:
     - Se `None`, `erro_ou_fallback=True` ou `confianca_estimada < 0.0`: retorna `OpiniaoSubjetiva(0.0, 0.0, 1.0, 0.5)`.
     - Caso válido: aplica piso `u >= 0.10`, mapeando decisão afirmativa para `b = (1 - u) * c` e veto (`ABORTAR`, `EXECUTAR_FALLBACK_REGRA4`, `RECUAR_*`) para `d = (1 - u) * c`.
9. **`EscudoSimplexRTA`**:
   - Estado interno: `modo_contingencia_hac: bool`, `ciclos_estaveis_consecutivos: int`, `k_estavel_requerido: int` (calibrado na PoC 4), `tau_divergencia_js: float` (calibrado na PoC 4), `limiar_bayesiano: float = 0.85` (`log_odds >= ln(0.85/0.15) = 1.7346`).
   - `avaliar_e_emitir_token(...) -> DecisaoEscudo`:
     - Implementa fusão por média de Lógica Subjetiva (`[E9]`) com desconto por confiabilidade, cálculo de $D_{\text{JS}}$ (`[E10]`) em `ESPACO_ACOES_COMUM` (ignorado apenas quando pelo menos um hemisfério tem $u \ge 0.95$), atualização sequencial SPRT *log-odds* sobre evidências observáveis do `IntelReport` + `DiagnosticoBootCapacidades` + anticorpos Beta/CUSUM, histerese *reverse-switching* (`[E3]`) e emissão do `TokenCapacidadeMissao` assinado.
   - `registrar_fechamento_ciclo(self, sucesso: bool, delirio_detectado: bool) -> None`: atualiza o contador de histerese $K_{\text{estável}}$.

#### E. `SporeChassis` Polimórfico Red/Blue & Unificação na `MotherMind`
1. **`SporeChassis` (`Spores/spore_chassis.py`)**:
   - **Assinaturas existentes preservadas sem quebra:** `__init__(chave_feromonio, skills, geracao=1, epigenetica=None, pesos_herdados=None)` e `agir(alvo: NoVirtual, exploracao=0.15, silencioso=False)`.
   - **Novos métodos polimórficos (Plano Rápido):**
     - `projetar_sensores_operacionais(self, intel: IntelReport) -> List[float]`: retorna lista exata de `4` floats compatível com `MicroCerebroSpore(num_sensores=4)`.
     - `executar_missao_operacional(self, token: TokenCapacidadeMissao, ciclo: CicloOperacional, valor_original: str = "BLOQUEADO", valor_assimilado: str = "ASSIMILADO", timeout_total_ms: int = 60000) -> Tuple[Any, List[PacotesSpore]]`:
       - Valida estado `self.vivo` e HMAC de `token` com `self._chave_feromonio`;
       - Atualiza `self.estado` via `atualizar_crenca_bayesiana` com `token.probabilidade_posterior`;
       - Se `token.modo == ModoOperacaoSpore.RED_ASSIMILAR`: exige `self.estado.confianca >= self.LIMIAR_BAYESIANO_ACAO` (ou `token.probabilidade_posterior >= 0.85`), executa `ciclo.executar_missao(..., token_capacidade=token, chave_feromonio=self._chave_feromonio)` e emite `PacotesSpore(CategoriaIntel.ASSIMILACAO, ...)` em sucesso ou `kill_switch` se paranoia >= `LIMIAR_PARANOIA_KILL` com evidência hostil confirmada;
       - Se `token.modo == ModoOperacaoSpore.BLUE_CONTER_REVERTER`: executa `ciclo.reverter_missao(pid=token.pid_alvo, nome_funcao=token.nome_funcao)` com drenagem/quiescência e emite `PacotesSpore(CategoriaIntel.CONHECIMENTO, ...)` em sucesso.
2. **`MotherMind` (`mother.py`)**:
   - Mantém `self.conexao` e `self.cursor` públicos, delegando a criação e governança para `self.db_gateway = GerenciadorSQLiteWAL(db_path)` e `self._db_lock = self.db_gateway.lock`.
   - Mantém atributos internos de tríade: `self.yuki: HemisferioYuki`, `self.nythral: HemisferioNythral`, `self.escudo_rta: EscudoSimplexRTA`, `self.skill_registry: SkillRegistry`, `self.context_builder: ContextBuilder`, `self.diagnostico_boot: DiagnosticoBootCapacidades`.
   - `inicializar_ciclo_operacional(self, llm_adapter=None, mostrar_telemetria: bool = True) -> CicloOperacional`: instancia `AssimiladorNativo`, `HivemindResolver` e `AssimiladorPython` com captura explícita `(ImportError, OSError, RuntimeError)`, populando `self.diagnostico_boot` (proibido `except Exception: pass`).
   - `assimilar_alvo(self, pid: int, nome_funcao: str = "decisao_firewall", valor_original: str = "BLOQUEADO", valor_assimilado: str = "ASSIMILADO", mostrar_telemetria: bool = False, yuki: Optional[Any] = None, nythral: Optional[Any] = None, modo: ModoOperacaoSpore = ModoOperacaoSpore.RED_ASSIMILAR) -> ResultadoMissao`:
     - Orquestra o fluxo completo Plano Lento (Escudo + `ContextBuilder`/`SkillRegistry` se impasse e LLM ativo + Token HMAC) $\to$ Plano Rápido (`SporeChassis.executar_missao_operacional` + `CicloOperacional`) $\to$ Drenagem assíncrona (`assimilar_pacote` + `EpigeneticaUpdater` + `supervisionar_e_curar_yuki` + atualização UCB1 de `Nythral`).
   - `reverter_alvo(self, pid: int, nome_funcao: str = "decisao_firewall", ciclo: Optional[CicloOperacional] = None) -> ResultadoDesassimilacao`: aciona `SporeChassis` em modo `BLUE_CONTER_REVERTER` sob token assinado.

---

### 3.3 Máquina de Estados e Fluxo Lógico (Tradução em Linguagem Estruturada)

1. **Estado `INIT_BOOT` (Plano Lento — `MotherMind.__init__` / `inicializar_ciclo_operacional`):**
   - Abre `GerenciadorSQLiteWAL`, aplica PRAGMAs (`busy_timeout=5000`, `foreign_keys=ON`, `synchronous=NORMAL`, `journal_mode=WAL` se disco) e migra `epigenetica` idempotentemente preservando dados existentes.
   - Inicializa `SkillRegistry` e `ContextBuilder`.
   - Instancia `HivemindResolver`, `AssimiladorNativo` e `AssimiladorPython` registrando quaisquer falhas reais em `DiagnosticoBootCapacidades` (nunca silencia exceções).
2. **Estado `RECON_E_SUPERVISAO_YUKI` (Plano Lento — Pré-Despacho):**
   - Executa reconhecimento passivo `IntelligenceGatherer.analisar_alvo(pid)` e captura `creation_time_100ns = driver.obter_creation_time_processo(pid)` (se falhar por PID inexistente/acesso negado, transiciona direto para `VETOED_FAIL_CLOSED`).
   - Carrega histórico epigenético via `GerenciadorSQLiteWAL.executar_leitura` + `EpigeneticaUpdater.carregar_anticorpos_relevantes`.
   - Audita `Yuki` (`supervisionar_e_curar_yuki` caso `assimilador` ou `engenheiro_binario` apresente pesos tóxicos/saturados) e projeta propostas `Yuki` e `Nythral` em `ESPACO_ACOES_COMUM`.
3. **Estado `ESCUDO_SIMPLEX_AVALIACAO` (Plano Lento):**
   - **Portão Duro SCT (Incontroláveis):** se `acg_ativo` em modo Red, `paranoia_inicial >= limiar_paranoia`, capacidade necessária com erro em `DiagnosticoBootCapacidades`, ou anticorpo `eh_estrutural == 1` eliminar todos os vetores -> transiciona para `VETOED_FAIL_CLOSED` e retorna `ResultadoMissao(sucesso=False, ...)` sem tocar `VirtualAllocEx`.
   - **Portão Conflito Bicameral:** calcula $D_{\text{JS}}(P_{\text{Yuki}} \parallel P_{\text{Nythral}})$ quando ambos têm $u < 0.95$ e funde opiniões subjetivas (Averaging Fusion). Se $D_{\text{JS}} > \tau_{\text{div}}$ ou `em_delirio` ativo:
     - Se `llm_adapter` disponível, consulta `ContextBuilder.construir_contexto_impasse` + `llm_adapter.inferir_impasse` + `_auditar_inferencia_llm` (no Plano Lento!).
     - Se LLM indisponível/fallback (`u = 1.0`) ou vetar -> entra em `MODO_CONTINGENCIA_HAC` (ou `VETOED_FAIL_CLOSED` caso não haja consenso mínimo seguro).
   - **Portão SPRT Log-Odds:** acumula $L_n$ das evidências verificáveis (`runtime`, `stubs_ntdll`, `CFG`, `ACG`, `epigenetica`, `opiniao_fundida`). Em modo Red, se $\sigma(L_n) < 0.85$ -> `VETOED_FAIL_CLOSED`. Em modo Blue (`BLUE_CONTER_REVERTER`), autoriza se existir `RegistroHookAtivo` e o processo estiver vivo.
   - Emite `TokenCapacidadeMissao` imutável com HMAC-SHA256 e TTL (`expira_monotonic_ns`).
4. **Estado `PLANO_RAPIDO_EXECUCAO` (`SporeChassis` + `CicloOperacional`):**
   - Verifica `token.verificar_hmac(_chave_feromonio)`, `monotonic_ns() <= expira_monotonic_ns`, `GetProcessTimes(pid) == processo_creation_time_100ns` e rechecagem rápida de ACG.
   - Durante esta fase é **proibido** chamar `llm_adapter` ou escrever diretamente no SQLite; eventos são enfileirados em `TelemetriaStream.emitir(...)` (latência sub-ms).
   - **Modo Red:** executa cascata `vetores_autorizados` (`3B_python`, `3A_nativo`, `3C_aob`). Em `3B` sob Python 3.15+, usa caminho PEP 788 (se validado na PoC 1) ou 81B com check `Py_IsFinalizing`. Em `3A`/`3C`, respeita $W \oplus X$ (`0x04 -> 0x20`) e CFG se `cfg_ativo`. Em qualquer falha pós-alocação, `finally` libera páginas remotas e fecha handles.
   - **Modo Blue (`desassimilar_nativo`):**
     1. `aplicar_patch_atomico` restaura `bytes_originais` + `FlushInstructionCache`.
     2. `aguardar_quiescencia_regiao` valida threads externas fora da `shadow_page` (pulando `GetCurrentThreadId()` se mesmo PID) + `grace_ms`.
     3. `liberar_pagina_remota` libera `shadow_page` e `string_remota` (`MEM_RELEASE`, `paginas_liberadas == 2`).
     4. `GetExitCodeProcess == 259` confirma sobrevivência do alvo; `finally` fecha `handle_proc`.
5. **Estado `POS_MISSAO_DRENAGEM_E_APRENDIZADO` (Retorno ao Plano Lento):**
   - `MotherMind` assimila `PacotesSpore` assinados retornados pelo `SporeChassis` (barreira HMAC + Enum).
   - Atualiza tabela `epigenetica` via `GerenciadorSQLiteWAL` (`BEGIN IMMEDIATE` sob `RLock`) aplicando classificação causal (`TRANSIENT_LOCAL` vs `AMBIENT_HOSTILE` vs `HARD_KERNEL_DEFENSE`), Beta-Binomial + $\lambda$ + $\Delta$-cap + CUSUM, e registra interação no `TrainingPipeline`.
   - Atualiza `HemisferioNythral.registrar_resultado_vetor_operacional`, `EscudoSimplexRTA.registrar_fechamento_ciclo`, e executa `PRAGMA wal_checkpoint(PASSIVE)` quando aplicável.

---

## 4. Critérios Objetivos de Aceite e Testes Reais Obrigatórios (Zero Mocks — Regra 1 & 14)

- **Invariante 1 (PoCs de Bancada — Nó 1):**
  - `PoC 1`: `AssimiladorPython` assimila processo `Python 3.15.0` vivo **sem** `import threading` prévio com saída real modificada; sob encerramento (`Py_Finalize` / `atexit`), o caminho PEP 788 retorna erro limpo (`!= 0`) sem `Fatal Python error` / crash do processo alvo, e `PythonShellcodeBuilder.construir_shellcode` mantém exatamente `81` bytes e `3` `call rax`.
  - `PoC 2`: Subprocesso x64 real com `>= 4` threads nativas (`CreateThread`) invocando continuamente função alocada em `PAGE_EXECUTE_READ` (e `vitima_sem_simbolos.exe` em E2E) sobrevive a ciclos consecutivos de `assimilar_nativo` -> `desassimilar_nativo` sem `0xC0000005`, retornando `paginas_liberadas == 2` (`MEM_FREE`) e mantendo na AST de `desassimilar_nativo` `max(linhas(aplicar_patch_atomico)) < min(linhas(liberar_pagina_remota))`.
  - `PoC 3`: Teste com `ThreadPoolExecutor(max_workers=12)` executando centenas de leituras/escritas concorrentes em banco SQLite WAL em disco e em `:memory:` serializado alcança `0` erros `SQLITE_BUSY` / `SQLITE_BUSY_SNAPSHOT`, zero crescimento descontrolado de `-wal` pós-checkpoint, e latência p95/p99 medida e reportada em `04_implementacao.md`.
  - `PoC 4`: Tabela empírica de calibração registrada em `04_implementacao.md` provando $P(H \mid E) \ge 0.85$ em alvos limpos (`vitima_sem_simbolos.exe`, `vitima_laboratorio_v2.py`) e veto imediato em cenários hostis/delírio.
- **Invariante 2 (Compatibilidade Integral da Suíte Existente):**
  - `116/116` testes pré-existentes permanecem 100% verdes (incluindo `test_hivemind.py`, `test_dsu_reversivel_e_cfg.py`, `test_degrau3b_python.py`, `test_integracao_mothermind.py`, `test_human_on_the_loop_e_epigenetica.py`, `test_llm_integration.py` e `test_auditoria_forense_zero_mocks_global.py`).
- **Condições adversariais exigidas na nova suíte (`tests/test_unificacao_triade_chassi.py`, Zero Mocks):**
  1. **Veto de Delírio Sináptico Pré-Despacho:** Injetar pesos saturados/tóxicos reais em `HemisferioYuki` e acionar `MotherMind.assimilar_alvo(...)` — provar que o escudo bloqueia ou comuta para contingência **antes** de acionar `CicloOperacional` (0 alocações remotas) e cura os pesos via `supervisionar_e_curar_yuki`.
  2. **Conflito Bicameral ($D_{\text{JS}} > \tau_{\text{div}}$) & Fallback LLM ($u=1.0$):** Forçar divergência real entre propostas de `Yuki` e `Nythral` com `LlamaCppAdapter` apontando para `.gguf` inexistente (`erro_ou_fallback=True`) — provar neutralização do LLM ($u=1.0$) e abstenção determinística *fail-closed*.
  3. **ACG Ativo & Reúso de PID / Token Adulterado (CWE-367):** Testar token com `signature` adulterada (`hmac` falha), token com `expira_monotonic_ns` expirado, token com `processo_creation_time_100ns` divergente (novo processo real substituindo PID antigo) e `IntelReport` com `acg_ativo=True` — provar aborto pré-alocação em 100% dos casos.
  4. **Imunidade contra Envenenamento Epigenético (*Belief Poisoning*) vs. Persistência CUSUM & `ALERTA_MORTE`:**
     - Disparar falha `TRANSIENT_LOCAL` (ex.: erro de ambiente/timeout simulado em processo/socket real) -> provar que `s_hostil`, `cusum_acumulado` e `risco_aprendido` não promovem bloqueio permanente (`< 0.70`).
     - Disparar múltiplas falhas `AMBIENT_HOSTILE` reais (`ACCESS_DENIED` / processo protegido real) -> provar que `1` episódio mantém `risco_aprendido < 0.90` ($\Delta$-cap), e episódios repetidos além de CUSUM $h$ promovem `eh_estrutural == 1` (`risco_aprendido >= 0.90`).
     - Validar que `ALERTA_MORTE` HMAC de `NoVirtual` honeypot continua imunizando na Geração 2 (`risco >= 0.80`).
  5. **Ciclo Unificado Red + Blue E2E Real:** `MotherMind.assimilar_alvo(...)` -> `SporeChassis` (`RED_ASSIMILAR`) -> `vitima_sem_simbolos.exe` emite string assimilada -> `MotherMind.reverter_alvo(...)` -> `SporeChassis` (`BLUE_CONTER_REVERTER`) -> `2` páginas `MEM_FREE` -> vítima viva voltando a emitir `BLOQUEADO`.
  6. **Auditoria de Boot Sem Supressão:** Simular falha real de inicialização (ex.: objeto resolvedor inválido/exceção em inicialização) garantindo captura em `DiagnosticoBootCapacidades` e ausência total de `except Exception: pass` via varredura AST em `mother.py`.
- **Limiar de confiabilidade (Regra 8):** `100%` dos testes das PoCs (Nó 1), `100%` dos testes existentes (`116/116`) e `100%` dos novos testes E2E/adversariais devem passar em execução consecutiva pós-última edição (`> 85%` em estresse concorrente com meta operacional de `0` falhas espúrias em `3` execuções completas).

---

## 5. Gatilho Mandatório de Bloqueio para o Programador (Chat 5)

Se durante a implementação ou execução real das PoCs (Nó 1) ou módulos subsequentes surgir barreira de kernel, erro de runtime em `python315.dll`, falha de `GetThreadContext`, contenção irrecuperável no WAL do `SQLite 3.53.4`, ou incompatibilidade com algum invariante desta spec, **NÃO improvise contorno nem mock**: grave o diagnóstico bruto completo em `docs/pipeline/ciclos/2026-11-17_unificacao_triade_chassi/04_implementacao.md` com `status: BLOCKED_DIAGNOSTICO` e devolva imediatamente ao **Chat 1**.
