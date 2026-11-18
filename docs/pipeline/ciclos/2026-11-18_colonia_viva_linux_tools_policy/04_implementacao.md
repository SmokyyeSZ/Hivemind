---
cycle_id: "2026-11-18_colonia_viva_linux_tools_policy"
stage: "04_implementacao"
author_role: "Chat 5 - Programador Cirúrgico"
status: "READY_FOR_AUDIT"
based_on:
  - "03_spec_dag.md"
  - "05_auditoria.md"
updated_at: "2026-11-18T15:40:30"
---

# Relatório de Implementação Cirúrgica — `2026-11-18_colonia_viva_linux_tools_policy` (Rodada de Correção Cirúrgica pós-`05_auditoria.md`)

## 1. Análise Pré-Código de Pontos de Falha Aplicada (Regra 13)
- **Correção `[BLOQUEANTE]` PEP Anti-Injection (`Core/terminal_harness.py:1059, 1247, 1326`):** Removida a guarda fail-open `if flags_permitidas and ...` em `TerminalToolHarness.validar_argumentos_anti_injection`, tornando incondicional `if flag_nome not in flags_permitidas:` mesmo quando `--help` não emite flags (`ficha.flags_descobertas == ()`). Extraído `_reparar_com_estado` mantendo `_reparar_argumentos_com_help` retrocompatível: se oráculo LLM (`inferir_impasse`) propuser flag ou token vetado pelo PEP e nenhuma flag válida do `--help` reparar a linha, `aprender_e_executar` aborta deterministicamente com `RelatorioImpasseRegra4(status_epistemico="ABORTO_REGRA_4_ANTI_INJECTION")` sem disparar o subprocesso.
- **Correção `[NAO-BLOQUEANTE]` Teardown `selector` (`Core/terminal_harness.py:785, 792`):** Substituído `except Exception: pass` ao redor de `sel.unregister(key.fileobj)` e `OSError` no fechamento de pipes por captura explícita `except (KeyError, ValueError, OSError) as exc: logger.debug(...)` (Regra 7).
- **Observação Windows `.exe` (`README.md:95`):** Documentado explicitamente que no Windows o `PolicyEngine` avalia o `basename` completo com extensão (`python.exe` ou glob `python*`).
- **Invariantes preservados da entrega base:** Win32 Job Object atômico (`CreateProcessW(..., CREATE_SUSPENDED)` + `AssignProcessToJobObject` antes de `ResumeThread`, `os.devnull` em `hStdInput`), `PolicyEngine` CRUD + 0-regras aberto + `DENY > ALLOW`, `GerenciadorSQLiteWAL` (`checkpoint_truncar(estrito=True)` / `VACUUM INTO`), `EpigeneticaUpdater` `?mode=ro` seguro, `EscudoSimplexRTA` multi-domínio, `OrquestradorColoniaViva` (`max_spores`, Circuit Breaker) e CLI/REPL `main.py`.

## 2. Inventário Exato de Alterações no Código
| Arquivo | Ação (`CRIADO` \| `ALTERADO`) | Símbolos / Blocos Modificados | Conformidade com `03_spec_dag.md` e `05_auditoria.md` |
| :--- | :--- | :--- | :--- |
| `tests/test_pocs_colonia_viva.py` | CRIADO | `TestPoCsColoniaViva` (PoCs 1A–1D em Win32 + 1E condicional `[LINUX-BANCADA]`) | Nó 1 (§3.1 #1, §4 Inv. 1) |
| `Core/policy_engine.py` | CRIADO | `EfeitoPolitica`, `RegraPolitica`, `ConfigColoniaViva`, `DecisaoPolitica`, `PolicyEngine` CRUD/PDP (`0` regras = aberto) | Nó 2 (§3.1 #2, §3.2 C) |
| `Core/terminal_harness.py` | CRIADO | `validar_argumentos_anti_injection` incondicional contra lista vazia, `_reparar_com_estado`, `_executar_posix_selector` sem `except Exception: pass`, JobObject Win32/POSIX e `ToolRegistry` isolado | Nó 3 (§3.1 #3, §3.2 A/D) + `05_auditoria.md` `[BLOQUEANTE]` & `[NAO-BLOQUEANTE]` |
| `Core/colonia_viva.py` | CRIADO | `EstadoColonia`, `TarefaColonia`, `TelemetriaColonia`, `OrquestradorColoniaViva` | Nó 5 (§3.1 #4, §3.2 G) |
| `tests/test_colonia_viva_e2e.py` | CRIADO | `TestColoniaVivaE2E` (`test_e2e_01`–`test_e2e_06`, `test_e2e_07` `[LINUX-BANCADA]` e `test_e2e_08_pep_anti_injection_help_vazio_e_llm_adversarial` com `OllamaAdapter` HTTP loopback real) | Nó 6 (§3.1 #5, §4 Inv. 2) + `05_auditoria.md` Probe 3 |
| `Core/sqlite_gateway.py` | ALTERADO | `checkpoint_truncar`, `gerar_snapshot_portatil` | Nó 2 (§3.1 #6, §3.2 B) |
| `Core/epigenetica_updater.py` | ALTERADO | `anticorpo_casa_alvo(..., alvo_recurso=...)`, `carregar_anticorpos_relevantes` (`?mode=ro` + legado) | Nó 2 (§3.1 #7, §2) |
| `Core/ollama_adapter.py` | ALTERADO | Default `endpoint_url = "http://127.0.0.1:11434"` | Nó 2 (§3.1 #8, §2) |
| `Core/llm_factory.py` | ALTERADO | `ConfiguracaoLLM.endpoint_url = "http://127.0.0.1:11434"` | Nó 2 (§3.1 #9) |
| `Core/intelligence_gatherer.py` | ALTERADO | `/proc/{pid}` sob `yama.ptrace_scope=1` e `analisar_recurso_portatil` | Nó 2 (§3.1 #10) |
| `Spores/rede_micelial_tcp.py` | ALTERADO | `_resolver_ipv4_estrito`, `_criar_diretorio_socket_af_unix`, guarda `win32` em `ControladorHotSwapDSU` | Nó 2 (§3.1 #11, §3.2 E) |
| `Spores/arena_ctf_defensiva.py` | ALTERADO | Failover `AF_UNIX` privado em POSIX e `AF_INET` IPv4 explícito | Nó 2 (§3.1 #12, §3.2 E) |
| `Spores/motor_aprendizado_cli.py` | ALTERADO | Remoção de `HOSTS_PERMITIDOS`, `exigir_json: bool = False`, delegação para `TerminalToolHarness` | Nó 3 (§3.1 #13) |
| `Core/escudo_simplex.py` | ALTERADO | `DominioOperacional`, `CLI_EXECUCAO`/`REDE_SONDA`, `TokenCapacidadeMissao` e `_calcular_log_odds_sprt_cli_rede` | Nó 4 (§3.1 #14, §3.2 F) |
| `Spores/spore_chassis.py` | ALTERADO | `SporeChassis.executar_missao_ferramenta` | Nó 4 (§3.1 #15, §3.2 F) |
| `mother.py` | ALTERADO | `PolicyEngine` + `TerminalToolHarness`, boot cross-platform, `orquestrar_missao_ferramenta`, `fechar()` limpo | Nó 4 (§3.1 #16, §2) |
| `main.py` | ALTERADO | `--endpoint http://127.0.0.1:11434`; subcomandos `policy`, `tool`, `swarm`, `db`, `shell` | Nó 5 (§3.1 #17, §3.2 G) |
| `README.md` | ALTERADO | Documentação multiplataforma + nota de matching `basename`/`.exe`/glob no Windows | Nó 5 (§3.1 #18) + `05_auditoria.md` |

## 3. Evidência Bruta de Execução e Testes Reais (Pós-Última Edição)
- **Comando(s) executado(s):**
  1. `python -X faulthandler -W error::ResourceWarning -u -m unittest tests.test_colonia_viva_e2e tests.test_pocs_colonia_viva tests.test_auditoria_forense_zero_mocks_global -v`
  2. `python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v`
  3. Verificação AST (`mother.py` e `Core/terminal_harness.py`) + `git status --short`
- **Ambiente real:** `Python 3.15.0 (tags/v3.15.0:d220409, Oct  9 2026, 11:55:56) [MSC v.1951 64 bit (AMD64)]` | `Windows-11-10.0.26200-SP0 AMD64`
- **Saída real preservada (sem edição nem omissão de falhas):**
```text
test_e2e_01_policy_crud_completo_precedencia_deny_allow_e_zero_regras (test_colonia_viva_e2e.TestColoniaVivaE2E.test_e2e_01_policy_crud_completo_precedencia_deny_allow_e_zero_regras) ... ok
test_e2e_02_colonia_viva_max_spores_10_e_redimensionamento_dinamico (test_colonia_viva_e2e.TestColoniaVivaE2E.test_e2e_02_colonia_viva_max_spores_10_e_redimensionamento_dinamico) ... ok
test_e2e_03_circuit_breaker_econnrefused_isola_alvo_preservando_outro (test_colonia_viva_e2e.TestColoniaVivaE2E.test_e2e_03_circuit_breaker_econnrefused_isola_alvo_preservando_outro) ... ok
test_e2e_04_subprocessos_cli_policy_tool_swarm_db_checkpoint_snapshot (test_colonia_viva_e2e.TestColoniaVivaE2E.test_e2e_04_subprocessos_cli_policy_tool_swarm_db_checkpoint_snapshot) ... ok
test_e2e_05_main_shell_actor_repl_eof_e_comandos_reais (test_colonia_viva_e2e.TestColoniaVivaE2E.test_e2e_05_main_shell_actor_repl_eof_e_comandos_reais) ... ok
test_e2e_06_adversariais_backpressure_injection_ro_db_busy_e_sinal (test_colonia_viva_e2e.TestColoniaVivaE2E.test_e2e_06_adversariais_backpressure_injection_ro_db_busy_e_sinal) ... ok
test_e2e_07_linux_hardened_subproc_killpg_epoll_afunix_sudo (test_colonia_viva_e2e.TestColoniaVivaE2E.test_e2e_07_linux_hardened_subproc_killpg_epoll_afunix_sudo) ... skipped '[LINUX-BANCADA] Teste POSIX Linux Hardened (killpg, EpollSelector, sudo -n, AF_UNIX) para execução real em Linux.'
test_e2e_08_pep_anti_injection_help_vazio_e_llm_adversarial (test_colonia_viva_e2e.TestColoniaVivaE2E.test_e2e_08_pep_anti_injection_help_vazio_e_llm_adversarial)
Regressão de auditoria (Probe 3): comprova que, mesmo quando `--help` não revela nenhuma ... ok
...
test_poc1a_win32_job_object_atomico_arvore_neto_sem_leak (test_pocs_colonia_viva.TestPoCsColoniaViva.test_poc1a_win32_job_object_atomico_arvore_neto_sem_leak) ... ok
test_poc1b_wal_concorrencia_e23_10_workers_checkpoint_e_vacuum_into (test_pocs_colonia_viva.TestPoCsColoniaViva.test_poc1b_wal_concorrencia_e23_10_workers_checkpoint_e_vacuum_into) ... ok
test_poc1c_tool_learn_nao_json_classificacao_e_anti_injection (test_pocs_colonia_viva.TestPoCsColoniaViva.test_poc1c_tool_learn_nao_json_classificacao_e_anti_injection) ... ok
test_poc1d_zero_regras_sem_trava_e_compatibilidade_win32_dsu_ipv4 (test_pocs_colonia_viva.TestPoCsColoniaViva.test_poc1d_zero_regras_sem_trava_e_compatibilidade_win32_dsu_ipv4) ... ok
test_poc1e_linux_hardened_epoll_killpg_sudo_afunix (test_pocs_colonia_viva.TestPoCsColoniaViva.test_poc1e_linux_hardened_epoll_killpg_sudo_afunix) ... skipped 'PoC 1E [LINUX-BANCADA] exclusiva de ambiente Linux/POSIX'
...
----------------------------------------------------------------------
Ran 150 tests in 122.320s

OK (skipped=2)

PYTHON: 3.15.0 (tags/v3.15.0:d220409, Oct  9 2026, 11:55:56) [MSC v.1951 64 bit (AMD64)]
PLATFORM: Windows-11-10.0.26200-SP0 AMD64
MOTHER_EXCEPT_PASS: []
HARNESS_PASS_EXCEPT_LINES: [327, 750, 760]
```

## 4. Diagnóstico de Bloqueio (Preencher APENAS se `status == BLOCKED_DIAGNOSTICO`)
N/A — `status: READY_FOR_AUDIT` (zero bloqueios; `[BLOQUEANTE]` e `[NAO-BLOQUEANTE]` de `05_auditoria.md` integralmente resolvidos e cobertos por `test_e2e_08_pep_anti_injection_help_vazio_e_llm_adversarial`).
