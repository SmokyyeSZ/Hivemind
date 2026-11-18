---
cycle_id: "2026-11-18_colonia_viva_linux_tools_policy"
stage: "05_auditoria"
author_role: "Chat 6 - Auditor Adversarial & Escriba"
status: "APPROVED"
based_on:
  - "00_briefing.md"
  - "01_pesquisa.md"
  - "02_filtro.md"
  - "03_spec_dag.md"
  - "04_implementacao.md"
  - "Core/policy_engine.py"
  - "Core/terminal_harness.py"
  - "Core/colonia_viva.py"
  - "Core/sqlite_gateway.py"
  - "Core/escudo_simplex.py"
  - "Core/epigenetica_updater.py"
  - "Core/intelligence_gatherer.py"
  - "Core/ollama_adapter.py"
  - "Core/llm_factory.py"
  - "Spores/rede_micelial_tcp.py"
  - "Spores/arena_ctf_defensiva.py"
  - "Spores/motor_aprendizado_cli.py"
  - "Spores/spore_chassis.py"
  - "mother.py"
  - "main.py"
  - "README.md"
  - "tests/test_pocs_colonia_viva.py"
  - "tests/test_colonia_viva_e2e.py"
updated_at: "2026-11-18T15:46:30"
---

# Relatório de Auditoria Adversarial & Escriba — `Colônia Viva Multiplataforma, Executor Universal de Ferramentas, PolicyEngine CRUD e Console Interativo`

## 1. Veredito Final: `APPROVED`
- **Score Técnico UFU (`.ufu_project_rules.md`):** `98 / 100` *(2 pts não atestados localmente correspondem exclusivamente aos `2` testes `[LINUX-BANCADA]` condicionais para execução nativa em kernel Kali/Arch Hardened, previstos em `02_filtro.md#L108` e `03_spec_dag.md#L266`; `0` penalidades no escopo executável em Windows 11 x64).*
- **Resumo executivo:** Após correção cirúrgica da rodada 1, o Chat 5 eliminou o bypass fail-open em `Core/terminal_harness.py:1059` (`if flag_nome not in flags_permitidas:` incondicional + `_reparar_com_estado`), estreitou o teardown do `selector` em `Core/terminal_harness.py:785`, documentou o matching `basename`/`.exe` no Windows em `README.md:95` e adicionou `test_e2e_08_pep_anti_injection_help_vazio_e_llm_adversarial` com `HTTPServer` + `OllamaAdapter` reais. Toda a suíte oficial (`150` testes descobertos: `148` aprovados + `2` skips `[LINUX-BANCADA]`, `0` `ResourceWarning`), a auditoria AST zero-mocks (`4/4`) e todos os `4` probes adversariais do Auditor sobreviveram integralmente pós-última edição.

## 2. Checklist Implacável das 14 Regras da UFU
| Regra | Veredito (`PASS` \| `FAIL`) | Evidência Verificada em Arquivo/Execução |
| :--- | :--- | :--- |
| R1 + Adendo (Zero Mocks / Fidelidade Real) | `PASS` | `tests.test_auditoria_forense_zero_mocks_global` (`4/4` `OK` em `1.964s`); zero `unittest.mock`, `MagicMock`, `@patch` ou classes `Mock*`/`Fake*`/`Dummy*`/`Stub*`; `test_e2e_08` utiliza `http.server.HTTPServer` + `OllamaAdapter` reais; somente os `2` skips `[LINUX-BANCADA]` documentados em `tests/test_pocs_colonia_viva.py:697` e `tests/test_colonia_viva_e2e.py:537`. |
| R2 & R4 (Transparência / Anti-Alucinação) | `PASS` | Re-execução integral pós-edição obteve `Ran 150 tests in 124.206s` (`OK`, `skipped=2`, `0` `ResourceWarning`); limitação de plataforma Windows para `PoC 1E` / `test_e2e_07` declarada explicitamente sem falsos positivos. |
| R3 & R7 (Consistência / Tipagem / Cleanup) | `PASS` | Layouts Win64 validados (`24/104/112/24/64/48/144`), `argtypes`/`restype` em `kernel32`, teardown explícito `(KeyError, ValueError, OSError)` em `Core/terminal_harness.py:785`, zero `except ...: pass` em `mother.py`, `delta_handles=0` em reuso do harness Win32. |
| R5 & R14 (Cenário Hostil Real / Real-World Readiness) | `PASS` | Job Object atômico matando pai+neto mantendo stdout aberto, WAL 12 spores com CRUD concorrente e `busy=1` fail-closed, `0` travas ocultas pós-`clear-all`, PEP anti-injection bloqueando `--pwn-bypass` mesmo com `--help` vazio, `stdin=DEVNULL`, `main.py shell` limpo pós-EOF e proteção `AF_INET`/`AF_UNIX` + `EpollSelector`/`killpg`/`sudo -n` em código POSIX real. |
| R8 & R11 (Cadência / Implementação 100% Integral) | `PASS` | Varredura AST + grep nos `17` arquivos `.py` do ciclo com zero `# TODO` e zero blocos vazios; escopo fechado em `18` artefatos de entrega da spec `03_spec_dag.md#L92-L111`. |
| R9 & R10 (Zero Teatro / Lastro Tier 1–2) | `PASS` | Aderência estrita ao corpus `[E1]`–`[E21]` de `01_pesquisa.md` e aos cortes de `02_filtro.md`; zero retornos cosméticos ou `HOSTS_PERMITIDOS` hardcoded. |
| R13 (Cadeia Lógica Pré-Implementação) | `PASS` | `04_implementacao.md` atualizado com análise pré-código de falha do PEP vazio e teardown `selector`, validada integralmente nos testes e probes reais. |

## 3. Bateria Adversarial (Tentativas Reais de Quebra — Popper)
*Todos os testes abaixo foram executados diretamente pelo Auditor após a última edição do Chat 5 (zero edições em produção):*

0. **Re-execução Independente das Suítes Oficiais (em `Hivemind/`):**
   - **Comandos reais:**
     - `python -X faulthandler -W error::ResourceWarning -u -m unittest tests.test_pocs_colonia_viva tests.test_colonia_viva_e2e -v`
     - `python -X faulthandler -u -m unittest tests.test_auditoria_forense_zero_mocks_global -v`
     - `python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v`
   - **Resultado observado:** `PASS` — PoCs + E2E do ciclo: `Ran 13 tests in 33.801s` (`OK (skipped=2)`); Zero-Mocks AST Global: `Ran 4 tests in 1.964s` (`OK`); Suíte integral: `Ran 150 tests in 124.206s` (`OK (skipped=2)` — apenas `test_poc1e_linux_hardened_epoll_killpg_sudo_afunix` e `test_e2e_07_linux_hardened_subproc_killpg_epoll_afunix_sudo` pulados no Windows 11, zero `ResourceWarning`).

1. **Teste Adversarial 1 (`P1_job_object_tree_and_handles` — Árvore Pai+Neto & Vazamento de Handles no `TerminalToolHarness`):**
   - **Comando real:** `python -X faulthandler -W error::ResourceWarning -u ".../scratch/probe_adversarial_ciclo003.py"`
   - **Resultado observado:** `PASS` — sob `timeout_s=0.45`, pai e neto retendo pipes abertos morreram em `dt_kill_s=0.47` (`pid_pai_killed=True`, `pid_neto_killed=True`, `causa=TIMEOUT_OR_STALL`); em `6` ciclos seguintes (`3` normais + `3` timeouts curtos), `GetProcessHandleCount` permaneceu `handles_base=145 -> handles_after=145` (`delta_handles=0`), `0` `ResourceWarning`.

2. **Teste Adversarial 2 (`P2_wal_12spores_crud_busy_snapshot` — Concorrência 12 Spores + CRUD `PolicyEngine` + `busy=1` Fail-Closed + `VACUUM INTO`):**
   - **Comando real:** `.../scratch/probe_adversarial_ciclo003.py` (`probe_2_wal_12spores_concurrency_busy_checkpoint_vacuum`)
   - **Resultado observado:** `PASS` — `12` workers executaram `24` tarefas + redimensionamento `12 -> 6` + `6` tarefas concorrendo com `4` threads de CRUD no `PolicyEngine` sem erros `SQLITE_BUSY`; leitor externo `?mode=ro` mantendo snapshot WAL disparou `RuntimeError` em `checkpoint_truncar(estrito=True)` (`busy_blocked_detected=True`); após `ROLLBACK`, checkpoint retornou `(0, 0, 0)` e `gerar_snapshot_portatil` produziu `.db` sem `-wal`/`-shm` aprovado em `?mode=ro` `PRAGMA integrity_check == "ok"`.

3. **Teste Adversarial 3 (`P3_anti_injection_policy_semantics` — Reteste Pós-Fix de PEP `--help` Vazio, Poisoning Misto & Governança `PolicyEngine`):**
   - **Comando real:** `.../scratch/probe_adversarial_ciclo003.py` (`probe_3_anti_injection_policy_semantics`)
   - **Resultado observado:** `PASS` — com `--help` sem flags (`ficha_sem_help_flags=[]`), `validar_argumentos_anti_injection(["--pwn-bypass"], ficha_vazia)` vetou (`Flag '--pwn-bypass' ausente na gramática --help de 'sem_help'`) e `aprender_e_executar` com oráculo LLM propondo `--pwn-bypass` abortou em `ABORTO_REGRA_4_ANTI_INJECTION` sem criar o arquivo sentinela (`llm_bypass_pwn_executed=False`); contra CLI com `--help` válido (`sonda_fmt`), `--pwn-bypass` também nunca foi executado, autorreparo convergiu (`FMT_OK:127.0.0.1:curto`), `skill_registry_isolated_count=12`, `DENY` venceu `ALLOW` (`999` vs `1`), `clear_all` liberou `0` regras, `queue.Full` disparou backpressure e CB isolou porta fechada preservando servidor vivo.

4. **Teste Adversarial 4 (`P4_token_tamper_and_shell_cleanup` — Adulteração HMAC Multi-Domínio & Desligamento `main.py shell`):**
   - **Comando real:** `.../scratch/probe_adversarial_ciclo003.py` (`probe_4_token_tampering_and_shell_cleanup`)
   - **Resultado observado:** `PASS` — `SporeChassis.executar_missao_ferramenta` rejeitou fail-closed (`PERMISSION_DENIED`, `sentinel_never_executed=True`) domínio trocado (`WIN32_DSU` em missão CLI), `politica_hash` adulterado, `alvo_recurso` trocado e TTL expirado; `main.py shell` encerrou filho após timeout de `0.4s` (`shell_child_killed=True`), executou `db checkpoint` e `exit` com `shell_db_integrity="ok"`.

## 4. Divergências / Correções Exigidas
- Nenhuma pendência bloqueante remanescente. Nota de portabilidade observada e já documentada em `README.md`: no Windows, regras nominais em `PolicyEngine` devem considerar o sufixo `.exe` no `basename` (ex.: `python.exe` ou `python*`), e a validação em runtime dos `2` testes `[LINUX-BANCADA]` permanece condicionada à execução da suíte no host Linux Hardened (Kali/Arch).

## 5. Registro de Encerramento no `ADR_LOG.md`
- **ID do ADR adicionado em `docs/pipeline/ADR_LOG.md`:** `ADR-005` (`Status: ACEITA`).
- **Métricas empíricas registradas:** Windows 11 (`10.0.26200`) / Python `3.15.0` AMD64 / SQLite `3.53.4`: `150` testes descobertos (`148` `OK`, `2` skips `[LINUX-BANCADA]` em `124.206s`, `0` `ResourceWarning`), `13` PoCs+E2E (`11` `OK`, `2` skips em `33.801s`), `4/4` AST zero-mocks (`1.964s`), `0` vazamentos de `HANDLE` (`145 -> 145`, `dt_kill=0.47s`), `24+6` tarefas em `12 -> 6` spores sob `4` threads CRUD sem `SQLITE_BUSY`, `busy=1` detectado fail-closed, `VACUUM INTO` `integrity_check == "ok"`, e bloqueio `ABORTO_REGRA_4_ANTI_INJECTION` inclusive para `--help` vazio.

## 6. Adendo Co-PI Pré-Chat 7 (`ADR-006`)
- **Re-execução pós-hotfix (`discover -s tests` sob `-X faulthandler -W error::ResourceWarning`):** **`152` testes descobertos em `135.999s` (`150 aprovados`, `0 falhas`, `0 ResourceWarning`, `2` skips `[LINUX-BANCADA]`)**; suíte focada (`PoCs + E2E + Zero-Mocks AST`): **`19` testes em `40.156s` (`17 OK`, `2` skips)**.
- **Defeitos resolvidos antes da selagem no Chat 7:**
  1. **Boot Linux (`AttributeError: WinDLL`):** removido import top-level de `Skills.assimilador_externo` em `main.py` e adicionado `AttributeError` no fallback de boot DSU em `mother.py#L2255-L2285` (validado estaticamente por AST em `test_e2e_10`).
  2. **Circuit Breaker (`Core/colonia_viva.py`):** corrigido deadlock permanente na transição `ABERTO -> SEMI_ABERTO` (`test_e2e_09`).
  3. **Concorrência & Limpeza Win32 (`Core/terminal_harness.py`):** aplicado `_STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, encerramento de netos retendo pipe em `rc == 0`, ordem segura de descarte de handles sob `_exec_lock`, suporte `parsear_help` a flags curtas multi-caractere (`-sV`, `-Pn`) e persistência de `prefixo_args_json` em `tool_registry` (`test_e2e_10`).
  4. **CLI & `PolicyEngine` (`main.py`, `Core/policy_engine.py`, `README.md`):** corrigidos `tool learn` com scripts `.py`/`--prefixo-args`, `tool/swarm run --dominio rede`, `swarm run` e `--json` pré-subcomando em `main.py shell`, flags `--modo-llm`/`--modelo`/`--endpoint`/`--gguf` em `tool`/`swarm`/`shell`, `--novo-nome` em `policy update`, consistência `--json` em `stdout` e aplicação de `rate_limit_global_por_min` em modo aberto/DENY-only (`test_e2e_04`, `test_e2e_09`, `test_e2e_10`).
