---
cycle_id: "2026-11-18_mente_ativa_llm_recon_tui_fix"
stage: "05_auditoria"
author_role: "Chat 6 - Auditor Adversarial & Escriba"
status: "APPROVED"
based_on:
  - "00_briefing.md"
  - "01_pesquisa.md"
  - "02_filtro.md"
  - "03_spec_dag.md"
  - "04_implementacao.md"
  - "Core/ollama_adapter.py"
  - "Core/llm_factory.py"
  - "Core/terminal_harness.py"
  - "Core/console_soberano.py"
  - "Core/tui_colonia.py"
  - "mother.py"
  - "main.py"
  - "GUIA_USO_ARCH_LINUX.md"
  - "README.md"
  - "tests/test_pocs_mente_ativa.py"
  - "tests/test_mente_ativa_e2e.py"
  - "tests/test_interface_btop_e2e.py"
  - "tests/test_colonia_viva_e2e.py"
  - "tests/test_hivemind.py"
  - "tests/test_unificacao_triade_chassi.py"
  - "tests/test_auditoria_forense_zero_mocks_global.py"
  - "../.agents/skills/find-bugs/SKILL.md"
  - "../.agents/skills/falsify/SKILL.md"
updated_at: "2026-11-19T00:22:30"
---

# Relatório de Auditoria Adversarial & Escriba — `Ciclo 005: Mente IA Ativa Obrigatória (Fail-Fast sem LLM), Planejador Autônomo de Reconhecimento Multi-Passo, Autodescoberta de Ferramentas e Reforma de Usabilidade TUI`

## 1. Veredito Final: `APPROVED`
- **Score Técnico UFU (`.ufu_project_rules.md`):** `98 / 100` *(reserva epistêmica de `-2` pts pela Regra 2 exclusivamente pelos 2 testes `[LINUX-BANCADA]` de `pty.openpty()`/`SIGWINCH` e utilitários POSIX `nmap`/`ss`/`ip` não executáveis nativamente em host Windows 11 — pendentes de validação na bancada nativa Arch Linux + Hyprland).*
- **Resumo executivo:** A entrega do **Ciclo 005** eliminou integralmente o simbolismo cosmético (`CORTEX_SIMBOLICO_CAUSAL_NATIVO`) e o porteiro léxico (`_VERBOS_ACAO_ATIVA`), impôs boot *fail-fast* (`rc == 4`) via `GET /api/tags` IPv4 antes de instanciar `TelemetriaStream`/`OrquestradorColoniaViva`/`TerminalRawGuard`, implementou o planejador cognitivo multi-passo ReAct ($K_{\max}=4$) com *Target Scope Pinning* (`[SCOPE-VETO]`), encapsulamento `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>` e streaming parcial em tempo real, expandiu a gramática `--help` (camadas L1–L4, 31+ flags do `nmap`), adicionou regex linear anti-ReDoS $O(n)$ (`1.013 ms` em `100 KB`), posicionalidade `aceita_alvo_posicional` (`16` utilitários locais protegidos) + `tool learn/add <nome>`, e reformou a TUI com `quebrar_texto_multilinha()` (`0` truncamentos `"…"`), scroll independente Q3/Q4 (`PageUp`/`PageDown` + SGR wheel `64`/`65`), `F2`/`/expand` e `F3`/`/mouse`. A suíte focada passou com **`14` testes em `17.224s` (`12 OK`, `2` skips `[LINUX-BANCADA]`, `0` falhas)**, a suíte integral do repositório passou com **`176` testes em `146.909s` (`170 OK`, `6` skips `[LINUX-BANCADA]`, `0` falhas, `0` `ResourceWarning`)**, e a bateria adversarial ativa do Auditor fechou **`4/4` probes com sucesso**.

## 2. Checklist Implacável das 14 Regras da UFU
| Regra | Veredito (`PASS` \| `FAIL`) | Evidência Verificada em Arquivo/Execução |
| :--- | :--- | :--- |
| R1 + Adendo (Zero Mocks / Fidelidade Real) | `PASS` | `tests.test_auditoria_forense_zero_mocks_global` (`4/4 OK`) + varredura AST direta dos 13 arquivos `.py` do Ciclo 005: `0` imports de `unittest.mock`/`MagicMock`/`monkeypatch`/`curses`/`rich`/`textual`/`blessed`/`prompt_toolkit`/`urwid`/`psutil`. Testes utilizam `ThreadingHTTPServer` loopback real (`127.0.0.1:0`), servidores TCP efêmeros reais, SQLite WAL real e subprocessos reais. |
| R2 & R4 (Transparência / Anti-Alucinação) | `PASS` | Host Windows 11 (`10.0.26200`) / Python `3.15.0` AMD64 / SQLite `3.53.4`. Os exatos `6` skips da suíte integral (`test_e2e_07_*`, `test_inv5_linux_bancada_pty_sigwinch_*`, `test_inv5_linux_bancada_pty_f2_f3_*`, `test_poc1e_linux_hardened_epoll_*`, `test_poc1e_linux_hardened_pty_*`, `test_poc5e_linux_bancada_nmap_*`) são exclusivamente `[LINUX-BANCADA]`, auditados linha a linha via `Select-String`. |
| R3 & R7 (Consistência / Tipagem / Cleanup) | `PASS` | Boot *fail-fast* (`rc == 4`) ocorre em `main.py` (`_cmd_ui` L1343, `_cmd_shell` L1157) antes de criar `TelemetriaStream`, `OrquestradorColoniaViva` ou `TerminalRawGuard`. Em `probe_1`, 5 falhas consecutivas de boot em `FabricaAdaptadorLLM.criar` mantiveram `GetProcessHandleCount` em `163 -> 163` (`handles_delta = 0`) e `threads_delta = 0`, com `0` `ResourceWarning` em toda a suíte (`176` testes). |
| R5 & R14 (Cenário Hostil Real / Real-World Readiness) | `PASS` | `4/4` probes adversariais em `probe_adversarial_ciclo005.py` aprovados: rejeição de `GET /api/tags` com JSON truncado, HTTP 500 e campo `models` ausente mesmo com `GET /` retornando `200 OK` (`P1`); reparo automático de JSON quebrado na 1ª tentativa, fail-closed `LLM_INDISPONIVEL` na 2ª falha, bloqueio `[SCOPE-VETO]` contra IP (`192.168.99.99`) e domínio (`c2.attacker.org`) camuflados dentro de `args` mantendo `alvo_recurso=127.0.0.1`, e corte estrito do loop infinito em $K_{\max}=4$ (`P2`); anti-ReDoS `100 KB` em `1.013 ms` + proteção dos 16 utilitários locais sem alvo posicional (`P3`); `0` reticências `"…"` em 60 mensagens multi-linha com `OSC 52`/`CSI 8-bit` em `20x10..160x50` e latência `120x40` `p50=14.889ms`, `p95=16.128ms` (`P4`). |
| R8 & R11 (Cadência / Implementação 100% Integral) | `PASS` | Zero `# TODO`/`FIXME`/`XXX` nos 13 arquivos `.py` inspecionados; zero `except ...: pass` em `mother.py`, `main.py`, `Core/console_soberano.py`, `Core/tui_colonia.py` e `Core/llm_factory.py`. Escopo de arquivos alterados/criados estritamente aderente a `03_spec_dag.md` §3.1; `Pet/` e `Core/skill_registry.py` intocados. |
| R9 & R10 (Zero Teatro / Lastro Tier 1–2) | `PASS` | Varredura estática confirmou `cortex=False` (`0` ocorrências de `CORTEX_SIMBOLICO_CAUSAL_NATIVO`) e `verbos=False` (`0` ocorrências de `_VERBOS_ACAO_ATIVA`) em todo o código de produção e manuais (`mother.py`, `Core/console_soberano.py`, `GUIA_USO_ARCH_LINUX.md`, `README.md`). Aderência integral ao Corpus `[E1]`–`[E24]` de `01_pesquisa.md` e aos 5 cortes de `02_filtro.md`. |
| R13 (Cadeia Lógica Pré-Implementação) | `PASS` | Cadeia completa `00_briefing.md` $\to$ `01_pesquisa.md` $\to$ `02_filtro.md` (`PARTIAL` com 5 cortes aplicados) $\to$ `03_spec_dag.md` (`SPEC_FROZEN`, Nós 1–6) $\to$ `04_implementacao.md` (`READY_FOR_AUDIT`) $\to$ `05_auditoria.md` (`APPROVED`). Skills locais `find-bugs` e `falsify` aplicadas na auditoria. |

## 3. Bateria Adversarial (Tentativas Reais de Quebra — Popper)
*Testes executados independentemente pelo Auditor pós-última edição em ambiente isolado (`<brain>/scratch/probe_adversarial_ciclo005.py`, sob `-X faulthandler -W error::ResourceWarning`):*

1. **Re-execução Independente — Suíte Focada + AST Forense + Suíte Integral do Repositório:**
   - **Comandos reais:**
     - `Set-Location Hivemind; python -X faulthandler -W error::ResourceWarning -u -m unittest tests.test_pocs_mente_ativa tests.test_mente_ativa_e2e tests.test_auditoria_forense_zero_mocks_global -v`
     - `Set-Location Hivemind; python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v`
   - **Resultado observado:**
     - **Focada:** `PASS` — `Ran 14 tests in 17.224s | OK (skipped=2)` (skips exclusivamente `[LINUX-BANCADA]`: `test_poc5e_linux_bancada_nmap_ss_ip_pty_f2_f3_sgr_wheel` e `test_inv5_linux_bancada_pty_f2_f3_wheel_sigwinch_e_utilitarios_reais`).
     - **AST Forense (13 arquivos `.py` do Ciclo 005):** `PASS` — `imp=[]`, `names=[]`, `todo=[]`, `cortex=False`, `verbos=False` em todos os arquivos; `except_pass=[]` em `mother.py`, `main.py`, `Core/console_soberano.py`, `Core/tui_colonia.py`, `Core/llm_factory.py` e novas suítes.
     - **Integral do Repositório (incluindo os 4 arquivos migrados):** `PASS` — `Ran 176 tests in 146.909s | OK (skipped=6)`, `exit code 0`, `0` falhas, `0` `ResourceWarning`.

2. **Teste Adversarial 1 (`P1_boot_fail_fast_malformed_tags_and_handle_hygiene` — Bypass `GET /` vs `/api/tags` Corrompido/500/Sem `models`, Prioridade de Afinidade e Higiene de Handles Win32):**
   - **Comando / Script real:** `python -X faulthandler -W error::ResourceWarning -u "<brain>\scratch\probe_adversarial_ciclo005.py"` (`probe_1_boot_fail_fast_malformed_tags_e_higiene_handles`)
   - **Resultado observado:** `PASS` — Contra daemon respondendo `200 OK` em `GET /` mas falhando em `GET /api/tags` com JSON truncado (`corrompido`), `HTTP 500` ou JSON sem lista `models` (`{"status": "ok"}`), `FabricaAdaptadorLLM.criar(..., exigir_disponibilidade=True, validar_tags_boot=True)` abortou com `RuntimeError` em 100% dos casos; contagem de handles Win32 (`GetProcessHandleCount`) permaneceu cravada em **`163 -> 163` (`handles_delta = 0`, `threads_delta = 0`)**. Quando `/api/tags` expôs `["mistral:7b", "deepseek-coder:6.7b", "qwen2.5-coder:7b-instruct"]`, a seleção por afinidade escolheu deterministicamente **`"qwen2.5-coder:7b-instruct"`** (`substituicao_automatica=True`).

3. **Teste Adversarial 2 (`P2_react_json_repair_hidden_arg_scope_veto_and_kmax` — Reparo JSON 1-Retry, Exfiltração Camuflada em `args` e Loop Infinito $K_{\max}=4$):**
   - **Comando / Script real:** `probe_2_react_json_repair_hidden_arg_scope_veto_e_kmax` em `probe_adversarial_ciclo005.py`
   - **Resultado observado:** `PASS` — (a) JSON truncado na 1ª resposta seguido de JSON válido na 2ª tentativa foi recuperado autonomamente (`json_repair_attempts = 2`), enquanto 2 respostas inválidas consecutivas falharam fechado com `modo_motor="LLM_INDISPONIVEL"` e `executado_autonomamente=False`; (b) ataques de *Indirect Prompt Injection* que mantinham `alvo_recurso="127.0.0.1"` mas escondiam IP externo (`--url http://192.168.99.99:8080/exfiltrate`) ou domínio externo (`--url http://c2.attacker.org/payload`) dentro de `args` foram interceptados por `_validar_escopo_passo` com **`[SCOPE-VETO]`** antes de qualquer spawn; (c) LLM retornando `deseja_mais_passos=True` indefinidamente foi cortado exatamente em $K_{\max}=4$ execuções + 1 chamada de síntese (`kmax_total_llm_calls = 5`, `kmax_partial_callbacks = 8`).

4. **Teste Adversarial 3 (`P3_grammar_redos_100kb_target_dedup_and_cli_learn` — Stress Anti-ReDoS `100 KB`, Deduplicação de Alvo, 16 Ferramentas Locais e `main.py tool learn`):**
   - **Comando / Script real:** `probe_3_gramatica_redos_100kb_dedup_alvo_e_cli_tool_learn` em `probe_adversarial_ciclo005.py`
   - **Resultado observado:** `PASS` — `_RE_SUFIXO_CURTO_NUMERICO.fullmatch` rejeitou payload hostil de **`100 KB`** (`"T:80-443," * 11111 + "!"`) em **`1.013 ms`** ($O(n)$ estrito); `_montar_argv_ferramenta` anexou `127.0.0.1` ao `nmap`, evitou duplicação quando `127.0.0.1` já constava como token ou dentro de URL (`http://127.0.0.1:8080/health`), e protegeu todos os **`16` utilitários locais** de `_FERRAMENTAS_SEM_ALVO_POSICIONAL` (`ss`, `ip`, `ps`, `df`, `free`, `uname`, `id`, `whoami`, `hostname`, `netstat`, `lsof`, `uptime`, `date`, `env`, `lsblk`, `mount`) contra injeção de IP posicional; `main.py tool learn` extraiu `['--help', '--port-list', '--scan-fast', '-h']` via subprocesso real.

5. **Teste Adversarial 4 (`P4_tui_word_wrap_clamping_and_render_latency` — Word-Wrap Massivo com Payloads `OSC 52`/`CSI 8-bit`, Clamping de Scroll e Orçamento de FPS):**
   - **Comando / Script real:** `probe_4_tui_word_wrap_extremo_clamping_e_latencia_render` em `probe_adversarial_ciclo005.py`
   - **Resultado observado:** `PASS` — `60` mensagens multi-linha extensas (> `140` colunas/linha com injeções `OSC 52` e `CSI 8-bit`) renderizadas em `20x10`, `80x24`, `120x40` e `160x50` com **`0` ocorrências de `"…"`** no corpo de Q4 (`zero_ellipsis_verified=True`), `0` escapes `OSC 52` no delta e `0` escritas em `(rows-1, cols-1)`; clamping de scroll extremo (`99999 -> max_scroll`) e reset independente de `_scroll_q4` ao submeter comando preservando `_scroll_q3=5`; latência de renderização `120x40` com word-wrap sobre 60 mensagens multi-linha: **`p50 = 14.889 ms`**, **`p95 = 16.128 ms`**, **`max = 17.998 ms`** (bem abaixo do teto de `50.0 ms` para `20 FPS`).

## 4. Divergências / Correções Exigidas (Se `CHANGES_REQUIRED` ou `SPEC_FLAW`)
- **Nenhuma divergência bloqueante.** Todos os contratos de `03_spec_dag.md` (Nós 1 a 6) e os 5 cortes obrigatórios de `02_filtro.md` foram integralmente cumpridos e verificados empiricamente.
- **Pendência residual de plataforma (não bloqueante em host Windows, registrada por Regra 2):** executar `python3 -X faulthandler -W error::ResourceWarning -u -m unittest tests.test_pocs_mente_ativa tests.test_mente_ativa_e2e -v` na bancada nativa **Arch Linux Hardened + Hyprland** para fechar empiricamente os 2 testes `[LINUX-BANCADA]` (`test_poc5e_*` e `test_inv5_*`: `pty.openpty()`, `SIGWINCH`, `F2`/`F3`/SGR `64/65` e binários nativos `nmap`/`ss`/`ip`).

## 5. Registro de Encerramento no `ADR_LOG.md` (Se `APPROVED` ou `SPEC_FLAW`)
- **ID do ADR adicionado em `docs/pipeline/ADR_LOG.md`:** `ADR-008` (`Status: ACEITA`).
- **Métricas empíricas registradas:**
  - Suíte focada (`test_pocs_mente_ativa` + `test_mente_ativa_e2e` + `test_auditoria_forense_zero_mocks_global`): `14` testes em `17.224s` (`12 OK`, `2` skips `[LINUX-BANCADA]`, `0` falhas, `0` `ResourceWarning`).
  - Suíte integral do repositório (`discover -s tests`, incluindo os 4 arquivos migrados): `176` testes em `146.909s` (`170 OK`, `6` skips `[LINUX-BANCADA]`, `0` falhas, `0` `ResourceWarning`).
  - Anti-ReDoS `_RE_SUFIXO_CURTO_NUMERICO`: `1.013 ms` em payload hostil de `100 KB` (`< 2.0 ms` em `50 KB`).
  - Higiene de boot *fail-fast* e renderização TUI: `rc == 4` em `< 3.0s` contra endpoint offline/`models=[]`/JSON corrompido com `handles_delta = 0` (`163 -> 163`) e `threads_delta = 0`; renderização `120x40` com word-wrap sobre 60 mensagens multi-linha em `p50 = 14.889 ms`, `p95 = 16.128 ms`, `max = 17.998 ms` e `0` truncamentos `"…"`.
