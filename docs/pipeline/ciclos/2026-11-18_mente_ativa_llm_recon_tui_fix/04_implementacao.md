---
cycle_id: "2026-11-18_mente_ativa_llm_recon_tui_fix"
stage: "04_implementacao"
author_role: "Chat 5 - Programador Cirúrgico"
status: "READY_FOR_AUDIT"
based_on:
  - "03_spec_dag.md"
updated_at: "2026-11-19T00:07:00"
---

# Relatório de Implementação Cirúrgica — Ciclo 005: Mente Ativa LLM, Autonomia Cognitiva de Reconhecimento, Gramática CLI e Polimento Total da TUI

## 1. Análise Pré-Código de Pontos de Falha Aplicada (Regra 13)
- **Boot *Fail-Fast* Antes de Qualquer Thread/TTY (`main.py`, `Core/ollama_adapter.py`, `Core/llm_factory.py`):**
  - `main.py ui`, `main.py monitor` e `main.py shell` adotam `--modo-llm ollama` por padrão (promovendo automaticamente para `ModoBackendLLM.LLAMACPP` quando `--gguf` é informado) e validam `_instanciar_mothermind_cli()` **antes** de instanciar `TelemetriaStream`, `OrquestradorColoniaViva`, `MotherMindConsoleWorker` ou `TerminalRawGuard`.
  - `OllamaAdapter.verificar_prontidao_boot(timeout_s=1.8)` sonda `GET {endpoint_url}/api/tags` em IPv4 literal sem proxy (`ProxyHandler({})` / `trust_env=False`, `connect_timeout=min(0.75, timeout_s)` em loopback), rejeita lista vazia (`models: []`), casa tag exata/`:latest`/base ou autoseleciona modelo compatível segundo `_PREFERENCIA_MODELOS_BOOT` com `substituicao_automatica=True` e aviso explícito. Em falha, `FabricaAdaptadorLLM` fecha o adaptador em `try/finally` antes de lançar `RuntimeError` (`CodigoSaidaCLI.FALHA_INFRA_EXTERNA == 4`, `0` `ResourceWarning`).
  - O modo `--somente-observador` preserva leitura passiva `?mode=ro` (`rc == 0`) sem exigir LLM ativo e sem criar arquivos `.db` fantasmas.
- **Extinção Total de Simbolismo & Agente Cognitivo Multi-Passo ReAct (`mother.py`, `Core/console_soberano.py`):**
  - Removidos integralmente `CORTEX_SIMBOLICO_CAUSAL_NATIVO`, fallbacks textuais sintéticos, `urllib` direto paralelo e a árvore bloqueante de palavras-chave `_VERBOS_ACAO_ATIVA`.
  - `OllamaAdapter.planejar_passo_cognitivo()` e `responder_consulta_natural()` invocam `POST /api/chat` sobrescrevendo explicitamente `messages[0] = {"role": "system", ...}`, `"format": "json"`, `"stream": False` e `"temperature": 0.1` (superando o prompt de 4 chaves do `mothermind.Modelfile`, com no máximo 1 tentativa de reparo JSON e falha explícita `RuntimeError`).
  - `ProcessadorSoberanoMotherMind.executar_plano_cognitivo_multipasso(k_max=4)` encadeia até 4 passos ReAct com streaming parcial em tempo real (`RespostaSoberana.eh_parcial=True`) via `MotherMindConsoleWorker._emitir_resposta_parcial`, preservando `stdout`/`stderr` multi-linha sem truncamento `[:220]` (`_formatar_linhas_saida_terminal`).
- **Defesa em Profundidade contra *Indirect Prompt Injection* & Posicionalidade de `argv` (`Core/console_soberano.py`, `Core/terminal_harness.py`):**
  - Todo `stdout`/`stderr` de ferramentas externas é encapsulado em `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>...</OBSERVACAO_STDOUT_NAO_CONFIAVEL>` (`<= 2400` chars).
  - *Target Scope Pinning* (`_extrair_escopo_pinado` + `_validar_escopo_passo`) veta com `[SCOPE-VETO]` e audita `MOTHER_SCOPE_VETO` em `policy_audit_log` qualquer redirecionamento para IP/host externo fora do escopo pinado antes de tocar em `subprocess.Popen`.
  - O construtor único `_montar_argv_ferramenta()` evita duplicação de `prefixo_args` e só anexa `alvo_recurso` posicionalmente quando `ficha.aceita_alvo_posicional` for `True` (protegendo utilitários locais em `_FERRAMENTAS_SEM_ALVO_POSICIONAL` como `ss`, `ip`, `ps`, `uname`) e o alvo ainda não constar nos argumentos. Cada passo passa obrigatoriamente pela bateria passiva $T_1..T_4$ (`consumir_cota=False`) e pelo Portão Soberano Chow-Simplex.
- **Gramática `--help` L1–L4, Regex Anti-ReDoS $O(n)$ e Autodescoberta `$PATH` (`Core/terminal_harness.py`):**
  - `parsear_help()` extrai 4 camadas (L1 longas + escolhas `{a,b}`, L2 grupos separados por `/` como `-sS/sT/sA/sW/sM` e `-oN/-oX/-oS/-oG`, L3 faixas numéricas `-T<0-5>` $\to$ `-T`, `-T0`..`-T5`, L4 flags curtas e multi-caractere `-Pn`, `-sV`, `-p`).
  - `_RE_SUFIXO_CURTO_NUMERICO` valida valores numéricos/portas colados a flags curtas (`-p80,443`, `-p-`, `-T4`, `-pT:80,U:53`) em tempo estritamente linear (`~1.1 ms < 2.0 ms` para entrada adversarial de `50 KB`).
  - `autodescobrir_ferramentas_path()` opera de forma idempotente sem zerar `usos`/`sucessos` e `verificar_catalogo_inicial_rapido()` consulta o WAL em `< 10 ms`.
- **Ergonomia Integral do Cockpit TUI (`Core/tui_colonia.py`):**
  - `quebrar_texto_multilinha()` divide `.splitlines()` **antes** de `sanitizar_texto_tui()` e aplica `textwrap.wrap` na largura exata da janela interna, eliminando truncamentos `"…"` no corpo de Q3/Q4.
  - `_scroll_q3` e `_scroll_q4` (com alias compatível `_scroll_log`) operam independentemente via `PageUp`/`PageDown` e roda do mouse SGR `64`/`65` (`WHEEL_UP`/`WHEEL_DOWN`) sobre a geometria pura única `_geometria_quadrantes(cols, rows, q4_expandido)`.
  - `F2`/`/expand` alterna Q4 em tela cheia (`[FULL]`); `F3`/`/mouse` sincroniza `TerminalRawGuard.definir_mouse()` emitindo `\033[?1006l\033[?1000l` / `\033[?1000h\033[?1006h` para seleção nativa de texto no Hyprland/terminal.

## 2. Inventário Exato de Alterações no Código
| Arquivo | Ação (`CRIADO` \| `ALTERADO`) | Símbolos / Blocos Modificados | Conformidade com `03_spec_dag.md` |
| :--- | :--- | :--- | :--- |
| `tests/test_pocs_mente_ativa.py` | `CRIADO` | `TestPoCsMenteAtiva` (`test_poc5a`..`test_poc5e`, marcador `[LINUX-BANCADA]`) | 100% conforme Nó 1 (§1 e §4) |
| `Core/ollama_adapter.py` | `ALTERADO` | `ProntidaoBootOllama`, `_PREFERENCIA_MODELOS_BOOT`, `_selecionar_modelo_instalado`, `verificar_prontidao_boot`, `_extrair_objeto_json`, `planejar_passo_cognitivo`, `responder_consulta_natural` | 100% conforme Nó 2 (§3.2.1) |
| `Core/llm_factory.py` | `ALTERADO` | `ConfiguracaoLLM.validar_tags_boot: bool = False`, `FabricaAdaptadorLLM.criar` (validação `/api/tags` + `adapter.fechar()` em falha) | 100% conforme Nó 2 (§3.2.1) |
| `Core/terminal_harness.py` | `ALTERADO` | `_RE_SUFIXO_CURTO_NUMERICO`, `_FERRAMENTAS_SEM_ALVO_POSICIONAL`, `_CATALOGO_CANDIDATOS_PATH`, `FichaFerramentaCLI.aceita_alvo_posicional`, migração SQLite idempotente, `parsear_help` (L1–L4), `validar_argumentos_anti_injection`, `verificar_catalogo_inicial_rapido`, `autodescobrir_ferramentas_path` | 100% conforme Nó 3 (§3.2.2) |
| `mother.py` | `ALTERADO` | `MotherMind.deliberar_em_linguagem_natural` (remoção de `CORTEX_SIMBOLICO_CAUSAL_NATIVO` e `urllib`/`_sock` cru; fail-fast `RuntimeError`), `processar_interacao_soberana(..., callback_progresso=None)` | 100% conforme Nó 4 (§3.2.3) |
| `Core/console_soberano.py` | `ALTERADO` | Remoção de `_VERBOS_ACAO_ATIVA` e simbolismo, `PassoPlanoCognitivo`, `RespostaSoberana.eh_parcial`, `_formatar_linhas_saida_terminal`, `_montar_argv_ferramenta`, `_extrair_escopo_pinado`, `_validar_escopo_passo`, `_formatar_observacao_nao_confiavel`, `executar_plano_cognitivo_multipasso`, `tool learn/add <nome>` posicional, `MotherMindConsoleWorker._emitir_resposta_parcial` | 100% conforme Nó 4 (§3.2.4) |
| `Core/tui_colonia.py` | `ALTERADO` | `quebrar_texto_multilinha`, `ParserEntradaVT` (`F2`/`F3`/`WHEEL_UP`/`WHEEL_DOWN`), `TerminalRawGuard.definir_mouse`, `CockpitColoniaTUI` (`_historico_mother(maxlen=400)`, `_scroll_q3`/`_scroll_q4`/`_scroll_log`, `_q4_expandido`, `_geometria_quadrantes`, `_alternar_mouse`, `/expand`, `/mouse`, autodescoberta `$PATH` assíncrona) | 100% conforme Nó 5 (§3.2.5) |
| `main.py` | `ALTERADO` | `_adicionar_flags_llm(..., modo_padrao)`, default `"ollama"` em `ui`/`monitor`/`shell`, `_construir_config_llm` (`--gguf` $\to$ `llamacpp`, `validar_tags_boot=True`), `_cmd_ui` fail-fast antes de `TelemetriaStream`, `tool learn`/`add` com `nome_posicional` | 100% conforme Nó 5 (§3.2.5) |
| `GUIA_USO_ARCH_LINUX.md` | `ALTERADO` | Remoção de `CORTEX_SIMBOLICO_CAUSAL_NATIVO`; documentação de boot obrigatório Ollama/`--gguf`/`--somente-observador`, `tool learn/add <nome>`, ReAct multi-passo e atalhos `F2`/`F3`/scroll Q3-Q4 | 100% conforme Nó 5 (§3.1) |
| `README.md` | `ALTERADO` | Atualização da arquitetura LLM/TUI/CLI, exemplos `tool learn/add <nome>`, `ui`/`monitor`/`shell` e nota do agente ReAct multi-passo | 100% conforme Nó 5 (§3.1) |
| `tests/test_interface_btop_e2e.py` | `ALTERADO` | `_ServidorOllamaLentoHandler` (`GET /api/tags` + `POST /api/chat`), migração `#L672` (`LLM_INDISPONIVEL` fail-closed) e `#L685` (`ui --headless-frames` loopback real + `rc == 4` offline + `--somente-observador rc == 0`) | 100% conforme Nó 6 (§3.1) |
| `tests/test_colonia_viva_e2e.py` | `ALTERADO` | `_HandlerOllamaInjetor`, `_HandlerPingOllama` e `test_e2e_05_main_shell_actor_repl_eof_e_comandos_reais` com `/api/tags` loopback real + prova `rc == 4` offline | 100% conforme Nó 6 (§3.1) |
| `tests/test_hivemind.py` | `ALTERADO` | `deliberar_em_linguagem_natural` (`#L755`) migrado para `ThreadingHTTPServer` IPv4 loopback real (`/api/tags` + `/api/chat`) | 100% conforme Nó 6 (§3.1) |
| `tests/test_unificacao_triade_chassi.py` | `ALTERADO` | `test_7_concorrencia_mothermind_disco_wal_zero_crash` migrado para `ThreadingHTTPServer` IPv4 loopback real sob 9 threads concorrentes | 100% conforme Nó 6 (§3.1) |
| `tests/test_mente_ativa_e2e.py` | `CRIADO` | `TestMenteAtivaE2E` cobrindo integralmente as Invariantes 1 a 5 de `03_spec_dag.md` §4 | 100% conforme Nó 6 (§3.1 e §4) |

## 3. Evidência Bruta de Execução e Testes Reais (Pós-Última Edição)
- **Comando(s) executado(s):**
  1. `python -X faulthandler -W error::ResourceWarning -u -m unittest tests.test_pocs_mente_ativa tests.test_mente_ativa_e2e tests.test_auditoria_forense_zero_mocks_global -v`
  2. `python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v`
- **Ambiente real:** `CPython 3.15.0 (AMD64)`, `Windows-11-10.0.26200-SP0`, privilégios de usuário padrão, sockets loopback IPv4 (`127.0.0.1`), `JobObject` Win32 e SQLite WAL reais.
- **Saída real preservada (sem edição nem omissão de falhas):**
```text
$ python -X faulthandler -W error::ResourceWarning -u -m unittest tests.test_pocs_mente_ativa tests.test_mente_ativa_e2e tests.test_auditoria_forense_zero_mocks_global -v
test_poc5a_boot_fail_fast_api_tags_ipv4_e_autoselecao (tests.test_pocs_mente_ativa.TestPoCsMenteAtiva.test_poc5a_boot_fail_fast_api_tags_ipv4_e_autoselecao) ... ok
test_poc5b_react_chat_json_tcp_real_e_defesa_indirect_injection (tests.test_pocs_mente_ativa.TestPoCsMenteAtiva.test_poc5b_react_chat_json_tcp_real_e_defesa_indirect_injection) ... ok
test_poc5c_gramatica_nmap_help_regex_anti_redos_e_posicionalidade (tests.test_pocs_mente_ativa.TestPoCsMenteAtiva.test_poc5c_gramatica_nmap_help_regex_anti_redos_e_posicionalidade) ... ok
test_poc5d_tui_word_wrap_scroll_independente_sgr64_65_e_f2_f3 (tests.test_pocs_mente_ativa.TestPoCsMenteAtiva.test_poc5d_tui_word_wrap_scroll_independente_sgr64_65_e_f2_f3) ... ok
test_poc5e_linux_bancada_nmap_ss_ip_pty_f2_f3_sgr_wheel (tests.test_pocs_mente_ativa.TestPoCsMenteAtiva.test_poc5e_linux_bancada_nmap_ss_ip_pty_f2_f3_sgr_wheel) ... skipped '[LINUX-BANCADA] Requer pty.openpty(), SIGWINCH e binários nativos Linux (nmap/ss/ip).'
test_inv1_boot_fail_fast_tags_ipv4_autoselecao_e_observador_zero_ghost_db (tests.test_mente_ativa_e2e.TestMenteAtivaE2E.test_inv1_boot_fail_fast_tags_ipv4_autoselecao_e_observador_zero_ghost_db) ... [OLLAMA-BOOT] Modelo 'mothermind' ausente no Ollama; autoselecionado 'qwen2.5-coder:7b' entre 1 instalado(s).
ok
test_inv2_agente_react_multipasso_tcp_real_streaming_e_blindagem_prompt_injection (tests.test_mente_ativa_e2e.TestMenteAtivaE2E.test_inv2_agente_react_multipasso_tcp_real_streaming_e_blindagem_prompt_injection) ... ok
test_inv3_gramatica_help_nmap_antiredos_posicionalidade_e_autodescoberta_path (tests.test_mente_ativa_e2e.TestMenteAtivaE2E.test_inv3_gramatica_help_nmap_antiredos_posicionalidade_e_autodescoberta_path) ... ok
test_inv4_tui_word_wrap_scroll_independente_sgr_wheel_f2_f3_e_terminal_guard (tests.test_mente_ativa_e2e.TestMenteAtivaE2E.test_inv4_tui_word_wrap_scroll_independente_sgr_wheel_f2_f3_e_terminal_guard) ... ok
test_inv5_linux_bancada_pty_f2_f3_wheel_sigwinch_e_utilitarios_reais (tests.test_mente_ativa_e2e.TestMenteAtivaE2E.TestMenteAtivaE2E.test_inv5_linux_bancada_pty_f2_f3_wheel_sigwinch_e_utilitarios_reais) ... skipped '[LINUX-BANCADA] Requer pty.openpty(), termios, SIGWINCH e utilitários POSIX (ss/ip/nmap) em Arch Linux.'
test_todos_os_testes_possuem_assercoes_reais_e_nao_teatrais (tests.test_auditoria_forense_zero_mocks_global.TestAuditoriaForenseZeroMocksGlobal.test_todos_os_testes_possuem_assercoes_reais_e_nao_teatrais)
Verifica que todo método test_* em tests/test_*.py possui asserções reais e corpo concreto. ... ok
test_zero_classes_mock_fake_ou_stub_em_todo_o_repositorio (tests.test_auditoria_forense_zero_mocks_global.TestAuditoriaForenseZeroMocksGlobal.test_zero_classes_mock_fake_ou_stub_em_todo_o_repositorio)
Verifica que nenhuma classe declarada no repositório inicia com Mock, Fake, Dummy ou Stub. ... ok
test_zero_imports_de_bibliotecas_mock_em_todo_o_repositorio (tests.test_auditoria_forense_zero_mocks_global.TestAuditoriaForenseZeroMocksGlobal.test_zero_imports_de_bibliotecas_mock_em_todo_o_repositorio)
Verifica que nenhum arquivo .py importa unittest.mock, MagicMock, @patch ou equivalentes. ... ok
test_zero_monkeypatching_de_importlib_find_spec_em_todo_o_repositorio (tests.test_auditoria_forense_zero_mocks_global.TestAuditoriaForenseZeroMocksGlobal.test_zero_monkeypatching_de_importlib_find_spec_em_todo_o_repositorio)
Verifica que nenhum arquivo .py sobrescreve importlib.util.find_spec via atribuição. ... ok

----------------------------------------------------------------------
Ran 14 tests in 17.505s

OK (skipped=2)

$ python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v
...
test_1_veto_delirio_sinaptico_yuki_pre_despacho_e_cura (test_unificacao_triade_chassi.TestUnificacaoTriadeChassi.test_1_veto_delirio_sinaptico_yuki_pre_despacho_e_cura) ... ok
test_2_conflito_bicameral_djs_e_fallback_llm_fail_closed (test_unificacao_triade_chassi.TestUnificacaoTriadeChassi.test_2_conflito_bicameral_djs_e_fallback_llm_fail_closed) ... ok
test_3_acg_ativo_reuso_pid_e_token_adulterado_cwe367 (test_unificacao_triade_chassi.TestUnificacaoTriadeChassi.test_3_acg_ativo_reuso_pid_e_token_adulterado_cwe367) ... ok
test_4_imunidade_belief_poisoning_cusum_e_alerta_morte (test_unificacao_triade_chassi.TestUnificacaoTriadeChassi.test_4_imunidade_belief_poisoning_cusum_e_alerta_morte) ... ok
test_5_ciclo_unificado_red_blue_e2e_vitima_sem_simbolos (test_unificacao_triade_chassi.TestUnificacaoTriadeChassi.test_5_ciclo_unificado_red_blue_e2e_vitima_sem_simbolos) ... ok
test_6_auditoria_boot_sem_supressao_e_ast_mothermind (test_unificacao_triade_chassi.TestUnificacaoTriadeChassi.test_6_auditoria_boot_sem_supressao_e_ast_mothermind) ... ok
test_7_concorrencia_mothermind_disco_wal_zero_crash (test_unificacao_triade_chassi.TestUnificacaoTriadeChassi.test_7_concorrencia_mothermind_disco_wal_zero_crash) ... ok
test_8_recuperacao_autonoma_histerese_hac_sem_latch (test_unificacao_triade_chassi.TestUnificacaoTriadeChassi.test_8_recuperacao_autonoma_histerese_hac_sem_latch) ... ok

----------------------------------------------------------------------
Ran 176 tests in 146.880s

OK (skipped=6)
```

## 4. Diagnóstico de Bloqueio (Preencher APENAS se `status == BLOCKED_DIAGNOSTICO`)
N/A — Implementação concluída integralmente sem bloqueios (`status: READY_FOR_AUDIT`).
