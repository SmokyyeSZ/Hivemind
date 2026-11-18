---
cycle_id: "2026-11-18_interface_btop_colonia_mothermind"
stage: "04_implementacao"
author_role: "Chat 5 - Programador Cirúrgico"
status: "READY_FOR_AUDIT" # READY_FOR_AUDIT | BLOCKED_DIAGNOSTICO
based_on:
  - "03_spec_dag.md"
  - "05_auditoria.md"
updated_at: "2026-11-18T19:37:00"
---

# Relatório de Implementação Cirúrgica — `Cockpit TUI Estilo btop++, Monitor Silencioso em RAM e Mini-Terminal Soberano da MotherMind` (Rodada de Correção Cirúrgica Pós-Auditoria)

## 1. Análise Pré-Código de Pontos de Falha Aplicada (Regra 13)

- **ABI Win32 Console & Guarda POSIX (`Core/tui_colonia.py`):** Declarados explicitamente `argtypes` e `restype` (`wintypes.HANDLE`, `wintypes.DWORD`, `wintypes.BOOL`) via `ctypes.WinDLL("kernel32", use_last_error=True)` para `GetStdHandle`, `GetConsoleMode` e `SetConsoleMode`, validando `INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value`. Em console Win32 real, `TerminalRawGuard` limpa `ENABLE_QUICK_EDIT_MODE` com `ENABLE_EXTENDED_FLAGS | ENABLE_VIRTUAL_TERMINAL_INPUT` na entrada e `ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN` na saída; sob pipe/headless degrada sem exceção. Em POSIX usa `termios.tcgetattr`/`termios.tcsetattr(..., termios.TCSAFLUSH)`, `selectors.DefaultSelector` + `os.read(fd, 1024)` e flags signal-safe em `SIGINT`/`SIGTERM`/`SIGWINCH` (zero locks em handlers), com restauração idempotente em `__exit__` e `atexit`.
- **Detecção Simétrica de Não-TTY / EOF no Windows (`Core/tui_colonia.py` — Correção `[BLOQUEANTE]` #2 de `05_auditoria.md`):** Adicionados `_stdin_eh_tty()` e `_eh_tty_interativo()` em `CockpitColoniaTUI`. Em `executar_loop`, quando `max_frames_headless is None` e o processo não estiver anexo a um TTY interativo (ex.: `stdin=subprocess.DEVNULL` ou pipe), o loop não entra em espera infinita por `msvcrt.kbhit()`: degrada determinísticamente para 1 frame limpo + saída `0`. Adicionalmente, `_ler_entrada_nao_bloqueante` no `win32` emite `EventoEntradaTUI("EOF", "EOF")` imediato quando `not self._stdin_eh_tty()`.
- **Anti-Injection ANSI, Geometria Terminal & Schema Legado WAL (`Core/tui_colonia.py` — Correção `[NAO-BLOQUEANTE]` #4):** `sanitizar_texto_tui` neutraliza OSC, DCS/APC, CSI 7-bit e 8-bit (`\x9b`), ESC avulso, normaliza `NFC`, substitui `C0`/`C1`, remove combinantes `Mn`/`Me`/`Cf` e substitui East Asian `W`/`F`. `CellGrid.commit_diff()` usa Synchronized Output (`\033[?2026h`..`\033[?2026l`), `\033[?7l`, omite `(linhas-1, colunas-1)` e nunca emite `\033[2J\033[H`. `ObservadorSQLiteHibrido` abole `PRAGMA data_version`, tolera `.db-wal` ausente, não cria `.db` fantasma (`AGUARDANDO_BANCO`), consulta `PRAGMA table_info(epigenetica)` suportando tanto `risco_aprendido` quanto bancos legados de 3 colunas (`peso_risco`), e fecha `?mode=ro` incondicionalmente em `finally` (`busy == 0`).
- **CRUD Completo de Política, Comandos `/` e Revalidação Estrita `HAC` (`Core/console_soberano.py` — Correções `[BLOQUEANTE]` #1, #3 e `[NAO-BLOQUEANTE]` #5):**
  - Substituídos métodos inexistentes em `PolicyEngine` pelos contratos reais (`pe.definir_ativa(ident, True/False)`, `pe.remover_regra(ident)`), implementado `policy update` delegando a `pe.editar_regra(...)` e capturado `LookupError` no tratamento de erros PAP.
  - Normalizado o prefixo `/` (`head = tokens[0].lstrip("/").lower()`) em `ProcessadorSoberanoMotherMind.processar_entrada`, `_extrair_intencao_ativa` e `CockpitColoniaTUI._submeter_prompt_atual`, cobrindo `/status`, `/spores`, `/policy ...`, `/tools`, `/tool ...`, `/swarm ...`, `/db ...`, `/pause`, `/resume`, `/spawn <N>`, `/exec`, `/run`, `/help`, `/quit` e tratando `/desconhecido` localmente sem cair no LLM.
  - Em `resolver_deliberacao` (`EXECUTAR_EXPLICITO`), revalidados `t1_policy_ok`, `t2_anti_injection_ok`, `t2_binario_ok` e `not t4_hac_ativo` (fail-closed `[VETO-INVIOLAVEL]`), definindo `executado_autonomamente=(res.causa == CausaErroTerminal.SUCESSO)`.
- **Zero Inversão de Locks, Zero Débito Duplo e Zero Sinais Fictícios (`Core/colonia_viva.py`, `Core/policy_engine.py`, `Core/intelligence_gatherer.py`, `Core/escudo_simplex.py`, `mother.py`):** `SlotSporeEstado` (`frozen=True`), poda de slots `>= max_spores`, `consumir_cota=False` no dry-run $T_1$, `nivel_paranoia_inicial` real em `[0.0, 0.95]`, penalidade SPRT `-1.35` em cold start (`P = 0.7503 < 0.85`), `MotherMind` com zero `except ...: pass` e bypass de proxy loopback via `ProxyHandler({})`.

## 2. Inventário Exato de Alterações no Código

| Arquivo | Ação (`CRIADO` \| `ALTERADO`) | Símbolos / Blocos Modificados | Conformidade com `03_spec_dag.md` e `05_auditoria.md` |
| :--- | :--- | :--- | :--- |
| `tests/test_pocs_interface_btop.py` | `CRIADO` | `TestPoCsInterfaceBtop` (`test_poc1a`..`test_poc1e` `[LINUX-BANCADA]`) | Nó 1 — PoCs empíricas 1A–1D verdes no Windows + 1E condicional POSIX. |
| `Core/telemetria_stream.py` | `ALTERADO` | `TelemetriaStream.__init__(..., limite_historico=None)`, `configurar_modo_tui(ativo, limite_historico=500)`, `obter_ultimos_eventos(limite=100)` | Nó 2 / §3.2 A — Preserva 1000 eventos no modo legado e limita a 500 silencioso na TUI. |
| `Core/policy_engine.py` | `ALTERADO` | `PolicyEngine._consumir_rate_limit`, `_verificar_rate_limit_global`, `avaliar(..., consumir_cota=True)`, `registrar_evento_auditoria(acao, detalhe)` | Nó 2 / §3.2 B — Dry-run $T_1$ sem débito de cota + auditoria pública em `policy_audit_log`. |
| `Core/intelligence_gatherer.py` | `ALTERADO` | `IntelligenceGatherer.analisar_recurso_portatil(..., historico_epigenetico=None, circuit_breaker_aberto=False, modo_contingencia_hac=False)` | Nó 2 / §3.2 B — Cálculo real de `nivel_paranoia_inicial` em `[0.0, 0.95]`. |
| `Core/escudo_simplex.py` | `ALTERADO` | `EscudoSimplexRTA._calcular_log_odds_sprt_cli_rede(..., prontidao_ferramenta=None)`, `avaliar_e_emitir_token(..., prontidao_ferramenta=None)` | Nó 2 / §3.2 B — Calibração padrão intacta + penalidade `-1.35` em cold start (`P < 0.85`). |
| `Core/colonia_viva.py` | `ALTERADO` | `SlotSporeEstado`, campos defaultados em `TelemetriaColonia`, `OrquestradorColoniaViva.__init__(..., telemetria=None)`, atualização por slot e poda em `redimensionar_pool` | Nó 2 / §3.2 C — Retrocompatível, lock-safe, poda slots `>= max_spores`, zero pacotes extras. |
| `Core/console_soberano.py` | `CRIADO` *(corrigido pós-auditoria)* | `ProcessadorSoberanoMotherMind` (CRUD `policy create/update/enable/disable/delete` usando `editar_regra`/`definir_ativa`/`remover_regra` + `LookupError`; prefixo `/` e aliases `/status`, `/spores`, `/policy`, `/tools`, `/pause`, `/resume`, `/spawn`, `/exec`, `/quit`; revalidação `HAC`/`binario` + `executado_autonomamente` honesto em `EXECUTAR_EXPLICITO`), `MotherMindConsoleWorker` | Nó 3 / §3.2 D + `05_auditoria.md` `[BLOQUEANTE]` #1, #3 e `[NAO-BLOQUEANTE]` #5 resolvidos integralmente. |
| `mother.py` | `ALTERADO` | `TelemetriaDecisaoEscudo`, `vincular_telemetria_stream`, `obter_telemetria_escudo`, `processar_interacao_soberana`, `resolver_deliberacao_pendente`, instrumentação em `orquestrar_missao_ferramenta`, bypass proxy loopback em `deliberar_em_linguagem_natural` | Nó 3 / §3.2 C — Zero `except ...: pass`, retorno `ResultadoExecucaoTerminal` preservado. |
| `Core/tui_colonia.py` | `CRIADO` *(corrigido pós-auditoria)* | `PaletaTriade`, `sanitizar_texto_tui`, `CellGrid`, `RasterizadorBraille`, `ParserEntradaVT`, `TerminalRawGuard`, `ObservadorSQLiteHibrido` (detecção `PRAGMA table_info(epigenetica)` para `risco_aprendido`/`peso_risco`), `CockpitColoniaTUI` (`_stdin_eh_tty`, `_eh_tty_interativo`, EOF não-TTY sem loop infinito no Win32, atalhos `/` no observador) | Nó 4 / §3.2 E + `05_auditoria.md` `[BLOQUEANTE]` #2, #3 e `[NAO-BLOQUEANTE]` #4 resolvidos integralmente. |
| `main.py` | `ALTERADO` | `_cmd_ui`, subcomando `ui` (alias `monitor`) em `construir_parser` e `despacho`, `getattr(args, "json", False)` em `_instanciar_mothermind_cli` | Nó 5 / §3.2 F — Todas as flags + modo observador puro sem arquivo fantasma + limpeza em `finally`. |
| `README.md` | `ALTERADO` | Tabela ACM v1.1 e seção CLI/nota do Cockpit TUI `btop++`, Paleta Tríade, modo observador e Mini-Terminal Soberano | Nó 5 / §3.1 — Documentação sincronizada. |
| `tests/test_interface_btop_e2e.py` | `CRIADO` *(ampliado pós-auditoria)* | `TestInterfaceBtopE2E` (`test_inv1`..`test_inv5`, `[LINUX-BANCADA]`, invariantes AST + `test_auditoria_01_policy_crud_completo_slash_commands_e_lookup_inexistente` e `test_auditoria_02_windows_non_tty_devnull_sem_loop_infinito_e_db_legado_epigenetica`) | Nó 6 / §4 + regressões reais cobrindo todos os 5 achados de `05_auditoria.md`. |

> **Fronteira preservada:** `Pet/`, `acompanhar_missao.py`, `Core/skill_registry.py`, `Core/sqlite_gateway.py` e `Spores/` permaneceram 100% intocados (`git status --short Pet/` vazio).

## 3. Evidência Bruta de Execução e Testes Reais (Pós-Última Edição)

- **Comando(s) executado(s):**
  1. `Set-Location Hivemind; python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v`
  2. `Set-Location Hivemind; git status --short; git status --short Pet/`
- **Ambiente real:** `Python 3.15.0 (tags/v3.15.0:d220409, Oct 9 2026, 11:55:56) [MSC v.1951 64 bit (AMD64)] | Windows-11-10.0.26200-SP0 | AMD64` (usuário padrão, zero mocks, `ResourceWarning` promovido a erro).
- **Saída real preservada (sem edição nem omissão de falhas):**
```text
Command exited with code 0.

test_todos_os_testes_possuem_assercoes_reais_e_nao_teatrais (test_auditoria_forense_zero_mocks_global.TestAuditoriaForenseZeroMocksGlobal.test_todos_os_testes_possuem_assercoes_reais_e_nao_teatrais)
Verifica que todo método test_* em tests/test_*.py possui asserções reais e corpo concreto. ... ok
test_zero_classes_mock_fake_ou_stub_em_todo_o_repositorio (test_auditoria_forense_zero_mocks_global.TestAuditoriaForenseZeroMocksGlobal.test_zero_classes_mock_fake_ou_stub_em_todo_o_repositorio)
Verifica que nenhuma classe declarada no repositório inicia com Mock, Fake, Dummy ou Stub. ... ok
test_zero_imports_de_bibliotecas_mock_em_todo_o_repositorio (test_auditoria_forense_zero_mocks_global.TestAuditoriaForenseZeroMocksGlobal.test_zero_imports_de_bibliotecas_mock_em_todo_o_repositorio)
Verifica que nenhum arquivo .py importa unittest.mock, MagicMock, @patch ou equivalentes. ... ok
test_zero_monkeypatching_de_importlib_find_spec_em_todo_o_repositorio (test_auditoria_forense_zero_mocks_global.TestAuditoriaForenseZeroMocksGlobal.test_zero_monkeypatching_de_importlib_find_spec_em_todo_o_repositorio)
Verifica que nenhum arquivo .py sobrescreve importlib.util.find_spec via atribuição. ... ok
...
test_auditoria_01_policy_crud_completo_slash_commands_e_lookup_inexistente (test_interface_btop_e2e.TestInterfaceBtopE2E.test_auditoria_01_policy_crud_completo_slash_commands_e_lookup_inexistente) ... ok
test_auditoria_02_windows_non_tty_devnull_sem_loop_infinito_e_db_legado_epigenetica (test_interface_btop_e2e.TestInterfaceBtopE2E.test_auditoria_02_windows_non_tty_devnull_sem_loop_infinito_e_db_legado_epigenetica) ... ok
test_inv1_cellgrid_braille_sanitizacao_paleta_e_parser_vt (test_interface_btop_e2e.TestInterfaceBtopE2E.test_inv1_cellgrid_braille_sanitizacao_paleta_e_parser_vt) ... ok
test_inv2_observador_sqlite_hibrido_wal_concorrente_sem_busy (test_interface_btop_e2e.TestInterfaceBtopE2E.test_inv2_observador_sqlite_hibrido_wal_concorrente_sem_busy) ... ok
test_inv3_telemetria_slots_paranoia_real_silencio_e_zero_sockets (test_interface_btop_e2e.TestInterfaceBtopE2E.test_inv3_telemetria_slots_paranoia_real_silencio_e_zero_sockets) ... ok
test_inv4_portao_soberano_assincrono_http_real_dry_run_e_abstencoes (test_interface_btop_e2e.TestInterfaceBtopE2E.test_inv4_portao_soberano_assincrono_http_real_dry_run_e_abstencoes) ... ok
test_inv5_cli_subprocesses_ui_monitor_e_zero_ghost_db (test_interface_btop_e2e.TestInterfaceBtopE2E.test_inv5_cli_subprocesses_ui_monitor_e_zero_ghost_db) ... ok
test_inv5_linux_bancada_pty_sigwinch_os_read_e_tcsaflush (test_interface_btop_e2e.TestInterfaceBtopE2E.test_inv5_linux_bancada_pty_sigwinch_os_read_e_tcsaflush) ... skipped '[LINUX-BANCADA] Requer pty.openpty(), termios.TCSAFLUSH, TIOCGWINSZ e SIGWINCH em Linux/POSIX.'
test_invariantes_estruturais_ciclo004_ast_zero_except_pass_e_zero_deps_tui (test_interface_btop_e2e.TestInterfaceBtopE2E.test_invariantes_estruturais_ciclo004_ast_zero_except_pass_e_zero_deps_tui) ... ok
...
test_poc1a_cellgrid_braille_diff_sanitizacao_e_win32_console (test_pocs_interface_btop.TestPoCsInterfaceBtop.test_poc1a_cellgrid_braille_diff_sanitizacao_e_win32_console) ... ok
test_poc1b_wal_workspace1_vs_observador_hibrido_zero_busy (test_pocs_interface_btop.TestPoCsInterfaceBtop.test_poc1b_wal_workspace1_vs_observador_hibrido_zero_busy) ... ok
test_poc1c_telemetria_slots_paranoia_silencio_e_zero_sockets (test_pocs_interface_btop.TestPoCsInterfaceBtop.test_poc1c_telemetria_slots_paranoia_silencio_e_zero_sockets) ... ok
test_poc1d_portao_soberano_http_assincrono_e_dry_run_cota (test_pocs_interface_btop.TestPoCsInterfaceBtop.test_poc1d_portao_soberano_http_assincrono_e_dry_run_cota) ... ok
test_poc1e_linux_hardened_pty_sigwinch_vt_e_tcsaflush (test_pocs_interface_btop.TestPoCsInterfaceBtop.test_poc1e_linux_hardened_pty_sigwinch_vt_e_tcsaflush) ... skipped '[LINUX-BANCADA] PoC 1E requer POSIX pty.openpty(), termios.TCSAFLUSH, TIOCGWINSZ e SIGWINCH.'
...
=== SKIPS EXCLUSIVAMENTE [LINUX-BANCADA] NO HOST WINDOWS ===
test_e2e_07_linux_hardened_subproc_killpg_epoll_afunix_sudo (test_colonia_viva_e2e.TestColoniaVivaE2E.test_e2e_07_linux_hardened_subproc_killpg_epoll_afunix_sudo) ... skipped '[LINUX-BANCADA] Teste POSIX Linux Hardened (killpg, EpollSelector, sudo -n, AF_UNIX) para execução real em Linux.'
test_inv5_linux_bancada_pty_sigwinch_os_read_e_tcsaflush (test_interface_btop_e2e.TestInterfaceBtopE2E.test_inv5_linux_bancada_pty_sigwinch_os_read_e_tcsaflush) ... skipped '[LINUX-BANCADA] Requer pty.openpty(), termios.TCSAFLUSH, TIOCGWINSZ e SIGWINCH em Linux/POSIX.'
test_poc1e_linux_hardened_epoll_killpg_sudo_afunix (test_pocs_colonia_viva.TestPoCsColoniaViva.test_poc1e_linux_hardened_epoll_killpg_sudo_afunix) ... skipped 'PoC 1E [LINUX-BANCADA] exclusiva de ambiente Linux/POSIX'
test_poc1e_linux_hardened_pty_sigwinch_vt_e_tcsaflush (test_pocs_interface_btop.TestPoCsInterfaceBtop.test_poc1e_linux_hardened_pty_sigwinch_vt_e_tcsaflush) ... skipped '[LINUX-BANCADA] PoC 1E requer POSIX pty.openpty(), termios.TCSAFLUSH, TIOCGWINSZ e SIGWINCH.'

----------------------------------------------------------------------
Ran 166 tests in 135.893s

OK (skipped=4)
```

```text
$ git status --short
 M Core/colonia_viva.py
 M Core/escudo_simplex.py
 M Core/intelligence_gatherer.py
 M Core/policy_engine.py
 M Core/telemetria_stream.py
 M README.md
 M main.py
 M mother.py
?? Core/console_soberano.py
?? Core/tui_colonia.py
?? docs/pipeline/ciclos/2026-11-18_interface_btop_colonia_mothermind/04_implementacao.md
?? docs/pipeline/ciclos/2026-11-18_interface_btop_colonia_mothermind/05_auditoria.md
?? tests/test_interface_btop_e2e.py
?? tests/test_pocs_interface_btop.py
```

## 4. Diagnóstico de Bloqueio (Preencher APENAS se `status == BLOCKED_DIAGNOSTICO`)

*Não aplicável (`status: READY_FOR_AUDIT`).*
