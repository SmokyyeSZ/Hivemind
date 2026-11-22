---
cycle_id: "2026-11-19_analise_completa_servidor_externa_interna_ssh"
stage: "04_implementacao"
author_role: "Chat 5 - Programador Cirúrgico"
status: "READY_FOR_AUDIT"
based_on:
  - "03_spec_dag.md"
updated_at: "2026-11-22T14:57:26"
---

# Relatório de Implementação Cirúrgica — `Análise Completa de Servidor (Externa + Interna via SSH)`

## 1. Análise Pré-Código de Pontos de Falha Aplicada (Regra 13)
- **OpenSSH BatchMode & `-q` vs `-o LogLevel=ERROR`:** Em vez de `-q` (que suprimia diagnóstico no `stderr` e deixava `exit 255` cair em `RUNTIME_ERROR` retardando o curto-circuito), `ConectorInternoServidor.montar_argv_ssh()` utiliza `-n`, `-T`, `-o LogLevel=ERROR`, `-o BatchMode=yes` e `-o NumberOfPasswordPrompts=0`. `TerminalToolHarness.classificar_resultado()` avalia timeouts e erros OpenSSH/rede antes da faixa de sinal POSIX (`129 <= rc <= 192`), mantendo códigos Win32 (`-1073741819`/`0xC0000005`).
- **`ControlMaster` & Limite `sun_path` POSIX:** Multiplexação ativada exclusivamente em `sys.platform != "win32"` dentro de `tempfile.mkdtemp(prefix="hm_ssh_", dir="/tmp")` (`0o700`), verificando `len(ctrl_path.encode("utf-8")) < 100` e garantindo teardown determinístico (`ssh -S <path> -O exit` + `shutil.rmtree`) no bloco `finally`.
- **Rate-Limit & Política de Sessão Única (`PolicyEngine`):** Normalização de credenciais `usuario@host[:port]` e `[IPv6]:port` em `_extrair_host_alvo()`. `ConectorInternoServidor` avalia política de sessão uma única vez (`consumir_cota=consumir_cota_sessao`) e verifica `DENY` específico por sonda via `consumir_cota=False` sem esgotar janelas de rate-limit.
- **Conjunto Restrito vs Privilegiado &Dual-Stack:** `parsear_saida_ss_tulpn()` tolera ausência de `users:(...)` e desembrulha IPv4-mapped IPv6 (`::ffff:127.0.0.1`) e `%iface`; `parsear_saida_netstat_ano()` filtra estruturalmente independente de idioma (`LISTENING`/`OUVINDO` e UDP passivo `*:*`); `ConectorInternoServidor` trata saídas vazias / `sudo -n -l` restrito de forma não-fatal (`PARCIAL`).
- **WAL & Separação de Locks:** Nenhuma escrita SQLite, subprocesso ou chamada HTTP ocorre sob `MotherMind._state_lock`. `ObservadorSQLiteHibrido` usa `?mode=ro` com `conn.close()` em `finally` e guarda `if "dossie_servidores_alvo" in tabs:`, mantendo `busy == 0` em `checkpoint_truncar(estrito=True)`.
- **Argparse & Subcomando `dossie`:** `main.py dossie run` separa posicional opcional `alvo_pos` (`nargs="?"`) de `--alvo` sem `argparse.REMAINDER`; `list`/`show` validam `os.path.isfile(db_path)` antes de abrir `?mode=ro` (zero DB fantasma).

## 2. Inventário Exato de Alterações no Código
| Arquivo | Ação (`CRIADO` \| `ALTERADO`) | Símbolos / Blocos Modificados | Conformidade com `03_spec_dag.md` |
| :--- | :--- | :--- | :--- |
| `Core/terminal_harness.py` | ALTERADO | `_FERRAMENTAS_SEM_ALVO_POSICIONAL` (`"ssh"`), `_CATALOGO_CANDIDATOS_PATH` (`"netstat"`), `classificar_resultado()`, `parsear_help()` (camada `usage:` getopt) | Nó 1 (§3.2.1) |
| `Core/policy_engine.py` | ALTERADO | `PolicyEngine._extrair_host_alvo()` (`user@host[:port]`, `[IPv6]:port`) | Nó 1 (§3.2.2) |
| `Core/analisador_servidor.py` | CRIADO | `_SONDAS_INTERNAS_ALLOWLIST`, `SondaInternaSpec`, `ConfigConexaoSSH`, `EndpointExterno`, `SocketInterno`, `PosturaInternaSnapshot`, `AchadoCorrelacao`, `ResultadoCorrelacao`, `DossieServidorAlvo`, `validar_spec_conexao_ssh`, `validar_argv_ssh_seguro`, `ConectorInternoServidor`, `classificar_escopo_bind`, `parsear_saida_nmap`/`tcp_sonda`/`http_cabecalhos`/`ss_tulpn`/`tasklist_csv`/`netstat_ano`, `CorrelatorExternoInterno` | Nó 2 (§3.2.3) |
| `tests/test_auditoria_forense_zero_mocks_global.py` | ALTERADO | Adicionado `Core/analisador_servidor.py` em `modulos_centrais` | Nó 2 (§3.1) |
| `tests/test_pocs_analise_servidor.py` | CRIADO | PoCs 1, 2, 3A, 3B e 4 (`[LINUX-BANCADA]`) | Nós 2 & 4 (§4) |
| `mother.py` | ALTERADO | DDL + índice `dossie_servidores_alvo` (`CHECK(json_valid(...))`) em `_inicializar_esquema()`, `_row_para_dossie_servidor()`, `salvar_dossie_servidor()`, `obter_dossie_servidor()`, `listar_dossies_servidor()`, `executar_analise_completa_servidor()` | Nó 3 (§3.2.4) |
| `Core/tui_colonia.py` | ALTERADO | `SnapshotBancoExterno` (`total_dossies`, `ultimo_dossie_alvo`, `ultimo_dossie_risco`), `ObservadorSQLiteHibrido._consultar_ro_efemero()` (`if "dossie_servidores_alvo" in tabs:`), `_desenhar_q2_slots()` | Nó 3 (§3.2.4) |
| `Core/console_soberano.py` | ALTERADO | `PassoPlanoCognitivo` (`tipo_missao`, `fase_missao`, `probes_internas`), `_normalizar_token_escopo`, `_extrair_escopo_pinado`, `_validar_escopo_passo`, `_eh_ferramenta_ssh_livre` (`[PEP-SSH-VETO]`), `_acumular_endpoints_externos`, `_formatar_relatorio_correlacao_q4`, `_construir_system_prompt_react`, `_executar_fase_interna_controlada`, `executar_plano_cognitivo_multipasso()` (`k_max=10`/teto `12`), `executar_analise_completa_servidor()`, `_processar_analisar()`, `_processar_dossie()`, `/help` | Nó 4 (§3.2.5, §3.3) |
| `main.py` | ALTERADO | `_TABELAS_STATUS_CANONICAS`, `_parsear_ssh_cli`, `_executar_dossie_acao`, `_cmd_dossie`, `_registrar_subparsers_dossie`, suporte `dossie` em `_cmd_shell`, `construir_parser()`, `main()` | Nó 5 (§3.2.5) |
| `README.md` | ALTERADO | Documentação de `Core/analisador_servidor.py`, `main.py dossie <list|show|run>`, `/analisar`, `/dossie` e fases ReAct | Nó 5 (§3.1) |
| `GUIA_USO_ARCH_LINUX.md` | ALTERADO | Atualização Ciclo 006: `openssh`/`iproute2`/`ss`, limitações sem-root/`sudo -n` e comandos `/analisar`, `/dossie`, `dossie` CLI | Nó 5 (§3.1) |
| `tests/test_analise_servidor_e2e.py` | CRIADO | Invariantes E2E 1–3 (`WIN32/MULTI-BANCADA`) e Invariante 4 (`[LINUX-BANCADA]`) | Nó 6 (§4) |

## 3. Evidência Bruta de Execução e Testes Reais (Pós-Última Edição)
- **Comando(s) executado(s):**
  1. `python -X faulthandler -W error::ResourceWarning -u -m unittest tests.test_auditoria_forense_zero_mocks_global tests.test_pocs_analise_servidor tests.test_analise_servidor_e2e -v`
  2. `python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v`
- **Ambiente real:** Python `3.15.0` | `Windows-11-10.0.26200-SP0` (AMD64) | SQLite `3.53.4` | Sandbox padrão (sem privilégios administrativos).
- **Saída real preservada (sem edição nem omissão de falhas):**
```text
--- Execução 1: Suíte focada Ciclo 006 + Auditoria AST Zero-Mocks ---
test_artefatos_pipeline_possuem_frontmatter_yaml_obrigatorio ... ok
test_todos_os_testes_possuem_assercoes_reais_e_nao_teatrais ... ok
test_zero_classes_mock_fake_ou_stub_em_todo_o_repositorio ... ok
test_zero_imports_de_bibliotecas_mock_em_todo_o_repositorio ... ok
test_zero_monkeypatching_de_importlib_find_spec_em_todo_o_repositorio ... ok
test_zero_motores_simbolicos_ou_tabelas_verbos_fingindo_ia ... ok
test_zero_supressao_silenciosa_except_pass_nos_modulos_centrais ... ok
test_poc1_openssh_batchmode_exit255_e_parsear_help_real ... ok
test_poc2_pep_ssh_anti_injection_allowlist_e_curto_circuito ... ok
test_poc3a_parsers_dual_stack_locale_e_correlacao_disjunta ... ok
test_poc3b_pipeline_loopback_analisar_correlacao_e_scope_veto ... ok
test_poc4_linux_bancada_ss_ip_sudo_controlmaster_e_ssh_real ... skipped '[LINUX-BANCADA] Teste POSIX real de ss -tulpn, ip -4 addr, sudo -n -l, ControlMaster /tmp e SSH remoto.'
test_inv1_openssh_exit255_parsear_help_policy_user_host_e_pep_ssh ... ok
test_inv2_correlacao_dual_stack_pipeline_loopback_scope_veto_e_persistencia_wal ... ok
test_inv3_tui_q4_relatorio_sem_truncamento_streaming_worker_e_cli_dossie ... ok
test_inv4_linux_bancada_ss_ip_sudo_controlmaster_e_ssh_autenticado ... skipped '[LINUX-BANCADA] Teste POSIX real de ss -tulpn, ip -4 addr, sudo -n -l, ControlMaster /tmp e SSH autenticado.'

Ran 16 tests in 19.943s
OK (skipped=2)

--- Execução 2: Descoberta integral do repositório (pós-última edição de código) ---
Ran 188 tests in 179.332s
OK (skipped=8)

Skips verificados (estritamente [LINUX-BANCADA] exclusivos de ambiente POSIX/Linux):
- test_inv4_linux_bancada_ss_ip_sudo_controlmaster_e_ssh_autenticado (test_analise_servidor_e2e)
- test_e2e_07_linux_hardened_subproc_killpg_epoll_afunix_sudo (test_colonia_viva_e2e)
- test_inv5_linux_bancada_pty_sigwinch_os_read_e_tcsaflush (test_interface_btop_e2e)
- test_inv5_linux_bancada_pty_f2_f3_wheel_sigwinch_e_utilitarios_reais (test_mente_ativa_e2e)
- test_poc4_linux_bancada_ss_ip_sudo_controlmaster_e_ssh_real (test_pocs_analise_servidor)
- test_poc1e_linux_hardened_epoll_killpg_sudo_afunix (test_pocs_colonia_viva)
- test_poc1e_linux_hardened_pty_sigwinch_vt_e_tcsaflush (test_pocs_interface_btop)
- test_poc5e_linux_bancada_nmap_ss_ip_pty_f2_f3_sgr_wheel (test_pocs_mente_ativa)
```
