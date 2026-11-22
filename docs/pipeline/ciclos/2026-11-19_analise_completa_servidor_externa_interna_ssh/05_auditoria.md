---
cycle_id: 2026-11-19_analise_completa_servidor_externa_interna_ssh
stage: 05_auditoria
author_role: Chat 6 (Auditor Adversarial & Escriba)
status: APPROVED
based_on:
  - 00_briefing.md
  - 01_pesquisa.md
  - 02_filtro.md
  - 03_spec_dag.md
  - 04_implementacao.md
  - .ufu_project_rules.md
  - AGENTS.md
  - tests/test_auditoria_forense_zero_mocks_global.py
  - ../.agents/skills/find-bugs/SKILL.md
  - ../.agents/skills/falsify/SKILL.md
updated_at: 2026-11-19
---

# 1. Score Técnico UFU e Veredito Final

- **Score Técnico UFU (0 a 100):** `98 / 100` *(Dedução não-bloqueante de `-2 pts` exclusivamente pela reserva documentada de 2 testes `[LINUX-BANCADA]` do ciclo — `test_poc4_linux_bancada_ss_ip_sudo_controlmaster_e_ssh_real` e `test_inv4_linux_bancada_ss_ip_sudo_controlmaster_e_ssh_autenticado` — para execução nativa em Arch Linux com `ss -tulpn`, `ip -4 addr`, `sudo -n -l` e `ControlMaster` UNIX domain socket em `/tmp`; zero violações das 14 Regras da UFU).*
- **Veredito:** `APPROVED`

---

# 2. Auditoria Forense das 14 Regras da UFU

| Regra / Critério | Status (`PASS`/`FAIL`) | Evidência Forense (`arquivo:linha`) |
| :--- | :--- | :--- |
| **Regras 1, 4, 9 e Adendo (Zero Mocks / Zero Teatro)** | `PASS` | Varredura AST global (`tests/test_auditoria_forense_zero_mocks_global.py:1-306`, `7/7 OK` em `2.605s`) comprova zero `unittest.mock`, `MagicMock`, `@patch`, `monkeypatch` de `importlib.util.find_spec`, classes `Mock*/Fake*/Dummy*/Stub*` ou motores simbólicos teatrais (`CORTEX_SIMBOLICO_CAUSAL_NATIVO`, `_VERBOS_ACAO_ATIVA`). As suítes `tests/test_pocs_analise_servidor.py:1-724` e `tests/test_analise_servidor_e2e.py:1-645` utilizam sockets TCP reais (`127.0.0.1`), servidor HTTP real (`ThreadingHTTPServer` para protocolo Ollama `/api/tags` + `/api/chat`), binário real do sistema (`ssh -V` / `ssh -o BatchMode=yes`), processos reais do SO (`win_whoami`, `win_tasklist`, `win_netstat`) e banco SQLite WAL em disco. |
| **Regras 3, 7, 11 (Zero Código Fantasma / `ctypes` 64-bit / Higiene)** | `PASS` | Inspeção completa de `Core/analisador_servidor.py:1-1810`, `Core/terminal_harness.py:62-1096`, `Core/policy_engine.py:664-677`, `Core/console_soberano.py:124-3095`, `Core/tui_colonia.py:900-1682`, `mother.py:404-427,2850-2995` e `main.py:44-73,1140-1891` confirma zero `# TODO`, zero `pass` vazio e zero `except ...: pass` (todos os `except ProcessLookupError` em `Core/terminal_harness.py:381-382,872-873,882-883` registram `logger.debug`). Limpeza determinística do diretório temporário `/tmp/hm_ssh_*` (`0o700`, `< 100 B`) e encerramento `ssh -O exit` no `finally` de `ConectorInternoServidor.coletar_postura_interna()` (`Core/analisador_servidor.py:1395-1416`). |
| **Regras 8, 10, 13 (Fidelidade à Spec DAG e Embasamento Tier 1–2)** | `PASS` | Cumprimento integral do contrato congelado em `03_spec_dag.md` e das restrições do Filtro `02_filtro.md`: precedência de `rc=255` OpenSSH antes da faixa POSIX `129..192` (`Core/terminal_harness.py:433-502`), expansão `getopt` restrita a blocos `usage:` (`Core/terminal_harness.py:1080-1093`), normalização `usuario@host[:port]` e `[IPv6]:port` (`Core/policy_engine.py:667-674`), PEP pré-spawn `validar_argv_ssh_seguro()` + allowlist fechada de 13 sondas (`Core/analisador_servidor.py:162-264,631-764`), curto-circuito imediato em erro de transporte/auth SSH (`Core/analisador_servidor.py:1367-1384`), matriz disjunta $E \times I$ (`Core/analisador_servidor.py:1609-1810`), persistência `dossie_servidores_alvo` com `CHECK(json_valid(...))` (`mother.py:405-426`), `ObservadorSQLiteHibrido` `?mode=ro` (`Core/tui_colonia.py:1045-1092`), ReAct multi-fase até `k_max=10` (teto duro `12`) com `[PEP-SSH-VETO]` e `[SCOPE-VETO]` (`Core/console_soberano.py:2300-2972`) e subcomando `main.py dossie <list|show|run>` (`main.py:1161-1402,1863-1890`). |
| **Regras 5 e 14 (Falsificacionismo Popperiano e Sobrevivência Hostil)** | `PASS` | Suíte focada (`16` testes: `14 OK`, `2 skipped [LINUX-BANCADA]`), suíte global (`188` testes: `180 OK`, `8 skipped [LINUX-BANCADA]`) e 4 baterias adversariais Popperianas independentes executadas pós-edição sem `ResourceWarning`, com `checkpoint_truncar(estrito=True) == (0, 0, 0)` e zero vazamento de handles Win32 (`143 -> 138`). |

---

# 3. Re-execução Independente e Bateria Adversarial Real (Regra 14)

## 3.1 Re-execução da Suíte de Testes
- **Comando executado (Suíte Focada Ciclo 006):**
  `Set-Location Hivemind; python -X faulthandler -W error::ResourceWarning -u -m unittest tests.test_auditoria_forense_zero_mocks_global tests.test_pocs_analise_servidor tests.test_analise_servidor_e2e -v`
- **Resultado bruto (Total / Pass / Fail / Skip):**
  `Ran 16 tests in 19.914s — OK (skipped=2)` (`14 PASS`, `0 FAIL`, `2 SKIP` documentados com `[LINUX-BANCADA]`).
- **Comando executado (Suíte Global de Regressão do Repositório):**
  `Set-Location Hivemind; python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v`
- **Resultado bruto (Total / Pass / Fail / Skip):**
  `Ran 188 tests in 180.022s — OK (skipped=8)` (`180 PASS`, `0 FAIL`, `8 SKIP` — todos os 8 skips verificados via `Select-String -Pattern "skipped"` como exclusivos de bancada POSIX `[LINUX-BANCADA]`).

## 3.2 Ataques Adversariais Executados pelo Auditor
1. **Ataque 1 (Injeção de Opções/Comandos OpenSSH, Destino Malicioso `-oProxyCommand` e Poluição Fora de `usage:` em `parsear_help`):**
   - **Comando/Probe:** Execução direta via `python -X faulthandler -W error::ResourceWarning -u -` submetendo 8 `ConfigConexaoSSH` maliciosas (`host="-oProxyCommand=id"`, `host="10.0.0.1;id"`, `usuario="-oLocalCommand=id"`, `usuario="root;id"`, `porta=0`, `porta=70000`, `chave_privada="-oProxyCommand=calc"`, chave inexistente) a `validar_spec_conexao_ssh()`, 15 vetores `argv` maliciosos (`-oProxyCommand=sh -c id`, `-o LocalCommand=id`, `-o PermitLocalCommand=yes`, `-o KnownHostsCommand=/bin/sh`, `-F /tmp/evil_cfg`, `-I /tmp/evil.so`, `-J`, `-L`, `-R`, `-D`, `-W`, ausência de `BatchMode=yes`, `cat /etc/shadow`, `uname -s -r -m; id` e destino iniciado por `-oProxyCommand=evil`) a `validar_argv_ssh_seguro()`, e texto `--help` contendo token `[-ZZZZ9999]` fora do bloco `usage:` a `TerminalToolHarness.parsear_help()`.
   - **Comportamento Observado:** Todas as 8 configs e todos os 15 vetores `argv` foram bloqueados pré-spawn com `ValueError` determinístico; `parsear_help()` extraiu `-4`, `-p`, `-x` do bloco `usage:` e rejeitou `-Z` e `-9` do corpo textual.
   - **Resultado:** `SURVIVED`
2. **Ataque 2 (Precedência Semântica `rc=255` OpenSSH vs Sinais POSIX e Normalização `PolicyEngine` `usuario@host:porta` / `[IPv6]:porta` sob `DENY > ALLOW`):**
   - **Comando/Probe:** Execução de `TerminalToolHarness.classificar_resultado()` com `returncode=255` para 4 falhas reais do OpenSSH (`Permission denied (publickey).`, `Connection timed out`, `Host key verification failed.`, `Connection refused`) contrastadas com sinal fatal (`returncode=-9`), além de avaliação PDP de `alvo_recurso="admin@10.99.1.5:2222"` contra regra `ALLOW *` (prioridade 100) e `DENY 10.99.0.0/16` (prioridade 10), e normalização de `root@[2001:db8::7]:2200`.
   - **Comportamento Observado:** `rc=255` jamais disparou falso `PROCESS_CRASH_SIGNAL` (`PERMISSION_DENIED -> TRANSIENT_LOCAL`, `TIMEOUT_OR_STALL -> AMBIENT_HOSTILE`, `NET_REFUSED_OR_DROP -> AMBIENT_HOSTILE`), preservando a calibração epigenética, enquanto `rc=-9` mapeou para `(PROCESS_CRASH_SIGNAL, HARD_KERNEL_DEFENSE)`. `PolicyEngine` extraiu `10.20.30.40`, `2001:db8::7` e `10.99.1.5`, aplicando veto `DENY > ALLOW` determinístico.
   - **Resultado:** `SURVIVED`
3. **Ataque 3 (Disjunção Matemática Estrita da Matriz $E \times I$, Incongruência Banner vs Processo e Explicabilidade de `risco_score`):**
   - **Comando/Probe:** Alimentação de `parsear_saida_ss_tulpn()` com sockets dual-stack (`0.0.0.0:22`, `*:80` com `apache2`, `127.0.0.1:6379`, `127.0.0.53%lo:53`, `[::]:445` com `smbd`/`root` e uma conexão `ESTAB` em `10.0.0.5:22` com `pid=9999`) cruzada em `CorrelatorExternoInterno.correlacionar()` com endpoints externos `22/tcp` (`ssh`), `80/tcp` (`Server: nginx/1.24`) e `8443/tcp` (`https-alt`, sem socket interno) sob `sudo_nopasswd=True`.
   - **Comportamento Observado:** A conexão `ESTAB` (`pid=9999`) foi descartada; os 4 conjuntos resultantes foram estritamente disjuntos (`expostos={(tcp,22),(tcp,80)}`, `loopback_ocultos={(tcp,6379),(tcp,53)}`, `filtrados={(tcp,445)}`, `nat_ou_efemeros={(tcp,8443)}`); a incongruência `nginx` (externo) vs `apache2` (interno) na porta 80 gerou fator `incongruencia:tcp/80` (`+0.15`), `sudo_nopasswd` gerou `[ATT&CK T1548.003]` (`+0.30`), `445/tcp` gerou `[CIS/PRIVILEGED-WILDCARD]` (`+0.08`) e `risco_score == round(min(1.0, sum(p for _, p, _ in fatores_risco)), 4) == 1.0`.
   - **Resultado:** `SURVIVED`
4. **Ataque 4 (Veto Anti-Injeção `[PEP-SSH-VETO]` e `[SCOPE-VETO]`, Corrupção JSON contra `CHECK(json_valid(...))` no SQLite WAL, Observador `?mode=ro`, `checkpoint_truncar(estrito=True)` e Estabilidade de Handles Win32):**
   - **Comando/Probe:** Em banco SQLite WAL temporário com `MotherMind`, tentativa de `INSERT` com `superficie_externa_json="{INVALID_JSON"` em `dossie_servidores_alvo`, tentativa de execução livre `/exec ssh root@10.0.0.5` em `ProcessadorSoberanoMotherMind`, injeção de argumento fora do escopo pinado `http://198.51.100.77/pwn` após observação (`veio_apos_observacao=True`), leitura concorrente via `ObservadorSQLiteHibrido.poll(forcar=True)` (`?mode=ro`), truncamento `checkpoint_truncar(estrito=True)` e medição de `kernel32.GetProcessHandleCount`.
   - **Comportamento Observado:** O SQLite rejeitou o JSON inválido com `sqlite3.IntegrityError`; `/exec ssh` foi bloqueado com `modo_motor="PEP_SSH_VETO"`; o alvo injetado em `args` foi bloqueado com `[SCOPE-VETO]`; `ObservadorSQLiteHibrido` leu `estado_banco="OK"` sem reter locks; `checkpoint_truncar(estrito=True)` retornou `(0, 0, 0)` e a contagem de handles Win32 permaneceu livre de vazamentos (`143 -> 138`).
   - **Resultado:** `SURVIVED`

---

# 4. Lista de Correções Obrigatórias (se `CHANGES_REQUIRED` ou `SPEC_FLAW`)

Nenhuma correção bloqueante necessária. O ciclo cumpriu 100% dos requisitos da especificação `03_spec_dag.md` e das 14 Regras da UFU.

---

# 5. Registro de ADR (`docs/pipeline/ADR_LOG.md`)

- **ADR Gravada:** `ADR-009`
- **Status da ADR:** `ACEITA`
- **Resumo das Métricas Empíricas Consolidadas:** `16` testes na suíte focada do Ciclo 006 (`14 PASS`, `2 SKIP [LINUX-BANCADA]`, `0 FAIL` em `19.914s`), `188` testes na suíte global do repositório (`180 PASS`, `8 SKIP [LINUX-BANCADA]`, `0 FAIL` em `180.022s`), `7/7` na auditoria forense global AST Zero-Mocks (`2.605s`), `15/15` vetores `argv` SSH maliciosos e `8/8` `ConfigConexaoSSH` inválidas bloqueados pré-spawn no PEP, curto-circuito imediato (`1` única sonda e `1` único token de rate-limit) em erro de transporte/autenticação SSH, disjunção matemática $E \times I$ (`expostos`, `loopback_ocultos`, `filtrados`, `nat_ou_efemeros`) comprovada com `risco_score` explicável, `0` ocorrências de truncamento `'…'` em `80x24` e `120x40` no Q4, `checkpoint_truncar(estrito=True) == (0, 0, 0)` e zero vazamento de handles Win32 (`143 -> 138`).
