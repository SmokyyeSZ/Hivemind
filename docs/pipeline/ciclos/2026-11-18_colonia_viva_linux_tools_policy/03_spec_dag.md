---
cycle_id: "2026-11-18_colonia_viva_linux_tools_policy"
stage: "03_spec_dag"
author_role: "Chat 4 - Arquiteto de Rota & Especificação Formal"
status: "SPEC_FROZEN" # SPEC_FROZEN | NEED_RESEARCH | BLOCKED_ARCH
based_on:
  - "docs/pipeline/ciclos/2026-11-18_colonia_viva_linux_tools_policy/00_briefing.md"
  - "docs/pipeline/ciclos/2026-11-18_colonia_viva_linux_tools_policy/01_pesquisa.md"
  - "docs/pipeline/ciclos/2026-11-18_colonia_viva_linux_tools_policy/02_filtro.md"
  - ".ufu_project_rules.md"
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - "docs/pipeline/templates/03_spec_dag.md"
  - "Core/escudo_simplex.py"
  - "Core/sqlite_gateway.py"
  - "Core/llm_factory.py"
  - "Core/skill_registry.py"
  - "Core/epigenetica_updater.py"
  - "Core/ollama_adapter.py"
  - "Core/intelligence_gatherer.py"
  - "Core/ciclo_operacional.py"
  - "Spores/rede_micelial_tcp.py"
  - "Spores/motor_dsu_binario.py"
  - "Spores/arena_ctf_defensiva.py"
  - "Spores/motor_aprendizado_cli.py"
  - "Spores/spore_chassis.py"
  - "llm_adapter.py"
  - "main.py"
  - "mother.py"
  - "acompanhar_missao.py"
  - "tests/test_auditoria_forense_zero_mocks_global.py"
  - "tests/test_unificacao_triade_chassi.py"
  - "tests/test_hivemind.py"
updated_at: "2026-11-18T13:35:00-03:00"
---

# Especificação Formal & Ordem no DAG — `Colônia Viva Multiplataforma, Executor Universal de Ferramentas, PolicyEngine CRUD e Console Interativo`

## 1. Posição e Dependências no DAG (Regra 8 — Cadência)

- **Pré-requisitos já satisfeitos no repo (`ADR-001` a `ADR-004`):**
  - Gateway concorrente `GerenciadorSQLiteWAL` (`Core/sqlite_gateway.py`), `EscudoSimplexRTA` e `TokenCapacidadeMissao` HMAC (`Core/escudo_simplex.py`), `SkillRegistry` unificado em 12 skills few-shot (`Core/skill_registry.py`), `EpigeneticaUpdater` com estimador Beta-Binomial/CUSUM e `ClassificacaoCausaEpigenetica` (`Core/epigenetica_updater.py`), `FabricaAdaptadorLLM` (`Core/llm_factory.py`) + `OllamaAdapter` com `EstadoCircuitBreaker` (`Core/ollama_adapter.py`), `SporeChassis` (`Spores/spore_chassis.py`), `MotherMind` (`mother.py`), `main.py` portátil, auditados sobre `137/137` testes reais sem mocks.
- **Corte normativo herdado de `02_filtro.md` (proibido reintroduzir):**
  - Ficam descartados permanentemente: `subprocess.Popen(..., creationflags=CREATE_SUSPENDED)` (impossível porque `_winapi.CloseHandle(ht)` fecha o handle de thread antes do retorno), trava hardcoded `HOSTS_PERMITIDOS` em `Spores/motor_aprendizado_cli.py`, exigência obrigatória de JSON-only para ferramentas Unix reais, confiança exclusiva em tags XML/`stderr` contra prompt injection, uso de caminhos fixos em `/tmp` ou `TMPDIR` arbitrário para `AF_UNIX` sem checar `<= 107` bytes, cópia bruta de `-shm`/`.db` sem truncamento, e uso direto de `pid > 0`/`GetProcessTimes`/SPRT `ntdll` para alvos CLI/Rede.

- **Sub-etapas estritamente ordenadas deste ciclo (DAG de 6 Nós):**
  1. **Nó 1 (Obrigatório — `CONDICIONAL_POC` de `02_filtro.md` Seção 4): Validação Empírica Isolada (`tests/test_pocs_colonia_viva.py`)**
     - **PoC 1A (`[WIN32-BANCADA]`):** Job Object atômico sem corrida via `ctypes` `CreateJobObjectW` + `SetInformationJobObject(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)` + `CreateProcessW(CREATE_SUSPENDED)` + `AssignProcessToJobObject` + `ResumeThread` + `CreatePipe` com duas threads leitoras delimitadas em memória contra processo filho gerando processo neto que retém `stdout` aberto; provar encerramento integral da árvore ao vencer `timeout_s` e zero vazamento de handles.
     - **PoC 1B (`[WIN32/MULTI-BANCADA]`):** Estresse WAL `[E23]` com `10+` workers gravando concorrentemente em `SkillRegistry.atualizar_confianca`, `EpigeneticaUpdater` e operações CRUD de política + leituras `?mode=ro` + `PRAGMA wal_checkpoint(TRUNCATE)` (`busy == 0, log == checkpointed`) + snapshot `VACUUM INTO`.
     - **PoC 1C (`[WIN32/MULTI-BANCADA]`):** Fluxo real offline de `tool learn` sobre utilitário local com saída não-JSON, classificação causal (`BINARY_NOT_FOUND` / `CLI_SYNTAX_ERROR` em `TRANSIENT_LOCAL` sem contaminar hostilidade) e rejeição determinística anti-injection quando sugestão contém flag fora da gramática `--help`.
     - **PoC 1D (`[WIN32/MULTI-BANCADA]`):** Retrocompatibilidade `137+` testes + comportamento 0-regras no `PolicyEngine` (remover/desativar todas as regras sem trava oculta) + endereçamento IPv4 `127.0.0.1`.
     - **PoC 1E (`[LINUX-BANCADA]`, condicional `@unittest.skipIf(sys.platform == "win32", ...)`):** Execução POSIX Linux real de `selectors.EpollSelector` drenando `>128 KiB` sem `io_uring`, `start_new_session=True` + `os.killpg` sobre árvore com neto retendo pipe `[E22]`, `sudo -n` `< 200 ms`, e `AF_UNIX` `0700` sob `/tmp` com `len(sun_path) <= 107` B + `AF_INET` IPv4 puro.
     - *Portão de saída do Nó 1:* PoCs 1A–1D 100% aprovadas localmente no Windows 11 antes de construir os Nós 2+; PoC 1E validada sintaticamente na AST e executável integralmente em host Linux Kali/Arch Hardened antes de atestar prontidão Linux em produção.
  2. **Nó 2 — Persistência Portável, `PolicyEngine` CRUD (PAP/PDP) e Rede/Epigenética Cross-Platform:**
     - Alterar `Core/sqlite_gateway.py`, `Core/epigenetica_updater.py`, `Core/ollama_adapter.py`, `Core/llm_factory.py`, `Core/intelligence_gatherer.py`, `Spores/rede_micelial_tcp.py` e `Spores/arena_ctf_defensiva.py`; criar `Core/policy_engine.py`.
     - *Portão de saída:* Testes diretos de CRUD completo (`criar`, `editar`, `desativar`, `remover`, `limpar_todas`), conflito `DENY > ALLOW`, 0-regras sem travas, `?mode=ro` em DB legado no `EpigeneticaUpdater`, `checkpoint_truncar`/`VACUUM INTO`, e fallback `AF_INET`/`AF_UNIX`/guarda `win32` DSU em rede micelial + arena HTTP.
  3. **Nó 3 — Executor Universal `TerminalToolHarness`, `ToolRegistry` e Refatoração `tool learn`:**
     - Criar `Core/terminal_harness.py` e evoluir `Spores/motor_aprendizado_cli.py` removendo `HOSTS_PERMITIDOS` e dependência obrigatória de JSON-only.
     - *Portão de saída:* Execução real de subprocessos Windows (JobObject) e POSIX (`setsid`/`killpg`/`epoll`), classificação causal determinística nas 8 classes, aprendizado `--help` real offline e com loopback `127.0.0.1`, preservação de `test_hivemind.py` e `mother.py#L594-L625` AST.
  4. **Nó 4 — `EscudoSimplexRTA` Multi-Domínio, `SporeChassis` Polimórfico e Integração `MotherMind`:**
     - Alterar `Core/escudo_simplex.py`, `Spores/spore_chassis.py` e `mother.py`.
     - *Portão de saída:* Domínios `WIN32_DSU`, `CLI_TERMINAL` e `REDE_SONDA` validados com HMAC, Política PDP e SPRT dedicado sem quebrar qualquer contrato Win32 existente (`137/137` verde).
  5. **Nó 5 — Orquestrador Contínuo `OrquestradorColoniaViva` (`max_spores`), Entrypoint CLI (`policy`, `tool`, `swarm`, `db`, `shell`) e `README.md`:**
     - Criar `Core/colonia_viva.py` e atualizar `main.py` e `README.md`.
     - *Portão de saída:* Execução real limitada a `max_spores` (5 a 10+ configurável), Circuit Breaker por `(alvo_recurso, ferramenta)`,Actor Loop em `main.py shell` via pipe/EOF e `SIGINT` limpo, e comandos `policy`/`tool`/`swarm`/`db checkpoint` via subprocesso real.
  6. **Nó 6 — Suíte E2E Integral, Estresse `[E23]` e Auditoria Global Zero-Mocks (`tests/test_colonia_viva_e2e.py`):**
     - *Portão de saída:* 100% da suíte `unittest discover` (incluindo todos os testes pré-existentes e os novos), zero `ResourceWarning` (`-W error::ResourceWarning`), zero violações AST em `tests/test_auditoria_forense_zero_mocks_global.py` e zero `except ...: pass` em `mother.py`.

---

## 2. Análise Preliminar de Pontos de Falha (Regra 13 — Chain of Thought)

| Risco / Modo de Falha (OS, Memória, Concorrência, EDR/CFG) | Mitigação Arquitetural Determinística | Comportamento em Caso de Falha (Fail-Closed / Aborto) |
| :--- | :--- | :--- |
| **Janela de corrida em `Popen + AssignProcessToJobObject` e vazamento de netos no Windows** (`[E10]`, `02_filtro.md#L41`) | Ignorar `subprocess.Popen` para execução sob Job Object no Windows. Usar `CreateJobObjectW` + `SetInformationJobObject` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) e `CreateProcessW` via `ctypes` com `CREATE_SUSPENDED \| CREATE_NEW_PROCESS_GROUP \| CREATE_NO_WINDOW`, associar `AssignProcessToJobObject(h_job, pi.hProcess)` **antes** de `ResumeThread(pi.hThread)`, fechar cópias pai dos pipe write-ends imediatamente e drenar pipes em duas threads delimitadas por buffer máximo. | Se `CreateProcessW`, `AssignProcessToJobObject` ou `ResumeThread` falhar, executar `TerminateProcess` / `TerminateJobObject`, fechar todos os handles (`hThread`, `hProcess`, `h_job`, pipes) em `try/finally` e propagar `RuntimeError` descritivo. No vencimento de timeout, acionar `TerminateJobObject(h_job, 1)` e `CloseHandle(h_job)`, aguardando join das leitoras antes de retornar `TIMEOUT_OR_STALL`. |
| **Bloqueio de `communicate()` / pipes herdados por netos em POSIX sob `timeout`** (`[E9]`, `[E22]`) | Spawn via `subprocess.Popen(argv, stdin=DEVNULL, stdout=PIPE, stderr=PIPE, start_new_session=True, close_fds=True)`; capturar `pgid = proc.pid`. Ler `stdout`/`stderr` em modo não-bloqueante (`os.set_blocking(fd, False)`) via `selectors.DefaultSelector` (`EpollSelector` no Linux, zero `io_uring`) com limite de RAM por stream. No timeout, `os.killpg(pgid, SIGTERM)`, esperar curto *grace* (`<= 0.3s`), escalar para `os.killpg(pgid, SIGKILL)`, fechar seletor/FDs se netos externos retiverem descritor além de novo prazo curto (`proc.poll()`/`wait`). | Tratar explicitamente `ProcessLookupError` se o grupo já terminou antes de `killpg` (não mascarar outros `OSError`); garantir remoção de todos os FDs do `selector` e fechamento de `stdout`/`stderr`/`selector` no `finally`, retornando `TIMEOUT_OR_STALL` com saída parcial capturada. |
| **Travamento em `sudo` sob `Defaults use_pty` e `timestamp_timeout=0`** (`[E8]`) | Executar sempre com `stdin=subprocess.DEVNULL` e `start_new_session=True` (desacoplado de `/dev/tty`). Quando `argv[0]` (ou basename) for `sudo` em POSIX, injetar `-n` (`--non-interactive`) caso ausente e definir `SUDO_ASKPASS=/bin/false` / `GIT_TERMINAL_PROMPT=0` no ambiente filho controlado. | Falha em `< 200 ms` com `PERMISSION_DENIED` sem bloquear worker thread do pool; aborto nunca contamina hostilidade do alvo (`TRANSIENT_LOCAL`). |
| **Falhas em Linux Hardened: `io_uring_disabled=2`, `fs.protected_*=2`, `ipv6.method=disabled`, drop DNS `53/853`** (`[E5]`, `[E6]`, `[E7]`) | Proibir paths fixos em `/tmp`: sockets `AF_UNIX` criados em `dir_priv = tempfile.mkdtemp(prefix="hm_", dir="/tmp")` (`0o700`) verificando `len(sock_path.encode("utf-8")) <= 107`. Defaults HTTP/RPC alterados de `localhost` para `127.0.0.1` (`AF_INET` explícito); resolução de nomes somente via `socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)`. | Se `len(sock_path.encode("utf-8")) > 107`, falhar antes do `bind()` e limpar `dir_priv` em `finally`; se `AF_INET` indisponível e `AF_UNIX` falhar, lançar `OSError` explícito sem tentar `::1` nem abrir socket DNS `53/853`. |
| **Veto falso do `EscudoSimplexRTA` e incompatibilidade Linux em `ControladorHotSwapDSU`** (`02_filtro.md#L40,L42`) | Separar domínios em `DominioOperacional` (`WIN32_DSU`, `CLI_TERMINAL`, `REDE_SONDA`); preservar `pid > 0`/`GetProcessTimes`/SPRT `ntdll` somente em `WIN32_DSU`. Em `NoServidorTCP`, instanciar `ControladorHotSwapDSU` apenas quando `sys.platform == "win32"`. | On POSIX (`sys.platform != "win32"`), `NoServidorTCP` mantém `self.dsu = None` e responde `INDISPONIVEL_PLATAFORMA` exclusivamente em ação `HOTSWAP_BINARIO` x64 Win32; vetores `CLI_EXECUTAR`/`REDE_SONDAR` permanecem operacionais enquanto `WIN32_DSU` permanece indisponível no Linux. |
| **Contenção WAL / inversão de locks / IO sob transação e `busy=1` em `TRUNCATE`** (`[E19]`, `[E23]`) | Proibir estritamente `subprocess`, `socket` ou HTTP dentro de `db_gateway.transacao_escrita()` e proibir adquirir `db_gateway.lock` segurando `_state_lock` em ordem invertida (sempre snapshotting fora ou ordem canônica `ORQ/STATE -> DB` nunca cruzada). Leituras frequentes do `shell` e PDP usam cache em memória por versão + `?mode=ro` curto fechando conexão antes de `db checkpoint`. | `checkpoint_truncar(estrito=True)` verifica retorno `(busy, log_frames, checkpointed)` de `PRAGMA wal_checkpoint(TRUNCATE)`; se `busy != 0`, lança `RuntimeError` explícito identificando impedimento por leitor ativo sem reportar falso sucesso. `gerar_snapshot_portatil` usa caminho temporário privado + `VACUUM INTO` + `os.replace`. |
| **DDL write em `?mode=ro` no `EpigeneticaUpdater#L449`** (`02_filtro.md#L84`) | Em `EpigeneticaUpdater.carregar_anticorpos_relevantes`, não chamar DDL (`_aplicar_ddl`) quando `PRAGMA query_only` ativo ou banco for read-only/sem tabela ainda criada; envolver verificação/consulta de schema com tratamento explícito de `sqlite3.OperationalError`. | Em banco `?mode=ro` sem tabela `epigenetica` ou com schema read-only não-migrado, retornar lista vazia `[]` ou decodificar as 3 colunas base sem tentar `ALTER TABLE` nem mascarar outros erros não-operacionais. |
| **Injeção de prompt/comando via `--help` ou `stderr` de alvo/binário** (`[E12]`, `02_filtro.md#L63,L73`) | PEP imutável: execução sempre `shell=False` com vetor `argv` tipado; binário fixado no comando raiz cadastrado pelo operador (`tool_registry`); argumentos sugeridos por reflexão (`tool learn` / ReAct + `OllamaAdapter`) passam por parser/whitelist restrita **exclusivamente** às flags parseadas no `--help` real local do binário e pelo PDP do `PolicyEngine`. | Qualquer token sugerido com metacaracteres proibidos, caminho alternativo, flag inexistente no `--help` descoberto ou negado pelo `PolicyEngine` é rejeitado fail-closed (`CLI_SYNTAX_ERROR` / `POLICY_DENIED`), disparando `RelatorioImpasseRegra4` sem execução no SO. |
| **Poluição do `SkillRegistry` (few-shot `12` skills) por binários arbitrários ou erros locais** (`02_filtro.md#L94`) | Separar `tool_registry` + `tool_learn_memory` (catálogo operacional do `TerminalToolHarness`) da tabela `skill_registry` (exclusiva para o catálogo canônico de `12` skills do Meta-Córtex). Erros `BINARY_NOT_FOUND` / `CLI_SYNTAX_ERROR` classificam em `TRANSIENT_LOCAL` no `EpigeneticaUpdater`. | Binários instalados/ausentes no PATH local jamais degradam reputação hostil de alvos remotos (`s_hostil`/`cusum_acumulado`) nem alteram a contagem de `12` skills canônicas do Meta-Córtex. |
| **Explosão de threads/FDs ou perda de filhos no desligamento de `main.py shell`** (`[E17]`, `[E18]`) | Fila limitada (`queue.Queue(maxsize=capacidade_fila)`), worker pool estritamente limitado por `max_spores` ativo, e lista/rastreamento ativo de `TerminalToolHarness` execuções em voo vinculadas a `threading.Event` de parada. | Ao atingir `maxsize`, envio retorna erro determinístico de *backpressure* (`FILA_COLONIA_SATURADA`). Em `EOF`, `exit` ou `SIGINT`, `OrquestradorColoniaViva.parar()` sinaliza cancelamento, aciona `TerminateJobObject`/`killpg` em execuções ativas e aguarda join dentro de timeout finito antes de fechar `GerenciadorSQLiteWAL`. |

---

## 3. Especificação Formal de Contratos (Regra 7 & Regra 12)

### 3.1 Arquivos Alvo (Criar / Alterar) — Lista Fechada para o Chat 5

- **Criar:**
  1. `tests/test_pocs_colonia_viva.py` *(Nó 1 obrigatório: PoCs 1A–1D em Win32 + 1E condicional `[LINUX-BANCADA]`)*
  2. `Core/policy_engine.py` *(Nó 2: PAP CRUD relacional em WAL + PDP sem travas ocultas)*
  3. `Core/terminal_harness.py` *(Nó 3: `TerminalToolHarness` multiplataforma + `ToolRegistry` + classificador causal + ciclo `tool learn`)*
  4. `Core/colonia_viva.py` *(Nó 5: `OrquestradorColoniaViva` SEDA limitado por `max_spores`, Circuit Breaker por alvo e Actor loop)*
  5. `tests/test_colonia_viva_e2e.py` *(Nó 6: suíte real E2E, concorrência `[E23]`, subprocessos CLI/shell e adversarial zero-mocks)*
- **Alterar:**
  6. `Core/sqlite_gateway.py` *(Nó 2: adicionar `checkpoint_truncar(estrito=True)` e `gerar_snapshot_portatil(destino)` com `VACUUM INTO` atômico)*
  7. `Core/epigenetica_updater.py` *(Nó 2: proteção read-only `?mode=ro` em `carregar_anticorpos_relevantes` e suporte a `alvo_recurso`/causas CLI locais em `TRANSIENT_LOCAL`)*
  8. `Core/ollama_adapter.py` *(Nó 2: default `http://127.0.0.1:11434` e resolução loopback IPv4 explícita)*
  9. `Core/llm_factory.py` *(Nó 2: default `ConfiguracaoLLM.endpoint_url = "http://127.0.0.1:11434"`)*
  10. `Core/intelligence_gatherer.py` *(Nó 2: método portátil `analisar_recurso_portatil` e introspecção POSIX segura respeitando `yama.ptrace_scope=1` sem crashes)*
  11. `Spores/rede_micelial_tcp.py` *(Nó 2: failover `AF_UNIX` em diretório privado `0700` `<=107 B` em POSIX, resolução `AF_INET` IPv4 explícita, guarda `sys.platform == "win32"` para `ControladorHotSwapDSU`)*
  12. `Spores/arena_ctf_defensiva.py` *(Nó 2: failover `AF_UNIX` privado em POSIX substituindo `AF_PIPE` exclusivo de Windows e resolução `AF_INET` IPv4 explícita)*
  13. `Spores/motor_aprendizado_cli.py` *(Nó 3: remover trava hardcoded `HOSTS_PERMITIDOS` acoplando `PolicyEngine` opcional, flexibilizar parser `exigir_json`, delegar subprocesso para `TerminalToolHarness` preservando API de `OrquestradorAprendizadoCLI` e AST de `_cli_verificador_compliance`)*
  14. `Core/escudo_simplex.py` *(Nó 4: `DominioOperacional`, ações `CLI_EXECUTAR`/`REDE_SONDAR`, campos multi-domínio defaultados em `DiagnosticoBootCapacidades` e `TokenCapacidadeMissao`, PDP `PolicyEngine` e SPRT específico para `CLI_TERMINAL`/`REDE_SONDA`)*
  15. `Spores/spore_chassis.py` *(Nó 4: `executar_missao_ferramenta(...)` no Plano Rápido validando token multi-domínio HMAC/TTL/política e despachando via `TerminalToolHarness`/`ClienteSporeTCP`)*
  16. `mother.py` *(Nó 4: acoplar `PolicyEngine`, `TerminalToolHarness`, boot cross-platform sem falhar no Linux, `orquestrar_missao_ferramenta(...)` e integração de `OrquestradorColoniaViva` com ordem estrita de locks e zero `except: pass`)*
  17. `main.py` *(Nó 5: subcomandos `policy`, `tool`, `swarm`, `db`, `shell` e atualização do default `--endpoint` para `http://127.0.0.1:11434`)*
  18. `README.md` *(Nó 5: documentar operação multiplataforma Linux Hardened/Windows, `PolicyEngine` CRUD, `TerminalToolHarness`, `Colônia Viva`, `shell` e portabilidade `db checkpoint`/`snapshot`)*

> **Fronteira preservada:** `Pet/*`, `Skills/driver_mmu_win32.py`, `Skills/assimilador_nativo.py`, `Skills/assimilador_python.py`, `Skills/assimilador_externo.py`, `acompanhar_missao.py` (legado compatível) e `Core/skill_registry.py` (que mantém seu catálogo canônico de `12` skills few-shot intacto sem poluição de binários externos).

---

### 3.2 Estruturas de Dados, Layouts de Memória e Assinaturas

#### A. Layouts Nativos x64 (`ctypes.Structure`) em `Core/terminal_harness.py` (Windows `sys.platform == "win32"`)
*(Tamanhos exatos medidos empiricamente na ABI Windows 11 x64 / CPython 3.15 nesta estação)*:

- `_SECURITY_ATTRIBUTES(ctypes.Structure)`: `nLength: DWORD`, `lpSecurityDescriptor: LPVOID`, `bInheritHandle: BOOL` (alinhamento padrão Win64: `24` bytes).
- `_STARTUPINFOW(ctypes.Structure)`: 18 campos padrão Win32 Unicode (`cb: DWORD` ... `hStdError: HANDLE`) — **tamanho exato: `104` bytes**.
- `_STARTUPINFOEXW(ctypes.Structure)`: `StartupInfo: _STARTUPINFOW`, `lpAttributeList: LPVOID` — **tamanho exato: `112` bytes** (suporte futuro ou atributo de lista).
- `_PROCESS_INFORMATION(ctypes.Structure)`: `hProcess: HANDLE`, `hThread: HANDLE`, `dwProcessId: DWORD`, `dwThreadId: DWORD` — **tamanho exato: `24` bytes**.
- `_JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure)`: 9 campos incluindo `LimitFlags: DWORD` em `LARGE_INTEGER`/`c_size_t`/`DWORD` — **tamanho exato: `64` bytes**.
- `_IO_COUNTERS(ctypes.Structure)`: 6 campos `c_uint64` — **tamanho exato: `48` bytes**.
- `_JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure)`: `BasicLimitInformation`, `IoInfo`, `ProcessMemoryLimit: c_size_t`, `JobMemoryLimit: c_size_t`, `PeakProcessMemoryUsed: c_size_t`, `PeakJobMemoryUsed: c_size_t` — **tamanho exato: `144` bytes**.
- **Constantes Win32 obrigatórias e tipagem de `kernel32` (`WinDLL("kernel32", use_last_error=True)`):**
  - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000`, `JobObjectExtendedLimitInformation = 9`
  - `CREATE_SUSPENDED = 0x00000004`, `CREATE_NEW_PROCESS_GROUP = 0x00000200`, `CREATE_NO_WINDOW = 0x08000000`
  - `STARTF_USESTDHANDLES = 0x00000100`, `HANDLE_FLAG_INHERIT = 0x00000001`, `STILL_ACTIVE = 259`
  - Declarar explicitamente `argtypes` e `restype` (`wintypes.HANDLE`/`wintypes.BOOL`/`wintypes.DWORD`, prevenindo truncamento x64 de `HANDLE`!) para `CreateJobObjectW`, `SetInformationJobObject`, `AssignProcessToJobObject`, `TerminateJobObject`, `CreatePipe`, `SetHandleInformation`, `CreateProcessW`, `ResumeThread`, `WaitForSingleObject`, `GetExitCodeProcess`, `CloseHandle`.

#### B. Persistência WAL Portável — `Core/sqlite_gateway.py`
- `GerenciadorSQLiteWAL.checkpoint_truncar(self, estrito: bool = True) -> Tuple[int, int, int]`:
  - **Pré-condição:** Em `DISCO_WAL`, adquire `self.lock`; executa `PRAGMA wal_checkpoint(TRUNCATE)`. Em `MEMORIA`, retorna `(0, 0, 0)`.
  - **Pós-condição / Exceção:** Retorna `(busy, log_frames, checkpointed_frames)`. Se `estrito=True` e `busy != 0` (ou `log_frames != checkpointed_frames`), lança `RuntimeError` explícito informando leitor ativo impedindo truncamento completo.
- `GerenciadorSQLiteWAL.gerar_snapshot_portatil(self, caminho_destino: str) -> str`:
  - **Pré-condição:** `caminho_destino` não-vazio; diretório pai existente ou criado com segurança; valida exclusividade sob `self.lock`.
  - **Comportamento:** Grava em caminho temporário no mesmo diretório destino via SQL `VACUUM INTO ?` (com escaping/parâmetro seguro) ou `sqlite3.Connection.backup` quando `MEMORIA`, valida `PRAGMA integrity_check == "ok"` no arquivo gerado e promove atomicamente via `os.replace(tmp, abs_destino)`.
  - **Pós-condição:** Retorna caminho absoluto do snapshot autocontido sem depender de `-wal` nem `-shm`. Em erro remove arquivo temporário parcial em `finally`.

#### C. `Core/policy_engine.py` (PAP / PDP Desacoplado)
- **Schema SQLite WAL (3 tabelas dedicadas em `GerenciadorSQLiteWAL`):**
  1. `policy_rules`: `id INTEGER PRIMARY KEY AUTOINCREMENT`, `nome TEXT NOT NULL UNIQUE`, `efeito TEXT NOT NULL CHECK(efeito IN ('ALLOW','DENY'))`, `prioridade INTEGER NOT NULL DEFAULT 100`, `escopo_alvos_json TEXT NOT NULL`, `portas_json TEXT NOT NULL`, `ferramentas_json TEXT NOT NULL`, `rate_limit_por_min INTEGER NOT NULL DEFAULT 0`, `timeout_max_s REAL NOT NULL DEFAULT 0.0`, `ativa INTEGER NOT NULL DEFAULT 1`, `descricao TEXT NOT NULL DEFAULT ''`, `criado_em TEXT NOT NULL`, `atualizado_em TEXT NOT NULL`.
  2. `colony_runtime_config`: `chave TEXT PRIMARY KEY`, `valor TEXT NOT NULL`, `atualizado_em TEXT NOT NULL` (chaves iniciais configuráveis: `max_spores="5"`, `capacidade_fila="64"`, `default_timeout_s="15.0"`, `rate_limit_global_por_min="0"`, `cb_limiar_falhas="3"`, `cb_janela_reset_s="30.0"`, `versaopolitica="1"`).
  3. `policy_audit_log`: `id INTEGER PRIMARY KEY AUTOINCREMENT`, `timestamp TEXT NOT NULL`, `acao TEXT NOT NULL`, `detalhe_json TEXT NOT NULL`.
- **Dataclasses e Enums:**
  - `EfeitoPolitica(str, Enum)`: `ALLOW = "ALLOW"`, `DENY = "DENY"`.
  - `@dataclass(frozen=True) class RegraPolitica`: espelha integralmente uma linha de `policy_rules` com listas tipadas (`escopo_alvos: Tuple[str, ...]`, `portas: Tuple[int, ...]`, `ferramentas: Tuple[str, ...]`).
  - `@dataclass(frozen=True) class ConfigColoniaViva`: `max_spores: int`, `capacidade_fila: int`, `default_timeout_s: float`, `rate_limit_global_por_min: int`, `cb_limiar_falhas: int`, `cb_janela_reset_s: float`, `versao_politica: int`.
  - `@dataclass(frozen=True) class DecisaoPolitica`: `permitido: bool`, `motivo: str`, `regra_aplicada: Optional[str]`, `efeito_aplicado: Optional[EfeitoPolitica]`, `timeout_efetivo_s: float`, `rate_limit_efetivo: int`, `politica_hash: str`, `total_regras_ativas: int`.
- **Assinaturas Públicas do `PolicyEngine(db_gateway: GerenciadorSQLiteWAL)`:**
  - CRUD PAP:
    - `criar_regra(nome, efeito, escopo_alvos=("*",), portas=(), ferramentas=("*",), prioridade=100, rate_limit_por_min=0, timeout_max_s=0.0, ativa=True, descricao="") -> RegraPolitica` (valida CIDRs via `ipaddress.ip_network(..., strict=False)` / hosts / `"*"` e portas `1..65535`; lança `ValueError` se inválido).
    - `listar_regras(apenas_ativas: bool = False) -> List[RegraPolitica]`
    - `obter_regra(identificador: Union[int, str]) -> Optional[RegraPolitica]`
    - `editar_regra(identificador: Union[int, str], **campos_atualizados: Any) -> RegraPolitica` (lança `LookupError` se inexistente, `ValueError` se campo inválido).
    - `definir_ativa(identificador: Union[int, str], ativa: bool) -> RegraPolitica`
    - `remover_regra(identificador: Union[int, str]) -> bool`
    - `limpar_todas_regras() -> int` (remove 100% das linhas em `policy_rules` atomicamente, incrementando `versao_politica` e auditando em `policy_audit_log`).
  - Configuração Global:
    - `obter_config_colonia() -> ConfigColoniaViva`
    - `atualizar_config_colonia(**kwargs: Any) -> ConfigColoniaViva` (exige `max_spores >= 1`, `capacidade_fila >= 1`, `default_timeout_s > 0.0`).
  - Decisão PDP:
    - `avaliar(alvo_recurso: str, ferramenta: str = "*", porta: Optional[int] = None, modo: str = "cli", agora_monotonic: Optional[float] = None) -> DecisaoPolitica`
      - **Regra 0-travas (Adendo Regra 14):** Se `len(regras_ativas) == 0`, retorna imediatamente `DecisaoPolitica(permitido=True, motivo="SEM_REGRAS_ATIVAS_MODO_ABERTO", ..., total_regras_ativas=0)`.
      - **Precedência formal de conflito:** Avalia todas as regras ativas que casam `(alvo_recurso, porta, ferramenta)` (glob/match CIDR `ipaddress` ou hostname/sufixo); se **qualquer** regra casada tiver `efeito == DENY`, prevalece `DENY` (ordenado pela maior `prioridade`); caso contrário se existir `ALLOW`, permite aplicando `min` de `timeout_max_s > 0` e rate-limit via janela deslizante em RAM por regra; se existirem regras `ALLOW` ativas (mesmo sem `DENY` explícito) e nenhuma delas casar com o pedido, nega por *default-deny condicional à existência de whitelist ativa* (`FORA_DO_ESCOPO_ALLOW_ATIVO`).
      - **Hash imutável `politica_hash`:** SHA-256 canônico da versão de política + configuração aplicada + efeito para pinagem no HMAC de `TokenCapacidadeMissao`.

#### D. `Core/terminal_harness.py` (Executor Universal + Taxonomia Causal + `ToolRegistry`)
- **Schema SQLite WAL (desacoplado de `skill_registry`):**
  1. `tool_registry`: `nome TEXT PRIMARY KEY`, `binario TEXT NOT NULL`, `caminho_resolvido TEXT NOT NULL DEFAULT ''`, `descricao TEXT NOT NULL DEFAULT ''`, `flags_descobertas_json TEXT NOT NULL`, `escolhas_json TEXT NOT NULL`, `help_bruto TEXT NOT NULL DEFAULT ''`, `usos INTEGER DEFAULT 0`, `sucessos INTEGER DEFAULT 0`, `atualizado_em TEXT NOT NULL`.
  2. `tool_learn_memory`: `id INTEGER PRIMARY KEY AUTOINCREMENT`, `nome_tool TEXT NOT NULL`, `cmd_json TEXT NOT NULL`, `causa_erro TEXT NOT NULL`, `stderr_resumo TEXT NOT NULL`, `reflexao_texto TEXT NOT NULL`, `flags_banidas_json TEXT NOT NULL`, `flags_corrigidas_json TEXT NOT NULL`, `timestamp TEXT NOT NULL`.
- **Enums e Dataclasses:**
  - `CausaErroTerminal(str, Enum)`: `SUCESSO = "SUCESSO"`, `BINARY_NOT_FOUND = "BINARY_NOT_FOUND"`, `PERMISSION_DENIED = "PERMISSION_DENIED"`, `CLI_SYNTAX_ERROR = "CLI_SYNTAX_ERROR"`, `PROCESS_CRASH_SIGNAL = "PROCESS_CRASH_SIGNAL"`, `TIMEOUT_OR_STALL = "TIMEOUT_OR_STALL"`, `NET_REFUSED_OR_DROP = "NET_REFUSED_OR_DROP"`, `HTTP_4XX_5XX = "HTTP_4XX_5XX"`, `RUNTIME_ERROR = "RUNTIME_ERROR"`.
  - `@dataclass(frozen=True) class ResultadoExecucaoTerminal`: `comando: Tuple[str, ...]`, `binario: str`, `returncode: Optional[int]`, `stdout: str`, `stderr: str`, `duracao_ms: float`, `timed_out: bool`, `causa: CausaErroTerminal`, `classe_epigenetica: ClassificacaoCausaEpigenetica`, `flags_invalidas_detectadas: Tuple[str, ...]`, `arvore_encerrada_limpa: bool`.
  - `@dataclass(frozen=True) class FichaFerramentaCLI`: `nome: str`, `binario: str`, `caminho_resolvido: str`, `flags_descobertas: Tuple[str, ...]`, `escolhas_por_flag: Dict[str, Tuple[str, ...]]`, `exemplos_uso: Tuple[str, ...]`, `usos: int`, `sucessos: int`.
- **Assinaturas & PEP Invariantes em `TerminalToolHarness`:**
  - `__init__(self, db_gateway: Optional[GerenciadorSQLiteWAL] = None, policy_engine: Optional[PolicyEngine] = None, llm_adapter: Optional[BaseLLMAdapter] = None, max_bytes_captura: int = 262144)`
  - `executar_comando(self, argv: Sequence[str], timeout_s: float = 15.0, cwd: Optional[str] = None, env_extra: Optional[Dict[str, str]] = None, alvo_recurso: str = "local", verificar_politica: bool = True) -> ResultadoExecucaoTerminal`
    - *Pré-condições:* `argv` lista/tupla não-vazia (`ValueError`), zero `shell=True`, executa `PolicyEngine.avaliar` se `verificar_politica and self.policy_engine` (lança `PermissionError` se negado), resolve executável via `shutil.which` (se ausente retorna `BINARY_NOT_FOUND` classificado em `TRANSIENT_LOCAL` sem criar processo). No POSIX injeta `-n` se `basename(argv[0]) == "sudo"` e `-n` estiver ausente.
    - *Recurso/Cleanup garantido:* Rastreia handles/grupos ativos em conjunto thread-safe para suportar `abortar_execucoes_ativas()` durante shutdown do `shell`.
  - `classificar_resultado(returncode: Optional[int], stdout: str, stderr: str, timed_out: bool, exc: Optional[BaseException] = None) -> Tuple[CausaErroTerminal, ClassificacaoCausaEpigenetica, Tuple[str, ...]]`:
    - Mapeia `BINARY_NOT_FOUND` (`127`, `FileNotFoundError`), `CLI_SYNTAX_ERROR` (`2`, `64`, padrões `unrecognized arguments`, `invalid option`, `unknown flag`, `unknown option`), `PERMISSION_DENIED` (`126`, `PermissionError`, `sudo: a password is required`) -> `ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL` (exceto `AMBIENT_HOSTILE`/`HARD_KERNEL_DEFENSE` apenas para `NET_REFUSED_OR_DROP`/`HTTP_4XX_5XX` remotos ou `PROCESS_CRASH_SIGNAL` real `-11`/`-9`/`>=128`).
  - `registrar_ferramenta(nome: str, binario: str, usar_help: bool = True, flags_help: Sequence[str] = ("--help",), timeout_s: float = 5.0) -> FichaFerramentaCLI`
  - `aprender_e_executar(nome_tool: str, args_iniciais: Sequence[str], alvo_recurso: str = "local", max_tentativas: int = 3, timeout_s: float = 10.0, exigir_json: bool = False) -> Tuple[ResultadoExecucaoTerminal, FichaFerramentaCLI, Optional[RelatorioImpasseRegra4]]`:
    - **PEP anti-injection obrigatório:** Mantém `argv[0]` fixo ao `binario` registrado; qualquer argumento/flag sugerido por parser local ou `OllamaAdapter` **só é aceito** se toda flag `-*` pertencer a `ficha.flags_descobertas` (e opcionalmente valores dentro de `ficha.escolhas_por_flag`), se nenhum token contiver metacaracteres de injeção/quebra de argumento nulo e se aprovado pelo `PolicyEngine`. Caso contrário aborta com `RelatorioImpasseRegra4`.

#### E. Rede Portável & `Core/intelligence_gatherer.py`
- **`Spores/rede_micelial_tcp.py` & `Spores/arena_ctf_defensiva.py`:**
  - Helper compartilhado `_resolver_ipv4_estrito(host: str, porta: int) -> Tuple[str, int]` usando `socket.getaddrinfo(host, porta, family=socket.AF_INET, type=socket.SOCK_STREAM)`.
  - Helper `_criar_diretorio_socket_af_unix() -> Tuple[str, str]` criando `tempfile.mkdtemp(prefix="hm_", dir="/tmp")`, `os.chmod(dir_path, 0o700)`, `sock_path = os.path.join(dir_path, "s.sock")`, validando `len(sock_path.encode("utf-8")) <= 107` bytes (limpando `dir_path` se falhar e removendo `sock_path` + `dir_path` no `encerrar()`).
  - Em `NoServidorTCP.__init__`: se `sys.platform == "win32"` -> `self.dsu = ControladorHotSwapDSU()`; se `sys.platform != "win32"` -> `self.dsu: Optional[Any] = None` (respondendo `status: "OK"` com `modulo_ativo: "posix_stub_desativado_ciclo_003"` no `SONDAR` e `status: "INDISPONIVEL_PLATAFORMA"` em `HOTSWAP_BINARIO`).

#### F. `Core/escudo_simplex.py`, `Spores/spore_chassis.py` e `mother.py`
- **`DominioOperacional(str, Enum)`:** `WIN32_DSU = "WIN32_DSU"`, `CLI_TERMINAL = "CLI_TERMINAL"`, `REDE_SONDA = "REDE_SONDA"`.
- **`ModoOperacaoSpore(Enum)`:** `RED_ASSIMILAR`, `BLUE_CONTER_REVERTER`, `CLI_EXECUCAO = "CLI_EXECUCAO"`, `REDE_SONDA = "REDE_SONDA"`.
- **`ESPACO_ACOES_COMUM`:** `("3A_nativo", "3B_python", "3C_aob", "BLUE_REVERTER", "CLI_EXECUTAR", "REDE_SONDAR", "REPORTAR_AO_OPERADOR")`.
- **`TokenCapacidadeMissao` (retrocompatível):** mantém os 13 campos iniciais idênticos + `dominio: DominioOperacional = DominioOperacional.WIN32_DSU`, `alvo_recurso: str = ""`, `ferramenta_alvo: str = ""`, `politica_hash: str = ""`, `timeout_max_s: float = 30.0`, todos serializados no HMAC-SHA256 canônico e validados em `validar_execucao(...)`.
- **`EscudoSimplexRTA.avaliar_e_emitir_token(...)`:** parâmetro opcional `dominio`, `alvo_recurso`, `ferramenta_alvo`, `decisao_politica`, `circuit_breaker_aberto`; preserva 100% do comportamento de `WIN32_DSU` e usa avaliação própria em `CLI_TERMINAL`/`REDE_SONDA`.
- **`SporeChassis.executar_missao_ferramenta(token, harness, argv, ...)`:** valida assinatura HMAC + `dominio` + TTL + `politica_hash` + `alvo_recurso` antes de chamar `TerminalToolHarness.executar_comando` (zero escrita direta no SQLite e zero chamada LLM dentro do Plano Rápido; gera `PacotesSpore` assinado com `self._chave_feromonio` para drenagem posterior pela `MotherMind`).

#### G. `Core/colonia_viva.py` (`OrquestradorColoniaViva`) & `main.py`
- **Estruturas e Estados:**
  - `@dataclass(frozen=True) class TarefaColonia`: `tarefa_id: str`, `ferramenta: str`, `argv: Tuple[str, ...]`, `alvo_recurso: str`, `porta: Optional[int]`, `dominio: DominioOperacional`, `timeout_s: Optional[float]`, `aprender_flags: bool`, `criado_monotonic_ns: int`.
  - `@dataclass(frozen=True) class TelemetriaColonia`: `ativo: bool`, `pausado: bool`, `max_spores: int`, `workers_ativos: int`, `fila_pendente: int`, `capacidade_fila: int`, `concluidas: int`, `falhas: int`, `circuit_breakers_abertos: Tuple[str, ...]`, `latencia_media_ms: float`.
  - `EstadoColonia(str, Enum)`: `PARADA = "PARADA"`, `EXECUTANDO = "EXECUTANDO"`, `PAUSADA = "PAUSADA"`, `ENCERRANDO = "ENCERRANDO"`.
- **Assinaturas de `OrquestradorColoniaViva`:**
  - `__init__(self, mother: MotherMind, harness: Optional[TerminalToolHarness] = None)`
  - `iniciar() -> None`, `pausar() -> None`, `retomar() -> None`, `redimensionar_pool(novo_max_spores: int) -> int`, `parar(aguardar_s: float = 5.0) -> None`
  - `submeter_tarefa(tarefa: TarefaColonia) -> bool` (retorna `False` ou dispara erro de backpressure `queue.Full` quando fila saturada — nunca bloqueia indefinidamente o caller / REPL)
  - `executar_lote(tarefas: Sequence[TarefaColonia], timeout_lote_s: float = 60.0) -> List[ResultadoExecucaoTerminal]`
  - `enviar_comando_controle(comando: str, **params: Any) -> Dict[str, Any]` (porta exclusiva Actor via `queue.SimpleQueue`)
  - `obter_telemetria() -> TelemetriaColonia`
- **Comandos em `main.py` (retornando `CodigoSaidaCLI` portável, `--endpoint` default `"http://127.0.0.1:11434"`):**
  - `policy {create,list,get,update,enable,disable,delete,clear-all,config-get,config-set}`
  - `tool {learn,run,list,info,forget}`
  - `swarm {run,status}`
  - `db {checkpoint,snapshot,integrity}` (`checkpoint` aciona `checkpoint_truncar(estrito=True)`; `snapshot --out <arq>` aciona `gerar_snapshot_portatil`)
  - `shell [--db <arq>] [--max-spores <N>]` (Actor REPL lendo linhas do `stdin`, executando comandos `help`, `status`, `policy ...`, `tool ...`, `swarm start/pause/resume/stop/scale <N>`, `db checkpoint`, `recon`, `exit/quit`, encerrando de forma limpa no `EOF` ou `KeyboardInterrupt`).

---

### 3.3 Máquina de Estados e Fluxo Lógico (Tradução em Linguagem Estruturada)

1. **Submissão no Plano Lento (`MotherMind` / `OrquestradorColoniaViva`):**
   - Recebe `TarefaColonia` e lê snapshot de configuração/políticas do `PolicyEngine` **fora** de qualquer transação de escrita longa.
   - Verifica *Circuit Breaker* do par `(alvo_recurso, ferramenta)` (estados `FECHADO -> ABERTO -> SEMI_ABERTO` sob relógio monotônico). Se `ABERTO`, aborta rápido sem ocupar slot de worker.
   - Avalia PDP (`PolicyEngine.avaliar`) verificando CIDR/host, porta, ferramenta e rate-limit. Se `0` regras existirem, aprova em modo aberto; se houver `DENY` ou estiver fora de `ALLOW` ativo, veta explicitamente.
   - Invoca `EscudoSimplexRTA.avaliar_e_emitir_token(..., dominio=tarefa.dominio, decisao_politica=dec_pol)` consultando histórico epigenético curto (`?mode=ro`). Se aprovado, emite `TokenCapacidadeMissao` assinado em HMAC-SHA256 com `politica_hash` e `timeout_max_s`.
2. **Execução Isolada no Plano Rápido (`SporeChassis` + `TerminalToolHarness`):**
   - Worker adquire vaga respeitando `max_spores` ativo.
   - `SporeChassis` valida assinatura HMAC, TTL monotônico, `dominio`, `alvo_recurso` e `politica_hash` do token.
   - Invoca `TerminalToolHarness.executar_comando` (zero `shell=True`, `stdin=DEVNULL`):
     - Em Windows: cria `JobObject` (`KILL_ON_JOB_CLOSE`), executa `CreateProcessW(..., CREATE_SUSPENDED)`, associa ao Job, fecha cópias pai dos write-ends dos pipes, chama `ResumeThread`, drena pipes em threads limitadas até `WaitForSingleObject(timeout)`.
     - Em POSIX: `Popen(..., start_new_session=True)`, registra `pgid`, drena não-bloqueante via `selectors.DefaultSelector` (`EpollSelector`), e em timeout envia `killpg(SIGTERM -> grace -> SIGKILL)`.
3. **Classificação, Aprendizado e Drenagem Epigenética Pós-Missão (Plano Lento):**
   - `TerminalToolHarness.classificar_resultado` atribui `CausaErroTerminal` e mapeia `ClassificacaoCausaEpigenetica` (`TRANSIENT_LOCAL` vs `AMBIENT_HOSTILE`/`HARD_KERNEL_DEFENSE`).
   - Se `causa == CLI_SYNTAX_ERROR` e `aprender_flags=True`, executa introspecção `--help`, filtra possíveis flags **estritamente** contra gramática descoberta e política ativa (anti-injection), grava em `tool_learn_memory`/`TrainingPipeline` e re-executa até limite de tentativas.
   - Atualiza `Circuit Breaker` do alvo, registra telemetria WAL via `GerenciadorSQLiteWAL.transacao_escrita()` (nunca mantendo `_state_lock` durante espera de I/O) e libera todos os FDs/handles em `finally`.
4. **Encerramento e Portabilidade WAL (`shell` / `db checkpoint`):**
   - Em saída do `shell` (`EOF`/`exit`/`SIGINT`), fecha admissão na fila, sinaliza evento de cancelamento, interrompe execuções de `TerminalToolHarness` ativas (`TerminateJobObject`/`killpg`), aguarda conclusão das threads do pool e executa `mother.fechar()`.
   - `db checkpoint` executa `PRAGMA wal_checkpoint(TRUNCATE)` estrito validando `(busy == 0, log == checkpointed)`, permitindo cópia segura de `hivemind.db` único para outro sistema operacional.

---

## 4. Critérios Objetivos de Aceite e Testes Reais Obrigatórios (Zero Mocks — Regra 1 & 14)

Todas as suítes devem passar sem uso de `unittest.mock`, `MagicMock`, `@patch`, classes `Mock*`/`Fake*`/`Dummy*`/`Stub*` ou blocos `except ...: pass` em `mother.py`.

- **Invariante 1 (PoCs de Bancada — Nó 1 em `tests/test_pocs_colonia_viva.py`):**
  - `[WIN32-BANCADA]`: Processo filho Python spawnando processo neto segurando pipe aberto após `timeout_s=0.5s` tem **PID filho E PID neto encerrados** no Job Object dentro do prazo, threads leitoras retornam limpas e sem vazamento de `HANDLE` (`0` aumento pós-warmup).
  - `[WIN32/MULTI-BANCADA]`: `10+` workers em `OrquestradorColoniaViva` gravando concorrentemente + CRUD ao vivo de `PolicyEngine` resulta em `0` `SQLITE_BUSY` não tratado; `db checkpoint` retorna `(0, N, N)` e `VACUUM INTO` gera `.db` externo aprovado em `PRAGMA integrity_check == "ok"`.
  - `[WIN32/MULTI-BANCADA]`: `tool learn` real contra script Python local com `--help` e saída texto não-JSON resolve flag válida após erro sintático `returncode != 0`, classifica `BINARY_NOT_FOUND` e `CLI_SYNTAX_ERROR` sem elevar risco hostil em `epigenetica`, e bloqueia flag injetada inexistente no `--help`.
  - `[WIN32/MULTI-BANCADA]`: `PolicyEngine.limpar_todas_regras()` permite imediatamente alvos/portas diversos sem veto oculto; `EscudoSimplexRTA` preserva `100%` dos testes `WIN32_DSU`.
  - `[LINUX-BANCADA]` (marcado condicional via `@unittest.skipIf(sys.platform == "win32", ...)` para execução integral em host Linux real): valida dreno `> 128 KiB` via `EpollSelector`, eliminação `os.killpg` com neto mantendo pipe, `sudo -n` `< 200 ms`, e `AF_UNIX` privado `<= 107 B` sob `/tmp` + `127.0.0.1` IPv4.
- **Invariante 2 (Suíte Integral & Adversarial — Nó 6 em `tests/test_colonia_viva_e2e.py`):**
  - CRUD completo `PolicyEngine` (`create`, `list`, `update`, `disable`, `delete`, `clear-all`) incluindo precedência `DENY` > `ALLOW` e configuração dinâmica de `max_spores` (`5 -> 10`).
  - Execução E2E do `OrquestradorColoniaViva` com `max_spores=10`, Circuit Breaker abrindo após falhas consecutivas reais de conexão (`127.0.0.1` em porta fechada `ECONNREFUSED`), isolando o par `(alvo, ferramenta)` enquanto outro alvo válido continua executando normalmente no mesmo lote.
  - Subprocessos reais de `main.py`: `policy`, `tool learn`, `tool run`, `swarm run`, `db checkpoint`, `db snapshot` e sessão interativa `main.py shell` alimentada via `stdin` real encerrando limpo no `EOF` sem filhos órfãos.
- **Condições adversariais exigidas:**
  - Falha `sudo -n` ou entrada bloqueante esperada no terminal (`stdin=DEVNULL`), comando inexistente (`BINARY_NOT_FOUND`), processo retornando crash/sinal, saturação de fila (`queue.Full` backpressure), tentativa de injection `"; rm -rf"` / `--flag-forjada` no aprendizado CLI, leitura concurrent `?mode=ro` no `EpigeneticaUpdater` em DB vazio/legado, e `db checkpoint` acusando erro explícito quando há leitor `?mode=ro` mantido aberto intencionalmente (`busy=1`).
- **Limiar quantitativo de confiabilidade (Regra 8):**
  - `100%` de aprovação na suíte completa do repositório (`python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v`) com todos os `137+` testes anteriores verdes, zero `ResourceWarning`, e `100%` de aprovação em `tests/test_auditoria_forense_zero_mocks_global.py` (sendo aceitos como skip explícito exclusivamente os testes POSIX marcados com `[LINUX-BANCADA]` quando executados sob kernel Windows, com obrigatoriedade de passarem sem skip quando executados em host Linux Kali/Arch Hardened).

---

## 5. Gatilho Mandatório de Bloqueio para o Programador (Chat 5)

Se durante a implementação ou execução real surgir barreira de kernel (ex.: restrição de nested Job Objects no ambiente Windows hospedeiro, comportamento anômalo de `TerminateJobObject`/`CreatePipe` em CPython 3.15, deadlock real de WAL sob `10+` threads ou falha em runtime Linux), erro de permissão ou incompatibilidade estrutural com esta spec, **NÃO improvise contorno nem mock**: grave o diagnóstico bruto completo em `04_implementacao.md` com `status: BLOCKED_DIAGNOSTICO` e devolva imediatamente ao **Chat 1**.
