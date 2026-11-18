---
cycle_id: "2026-11-18_colonia_viva_linux_tools_policy"
stage: "02_filtro"
author_role: "Chat 3 - Filtro Cético & Ancorador de Código"
status: "PARTIAL"
based_on:
  - "00_briefing.md"
  - "01_pesquisa.md"
  - ".ufu_project_rules.md"
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - "docs/pipeline/templates/02_filtro.md"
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
  - "tests/test_auditoria_forense_zero_mocks_global.py"
  - "tests/test_unificacao_triade_chassi.py"
updated_at: "2026-11-18T13:25:00-03:00"
---

# Veredito do Filtro Cético & Ancoramento no Código — `Colônia Viva Multiplataforma, Executor Universal de Ferramentas, PolicyEngine CRUD e Console Interativo`

## 1. Decisão Geral: `PARTIAL`

A arquitetura proposta nos candidatos **A1 + B1 + C1 + D1** de `01_pesquisa.md` é **parcialmente viável**: o núcleo científico (PAP/PDP/PEP, `shell=False` + isolamento de árvore por SO, loop ReAct/Reflexion com classificador causal determinístico offline, pool SEDA limitado por `max_spores` e Actor Loop REPL com SQLite WAL) sobrevive ao crivo físico e à Regra 14 **somente após cortes e correções estruturais obrigatórias** nos quatro defeitos reais detectados por inspeção direta da base de código e da ABI do CPython 3.15:

1. **Bloqueio de acoplamento em `Core/escudo_simplex.py`:** `TokenCapacidadeMissao.validar_execucao`, `EscudoSimplexRTA.avaliar_e_emitir_token` e `_calcular_log_odds_sprt` pressupõem `pid > 0`, `GetProcessTimes` (`creation_time_100ns > 0`) e contagem de hooks em `ntdll` (sem os quais o SPRT em *cold start* converge para `L = 1.65 -> P = 0.8389 < 0.85`, gerando veto automático e incompatibilidade com `AdaptadorEspacoBicameral.projetar_nythral`). Estender apenas `ESPACO_ACOES_COMUM` quebra `CLI_TERMINAL` e `REDE_SONDA`; o domínio precisa de polimorfismo explícito preservando `WIN32_DSU` intacto.
2. **Defeito de ABI Win32 em `subprocess.Popen` + `CREATE_SUSPENDED`:** verificado diretamente em CPython 3.15 (`subprocess.Popen._execute_child`) que `_winapi.CreateProcess` retorna `(hp, ht, pid, tid)` e fecha imediatamente `_winapi.CloseHandle(ht)` (`CREATE_SUSPENDED` deixaria o filho congelado permanentemente sem handle de thread). O Job Object com prevenção de corrida exige wrapper Win32 `ctypes` (`CreateProcessW` com `STARTUPINFOEXW` / `PROC_THREAD_ATTRIBUTE_JOB_LIST` ou retenção explícita de `hThread`).
3. **Bloqueadores Linux reais ocultos no repositório:** além de `AF_PIPE` em `Spores/rede_micelial_tcp.py`, o repositório também usa `AF_PIPE` em `Spores/arena_ctf_defensiva.py`, `NoServidorTCP.__init__` instancia incondicionalmente `ControladorHotSwapDSU()` (que dispara `NotImplementedError` no Linux em `PaginaMemoriaMMU.__init__`), `"http://localhost:11434"` permanece default em `Core/llm_factory.py`, `Core/ollama_adapter.py` e `main.py`, e `Spores/motor_aprendizado_cli.py` contém trava rígida hardcoded (`HOSTS_PERMITIDOS`) + recusa saídas não-JSON.
4. **Limitação empírica do ambiente atual (Windows 11 x64):** não há kernel Linux nativo nesta estação para validar syscalls POSIX/Linux Hardened (`io_uring_disabled=2`, `fs.protected_regular=2`/`protected_fifos=2`, `os.killpg` com `setsid`, `AF_UNIX` `sun_path <= 107/108 B`, `sudo -n` sob `use_pty`). Todos os comportamentos Linux permanecem **`CONDICIONAL_POC`** até verificação na bancada Linux alvo (Kali/Arch Hardened).

Os concorrentes **A2, B2, C2 e D2** foram sumariamente **descartados**. Nenhuma entrada negativa em `ADR_LOG.md` é necessária neste momento pois `status != REJECTED`.

---

## 2. Triagem Epistêmica das Fontes e Mecanismos

| Item / Candidato de `01_pesquisa.md` | Veredito (`OURO` \| `CONDICIONAL_POC` \| `DESCARTADO`) | Motivo Técnico / Prova de Impossibilidade ou Risco |
| :--- | :--- | :--- |
| Corpus `[E1]`–`[E21]` (`01_pesquisa.md#L75-L97`) | **`OURO`** | Fontes primárias Tier 1 e Tier 2 auditadas (NIST SP 800-207, RFCs 2753/3198/6724/9110, Linux kernel docs/man7, Microsoft Learn, CPython docs, MITRE CWE-78, SEDA/Actor/SQLite WAL). Zero uso de Tier 0. |
| Premissas Tier 3 `[E22]` e `[E23]` (`01_pesquisa.md#L98-L99`) | **`CONDICIONAL_POC`** | Marcadas corretamente com `[REQUER_POC_BANCADA]`: `[E22]` depende de pipe/neto POSIX real em Linux; `[E23]` depende de benchmark de contenção WAL sob `10+` workers concorrentes. |
| **Candidato A1 (núcleo PAP/PDP/PEP + separação de configuração global vs regras de alvo)** | **`OURO`** *(parcial)* | Tripartição PAP (SQLite WAL CRUD sem travas opacas) vs PDP vs PEP estrutural (HMAC, `shell=False`, timeouts, FD close, WAL) atende `[E1]`–`[E3]` e Adendo da Regra 14; requer tabela separada/explicitada para config runtime global (`max_spores`, `default_timeout_s`) e regra formal `DENY` prevalece sobre `ALLOW` (sem veto oculto quando `0` políticas ativas). |
| **Candidato A1 (acoplamento proposto em `ESPACO_ACOES_COMUM` / `TokenCapacidadeMissao` / `_calcular_log_odds_sprt`)** | **`CONDICIONAL_POC`** *(após redesenho)* | Do modo como esboçado em `01_pesquisa.md#L113`, falha contra `Core/escudo_simplex.py#L272,L681-753,L805` e `AdaptadorEspacoBicameral.projetar_nythral#L585-596` (veta `pid <= 0`, exige `GetProcessTimes`, converte `hooks_ntdll={}` em `P=0.8389 < 0.85` e Nythral em `d=0.80`). Sobrevive apenas se desdobrado por `DominioOperacional` com alvo genérico (`alvo_recurso`) e verossimilhança SPRT/Nythral própria para `CLI_TERMINAL` e `REDE_SONDA`. |
| **Candidato A2 (regras hardcoded ou bypass do Escudo)** | **`DESCARTADO`** | Viola diretamente o Adendo da Regra 14 (proibição de travas rígidas em Python como `HOSTS_PERMITIDOS`) e quebra garantia HMAC/RTA. |
| **Candidato B1 (`shell=False`, `argv`, `DEVNULL`, `sudo -n`, threads Win32 vs `epoll` POSIX, `127.0.0.1` IPv4)** | **`CONDICIONAL_POC`** | Higienização e bifurcação `selectors.EpollSelector` (Linux) vs threads leitoras limitadas em RAM (Windows — porque `select()` Win32 só aceita sockets, `WSAENOTSOCK` em pipes) são fisicamente sãs, mas toda a perna POSIX/Linux Hardened depende de PoC em bancada Linux real e exige correção em `arena_ctf_defensiva.py` e `NoServidorTCP.dsu`. |
| **Submecanismo de B1: `subprocess.Popen(..., creationflags=CREATE_SUSPENDED)`** | **`DESCARTADO`** | Verificado em CPython 3.15 (`subprocess.Popen._execute_child`): `_winapi.CloseHandle(ht)` fecha o handle da thread primária antes do retorno de `Popen`, tornando `ResumeThread` impossível via `Popen`. Substituir por `ctypes` Win32 `CreateProcessW` (`STARTUPINFOEXW` com `PROC_THREAD_ATTRIBUTE_JOB_LIST` ou `hThread` explicitamente mantido e fechado após `ResumeThread`) `[REQUER_POC_BANCADA]`. |
| **Submecanismo de B1: `AF_UNIX` genérico em `$TMPDIR` sem checar `107 B`** | **`DESCARTADO`** *(substituir por guarda rígida)* | `unix(7)` impõe `sun_path` de no máximo `108` bytes incluindo `\0`; `TMPDIR` ou diretórios longos estouram o limite (`OSError`). Exigir diretório curto `0700` sob `/tmp` (`tempfile.mkdtemp(prefix="hm_", dir="/tmp")`) com verificação estrita `len(path_bytes) <= 107`. |
| **Candidato B2 (`shell=True`, `/tmp/` fixo, `AF_PIPE` global)** | **`DESCARTADO`** | Vulnerável a CWE-78 e processos órfãos; quebra sob `fs.protected_regular=2`/`protected_fifos=2`; `AF_PIPE` inexiste no kernel Linux. |
| **Candidato C1 (`tool learn` + ReAct/Reflexion + classificador causal offline + Ollama opcional)** | **`CONDICIONAL_POC`** | Viável e preserva operação *air-gapped* se unificar/refatorar `Spores/motor_aprendizado_cli.py` (evitando duplicação), remover a exigência rígida de `stdout` JSON-only para ferramentas Unix reais e impor pinagem criptográfica/gramatical contra prompt injection via `stderr` (`[REQUER_POC_BANCADA]`). |
| **Submecanismo de C1: confiar apenas em delimitadores XML/truncamento de `stderr` contra Prompt Injection** | **`DESCARTADO`** *(insuficiente)* | Delimitadores no prompt não garantem neutralização em LLM pequeno. Exige invariante determinístico no PEP: binário fixo ao registrado pelo operador + validação estrita de flags sugeridas contra gramática `--help` parseada e regras de bloqueio do `PolicyEngine`. |
| **Candidato C2 (retry cego / dependente só de LLM)** | **`DESCARTADO`** | Falha quando `Ollama` está offline (Regra 14), alucina flags (`CWE-78`) e contamina `epigenetica` com erro local transitório (*belief poisoning*). |
| **Candidato D1 (`OrquestradorColoniaViva` SEDA/Little + Circuit Breaker + `main.py shell` Actor + `db checkpoint`)** | **`CONDICIONAL_POC`** | Sólido em mecânica concorrente, desde que: (a) nenhuma transação WAL nem lock de estado envolva I/O de rede/subprocesso, (b) `db checkpoint` valide `(busy == 0 e checkpointed == log)` e ofereça snapshot autocontido (`VACUUM INTO` / `sqlite3.Connection.backup`), e (c) passe no estresse real de `10+` Spores `[E23]` `[REQUER_POC_BANCADA]`. |
| **Candidato D2 (threads irrestritas + cópia bruta de `.db`/`-shm`)** | **`DESCARTADO`** | Causa exaustão de descritores (`EMFILE`), saturação de locks WAL e corrupção/perda de transações entre arquiteturas Windows $\leftrightarrow$ Linux (`[E19]`). |

### Detalhamento do que foi DESCARTADO (Metáforas Vazias, Tier 0/3 sem Lastro ou Incompatíveis com o SO)
- **Uso de `CREATE_SUSPENDED` via `subprocess.Popen` no Windows:** Provado fisicamente inviável pelo código da biblioteca padrão (`subprocess.Popen._execute_child` fecha `ht` imediatamente após `_winapi.CreateProcess`, além de `subprocess.CREATE_SUSPENDED` inexistir como constante do módulo e `STARTUPINFO.lpAttributeList` nativo do Python tratar apenas `handle_list`). Deve ser implementado via chamada direta Win32 (`ctypes` + `STARTUPINFOEXW` com `PROC_THREAD_ATTRIBUTE_JOB_LIST`) ou processo suspenso com `hThread` preservado.
- **Trava hardcoded `HOSTS_PERMITIDOS = {"127.0.0.1", "localhost"}` e parser restrito a JSON-only em `Spores/motor_aprendizado_cli.py#L62-L73,L154-L168`:** Viola diretamente o Adendo de Extensibilidade da Regra 14 ao impedir que o operador expanda ou remova regras de escopo via política configurável, e inviabiliza aprender ferramentas reais de sistema (`nmap`, `curl`, `ss`, `dig`, `ip`) que não emitem JSON nativo em `stdout`.
- **Reaproveitamento direto de `tokens` com `pid_alvo > 0` / `GetProcessTimes` e SPRT de `ntdll` para alvos CLI/Rede:** Sem valor estatístico nem sentido físico — um socket remoto ou utilitário CLI antes do `fork`/`CreateProcess` não possui `creation_time_100ns` nem stubs `ntdll` inspecionados, produzindo falso veto sistemático (`P(H|E) < 0.85`).
- **Extensão ingênua de `main.py db checkpoint` assumindo sucesso silencioso de `TRUNCATE`:** `PRAGMA wal_checkpoint(TRUNCATE)` retorna `busy=1` se qualquer leitor `?mode=ro` estiver aberto (`Core/sqlite_gateway.py#L136-L140`). Transferência confiável Windows $\leftrightarrow$ Linux exige verificação estrita `(busy == 0)` e/ou geração atômica de cópia autossuficiente sem `-wal`/`-shm` (`VACUUM INTO` / Backup API).
- **Defesa contra *Indirect Prompt Injection* baseada apenas em truncamento/tags `<stderr>`:** Rejeitada como única linha de defesa no eixo `tool learn`; substituída por pinagem estrita de executável e filtro de flags contra a gramática `--help` antes da execução.

---

## 3. Ancoramento na Base de Código Real do HIVEMIND

*Inspeção direta realizada nos arquivos reais do repositório (baseline commit `e882b29` / `ADR-004`):*

- **Pontos de acoplamento confirmados:**
  - `Core/escudo_simplex.py#L38-L76` (`ESPACO_ACOES_COMUM`, `ModoOperacaoSpore`, `DiagnosticoBootCapacidades`) e `#L140-L293` (`TokenCapacidadeMissao.serializar_canonico` / `validar_execucao`) e `#L644-L999` (`EscudoSimplexRTA._calcular_log_odds_sprt`, `avaliar_e_emitir_token`): ponto exato para introduzir `DominioOperacional` (`WIN32_DSU`, `CLI_TERMINAL`, `REDE_SONDA`), desacoplar `TokenCapacidadeMissao` (preservando `pid > 0` + `GetProcessTimes` estritamente em `WIN32_DSU` e vinculando `alvo_recurso` + hash de limites executivos/escopo no HMAC para os demais domínios) e acoplar o `PolicyEngine` PDP antes do despacho em `mother.py#L2340-L2568`.
  - `Core/sqlite_gateway.py#L35-L141` (`GerenciadorSQLiteWAL`): já serializa escritas com `RLock` + `BEGIN IMMEDIATE` + `busy_timeout`, leituras em `?mode=ro` (`#L94-L121`) e `TRUNCATE` em `fechar()` (`#L133-L141`). As novas tabelas (`policy_rules`, `colony_runtime_config`, `tool_registry`, `tool_learn_memory`, `policy_audit_log`) e o comando `db checkpoint` devem acoplar exclusivamente neste gateway.
  - `Core/epigenetica_updater.py#L25-L29` (`ClassificacaoCausaEpigenetica`: `TRANSIENT_LOCAL`, `AMBIENT_HOSTILE`, `HARD_KERNEL_DEFENSE`) e `#L245-L344` (`registrar_missao_completa`): âncora direta para mapear a taxonomia causal determinística de falhas CLI/rede sem criar um mecanismo paralelo de imunidade, e mantendo `carregar_anticorpos_relevantes` (`#L436-L528`) isento de falhas DDL em `?mode=ro` (`#L449`).
  - `Core/skill_registry.py#L141-L305` (`SkillRegistry.atualizar_confianca`, `_executar_escrita`, `_catalogo_canonico` de 12 skills `#L359-L361`): acoplamento da calibração de ferramentas aprendidas e ponto de atenção para contenção multi-worker `[E23]`.
  - `Core/llm_factory.py#L53`, `Core/ollama_adapter.py#L126,L166-L168,L251-L277,L373-L458` e `main.py#L139,L484,L508`: pontos reais onde `"http://localhost:11434"` ainda está definido como padrão (contrastando com `mother.py#L1806,L1818` que já utiliza `"127.0.0.1:11434"`). Devem migrar para `"http://127.0.0.1:11434"` com resolução explicitamente restrita a IPv4 (`AF_INET`) em loopback.
  - `Spores/rede_micelial_tcp.py#L11,L14-L29,L65-L95,L330-L392` e `Spores/arena_ctf_defensiva.py#L17,L81-L99,L325-L386`: pontos onde o fallback não-TCP usa `family="AF_PIPE"` (`\\.\pipe\...`) e onde `NoServidorTCP.__init__` (`#L65`) instancia `ControladorHotSwapDSU()` (`Spores/motor_dsu_binario.py#L37-L39`), inviabilizando o boot da rede micelial no Linux. Requer comutação `AF_UNIX` (diretório privado `0700`, `len(sun_path) <= 107` B) em POSIX e guarda condicional de `win32` para DSU nativo de máquina.
  - `main.py#L70-L77,L181-L287,L463-L541` (`CodigoSaidaCLI`, `construir_parser`, `_cmd_operar`, `_cmd_status`, `_cmd_meta`): entrypoint CLI já estruturado para acoplar os subcomandos `policy`, `tool`, `shell` e `db checkpoint` preservando os códigos de saída `0..4` e `--json`.
  - `Core/intelligence_gatherer.py#L222-L238`: já identifica retorno simulado/fallback para `sys.platform != "win32"` (`erro_reconhecimento="Sistema não-Win32 ou bibliotecas indisponíveis"`); na orquestração cross-platform, alvos `CLI_TERMINAL` e `REDE_SONDA` não devem passar por `analisar_alvo(pid)` DSU.

- **Conflitos ou duplicações evitadas:**
  - **Evitar reinventar o aprendizado de CLI em módulo paralelo a `Spores/motor_aprendizado_cli.py`:** `OrquestradorAprendizadoCLI`, `ConhecimentoFerramentaCLI`, `TentativaExecucaoCLI` e `RelatorioImpasseRegra4` já implementam parsing `--help` + feedback `stderr` + trava anti-alucinação (Regra 4). A rota `tool learn` / `TerminalToolHarness` deve evoluir e generalizar essa arquitetura (ou consolidá-la no novo executor + classificador causal), removendo `HOSTS_PERMITIDOS` (`#L62`) e a restrição JSON-only (`#L154-L168`) sem manter dois motores CLI concorrentes.
  - **Evitar um segundo Circuit Breaker incompatível:** reaproveitar o modelo e telemetria de `EstadoCircuitBreaker` (`FECHADO` / `ABERTO` / `SEMI_ABERTO`) já definido em `Core/ollama_adapter.py#L83-L100` para o Circuit Breaker por par `(alvo, ferramenta)` no `OrquestradorColoniaViva`.
  - **Separar `SkillRegistry` (few-shot cognitivo do Meta-Córtex) de `ToolRegistry` (inventário operacional executável de binários CLI do operador):** `Core/skill_registry.py#L10,L359-L361` mantém o catálogo unificado de `12` skills (`4 + 8`), consumido em `main.py#L349-L356` (`meta skills`) e calibrado em `tests/test_mothermind_meta_cortex.py#L63`; cadastrar binários arbitrários de SO dentro da tabela `skill_registry` poluirá o `ContextBuilder` e distorcerá o catálogo canônico — manter tabela própria `tool_registry` / `tool_learn_memory` alimentando `SkillRegistry`/`TrainingPipeline` apenas com sínteses/reflexões cognitivas curadas.
  - **Reaproveitar padrão do daemon interativo:** evoluir a experiência de `acompanhar_missao.py` diretamente para o ator REPL `main.py shell` usando `GerenciadorSQLiteWAL` e fila imutável, sem manter lógica divergente.

- **Invariantes existentes que não podem ser quebrados:**
  - **Auditoria Forense AST Global (`tests/test_auditoria_forense_zero_mocks_global.py#L39-L204`):** proibido importar `unittest.mock`, `mock`, `pytest_mock`, `faker`, `responses`, usar `MagicMock`/`@patch`, **nomear qualquer classe no repositório iniciando por `Mock`, `Fake`, `Dummy` ou `Stub`** (`#L59,L112`), sobrescrever `.find_spec` ou adicionar `test_*` sem asserção real (`total_metodos_teste >= 110`).
  - **Contratos `WIN32_DSU` e `137/137` testes atuais:** preservar integralmente `ESPACO_ACOES_COMUM` para vetores Win32, assinatura HMAC e verificação `GetProcessTimes` anti-PID-reuse (`tests/test_unificacao_triade_chassi.py`), histerese HAC (`ADR-002`) e sem dupla auditoria LLM (`FabricaAdaptadorLLM.criar_para_mothermind` em `Core/llm_factory.py#L173-L194`).
  - **Ordenação determinística de locks e ausência de I/O sob trava:** como observado em `mother.py#L2444-L2490`, nunca manter `_state_lock` ou locks de orquestração enquanto adquire `db_gateway.lock` em ordem invertida, e **jamais** executar `subprocess` / socket / requisição HTTP dentro de `db_gateway.transacao_escrita()`.
  - **Política zero locks rígidos do operador (Adendo Regra 14):** remover/desativar **todas** as regras em `policy_rules` deve ser possível em runtime via CLI/API sem erro nem bloqueio silencioso residual; apenas invariantes de higiene de engenharia (`shell=False`, validação de executável, fechamento de handles/FDs/sockets, timeouts finitos, WAL, HMAC e prevenção de injeção de comandos) permanecem não-removíveis.

---

## 4. Pré-Requisitos Empíricos Obrigatórios antes do Congelamento (se `CONDICIONAL_POC`)

> [!IMPORTANT]
> Todos os itens marcados com `[LINUX-BANCADA]` dependem de syscalls POSIX/Linux Hardened indisponíveis no host atual (Windows 11 x64). Eles **devem** ser exigidos no plano do Chat 4 como testes condicionais/executáveis exclusivamente em host Linux real (Arch Hardened / Kali Linux) antes de atestar conformidade Linux em produção, enquanto os itens `[WIN32/MULTI-BANCADA]` devem rodar e passar localmente na estação atual antes do fechamento da implementação.

- [ ] **`[WIN32-BANCADA]` Job Object atômico sem corrida com `Popen + CREATE_SUSPENDED`:** Verificar via PoC em Python 3.15 no Windows 11 que `CreateProcessW` via `ctypes` (`STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_JOB_LIST` ou `hThread` explícito) vincula processo pai CLI e netos ao Job Object com `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` e encerra 100% da árvore filha ao vencer `timeout_s` ou abortar, sem congelar processos nem vazar handles/pipes nas threads leitoras.
- [ ] **`[WIN32/MULTI-BANCADA]` Estresse de contenção WAL `[E23]` + `db checkpoint`:** Executar `OrquestradorColoniaViva` com `10+` Spores concorrentes disparando subprocessos reais curtos + gravações contínuas em `SkillRegistry.atualizar_confianca`, `EpigeneticaUpdater`, CRUD concorrente de `PolicyEngine` (criação, edição e remoção total durante carga) e leituras `?mode=ro`, medindo zero `OperationalError` / `SQLITE_BUSY` não tratado e validando `main.py db checkpoint` verificando `(busy == 0, log == checkpointed)` e snapshot portátil (`VACUUM INTO`).
- [ ] **`[WIN32/MULTI-BANCADA]` Aprendizado real `tool learn` + Taxonomia Causal + Anti-Injection:** Executar fluxo real `tool learn` offline (`ModoBackendLLM.LEGADO`) contra utilitário local existente com saída não-JSON e `stderr` de erro sintático simulando ferramenta desconhecida + caso negativo de `FileNotFoundError` (`BINARY_NOT_FOUND`), falha de argumento (`CLI_SYNTAX_ERROR` classificado em `TRANSIENT_LOCAL` sem contaminar risco hostil) e rejeição determinística quando saída sugerida tenta injetar binário/flag fora da gramática `--help` ou política ativa.
- [ ] **`[WIN32/MULTI-BANCADA]` Retrocompatibilidade `137+` testes & `PolicyEngine` 0-regras:** Comprovar que a refatoração multi-domínio de `EscudoSimplexRTA` e troca de default `"localhost"` → `"127.0.0.1"` em `llm_factory.py` / `ollama_adapter.py` / `main.py` mantém `100%` dos testes Win32 existentes verdes e permite apagar/desabilitar todas as regras operacionais sem travas ocultas.
- [ ] **`[LINUX-BANCADA]` Protocolo completo `TerminalToolHarness` em Linux Hardened (`[E5]`, `[E8]`, `[E9]`, `[E22]`):** Validar em Kali/Arch Linux real (`venv` PEP 668, `kernel.io_uring_disabled=2`, `fs.protected_regular=2`, `protected_fifos=2`, `sudo use_pty` / `timestamp_timeout=0`) que: (1) `selectors.DefaultSelector` (`EpollSelector`) drena pipes sem `io_uring` nem deadlock em saída acima de `128 KiB`, (2) `start_new_session=True` + `os.killpg(pgid, SIGTERM -> SIGKILL)` elimina processo pai+neto retendo pipe sem travar no drain `[E22]`, e (3) `sudo -n` falha rapidamente em `< 200 ms` sem aguardar senha.
- [ ] **`[LINUX-BANCADA]` Transporte IPC `AF_UNIX` + IPv4 explícito sob `ipv6.method=disabled` (`[E6]`, `[E7]`):** Validar em Linux real que `Spores/rede_micelial_tcp.py` e `Spores/arena_ctf_defensiva.py` operam via `127.0.0.1` (`AF_INET`) e fazem failover limpo para `AF_UNIX` dentro de `tempfile.mkdtemp(prefix="hm_", dir="/tmp")` (`0700`, `len(sun_path) <= 107` B) removendo socket e diretório ao encerrar, sem tentar `::1` nem `AF_PIPE`.

---

## 5. Registro de Rejeição (Obrigatório somente se `status == REJECTED`)
- Não aplicável: `status == "PARTIAL"` (nenhuma entrada `REJEITADA_NO_FILTRO` anexada a `docs/pipeline/ADR_LOG.md`).
