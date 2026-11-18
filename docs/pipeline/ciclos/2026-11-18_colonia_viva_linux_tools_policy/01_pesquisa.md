---
cycle_id: "2026-11-18_colonia_viva_linux_tools_policy"
stage: "01_pesquisa"
author_role: "Chat 2 - Pesquisador Científico"
status: "READY_FOR_FILTER"
based_on:
  - "docs/pipeline/ciclos/2026-11-18_colonia_viva_linux_tools_policy/00_briefing.md"
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - ".ufu_project_rules.md"
  - "AGENTS.md"
  - "Core/escudo_simplex.py"
  - "Core/intelligence_gatherer.py"
  - "Core/sqlite_gateway.py"
  - "Core/epigenetica_updater.py"
  - "Spores/rede_micelial_tcp.py"
  - "mother.py"
  - "main.py"
  - "../.agents/skills/linux-hardening/SKILL.md"
  - "../.agents/skills/architecture-patterns/SKILL.md"
  - "../.agents/skills/async-python-patterns/SKILL.md"
updated_at: "2026-11-18T12:55:00-03:00"
---

# Dossiê de Pesquisa Científica — `Colônia Viva Multiplataforma, Executor Universal de Ferramentas, PolicyEngine CRUD e Console Interativo`

## 1. Resumo Executivo das Respostas às Perguntas do Briefing

### Pergunta 1 — Arquitetura Cross-Platform do `EscudoSimplexRTA` & Desacoplamento de Políticas (`PolicyEngine`)
**Consenso Tier 1:**
1. **Tripartição PAP / PDP / PEP (`[E1]`, `[E2]`, `[E3]`):** A **NIST SP 800-207** (`[E1]`) e os padrões IETF **RFC 2753 / RFC 3198** (`[E2]`) formalizam a separação entre: (a) **PAP (*Policy Administration Point*)** — CRUD relacional em SQLite WAL permitindo criar, selecionar, editar, ativar/desativar ou apagar uma ou todas as regras operacionais (escopo CIDR/porta, `max_spores`, taxa, *allow/block* de ferramentas); (b) **PDP (*Policy Decision Point*)** — avaliação dinâmica das políticas ativas + arbitragem Simplex (`[E4]`); e (c) **PEP (*Policy Enforcement Point*)** — imposição inegociável de invariantes estruturais de engenharia (*Fail-Safe Defaults* e *Complete Mediation* de Saltzer & Schroeder `[E3]`: verificação HMAC-SHA256, sanitização/limpeza de FDs e handles, timeouts obrigatórios, prevenção de deadlock WAL). Mesmo quando o operador remove ou desativa **todas** as regras operacionais do PAP, os invariantes estruturais do PEP permanecem ativos.
2. **Simplex Multi-Domínio (`[E4]`):** Em vez de prender `ESPACO_ACOES_COMUM` e `DiagnosticoBootCapacidades` apenas ao domínio Win32 (`3A_nativo`, `3B_python`, `3C_aob`, `BLUE_REVERTER`), a arquitetura Simplex admite múltiplos domínios de atuação sob o mesmo núcleo formal (domínio `WIN32_DSU` no Windows e domínios agnósticos `CLI_TERMINAL` / `REDE_SONDA` em Windows + Linux), desacoplando disponibilidade de drivers NT da autorização de ferramentas CLI/rede.

**O que permanece em aberto:** Definir no código (escopo do Chat 3) como `AdaptadorEspacoBicameral` normaliza propostas de `Yuki` e `Nythral` quando o conjunto de ações ativas pertence ao domínio `CLI_TERMINAL`/`REDE_SONDA` sem colidir com os testes Win32 existentes.

---

### Pergunta 2 — Execução Confiável de Processos & Terminal (`TerminalToolHarness`) sob Arch Linux Hardened + Kali + Windows
**Consenso Tier 1/2:**
1. **Higiene de Processos Sem Shell e Sem Órfãos (`[E9]`, `[E10]`, `[E12]`):**
   - **Prevenção de CWE-78 (`[E12]`):** Proibido `shell=True`; toda invocação passa vetor explícito `argv` diretamente a `execve` (POSIX) / `CreateProcess` (Windows).
   - **Isolamento de Entrada & `sudo` (`[E8]`, `[E9]`):** `stdin=subprocess.DEVNULL` devolve EOF imediato a leituras de entrada padrão. Em POSIX, `start_new_session=True` executa `setsid()`, criando nova sessão/grupo de processos (`pgid == pid`) e desacoplando `/dev/tty`, evitando travamentos interativos ou injeção `TIOCSTI` sob `Defaults use_pty` / `timestamp_timeout=0` (e invocações com `sudo` não interativo devem impor `-n` para falha imediata sem cache `[E8]`).
   - **Terminação de Árvore Completa:** No POSIX, captura-se `pgid = proc.pid` imediatamente após o spawn e, no timeout/cancelamento, escala-se `os.killpg(pgid, SIGTERM) -> espera curta -> os.killpg(pgid, SIGKILL)`. No Windows, `CREATE_NEW_PROCESS_GROUP` sozinho não mata netos arbitrários: a documentação oficial Microsoft Learn (`[E10]`) prescreve **Job Objects** (`CreateJobObject` + `SetInformationJobObject` com `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `AssignProcessToJobObject` usando `CREATE_SUSPENDED` ou `PROC_THREAD_ATTRIBUTE_JOB_LIST`).
2. **Multiplexação & Ambiente Linux Hardened (`[E5]`, `[E6]`, `[E7]`, `[E9]`, `[E11]`):**
   - **`kernel.io_uring_disabled=2` (`[E5]`):** Bloqueia `io_uring_setup()` com `-EPERM` para todos os processos; `selectors.DefaultSelector` no Python usa `epoll` (`EpollSelector` `[E9]`) no Linux sem qualquer dependência de `io_uring`.
   - **`fs.protected_regular=2` / `protected_fifos=2` (`[E5]`):** Impede uso de caminhos fixos em `/tmp`. Diretórios de trabalho, PID files ou sockets `AF_UNIX` devem ser criados via `tempfile.mkdtemp()` (permissão `0700` sob `umask 0077`) respeitando o teto estrito de **108 bytes** de `sockaddr_un.sun_path` (`unix(7)` `[E6]`), substituindo o fallback `AF_PIPE` exclusivo de Windows em `Spores/rede_micelial_tcp.py`.
   - **IPv4 Explícito & Anti-Vazamento DNS (`[E6]`, `[E7]`):** Sob `ipv6.method=disabled` e drop `nftables` em portas `53/853`, conexões locais (`OllamaAdapter`, `RedeMicelialTCP`) devem endereçar explicitamente `127.0.0.1` (`AF_INET`) em vez de `localhost` (que pode tentar `::1` pela RFC 6724 `[E7]`), e resoluções devem usar `socket.getaddrinfo(..., family=socket.AF_INET)` delegando ao resolver do sistema (`127.0.0.1` / `dnscrypt-proxy`).
   - **Runtime Isolado (`[E11]`):** PEP 668 exige execução dentro de `venv` dedicada em Arch/Kali Linux.

**O que permanece em aberto:** Em POSIX, se um neto herdar o FD de `stdout`/`stderr` e escapar do `pgid` (ou ignorar `SIGTERM`), `communicate()` após timeout pode bloquear até o EOF do pipe; além disso, binários que abrem `/dev/tty` diretamente sem herdar terminal ou checam `SSH_ASKPASS` requerem validação em bancada Linux (`[REQUER_POC_BANCADA]`, `[E22]`).

---

### Pergunta 3 — Aprendizado Estruturado de Ferramentas CLI & Classificação Causal de Erros
**Consenso Tier 1/2:**
1. **Agentes Orientados a Ferramentas (*ReAct* + *Reflexion* + *Toolformer* `[E13]`, `[E14]`, `[E15]`):** O ciclo fechado combina: (a) **introspecção estática inicial** da gramática CLI (`--help`, `-h`, subcomandos, flags obrigatórias e schema estruturado em `SkillRegistry`), (b) laço **ReAct** (`Thought -> Action -> Observation` sobre `returncode`, `stdout` e `stderr`), e (c) memória verbal/estruturada episódica (**Reflexion** `[E14]`) persistida em `epigenetica`, `skill_registry` e `training_pipeline` para corrigir flags e evitar repetição de falhas sem retreino imediato de pesos.
2. **Classificação Causal Determinística em Duas Camadas (`[E6]`, `[E12]`, `[E16]`):**
   - **Camada Determinística Offline (sempre ativa):** Classifica a saída pelos sinais do SO/protocolo antes de consultar LLM: `FileNotFoundError` / exit `127` (`BINARY_NOT_FOUND`), `PermissionError` / `EACCES` / `EPERM` / exit `126` / falha `sudo -n` (`PERMISSION_DENIED`), códigos negativos `-SIGSEGV` (`-11`) / `-SIGKILL` (`-9`) ou `128+N` (`PROCESS_SIGNAL_CRASH`), `TimeoutExpired` (`PROCESS_TIMEOUT`), `errno` de rede `ECONNREFUSED`/`ETIMEDOUT`/`EHOSTUNREACH` (`[E6]`), códigos HTTP `4xx` vs `5xx` (RFC 9110 `[E16]`), e erros sintáticos de flags CLI (exit `2` / `64` / padrões `unrecognized arguments`/`invalid option` no `stderr`).
   - **Camada Cognitiva Opcional (`OllamaAdapter` em `127.0.0.1:11434`):** Revisa falhas sintáticas de CLI (`CLI_SYNTAX_MISMATCH`) e sintetiza correções de argumentos dentro do espaço permitido pela `SkillRegistry`, degradando para o classificador determinístico quando offline.

---

### Pergunta 4 — Orquestração Contínua Limitada (`max_spores`), Portabilidade WAL e Console Interativo (`main.py shell`)
**Consenso Tier 1:**
1. **Pool Limitado com *Backpressure* e *Circuit Breaker* (`[E16]`, `[E17]`):** A arquitetura **SEDA** (Welsh et al., 2001 `[E17]`) e a **Lei de Little** ($L = \lambda W$ `[E17]`) fundamentam o `OrquestradorColoniaViva` como fila de entrada limitada com controle de admissão e pool fixo de `max_spores` trabalhadores (ex.: `5` conservador a `10+` configurável via `PolicyEngine` CRUD), mantendo concorrência média $L$ abaixo da capacidade de E/S do host e acoplando *Circuit Breakers* (`CLOSED -> OPEN -> HALF-OPEN` `[E16]`) por alvo/ferramenta para impedir que um alvo offline sature todos os slots do pool.
2. **Portabilidade Real do Arquivo `hivemind.db` Windows ↔ Linux (`[E19]`):** A especificação oficial do SQLite confirma que o formato do arquivo principal `.db` e do `-wal` é **independente de arquitetura e sistema operacional** (`[E19]`), ao passo que o índice em memória compartilhada `-shm` (*wal-index*) é **dependente da arquitetura local e transiente**. Executar `PRAGMA wal_checkpoint(TRUNCATE)` sob exclusão de escrita no `GerenciadorSQLiteWAL` (`db checkpoint`) consolida 100% dos frames pendentes no único arquivo `.db` (zerando `-wal`), tornando-o portável para transporte entre Windows 11, Kali Linux e Arch Linux.
3. **Console Interativo Sem Corrida com o Pool (`[E18]`):** Seguindo o **Modelo de Atores** (Hewitt et al., 1973 `[E18]`), `main.py shell` isola a thread de entrada/REPL do usuário comunicando-se exclusivamente via fila de comandos assíncronos imutáveis com o loop orquestrador e consultando telemetria em SQLite via leitores curtos `?mode=ro` (`GerenciadorSQLiteWAL`), prevenindo bloqueio mútuo ou mutação concorrente de estado durante operações CRUD de política ao vivo.

**O que permanece em aberto:** Validar em bancada de estresse (`[REQUER_POC_BANCADA]`, `[E23]`) o comportamento de `10+` Spores concorrentes gravando simultaneamente em `SkillRegistry.atualizar_confianca` + `EpigeneticaUpdater` + operações CRUD do `PolicyEngine` e comandos do `shell` no `GerenciadorSQLiteWAL`.

---

## 2. Corpus de Evidências (Classificação Obrigatória por Tier)

| ID | Referência Exata (Autor, Ano, Título, Venue/RFC/Manual, URL/DOI) | Tier (1 \| 2 \| 3) | Fato Técnico Extraído (Verificável) | Limitação / Premissa de Versão |
| :--- | :--- | :--- | :--- | :--- |
| `[E1]` | Rose, S., Borchert, O., Mitchell, S., & Connelly, S. (2020). *NIST SP 800-207: Zero Trust Architecture*. National Institute of Standards and Technology. DOI: `10.6028/NIST.SP.800-207` | Tier 1 | Separa formalmente o plano de controle (*Policy Decision Point* = *Policy Engine* + *Policy Administrator*) do plano de aplicação (*Policy Enforcement Point* — PEP), permitindo políticas dinâmicas independentes do mecanismo executor. | Padrão arquitetural de segurança de rede/sistemas; mapeamento de schema CRUD local fica a cargo da implementação. |
| `[E2]` | Yavatkar, R., Pendarakis, D., & Guerin, R. (2000), *IETF RFC 2753*; Westerinen, A., et al. (2001), *IETF RFC 3198 (Terminology for Policy-Based Management)*. IETF. | Tier 1 | Padroniza a separação entre PEP, PDP e repositório administrativo de políticas (PAP/PIB), suportando ativação, desativação e remoção dinâmica de regras sem alterar o código do PEP. | Originado para admissão e QoS em redes IP; semântica de regras no HIVEMIND exige tradução para alvos/CIDRs/ferramentas. |
| `[E3]` | Saltzer, J. H., & Schroeder, M. D. (1975). *The Protection of Information in Computer Systems*. Proceedings of the IEEE, 63(9). DOI: `10.1109/PROC.1975.9939` | Tier 1 | Estabelece *Separation of Privilege*, *Complete Mediation* e *Fail-Safe Defaults*, diferenciando invariantes invioláveis de integridade do sistema de regras discricionárias configuráveis. | Princípios clássicos de proteção em SO; não substituem validação empírica de race conditions em Python. |
| `[E4]` | Sha, L. (2001), *IEEE Software*, DOI: `10.1109/MS.2001.936213`; Phan, D. T., et al. (2020), *Neural Simplex Architecture*, NFM 2020 / `arXiv:1908.00528`. | Tier 1 | Fundamenta monitores de garantia em tempo de execução (*Simplex-RTA*) que isolam verificações específicas de domínio mantendo um árbitro determinístico único sobre controladores adaptativos. | Exige explicitar o conjunto discreto de ações e pré-condições por domínio (`WIN32_DSU` vs. `CLI_TERMINAL` / `REDE_SONDA`). |
| `[E5]` | Linux Kernel Documentation (`docs.kernel.org`): *Sysctl `fs` & `kernel` (`protected_regular`, `protected_fifos`, `io_uring_disabled`, `suid_dumpable`, `unprivileged_bpf_disabled`)*, *Yama LSM (`ptrace_scope`)* e *Landlock LSM* (`userspace-api/landlock.html`). | Tier 1 | (a) `fs.protected_regular=2` e `protected_fifos=2` bloqueiam criação/abertura em caminhos compartilhados de `/tmp`; (b) `kernel.io_uring_disabled=2` retorna `-EPERM` em `io_uring_setup()` para todos os processos; (c) `yama.ptrace_scope=1` restringe ptrace a descendentes; (d) `unprivileged_bpf_disabled=1` exige `CAP_BPF`/`CAP_SYS_ADMIN`; (e) `suid_dumpable=0` bloqueia core dumps em processos com troca de privilégio. | Configurações específicas de kernel Linux moderno (5.13+ para Landlock / 6.x para `io_uring_disabled=2`); sem equivalência direta no Win32. |
| `[E6]` | Linux Manual Pages (`man7.org`): `unix(7)`, `getaddrinfo(3)`, `connect(2)`, `errno(3)`. | Tier 1 | (a) `sockaddr_un.sun_path` em `AF_UNIX` possui limite rígido de **108 bytes** no Linux; (b) `getaddrinfo()` com `hints.ai_family = AF_INET` e `AI_ADDRCONFIG` restringe resolução ao IPv4 configurado; (c) `connect(2)`/`open(2)` reportam causalidade precisa via `errno` (`ECONNREFUSED`, `ETIMEDOUT`, `EACCES`, `EPERM`, `ENOENT`). | `sun_path` de 108 bytes inclui terminador nulo `\0`, limitando profundidade do caminho retornado por `TMPDIR`/`tempfile`. |
| `[E7]` | Thaler, D., et al. (2012). *IETF RFC 6724: Default Address Selection for Internet Protocol Version 6 (IPv6)*. IETF. | Tier 1 | Define precedência padrão de seleção de endereços (`::1` vs `127.0.0.1`), explicando falhas ou atrasos quando `localhost` resolve para `::1` em ambientes onde IPv6 está bloqueado ou parcialmente desabilitado. | Comportamento exato em `/etc/hosts` e `nsswitch.conf` depende da configuração da distribuição (Arch/Kali). |
| `[E8]` | Sudo Project (`man7.org`): *`sudo(8)`* e *`sudoers(5)`* (`Defaults use_pty`, `timestamp_timeout=0`, flag `-n` / `--non-interactive`). | Tier 1 | `use_pty` executa comandos em pseudo-terminal isolado mitigando `TIOCSTI`; `timestamp_timeout=0` exige autenticação a cada invocação; `-n` força falha imediata sem prompt quando interação seria necessária. | Ferramentas que solicitam senha diretamente em `/dev/tty` fora do `sudo` ainda requerem sessão desacoplada (`setsid`) ou falha rápida. |
| `[E9]` | Python Software Foundation (`docs.python.org`): *`subprocess`* (`start_new_session=True`, `CREATE_NEW_PROCESS_GROUP`, `stdin=DEVNULL`, `communicate(timeout=...)`, `TimeoutExpired`), *`selectors`* (`DefaultSelector`, `EpollSelector`) e *`tempfile`*. | Tier 1 | (a) `start_new_session=True` invoca `os.setsid()` no filho POSIX; (b) `TimeoutExpired` não mata o filho automaticamente, exigindo encerramento explícito e `communicate()` posterior para drenar pipes; (c) `selectors.DefaultSelector` seleciona `epoll` no Linux (`2.5+`) sem usar `io_uring`. | `CREATE_NEW_PROCESS_GROUP` no Windows não encerra descendentes arbitrários sem Job Objects (`[E10]`). |
| `[E10]` | Microsoft Learn (`learn.microsoft.com`): *Job Objects* (`CreateJobObject`, `SetInformationJobObject`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `AssignProcessToJobObject`, `CREATE_SUSPENDED`, `PROC_THREAD_ATTRIBUTE_JOB_LIST`). | Tier 1 | Vincular processos filhos a um Job Object com `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` garante encerramento automático de toda a árvore de processos pelo kernel NT ao fechar o último handle do Job (inclusive em crash do processo pai). | Exige criar o processo suspenso (`CREATE_SUSPENDED`) antes de `AssignProcessToJobObject` ou usar `STARTUPINFOEX` para evitar janela de corrida na criação. |
| `[E11]` | Python Enhancement Proposal **PEP 668** (*Marking Python base environments as "Externally Managed"*, `peps.python.org`). | Tier 1 | Padroniza a proteção contra `pip install` global em distribuições Linux (`EXTERNALLY-MANAGED`), impondo execução em ambientes virtuais `venv`. | Específico do empacotamento Python em Linux moderno (Arch Linux / Debian / Kali). |
| `[E12]` | MITRE Corporation (*CWE-78: Improper Neutralization of Special Elements used in an OS Command*, `cwe.mitre.org`) & GNU Bash Reference Manual (`gnu.org`: exit status `126`, `127`, `128+n`). | Tier 1 | (a) CWE-78 exige evitar shell intermediário (`shell=False`) e passar `argv` literal ao kernel; (b) POSIX/Bash reserva `126` (permissão/não executável), `127` (binário ausente no `PATH`) e `128+n` (sinal fatal `n`, ex. `137=SIGKILL`, `139=SIGSEGV`). | No Python `subprocess` invocando direto (`shell=False`), sinais fatais retornam valor negativo `-n`, enquanto invocação via subshells retorna `128+n`. |
| `[E13]` | Yao, S., Zhao, J., Yu, D., Du, N., Shafran, I., Narasimhan, K., & Cao, Y. (2023). *ReAct: Synergizing Reasoning and Acting in Language Models*. ICLR 2023 / `arXiv:2210.03629`. | Tier 1 | Formaliza o entrelaçamento iterativo `Thought -> Action -> Observation`, permitindo ao agente ajustar comandos/parâmetros em resposta direta a erros reais observados no ambiente. | Depende da qualidade de contexto e latência do modelo local; necessita fallback determinístico offline. |
| `[E14]` | Shinn, N., Cassano, F., Berman, E., Gopinath, A., Narasimhan, K., & Yao, S. (2023). *Reflexion: Language Agents with Verbal Reinforcement Learning*. NeurIPS 2023 / `arXiv:2303.11366`. | Tier 1 | Armazena reflexões diagnósticas estruturadas sobre falhas em buffer episódico persistente, refinando tentativas futuras sem alterar pesos da rede neural do LLM. | Exige memória persistente higienizada contra ruído/envenenamento (coerente com `EpigeneticaUpdater` da ADR-001). |
| `[E15]` | Schick, T., Dwivedi-Yu, J., Dessì, R., et al. (2023). *Toolformer: Language Models Can Teach Themselves to Use Tools*. NeurIPS 2023 / `arXiv:2302.04761`. | Tier 1 | Demonstra aprendizado de invocação de ferramentas guiado por feedback empírico de redução de erro/perplexidade após execução real. | O foco original é pré-treinamento auto-supervisionado; o princípio de retenção condicional ao sucesso aplica-se ao `SkillRegistry`. |
| `[E16]` | Fielding, R., et al. (2022), *IETF RFC 9110 (HTTP Semantics)*; Montesi, F., & Weber, J. (2016), *Circuit Breakers, Discovery, and API Gateways in Microservices*, `arXiv:1609.05830`. | Tier 1 | (a) RFC 9110 distingue erros cliente `4xx` de falhas servidor `5xx`; (b) Circuit Breaker (`CLOSED -> OPEN -> HALF-OPEN`) isola destinos/ferramentas degradados prevenindo exaustão de threads em pools concorrentes. | Limiares de disparo e *cooldown* por alvo devem ser configuráveis via política CRUD sem travas opacas. |
| `[E17]` | Welsh, M., Culler, D., & Brewer, E. (2001), *SEDA: An Architecture for Well-Conditioned, Scalable Internet Services*, ACM SOSP '01, DOI: `10.1145/502034.502057`; Little, J. D. C. (1961), *Operations Research*, 9(3), 383–387, DOI: `10.1287/opre.9.3.383`. | Tier 1 | Estabelecem filas limitadas com *backpressure* e controle de admissão acoplados a pools limitados de workers ($L = \lambda W$), evitando colapso de memória/FDs sob picos de carga. | Valores ótimos de orçamento (`max_spores`) variam com CPU/E/S do host, justificando parametrização pelo operador. |
| `[E18]` | Hewitt, C., Bishop, P., & Steiger, R. (1973). *A Universal Modular ACTOR Formalism for Artificial Intelligence*. IJCAI-73, pp. 235–245. `https://www.ijcai.org/Proceedings/73/Papers/027.pdf` | Tier 1 | Modela atores concorrentes isolados comunicando-se exclusivamente por envio assíncrono de mensagens sem compartilhamento mutável direto (base de desacoplamento `main.py shell` ↔ pool vivo). | Requer fila delimitada e protocolo de encerramento limpo (*poison pill* / `Event`) para evitar threads presas. |
| `[E19]` | SQLite Official Documentation (`sqlite.org`): *Database File Format*, *Write-Ahead Logging* (`wal.html`), e `PRAGMA wal_checkpoint(TRUNCATE)`. | Tier 1 | (a) Arquivos `.db` e `-wal` são portáveis e independentes de arquitetura/SO entre Windows e Linux; (b) O arquivo `-shm` (*wal-index*) é dependente de arquitetura e transiente; (c) `PRAGMA wal_checkpoint(TRUNCATE)` sob exclusão de escrita consolida todo o `-wal` no `.db` e o trunca para `0` bytes. | Se houver leitores ativos abertos durante `TRUNCATE`, o checkpoint retorna `busy=1` até que os leitores fechem suas transações. |
| `[E20]` | Forshaw, J. (2018). *Attacking Network Protocols* (No Starch Press). | Tier 2 | Especifica validação estrita de fronteiras em mensagens TCP/IPC, timeouts explícitos por socket e separação de framing para evitar travamentos em clientes/servidores de laboratório. | Focado em protocolo/framing; alinhado ao uso de `AF_INET` + JSON delimitado em `Spores/rede_micelial_tcp.py`. |
| `[E21]` | Seitz, J., & Arnold, T. (2021). *Black Hat Python* (2ª Ed., No Starch Press). | Tier 2 | Referência de automação de sockets IPv4 e orquestração de subferramentas em Python 3 multiplataforma. | Requer endurecimento da Regra 14 para evitar `shell=True`, paths fixos em `/tmp` e conexões sem timeout. |
| `[E22]` | Documentação Python `subprocess` sobre descritores herdados por subprocessos netos após `TimeoutExpired` + `os.killpg` `[REQUER_POC_BANCADA]`. | Tier 3 | Em POSIX, se um processo neto herdar `stdout`/`stderr` e permanecer vivo após `SIGTERM`, uma chamada subsequente a `communicate()` pode bloquear aguardando EOF até escalonamento para `SIGKILL` no grupo completo (`pgid`). | **`[REQUER_POC_BANCADA]`** — Corrobora `[E9]`; validar em Linux real com script pai+filho retendo pipe aberto sob timeout curto. |
| `[E23]` | Contenção concorrente `SkillRegistry.atualizar_confianca` + `PolicyEngine` CRUD + `EpigeneticaUpdater` sob `10+` Spores em `GerenciadorSQLiteWAL` `[REQUER_POC_BANCADA]`. | Tier 3 | Embora `ADR-001` tenha validado 12 workers WAL, `SkillRegistry.atualizar_confianca` executa ciclo leitura-cálculo-gravação dentro da transação e irá competir com gravações contínuas do `OrquestradorColoniaViva` e edições CRUD em tempo real via `shell`. | **`[REQUER_POC_BANCADA]`** — Corrobora `[E17]`/`[E19]`; medir latência p95/p99 e zero `SQLITE_BUSY` em teste de estresse real com 10+ workers. |

> **Regra de Integridade:** Zero fontes Tier 0 utilizadas. Itens Tier 3 (`[E22]`, `[E23]`) estão marcados explicitamente com `[REQUER_POC_BANCADA]` e apenas complementam referências Tier 1 (`[E9]`, `[E17]`, `[E19]`).

---

## 3. Análise Técnica dos Mecanismos Candidatos

### Eixo I — `EscudoSimplexRTA` Multi-Domínio & `PolicyEngine` CRUD Desacoplado (Pergunta 1)

#### Candidato A1: Arquitetura PAP / PDP / PEP (NIST SP 800-207 + Simplex Multi-Domínio) sobre `GerenciadorSQLiteWAL`
- **Base científica / normativa:** `[E1]`, `[E2]`, `[E3]`, `[E4]`, `[E19]`.
- **Mecânica exata (domínios, schema e fronteira de decisão — sem código pronto):**
  1. **Expansão Multi-Domínio do `EscudoSimplexRTA` (`[E4]`):**
     - `ESPACO_ACOES_COMUM` é estendido de forma retrocompatível para abranger tanto os vetores Win32 (`3A_nativo`, `3B_python`, `3C_aob`, `BLUE_REVERTER`) quanto as ações portáveis agnósticas (`CLI_EXECUTAR`, `REDE_SONDAR`, `REPORTAR_AO_OPERADOR`).
     - `DiagnosticoBootCapacidades` separa o relatório por domínio: indisponibilidade de DLLs Win32 no Linux desabilita apenas o domínio `WIN32_DSU`, mantendo o domínio `CLI_TERMINAL` / `REDE_SONDA` integralmente operacional (`vetor_disponivel("CLI_EXECUTAR") == True` quando o ambiente POSIX/Windows tem `TerminalToolHarness` pronto).
  2. **Separação Estrita PAP (SQLite WAL) vs. PDP (`PolicyEngine` + `EscudoSimplexRTA`) vs. PEP (`SporeChassis` / `TerminalToolHarness`) (`[E1]`, `[E2]`, `[E3]`):**
     - **PAP (Camada Persistente CRUD em SQLite WAL):** Tabela relacional versionada de regras/políticas operacionais (`id`, `nome`, `escopo_alvo_cidr_ou_host`, `portas_permitidas`, `max_spores`, `rate_limit_por_minuto`, `ferramentas_permitidas_json`, `ferramentas_bloqueadas_json`, `timeout_max_s`, `ativa` booleano, `prioridade`, `criado_em`, `atualizado_em`). O operador dispõe de CRUD completo (`criar`, `listar`, `selecionar/aplicar`, `editar`, `ativar/desativar`, `remover(id)` e `limpar_todas()`).
     - **PDP (Avaliador Determinístico Sem Trava Oculta):** Antes do despacho, `EscudoSimplexRTA` consulta o snapshot das políticas **ativas** do `PolicyEngine`. Se o operador desativar ou remover todas as regras, **nenhum veto artificial oculto** bloqueia ferramentas ou alvos — aplica-se o comportamento base configurado pelo operador (mantendo apenas o orçamento explícito `max_spores` quando definido pelo perfil ativo ou padrão configurável). Quando há política ativa, o PDP verifica determinísticamente aderência de alvo/CIDR, porta, lista *allow/block* de ferramentas e teto de taxa/concorrência.
     - **PEP (Invariantes Imutáveis de Engenharia — Não-Desativáveis):** Independente das políticas do operador, o executor mantém sempre: verificação HMAC-SHA256 de `TokenCapacidadeMissao`, `shell=False` contra CWE-78 (`[E12]`), fechamento determinístico de FDs/handles/sockets, timeouts finitos contra travamento infinito e serialização WAL (`BEGIN IMMEDIATE`).
- **Pré-condições e pontos de falha conhecidos:**
  - Conflito de múltiplas políticas ativas simultâneas (ex.: uma regra permite porta `8080`, outra bloqueia `8080`) exige regra explícita e documentada de resolução (ex.: `prioridade` numérica decrescente ou *explicit deny overrides* configurável, ou política ativa única selecionada pelo operador).
  - Na projeção bicameral (`AdaptadorEspacoBicameral`), perfis `CLI_TERMINAL` não possuem matriz sináptica treinada inicialmente em `Yuki` — devendo emitir opinião neutra com alta incerteza epistêmica ($u \approx 1.0$) para não falsear veto ou aprovação antes da coleta de evidências.
- **Trade-offs mensuráveis:** Latência de avaliação PDP em memória (com cache invalidado por versão/timestamp da tabela) na casa de sub-milissegundo; preservação 100% dos contratos Win32 (`ADR-001`–`ADR-004`).

#### Candidato A2 (Concorrente): Regras Operacionais Embutidas em Código ou Bypass do `EscudoSimplexRTA` no Linux
- **Base / Contra-evidência:** `[E1]`, `[E3]`, Adendo da Regra 14 (`.ufu_project_rules.md`).
- **Mecânica & Falhas:** Embutir whitelists fixas de ferramentas/alvos em constantes Python viola frontalmente o Adendo da Regra 14 (proibição de travas rígidas/opacas); por outro lado, pular o `EscudoSimplexRTA` no Linux destruiria o controle de concorrência, tokens HMAC e arbitragem bicameral.

---

### Eixo II — Executor Confiável `TerminalToolHarness` sob Linux Hardened & Windows (Pergunta 2)

#### Candidato B1: `TerminalToolHarness` Agnóstico Sem Shell (`shell=False`), Sessão/Job Isolado, Multiplexação `epoll`/`selectors` e Rede IPv4/`AF_UNIX` Privado
- **Base científica / normativa:** `[E5]`, `[E6]`, `[E7]`, `[E8]`, `[E9]`, `[E10]`, `[E11]`, `[E12]`, `[E20]`, `[E21]`, `[E22]`.
- **Mecânica exata (ciclo de vida do processo e canal IPC):**
  1. **Validação Pré-Execução & Sanitização (`[E12]`, `[E11]`):**
     - Verifica existência do binário via `shutil.which` (respeitando o `PATH` do `venv` ativo sob PEP 668 `[E11]`); se ausente, falha antes do fork com erro classificado (`BINARY_NOT_FOUND` equivalente a exit `127`).
     - Tokeniza comandos exclusivamente em lista `argv` (`shell=False`), bloqueando invocação implícita de interpretadores intermediários exceto quando explicitamente solicitado como binário alvo.
     - Caso o comando comece com `sudo` no POSIX, injeta obrigatoriamente `-n` (ou valida ausência de prompt interativo) para cumprir falha rápida sob `Defaults use_pty` e `timestamp_timeout=0` (`[E8]`).
  2. **Contenção de Árvore de Processos por Sistema Operacional (`[E9]`, `[E10]`):**
     - **Linux / POSIX:** `subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=PIPE, stderr=PIPE, start_new_session=True, close_fds=True)`. Registra `pgid = proc.pid` imediatamente após criação. No vencimento de `timeout_s` ou sinal de cancelamento: dispara `os.killpg(pgid, signal.SIGTERM)`, aguarda breve *grace period* (ex.: `0.25–0.5 s`), e se ainda houver sobreviventes no grupo escala para `os.killpg(pgid, signal.SIGKILL)` antes de drenar os pipes e chamar `proc.wait()`, evitando órfãos e travamentos em `communicate()` (`[E9]`, `[E22]` `[REQUER_POC_BANCADA]`).
     - **Windows x64:** Cria `JobObject` via Win32 `CreateJobObjectW` + `SetInformationJobObject` com `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`[E10]`), inicia o filho com `CREATE_NEW_PROCESS_GROUP` (e `CREATE_SUSPENDED` quando atribuído pós-spawn antes de `ResumeThread`, ou fechamento do `JobHandle` ao abortar/timeout), assegurando terminação de toda a subárvore filha mesmo para ferramentas multi-processo.
  3. **Leitura Não-Bloqueante & Limite de Saída (`[E5]`, `[E9]`):**
     - Drena `stdout` e `stderr` incrementalmente usando `selectors.DefaultSelector` (que resolve nativamente para `EpollSelector`/`epoll` no Linux `[E9]`, 100% imune a `kernel.io_uring_disabled=2` `[E5]`) com teto configurável de bytes capturados em RAM (*ring/capped buffer*), evitando deadlocks de buffer cheio de pipe (`64 KiB` no Linux) e OOM em ferramentas verbosas.
     - No Windows (onde `selectors` aceita apenas sockets, não handles de pipe de arquivo!), a leitura paralela usa duas threads dedicadas leitoras de pipe delimitadas por timeout até o término do processo — preservando simetria funcional sem `select()` em FDs não-socket no Win32.
  4. **Higiene de Rede, DNS e Caminhos Temporários (`[E5]`, `[E6]`, `[E7]`, `[E20]`):**
     - `Spores/rede_micelial_tcp.py` e `OllamaAdapter` usam `127.0.0.1` explícito (`AF_INET`) em loopback (eliminando falha de `::1` sob RFC 6724 quando `ipv6.method=disabled` `[E7]`).
     - Quando transporte TCP loopback for indisponível por sandbox/AppContainer: no Windows mantém `AF_PIPE`; no POSIX usa socket `AF_UNIX` criado dentro de diretório privado efêmero via `tempfile.mkdtemp(prefix="hm_")` (permissões `0700`, compatível com `fs.protected_regular=2` / `protected_fifos=2` `[E5]`) validando `len(path.encode("utf-8")) < 108` (`sun_path` `[E6]`).
     - Qualquer resolução de hostname passa por `socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)`, nunca abrindo pacotes DNS crus nas portas `53/853`.
- **Pré-condições e pontos de falha conhecidos:**
  - `os.killpg` no POSIX falha com `ProcessLookupError` se todo o grupo já tiver encerrado entre `poll()` e `killpg()` (deve ser tratado explicitamente sem mascarar outros `OSError`).
  - Ferramentas interativas (ex.: `ssh` pedindo senha fora de `stdin` via `/dev/tty`) só falham rápido se `start_new_session=True` tiver realmente removido o terminal controlador **e** variáveis como `SSH_BATCHMODE` ou `GIT_TERMINAL_PROMPT=0` estiverem configuradas; caso contrário podem abortar por erro de `tty`.
- **Trade-offs mensuráveis:** Overhead de criação de Job Object / grupo de processos é sub-milissegundo; consumo de memória limitado por teto de buffer por execução; zero dependências externas além da stdlib Python + `ctypes` Win32 no Windows.

#### Candidato B2 (Concorrente): `subprocess.run(..., shell=True)` + Paths em `/tmp/` + `AF_PIPE` Global
- **Base / Contra-evidência:** `[E5]`, `[E6]`, `[E9]`, `[E10]`, `[E12]`.
- **Mecânica & Falhas:** `shell=True` introduz CWE-78 (`[E12]`) e cria um processo `/bin/sh` intermediário cujo `proc.kill()` deixa processos filhos rodando como órfãos após timeout; paths fixos em `/tmp` quebram sob `fs.protected_*=2` (`[E5]`); `AF_PIPE` (`\\.\pipe\...`) quebra imediatamente com `ValueError`/`OSError` no Linux.

---

### Eixo III — Aprendizado Estruturado de CLI & Classificação Causal de Erros (Pergunta 3)

#### Candidato C1: Introspecção `--help` + Ciclo ReAct/Reflexion + Classificador Causal Dual (Determinístico + LLM Opcional)
- **Base científica / normativa:** `[E6]`, `[E12]`, `[E13]`, `[E14]`, `[E15]`, `[E16]`.
- **Mecânica exata:**
  1. **Descoberta & Indexação (`tool learn <binario>`):**
     - Executa `<binario> --help` (fallback `-h` / `man --catman` ou registro manual) via `TerminalToolHarness` (sem shell, timeout curto).
     - Extrai assinatura estruturada (descrição, flags curtas/longas, subcomandos, placeholders posicionais, padrões de exemplos) via parser determinístico de padrões GNU/POSIX + refinamento opcional via `OllamaAdapter` (`127.0.0.1:11434`), gravando em `SkillRegistry` (com categoria dedicada, ex. `"ferramenta_cli"`) sem travar caso o Ollama esteja offline.
  2. **Taxonomia Causal Determinística de Erros (`[E6]`, `[E12]`, `[E16]`):**
     - Todo resultado `(returncode, stdout, stderr, exc_os, duracao_ms)` é classificado deterministicamente em classes causais compatíveis com `ClassificacaoCausaEpigenetica`:
       - `BINARY_NOT_FOUND` (`FileNotFoundError`, exit `127`) $\to$ `TRANSIENT_LOCAL` / falha de pré-requisito (não envenena reputação do alvo!).
       - `PERMISSION_DENIED` (`PermissionError`, `EACCES`, `EPERM`, exit `126`, mensagem `sudo: a password is required`) $\to$ requer privilégio ou remoção de `sudo`.
       - `CLI_SYNTAX_ERROR` (exit `2`, `64` *EX_USAGE*, ou padrões de opção inválida/ausente no `stderr`) $\to$ dispara ciclo **ReAct/Reflexion** (`[E13]`, `[E14]`) para reescrever flags consultando a ficha aprendida em `SkillRegistry` e gravando a falha em `TrainingPipeline`.
       - `PROCESS_CRASH_SIGNAL` (`returncode < 0` no POSIX, ex.: `-11` `SIGSEGV`, `-9` `SIGKILL`; ou `>= 128`) $\to$ registra falha crítica de estabilidade do binário/ambiente.
       - `TIMEOUT_OR_STALL` (`TimeoutExpired`) / `NET_REFUSED_OR_DROP` (`ECONNREFUSED`, `ETIMEDOUT`, `EHOSTUNREACH` `[E6]`) / `HTTP_4XX_5XX` (`[E16]`) $\to$ alimenta *Circuit Breaker* do alvo e atualizador epigenético Beta-Binomial/CUSUM (evitando falsos positivos permanentes em falhas transitórias).
  3. **Memória Episódica & Auto-Correção (`[E14]`, `[E15]`):**
     - Em `CLI_SYNTAX_ERROR`, o feedback (`cmd_anterior`, `stderr_resumido`, `help_slice`) gera até $R_{\max}$ tentativas corretivas (ex.: 1–2 reescritas via `OllamaAdapter` ou heurística determinística de flags válidas conhecidas), registrando o par bem-sucedido no `SkillRegistry` e `TrainingPipeline` com aumento de `confianca_media`.
- **Pré-condições e pontos de falha conhecidos:**
  - Ferramentas que escrevem `--help` no `stderr` e retornam exit code `1` ou `2` (comum em utilitários legados POSIX!) devem ter o texto capturado de `stdout + stderr` mesmo quando `returncode != 0`.
  - Prompt injection via `stderr` malicioso de alvos remotos (ex.: banner de serviço contendo instruções para o LLM) exige sanitização/truncamento e validação estrita da saída JSON do `OllamaAdapter` contra a lista de flags realmente observadas no `--help` local (Regra 4!).
- **Trade-offs mensuráveis:** Latência de aprendizado inicial de ~`50–300 ms` offline (parser local) ou alguns segundos com Ollama; funciona 100% *air-gapped* mesmo sem LLM ativo.

#### Candidato C2 (Concorrente): Correção Exclusivamente Dependentes de LLM ou Tentativa Aleatória Sem Taxonomia
- **Base / Contra-evidência:** `[E13]`, `[E14]`, `[E16]`.
- **Mecânica & Falhas:** Sem classificador determinístico offline, um `FileNotFoundError` ou erro de `sudo` dispara chamadas inúteis ao LLM tentando "inventar flags" (alucinação), além de contaminar `epigenetica` com erro local como se fosse defesa hostil do alvo.

---

### Eixo IV — Orquestrador Vivo (`max_spores`), Portabilidade WAL e Console `main.py shell` (Pergunta 4)

#### Candidato D1: Orquestrador SEDA com Pool Limitado (`max_spores`), Circuit Breaker por Alvo, Actor Loop do `shell` e Checkpoint `TRUNCATE`
- **Base científica / normativa:** `[E16]`, `[E17]`, `[E18]`, `[E19]`.
- **Mecânica exata (fluxo concorrente, backpressure e portabilidade):**
  1. **Pool Limitado com *Backpressure* (`[E17]`):**
     - `OrquestradorColoniaViva` mantém fila de missões limitada (`queue.Queue(maxsize=capacidade_fila)` — *backpressure* explícito) consumida por um `ThreadPoolExecutor` / pool de workers dimensionado dinamicamente até `max_spores` lido do `PolicyEngine` (ex.: `5` padrão conservador, `10+` quando expandido pelo operador).
     - Pela **Lei de Little** ($L = \lambda W$), limitar concorrentes ativos a $L \le \text{max\_spores}$ e limitar timeout de ferramenta $W$ previne explosão de FDs e contenção de CPU/disco.
     - Cada par `(alvo, ferramenta)` possui um *Circuit Breaker* leve (`[E16]`) para evitar que um host inacessível consuma todas as vagas de execução em tentativas repetidas.
  2. **Isolamento de Estado & Console Interativo (`main.py shell` `[E18]`):**
     - A interface interativa (`shell`, evoluindo `acompanhar_missao.py`) roda na thread principal lendo comandos do operador (`policy ...`, `tool ...`, `swarm start/pause/resume/stop/scale <N>`, `recon`, `db checkpoint`, `status`, `exit`) e despachando mensagens de controle imutáveis para uma fila de eventos do orquestrador (`queue.SimpleQueue` + `threading.Event` de parada limpa), sem jamais travar os workers esperando `input()` nem mutar estruturas compartilhadas sem lock.
     - Atualizações de `SkillRegistry.atualizar_confianca` sob concorrência devem ocorrer **atomicamente** em uma única instrução SQL ou dentro da mesma `GerenciadorSQLiteWAL.transacao_escrita()` (evitando leituras fora da trava antes do `UPDATE` — ponto a verificar no Chat 3/PoC `[E23]`).
  3. **Portabilidade Inter-SO do Banco (`db checkpoint` `[E19]`):**
     - Comando explícito `main.py db checkpoint` adquire exclusão via `GerenciadorSQLiteWAL`, executa `PRAGMA wal_checkpoint(TRUNCATE)` e verifica `(busy, log_frames, checkpointed_frames)` com `busy == 0` e `log_frames == checkpointed_frames` (ou falha explícita reportando quais leitores ativos impediram truncamento), seguido opcionalmente de `PRAGMA integrity_check`, garantindo que apenas o arquivo `.db` íntegro precise ser copiado entre Windows ↔ Kali ↔ Arch Linux (nunca copiando `-shm` `[E19]`).
- **Pré-condições e pontos de falha conhecidos:**
  - `SkillRegistry.atualizar_confianca` atualmente realiza `SELECT` e `UPDATE` dentro do mesmo `_executar_escrita` (o que é seguro no `GerenciadorSQLiteWAL` via `BEGIN IMMEDIATE` + `RLock`), porém alta frequência de commits individuais em `10+` Spores simultâneos pode elevar latência de disco se não houver agrupamento ou verificação sob carga (`[E23]` `[REQUER_POC_BANCADA]`).
  - Se o operador encerrar o `shell` via `Ctrl+C` (`SIGINT`) ou `EOF`, o desligamento deve acionar o `Event` de parada e aguardar `kill`/join dos subprocessos ativos via `TerminalToolHarness` para não deixar processos filhos zumbis ou órfãos.
- **Trade-offs mensuráveis:** Escalabilidade previsível controlada por `max_spores`; latência de resposta do `shell` desacoplada do tempo de execução das ferramentas; portabilidade determinística do arquivo `.db`.

#### Candidato D2 (Concorrente): Threads Irrestritas Sem Fila Limitada + Cópia Direta de `.db` Sem `TRUNCATE`
- **Base / Contra-evidência:** `[E17]`, `[E19]`.
- **Mecânica & Falhas:** Disparar uma thread ilimitada por tarefa esgota file descriptors (`EMFILE` no Linux) e satura o escritor único WAL; copiar `hivemind.db` sem `PRAGMA wal_checkpoint(TRUNCATE)` deixa transações recentes no `-wal` descartadas no host destino ou carrega `-shm` incompatível entre arquiteturas (`[E19]`).

---

## 4. Lacunas Epistêmicas e Contradições Encontradas

1. **Ausência de Ambiente Linux Hardened Nativo Nesta Sessão (Execução Atual em Windows 11):**
   - Toda a documentação do kernel Linux (`[E5]`, `[E6]`, `[E8]`, `[E11]`) foi verificada nas fontes primárias (`docs.kernel.org`, `man7.org`, `peps.python.org`), porém este ambiente de trabalho executa **Windows 11 x64 (`CPython 3.15.0`)**. Consequentemente, comportamentos dependentes de syscalls POSIX/Linux (`fs.protected_regular=2`, `kernel.io_uring_disabled=2`, `sudo -n` sob `use_pty`, `os.killpg` + `setsid`, `AF_UNIX` com `sun_path <= 108 B`) **não puderam ser testados localmente em execução real nesta estação** e permanecem como requisitos obrigatórios de validação em bancada Linux (Kali/Arch Hardened) (`[REQUER_POC_BANCADA]`).
2. **Corrida de Pipes Herdados por Processos Netos em Timeout (`[E22]`):**
   - A documentação do CPython (`[E9]`) garante encerramento apenas quando não há descritores duplicados mantidos abertos por processos descendentes que escaparam de `SIGTERM`; validar o protocolo completo `SIGTERM -> grace -> SIGKILL` em `pgid` + fechamento não-bloqueante de pipes contra árvore de filhos travada exige PoC de bancada (`[REQUER_POC_BANCADA]`).
3. **Estresse Combinado WAL sob `10+` Spores + CRUD Concorrente (`[E23]`):**
   - Embora `ADR-001` tenha medido `12` workers WAL com p99 de escrita de ~`2.74 ms`, não foi medido o cenário específico do Ciclo 003 combinando `10+` Spores executando ferramentas externas + gravações simultâneas em `epigenetica`, `skill_registry`, `training_pipeline` + mutações CRUD ao vivo do `PolicyEngine` e comandos de leitura no `shell` (`[REQUER_POC_BANCADA]`).
4. **Risco de Prompt Injection em `--help` ou `stderr` de Ferramentas/Alvos Externos:**
   - Embora `[E13]` e `[E14]` fundamentem o loop de autocorreção via `stderr`, a literatura consultada não elimina o risco de `stderr` capturado de serviços externos conter texto adversário direcionado ao `OllamaAdapter`. O design precisa restringir o parser de correção a tokens/flags validados contra o catálogo local ou gramática `--help` do binário local.
5. **Escopo de `Job Object` no Windows para `TerminalToolHarness`:**
   - `learn.microsoft.com` (`[E10]`) documenta a janela de corrida entre `CreateProcess` e `AssignProcessToJobObject` se não for usado `CREATE_SUSPENDED` ou `PROC_THREAD_ATTRIBUTE_JOB_LIST` via `STARTUPINFOEX`. Como `subprocess.Popen` em Python não expõe nativamente `PROC_THREAD_ATTRIBUTE_JOB_LIST` sem wrapper Win32 `ctypes` completo ou `CREATE_SUSPENDED`, é necessário que o Chat 3/4 avalie o custo exato entre usar `CREATE_SUSPENDED` via `ctypes` (ou `Popen` + `AssignProcessToJobObject` documentando a janela residual de milissegundos em processos triviais).

---

## 5. Recomendação Preliminar de Entrada para o Filtro (Sem Decisão Final)

Encaminha-se ao **Chat 3 (Filtro Cético & Ancorador de Código)** a seguinte base para verificação no código-fonte real e corte arquitetural:

1. **Candidatos melhor sustentados pelas evidências Tier 1/2:**
   - **Eixo I — Candidato A1:** Desdobramento multi-domínio de `EscudoSimplexRTA` (`WIN32_DSU` preservado + `CLI_TERMINAL`/`REDE_SONDA` portável) acoplado ao `PolicyEngine` CRUD (PAP/PDP/PEP — NIST SP 800-207) em SQLite WAL, com invariantes imutáveis do PEP separados das regras totalmente removíveis do operador.
   - **Eixo II — Candidato B1:** `TerminalToolHarness` com `shell=False` / `argv`, `stdin=DEVNULL`, `sudo -n` não bloqueante, `start_new_session=True` + `os.killpg` no POSIX, `JobObject` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) no Windows, `selectors` (`epoll` sem `io_uring`), `127.0.0.1` (`AF_INET`) explícito e `tempfile.mkdtemp(0700)` (`sun_path < 108 B`) substituindo `AF_PIPE` em POSIX.
   - **Eixo III — Candidato C1:** `tool learn` via parser `--help` + enriquecimento opcional Ollama + loop ReAct/Reflexion com taxonomia causal determinística (`BINARY_NOT_FOUND`, `PERMISSION_DENIED`, `CLI_SYNTAX_ERROR`, `PROCESS_CRASH_SIGNAL`, `TIMEOUT_OR_STALL`, `NET_REFUSED_OR_DROP`, `HTTP_4XX_5XX`) protegida contra alucinação/injeção via `stderr`.
   - **Eixo IV — Candidato D1:** `OrquestradorColoniaViva` com fila com *backpressure* (SEDA / Little), orçamento configurável `max_spores` (`5` a `10+`), *Circuit Breaker* por alvo/ferramenta, console interativo `main.py shell` desacoplado por fila de mensagens/leituras `?mode=ro`, e `db checkpoint` (`PRAGMA wal_checkpoint(TRUNCATE)`).

2. **Verificações e PoCs Obrigatórias a Exigir antes do `SPEC_FROZEN`:**
   - Ancorar em `Core/escudo_simplex.py` e `mother.py` como `AdaptadorEspacoBicameral` projeta propostas quando não há perfil DSU Win32 ativo (evitando quebra de `137/137` testes).
   - Ancorar `Spores/rede_micelial_tcp.py` (`USAR_TCP_NATIVO`, `AF_PIPE` fallback) e `Core/intelligence_gatherer.py#L222-L238` para garantir fallback seguro em Linux Hardened sem hardcoding de `/tmp` nem `::1`.
   - Exigir PoCs reais em bancada: (a) árvore de filhos/timeout sem órfãos no `TerminalToolHarness` (Windows real nesta estação + validação POSIX em Kali/Arch quando executado no alvo Linux), (b) estresse WAL com `10+` Spores simultâneos + `PolicyEngine` CRUD ao vivo + `db checkpoint` (`TRUNCATE` retornando `busy=0`), e (c) aprendizado real de ferramenta CLI local existente no host + classificação causal de erros reais (`FileNotFoundError`, flag inválida, `ECONNREFUSED`) sem mocks.
