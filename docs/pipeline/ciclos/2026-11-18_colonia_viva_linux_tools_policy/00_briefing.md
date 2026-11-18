---
cycle_id: "2026-11-18_colonia_viva_linux_tools_policy"
stage: "00_briefing"
author_role: "Chat 1 - Co-PI & Arquiteto Holístico"
status: "READY_FOR_RESEARCH"
based_on:
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - ".ufu_project_rules.md"
  - "mother.py"
  - "Core/escudo_simplex.py"
  - "Core/intelligence_gatherer.py"
  - "Core/sqlite_gateway.py"
  - "Core/skill_registry.py"
  - "Core/epigenetica_updater.py"
  - "Core/ollama_adapter.py"
  - "Spores/rede_micelial_tcp.py"
  - "Spores/spore_chassis.py"
  - "main.py"
  - "acompanhar_missao.py"
updated_at: "2026-11-18T03:56:00-03:00"
---

# Briefing de Pesquisa & Arquitetura — `Colônia Viva Multiplataforma, Executor Universal de Ferramentas, PolicyEngine CRUD e Console Interativo`

## 1. Problema e Objetivo Técnico (Sem Metáfora Vazia)

Após o fechamento do baseline consolidado **ACM v1.1** (`ce43035` / `milestone/acm-v1.1-baseline`, `ADR-001`–`ADR-004`, `137/137` testes reais), o núcleo cognitivo e de controle do HIVEMIND funciona com robustez — porém ainda está aprisionado em quatro limitações estruturais que impedem dar "vida própria" à colônia em sistemas reais:

1. **Dependência bloqueante de Win32 no domínio operacional (`Core/escudo_simplex.py#L38-L77`, `mother.py#L2229-L2306`, `Spores/rede_micelial_tcp.py#L81-L86`):**
   - Hoje `ESPACO_ACOES_COMUM` e `DiagnosticoBootCapacidades` reconhecem exclusivamente vetores DSU Win32 (`3A_nativo`, `3B_python`, `3C_aob`, `BLUE_REVERTER`). Ao executar no **Kali Linux** ou no **Arch Linux Hardened**, as importações/capacidades Win32 falham e o `EscudoSimplexRTA` veta o despacho.
   - Além disso, `Spores/rede_micelial_tcp.py` usa failover hardcoded para `AF_PIPE` (`\\.\pipe\...` Windows-only) e precisa de transporte IPv4 (`AF_INET` / `127.0.0.1`) ou socket `AF_UNIX` em diretório privado seguro (`tempfile.mkdtemp()`), compatível com `ipv6.method=disabled` e `fs.protected_regular=2`/`protected_fifos=2`.
2. **Ausência de `PolicyEngine` CRUD Desacoplado (Regra 14 — Adendo):**
   - Não existe hoje uma camada persistente em SQLite WAL onde o operador possa **criar, aplicar por perfil, atualizar, desativar ou remover (uma ou todas)** regras de escopo (IPs/CIDRs/portas), limites concorrentes (`max_spores`, padrão mínimo `5` a `10` expansível), limites de taxa ou restrições de ferramentas — sem embutir travas rígidas no código Python.
   - Falta também comando explícito (`db checkpoint`) para executar `PRAGMA wal_checkpoint(TRUNCATE)` sob `GerenciadorSQLiteWAL`, garantindo que o operador transporte um único arquivo `hivemind.db` íntegro (com todo o aprendizado persistido) entre **Windows ↔ Kali ↔ Arch Linux**.
3. **Ausência de Executor Universal de Terminal & Aprendizado sobre Ferramentas/Erros (`TerminalToolHarness`):**
   - O chassi atual (`SporeChassis`) ainda não recebe ferramentas arbitrárias cadastradas pelo operador em runtime, não aprende interfaces CLI lendo `--help` / manual / códigos de retorno, nem executa comandos reais de terminal multiplataforma capturando `returncode`, `stdout`, `stderr` e falhas reais de rede/SO para retroalimentar `EpigeneticaUpdater`, `SkillRegistry` e `TrainingPipeline`.
4. **Execução estritamente *one-shot* sem Orquestrador Vivo nem Console Interativo (`OrquestradorColoniaViva` + `main.py shell`):**
   - A `MotherMind` só atua por chamada única pontual (`main.py operar`), sem um pool concorrente limitado (`max_spores`) capaz de disparar múltiplos Spores, aprender com seus erros, adaptar a próxima estratégia em ciclo contínuo e receber ajustes ao vivo do operador via console interativo (`main.py shell`, evoluindo o protótipo Win32 de `acompanhar_missao.py`).

**Objetivo do Ciclo 003:** Construir a primeira fundação operacional viva e portátil (**Windows x64 + Linux Kali/Arch Hardened**) composta por: (i) domínio operacional CLI/Rede agnóstico no `EscudoSimplexRTA` e transporte seguro IPv4/`tempfile`, (ii) `PolicyEngine` CRUD completo e portabilidade explícita de `hivemind.db`, (iii) `TerminalToolHarness` extensível + classificador/aprendiz de erros reais em terminal, e (iv) `OrquestradorColoniaViva` com orçamento `max_spores` (`5` a `10+` configurável) governável tanto por CLI (`main.py {policy,tool,swarm,db}`) quanto ao vivo em `main.py shell`.

---

## 2. Hipótese Central & Critério de Refutação (Falsificacionismo)

- **Hipótese:** Se introduzirmos:
  1. Um domínio portátil `CLI_TERMINAL` / `REDE_SONDA` no `EscudoSimplexRTA` mantendo compatibilidade retroativa integral com os vetores Win32 `3A/3B/3C`/`BLUE_REVERTER`;
  2. Uma camada `PolicyEngine` persistida no `GerenciadorSQLiteWAL` com CRUD completo (inclusive desativar/limpar todas as regras operacionais sem alterar o código de higiene de handles/timeouts);
  3. Um `TerminalToolHarness` multiplataforma (com processo isolado via `stdin=DEVNULL`, timeout por *process group*, detecção de binários no `PATH`, ingestão `--help` via `tool learn` e taxonomia de erros reais de SO/rede); e
  4. Um `OrquestradorColoniaViva` baseado em pool limitado (`max_spores`, default `5` conservador / `10` expansivo na política) ligado a `main.py shell`,

  **então:**
  1. Toda a suíte existente (`137/137`) permanecerá verde no Windows e o núcleo passará a operar nativamente em ambiente **Linux Hardened** (`IPv4`, zero `/tmp` fixo, `epoll` sem `io_uring`, `sudo use_pty` sem travar, `PEP 668` `venv`, `Ollama` em `127.0.0.1:11434`);
  2. O enxame vivo executará múltiplos Spores em paralelo dentro do teto `max_spores`, classificará erros reais (`FileNotFoundError`, flag CLI inválida, timeout, `ECONNREFUSED`, `EACCES/sudo`, HTTP `4xx/5xx`) gravando em `epigenetica`/`skill_registry`, e adaptará tentativas seguintes (via `OllamaAdapter` ou fallback determinístico quando offline);
  3. Operações de criação/remoção total de políticas funcionarão em runtime sem vazar processos filhos, sockets ou corromper o SQLite WAL.

- **O que refuta esta hipótese:**
  1. Subprocesso invocando `sudo` ou prompt interativo travar o worker indefinidamente sob `sudoers` `use_pty` / `timestamp_timeout=0` ou deixar filhos órfãos após timeout;
  2. Concorrência com `10+` Spores simultâneos gerar `SQLITE_BUSY`, vazamento de descritores, corrida em `TemporaryDirectory` ou alteração de `confianca_media` inconsistente;
  3. Qualquer caminho de rede/IPC tentar IPv6 sem fallback, abrir socket DNS cru `53`/`853` ou criar arquivo/socket em caminho fixo de `/tmp` sob `fs.protected_regular=2`/`fs.protected_fifos=2`;
  4. Qualquer regressão na validação fail-closed `HMAC` / `GetProcessTimes` / `ADR-001..ADR-004` da suíte Win32 existente.

---

## 3. Escopo Real no Código Atual (Âncoras de Repositório)

- **Módulos diretamente relacionados (caminhos exatos):**
  - `Core/escudo_simplex.py` (`ESPACO_ACOES_COMUM`, `DiagnosticoBootCapacidades`, `EscudoSimplexRTA`)
  - `Core/intelligence_gatherer.py` (`IntelligenceGatherer.analisar_alvo`, fallback não-Windows `#L222-L230`)
  - `Core/sqlite_gateway.py` (`GerenciadorSQLiteWAL`, `checkpoint_passivo`, `fechar`)
  - `Core/skill_registry.py` (`SkillRegistry`)
  - `Core/epigenetica_updater.py` (`EpigeneticaUpdater`, `ClassificacaoCausaEpigenetica`)
  - `Core/ollama_adapter.py` (`OllamaAdapter`)
  - `Spores/rede_micelial_tcp.py` (`_tcp_loopback_disponivel`, `NoServidorTCP`, `ClienteSporeTCP`)
  - `Spores/spore_chassis.py` (`SporeChassis`)
  - `mother.py` (`MotherMind.__init__`, `inicializar_ciclo_operacional`, `orquestrar_missao_triade`, `deliberar_em_linguagem_natural`)
  - `main.py` (`CodigoSaidaCLI`, `construir_parser`, `main`) e referência histórica `acompanhar_missao.py`
  - Novos módulos a planejar no ciclo (nomes finais congelados no Chat 4): motor de políticas (`Core/policy_engine.py`), executor/aprendiz CLI (`Core/terminal_harness.py` / `Skills/`), scheduler de enxame vivo (`Core/colonia_viva.py`).

- **Alvos de execução e ambiente real (Regra 14):**
  - **Windows 11 x64:** `CPython 3.15.0`, SQLite `3.53.4` WAL, mitigações Win32 (`ACG`/`CFG`) preservadas integralmente.
  - **Linux Kali VM & Arch Linux Hardened (especificação real confirmada pelo operador):**
    - Kernel LSMs: `lsm=landlock,lockdown,yama,integrity,apparmor,bpf`, `lockdown=integrity`, `module.sig_enforce=1`, `debugfs=off`, `vsyscall=none`.
    - `/tmp` e `/dev/shm`: `fs.protected_regular=2`, `fs.protected_fifos=2`, `fs.protected_hardlinks=1`, `fs.protected_symlinks=1` (**proibido reutilizar paths fixos em `/tmp`**; usar `tempfile` ou diretório privado com `umask 0077`).
    - Kernel/Sysctl: `kernel.io_uring_disabled=2` (fallback obrigatório em `epoll`/threads), `kernel.yama.ptrace_scope=1`, `kernel.unprivileged_bpf_disabled=1`, `vm.unprivileged_userfaultfd=0`, `fs.suid_dumpable=0` e core dumps desabilitados (`ulimit -c 0`).
    - Rede/DNS/Firewall (`nftables` + `dnscrypt-proxy`): **IPv6 desabilitado** (`ipv6.method=disabled` + `meta nfproto ipv6 drop`) — toda comunicação deve usar **IPv4 explícito (`AF_INET` / `127.0.0.1`)**; DNS direto nas portas `53/853` dropado (`DNS_LEAK_DROP`, usar `socket.getaddrinfo` via resolver do sistema `127.0.0.1`); `nftables` `input: policy drop` (liberando `lo`, `tun0`, `established,related`) e `output` dependente de perfil (`offsec` / `strict` TCP 22,80,443 / `tor`).
    - Runtime Python & Daemon: `PEP 668` (execução estrita em `venv`, nunca `pip install` global), `umask 0077`, `sudoers` com `timestamp_timeout=0` + `use_pty` (falhar rápido sem travar PTY), e `Ollama` em `http://127.0.0.1:11434` com `ProtectSystem=strict` e `PrivateDevices=yes`.

---

## 4. Perguntas Formais para o Pesquisador Científico (Chat 2)

1. **Arquitetura Cross-Platform do `EscudoSimplexRTA` & Desacoplamento de Políticas (`PolicyEngine`):** Quais padrões formais (*Policy Decision Point / Policy Enforcement Point* — NIST SP 800-207 / XACML simplificado; Simplex Multi-Domínio) separam limpa e modularmente (a) invariantes imutáveis de integridade do chassi/recursos (HMAC, limpeza de FDs, prevenção de deadlock WAL) de (b) políticas operacionais mutáveis/removíveis sob CRUD do operador (escopo CIDR/porta, `max_spores`, rate-limit, allow/block de ferramentas), sem quebrar a arbitragem bicameral existente para Win32?
2. **Execução Confiável de Processos & Terminal (`TerminalToolHarness`) sob Arch Linux Hardened + Kali + Windows:** Quais primitivas POSIX (`subprocess.Popen` com `start_new_session=True`, `os.killpg`, `stdin=subprocess.DEVNULL`, leitura não-bloqueante de pipes via `selectors`/`epoll` sem `io_uring`, sinais negativos `-SIGSEGV`/`-SIGKILL` com core dump desabilitado, criação segura de arquivos/sockets privados sob `fs.protected_*=2` e `umask 0077`) e Win32 (`CREATE_NEW_PROCESS_GROUP`, Job Objects / encerramento em árvore) garantem zero travamentos (`sudo use_pty`), zero processos órfãos e detecção precisa de falhas de ambiente?
3. **Aprendizado Estruturado de Ferramentas CLI & Classificação Causal de Erros:** Quais modelos formais de agentes orientados a ferramentas (introspecção de ajuda/manpages + execução orientada a erros *OODA/ReAct* com memória episódica/epigenética; taxonomia de códigos de saída POSIX `errno`/sysexits e erros de protocolo/HTTP) permitem ao HIVEMIND aprender flags e corrigir falhas de invocação de CLI arbitrárias cadastradas pelo operador, funcionando tanto com LLM local (`Ollama` em `127.0.0.1:11434`) quanto com classificador determinístico offline?
4. **Orquestração Contínua Limitada (`max_spores`), Portabilidade WAL e Console Interativo (`main.py shell`):** Quais algoritmos de *bounded worker pool* com *backpressure*, contenção/Circuit Breaker por alvo e persistência de fila em SQLite WAL suportam 5–10+ Spores concorrentes sem `SQLITE_BUSY`, mantendo o arquivo `.db` portável após `PRAGMA wal_checkpoint(TRUNCATE)` entre Windows e Linux e permitindo controle interativo ao vivo (`main.py shell` multiplataforma) sem race condition com o pool em execução?

---

## 5. Restrições Inegociáveis

- Aplicar estritamente a **Hierarquia de Evidências (Tiers 1–3)** e a **Consulta Direcionada à Biblioteca de Skills (`../.agents/skills/`, 1 a 3 `SKILL.md` por cadeira)** definidas em `docs/pipeline/PROTOCOLO.md`.
- Respeitar integralmente as 14 Regras (incluindo Adendos Multiplataforma Linux Hardened e Chassi Desacoplado na Regra 14, Zero Mocks na Regra 1 + Adendo, e Zero Código Pronto em `01_pesquisa.md` na Regra 12) e `AGENTS.md` (Air-Gap Git local).
- **Foco estrito (o que NÃO fazer neste ciclo):**
  - NÃO desenvolver exploits ofensivos, ferramentas de DDoS, kits de engenharia social ou implantes/C2;
  - NÃO implementar ainda motores de assimilação nativa/injeção no kernel Linux (`ptrace`/`LD_PRELOAD`/eBPF — fica para ciclo dedicado futuro respeitando `yama.ptrace_scope=1` e `unprivileged_bpf_disabled=1`);
  - NÃO alterar o subsistema visual `Pet/` (reservado para o ciclo de guarda defensiva contínua após estabilizar a colônia viva).
