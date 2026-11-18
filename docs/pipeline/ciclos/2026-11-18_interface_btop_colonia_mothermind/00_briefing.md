---
cycle_id: "2026-11-18_interface_btop_colonia_mothermind"
stage: "00_briefing"
author_role: "Chat 1 - Co-PI & Arquiteto Holístico"
status: "READY_FOR_RESEARCH"
based_on:
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - ".ufu_project_rules.md"
  - "main.py"
  - "mother.py"
  - "acompanhar_missao.py"
  - "Core/colonia_viva.py"
  - "Core/telemetria_stream.py"
  - "Core/escudo_simplex.py"
  - "Core/policy_engine.py"
  - "Core/terminal_harness.py"
  - "Core/sqlite_gateway.py"
  - "Core/ollama_adapter.py"
  - "Core/skill_registry.py"
  - "Spores/motor_aprendizado_cli.py"
  - "Pet/pet_terminal.py"
updated_at: "2026-11-18T17:28:00-03:00"
---

# Briefing de Pesquisa & Arquitetura — `Cockpit TUI Estilo btop++, Monitor Silencioso em RAM e Mini-Terminal Soberano da MotherMind`

- **Ciclo:** `004 — Cockpit TUI (Vantablack / Roxo Meia-Noite / Vermelho Carmesim) + Monitor de Sporos + MotherMind Soberana`
- **Fase inicial:** Fase 1 (Pesquisa Científica — Chat 2)
- **Aberto em:** `2026-11-18`
- **Branch / Base verificada:** `work/ufu-development` (`ad65cbc`, tag `milestone/2026-11-18_colonia_viva_linux_tools_policy`)
- **Aguardando:** Chat 2 (Pesquisador) responder formalmente às perguntas da Seção 4 em `01_pesquisa.md`.

---

## 1. O Problema e os Objetivos

Após o fechamento do **Ciclo 003 (`ADR-006`)**, o **HIVEMIND** já opera com `OrquestradorColoniaViva` multi-worker (`POSIX` + `Windows x64`), `TerminalToolHarness` com políticas CRUD persistentes em `SQLite WAL`, `PolicyEngine` agnóstico a ferramentas e `OllamaAdapter` local em `127.0.0.1:11434`. Contudo, a observabilidade e o controle humano ainda dependem de fluxos lineares de stdout no mesmo terminal de trabalho do operador (`acompanhar_missao.py` e `main.py shell`), gerando três limitações operacionais críticas:

1. **Disputa de Terminal & Ausência de Cockpit Dedicado (Arch + Hyprland / Windows Terminal):** No fluxo de trabalho multi-tela do operador (ex.: Hyprland com Workspace 1 dedicado ao terminal interativo CLI e Workspace 2 dedicado ao painel da colônia), não existe uma interface TUI de tela cheia de alta densidade (padrão visual/ergonômico de `btop++`) que permita acompanhar continuamente a saúde da colônia e conversar com a `MotherMind` sem poluir o terminal principal nem depender de stacks gráficos pesados (`PyQt6`/`Tkinter`), preservando portabilidade via SSH e `PEP 668`.
2. **Cegueira Parcial por Slot de Sporo & Risco de Ruído Operacional:** Atualmente `OrquestradorColoniaViva.obter_telemetria()` expõe contadores agregados (`workers_ocupados`, `concluidas`, `falhas`, estado de circuit breakers), mas não expõe em RAM o estado individual por slot de Sporo (`EXECUTANDO`, `DORMINDO`, `PAUSADO`, ferramenta atual, alvo, duração, confiança posterior `SPRT`, paranoia da colônia e histerese `HAC`). Além disso, consultar o banco `hivemind.db` de forma ingênua entre dois processos (Workspace 1 + Workspace 2) pode causar contenção `SQLITE_BUSY` durante `db checkpoint` (`busy=1`), enquanto telemetria mal projetada jamais pode gerar tráfego de rede extra que comprometa o sigilo da colônia.
3. **Execução Cega vs. Soberania Baseada em Confiança na MotherMind:** `MotherMind.deliberar_em_linguagem_natural()` realiza hoje apenas uma consulta síncrona bloqueante (`timeout=1.5s`) somente-leitura, sem motor híbrido de pré-testes passivos, sem trava de confiança sobre o modelo de aprendizado/paranoia/`EscudoSimplexRTA`, e sem protocolo de pausa explicativa com opções numeradas (`(Recomendado)`) antes de executar instruções ambíguas ou de baixa confiança.

### Objetivos Concretos do Ciclo 004

- **O1 — Cockpit TUI Truecolor 24-bit + Unicode Braille (Zero Dependências Externas):** Construir módulo TUI nativo em stdlib Python acessível via `main.py ui` (e alias `monitor`), com paleta estrita em 3 cores centrais homenageando a tríade:
  - **Vantablack (`Nythral`):** fundo profundo `#050508` / `#08070d`;
  - **Roxo Meia-Noite (`Yuki`):** `#140a24`, `#4c1d95`, `#7e22ce`, `#d8b4fe` para molduras box-drawing limpas, títulos, gráficos temporais em caracteres Unicode Braille e telemetria de slots;
  - **Vermelho Carmesim (`MotherMind`):** `#7f1d1d`, `#dc2626`, `#f87171` para cabeçalho/console da Mother, alertas críticos (`CB-ABERTO`, `VETO`, `HAC`, picos de paranoia) e indicadores de execução ativa.
- **O2 — Double-Buffering, Ergonomia btop++ & Restauração Garantida:** Renderização diferencial/bufferizada livre de flicker (`\033[?1049h` alt-screen, ocultação/restauração de cursor, suporte `ENABLE_VIRTUAL_TERMINAL_PROCESSING` / `ENABLE_VIRTUAL_TERMINAL_INPUT` no Windows, `termios`/`tty`/`select`/`SIGWINCH` no Linux, mouse SGR `1006` opcional com fallback de teclado total), com bloco `try/finally` e handlers garantindo restauração completa do terminal mesmo em exceções ou `Ctrl+C`.
- **O3 — Monitor Silencioso de Sporos em RAM + Sincronização Híbrida WAL `?mode=ro`:**
  - Telemetria granular **por slot de Sporo** mantida exclusivamente em **RAM local** (`0` pacotes de rede adicionais), expondo contagem de vivos vs. dormindo (`DORMINDO` / `EXECUTANDO` / `PAUSADO`), ferramenta/alvo em curso, latência/duração, confiança posterior (`SPRT`), paranoia da colônia, estado `HAC` e Circuit Breakers.
  - Sincronização com comandos externos executados pelo operador no Workspace 1 via **polling efêmero `?mode=ro`** sobre `hivemind.db` (ex.: `PRAGMA data_version`), fechando imediatamente o descritor entre ticks para nunca bloquear `main.py db checkpoint` (`busy=1`).
- **O4 — Mini-Terminal Soberano da MotherMind (Misto `/comando` + Linguagem Natural com Confiança):**
  - Entrada interativa assíncrona em thread worker dedicada (jamais congelando o FPS da TUI durante inferência no Ollama `127.0.0.1:11434`).
  - Aceita comandos diretos (`/status`, `/spores`, `/policy`, `/exec`, etc.) e linguagem natural.
  - **Nunca obedece cegamente:** toda instrução passa por pré-testes passivos/locais (`PolicyEngine.avaliar`, `ToolRegistry` / disponibilidade de binário, estado de confiança posterior, `EscudoSimplexRTA`, paranoia/`HAC`). Se a confiança for alta e não houver ambiguidade nem veto, executa; caso contrário, **retém a ação**, explica quantitativamente **por que** não agiu e apresenta **opções numeradas** marcando `(Recomendado)` para decisão do operador.

---

## 2. Hipóteses Falseáveis & Critérios de Refutação

Cada hipótese abaixo deve ser tratada como refutada se qualquer critério objetivo de falha ocorrer durante pesquisa, design ou testes reais:

- **H1 (Fidelidade Visual & Limpeza de Terminal Multiplataforma):** É possível renderizar um cockpit denso com box-drawing, gráficos Braille e paleta exata Truecolor 24-bit (`#050508` / `#4c1d95`-`#d8b4fe` / `#dc2626`-`#f87171`) usando exclusivamente stdlib (`termios`/`select`/`SIGWINCH` no Linux e Win32 Console VT/Input API/`msvcrt` no Windows), sem bibliotecas de terceiros (`textual`, `rich`, `PyQt6`, `tkinter`, `curses`).
  - *Critério de refutação:* flicker perceptível por reescrita integral sem controle de cursor, dependência externa fora da stdlib (impedindo `PEP 668`), corrupção de caracteres em redimensionamento, ou falha em restaurar modo canônico/cursor/alt-screen após `SIGINT`, `SIGTERM` ou exceção não tratada.
- **H2 (Zero Contenção WAL entre Cockpit Workspace 2 e CLI Workspace 1):** Polling efêmero em modo somente-leitura (`file:...?mode=ro`, fechamento imediato por tick) detecta mutações de política, tool runs e snapshots produzidos por outro terminal sem causar `SQLITE_BUSY` nem impedir `PRAGMA wal_checkpoint(TRUNCATE)`.
  - *Critério de refutação:* ocorrência de `busy=1` em `GerenciadorSQLiteWAL.checkpoint_truncar()`, `OperationalError: database is locked`, ou perda silenciosa de atualização de estado após escrita em processo concorrente real.
- **H3 (Silêncio de Rede & Granularidade em RAM):** Estender `OrquestradorColoniaViva` e `TelemetriaStream` para manter snapshots atômicos por slot de Sporo em memória local permite inspecionar vivos, dormindo, ferramenta/alvo, confiança e paranoia sem emitir qualquer pacote de rede adicional nem degradar a vazão dos workers.
  - *Critério de refutação:* emissão de qualquer tráfego de socket/rede fora do comando legítimo da ferramenta/Ollama, condição de corrida em leitura simultânea de slots (ex.: `RuntimeError: dictionary changed size during iteration`), ou bloqueio de worker por lock de UI.
- **H4 (Não-Bloqueio de FPS & Soberania com Confiança da MotherMind):** Executar o pipeline de pré-testes + `OllamaAdapter` + despacho em thread worker isolada mantém o loop de renderização responsivo mesmo com Ollama lento ou indisponível, e garante que solicitações ambíguas ou abaixo do limiar de confiança/risco retornem diagnóstico explicativo + escolhas numeradas com `(Recomendado)` em vez de execução cega.
  - *Critério de refutação:* congelamento do loop TUI (> 100 ms entre frames/inputs durante geração Ollama), execução automática quando `EscudoSimplexRTA`/confiança/política indica baixa confiança ou veto, ou introdução de mocks/stubs falsos para simular decisão da Mother.

---

## 3. Inventário de Código, Restrições e Âncoras Verificadas

### Âncoras Existentes Verificadas no Repositório

| Arquivo / Âncora | Papel Atual Relevante para o Ciclo 004 |
| :--- | :--- |
| `Core/colonia_viva.py` (`OrquestradorColoniaViva`, `TelemetriaColonia`, `EstadoColonia`, `_worker_loop`, `_executar_envelope`, `obter_telemetria`, `enviar_comando_controle`) | Orquestrador paralelo em RAM com `CircuitBreaker` e controle (`PAUSAR`/`RETOMAR`/`PARAR`); ainda não expõe telemetria granular por slot (`DORMINDO`/`EXECUTANDO`/alvo/ferramenta/confiança/paranoia). |
| `Core/telemetria_stream.py#L25-L100` (`TelemetriaStream`, `NivelTelemetria`, `EventoTelemetria`) | Barramento thread-safe com `queue.Queue` e `_historico_eventos` protegido por `_lock_historico`; atualmente imprime linhas ANSI direto em `stdout`, conflitando com TUI em alt-screen se não for redirecionado para buffer da interface. |
| `Core/escudo_simplex.py` (`EscudoSimplexRTA`, `DecisaoEscudo`, `AdaptadorEspacoBicameral`) | Árbitro matemático/estatístico (`D_JS`, barreiras de confiança/paranoia e segurança RTA) que deve alimentar o gate soberano da MotherMind. |
| `Core/policy_engine.py` (`PolicyEngine`, `ConfigColoniaViva`, `RegraPolitica`, `DecisaoPolitica`) | Motor CRUD agnóstico de regras e políticas persistidas em `SQLite WAL`; fornece decisão prévia sem travas hardcoded. |
| `Core/terminal_harness.py` (`TerminalToolHarness`, `FichaFerramentaCLI`, `ResultadoExecucaoTerminal`) | Executor real de binários CLI cross-platform (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` no Win32, `setsid`/PGID no POSIX), `parsear_help` e limpeza de processos. |
| `Core/sqlite_gateway.py` (`GerenciadorSQLiteWAL`, `checkpoint_truncar`, `gerar_snapshot_portatil`) | Gateway WAL multiplataforma; exige fechamento limpo de leitores para `checkpoint_truncar()` retornar `busy=0`. |
| `Core/ollama_adapter.py` (`OllamaAdapter`) | Cliente HTTP loopback exclusivo para `127.0.0.1:11434`. |
| `Pet/pet_terminal.py#L34-L68` (`habilitar_ansi_windows`, `verificar_suporte_truecolor`) | Referência existente de ativação de VT ANSI 24-bit no Windows (`SetConsoleMode`). Não alterar o pacote `Pet/`. |
| `mother.py#L1777`, `mother.py#L2222`, `mother.py#L2646` (`MotherMind.deliberar_em_linguagem_natural`, `inicializar_ciclo_operacional`, `orquestrar_missao_ferramenta`, `fechar`) | Núcleo da `MotherMind`; `deliberar_em_linguagem_natural` precisa evoluir (ou ganhar método soberano dedicado sem `except ...: pass`) para suportar pré-testes, limiar de confiança e retorno com opções `(Recomendado)`. |
| `main.py` (`construir_parser`, `_cmd_shell`, `CodigoSaidaCLI`) | Ponto de entrada CLI onde residirão `main.py ui` / `monitor` e integração de saída limpa. |
| `acompanhar_missao.py` | Console legado orientado a linha baseado em `TelemetriaStream`; referência histórica (manter compatibilidade se importado ou preservado). |
| `Core/skill_registry.py`, `Spores/motor_aprendizado_cli.py` | Contêm apenas 12 skills canônicas e demo de 2 passos; **não** constituem ainda um planejador tático autônomo de Red Team (escopo do Ciclo 005). |

### Restrições Críticas de Ambiente (Dual-OS: Windows 11 + Arch Linux Hardened)

- **Arch Linux + Hyprland:** terminais Wayland (`kitty`, `alacritty`, `foot`) + eventual sessão SSH; **`PEP 668`** ativo (proibida exigência de `pip install` global; TUI 100% stdlib Python); **`umask 0077`** (arquivos criados nascem `0600`/`0700`); **`io_uring_disabled = 2`** (apenas `select`/`poll`/`epoll`); **`yama.ptrace_scope = 1`**; **sem caminhos fixos em `/tmp`** (usar `tempfile.mkdtemp`/`NamedTemporaryFile` ou `$HOME/workspace` devido a `fs.protected_regular=2` / `protected_fifos=2`); **IPv4 estrito (`127.0.0.1:11434`)** (IPv6 dropado no `nftables`, portas 53/853 dropadas fora do `dnscrypt-proxy`).
- **Windows x64:** Windows Terminal / ConHost (`ENABLE_VIRTUAL_TERMINAL_PROCESSING` e `ENABLE_VIRTUAL_TERMINAL_INPUT`), suporte a resize e leitura não-bloqueante de teclado sem vazar estado raw do console ao encerrar.

---

## 4. Perguntas Técnicas ao Pesquisador (Chat 2)

O Pesquisador Científico (Chat 2) deve responder formalmente, com foco em literatura/engenharia verificável (zero achismo), às seguintes perguntas para embasar a Especificação Arquitetural (Chat 3):

1. **Arquitetura TUI Cross-Platform 24-bit Truecolor + Braille em Stdlib Pura (Sem Bloqueio e Sem Vazamento de Raw Mode):**
   Como estruturar um renderer double-buffered com `cell-grid` diferencial (inspirado em `btop++`, evitando reenvio de toda a tela a cada tick), suporte a gráficos Unicode Braille (`U+2800..U+28FF`), paleta exata (`#050508`, `#4c1d95`–`#d8b4fe`, `#dc2626`–`#f87171`), redimensionamento reativo (`SIGWINCH` no POSIX vs. `ReadConsoleInputW`/`WINDOW_BUFFER_SIZE_EVENT` ou polling de tamanho no Win32) e captura não-bloqueante de teclado/mouse SGR (`termios`/`tty` no POSIX vs. Console VT Input no Windows) garantindo restauração atômica mesmo em `SIGINT`/`SIGTERM`/exceções?
2. **Telemetria Granular por Slot de Sporo em RAM + Sincronização WAL `?mode=ro` Sem `SQLITE_BUSY`:**
   Qual a estrutura de sincronização ideal em `OrquestradorColoniaViva` e `TelemetriaStream` para manter snapshot por slot (`EXECUTANDO`, `DORMINDO`, `PAUSADO`, ferramenta, alvo, início/latência, confiança `SPRT`, paranoia, `HAC`, circuit breaker) sem introduzir contenção nem ruído de rede (`0` pacotes extras) e permitindo silenciamento/redirecionamento seguro de `stdout` enquanto a TUI detém o alt-screen? Em paralelo, como estruturar o polling híbrido em `?mode=ro` com `PRAGMA data_version` e fechamento imediato da conexão entre ticks para conviver com gravações e `db checkpoint` executados pelo operador no Workspace 1 sem gerar `busy=1`?
3. **Protocolo de Soberania da MotherMind (Pré-Testes Passivos, Gate de Confiança/Risco e Escolha Estruturada `(Recomendado)`):**
   Como formalizar a máquina de decisão da `MotherMind` no mini-terminal misto (`/comando` + linguagem natural) para que ela: (a) parseie a intenção em thread assíncrona sem travar o UI loop; (b) execute pré-testes passivos determinísticos (política CRUD, disponibilidade real de binário no SO, estado de `CircuitBreaker`, confiança posterior `SPRT`, divergência `D_JS` / `EscudoSimplexRTA`, paranoia/`HAC`); (c) só execute autonomamente quando o score composto atingir limiar elevado sem ambiguidade nem veto; e (d) em caso contrário, retorne justificativa causal transparente com 2–4 opções numeradas marcando `(Recomendado)` para confirmação ou override do operador?
4. **Estratégia Determinística de Testes Reais Zero-Mocks para TUI, Concorrência WAL e Decisão Assíncrona:**
   Como validar de forma determinística e 100% livre de mocks (`Regra 1`): (a) layout, cores Truecolor, curvas Braille, truncamento responsivo e redimensionamento (`cell-grid` inspecionável direto do buffer + PTY real em POSIX / pipes e console event test no Windows); (b) restauração de modo canônico/cursor em encerramento abrupto; (c) concorrência real Workspace 1 (escrita + `checkpoint_truncar()`) x Workspace 2 (`?mode=ro` polling); e (d) comportamento soberano da MotherMind diante de servidor HTTP `127.0.0.1` local real (`http.server`) simulando Ollama ativo, lento e ausente?

---

## 5. Regras Não-Negociáveis do Ciclo

1. **Zero Mocks / Zero Stubs / Zero Fallbacks Silenciosos (`Regra 1` e Adendo `AGENTS.md`):** É terminantemente proibido simular o motor da Mother, fake sockets, `unittest.mock` ou monkeypatching nos testes ou código de produção. Toda validação deve operar contra objetos reais, processos/PTY/pipes reais, `SQLite WAL` real e `http.server` loopback real (`127.0.0.1`). Preservar erros reais no diagnóstico ao operador; zero `except ...: pass` em `mother.py`.
2. **Escopo Estrito — Separação Rígida entre Ciclos 004, 005 e 006:**
   - **Fica NESTE Ciclo (004):** Cockpit TUI Truecolor/Braille, monitor silencioso por slot em RAM, polling efêmero `?mode=ro` de `hivemind.db`, redirecionamento seguro de `TelemetriaStream` para painel TUI e Mini-Terminal Soberano da MotherMind com pré-testes, trava de confiança e opções `(Recomendado)`.
   - **FORA do Ciclo 004 (proibido antecipar implementação):** Planejador Tático Autônomo de Red Team / grafo de kill-chain / correlação automática de CVEs & LinPEAS (**Ciclo 005**) e Sporos Remotos Persistentes entrando e operando dentro de alvos via SSH/FTP/PTY (**Ciclo 006**).
3. **Sem Travas Hardcoded & Prontidão Multiplataforma Real (`AGENTS.md` + `Regra 14`):** Nenhuma regra operacional (alvos, ferramentas, escopo, taxas) pode ser embutida como trava moral ou estática no código. O gate soberano da MotherMind fundamenta-se exclusivamente em **confiança estatística/epistêmica (`SPRT`/`EscudoSimplexRTA`/paranoia), integridade técnica (binários/pré-testes) e regras CRUD atuais do `PolicyEngine`**.
4. **Uso Obrigatório de Skills Locais (`PROTOCOLO.md`):** Os Chats 2, 3 e 4 DEVEM consultar o catálogo de skills do workspace (`../.agents/skills/`) antes de fechar pesquisa, plano e código — em especial skills pertinentes a terminal/shell multiplataforma, design espacial/UI, profiling e testes Python (ex.: `bash-linux`, `powershell-windows`, `windows-shell-reliability`, `design-spatial`, `performance-profiling`, `python-pro`, `python-testing-patterns`), citando explicitamente quais foram consultadas em seus entregáveis.
5. **Air-Gap Git Absoluto (`AGENTS.md`):** Proibida qualquer execução de `git push`, `git remote add`, `gh` ou envio externo. Todo checkpoint, branch e tag permanece estritamente local sob coordenação exclusiva do Chat 7.
6. **Preservação Integral do Pacote `Pet/` e CLI Existente:** Os módulos existentes em `Pet/` (`pet_terminal.py`, `pet_desktop.py`) e os subcomandos já homologados de `main.py` (`tool`, `policy`, `swarm`, `db`, `shell`) não podem sofrer regressão; toda a suíte existente (`152` testes) deve continuar passando junto aos novos testes do Ciclo 004.
