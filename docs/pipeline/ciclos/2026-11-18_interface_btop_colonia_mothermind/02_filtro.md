---
cycle_id: "2026-11-18_interface_btop_colonia_mothermind"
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
  - "Core/colonia_viva.py"
  - "Core/telemetria_stream.py"
  - "Core/policy_engine.py"
  - "Core/terminal_harness.py"
  - "Core/sqlite_gateway.py"
  - "Core/escudo_simplex.py"
  - "Core/intelligence_gatherer.py"
  - "Pet/pet_terminal.py"
  - "mother.py"
  - "main.py"
  - "tests/test_colonia_viva_e2e.py"
  - "tests/test_auditoria_forense_zero_mocks_global.py"
  - "../.agents/skills/falsify/SKILL.md"
  - "../.agents/skills/architecture-review/SKILL.md"
  - "../.agents/skills/windows-shell-reliability/SKILL.md"
updated_at: "2026-11-18T18:15:00-03:00"
---

# Veredito do Filtro Cético & Ancoramento no Código — `Cockpit TUI Estilo btop++, Monitor Silencioso em RAM e Mini-Terminal Soberano da MotherMind`

## 1. Decisão Geral: `PARTIAL`

A arquitetura combinada **A1 + B1 + C1 + D1** de `01_pesquisa.md` sobrevive ao crivo técnico e científico e é **parcialmente viável**: o motor TUI stdlib (`CellGrid` + Braille + Truecolor), a substituição de `PRAGMA data_version` por `os.stat()` + `?mode=ro` efêmero, o vetor `SlotSporeEstado` em RAM e o portão assíncrono de soberania da `MotherMind` com opções `(Recomendado)` são fisicamente sólidos, **mas exigem cortes e correções estruturais obrigatórias** antes da especificação congelada (`03_spec_dag.md`) e validação por PoCs reais:

1. **Bloqueios de ABI de Terminal e Segurança TUI em `A1`:** no Windows com `ENABLE_VIRTUAL_TERMINAL_INPUT` (`0x0200`), chamar `msvcrt.getwch()` ingenuamente após `\x1b` bloqueia em tecla `ESC` isolada, e no POSIX ler `sys.stdin` bufferizado quebra `selectors`; saídas de ferramentas/LLM injetadas na TUI exigem sanitização estrita de sequências ANSI/controle e normalização `NFC` largura-1 (`CellGrid`) além de guarda na última coluna inferior direita (`auto-wrap`). Restauração em `SIGTERM` requer tratador idempotente sem adquirir locks.
2. **Sinal Fictício (`0.0`) e Canal Vazio Detectados no Código Real para `C1`/`D1`:** inspeção direta comprova que `Core/intelligence_gatherer.py#L872` fixa `nivel_paranoia_inicial=0.0` em `analisar_recurso_portatil`, `mother.py#L2646-L2971` não propaga `probabilidade_posterior` (`SPRT`), `divergencia_js` nem `estado_hac` de `EscudoSimplexRTA` no retorno de `orquestrar_missao_ferramenta`, e nem `Core/colonia_viva.py` nem `orquestrar_missao_ferramenta` emitem eventos para `TelemetriaStream`. Sem derivar paranoia real e propagar essas métricas sem quebrar contratos, o painel por slot e o pré-teste $T_4$ seriam cosméticos (**violação das Regras 1 e 9**).
3. **Falha Lógica no Portão Formal $\Phi(x) \land \Psi(x)$ de `D1`:** aplicar $\Phi(x) \land \Psi(x)$ indistintamente bloquearia consultas read-only (`/status`, perguntas diagnósticas); além disso, `Core/escudo_simplex.py#L887-L955` (`_calcular_log_odds_sprt_cli_rede`) produz `P = 0.9206 >= 0.85` em *cold start* mesmo para binário ausente de `tool_registry`, exigindo incorporar `ambiguidade_alvo`, prontidão verificada do binário/gramática `--help` e modo `consumir_cota=False` em `PolicyEngine.avaliar` (`Core/policy_engine.py#L838`).
4. **Fronteira Windows x Arch Linux:** `pty.openpty()`, `termios` e `SIGWINCH` não existem no host atual (Windows 11 x64), impondo separação explícita entre PoCs `[WIN32/MULTI-BANCADA]` e `[LINUX-BANCADA]` (seguindo o padrão estabelecido em `ADR-005`/`ADR-006`). Observa-se ainda que `AGENTS.md` não existe no workspace nem na raiz do repo atual (regras auditadas em `.ufu_project_rules.md` e `PROTOCOLO.md`).

Os candidatos concorrentes **A2, B2, C2 e D2** foram **descartados**. Não há entrada negativa em `ADR_LOG.md` porque `status != REJECTED`.

---

## 2. Triagem Epistêmica das Fontes e Mecanismos

| Item / Candidato de `01_pesquisa.md` | Veredito (`OURO` \| `CONDICIONAL_POC` \| `DESCARTADO`) | Motivo Técnico / Prova de Impossibilidade ou Risco |
| :--- | :--- | :--- |
| Fontes `[E1]`–`[E20]` (`01_pesquisa.md#L48-L67`) | **`OURO`** | Fontes primárias Tier 1 e Tier 2 verificadas (ECMA-48, XTerm `ctlseqs`, Unicode U+2800, Microsoft Console VT, CPython `termios`/`msvcrt`/`pty`, `TIOCGWINSZ`/`SIGWINCH`, SQLite WAL/URI, Wald SPRT, Lin $D_{\text{JS}}$, Parasuraman, Chow, Sha, NIST SP 800-53, Forshaw, BHP, skills locais). Zero Tier 0. |
| Evidências Tier 3 `[E21]`–`[E24]` (`01_pesquisa.md#L68-L71`) | **`CONDICIONAL_POC`** | Marcadas corretamente com `[REQUER_POC_BANCADA]`, com precisão ajustada de âncora (`silencioso` é parâmetro em `mother.py#L191,L208` além do uso em `#L1896`); exigem validação empírica integrada. |
| **Candidato A1 (`CellGrid` differential + Braille `U+2800..U+28FF` + `DECSET 1049/2026` + `TerminalRawGuard`)** | **`CONDICIONAL_POC`** | Arquitetura base sólida e zero dependências externas; requer correção na máquina de estados `ESC`/CSI sem bloqueio de `msvcrt.getwch()`, leitura POSIX não bufferizada via `os.read`, sanitizador anti-ANSI-injection para textos externos e guarda contra *auto-wrap* em `(R-1, C-1)` (`[REQUER_POC_BANCADA]`, `pty` marcado `[LINUX-BANCADA]`). |
| **Candidato A2 (`\033[2J\033[H` integral ou `curses`)** | **`DESCARTADO`** | CPython Windows não embarca `curses` nativamente (`windows-curses` violaria PEP 668 / stdlib-first); redesenho integral causa flicker visível e corrompe edição no prompt. |
| **Candidato B1 (`os.stat` + conexão `?mode=ro` efêmera com marca d'água SQL)** | **`CONDICIONAL_POC`** | Descoberta empírica sobre `PRAGMA data_version` (`[E21]`) é **`OURO`**; implementação exige incluir `tool_registry` em $W_{\text{db}}$, tolerar `FileNotFoundError` em `.db-wal` truncado/ausente, checar `sqlite_master` em bancos vazios, ignorar tick transiente em `OperationalError` sem vazar `conn_ro` e validar `checkpoint_truncar(estrito=True)` sem `busy=1` (`[REQUER_POC_BANCADA]`). |
| **Candidato B2 (`?mode=ro` persistente + `PRAGMA data_version` ou escrita de heartbeats em SQLite)** | **`DESCARTADO`** | Mantém read-marks no `-shm` causando `busy=1` / `RuntimeError` em `Core/sqlite_gateway.py#L134-L152` ou satura `BEGIN IMMEDIATE` / infla `-wal` (`[E7]`, `[E21]`). |
| **Candidato C1 (`SlotSporeEstado` por slot em RAM + modo TUI em `TelemetriaStream`)** | **`CONDICIONAL_POC`** | Rastreamento em RAM com `0` pacotes de rede (`[E16]`, `[E18]`) é válido, mas exige suprir dois vácuos reais no código: conectar `TelemetriaStream` a `OrquestradorColoniaViva`/`orquestrar_missao_ferramenta`, derivar `paranoia` real (superando `0.0` fixo em `Core/intelligence_gatherer.py#L872`), propagar `confianca_sprt`/`estado_hac` por slot e tratar encolhimento dinâmico em `redimensionar_pool` (`[REQUER_POC_BANCADA]`). |
| **Candidato C2 (hijack global de `sys.stdout` ou heartbeat em rede)** | **`DESCARTADO`** | `io.StringIO` em `sys.stdout` gera corrida com a própria escrita ANSI da TUI; pacotes extras de rede violam `H3` e comprometem furtividade (`[E18]`). |
| **Candidato D1 (Mini-Terminal Assíncrono + 4 Pré-Testes Passivos + Portão Chow-Simplex `(Recomendado)`)** | **`CONDICIONAL_POC`** | Sólido em `[E11]`/`[E12]`, porém exige separar fluxos read-only vs ativos antes de aplicar $\Phi \land \Psi$, recalibrar $C$ para não aprovar binário ausente de `tool_registry` (`0.9206 >= 0.85` em `_calcular_log_odds_sprt_cli_rede`), adicionar `consumir_cota=False` em `PolicyEngine.avaliar` (`#L838`), e impedir bypass de `shell=False`/anti-injection na escolha de override (`[REQUER_POC_BANCADA]`). |
| **Candidato D2 (chatbot somente texto ou auto-execução LLM sem pré-testes)** | **`DESCARTADO`** | Não governa `OrquestradorColoniaViva` nem aplica mediação `PolicyEngine`/`EscudoSimplexRTA`/`SI-10`, violando `ADR-001` e `[E12]`/`[E14]`. |

### Detalhamento do que foi DESCARTADO (Metáforas Vazias, Tier 0/3 sem Lastro ou Incompatíveis com o SO)
- **Polling por `PRAGMA data_version` em conexões `?mode=ro` efêmeras (`00_briefing.md#L53`, refutado em `[E21]`):** Comprovadamente retorna constante `2` em toda nova conexão aberta no `SQLite 3.53.4`, gerando falsa detecção estática (*cegueira de atualizações externas*).
- **Qualquer dependência TUI externa (`curses`, `windows-curses`, `rich`, `textual`) e redesenho integral (`\033[2J\033[H`):** Incompatível com stdlib-first Windows/Arch (`PEP 668`) e causa flicker inaceitável sobre alt-screen/SSH.
- **Reaproveitamento ingênuo de `msvcrt.getwch()` síncrono após `\x1b` ou `sys.stdin.read()` em POSIX:** Leitura bloqueante após `\x1b` trava ao pressionar `ESC`, e buffering interno do `TextIOWrapper` dessincroniza `selectors`.
- **Telemetria `paranoia` / `confianca_sprt` fixa/placeholder e leitura passiva mutando `_consumir_rate_limit`:** Exibir `paranoia = 0.0` constante de `analisar_recurso_portatil` em `SlotSporeEstado` e debitar rate-limit no pré-teste $T_1$ constituiriam respectivamente teatro cosmético (Regra 9) e regressão funcional (`2x` consumo de cota).
- **Antecipação de escopo dos Ciclos 005/006 e edição de `Pet/`:** Qualquer grafo autônomo de kill-chain Red Team, correlação CVE/LinPEAS, agentes remotos SSH/FTP ou modificação/importação reversa de `Pet/` (`Pet/pet_terminal.py` já importa `Core.ollama_adapter`) fica estritamente cortado.

---

## 3. Ancoramento na Base de Código Real do HIVEMIND

*Inspeção direta realizada nos arquivos reais do repositório (baseline pós-`ADR-006`):*

- **Pontos de acoplamento confirmados:**
  - `Core/colonia_viva.py#L76-L88,L115-L165,L208-L274,L333-L439,L697-L723`: `_worker_loop(self, slot: int)` (`#L409`) já conhece `slot`, e `_ajustar_workers_locked` (`#L208`) cria/encerra threads dinamicamente via `slot in range(self._max_spores)`; acoplar `SlotSporeEstado` imutável em `_slots_estado[slot]` no `_worker_loop` / `_executar_envelope(env, slot=slot)` e expor `slots_spores` em `TelemetriaColonia` (`#L76`), além de aceitar `telemetria: Optional[TelemetriaStream]`.
  - `Core/telemetria_stream.py#L60-L207`: `_worker_exibicao()` imprime em `stdout` quando `self.mostrar_no_terminal` é verdadeiro (`#L159-L160`), `iniciar()` cria `_worker_stdin()` lendo `sys.stdin.readline()` (`#L138-L144,L175`) e `_historico_eventos` (`#L79`) cresce sem teto. Âncora exata para `configurar_modo_tui(ativo: bool)`, `deque(maxlen=500)` e drenagem limpa de eventos estruturados para a TUI.
  - `Core/policy_engine.py#L134-L211,L718-L908`: define o esquema real (`policy_rules.atualizado_em`, `colony_runtime_config.atualizado_em`, `policy_audit_log.id`) e `avaliar()` com `_consumir_rate_limit` nas linhas `#L744,L838`. Adicionar parâmetro opcional `consumir_cota: bool = True` para viabilizar pré-teste $T_1$ passivo idempotente sem quebrar nenhum chamador existente.
  - `Core/terminal_harness.py#L69-L98,L298-L335,L986-L1162`: define `tool_registry` (`atualizado_em`, `caminho_resolvido`, `flags_descobertas_json`), `tool_learn_memory` (`id`), `FichaFerramentaCLI` e `validar_argumentos_anti_injection` (`#L1134`) usados pelo pré-teste $T_2$.
  - `Core/escudo_simplex.py#L38-L62,L619-L683,L776-L1286` e `Core/intelligence_gatherer.py#L828-L875`: `_calcular_log_odds_sprt_cli_rede` (`#L887-L955`), `avaliar_e_emitir_token` (`#L957-L1286`) e `analisar_recurso_portatil` (`#L872`, onde `nivel_paranoia_inicial=0.0` hoje). Pontos reais para calcular paranoia não-cosmética (a partir de anticorpos hostis em `epigenetica`, circuit breakers e `modo_contingencia_hac`) e propagar telemetria de decisão (`probabilidade_posterior`, `divergencia_js`, `estado_hac`) até os slots e ao portão $T_4$.
  - `Core/sqlite_gateway.py#L95-L210`: `executar_leitura` (`?mode=ro` com fechamento em `finally`), `checkpoint_truncar(estrito=True)` (`#L134-L152`) e `gerar_snapshot_portatil` (`#L154-L200`). O observador da TUI em processo externo deve replicar o padrão efêmero `?mode=ro` (com `timeout` curto e `conn.close()` em `finally`) somado ao pré-filtro `os.stat()` e marca d'água SQL multi-tabela (usando `COUNT(*)` / `SUM(risco_aprendido)` em `epigenetica`, conforme `mother.py#L307-L311`, além de `MAX(atualizado_em)` / `MAX(id)` em `tool_registry`, `tool_learn_memory`, `policy_rules`, `colony_runtime_config`, `policy_audit_log` e `historico_llm_inferencia`).
  - `mother.py#L188-L270,L1777-L1880,L2646-L2975`: `MotherMind.__init__` (`silencioso`, `_colonia_viva`), `deliberar_em_linguagem_natural` (`#L1777`, bloqueante em `127.0.0.1:11434` com `timeout=1.5`) e `orquestrar_missao_ferramenta` (`#L2646`) — ponto para acoplar a camada soberana assíncrona (`processar_interacao_soberana` / `DeliberacaoPendente`), emissão de eventos para `TelemetriaStream` e propagação da última decisão do escudo.
  - `main.py#L523-L685,L1088-L1252,L1418-L1510`: expõe `_tokenizar_linha_shell`, `_executar_policy_com_engine`, `_executar_db_acao` e `construir_parser` onde residirão `ui` e alias `monitor`.
  - `Pet/pet_terminal.py#L34-L67`: referência preservada apenas para padrão Win32 `SetConsoleMode(0x0004)`; `Core/tui_colonia.py` não deve importar `Pet/` (evitando acoplamento circular com `Pet/pet_terminal.py#L31`).

- **Conflitos ou duplicações evitadas:**
  - Reaproveitar `_tokenizar_linha_shell` e os despachantes reais de `policy` / `tool` / `db` / `OrquestradorColoniaViva.enviar_comando_controle` já existentes em `main.py` dentro dos comandos `/...` do Mini-Terminal em vez de escrever um segundo parser paralelo divergente.
  - Reaproveitar `EstadoColonia` / `_EstadoCircuitBreaker` em `Core/colonia_viva.py` e `TelemetriaStream` em `Core/telemetria_stream.py` em vez de criar segundo barramento de eventos paralelo.
  - Manter `acompanhar_missao.py` intacto (compatibilidade com fluxo linear legado) sem forçar a TUI a herdar `print()` bloqueante dele.

- **Invariantes existentes que não podem ser quebrados:**
  - **Auditoria AST Global Zero-Mocks (`tests/test_auditoria_forense_zero_mocks_global.py#L39-L204`):** proibido `unittest.mock`/`mock`/`@patch`, classes iniciando por `Mock`, `Fake`, `Dummy` ou `Stub` (`#L59,L112`) ou métodos `test_*` sem asserção real. Servidor de teste para Ollama deve ser `http.server.ThreadingHTTPServer` real em `127.0.0.1:0` com nome próprio sem prefixo proibido.
  - **Contratos existentes da suíte (`152` testes descobertos, `ADR-006`) e `Pet/` intocado:** assinatura pública e retorno `ResultadoExecucaoTerminal` de `MotherMind.orquestrar_missao_ferramenta` e `PolicyEngine.avaliar()` com comportamento padrão preservado (`consumir_cota=True` default).
  - **Hierarquia rígida de locks & silêncio de rede:** em `Core/colonia_viva.py`, jamais segurar `self._lock` chamando `_mother._state_lock`, SQLite, subprocessos ou sockets; atualizações em `_slots_estado` devem ser trocas $O(1)$ de dataclasses imutáveis; nenhuma leitura de slot ou polling TUI pode gerar pacotes de rede (`H3`).
  - **Regra 14 (Zero Travas Hardcoded):** `PolicyEngine` continua aceitando `0` regras ativas sem bloqueio oculto; quando não houver regra impeditiva nem risco/ambiguidade detectados pelos pré-testes, a MotherMind não inventa recusa moral arbitrária.

---

## 4. Pré-Requisitos Empíricos Obrigatórios antes do Congelamento (se `CONDICIONAL_POC`)

> [!IMPORTANT]
> Itens `[LINUX-BANCADA]` dependem de `pty`/`termios`/`SIGWINCH`/`POSIX TTY` ausentes no Windows 11 x64 atual e devem ser registrados como suíte condicional obrigatória para execução no host Linux (Arch Hardened / Kali) antes de homologar produção Linux. Itens `[WIN32/MULTI-BANCADA]` devem ser executados e aprovados localmente nesta estação antes da auditoria final do Chat 6.

- [ ] **`[WIN32/MULTI-BANCADA]` Motor `CellGrid`, Braille, Sanitização e Console VT:** Verificar em execução real sem mocks (`--headless-frames` + inspeção direta de `CellGrid`) geometrias `80x24`, `120x40` e `160x50`, plotagem Unicode Braille (`0x2800..0x28FF`), estabilidade de *diff* diferencial no 2º quadro, neutralização de ANSI/controle externo antes do grid, preservação de escrita segura na borda inferior direita e desativação/restauração de `ENABLE_QUICK_EDIT_MODE` (`0x0040`) / modos originais no Windows Console quando anexo a console real.
- [ ] **`[WIN32/MULTI-BANCADA]` Concorrência Híbrida `?mode=ro` vs `checkpoint_truncar(estrito=True)`:** Executar ciclo contínuo com processos/threads gravando em `PolicyEngine`, `tool_registry` e `epigenetica` enquanto o observador híbrido (`os.stat` + SQL watermark incluindo `.db-wal` ausente) executa polling `?mode=ro` efêmero e `checkpoint_truncar(estrito=True)` confirma `busy == 0` e `log == checkpointed` sem `SQLITE_BUSY` nem perda de atualizações.
- [ ] **`[WIN32/MULTI-BANCADA]` Telemetria Viva por Slot, `TelemetriaStream` e Silêncio de Rede:** Validar `OrquestradorColoniaViva` com múltiplos workers executando tarefas reais e `redimensionar_pool` dinâmico, comprovando estados reais (`DORMINDO`/`EXECUTANDO`/`PAUSADO`/`ENCERRADO`), `paranoia` derivada não fictícia, `confianca_sprt`, silêncio de `stdout`/`_worker_stdin` em `TelemetriaStream.configurar_modo_tui(True)`, ring buffer limitado e `0` conexões de rede extras fora da ferramenta/Ollama.
- [ ] **`[WIN32/MULTI-BANCADA]` Portão Soberano Assíncrono contra `ThreadingHTTPServer` Real (`127.0.0.1:0`):** Testar sem bloqueio do loop de UI (> 20 FPS equivalentes com Ollama local lento em thread dedicada): (a) dry-run $T_1$ sem debitar cota de `_consumir_rate_limit`; (b) despacho autônomo em comando claro permitido; (c) retenção com diagnóstico causal + opções `1..N` (`1. (Recomendado)`) diante de alvo ambíguo, binário ausente de `tool_registry`, regra `DENY` ou paranoia/`HAC` ativa, seguido de resolução ao selecionar `"1"`; (d) preservação de `152+` testes existentes e zero regressão em `Pet/`.
- [ ] **`[LINUX-BANCADA]` TTY Raw Mode, `ESC`/CSI, `SIGWINCH`, `SIGTERM` via `pty.openpty()` (`[E5]`, `[E6]`):** Validar em Arch Linux / Kali Linux (`python -m unittest` sob TTY real `pty.openpty()`) redimensionamento `TIOCGWINSZ`/`SIGWINCH`, leitura não-bloqueante `os.read()` distinguindo `ESC` simples de `\x1b[A` e mouse SGR `\x1b[<...M/m`, saída do *Alternate Screen Buffer* (`?1049l` + `?25h` + `TCSAFLUSH`) mesmo sob `SIGINT`/`SIGTERM`, e compatibilidade integral com `kernel.io_uring_disabled=2`, `fs.protected_*=2` e `PEP 668`.

---

## 5. Registro de Rejeição (Obrigatório somente se `status == REJECTED`)
- Não aplicável: `status == "PARTIAL"` (nenhuma entrada `REJEITADA_NO_FILTRO` anexada a `docs/pipeline/ADR_LOG.md`).
