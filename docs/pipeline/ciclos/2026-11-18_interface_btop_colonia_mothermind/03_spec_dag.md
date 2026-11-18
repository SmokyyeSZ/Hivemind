---
cycle_id: "2026-11-18_interface_btop_colonia_mothermind"
stage: "03_spec_dag"
author_role: "Chat 4 - Arquiteto de Rota & Especificação Formal"
status: "SPEC_FROZEN" # SPEC_FROZEN | NEED_RESEARCH | BLOCKED_ARCH
based_on:
  - "docs/pipeline/ciclos/2026-11-18_interface_btop_colonia_mothermind/00_briefing.md"
  - "docs/pipeline/ciclos/2026-11-18_interface_btop_colonia_mothermind/01_pesquisa.md"
  - "docs/pipeline/ciclos/2026-11-18_interface_btop_colonia_mothermind/02_filtro.md"
  - ".ufu_project_rules.md"
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - "docs/pipeline/templates/03_spec_dag.md"
  - "Core/colonia_viva.py"
  - "Core/telemetria_stream.py"
  - "Core/policy_engine.py"
  - "Core/terminal_harness.py"
  - "Core/sqlite_gateway.py"
  - "Core/escudo_simplex.py"
  - "Core/intelligence_gatherer.py"
  - "mother.py"
  - "main.py"
  - "tests/test_integracao_mothermind.py"
  - "tests/test_colonia_viva_e2e.py"
  - "tests/test_auditoria_forense_zero_mocks_global.py"
  - "../.agents/skills/windows-shell-reliability/SKILL.md"
  - "../.agents/skills/design-spatial/SKILL.md"
  - "../.agents/skills/performance-profiling/SKILL.md"
updated_at: "2026-11-18T18:24:00-03:00"
---

# Especificação Formal & Ordem no DAG — `Cockpit TUI Estilo btop++, Monitor Silencioso em RAM e Mini-Terminal Soberano da MotherMind`

## 1. Posição e Dependências no DAG (Regra 8 — Cadência)

- **Pré-requisitos já satisfeitos no repo (`ADR-001` a `ADR-006`, baseline `152` testes descobertos: `150` OK + `2` skips `[LINUX-BANCADA]`):**
  - `GerenciadorSQLiteWAL` (`Core/sqlite_gateway.py`) com `executar_leitura` (`?mode=ro`), `checkpoint_truncar(estrito=True)` e `gerar_snapshot_portatil` (`VACUUM INTO`);
  - `PolicyEngine` CRUD (`Core/policy_engine.py`), `TerminalToolHarness` multiplataforma + `ToolRegistry` + `validar_argumentos_anti_injection` (`Core/terminal_harness.py`), `EscudoSimplexRTA` multi-domínio (`Core/escudo_simplex.py`), `OrquestradorColoniaViva` com `_worker_loop(slot)` e `_EstadoCircuitBreaker` (`Core/colonia_viva.py`), `TelemetriaStream` (`Core/telemetria_stream.py`), `OllamaAdapter` IPv4 `127.0.0.1:11434` (`Core/ollama_adapter.py`), `MotherMind` (`mother.py`) e gateway `main.py`.
- **Cortes normativos de `02_filtro.md` (proibido reintroduzir):**
  - Proibidos: `PRAGMA data_version` em conexões `?mode=ro` efêmeras (refutado empiricamente em `[E21]`), qualquer dependência TUI externa (`curses`, `windows-curses`, `rich`, `textual`, `PyQt6`, `tkinter`), redesenho integral com `\033[2J\033[H`, chamada bloqueante a `msvcrt.getwch()` após `\x1b` ou `sys.stdin` bufferizado sob `selectors`, exibição cosmética de `paranoia=0.0`, débito duplo em `_consumir_rate_limit`, qualquer edição em `Pet/*` ou antecipação dos Ciclos 005/006 (kill-chain autônomo / agentes remotos SSH/FTP).

- **Sub-etapas estritamente ordenadas deste ciclo (DAG de 6 Nós):**
  1. **Nó 1 (Obrigatório — `CONDICIONAL_POC` de `02_filtro.md` Seção 4): PoCs Empíricas Isoladas (`tests/test_pocs_interface_btop.py`)**
     - **PoC 1A (`[WIN32/MULTI-BANCADA]`):** Renderização determinística em `CellGrid` (`80x24`, `120x40`, `160x50`), plotagem Braille (`U+2800..U+28FF`), diff diferencial reduzindo bytes no 2º quadro estável, sanitização anti-ANSI-injection, guarda de borda inferior direita `(R-1, C-1)` e captura/restauração segura de `GetConsoleMode`/`SetConsoleMode` (`ENABLE_QUICK_EDIT_MODE` limpo com `ENABLE_EXTENDED_FLAGS`) quando anexo a console Win32 real.
     - **PoC 1B (`[WIN32/MULTI-BANCADA]`):** Concorrência real Workspace 1 (`PolicyEngine`, `tool_registry`, `epigenetica` + `checkpoint_truncar(estrito=True)`) vs Workspace 2 (`ObservadorSQLiteHibrido` com `os.stat` tolerando `.db-wal` ausente + `?mode=ro` efêmero e marcas d'água SQL multi-tabela), provando `busy == 0`, `log == checkpointed`, `0` `SQLITE_BUSY` e detecção efetiva de mutações externas.
     - **PoC 1C (`[WIN32/MULTI-BANCADA]`):** Telemetria por slot (`SlotSporeEstado`) em `OrquestradorColoniaViva` sob tarefas reais e `redimensionar_pool` dinâmico, `paranoia` não-fictícia, propagação `confianca_sprt`/`estado_hac`, silenciamento de `stdout`/`_worker_stdin` em `TelemetriaStream.configurar_modo_tui(True)` preservando `1000` eventos no modo legado, e `0` pacotes de rede adicionais.
     - **PoC 1D (`[WIN32/MULTI-BANCADA]`):** Portão Soberano assíncrono contra `http.server.ThreadingHTTPServer` real em `127.0.0.1:0` (cenários ativo rápido, lento `> 400 ms` provando não-bloqueio da UI, e porta fechada offline): dry-run $T_1$ (`consumir_cota=False`) sem debitar cota, execução autônoma em comando claro permitido, abstenção com `DeliberacaoPendente` (`1. (Recomendado)`) sob alvo ambíguo / binário ausente de `tool_registry` / regra `DENY` / paranoia alta, e resolução via escolha `"1"`.
     - **PoC 1E (`[LINUX-BANCADA]`, condicional `@unittest.skipIf(sys.platform == "win32", ...)`):** Execução POSIX real sob `pty.openpty()`: `TIOCGWINSZ`/`SIGWINCH`, leitura `os.read()` distinguindo `ESC` de `\x1b[A` e mouse SGR `\x1b[<...M/m`, restauração `?1049l`/`?25h`/`TCSAFLUSH` em `SIGINT`/`SIGTERM` e compatibilidade com `io_uring_disabled=2`/`fs.protected_*=2`.
     - *Portão de saída do Nó 1:* PoCs 1A–1D 100% verdes localmente no Windows 11 antes dos Nós 2–6; PoC 1E verificada na AST local e pronta para validação integral em Arch/Kali Linux real.
  2. **Nó 2 — Instrumentação Real do Núcleo (Zero Sinais Fictícios, Zero Quebra de Contratos):**
     - Alterar `Core/telemetria_stream.py`, `Core/policy_engine.py`, `Core/intelligence_gatherer.py`, `Core/escudo_simplex.py` e `Core/colonia_viva.py`.
     - *Portão de saída:* Todos os `152` testes prévios (incluindo `tests/test_integracao_mothermind.py#L150` exigindo `1000` eventos no modo padrão de `TelemetriaStream`) verdes + telemetria por slot e paranoia real comprovadas.
  3. **Nó 3 — Motor Cognitivo de Soberania da MotherMind (`Core/console_soberano.py` + acoplamento em `mother.py`):**
     - Criar `Core/console_soberano.py` e acoplar fachada + telemetria do escudo + emissão em `TelemetriaStream` dentro de `mother.py` (mantendo zero `except ...: pass`).
     - *Portão de saída:* Testes diretos de classificação de rota (somente-leitura vs ativa), 4 pré-testes $T_1..T_4$, abstenção Chow-Simplex com `1. (Recomendado)` e worker assíncrono não-bloqueante.
  4. **Nó 4 — Motor TUI `btop++`-style Stdlib & Observador SQLite Híbrido (`Core/tui_colonia.py`):**
     - Criar `Core/tui_colonia.py` com `CellGrid`, `RasterizadorBraille`, `PaletaTriade` (Vantablack / Roxo Meia-Noite / Vermelho Carmesim), `sanitizar_texto_tui`, `ParserEntradaVT`, `TerminalRawGuard`, `ObservadorSQLiteHibrido` e `CockpitColoniaTUI` (incluindo modo `--once` / `--headless-frames N`).
     - *Portão de saída:* Geometrias `80x24`, `120x40`, `160x50` sem overflow horizontal (gate `design-spatial`), diff diferencial validado, paleta exata verificada e zero vazamento de handles/descritores.
  5. **Nó 5 — Integração CLI `main.py ui` / `monitor` & Documentação (`main.py`, `README.md`):**
     - Registrar `ui` (alias `monitor`) em `main.py` reaproveitando `_tokenizar_linha_shell`, `_executar_policy_com_engine`, `_executar_tool_com_mother` e `_executar_db_acao`; atualizar `README.md`.
     - *Portão de saída:* Execução real de `python main.py ui --headless-frames 2 --cols 120 --rows 40` e `python main.py monitor --once` retornando código `0` e saída UTF-8 válida sem corromper banco nem deixar threads vivas.
  6. **Nó 6 — Suíte E2E Real, Adversarial e Regressão Integral (`tests/test_interface_btop_e2e.py`):**
     - *Portão de saída:* 100% de aprovação em `python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v` (`152+` testes existentes + novos testes do Ciclo 004, `0` falhas, `0` `ResourceWarning`, apenas skips `[LINUX-BANCADA]` documentados no Windows), `tests/test_auditoria_forense_zero_mocks_global.py` verde e `Pet/` intocado.

---

## 2. Análise Preliminar de Pontos de Falha (Regra 13 — Chain of Thought)

| Risco / Modo de Falha (OS, Memória, Concorrência, EDR/CFG) | Mitigação Arquitetural Determinística | Comportamento em Caso de Falha (Fail-Closed / Aborto) |
| :--- | :--- | :--- |
| **Bloqueio de tecla `ESC` isolada em Win32 (`msvcrt.getwch`) ou buffering de `sys.stdin` sob `selectors` em POSIX** | No Windows, só chamar `msvcrt.getwch()` enquanto `msvcrt.kbhit()` for verdadeiro, alimentando máquina de estados `ParserEntradaVT` com *timeout* de `35 ms` para resolver `\x1b` solitário vs CSI (`\x1b[...`) / mouse SGR (`\x1b[<...M/m`). No POSIX, usar exclusivamente `os.read(fd_in, 1024)` sobre `selectors.DefaultSelector` (`EpollSelector`, sem `io_uring`). | Sequências CSI/SGR incompletas após `35 ms` são descartadas/emitidas como `ESC` + literais sem jamais bloquear o loop de `20–30 FPS`. |
| **Congelamento da janela Windows por clique (`ENABLE_QUICK_EDIT_MODE`) e corrupção de estado do console em saída abrupta** | Em `TerminalRawGuard` (`win32`), tipar `GetStdHandle`/`GetConsoleMode`/`SetConsoleMode` via `ctypes.WinDLL("kernel32", use_last_error=True)` (`wintypes.HANDLE`, `wintypes.DWORD`), salvar `orig_in` (`0xFFFFFFF6`) e `orig_out` (`0xFFFFFFF5`), limpar `0x0040` ativando `0x0080 \| 0x0200` na entrada e `0x0004 \| 0x0008` na saída. Handlers `SIGINT`/`SIGTERM` apenas setam flag signal-safe (zero `threading.Lock` dentro de signal handler); restauração idempotente corre em `try/finally` + `atexit`. | Se `GetConsoleMode` falhar (stdout/stdin redirecionado para pipe/headless), desativa automaticamente modo raw/mouse sem lançar erro; em exceção ou sinal, restaura `?2026l`, `?1006l`, `?1000l`, `?7h`, `0m`, `?25h`, `?1049l` e modos originais do console/TTY antes de encerrar. |
| **Injeção de sequências ANSI/OSC e *auto-wrap* no canto inferior direito `(R-1, C-1)` via stdout/stderr de ferramentas ou LLM** | Todo texto externo entra no `CellGrid` exclusivamente através de `sanitizar_texto_tui` (remove CSI/OSC/ESC, normaliza `NFC`, substitui controles `C0`/`C1` por espaço e substitui caracteres de largura dupla `W`/`F` ou combinantes `Mn`). `CellGrid.commit_diff()` desabilita *auto-wrap* (`\033[?7l`) e omite gravação na célula `(rows-1, cols-1)` quando necessário, mantendo estritamente `0 <= c < cols` e `0 <= r < rows`. | Caracteres maliciosos ou strings gigantes são neutralizados/truncados com `…` sem corromper molduras nem injetar sequências de controle no emulador do operador. |
| **Bloqueio `busy=1` em `checkpoint_truncar(estrito=True)` ou falha por `.db-wal` ausente / banco vazio no Workspace 2** | `ObservadorSQLiteHibrido` nunca usa `PRAGMA data_version` nem retém conexão aberta: executa pré-filtro `os.stat()` em `.db` e `.db-wal` (tratando `FileNotFoundError` em `.db-wal` como `(0, 0)`), abre `?mode=ro` com `timeout=0.15`, consulta `sqlite_master` primeiro para interrogar somente tabelas existentes (usando `COUNT(*)` + `SUM(risco_aprendido)` em `epigenetica`) e fecha `conn_ro.close()` incondicionalmente no `finally` (`< 2 ms`). | Se `.db` ainda não existir, exibe `AGUARDANDO_BANCO` sem criar arquivo fantasma; se `sqlite3.OperationalError` transitório ocorrer no tick, fecha `conn_ro` no `finally` e mantém snapshot anterior sem derrubar a TUI. |
| **Quebra de regressão em `tests/test_integracao_mothermind.py#L150` (1000 eventos) ou vazamento de `print()`/`readline()` na TUI** | Manter `limite_historico: Optional[int] = None` como padrão em `TelemetriaStream.__init__` (preservando 1000 eventos no modo legado). Ativar `deque(maxlen=500)`, supressão de `print()` e bloqueio de `_worker_stdin()` apenas quando `configurar_modo_tui(True)` for chamado (ou `limite_historico` explícito). | Em modo TUI, `_worker_exibicao` nunca escreve em `stdout` e `_worker_stdin` não inicia; `MotherMind` na TUI roda sempre com `silencioso=True`. |
| **Inversão de locks ou corrida de dicionário em `OrquestradorColoniaViva` sob `redimensionar_pool` e leitura TUI** | `self._slots_estado: Dict[int, SlotSporeEstado]` armazena apenas dataclasses `frozen=True`; substituições são $O(1)$ sob `self._lock` sem jamais chamar `_mother._state_lock`, SQLite ou I/O dentro de `self._lock`. Em `redimensionar_pool`, slots `>= self._max_spores` com thread encerrada são podados de `slots_spores` sob `self._lock`. | Leitura de `obter_telemetria()` devolve `Tuple[SlotSporeEstado, ...]` imutável e ordenada por `slot_id`, eliminando `RuntimeError: dictionary changed size during iteration` e bloqueios de workers pela UI. |
| **Débito duplo de *rate limit*, aprovação em *cold start* para binário ausente ou bloqueio de consultas read-only no Portão Soberano** | Separar Rota A (consulta/controle read-only — executa sem portão $\Phi \land \Psi$) de Rota B (ação ativa — executa $T_1..T_4$). Em `PolicyEngine.avaliar`, adicionar `consumir_cota: bool = True` (pré-teste $T_1$ chama com `consumir_cota=False`). Em `_calcular_log_odds_sprt_cli_rede`, adicionar `prontidao_ferramenta: Optional[bool] = None` penalizando `-1.35` quando `False`. | Se qualquer $T_1..T_4$ falhar, `ambiguidade_alvo=True` ou $C < 0.85$ / $\Pi \ge 0.80$ / `HAC=True`, retém execução automática, audita abstenção em `policy_audit_log`, apresenta explicação causal e `2–4` opções numeradas com `1. (Recomendado)`. Nenhum override pode contornar `shell=False`, `validar_argumentos_anti_injection` ou regra `DENY` ativa. |
| **Congelamento de FPS por `Ollama` lento (`127.0.0.1:11434`) ou vazamento de thread worker ao sair da TUI** | Toda deliberação de linguagem natural e despacho de comando da MotherMind corre em `MotherMindConsoleWorker` (thread daemon dedicada recebendo requisições por `queue.Queue` limitada e devolvendo eventos de resultado por `queue.Queue`), mantendo loop TUI livre (`<= 50 ms`/frame). | Timeout ou recusa em `127.0.0.1:11434` ativa fallback determinístico `CORTEX_SIMBOLICO_CAUSAL_NATIVO` sem travar a tela; no shutdown, envia sentinela de parada ao worker, aciona `orq.parar()` e `mother.fechar()`. |

---

## 3. Especificação Formal de Contratos (Regra 7 & Regra 12)

### 3.1 Arquivos Alvo (Criar / Alterar) — Lista Fechada para o Chat 5

- **Criar:**
  1. `tests/test_pocs_interface_btop.py` *(Nó 1 — PoCs 1A–1D `[WIN32/MULTI-BANCADA]` + PoC 1E condicional `[LINUX-BANCADA]`)*
  2. `Core/console_soberano.py` *(Nó 3 — `ProcessadorSoberanoMotherMind`, pré-testes $T_1..T_4$, `DeliberacaoPendente`, `MotherMindConsoleWorker`)*
  3. `Core/tui_colonia.py` *(Nó 4 — `CellGrid`, `RasterizadorBraille`, `PaletaTriade`, `sanitizar_texto_tui`, `ParserEntradaVT`, `TerminalRawGuard`, `ObservadorSQLiteHibrido`, `CockpitColoniaTUI`)*
  4. `tests/test_interface_btop_e2e.py` *(Nó 6 — suíte E2E integral real e adversarial zero-mocks)*
- **Alterar:**
  5. `Core/telemetria_stream.py` *(Nó 2 — `limite_historico: Optional[int] = None`, `configurar_modo_tui(ativo, limite_historico=500)`, `obter_ultimos_eventos(limite=100)`)*
  6. `Core/policy_engine.py` *(Nó 2 — parâmetro `consumir_cota: bool = True` em `avaliar()`, `_verificar_rate_limit_global()`, `_consumir_rate_limit()` e método público `registrar_evento_auditoria(acao, detalhe)`)*
  7. `Core/intelligence_gatherer.py` *(Nó 2 — cálculo real de `nivel_paranoia_inicial` em `analisar_recurso_portatil` a partir de `historico_epigenetico`, erro de resolução/binário, `circuit_breaker_aberto` e `modo_contingencia_hac`)*
  8. `Core/escudo_simplex.py` *(Nó 2 — parâmetro opcional `prontidao_ferramenta: Optional[bool] = None` em `_calcular_log_odds_sprt_cli_rede` e `avaliar_e_emitir_token`)*
  9. `Core/colonia_viva.py` *(Nó 2 — `SlotSporeEstado`, campos defaultados em `TelemetriaColonia`, `telemetria: Optional[TelemetriaStream] = None`, atualização por `slot` em `_worker_loop`/`_executar_envelope` e poda segura em `redimensionar_pool`)*
  10. `mother.py` *(Nó 3 — `TelemetriaDecisaoEscudo`, propagação da última decisão do escudo e emissão em `self.telemetria_stream` em `orquestrar_missao_ferramenta` sem mudar retorno `ResultadoExecucaoTerminal`, fachada `processar_interacao_soberana`/`resolver_deliberacao_pendente`, zero `except ...: pass`)*
  11. `main.py` *(Nó 5 — subcomando `ui` com alias `monitor` e integração dos despachantes reais de `policy`/`tool`/`db`/`swarm`)*
  12. `README.md` *(Nó 5 — documentação do Cockpit TUI `btop++`, paleta Tríade, modo multi-workspace e Mini-Terminal Soberano)*

> **Fronteira intocada (blindagem):** `Pet/*`, `acompanhar_missao.py`, `Core/skill_registry.py`, `Core/sqlite_gateway.py`, `Spores/*` e escopos dos Ciclos 005/006.

---

### 3.2 Estruturas de Dados, Layouts de Memória e Assinaturas

#### A. `Core/telemetria_stream.py`
- `__init__(self, mostrar_no_terminal: bool = True, arquivo_log: Optional[str] = None, limite_historico: Optional[int] = None) -> None`
  - **Invariante:** Quando `limite_historico is None` (default), `_historico_eventos` mantém comportamento integral (compatível com os `1000` eventos de `tests/test_integracao_mothermind.py#L150`). Quando `limite_historico` é inteiro positivo, usa `collections.deque(maxlen=limite_historico)`.
- `configurar_modo_tui(self, ativo: bool, limite_historico: int = 500) -> None`
  - **Pós-condição:** Sob `_lock_historico`, define `_modo_tui = bool(ativo)`; quando `ativo=True`, força `self.mostrar_no_terminal = False`, converte `_historico_eventos` para `deque(..., maxlen=max(50, int(limite_historico)))` e impede inicialização de `_worker_stdin` em `iniciar()`.
- `obter_ultimos_eventos(self, limite: int = 100) -> List[EventoTelemetria]`
  - **Pós-condição:** Retorna fatia imutável dos últimos `limite` eventos em $O(\min(N, \text{limite}))$ sem drenar destrutivamente `_historico_eventos`.

#### B. `Core/policy_engine.py`, `Core/intelligence_gatherer.py` e `Core/escudo_simplex.py`
- `PolicyEngine.avaliar(self, alvo_recurso: str, ferramenta: str = "*", porta: Optional[int] = None, modo: str = "cli", agora_monotonic: Optional[float] = None, consumir_cota: bool = True) -> DecisaoPolitica`
  - **Invariante:** Com `consumir_cota=False`, verifica precedência (`DENY > ALLOW`), whitelist condicional e limite de janela sem invocar `fila.append(agora)` em `_janelas_rate`.
- `PolicyEngine.registrar_evento_auditoria(self, acao: str, detalhe: Dict[str, Any]) -> None`
  - **Pós-condição:** Insere linha auditável em `policy_audit_log` via `self.db_gateway.transacao_escrita()` usando `_auditar_conn`.
- `IntelligenceGatherer.analisar_recurso_portatil(self, alvo_recurso: str, porta: Optional[int] = None, tipo_recurso: str = "rede", ferramenta: Optional[str] = None, historico_epigenetico: Optional[Sequence[Dict[str, Any]]] = None, circuit_breaker_aberto: bool = False, modo_contingencia_hac: bool = False) -> IntelReport`
  - **Pós-condição:** Computa `nivel_paranoia_inicial` em `[0.0, 0.95]` a partir de sinais reais: erro de resolução/binário (`+0.20`), máximo risco de anticorpos hostis não-`TRANSIENT_LOCAL` casados ao alvo/ferramenta (`+0.35 * max_risco`, mais `+0.25` se `eh_estrutural`), `circuit_breaker_aberto` (`+0.30`) e `modo_contingencia_hac` (`+0.25`).
- `EscudoSimplexRTA._calcular_log_odds_sprt_cli_rede(..., prontidao_ferramenta: Optional[bool] = None) -> float` e `avaliar_e_emitir_token(..., prontidao_ferramenta: Optional[bool] = None) -> DecisaoEscudo`:
  - **Pós-condição:** Default `None` preserva 100% da calibração existente; quando `prontidao_ferramenta is False`, aplica penalidade `-1.35` em `l_total` garantindo $P(H \mid E) < 0.85$ sob *cold start* para binário ausente/não validado.

#### C. `Core/colonia_viva.py` e `mother.py`
- `@dataclass(frozen=True) class SlotSporeEstado` (em `Core/colonia_viva.py`):
  - Campos: `slot_id: int`, `estado: str` (`"DORMINDO" | "EXECUTANDO" | "PAUSADO" | "BLOQUEADO_POLICY" | "ERRO" | "ENCERRADO"`), `tarefa_id: str = ""`, `ferramenta: str = ""`, `alvo_recurso: str = ""`, `inicio_monotonic_ns: int = 0`, `ultima_latencia_ms: float = 0.0`, `confianca_sprt: float = 0.0`, `paranoia: float = 0.0`, `estado_hac: str = "NORMAL"`, `ultimo_codigo_saida: Optional[int] = None`, `ultimo_resumo: str = ""`.
- `TelemetriaColonia` (retrocompatível — 10 campos originais preservados + 7 novos defaultados ao final):
  - `slots_spores: Tuple[SlotSporeEstado, ...] = ()`, `spores_executando: int = 0`, `spores_dormindo: int = 0`, `spores_pausados: int = 0`, `paranoia_colonia: float = 0.0`, `confianca_media_sprt: float = 0.0`, `modo_contingencia_hac: bool = False`.
- `OrquestradorColoniaViva.__init__(self, mother: Any, harness: Optional[TerminalToolHarness] = None, telemetria: Optional[TelemetriaStream] = None) -> None`
  - **Invariante de silêncio e lock:** Atualizações em `_slots_estado[slot]` são trocas atômicas de `SlotSporeEstado` imutável sob `self._lock`; zero pacotes de rede extras; `telemetria.emitir(...)` chamado fora de bloqueios de I/O.
- `@dataclass(frozen=True) class TelemetriaDecisaoEscudo` (em `mother.py`):
  - Campos: `chave_recurso: str`, `estado_rta: str`, `aprovado: bool`, `probabilidade_posterior: float`, `log_odds_sprt: float`, `divergencia_js: float`, `paranoia: float`, `modo_contingencia_hac: bool`, `motivos_veto: Tuple[str, ...]`, `atualizado_monotonic_ns: int`.
- `MotherMind`:
  - Atributo `self.telemetria_stream: Optional[TelemetriaStream] = None`, método `vincular_telemetria_stream(self, stream: Optional[TelemetriaStream]) -> None`, `obter_telemetria_escudo(self, chave_recurso: Optional[str] = None) -> Optional[TelemetriaDecisaoEscudo]`, `processar_interacao_soberana(self, texto: str, colonia: Optional[Any] = None) -> RespostaSoberana` e `resolver_deliberacao_pendente(self, escolha: Union[int, str], colonia: Optional[Any] = None) -> RespostaSoberana`.

#### D. `Core/console_soberano.py` (Mini-Terminal Soberano da MotherMind)
- **Enums e Dataclasses:**
  - `TipoRotaInteracao(str, Enum)`: `CONTROLE_LOCAL`, `CONSULTA_READONLY`, `ACAO_ATIVA`, `RESOLUCAO_PENDENCIA`.
  - `@dataclass(frozen=True) class ResultadoPreTestes`: `t1_policy_ok: bool`, `t1_motivo: str`, `t1_decisao: Optional[DecisaoPolitica]`, `t2_binario_ok: bool`, `t2_cadastrado_registry: bool`, `t2_anti_injection_ok: bool`, `t2_motivo: str`, `t3_colonia_saudavel: bool`, `t3_cb_aberto: bool`, `t3_motivo: str`, `t4_confianca_sprt: float`, `t4_divergencia_js: float`, `t4_paranoia: float`, `t4_hac_ativo: bool`, `t4_motivo: str`, `ambiguidade_alvo: bool`.
  - `@dataclass(frozen=True) class OpcaoDeliberacao`: `indice: int`, `rotulo: str`, `recomendada: bool` (obrigatoriamente `True` na opção `indice == 1` com texto prefixado `"(Recomendado) "`), `tipo_acao: str` (`"TOOL_LEARN" | "SONDA_DIAGNOSTICA" | "EXECUTAR_EXPLICITO" | "CONSULTAR_ESTADO" | "AJUSTAR_POLITICA_GUIA" | "CANCELAR"`), `payload: Dict[str, Any]`.
  - `@dataclass(frozen=True) class DeliberacaoPendente`: `deliberacao_id: str`, `entrada_original: str`, `intencao_alvo: str`, `ferramenta: str`, `argv_proposto: Tuple[str, ...]`, `pre_testes: ResultadoPreTestes`, `justificativa_retencao: str`, `opcoes: Tuple[OpcaoDeliberacao, ...]`, `criado_monotonic_ns: int`.
  - `@dataclass(frozen=True) class RespostaSoberana`: `rota: TipoRotaInteracao`, `executado_autonomamente: bool`, `requer_escolha_operador: bool`, `modo_motor: str`, `resumo_texto: str`, `linhas_detalhe: Tuple[str, ...]`, `pre_testes: Optional[ResultadoPreTestes] = None`, `deliberacao_pendente: Optional[DeliberacaoPendente] = None`, `resultado_execucao: Optional[ResultadoExecucaoTerminal] = None`, `encerrar_ui: bool = False`.
- **Assinaturas Públicas:**
  - `ProcessadorSoberanoMotherMind(mother: MotherMind, colonia: Optional[OrquestradorColoniaViva] = None, limiar_confianca: float = 0.85, limiar_paranoia: float = 0.80, limiar_djs: float = 0.35)`
  - `executar_pre_testes_passivos(self, ferramenta: str, argv: Sequence[str], alvo_recurso: str, porta: Optional[int] = None, dominio: DominioOperacional = DominioOperacional.CLI_TERMINAL, ambiguidade_alvo: bool = False) -> ResultadoPreTestes`
  - `processar_entrada(self, texto: str) -> RespostaSoberana`
  - `resolver_deliberacao(self, escolha: Union[int, str]) -> RespostaSoberana`
  - `MotherMindConsoleWorker(processador: ProcessadorSoberanoMotherMind, capacidade_fila: int = 32)`: `iniciar()`, `submeter(texto: str) -> bool`, `drenar_respostas() -> List[RespostaSoberana]`, `esta_processando() -> bool`, `encerrar(timeout_s: float = 3.0) -> None`.

#### E. `Core/tui_colonia.py` (Motor TUI Truecolor + Braille + Observador WAL)
- **Paleta Constante `PaletaTriade` (RGB 24-bit):**
  - `VANTABLACK_BG = (5, 5, 8)` (`#050508`), `VANTABLACK_PANEL = (8, 7, 13)` (`#08070d`)
  - `YUKI_BAR = (20, 10, 36)` (`#140a24`), `YUKI_BORDER = (76, 29, 149)` (`#4c1d95`), `YUKI_ACCENT = (126, 34, 206)` (`#7e22ce`), `YUKI_TEXT = (216, 180, 254)` (`#d8b4fe`)
  - `MOTHER_DARK = (127, 29, 29)` (`#7f1d1d`), `MOTHER_CRIMSON = (220, 38, 38)` (`#dc2626`), `MOTHER_BRIGHT = (248, 113, 113)` (`#f87171`)
- **Tipos Win32 Console (`ctypes.WinDLL("kernel32", use_last_error=True)`):**
  - `STD_INPUT_HANDLE = 0xFFFFFFF6`, `STD_OUTPUT_HANDLE = 0xFFFFFFF5`
  - `ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004`, `DISABLE_NEWLINE_AUTO_RETURN = 0x0008`, `ENABLE_QUICK_EDIT_MODE = 0x0040`, `ENABLE_EXTENDED_FLAGS = 0x0080`, `ENABLE_VIRTUAL_TERMINAL_INPUT = 0x0200`
  - `argtypes`/`restype` explícitos com `wintypes.HANDLE` e `wintypes.DWORD` para `GetStdHandle`, `GetConsoleMode`, `SetConsoleMode` (checando `INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value`).
- **Estruturas e Contratos:**
  - `sanitizar_texto_tui(texto: str) -> str`
  - `@dataclass(frozen=True) class CelulaTUI`: `char: str`, `fg: Tuple[int, int, int]`, `bg: Tuple[int, int, int]`, `negrito: bool = False`, `sublinhado: bool = False`.
  - `CellGrid(colunas: int, linhas: int, modo_cor: str = "truecolor")`: `redimensionar(colunas, linhas)`, `limpar(bg)`, `escrever_texto(x, y, texto, fg, bg, max_largura, negrito=False)`, `desenhar_caixa(x, y, largura, altura, titulo, cor_borda, cor_titulo, bg)`, `commit_diff() -> str` (emite delta mínimo envolvido por `\033[?2026h...\033[?2026l`, sem escrever em `(linhas-1, colunas-1)` para evitar *auto-wrap*).
  - `RasterizadorBraille.plotar_series(largura_celulas: int, altura_celulas: int, serie: Sequence[float], minimo: float = 0.0, maximo: float = 1.0) -> List[str]`: mapeamento exato `U+2800..U+28FF` (`dx=0 -> {0x01, 0x02, 0x04, 0x40}`, `dx=1 -> {0x08, 0x10, 0x20, 0x80}`).
  - `@dataclass(frozen=True) class EventoEntradaTUI`: `tipo: str` (`"CHAR" | "KEY" | "MOUSE" | "RESIZE" | "EOF"`), `valor: str`, `x: int = 0`, `y: int = 0`, `botao: int = 0`.
  - `ParserEntradaVT(esc_timeout_s: float = 0.035)`: `alimentar(dados: str, agora_monotonic: float) -> List[EventoEntradaTUI]`, `drenar_esc_expirado(agora_monotonic: float) -> List[EventoEntradaTUI]`.
  - `TerminalRawGuard(habilitar_mouse: bool = True, ativar_alt_screen: bool = True)`: gerenciador de contexto `__enter__`/`__exit__`, `restaurar()` idempotente (chamável em `finally`/`atexit`), instalação signal-safe de `SIGINT`/`SIGTERM` e `SIGWINCH` (POSIX).
  - `@dataclass(frozen=True) class SnapshotBancoExterno`: `estado_banco: str` (`"OK" | "AGUARDANDO_BANCO" | "ERRO_TRANSIENTE"`), `versao_politica: int`, `total_regras_ativas: int`, `max_spores_db: int`, `total_ferramentas: int`, `total_epigenetica: int`, `soma_risco_epigenetica: float`, `ultimos_audits: Tuple[Dict[str, Any], ...]`, `marca_dagua: Tuple[Any, ...]`.
  - `ObservadorSQLiteHibrido(db_path: str, intervalo_stat_s: float = 0.25, intervalo_reconciliacao_s: float = 1.5)`: `poll(agora_monotonic: Optional[float] = None, forcar: bool = False) -> Tuple[bool, SnapshotBancoExterno]` (usa `os.stat` + conexão `?mode=ro` efêmera fechada em `finally`, verificando `sqlite_master` antes de ler marcas d'água).
  - `CockpitColoniaTUI(...)`: `renderizar_frame_em_buffer(colunas: int, linhas: int) -> Tuple[CellGrid, str]` (ponto determinístico para testes zero-mocks!), `executar_loop(max_frames_headless: Optional[int] = None, colunas_fixas: Optional[int] = None, linhas_fixas: Optional[int] = None) -> int`.

#### F. `main.py`
- Subcomando `ui` com `aliases=("monitor",)`:
  - Flags: `--db` (default `"hivemind.db"`), `--max-spores` (`Optional[int]`), `--fps` (`float`, default `20.0`, clamp `[5.0, 30.0]`), `--somente-observador` (`store_true`: não inicia `OrquestradorColoniaViva` nem abre escrita em `hivemind.db`, ideal para Workspace 2 puro), `--once` (`store_true`: renderiza 1 frame limpo e encerra com código `0`), `--headless-frames` (`Optional[int]`), `--cols` (`Optional[int]`), `--rows` (`Optional[int]`), `--sem-mouse` (`store_true`), além das flags LLM canônicas (`_adicionar_flags_llm`, endpoint default `http://127.0.0.1:11434`).

---

### 3.3 Máquina de Estados e Fluxo Lógico (Tradução em Linguagem Estruturada)

1. **Inicialização do Cockpit (`main.py ui` / `monitor`):**
   - Configura console UTF-8; instancia `TelemetriaStream(mostrar_no_terminal=False, limite_historico=500)` com `configurar_modo_tui(True)`.
   - Se `--somente-observador` estiver ativo: instancia apenas `ObservadorSQLiteHibrido(db_path)` (zero escrita no `.db`, nunca cria arquivo fantasma); caso contrário, instancia `MotherMind(db_path=..., silencioso=True, config_llm=...)`, vincula `telemetria_stream`, inicia `OrquestradorColoniaViva(mother, telemetria=telemetria_stream)` e `MotherMindConsoleWorker`.
   - Em modo interativo TTY (sem `--once` / `--headless-frames`), entra em `with TerminalRawGuard(...):`; em modo headless/pipe, pula raw mode e alt-screen.
2. **Ciclo de Quadro ($20\text{--}30\text{ FPS}$, orçamento `< 50 ms`):**
   - Verifica flag de resize (`SIGWINCH` no POSIX ou `shutil.get_terminal_size()` no Windows); se mudou, redimensiona `CellGrid` e invalida `front_buffer`.
   - Coleta eventos de entrada sem bloqueio (`os.read` via `selectors` no POSIX ou `msvcrt.kbhit()` no Windows) -> alimenta `ParserEntradaVT` -> trata edição de prompt, rolagem de logs, teclas de atalho (`Ctrl+C`, `F1`/`?`, `PageUp`/`PageDown`, `Enter`) e clique SGR opcional de foco de quadrante.
   - Em `Enter` com texto não-vazio: enfileira a entrada em `MotherMindConsoleWorker.submeter(texto)` (não-bloqueante!).
   - Drena respostas prontas de `MotherMindConsoleWorker.drenar_respostas()` atualizando histórico da MotherMind e `DeliberacaoPendente` ativa.
   - Atualiza séries Braille e lê snapshot RAM de `OrquestradorColoniaViva.obter_telemetria()` (0 pacotes de rede) + eventos de `TelemetriaStream.obter_ultimos_eventos()` + `ObservadorSQLiteHibrido.poll()` (só abre `?mode=ro` se `os.stat` mudou ou reconciliação venceu, fechando no `finally`).
   - Desenha os 4 quadrantes no `back_buffer` (passando todo texto externo por `sanitizar_texto_tui`), calcula `delta = grid.commit_diff()`, e quando `delta` não-vazio escreve numa única `sys.stdout.write(delta)` + `flush()`.
3. **Execução da Intenção no `MotherMindConsoleWorker` (Thread Isolada):**
   - Se houver `DeliberacaoPendente` e entrada for dígito válido (`"1".."4"`), chama `resolver_deliberacao(int(entrada))` auditando em `policy_audit_log`.
   - Caso contrário, classifica a rota (`CONTROLE_LOCAL`, `CONSULTA_READONLY`, `ACAO_ATIVA`).
   - Rotas `CONTROLE_LOCAL` e `CONSULTA_READONLY` executam diretamente (reaproveitando despachantes reais de `policy`/`tool`/`db`/`swarm` ou `deliberar_em_linguagem_natural` em `127.0.0.1:11434` com fallback determinístico).
   - Rota `ACAO_ATIVA` executa $T_1$ (`PolicyEngine.avaliar(..., consumir_cota=False)`), $T_2$ (`tool_registry` + `shutil.which` + `validar_argumentos_anti_injection`), $T_3$ (`OrquestradorColoniaViva` + CB) e $T_4$ (`analisar_recurso_portatil` com paranoia real + `_calcular_log_odds_sprt_cli_rede(..., prontidao_ferramenta=t2_ok)` + `HAC`).
   - Se $\Phi(x) \land \Psi(x)$ for verdadeiro: despacha tarefa real ao `OrquestradorColoniaViva` e audita `MOTHER_AUTO_DISPATCH`. Se falso: retém ação, grava `MOTHER_ABSTENTION` em `policy_audit_log`, fixa `DeliberacaoPendente` com 2–4 opções onde opção `1` tem `(Recomendado)` e devolve resposta estruturada ao quadrante 4.
4. **Encerramento Limpo (`try/finally`):**
   - Encerra `MotherMindConsoleWorker`, chama `orq.parar()` (encerrando subprocessos filhos), `telemetria.encerrar()`, `mother.fechar()` e garante `TerminalRawGuard.restaurar()` deixando terminal 100% restaurado.

---

## 4. Critérios Objetivos de Aceite e Testes Reais Obrigatórios (Zero Mocks — Regra 1 & 14)

Proibição absoluta em toda a suíte (auditada por `tests/test_auditoria_forense_zero_mocks_global.py`): zero `unittest.mock`, zero `MagicMock`/`@patch`, zero classes iniciadas por `Mock`/`Fake`/`Dummy`/`Stub`, zero `except ...: pass` em `mother.py`, e zero alterações em `Pet/`.

- **Invariante 1 — Motor Visual `CellGrid`, Braille, Sanitização e Console VT (PoC 1A + E2E):**
  - `renderizar_frame_em_buffer` aprovado para `80x24`, `120x40` e `160x50` com `0` overflow de coordenadas e ausência de escrita em `(linhas-1, colunas-1)`;
  - `RasterizadorBraille` emite exclusivamente codepoints `U+2800..U+28FF` corretos para séries reais de atividade/paranoia;
  - 2º frame consecutivo sobre estado idêntico produz diff vazio ou significativamente menor (`< 5%` dos bytes do 1º frame);
  - `sanitizar_texto_tui` neutraliza payloads reais com `\x1b[31m`, `\x1b]0;pwn\x07`, `\r\n`, caracteres `C0`/`C1` e largura dupla;
  - `ParserEntradaVT` distingue `ESC` solitário (após `35 ms`) de `\x1b[A` e mouse SGR `\x1b[<0;12;5M` sem bloquear.
- **Invariante 2 — Observador Híbrido WAL `?mode=ro` Sem `busy=1` (PoC 1B + E2E):**
  - Sob escrita concorrente real (regras em `PolicyEngine`, cadastro em `tool_registry`, inserção em `epigenetica`), `ObservadorSQLiteHibrido.poll()` detecta cada mutação via `os.stat` + marca d'água SQL (inclusive quando `.db-wal` é truncado/removido e quando o `.db` ainda não existe -> `AGUARDANDO_BANCO`) e `GerenciadorSQLiteWAL.checkpoint_truncar(estrito=True)` retorna consistentemente `(0, log, log)` (`busy == 0`) sem `SQLITE_BUSY`.
- **Invariante 3 — Telemetria Granular por Slot, Paranoia Real e Silêncio de Rede (PoC 1C + E2E):**
  - `OrquestradorColoniaViva` com workers reais e `redimensionar_pool` (`6 -> 3`) expõe transições reais `DORMINDO -> EXECUTANDO -> DORMINDO` e poda slots `>= 3` em `TelemetriaColonia.slots_spores`;
  - `analisar_recurso_portatil` produz `nivel_paranoia_inicial > 0.0` diante de anticorpo hostil real em `epigenetica` ou `circuit_breaker_aberto=True` (zero placeholder `0.0`);
  - `TelemetriaStream.configurar_modo_tui(True)` bloqueia `stdout` e `_worker_stdin` limitando histórico a `500`, enquanto `tests/test_integracao_mothermind.py` preserva `1000` eventos no modo padrão;
  - Ciclo de polling de slots não cria nenhum socket adicional (`0` pacotes de rede extras).
- **Invariante 4 — Portão Soberano Assíncrono contra `ThreadingHTTPServer` Real (`127.0.0.1:0`) (PoC 1D + E2E):**
  - Servidor `ThreadingHTTPServer` real com atraso controlado (`400 ms`) comprova que o loop TUI continua renderizando frames (`< 50 ms`/frame) enquanto `MotherMindConsoleWorker` aguarda inferência;
  - $T_1$ dry-run (`consumir_cota=False`) executado 5 vezes sob `rate_limit_por_min=1` não esgota a cota real da execução seguinte;
  - Comando claro com ferramenta cadastrada e política aberta despacha autonomamente (`executado_autonomamente=True`);
  - Alvo ambíguo, binário ausente de `tool_registry` (mesmo em cold start), regra `DENY` ativa, `paranoia >= 0.80` ou `HAC=True` acionam abstenção (`requer_escolha_operador=True`) com explicação causal e opção `1` contendo `"(Recomendado)"`, resolvendo adequadamente ao enviar `"1"`, sem nunca permitir bypass de `shell=False` ou `validar_argumentos_anti_injection`.
- **Invariante 5 — CLI Real & Condicional `[LINUX-BANCADA]`:**
  - Subprocessos reais `python main.py ui --headless-frames 2 --cols 120 --rows 40 --db <tmp>` e `python main.py monitor --once --somente-observador --db <inexistente>` terminam com código `0`, saída UTF-8 válida e zero arquivos `.db` fantasmas criados pelo observador.
  - Suíte `[LINUX-BANCADA]` (`@unittest.skipIf(sys.platform == "win32", ...)`) cobre `pty.openpty()`, `SIGWINCH`, `os.read()`, `SIGINT`/`SIGTERM` e restauração `termios.TCSAFLUSH` para validação obrigatória no Arch/Kali Linux real.
- **Limiar de confiabilidade (Regra 8):**
  - `100%` de aprovação em `python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v` (`>= 152` existentes + novos testes, `0` falhas, `0` `ResourceWarning`, skips restritos exclusivamente aos cenários `[LINUX-BANCADA]` em host Windows).

---

## 5. Gatilho Mandatório de Bloqueio para o Programador (Chat 5)

Se durante a implementação ou execução real surgir barreira de console Win32 (`SetConsoleMode` / `ENABLE_VIRTUAL_TERMINAL_INPUT`), corrida de WAL (`busy=1` persistente no `checkpoint_truncar`), conflito de lock entre `OrquestradorColoniaViva` e `MotherMind`, regressão na suíte de `152` testes ou incompatibilidade com esta spec, **NÃO improvise contorno nem mock**: grave o diagnóstico bruto completo em `04_implementacao.md` com `status: BLOCKED_DIAGNOSTICO` e devolva imediatamente ao **Chat 1**.
