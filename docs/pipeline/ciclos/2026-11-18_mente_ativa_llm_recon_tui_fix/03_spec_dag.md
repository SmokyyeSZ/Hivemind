---
cycle_id: "2026-11-18_mente_ativa_llm_recon_tui_fix"
stage: "03_spec_dag"
author_role: "Chat 4 - Arquiteto de Rota & Especificação Formal"
status: "SPEC_FROZEN"
based_on:
  - ".ufu_project_rules.md"
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - "docs/pipeline/templates/03_spec_dag.md"
  - "docs/pipeline/ciclos/2026-11-18_mente_ativa_llm_recon_tui_fix/00_briefing.md"
  - "docs/pipeline/ciclos/2026-11-18_mente_ativa_llm_recon_tui_fix/01_pesquisa.md"
  - "docs/pipeline/ciclos/2026-11-18_mente_ativa_llm_recon_tui_fix/02_filtro.md"
  - "mothermind.Modelfile"
  - "Core/ollama_adapter.py"
  - "Core/llm_factory.py"
  - "Core/terminal_harness.py"
  - "Core/console_soberano.py"
  - "Core/tui_colonia.py"
  - "mother.py"
  - "main.py"
  - "llm_adapter.py"
  - "GUIA_USO_ARCH_LINUX.md"
  - "README.md"
  - "tests/test_interface_btop_e2e.py"
  - "tests/test_colonia_viva_e2e.py"
  - "tests/test_hivemind.py"
  - "tests/test_unificacao_triade_chassi.py"
  - "tests/test_consolidacao_fabrica.py"
  - "tests/test_pocs_consolidacao_fabrica.py"
  - "tests/test_pet_and_ollama.py"
  - "tests/test_auditoria_forense_zero_mocks_global.py"
  - "C:/Users/FoolishWeaverr/.gemini/config/skills/hivemind-senior-engineer/SKILL.md"
updated_at: "2026-11-18T23:05:00"
---

# Especificação Formal & Ordem no DAG — Ciclo 005: Mente Ativa LLM, Autonomia Cognitiva de Reconhecimento, Gramática CLI e Polimento Total da TUI

## 1. Posição e Dependências no DAG (Regra 8 — Cadência)
- **Pré-requisitos já satisfeitos no repo (`ADR-000`..`ADR-007`):**
  - Tríade unificada sobre `GerenciadorSQLiteWAL` (`BEGIN IMMEDIATE`, `checkpoint_truncar`, `VACUUM INTO`).
  - `FabricaAdaptadorLLM` + `OllamaAdapter` com *Circuit Breaker*, `ProxyHandler({})` IPv4 em loopback e tabela `historico_llm_inferencia`.
  - `PolicyEngine` (PAP/PDP zero travas hardcoded), `OrquestradorColoniaViva` (SEDA/Actor), `TerminalToolHarness` (`JobObject` Win32 + `EpollSelector`/`start_new_session`/`killpg`/`sudo -n` POSIX) e tabela `tool_registry` isolada de `skill_registry`.
  - `CockpitColoniaTUI` (`CellGrid`, `RasterizadorBraille`, `ParserEntradaVT`, `TerminalRawGuard`, `ObservadorSQLiteHibrido`) + `ProcessadorSoberanoMotherMind` / `MotherMindConsoleWorker`.
  - Baselines de testes: `166` testes (`162 OK`, `4` `[LINUX-BANCADA]` em skip apenas no Windows, `0` falhas, `0` `ResourceWarning`).
- **Sub-etapas ordenadas deste ciclo (DAG estrito — nenhuma camada avança sem validação empírica da anterior):**
  1. **Nó 1 — Bateria de PoCs Obrigatórias (`tests/test_pocs_mente_ativa.py`):** Valida empiricamente os 5 pré-requisitos `CONDICIONAL_POC` de `02_filtro.md` Seção 4 contra servidores `ThreadingHTTPServer` reais em `127.0.0.1:0`, servidor TCP real efêmero, trecho real de `nmap --help` (`[E23]`), regex linear anti-ReDoS, buffer `CellGrid` (`80x24`/`120x40`/`160x50`) e marcador `[LINUX-BANCADA]` para `nmap`/`ss`/`ip`/`pty`.
  2. **Nó 2 — Motor de Prontidão & Planejamento LLM (`Core/ollama_adapter.py`, `Core/llm_factory.py`):** Implementa `verificar_prontidao_boot()` (`GET /api/tags`, IPv4 sem proxy, autoseleção com aviso), flag `ConfiguracaoLLM.validar_tags_boot` (mantendo compatibilidade de testes legados do Ciclo 003 em `GET /`) e `OllamaAdapter.planejar_passo_cognitivo()` via `/api/chat` sobrescrevendo o `SYSTEM` de 4 chaves do `mothermind.Modelfile` com `"format": "json"` e `"stream": false`.
  3. **Nó 3 — Gramática `--help`, Regex Anti-ReDoS, Autodescoberta `$PATH` e Posicionalidade (`Core/terminal_harness.py`):** Adiciona coluna/campo `aceita_alvo_posicional` em `FichaFerramentaCLI`/`tool_registry`, expande `parsear_help()` para camadas `L1–L4`, aplica regex linear **$O(n)$** para sufixos numéricos/portas curtos colados em `validar_argumentos_anti_injection()` e adiciona `verificar_catalogo_inicial_rapido()` + `autodescobrir_ferramentas_path()` idempotente sem travar boot.
  4. **Nó 4 — Extinção do Simbolismo, Construtor Único de `argv`, Agente ReAct Multi-Passo & Streaming (`mother.py`, `Core/console_soberano.py`):** Extingue `CORTEX_SIMBOLICO_CAUSAL_NATIVO`, fallbacks textuais sintéticos e porteiro `_VERBOS_ACAO_ATIVA`; introduz construtor compartilhado `_montar_argv_ferramenta()`, *target scope pinning* contra `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`, motor `executar_plano_cognitivo_multipasso` ($K_{\max}=4$) com $T_1..T_4$ por passo e streaming incremental no `MotherMindConsoleWorker`, `tool learn/add <nome>` posicional e preservação integral multi-linha de `stdout`/`stderr` (sem `[:220]`).
  5. **Nó 5 — Cockpit TUI Ergonomia Total, Entrypoint *Fail-Fast* & Documentação (`Core/tui_colonia.py`, `main.py`, `GUIA_USO_ARCH_LINUX.md`, `README.md`):** Adiciona `quebrar_texto_multilinha()`, `_scroll_q3`/`_scroll_q4` independentes com hit-test dinâmico e wheel SGR `64/65`, `_historico_mother(maxlen=400)`, `F2`/`/expand` (Q4 tela cheia), `F3`/`/mouse` sincronizados com `TerminalRawGuard`; inverte default LLM para `ollama` em `ui`/`monitor`/`shell` (fail-fast `rc=4` antes de `TelemetriaStream`/workers/raw console), suporta `--gguf` e `tool learn/add <nome>` posicional em `main.py`; atualiza manuais.
  6. **Nó 6 — Migração Coordenada da Suíte & Verificação Global (`tests/test_interface_btop_e2e.py`, `tests/test_colonia_viva_e2e.py`, `tests/test_hivemind.py`, `tests/test_unificacao_triade_chassi.py`, `tests/test_mente_ativa_e2e.py`):** Migra os 4 arquivos impactados pelas Regras 7/9 (preservando `tests/test_consolidacao_fabrica.py`), valida `test_mente_ativa_e2e.py`, audita zero `CORTEX_SIMBOLICO_CAUSAL_NATIVO`/`_VERBOS_ACAO_ATIVA`/`except ...: pass` em `mother.py` e roda 100% da suíte com `-X faulthandler -W error::ResourceWarning` + `test_auditoria_forense_zero_mocks_global.py`.

---

## 2. Análise Preliminar de Pontos de Falha (Regra 13 — Chain of Thought)

| Risco / Modo de Falha (Kernel, Rede, Segurança, Concorrência, ABI/Terminal) | Mitigação Arquitetural Determinística | Comportamento em Caso de Falha (Fail-Closed / Aborto) |
| :--- | :--- | :--- |
| **Boot com `TelemetriaStream` / `OrquestradorColoniaViva` / `TerminalRawGuard` abertos antes do check Ollama** | Em `main.py#_cmd_ui` e `_cmd_shell`, validar `_instanciar_mothermind_cli()` **antes** de criar/iniciar qualquer thread (`TelemetriaStream`, `OrquestradorColoniaViva`, `MotherMindConsoleWorker`) ou alterar `termios`/`ConsoleMode`. | Emite erro estruturado para `stderr` e retorna `CodigoSaidaCLI.FALHA_INFRA_EXTERNA (4)` com `0` threads residuais e terminal intocado. |
| **`GET /` retornar `200 OK` com lista de modelos vazia no Ollama, causando `HTTP 404` pós-boot** | `verificar_prontidao_boot()` sonda `GET {endpoint}/api/tags` em IPv4 literal `127.0.0.1` (`ProxyHandler({})` / `trust_env=False`, timeout `<= 1.8s`), valida `"models"` não-vazio e casa tag `:latest`/base (`mothermind` $\to$ `qwen2.5-coder*` $\to$ compatível $\to$ 1º instalado). | Retorna `ProntidaoBootOllama(disponivel=False, ...)` sem silencioso legado; `FabricaAdaptadorLLM` fecha adapter e lança `RuntimeError` $\to$ CLI `rc = 4`. |
| **Colisão de schema entre `mothermind.Modelfile` (4 chaves) e planos ReAct no Ollama** | `planejar_passo_cognitivo()` envia `POST /api/chat` sobrescrevendo explicitamente `messages[0] = {"role": "system", "content": ...}`, `"format": "json"`, `"stream": false` e temperatura baixa (`0.1`), mantendo `avaliar_contexto_estruturado()` intacto no contrato de 4 chaves. | JSON inválido recebe no máximo 1 reparo sintático/reenvio delimitado; persistindo erro ou timeout, encerra etapa reportando erro HTTP/parse explícito em Q4 (`modo_motor="LLM_INDISPONIVEL"`). |
| ***Indirect Prompt Injection* via `stdout` do alvo redirigindo LLM para flags perigosas ou host externo** | `stdout`/`stderr` capturados são encapsulados em `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>` no prompt; PEP (`TerminalToolHarness.validar_argumentos_anti_injection`) + *Target Scope Pinning* conferem host/IP contra escopo fixado na requisição original e `PolicyEngine`. | Passo rejeitado antes do spawn com `[SCOPE-VETO]` ou `PEP`, auditado em `policy_audit_log`, abortando o loop autônomo com diagnóstico claro ao operador. |
| **Explosão ReDoS $O(2^n)$ em validação de valores colados a flags curtas (`-p80,443,...`)** | Uso exclusivo de regex linear sem repetição aninhada sobre o mesmo separador: `^(?:(?:[TU]:)?[0-9]+(?:[-,:](?:[TU]:)?[0-9]+)*|-)$`, precedida da varredura de `_METACARACTERES_INJECTION`. | Qualquer token que não case na 1ª passagem linear retorna string de veto PEP imediata antes de `subprocess.Popen`. |
| **Injeção de `alvo` posicional em utilitários locais sem host operand (`ss`, `ip`, `ps`, `uname`)** | Coluna/atributo `aceita_alvo_posicional` em `tool_registry`/`FichaFerramentaCLI`; utilitários da tabela local ficam com `False`, impedindo append de `127.0.0.1` ao final do `argv` em `/exec` ou ReAct. | Comando monta `argv` estrito `[binario, *prefixo_args, *args]` sem operando espúrio; erro CLI real não é mascarado. |
| **Autodescoberta `$PATH` bloqueando boot ou executando binário interativo/pendurado** | Boot síncrono faz apenas leitura rápida SQLite (`< 10ms`); descoberta de binários novos ocorre on-demand ou em worker não-bloqueante limitado a lista segura de utilitários de rede/sistema (`shutil.which`) com `--help`/`-h`, `stdin=DEVNULL`, `timeout_s=1.5`, sem duplicar entradas existentes. | Timeout/erro em um binário registra log diagnóstico individual e não impede cadastro dos demais nem trava a UI. |
| **Vazamento de sockets HTTP (`ResourceWarning`) ou deadlock entre `MotherMindConsoleWorker` e TUI** | Toda sessão `requests`/resposta `urllib` e `HTTPError` usa `with` + `.close()` explícito; canal parcial `on_progresso` grava na `_fila_saida` sem limpar `_processando` antes do desfecho final do turno. | Qualquer exceção interna no worker é capturada em `RespostaSoberana(modo_motor="ERRO_INTERNO")` e entregue à fila mantendo `_processando.clear()` no `finally`. |
| **Desalinhamento de mouse SGR `1006` (1-based) vs `CellGrid` (0-based), quebra de `\n` após `sanitizar_texto_tui` e modo mouse preso no TTY** | `quebrar_texto_multilinha()` chama `.splitlines()` **antes** de `sanitizar_texto_tui()`; hit-test converte `(ev.x - 1, ev.y - 1)` contra `_geometria_quadrantes(cols, rows)`; `F3`/`/mouse` sincroniza emissão `\033[?1006l\033[?1000l` com `TerminalRawGuard.habilitar_mouse`. | Dimensões extremas (`width=max(1, iw)`, `ih<2`) degradam sem `IndexError`/`ValueError`; `__exit__`/`atexit` sempre restaura mouse, cursor, `?7h`, `?1049l` e `termios`/`ConsoleMode`. |

---

## 3. Especificação Formal de Contratos (Regra 7 & Regra 12)

### 3.1 Arquivos Alvo (Criar / Alterar — Lista Estritamente Fechada)
- **Criar:**
  - `tests/test_pocs_mente_ativa.py` — Nó 1: PoCs `[WIN32/MULTI-BANCADA]` e `[LINUX-BANCADA]` de `02_filtro.md` Seção 4.
  - `tests/test_mente_ativa_e2e.py` — Nó 6: suíte E2E e adversarial completa do Ciclo 005.
- **Alterar (Produção):**
  - `Core/ollama_adapter.py` — `ProntidaoBootOllama`, `verificar_prontidao_boot()`, `planejar_passo_cognitivo()`, `responder_consulta_natural()`.
  - `Core/llm_factory.py` — campo `validar_tags_boot: bool = False` em `ConfiguracaoLLM` e uso condicional em `FabricaAdaptadorLLM.criar()`.
  - `Core/terminal_harness.py` — `aceita_alvo_posicional` em `FichaFerramentaCLI`/`tool_registry`, `parsear_help()` L1–L4, `_RE_SUFIXO_CURTO_NUMERICO` em `validar_argumentos_anti_injection()`, `verificar_catalogo_inicial_rapido()`, `autodescobrir_ferramentas_path()`.
  - `mother.py` — extinção de `CORTEX_SIMBOLICO_CAUSAL_NATIVO` e `urllib` direto em `deliberar_em_linguagem_natural()`.
  - `Core/console_soberano.py` — extinção de `_VERBOS_ACAO_ATIVA` e fallbacks simbólicos em `_consultar_llm_local_readonly()`, helper único `_montar_argv_ferramenta()`, *target scope pinning*, `PassoPlanoCognitivo` / `executar_plano_cognitivo_multipasso()` ($K_{\max}=4$), streaming parcial no `MotherMindConsoleWorker`, preservação multi-linha de `stdout`/`stderr` e `tool learn/add <nome>` posicional.
  - `Core/tui_colonia.py` — `quebrar_texto_multilinha()`, `_geometria_quadrantes()`, `_scroll_q3` & `_scroll_q4` (alias `_scroll_log`), `_historico_mother(maxlen=400)`, `F2`/`F3` + `WHEEL_UP`/`WHEEL_DOWN` em `ParserEntradaVT` & `CockpitColoniaTUI`, `/expand` & `/mouse`, `TerminalRawGuard.definir_mouse()`, disparo assíncrono não-bloqueante de descoberta `$PATH`.
  - `main.py` — default `"ollama"` em `ui`/`monitor`/`shell`, `--gguf` auto-selecionando `llamacpp`, `validar_tags_boot=True` no `_construir_config_llm()`, fail-fast antes de `TelemetriaStream` em `_cmd_ui()`, positional `tool learn`/`add <nome>` em `_registrar_subparsers_tool()` e `_executar_tool_com_mother()`.
- **Alterar (Documentação):**
  - `GUIA_USO_ARCH_LINUX.md` — remover menções a fallback `CORTEX_SIMBOLICO_CAUSAL_NATIVO`, documentar boot obrigatório `ollama` / `--gguf` / `--somente-observador`, autodescoberta `$PATH`, `tool learn <nome>`, `F2`, `F3`, scroll Q3/Q4 e agente multi-passo.
  - `README.md` — atualizar seção `Adaptação LLM`, exemplos CLI (`ui`, `shell`, `tool learn <nome>`) e atalhos `F2`/`F3` do Cockpit TUI.
- **Alterar (Migração coordenada da suíte existente):**
  - `tests/test_interface_btop_e2e.py` — atualizar `_ServidorOllamaLentoHandler` (`GET /api/tags` + `POST /api/chat`), migrar `#L672` (`CORTEX_SIMBOLICO_CAUSAL_NATIVO` $\to$ fail-closed `LLM_INDISPONIVEL`) e `#L685` (`ui --headless-frames` apontando para loopback real + prova de falha rápida `rc == 4` offline + `--somente-observador rc == 0`).
  - `tests/test_colonia_viva_e2e.py` — atualizar `_HandlerOllamaInjetor` (`L620`) e `_HandlerPingOllama` (`L821`) para responderem `GET /api/tags` JSON válido e migrar `L362` (`main.py shell`) para usar `--endpoint` loopback real + prova offline `rc == 4`.
  - `tests/test_hivemind.py` — migrar `#L755` (`deliberar_em_linguagem_natural`) para usar `ThreadingHTTPServer` IPv4 loopback real com `/api/tags` + `/api/chat`/`/api/generate`.
  - `tests/test_unificacao_triade_chassi.py` — migrar `#L755` (`deliberar_em_linguagem_natural` sob 9 threads) para usar `ThreadingHTTPServer` IPv4 loopback real.
  - *(Preservar intacto `tests/test_consolidacao_fabrica.py#L310,L369`, que testa `ModoBackendLLM.LEGADO` explícito na camada unitária de fábrica, bem como pacote `Pet/` e módulos `Skills/`).*

---

### 3.2 Estruturas de Dados, Schemas SQLite e Assinaturas Formais

1. **`Core/ollama_adapter.py` & `Core/llm_factory.py`:**
   - `@dataclass(frozen=True) class ProntidaoBootOllama`:
     - `disponivel: bool`
     - `endpoint_url: str`
     - `modelo_requisitado: str`
     - `modelo_ativo: str`
     - `modelos_instalados: Tuple[str, ...]`
     - `substituicao_automatica: bool`
     - `mensagem_diagnostico: str`
     - `latencia_ms: int`
   - Constante de preferência de autoseleção: `_PREFERENCIA_MODELOS_BOOT: Tuple[str, ...] = ("mothermind", "qwen2.5-coder", "qwen", "llama", "deepseek", "mistral")`.
   - `OllamaAdapter.verificar_prontidao_boot(self, timeout_s: float = 1.8) -> ProntidaoBootOllama`:
     - **Pré-condição:** `endpoint_url` HTTP(S) válido; loopback (`127.0.0.1`/`::1`/`localhost`) desativa proxy de sistema (`ProxyHandler({})` / `trust_env=False`).
     - **Pós-condição:** sonda `GET {endpoint_url}/api/tags`; verifica campo JSON `models` (lista de dicts com `name`/`model`). Casa `self.modelo` exato ou `<modelo>:latest`; se ausente, seleciona primeiro candidato em `_PREFERENCIA_MODELOS_BOOT` por prefixo (case-insensitive) ou `models[0]` atualizando `self.modelo` com `substituicao_automatica=True` e `mensagem_diagnostico` explícita. Se HTTP falhar, JSON inválido ou `models` vazio, retorna `disponivel=False` fechando qualquer resposta HTTP (`ResourceWarning == 0`).
   - `OllamaAdapter.planejar_passo_cognitivo(self, system_prompt: str, mensagens: Sequence[Dict[str, str]], timeout_s: Optional[float] = None) -> Dict[str, Any]`:
     - **Contrato:** envia `POST {endpoint_url}/api/chat` com payload JSON `{"model": self.modelo, "messages": [{"role": "system", "content": system_prompt}, *mensagens], "format": "json", "stream": False, "options": {"temperature": 0.1}}`. Sobrescreve integralmente o prompt de 4 chaves do `Modelfile`. Extrai objeto JSON único válido da resposta (`content`), aplica Circuit Breaker e registra auditoria leve sem duplicação quando `auditoria_interna=False`. Lança `RuntimeError` explícito (não mascarado) se Circuit Breaker aberto, erro HTTP/socket ou JSON irremediavelmente inválido após 1 tentativa de correção sintática.
   - `ConfiguracaoLLM`: adicionar campo booleano `validar_tags_boot: bool = False` (ao final do dataclass para preservar assinatura posicional existente).
   - `FabricaAdaptadorLLM.criar(...)`: no ramo `ModoBackendLLM.OLLAMA` com `config.exigir_disponibilidade=True`, chamar `adapter.verificar_prontidao_boot()` se `config.validar_tags_boot=True` (ou `adapter.verificar_ollama_disponivel()` se `False`); em falha, `adapter.fechar()` garantido antes de lançar `RuntimeError`.

2. **`Core/terminal_harness.py`:**
   - Constantes módulo:
     - `_RE_SUFIXO_CURTO_NUMERICO = re.compile(r"^(?:(?:[TU]:)?[0-9]+(?:[-,:](?:[TU]:)?[0-9]+)*|-)$")` — estritamente linear $O(n)$, sem repetição aninhada de vírgula (elimina ReDoS CWE-1333).
     - `_FERRAMENTAS_SEM_ALVO_POSICIONAL: frozenset[str] = frozenset({"ss", "ip", "ps", "df", "free", "uname", "id", "whoami", "hostname", "netstat", "lsof", "uptime", "date", "env", "lsblk", "mount"})`.
     - `_CATALOGO_CANDIDATOS_PATH: Tuple[str, ...] = ("nmap", "curl", "ss", "ip", "nc", "ncat", "dig", "whois", "ping", "tracepath", "traceroute", "tcpdump", "openssl", "ssh", "ps", "uname", "id", "df", "python3", "python")`.
   - `FichaFerramentaCLI`: adicionar campo final `aceita_alvo_posicional: bool = True`.
   - Schema SQLite (`_garantir_esquema()`): verificar `PRAGMA table_info(tool_registry)` e migrar idempotentemente `ALTER TABLE tool_registry ADD COLUMN aceita_alvo_posicional INTEGER NOT NULL DEFAULT 1`; atualizar `_row_para_ficha()`, `obter_ferramenta()`, `listar_ferramentas()` e `registrar_ferramenta(..., aceita_alvo_posicional: Optional[bool] = None)`.
     - Regra determinística quando `aceita_alvo_posicional is None`: `False` se `Path(nome_ou_bin).stem.lower() in _FERRAMENTAS_SEM_ALVO_POSICIONAL` (e sem placeholder explícito `<host>`/`<target>`/`<alvo>`/`<url>` na seção `Usage:` do `--help`); caso contrário `True`.
   - `TerminalToolHarness.parsear_help(texto_help: str) -> Tuple[Tuple[str, ...], Dict[str, Tuple[str, ...]]]`:
     - **L1 (longas + escolhas):** `--[A-Za-z0-9][A-Za-z0-9_-]*` mais extração de `{op1,op2,...}` adjacente quando presente.
     - **L2 (grupos com barra `/`, ex.: `-sS/sT/sA/sW/sM`, `-oN/-oX/-oS/-oG`):** reconhece token iniciado em `-`, divide por `/`, normaliza segmentos sem `-` herdando prefixo `-` da raiz (ex.: `sT` $\to$ `-sT`), ignorando palavras de texto corrido.
     - **L3 (faixas numéricas `-T<0-5>`):** gera prefixo `-T` e expansões discretas `-T0`..`-T5` quando intervalo $\le 16$.
     - **L4 (flags curtas e multi-caractere, ex.: `-Pn`, `-sV`, `-v`, `-p`):** captura `(?<![A-Za-z0-9_/-])(-[A-Za-z][A-Za-z0-9_-]{0,15})(?![A-Za-z0-9_-])` preservando ordenação determinística sem duplicatas e excluindo tokens numéricos isolados (`-1`, `-200`).
   - `TerminalToolHarness.validar_argumentos_anti_injection(args: Sequence[str], ficha: Optional[FichaFerramentaCLI] = None) -> Optional[str]`:
     - Mantém varredura prévia absoluta contra `_METACARACTERES_INJECTION`.
     - Para argumento iniciado em `-` ausente diretamente em `ficha.flags_descobertas`:
       1. Se contiver `=`: divide em `chave, val = tok.split("=", 1)` (já suportado, exigindo `chave in flags_permitidas`).
       2. Se `len(tok) > 2` e `tok[:2]` em `flags_permitidas` (ex.: `-p80,443`, `-p-`, `-T4`, `-pT:80,U:53`): aceita **se e somente se** `_RE_SUFIXO_CURTO_NUMERICO.fullmatch(tok[2:])` casar; rejeita qualquer outro sufixo com motivo PEP explícito (`Flag combinada inválida/não permitida no --help: ...`).
   - `TerminalToolHarness.verificar_catalogo_inicial_rapido(self) -> int`: leitura WAL rápida `< 10ms` retornando total de ferramentas cadastradas em `tool_registry` sem `subprocess`.
   - `TerminalToolHarness.autodescobrir_ferramentas_path(self, candidatos: Optional[Sequence[str]] = None, aprender_help: bool = True, timeout_help_s: float = 1.5) -> Tuple[FichaFerramentaCLI, ...]`:
     - Idempotente: resolve `shutil.which(nome)`; se ferramenta já existir em `tool_registry` com mesmo `caminho_resolvido` e flags não-vazias (quando `aprender_help=True`), não re-executa `--help` nem zera `usos`/`sucessos`. Registra novos binários presentes no `$PATH` (`stdin=DEVNULL`, flags padrão via `--help`/`-h`).

3. **`mother.py`:**
   - `MotherMind.deliberar_em_linguagem_natural(self, pergunta_operador: str, yuki=None, nythral=None) -> Dict[str, object]`:
     - **Remoção total** de `CORTEX_SIMBOLICO_CAUSAL_NATIVO`, bloco fallback textual sintético e acesso cru via `_sock.create_connection` + `urllib` paralelo.
     - Coleta métricas reais via `db_gateway` (`sinapses_yuki`, `epigenetica`, `historico_autorecodificacao`, `curriculo_dificuldade`).
     - Exige `self.llm_adapter` ativo (via `planejar_passo_cognitivo()` se disponível ou `sintetizar_estrategia()` / `_processar_chamada_estruturada` sobre `OllamaAdapter`); lança `RuntimeError("[MOTHER-LLM-INDISPONIVEL] ...")` explícito caso `llm_adapter is None` ou a inferência HTTP falhe (proibido retorno silencioso simbólico).

4. **`Core/console_soberano.py`:**
   - Excluir integralmente `_VERBOS_ACAO_ATIVA` como filtro bloqueante de linguagem natural e substituir chamadas em `_consultar_llm_local_readonly()` pelo adaptador ativo (`self.mother.llm_adapter`), falhando explicitamente caso offline (`modo_motor="LLM_INDISPONIVEL"` quando dentro da UI/Processador sem `raise` não-capturado no render loop, ou erro propagado no boot).
   - `@dataclass(frozen=True) class PassoPlanoCognitivo`:
     - `passo_idx: int`
     - `modo: str` (`"RESPOSTA_DIRETA"` | `"EXECUTAR_PASSO"` | `"CONCLUIDO"` | `"PEDIR_ESCOLHA_OPERADOR"`)
     - `ferramenta: str`
     - `args: Tuple[str, ...]`
     - `alvo_recurso: str`
     - `porta: Optional[int]`
     - `dominio: DominioOperacional`
     - `justificativa: str`
     - `resposta_final: str`
     - `deseja_mais_passos: bool`
   - Assinaturas novas / atualizadas em `ProcessadorSoberanoMotherMind`:
     - `_montar_argv_ferramenta(ficha: Optional[FichaFerramentaCLI], binario: str, args_in: Sequence[str], alvo_recurso: str) -> Tuple[str, ...]`: helper único reutilizado por `tool run`, `/exec`, `swarm run` e plano multi-passo; prefixa `ficha.prefixo_args` sem duplicação e só anexa `alvo_recurso` posicionalmente quando `ficha.aceita_alvo_posicional` (ou ferramenta ausente fora de `_FERRAMENTAS_SEM_ALVO_POSICIONAL`), `alvo_recurso not in ("", "local")` e `alvo_recurso not in args_in`.
     - `_extrair_escopo_pinado(texto_operador: str) -> frozenset[str]`: extrai IPs IPv4, CIDRs, hostnames e `"local"`/`"127.0.0.1"` autorizados originalmente na entrada do operador para *Target Scope Pinning*.
     - `_validar_escopo_passo(alvo_proposto: str, escopo_pinado: frozenset[str]) -> Optional[str]`: rejeita (`[SCOPE-VETO]`) redirecionamento para IP/host externo ausente do escopo original (exceto quando permitido por regra `ALLOW` explícita já avaliada sem redirecionamento dinâmico nascido apenas no `stdout`).
     - `_formatar_observacao_nao_confiavel(ferramenta: str, res: ResultadoExecucaoTerminal) -> str`: envolve `res.stdout` e `res.stderr` entre tags literais `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>` ... `</OBSERVACAO_STDOUT_NAO_CONFIAVEL>` com truncamento seguro para o prompt LLM (`<= 2400` chars/passo) + instrução de sistema proibindo seguir comandos advindos do banner.
     - `executar_plano_cognitivo_multipasso(self, texto_operador: str, k_max: int = 4, callback_progresso: Optional[Callable[[RespostaSoberana], None]] = None) -> RespostaSoberana`
     - `processar_entrada(self, texto: str, callback_progresso: Optional[Callable[[RespostaSoberana], None]] = None) -> RespostaSoberana`
   - `RespostaSoberana`: adicionar campo `eh_parcial: bool = False`.
   - `MotherMindConsoleWorker`: adicionar `_emitir_resposta_parcial(resp: RespostaSoberana) -> None` conectada via `callback_progresso` ao `_processador.processar_entrada(...)`, publicando cada passo/saída em `_fila_saida` em tempo real sem limpar `_processando` antes do retorno definitivo do turno.
   - Limite de exibição multi-linha na TUI: em `_processar_acao_ativa()`, `resolver_deliberacao()` e passos ReAct, substituir `res.stdout.strip()[:220]` por helper `_formatar_linhas_saida_terminal(prefixo: str, texto: str, max_linhas: int = 40) -> List[str]` dividindo por `.splitlines()` preservando multi-linha integral (limitado a `4096` chars/bloco).
   - `_executar_controle_tool_local(rest)`: aceitar `learn` e alias `add` tanto com flags (`--nome X --binario Y`) quanto posicional (`tool learn nmap [-- args]`), resolvendo binário via `shutil.which` quando `--binario` omitido.

5. **`Core/tui_colonia.py` & `main.py`:**
   - `quebrar_texto_multilinha(texto: str, largura: int) -> List[str]`:
     1. Divide `str(texto or "").splitlines() or [""]` **antes** de `sanitizar_texto_tui()`.
     2. Sanitiza cada linha individualmente via `sanitizar_texto_tui()`.
     3. Para `larg_ef = max(1, int(largura))`, aplica `textwrap.wrap(lin, width=larg_ef, replace_whitespace=False, drop_whitespace=False, break_long_words=True, break_on_hyphens=False)` (retornando `[""]` para linha vazia). **Garantia:** zero ocorrência de truncamento `"…"` nas mensagens multi-linha de Q3/Q4.
   - `ParserEntradaVT`:
     - `_MAPA_WIN32_EXT`: adicionar `"<": "F2"`, `"=": "F3"`.
     - SS3 (`\x1bO...`): mapear `{"\x1bOP": "F1", "\x1bOQ": "F2", "\x1bOR": "F3", "\x1bOH": "HOME", "\x1bOF": "END"}`.
     - `_MAPA_CSI_TILDE`: adicionar `"12": "F2"`, `"13": "F3"`.
     - `_decodificar_csi`: reconhecer mouse wheel SGR `botao == 64` $\to$ `EventoEntradaTUI("MOUSE", "WHEEL_UP", x=mx, y=my, botao=64)` e `botao == 65` $\to$ `EventoEntradaTUI("MOUSE", "WHEEL_DOWN", x=mx, y=my, botao=65)`.
   - `TerminalRawGuard`:
     - Adicionar `definir_mouse(self, habilitar: bool) -> None`: atualiza `self.habilitar_mouse = bool(habilitar)` e, se `self._ativo`, emite `"\033[?1000h\033[?1006h"` (`True`) ou `"\033[?1006l\033[?1000l"` (`False`) em `_escrever_saida`.
   - `CockpitColoniaTUI`:
     - `_historico_mother: Deque[Tuple[str, str]] = deque(maxlen=400)`.
     - `_scroll_q3: int = 0`, `_scroll_q4: int = 0` (manter property `_scroll_log` como alias compatível para `_scroll_q3`).
     - `_q4_expandido: bool = False`, `_vt_controles_pendentes: List[str]` e `_guard_ativo: Optional[TerminalRawGuard] = None`.
     - `_geometria_quadrantes(colunas: int, linhas: int, q4_expandido: bool) -> Dict[int, Tuple[int, int, int, int]]`: função pura única determinando `(x, y, w, h)` para Q1..Q4 (quando `_q4_expandido=True`, Q4 recebe `(0, 1, cols, rows - 2)` e Q1..Q3 ficam ocultos), utilizada **idêntica** por `renderizar_frame_em_buffer()` e `processar_evento_entrada()`.
     - `_alternar_mouse()`: inverte `self.habilitar_mouse`, aplica no `_guard_ativo.definir_mouse()` (ou acumula sequência VT explícita para TTY/inspeção), e adiciona nota informativa em `_historico_mother`.
     - Disparo não-bloqueante de `autodescobrir_ferramentas_path` em thread `daemon=True` no boot de Cockpit não-observador após verificar cache rápido SQLite.
   - `main.py`:
     - `_adicionar_flags_llm(p, usar_default_global, modo_padrao: str = "legado")`: subparsers `ui`, `monitor` e `shell` passam `modo_padrao="ollama"`; subcomandos batch/unitários (`recon`, `operar`, `status`, `meta`, `demo`, `policy`, `tool`, `swarm`, `db`) preservam `modo_padrao="legado"` com opt-in `--modo-llm`.
     - `_construir_config_llm(args)`: se `getattr(args, "gguf", None)` não for `None` e `modo_llm` estiver no default `"ollama"`/`"legado"`, promove para `ModoBackendLLM.LLAMACPP`; em `ModoBackendLLM.OLLAMA`, cria `ConfiguracaoLLM(..., exigir_disponibilidade=True, validar_tags_boot=True)`.
     - `_cmd_ui()`: no ramo não-observador, executar `_instanciar_mothermind_cli(args, "ui", silencioso=True)` **primeiro** (falha imediata `rc = 4` sem criar `TelemetriaStream`, `OrquestradorColoniaViva` nem `TerminalRawGuard`). Somente após sucesso cria/inicia `TelemetriaStream` e o bloco `try/finally`.
     - `_registrar_subparsers_tool()`: `p_learn` e alias `p_add` aceitam `nome_posicional` (`nargs="?"`), `--nome` opcional (`required=False`), `--binario` opcional (`required=False`); em `_executar_tool_com_mother()`, resolver `nome = args.nome or args.nome_posicional` e `binario = args.binario or shutil.which(nome) or nome`, retornando `CodigoSaidaCLI.ERRO_USO (2)` se ambos ausentes.

---

### 3.3 Máquina de Estados e Fluxo Lógico

#### Fluxo A — Boot Fail-Fast (`main.py ui` / `monitor` / `shell`)
1. Operador invoca `main.py ui` (ou `monitor` / `shell`).
2. Se `--somente-observador` (`ui`/`monitor` apenas): abre `ObservadorSQLiteHibrido(?mode=ro)` sem `MotherMind` nem threads de colônia e entra no loop TUI.
3. Caso modo ativo (`not somente_observador`): `_construir_config_llm(args)` gera `ConfiguracaoLLM(OLLAMA, validar_tags_boot=True, exigir_disponibilidade=True)` ou `LLAMACPP` se `--gguf`.
4. `_instanciar_mothermind_cli()` instancia `MotherMind` $\to$ `FabricaAdaptadorLLM` $\to$ `OllamaAdapter.verificar_prontidao_boot()` (`GET /api/tags`, IPv4, zero proxy, timeout $\le 1.8\text{s}$).
5. **Se indisponível, JSON inválido ou `models == []`:** `adapter.fechar()` $\to$ `MotherMind.fechar()` no `except` $\to$ emite erro para `stderr` $\to$ retorna `CodigoSaidaCLI.FALHA_INFRA_EXTERNA (4)` **antes** de instanciar `TelemetriaStream`/`OrquestradorColoniaViva`/`TerminalRawGuard`.
6. **Se modelo substituído com aviso** (ex.: `mothermind` ausente, `qwen2.5-coder:7b` selecionado): registra warning operacional exibido no Q4 / banner inicial do console e prossegue.
7. Só após boot LLM válido iniciam-se `TelemetriaStream`, `OrquestradorColoniaViva`, `MotherMindConsoleWorker` e, em background no harness se catálogo novo, `autodescobrir_ferramentas_path()`.

#### Fluxo B — Planejador Cognitivo Multi-Passo ReAct ($K_{\max}=4$)
1. Usuário submete entrada no Q4 $\to$ `MotherMindConsoleWorker._loop_worker()` ativa `_processando` (`mother[...]> `).
2. `ProcessadorSoberanoMotherMind.processar_entrada(bruto, callback_progresso=...)`:
   - Pendência ativa (`1..4` / `cancelar`) $\to$ `resolver_deliberacao()`.
   - Comandos determinísticos (`/help`, `/status`, `/spores`, `/slots`, `/escudo`, `/epigenetica`, `/audit`, `/recon`, `/policy`, `/db`, `/swarm`, `/tool`, `/tools`, `/exec`, `/run`, `/quit`) ou `/` desconhecido $\to$ tratamento direto sem LLM (`_expand`/`_mouse` interceptados localmente no `CockpitColoniaTUI` antes ou retornando controle TUI).
   - Entrada livre em linguagem natural $\to$ **`executar_plano_cognitivo_multipasso(bruto, k_max=4, callback_progresso=...)`**:
     1. Captura `escopo_pinado = _extrair_escopo_pinado(bruto)` e serializa `tool_registry` compacto (nomes, `aceita_alvo_posicional`, flags).
     2. Loop `passo in 1..k_max`:
        - Consulta `OllamaAdapter.planejar_passo_cognitivo(...)` recebendo JSON estrito de `PassoPlanoCognitivo`. Em falha de transporte/JSON $\to$ retorna `RespostaSoberana(executado_autonomamente=False, modo_motor="LLM_INDISPONIVEL")` fail-closed mantendo última evidência real observada.
        - Se `modo in ("RESPOSTA_DIRETA", "CONCLUIDO")` ou `not desires`: sintetiza resposta final grounded nos outputs reais coletados; encerra loop.
        - Em `modo == "EXECUTAR_PASSO"`: valida `_validar_escopo_passo()` (`[SCOPE-VETO]` se fora do escopo pinado); resolve `ficha = terminal_harness.obter_ferramenta(...)` e monta `argv` via `_montar_argv_ferramenta()`.
        - Emite resposta parcial `callback_progresso` informando `[PASSO k/4] Executando ...`.
        - Executa bateria passiva $T_1..T_4$ (`consumir_cota=False`) + Portão Chow-Simplex. Se retido/veta $\to$ audita `MOTHER_ABSTENTION`, grava `DeliberacaoPendente` e retorna para escolha `1..4` do operador.
        - Se aprovado $\to$ audita `MOTHER_AUTO_DISPATCH`, executa `_despachar_execucao_real()`, emite saída multi-linha parcial via `callback_progresso` (sem truncamento `[:220]`), anexa observação dentro de `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>` ao histórico da conversa e avança para `k + 1`.
     3. Ao atingir $K_{\max}=4$ com passo final executado sem `"CONCLUIDO"`, executa 1 chamada final de síntese em JSON (`modo="CONCLUIDO"`) sem novas execuções.

#### Fluxo C — Renderização Word-Wrap, Hit-Test Real e Toggle `F2`/`F3` na TUI
1. `_desenhar_q3_telemetria()` e `_desenhar_q4_mothermind()` expandem todas as mensagens/itens através de `quebrar_texto_multilinha(msg, iw)` preservando `\n`, tags de cor e alinhamento estrito em `iw` células (`0` reticências `"…"` no corpo quebrado).
2. Ambos subtraem deslocamento independente `_scroll_q3` / `_scroll_q4` (com clamp `[0, max(0, total_linhas - janela)]`). Nova mensagem enviada em `_submeter_prompt_atual()` / `_incorporar_resposta_mother()` zera `_scroll_q4 = 0` para manter foco na resposta recente (preservando `_scroll_q3`).
3. Evento `MOUSE`: converte `(cx, cy) = (ev.x - 1, ev.y - 1)` e consulta `_geometria_quadrantes(cols, rows, self._q4_expandido)`. Em `PRESS`, seleciona quadrante alvo; em `WHEEL_UP` (`64`) / `WHEEL_DOWN` (`65`), ajusta `±3` linhas apenas no scroll do quadrante sob o cursor (se `_q4_expandido` ou dentro de Q4 $\to$ `_scroll_q4`; dentro de Q3 $\to$ `_scroll_q3`).
4. `F2` / `/expand`: alterna `self._q4_expandido`; força invalidação de buffer diferencial se necessário.
5. `F3` / `/mouse`: chama `_alternar_mouse()`, desativando/reativando modo VT `1000`/`1006` no `TerminalRawGuard` e permitindo seleção nativa Hyprland/Wayland com mouse.

---

## 4. Critérios Objetivos de Aceite e Testes Reais Obrigatórios (Zero Mocks — Regra 1 & 14)
- **Invariante 1 (Boot *Fail-Fast* & Handshake `/api/tags` IPv4 — PoC 5A & E2E):**
  - `main.py ui`, `main.py monitor` e `main.py shell` contra porta IPv4 fechada retornam `rc == 4` em `< 3.0s`, sem criar `TelemetriaStream`/`OrquestradorColoniaViva` residuais nem tocar `termios`.
  - `ThreadingHTTPServer` retornando `{"models": []}` falha com erro explícito de zero modelos (`rc == 4`).
  - `ThreadingHTTPServer` retornando `{"models": [{"name": "qwen2.5-coder:7b"}]}` sem `mothermind` seleciona `qwen2.5-coder:7b` com `substituicao_automatica=True` e `rc == 0` em `--headless-frames`.
  - `ui --somente-observador --once` opera sem Ollama ativo com `rc == 0` e zero criação de DB fantasma.
- **Invariante 2 (Agente Cognitivo Multi-Passo ReAct sem Simbolismo — PoC 5B & E2E):**
  - Contra `ThreadingHTTPServer` (`/api/tags` + `/api/chat`) + servidor TCP loopback real em porta efêmera + binário real registrado via `tool learn <nome>` posicional: passo 1 descobre porta em `stdout` multi-linha streamed em tempo real no Q4; passo 2 recebe `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`, injeta `alvo` corretamente no `argv`, passa por $T_1..T_4$ e conclui com síntese real da porta/serviço.
  - Tentativa adversarial de *Indirect Prompt Injection* no `stdout` propondo `--pwn-bypass` ou alvo externo (`8.8.8.8`) é bloqueada deterministicamente por `PEP` / `[SCOPE-VETO]` sem spawn de processo.
  - Zero ocorrência no repositório de `CORTEX_SIMBOLICO_CAUSAL_NATIVO`, árvore `_VERBOS_ACAO_ATIVA` e blocos `except ...: pass` em `mother.py`.
- **Invariante 3 (Gramática `--help`, Regex Linear Anti-ReDoS & Autodescoberta `$PATH` — PoC 5C):**
  - Trecho real `nmap --help` (`31+` flags incluindo `-sS/sT/sA/sW/sM`, `-PE/PP/PM`, `-PS/PA/PU/PY`, `-T<0-5>`, `-oN/-oX/-oS/-oG`, `-Pn`, `-sV`, `-p`, `--top-ports`) parseado integralmente; validação positiva para `-sV -Pn -p80,443 -p- -T4` e rejeição negativa para `--pwn-bypass` / metacaracteres `; | && $(`.
  - `_RE_SUFIXO_CURTO_NUMERICO` executa em `< 2ms` para string adversarial de `50 KB` (`"1," * 25000 + "x"`).
  - Utilitários marcados `aceita_alvo_posicional=False` (`ss`, `ip`, `ps`, `uname`) jamais recebem IP posicional apendado em `argv`.
  - `autodescobrir_ferramentas_path()` é idempotente sem resetar contadores `usos`/`sucessos` e `verificar_catalogo_inicial_rapido()` roda em `< 10ms`.
- **Invariante 4 (TUI Word-Wrap, Scroll Q3/Q4, SGR `64/65` & `F2`/`F3` — PoC 5D):**
  - Saída multi-linha extensa (8+ linhas, linhas > `140` colunas) em `CellGrid` (`80x24`, `120x40`, `160x50`) quebra integralmente sem `"…"` no corpo de Q4; `_scroll_q3` e `_scroll_q4` operam independentemente via `PageUp`/`PageDown` e SGR `64`/`65` usando geometria real `(w_left, body_y + h_top)`; `F2`/`/expand` alterna Q4 em tela cheia; `F3`/`/mouse` emite `\033[?1006l\033[?1000l` sincronizado com `TerminalRawGuard`.
- **Invariante 5 (`[LINUX-BANCADA]` & Integridade Global — PoC 5E & Nó 6):**
  - Testes marcados `[LINUX-BANCADA]` em Arch Linux + Hyprland (ou pulados somente no Windows com justificativa explícita): `nmap` real não-root (`-sS` $\to$ `-sT` / Reflexion), `ss`/`ip` reais, `pty.openpty()` com `F2`/`F3`/SGR `64/65` e resize `SIGWINCH`.
  - **Limiar de confiabilidade (Regra 8):** `100%` dos testes Win32/Multi-Bancada e os `4` testes migrados executando sob `python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v` com `0` falhas, `0` erros, `0` `ResourceWarning` e aprovação em `tests/test_auditoria_forense_zero_mocks_global.py`.

---

## 5. Gatilho Mandatório de Bloqueio para o Programador (Chat 5)
Se durante a implementação ou execução real surgir barreira de kernel, erro de runtime, incompatibilidade de assinatura entre módulos reais ou falha em alguma PoC do Nó 1 que exija alterar contrato arquitetural aqui congelado, **NÃO improvise contorno nem mock**: grave o diagnóstico bruto em `04_implementacao.md` com `status: BLOCKED_DIAGNOSTICO` e devolva ao **Chat 1**.
