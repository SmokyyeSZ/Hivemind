---
cycle_id: "2026-11-18_mente_ativa_llm_recon_tui_fix"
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
  - "main.py"
  - "mother.py"
  - "mothermind.Modelfile"
  - "Core/llm_factory.py"
  - "Core/ollama_adapter.py"
  - "Core/console_soberano.py"
  - "Core/terminal_harness.py"
  - "Core/tui_colonia.py"
  - "tests/test_hivemind.py"
  - "tests/test_unificacao_triade_chassi.py"
  - "tests/test_consolidacao_fabrica.py"
  - "tests/test_colonia_viva_e2e.py"
  - "tests/test_interface_btop_e2e.py"
  - "../.agents/skills/falsify/SKILL.md"
  - "../.agents/skills/architecture-review/SKILL.md"
  - "../.agents/skills/autonomous-agents/SKILL.md"
updated_at: "2026-11-18T22:58:00-03:00"
---

# Veredito do Filtro Cético & Ancoramento no Código — `Mente IA Ativa Obrigatória (Fail-Fast sem LLM), Planejador Autônomo de Reconhecimento Multi-Passo, Autodescoberta de Arsenal e Reforma de Usabilidade TUI`

## 1. Decisão Geral: `PARTIAL`

A arquitetura **A1 + B1 + C1 + D1** de `01_pesquisa.md` tem lastro sólido Tier 1/2 para eliminar o fallback simbólico `CORTEX_SIMBOLICO_CAUSAL_NATIVO`, impor *fail-fast* sem IA ativa (`rc == 4`), habilitar planejamento autônomo multi-passo, destravar o `nmap --help` no PEP anti-injection e corrigir *word-wrap*/scroll da TUI. Porém, a rota **sobrevive apenas em modo `PARTIAL` após cinco cortes/correções obrigatórias descobertas na inspeção física e de código real**:

1. **Colisão de Schema JSON entre `mothermind.Modelfile` / `OllamaAdapter` e o Planejador ReAct (`B1`):** `mothermind.Modelfile#L33-L44` e `Core/ollama_adapter.py#L117-L122` impõem ao modelo apenas as 4 chaves canônicas (`decisao`, `justificativa`, `confianca_estimada`, `acoes_recomendadas`), enquanto `B1` (`01_pesquisa.md#L120`) espera 9 chaves (`tipo_resposta`, `ferramenta`, `args`, `alvo`, ...). Sem um contrato explícito em `/api/chat` com sobrescrita de prompt de sistema + validação/normalização estruturada no `OllamaAdapter` (reaproveitando `_executar_requisicao_threaded` sem abrir urllib paralelo), um modelo `qwen2.5-coder:7b` compilado com o `Modelfile` devolverá chaves incompatíveis em produção.
2. **Vulnerabilidade ReDoS e Risco de Quebra na Injeção Cega de `alvo` (`B1`/`C1`):**
   - A regex proposta em `01_pesquisa.md#L163` (`^(?:[0-9]+(?:[-,:][0-9]+)*(?:,[0-9]+(?:[-,:][0-9]+)*)*|-)$`) possui quantificadores ambíguos sobrepostos em `,` e `*`, sujeita a *backtracking* exponencial em entradas inválidas — deve ser cortada em favor de expressão estritamente linear $O(n)$ (`^(?:(?:[TU]:)?[0-9]+(?:[-,:](?:[TU]:)?[0-9]+)*|-)$`).
   - Anexar `alvo` incondicionalmente ao `argv` (`01_pesquisa.md#L125`) quebra utilitários estritamente locais da própria lista de autodescoberta (`ss`, `ip`, `ps`, `df`, `uname`, `id`, `whoami`, `netstat`, onde `ss -tulpn 127.0.0.1` falha com erro de sintaxe); exige distinção declarativa (`aceita_alvo_posicional`) + fixação estrita do escopo do alvo autorizado contra desvios por *Indirect Prompt Injection* no `stdout`.
3. **Lacunas de Streaming e Geometria Real na TUI (`B1`/`D1`):** `MotherMindConsoleWorker._loop_worker` (`Core/console_soberano.py#L2186-L2209`) só enfileira a resposta final após o retorno integral de `processar_entrada()`, e `CockpitColoniaTUI._historico_mother` (`Core/tui_colonia.py#L1127`) tem `maxlen=80` (despejando o Passo 1 antes do fim do scan) enquanto o hit-test de mouse (`#L1239-L1244`) usa `cols // 2` / `rows // 2` fixos em vez da geometria real `w_left` e `body_y + h_top` (`#L1598-L1601`), além de o texto `stdout` precisar de teto defensivo razoável na tela para não saturar o `deque`/`textwrap`.
4. **Impacto Confirmado na Suíte Atual de `166` Testes (`ADR-007`):** A remoção de `CORTEX_SIMBOLICO_CAUSAL_NATIVO` e a mudança do default CLI para `ollama` quebram deliberadamente **4 arquivos da suíte existente (5 pontos verificados)** (`tests/test_interface_btop_e2e.py#L672,L685`, `tests/test_colonia_viva_e2e.py#L362`, `tests/test_hivemind.py#L755` e `tests/test_unificacao_triade_chassi.py#L755`), que precisam ser migrados no mesmo ciclo para validar *fail-fast* (`rc == 4`) e servidor loopback real `ThreadingHTTPServer` (`00_briefing.md#L107`), preservando `ModoBackendLLM.LEGADO` apenas para testes unitários não-cognitivos quando passado explicitamente em Python (`test_consolidacao_fabrica.py#L310`).
5. **Fronteira Windows 11 x Arch Linux + Lacuna de Governança:** Nesta estação Windows 11 x64 não há kernel Linux/Hyprland nem suite `nmap` instalada de fábrica no ambiente CLI para validar permissões `-sS` (root/`CAP_NET_RAW`) vs `-sT` ou seleção SGR em `kitty`/`alacritty`/`foot` — esses requisitos permanecem `[LINUX-BANCADA]`. (`AGENTS.md` continua ausente no disco; normativas lidas em `.ufu_project_rules.md` e `PROTOCOLO.md`).

Os concorrentes **A2, B2, C2 e D2** foram **descartados**. Nenhuma entrada negativa foi gravada em `ADR_LOG.md` pois `status != REJECTED`.

---

## 2. Triagem Epistêmica das Fontes e Mecanismos

| Item / Candidato de `01_pesquisa.md` | Veredito (`OURO` \| `CONDICIONAL_POC` \| `DESCARTADO`) | Motivo Técnico / Prova de Impossibilidade ou Risco |
| :--- | :--- | :--- |
| Corpus `[E1]`–`[E20]` (`01_pesquisa.md#L47-L66`) | **`OURO`** | Autoridades Tier 1/2 auditadas (Ollama REST docs, RFC 9110/8259/6724, ReAct, Plan-and-Solve, Reflexion, NIST SP 800-115/800-53, Chow/Sha, POSIX.1-2017 Cap. 12, `getopt(3)`, Nmap Ref Guide, Python stdlib, XTerm SGR `64/65`, CWE-78/OWASP LLM01, BHP/ANP, skills locais). Zero Tier 0. |
| Evidências Tier 3 `[E21]`–`[E24]` (`01_pesquisa.md#L67-L70`) | **`CONDICIONAL_POC`** | Corretamente rotuladas com `[REQUER_POC_BANCADA]` e confirmadas na inspeção do repositório (`main.py`, `mother.py`, `Core/console_soberano.py`, `Core/terminal_harness.py`, `Core/tui_colonia.py`); exigem validação integrada pós-mudanças. |
| **Candidato A1 (Boot *fail-fast* via `GET /api/tags` IPv4 + autodescoberta + extinção de `CORTEX_SIMBOLICO_CAUSAL_NATIVO`)** | **`CONDICIONAL_POC`** | Tecnicamente coerente com `[E1]`–`[E3]` e Regras 7/9; exige casar tag base (`name.split(":")[0]`), manter `ConfiguracaoLLM.endpoint_url` padrão `127.0.0.1:11434`, alocar `TelemetriaStream` apenas após `_instanciar_mothermind_cli` e migrar os 4 testes existentes impactados (`[REQUER_POC_BANCADA]`). |
| **Candidato A2 (`GET /` ou fallback para `CORTEX_SIMBOLICO_CAUSAL_NATIVO`)** | **`DESCARTADO`** | `GET /` retorna `200 OK` com zero modelos instalados (`HTTP 404` pós-boot); qualquer fallback simbólico viola explicitamente as Regras 7 e 9 e `PROTOCOLO.md#L31-L34`. |
| **Candidato B1 (Agente cognitivo ReAct/Plan-Execute $K_{\max}=4$ + $T_1..T_4$ por passo)** | **`CONDICIONAL_POC`** | Sólido em `[E4]`–`[E8]`/`[E14]`/`[E18]`, porém **condicional** a: (a) resolver conflito de schema JSON com `mothermind.Modelfile#L33-L38` via `/api/chat` no `OllamaAdapter`; (b) tornar injeção posicional de `alvo` condicional a ferramentas que aceitam host (`!= ss/ip/ps/uname`); (c) impor *target scope pinning* entre passos contra *Indirect Prompt Injection*; e (d) canal de progresso parcial em `MotherMindConsoleWorker` (`[REQUER_POC_BANCADA]`). |
| **Candidato B2 (Script shell único ou árvores fixas `if/else`)** | **`DESCARTADO`** | Quebra `shell=False` (`CWE-78`), ignora portas descobertas dinamicamente no `stdout` e viola a Regra 9. |
| **Submecanismo de C1: regex `^(?:[0-9]+(?:[-,:][0-9]+)*(?:,[0-9]+(?:[-,:][0-9]+)*)*|-)$`** | **`DESCARTADO`** *(substituir)* | Possui backtracking exponencial potencial (**ReDoS**) por aninhar `,` nos grupos interno e externo repetidos. Substituir pela forma linear não ambígua `^(?:(?:[TU]:)?[0-9]+(?:[-,:](?:[TU]:)?[0-9]+)*|-)$`. |
| **Candidato C1 (Parser L1–L4 + `autodescobrir_ferramentas_path` + `tool learn <nome>`)** | **`CONDICIONAL_POC`** | Resolve o caso real `nmap --help` comprovado em `[E23]` mantendo `shell=False` e bloqueio de metacaracteres; condicional à substituição da regex anti-ReDoS, execução assíncrona em background de binários novos (sem travar boot) com lista segura de `--help`/`-h` e validação Linux real para `-sS` vs `-sT` (`[LINUX-BANCADA]`). |
| **Candidato C2 (Varrer todo `/usr/bin` ou desabilitar PEP `--help`)** | **`DESCARTADO`** | Latência e risco de binários interativos no boot; remover a whitelist de flags reabre *Indirect Prompt Injection* (`ADR-005`, `[E14]`). |
| **Candidato D1 (`quebrar_texto_multilinha` + `_scroll_q3`/`_scroll_q4` + SGR `64/65` + `F2`/`F3`)** | **`CONDICIONAL_POC`** | Resolve exatamente os truncamentos observados em `Core/tui_colonia.py#L254` e `Core/console_soberano.py#L1616`; condicional a guardar `width = max(1, iw)`/`subsequent_indent`, usar geometria dinâmica `(w_left, body_y + h_top)` no roteamento do mouse, elevar `_historico_mother.maxlen` (`80 -> 400`), ampliar códigos `F2`/`F3` e sincronizar `TerminalRawGuard.habilitar_mouse` no toggle `F3` (`[REQUER_POC_BANCADA]`, `[LINUX-BANCADA]` para Wayland/TTY real). |
| **Candidato D2 (Scroll horizontal sem *word-wrap*)** | **`DESCARTADO`** | Impede leitura completa de relatórios multi-linha e opções `(Recomendado)`, violando `H4`. |

### Detalhamento do que foi DESCARTADO (Metáforas Vazias, Tier 0/3 sem Lastro ou Incompatíveis com o SO)
- **Qualquer subsistência de `CORTEX_SIMBOLICO_CAUSAL_NATIVO`, fallback silencioso para `ModoBackendLLM.LEGADO` no CLI (`main.py ui`/`monitor`/`shell`), ou porteiro `_VERBOS_ACAO_ATIVA` (`Core/console_soberano.py#L92-L120,L2095`):** Cortes exigidos integralmente pelas Regras 7 e 9; pedidos em linguagem natural vão ao modelo de IA ativo, nunca a árvores léxicas de palavras-chave.
- **Regex com backtracking aninhado para argumento curto colado (`01_pesquisa.md#L163`):** Cortada por risco de degradação $O(2^n)$ em strings malformadas e substituída por padrão estritamente linear $O(n)$.
- **Injeção posicional irrestrita de `alvo` no final de todo `argv`:** Cortada para ferramentas locais sem operando de host (`ss`, `ip`, `ps`, `df`, `uname`, `id`, `whoami`, `netstat`), evitando falhas sintáticas determinísticas quando o LLM invocar diagnósticos de host local junto de contexto com `alvo`.
- **Assunção implícita de compatibilidade com o `Modelfile` sem override de schema JSON:** Rejeitada; o runtime deve enviar o schema JSON da etapa explicitamente via `OllamaAdapter` (`role="system"`, `"format": "json"`) e falhar de forma explícita caso o modelo não produza JSON válido após reparo simples.
- **Manutenção de `main.py ui`/`shell` iniciando sem Ollama ou mantendo `TelemetriaStream` criada antes do boot LLM (`main.py#L1297-L1304`):** Cortada; deve validar o endpoint e modelo antes de iniciar qualquer thread ou modo raw do terminal, encerrando imediatamente com código `4`.

---

## 3. Ancoramento na Base de Código Real do HIVEMIND

*Inspeção direta realizada nos arquivos reais do repositório (`work/ufu-development` pós-`ADR-007`):*

- **Pontos de acoplamento confirmados:**
  - `main.py#L152-L169,L217-L243,L1259-L1370,L1435-L1634`: `_adicionar_flags_llm` (`#L1362` com `dflt_modo = "legado"`), `_cmd_ui` (`#L1297-L1304` iniciando `TelemetriaStream` antes de `_instanciar_mothermind_cli`), `_cmd_shell` e `_registrar_subparsers_tool` (`#L1442-L1452` exigindo `--nome` e `--binario` obrigatórios em `learn`). Alterar default para `ollama` nos comandos de mente ativa (`ui`/`monitor`/`shell`), mover boot/validação LLM antes de `TelemetriaStream`, expor `tool learn <nome>` / alias `tool add <nome>` posicionais.
  - `Core/llm_factory.py#L48-L142` & `Core/ollama_adapter.py#L117-L140,L251-L277,L523-L598,L724-L751`: alterar `"http://localhost:11434"` residual (`llm_factory.py#L53`, `ollama_adapter.py#L126`) para `127.0.0.1:11434`, substituir ou complementar `verificar_ollama_disponivel()` (`GET /`) com `verificar_prontidao_boot()` via `GET /api/tags` (`AF_INET` literal, `ProxyHandler({})` / `trust_env=False`), autodescoberta de modelo compatível (`mothermind` $\to$ `qwen2.5-coder*` $\to$ primeiro disponível) e adicionar método estruturado de planejamento JSON multi-passo para não replicar `urllib` em `mother.py` nem `Core/console_soberano.py`.
  - `mothermind.Modelfile#L1-L45`: define `FROM qwen2.5-coder:7b` e `SYSTEM` fixo com schema de 4 chaves (`decisao`, `justificativa`, `confianca_estimada`, `acoes_recomendadas`) — confirma que chamadas de planejamento ReAct precisam sobrescrever `system` no `/api/chat` + `"format": "json"`.
  - `mother.py#L1797-L1895`: `deliberar_em_linguagem_natural` mantém fallback `"CORTEX_SIMBOLICO_CAUSAL_NATIVO"` (`#L1839,L1892-L1895`) e `urllib` direto em `_sock.create_connection` (`#L1855`). Extinguir o motor simbólico e rotear consultas cognitivas pelo adaptador LLM ativo com falha explícita se indisponível.
  - `Core/console_soberano.py#L92-L120,L608-L670,L894-L995,L1145-L1304,L1532-L1629,L1875-L1935,L2035-L2209`: eliminar `_VERBOS_ACAO_ATIVA` como filtro bloqueante (`#L2095`) e fallbacks `"CORTEX_SIMBOLICO_CAUSAL_NATIVO"` (`#L623,L632,L669`); aceitar `tool learn <nome>`/`add` posicional em `_executar_controle_tool_local` (`#L951`); corrigir injeção condicional de `alvo` e flags sem `--` (`#L1187,L1280,L1298`); implementar `executar_plano_cognitivo_multipasso` (com streaming parcial de passos em `MotherMindConsoleWorker#L2186-L2209` sem fechar `_processando` nem truncar `stdout` em `220` chars como ocorre hoje em `#L1616,L1908`).
  - `Core/terminal_harness.py#L51,L965-L1067,L1134-L1162`: expandir `parsear_help` (`L1–L4`), adaptar `validar_argumentos_anti_injection` para sufixo numérico/porta curto com regex linear segura (preservando `_METACARACTERES_INJECTION#L51`), e implementar `autodescobrir_ferramentas_path()` gravando no `tool_registry` via `GerenciadorSQLiteWAL`.
  - `Core/tui_colonia.py#L110-L141,L232-L268,L472-L625,L1122-L1245,L1459-L1729`: implementar `quebrar_texto_multilinha` dividindo `.splitlines()` antes de `sanitizar_texto_tui` (`#L110,L128`), aumentar `_historico_mother` (`#L1127`), separar `_scroll_q3` e `_scroll_q4`, mapear `F2`/`F3` + `WHEEL_UP`/`WHEEL_DOWN` (`64`/`65`) em `ParserEntradaVT` (`#L479-L616`), corrigir hit-test com geometria real (`w_left`, `body_y + h_top` em `#L1598-L1601`), adicionar modo expandido Q4 (`_q4_expandido`) e toggle dinâmico de mouse sincronizado com `TerminalRawGuard`.

- **Conflitos ou duplicações evitadas:**
  - **Não criar segunda camada HTTP paralela para o planejador ReAct:** utilizar `OllamaAdapter` (`Core/ollama_adapter.py`) ao invés de repetir lógica de socket/urllib em `Core/console_soberano.py#L646-L654` ou `mother.py#L1855-L1876`, herdando automaticamente *Circuit Breaker*, `RLock`, `ProxyHandler({})` e trilha em `historico_llm_inferencia`.
  - **Não criar parser paralelo de `args_extra`:** manter um construtor único de `(binario, prefixo_args, args, alvo)` compartilhado entre `/exec`, `tool run`, `swarm run` e o planejador multi-passo, mantendo validação única por `TerminalToolHarness.validar_argumentos_anti_injection`.
  - **Preservar separação entre `skill_registry` e `tool_registry` (`ADR-005`):** ferramentas autodescobertas do `$PATH` vão exclusivamente para `tool_registry`, mantendo intactas as `12` skills canônicas do Meta-Córtex.

- **Invariantes existentes que não podem ser quebrados (incluindo impacto explícito na suíte):**
  - **Auditoria Forense AST Zero-Mocks (`tests/test_auditoria_forense_zero_mocks_global.py`):** zero `unittest.mock`/`MagicMock`/`@patch` ou classes iniciando por `Mock`/`Fake`/`Dummy`/`Stub` (`ThreadingHTTPServer` em `127.0.0.1:0` com nome próprio de laboratório é obrigatório nos testes LLM).
  - **Higiene PEP Anti-Injection, `PolicyEngine` e `EscudoSimplexRTA`:** `shell=False`, bloqueio de `_METACARACTERES_INJECTION`, dry-run `PolicyEngine.avaliar(..., consumir_cota=False)` em cada passo $T_1..T_4$, fixação de `alvo` contra redirecionamento hostil e `stdout` tratado como dado não confiável (`[E14]`); zero travas hardcoded no `PolicyEngine`.
  - **Migração coordenada de 4 arquivos de teste afetados pelas novas Regras 7/9:** `tests/test_interface_btop_e2e.py#L672` (esperava `CORTEX_SIMBOLICO_CAUSAL_NATIVO`) e `#L685` (`ui --headless-frames 2` sem LLM/sem `--somente-observador`), `tests/test_colonia_viva_e2e.py#L362` (`main.py shell` sem LLM), `tests/test_hivemind.py#L755` e `tests/test_unificacao_triade_chassi.py#L755` (`deliberar_em_linguagem_natural` sem LLM) devem ser atualizados no plano do Chat 4 para operar com `ThreadingHTTPServer` loopback ou asserção *fail-fast* explícita (`rc == 4`), mantendo intacto `ConfiguracaoLLM(modo=ModoBackendLLM.LEGADO)` explícito nos testes puramente unitários não-cognitivos (`tests/test_consolidacao_fabrica.py#L310`).
  - **Pacote `Pet/` intocado (`ADR-007`) e modo `--somente-observador` sem criação de arquivos fantasmas (`?mode=ro`).**

---

## 4. Pré-Requisitos Empíricos Obrigatórios antes do Congelamento (se `CONDICIONAL_POC`)

> [!IMPORTANT]
> Itens `[WIN32/MULTI-BANCADA]` devem ser executados e verificados localmente na estação atual via `ThreadingHTTPServer` loopback real e Python real antes da aprovação no Chat 6. Itens `[LINUX-BANCADA]` (que dependem de binários Linux nativos como `nmap` real do sistema sem root / `CAP_NET_RAW`, `ss`, `ip` e captura SGR/Wayland sob `pty`) devem permanecer marcados e validados na bancada Linux real (Arch Hardened + Hyprland).

- [ ] **`[WIN32/MULTI-BANCADA]` Boot *Fail-Fast* (`rc == 4`) e Handshake `/api/tags` IPv4:** Comprovar contra porta fechada `127.0.0.1`, daemon com `{"models": []}` (erro explícito + zero threads residuais em `TelemetriaStream`/`OrquestradorColoniaViva`) e daemon respondendo `qwen2.5-coder:7b` sem `mothermind` (autodescoberta + aviso operacional e saída com sucesso apenas em `--somente-observador` quando aplicável).
- [ ] **`[WIN32/MULTI-BANCADA]` Agente Cognitivo Multi-Passo ReAct Real sem `if/else`:** Contra `ThreadingHTTPServer` (`/api/tags` + `/api/chat`) + servidor TCP local real em duas portas + utilitário CLI real registrado via `tool learn <nome>` (sem `--binario`): (a) Passo 1 descobre portas reais e emite `stdout` multi-linha streamed no Q4; (b) Passo 2 recebe o `stdout` sanitizado, injeta o `alvo` automaticamente no `argv` e sonda a porta descoberta; (c) tentativa simulada de *prompt injection* no `stdout` do alvo propondo flag maliciosa ou troca de alvo é barrada deterministicamente pelo PEP / *target pinning* (`[E14]`).
- [ ] **`[WIN32/MULTI-BANCADA]` Gramática Completa `nmap --help` + Regex Linear Anti-ReDoS (`[E23]`):** Validar `parsear_help` e `validar_argumentos_anti_injection` contra trecho autêntico do `nmap --help` (31+ flags incluindo `-sS/sT/sA/sW/sM`, `-PE/PP/PM`, `-PS/PA/PU/PY`, `-T<0-5>`, `-oN/-oX/-oS/-oG`, `-p80,443`, `-p-`), rejeição de `--pwn-bypass`/metacaracteres, execução sub-milissegundo da regex linear em entrada adversarial longa (`1,2,...,30,x`) e idempotência `< 10 ms` de `autodescobrir_ferramentas_path()` no 2º boot + regra de não injetar `alvo` em binário marcado sem operando posicional.
- [ ] **`[WIN32/MULTI-BANCADA]` TUI Word-Wrap Multi-Linha, Scroll Q3/Q4, Mouse Wheel `64/65` e `F2`/`F3` (`[E24]`):** Validar em `CellGrid` (`80x24`, `120x40`, `160x50`) que `stdout` multi-linha extenso não gera nenhum truncamento `"…"` no corpo do chat Q4 nem Q3, scroll independente com clamping correto usando geometria real `(w_left, body_y + h_top)` + teclado `PageUp`/`PageDown` + SGR `64`/`65`, alternância `F2` (Q4 tela cheia) e `F3` (`\033[?1006l\033[?1000l` sincronizado com `TerminalRawGuard`), preservando `0` `ResourceWarning` e atualização limpa dos 4 testes migrados da suíte.
- [ ] **`[LINUX-BANCADA]` Campanha Real `nmap` sem Root & Terminal Hyprland (`pty`):** Validar em Arch Linux + Hyprland (`kitty`/`alacritty`/`foot`, usuário comum sem `CAP_NET_RAW`) autodescoberta do `/usr/bin/nmap` e `ss`/`ip` no boot, transição Reflexion `-sS` → `-sT` quando `stderr` acusa falta de root, leitura `os.read` sob `pty.openpty()` para `F2`/`F3`/SGR `64`/`65` e seleção nativa com `F3`.

---

## 5. Registro de Rejeição (Obrigatório somente se `status == REJECTED`)
- Não aplicável: `status == "PARTIAL"` (nenhuma entrada `REJEITADA_NO_FILTRO` anexada a `docs/pipeline/ADR_LOG.md`).
