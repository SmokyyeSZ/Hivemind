---
cycle_id: "2026-11-18_mente_ativa_llm_recon_tui_fix"
stage: "00_briefing"
author_role: "Chat 1 - Co-PI & Arquiteto Holístico"
status: "READY_FOR_RESEARCH"
based_on:
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - ".ufu_project_rules.md"
  - "AGENTS.md"
  - "main.py"
  - "mother.py"
  - "llm_adapter.py"
  - "Core/llm_factory.py"
  - "Core/ollama_adapter.py"
  - "Core/console_soberano.py"
  - "Core/tui_colonia.py"
  - "Core/terminal_harness.py"
  - "Core/colonia_viva.py"
  - "Core/policy_engine.py"
  - "Core/escudo_simplex.py"
updated_at: "2026-11-18T22:30:00-03:00"
---

# Briefing de Pesquisa & Arquitetura — `Ciclo 005: Mente IA Ativa Obrigatória (Fail-Fast sem LLM), Planejador Autônomo de Reconhecimento Multi-Passo, Autodescoberta de Ferramentas e Reforma de Usabilidade TUI`

- **Ciclo:** `005 — Mente IA Ativa (Zero if/else Simbólico) + Reconhecimento Autônomo Multi-Passo + Autodescoberta de Arsenal + Fix TUI Word-Wrap/Scroll`
- **Fase inicial:** Fase 1 (Pesquisa Científica — Chat 2)
- **Aberto em:** `2026-11-18`
- **Branch / Base verificada:** `work/ufu-development` (`eafd3ee`, tag `milestone/2026-11-18_interface_btop_colonia_mothermind`)
- **Aguardando:** Chat 2 (Pesquisador) responder formalmente às perguntas da Seção 4 em `01_pesquisa.md`.

---

## 1. Problema e Objetivo Técnico (Diagnóstico Real de Bancada no Arch Linux)

O teste real de bancada do **Ciclo 004** no **Arch Linux + Hyprland** revelou **5 falhas graves de engenharia e violação das Regras 1, 7 e 9 (`.ufu_project_rules.md` / `AGENTS.md`)** que precisam ser eliminadas neste ciclo:

1. **Violação das Regras 7 e 9 — `if/else` Fingindo ser IA e Boot Silencioso sem LLM:**
   - `main.py` (`_adicionar_flags_llm`, linha 1362) iniciava com `--modo-llm legado` por padrão, desconectado do Ollama.
   - `Core/console_soberano.py` usava uma lista estática de verbos (`_VERBOS_ACAO_ATIVA`) e regex simples em `_extrair_intencao_ativa` em vez do modelo de IA para interpretar pedidos do operador, caindo para o motor fictício `CORTEX_SIMBOLICO_CAUSAL_NATIVO` em `mother.py` quando o LLM não estava ativo.
   - **Mandato Inegociável do Ciclo 005:** O HIVEMIND é uma **Mente IA Ativa real**. Se o motor de IA local (Ollama em `127.0.0.1:11434` com modelo ativo) não estiver online e respondendo no boot de `main.py ui` (`monitor`), `main.py shell` ou sessão interativa da `MotherMind`, o terminal **deve exibir um aviso claro de erro em `stderr` e recusar abrir imediatamente** (`CodigoSaidaCLI.FALHA_INFRA_EXTERNA = 4`). Fica **extinto** o `CORTEX_SIMBOLICO_CAUSAL_NATIVO` e qualquer cascata `if/else` fingindo cognição.
2. **Ausência de Planejamento Autônomo por Objetivo (*"Faça o reconhecimento no alvo X"*):**
   - O operador não quer ditar cada flag manual (para isso usaria o terminal comum). Quando o operador ordena em linguagem natural *"faça o reconhecimento em 127.0.0.1"* (ou qualquer host/rede), a `MotherMind` deve usar o modelo de IA ativo + inventário real do `tool_registry` + memória `hivemind.db` para **planejar e executar autonomamente uma cadeia tática multi-passo nos Spores** (ex.: 1º descoberta rápida de portas/serviços $\to$ 2º leitura do `stdout` real retornado $\to$ 3º enumeração direcionada dos serviços encontrados com `nmap -sV` / `curl` / `whatweb` $\to$ 4º consolidação do relatório final e gravação do aprendizado no SQLite WAL).
3. **Falha Tripla na Execução do `nmap` e de Ferramentas Cadastradas:**
   - Em `Core/console_soberano.py` (`_extrair_intencao_ativa`, linhas 1187 e 1298), o `alvo` extraído (`127.0.0.1`) **não era inserido no `argv` passado ao binário**, fazendo o `nmap` rodar seco sem alvo;
   - Qualquer flag digitada sem `--` antes era descartada silenciosamente (`linha 1280`);
   - Em `Core/terminal_harness.py` (`parsear_help`, linhas 965–984), o regex não reconhecia a notação agrupada do `nmap --help` (`-sS/sT/sA/sW/sM`, `-sN/sF/sX`, `-T<0-5>`, `-p <port ranges>`), fazendo `validar_argumentos_anti_injection` bloquear flags legítimas do próprio Nmap.
4. **Burocracia do `--binario` & Ausência de Autodescoberta de Ferramentas no Boot:**
   - Exigir `tool learn --nome nmap --binario nmap` é redundante e hostil ao usuário. O `TerminalToolHarness` deve **autodescobrir e catalogar automaticamente no boot** as ferramentas instaladas no `$PATH` do sistema (`nmap`, `curl`, `ss`, `ip`, `ping`, `whois`, `dig`, `whatweb`, `ffuf`, `gobuster`, `nikto`, `sqlmap`, `ncat`/`nc`, `python3`/`python`, etc.), e `tool learn` (ou alias `tool add`) deve aceitar apenas **`tool learn <nome>`** (resolvendo o binário automaticamente via `shutil.which(<nome>)`).
5. **TUI Cortando Textos (`…`) Sem Word-Wrap e Sem Scroll no Chat da MotherMind (Q4):**
   - `CellGrid.escrever_texto` e `_desenhar_q4_mothermind` em `Core/tui_colonia.py` desenhavam cada mensagem em uma única linha, cortando tudo após ~50 colunas com `…`.
   - `PageUp`/`PageDown` só rolava o Quadrante 3 (Telemetria), deixando o Quadrante 4 (MotherMind) sem scroll; a rodinha do mouse SGR (`botões 64/65`) era ignorada; e não havia modo de expandir o painel da Mother nem toggle fácil de mouse para seleção/cópia nativa no terminal do Hyprland.

---

## 2. Hipóteses Falseáveis & Critérios de Refutação

- **H1 (Fail-Fast Estrito de Boot sem IA Ativa & Zero `if/else` Simbólico):** Ao iniciar `main.py ui` / `monitor` / `shell`, um probe HTTP IPv4 real (`GET /api/tags` + validação de modelo ativo em `http://127.0.0.1:11434`, com autodetecção do modelo `mothermind` ou modelo disponível no daemon) garante que a interface **só abre se o motor de IA estiver vivo**, abortando em `< 2.0 s` com aviso explícito e `CodigoSaidaCLI.FALHA_INFRA_EXTERNA (4)` quando o Ollama estiver offline.
  - *Critério de refutação:* a interface abrir quando o Ollama está desligado, restar qualquer referência ativa a `CORTEX_SIMBOLICO_CAUSAL_NATIVO` ou `_VERBOS_ACAO_ATIVA` para substituir o LLM, ou ocorrer congelamento de boot sem mensagem clara ao operador.
- **H2 (Agente Cognitivo Multi-Passo ReAct / Plan-and-Execute com Feedback Real de `stdout`):** O modelo de IA ativo consegue receber um objetivo de alto nível (ex.: *"faça o reconhecimento em 127.0.0.1"*), consultar as ferramentas reais catalogadas em `tool_registry`, emitir chamadas estruturadas JSON (`ferramenta`, `args`, `alvo`), inspecionar o `stdout`/`stderr` real produzido pelo `OrquestradorColoniaViva` na Etapa $k$ e decidir autonomamente a Etapa $k+1$ (até `max_passos`, padrão 4) sob fiscalização do `EscudoSimplexRTA` e `PolicyEngine`.
  - *Critério de refutação:* exigir que o operador dite flags manualmente para uma tarefa de reconhecimento, executar comandos sem passar o `alvo` no `argv`, alucinar flags proibidas pelo PEP anti-injection, ou travar o loop de renderização da TUI durante a execução multi-passo.
- **H3 (Autodescoberta de Arsenal no `$PATH` & Parser Universal de `--help` incluindo `nmap`):** Escanear de forma assíncrona/idempotente um catálogo curado de binários de sistema/segurança no `$PATH` durante o boot (e aceitar `tool learn <nome>` / `tool add <nome>` sem `--binario`), combinado à expansão de `parsear_help` para flags compostas (`-sS/sT/sA`, `-T<0-5>`, `-p<porta>`), permite rodar `nmap -sV -Pn -T4 -p 80 127.0.0.1` sem falso positivo no PEP anti-injection.
  - *Critério de refutação:* `tool learn nmap` falhar pedindo `--binario`, `validar_argumentos_anti_injection` rejeitar `-sS`, `-sT`, `-sV`, `-Pn`, `-T4` ou `-p` do `nmap`, ou o `alvo` deixar de ser passado na linha de comando executada.
- **H4 (Word-Wrap Multi-Linha, Scroll Independente Q3/Q4 + Mouse Wheel SGR & Painel Expansível):** Quebrar linhas longas e `STDOUT`/`STDERR` multi-linha com `textwrap` dentro da largura útil dos quadrantes Q3 e Q4, adicionar scroll independente por quadrante (`PageUp`/`PageDown`, setas e SGR mouse wheel `64`/`65`), atalho `F2` (`/expand`) para maximizar o console da MotherMind e `F3` (`/mouse`) para liberar seleção nativa do terminal elimina 100% do truncamento horizontal de mensagens.
  - *Critério de refutação:* qualquer resposta da MotherMind ou lista de opções `(Recomendado)` ter o final da frase cortado por `…` sem quebrar para a linha de baixo, ou impossibilidade de rolar mensagens antigas do Q4 pelo teclado/mouse.

---

## 3. Escopo Real no Código Atual (Âncoras Verificadas)

| Arquivo / Âncora | Mudança Estrutural Exigida no Ciclo 005 |
| :--- | :--- |
| `main.py` (`_construir_config_llm`, `_instanciar_mothermind_cli`, `_cmd_ui`, `_cmd_shell`, `_registrar_subparsers_tool`) | Mudar default de `ui`/`monitor`/`shell` para exigir LLM ativo (`ollama` em `http://127.0.0.1:11434` com autodetecção de modelo instalado caso `mothermind` não exista ainda, ou `llamacpp` se `--gguf` fornecido); falhar fechado (*fail-fast*) com aviso claro em `stderr` e código `4` se o motor de IA não estiver ativo; permitir `tool learn <nome>` posicional sem `--binario` obrigatório (e alias `tool add`). |
| `Core/llm_factory.py` & `Core/ollama_adapter.py` | Probe rápido de prontidão no boot (`verificar_prontidao_boot()`: `GET /api/tags`, verifica se o daemon responde e resolve o modelo `mothermind` ou modelo ativo instalado; se `0` modelos ou daemon offline, lança erro explícito diagnosticado). |
| `mother.py` (`deliberar_em_linguagem_natural`, `orquestrar_missao_ferramenta`) | Remover `CORTEX_SIMBOLICO_CAUSAL_NATIVO` como substituto silencioso de IA; expor método de planejamento/deliberação estruturada JSON alimentado pelo catálogo real de `tool_registry` e estado da colônia. |
| `Core/console_soberano.py` (`ProcessadorSoberanoMotherMind`, `MotherMindConsoleWorker`, `_extrair_intencao_ativa`, `_executar_controle_tool_local`) | Remover `_VERBOS_ACAO_ATIVA` como filtro bloqueante; rotear toda linguagem natural pelo planejador do LLM ativo; implementar loop autônomo multi-passo (`executar_plano_cognitivo_multipasso`, ex.: reconhecimento encadeando descoberta $\to$ análise de `stdout` $\to$ aprofundamento); corrigir injeção automática do `alvo` no `argv`; aceitar `tool learn <nome>` / `tool add <nome>` sem `--binario`. |
| `Core/terminal_harness.py` (`TerminalToolHarness.parsear_help`, `validar_argumentos_anti_injection`, `autodescobrir_ferramentas_path`) | Expandir `parsear_help` para flags separadas por `/` (`-sS/sT/sA...`), ranges (`-T<0-5>` $\to$ `-T0..5`) e flags com valor colado (`-p80`); implementar `autodescobrir_ferramentas_path()` catalogando binários existentes no `$PATH` (`nmap`, `curl`, `ss`, `ip`, `ping`, `whois`, `dig`, `whatweb`, `ffuf`, `gobuster`, `nikto`, `sqlmap`, `nc`, `python3`, etc.). |
| `Core/tui_colonia.py` (`CockpitColoniaTUI`, `CellGrid`, `ParserEntradaVT`) | Implementar *word-wrap* multi-linha em `_desenhar_q4_mothermind` e `_desenhar_q3_telemetria`; scroll independente `_scroll_q4` e `_scroll_q3` (teclado + SGR mouse wheel `64`/`65`); foco inicial em Q4; atalho `F2` (`/expand`) para maximizar Q4 (MotherMind) e `F3` (`/mouse`) para alternar captura de mouse SGR permitindo seleção/arraste nativo no terminal. |
| `GUIA_USO_ARCH_LINUX.md` & `README.md` | Atualizar documentação refletindo boot fail-fast com Ollama ativo, autodescoberta de ferramentas, `tool learn <nome>`, reconhecimento autônomo e novos controles de scroll/expansão da TUI. |

- **Alvos de execução e ambiente real (`Regra 14`):**
  - Dual-OS: **Arch Linux Hardened + Hyprland** (`kitty`/`alacritty`/`foot`, `PEP 668`, `umask 0077`, `io_uring_disabled=2`, `IPv4 127.0.0.1:11434`, `nftables`) e **Windows 11 x64** (`Python 3.10–3.15`).

---

## 4. Perguntas Formais para o Pesquisador Científico (Chat 2)

1. **Contrato de Boot Fail-Fast & Autodescoberta de Modelo no Ollama (`127.0.0.1:11434`):**
   Como estruturar o handshake de prontidão no boot (`GET http://127.0.0.1:11434/api/tags` sem proxy de sistema, `AF_INET` estrito) para que: (a) valide em `< 2.0 s` se o daemon Ollama está online; (b) selecione `mothermind` se registrado, ou selecione automaticamente um modelo compatível presente em `/api/tags` avisando o operador (e falhe com erro claro instruindo `ollama serve` / `ollama create mothermind -f mothermind.Modelfile` caso o daemon esteja offline ou sem nenhum modelo instalado); e (c) impeça a abertura da TUI/Shell com `CodigoSaidaCLI.FALHA_INFRA_EXTERNA (4)` sem deixar recursos abertos?
2. **Arquitetura do Agente Cognitivo Multi-Passo (`ReAct / Plan-and-Execute`) Governado pelo `EscudoSimplexRTA`:**
   Como formalizar o loop cognitivo em `ProcessadorSoberanoMotherMind` para que, diante de um pedido em linguagem natural (ex.: *"faça o reconhecimento em 127.0.0.1"* ou *"rode um scan nmap de versão no alvo 127.0.0.1"*), o modelo de IA ativo receba o esquema compacto das ferramentas disponíveis no `tool_registry` e gere passos estruturados em JSON (`ferramenta`, `args`, `alvo`, `racional`), onde cada passo:
   - garante que o `alvo` esteja posicionado corretamente no `argv` real do comando;
   - passa pelos pré-testes $T_1..T_4$ (`PolicyEngine`, `PEP Anti-Injection`, `CircuitBreaker`, `EscudoSimplexRTA`);
   - executa no `OrquestradorColoniaViva`, captura o `stdout`/`stderr` real, transmite observações de progresso para o Q4 da TUI em tempo real, e realimenta o LLM para decidir o próximo passo (até `max_passos` ou conclusão antecipada) sem usar listas fixas de `if/else`?
3. **Autodescoberta de Ferramentas no `$PATH` e Gramática Real de `--help` (Caso `nmap` e Utilitários POSIX/Win32):**
   Qual a especificação exata do parser `TerminalToolHarness.parsear_help` e `validar_argumentos_anti_injection` para extrair corretamente flags agrupadas por barra (`-sS/sT/sA/sW/sM`, `-sN/sF/sX`), templates numéricos (`-T<0-5>` $\to$ `-T0`..`-T5`) e flags curtas com parâmetro adjacente ou separado (`-p 80`, `-p80,443`, `-p-`, `-oN/-oX/-oG`) sem abrir brecha para command injection (`shell=False` + bloqueio de metacaracteres)? E como executar a autodescoberta inicial das ferramentas presentes no `$PATH` sem atrasar o boot da TUI?
4. **Layout TUI com Word-Wrap Multi-Linha, Scroll Independente (Teclado + SGR Mouse Wheel `64/65`) e Modo Expandido Q4:**
   Como projetar o buffer virtual de linhas quebradas (`wrapped lines`) nos quadrantes Q3 e Q4 de `Core/tui_colonia.py` para que: (a) textos longos e saídas multi-linha (`STDOUT`/`STDERR`) quebrem perfeitamente na largura interna `iw` sem truncar com `…`; (b) o cálculo de janela visível permita scroll suave para cima/baixo via `PageUp`/`PageDown`, setas e eventos SGR mouse wheel (`botao == 64` scroll up, `botao == 65` scroll down) direcionados ao quadrante sob o cursor/foco; e (c) o operador possa alternar `F2` (`/expand`) para foco tela-cheia no Q4 e `F3` (`/mouse`) para seleção e cópia nativa de texto no terminal?

---

## 5. Restrições Inegociáveis

1. **Proibição Absoluta de `if/else` Simulando IA e de Mocks (`Regra 1`, `Regra 7`, `Regra 9` e `AGENTS.md`):**
   - **Proibido** manter ou recriar `CORTEX_SIMBOLICO_CAUSAL_NATIVO`, `ModoBackendLLM.LEGADO` como default silencioso, ou listas fixas de palavras-chave para substituir o modelo de IA.
   - **Proibido** usar `unittest.mock`, `MagicMock`, `monkeypatch` ou stubs nos testes. Nos testes automatizados (`tests/`), a validação do motor cognitivo deve usar servidor HTTP loopback real (`ThreadingHTTPServer` em `127.0.0.1:0` falando o protocolo real `/api/tags` e `/api/generate` do Ollama) e testar explicitamente o *fail-fast* (`codigo == 4`) quando o endpoint HTTP está fechado/inacessível.
2. **Uso Obrigatório de Skills Locais (`PROTOCOLO.md` Seção 5):**
   - Os Chats 2, 3, 4 e 5 devem consultar de 1 a 3 skills pertinentes em `../.agents/skills/` (ex.: `ai-product`, `autonomous-agents` / `agent-orchestrator`, `bash-linux`, `windows-shell-reliability`, `python-pro`, `python-testing-patterns`) e declarar quais foram aplicadas.
3. **Foco Estrito & Limites do Ciclo 005:**
   - **Dentro do Ciclo 005:** Fail-Fast de boot com Ollama ativo, Córtex Cognitivo Multi-Passo (reconhecimento autônomo encadeando ferramentas reais), autodescoberta de ferramentas no `$PATH` + `tool learn <nome>` sem `--binario`, correção do parser `--help` e `argv` do `nmap`, e reforma completa da TUI (word-wrap, scroll Q3/Q4 + mouse wheel, modo expandido `F2` e toggle mouse `F3`).
   - **Fora do Ciclo 005 (reservado ao Ciclo 006):** Spores remotos persistentes entrando e residindo dentro de máquinas-alvo via sessões SSH/FTP/PTY remotas.
4. **Air-Gap Git Absoluto (`AGENTS.md`):** Zero `git push`, zero `git remote add`, zero `gh`. Versionamento estritamente local via **Chat 7**.
