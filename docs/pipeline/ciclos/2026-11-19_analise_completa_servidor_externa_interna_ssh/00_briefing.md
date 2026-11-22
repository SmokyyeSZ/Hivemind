---
cycle_id: "2026-11-19_analise_completa_servidor_externa_interna_ssh"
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
  - "Core/console_soberano.py"
  - "Core/terminal_harness.py"
  - "Core/colonia_viva.py"
  - "Core/tui_colonia.py"
  - "Core/policy_engine.py"
  - "Core/escudo_simplex.py"
  - "Core/ollama_adapter.py"
  - "tests/test_auditoria_forense_zero_mocks_global.py"
updated_at: "2026-11-19T00:52:00-03:00"
---

# Briefing de Pesquisa & Arquitetura — `Ciclo 006: Análise Completa de Servidor (Externa + Interna via Host/SSH), Correlação de Superfície Externa × Interna e Dossiê Persistente`

- **Ciclo:** `006 — Análise Completa de Servidor Por Fora (Rede/Serviços/Versões) e Por Dentro (Introspecção Local + Sessão SSH Não-Interativa) + Correlação Externa × Interna`
- **Fase inicial:** Fase 1 (Pesquisa Científica — Chat 2)
- **Aberto em:** `2026-11-19`
- **Branch / Base verificada:** `work/ufu-development` (`ad33db3`, tag `milestone/2026-11-18_mente_ativa_llm_recon_tui_fix`)
- **Aguardando:** Chat 2 (Pesquisador) responder formalmente às perguntas da Seção 4 em `01_pesquisa.md`.

---

## 1. Problema e Objetivo Técnico (Sem Metáfora Vazia)

Com o fechamento do **Ciclo 005 (`ADR-008`)**, o HIVEMIND já opera com boot *fail-fast* exigindo IA ativa (`GET /api/tags` IPv4), gramática `--help` L1–L4 (`nmap`), autodescoberta `$PATH`, TUI com *word-wrap*/scroll/`F2`/`F3` e loop cognitivo ReAct de 4 passos. Contudo, para que o operador possa sentar na bancada e ordenar **"analise completamente este servidor tanto por fora quanto por dentro"**, faltam quatro capacidades estruturais:

1. **Orçamento Cognitivo e Pipeline Estruturado de Análise Externa (`Por Fora`):**
   - Um limite fixo de $K_{\max}=4$ passos é insuficiente quando a missão exige varrer portas, identificar serviços/banners, inspecionar endpoints HTTP/TLS e ainda auditar o interior do servidor.
   - O planejador cognitivo precisa suportar **missões completas de análise de servidor** (orçamento dinâmico até $K_{\max}=8..10$ passos para auditorias completas), coletando e estruturando a visão **externa**: portas TCP/UDP abertas, serviços/versões (`nmap -sV`, `tcp_sonda`), cabeçalhos/rotas HTTP (`curl -I`), certificados/TLS (`openssl`) e resolução/metadados (`dig`/`whois`).
2. **Ausência de Introspecção Interna de Servidor (`Por Dentro` — Host Local e Remoto via SSH):**
   - Atualmente os Spores executam ferramentas apontadas para o IP externo do alvo, mas não possuem um **coletor estruturado de postura interna** capaz de entrar no servidor (via execução local quando o alvo é o próprio host/container ou via sessão `ssh` autenticada por chave/config em `-o BatchMode=yes`) para mapear o que existe **dentro** da máquina:
     - Kernel, distribuição e arquitetura (`uname -a`, `/etc/os-release`);
     - Identidade, grupos e capacidades de privilégio (`id`, `whoami`, `sudo -n -l`);
     - Todos os sockets e serviços ouvindo internamente (`ss -tulpn` / `netstat`), incluindo serviços presos em `127.0.0.1` invisíveis ao scan externo;
     - Interfaces de rede, rotas e regras/políticas locais (`ip addr`, `ip route`);
     - Processos ativos, serviços privilegiados e parâmetros críticos de hardening/sysctl (`ps`, `df`, `/proc/sys/...`).
3. **Ausência de Correlação Matemática `Externa × Interna` (`CorrelatorExternoInterno`):**
   - Analisar um servidor por fora e por dentro não é apenas rodar comandos soltos: a `MotherMind` deve **cruzar as duas visões** para revelar automaticamente:
     - **Serviços Ocultos (Loopback-Only / Filtrados por Firewall):** portas abertas internamente no `ss -tulpn` que não apareceram no scan externo;
     - **Mapeamento Porta Externa $\leftrightarrow$ Processo Interno:** qual binário/PID/usuário responde por cada porta exposta externamente;
     - **Superfície de Risco, Versões e Hardening:** síntese técnica estruturada pelo modelo de IA ativo apontando exposições, configurações frágeis e vetores de atenção.
4. **Persistência e Consulta de Dossiês de Servidores (`dossie_servidores_alvo` em `hivemind.db`):**
   - Os achados externos, internos e a correlação precisam ser persistidos em tabela dedicada `dossie_servidores_alvo` no SQLite WAL, consultáveis a qualquer momento via `/dossie [<alvo>]` no Mini-Terminal Soberano e `python main.py dossie` na CLI.

---

## 2. Hipóteses Falseáveis & Critérios de Refutação

- **H1 (Coleta Interna Não-Bloqueante Local e via SSH BatchMode):** É possível executar uma bateria completa de introspecção interna de servidor — tanto diretamente no host local quanto remotamente via cliente `ssh` nativo (`-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new`, `stdin=DEVNULL`, `shell=False`) — extraindo SO/kernel, usuário/privilégios (`id`, `sudo -n -l`), sockets internos (`ss -tulpn`), interfaces (`ip`) e processos (`ps`) sem jamais travar esperando senha interativa ou TTY.
  - *Critério de refutação:* qualquer chamada SSH ou `sudo` bloquear workers aguardando senha, permitir injeção de metacaracteres shell, ou falhar em classificar e prosseguir quando uma credencial/chave SSH não estiver autorizada (`PERMISSION_DENIED` limpo em `< 5.0 s`).
- **H2 (Correlação Determinística Externa × Interna):** Dado o conjunto de portas/serviços observados externamente ($E$) e o conjunto de sockets/processos coletados internamente ($I$ via `ss -tulpn` / coletores POSIX ou equivalente portável), o `CorrelatorExternoInterno` identifica com precisão: (a) serviços expostos ($E \cap I$), (b) serviços internos ocultos/filtrados ($I \setminus E$, ex.: daemons em `127.0.0.1`), e (c) portas redirecionadas/NAT ($E \setminus I$).
  - *Critério de refutação:* falha em detectar um serviço real ouvindo em `127.0.0.1:<porta>` como serviço interno oculto, ou perda de dados entre as fases externa e interna.
- **H3 (Orquestração Cognitiva Multi-Passo Externa + Interna até $K_{\max}=10$ com Streaming TUI):** Quando o operador solicita uma análise completa de servidor (ex.: *"analise completamente o servidor 127.0.0.1 por fora e por dentro"*), o modelo de IA ativo conduz as etapas externas e internas em sequência lógica, transmite cada descoberta parcial para o Quadrante 4 da TUI sem truncar (`0` `"…"`), grava o `DossieServidorAlvo` em `hivemind.db` e apresenta o diagnóstico consolidado `EXTERNO × INTERNO`.
  - *Critério de refutação:* interromper a análise antes de cobrir as duas perspectivas (externa e interna), violar o *Target Scope Pinning* (`[SCOPE-VETO]`), ou bloquear o FPS da TUI.

---

## 3. Escopo Real no Código Atual (Âncoras Verificadas)

| Arquivo / Âncora | Papel e Evolução Exigida no Ciclo 006 |
| :--- | :--- |
| `Core/terminal_harness.py` (`TerminalToolHarness`, `_CATALOGO_CANDIDATOS_PATH`, `_FERRAMENTAS_SEM_ALVO_POSICIONAL`) | Adicionar suporte estruturado e seguro de execução interna (local e via `ssh -o BatchMode=yes` com validação estrita anti-injection do comando remoto permitido) e parsers determinísticos de saída para sockets (`ss`/`netstat`), identidade (`id`/`uname`) e portas (`nmap`/sonda). |
| `Core/console_soberano.py` (`ProcessadorSoberanoMotherMind`, `executar_plano_cognitivo_multipasso`) | Escalar orçamento cognitivo para missões completas de servidor ($K_{\max}$ dinâmico até `8..10`), integrar o motor de análise `Externa + Interna` (`CorrelatorExternoInterno`), persistir `dossie_servidores_alvo` e expor `/dossie [<alvo>]` e `/analisar <alvo> [--ssh usuario@host]`. |
| `mother.py` (`MotherMind`) | Expor API de alto nível para geração/consulta de `DossieServidorAlvo` integrada ao `GerenciadorSQLiteWAL` e ao adaptador LLM ativo. |
| `Core/tui_colonia.py` (`CockpitColoniaTUI`, `ObservadorSQLiteHibrido`) | Exibir contador/indicador de dossiês no observador e renderizar relatórios `EXTERNO × INTERNO` multi-linha no Q4 com *word-wrap* integral e scroll. |
| `main.py` (`construir_parser`) | Adicionar subcomando `main.py dossie <list|show|run>` (com `--json`) e documentar em `README.md` e `GUIA_USO_ARCH_LINUX.md`. |
| `tests/test_auditoria_forense_zero_mocks_global.py` | Scanner AST global endurecido (7 verificações mecânicas obrigatórias): deve continuar passando 100% ao final do ciclo. |

- **Alvos de execução e ambiente real (`Regra 14`):**
  - Dual-OS: **Arch Linux Hardened + Hyprland** (`PEP 668`, `umask 0077`, `io_uring_disabled=2`, `IPv4 127.0.0.1:11434`, `nftables`, `sudo -n`, `openssh`, `iproute2`/`ss`, `nmap`) e **Windows 11 x64** (`Python 3.10–3.15`).

---

## 4. Perguntas Formais para o Pesquisador Científico (Chat 2)

1. **Arquitetura de Introspecção Interna de Servidor (Host Local + Sessão SSH BatchMode Não-Bloqueante sob PEP Anti-Injection):**
   Como projetar o conector de análise interna para que ele opere de forma segura (`shell=False`, zero metacaracteres de encadeamento arbitrário, `stdin=DEVNULL`) tanto em modo **local** quanto em modo **remoto via `ssh`** (`-o BatchMode=yes`, `-o ConnectTimeout=5`, `-o StrictHostKeyChecking=accept-new`, suporte a porta e chave `-i`), coletando kernel/SO, privilégios (`id`, `sudo -n -l`), sockets ouvindo (`ss -tulpn`), interfaces/rotas (`ip`) e processos ativos sem jamais pendurar em prompt de senha ou `use_pty`?
2. **Modelo Matemático e Algoritmo de Correlação `Externa × Interna` (`CorrelatorExternoInterno`):**
   Como estruturar a normalização e o cruzamento entre a superfície observada **por fora** (portas abertas, banners e serviços via `nmap` / sondas TCP/HTTP) e a telemetria coletada **por dentro** (tabela de sockets locais/remotos `0.0.0.0`, `127.0.0.1`, interfaces específicas, PIDs/processos e privilégios) para detectar determinísticamente:
   - serviços expostos externamente ($E \cap I$);
   - serviços internos ocultos em loopback ou filtrados por firewall ($I \setminus E$);
   - discrepâncias de versão/configuração e vetores de superfície interna?
3. **Orquestração Cognitiva ReAct Multi-Fase (Fase Externa $\to$ Fase Interna $\to$ Correlação & Síntese LLM) sob `EscudoSimplexRTA`:**
   Como estender `ProcessadorSoberanoMotherMind.executar_plano_cognitivo_multipasso` para conduzir uma análise completa de servidor em até $K_{\max}=8..10$ passos mantendo *Target Scope Pinning* (`[SCOPE-VETO]`), encapsulamento `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`, pré-testes $T_1..T_4$ por passo e streaming parcial claro no Q4 (`[FASE EXTERNA]` / `[FASE INTERNA]` / `[CORRELACAO EXTERNA x INTERNA]`)?
4. **Esquema SQLite WAL (`dossie_servidores_alvo`) e Estratégia de Testes Reais Zero-Mocks:**
   Qual o esquema relacional ideal em `hivemind.db` para versionar dossiês completos de servidores (superfície externa JSON, postura interna JSON, delta `Externo × Interno`, síntese do LLM, nível de risco/paranoia e timestamp) compatível com `ObservadorSQLiteHibrido` (`?mode=ro`)? E como testar em bancada real sem mocks (`Regra 1`) uma análise completa `Externa + Interna` usando serviços TCP reais, coletores reais de sistema e `ThreadingHTTPServer` Ollama loopback?

---

## 5. Restrições Inegociáveis

1. **Fiscalização Mecânica Obrigatória (`tests/test_auditoria_forense_zero_mocks_global.py`):**
   - Todos os **7 testes forenses globais** (zero imports de mock, zero classes Mock/Fake/Dummy/Stub, zero monkeypatching de `find_spec`, zero testes sem assert, zero `CORTEX_SIMBOLICO_CAUSAL_NATIVO`/`_VERBOS_ACAO_ATIVA`, zero `except ...: pass` nos 10 módulos centrais e contrato YAML válido em todos os artefatos de ciclo) devem passar sem exceção.
2. **Mente IA Ativa Obrigatória (Regras 1, 7 e 9):**
   - Proibido qualquer retorno simbólico ou `if/else` fingindo ser o modelo de IA. A síntese e o planejamento multi-passo devem passar pelo motor LLM ativo, mantendo o boot *fail-fast* (`rc == 4`).
3. **Uso Obrigatório de Skills Locais (`PROTOCOLO.md` Seção 5):**
   - Os Chats 2, 3, 4, 5 e 6 devem consultar de 1 a 3 skills pertinentes em `../.agents/skills/` (ex.: `linux-hardening`, `pentest-tools`, `web2-recon`, `ssh-penetration-testing`, `autonomous-agents`, `python-pro`, `find-bugs`, `falsify`) e listá-las explicitamente no bloco `based_on:` do frontmatter YAML.
4. **Air-Gap Git Absoluto (`AGENTS.md`):**
   - Proibido `git push`, `git remote add` ou `gh`. Todo versionamento é estritamente local via **Chat 7**.
