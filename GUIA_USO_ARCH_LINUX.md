# HIVEMIND (FACOM / UFU) — Guia Completo de Uso, Migração e Requisitos para Arch Linux Hardened + Hyprland

> **Guia técnico de referência para o Operador Humano e para o Antigravity no Arch Linux.**
> Estado verificado do repositório: **`work/ufu-development`** (**Ciclo 006** — Análise Completa de Servidor Externa + Interna via OpenSSH nativo, Correlação Disjunta e Persistência de Dossiês WAL).

---

## 1. Onde Fica o Que no Projeto (Resumo Rápido para Operador & Antigravity)

Se você abriu este projeto no **Arch Linux**, leia esta seção para entender rapidamente a arquitetura real em disco (sem suposições):

| Componente | Caminho | Função Real Atual |
| :--- | :--- | :--- |
| **CLI & Cockpit** | `main.py` | Ponto de entrada único: `recon`, `operar`, `status`, `meta`, `demo`, `policy`, `tool`, `swarm`, `db`, `dossie` (`list`/`show`/`run`), `shell`, `ui` (`monitor`). |
| **Córtex Central** | `mother.py` | Classe `MotherMind`: orquestra Tríade, `EscudoSimplexRTA`, `PolicyEngine`, `TerminalToolHarness`, `OllamaAdapter`, aprendizado SQLite WAL e persistência `dossie_servidores_alvo`. |
| **Analisador Externo+Interno** | `Core/analisador_servidor.py` | Núcleo 100% stdlib com `_SONDAS_INTERNAS_ALLOWLIST`, `ConectorInternoServidor` (`LOCAL_OS` / OpenSSH `BatchMode` + `ControlMaster` em `$XDG_RUNTIME_DIR` / `tempfile` `0700` `< 100 B`), parsers `nmap`/`curl`/`tcp_sonda`/`ss -tulpn`/`netstat -ano`/`tasklist`, e `CorrelatorExternoInterno` (`expostos`, `loopback_ocultos`, `filtrados`, `nat_ou_efemeros`). |
| **Hemisférios** | `yuki_e_nythral.py` | `HemisferioYuki` (homeostase/entropia) e `HemisferioNythral` (castas/skills). |
| **Cockpit TUI `btop++`** | `Core/tui_colonia.py` | Motor TUI 100% stdlib: `CellGrid` diferencial (`?2026h`/`?2026l`), `quebrar_texto_multilinha()` (word-wrap sem `…`), scroll independente Q3/Q4 (`PageUp`/`PageDown` + SGR `64`/`65`), `F2`/`/expand`, `F3`/`/mouse`, `RasterizadorBraille`, `ParserEntradaVT`, `TerminalRawGuard`, `ObservadorSQLiteHibrido` (`?mode=ro` incluindo contagem/risco de `dossie_servidores_alvo`). |
| **MotherMind Soberana** | `Core/console_soberano.py` | `ProcessadorSoberanoMotherMind` + `MotherMindConsoleWorker`: agente cognitivo multi-passo ReAct ($K_{\max}=4$, `10`/teto `12` em auditoria completa) dirigido por LLM com streaming `[FASE EXTERNA]`/`[FASE INTERNA]`/`[CORRELACAO EXTERNA x INTERNA]`, *Target Scope Pinning*, `[PEP-SSH-VETO]` contra `ssh` livre, `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`, comandos `/analisar` e `/dossie`. |
| **Colônia Viva** | `Core/colonia_viva.py` | `OrquestradorColoniaViva`: pool contínuo SEDA/Actor limitado por `max_spores`, slots em RAM (`SlotSporeEstado`), `CircuitBreaker` por `(alvo, ferramenta)`. |
| **Governança CRUD** | `Core/policy_engine.py` | Motor PAP/PDP em SQLite WAL sem travas hardcoded (`0` regras ativas = modo aberto). |
| **Executor CLI** | `Core/terminal_harness.py` | Gramática `--help` L1–L4 (grupos `/`, faixas `-T<0-5>`, flags curtas/longas), regex linear anti-ReDoS, `aceita_alvo_posicional`, autodescoberta `$PATH` idempotente, PEP anti-injection, `EpollSelector` + `start_new_session`/`killpg` + `sudo -n` em Linux; `JobObject` no Windows. |
| **Banco & Portabilidade** | `Core/sqlite_gateway.py` | `GerenciadorSQLiteWAL`, `checkpoint_truncar(estrito=True)` e `gerar_snapshot_portatil` (`VACUUM INTO`). |
| **LLM Local (Ollama / GGUF)** | `Core/ollama_adapter.py`, `Core/llm_factory.py`, `mothermind.Modelfile` | Handshake fail-fast `GET /api/tags` IPv4 (`127.0.0.1:11434`) com autoseleção de modelo instalado, `planejar_passo_cognitivo()` (`/api/chat` JSON estrito), *Circuit Breaker* e suporte a `--gguf` (`llamacpp`). |
| **Suíte de Testes** | `tests/` | Testes reais **zero mocks** cobrindo Win32/Multi-Bancada e `[LINUX-BANCADA]` (Arch Linux + Hyprland). |

### Onde Fica Salvo o Aprendizado do HIVEMIND?
**O Ollama é apenas o motor de inferência LLM (`127.0.0.1:11434`), NÃO é o banco de memória.**
Todo o aprendizado da colônia permanece portátil em **`hivemind.db`** (SQLite WAL), principalmente nas tabelas:
- `estrategias`, `epigenetica` (anticorpos/falhas aprendidas), `sinapses_yuki`
- `skill_registry` (12 skills canônicas), `tool_registry` (ferramentas e flags descobertas via `--help`)
- `policy_rules` e `colony_runtime_config` (`max_spores`, fila, timeouts, rate-limit, CB)
- `policy_audit_log`, `dataset_treinamento`, `historico_llm_inferencia`, `historico_autorecodificacao`, `dossie_servidores_alvo`

### Fronteiras de Escopo (Roadmap Atual)
- **Implementado até o Ciclo 006:** Mente Ativa LLM obrigatória por padrão em `ui`/`monitor`/`shell`/`dossie run` (fail-fast `rc=4`), agente cognitivo multi-passo ReAct com orçamento dinâmico até `10`/teto `12`, análise completa Externa + Interna (`/analisar`, `/dossie`, `main.py dossie <list|show|run>`) usando `ConectorInternoServidor` (`LOCAL_OS` e OpenSSH `BatchMode` nativo com `ControlMaster` privado `$XDG_RUNTIME_DIR`/`tempfile` `0700` `< 100 B`), `[PEP-SSH-VETO]` contra `ssh` livre, `CorrelatorExternoInterno` disjunto + alertas CIS/ATT&CK e persistência WAL em `dossie_servidores_alvo`.
- **Limitações honestas sem privilégios `root` / `sudo -n`:** No Arch Linux como usuário comum sem regra `NOPASSWD` no `sudoers`, `sudo -n -l` retorna falha não-fatal (`sudo_nopasswd=False`) e `ss -tulpn` omite a coluna `users:(("proc",pid=...))`; o parser dual-stack preserva todos os sockets passivos (`LISTEN`/`UNCONN`) cruzando opcionalmente com `ps -eo pid,ppid,user,comm` quando aplicável, mantendo `status_coleta="PARCIAL"` sem travar nem falsificar sucesso. Requisitos Arch via `pacman`: `openssh`, `iproute2` (`ss`, `ip`), `nmap`, `curl`.

### Regras Inegociáveis para Agentes (Antigravity no Arch)
1. **Air-Gap Git Absoluto (`AGENTS.md`):** Repositório exclusivamente local. **Nunca** executar `git push`, `git remote add`, `gh` ou qualquer upload externo.
2. **Proibição Absoluta de Mocks (`Regra 1` + Adendo):** Zero `unittest.mock`, zero stubs falsos, zero `except ...: pass` em `mother.py`. Erros reais devem aparecer crus para o operador humano.
3. **Sem Travas Hardcoded (`Regra 14`):** Nenhuma trava moral ou fixa de alvo/ferramenta no código — controle operacional fica no `PolicyEngine` (CRUD).
4. **Skills Locais:** Se copiou `.agents/skills/` junto no workspace, consulte `SKILL.md` apenas das 1–3 skills pertinentes antes de grandes mudanças, mantendo precedência de `AGENTS.md` e `.ufu_project_rules.md`.

---

## 2. Pré-Requisitos no Arch Linux Hardened (+ Hyprland)

### A. Software Base Necessário
1. **Python 3.10+ (`python` no Arch):**
   - **Importante (`PEP 668`):** O Cockpit TUI (`Core/tui_colonia.py`), `Core/console_soberano.py` e toda a CLI `main.py` usam **exclusivamente a biblioteca padrão (stdlib) do Python** — não é necessário instalar `textual`, `rich`, `blessed`, `curses` nem `PyQt6`.
   - Mesmo `requests` (em `Core/ollama_adapter.py`) tem fallback automático para `urllib`, e a rota read-only do Mini-Terminal já usa `urllib.request` diretamente.
   - *(O módulo gráfico desktop opcional `Pet/pet_desktop.py` é legado de desktop com `PyQt6`/`Pillow` e não é utilizado pela CLI nem pela TUI).*
2. **Terminal Wayland/X11 compatível com Truecolor 24-bit e UTF-8 Braille:**
   - Recomendados no **Hyprland**: `kitty`, `alacritty` ou `foot`.
   - Verifique no terminal:
     - `echo $COLORTERM` deve retornar `truecolor` ou `24bit` (sem ele, o sistema ainda funciona com degradação 256 cores, mas Truecolor garante a paleta exata `#050508` / `#4c1d95`–`#d8b4fe` / `#dc2626`–`#f87171`).
     - Locale UTF-8 ativo (`LANG=en_US.UTF-8` ou `pt_BR.UTF-8`).
     - Fonte monospace com cobertura do bloco **Unicode Braille (`U+2800..U+28FF`)** (ex.: `JetBrainsMono Nerd Font`, `FiraCode Nerd Font` ou `DejaVu Sans Mono`).
3. **Ollama Local (`127.0.0.1:11434`) ou Modelo `--gguf` [Obrigatório para operação ativa em `ui`, `monitor` e `shell`]:**
   - Mantenha o serviço escutando estritamente em IPv4 loopback:
     ```text
     OLLAMA_HOST=127.0.0.1:11434
     ```
   - Baixe o modelo base citado em `mothermind.Modelfile` e crie o modelo `mothermind`:
     ```bash
     ollama pull qwen2.5-coder:7b
     ollama create mothermind -f mothermind.Modelfile
     ```
   - **Boot *Fail-Fast* (zero fallback simbólico):** `main.py ui`, `main.py monitor` e `main.py shell` usam `--modo-llm ollama` por padrão e validam `GET /api/tags` em IPv4 sem proxy antes de iniciar threads ou modo raw do terminal. Se o Ollama estiver desligado ou sem modelos instalados (`models: []`), encerram imediatamente com código `4` (`FALHA_INFRA_EXTERNA`). Caso `mothermind` não exista mas outro modelo compatível (ex.: `qwen2.5-coder:7b`) esteja instalado, o HIVEMIND seleciona automaticamente o modelo disponível e exibe aviso explícito no Q4. Para operar com arquivo local sem daemon Ollama, passe `--gguf /caminho/modelo.gguf` (promove automaticamente para `llamacpp`). Para monitoramento passivo sem LLM, use `--somente-observador`.
4. **Ferramentas CLI Alvo no `$PATH`:**
   - Instale normalmente pelo `pacman` as ferramentas de reconhecimento/sistema (ex.: `nmap`, `curl`, `iproute2`/`ss`, `openssh`, `bind`/`dig`, `whois`, `tcpdump`, etc.).
   - Ao abrir o Cockpit TUI em modo ativo, a autodescoberta `$PATH` roda em background sem travar o boot, aprendendo flags via `--help`/`-h` (camadas L1–L4) e marcando `aceita_alvo_posicional=False` para utilitários locais (`ss`, `ip`, `ps`, `uname`). Você também pode ensinar manualmente qualquer ferramenta com `tool learn <nome>` ou `tool add <nome>`.

### B. Aderência às Políticas Hardened do seu Kernel / Firewall
- **`PEP 668`:** Nunca use `pip install` global no Arch. Como o núcleo é 100% stdlib, roda direto com `python3`, ou crie um venv isolado se quiser instalar utilitários no futuro:
  ```bash
  python3 -m venv .venv
  source .venv/bin/activate
  ```
- **`io_uring_disabled = 2`:** O runtime POSIX usa `selectors.DefaultSelector` (`EpollSelector`), compatível sem `io_uring`.
- **`fs.protected_regular = 2` e `fs.protected_fifos = 2` (`/tmp`):** Não utiliza caminhos fixos em `/tmp`. Arquivos/sockets `AF_UNIX` de testes usam `tempfile.mkdtemp()` privado (`0700`) respeitando `umask 0077`.
- **IPv6 desabilitado + `nftables` bloqueando portas `53/853` cruas:** Todas as conexões locais padrão usam `127.0.0.1` (`AF_INET`) e resolução via `socket.getaddrinfo()` do sistema (`dnscrypt-proxy`). Para receber callbacks ou abrir listeners fora de `127.0.0.1`/`tun0`, lembre de liberar a porta no firewall (`fw_mode.sh listen <PORTA>`).
- **`yama.ptrace_scope = 1`:** Recursos exclusivos de MMU/ntdll do Windows desativam-se automaticamente em POSIX no `diagnostico_boot`, mantendo CLI, TUI, `Swarm`, `PolicyEngine` e `TerminalToolHarness` 100% operacionais.
- **`sudoers timestamp_timeout=0` + `use_pty`:** O harness executa `sudo` de forma não-interativa (`-n`, `stdin=DEVNULL`) para nunca congelar workers esperando senha.

---

## 3. Como Transferir via Pendrive (Windows ↔ Arch) Sem Problemas

1. **Antes de copiar no Windows (ou antes de voltar do Arch pro Windows):**
   - Faça flush do WAL SQLite para dentro do `.db` principal para não perder transações ou copiar `.db-wal` órfão:
     ```bash
     python main.py db checkpoint --db hivemind.db --json
     ```
   - Copie a pasta inteira `Hivemind/` (contendo `.git/`, código, `tests/`, `docs/`, `mothermind.Modelfile` e `hivemind.db`). Se quiser levar as skills do workspace para o Antigravity do Arch, leve também `.agents/skills/`.
2. **Ao plugar e copiar no Arch Linux:**
   - **Copie do pendrive para um sistema de arquivos nativo Linux (`ext4` / `btrfs` dentro de `$HOME`), por exemplo `~/Estudos/Hivemind/`.** Nunca rode o projeto direto de pendrive FAT32/exFAT (`umask`/`noexec`/permissões).
   - Pendrives FAT32/exFAT costumam marcar arquivos como executáveis (`0755`), fazendo o `git status` acusar modificações falsas. Se acontecer, ajuste localmente no repo:
     ```bash
     cd ~/Estudos/Hivemind/Hivemind
     git config core.filemode false
     git status -sb
     ```
   - Valide a integridade dos bancos copiados:
     ```bash
     python3 main.py db integrity --db hivemind.db --json
     python3 main.py status --db hivemind.db --json
     ```

---

## 4. Primeira Validação na Bancada Arch Linux

Rode a suíte integral sem mocks (com detecção rígida de vazamento de descritores via `ResourceWarning`) para validar no hardware/kernel real os 4 testes `[LINUX-BANCADA]` que ficavam em skip no Windows:

```bash
cd ~/Estudos/Hivemind/Hivemind

# 1. Suíte focada Linux Hardened (PTY, termios TCSAFLUSH, TIOCGWINSZ, SIGWINCH, killpg, Epoll, sudo -n, AF_INET)
python3 -X faulthandler -W error::ResourceWarning -u -m unittest tests.test_pocs_colonia_viva tests.test_colonia_viva_e2e tests.test_pocs_interface_btop tests.test_interface_btop_e2e -v

# 2. Suíte completa de regressão do repositório
python3 -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v

# 3. Smoke test de renderização headless da TUI (1 frame sem entrar em raw mode)
python3 main.py ui --once --somente-observador --cols 120 --rows 35 --db hivemind.db
```

---

## 5. Tutorial Completo de Uso do Cockpit TUI (`btop++`) & Mini-Terminal Soberano

### 5.1 Formas de Abrir o Cockpit (`ui` ou alias `monitor`)

1. **Cockpit Completo (Colônia Viva + MotherMind LLM Ativa via Ollama em `127.0.0.1:11434`):**
   ```bash
   python3 main.py ui --db hivemind.db --max-spores 10 --fps 20
   ```
   *(Conecta-se por padrão ao Ollama local validando `/api/tags`; falha rápido com `rc=4` se o daemon estiver parado ou sem modelos instalados. Para usar modelo GGUF local sem Ollama, adicione `--gguf /caminho/modelo.gguf`.)*
   Para apontar explicitamente para outro endpoint/modelo Ollama:
   ```bash
   python3 main.py ui --db hivemind.db --max-spores 10 --fps 20 --modelo mothermind --endpoint http://127.0.0.1:11434
   ```

2. **Fluxo Dual-Tela no Hyprland (Workspace 1 + Workspace 2):**
   - **Workspace 2 (somente painel de monitoramento passivo, sem disputa de escrita WAL):**
     ```bash
     python3 main.py monitor --db hivemind.db --somente-observador --fps 20
     ```
     - Usa conexões `?mode=ro` efêmeras fechadas imediatamente após cada leitura (nunca cria `.db` fantasma e nunca bloqueia `main.py db checkpoint` com `busy=1`).
     - No modo observador, o prompt aceita comandos locais passivos: `/help`, `/status`, `/spores`, `/quit`.
   - **Workspace 1 (seu terminal normal para rodar CLI e scripts):**
     Você executa `main.py policy ...`, `main.py tool ...`, `main.py swarm run ...`, `main.py db ...` — o painel do Workspace 2 detecta mudanças no `.db` / `.db-wal` e atualiza auditoria/contadores automaticamente.
   - *(Dica: se quiser operar tudo diretamente pela MotherMind no Workspace 2, abra **sem** `--somente-observador` e comande `policy`, `tool`, `swarm`, `db` e perguntas direto no quadrante 4).*

3. **Opções CLI disponíveis em `main.py ui` / `main.py monitor`:**
   - `--db <caminho>`: arquivo SQLite WAL (padrão `hivemind.db`).
   - `--max-spores <N>`: sobrescreve `max_spores` inicial na política.
   - `--fps <N>`: taxa alvo de atualização (`5.0` a `30.0`, padrão `20.0`).
   - `--somente-observador`: entra apenas como monitor `?mode=ro` sem iniciar workers nem escrever no banco.
   - `--once` / `--headless-frames <N>`: renderiza 1 ou N frames sem raw mode e encerra (útil para inspeção/CI).
   - `--cols <N>` / `--rows <N>`: força largura/altura em colunas/linhas.
   - `--sem-mouse`: desativa captura de cliques SGR `1006` do mouse.
   - `--modo-llm {legado,ollama,llamacpp}`, `--modelo <nome>`, `--endpoint <url>`, `--gguf <caminho>`.

---

### 5.2 Anatomia dos 4 Quadrantes & Paleta da Tríade

A interface adota a paleta semântica fixa da Tríade:
- **Vantablack (`Nythral`):** `#050508` / `#08070d` (fundo escuro de alto contraste).
- **Roxo Meia-Noite (`Yuki`):** `#140a24` / `#4c1d95` / `#7e22ce` / `#d8b4fe` (molduras, gráficos de atividade, texto principal).
- **Vermelho Carmesim (`MotherMind`):** `#7f1d1d` / `#dc2626` / `#f87171` (cabeçalho da Mother, alertas de paranoia, `CB ABERTO`, `HAC:ATIVO`, abstenções `[DELIBERACAO PENDENTE]` e opções `(Recomendado)`).

Disposição na tela:
- **Barra Superior (Header):** mostra estado da colônia (`ATIVA` | `PAUSADA` | `PARADA` | `OBSERVADOR`), contagem `SPORES exec/max`, `PAR` (paranoia), `SPRT` (confiança média), estado `DB:OK` e flag `HAC:OK` / `HAC:ATIVO`.
- **Q1 (`1:ATIVIDADE & PARANOIA`):** KPIs instantâneos (`Ativ%`, `Par`, `Lat`, `Pol`) + dois gráficos vetoriais **Unicode Braille (`U+2800..U+28FF`)** (atividade dos Spores em roxo Yuki; Paranoia Epigenética em vermelho carmesim).
- **Q2 (`2:COLONIA SPORES & CB`):**
  - Em modo ativo: exibe `Fila`, `OK`, `Err`, `CB` e cada slot em RAM sem ruído de rede (`S00 [EXEC/DORM/PAUS] ferramenta->alvo P=0.xx latênciams`) + destaque vermelho `CB ABERTO: ...` se algum alvo/ferramenta disparar o disjuntor.
  - Em modo observador (`--somente-observador`): exibe resumo vivo lido via `?mode=ro` (`max_spores`, regras ativas, ferramentas no `tool_registry` e anticorpos em `epigenetica`).
- **Q3 (`3:TELEMETRIA & AUDIT WAL`):** une eventos da `TelemetriaStream` em RAM (silenciada para não corromper stdout) com os últimos eventos gravados em `policy_audit_log` no WAL (`MOTHER_AUTO_DISPATCH`, `MOTHER_ABSTENTION`, `DENY`, etc.).
- **Q4 (`4:MINI-TERMINAL SOBERANO`):** histórico da conversa com a MotherMind + prompt vivo `mother> _` no rodapé interno (muda para `mother[...]> ` enquanto processa em thread separada sem travar o FPS). Quando houver abstenção pendente, a moldura muda para **Vermelho Carmesim** com título `4:MOTHERMIND [DELIBERACAO PENDENTE]`.

---

### 5.3 Atalhos de Teclado e Mouse

| Atalho | Ação |
| :--- | :--- |
| `Enter` | Envia comando/pergunta no prompt (ou número `1..4` quando houver abstenção pendente) |
| `↑` / `↓` | Navega no histórico de comandos enviados |
| `Tab` ou clique do mouse | Alterna foco visual entre os quadrantes Q1..Q4 (usando geometria real dos painéis) |
| `PageUp` / `PageDown` | Rola o painel atualmente focado: `_scroll_q4` (Q4 ou expandido) ou `_scroll_q3` (Q3) |
| Roda do mouse (SGR `64`/`65`) | Rola independentemente Q3 ou Q4 conforme a posição real do cursor (`±3` linhas) |
| `F2` ou `/expand` | Alterna o Quadrante 4 (`MINI-TERMINAL SOBERANO`) entre modo tela cheia (`[FULL]`) e 4 quadrantes |
| `F3` ou `/mouse` | Alterna captura de mouse VT (`1000`/`1006`) no `TerminalRawGuard` para liberar seleção/cópia nativa no Hyprland |
| `Esc` | Fecha barra de ajuda; se fechada, limpa o texto atual do prompt |
| `Ctrl+U` | Limpa a linha atual do prompt |
| `Ctrl+L` | Invalida o buffer e força redesenho completo da tela |
| `F1` ou `?` (com prompt vazio) | Alterna legenda completa de atalhos no rodapé |
| `Ctrl+C` ou `quit` / `/quit` / `exit` | Encerra workers, restaura modo canônico (`termios`/`ConsoleMode`), cursor, mouse e sai da alt-screen sem sujeira |

---

### 5.4 Comandos do Mini-Terminal Soberano (`mother> _`)

Todos os comandos aceitam **com ou sem prefixo `/`** (comandos `/` desconhecidos retornam erro local sem vazar para o LLM):

- **Inspeção, Ergonomia TUI & Ciclo de Vida:**
  - `/help` (ou `/ajuda`, `/?`)
  - `/expand` (`F2`: expande/recolhe o Q4 em tela cheia) | `/mouse` (`F3`: alterna captura mouse VT para copiar texto no terminal)
  - `/status`, `/spores`, `/slots`, `/escudo`, `/epigenetica`, `/audit`
  - `/recon <pid>` (reconhecimento passivo de processo local)
  - `/pause` | `/resume` | `/spawn <N>` (redimensiona `max_spores` em tempo real)
  - `/quit` (ou `exit`, `sair`)
- **Controle do Enxame (`swarm`) & Banco (`db`):**
  - `/swarm status | start | pause | resume | stop | scale <N>`
  - `/swarm run --alvos 127.0.0.1 --ferramenta <nome> --cmd '...'`
  - `/db checkpoint | snapshot --out <arquivo.db> | integrity`
- **Governança CRUD (`policy`) — zero travas ocultas:**
  - `/policy list [--ativas]`
  - `/policy create --nome <nome> --efeito ALLOW|DENY [--alvos 127.0.0.1] [--portas 80,443] [--ferramentas "python*"] [--prioridade 100] [--rate-limit 0] [--timeout-max 0]`
  - `/policy get <id|nome>`
  - `/policy update <id|nome> [--novo-nome ...] [--efeito ...] [--alvos ...] [--prioridade ...] [--ativa true|false]`
  - `/policy enable <id|nome>` | `/policy disable <id|nome>` | `/policy delete <id|nome>` | `/policy clear-all`
  - `/policy config-get` | `/policy config-set --max-spores 10 --capacidade-fila 64 --default-timeout 15 --rate-limit-global 60`
- **Fábrica de Ferramentas (`tool`):**
  - `/tools` ou `/tool list`
  - `/tool info <nome>` | `/tool forget <nome>`
  - `/tool learn <nome> [-- args_teste]` ou `/tool add <nome>` (resolve automaticamente pelo `$PATH`; também aceita `--nome <nome> --binario <binario> [--prefixo-args "..."]`)
  - `/tool run --nome <nome> --alvo <alvo> [--dominio cli|rede] [--porta N] [-- args]`
- **Análise Completa de Servidor (Externa + Interna SSH) & Dossiês:**
  - `/analisar <alvo> [--ssh [usuario@]host] [--porta-ssh 22] [--chave <caminho>] [--passos 10]`
  - `/dossie [list | <alvo_ou_id> | export [all|<id>] [--vault <dir>]]` (consulta ou exporta dossiês de `dossie_servidores_alvo` para o cofre Obsidian sem disparar ações ativas)
- **Agente Cognitivo Multi-Passo ReAct ($K_{\max}=4$) & Linguagem Natural:**
  - **Qualquer frase livre** (ex.: `quais portas estão abertas em 127.0.0.1?`, `verifique os serviços locais e me dê o resumo`, `qual o status atual da colônia?`) é encaminhada diretamente ao planejador cognitivo LLM (`OllamaAdapter.planejar_passo_cognitivo` em JSON estrito — sem árvore de palavras-chave nem fallback simbólico).
  - Em consultas informativas, o LLM responde com `RESPOSTA_DIRETA`. Em tarefas investigativas, executa até **4 passos encadeados** fazendo streaming em tempo real no Q4 (`word-wrap` integral sem `…`), encapsulando `stdout`/`stderr` em `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`, aplicando *Target Scope Pinning* (`[SCOPE-VETO]`) e submetendo cada passo aos 4 pré-testes passivos ($T_1..T_4$) + **Portão Soberano Chow-Simplex** antes de tocar em qualquer processo ou rede.
  - Se o motor LLM ficar indisponível durante a sessão, a MotherMind relata explicitamente `[LLM-INDISPONIVEL]` (fail-closed, sem texto fabricado).

---

### 5.5 Como Funciona o Portão Soberano da MotherMind (Não-Obediência Cega)

A MotherMind **não** trata ordens como verdade absoluta nem passa por cima do modelo de confiança/aprendizado. Antes de executar qualquer intenção ativa, o `ProcessadorSoberanoMotherMind` executa **4 pré-testes passivos ($T_1..T_4$)** sem debitar cota de rate limit (`PolicyEngine.avaliar(..., consumir_cota=False)`):

1. **$T_1$ (PolicyEngine PAP/PDP):** verifica regras `DENY`/`ALLOW` e cota disponível sem consumi-la previamente.
2. **$T_2$ (Integridade de Ferramenta & Anti-Injection):** verifica se não há metacaracteres bloqueados, se o binário existe no `$PATH` do host e se a ferramenta já foi aprendida em `tool_registry` (evita cold start cego).
3. **$T_3$ (Saúde da Colônia & Disjuntores):** verifica se o `OrquestradorColoniaViva` não está pausado e se não há `CircuitBreaker` aberto para aquele recurso/ferramenta.
4. **$T_4$ (SPRT, Paranoia, $D_{JS}$ e Histerese `HAC`):** aplica os limiares padrão do Portão Soberano:
   - Confiança posterior `SPRT` $\ge 0.85$ (cold start de ferramenta não aprendida recebe penalidade `-1.35`, derrubando a confiança para `< 0.85`)
   - Divergência bicameral $D_{JS} \le 0.35$
   - Paranoia epigenética $< 0.80$
   - Modo de contingência `HAC` inativo
   - Alvo e ferramenta sem ambiguidade textual

**Resultados possíveis:**
- **Todos os critérios satisfeitos:** ela audita `MOTHER_AUTO_DISPATCH` e despacha autonomamente (`[MOTHER-AUTO]`).
- **Qualquer falha, risco ou ambiguidade:** ela **retém a execução**, grava `MOTHER_ABSTENTION` em `policy_audit_log`, explica exatamente **quais critérios falharam** e apresenta de **2 a 4 opções numeradas** com a melhor prática marcada como **`1. (Recomendado) ...`**.
  - Você responde apenas digitando `1`, `2`, `3`, `4` ou `cancelar` no prompt `mother> _`.
  - **Inviolável:** mesmo escolhendo confirmação explícita, regras `DENY` ativas, PEP anti-injection (`shell=False`, validação de flags via `--help`), binário ausente ou `HAC=True` continuam bloqueando o disparo com `[VETO-INVIOLAVEL]`.

---

## 6. Referência Rápida CLI Standalone (Para o Workspace 1 ou Scripts)

Todos os comandos suportam `--db <arquivo.db>` e (exceto `ui`/`monitor`) `--json`:

```bash
# Governança PAP/PDP (lembre: no Linux o binário é python3; use "python*" se quiser regra válida no Win e Linux)
python3 main.py policy list --db hivemind.db --json
python3 main.py policy create --nome liberar_lab --efeito ALLOW --alvos 127.0.0.1 --ferramentas "python*,nmap,tcp_sonda" --json
python3 main.py policy config-set --max-spores 10 --rate-limit-global 60 --json
python3 main.py policy clear-all --json

# Cadastro e execução de ferramentas CLI (posicional ou completo)
python3 main.py tool learn nmap
python3 main.py tool add ss
python3 main.py tool learn --nome meu_nmap --binario nmap
python3 main.py tool list --json
python3 main.py tool run --nome nmap --alvo 127.0.0.1 -- -sT -Pn -p80,443
python3 main.py tool run --dominio rede --alvo 127.0.0.1 --porta 8080 --json

# Lote em enxame e Shell Actor clássico (exige Ollama ativo ou --gguf por padrão)
python3 main.py swarm run --max-spores 10 --alvos 127.0.0.1 --ferramenta tcp_sonda --dominio rede --porta 8080 --json
python3 main.py shell --db hivemind.db --max-spores 10 --endpoint http://127.0.0.1:11434

# Banco WAL (inspeção segura + portabilidade entre SOs)
python3 main.py status --db hivemind.db --json
python3 main.py db integrity --db hivemind.db --json
python3 main.py db checkpoint --db hivemind.db --json
python3 main.py db snapshot --db hivemind.db --out hivemind_portatil.db --json

# Análise Completa Externa + Interna e Dossiês (`dossie_servidores_alvo`)
python3 main.py dossie run 127.0.0.1 --db hivemind.db --endpoint http://127.0.0.1:11434 --json
python3 main.py dossie run 10.0.0.5 --ssh secops@10.0.0.5 --chave ~/.ssh/id_ed25519 --db hivemind.db --json
python3 main.py dossie list --db hivemind.db --limit 20 --json
python3 main.py dossie show 1 --db hivemind.db --json
python3 main.py dossie export-md --all --db hivemind.db --json
```

### Tabela de Códigos de Saída (`CodigoSaidaCLI`)
| Código | Símbolo | Significado |
| :---: | :--- | :--- |
| `0` | `SUCESSO` | Execução concluída dentro dos invariantes. |
| `1` | `ERRO_OPERACIONAL` | Falha operacional, PID morto/inexistente ou DB ausente em `status`. |
| `2` | `ERRO_USO` | Argumento/flag inválido (`argparse`) ou `--pid <= 0`. |
| `3` | `ALVO_REJEITADO_SEGURANCA` | Veto fail-closed (`ACG`, `HAC`, política `DENY`, anti-injection, etc.). |
| `4` | `FALHA_INFRA_EXTERNA` | Ollama ou GGUF explicitamente exigido indisponível, ou Circuit Breaker aberto. |
