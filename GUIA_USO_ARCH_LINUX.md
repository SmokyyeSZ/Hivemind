# HIVEMIND (FACOM / UFU) — Guia Completo de Uso, Migração e Requisitos para Arch Linux Hardened + Hyprland

> **Guia técnico de referência para o Operador Humano e para o Antigravity no Arch Linux.**
> Estado verificado do repositório: **`work/ufu-development`** (`Ciclo 008+` — KV Cache estático/Ollama `mothermind`, 39 sondas POSIX + 3 Win32, SSH BatchMode, superfície Web WAHH 2e em `Core/analise_web_superficie.py`, catálogo curricular de especialidades, ondas paralelas `EXECUTAR_ONDA` no Q2, Cofres Obsidian e Portabilidade Win32/POSIX).

> [!IMPORTANT]
> **Onde abrir o Antigravity no Arch Linux (Crítico para não perder as regras!):**
> Abra **SEMPRE** a pasta raiz **`Estudos/`** (que contém `AGENTS.md` e `.agents/`), e **nunca** abra diretamente `Hivemind/Hivemind/` como raiz do workspace. Abrir direto uma subpasta faz o agente no Arch operar sem as diretrizes globais (`AGENTS.md`) e sem as skills de `.agents/`.

---

## 1. Estrutura do Workspace & Onde Fica o Que (Para Operador & Antigravity no Arch)

Se você abriu este projeto no **Arch Linux**, leia esta seção primeiro para entender a árvore completa em disco (sem suposições):

| Item / Pasta | Caminho Relativo à Raiz `Estudos/` | Função Real Atual |
| :--- | :--- | :--- |
| **Diretrizes do Workspace** | `AGENTS.md` | Regras globais de IA ativa (fail-fast sem mocks), fontes homologadas, Air-Gap Git, perfil Linux Hardened e integração Obsidian. |
| **Skills Locais** | `.agents/skills/` | Biblioteca local de skills para o Antigravity (carregar apenas 1–3 por ciclo sob demanda). |
| **Cérebro dos Agentes (Obsidian)** | `Hivemind/Vault_Agentes/` | Memória viva entre chats e máquinas (`00_MOC_Cerebro.md`, `Estado_Atual.md`, `Diario_Bancada_Arch.md`, `Regras_e_Fluxo.md`, `Mapa_ADRs.md`). **Ler no início de toda sessão!** |
| **Visor de Dossiês (Obsidian)** | `Hivemind/Vault_HIVEMIND/` | Projeção semântica **somente leitura** dos servidores auditados (`00_INDEX_CORTEX.md`, `Dossies_Servidores.base`, `Servidores/`, `Hardening_Playbooks/`). Alimentada via `dossie export-md` / `/dossie export`. |
| **Repositório Git HIVEMIND** | `Hivemind/Hivemind/` | Núcleo do projeto, CLI, TUI, bancos WAL, testes e documentação formal. |

Dentro de **`Hivemind/Hivemind/`**:

| Componente | Caminho | Função Real Atual |
| :--- | :--- | :--- |
| **CLI & Cockpit** | `main.py` | Ponto de entrada único: `recon`, `operar`, `status`, `meta` (`skills`/`dataset`/`curar`/`curriculo`/`sync-recon`/`train-recon`/`export-dataset`), `demo`, `policy`, `tool`, `swarm`, `db`, `dossie` (`list`/`show`/`run`/`export-md`), `shell`, `ui` (`monitor`). |
| **Córtex Central** | `mother.py` | Classe `MotherMind`: orquestra Tríade, `EscudoSimplexRTA`, `PolicyEngine`, `TerminalToolHarness`, `OllamaAdapter`, aprendizado SQLite WAL e persistência `dossie_servidores_alvo`. |
| **Analisador Externo+Interno & Web** | `Core/analisador_servidor.py`, `Core/analise_web_superficie.py` | Núcleo 100% stdlib com `_SONDAS_INTERNAS_ALLOWLIST` (42 sondas: 39 POSIX + 3 Win32), `ConectorInternoServidor` (`LOCAL_OS` / OpenSSH `BatchMode` + `ControlMaster` em `$XDG_RUNTIME_DIR`/`tempfile` `0700` `< 100 B`, coleta SUID/caps parcial sob `rc in (0,1)`), superfície Web/TLS/HTTP (WAHH 2e), parsers `nmap`/`curl`/`tcp_sonda`/`ss -tulpn`/`netstat -ano`/`tasklist`, `CorrelatorExternoInterno` e exportador Obsidian (`exportar_dossie_obsidian_md`). |
| **Currículo & Especialidades** | `Core/especialidades_catalogo.py`, `Core/skill_registry_especialidades.py`, `Core/academia_recon.py` | Mapa curricular de livros/especialidades (`/especialidades`, `meta curriculo`), sincronização de skills (`meta sync-recon`) e treino/exportação ChatML (`meta train-recon`, `meta export-dataset`). |
| **Hemisférios** | `yuki_e_nythral.py` | `HemisferioYuki` (homeostase/entropia) e `HemisferioNythral` (castas/skills). |
| **Cockpit TUI `btop++`** | `Core/tui_colonia.py` | Motor TUI 100% stdlib: `CellGrid` diferencial (`?2026h`/`?2026l`), `quebrar_texto_multilinha()` (word-wrap sem `…`), scroll independente Q3/Q4 (`PageUp`/`PageDown` + SGR `64`/`65`), `F2`/`/expand`, `F3`/`/mouse`, `RasterizadorBraille`, `ParserEntradaVT`, `TerminalRawGuard`, `ObservadorSQLiteHibrido` (`?mode=ro` incluindo contagem/risco de `dossie_servidores_alvo`). |
| **MotherMind Soberana** | `Core/console_soberano.py` | `ProcessadorSoberanoMotherMind` + `MotherMindConsoleWorker`: agente cognitivo multi-passo ReAct ($K_{\max}=4$, `10`/teto `12` em auditoria completa) dirigido por LLM com prefixo `system` estático para KV cache, streaming `[FASE EXTERNA]`/`[FASE INTERNA]`/`[CORRELACAO EXTERNA x INTERNA]`, *Target Scope Pinning*, `[PEP-SSH-VETO]` contra `ssh` livre, `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`, comandos `/guia`, `/especialidades`, `/analisar` e `/dossie [export]`. |
| **Colônia Viva** | `Core/colonia_viva.py` | `OrquestradorColoniaViva`: pool contínuo SEDA/Actor limitado por `max_spores`, slots em RAM (`SlotSporeEstado`), `CircuitBreaker` por `(alvo, ferramenta)`. |
| **Governança CRUD** | `Core/policy_engine.py` | Motor PAP/PDP em SQLite WAL sem travas hardcoded (`0` regras ativas = modo aberto). |
| **Executor CLI** | `Core/terminal_harness.py` | Gramática `--help` L1–L4 (grupos `/`, faixas `-T<0-5>`, flags curtas/longas), regex linear anti-ReDoS, `aceita_alvo_posicional`, autodescoberta `$PATH` idempotente, PEP anti-injection, `EpollSelector` + `start_new_session`/`killpg` + `sudo -n` em Linux; `JobObject` no Windows. |
| **Banco & Portabilidade** | `Core/sqlite_gateway.py` | `GerenciadorSQLiteWAL`, `checkpoint_truncar(estrito=True)` e `gerar_snapshot_portatil` (`VACUUM INTO`). |
| **LLM Local (Ollama / GGUF)** | `Core/ollama_adapter.py`, `Core/llm_factory.py`, `mothermind.Modelfile` | Handshake fail-fast `GET /api/tags` IPv4 (`127.0.0.1:11434`) com autoseleção de modelo instalado, `planejar_passo_cognitivo()` (`/api/chat` JSON estrito), *Circuit Breaker* e suporte a `--gguf` (`llamacpp`). |
| **Suíte de Testes** | `tests/` | Testes reais **zero mocks** cobrindo Win32/Multi-Bancada e `[LINUX-BANCADA]` (Arch Linux + Hyprland). Todos os módulos Win32 e `PyQt6` são seguros no `import` sob POSIX para `unittest discover` rodar nativamente no Linux. |

### Onde Fica Salvo o Aprendizado do HIVEMIND?
**O Ollama é apenas o motor de inferência LLM (`127.0.0.1:11434`), NÃO é o banco de memória.**
Todo o aprendizado da colônia permanece portátil em **`hivemind.db`** (SQLite WAL), principalmente nas tabelas:
- `estrategias`, `epigenetica` (anticorpos/falhas aprendidas), `sinapses_yuki`
- `skill_registry` (12 skills canônicas + currículo `recon_lab` + especialidades), `tool_registry` (ferramentas e flags descobertas via `--help`)
- `policy_rules` e `colony_runtime_config` (`max_spores`, fila, timeouts, rate-limit, CB)
- `policy_audit_log`, `dataset_treinamento`, `historico_llm_inferencia`, `historico_autorecodificacao`, `dossie_servidores_alvo`

### Fronteiras de Escopo (Estado Atual & Limitações Honestas)
- **O que roda nativamente no Arch Linux:** `main.py ui`/`monitor`/`shell`/`dossie`/`meta`/`swarm`/`tool`/`policy`/`db`, análise completa Externa + Web WAHH 2e + Interna (`/analisar`, `/dossie`), `ConectorInternoServidor` (`LOCAL_OS` e OpenSSH `BatchMode` + `ControlMaster`), `CorrelatorExternoInterno`, `OrquestradorColoniaViva`, exportação Obsidian (`Vault_HIVEMIND/`) e toda a suíte `tests/` (pulando apenas testes exclusivos de MMU Win32/x64 e `PyQt6`).
- **O que é exclusivo de Windows x64 (seguro no `import` em Linux, fail-closed em runtime):** subsistema Win32 MMU/ntdll (`Skills/driver_mmu_win32.py`, `Skills/assimilador_*`, `Core/pattern_scanner_win32.py`, `Core/native_resolver_win32.py`, `Core/python_process_detector.py`, `Spores/motor_dsu_binario.py`) e Desktop Pet (`PyQt6`). No Linux, importar esses módulos não carrega `WinDLL`, e instanciar drivers Win32 falha explicitamente com `RuntimeError`/`NotImplementedError`, preservando `TerminalToolHarness` e `REDE_SONDAR`.
- **Paralelismo dos Esporos vs `/analisar`:** `swarm run` dispara múltiplos Spores em lote no Q2, e dentro de `/analisar` / ReAct a `MotherMind` já pode escolher **`modo="EXECUTAR_ONDA"`** (`tarefas_paralelas`) para disparar múltiplas sondas externas simultâneas nos Esporos do Q2 antes da fase interna (`conector_interno`).
- **Limitações honestas sem privilégios `root` / `sudo -n`:** No Arch Linux como usuário comum sem regra `NOPASSWD` no `sudoers`, `sudo -n -l` retorna falha não-fatal (`sudo_nopasswd=False`), `nft`/`iptables`/`ufw` não listam regras privilegiadas (`firewall_resumo` vazio) e `ss -tulpn` omite a coluna `users:(("proc",pid=...))`; o parser dual-stack preserva todos os sockets passivos (`LISTEN`/`UNCONN`) e enriquece o PID via `ps`, mantendo `status_coleta="PARCIAL"`. Já `find`/`getcap` aproveitam binários SUID/caps legíveis mesmo quando algum subdiretório restrito gera `rc=1`. Para `nmap` sem `root`, prefira **`-sT`** (`TCP connect()`), pois `-sS` exige `CAP_NET_RAW`/`root`.
- **Nota sobre `tcp_sonda` vs ferramentas externas:** `tcp_sonda` no Q2 usa o protocolo JSON micelial (`ClienteSporeTCP`), voltado a nós/serviços compatíveis ou JSON; para servidores gerais da UFU/Lab (SSH, HTTP/HTTPS, bancos, RPC), use **`nmap`**, **`curl`**, **`dig`**, **`whois`** ou **`openssl`** cadastrados no `tool_registry`.

### Regras Inegociáveis para Agentes (Antigravity no Arch)
1. **Air-Gap Git Absoluto (`AGENTS.md`):** Repositório exclusivamente local. **Nunca** executar `git push`, `git remote add`, `gh` ou qualquer upload externo.
2. **Proibição Absoluta de Mocks (`Regra 1` + Adendo + 9 Travas AST):** Zero `unittest.mock`, zero stubs falsos, zero `except ...: pass` nos módulos centrais, zero `/tmp` fixo, zero `# TODO`/`# FIXME` em produção. Erros reais devem aparecer crus para o operador humano.
3. **Sem Travas Hardcoded (`Regra 14`):** Nenhuma trava moral ou fixa de alvo/ferramenta no código — controle operacional fica no `PolicyEngine` (CRUD).
4. **Protocolo Enxuto + Comandos `/`:** Siga o fluxo de 3 estágios de `docs/pipeline/PROTOCOLO.md` (v2.0). **Antes de iniciar qualquer novo ciclo**, informe explicitamente ao operador quais *slash commands* `/` usar (`/grill-me`, `/plan`, `/teamwork`, `/boost`, `/learn`, `/compact`, etc.) e por quê.
5. **Memória Obsidian (`AGENTS.md`):** Ao abrir sessão, leia `../Vault_Agentes/00_MOC_Cerebro.md`, `Estado_Atual.md` e `Diario_Bancada_Arch.md`; ao finalizar testes na bancada, registre os resultados reais lá.

---

## 2. Pré-Requisitos e Instalação no Arch Linux Hardened (+ Hyprland)

### A. Instalação de Pacotes via `pacman`
Instale de uma vez as ferramentas de rede, OpenSSH, Python e utilitários usados pelos Esporos e pelo Conector Interno:

```bash
sudo pacman -S --needed python openssh iproute2 nmap curl bind whois tcpdump git
```

*(Opcional para visualização dos dois cofres e gráficos Canvas/Bases no Arch: instale o `obsidian` e uma fonte Nerd/Braille, por exemplo `ttf-jetbrains-mono-nerd` ou `ttf-fira-code`, além de usar terminal `kitty`, `alacritty` ou `foot` no Hyprland).*

### B. Python, Terminal Truecolor & Glifos Braille (`U+2800..U+28FF`)
1. **Python 3.10+ e `PEP 668`:**
   - **Importante:** O Cockpit TUI (`Core/tui_colonia.py`), `Core/console_soberano.py` e toda a CLI `main.py` usam **exclusivamente a biblioteca padrão (stdlib) do Python** — **não** use `pip install` global nem precisa instalar `textual`, `rich`, `curses` ou `PyQt6`.
   - Mesmo `requests` em `Core/ollama_adapter.py` possui fallback automático para `urllib.request`. Se precisar instalar libs extras no futuro, crie `.venv` isolado (`python3 -m venv .venv && source .venv/bin/activate`).
2. **Conferência rápida no terminal do Hyprland (`kitty` / `alacritty` / `foot`):**
   ```bash
   python3 --version
   echo "COLORTERM=$COLORTERM | LANG=$LANG"
   python3 -c "print('Braille OK:', '\u28ff\u28f7\u28e4')"
   ```
   - `$COLORTERM` idealmente retorna `truecolor` ou `24bit` (sem ele degrada para 256 cores, mas Truecolor entrega `#050508` / `#4c1d95`–`#d8b4fe` / `#dc2626`–`#f87171`).
   - `$LANG` em UTF-8 (`en_US.UTF-8` ou `pt_BR.UTF-8`).
   - O print de Braille deve desenhar os pontos (`⠿⣷⣤`), nunca quadrados vazios (`□`).

### C. Ollama Local (`127.0.0.1:11434`) ou Modelo `--gguf` **[Obrigatório]**
`main.py ui`, `monitor`, `shell` e `dossie run` usam `--modo-llm ollama` por padrão e fazem boot **fail-fast** (`codigo 4` se estiver offline ou sem modelo instalado).

1. **Instale o Ollama no Arch** (escolha conforme seu hardware):
   - CPU apenas: `sudo pacman -S --needed ollama`
   - GPU NVIDIA: `sudo pacman -S --needed ollama-cuda`
   - GPU AMD: `sudo pacman -S --needed ollama-rocm`
2. **Suba estritamente em IPv4 loopback (`127.0.0.1:11434`):**
   - **Modo rápido em outro terminal:**
     ```bash
     OLLAMA_HOST=127.0.0.1:11434 ollama serve
     ```
   - **Ou via `systemd` fixo (`systemctl edit ollama.service`):** adicione no override:
     ```ini
     [Service]
     Environment="OLLAMA_HOST=127.0.0.1:11434"
     ```
     Depois recarregue e inicie:
     ```bash
     sudo systemctl daemon-reload
     sudo systemctl enable --now ollama.service
     ```
3. **Baixe o modelo base e construa o `mothermind`:**
   ```bash
   cd ~/Desktop/Estudos/Hivemind/Hivemind   # ou o caminho onde copiou
   ollama pull qwen2.5-coder:7b
   ollama create mothermind -f mothermind.Modelfile
   ollama list
   curl -s http://127.0.0.1:11434/api/tags
   ```
   *(Obs.: se você usar outro modelo compatível em `ollama list`, o boot autoseleciona e avisa no Q4. Para rodar sem daemon Ollama, passe `--gguf /caminho/modelo.gguf`.)*

### D. Aderência às Políticas Hardened do Kernel / Firewall & Preparo do Lab UFU
- **`io_uring_disabled = 2`:** O runtime POSIX usa `selectors.DefaultSelector` (`EpollSelector`), compatível sem `io_uring`.
- **`fs.protected_regular = 2` e `fs.protected_fifos = 2` (`/tmp`):** Zero caminhos fixos em `/tmp`. `ControlMaster` SSH e sockets `AF_UNIX` usam `$XDG_RUNTIME_DIR` ou `tempfile.mkdtemp()` privado (`0700`, `<= 107 B`) respeitando `umask 0077`.
- **IPv6 desabilitado + `nftables` bloqueando `53/853` cru:** Conexões locais padrão usam IPv4 literal `127.0.0.1` (`AF_INET`) e resolução via `socket.getaddrinfo()`. Se precisar abrir listener externo ou receber callback de rede do lab, libere no seu firewall antes (`fw_mode.sh`).
- **`sudoers timestamp_timeout=0` + `use_pty`:** O harness invoca `sudo -n` com `stdin=DEVNULL` — nunca congela esperando senha.
- **Pré-requisito para analisar o Servidor Lab UFU por dentro (SSH `BatchMode`):**
  - `ConectorInternoServidor` usa **`-o BatchMode=yes`** (nunca pede senha interativa no terminal!).
  - Antes da apresentação, configure acesso por chave SSH sem passphrase (ou carregada no `ssh-agent`) e valide exatamente este comando:
    ```bash
    ssh -o BatchMode=yes -o ConnectTimeout=5 -i ~/.ssh/sua_chave usuario@<IP_LAB_UFU> "uname -a"
    ```
    Se esse comando responder `rc=0`, a fase interna por SSH do HIVEMIND funcionará limpa.

---

## 3. Como Transferir Windows ↔ Arch via Pendrive Sem Perder Nada

1. **Estrutura obrigatória ao copiar para o pendrive (não abra só a subpasta!):**
   Copie a árvore completa a partir de `Estudos/` (garantindo que **`AGENTS.md`** e **`.agents/`** estejam juntos do `Hivemind/`) e, no Arch Linux, **abra o workspace no diretório raiz `Estudos/`**:
   ```text
   Estudos/
   ├── AGENTS.md                   <- Diretrizes carregadas por qualquer Antigravity
   ├── .agents/                    <- Skills locais (.agents/skills/)
   └── Hivemind/
       ├── Hivemind/               <- Repositório Git + código + tests + hivemind.db
       ├── Vault_Agentes/          <- Cofre Obsidian dos agentes
       └── Vault_HIVEMIND/         <- Cofre Obsidian dos dossiês
   ```
   *(Se o banco tiver sido alterado antes de copiar, sempre rode `python main.py db checkpoint --db hivemind.db --json` antes de retirar o pendrive para não deixar `.db-wal` órfão.)*

2. **Ao copiar do pendrive no Arch Linux:**
   - **Copie para disco Linux nativo (`ext4`/`btrfs` dentro de `$HOME`), ex.: `~/Desktop/Estudos/` (ou `~/Estudos/`).** Nunca rode direto de pendrive FAT32/exFAT.
   - Pendrives FAT32/exFAT marcam todos os arquivos com bit executável (`0755`), causando ruído no `git status`. Ajuste dentro de `Hivemind/Hivemind/`:
     ```bash
     cd ~/Desktop/Estudos/Hivemind/Hivemind
     git config core.filemode false
     git status -sb
     ```
   - Valide a integridade do banco e do repositório copiado:
     ```bash
     python3 main.py db integrity --db hivemind.db --json
     python3 main.py status --db hivemind.db --json
     ```

---

## 4. Primeira Validação na Bancada Arch Linux (Passo a Passo)

Execute nesta ordem assim que chegar no Arch:

```bash
cd ~/Desktop/Estudos/Hivemind/Hivemind

# 1. Suíte focada Linux Hardened (PTY, termios TCSAFLUSH, TIOCGWINSZ, SIGWINCH, killpg, Epoll, sudo -n, ss -tulpn, ControlMaster SSH)
python3 -X faulthandler -W error::ResourceWarning -u -m unittest tests.test_pocs_colonia_viva tests.test_colonia_viva_e2e tests.test_pocs_interface_btop tests.test_interface_btop_e2e tests.test_pocs_mente_ativa tests.test_mente_ativa_e2e tests.test_pocs_analise_servidor tests.test_analise_servidor_e2e -v

# 2. Auditoria forense AST global (9/9 travas anti-mock/simbolismo/TODO/except:pass/tmp)
python3 -X faulthandler -W error::ResourceWarning -u -m unittest tests.test_auditoria_forense_zero_mocks_global -v

# 3. Suíte completa de regressão do repositório (pula apenas módulos exclusivos Win32/PyQt6)
python3 -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v

# 4. Smoke test headless da TUI (1 frame sem raw mode)
python3 main.py ui --once --somente-observador --cols 120 --rows 35 --db hivemind.db
```

### Validação Ao Vivo com Ollama + Servidor Local (`127.0.0.1`)
Com `ollama serve` respondendo em `http://127.0.0.1:11434`:
```bash
# 5. Abre o Cockpit TUI ativo (deixe alguns segundos para autodescoberta $PATH registrar nmap/curl/ss/ip/ssh)
python3 main.py ui --db hivemind.db --max-spores 10 --fps 20
```
Dentro do prompt `mother> _`:
1. `/tools` — confira se `nmap`, `curl`, `ss`, `ip` e `ssh` entraram em `tool_registry`.
2. `quais portas e serviços locais estão escutando em 127.0.0.1?` — valida raciocínio ReAct real no modelo `mothermind`.
3. `/analisar 127.0.0.1 --passos 10` — valida `FASE_EXTERNA` + `FASE_INTERNA (LOCAL_OS)` + `CORRELACAO E x I` + gravação em `dossie_servidores_alvo`.
4. `/dossie export all` — gera a nota Markdown em `../Vault_HIVEMIND/Servidores/` para você abrir no Obsidian.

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
     - No modo observador, o prompt aceita comandos locais passivos: `/help`, `/guia`, `/especialidades`, `/status`, `/spores`, `/expand (F2)`, `/mouse (F3)`, `/quit`.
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

- **Inspeção, Ergonomia TUI, Currículo & Ciclo de Vida:**
  - `/help` (ou `/ajuda`, `/?`) | `/guia` (ou `/exemplos`) | `/especialidades` (mapa curricular do acervo)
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
- **Análise Completa de Servidor (Externa + Web WAHH 2e + Interna SSH) & Dossiês:**
  - `/analisar <alvo> [--ssh [usuario@]host] [--porta-ssh 22] [--chave <caminho>] [--passos 10] [--web-rapido|--sem-web] [--web-wordlist <arquivo>]`
  - `/dossie [list | <alvo_ou_id> [--secao web|proto|win|forense|defesa] | export [all|<id>] [--vault <dir>]]` (consulta ou exporta dossiês de `dossie_servidores_alvo` para o cofre Obsidian sem disparar ações ativas)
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

# Meta-Córtex e Currículo Técnico
python3 main.py meta curriculo --db hivemind.db --json
python3 main.py meta sync-recon --db hivemind.db --json
python3 main.py meta train-recon --alvo 127.0.0.1 --db hivemind.db --json
python3 main.py meta export-dataset --formato chatml --saida dataset_recon_chatml.jsonl --db hivemind.db --json

# Análise Completa Externa + Web WAHH 2e + Interna e Dossiês (`dossie_servidores_alvo`)
python3 main.py dossie run 127.0.0.1 --web-rapido --db hivemind.db --endpoint http://127.0.0.1:11434 --json
python3 main.py dossie run 10.0.0.5 --ssh secops@10.0.0.5 --chave ~/.ssh/id_ed25519 --db hivemind.db --json
python3 main.py dossie list --db hivemind.db --limit 20 --json
python3 main.py dossie show 1 --secao web --db hivemind.db --json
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

---

## 7. Guia para o Antigravity no Arch Linux (Colar na Primeira Sessão)

Quando abrir a pasta `Estudos/` no **Antigravity dentro do Arch Linux**, cole o prompt abaixo para ele carregar exatamente a memória certa (`Vault_Agentes`), verificar os pré-requisitos do seu sistema e conduzir os testes reais com você:

```text
Leia nesta ordem antes de responder:
1. AGENTS.md
2. Hivemind/Vault_Agentes/00_MOC_Cerebro.md
3. Hivemind/Vault_Agentes/Estado_Atual.md
4. Hivemind/Vault_Agentes/Diario_Bancada_Arch.md
5. Hivemind/Hivemind/GUIA_USO_ARCH_LINUX.md

Estou no Arch Linux Hardened + Hyprland para rodar a bateria da bancada e preparar a demonstração do HIVEMIND contra o servidor do laboratório da UFU.
Siga estritamente todas as regras de AGENTS.md (zero mocks, fail-fast LLM, Air-Gap Git local, recomendação prévia dos comandos `/` antes de qualquer ciclo).

Me guie passo a passo verificando neste ambiente:
1. Pacotes instalados (python3, nmap, curl, ss, ip, ssh) e terminal Truecolor/Braille;
2. Ollama rodando estritamente em 127.0.0.1:11434 e modelo `mothermind` (ou `qwen2.5-coder:7b`) ativo;
3. Suíte `[LINUX-BANCADA]` + `unittest discover -s tests` com `-W error::ResourceWarning` + `test_auditoria_forense_zero_mocks_global`;
4. Smoke test ao vivo da TUI (`main.py ui`), análise Externa+Web+Interna (`/analisar 127.0.0.1`) e exportação para `Vault_HIVEMIND/` (`/dossie export all`);
5. Registro dos resultados reais em `Hivemind/Vault_Agentes/Diario_Bancada_Arch.md` e diagnóstico de eventuais ajustes pós-bancada — lembrando de me dizer antes quais `/` devo disparar.
```

> **Lembrete de Cofres Obsidian no Arch Linux:** abra `Hivemind/Vault_Agentes` (memória técnica da engenharia) e `Hivemind/Vault_HIVEMIND` (visor de dossiês exportados via `/dossie export`) diretamente como vaults no Obsidian; `.obsidian/` já está no `.gitignore`.
