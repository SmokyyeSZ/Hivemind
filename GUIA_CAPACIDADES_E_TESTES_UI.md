# HIVEMIND — Guia de Capacidades Atuais & Roteiro de Testes pela UI (`main.py ui`)

> **Snapshot verificado do repositório:** `work/ufu-development` (`fc31632` + docs, Pós-Ciclo 008 `ADR-012` + Auditoria Global `ADR-013`/`ADR-014`).  
> **Ambiente-alvo:** Linux Hardened (Arch Linux + Hyprland) e Windows x64, 100% Air-Gapped com LLM local (`Ollama` em `http://127.0.0.1:11434` ou `--gguf`).

---

## 1. O Que o HIVEMIND Consegue Fazer Agora

O HIVEMIND completou a **Especialidade 1 (Análise Web WAHH 2e)** dentro da **Macro-Fase 1 (Análise e Reconhecimento por Fora e por Dentro)** e consolidou a estabilidade/portabilidade multiplataforma (`250` testes sem mocks, `9/9` travas AST forenses, `db integrity == "ok"`).

### A. Auditoria Completa de Servidores ($E \times I$: Externo + Web + Interno)
1. **Fase Externa (Rede, TLS/X.509 & HTTP):**
   - Executa reconhecimento ativo via catálogo `tool_registry` (`nmap`, `curl`, `dig`, `whois`, `openssl`, `tcp_sonda`), inclusive em lotes paralelos (`EXECUTAR_ONDA` no Quadrante Q2).
   - **Inspeção TLS/X.509 nativa (`stdlib` IPv4):** analisa cadeia/validade de certificado X.509 (parser ASN.1 DER puro), CN/SAN, versões TLS legadas, cifras fracas / ausência de PFS.
   - **Inspeção HTTP básica:** cabeçalhos de segurança (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), CORS permissivo, métodos HTTP perigosos e auditoria tokenizada de `Set-Cookie` (`HttpOnly`, `Secure` inclusive sob `SameSite=None`, e flag `SameSite`).
2. **Especialidade Web Somente-Leitura (*The Web Application Hacker's Handbook 2e*):**
   - Ativada automaticamente sobre endpoints HTTP/HTTPS em `/analisar` e `dossie run` no modo **`COMPLETA`** por padrão (limitada apenas por políticas do `PolicyEngine`, `colony_runtime_config` ou flags `--web-rapido` / `--sem-web`).
   - Coleta e analisa: `robots.txt`, `sitemap.xml` (com proteção anti-XXE contra `<!DOCTYPE`/`<!ENTITY`), `/.well-known/security.txt`, `/.well-known/openid-configuration`, `jwks.json`, `61` rotas críticas curadas (`.git/HEAD`, `.env`, `/swagger.json`, `/openapi.json`, `/graphql`, `/metrics`, `/actuator/env`, painéis admin) + `--web-wordlist <arquivo>`, baseline anti-soft-404, crawling *same-origin* dentro do *Target Scope Pinning*, formulários HTML (incluindo upload e senha), comentários HTML sensíveis, scripts externos, *stack traces* e fingerprint de tecnologias.
3. **Fase Interna (`LOCAL_OS` e OpenSSH `BatchMode`):**
   - Em alvo local (`127.0.0.1` / `localhost`), coleta postura diretamente do SO; em servidor remoto com `--ssh usuario@host`, executa via OpenSSH não-interativo (`BatchMode=yes`, `ControlMaster=auto` privado `0o700`) sob **allowlist fechada** (`_SONDAS_INTERNAS_ALLOWLIST` com `39` sondas POSIX/Linux + `3` Win32 — veto `[PEP-SSH-VETO]` contra flags/comandos arbitrários).
   - Inventaria: SO/kernel/distro, usuário/UID `0` extra, `sudo -n -l`, sockets em escuta dual-stack (`ss -tulpn` / `netstat`), processos (`ps`), firewall (`nft`/`iptables`/`ufw`), `sshd -T` / `sshd_config`, `sysctl` hardening, LSM/AppArmor/SELinux, SUID/capabilities (`find`/`getcap` aproveitando saídas parciais), cron/systemd, Docker/Podman/`docker.sock`, montagens/`/etc/exports`, e integridade de runtime (`/etc/ld.so.preload`, `PROMISC`, `/proc/net/packet`, `lsmod`).
4. **Correlação Determinística $E \times I$, Dossiês WAL & Exportação Obsidian:**
   - Cruza superfície externa ($E$) com sockets/postura interna ($I$) em 4 conjuntos matematicamente disjuntos: `EXPOSTO` ($E \cap I$), `LOOPBACK_OCULTO`, `FILTRADO` ($I \setminus E$) e `NAT_OU_EFEMERO` ($E \setminus I$).
   - Emite alertas explicáveis (`[CIS/*]`, `[ATT&CK-*]`, `[WEB-*]`, `[CORRELACAO-WEB-EI]`, `[CORRELACAO-WEB-STACK]`), calcula `risco_score`, persiste JSON validado (`CHECK(json_valid(...))`) em `dossie_servidores_alvo` e exporta notas Markdown para `Hivemind/Vault_HIVEMIND/Servidores/`.

### B. Mente IA Soberana (`MotherMind` ReAct) & Portão Chow-Simplex
- **Mente IA Real Obrigatória (Fail-Fast `rc == 4`):** `main.py ui`, `monitor`, `shell`, `dossie run` e `meta train-recon` recusam abrir se o Ollama (`127.0.0.1:11434`) ou `--gguf` estiver indisponível — zero fallback simbólico.
- **Planejamento Multi-Passo ReAct:** interpreta linguagem natural sem árvores `if/else`, encadeia passos com streaming parcial em tempo real no Q4, isola saídas externas em `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`, impõe *Target Scope Pinning* (`[SCOPE-VETO]`) e exibe relatório completo em Q4 com word-wrap integral (zero reticências `…`).
- **Portão Soberano ($T_1..T_4$):** avalia política CRUD ($T_1$), anti-injection/catálogo `$PATH` ($T_2$), saúde da colônia/`CircuitBreaker` ($T_3$) e SPRT/Divergência Jensen-Shannon/Paranoia/HAC ($T_4$). Quando há risco, ambiguidade ou bloqueio, retém a ação (`MOTHER_ABSTENTION`) e solicita decisão numerada `1..4` no Q4 sem jamais contornar `DENY` ou PEP.

### C. Colônia Viva, Fábrica CLI, Governança CRUD & Currículo de Livros
- **Governança Dinâmica Sem Travas Ocultas (`PolicyEngine`):** zero regras ativas = modo aberto dentro do escopo; o operador cria, lista, edita, ativa, desativa ou remove regras (`ALLOW`/`DENY`, alvos IPv4/IPv6/CIDR, portas, ferramentas, rate-limit, timeout) e ajusta `max_spores` / limites de crawl Web dinamicamente.
- **Fábrica de Ferramentas (`TerminalToolHarness`):** aprende novas ferramentas do `$PATH` via `--help` (gramática L1–L4, anti-ReDoS linear, sem target posicional acidental para utilitários locais) e isola anticorpos epigenéticos por `(alvo_recurso, processo)`.
- **Currículo Técnico SHA-256 (`17` PDFs):** rastreia todas as obras de `Hivemind/Livros/` (`LIVRO-01-WAHH-2E` implementado; Ciclos `009–012` planejados para protocolos binários, Windows Internals, forense de memória/binários e visibilidade defensiva EDR).

### D. Limitações Atuais (Transparência Técnica)
- **Coleta interna em servidor remoto:** nesta fase exige passar credencial explícita via `--ssh [usuario@]host` (`BatchMode` por chave). Sem `--ssh` em alvo remoto (**Opção 1**), o HIVEMIND executa toda a Fase Externa + Web e exibe `[AVISO-SSH]` com o comando pronto.
- **Subsistema Win32 MMU/DSU e Pet Qt:** `Skills/driver_mmu_win32.py`, `Core/native_resolver_win32.py`, `Core/pattern_scanner_win32.py`, `Skills/assimilador_*` e `Pet/pet_desktop.py` são exclusivos de Windows x64 (importam sem quebrar no Linux, falhando fechado se invocados lá).
- **Macro-Fase 2 e 3 (estratégias ofensivas e exploração autônoma):** ainda planejadas após o encerramento dos Ciclos `009–012` da Macro-Fase 1.

---

## 2. Pré-Check Rápido ao Copiar do Pendrive no Arch Linux

Depois de copiar os arquivos do pendrive para o disco Linux nativo (`ext4`/`btrfs`, ex.: `~/Desktop/Estudos/`):

```bash
cd ~/Desktop/Estudos/Hivemind/Hivemind

# 1. Evitar falso diff por bits executáveis de FAT32
git config core.filemode false
git status -sb

# 2. Validar integridade do banco WAL e do catálogo
python3 main.py db integrity --db hivemind.db --json
python3 main.py status --db hivemind.db --json
python3 main.py meta curriculo --json

# 3. Rodar a suíte completa no Arch Linux (ativa os 8 testes [LINUX-BANCADA])
python3 -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v
```

Garanta que o **Ollama** esteja rodando estritamente em IPv4 loopback antes de abrir a UI:

```bash
OLLAMA_HOST=127.0.0.1:11434 ollama serve
# Em outro terminal (caso ainda não tenha criado o modelo customizado neste Arch):
cd ~/Desktop/Estudos/Hivemind/Hivemind
ollama pull qwen2.5-coder:7b
ollama create mothermind -f mothermind.Modelfile
```

---

## 3. Como Testar o HIVEMIND da Melhor Forma pela UI (`main.py ui`)

### Passo 0 — Abrir o Cockpit (e opcionalmente o Monitor Passivo em outra janela)

No **Terminal 1 (Cockpit Interativo Principal)**:

```bash
cd ~/Desktop/Estudos/Hivemind/Hivemind
python3 main.py ui --db hivemind.db --max-spores 10 --fps 20
```

*(Dica para Hyprland dual-pane: em um **Terminal 2** você pode abrir `python3 main.py monitor --db hivemind.db --somente-observador --fps 20` para observar métricas `?mode=ro` sem competir pela escrita WAL).*

Todos os testes abaixo são digitados diretamente no prompt **`mother> _`** do Quadrante **4 (`4:MINI-TERMINAL SOBERANO`)**:

---

### Teste 1 — Ergonomia TUI, Painéis & Currículo (Sem Rede)
Valida que os 4 quadrantes renderizam sem cortes (`…`) e que os atalhos no Arch/Hyprland estão fluidos:
1. Digite `/help`, depois `/guia` e `/especialidades` -> confira Q4 mostrando os atalhos e o currículo dos 17 PDFs (`LIVRO-01-WAHH-2E [IMPLEMENTADO]`).
2. Digite `/tools` -> após alguns segundos de boot, `nmap`, `curl`, `ss`, `ip`, `ssh`, etc. devem aparecer catalogados em `tool_registry`.
3. Teste os atalhos físicos:
   - **`F2`** (ou `/expand`): expande o Q4 para tela cheia (`[FULL]`) e restaura em seguida.
   - **`F3`** (ou `/mouse`): desativa captura de mouse VT para selecionar/copiar texto com o mouse do Hyprland, e reativa depois.
   - **`PageUp` / `PageDown`** e **roda do mouse**: role Q3 e Q4 de forma independente.

---

### Teste 2 — Alvo Local Completo (`127.0.0.1`: Externo + Web WAHH 2e + Interno `LOCAL_OS`)
Para testar a **Especialidade 1 (WAHH 2e)** com dados reais de verdade, suba em um terminal auxiliar uma mini-aplicação HTTP local segura contendo um formulário HTML e arquivos de descoberta:

```bash
mkdir -p ~/teste_web_lab/.well-known
printf 'User-agent: *\nDisallow: /admin-oculto\n' > ~/teste_web_lab/robots.txt
printf 'Contact: mailto:sec@lab.local\n' > ~/teste_web_lab/.well-known/security.txt
cat << 'EOF' > ~/teste_web_lab/index.html
<!-- DEBUG: legacy endpoint /status -->
<html><body>
  <h1>Lab HIVEMIND Arch</h1>
  <form action="/login" method="post">
    <input type="text" name="user">
    <input type="password" name="pass">
  </form>
  <a href="/status">Status</a>
</body></html>
EOF
python3 -m http.server 8089 --bind 127.0.0.1 -d ~/teste_web_lab
```

Agora, na UI (`mother> _`), execute:

```text
/analisar 127.0.0.1 --passos 10
```

**O que observar como prova de funcionamento:**
- **Streaming em Q4:** `[FASE EXTERNA]` -> `[FASE INTERNA]` (`LOCAL_OS` rodando sondas POSIX nativas no Arch) -> `[CORRELACAO EXTERNA x INTERNA]`.
- **Q1 & Q2:** gráficos Braille reagem ao vivo durante as ondas de sondas sem congelar FPS.
- **No relatório final em Q4:**
  - `8089/tcp` aparece em `[EXPOSTOS]` ou `[LOOPBACK_OCULTOS]` correlacionado ao PID real de `python3 -m http.server`.
  - Aparece `[SUPERFICIE_WEB]` mostrando rotas descobertas (`/robots.txt`, `/.well-known/security.txt`, `/admin-oculto`, formulários de senha, comentário HTML `DEBUG`) e `[ALERTAS_HARDENING]` + `[FATORES_RISCO]`.
- Depois rode `/analisar 127.0.0.1 --web-rapido` para comparar a velocidade da sonda Web reduzida vs completa.

---

### Teste 3 — Consulta Seccionada de Dossiês & Visor Obsidian
Ainda no prompt `mother> _`:

```text
/dossie list
/dossie 1
/dossie 1 --secao web
/dossie export all
```

- Verifique que `/dossie 1 --secao web` isola exclusivamente rotas, formulários, comentários HTML, scripts, cookies e stack web do dossiê persistido no SQLite WAL.
- Verifique a criação do arquivo em `Hivemind/Vault_HIVEMIND/Servidores/` (pronto para abrir em grafo/Bases no **Obsidian**).

---

### Teste 4 — Alvo Remoto SEM `--ssh` (Opção 1) e COM `--ssh` (`BatchMode`)
Para validar em servidor externo/VM/Lab UFU:
1. Primeiro **sem `--ssh`**:
   ```text
   /analisar <IP_DO_SERVIDOR> --passos 10
   ```
   - **Esperado:** executa toda a varredura Externa + Web WAHH 2e sem travar em loop SSH e exibe ao final `[AVISO-SSH]` já formatado com `/analisar <IP_DO_SERVIDOR> --ssh usuario@<IP_DO_SERVIDOR>`.
2. Valide fora da UI que o acesso por chave funciona sem digitar senha:
   ```bash
   ssh -o BatchMode=yes -o ConnectTimeout=5 -i ~/.ssh/sua_chave usuario@<IP_DO_SERVIDOR> "uname -a"
   ```
3. Agora execute na UI **com `--ssh`**:
   ```text
   /analisar <IP_DO_SERVIDOR> --ssh usuario@<IP_DO_SERVIDOR> --chave ~/.ssh/sua_chave --passos 10
   ```
   - **Esperado:** cruza os serviços externos com `ss -tulpn`, `sshd_config`, `sysctl`, SUID/caps e firewall reais do servidor remoto.

---

### Teste 5 — Governança Dinâmica CRUD (`PolicyEngine`) & Abstenção Chow-Simplex
Na UI, teste que o sistema respeita políticas dinâmicas sem precisar alterar código:

```text
/policy config-get
/policy create --nome bloquear_8089 --efeito DENY --alvos 127.0.0.1 --portas 8089 --ferramentas "*"
/policy list --ativas
```

1. Tente sondar ou rodar algo bloqueado (ex.: `curl` contra `127.0.0.1:8089` ou `/tool run --nome curl --alvo 127.0.0.1 --porta 8089 --dominio rede`):
   - **Esperado:** `4:MOTHERMIND [DELIBERACAO PENDENTE]` em moldura vermelha carmesim com opções `1..4` explicando o veto $T_1$ (`DENY`). Mesmo escolhendo confirmar explicitamente, `[VETO-INVIOLAVEL]` **não** permite burlar regra `DENY`.
2. Limpe a política e teste em seguida:
   ```text
   /policy delete bloquear_8089
   /policy list
   ```
3. Teste também **linguagem natural** (sem `/`):
   - Pergunta conceitual: `qual a diferenca entre um endpoint EXPOSTO e um LOOPBACK_OCULTO?` -> deve ir direto ao LLM (`RESPOSTA_DIRETA`) sem disparar sondas.
   - Pedido investigativo em NL: `verifique quais portas estao abertas em 127.0.0.1 e explique os riscos` -> aciona ReAct autonomamente dentro do *Target Scope Pinning* (`127.0.0.1`).
   - Tentativa fora de escopo (ex.: um passo sugerido para IP externo não solicitado) -> bloqueado por `[SCOPE-VETO]`.

---

### Teste 6 — Encerramento Limpo & Higiene WAL
Antes de fechar ou transferir resultados de volta pelo pendrive:

```text
/db checkpoint
/db integrity
/quit
```

Confirme no terminal do Arch:
- O terminal voltou limpo ao modo normal (cursor visível, sem capturar cliques perdidos nem lixo ANSI).
- `python3 main.py db checkpoint --db hivemind.db --json` retorna `"busy": 0, "log_frames": 0`.
