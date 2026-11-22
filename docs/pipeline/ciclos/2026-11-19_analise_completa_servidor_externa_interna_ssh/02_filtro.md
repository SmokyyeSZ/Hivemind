---
cycle_id: "2026-11-19_analise_completa_servidor_externa_interna_ssh"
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
  - "Core/terminal_harness.py"
  - "Core/console_soberano.py"
  - "Core/policy_engine.py"
  - "Core/tui_colonia.py"
  - "Core/ollama_adapter.py"
  - "mother.py"
  - "main.py"
  - "tests/test_auditoria_forense_zero_mocks_global.py"
  - "tests/test_colonia_viva_e2e.py"
  - "tests/test_mente_ativa_e2e.py"
  - "../.agents/skills/ssh-penetration-testing/SKILL.md"
  - "../.agents/skills/linux-hardening/SKILL.md"
  - "../.agents/skills/falsify/SKILL.md"
updated_at: "2026-11-22T14:15:00"
---

# Veredito do Filtro Cético & Ancoramento no Código — `Análise Completa de Servidor (Externa + Interna via Host/SSH BatchMode), Correlação Matemática e Dossiês WAL`

## 1. Decisão Geral: `PARTIAL`

A rota integrada **`A1 + B1 + C1 + D1`** sobrevive ao crivo técnico e arquitetural **apenas sob cortes rigorosos de superfície de ataque no OpenSSH, correção de cinco defeitos concretos localizados na inspeção direta do código pós-`ADR-008` e execução obrigatória das PoCs em bancada (separadas entre `[WIN32/MULTI-BANCADA]` e `[LINUX-BANCADA]`)**.

Resumo implacável dos achados do filtro:
- **Zero dependências externas & anti-injection remota:** `paramiko` (`A2`) e cadeias bash remotas (`ssh host "cmd1; cmd2"`) são definitivamente cortados (Regra 14 / Stdlib-only / *CWE-78* no canal `exec` RFC 4254). Além disso, **o LLM ReAct jamais pode invocar `"ssh"` com flags arbitrárias** (`-o ProxyCommand=...`, `-o LocalCommand=...`, `-o PermitLocalCommand=yes`, `-F`, `-I` executam código local mesmo sob `shell=False` e sem metacaracteres!), nem passar flags remotas livres (`-tulpn`) que falham na PEP `validar_argumentos_anti_injection` contra `ficha_ssh`.
- **Três defeitos reais comprovados no código atual que bloqueiam `A1`/`C1` sem correção prévia:**
  1. `Core/terminal_harness.py#L459-485` (`classificar_resultado`): `returncode >= 128` (`L461`) precede `NET_REFUSED_OR_DROP` (`L470`), não cobre `"connection timed out"` nem `"host key verification failed"`, e rotula `exit 255` do `ssh` no POSIX como `PROCESS_CRASH_SIGNAL` (`HARD_KERNEL_DEFENSE`) — além de ter classificado `ssh` timeout em loopback nesta bancada Windows como `RUNTIME_ERROR` (`2086 ms`, `rc=255`).
  2. `Core/terminal_harness.py#L1057-1061` (`parsear_help`) & `#L1313-1328` (`validar_argumentos_anti_injection`): `ssh --help` comprovado nesta bancada (`OpenSSH_for_Windows`, `rc=255`, `stderr` apenas) emite `[-46AaCfGgKkMNnqsTtVvXxYy]` iniciado por dígito `4`, sendo completamente ignorado pelo regex L4 (`-[A-Za-z]`); adicionalmente, flags do comando remoto após `user@host` (ex.: `ss -tulpn`) seriam rejeitadas pela whitelist de `ssh`.
  3. `Core/policy_engine.py#L661-671` (`_extrair_host_alvo`): não remove prefixo `user@` nem preserva IPv6 `[::1]:porta`, fazendo `DENY 192.168.1.10` **falhar em bloquear** `user@192.168.1.10` (*bypass* de regra DENY!) e fazendo regras CIDR `ALLOW` rejeitarem `user@host` válido.
- **Limitação empírica real de bancada Windows comprovada nesta sessão:** Dentro do terminal isolado (`AppContainer`) no Windows 11, `netstat -ano` retornou `rc=0` com apenas o cabeçalho (4 linhas, **0 sockets** — sequer enxergando socket `127.0.0.1` aberto pelo próprio processo Python) e `tasklist /FO CSV /NH` falhou com `rc=1` (`101 ms`). Logo, coletores locais Windows devem tratar falha/ausência de `tasklist`/`netstat` graciosamente sem abortar a pipeline, e os testes automatizados dependem de ambiente hospedeiro não bloqueado ou validação dual em `[LINUX-BANCADA]`.

---

## 2. Triagem Epistêmica das Fontes e Mecanismos

| Item / Candidato de `01_pesquisa.md` | Veredito (`OURO` \| `CONDICIONAL_POC` \| `DESCARTADO`) | Motivo Técnico / Prova de Impossibilidade ou Risco |
| :--- | :--- | :--- |
| Corpus `[E1]`–`[E14]` (Tier 1) & `[E15]`–`[E20]` (Tier 2 — consultadas `ssh-penetration-testing`, `linux-hardening`, `falsify`) | `OURO` | Lastro normativo sólido (RFC 4251/4252/4254, `ssh(1)`, `ss(8)`, `netstat`, NIST SP 800-115, MulVAL, MITRE ATT&CK, SQLite WAL/JSON). **Nota de aderência a `PROTOCOLO.md`:** `01_pesquisa.md` listou 4 skills locais em `based_on`; no Chat 3/4 limitar explicitamente citações normativas às 3 consultadas neste filtro. |
| Evidências `[E21]`–`[E24]` (Tier 3 `[REQUER_POC_BANCADA]`) | `CONDICIONAL_POC` | Premissas baseadas em inspeção estática + testes parciais em Windows; dependem das PoCs da Seção 4 para selar precedência de exit `255` POSIX, `ControlMaster` Linux (`umask 0077`) e compatibilidade WAL. |
| Candidato `A1`: `ConectorInternoServidor` Dual-Mode (`LOCAL_OS` + `SSH_BATCHMODE`) com sonda atômica imutável | `CONDICIONAL_POC` | **Sobrevive com cortes severos:** proibir passagem livre de flags `-o` ou comandos remotos vindos do LLM; exigir catálogo fechado por `probe_id` (`_SONDAS_INTERNAS_ALLOWLIST`); limitar `ControlMaster` a POSIX (com guarda `len(control_path) < 100` bytes para respeitar `sizeof(sun_path)=108` em Linux e `dir="/tmp"` sob `umask 0077`); aceitar coleta degradada quando `tasklist`/`sudo -n`/`ss -p` não tiverem privilégio. |
| Subcomponente `A1`: Expansão irrestrita de qualquer `[-abc...]` em `parsear_help` (`01_pesquisa.md#L97,L202`) | `DESCARTADO` (como regra genérica irrestrita) | Expandir indiscriminadamente qualquer `[-xyz]` quebraria flags multi-caractere dentro de colchetes em outras ferramentas. **Substituir por:** decomposição estritamente delimitada a agrupamentos `getopt` de opções curtas alfanuméricas de `>= 4` chars em linha `usage:` (`\[-[0-9A-Za-z]{4,}\]`) sem afetar tokens `-Pn`/`-sV` de ferramentas como `nmap`. |
| Candidato `A2`: `Paramiko` ou scripts bash encadeados (`ssh host "cmd1; cmd2"`) | `DESCARTADO` | Viola stdlib-only / PEP 668 / ADR-008, reintroduz vetor *CWE-78* no canal `"exec"` remoto e viola `_METACARACTERES_INJECTION` (`Core/terminal_harness.py#L52`). |
| Candidato `B1`: `CorrelatorExternoInterno` determinístico por `(proto, porta)` + vínculo `WILDCARD`/`INTERFACE`/`LOOPBACK` | `OURO` (com ajustes de ABI de rede) | **Sobrevive reforçado por física de sockets:** normalizar endereços IPv4-mapped IPv6 (`::ffff:127.0.0.1`), remover scope ID (`%lo`/`%eth0`) antes de `ipaddress.ip_address()`, tratar dual-stack `[::]` (`WILDCARD`), filtrar estritamente estados passivos (`LISTEN`/`UNCONN`/`LISTENING`/`OUVINDO`, cuidando que `netstat -ano` UDP no Windows **não possui coluna Estado**!), e definir fórmula determinística transparente para `risco_score` $\in [0.0, 1.0]$. |
| Subcomponente `B1`: Pesos opacos ou retórica bioinspirada no cálculo de `risco_score` (`01_pesquisa.md#L130`) | `DESCARTADO` | **Navalha de Occam (Eixo 4):** nenhum peso arbitrário sem explicação auditável. O score deve resultar de soma limitada determinística de indicadores factuais verificáveis ($E \cap I$ administrativo em wildcard, `NOPASSWD`, discrepância $E \setminus I$, listener `root` exposto), preservando justificativa por achado. |
| Candidato `B2`: Correlação em texto bruto diretamente pelo LLM | `DESCARTADO` | Viola Regra 4 e Regra 9 na prática: perda de atenção em tabelas longas causa alucinação de vínculo Porta $\leftrightarrow$ PID e erros triviais de álgebra de conjuntos. |
| Candidato `C1`: ReAct Multi-Fase (`FASE_EXTERNA` $\to$ `FASE_INTERNA` $\to$ `CORRELACAO`) com $K_{\max}=8..10$ | `CONDICIONAL_POC` | **Sobrevive com restrições de orçamento e escopo:** manter teto duro `k_max <= 12` (padrão `10` para `/analisar`, mantendo `4` para prompts comuns); usar ação composta em lote no `ConectorInternoServidor` para não estourar `rate_limit_por_min` no `PolicyEngine` nem multiplicar timeouts SSH de $5\text{ s}$; impedir escalada de $K_{\max}$ ou desvio de alvo a partir de texto `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`. |
| Candidato `C2`: Scripts sequenciais fixos sem loop LLM | `DESCARTADO` | Viola Regra 9 (proibição de motor simbólico fixo substituindo IA ativa) e impede adaptação real frente a achados da fase externa (ex.: investigar serviço HTTP específico encontrado no passo 1). |
| Candidato `D1`: Tabela SQLite WAL `dossie_servidores_alvo` + `CHECK(json_valid(...))` + `?mode=ro` + PoCs loopback reais | `CONDICIONAL_POC` | `SQLite 3.53.4` confirmado nesta sessão; compatível com `ObservadorSQLiteHibrido` (`if "dossie_servidores_alvo" in tabs:`). Depende de validação na PoC 3 incluindo adição de eventual novo módulo à tupla `modulos_centrais` de `tests/test_auditoria_forense_zero_mocks_global.py#L235-246`. |
| Candidato `D2`: Gravar em `estrategias` ou usar `FakeSSH`/`mock` em testes | `DESCARTADO` | Quebra Regra 1/9 e causa reprovação automática nos 7 testes AST de `tests/test_auditoria_forense_zero_mocks_global.py`. |

### Detalhamento do que foi DESCARTADO (Metáforas Vazias, Tier 0/3 sem Lastro ou Incompatíveis com o SO)
1. **`Paramiko` e strings compostas no canal SSH `exec` (`A2`):** Rejeitados por dependência externa incompatível com stdlib-only (`ADR-008`) e exposição direta à interpretação de metassintaxe por `$SHELL -c` no servidor remoto (`RFC 4254 §6.5` / *CWE-78*).
2. **Permissão de `ssh` genérico no menu de ferramentas do LLM ReAct (`ProxyCommand` / flags `-o` livres / flags remotas livres):** Rejeitado por física de segurança (Regra 14) e conflito com `TerminalToolHarness.validar_argumentos_anti_injection` (`Core/terminal_harness.py#L1290-1340`). Opções `-o ProxyCommand=...`, `-o LocalCommand=... -o PermitLocalCommand=yes`, `-o RemoteCommand=...`, `-F` e `-I` abrem execução local arbitrária via OpenSSH sem usar nenhum caractere de `_METACARACTERES_INJECTION`, e flags de comandos remotos (`-tulpn`) colidem com a whitelist de `ssh --help`. Somente o wrapper controlado `ConectorInternoServidor` (via catálogo fechado `_SONDAS_INTERNAS_ALLOWLIST` indexado por `probe_id`) pode montar chamadas `ssh`.
3. **`ControlMaster` / `ControlPersist` no Windows e caminhos longos de socket POSIX:** Rejeitado para `sys.platform == "win32"` (OpenSSH Win32 padrão não suporta multiplexação Unix socket `ControlMaster`). Mesmo no POSIX (`Linux Hardened`), `ControlPath` em `$TMPDIR` longo viola `sizeof(sockaddr_un.sun_path) == 108` bytes; se ativado opcionalmente no POSIX, restringir a `tempfile.mkdtemp(prefix="hm_ssh_", dir="/tmp")` com `umask 0077` e asserção `len(path.encode("utf-8")) < 100`.
4. **Expansão genérica `[-...]` em `parsear_help`:** Rejeitada em forma irrestrita para não fragmentar flags legítimas curtas multi-caractere; restrita a agrupamentos BSD de uso em colchetes de `>= 4` caracteres.
5. **Heurística de risco baseada em metáfora biológica ou texto livre sem fórmula (`B1` vago / `B2`):** Cortada pela Navalha de Occam; substituída por conjuntos determinísticos $(E \cap I, I_{\text{loop}}, I_{\text{filt}}, E \setminus I)$ e soma limitada factual em `[0.0, 1.0]`.

---

## 3. Ancoramento na Base de Código Real do HIVEMIND

*Inspeção direta realizada nos arquivos reais do repositório pós-`ADR-008`:*

- **Pontos de acoplamento confirmados:**
  - `Core/terminal_harness.py#L63-72` (`_FERRAMENTAS_SEM_ALVO_POSICIONAL`, `_CATALOGO_CANDIDATOS_PATH`): `"netstat"` está em `_FERRAMENTAS_SEM_ALVO_POSICIONAL`, mas falta `"ssh"` (e `"tasklist"` se usado em registro); `"netstat"` não está em `_CATALOGO_CANDIDATOS_PATH` para autodescoberta Windows.
  - `Core/terminal_harness.py#L411-519` (`classificar_resultado`): `returncode >= 128` (`L461`) dispara `PROCESS_CRASH_SIGNAL` antes de `NET_REFUSED_OR_DROP` (`L470`); assinaturas `"connection timed out"`, `"operation timed out"`, `"host key verification failed"`, `"could not resolve hostname"` precisam anteceder o teste de sinal (`returncode < 0` ou POSIX `129 <= returncode <= 192`, excluindo explicitamente `255` do `ssh(1)`). **Atenção:** `tests/test_colonia_viva_e2e.py#L528-533` valida `PROCESS_CRASH_SIGNAL` via `os._exit(-1073741819)`, que permanece coberto por `returncode < 0` / NTSTATUS (`L460,L462`).
  - `Core/terminal_harness.py#L1007-1063` (`parsear_help`) & `#L1088-1105` (`registrar_ferramenta`): OpenSSH `ssh --help` sai com `rc=255` no `stderr` e agrupa flags em `[-46AaCfGgKkMNnqsTtVvXxYy]`, exigindo regra dedicada no parser de `usage:`.
  - `Core/policy_engine.py#L661-671` (`_extrair_host_alvo`) & `#L674-712` (`_alvo_casa`, `_porta_casa`): precisa normalizar prefixo `usuario@` e `[ipv6]:porta` para impedir *bypass* de regras `DENY` via `--ssh user@alvo_bloqueado` e permitir casamento CIDR correto.
  - `Core/console_soberano.py#L94-101` (`_RE_IPV4`, `_RE_DOMINIO`) & `#L665-765` (`_extrair_escopo_pinado`, `_validar_escopo_passo`): `_RE_DOMINIO` aceita apenas 11 TLDs fixos, ignorando hostnames de laboratório/redes internas (`--ssh deploy@srv01`) ou IPv6; portanto `/analisar` deve injetar explicitamente o par `(alvo, host_ssh)` parseado da entrada original do operador no `escopo_pinado`, preservando veto `[SCOPE-VETO]` contra redirecionamento pós-`<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`.
  - `Core/console_soberano.py#L617-662` (`_montar_argv_ferramenta`), `#L1944-2341` (`_construir_system_prompt_react`, `executar_plano_cognitivo_multipasso`, `k_max=4`) & `#L2583-2760` (`processar_entrada`): ponto exato para registrar comandos `/analisar` e `/dossie` (antes da rejeição `/comando desconhecido` em `L2745-2753`), escalar dinamicamente `k_lim` com limite máximo de segurança e transmitir streaming parcial (`eh_parcial=True`) ao `MotherMindConsoleWorker` (`#L2763-2864`).
  - `Core/ollama_adapter.py#L940-1007` (`planejar_passo_cognitivo`): mantém `format="json"`, `temperature=0.1` e sobrescrita da mensagem `system` (limite de JSON curto reforça que o agente deve referenciar `probe_id` estruturado ou dados agregados, jamais payloads extensos).
  - `mother.py#L298-405` (`_inicializar_esquema`) & `#L2671-2765` (`orquestrar_missao_ferramenta`): local da criação de `dossie_servidores_alvo` sob `self.db_gateway.transacao_escrita()`.
  - `Core/tui_colonia.py#L891-1082` (`SnapshotBancoExterno`, `ObservadorSQLiteHibrido._consultar_ro_efemero`) & `#L1332-1347,L1719-1790` (`_desenhar_q4_mothermind`): ponto para leitura `?mode=ro` com guarda `if "dossie_servidores_alvo" in tabs:` e preservação do word-wrap sem `"…"`.
  - `main.py#L1577-1660` (`construir_parser`) & `#L1056-1133` (`_executar_db_acao`): ponto do subcomando `dossie <list|show|run>` respeitando `CodigoSaidaCLI.FALHA_INFRA_EXTERNA` (`4`) quando `dossie run` exigir LLM ativo e este estiver offline.
  - `tests/test_auditoria_forense_zero_mocks_global.py#L233-265` (`test_zero_supressao_silenciosa_except_pass_nos_modulos_centrais`): possui tupla explícita `modulos_centrais` com 10 arquivos; qualquer novo módulo `Core/*.py` introduzido neste ciclo **deve** ser incluído nessa tupla.

- **Conflitos ou duplicações evitadas:**
  - Não criar segundo executor de subprocessos, segundo gerenciador SQLite nem segundo `PolicyEngine` dentro do conector SSH: reutilizar `TerminalToolHarness` (`JobObject` / `_executar_posix_selector` + `os.killpg`), `GerenciadorSQLiteWAL` e `PolicyEngine.avaliar()`.
  - Não reinventar o loop ReAct nem criar parser JSON próprio fora de `OllamaAdapter.planejar_passo_cognitivo()` e `ProcessadorSoberanoMotherMind.executar_plano_cognitivo_multipasso()`.
  - Não reescrever sanitização/word-wrap na TUI: `CockpitColoniaTUI` já possui `quebrar_texto_multilinha` e `_scroll_q4` consolidados na `ADR-008`.
  - Não poluir `~/.ssh/known_hosts` durante testes automatizados: suportar caminho isolado de `UserKnownHostsFile` (via diretório temporário `umask 0077`) nas chamadas configuráveis do conector/teste.

- **Invariantes existentes que não podem ser quebrados:**
  - **Zero locks bloqueando IO/rede:** `MotherMind._state_lock` jamais pode envolver chamadas SSH, coletores OS, HTTP Ollama ou consultas SQLite (`mother.py#L2689,L2729-2736`).
  - **Higiene WAL `busy == 0`:** Toda leitura via `ObservadorSQLiteHibrido` (`?mode=ro`) e `/dossie` `list/show` deve fechar a conexão em `finally` antes de `checkpoint_truncar(estrito=True)` (`Core/tui_colonia.py#L1079-1081`).
  - **Fail-fast & Regra 9:** Proibido fallback simbólico quando Ollama estiver offline em rotas ativas/sintetizadoras (`rc == 4` no CLI; `modo_motor="LLM_INDISPONIVEL"` na TUI); zero `except: pass`, `# TODO`, `# FIXME`, `NotImplementedError` ou classes `Mock*`/`Fake*`/`Dummy*`/`Stub*`.
  - **Unicidade de cota T1/Execução & Anti-Injection:** T1 dry-run usa `consumir_cota=False` (`Core/console_soberano.py#L15,L361`); nenhuma deliberação do operador ou saída externa pode contornar `PolicyEngine DENY`, `shell=False` ou PEP anti-injection.
  - **Regra 14 (Sem Travas Ocultas & Linux Hardened):** Nenhuma limitação rígida de alvos/ferramentas no código; regras SSH/alvos ficam configuráveis em `policy_rules`; comunicação literal `127.0.0.1` (`AF_INET`), caminhos temporários exclusivos via `tempfile`, nunca caminhos fixos em `/tmp`.

---

## 4. Pré-Requisitos Empíricos Obrigatórios antes do Congelamento (se `CONDICIONAL_POC`)

Executar e comprovar antes de declarar fechada a arquitetura da implementação (`Chat 4` -> `Chat 5` -> `Chat 6`):

- [ ] **PoC 1 — `[WIN32/MULTI-BANCADA]` Correção & Matriz `classificar_resultado` + `parsear_help(ssh)`:**
  - Reproduzir `ssh` real em `127.0.0.1:porta_fechada` (`BatchMode=yes`, `ConnectTimeout=2`), assinatura `"Connection timed out"`, `"Connection refused"`, `"Host key verification failed"`, `"Permission denied (publickey)"` com `returncode == 255` simulado na função pura `classificar_resultado` (caminhos Win32 e POSIX), provando que **nenhum** retorna `PROCESS_CRASH_SIGNAL`/`RUNTIME_ERROR`, enquanto `os._exit(-1073741819)` / `returncode=-11` continuam retornando `PROCESS_CRASH_SIGNAL`.
  - Verificar `parsear_help` sobre a saída real capturada de `ssh --help` extraindo `-4`, `-6`, `-T`, `-n`, `-q`, `-p`, `-i`, `-o`, `-l` sem quebrar nenhuma das 31+ flags de `_TRECHO_REAL_NMAP_HELP` em `tests/test_mente_ativa_e2e.py#L632-642`.
- [ ] **PoC 2 — `[WIN32/MULTI-BANCADA]` Segurança `PolicyEngine` (`user@host`) + Veto OpenSSH perigoso:**
  - Provar que `DENY 127.0.0.1` bloqueia `alvo_recurso="admin@127.0.0.1"` no `PolicyEngine.avaliar()` e que `ALLOW 127.0.0.0/8` autoriza `admin@127.0.0.1` e `[::1]:22`.
  - Provar rejeição determinística pré-spawn para qualquer tentativa de injetar `-o ProxyCommand=...`, `-o LocalCommand=...`, `-o PermitLocalCommand=yes`, `-F`, `-I`, metacaracteres `;`/`|`/`&&` ou `probe_id` fora de `_SONDAS_INTERNAS_ALLOWLIST`.
- [ ] **PoC 3 — `[WIN32/MULTI-BANCADA]` Correlator Dual-Stack/Locale & Pipeline Loopback Real (`Externa + Interna + ReAct + WAL`):**
  - Validar `CorrelatorExternoInterno` com amostras reais POSIX (`ss -tulpn` com/sem coluna `users:(...)`, IPv6 `[::]:porta`, `::ffff:127.0.0.1`, `%lo`, `UNCONN`) e Windows (`netstat -ano` com TCP `LISTENING`/`OUVINDO` e UDP sem coluna de estado), comprovando partição exata $C_{\text{exposto}}, C_{\text{loopback\_oculto}}, C_{\text{filtrado}}, C_{\text{nat\_ou\_efemero}}$ e comportamento não-fatal quando `tasklist`/`netstat` retornarem vazios/negados em ambiente restrito (ex.: `AppContainer`).
  - Subir dois sockets TCP reais em `127.0.0.1` (`ThreadingHTTPServer` Ollama loopback + socket ouvindo), executar `/analisar` com `k_max=10`, provar `[SCOPE-VETO]` contra redirecionamento injetado no HTML de observação, gravar `dossie_servidores_alvo`, checar `CHECK(json_valid(...))`, `ObservadorSQLiteHibrido` (banco antigo e novo), `checkpoint_truncar(estrito=True) == (0, 0, 0)` e `7/7` verde em `tests/test_auditoria_forense_zero_mocks_global.py` (incluindo eventuais novos módulos em `modulos_centrais`).
- [ ] **PoC 4 — `[LINUX-BANCADA]` Validação POSIX `ss -tulpn`, `sudo -n -l` e `ControlMaster` sob Kernel Hardened:**
  - Executar obrigatoriamente em host Arch Linux / Debian alvo (não disponível na bancada Windows atual): (a) coleta real via `ss -tulpn`, `ip -4 addr`, `uname -a`, `id`, `sudo -n -l` sem travamento (`timeout <= 2s`); (b) teste real de `ControlMaster` em diretório `tempfile.mkdtemp(prefix="hm_ssh_", dir="/tmp")` com `umask 0077` (`len(ControlPath) < 100` bytes) + `ssh -O exit` + remoção limpa; (c) missão SSH autenticada real em loopback (`HIVEMIND_SSH_TEST_TARGET`) validando falha rápida em chave inválida e captura real quando autorizado.

---

## 5. Registro de Rejeição (Obrigatório somente se `status == REJECTED`)

- **Não aplicável (`status == PARTIAL`):** Nenhuma entrada negativa foi anexada em `docs/pipeline/ADR_LOG.md`. O encaminhamento segue condicionado ao cumprimento dos cortes da Seção 2, ancoramentos da Seção 3 e PoCs da Seção 4 na especificação do Chat 4 (`03_spec_dag.md`).
