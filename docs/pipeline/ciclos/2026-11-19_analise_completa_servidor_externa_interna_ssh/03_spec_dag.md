---
cycle_id: "2026-11-19_analise_completa_servidor_externa_interna_ssh"
stage: "03_spec_dag"
author_role: "Chat 4 - Arquiteto de Rota & Especificação Formal"
status: "SPEC_FROZEN"
based_on:
  - "00_briefing.md"
  - "01_pesquisa.md"
  - "02_filtro.md"
  - ".ufu_project_rules.md"
  - "../AGENTS.md"
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - "docs/pipeline/templates/03_spec_dag.md"
  - "../../.agents/skills/ssh-penetration-testing/SKILL.md"
  - "../../.agents/skills/linux-hardening/SKILL.md"
  - "../../.agents/skills/spec-driven-development/SKILL.md"
  - "Core/terminal_harness.py"
  - "Core/policy_engine.py"
  - "Core/console_soberano.py"
  - "Core/tui_colonia.py"
  - "Core/ollama_adapter.py"
  - "mother.py"
  - "main.py"
  - "tests/test_auditoria_forense_zero_mocks_global.py"
  - "tests/test_colonia_viva_e2e.py"
  - "tests/test_mente_ativa_e2e.py"
updated_at: "2026-11-22T14:25:00-03:00"
---

# Especificação Formal & Ordem no DAG — Ciclo 006: Análise Completa de Servidor (Externa + Interna via Host Local/SSH BatchMode), Correlação Externa × Interna e Dossiê Persistente

## 1. Posição e Dependências no DAG (Regra 8 — Cadência)
- **Pré-requisitos já satisfeitos no repo (`ADR-000`–`ADR-008`):**
  - `OllamaAdapter` com handshake `GET /api/tags` IPv4, autoseleção de modelo e `planejar_passo_cognitivo()` em `/api/chat` (`format="json"`, `stream=False`).
  - `TerminalToolHarness` multiplataforma (`JobObject` Win32 + `start_new_session`/`killpg`/`EpollSelector`/`sudo -n` POSIX), parser L1–L4 (`nmap`) e regex linear anti-ReDoS `_RE_SUFIXO_CURTO_NUMERICO`.
  - `ProcessadorSoberanoMotherMind` com loop cognitivo ReAct (`K_max=4`), `_montar_argv_ferramenta()`, *Target Scope Pinning* (`[SCOPE-VETO]`), encapsulamento `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>` e `MotherMindConsoleWorker` com streaming parcial no Quadrante 4 word-wrapped da TUI.
  - Baselines de validação pós-`ADR-008`: `176` testes (`170 OK`, `6` skips `[LINUX-BANCADA]`, `0` falhas, `0` `ResourceWarning`).
- **Sub-etapas ordenadas deste ciclo (DAG estrito em 6 nós validáveis isoladamente antes de empilhar o próximo):**
  1. **Nó 1 — Correções Estruturais Pré-Requisito & PoCs 1–2 (`Core/terminal_harness.py`, `Core/policy_engine.py`, `tests/test_pocs_analise_servidor.py`):** Corrige precedência de classificação OpenSSH `rc=255`/timeout/hostkey em `classificar_resultado()`, adiciona expansão estritamente delimitada `\[-[0-9A-Za-z]{4,}\]` em linhas `usage:` no `parsear_help()`, inclui `"ssh"` em `_FERRAMENTAS_SEM_ALVO_POSICIONAL` e `"netstat"` em `_CATALOGO_CANDIDATOS_PATH`, normaliza `usuario@host[:port]` e `[IPv6]:port` em `PolicyEngine._extrair_host_alvo()`, e comprova empiricamente via PoC 1 e PoC 2 antes de avançar.
  2. **Nó 2 — Conector Dual-Mode & Álgebra `CorrelatorExternoInterno` + PoCs 3A/4 (`Core/analisador_servidor.py`, `tests/test_auditoria_forense_zero_mocks_global.py`, `tests/test_pocs_analise_servidor.py`):** Cria o módulo stdlib-only `Core/analisador_servidor.py` (coletores locais POSIX/Win32 + `SSH_BATCHMODE` sobre catálogo fechado `_SONDAS_INTERNAS_ALLOWLIST`, parsers estruturais `nmap`/`tcp_sonda`/`curl`/`openssl`/`ss`/`netstat`/`tasklist`/`id`/`sudo -n -l`/`ps`, correlator matemático $E \cap I, I_{\text{loop}}, I_{\text{filt}}, E \setminus I$ com `risco_score` explicável), registra `"Core/analisador_servidor.py"` em `modulos_centrais` da auditoria AST global e valida PoC 3A (`[WIN32/MULTI-BANCADA]`) e PoC 4 (`[LINUX-BANCADA]`).
  3. **Nó 3 — Esquema SQLite WAL `dossie_servidores_alvo`, API `MotherMind` & Observador RO (`mother.py`, `Core/tui_colonia.py`):** Cria tabela `dossie_servidores_alvo` (`CHECK(json_valid(...))` + índice `idx_dossie_alvo_ts`), integra métodos de persistência/consulta na `MotherMind` mantendo zero locks bloqueando I/O/rede, e estende `SnapshotBancoExterno` / `ObservadorSQLiteHibrido` com guarda `if "dossie_servidores_alvo" in tabs:`.
  4. **Nó 4 — Agente ReAct Multi-Fase ($K_{\max}=10$), Comandos `/analisar` & `/dossie` + PoC 3B (`Core/console_soberano.py`, `tests/test_pocs_analise_servidor.py`):** Escala orçamento cognitivo dinâmico para auditorias completas (`k_max=10`, teto duro `12`), impõe sequência de fases (`FASE_EXTERNA -> FASE_INTERNA -> CORRELACAO`) com bloqueio absoluto de flags OpenSSH perigosas livres vindas do LLM (`ProxyCommand`/`LocalCommand`/`-F`/`-I`), estende *Target Scope Pinning* ao par `(alvo, host_ssh)` sem limitar a TLDs fixos, transmite achados multi-linha em streaming no Q4, sintetiza via LLM ativo (`LLM_INDISPONIVEL` / `SSH_PERMISSION_DENIED` sem máscara simbólica) e expõe `/analisar` + `/dossie`. Valida integralmente a PoC 3B de ponta a ponta.
  5. **Nó 5 — Interface CLI Standalone `main.py dossie <list|show|run>` & Documentação (`main.py`, `README.md`, `GUIA_USO_ARCH_LINUX.md`):** Expõe subcomandos `list`/`show` (`?mode=ro`, sem criar banco fantasma nem exigir Ollama) e `run` (LLM ativo obrigatório fail-fast `rc=4`), além de atualizar os manuais oficiais para o Ciclo 006.
  6. **Nó 6 — Suíte E2E Completa & Auditoria AST Global (`tests/test_analise_servidor_e2e.py`):** Executa bateria end-to-end zero-mocks dual-socket + SSH fail-fast + vetos adversariais + renderização TUI Q4 sem `"…"` + checkpoint WAL estrito `(0, 0, 0)`, acompanhada da suíte inteira do repositório sob `-X faulthandler -W error::ResourceWarning` e `tests/test_auditoria_forense_zero_mocks_global.py` (`7/7`).

---

## 2. Análise Preliminar de Pontos de Falha (Regra 13 — Chain of Thought)

| Risco / Modo de Falha (Kernel, SSH, Rede, Concorrência, AST/LLM) | Mitigação Arquitetural Determinística | Comportamento em Caso de Falha (Fail-Closed / Aborto) |
| :--- | :--- | :--- |
| **Injeção de comandos no canal SSH `"exec"` (`RFC 4254 §6.5` / `CWE-78`) ou flags OpenSSH locais (`ProxyCommand`, `LocalCommand`, `-F`, `-I`) geradas via *Prompt Injection*** | `ConectorInternoServidor` aceita exclusivamente chaves de `_SONDAS_INTERNAS_ALLOWLIST`; modelo LLM nunca envia comandos bash encadeados (`;`, `&&`, `\|`) nem invoca binário `ssh` com `-o`/`args` arbitrários. Destino `usuario@host` valida formato restrito sem `-` inicial e é precedido por `--`. | Qualquer tentativa de flag OpenSSH arbitrária ou `probe_id` desconhecido é vetada pré-spawn por `PEP` / `ConectorInternoServidor` (`t2_anti_injection_ok=False`), auditando evento e bloqueando disparo. |
| **Bypass de regra `PolicyEngine DENY` ou falha de CIDR via prefixo `user@host` / `[::1]:porta`** | `PolicyEngine._extrair_host_alvo()` remove scheme `://`, strip de prefixo até último `@`, remove colchetes IPv6 `[...]` e remove `:porta` numérica final antes da comparação IP/CIDR/glob. | `DENY 192.168.1.10` bloqueia determinísticamente `--ssh admin@192.168.1.10`; nenhum fallback libera alvo em erro de parse. |
| **OpenSSH `rc=255` rotulado erroneamente como `PROCESS_CRASH_SIGNAL` (`HARD_KERNEL_DEFENSE`) ou pendurado em prompt interativo** | Cliente `ssh` sempre recebe `BatchMode=yes`, `ConnectTimeout<=5`, `KbdInteractiveAuthentication=no`, `PasswordAuthentication=no`, `NumberOfPasswordPrompts=0`, `IdentitiesOnly=yes`, `SSH_ASKPASS=/bin/false`, `DISPLAY=""`, `stdin=DEVNULL`. Em `classificar_resultado()`, assinaturas OpenSSH/timeout/hostkey antecedem crash, restringindo sinal POSIX a `rc < 0` ou `129 <= rc <= 192`. | Falha de rede, hostkey ou chave SSH encerra em `< 5.0 s` como `NET_REFUSED_OR_DROP`, `TIMEOUT_OR_STALL` ou `PERMISSION_DENIED`; campanha preserva Fase Externa e marca `status_interno = "PERMISSION_DENIED"` sem mascarar. |
| **Mutação acidental de `parsear_help()` quebrando 31+ flags do `nmap` ao tentar suportar `ssh usage:`** | Regra `getopt` restrita estritamente a tokens `\[(-([0-9A-Za-z]{4,}))\]` dentro de linhas identificadas como cabeçalho `usage:` (case-insensitive), sem alterar tokens com `/`, `<0-5>` ou flags curtas `-Pn`/`-sV`. | Flags inválidas fora de `L1..L4 + getopt_usage` continuam rejeitadas pelo PEP `validar_argumentos_anti_injection()`. |
| **Estouro de `rate_limit_por_min` e timeouts cumulativos ($7 \times 5\text{ s}$) por rodar 7 sondas internas separadas** | Ação composta `coletar_postura_interna()` consome apenas `1` crédito de rate-limit por sessão (`PolicyEngine.avaliar` para alvo/`ssh` ou `local`), checa `DENY` específico por sonda em dry-run (`consumir_cota=False`) e aplica **curto-circuito imediato** na 1ª falha fatal de conectividade/autenticação SSH (`NET_REFUSED_OR_DROP`/`TIMEOUT`/`PERMISSION_DENIED`). | Se 1ª sonda SSH recusar/expirar/negar chave, aborta fila interna imediatamente em `< 5.0 s`; se apenas `sudo -n -l` ou `tasklist`/`ss -p` não tiver privilégio, registra degradação parcial honesta e prossegue as demais sondas. |
| **Unix socket `ControlMaster` excedendo `sun_path` (`108 B`) ou falhando no Windows OpenSSH / `/tmp` hardened** | Multiplexação `-o ControlMaster=auto` habilitada **somente** em `sys.platform != "win32"`, criando diretório `0700` efêmero com `tempfile.mkdtemp(prefix="hm_ssh_", dir="/tmp")`, checando `len(ctrl_path.encode("utf-8")) < 100` e encerrando sempre no `finally` via `ssh -S <path> -O exit` + `shutil.rmtree`. | Se `len >= 100` ou erro ao criar socket, desativa `ControlMaster` para a campanha e executa sondas atômicas diretas com cleanup garantido. |
| **Falso pareamento `Externa × Interna` por conexões efêmeras (`ESTAB`), IPv6 `::ffff:127.0.0.1`, scope ID `%lo` ou `netstat -ano` pt-BR/AppContainer** | Parser normaliza IPv4-mapped IPv6, remove `%iface`, filtra exclusivamente sockets passivos (`LISTEN`, `UNCONN`, `LISTENING`, `OUVINDO`, e entradas UDP `0.0.0.0:port`/`[::]:port` do `netstat -ano` sem coluna de estado), e trata ausência de coluna `users:` (`ss` não-root) ou saída vazia (`netstat` em sandbox `AppContainer`) sem crashar. | Registra `processo="(oculto_sem_root)"` ou lista vazia com `status_interno="PARCIAL"` preservando análise determinística e reportando limitação ao operador. |
| **Vazamento de alvo para host externo via HTML malicioso ou escalada de `k_max` dentro de `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`** | `_extrair_escopo_pinado` na missão `/analisar` fixa explícita e imutavelmente `(alvo_canonico, host_ssh)` independentemente de TLDs de `_RE_DOMINIO`. Teto `k_lim` é fixado antes do loop (`<= 12`) e imutável a JSON de passos posteriores. | Qualquer redirecionamento para IP/hostname externo fora de `escopo_pinado` dispara `[SCOPE-VETO]` auditado em `policy_audit_log` pré-spawn. |
| **Lock WAL retido (`busy != 0`), banco legado sem tabela `dossie_servidores_alvo` ou violação AST em `tests/test_auditoria_forense_zero_mocks_global.py`** | `ObservadorSQLiteHibrido` usa `?mode=ro` com `conn.close()` em `finally` + guarda `if "dossie_servidores_alvo" in tabs:`; DML usa `CHECK(json_valid(...))` sob `GerenciadorSQLiteWAL`; zero `except: pass`, `# TODO`, `CORTEX_SIMBOLICO` ou classes `Mock*`/`Fake*`/`Dummy*`/`Stub*`; inclusão de `"Core/analisador_servidor.py"` em `modulos_centrais`. | Falha em consulta RO retorna `ERRO_TRANSIENTE` mantendo snapshot anterior e liberando descritor imediatamente; `main.py dossie list/show` falha limpo (`rc=1`) quando DB não existe sem gerar arquivo fantasma. |

---

## 3. Especificação Formal de Contratos (Regra 7 & Regra 12)

### 3.1 Arquivos Alvo (Criar / Alterar — Lista Estritamente Fechada)
- **Criar:**
  - `Core/analisador_servidor.py` — Núcleo dual-mode stdlib-only: `_SONDAS_INTERNAS_ALLOWLIST`, `ConfigConexaoSSH`, `ConectorInternoServidor`, parsers externos/internos, `CorrelatorExternoInterno` e DTOs tipados de dossiê/correlação.
  - `tests/test_pocs_analise_servidor.py` — PoCs 1, 2, 3 e 4 (`[WIN32/MULTI-BANCADA]` e `[LINUX-BANCADA]`) exigidas em `02_filtro.md` Seção 4.
  - `tests/test_analise_servidor_e2e.py` — Suíte E2E e adversarial integral do Ciclo 006 (zero mocks).
- **Alterar (Produção):**
  - `Core/terminal_harness.py` — Precedência `classificar_resultado` para OpenSSH `rc=255`/timeout/hostkey e faixa sinal POSIX `129..192`; regra `getopt` `usage:` delimitada em `parsear_help()`; `"ssh"` em `_FERRAMENTAS_SEM_ALVO_POSICIONAL`; `"netstat"` em `_CATALOGO_CANDIDATOS_PATH`.
  - `Core/policy_engine.py` — Normalização `user@host[:port]` e `[IPv6]:port` em `_extrair_host_alvo()`.
  - `mother.py` — DDL + índice `dossie_servidores_alvo` (`CHECK(json_valid(...))`) em `_inicializar_esquema()`, além de `salvar_dossie_servidor()`, `obter_dossie_servidor()`, `listar_dossies_servidor()` e fachada `executar_analise_completa_servidor()`.
  - `Core/console_soberano.py` — Novos campos de fase/missão em `PassoPlanoCognitivo`; `_construir_system_prompt_react()` multi-fase; orçamento dinâmico até `k_max=10` (teto duro `12`) em `executar_plano_cognitivo_multipasso()`; bloqueio absoluto de invocation `ssh` livre fora de `ConectorInternoServidor`; `_extrair_escopo_pinado` ampliado com hosts extras explícitos do operador; streaming `[FASE EXTERNA]`, `[FASE INTERNA]`, `[CORRELACAO EXTERNA x INTERNA]`; comandos `/analisar` e `/dossie` (com `/help` atualizado).
  - `Core/tui_colonia.py` — Novos campos opcionais em `SnapshotBancoExterno`, leitura segura `if "dossie_servidores_alvo" in tabs:` em `ObservadorSQLiteHibrido._consultar_ro_efemero()`, atualização de `marca_dagua` e exibição resumida de dossiês no Q2 observador.
  - `main.py` — Subcomando `dossie <list|show|run>` (`list`/`show` read-only `?mode=ro` sem ghost DB; `run` fail-fast `rc=4` via `_instanciar_mothermind_cli`).
- **Alterar (Auditoria & Documentação):**
  - `tests/test_auditoria_forense_zero_mocks_global.py` — Adicionar `os.path.join("Core", "analisador_servidor.py")` à tupla `modulos_centrais` (linha ~235).
  - `README.md` e `GUIA_USO_ARCH_LINUX.md` — Documentar análise completa Externa + Interna (`/analisar`, `/dossie`, `main.py dossie <list|show|run>`, requisitos `openssh`/`ss`/`iproute2` no Arch Linux e limitações sem-root/`sudo -n`).

---

### 3.2 Estruturas de Dados, Schemas SQLite e Assinaturas Formais

1. **`Core/terminal_harness.py`:**
   - `_FERRAMENTAS_SEM_ALVO_POSICIONAL`: incluir `"ssh"`.
   - `_CATALOGO_CANDIDATOS_PATH`: incluir `"netstat"`.
   - `parsear_help(texto_help: str)`: adicionar camada delimitada de agrupamento `getopt` atuando exclusivamente em linhas de cabeçalho `usage:` (case-insensitive) e suas continuações imediatas recuadas, casando tokens `\[(-([0-9A-Za-z]{4,}))\]` e registrando `f"-{ch}"` para cada caractere alfanumérico sem repetir flags já registradas e sem tocar tokens `-Pn`/`-sV` fora desse padrão.
   - `classificar_resultado(returncode, stdout, stderr, timed_out, exc=None)`:
     1. Preservar `BINARY_NOT_FOUND` (`FileNotFoundError` / `127`) e `PERMISSION_DENIED` (`PermissionError` / `126` / `"sudo: a password is required"` / `"permission denied"` / `"permission denied (publickey"` / `"operation not permitted"`).
     2. Avaliar timeouts **incluindo strings explícitas** antes de crash/runtime: `if timed_out or any(t in combinado for t in ("connection timed out", "operation timed out", "timed out before"))` $\to$ `CausaErroTerminal.TIMEOUT_OR_STALL` (`ClassificacaoCausaEpigenetica.AMBIENT_HOSTILE` quando remoto/SSH ou `TRANSIENT_LOCAL` sob `timed_out`).
     3. Se `returncode == 0 and exc is None` $\to$ `SUCESSO`.
     4. Avaliar assinaturas de rede/SSH **antes** da checagem numérica de sinal: incluir em `NET_REFUSED_OR_DROP` (`AMBIENT_HOSTILE`) os termos `"host key verification failed"`, `"could not resolve hostname"`, `"name or service not known"`, `"connection closed by"`, `"kex_exchange_identification"`, além dos já existentes (`"connection refused"`, etc.).
     5. Só após os passos 1–4 verificar crash de sinal: `returncode < 0` ou `(sys.platform != "win32" and 129 <= returncode <= 192)` ou `returncode in (0xC0000005, -1073741819, 0xC0000409, -1073740791)` $\to$ `PROCESS_CRASH_SIGNAL` (`HARD_KERNEL_DEFENSE`). Exit `255` residual (ex.: erro de uso do `ssh`) nunca entra em `PROCESS_CRASH_SIGNAL`.

2. **`Core/policy_engine.py`:**
   - `PolicyEngine._extrair_host_alvo(alvo_recurso: str) -> str`:
     - Se contém `"://"`: usa `urllib.parse.urlparse(txt).hostname` quando disponível.
     - Remove prefixo de credencial `usuario@` (se `"@" in txt`: `txt = txt.rsplit("@", 1)[1].strip()`).
     - Se inicia com `"["`: extrai endereço literal IPv6 entre `[` e `]` (ignorando eventual `:porta` após `]`).
     - Caso contrário, se `txt.count(":") == 1` e parte direita for numérica (`isdigit()`), retorna apenas a parte esquerda (`host`).

3. **`Core/analisador_servidor.py`:**
   - **Catálogo Imutável `_SONDAS_INTERNAS_ALLOWLIST: Dict[str, SondaInternaSpec]`** (`SondaInternaSpec` `@dataclass(frozen=True)` com campos `probe_id: str`, `argv: Tuple[str, ...]`, `plataforma: str` `"posix" | "win32" | "ambos"`, `criticidade: str`, `timeout_s: float`, `requer_root_opcional: bool`, `tecnica_mitre: str`):
     - `"uname"` $\to$ `("uname", "-a")` (`posix`, `T1082`)
     - `"os_release"` $\to$ `("cat", "/etc/os-release")` (`posix`, `T1082`)
     - `"id"` $\to$ `("id",)` (`posix`, `T1087`)
     - `"sudo_list"` $\to$ `("sudo", "-n", "-l")` (`posix`, `timeout_s=2.0`, `T1548.003`)
     - `"ss_listen"` $\to$ `("ss", "-tulpn")` (`posix`, `T1049`)
     - `"netstat_listen"` $\to$ `("netstat", "-tuln")` (`posix`, `T1049`)
     - `"ip_addr"` $\to$ `("ip", "-4", "addr")` (`posix`, `T1016`)
     - `"ip_route"` $\to$ `("ip", "-4", "route")` (`posix`, `T1016`)
     - `"ps_procs"` $\to$ `("ps", "-eo", "pid,ppid,user,comm")` (`posix`, `T1057`)
     - `"df_disk"` $\to$ `("df", "-P", "-h")` (`posix`, `T1082`)
     - `"win_netstat"` $\to$ `("netstat", "-ano")` (`win32`, `T1049`)
     - `"win_tasklist"` $\to$ `("tasklist", "/FO", "CSV", "/NH")` (`win32`, `T1057`)
     - `"win_whoami"` $\to$ `("whoami", "/priv")` (`win32`, `T1087`)
   - **Dataclasses canônicos (`frozen=True`):**
     - `ConfigConexaoSSH(host: str, usuario: str = "", porta: int = 22, chave_privada: Optional[str] = None, hostkey_policy: str = "accept-new", connect_timeout_s: int = 5, usar_control_master: bool = True, known_hosts_file: Optional[str] = None)`
     - `EndpointExterno(proto: str, porta: int, servico: str = "", versao: str = "", banner: str = "", origem_ferramenta: str = "")`
     - `SocketInterno(proto: str, porta: int, ip_bind: str, escopo_bind: str, estado: str, pid: Optional[int] = None, processo: str = "", usuario: str = "")`
     - `PosturaInternaSnapshot(modo_coleta: str, status_coleta: str, sistema_operacional: str, kernel: str, usuario_atual: str, uid_ou_priv: str, sudo_nopasswd: Optional[bool], regras_sudo_resumo: Tuple[str, ...], sockets: Tuple[SocketInterno, ...], processos_resumo: Tuple[Dict[str, str], ...], interfaces_resumo: Tuple[str, ...], rotas_resumo: Tuple[str, ...], erros_nao_fatais: Tuple[str, ...], latencia_total_ms: float)`
     - `AchadoCorrelacao(categoria: str, proto: str, porta: int, servico_externo: str, processo_interno: str, pid: Optional[int], ip_bind: str, escopo_bind: str, severidade: str, motivo: str)`
     - `ResultadoCorrelacao(expostos: Tuple[AchadoCorrelacao, ...], loopback_ocultos: Tuple[AchadoCorrelacao, ...], filtrados: Tuple[AchadoCorrelacao, ...], nat_ou_efemeros: Tuple[AchadoCorrelacao, ...], alertas_hardening: Tuple[str, ...], fatores_risco: Tuple[Tuple[str, float, str], ...], risco_score: float)`
     - `DossieServidorAlvo(id: Optional[int], alvo_canonico: str, modo_interno: str, host_ssh: str, status_externo: str, status_interno: str, superficie_externa: Tuple[EndpointExterno, ...], postura_interna: PosturaInternaSnapshot, correlacao: ResultadoCorrelacao, sintese_llm: str, modelo_llm: str, risco_score: float, paranoia_media: float, passos_executados: int, criado_em: str)`
   - **Funções & Classes Públicas de `Core/analisador_servidor.py`:**
     - `validar_spec_conexao_ssh(cfg: ConfigConexaoSSH) -> ConfigConexaoSSH`: valida regex `_RE_USUARIO_SSH`, `_RE_HOST_SSH` (proíbe `-` inicial e metacaracteres), `1 <= porta <= 65535`, `hostkey_policy in ("accept-new", "yes", "no")`, `connect_timeout_s` em `[1, 30]`, `chave_privada` sem `-` inicial e arquivo existente. Lança `ValueError` em qualquer violação.
     - `ConectorInternoServidor.__init__(self, harness: TerminalToolHarness, policy_engine: Optional[PolicyEngine] = None)`
     - `ConectorInternoServidor.montar_argv_ssh(self, cfg: ConfigConexaoSSH, probe_id: str, control_path: Optional[str] = None, ssh_bin: str = "ssh") -> Tuple[str, ...]`: resolve exclusivamente `probe_id` dentro de `_SONDAS_INTERNAS_ALLOWLIST` (proibindo comandos arbitrários e qualquer flag `-o ProxyCommand`/`-o LocalCommand`/`-o PermitLocalCommand`/`-F`/`-I`), lança `ValueError`/`PermissionError` em parâmetros inseguros.
     - `ConectorInternoServidor.coletar_postura_interna(self, alvo_canonico: str, ssh_config: Optional[ConfigConexaoSSH] = None, probe_ids: Optional[Sequence[str]] = None, consumir_cota_sessao: bool = True) -> PosturaInternaSnapshot`: executa política de sessão única (ou `PermissionError` se negada por `PolicyEngine`), checa `DENY` específico por sonda sem dupla contagem de rate-limit (`consumir_cota=False`), usa multiplexação `ControlMaster` apenas em `sys.platform != "win32"` sob diretório `mkdtemp(prefix="hm_ssh_", dir="/tmp")` `umask 0077` (`len(ctrl_path) < 100` B) com teardown garantido `ssh -O exit` + `shutil.rmtree` no `finally`, e aplica **curto-circuito imediato** diante de `NET_REFUSED_OR_DROP`/`TIMEOUT_OR_STALL`/`PERMISSION_DENIED` em handshake SSH (`< 5.0 s`). Tolerante a erro/vazio em `sudo -n -l`, `tasklist` ou ocultamento sem-root em `ss -p`.
     - Parsers puros determinísticos:
       - `parsear_saida_nmap(texto: str) -> Tuple[EndpointExterno, ...]`
       - `parsear_saida_tcp_sonda(texto: str, porta_padrao: Optional[int] = None) -> Tuple[EndpointExterno, ...]`
       - `parsear_saida_http_cabecalhos(texto: str, porta: int = 80) -> Tuple[EndpointExterno, ...]`
       - `parsear_saida_ss_tulpn(texto: str) -> Tuple[SocketInterno, ...]` (aceita linhas com/sem `users:(...)`, IPv4, IPv6 `[::]:porta`, `::ffff:127.0.0.1`, `%iface`, wildcard `*:porta`; filtra estritamente estados passivos `LISTEN`/`UNCONN`)
       - `parsear_saida_netstat_ano(texto: str) -> Tuple[SocketInterno, ...]` (suporta Win32 TCP `LISTENING`/`OUVINDO` e UDP sem coluna de estado mantendo apenas sockets locais não-efêmeros com IP+porta válidos e mapeamento opcional de PID via `tasklist /FO CSV /NH`, filtrando saída estritamente por padrão estrutural independente de idioma)
     - `classificar_escopo_bind(ip_bruto: str) -> Tuple[str, str]`: normaliza IPv4-mapped IPv6 e remove scope `%iface`, retornando `(ip_normalizado, escopo)` onde `escopo in {"LOOPBACK", "WILDCARD", "INTERFACE"}`.
     - `CorrelatorExternoInterno.correlacionar(externos: Sequence[EndpointExterno], postura: PosturaInternaSnapshot) -> ResultadoCorrelacao`: computa exatamente os 4 conjuntos disjuntos (`expostos`, `loopback_ocultos`, `filtrados`, `nat_ou_efemeros`), alertas CIS/ATT&CK objetivos (`sudo NOPASSWD` -> `T1548.003`, listeners `WILDCARD` privilegiados `root` ou portas administrativas `22, 23, 2375, 3306, 5432, 6379, 27017, 11434`, incongruência banner $\neq$ processo) e `risco_score` auditável por soma limitada determinística em `[0.0, 1.0]` detalhada em `fatores_risco`.

4. **Esquema SQLite WAL & API `MotherMind` (`mother.py`) + Observador RO (`Core/tui_colonia.py`):**
   - Tabela `dossie_servidores_alvo` criada no `_inicializar_esquema()`:
     - Colunas exatas: `id INTEGER PRIMARY KEY AUTOINCREMENT`, `alvo_canonico TEXT NOT NULL`, `modo_interno TEXT NOT NULL`, `host_ssh TEXT NOT NULL DEFAULT ''`, `status_externo TEXT NOT NULL`, `status_interno TEXT NOT NULL`, `superficie_externa_json TEXT NOT NULL CHECK(json_valid(superficie_externa_json))`, `postura_interna_json TEXT NOT NULL CHECK(json_valid(postura_interna_json))`, `correlacao_json TEXT NOT NULL CHECK(json_valid(correlacao_json))`, `sintese_llm TEXT NOT NULL`, `modelo_llm TEXT NOT NULL`, `risco_score REAL NOT NULL DEFAULT 0.0`, `paranoia_media REAL NOT NULL DEFAULT 0.0`, `passos_executados INTEGER NOT NULL DEFAULT 0`, `criado_em TEXT NOT NULL`.
     - Índice: `CREATE INDEX IF NOT EXISTS idx_dossie_alvo_ts ON dossie_servidores_alvo(alvo_canonico, id DESC)`.
   - Novos métodos públicos em `MotherMind`:
     - `salvar_dossie_servidor(self, dossie: DossieServidorAlvo) -> int` (via `self.db_gateway.transacao_escrita`)
     - `obter_dossie_servidor(self, identificador: Union[int, str], somente_leitura: bool = True) -> Optional[DossieServidorAlvo]` (por `id` se inteiro ou último registro do `alvo_canonico`)
     - `listar_dossies_servidor(self, limite: int = 20, alvo_filtro: Optional[str] = None, somente_leitura: bool = True) -> List[DossieServidorAlvo]`
   - Em `Core/tui_colonia.py`:
     - `SnapshotBancoExterno`: adicionar ao final `total_dossies: int = 0`, `ultimo_dossie_alvo: str = ""`, `ultimo_dossie_risco: float = 0.0`.
     - `ObservadorSQLiteHibrido._consultar_ro_efemero()`: sob `if "dossie_servidores_alvo" in tabs:`, consultar `COUNT(*), COALESCE(MAX(id), 0)` e último `(alvo_canonico, risco_score)`, concatenando `(total_dossies, max_id_dossie)` em `marca_dagua`, sempre fechando conexão `?mode=ro` no `finally`.
     - `_desenhar_q2_slots()`: no modo observador (e resumo), exibir `Dossiês salvos: <N>` (`ultimo: <alvo> risco=<x.xx>` quando presente).

5. **Orquestração Cognitiva ReAct Multi-Fase & Console (`Core/console_soberano.py`) + CLI (`main.py`):**
   - `PassoPlanoCognitivo`: adicionar campos finais com defaults compatíveis:
     - `tipo_missao: str = "PADRAO"` (`"PADRAO"` | `"AUDITORIA_COMPLETA_SERVIDOR"`)
     - `fase_missao: str = "GERAL"` (`"GERAL"` | `"FASE_EXTERNA"` | `"FASE_INTERNA"` | `"CORRELACAO"`)
     - `probes_internas: Tuple[str, ...] = ()`
   - `_extrair_escopo_pinado(texto_operador: str, alvos_extras: Sequence[str] = ()) -> frozenset[str]`: além de `_RE_IPV4`, `_RE_DOMINIO`, adiciona `alvos_extras` normalizados (removendo `usuario@`, preservando hostnames internos como `srv01` e IPv6 literais).
   - `ProcessadorSoberanoMotherMind.executar_plano_cognitivo_multipasso(self, texto_operador: str, k_max: int = 4, callback_progresso: Optional[Callable[[RespostaSoberana], None]] = None, escopo_extra: Sequence[str] = (), ssh_config: Optional[ConfigConexaoSSH] = None, auditoria_completa_servidor: bool = False) -> RespostaSoberana`:
     - Teto duro: `k_efetivo = min(12, max(1, 10 if auditoria_completa_servidor else int(k_max)))`; se Passo 1 do LLM declarar `tipo_missao == "AUDITORIA_COMPLETA_SERVIDOR"` em pedido natural completo, pode escalar uma única vez para `min(12, max(k_efetivo, 10))` antes da primeira observação externa (nunca após `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`).
     - Bloqueio estrito no dispatch de passo ativo: se `ferramenta == "ssh"` e o modelo tentar passar flags CLI livres (fora do contrato estruturado `conector_interno`/`probes_internas`), vetar determinísticamente no PEP (`[PEP-SSH-VETO] Invocação livre de ssh proibida; utilize sonda interna catalogada`).
   - Comandos novos no `ProcessadorSoberanoMotherMind.processar_entrada()`:
     - `/analisar <alvo> [--ssh [usuario@]host] [--porta-ssh 22] [--chave <caminho>] [--passos 10]`
     - `/dossie [list | <alvo_ou_id>]`
   - `main.py`:
     - Subcomando `dossie` com subparsers `list` (`--limit`, `--alvo`, `--db`, `--json`), `show` (`identificador`, `--db`, `--json`) e `run` (`--alvo` posicional ou flag, `--ssh`, `--porta-ssh`, `--chave`, `--passos`, `--db`, `--json` + `_adicionar_flags_llm(..., modo_padrao="ollama")`).

---

### 3.3 Máquina de Estados e Fluxo Lógico (`Analisador Completo de Servidor`)

1. **Disparo (`/analisar`, `main.py dossie run` ou pedido em linguagem natural de análise completa):**
   - Em `main.py dossie run`, `_instanciar_mothermind_cli()` valida Ollama ativo (`GET /api/tags`) **antes** de iniciar execução (`rc == 4` fail-fast se offline). Em `/analisar` no console TUI, valida `llm_adapter is not None` (`LLM_INDISPONIVEL` se offline).
   - `alvo_canonico` e eventual `ssh_config.host` são travados imediatamente em `escopo_pinado` (qualquer desvio posterior gerado pós-observação aciona `[SCOPE-VETO]`).
2. **Fase 1 — `[FASE EXTERNA]` (`fase_missao = "FASE_EXTERNA"`):**
   - Modelo LLM ativo planeja e encadeia sondas externas permitidas (`nmap` / `tcp_sonda` / `curl -I` / `openssl`) dentro de `k_efetivo` sob pré-testes $T_1..T_4$ por passo (`consumir_cota=False` no dry-run, `argv` via `_montar_argv_ferramenta`, saída em `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`).
   - Cada saída parseada (`parsear_saida_nmap`, `parsear_saida_tcp_sonda`, `parsear_saida_http_cabecalhos`) acumula `EndpointExterno` em `superficie_externa`.
   - Emite `RespostaSoberana(..., eh_parcial=True, resumo_texto="[FASE EXTERNA] ...")` ao `MotherMindConsoleWorker` em tempo real.
3. **Fase 2 — `[FASE INTERNA]` (`fase_missao = "FASE_INTERNA"`):**
   - Se o modelo tentar `CONCLUIDO` sem ter executado coleta interna numa missão marcada como auditoria completa (com saldo de passos restante), o loop injeta diretriz interna de transição para `FASE_INTERNA` sem retornar antes de coletar postura interna.
   - `ConectorInternoServidor.coletar_postura_interna()` seleciona modo `LOCAL_OS` (`127.0.0.1`/`local` sem `--ssh`) ou `SSH_BATCHMODE` (com `ssh_config`), executa pré-teste $T_1..T_4$ do domínio CLI/sessão e coleta catálogo fechado `_SONDAS_INTERNAS_ALLOWLIST`.
   - Em recusa SSH / erro de chave (`rc=255`), realiza curto-circuito imediato (`< 5.0 s`), registra `status_interno = "PERMISSION_DENIED"` / `"INDISPONIVEL"` e erro bruto honesto no Q4 sem abortar os dados já obtidos na Fase Externa.
   - Emite `RespostaSoberana(..., eh_parcial=True, resumo_texto="[FASE INTERNA] ...")` ao Q4.
4. **Fase 3 — `[CORRELACAO EXTERNA x INTERNA]` (`Determinística + Síntese LLM + Persistência WAL`):**
   - Executa `CorrelatorExternoInterno.correlacionar(superficie_externa, postura_interna)`, particionando exatamente $C_{\text{exposto}}$, $C_{\text{loopback\_oculto}}$, $C_{\text{filtrado}}$, $C_{\text{nat\_ou\_efemero}}$, alertas CIS/ATT&CK e `risco_score`.
   - Envia os conjuntos correlacionados (factuais e imutáveis) para `OllamaAdapter.planejar_passo_cognitivo()` produzir a síntese executiva final grounded nas evidências reais (sem permitir novos disparos nesta chamada). Se LLM falhar na síntese final, registra `modo_motor="LLM_INDISPONIVEL"` explícito e preserva os conjuntos determinísticos no dossiê.
   - Salva `DossieServidorAlvo` em `dossie_servidores_alvo` via `MotherMind.salvar_dossie_servidor()`, emite `[CORRELACAO EXTERNA x INTERNA]` multi-linha integral (sem truncamento `"…"`) no Q4 e retorna desfecho definitivo.

---

## 4. Critérios Objetivos de Aceite e Testes Reais Obrigatórios (Zero Mocks — Regra 1 & 14)
- **Invariante 1 (OpenSSH Exit `255`, Parser `usage:` & Segurança `PolicyEngine`/`PEP` — PoCs 1 & 2):**
  - Execução real de `ssh -o BatchMode=yes -o ConnectTimeout=2` contra porta TCP IPv4 loopback fechada e contra socket que não conclui handshake, comprovando duração `< 5.0 s`, zero travamento (`stdin=DEVNULL`), e classificação exata POSIX/Win32 de `"Permission denied (publickey)"`, `"Host key verification failed"`, `"Connection refused"` e `"Connection timed out"` sem nenhum falso `PROCESS_CRASH_SIGNAL` (`tests/test_colonia_viva_e2e.py#L528-533` mantido verde).
  - `parsear_help` extrai `-4`, `-6`, `-T`, `-n`, `-q`, `-p`, `-i`, `-o`, `-l` do output real `ssh --help` e preserva `31+` flags de `_TRECHO_REAL_NMAP_HELP`.
  - `PolicyEngine` bloqueia `admin@127.0.0.1` sob `DENY 127.0.0.1` e aprova `admin@127.0.0.1` / `[::1]:22` sob `ALLOW 127.0.0.0/8`.
  - Rejeição pré-spawn de `-o ProxyCommand=...`, `-o LocalCommand=...`, `-o PermitLocalCommand=yes`, `-F`, `-I`, `;`/`|`/`&&` e `probe_id` fora de `_SONDAS_INTERNAS_ALLOWLIST`.
- **Invariante 2 (Correlação Matemática Real Dual-Stack/Locale & Pipeline Loopback Completo — PoC 3 & E2E):**
  - `CorrelatorExternoInterno` validado com amostras reais `ss -tulpn` (sem `users:`, `[::]:8080`, `::ffff:127.0.0.1:11434`, `%lo`, `UNCONN`, ignorando `ESTAB`) e `netstat -ano` (`LISTENING`/`OUVINDO` e UDP sem coluna Estado), além de resiliência não-fatal se `netstat`/`tasklist` retornarem vazios em ambiente restrito.
  - Teste com **2 sockets TCP reais abertos em `127.0.0.1`** (`ThreadingHTTPServer` exposto + socket TCP ouvindo silenciosamente como serviço oculto) + `ThreadingHTTPServer` Ollama (`/api/tags` + `/api/chat`) + `/analisar` com `k_max=10`, comprovando captura e correlação real, bloqueio `[SCOPE-VETO]` contra redirecionamento injetado no HTML (`192.0.2.99`), persistência em `dossie_servidores_alvo` (`CHECK(json_valid(...))`), leitura `?mode=ro` em `ObservadorSQLiteHibrido` (banco legado e banco novo) e `checkpoint_truncar(estrito=True) == (0, 0, 0)`.
- **Invariante 3 (TUI Ergonomia, CLI `main.py dossie` & Bancada Linux — PoC 4 & E2E):**
  - Relatório `EXTERNO x INTERNO` extenso no Quadrante 4 renderizado em `CellGrid` (`80x24`, `120x40`) com `0` truncamentos `"…"`, streaming parcial `[FASE EXTERNA]` / `[FASE INTERNA]` / `[CORRELACAO EXTERNA x INTERNA]` em paralelo sem travar FPS.
  - `main.py dossie list --json` / `show --json` executam com `0` arquivos fantasmas; `main.py dossie run` offline sai com `rc == 4`.
  - `[LINUX-BANCADA]`: coleta real `ss -tulpn`, `ip -4 addr`, `uname -a`, `id`, `sudo -n -l` (`<= 2 s`), teste `ControlMaster` sob `/tmp` (`0700`, `< 100 B`) com cleanup, e missão SSH autenticada quando `HIVEMIND_SSH_TEST_TARGET` definido.
- **Limiar de confiabilidade e Auditoria Global (Regra 8 & Regra 1/9):**
  - `100%` de aprovação em `tests/test_pocs_analise_servidor.py`, `tests/test_analise_servidor_e2e.py`, `tests/test_auditoria_forense_zero_mocks_global.py` (`7/7` exames AST com `Core/analisador_servidor.py` listado em `modulos_centrais`) e suíte integral `python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s tests -p "test_*.py" -v` com `0` falhas, `0` erros e `0` `ResourceWarning`.

---

## 5. Gatilho Mandatório de Bloqueio para o Programador (Chat 5)
Se durante a implementação ou execução real surgir barreira de kernel, erro de runtime, incompatibilidade com as assinaturas existentes ou falha empírica em qualquer PoC do Nó 1–4 que não possa ser resolvida dentro desta especificação fechada, **NÃO improvise contorno, mock nem fallback simbólico**: grave o diagnóstico bruto completo em `04_implementacao.md` com `status: BLOCKED_DIAGNOSTICO` e devolva ao **Chat 1**.
