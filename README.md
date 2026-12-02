<p align="center">
  <img src="./docs/assets/hivemind-banner.svg" alt="Hivemind — Arquitetura Bioinspirada de Comando, Controle e Emulação de Ameaças Orgânicas" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/ARCHITECTURE-ACM_v1.1-dc2626?style=for-the-badge&labelColor=07030f" alt="ACM v1.1" />
  <img src="https://img.shields.io/badge/BIOMIMETICS-Ophiocordyceps_Swarm-6b21a8?style=for-the-badge&labelColor=07030f" alt="Ophiocordyceps" />
  <img src="https://img.shields.io/badge/META_CORTEX-MotherMind_%2B_Simplex--RTA-3b0764?style=for-the-badge&labelColor=07030f" alt="MotherMind + Simplex-RTA" />
  <img src="https://img.shields.io/badge/CRYPTO_AUTH-HMAC--SHA256_%2B_WAL-581c87?style=for-the-badge&labelColor=07030f" alt="HMAC + SQLite WAL" />
  <img src="https://img.shields.io/badge/MMU_HARDENING-W%E2%8A%95X_%2B_CFG_%2B_ACG-4c1d95?style=for-the-badge&labelColor=07030f" alt="W^X + CFG + ACG" />
</p>

<p align="center">
  <i>Projeto HIVEMIND — Laboratório de Redes, Segurança e Sistemas (FACOM / UFU)</i>
</p>

<img src="./docs/assets/mycelium-divider.svg" alt="" width="100%" />

## Computação Bioinspirada & Governança Soberana (**ACM v1.1**)

O **HIVEMIND** é uma plataforma experimental de pesquisa acadêmica em **Emulação de Ameaças, DSU (*Dynamic Software Updating*), Controle em Tempo Real (Simplex-RTA) e Computação Evolutiva** inspirada no ciclo *Ophiocordyceps* e projetada para operação **air-gapped**.

Na arquitetura **ACM v1.1**, o núcleo unificado separa o **Plano Lento (Governança & Meta-Córtex)** do **Plano Rápido (Execução de Campo)**:

| Camada | Módulos Principais | Papel Arquitetural |
| :--- | :--- | :--- |
| **Mente Soberana & Tríade ML** | `mother.py` (`MotherMind`), `yuki_e_nythral.py` (`HemisferioYuki`, `HemisferioNythral`), `Core/ml_yuki_taticas.py` (`MotorMLTaticasYuki`), `Core/ml_nythral_ferramentas.py` (`MotorMLFerramentasNythral`), `Core/ml_murphy_opsec.py` (`MotorMLOpsecMurphy`), `Core/coordenador_triade_ml.py` (`CoordenadorTriadeML`), `Core/ml_blindagem.py` (`GerenciadorCheckpointsTriadeML`, `auditar_saude_triade_ml`) | Governa colônias, cura delírios sinápticos por `PapelSemanticoSkill`, executa recodificação AST auditável e opera aprendizado contínuo com **3 cérebros ML de primeira classe** e **blindagem científica anti-corrompimento em 4 camadas**: **Yuki ML** (MLP online $14 \to 16 \to 11$ com otimizador **Adam**, inicialização Xavier `W1`, *warm-up* Bayesiano de 25 episódios reais, gating situacional + damping pós-fusão multi-porta, regularização de entropia `0.06`, métrica de entropia contextual real, *gradient clipping* e SHA-256), **Nythral ML** (bandit contextual LinUCB Sherman-Morrison $O(d^2)$ alinhado à tática da Yuki com injeção dinâmica `-p <portas>` em `-sV`, rotação multi-porta, teto de 10 receitas ativas/tool, penalização cirúrgica de flags culpadas e decaimento exponencial de penalidades), **Murphy ML** (OPSEC silenciosa zero-tokens no LLM com Camada 1 determinística de cadência adaptativa `NORMAL/CAUTELOSO/FURTIVO/FANTASMA`, salvaguarda proporcional de `timeout_s` respeitando o `PolicyEngine`, limpeza determinística de artefatos transitórios em `ml_murphy_auditorias` e Camada 2 crítico online MLP $12 \to 12 \to 1$ + prior Beta-Binomial em warm-up conservador de 20 sinais prevendo $P(\text{detecção})$ com Brier score e SHA-256), *Experience Admission Gate* (quarentena de erros de infraestrutura) e checkpoints transacionais WAL v2 (`ml_triade_checkpoints`: `yuki + nythral + murphy`) com auditor pós-rodada e rollback atômico em corrupção crítica. |
| **Plano de Segurança (`Core/`)** | `Core/escudo_simplex.py` (`EscudoSimplexRTA`), `Core/ciclo_operacional.py`, `Core/intelligence_gatherer.py`, `Core/vetor_selector.py` | Arbitra propostas Yuki/Nythral via Divergência de Jensen-Shannon ($D_{JS}$), Lógica Subjetiva, SPRT Log-Odds, histerese pós-contingência com separação entre HAC de campo e delírio sináptico, e emissão de `TokenCapacidadeMissao` (`HMAC-SHA256`). |
| **Persistência & Meta-Córtex (`Core/`)** | `Core/sqlite_gateway.py` (`GerenciadorSQLiteWAL`), `Core/policy_engine.py` (`PolicyEngine`), `Core/logger_operacional.py` (`LoggerOperacionalSessao`), `Core/labs_curriculo.py` (`CatalogoLabs`, `LabCurriculoServidor`), `Core/treinador_labs_ml.py` (`TreinadorLabsCurriculo`), `Core/skill_registry.py`, `Core/skill_registry_assimilacao.py`, `Core/skill_registry_especialidades.py`, `Core/especialidades_catalogo.py`, `Core/context_builder.py`, `Core/training_pipeline.py`, `Core/academia_recon.py` | Serializa escrita WAL (`BEGIN IMMEDIATE`), portabilidade via `checkpoint_truncar` (`TRUNCATE`) + `VACUUM INTO`, trilha operacional forense unificada (`Logs_Operacionais/*.md` + `*.jsonl` + `ultima_sessao.*`, retenção de 30 sessões, teto de 16 KB/saída e redação obrigatória de segredos), **Academia de Labs Progressivos em 4 Níveis** 100% Python stdlib em sockets reais (`127.0.0.10..13`, sem Docker/root, com HTTPS/TLS X.509, WAF `403`, Rate-Limit `429`, tarpit, portas ocultas e serviço interno exclusivo `127.0.0.1`), avaliador objetivo `0–100` (`ml_labs_historico`, graduação `>= 80%` em 2 rodadas seguidas com `0` erros CLI, `--auto-subir` e telemetria informativa Blue Team), governança PAP/PDP sem travas ocultas (0 regras = aberto), catálogo canônico de **12 skills**, currículo de 17 livros técnicos e treino/bootstrap offline `AcademiaRecon`. |
| **Adaptação LLM & Mente Ativa (`Core/`, `llm_adapter.py`)** | `Core/llm_factory.py` (`FabricaAdaptadorLLM`), `Core/ollama_adapter.py` (`OllamaAdapter`), `llm_adapter.py` (`BaseLLMAdapter`, `LlamaCppAdapter`, `EpistemicPolicyAdapter`) | Boot *fail-fast* (`rc=4`) por padrão em `ui`/`monitor`/`shell` via `ollama` (`GET /api/tags` IPv4 `http://127.0.0.1:11434` sem proxy, autoseleção de modelo instalado com aviso, *Circuit Breaker* `FECHADO`/`ABERTO`/`SEMI_ABERTO`, sem *retry* `4xx`), roteamento opcional **Dual-Model** (`--modelo-planejador`, ex.: 3B para JSON ReAct + 7B para síntese/código), promoção automática `--gguf` $\to$ `llamacpp` e `planejar_passo_cognitivo()` (`/api/chat` JSON estrito). |
| **Colônia Viva, Análise Profunda & Executor CLI (`Core/`)** | `Core/colonia_viva.py` (`OrquestradorColoniaViva`), `Core/terminal_harness.py` (`TerminalToolHarness`), `Core/analisador_servidor.py` (`ConectorInternoServidor`, `CorrelatorExternoInterno`), `Core/analise_web_superficie.py`, `Core/analisador_fluxo_web.py` (`AnalisadorFluxoWebPassivo`), `Core/base_cve_offline.py` (`BaseCVEOffline`), `Core/grafo_superficie.py` (`construir_grafo_superficie`), `Core/console_soberano.py` (`ProcessadorSoberanoMotherMind`), `Core/tui_colonia.py` (`CockpitColoniaTUI`, `ObservadorSQLiteHibrido`) | Pool SEDA/Actor limitado por `max_spores` com telemetria por slot (`SlotSporeEstado`), gramática `--help` L1–L4 (incl. `getopt` `usage:` + autoexpansão agnóstica `--help all`) + anti-ReDoS + autodescoberta `$PATH` idempotente + `aceita_alvo_posicional`, núcleo dual-mode Externa + Web WAHH 2e + Interna (`LOCAL_OS` e OpenSSH `BatchMode` com 42 sondas: 39 POSIX + 3 Win32), **Camada de Análise Profunda 100% stdlib / Zero Ruído Extra / Air-Gap** (extrator passivo HTML/CSS/JS em RAM com redação obrigatória de segredos, Base CVE Offline SQLite WAL sob Regra 4 extensível por JSON local HIVEMIND/NVD 2.0 e Grafo de Superfície de Ataque Mermaid integrado aos dossiês Obsidian), agente cognitivo multi-passo ReAct ($K_{\max}=4$, escalando para `10`/teto `12` em auditoria completa de servidor) com KV Cache estático, *Target Scope Pinning*, `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`, persistência de dossiês em `dossie_servidores_alvo`, `JobObject` (Windows) / `start_new_session` + `EpollSelector` + `killpg` + `sudo -n` (Linux Hardened) e **Cockpit TUI v2 `btop++`-style 100% stdlib** (layout **Cockpit Assimétrico `40%/60%`** com Q4 altura inteira + `F4`/`/layout` para `2x2` clássico, Paleta Tríade + acentos semânticos sutis, Q1 integrado com Braille + Tríade ML + placar Labs `N1..N4`, Q2 com agrupamento de ociosos, Q3 sem JSON cru truncado, Q4 com cursor navegável `←/→/Home/End/Del` + realce semântico + zero `…`, modal central `F1`, `F2`/`/expand`, `F3`/`/mouse`, e comandos `/ml`, `/cve`, `/dossie grafo`, `/lab`, `/logs`, `/clear`). |
| **Chassis & Micro-Córtex (`Spores/`)** | `Spores/spore_chassis.py`, `Spores/cerebro_neural.py`, `Spores/rede_micelial_tcp.py`, `Spores/arena_ctf_defensiva.py`, `Spores/motor_aprendizado_cli.py` | Execução polimórfica multi-domínio (`WIN32_DSU`, `CLI_TERMINAL`, `REDE_SONDA`) sob token HMAC, com failover `AF_PIPE` (Win32) / `AF_UNIX` `0700` `<= 107 B` (POSIX) e IPv4 `AF_INET`. |
| **Atuadores & MMU Win32 (`Skills/`)** | `Skills/skill_base.py` (`PapelSemanticoSkill`), `Skills/catalogo_skills.py`, `Skills/driver_mmu_win32.py`, `Skills/assimilador_nativo.py`, `Skills/assimilador_python.py`, `Skills/assimilador_externo.py` | DSU reversível com quiescência de threads e `SetProcessValidCallTargets` (CFG), veto fail-closed sob `ACG=1`, Toolhelp32 `PROCESSENTRY32W` (Win64) e sonda BIST Degrau 1 (`AssimiladorExterno`). |
| **Command Center Web (`Core/web_*`, `hivemind-web`)** | `Core/web_command_center.py` (`HivemindCommandCenterServer`), `Core/web_ops_bridge.py` (`BridgeOperacionalWeb`), `Core/web_api_dados.py`, `Core/web_assets/` (`index.html`, `styles.css`, `api.js`, `tab_ops.js`, `graph.js`, `charts.js`, `tab_dossiers.js`, `tab_ml_cve_gov.js`, `app.js`), `hivemind-web` | Interface gráfica principal **Air-Gapped Localhost Hardened (`127.0.0.1`)** 100% Python stdlib + SPA Zero-Build (*Triad Vantablack Dark*, zero Node/npm/Cargo/CDN, zero `innerHTML`): boot token efêmero de 256 bits trocado por cookie `HttpOnly; SameSite=Strict`, `X-Hivemind-CSRF`, anti-DNS-rebinding (`Host`/`Origin`), CSP estrita e leituras `?mode=ro`. Entrega todas as **Abas 1–6** (`ADR-028` + `ADR-029`): **Aba 1 (`Operações ReAct Ao Vivo`)** com barramento SSE tipado (`THOUGHT | ACTION | OBSERVATION`), Fail-Fast Ollama + warmup assíncrono do KV Cache, deliberação Chow-Simplex clicável (`1..4`), ML Shield Metrics reais, controle da colônia (`Pausar`/`Retomar`), Live Attack Surface + Mini-Grafo, sparkline real (`Murphy Brier` / `Ollama tok/s`) e **`[× ABORT]`** cooperativo em 1 clique auditado (`WEB_OPERADOR_ABORT`, sem envenenar Circuit Breaker); **Aba 2** com Grafo SVG interativo `LR`/`Radial` + Inspetor Forense + Mini-Terminal retrátil; **Abas 3–6** (Dossiês & Diff A→B, Cérebros ML & Academia, Base CVE Offline + Banner Tester `< 1 ms` e Policy CRUD + Logs JSONL) preservando `Core/tui_colonia.py` 100% congelada. |
| **Entrypoint CLI & Subsistemas** | `main.py`, `hivemind-web`, `scripts/`, `Pet/`, wrappers raiz (`setup_hivemind.py`, `setup_mothermind.py`, `treinar_assimilacao.py`, `validar_assimilacao_interativa.py`, `curador_dataset.py`, `acompanhar_missao.py`) | Interface de linha de comando portátil, lançador curto `./hivemind-web`, utilitários de treinamento/curadoria de dataset e companheiro gráfico/terminal `Pet/`. |

<img src="./docs/assets/mycelium-divider.svg" alt="" width="100%" />

## Perfis Yuki/Nythral & Classificação `PapelSemanticoSkill`

Todas as castas em `HemisferioNythral.montar_skill(perfil)` associam matrizes sinápticas `N_skills x 4` à taxonomia explícita `PapelSemanticoSkill` (`DEFENSIVA`, `RECON`, `MIMETISMO`, `OFENSIVA`, `TOXICA`):

| Perfil / Casta (`PERFIS_CASTA_CANONICOS`) | Nº de Skills | Composição Semântica Principal | Política no `EscudoSimplexRTA` |
| :--- | :---: | :--- | :--- |
| `batedor` | 2 | `DEFENSIVA` (`SkillDormir`), `RECON` (`SkillSondar`) | Vetado fail-closed em `RED_ASSIMILAR` (`PERFIL_SEM_SKILL_OFENSIVA`) |
| `engenheiro_binario` | 4 | `RECON`, 2x `TOXICA` (`SkillInjetarSemWX`, `SkillInjetarDesalinhado`), `OFENSIVA` | Cura sináptica dirigida sobre linhas `TOXICA` |
| `operador_ssh` | 5 | `DEFENSIVA`, `RECON`, `MIMETISMO`, 2x `OFENSIVA` | Execução Red/Blue SSH multi-superfície |
| `operador_web` | 5 | `DEFENSIVA`, 2x `RECON`, `MIMETISMO`, `OFENSIVA` | Execução Red/Blue Web HTTP/2 |
| `cacador_ctf` | 4 | `DEFENSIVA`, 2x `RECON`, `OFENSIVA` (`SkillCapturarFlagAuditoria`) | Auditoria HTTP/1.1 e extração estruturada |
| `especialista_multissuperficie` | 6 | `DEFENSIVA`, 2x `RECON`, `MIMETISMO`, 2x `OFENSIVA` | Cobertura combinada SSH + Web + MMU |
| `assimilador` / `operador_dpi` | 4 | `DEFENSIVA`, `RECON`, `MIMETISMO`, `OFENSIVA` | Perfil canônico padrão Red/Blue |

<img src="./docs/assets/mycelium-divider.svg" alt="" width="100%" />

## Entrypoint CLI (`main.py`) & Códigos de Saída Portáveis

```bash
# 1. Reconhecimento passivo somente leitura em PID vivo
python main.py recon --pid <PID> --json

# 2. Operação governada pelo Escudo Simplex-RTA (Red/Blue) com perfil e backend LLM opt-in
python main.py operar --pid <PID> --modo red --perfil assimilador --db hivemind.db --json
python main.py operar --pid <PID> --modo blue --perfil assimilador --db hivemind.db

# 3. Inspeção read-only (?mode=ro) sem criar arquivos fantasmas
python main.py status --db hivemind.db --json

# 4. Meta-Córtex (catálogo unificado, currículo de especialidades, treino e exportação)
python main.py meta skills --json
python main.py meta curriculo --json
python main.py meta sync-recon --json
python main.py meta dataset --json
python main.py meta curar --json
python main.py meta train-recon --alvo 127.0.0.1 --json
python main.py meta treinar-triade --db hivemind.db --json
python main.py meta export-dataset --formato chatml --saida dataset_recon_chatml.jsonl --json

# 4b. Inspeção, calibração preditiva, saúde anti-corrompimento, checkpoints e logs da Tríade ML (Yuki + Nythral + Murphy)
python main.py ml status --db hivemind.db
python main.py ml inspect --db hivemind.db --ferramenta nmap
python main.py ml inspect --db hivemind.db --ferramenta murphy
python main.py ml calibrar-murphy --alvo-sinais 20 --db hivemind.db
python main.py ml saude --db hivemind.db
python main.py ml checkpoints --db hivemind.db   # aceita também alias singular `checkpoint`
python main.py ml rollback --db hivemind.db --id 1
python main.py ml reset --db hivemind.db --alvo murphy   # yuki|nythral|murphy|ambos|todos
python main.py logs list
python main.py logs show ultima --linhas 60
python main.py logs tail --linhas 40

# 4c. Academia de Labs Progressivos 4 Níveis (100% Python stdlib, sockets reais 127.0.0.10..13, sem Docker)
python main.py lab list
python main.py lab start --nivel 1 --duracao-s 300
python main.py lab treinar --nivel 1 --rodadas 2 --db hivemind.db --modelo mothermind --modelo-planejador qwen2.5-coder:3b
python main.py lab treinar --nivel 1 --rodadas 3 --auto-subir --db hivemind.db --modelo mothermind --modelo-planejador qwen2.5-coder:3b
python main.py lab status --db hivemind.db

# 5. Harness explícito de demonstração laboratorial
python main.py demo --modo-llm legado --json

# 6. Governança PAP/PDP (`PolicyEngine` sem travas ocultas: 0 regras = modo aberto)
python main.py policy create --nome liberar_local --efeito ALLOW --alvos 127.0.0.1 --ferramentas "*" --json
python main.py policy list --json
python main.py policy config-set --max-spores 10 --json
python main.py policy clear-all --json

# 7. Ferramentas CLI universais (`tool_registry`, gramática `--help` L1–L4, PEP anti-injection) e Colônia Viva
python main.py tool learn nmap
python main.py tool add ss
python main.py tool learn --nome meu_cli --binario python -- script.py --bad-flag
python main.py tool run --nome meu_cli --alvo 127.0.0.1 -- --help
python main.py tool run --dominio rede --alvo 127.0.0.1 --porta 9000 --json
python main.py swarm run --max-spores 10 --alvos 127.0.0.1 --ferramenta python --cmd '["-c","print(1)"]' --json
python main.py swarm run --dominio rede --alvos 127.0.0.1 --porta 9000 --json

# 8. Portabilidade SQLite WAL entre Linux Hardened e Windows (`TRUNCATE` + `VACUUM INTO`)
python main.py db checkpoint --db hivemind.db --json
python main.py db snapshot --db hivemind.db --out backup_portatil.db --json

# 9. Shell contínuo Actor REPL (exige Ollama ativo em 127.0.0.1:11434 ou --gguf por padrão; fail-fast rc=4 se offline)
python main.py shell --db hivemind.db --max-spores 10 --endpoint http://127.0.0.1:11434

# 10. Cockpit TUI v2 estilo btop++ (exige Ollama ativo ou --gguf por padrão; F1=Modal Ajuda, F2=/expand, F3=/mouse, F4=/layout COCKPIT<->2x2, PgUp/PgDn + Wheel Q3/Q4, /ml, /lab, /logs, /clear)
python main.py ui --db hivemind.db --max-spores 10 --fps 20
# Modo Dual-Model opcional (3B para planejamento JSON ReAct + 7B para síntese/código; exige OLLAMA_MAX_LOADED_MODELS=2 no Ollama)
python main.py ui --db hivemind.db --modelo mothermind --modelo-planejador qwen2.5-coder:3b
# Modo observador multi-workspace offline (?mode=ro efêmero: zero escrita, sem LLM e zero arquivo fantasma)
python main.py monitor --db hivemind.db --somente-observador
# Renderização headless determinística (automação / CI / inspeção rápida)
python main.py ui --headless-frames 2 --cols 120 --rows 40 --db hivemind.db --endpoint http://127.0.0.1:11434
python main.py monitor --once --somente-observador --db hivemind.db

# 11. Análise completa Externa + Web WAHH 2e + Profunda + Interna, Base CVE Offline, Grafo Mermaid e Obsidian (`Vault_HIVEMIND`)
python main.py dossie run 127.0.0.1 --web-rapido --db hivemind.db --endpoint http://127.0.0.1:11434 --json
python main.py dossie run 10.0.0.5 --ssh secops@10.0.0.5 --porta-ssh 22 --chave ~/.ssh/id_ed25519 --db hivemind.db --json
python main.py dossie list --db hivemind.db --limit 20 --json
python main.py dossie show 127.0.0.13 --secao deep --db hivemind.db   # web|proto|win|forense|defesa|deep|cve|grafo
python main.py dossie grafo 127.0.0.13 --db hivemind.db               # suporta --out grafo.md --max-nos 48 --json
python main.py dossie export-md --all --db hivemind.db --json
python main.py cve status --db hivemind.db --json
python main.py cve search redis/6.2.6 --db hivemind.db
python main.py cve import catalogo_local.json --db hivemind.db        # formatos HIVEMIND ou NVD JSON 2.0 (air-gap)
python main.py cve match-dossie 127.0.0.13 --db hivemind.db

# 12. HIVEMIND Command Center (Interface Web Local Air-Gapped Hardened em 127.0.0.1 — ADR-028 + ADR-029)
./hivemind-web                                 # modo operacional ao vivo (Fail-Fast Ollama + KV Cache warmup; abre na Aba 1)
python main.py web --modelo mothermind --modelo-planejador qwen2.5-coder:3b  # modo Dual-Model ao vivo (alias: `studio`)
python main.py web --somente-leitura           # modo estritamente imutável sem LLM (abre na Aba 2; /api/ops/prompt -> 409)
python main.py web --port 18787 --sem-abrir-navegador
```

> [!IMPORTANT]
> **Modo Dual-Model (`--modelo-planejador`) no Ollama:** Ao combinar um modelo leve (ex.: `qwen2.5-coder:3b`) para o loop JSON ReAct com o córtex principal 7B (`mothermind`) para sínteses, código e Opção A, configure `OLLAMA_MAX_LOADED_MODELS=2` no serviço/ambiente do Ollama (ex.: `systemctl edit ollama` → `[Service]\nEnvironment="OLLAMA_MAX_LOADED_MODELS=2"`) para manter ambos residentes em RAM e evitar *thrashing* de carga/descarga entre turnos.

> [!NOTE]
> **Cockpit TUI `btop++`, Agente Cognitivo ReAct Multi-Fase & Dossiês Externo x Interno:** O comando `main.py ui` (alias `monitor`) opera 100% em Python stdlib com double-buffering diferencial (`?2026h`/`?2026l`), word-wrap multi-linha integral sem reticências `…` (`quebrar_texto_multilinha`), scroll independente de Q3/Q4 (`PageUp`/`PageDown` e roda do mouse SGR `64`/`65`), `F2`/`/expand`, `F3`/`/mouse`, rasterização Braille (`U+2800..U+28FF`), paleta 24-bit Tríade e Mini-Terminal assíncrono (`MotherMindConsoleWorker`) com streaming parcial `[FASE EXTERNA]`, `[FASE INTERNA]` e `[CORRELACAO EXTERNA x INTERNA]`. Comandos `/guia`, `/especialidades`, `/analisar <alvo> [--ssh [usuario@]host] [--porta-ssh 22] [--chave <caminho>] [--passos 10] [--web-rapido|--sem-web] [--web-wordlist <arquivo>]` e `/dossie [list | <alvo_ou_id> [--secao web|proto|win|forense|defesa] | export ...]` orquestram análise externa + superfície Web/TLS (WAHH 2e) + coleta interna via `_SONDAS_INTERNAS_ALLOWLIST` (proibindo invocação livre de `ssh` fora de `ConectorInternoServidor` com `[PEP-SSH-VETO]`), classificando endpoints em 4 conjuntos disjuntos (`EXPOSTO`, `LOOPBACK_OCULTO`, `FILTRADO`, `NAT_OU_EFEMERO`) e gravando o dossiê completo em `dossie_servidores_alvo` sob SQLite WAL (`CHECK(json_valid(...))`). Linguagem natural livre permanece governada por KV Cache estático, *Target Scope Pinning* (`[SCOPE-VETO]`), `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>` e Portão Chow-Simplex ($T_1..T_4$).

> [!TIP]
> **Operação Linux Hardened (Kali / Arch) & Windows 11:** Todos os defaults de transporte usam IPv4 estrito (`127.0.0.1` via `socket.getaddrinfo(..., AF_INET)`), fallback local POSIX em `AF_UNIX` com diretório privado `0700` via `$XDG_RUNTIME_DIR`/`tempfile` (`sun_path <= 107` bytes), `selectors.DefaultSelector` (`EpollSelector`, zero `io_uring`) e `sudo -n` sob `stdin=DEVNULL`. Todos os módulos Win32 (`Core/native_resolver_win32.py`, `Core/pattern_scanner_win32.py`, `Core/python_process_detector.py`, `Skills/driver_mmu_win32.py`, `Skills/assimilador_*`) protegem cargas de `WinDLL` sob `sys.platform == "win32"` para importação segura em POSIX e falham de forma explícita (`RuntimeError`) em runtime fora do Windows. Para migrar `hivemind.db` entre SOs distintos sem perder transações do WAL, execute `main.py db checkpoint` (truncamento estrito) ou `main.py db snapshot --out ...` antes da cópia. No Windows, regras de `PolicyEngine` avaliam o `basename` completo do binário (ex.: use `--ferramentas python.exe` ou glob `--ferramentas "python*"`).

### Tabela de Códigos de Saída (`CodigoSaidaCLI`)

| Código | Símbolo | Significado Operacional |
| :---: | :--- | :--- |
| `0` | `SUCESSO` | Subcomando concluído dentro dos invariantes de segurança. |
| `1` | `ERRO_OPERACIONAL` | Falha interna, PID inexistente/morto em `recon`/`operar` ou DB ausente em `status`. |
| `2` | `ERRO_USO` | Subcomando/flags inválidos (`argparse`) ou `--pid <= 0`. |
| `3` | `ALVO_REJEITADO_SEGURANCA` | Veto fail-closed (`ACG=1`, `PERFIL_SEM_SKILL_OFENSIVA`, `MODO_CONTINGENCIA_HAC`, hook ausente no `blue`, suspeita `ntdll`). |
| `4` | `FALHA_INFRA_EXTERNA` | Daemon Ollama ou modelo GGUF explicitamente requisitado indisponível / *Circuit Breaker* aberto. |

<img src="./docs/assets/mycelium-divider.svg" alt="" width="100%" />

## Suíte de Verificação em Hardware / SO Real

```bash
# Executar toda a suíte oficial sem mocks e com processos/sockets/SQLite WAL reais
python -m unittest discover -s tests -p "test_*.py" -v

# Verificar estritamente zero ResourceWarning na camada HTTP, Circuit Breaker e CLI
python -W error::ResourceWarning -m unittest tests.test_pocs_consolidacao_fabrica tests.test_consolidacao_fabrica tests.test_pet_and_ollama -v
```

> [!NOTE]
> **Escopo Acadêmico & Laboratorial:** Todos os experimentos de introspecção de stubs `ntdll.dll`, transições $W \oplus X$, registro CFG (`SetProcessValidCallTargets`) e simulação de protocolos operam estritamente sobre alvos controlados em `127.0.0.1` no Laboratório de Redes, Segurança e Sistemas (FACOM / UFU).

<p align="center">
  <sub>Projeto HIVEMIND · FACOM / Universidade Federal de Uberlândia (UFU)</sub>
</p>
