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
| **Mente Soberana & Tríade** | `mother.py` (`MotherMind`), `yuki_e_nythral.py` (`HemisferioYuki`, `HemisferioNythral`) | Governa colônias, cura delírios sinápticos por `PapelSemanticoSkill`, executa recodificação AST auditável e sincroniza evolução bicameral. |
| **Plano de Segurança (`Core/`)** | `Core/escudo_simplex.py` (`EscudoSimplexRTA`), `Core/ciclo_operacional.py`, `Core/intelligence_gatherer.py`, `Core/vetor_selector.py` | Arbitra propostas Yuki/Nythral via Divergência de Jensen-Shannon ($D_{JS}$), Lógica Subjetiva, SPRT Log-Odds, histerese pós-contingência e emissão de `TokenCapacidadeMissao` (`HMAC-SHA256`). |
| **Persistência & Meta-Córtex (`Core/`)** | `Core/sqlite_gateway.py` (`GerenciadorSQLiteWAL`), `Core/policy_engine.py` (`PolicyEngine`), `Core/skill_registry.py`, `Core/skill_registry_assimilacao.py`, `Core/context_builder.py`, `Core/training_pipeline.py` | Serializa escrita WAL (`BEGIN IMMEDIATE`), portabilidade via `checkpoint_truncar` (`TRUNCATE`) + `VACUUM INTO`, governança PAP/PDP sem travas ocultas (0 regras = aberto) e catálogo canônico de **12 skills**. |
| **Adaptação LLM & Mente Ativa (`Core/`, `llm_adapter.py`)** | `Core/llm_factory.py` (`FabricaAdaptadorLLM`), `Core/ollama_adapter.py` (`OllamaAdapter`), `llm_adapter.py` (`BaseLLMAdapter`, `LlamaCppAdapter`, `EpistemicPolicyAdapter`) | Boot *fail-fast* (`rc=4`) por padrão em `ui`/`monitor`/`shell` via `ollama` (`GET /api/tags` IPv4 `http://127.0.0.1:11434` sem proxy, autoseleção de modelo instalado com aviso, *Circuit Breaker* `FECHADO`/`ABERTO`/`SEMI_ABERTO`, sem *retry* `4xx`), promoção automática `--gguf` $\to$ `llamacpp` e `planejar_passo_cognitivo()` (`/api/chat` JSON estrito). |
| **Colônia Viva & Executor CLI (`Core/`)** | `Core/colonia_viva.py` (`OrquestradorColoniaViva`), `Core/terminal_harness.py` (`TerminalToolHarness`), `Core/console_soberano.py` (`ProcessadorSoberanoMotherMind`), `Core/tui_colonia.py` (`CockpitColoniaTUI`, `ObservadorSQLiteHibrido`) | Pool SEDA/Actor limitado por `max_spores` com telemetria por slot (`SlotSporeEstado`), gramática `--help` L1–L4 + anti-ReDoS + autodescoberta `$PATH` idempotente + `aceita_alvo_posicional`, agente cognitivo multi-passo ReAct ($K_{\max}=4$) com *Target Scope Pinning* e `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`, `JobObject` (Windows) / `start_new_session` + `EpollSelector` + `killpg` + `sudo -n` (Linux Hardened) e Cockpit TUI `btop++`-style 100% stdlib (word-wrap sem `…`, scroll Q3/Q4 independente + SGR `64/65`, `F2`/`/expand`, `F3`/`/mouse`). |
| **Chassis & Micro-Córtex (`Spores/`)** | `Spores/spore_chassis.py`, `Spores/cerebro_neural.py`, `Spores/rede_micelial_tcp.py`, `Spores/arena_ctf_defensiva.py`, `Spores/motor_aprendizado_cli.py` | Execução polimórfica multi-domínio (`WIN32_DSU`, `CLI_TERMINAL`, `REDE_SONDA`) sob token HMAC, com failover `AF_PIPE` (Win32) / `AF_UNIX` `0700` `<= 107 B` (POSIX) e IPv4 `AF_INET`. |
| **Atuadores & MMU Win32 (`Skills/`)** | `Skills/skill_base.py` (`PapelSemanticoSkill`), `Skills/catalogo_skills.py`, `Skills/driver_mmu_win32.py`, `Skills/assimilador_nativo.py`, `Skills/assimilador_python.py`, `Skills/assimilador_externo.py` | DSU reversível com quiescência de threads e `SetProcessValidCallTargets` (CFG), veto fail-closed sob `ACG=1`, Toolhelp32 `PROCESSENTRY32W` (Win64) e sonda BIST Degrau 1 (`AssimiladorExterno`). |
| **Entrypoint CLI & Subsistemas** | `main.py`, `scripts/`, `Pet/`, wrappers raiz (`setup_hivemind.py`, `setup_mothermind.py`, `treinar_assimilacao.py`, `validar_assimilacao_interativa.py`, `curador_dataset.py`, `acompanhar_missao.py`) | Interface de linha de comando portátil, utilitários de treinamento/curadoria de dataset e companheiro gráfico/terminal `Pet/`. |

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

# 4. Meta-Córtex (catálogo unificado 12 skills, métricas do dataset, cura supervisionada)
python main.py meta skills --json
python main.py meta dataset --json
python main.py meta curar --json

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

# 10. Cockpit TUI estilo btop++ (exige Ollama ativo ou --gguf por padrão; atalhos F2=/expand, F3=/mouse, PgUp/PgDn + Wheel Q3/Q4)
python main.py ui --db hivemind.db --max-spores 10 --fps 20
# Modo observador multi-workspace offline (?mode=ro efêmero: zero escrita, sem LLM e zero arquivo fantasma)
python main.py monitor --db hivemind.db --somente-observador
# Renderização headless determinística (automação / CI / inspeção rápida)
python main.py ui --headless-frames 2 --cols 120 --rows 40 --db hivemind.db --endpoint http://127.0.0.1:11434
python main.py monitor --once --somente-observador --db hivemind.db
```

> [!NOTE]
> **Cockpit TUI `btop++` & Agente Cognitivo Multi-Passo ReAct:** O comando `main.py ui` (alias `monitor`) opera 100% em Python stdlib com double-buffering diferencial (`?2026h`/`?2026l`), word-wrap multi-linha integral sem reticências `…` (`quebrar_texto_multilinha`), scroll independente de Q3/Q4 (`PageUp`/`PageDown` e roda do mouse SGR `64`/`65`), `F2`/`/expand` (Q4 tela cheia), `F3`/`/mouse` (liberação de seleção nativa no terminal), rasterização Braille (`U+2800..U+28FF`), paleta 24-bit Tríade (`#050508`, `#4c1d95`/`#7e22ce`/`#d8b4fe`, `#7f1d1d`/`#dc2626`/`#f87171`) e Mini-Terminal assíncrono da MotherMind (`MotherMindConsoleWorker`) com streaming parcial. Linguagem natural livre é planejada diretamente pelo LLM ativo em até 4 passos ReAct com encapsulamento `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`, *Target Scope Pinning* (`[SCOPE-VETO]`) e 4 pré-testes passivos ($T_1..T_4$) + Portão Chow-Simplex; diante de incerteza ou bloqueio, a MotherMind audita `MOTHER_ABSTENTION` e apresenta opções numeradas com `1. (Recomendado)` sem jamais permitir bypass de `shell=False`, PEP anti-injection ou regra `DENY`.

> [!TIP]
> **Operação Linux Hardened (Kali / Arch) & Windows 11:** Todos os defaults de transporte usam IPv4 estrito (`127.0.0.1` via `socket.getaddrinfo(..., AF_INET)`), fallback local POSIX em `AF_UNIX` com diretório `0700` sob `/tmp` (`sun_path <= 107` bytes), `selectors.DefaultSelector` (`EpollSelector`, zero `io_uring`) e `sudo -n` sob `stdin=DEVNULL`. Para migrar `hivemind.db` entre SOs distintos sem perder transações do WAL, execute `main.py db checkpoint` (truncamento estrito) ou `main.py db snapshot --out ...` antes da cópia. No Windows, regras de `PolicyEngine` avaliam o `basename` completo do binário (ex.: use `--ferramentas python.exe` ou glob `--ferramentas "python*"`).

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
