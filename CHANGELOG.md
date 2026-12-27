# Changelog

Todas as mudanças relevantes do **HIVEMIND** são documentadas neste arquivo.

O formato segue o padrão [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o versionamento segue [Semantic Versioning](https://semver.org/lang/pt-BR/) (`0.x.y` durante a fase de pesquisa ativa).

## [Unreleased]

### Planejado

* **Evolução de Armas Ofensivas (pós-TryHackMe):** enriquecimento do `web_sonda` (extração de comentários HTML, corpo de `robots.txt` e rotas `.php`/login), calibração do `nmap` sob latência de VPN (`--top-ports`) e correção da propagação de `postura="RED"` no relatório consolidado.

---

## [0.6.0] - 2026-12-27

Entrega do **Aplicativo Desktop Nativo (`PySide6` / Qt 6)** em `main.py app` (alias `main.py ui`), substituindo operacionalmente a interface Web legada (`Strangler Fig`) como camada fina *in-process* sobre o backend validado (`0` HTTP, `0` duplicação de regra de negócio).

### Adicionado

* **Pacote `Core/ui_nativa/` (PySide6 isolado via lazy import):**
  * **Grupo 1 — Operação:**
    * `aba_missao_controle.py`: criação/carga de missões, postura `RED`/`BLUE`, Fase B (`DRY_RUN` padrão / `CONTROLLED HITL`), opções retráteis LLM/SSH em memória (incluindo `Nemori LLM`), revisão de DAG com edição de tarefas (`editar_missao()` + recálculo de `SHA-256`), Pre-Flight `PolicyEngine`, aprovação explícita `SHA-256`, trace OODA ao vivo e aborto cooperativo.
    * `aba_policy_engine.py`: banner de escopo ativo em tempo real, CRUD completo de `policy_rules`, toggle 1 clique, configuração dinâmica da colônia e sinal `politica_alterada` disparando `reexecutar_preflight()` na Aba 1.
  * **Grupo 2 — Leitura & Relatórios (100% `?mode=ro`):**
    * `aba_relatorios_dossies.py`: listagem e inspeção de missões, provas `SHA-256`, metadados do Cofre `0o600`, dossiês, exportação Markdown/Obsidian e gavetas retráteis de `Trace OODA` e JSON bruto.
    * `aba_memoria_amem.py`: faixa CoALA, notas atômicas Nemori/A-MEM, links Zettelkasten (`COMPLEMENTA`, etc.), histórico de evoluções (`v1 -> v2`) e tabela de `Skills Voyager`.
    * `aba_triade_saude.py`: telemetria da Tríade ML (`Murphy`, `Yuki`, `Nythral`), saúde/integridade (`hivemind.db` + Córtex WAL) e visualizador filtrável de `policy_audit_log` e `Logs_Operacionais/*.jsonl`.
  * **Infraestrutura & IHC (`controlador_operacional.py`, `dialogo_hitl.py`, `tema_qss.py`, `janela_principal.py`):** `PonteHITLQt` não-bloqueante (`dlg.open()` + `threading.Event` + `RLock`), encerramento seguro no `closeEvent()` sem deadlock, paleta sóbria Obsidiana/Âmbar/Pergaminho e atalhos `Ctrl+1..5`, `Ctrl+L` e `F5`.
* **CLI & Telemetria (`main.py`, `Core/servicos_missao.py`):**
  * Corrigido bug de `%` não escapado em `--sem-nemori-llm` (`100%` → `100%%`, `main.py missao executar --help` retornando `RC=0`).
  * Adicionado subcomando `main.py app` (alias `ui`); `main.py web` preservado como `[LEGADO / DEPRECIADO]`.
  * Enriquecimento OPSEC-redigido de `_cb_despacho` (`casta_spore`, `ferramenta`, `resumo_curto`) para streaming OODA ao vivo.
* **Suíte headless determinística (`tests/test_ui_nativa_pyside6.py`):** `8/8` testes em `QT_QPA_PLATFORM=offscreen` cobrindo CRUD real, `reexecutar_preflight()`, `PonteHITLQt`, `closeEvent()`, edição DAG + recálculo `SHA-256`, leitura `?mode=ro` em bancos `0o444` (SHA-256 byte-idêntico antes/depois) e verificação AST de `0` imports de `PySide6` fora de `Core/ui_nativa/`.

### Validado

* **Suíte integral pytest:** `283 passed, 34 subtests passed` (`0` falhas, `0` `ResourceWarning`), auditoria forense zero-mocks `10/10`, `db integrity = ok` e `0` linhas alteradas nos 5 arquivos protegidos (`politica_sintese_adapter.py`, `policy_engine.py`, `ttc_adaptativo.py`, `sqlite_gateway.py`, `README.md`).
* **Validação manual em Wayland (Hyprland 0.57.2 / Arch Linux):** todas as 5 abas verificadas em tela cheia e integração em boot no Workspace 1.

---

## [0.5.2] - 2026-12-27

Sprint cirúrgico (`a17b0d4`) fechando os gargalos de saturação precoce e truncamento JSON em CPU-only, validado em 4 mini-labs *in-vitro* e na estreia em campo real no TryHackMe.

### Adicionado

* **Veto de Saturação Precoce com Pivô de Casta (`Core/mother_mind.py`):** implementado `_avaliar_veto_saturacao_e_pivo` com pivô determinístico para `SPORE_CLI_RECON` (`nmap -sT -sV -Pn --version-intensity 2 --host-timeout 25s`, encerramento limpo abaixo de `OrcamentoTarefa(30s)`) e passagem explícita de `nivel_privilegio_requerido=PADRAO` ao pivotar para `SPORE_WEB_VALIDACAO`.
* **Fase B Atômica em `argv` (`Core/sintetizador_payloads.py`, `Core/despachante_spores_missao.py`):** introduzido `ARTEFATO_ARGV_JSON_SCHEMA` (`justificativa.maxLength=120`, `NUM_PREDICT_SINTESE_ARGV=256`, bloqueio de scripts inline) com ativação automática de `somente_argv=True` no `DespachanteSporesMissao` quando `habilitar_ooda_llm=True`.
* **Suíte determinística (`tests/test_v052_pivo_e_fase_b_atomica.py`):** 8 novos testes cobrindo pivô multi-casta, conformidade de envelope de privilégio e Fase B atômica (Camada 1 RO e Camada 2 HITL).

### Validado

* **Suíte integral pytest:** `275 passed, 34 subtests passed` (`0` falhas, `0` `ResourceWarning`), auditoria forense zero-mocks `10/10`, `db integrity = ok` e `0` linhas alteradas nos 5 arquivos protegidos.
* **4 Mini-Labs In-Vitro (CPU-only, `qwen2.5-coder:3b`):** `0` truncamentos JSON e `0` `TIMEOUT_GLOBAL`; Lab 2 alcançou `OBJETIVO_PROVADO` com prova SHA-256; Nemori/A-MEM gerou o 1º link (`COMPLEMENTA`, `S=0.41`) e a 1ª evolução (`v1 -> v2`, confiança `0.65 -> 0.6757`) reais.
* **Estreia em Campo Real (TryHackMe — Pickle Rick, `10.67.132.254`):** execução ponta a ponta encerrada em `CONCLUIDA` (`SATURACAO_EPISTEMICA`), com cadeia `web_sonda -> validador_ofensivo -> nmap` sob `ENVELOPE=OK` e destilação de `+1` nota, `+1` link (`COMPLEMENTA`) e `+1` evolução no A-MEM.

---

## [0.5.0] - 2026-12-26

Implementação do pipeline pós-missão de **Memória Adaptativa** combinando **Nemori (ACL 2026)** e **A-MEM (NeurIPS 2025)** em 100% Python `stdlib` + SQLite WAL, com impacto zero na latência do ciclo OODA quente.

### Adicionado

* **Módulo Nemori + A-MEM (`Core/memoria_nemori_amem.py`):** 100% Python `stdlib`, zero `sqlite3`, zero HTTP direto e zero `subprocess`, implementando:
  * **Nemori (ACL 2026):** `SegmentadorEpisodicoNemori` (quebra por domínio, ferramenta e regime operacional + filtro de ruído de infraestrutura) e `CalculadorErroPredicaoNemori` em 4 canais ortogonais (Yuki, Nythral, Murphy e CRAG) com limiar `0.45` e teto de 3 episódios por missão.
  * **Destilação segura em CPU-only:** Constrained Decoding via `LLMGateway` (`temperature=0.0`, `think=False`, formato `Condicao | Causa | Regra operacional`, orçamento 90 s sem recarregar `num_ctx=3072`) com fallback 100% determinístico e defesa anti-poisoning (`OPSEC_REDACTOR_CANONICO` + neutralização de *Indirect Prompt Injection*).
  * **A-MEM (NeurIPS 2025):** notas atômicas estruturadas, normalização canônica de sinônimos técnicos (`rate_limit`, `waf`, `timeout`, `auth`, `enum`), linking top-5 via Okapi BM25F suavizado + TF-IDF Cosine + Jaccard (`COMPLEMENTA`, `REFINA`, `CONTRADIZ`, `CORRELACIONA`) e evolução auditável com versionamento monotônico.
* **Persistência WAL e Busca Híbrida (`Core/memoria_coletiva.py`):** 4 novas tabelas regulares em `hivemind_cortex.db` (`memoria_notas_atomicas`, `memoria_notas_termos`, `memoria_notas_links`, `memoria_notas_evolucao`), preservando os 4 índices FTS5 originais, mantendo `memoria_skills_voyager` byte-a-byte imutável e integrando a camada `"notas_amem"` na busca RRF (`k=60`) com links 1-hop.
* **Integração Pós-Missão e CLI (`Core/consolidador_missao.py`, `Core/servicos_missao.py`, `Core/despachante_spores_missao.py`, `main.py`):** execução automática pós-missão, subcomandos `main.py memoria notas` (`?mode=ro`), `main.py memoria destilar --missao <id>` (idempotente) e `--camada notas_amem` em `memoria buscar`.
* **Suíte determinística zero-mocks (`tests/test_nemori_amem_memoria.py`):** 12 novos testes cobrindo AST, erro de predição, Constrained Decoding, fallback offline, linking A-MEM, evolução auditável, imutabilidade de `SkillVoyager` e anti-poisoning.

### Validado

* **Suíte integral pytest:** `258 aprovados, 34 subtests aprovados` em 211.42 s (`0` falhas, `0` `ResourceWarning`) e auditoria forense `10/10`.
* **Validação ao vivo em CPU-only (`AMD Ryzen 5 7520U`, `qwen2.5-coder:3b`):**
  * Episódio rotineiro (`e_pred=0.1289`) descartado em **`0,11 ms`** com `0` chamadas LLM e `0` notas redundantes.
  * Episódios surpreendentes destilados em **`57 a 63 s`** via Constrained Decoding, gerando link `CONTRADIZ`, evolução `v1 -> v2` (`conf: 0.74 -> 0.6943`) e recuperação via `buscar_hibrido("throttling waf curl")`.
* **Isolamento do núcleo:** `0` linhas alteradas em `sintetizador_payloads.py`, `politica_sintese_adapter.py`, `policy_engine.py`, `ttc_adaptativo.py` e `sqlite_gateway.py`.

---

## [0.4.0] - 2026-12-26

Implementação de **Test-Time Compute (TTC) Adaptativo** (Snell et al., ICLR 2025) e correções estruturais de eficiência CPU-only validadas em benchmark E2E real.

### Adicionado

* **Módulo de TTC Adaptativo (`Core/ttc_adaptativo.py`):** estimador de dificuldade da Tríade ML (`< 10 ms`), alocação *compute-optimal* em 3 faixas (`BAIXA`, `MEDIA`, `ALTA`) com portão proativo de admissão CPU e verificador determinístico de 6 checagens com revisão sequencial guiada.
* **Síntese ML determinística nos Tenentes (`Core/conselho_tenentes.py`, `Core/mother_mind.py`):** pareceres Nível 1 resolvidos em `0` chamadas LLM nas faixas `BAIXA` e `MEDIA` (`TTC_TRIADE_ML_DETERMINISTICO`).
* **Stream NDJSON cancelável e EMA de throughput (`Core/ollama_adapter.py`):** fechamento ativo de socket (`SHUT_RDWR` → `EPIPE`) para eliminar travamentos da fila *single-slot* em CPU.
* **Propagação sanitizada de corpo HTTP e ancoragem ao Envelope (`Core/analise_web_superficie.py`, `Core/despachante_spores_missao.py`, `Core/conselho_tenentes.py`):** extração segura de trechos textuais na `web_sonda`, `normalizar_argumentos_plano_envelope()` e exposição condicional de `sintetizador_verificacao`.

### Validado

* **Suíte integral pytest:** `246 aprovados, 34 subtests aprovados` em 210.35 s (`0` falhas, `0` `ResourceWarning`) e auditoria forense `10/10`.
* **Benchmark E2E CPU-only:** `executar_missao` reduzido de `300,15 s` para **`53,51 s` (`-82,2%`)** com `0` timeouts.

---

## [0.3.0] - 2026-12-25

Conclusão da **Fase B**: governança fail-closed em três camadas plugada ao ciclo OODA sem alterar o núcleo central.

### Adicionado

* **Adaptador de política em três camadas (`Core/politica_sintese_adapter.py`):** `Hard Deny`, `Auto-aprovado` e `HITL` fail-closed com auditoria OPSEC-redigida em `policy_audit_log`.
* **Integração OODA e retroalimentação Nythral (`Core/despachante_spores_missao.py`, `Core/servicos_missao.py`):** capacidade `sintetizador_verificacao` com `DRY_RUN` padrão e `CONTROLLED` opt-in.
* **Testes da Fase B (`tests/test_fase_b_politica_hitl_e_ooda.py`):** 7 testes determinísticos zero-mocks.

### Validado

* **Suíte integral pytest:** `238 aprovados, 34 subtests aprovados` em 183.89 s (`0` falhas, `0` `ResourceWarning`).

---

## [0.2.0] - 2026-12-25

Marco de consolidação arquitetural, custódia forense (Fase A) e auditoria sem mocks.

### Adicionado

* **Sintetizador de Verificações (Fase A):** módulo `Core/sintetizador_payloads.py` com suporte a `DRY_RUN` padrão, custódia em cofre `0o600` e integridade via `SHA-256`.
* **Auditoria forense zero-mocks:** suíte dedicada (`tests.test_auditoria_forense_zero_mocks_global`) com 10 testes aprovados sob `-W error::ResourceWarning`.
* **Suíte integral de testes:** 231 testes aprovados (17 subtests).

---

## [0.1.0] - 2026-10-15

Protótipo inicial da arquitetura híbrida em ciclo OODA.

### Adicionado

* **MotherMind e Ciclo OODA:** orquestração inicial de hipóteses, evidências e delimitação de contexto externo.
* **Tríade ML em Python puro (`stdlib`):** Yuki, Nythral (LinUCB) e Murphy (Brier score).
* **Envelope de Mandato (`EnvelopeMandatoMissao`):** definição criptográfica de alvos, portas e limites operacionais autorizados.
