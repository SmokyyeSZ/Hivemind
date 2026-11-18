---
cycle_id: "2026-11-17_consolidacao_adapters_catalogos_entrypoint"
stage: "00_briefing"
author_role: "Chat 1 - Co-PI & Arquiteto Holístico"
status: "READY_FOR_RESEARCH"
based_on:
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - "mother.py"
  - "yuki_e_nythral.py"
  - "llm_adapter.py"
  - "Core/ollama_adapter.py"
  - "Core/skill_registry.py"
  - "Core/skill_registry_assimilacao.py"
  - "Skills/catalogo_skills.py"
  - "Skills/assimilador_externo.py"
  - "acompanhar_missao.py"
  - "README.md"
updated_at: "2026-11-17T21:58:00-03:00"
---

# Briefing de Pesquisa & Arquitetura — Consolidação Final da Fábrica (`Adapters LLM`, `Catálogos de Skills`, `Perfis Polimórficos` & `Entrypoint Único`)

## 1. Problema e Objetivo Técnico (Sem Metáfora Vazia)
Após o Ciclo 001 (`ADR-001`) e os hotfixes de `ADR-002` (`128/128` testes reais passando), a espinha central (`MotherMind` + `Yuki` + `Nythral` + `EscudoSimplexRTA` + `GerenciadorSQLiteWAL` + `SporeChassis` + `CicloOperacional`) está unificada e resiliente. Entretanto, restam **4 blocos de fragmentação/duplicação** na "fábrica" que impedem a operação como sistema coeso de engenharia:

1. **Perfis polimórficos engessados na tríade (`mother.py#L2338,L2408`):** `orquestrar_missao_triade` fixa `perfil="assimilador"` ao projetar `HemisferioYuki` e montar skills em `HemisferioNythral`, subutilizando os perfis distintos (`batedor`, `engenheiro_binario`, `operador_ssh`, `operador_web`, `cacador_ctf`, `especialista_multissuperficie`) e impedindo que o `SporeChassis` receba loadouts especializados por missão/papel (Red vs. Blue) de ponta a ponta.
2. **Camada LLM dividida e desconectada do gateway WAL (`llm_adapter.py` vs. `Core/ollama_adapter.py`):**
   - `OllamaAdapter` herda `BaseLLMAdapter`, mas mantém gravação SQLite própria (`Core/ollama_adapter.py#L128-L140`) fora do `GerenciadorSQLiteWAL` (`Core/sqlite_gateway.py`), não recebe automaticamente `SkillRegistry`/`ContextBuilder` na inicialização da `MotherMind`, e há registro de `ResourceWarning` de `HTTPError 400` não fechado em chamadas HTTP locais (`urllib`).
3. **Três definições paralelas de "Skills" + assimilador legado isolado:**
   - `Core/skill_registry.py` (tabela relacional `skill_registry` + seed few-shot de 4 skills + exportação ChatML/Alpaca/JSONL);
   - `Core/skill_registry_assimilacao.py` (`SKILLS_ASSIMILACAO`, 8 skills DSU/MMU/Bayes para curadoria e fine-tuning, isoladas fora do fluxo da `MotherMind`);
   - `Skills/catalogo_skills.py` (`SkillBase` executáveis de runtime do `SporeChassis`);
   - `Skills/assimilador_externo.py` (Degrau 1 histórico via `CreateRemoteThread` com `mov eax, 1; ret`, isolado de `Core/ciclo_operacional.py`).
4. **Ausência de ponto de entrada oficial único e documentação desatualizada:**
   - `main.py` foi removido no working tree, enquanto `README.md` ainda documenta apenas até a Fase 5 e manda rodar `python main.py`; na raiz restam scripts fragmentados (`acompanhar_missao.py`, `setup_hivemind.py`, `setup_mothermind.py`, `treinar_assimilacao.py`, `validar_assimilacao_interativa.py`).

**Objetivo do Ciclo 002:** Consolidar as peças duplicadas, conectar `SKILLS_ASSIMILACAO` e a fábrica unificada de adaptadores LLM sob `GerenciadorSQLiteWAL`, parametrizar perfis polimórficos na orquestração da tríade, definir o papel formal (integração ou descontinuação limpa sem quebra de testes) de `Skills/assimilador_externo.py`, e entregar **um entrypoint único (`main.py`) + `README.md` fiel à arquitetura real atual**.

## 2. Hipótese Central & Critério de Refutação (Falsificacionismo)
- **Hipótese:** Se consolidarmos: (i) uma fábrica explícita de adaptadores `BaseLLMAdapter` compartilhando o mesmo `GerenciadorSQLiteWAL`, `ContextBuilder` e `SkillRegistry` (com fechamento determinístico de respostas/exceções HTTP `urllib`/`requests`), (ii) integração idempotente de `SKILLS_ASSIMILACAO` ao `SkillRegistry` sem quebrar seeds existentes, (iii) parametrização de `perfil` polimórfico em `MotherMind.orquestrar_missao_triade` com validação contra `HemisferioNythral`/`EscudoSimplexRTA`, e (iv) um entrypoint único CLI substituindo a lacuna do `main.py` removido, então:
  1. Toda a camada cognitiva (`MotherMind`, `SkillRegistry`, `OllamaAdapter`, `LlamaCppAdapter`) operará sob **uma única fonte de verdade relacional WAL** sem `ResourceWarning` nem divergência de schema;
  2. Missões Red e Blue poderão selecionar perfis distintos de chassi sem erro de dimensão sináptica (`MicroCerebroSpore`);
  3. Todos os `128+` testes reais existentes permanecerão verdes (`0` falhas, `0` skips, `0` mocks) somados aos novos testes reais de integração do Ciclo 002.
- **O que refuta esta hipótese:**
  1. Parametrizar perfis com quantidades diferentes de skills (ex.: `batedor` com 2 skills vs `engenheiro_binario` com 4 vs `especialista_multissuperficie` com 6) causar desalinhamento dimensional ou quebra em `AdaptadorEspacoBicameral.projetar_yuki` / `MicroCerebroSpore`;
  2. Unificar `SKILLS_ASSIMILACAO` no `SkillRegistry` quebrar o invariante de seed fundacional (`test_seed_inicial_skill_registry` em `tests/test_mothermind_meta_cortex.py`);
  3. Qualquer mudança de CLI/entrypoint ou remoção/refatoração de `assimilador_externo.py` quebrar contratos públicos testados em `tests/test_assimilacao_interprocesso.py` ou `tests/test_pet_and_ollama.py`.

## 3. Escopo Real no Código Atual (Âncoras de Repositório)
- **Módulos diretamente relacionados (caminhos exatos):**
  - `mother.py` (`MotherMind.__init__`, `orquestrar_missao_triade` L2320–L2490, `inicializar_ciclo_operacional`)
  - `yuki_e_nythral.py` (`HemisferioYuki`, `HemisferioNythral.montar_skill`)
  - `llm_adapter.py` (`BaseLLMAdapter`, `LlamaCppAdapter`, `EpistemicPolicyAdapter`)
  - `Core/ollama_adapter.py` (`OllamaAdapter`, `_auditar_em_sqlite`)
  - `Core/skill_registry.py` (`SkillRegistry`, `_verificar_e_aplicar_seed`)
  - `Core/skill_registry_assimilacao.py` (`SKILLS_ASSIMILACAO`)
  - `Core/sqlite_gateway.py` (`GerenciadorSQLiteWAL`)
  - `Core/escudo_simplex.py` (`AdaptadorEspacoBicameral.projetar_yuki`)
  - `Skills/catalogo_skills.py` e `Skills/assimilador_externo.py`
  - `acompanhar_missao.py`, `setup_hivemind.py`, `setup_mothermind.py`, `README.md`
  - Testes correlatos: `tests/test_mothermind_meta_cortex.py`, `tests/test_pet_and_ollama.py`, `tests/test_llm_integration.py`, `tests/test_assimilacao_interprocesso.py`, `tests/test_hivemind.py`, `tests/test_unificacao_triade_chassi.py`
- **Alvos de execução e ambiente real (Regra 14):**
  - SO / Runtime: Windows 11 x64, CPython 3.15.0, SQLite 3.53.4 WAL, ambiente air-gapped (com Ollama opcional em `localhost:11434` e fallback determinístico quando ausente).

## 4. Perguntas Formais para o Pesquisador Científico (Chat 2)
1. **Unificação de Registros e Capacidades Polimórficas (*Capability-Based Architecture & Strategy Pattern*):** Quais padrões formais da literatura de engenharia de software e sistemas multiagente separam **competências declarativas/cognitivas** (`SkillRegistry` few-shot + `SKILLS_ASSIMILACAO` para LLM/curadoria) de **primitivas executáveis em runtime** (`SkillBase` em `Skills/catalogo_skills.py`), garantindo invariantes dimensionais quando um chassi polimórfico (`SporeChassis` / `MicroCerebroSpore`) troca de perfil (de `2` para `4` ou `6` skills) sem quebrar projeções no `AdaptadorEspacoBicameral`?
2. **Arquitetura de Fábrica Resiliente para Inferência Local Heterogênea (`BaseLLMAdapter`):** Quais padrões confiáveis (circuit breaker local, *graceful degradation* sem bloqueio, ciclo de vida estrito de descritores HTTP em `urllib`/`requests` segundo RFC 9110/CPython `http.client` para evitar `ResourceWarning` de `HTTPError` não fechado, e compartilhamento do `GerenciadorSQLiteWAL`) regem a seleção e o fallback entre daemon REST local (`OllamaAdapter`) e runtime embutido/CLI (`LlamaCppAdapter`)?
3. **Ciclo de Vida de Protótipos Históricos vs. Pipeline Unificado (`assimilador_externo.py`):** Como manter rigor arquitetural (evitando código morto ou duplicado — Regra 3) ao consolidar um módulo de sonda Degrau 1 (`AssimiladorExterno`) dentro de uma arquitetura que já possui `AssimiladorNativo` (3A/3C) e `AssimiladorPython` (3B): integração como estágio explícito de verificação de canal/memória na HAL ou encapsulamento com preservação estrita de compatibilidade retroativa?
4. **Design de Entrypoint Único & Reprodutibilidade Experimental (FACOM/UFU):** Quais boas práticas para frameworks experimentais de cibersegurança (separação de subcomandos CLI determinísticos — operação HOTL, diagnóstico de hardware/mitigações, auditoria, status de colônia — exit codes padronizados e documentação técnica reprodutível) devem orientar o novo `main.py` e a atualização do `README.md`?

## 5. Restrições Inegociáveis
- Aplicar estritamente a **Hierarquia de Evidências (Tiers 1–3)** de `docs/pipeline/PROTOCOLO.md` (proibido Tier 0 / fóruns genéricos sem verificação).
- Respeitar integralmente as 14 Regras de `.ufu_project_rules.md` (zero mocks, zero código pronto de produção em `01_pesquisa.md` — Regra 12).
- **Foco estrito (O que NÃO investigar neste ciclo):** NÃO implementar ainda os modelos matemáticos miceliais de grafos (`Tero-Nakagaki`, `Fiedler`, `FitzHugh-Nagumo`, `Kuramoto`), NÃO tocar no `Pet/` desktop nem desenvolver drivers Ring 0. O foco exclusivo deste ciclo é **fechar a consolidação das peças soltas do núcleo ("Factorio") e atualizar `main.py` + `README.md`**.
