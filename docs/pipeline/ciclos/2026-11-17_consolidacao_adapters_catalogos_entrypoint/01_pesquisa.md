---
cycle_id: "2026-11-17_consolidacao_adapters_catalogos_entrypoint"
stage: "01_pesquisa"
author_role: "Chat 2 - Pesquisador Científico"
status: "READY_FOR_FILTER"
based_on:
  - "docs/pipeline/ciclos/2026-11-17_consolidacao_adapters_catalogos_entrypoint/00_briefing.md"
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - ".ufu_project_rules.md"
  - "AGENTS.md"
  - "mother.py"
  - "yuki_e_nythral.py"
  - "llm_adapter.py"
  - "Core/ollama_adapter.py"
  - "Core/skill_registry.py"
  - "Core/skill_registry_assimilacao.py"
  - "Core/sqlite_gateway.py"
  - "Core/escudo_simplex.py"
  - "Core/context_builder.py"
  - "Core/driver_mmu_base.py"
  - "Spores/spore_chassis.py"
  - "Spores/cerebro_neural.py"
  - "Skills/catalogo_skills.py"
  - "Skills/assimilador_externo.py"
  - "acompanhar_missao.py"
  - "README.md"
  - "tests/test_mothermind_meta_cortex.py"
  - "tests/test_pet_and_ollama.py"
  - "tests/test_assimilacao_interprocesso.py"
  - "tests/test_llm_integration.py"
  - "tests/test_unificacao_triade_chassi.py"
updated_at: "2026-11-17T22:10:00-03:00"
---

# Dossiê de Pesquisa Científica — Consolidação Final da Fábrica (`Adapters LLM`, `Catálogos de Skills`, `Perfis Polimórficos` & `Entrypoint Único`)

## 1. Resumo Executivo das Respostas às Perguntas do Briefing

### Pergunta 1 — Unificação de Registros e Capacidades Polimórficas (*Capability-Based Architecture & Strategy Pattern*)
**Consenso Tier 1:**
1. **Separação Ontológica entre Competência Declarativa e Primitiva Executável:** O metamodelo *Agents and Artifacts* (A&A — Omicini, Ricci & Viroli, 2008 `[E1]`), a arquitetura *Belief-Desire-Intention* (BDI — Rao & Georgeff, 1995 `[E2]`) e o modelo de bibliotecas de habilidades em agentes baseados em LLM (*Voyager* — Wang et al., 2024 `[E5]`) distinguem formalmente **descritores declarativos/cognitivos** (usados em raciocínio, recuperação contextual *few-shot* e curadoria: `SkillRegistry` + `SKILLS_ASSIMILACAO`) de **artefatos operacionais executáveis** no ambiente (`SkillBase` em `Skills/catalogo_skills.py`). Fundir ambos na mesma hierarquia violaria a modularidade e inflaria o chassi *Zero-Bloat* do `SporeChassis`.
2. **Projeção Polimórfica Independente de Dimensão:** Sistemas baseados em capacidades (Dennis & Van Horn, 1966 `[E3]`) e a projeção de espaços de ações discretos variáveis sobre representações latentes canônicas (Dulac-Arnold et al., 2015 `[E4]`) estabelecem que cada skill executável deve portar **identidade e papel semântico explícitos** (ex.: `DEFESA`, `RECON`, `MIMETISMO`, `OFENSIVA`, `TOXICA`), e não ser interpretada por índice posicional de vetor. Atualmente, `AdaptadorEspacoBicameral.projetar_yuki` (`Core/escudo_simplex.py#L414-L427`) indexa `pesos[-1]` como ataque e `ativacoes[0]` como defesa — o que quebra invariantes semânticos ao alternar de `"assimilador"` (4 skills) para `"batedor"` (2 skills, onde índice `-1` é `sondar_passivo`), `"engenheiro_binario"` (índice `0` é `sondar_passivo`), `"operador_ssh"`/`"operador_web"` (5 skills) ou `"especialista_multissuperficie"` (6 skills).
3. **Parcimônia Estrutural (Contra-evidência):** Prechelt et al. (2001 `[E6]`) demonstram empiricamente que abstrações excessivas de padrões de projeto sem eixo real de variação reduzem a manutenibilidade; portanto, a projeção polimórfica deve usar mapeamento semântico direto e validação explícita de compatibilidade `(perfil, modo)` e `len(pesos) == len(skills)`.

**O que permanece em aberto:** Verificar no código todos os consumidores de `SkillRegistry` para garantir que a ingestão idempotente das 8 entradas de `SKILLS_ASSIMILACAO` preserve os invariantes do seed fundacional (`test_seed_inicial_skill_registry`) e definir a tabela formal de papéis semânticos Red/Blue por perfil.

---

### Pergunta 2 — Arquitetura de Fábrica Resiliente para Inferência Local Heterogênea (`BaseLLMAdapter`)
**Consenso Tier 1/2:**
1. **Fábrica Única sob Gateway WAL Único (`[E9]`, `[E10]`, `[E17]`):** Centralizar a criação de `OllamaAdapter`, `LlamaCppAdapter` e `EpistemicPolicyAdapter` atrás de um construtor/gateway único garante injeção consistente de `GerenciadorSQLiteWAL` (`ADR-001`), `SkillRegistry`, `ContextBuilder` e `TrainingPipeline`, eliminando escritas SQLite fora do barramento (`Core/ollama_adapter.py#L129-L152`) e divergências de schema.
2. **Resiliência via *Circuit Breaker* e *Fail-Fast* (`[E9]`, `[E10]`):** Montesi e Weber (2016 `[E9]`) e Avizienis et al. (2004 `[E10]`) fundamentam o uso de **Circuit Breaker** (`CLOSED -> OPEN -> HALF-OPEN`) associado à cadeia de degradação graciosa (`OllamaAdapter` $\to$ `LlamaCppAdapter` $\to$ `EpistemicPolicyAdapter` / modo legado determinístico), impedindo que falhas repetidas em `localhost:11434` imponham latência de timeout a cada ciclo do Plano Lento. A **RFC 9110** (`[E7]`) distingue falhas `4xx` (erro de cliente/payload que **não** deve sofrer *retry* cego em métodos não idempotentes como `POST /api/chat`) de falhas `5xx`/transporte (elegíveis a abertura do disjuntor e *backoff*).
3. **Ciclo de Vida Estrito de Descritores HTTP (`[E8]`, `[E21]`, `[E22]`):** Na biblioteca padrão do CPython (`urllib.error.HTTPError` `[E8]`), a exceção `HTTPError` **também é um objeto de resposta file-like** que retém o descritor/socket aberto de `http.client.HTTPResponse`. Quando `urllib.request.urlopen()` lança `HTTPError` (ex.: `HTTP 400`), o bloco `with urlopen(...)` **não** é entrado; se o bloco `except HTTPError` não fechar explicitamente `err.close()` (ou `with err:`), o socket vaza até a coleta de lixo e dispara `ResourceWarning` (`[E21]` `[REQUER_POC_BANCADA]`). Analogamente, em `requests`, chamadas diretas sem `with requests.get/post(...) as resp:` (como `Core/ollama_adapter.py#L107,L172`) ou respostas cujo corpo não seja totalmente consumido/fechado mantêm sockets presos no pool `urllib3` (`[E22]` `[REQUER_POC_BANCADA]`).

**O que permanece em aberto:** Reproduzir em bancada (`-W error::ResourceWarning`) o vazamento exato de `HTTPError 400` em `OllamaAdapter` sob CPython 3.15.0 para validar o fechamento tanto em `urllib` quanto em `requests`.

---

### Pergunta 3 — Ciclo de Vida de Protótipos Históricos vs. Pipeline Unificado (`assimilador_externo.py`)
**Consenso Tier 1/2:**
1. **Ocultamento de Informação e Evolução Modular (`[E11]`, `[E12]`, `[E13]`):** Parnas (1972 `[E11]`) e Lehman (1980 `[E12]`) estabelecem que duplicação de lógica utilitária entre módulos (como a localização de PID por `Toolhelp32Snapshot` / `.pid` repetida entre `AssimiladorExterno` e `Core/intelligence_gatherer.py`) acelera a entropia arquitetural. Por outro lado, a política de compatibilidade retroativa **PEP 387** (`[E13]`) proíbe remoção abrupta de APIs públicas testadas (`tests/test_assimilacao_interprocesso.py`).
2. **Classificação Técnica Honesta — Sonda BIST (*Built-In Self-Test*):** Sob a taxonomia de confiabilidade de Avizienis et al. (2004 `[E10]`) e as referências Tier 2 (`[E18]`, `[E19]`), `AssimiladorExterno` (`mov eax, 1; ret` sobre `DriverMMUBase.hot_swap_completo`) **não** realiza desvio de fluxo de decisão (`AssimiladorNativo` 3A/3C) nem reflexão de runtime (`AssimiladorPython` 3B). Portanto, promovê-lo a vetor de ataque no `VetorSelector` violaria a Regra 9. Seu papel arquitetural exato é **Sonda Pré-Voo (BIST) de Canal de Memória $W \oplus X$** — consolidando a resolução de PID em módulo único de introspecção e preservando `AssimiladorExterno` como fachada fina compatível (Regra 3 + PEP 387).

**O que permanece em aberto:** `DriverMMUBase.hot_swap_completo()` atualmente executa `CreateRemoteThread` sobre página própria `PAGE_EXECUTE_READ` sem registrar `SetProcessValidCallTargets`; o comportamento sob CFG ativo no Windows 11 exige verificação empírica caso a sonda BIST seja acionada em processos protegidos por CFG (`[REQUER_POC_BANCADA]`).

---

### Pergunta 4 — Design de Entrypoint Único & Reprodutibilidade Experimental (FACOM/UFU)
**Consenso Tier 1/2:**
1. **Gateway CLI com Subcomandos Determinísticos (`[E9]`, `[E14]`, `[E16]`):** Conforme o padrão *API/CLI Gateway* (`[E9]`) e a separação de fases de avaliação de segurança do **NIST SP 800-115** (`[E16]` — identificação/reconhecimento passivo, validação controlada e auditoria/relatório), o entrypoint único `main.py` deve estruturar-se via `argparse` com subcomandos explícitos e saída opcional em JSON estruturado, consolidando a inicialização e roteando as operações de diagnóstico, operação HOTL Red/Blue, inspeção de colônia (`?mode=ro`) e curadoria/treinamento.
2. **Códigos de Saída Portáveis Windows/POSIX (`[E14]`):** A documentação oficial do CPython confirma que `os.EX_USAGE`, `os.EX_UNAVAILABLE` e demais constantes de `<sysexits.h>` **não existem no Windows** (apenas `os.EX_OK = 0` é disponível em Unix e Windows). O contrato de códigos de saída de `main.py` deve portanto definir um `IntEnum` explícito próprio (`0` sucesso, `1` falha operacional/runtime, `2` erro de sintaxe `argparse`, códigos dedicados para veto RTA *fail-closed* e alvo inacessível) sem depender de constantes `os.EX_*` ausentes no Win32.
3. **Padrão de Reprodutibilidade ACM v1.1 (`[E15]`):** Os critérios *Artifacts Evaluated — Functional & Reusable* e *Results Reproduced* da ACM (`[E15]`) exigem que `README.md` reflita fielmente a topologia real pós-`ADR-001`/`ADR-002` (removendo referências obsoletas a "apenas Fases 1–5"), especifique o ambiente exato (Windows 10/11 x64, CPython 3.12–3.15+, SQLite WAL), os subcomandos do novo `main.py`, o contrato de fallback *air-gapped* e o comando exato da suíte de validação (`python -m unittest discover -s tests -v`).

---

## 2. Corpus de Evidências (Classificação Obrigatória por Tier)

| ID | Referência Exata (Autor, Ano, Título, Venue/RFC/Manual, URL/DOI) | Tier (1 \| 2 \| 3) | Fato Técnico Extraído (Verificável) | Limitação / Premissa de Versão |
| :--- | :--- | :--- | :--- | :--- |
| `[E1]` | Omicini, A., Ricci, A., & Viroli, M. (2008). *Artifacts in the A&A meta-model for multi-agent systems*. Autonomous Agents and Multi-Agent Systems, 17(3), 432–456. DOI: `10.1007/s10458-008-9053-x` | Tier 1 | Formaliza a separação entre agentes cognitivos (raciocínio/intenção) e artefatos de primeira classe no ambiente (ferramentas/habilidades operacionais manipuladas em runtime). | Modelo conceitual de engenharia de sistemas multiagente; não prescreve implementação específica em Python. |
| `[E2]` | Rao, A. S., & Georgeff, M. P. (1995). *BDI Agents: From Theory to Practice*. Proceedings of the First Int. Conference on Multiagent Systems (ICMAS '95), pp. 312–319, MIT Press. ISBN `0-262-62102-9` | Tier 1 | Separa crenças e planos declarativos (seleção contextual deliberativa) de ações primitivas executadas sob recursos limitados. | Assume mapeamento bem definido entre planos simbólicos e ações atômicas no atuador. |
| `[E3]` | Dennis, J. B., & Van Horn, E. C. (1966). *Programming Semantics for Multiprogrammed Computations*. Communications of the ACM, 9(3). DOI: `10.1145/365230.365252` | Tier 1 | Fundamenta a arquitetura baseada em capacidades: autoridade de execução é mediada por descritores tipados e não forjáveis que vinculam contexto à primitiva permitida. | Modelo clássico de sistema operacional adaptado aqui ao plano lógico Python/Ring 3. |
| `[E4]` | Dulac-Arnold, G., Evans, R., van Hasselt, H., Sunehag, P., Lillicrap, T., Hunt, J., Mann, T., Weber, T., Degris, T., & Coppin, B. (2015). *Deep Reinforcement Learning in Large Discrete Action Spaces*. `arXiv:1512.07679`. DOI: `10.48550/arXiv.1512.07679` | Tier 1 | Demonstra projeção entre conjuntos variáveis de ações discretas e um espaço contínuo/latente canônico usando atributos semânticos da ação em vez de índices posicionais rígidos. | Focado em espaços grandes de RL; aqui o princípio aplica-se ao mapeamento de vetores de tamanho variável ($K \in \{2,4,5,6\}$) para o espaço comum do escudo. |
| `[E5]` | Wang, G., Xie, Y., Jiang, Y., Mandlekar, A., Xiao, C., Zhu, Y., Fan, L., & Anandkumar, A. (2024). *Voyager: An Open-Ended Embodied Agent with Large Language Models*. TMLR / `arXiv:2305.16291` | Tier 1 | Separa biblioteca executável de skills (código verificável em ambiente) da indexação/recuperação declarativa por descrição textual usada pelo LLM para compor tarefas. | Validado em ambiente *Minecraft* com GPT-4; o princípio de desacoplar descrição recuperável de código executável aplica-se diretamente a `SkillRegistry` vs. `Skills/catalogo_skills.py`. |
| `[E6]` | Prechelt, L., Unger, B., Tichy, W. F., Brössler, P., & Votta, L. G. (2001). *A Controlled Experiment in Maintenance Comparing Design Patterns to Simpler Solutions*. IEEE Transactions on Software Engineering, 27(12). DOI: `10.1109/32.988711` | Tier 1 | Evidencia empiricamente que padrões OO (Strategy/Adapter/Abstract Factory) aumentam flexibilidade em eixos de variação reais, mas introduzem sobrecarga cognitiva quando aplicados sem justificativa. | Experimento controlado sobre programas C++/Java; recomenda parcimônia ao consolidar catálogos em Python. |
| `[E7]` | Fielding, R., Nottingham, M., & Reschke, J. (2022). *RFC 9110: HTTP Semantics*. IETF. | Tier 1 | Define semântica HTTP padrão: respostas `4xx` indicam erro do cliente (não devem ser re-tentadas automaticamente em `POST` não idempotente); `5xx` indicam erro de servidor (elegíveis a *backoff*); conexões inconsistentes/erros exigem fechamento limpo (`Connection: close` / drenagem). | Especificação de protocolo de rede; não cobre detalhes internos da API `urllib` do CPython. |
| `[E8]` | Python Software Foundation (`docs.python.org`). *urllib.error (`HTTPError`)* & *urllib.request (`urlopen`)*. `https://docs.python.org/3/library/urllib.error.html` | Tier 1 | Documenta que `urllib.error.HTTPError` é simultaneamente uma exceção e um objeto de resposta *file-like* (`read()`, `close()`, gerenciador de contexto), retendo o stream/socket subjacente se não fechado explicitamente no tratamento da exceção. | Comportamento padrão do CPython `urllib`; exige fechamento explícito quando `urlopen()` falha antes de entrar no `with`. |
| `[E9]` | Montesi, F., & Weber, J. (2016). *Circuit Breakers, Discovery, and API Gateways in Microservices*. `arXiv:1609.05830` (`cs.SE`). | Tier 1 | Formaliza a máquina de estados do *Circuit Breaker* (`CLOSED -> OPEN -> HALF-OPEN`), o padrão *API Gateway* (ponto de entrada único de roteamento e política) e falhas rápidas para evitar cascatas de timeout. | Focado em arquiteturas distribuídas de microsserviços; aplicável localmente a daemons REST loopback (`OllamaAdapter`) e entrypoint CLI. |
| `[E10]` | Avizienis, A., Laprie, J.-C., Randell, B., & Landwehr, C. E. (2004). *Basic Concepts and Taxonomy of Dependable and Secure Computing*. IEEE TDSC, 1(1), 11–33. DOI: `10.1109/TDSC.2004.2` | Tier 1 | Define tolerância a falhas, contenção de erros, degradação graciosa (*graceful degradation*) e testes de autoverificação pré-operacional (*Built-In Self-Test*) antes da atuação ativa. | Taxonomia normativa de confiabilidade; métricas concretas dependem de implementação no sistema alvo. |
| `[E11]` | Parnas, D. L. (1972). *On the Criteria to be Used in Decomposing Systems into Modules*. Communications of the ACM, 15(12), 1053–1058. DOI: `10.1145/361598.361623` | Tier 1 | Princípio de *Information Hiding*: decisões sujeitas a mudança (ex.: backend de resolução de PID Win32 ou transporte LLM) devem ficar encapsuladas atrás de interfaces estáveis sem duplicação entre módulos. | Princípio estrutural; exige disciplina nas fronteiras de módulo para não vazar detalhes internos. |
| `[E12]` | Lehman, M. M. (1980). *Programs, Life Cycles, and Laws of Software Evolution*. Proceedings of the IEEE, 68(9), 1060–1076. DOI: `10.1109/PROC.1980.11805` | Tier 1 | Leis da evolução de software: sistemas em evolução aumentam complexidade e entropia estrutural ao longo dos ciclos, a menos que haja trabalho explícito de consolidação e eliminação de duplicações. | Leis empíricas observadas em sistemas de grande porte; diretamente alinhadas à consolidação da fábrica no Ciclo 002. |
| `[E13]` | Python Enhancement Proposal **PEP 387** (*Backwards Compatibility Policy*, `peps.python.org`). | Tier 1 | Estabelece ciclo disciplinado de compatibilidade retroativa e descontinuação gradual (avisos explícitos ou *soft deprecation* antes da remoção de símbolos públicos). | Diretriz oficial da linguagem Python para manter suítes dependentes intactas durante refatoração. |
| `[E14]` | Python Software Foundation (`docs.python.org`). *os* (`EX_OK`, `EX_USAGE`) & *argparse* (`add_subparsers`, exit code `2`). `https://docs.python.org/3/library/os.html`, `https://docs.python.org/3/library/argparse.html` | Tier 1 | (a) `os.EX_OK` está disponível em Unix e Windows, mas `os.EX_USAGE` e demais códigos de `sysexits.h` são **exclusivos de Unix** (ausentes no Windows); (b) `argparse` sai deterministicamente com código `2` em erros de sintaxe/subcomando CLI. | Crítico para portabilidade no alvo real Windows 11 x64 (`CPython 3.15.0`). |
| `[E15]` | ACM (2020, v1.1). *Artifact Review and Badging (Version 1.1)*. `https://www.acm.org/publications/policies/artifact-review-and-badging-current` | Tier 1 | Define critérios formais para artefatos científicos *Functional*, *Reusable* e *Results Reproduced*: entrypoint documentado, dependências declaradas, execução determinística e instruções completas no `README`. | Padrão editorial de conferências ACM; adaptado às diretrizes acadêmicas da FACOM/UFU. |
| `[E16]` | Scarfone, K., Souppaya, M., Cody, A., & Orebaugh, A. (2008). *NIST SP 800-115: Technical Guide to Information Security Testing and Assessment*. DOI: `10.6028/NIST.SP.800-115` | Tier 1 | Estrutura testes técnicos de segurança em fases distintas e auditáveis: revisão/descoberta passiva, identificação/análise de alvo, validação controlada sob regras de engajamento e relatório reprodutível. | Guia de metodologia de avaliação; subcomandos e flags são especificados por implementação local. |
| `[E17]` | SQLite Official Docs (`sqlite.org`: WAL, `BEGIN IMMEDIATE`, `?mode=ro`) & Registro Histórico `ADR-001` (`docs/pipeline/ADR_LOG.md`). | Tier 1 | Em modo WAL, escritores concorrentes devem serializar sob `BEGIN IMMEDIATE` + conexão mestra única (`GerenciadorSQLiteWAL`) e leitores usar `?mode=ro` curto; conexões avulsas fora do gateway reintroduzem contenção `SQLITE_BUSY` e divergência de schema. | Confirmado no runtime local (`Python 3.15.0`, `SQLite 3.53.4`) e validado na `ADR-001`. |
| `[E18]` | Seitz, J., & Arnold, T. (2021). *Black Hat Python* (2ª Ed., No Starch Press). | Tier 2 | Descreve a cadeia Win32 via `ctypes` (`OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread`) base do canal de execução remota de `AssimiladorExterno` (Degrau 1). | Não cobre diretamente `SetProcessValidCallTargets` (CFG) nem políticas modernas ACG. |
| `[E19]` | Sikorski, M., & Honig, A. (2012). *Practical Malware Analysis* (No Starch Press). | Tier 2 | Distingue execução isolada via `CreateRemoteThread` de *inline hooks* com *trampoline* (modificação de prólogo de função alvo para alterar fluxo de retorno como `AssimiladorNativo` 3A/3C). | Confirma que o payload `mov eax, 1; ret` do Degrau 1 apenas testa execução de thread remota, sem alterar `decisao_firewall`. |
| `[E20]` | Forshaw, J. (2018). *Attacking Network Protocols* (No Starch Press). | Tier 2 | Prescreve validação rigorosa de fronteiras e respostas HTTP/JSON antes da desserialização, evitando propagação silenciosa de falhas de enquadramento ou estados residuais de socket. | Aplicado aos clientes HTTP loopback do `OllamaAdapter` e contratos CLI/JSON. |
| `[E21]` | CPython Official Issue Tracker (`github.com/python/cpython/issues/63723` — Issue `#63723` / BPO-19524) `[REQUER_POC_BANCADA]`. | Tier 3 | Documenta emissão de `ResourceWarning: unclosed <socket.socket>` quando `urllib.request.urlopen()` falha com `HTTPError` ou perde referência da conexão HTTP subjacente sem fechamento explícito. | **`[REQUER_POC_BANCADA]`** — Corrobora `[E8]` e o relato de `HTTPError 400` em `00_briefing.md`; reproduzir em bancada sob `Python 3.15.0` com `-W error::ResourceWarning`. |
| `[E22]` | Documentação de pool `urllib3` / `requests.Response` (`with requests.get/post(...)` e `Response.close()`) `[REQUER_POC_BANCADA]`. | Tier 3 | Indica que abandonar `requests.Response` fora de `with` ou sem consumir/fechar o corpo mantém o socket retirado do pool `urllib3`, gerando exaustão de pool ou `ResourceWarning`. | **`[REQUER_POC_BANCADA]`** — Corrobora `[E7]` e `[E8]`; validar em loopback HTTP real retornando `400` e `500` no `OllamaAdapter`. |

> **Regra de Integridade:** Nenhuma fonte de Tier 0 foi utilizada. Todas as fontes Tier 3 (`[E21]`, `[E22]`) carregam `[REQUER_POC_BANCADA]` e apenas corroboram especificações Tier 1 (`[E7]`, `[E8]`).

---

## 3. Análise Técnica dos Mecanismos Candidatos

### Eixo I — Unificação de Registros de Skills & Capacidades Polimórficas (Pergunta 1)

#### Candidato A1: Arquitetura Dual A&A/BDI (Catálogo Declarativo Unificado Idempotente + Projeção Semântica por Metadado de Skill)
- **Base científica / normativa:** `[E1]`, `[E2]`, `[E3]`, `[E4]`, `[E5]`, `[E6]`, `[E17]`.
- **Mecânica exata (contratos, schema e invariantes — sem código pronto):**
  1. **Separação Estrita de Camadas (`[E1]`, `[E2]`, `[E5]`):**
     - **Camada Declarativa (`Core/skill_registry.py` + `Core/skill_registry_assimilacao.py`):** Mantém em `skill_registry` exemplos *few-shot* estruturados (`nome`, `categoria`, `descricao`, `exemplo_input`, `exemplo_output`, `confianca_media`, `usos`) para consumo exclusivo do `ContextBuilder` e curadoria/treinamento do Meta-Córtex.
     - **Camada Executável (`Skills/catalogo_skills.py` + `HemisferioNythral` + `SporeChassis`):** Mantém instâncias `SkillBase` com matriz sináptica `(num_skills x 4)` no `MicroCerebroSpore`.
  2. **Consolidação Idempotente de `SKILLS_ASSIMILACAO` (`[E5]`, `[E17]`):**
     - No bootstrap do `SkillRegistry` (via `GerenciadorSQLiteWAL.transacao_escrita()`), aplica-se primeiro o seed fundacional das 4 categorias (`impasse`, `homeostase`, `estrategia`, `bayesiano`) preservando integralmente o contrato de `test_seed_inicial_skill_registry`, seguido da carga idempotente das `8` skills de `SKILLS_ASSIMILACAO` (`categoria="assimilacao"`).
     - **Invariante anti-corrupção:** A carga idempotente usa inserção condicional (`INSERT ... ON CONFLICT(nome) DO NOTHING` ou atualização apenas dos textos de schema sem zerar `confianca_media` nem `usos`), garantindo que calibrações acumuladas em campo sobrevivam a reinicializações.
  3. **Polimorfismo de Perfil com Projeção Semântica (`[E3]`, `[E4]`):**
     - Cada subclasse de `SkillBase` declara metadado simbólico de papel funcional (ex.: `papel_semantico` $\in \{\text{DEFENSIVA}, \text{RECON}, \text{MIMETISMO}, \text{OFENSIVA}, \text{TOXICA}\}$).
     - `MotherMind.orquestrar_missao_triade` recebe parâmetro explícito `perfil: str = "assimilador"` (validado contra lista canônica de perfis do `HemisferioNythral`), propagando-o uniformemente para `projetar_yuki(..., perfil=perfil)`, `supervisionar_e_curar_yuki(..., perfil, skills_perfil)`, `montar_skill(perfil)` e `fornecer_pesos_evolutivos(perfil)`.
     - Em `AdaptadorEspacoBicameral.projetar_yuki`, a extração de ativações defensiva/ofensiva e a verificação de pesos tóxicos deixam de usar índices posicionais (`ativacoes[0]`, `ativacoes[-1]`, `pesos[1..2]`) e passam a agregar sobre os **papéis semânticos das skills reais daquele `perfil`** (`skills_perfil = nythral.montar_skill(perfil)`), verificando explicitamente o invariante dimensional $\text{len}(\text{pesos}) == \text{len}(\text{skills\_perfil})$ antes da criação do `SporeChassis` (recorrendo a `Yuki.transferir_sinapses_para_novo_arsenal` ou recusa *fail-closed* em caso de discrepância de dimensões).
- **Pré-condições e pontos de falha conhecidos:**
  - Se um perfil puramente exploratório (ex.: `"batedor"`, que só possui `SkillDormir` e `SkillSondar`, sem skill `OFENSIVA`) for selecionado com `modo=RED_ASSIMILAR`, a projeção semântica identificará ausência de capacidade ofensiva e deverá vetar despacho ativo (*fail-closed* SCT `[E5]` da ADR-001) ou restringir a seleção a perfis compatíveis com o modo.
  - Exige verificar no código se algum teste legado em `tests/` afirma contagem exata `== 4` linhas em `skill_registry` logo após instanciação.
- **Trade-offs mensuráveis:** Complexidade $O(K)$ por projeção ($K \le 6$ skills); zero acoplamento do `SporeChassis` a JSON/SQLite; elimina erro silencioso de dimensão entre `Yuki` e `Nythral`.

#### Candidato A2 (Concorrente): Unificação em Classe Única Híbrida (`SkillBase` + Few-Shot) ou Zero-Padding Dimensional Fixo
- **Base / Contra-evidência:** `[E1]`, `[E6]`.
- **Mecânica exata:** Fundir as definições de `SKILLS_ASSIMILACAO` com `Skills/catalogo_skills.py` em uma única tabela/classe, ou padronizar toda matriz de `MicroCerebroSpore` com $K_{\max} = 6$ linhas preenchidas com zero.
- **Pré-condições e pontos de falha conhecidos:** Mistura metadados de prompt/fine-tuning com runtime de rede/MMU (violando A&A `[E1]` e *Zero-Bloat*); no *zero-padding*, linhas zeradas produzem $\tanh(0)=0.0$, podendo vencer ativações negativas reais em `argmax` de `MicroCerebroSpore.decidir_skill` e induzindo erro de índice caso o catálogo cresça além de 6.
- **Trade-offs mensuráveis:** Rigidez estrutural e acoplamento indevido de responsabilidades.

---

### Eixo II — Fábrica Resiliente para Inferência Local Heterogênea (`BaseLLMAdapter`) (Pergunta 2)

#### Candidato B1: Fábrica Unificada com Injeção do `GerenciadorSQLiteWAL`, *Circuit Breaker* e Higiene HTTP RFC 9110
- **Base científica / normativa:** `[E7]`, `[E8]`, `[E9]`, `[E10]`, `[E17]`, `[E20]`, `[E21]`, `[E22]`.
- **Mecânica exata (máquina de estados e ciclo de descritores):**
  1. **Fábrica Única Compartilhada (`[E9]`, `[E10]`, `[E17]`):**
     - `MotherMind` e o entrypoint CLI passam a obter/injetar o adaptador LLM via fábrica única (`LLMFactory` ou função fábrica explícita) com modos selecionáveis: `"none"` (legado determinístico puro), `"epistemic"`, `"ollama"`, `"llamacpp"` e `"auto"` (ordem de preferência configurável com fallback determinístico sem mocks).
     - Todos os adaptadores instanciados pela fábrica compartilham **a mesma tríade de contexto** já ancorada no `GerenciadorSQLiteWAL` da `MotherMind`: `db_gateway`, `skill_registry`, `context_builder` e `training_pipeline`.
     - Em `Core/ollama_adapter.py`, `_auditar_em_sqlite` delega para `self.db_gateway.transacao_escrita()` sempre que `db_gateway` for fornecido, preservando o caminho `db_path` (preferencialmente via `GerenciadorSQLiteWAL` local curto ou conexão fechada com `PRAGMA busy_timeout`) apenas quando construído isoladamente sem gateway (preservando `tests/test_pet_and_ollama.py`).
  2. **Higiene Rigorosa de Descritores HTTP (`[E7]`, `[E8]`, `[E20]`, `[E21]`, `[E22]`):**
     - **Caminho `urllib`:** Todo `urlopen` entra em `with urllib.request.urlopen(...) as resp:`, e o bloco `except urllib.error.HTTPError as err:` captura e fecha explicitamente o stream subjacente (`with err:` / `err.close()` após ler o corpo limitado para diagnóstico), tratando códigos `4xx` sem retentativa automática (`[E7]`).
     - **Caminho `requests`:** Tanto o ping `GET /` quanto `POST /api/chat` devem executar dentro de `with requests.get(...) as resp:` / `with requests.post(...) as resp:` (ou sessão dedicada fechada no `close()`), garantindo leitura/fechamento determinístico do socket no pool `urllib3` em status `200`, `400` ou `500` (`[E22]`). Recomenda-se enviar/respeitar fechamento limpo quando ocorrer erro de protocolo (`[E7]`, `[E20]`).
  3. **Circuit Breaker Local (`[E9]`):**
     - Máquina de 3 estados por adaptador de daemon (`CLOSED`, `OPEN`, `HALF_OPEN`) protegida por `threading.Lock`:
       - `CLOSED`: encaminha ao endpoint; incrementa contador de falhas consecutivas em timeout/conexão recusada/HTTP `5xx` (e mantém contagem ou marca erro de configuração em `404` de modelo ausente). Ao atingir `limiar_falhas` (ex.: `3`), transiciona para `OPEN` gravando `abertura_monotonic_ns`.
       - `OPEN`: durante `janela_cooldown_s`, falha em tempo constante $O(1)$ (< 1 ms) retornando `FALLBACK_DETERMINISTICO` (`confianca_estimada=-1.0`, `erro_ou_fallback=True`) ou delegando ao próximo adaptador da cadeia (`LlamaCppAdapter` / `EpistemicPolicyAdapter`), sem disparar nova thread/socket.
       - `HALF_OPEN`: após `janela_cooldown_s`, permite uma requisição de prova; sucesso restaura `CLOSED`, falha reabre `OPEN`.
- **Pré-condições e pontos de falha conhecidos:**
  - `MotherMind` operando com `llm_adapter=None` deve continuar passando integralmente em `test_modo_legado_sem_adapter` (não forçar conexão de rede quando explicitamente desabilitado).
  - Threads de worker em `_executar_requisicao_threaded`: caso ocorra timeout em daemon lento além de `timeout_segundos`, garantir que o socket subjacente tenha `timeout` explícito para que a thread encerrante não permaneça bloqueada indefinidamente em `recv()`.
- **Trade-offs mensuráveis:** Elimina `ResourceWarning` de sockets em testes sob `-W error`; reduz latência de falha repetida em ambiente *air-gapped* de $N \times 2\text{–}60\text{ s}$ para $< 1\text{ ms}$ em estado `OPEN`; elimina contenção SQLite fora do gateway WAL.

#### Candidato B2 (Concorrente): Adaptadores Desacoplados com Conexão SQLite Própria e Sem *Circuit Breaker*
- **Base / Contra-evidência:** `[E7]`, `[E9]`, `[E17]`.
- **Mecânica & Falhas:** Manter `OllamaAdapter` criando `sqlite3.connect(self.db_path)` ad-hoc sem `GerenciadorSQLiteWAL`, instanciando manualmente `ContextBuilder`/`SkillRegistry` fora da `MotherMind` e testando TCP `localhost:11434` em cada inferência.
- **Pré-condições e pontos de falha:** Causa deriva de schema, risco de `SQLITE_BUSY` concorrente com a `MotherMind` e degradação severa de latência no Plano Lento quando o daemon Ollama está ausente ou sobrecarregado.

---

### Eixo III — Ciclo de Vida de Protótipos Históricos (`Skills/assimilador_externo.py`) (Pergunta 3)

#### Candidato C1: Reclassificação Formal como Sonda BIST de Canal MMU (Degrau 1) + Fachada Compatível PEP 387
- **Base científica / normativa:** `[E10]`, `[E11]`, `[E12]`, `[E13]`, `[E18]`, `[E19]`.
- **Mecânica exata:**
  1. **Definição Funcional Estrita (`[E10]`, `[E19]`):** `AssimiladorExterno` é formalizado como **Sonda BIST (*Built-In Self-Test*) de Viabilidade de Canal MMU $W \oplus X$** — responsável por validar, de forma não destrutiva ao fluxo de funções do alvo (`mov eax, 1; ret` em página isolada liberada ao término), se o processo permite `OpenProcess` + alocação `RW` + transição `RX` + `CreateRemoteThread` + `VirtualFreeEx`.
  2. **Consolidação de Código Duplicado (`[E11]`, `[E12]`):** A enumeração de processo (`localizar_pid` / `_localizar_pid_toolhelp` / `_processo_esta_vivo`) é unificada em helper compartilhado de resolução/descoberta (alinhado ao `IntelligenceGatherer` / `Core`), mantendo os métodos públicos de `AssimiladorExterno` como delegações finas para preservar retrocompatibilidade integral (`[E13]`, `tests/test_assimilacao_interprocesso.py`).
  3. **Integração Opcional no Boot / Subcomando Diagnóstico:** Pode ser acionada explicitamente pelo operador via subcomando de diagnóstico da CLI (ou método de autoverificação do chassi em alvo de laboratório), nunca substituindo os vetores `3A/3B/3C` no `VetorSelector`.
- **Pré-condições e pontos de falha conhecidos:**
  - **ACG (`ProcessDynamicCodePolicy`):** A sonda Degrau 1 falhará de forma legítima na transição `aplicar_wx` (comportamento diagnóstico esperado e informativo para o Escudo/Operador!).
  - **CFG (`ProcessControlFlowGuardPolicy`):** Como `DriverMMUBase.hot_swap_completo` atualmente não registra o endereço inicial na tabela CFG (`SetProcessValidCallTargets`), alvos com CFG ativo podem derrubar a thread remota da sonda caso não haja registro CFG opcional prévio (`[REQUER_POC_BANCADA]`).
- **Trade-offs mensuráveis:** Zero quebra de testes legados, eliminação de código duplicado de `Toolhelp32Snapshot`, e separação epistemologicamente honesta entre teste de canal (Degrau 1) e assimilação funcional (Degrau 3).

#### Candidato C2 (Concorrente): Deleção Imediata ou Promoção a Vetor de Fallback no `VetorSelector`
- **Base / Contra-evidência:** `[E13]`, `[E19]`.
- **Mecânica & Falhas:** Deletar o módulo quebra `tests/test_assimilacao_interprocesso.py` imediatamente; promovê-lo a vetor de fallback de assimilação viola a Regra 9 por não alterar a função-alvo (`decisao_firewall`).

---

### Eixo IV — Design de Entrypoint Único (`main.py`) & Reprodutibilidade (`README.md`) (Pergunta 4)

#### Candidato D1: Gateway CLI Único (`argparse` com Subcomandos Determinísticos, *Exit Codes* Portáveis e `README.md` Padrão ACM v1.1)
- **Base científica / normativa:** `[E9]`, `[E14]`, `[E15]`, `[E16]`, `[E17]`.
- **Mecânica exata (estrutura de subcomandos, exit codes e contratos):**
  1. **Gateway CLI (`main.py`) com Subcomandos Ortogonais (`[E9]`, `[E16]`):**
     - `recon`: Reconhecimento passivo de processo alvo (`IntelligenceGatherer` + `PythonProcessDetector` + status epigenético WAL `?mode=ro` + diagnóstico opcional de sonda BIST Degrau 1), sem mutar memória sem autorização explícita.
     - `operar` (ou `missao`): Execução completa da Tríade (`MotherMind.orquestrar_missao_triade`) com flags explícitas `--pid`, `--funcao`, `--perfil`, `--modo {red,blue}`, `--llm {auto,ollama,llamacpp,epistemic,none}`, `--modelo-gguf`, `--db`, `--hotl` (suporte interativo a `ABORT`/`STATUS`/`OVERRIDE`), `--json`.
     - `status`: Consulta *read-only* ao `GerenciadorSQLiteWAL` exibindo gerações, anticorpos epigenéticos, integridade SHA-256 de sinapses, histórico de autorecodificação AST e estatísticas do `SkillRegistry`/`TrainingPipeline`.
     - `meta`: Operações de ciclo de vida do Meta-Córtex e dataset (`seed`/`sync` de skills, estatísticas e exportação JSONL/Alpaca/ChatML, deliberação diagnóstica).
     - `demo-e2e` (ou preservação de execução local controlada): Substitui de forma honesta o antigo fluxo simulado, mantendo o boot determinístico do sistema e sinalizando claramente modos de laboratório.
  2. **Tabela Portável de *Exit Codes* (Windows 11 + POSIX `[E14]`):**
     - `0`: Operação/diagnóstico concluído com sucesso (`EXIT_SUCCESS`).
     - `1`: Falha operacional, erro de runtime/SO ou erro de inicialização capturado sem supressão (`EXIT_FAILURE`).
     - `2`: Erro de uso/sintaxe CLI (`argparse` padrão `[E14]`).
     - `3`: Veto determinístico *fail-closed* do `EscudoSimplexRTA` (ex.: ACG ativo, delírio sem consenso, $P(H \mid E) < 0.85$).
     - `4`: Alvo inválido/encerrado, PID inexistente ou permissão Win32 insuficiente (`ERROR_ACCESS_DENIED`).
  3. **Documentação Reprodutível (`README.md` `[E15]`):**
     - Inventário atualizado de arquitetura (`MotherMind`, `Yuki`, `Nythral`, `Core/escudo_simplex.py`, `Core/sqlite_gateway.py`, `Core/ciclo_operacional.py`, `Skills/`, `Spores/`, `Pet/`, `docs/pipeline/`).
     - Matriz exata de subcomandos `main.py`, variáveis/backends LLM suportados (Ollama loopback, GGUF offline, Epistemic determinístico), tabela de *exit codes* e comandos verificados para rodar a suíte real de testes (`python -m unittest discover -s tests -v`).
- **Pré-condições e pontos de falha conhecidos:**
  - Deve lidar com console Windows (`cp1252`) reconfigurando `stdout`/`stderr` para UTF-8 com guarda (`hasattr(sys.stdout, "reconfigure")`), evitando falhas de impressão de caracteres Unicode/acentuação.
  - Atalhos na raiz (`acompanhar_missao.py`, `setup_hivemind.py`, `setup_mothermind.py`, `treinar_assimilacao.py`, `validar_assimilacao_interativa.py`) não podem quebrar importações nem fluxos existentes se operadores ou testes os acionarem diretamente.
- **Trade-offs mensuráveis:** Substitui 5 pontos fragmentados por 1 gateway determinístico testável via subprocesso real; melhora auditabilidade e reprodutibilidade conforme critérios ACM v1.1.

#### Candidato D2 (Concorrente): Restauração do `main.py` Simulado Anterior ou Uso de Constantes `os.EX_*`
- **Base / Contra-evidência:** `[E12]`, `[E14]`, `[E15]`.
- **Mecânica & Falhas:** O `main.py` histórico (`HEAD:main.py`) rodava apenas um script sequencial fixo com `NoVirtual` sem CLI nem acesso ao `CicloOperacional` / `EscudoSimplexRTA`, deixando `acompanhar_missao.py` desconectado e contradizendo a arquitetura pós-`ADR-001`. Além disso, usar `os.EX_USAGE` ou `os.EX_UNAVAILABLE` quebra em runtime no Windows 11 (`AttributeError`).

---

## 4. Lacunas Epistêmicas e Contradições Encontradas

1. **Invariante de Cardinalidade em `SkillRegistry` ao Unificar `SKILLS_ASSIMILACAO`:**
   - Embora `tests/test_mothermind_meta_cortex.py#L49-L60` valide apenas `>= 1` por cada uma das 4 categorias fundacionais (`impasse`, `homeostase`, `bayesiano`, `estrategia`), não foi inspecionado neste ciclo todo o conjunto de scripts auxiliares (`curador_dataset.py`, `scripts/treinar_assimilacao.py`, `tests/test_integracao_mothermind.py`) para verificar se algum deles assume contagem total estrita igual a `4` na inicialização da `MotherMind`. Requer ancoragem exata pelo **Chat 3 (Filtro Cético)**.
2. **Interação entre `DriverMMUBase.hot_swap_completo` (`AssimiladorExterno`) e CFG (Control Flow Guard):**
   - Pela leitura de `Core/driver_mmu_base.py#L120-L181`, `hot_swap_completo` transiciona a página para `PAGE_EXECUTE_READ` e invoca `executar_remoto` (`CreateRemoteThread`) **sem** acionar `registrar_alvo_cfg` (`SetProcessValidCallTargets`). O comportamento real da sonda Degrau 1 em um processo Windows 11 x64 com CFG ativo (sem registro explícito do *start address*) não foi verificado empiricamente aqui (`[REQUER_POC_BANCADA]`).
3. **Reprodução Direta do `ResourceWarning` de `HTTPError 400` em `OllamaAdapter`:**
   - As fontes `[E8]` e `[E21]`/`[E22]` comprovam o mecanismo geral de retenção de stream/socket em `urllib.error.HTTPError` e `requests.Response`, mas não foi executada nesta etapa uma reprodução isolada em bancada com `-W error::ResourceWarning` contra endpoint loopback devolvendo `HTTP 400` no CPython `3.15.0` para capturar o stacktrace exato (`[REQUER_POC_BANCADA]`).
4. **Acesso Indireto a Textos Sob Paywall / Livros Impressos:**
   - Artigos em periódicos fechados (`[E1]`, `[E2]`, `[E3]`, `[E6]`, `[E10]`, `[E11]`, `[E12]`) e obras técnicas (`[E18]`, `[E19]`, `[E20]`) foram verificados via metadados bibliográficos oficiais, DOIs e documentação técnica confirmada nas buscas desta sessão; detalhes internos de páginas não acessíveis diretamente não foram inferidos.

---

## 5. Recomendação Preliminar de Entrada para o Filtro (Sem Decisão Final)

Com base estrita nas evidências Tier 1/2 e pistas Tier 3 levantadas, encaminha-se ao **Chat 3 (Filtro Cético & Ancorador de Código)** a seguinte pauta de validação e corte arquitetural:

1. **Candidatos melhor sustentados para adoção:**
   - **Eixo I — Candidato A1:** Manter separação A&A/BDI (`SkillRegistry` declarativo vs. `SkillBase` executável), ingerir `SKILLS_ASSIMILACAO` de forma idempotente preservando calibragens existentes, parametrizar `perfil` em `MotherMind.orquestrar_missao_triade` e substituir indexação posicional (`pesos[-1]`, `ativacoes[0]`) em `AdaptadorEspacoBicameral.projetar_yuki` por redução semântica via papéis de skills + checagem de dimensão `len(pesos) == len(skills)`.
   - **Eixo II — Candidato B1:** Unificar a fábrica `BaseLLMAdapter` sob compartilhamento de `GerenciadorSQLiteWAL`, `SkillRegistry`, `ContextBuilder` e `TrainingPipeline`, adicionar *Circuit Breaker* local (`CLOSED/OPEN/HALF-OPEN`) sem retry cego em `4xx` (RFC 9110) e fechar explicitamente `HTTPError`/`requests.Response` em todos os caminhos de erro.
   - **Eixo III — Candidato C1:** Consolidar `AssimiladorExterno` como **Sonda BIST de Canal MMU Degrau 1** compartilhando resolução de PID com `Core/` e preservando interface retrocompatível (PEP 387) exigida por `tests/test_assimilacao_interprocesso.py`.
   - **Eixo IV — Candidato D1:** Construir `main.py` como CLI unificada por subcomandos determinísticos (`argparse`), *exit codes* portáveis sem dependência de `os.EX_*` Unix-only, e atualizar `README.md` aos critérios ACM v1.1 (`Functional`/`Reusable`).

2. **Verificações Obrigatórias a Exigir no Filtro (Chat 3) e Spec (Chat 4):**
   - Auditar todas as ocorrências de `SkillRegistry`, `SKILLS_ASSIMILACAO` e `skill_registry` em `tests/` e `scripts/` para confirmar zero regressão de seed/contagem.
   - Auditar todos os perfis em `HemisferioNythral.montar_skill` (`batedor`, `engenheiro_binario`, `operador_ssh`, `operador_web`, `cacador_ctf`, `especialista_multissuperficie`, `assimilador`) contra `AdaptadorEspacoBicameral.projetar_yuki` e `ModoOperacaoSpore` (Red vs. Blue).
   - Exigir PoC de bancada com `warnings.simplefilter("error", ResourceWarning)` exercitando `OllamaAdapter` (via `requests` e via `urllib` fallback) contra servidor loopback retornando `HTTP 400` e `HTTP 500`, e validar execução real via subprocesso de `main.py` retornando os códigos de saída esperados.
