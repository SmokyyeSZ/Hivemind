# Protocolo de Engenharia Multiagente — Projeto HIVEMIND (FACOM / UFU)

**Versão:** 2.0 (Fluxo Enxuto + Fiscalização Mecânica)  
**Escopo:** Coordenação ágil com máximo rigor técnico em `docs/pipeline/`  
**Fontes Normativas Obrigatórias:**
- Regras da UFU (1–14): `.ufu_project_rules.md` (fonte canônica na raiz do repositório Git)
- Diretrizes do Ambiente, Fail-Fast IA & Air-Gap Local: `AGENTS.md` (na raiz do workspace)

---

## 1. Fluxo Padrão Enxuto em 3 Estágios (Substitui o Ping-Pong Manual de 7 Chats)

Para evitar que o operador humano perca tempo copiando comandos manualmente entre 7 janelas, o barramento opera por padrão em **3 estágios objetivos** (usando subagentes internos quando houver paralelismo ou pesquisa extensa):

| Estágio | Papel | Responsabilidade & Artefatos | Portão de Saída |
| :--- | :--- | :--- | :--- |
| **1. Alinhamento & Contrato** | **Co-PI / Arquiteto** (`Chat 1`) | Antes de iniciar o ciclo, recomenda explicitamente ao operador quais comandos `/` do Antigravity usar nessa etapa (`/grill-me`, `/plan`, `/teamwork`, `/boost`, etc.) e o porquê. Em seguida, pesquisa fontes Tier 1–2, inspeciona o código real impactado (com critério cético para evitar metáforas e regressões) e grava contrato enxuto em `docs/pipeline/ciclos/<ciclo>/00_briefing.md` (ou `03_spec_dag.md` quando houver DAG complexo). | Contrato fechado + decisões abertas resolvidas com o operador (ex.: via `/grill-me`). |
| **2. Execução & Auto-Auditoria** | **Engenheiro Cirúrgico** (único executor + revisão adversarial) | Garante checkpoint Git local antes de editar, implementa código integral (`Regra 11`), cria testes reais zero-mocks (`Regra 1`), executa uma **segunda passada adversarial** sobre o próprio `git diff` + suíte completa (`-W error::ResourceWarning`) + `tests.test_auditoria_forense_zero_mocks_global`, e grava resumo objetivo em `04_implementacao.md` / `05_auditoria.md` (apenas se ciclo multi-fase) ou diretamente no fechamento do ciclo. | Todos os testes reais e `9/9` travas AST/Token aprovados (`0` falhas, `0 ResourceWarning`). *(Se travar em barreira real: `BLOCKED_DIAGNOSTICO` sem mocks).* |
| **3. Selagem Local & Bancada** | **Guardião Git Local / Validação Real** | Confirma ausência de arquivos temporários/órfãos, registra entrada em `docs/pipeline/ADR_LOG.md`, consolida commit e tag **exclusivamente locais** em `work/ufu-development` e prepara o teste real na bancada (incluindo prompt vivo no Ollama ativo). | Commit/tag local selado (`git push`/`remote`/`gh` **terminantemente proibidos**). |

> **Modo Completo Legado (Multi-Chat 1–7):** Permanece suportado apenas quando o operador pedir explicitamente máxima segregação (ex.: alterações críticas de kernel, MMU Win64 ou drivers de baixo nível), preservando compatibilidade com os ciclos `00_briefing.md` .. `05_auditoria.md` já gravados em `docs/pipeline/ciclos/`.

> **Regra de Air-Gap de Repositório:** Este repositório possui trava local em `.git/hooks/pre-push` e proibição normativa de `git push`, `git remote add` e uso de `gh` para envio externo. Todo versionamento existe exclusivamente para **controle histórico e rollback seguro no PC local**.

---

## 2. Invariantes Inegociáveis (Zero Compromissos)

1. **Proibição Absoluta de Mocks, Teatro, `except: pass` e `if/else` Fingindo ser IA (Regra 1 + Adendo + Regra 7 + Regra 9 + Regra 11):**
   - Nenhuma camada de produção ou teste pode recorrer a mocks, stubs dissimulados, *monkeypatching* silencioso, `# TODO`/`# FIXME` ou retornos cosméticos para forçar passagem de testes.
   - É terminantemente proibido usar "fallbacks determinísticos/simbólicos" (`CORTEX_SIMBOLICO_CAUSAL_NATIVO`, `ModoBackendLLM.LEGADO` silencioso em comandos interativos) ou listas estáticas de `if/else` / verbos (`_VERBOS_ACAO_ATIVA`) para fingir cognição quando o modelo de IA não está ativo. O HIVEMIND exige o motor de IA ativo no boot (com *fail-fast* `codigo 4` e aviso claro ao operador caso o modelo/Ollama esteja offline) e usa o LLM real para interpretar intenção, selecionar ferramentas e planejar execuções multi-passo.
   - **Fiscalização Mecânica Obrigatória (Trava Anti-Relaxamento):** Todo agente que implementar ou auditar código é **obrigado** a executar `python -X faulthandler -W error::ResourceWarning -u -m unittest tests.test_auditoria_forense_zero_mocks_global -v`. Esse scanner AST/Token global (`9` exames) falha automaticamente se detectar qualquer import/classe de mock, *monkeypatching* de `find_spec`, teste sem asserção, token de IA simbólica (`CORTEX_SIMBOLICO_CAUSAL_NATIVO`, `_VERBOS_ACAO_ATIVA`), `except ...: pass` nos módulos centrais, `# TODO`/`# FIXME` em código de produção, literal fixo `/tmp` nos módulos centrais ou artefato de estágio sem frontmatter YAML válido. Nenhum ciclo pode ser aprovado se essa suíte falhar.
   - Se uma chamada de SO, alinhamento x64, hook de EDR, alocação, motor LLM ou runtime real quebrar: **preserve o erro/dump bruto**, marque `status: BLOCKED_DIAGNOSTICO` e devolva o controle imediato ao Co-PI e ao operador humano.
2. **Prontidão para o Mundo Real (Regra 14):**
   - Toda decisão, especificação e teste deve presumir ambiente hostil autêntico: ASLR ativo, W^X / ACG, CFG, hooks inline em `ntdll`, telemetria ETW, Arch Linux Hardened, concorrência agressiva, handles inválidos e encerramento abrupto de processos.
3. **Harmonia entre Regras 11, 12 e 13:**
   - **Antes de codar (Contrato — Regra 12 & 13):** Define assinaturas, invariantes, pontos de falha e plano de testes reais antes de alterar múltiplos módulos.
   - **Execução (Regra 11 & 13):** Entrega **código 100% integral** — zero `# TODO`, zero `# FIXME`, zero `pass` vazio — e executa revisão adversarial + testes reais pós-edição.
4. **Anti-Alucinação Epistêmica (Regra 4):**
   - Nenhum agente pode citar caminho de arquivo, símbolo, endereço, flag, syscall, API ou resultado de comando que não tenha lido ou executado diretamente nesta sessão.
   - Se uma busca externa ou leitura falhar, reportar a lacuna explicitamente em vez de preencher com suposições plausíveis.
5. **Arquitetura Evolutiva & Dados-Como-Código — Zero Engessamento (Regra 5 / ADR-032):**
   - O núcleo em Python (`Core/*.py`) funciona exclusivamente como motor determinístico e genérico (executor HTTP/sessão, comparador diferencial de respostas, validador de esquema e gravador de evidências SHA-256), proibindo lógica de verificação específica *hardcoded* no código-fonte.
   - Todas as definições de sondas e verificações residem em receitas declarativas externas (JSON em `Core/sondas_declarativas/*.json`) gerenciadas e pontuadas pela Nythral.
   - A evolução autônoma ocorre exclusivamente na camada de receitas/templates externos (sintetizados via Ollama local e validados por esquema) e nos pesos da Tríade ML, mantendo o código-fonte do motor central imutável durante as missões.

---

## 3. Hierarquia Estrita de Evidências (Evidence Tiering)

Fóruns abertos genéricos **não constituem consenso científico nem evidência técnica suficiente**. Toda afirmação técnica em `01_pesquisa.md`, `02_filtro.md` e `03_spec_dag.md` deve declarar explicitamente seu nível de evidência:

* **Tier 1 — Autoridade Primária & Consenso Científico:**
  - Artigos revisados por pares (IEEE S&P, USENIX Security, ACM CCS, NDSS, OSDI, SOSP, PLDI, USENIX ATC, ACSAC, RAID e periódicos indexados).
  - Teses, dissertações e relatórios técnicos universitários verificáveis (FACOM/UFU, ETH, MIT, CMU, etc.).
  - Padrões e especificações formais: RFCs (IETF), NIST SPs, MITRE ATT&CK, Intel SDM, AMD64 APM, Microsoft Learn / WDK / ABI x64 docs, CPython PEPs & C-API Reference, man-pages POSIX/Linux kernel docs.
* **Tier 2 — Fontes Técnicas Homologadas do Projeto (`AGENTS.md` e Regra 10):**
  - Obras canônicas: *Attacking Network Protocols* (Forshaw), *Practical Malware Analysis* (Sikorski & Honig), *Black Hat Python* (Seitz & Arnold), Hicks (*DSU*), Adamatzky / Tero / Fricker (*Mycelial Computing*).
  - Repositórios/enciclopédias homologadas: Malpedia (Fraunhofer FKIE), VX-Underground, PayloadsAllTheThings, Awesome Malware Analysis, theZoo, RevShells.
* **Tier 3 — Pista Empírica (Proibida como Autoridade Isolada):**
  - Bug trackers oficiais (CPython/LLVM/GCC/Wine), listas técnicas especializadas (LKML, OSR NTDEV) ou engenharia reversa comunitária documentada.
  - **Regra de admissão:** só pode entrar no design se for **corroborada por Tier 1/2** OU marcada como **hipótese pendente de PoC empírica em bancada** antes do congelamento da spec.
* **Tier 0 / Rejeitado (Proibido como Fundamentação):**
  - Blogs sem fonte primária, respostas anônimas de fóruns genéricos, tutoriais de IA reciclados ou snippets sem verificação de versão/ABI/SO.

---

## 4. Ciclo de Vida no Disco

Cada nova frente de trabalho cria um único diretório em:

`docs/pipeline/ciclos/<YYYY-MM-DD>_<slug-curto>/`

Ordem estrita dos artefatos dentro do ciclo:
1. `00_briefing.md`
2. `01_pesquisa.md`
3. `02_filtro.md`
4. `03_spec_dag.md`
5. `04_implementacao.md`
6. `05_auditoria.md`

Todo arquivo do ciclo **deve iniciar com um bloco YAML frontmatter** identificando `cycle_id`, `stage`, `author_role`, `status`, `based_on` (caminhos exatos lidos) e `updated_at`, impedindo descompasso de versão entre chats.

---

## 5. Uso Direcionado da Biblioteca Local de Skills (`2.874` Skills)

O workspace raiz mantém uma biblioteca especializada de **2.874 skills** em:
- Caminho a partir de `Estudos/Hivemind/`: `../.agents/skills/<nome>/SKILL.md`
- Caminho absoluto Windows: `c:\Users\FoolishWeaverr\Desktop\Estudos\.agents\skills\<nome>\SKILL.md`

**Protocolo obrigatório de economia de contexto e precedência:**
1. **Descoberta seletiva:** Antes de executar um ciclo, o agente filtra apenas os nomes pertinentes ao domínio e lê o `SKILL.md` de **1 a 3 skills mais aderentes** — jamais carregue dezenas de skills de uma vez.
2. **Precedência Normativa:** `.ufu_project_rules.md` (14 Regras) e `AGENTS.md` (Zero Mocks, Fail-Fast IA & Air-Gap Git) prevalecem sobre qualquer instrução genérica de skill. Skills como `git-pushing` são **terminantemente proibidas**, e qualquer exemplo com mocks deve ser convertido em teste real (Regra 1).
3. **Referência curada por Estágio (e equivalência nos 7 chats legados):**
   - **Estágio 1 — Alinhamento & Contrato (Arquiteto / Pesquisa / Filtro):** `using-agent-skills`, `deep-research`, `architecture-patterns`, `falsify`, `anti-sycophancy`, `spec-driven-development`, `linux-hardening`, `pentest-tools`, `ssh-penetration-testing` *(sempre checando Tier 1–3)*.
   - **Estágio 2 — Execução & Auto-Auditoria (Código + Revisão Adversarial):** `python-pro`, `python-testing-patterns`, `test-driven-development`, `bash-defensive-patterns`, `powershell-windows`, `find-bugs`, `differential-review`, `verification-before-completion`, `security-and-hardening`.
   - **Estágio 3 — Selagem Git Local (`Chat 7`):** `git-workflow-and-versioning`, `git-commit-message`, `git-hooks-automation`, `resolving-merge-conflicts` *(proibida `git-pushing`)*.
