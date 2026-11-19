# Protocolo do Barramento Multiagente — Projeto HIVEMIND (FACOM / UFU)

**Versão:** 1.1  
**Escopo:** Orquestração via artefatos versionados em `docs/pipeline/` (zero `Ctrl+C / Ctrl+V` entre chats pinados)  
**Fontes Normativas Obrigatórias:**
- Regras da UFU (1–14): `.ufu_project_rules.md` (na raiz do repositório e na raiz do workspace)
- Bases Homologadas & Air-Gap Local: `AGENTS.md` (na raiz do workspace)

---

## 1. Topologia dos 7 Chats Pinados (Malha Fechada + Guardião Git Local)

O fluxo opera em **6 cadeiras de engenharia/auditoria** protegidas pela **Cadeira 7 (Guardião de Versionamento Local Air-Gapped)** nos pontos de entrada e saída de implementação:

| Cadeira | Papel | Lê (Obrigatório) | Escreve (Contrato) | Transição de Saída |
| :--- | :--- | :--- | :--- | :--- |
| **Chat 1** | **Co-PI & Arquiteto Holístico** | Estado do repo + `ADR_LOG.md` + (se retorno) `04_implementacao.md` / `05_auditoria.md` | `00_briefing.md` | `READY_FOR_RESEARCH` → Chat 2 |
| **Chat 2** | **Pesquisador Científico** | `PROTOCOLO.md`, `ADR_LOG.md`, `00_briefing.md` | `01_pesquisa.md` | `READY_FOR_FILTER` → Chat 3 (ou `BLOCKED_SOURCES` → Chat 1) |
| **Chat 3** | **Filtro Cético & Ancorador de Código** | `00_briefing.md`, `01_pesquisa.md` + código real afetado no repo | `02_filtro.md` (+ `ADR_LOG.md` se rejeitar) | `VIABLE` → Chat 4 \| `PARTIAL` → Chat 4 \| `REJECTED` → Encerra ciclo (registra ADR negativo) |
| **Chat 4** | **Arquiteto de Rota & Especificação** | `00_briefing.md`, `01_pesquisa.md`, `02_filtro.md` + código real afetado | `03_spec_dag.md` | `SPEC_FROZEN` → Chat 7 (snapshot) → Chat 5 \| `NEED_RESEARCH` → Chat 2 \| `BLOCKED_ARCH` → Chat 1 |
| **Chat 5** | **Programador Cirúrgico** | `03_spec_dag.md` + código real alvo (e `05_auditoria.md` se correção) | Código-fonte/testes reais + `04_implementacao.md` | `READY_FOR_AUDIT` → Chat 6 \| `BLOCKED_DIAGNOSTICO` → Chat 1 (Modo 2) |
| **Chat 6** | **Auditor Adversarial & Escriba** | `00_briefing.md`, `02_filtro.md`, `03_spec_dag.md`, `04_implementacao.md` + diff/código real | `05_auditoria.md` + entrada final em `ADR_LOG.md` | `APPROVED` → Chat 7 (selagem local) \| `CHANGES_REQUIRED` → Chat 5 \| `SPEC_FLAW` → Chat 1 / Chat 4 |
| **Chat 7** | **Guardião Git Local & Rollback** | `PROTOCOLO.md`, `AGENTS.md`, `git status` + estado do ciclo (`03_spec_dag.md` / `05_auditoria.md`) | Branches/tags/commits **exclusivamente locais** (zero remotes) | **Pré-Chat 5:** cria `checkpoint/pre-<ciclo>` + branch `ciclo/<ciclo>` → Chat 5<br>**Pós-Chat 6 (`APPROVED`):** selagem em `work/ufu-development` + `milestone/<ciclo>`<br>**Rollback:** restaura código preservando `ADR_LOG.md` |

> **Regra de Air-Gap de Repositório:** Este repositório possui trava local em `.git/hooks/pre-push` e proibição normativa de `git push`, `git remote add` e uso de `gh` para envio externo. Todo versionamento existe exclusivamente para **controle histórico e rollback seguro no PC local**.

---

## 2. Invariantes Inegociáveis (Zero Compromissos)

1. **Proibição Absoluta de Mocks, Teatro e `if/else` Fingindo ser IA (Regra 1 + Adendo + Regra 7 + Regra 9):**
   - Nenhuma camada de produção ou teste pode recorrer a mocks, stubs dissimulados, *monkeypatching* silencioso ou retornos cosméticos para forçar passagem de testes.
   - É terminantemente proibido usar "fallbacks determinísticos/simbólicos" (`CORTEX_SIMBOLICO_CAUSAL_NATIVO`, `ModoBackendLLM.LEGADO` silencioso) ou listas estáticas de `if/else` / verbos para fingir cognição quando o modelo de IA não está ativo. O HIVEMIND exige o motor de IA ativo no boot (com *fail-fast* e aviso claro ao operador caso o modelo/Ollama esteja offline) e usa o LLM real para interpretar intenção, selecionar ferramentas e planejar execuções multi-passo.
   - Se uma chamada de SO, alinhamento x64, hook de EDR, alocação, motor LLM ou runtime real quebrar: **preserve o erro/dump bruto**, marque `status: BLOCKED_DIAGNOSTICO` em `04_implementacao.md` e devolva o controle imediato ao **Chat 1 (Co-PI)** e ao pesquisador humano.
2. **Prontidão para o Mundo Real (Regra 14):**
   - Toda decisão, pesquisa, especificação e teste deve presumir ambiente hostil autêntico: ASLR ativo, W^X / ACG, CFG, hooks inline em `ntdll`, telemetria ETW, concorrência agressiva, handles inválidos e encerramento abrupto de processos.
3. **Harmonia entre Regras 11, 12 e 13:**
   - **Chats 1 a 4 (Concepção, Filtro e Spec — Regra 12 & 13):** Nunca geram código pronto de produção disfarçado de pesquisa ou especificação. Especificam contratos, layouts de memória em bytes, máquinas de estado, invariantes matemáticos, pontos de falha e assinaturas formais para que a lógica seja auditada antes da escrita.
   - **Chat 5 (Programador — Regra 11 & 13):** Após a especificação congelada (`SPEC_FROZEN`), apresenta análise preliminar de riscos (Regra 13) e entrega **código 100% integral** — zero `TODO`, zero `pass` vazio, zero `// adicione a lógica aqui`.
4. **Anti-Alucinação Epistêmica (Regra 4):**
   - Nenhum agente pode citar caminho de arquivo, símbolo, endereço, flag, syscall, API ou resultado de comando que não tenha lido ou executado diretamente nesta sessão.
   - Se uma busca externa ou leitura falhar, reportar a lacuna explicitamente em vez de preencher com suposições plausíveis.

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
1. **Descoberta seletiva:** Antes de executar um ciclo, cada cadeira lista/filtra apenas os nomes relevantes ao domínio da tarefa (ex.: Linux, async Python, POSIX shell, pentest/recon, segurança, testes, git) e lê o `SKILL.md` de **1 a 3 skills mais aderentes** — jamais carregue dezenas de skills de uma vez.
2. **Precedência Normativa:** `.ufu_project_rules.md` (14 Regras) e `AGENTS.md` (Zero Mocks + Air-Gap Git) prevalecem sobre qualquer instrução genérica de uma skill. Skills como `git-pushing` são **terminantemente proibidas**, e qualquer exemplo de teste usando mocks em alguma skill deve ser adaptado para execução real sem mocks (Regra 1).
3. **Referência curada por cadeira (ponto de partida verificado):**
   - **Chat 1 (Co-PI):** `using-agent-skills`, `deep-research-framework`, `architecture`, `anti-sycophancy`, `phase-gated-debugging`
   - **Chat 2 (Pesquisador):** `deep-research`, `efficient-web-research`, `architecture-patterns`, `async-python-patterns`, `linux-hardening`, `pentest-tools`, `web2-recon`, `ssh-penetration-testing` *(sempre checando contra Tier 1–3)*
   - **Chat 3 (Filtro Cético):** `falsify`, `anti-sycophancy`, `architecture-review`, `security-and-hardening`, `linux-troubleshooting`
   - **Chat 4 (Arquiteto):** `spec-driven-development`, `architecture-decision-records`, `error-handling-patterns`, `database-design`, `python-patterns`, `async-python-patterns`, `posix-shell-pro`, `windows-shell-reliability`
   - **Chat 5 (Programador):** `python-pro`, `python-testing-patterns`, `test-driven-development`, `bash-defensive-patterns`, `powershell-windows`, `systematic-debugging`, `logic-locate`
   - **Chat 6 (Auditor):** `find-bugs`, `differential-review`, `logic-diff`, `verification-before-completion`, `falsify`, `security-and-hardening`
   - **Chat 7 (Guardião Git Local):** `git-workflow-and-versioning`, `git-commit-message`, `git-hooks-automation`, `resolving-merge-conflicts` *(proibida `git-pushing`)*
