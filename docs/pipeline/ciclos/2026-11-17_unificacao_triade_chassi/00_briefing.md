---
cycle_id: "2026-11-17_unificacao_triade_chassi"
stage: "00_briefing"
author_role: "Chat 1 - Co-PI & Arquiteto Holístico"
status: "READY_FOR_RESEARCH"
based_on:
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - "mother.py"
  - "yuki_e_nythral.py"
  - "Spores/spore_chassis.py"
  - "Spores/spore_base.py"
  - "Core/ciclo_operacional.py"
updated_at: "2026-11-17T19:15:00-03:00"
---

# Briefing de Pesquisa & Arquitetura — Unificação da Tríade (`MotherMind + Yuki + Nythral`), `SporeChassis` Polimórfico e Trava Bayesiana Supervisionada

## 1. Problema e Objetivo Técnico (Sem Metáfora Vazia)
O repositório atual possui `116/116` testes unitários/E2E passando em ilhas isoladas, mas a espinha dorsal operacional do HIVEMIND está partida em **dois fluxos paralelos desconexos**:

1. **Fluxo Triádico / Simulado (`mother.py` + `yuki_e_nythral.py` + `Spores/spore_chassis.py`):** `MotherMind` supervisiona `HemisferioYuki` e `HemisferioNythral` apenas quando ambos são injetados manualmente em métodos como `orquestrar_rede_de_colonias()`, operando sobre nós simulados (`NoVirtual`), curando delírios sinápticos *post-facto* após a rodada.
2. **Fluxo Operacional Real (`mother.py#L2052-L2124` + `Core/ciclo_operacional.py`):** `MotherMind.inicializar_ciclo_operacional()` e `assimilar_alvo()` acionam diretamente o `CicloOperacional` (Degraus 3A/3B/3C contra processos reais) **ignorando `HemisferioYuki`, `HemisferioNythral` e `SporeChassis`**, e suprimindo falhas de inicialização via `except Exception: pass` (violação direta da Regra 7).

**Objetivo do Ciclo 001:** Projetar a **arquitetura unificada da fábrica central** em que:
- A `MotherMind` governa formalmente ambos os hemisférios (`Yuki` analítico/Yin e `Nythral` tático/Yang) sem deixá-los operar sem supervisão;
- Qualquer proposta de ação, mutação ou seleção de vetor vinda de `Yuki`, `Nythral` ou camada LLM passa por uma **trava Bayesiana e de consistência epistêmica determinística antes do despacho**, cortando alucinações ou delírios imediatamente;
- O `SporeChassis` polimórfico atua como unidade unificada capaz de receber loadouts **ofensivos/emulação (Red)** ou **defensivos/contenção-reversão (Blue)**, conectando a camada cognitiva ao `Core/ciclo_operacional.py` real sem quebrar invariantes nem introduzir latência de LLM no plano rápido de execução.

## 2. Hipótese Central & Critério de Refutação (Falsificacionismo)
- **Hipótese:** Se unificarmos `MotherMind`, `HemisferioYuki` e `HemisferioNythral` sob uma arquitetura de **Supervisão em Dois Planos de Tempo (*Slow Governance vs. Fast Reflex*) com Veto Bayesiano Pré-Despacho ($P(H \mid E) \ge 0.85$)** acoplada ao `CicloOperacional` via `SporeChassis` e tratamento explícito de erros (zero `except Exception: pass`), então:
  1. Divergências ou alucinações induzidas em qualquer hemisfério (ex.: peso excitatório espúrio, sugestão de vetor incompatível com ACG/CFG ou falha de consenso entre hemisférios) serão bloqueadas **antes** da execução inter-processo real (`fail-closed`);
  2. O plano rápido (`CicloOperacional` / `SporeChassis`) manterá execução determinística sem bloquear esperando inferência LLM;
  3. Toda a suíte existente (`116` testes reais) permanecerá verde, acrescida de novos testes E2E reais exercitando o fluxo unificado ponta a ponta sem mocks.
- **O que refuta esta hipótese:**
  1. Acoplamento criar condição de corrida em `sqlite3` (WAL) ou vazamento de recursos entre threads paralelas de `Nythral` e `CicloOperacional`;
  2. Um hemisfério conseguir despachar ação ativa ou mutar estado crítico contornando o veto bayesiano/supervisão da `MotherMind`;
  3. Qualquer degradação estrutural que exija mocks, stubs artificiais ou supressão de exceções para manter os testes passando.

## 3. Escopo Real no Código Atual (Âncoras de Repositório)
- **Módulos diretamente relacionados (caminhos exatos):**
  - `mother.py` (`MotherMind`, `supervisionar_e_curar_yuki` L373–438, `orquestrar_rede_de_colonias` L538–590, `avaliar_evidencias_bayesianas_assistida` L1922–1946, `inicializar_ciclo_operacional` L2052–2102, `assimilar_alvo` L2105–2124)
  - `yuki_e_nythral.py` (`HemisferioYuki`, `HemisferioNythral`)
  - `Spores/spore_chassis.py` (`SporeChassis`) e `Spores/spore_base.py` (`SporeBase`, `LIMIAR_BAYESIANO_ACAO = 0.85`)
  - `Core/ciclo_operacional.py` (`CicloOperacional`, `ResultadoMissao`), `Core/vetor_selector.py` (`VetorSelector`), `Core/epigenetica_updater.py` (`EpigeneticaUpdater`)
  - `Skills/skill_base.py`, `Skills/catalogo_skills.py`, `Skills/assimilador_nativo.py`, `Skills/assimilador_python.py`
- **Alvos de execução e ambiente real (Regra 14):**
  - SO / Arquitetura / Runtime: Windows x64, CPython 3.15 (`python315.dll`), processos reais (`laboratorio/vitima_sem_simbolos.exe`, processos Python vivos), `sqlite3` WAL em disco.
  - Fronteiras críticas: concorrência multi-thread, consistência de conexões `sqlite3` entre threads, invariantes $W \oplus X$ / CFG / ACG já validados, ausência de latência bloqueante de LLM no loop crítico.

## 4. Perguntas Formais para o Pesquisador Científico (Chat 2)
1. **Arbitragem Bicameral & Veto Bayesiano Formal:** Quais modelos na literatura revisada por pares (ex.: *Simplex Architecture / Runtime Assurance*, *Supervisory Control* em sistemas multiagente, *Sequential Probability Ratio Test / SPRT* de Wald e atualização Bayesiana sequencial sob incerteza) fundamentam um supervisor central (`MotherMind`) arbitrando dois subagentes heterogêneos (`Yuki` analítico vs. `Nythral` tático) com veto determinístico pré-execução quando $P(H \mid E)$ ou o grau de divergência entre hemisférios viola o limiar seguro?
2. **Separação de Planos de Tempo e Composição Polimórfica Red/Blue:** Como arquiteturas de microkernel / sistemas adaptativos seguros separam o plano de controle lento (governança, análise AST/LLM, persistência) do plano reflexivo rápido (execução de `SporeChassis` e `CicloOperacional` em memória/rede), garantindo despacho polimórfico de papéis ofensivos (DSU) e defensivos (contenção/reversão atômica) sem corrida TOCTOU nem bloqueio de thread crítica?
3. **Imunidade Epigenética sem Envenenamento de Crença (*Belief Poisoning*):** Quais critérios matemáticos/estatísticos (ex.: decaimento ponderado, limite de influência por episódio, separação entre falha transitória de runtime vs. ameaça hostil confirmada) impedem que um delírio pontual de um hemisfério ou uma falha local de permissão contamine permanentemente a tabela compartilhada de anticorpos epigenéticos entre `MotherMind` e `EpigeneticaUpdater`?
4. **Concorrência `sqlite3` WAL e Segurança de Recursos no CPython 3.12–3.15+:** Quais restrições documentadas na especificação oficial do CPython e SQLite (acesso multi-thread a conexões SQLite, `check_same_thread`, bloqueios WAL, tratamento explícito de falhas de inicialização de drivers nativos) precisam governar a unificação para evitar corrupção de estado ou supressão silenciosa de erros?

## 5. Restrições Inegociáveis
- Aplicar estritamente a **Hierarquia de Evidências (Tiers 1–3)** de `docs/pipeline/PROTOCOLO.md` (proibido Tier 0 / fóruns genéricos sem verificação).
- Respeitar integralmente as 14 Regras de `.ufu_project_rules.md` (zero mocks, zero código pronto de produção em `01_pesquisa.md` — Regra 12).
- **Foco estrito (O que NÃO investigar neste ciclo):** NÃO incluir neste ciclo a integração da matemática micelial de grafos (Tero-Nakagaki/Fiedler/Kuramoto — reservada para ciclo posterior), NÃO incluir desenvolvimento de driver Ring 0/KMDF/eBPF, e NÃO expandir o `Pet/` desktop. O foco único deste ciclo é **consolidar a fábrica central unificada em Python/Ring 3**.
