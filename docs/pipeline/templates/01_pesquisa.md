---
cycle_id: "<YYYY-MM-DD>_<slug>"
stage: "01_pesquisa"
author_role: "Chat 2 - Pesquisador Científico"
status: "READY_FOR_FILTER" # READY_FOR_FILTER | BLOCKED_SOURCES
based_on:
  - "00_briefing.md"
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - ".ufu_project_rules.md"
  - "AGENTS.md"
  - "../.agents/skills/<skill_consultada>/SKILL.md"
updated_at: "<YYYY-MM-DDTHH:MM:SS>"
---

# Dossiê de Pesquisa Científica — `<Título do Ciclo>`

## 1. Resumo Executivo das Respostas às Perguntas do Briefing
<Respostas diretas às perguntas de `00_briefing.md`, indicando explicitamente o que possui consenso Tier 1/2 e o que permanece em aberto ou contraditório.>

## 2. Corpus de Evidências (Classificação Obrigatória por Tier)
| ID | Referência Exata (Autor, Ano, Título, Venue/RFC/Manual, URL/DOI) | Tier (1 \| 2 \| 3) | Fato Técnico Extraído (Verificável) | Limitação / Premissa de Versão |
| :--- | :--- | :--- | :--- | :--- |
| `[E1]` | | | | |

> **Regra de Integridade:** Fontes de Tier 0 (fóruns genéricos, blogs sem referência primária) são proibidas. Fontes Tier 3 devem trazer explicitamente o rótulo `[REQUER_POC_BANCADA]`.

## 3. Análise Técnica dos Mecanismos Candidatos

### Candidato A: `<Nome do Mecanismo>`
- **Base científica / normativa:** `[E1]`, `[E2]`
- **Mecânica exata no hardware / SO / protocolo:** <Estruturas de dados, syscalls, offsets, transições de estado, complexidade — sem código pronto de produção (Regra 12).>
- **Pré-condições e pontos de falha conhecidos:** <ASLR, CFG, ACG, WOW64, corrida, etc.>
- **Trade-offs mensuráveis:** <Latência, superfície de detecção, portabilidade de runtime.>

### Candidato B: `<Nome do Mecanismo>`
<Mesma estrutura comparativa.>

## 4. Lacunas Epistêmicas e Contradições Encontradas
- <O que NÃO foi possível comprovar com segurança nas fontes acessíveis — proibido preencher lacunas por inferência não declarada.>

## 5. Recomendação Preliminar de Entrada para o Filtro (Sem Decisão Final)
<Apontar qual candidato parece melhor sustentado por evidências Tier 1/2 e quais testes empíricos o Filtro/Arquiteto devem exigir.>
