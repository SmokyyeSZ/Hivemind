---
cycle_id: "<YYYY-MM-DD>_<slug>"
stage: "00_briefing"
author_role: "Chat 1 - Co-PI & Arquiteto Holístico"
status: "READY_FOR_RESEARCH" # DRAFT | READY_FOR_RESEARCH | DIAGNOSTIC_REOPENED
based_on:
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
updated_at: "<YYYY-MM-DDTHH:MM:SS>"
---

# Briefing de Pesquisa & Arquitetura — `<Título do Ciclo>`

## 1. Problema e Objetivo Técnico (Sem Metáfora Vazia)
<Descrição precisa do problema de sistemas/redes/segurança que este ciclo resolve no HIVEMIND.>

## 2. Hipótese Central & Critério de Refutação (Falsificacionismo)
- **Hipótese:** <Se adotarmos mecanismo X sobre invariante Y, obteremos propriedade mensurável Z.>
- **O que refuta esta hipótese:** <Condição empírica ou restrição de SO/hardware que invalida a abordagem.>

## 3. Escopo Real no Código Atual (Âncoras de Repositório)
- **Módulos diretamente relacionados (caminhos exatos):**
  - `<caminho/arquivo.py>`
- **Alvos de execução e ambiente real (Regra 14):**
  - SO / Arquitetura: `<ex.: Windows x64, CPython 3.10–3.13, ASLR/CFG/ACG/EDR hooks>`
  - Fronteiras de privilégio / rede / memória: `<ex.: userland cross-process, W^X, etc.>`

## 4. Perguntas Formais para o Pesquisador Científico (Chat 2)
1. <Pergunta 1 — exigir mecanismo exato, limites de kernel/ABI, complexidade ou RFC/paper.>
2. <Pergunta 2>

## 5. Restrições Inegociáveis
- Aplicar Hierarquia de Evidências (Tiers 1–3) conforme `docs/pipeline/PROTOCOLO.md`.
- Respeitar integralmente as 14 Regras de `.ufu_project_rules.md` (zero mocks, zero soluções de lab frágil).
- Foco estrito: `<O que NÃO investigar para evitar dispersão>`.
