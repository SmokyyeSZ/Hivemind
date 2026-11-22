---
cycle_id: "<YYYY-MM-DD>_<slug>"
stage: "05_auditoria"
author_role: "Chat 6 - Auditor Adversarial & Escriba"
status: "APPROVED" # APPROVED | CHANGES_REQUIRED | SPEC_FLAW
based_on:
  - "00_briefing.md"
  - "02_filtro.md"
  - "03_spec_dag.md"
  - "04_implementacao.md"
  - ".ufu_project_rules.md"
  - "AGENTS.md"
  - "tests/test_auditoria_forense_zero_mocks_global.py"
  - "../.agents/skills/<skill_consultada>/SKILL.md"
  - "<arquivos reais inspecionados e executados>"
updated_at: "<YYYY-MM-DDTHH:MM:SS>"
---

# Relatório de Auditoria Adversarial & Escriba — `<Título do Ciclo>`

## 1. Veredito Final: `<APPROVED | CHANGES_REQUIRED | SPEC_FLAW>`
- **Score Técnico UFU (`.ufu_project_rules.md`):** `<XX / 100>`
- **Resumo executivo:** <Por que passou na falsificação ou exatamente o que quebrou.>

## 2. Checklist Implacável das 14 Regras da UFU
| Regra | Veredito (`PASS` \| `FAIL`) | Evidência Verificada em Arquivo/Execução |
| :--- | :--- | :--- |
| R1 + Adendo (Zero Mocks / Fidelidade Real) | | |
| R2 & R4 (Transparência / Anti-Alucinação) | | |
| R3 & R7 (Consistência / Tipagem / Cleanup) | | |
| R5 & R14 (Cenário Hostil Real / Real-World Readiness) | | |
| R8 & R11 (Cadência / Implementação 100% Integral) | | |
| R9 & R10 (Zero Teatro / Lastro Tier 1–2) | | |
| R13 (Cadeia Lógica Pré-Implementação) | | |

## 3. Bateria Adversarial (Tentativas Reais de Quebra — Popper)
*Testes executados pelo próprio Auditor visando invalidar a entrega:*
1. **Teste Adversarial 1 (`<Nome — ex.: Concorrência / Alvo morto / Entrada malformada>`):**
   - **Comando / Script real:** `<comando>`
   - **Resultado observado:** `<PASS / FAIL + saída bruta>`
2. **Teste Adversarial 2 (`<Nome>`):**
   - **Comando / Script real:** `<comando>`
   - **Resultado observado:** `<PASS / FAIL + saída bruta>`

## 4. Divergências / Correções Exigidas (Se `CHANGES_REQUIRED` ou `SPEC_FLAW`)
- `[BLOQUEANTE]` `<arquivo:linha>` — <Descrição objetiva do defeito, mock oculto, vazamento de handle ou violação da spec.>

## 5. Registro de Encerramento no `ADR_LOG.md` (Se `APPROVED` ou `SPEC_FLAW`)
- **ID do ADR adicionado em `docs/pipeline/ADR_LOG.md`:** `ADR-XXX`
- **Métricas empíricas registradas:** <latências, taxas reais, limites verificados.>
