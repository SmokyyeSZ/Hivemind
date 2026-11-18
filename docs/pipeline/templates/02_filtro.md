---
cycle_id: "<YYYY-MM-DD>_<slug>"
stage: "02_filtro"
author_role: "Chat 3 - Filtro Cético & Ancorador de Código"
status: "VIABLE" # VIABLE | PARTIAL | REJECTED
based_on:
  - "00_briefing.md"
  - "01_pesquisa.md"
  - "<caminhos reais do repositório lidos nesta auditoria>"
updated_at: "<YYYY-MM-DDTHH:MM:SS>"
---

# Veredito do Filtro Cético & Ancoramento no Código — `<Título do Ciclo>`

## 1. Decisão Geral: `<VIABLE | PARTIAL | REJECTED>`
<Síntese implacável: o que sobreviveu ao crivo da física da CPU, do kernel/SO, da Regra 14 e do código existente no HIVEMIND.>

## 2. Triagem Epistêmica das Fontes e Mecanismos

| Item / Candidato de `01_pesquisa.md` | Veredito (`OURO` \| `CONDICIONAL_POC` \| `DESCARTADO`) | Motivo Técnico / Prova de Impossibilidade ou Risco |
| :--- | :--- | :--- |
| `<Candidato A>` | | |

### Detalhamento do que foi DESCARTADO (Metáforas Vazias, Tier 0/3 sem Lastro ou Incompatíveis com o SO)
- `<Item>`: <Por que viola hardware, ABI, privacidade de kernel, Regra 14 ou é complexo sem ganho.>

## 3. Ancoramento na Base de Código Real do HIVEMIND
*Inspeção direta realizada nos arquivos reais do repositório:*
- **Pontos de acoplamento confirmados:** `<arquivo.py#Lxx-Lyy — símbolo e comportamento real observado>`
- **Conflitos ou duplicações evitadas:** `<o que já existe e não pode ser reinventado>`
- **Invariantes existentes que não podem ser quebrados:** `<handles, locks, alinhamentos, contratos>`

## 4. Pré-Requisitos Empíricos Obrigatórios antes do Congelamento (se `CONDICIONAL_POC`)
- [ ] <PoC/medição mínima exigida na bancada antes de assumir premissa Tier 3 ou comportamento não documentado.>

## 5. Registro de Rejeição (Obrigatório somente se `status == REJECTED`)
- Confirmar se a entrada negativa já foi anexada em `docs/pipeline/ADR_LOG.md`.
