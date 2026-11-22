---
cycle_id: "<YYYY-MM-DD>_<slug>"
stage: "04_implementacao"
author_role: "Chat 5 - Programador Cirúrgico"
status: "READY_FOR_AUDIT" # READY_FOR_AUDIT | BLOCKED_DIAGNOSTICO
based_on:
  - "03_spec_dag.md"
  - "<05_auditoria.md (se for rodada de correção)>"
  - ".ufu_project_rules.md"
  - "AGENTS.md"
  - "docs/pipeline/PROTOCOLO.md"
  - "../.agents/skills/<skill_consultada>/SKILL.md"
updated_at: "<YYYY-MM-DDTHH:MM:SS>"
---

# Relatório de Implementação Cirúrgica — `<Título do Ciclo>`

## 1. Análise Pré-Código de Pontos de Falha Aplicada (Regra 13)
<Síntese objetiva dos cuidados tomados durante a implementação (liberação de handles, alinhamentos, validação de retorno Win32/POSIX, exceções determinísticas).>

## 2. Inventário Exato de Alterações no Código
| Arquivo | Ação (`CRIADO` \| `ALTERADO`) | Símbolos / Blocos Modificados | Conformidade com `03_spec_dag.md` |
| :--- | :--- | :--- | :--- |
| `<caminho/arquivo.py>` | | | |

## 3. Evidência Bruta de Execução e Testes Reais (Pós-Última Edição)
- **Comando(s) executado(s):** `<comando exato>`
- **Ambiente real:** `<versão Python, OS/arch, privilégios>`
- **Saída real preservada (sem edição nem omissão de falhas):**
```text
<colar stdout/stderr e contagem real de testes passados/falhos>
```

## 4. Diagnóstico de Bloqueio (Preencher APENAS se `status == BLOCKED_DIAGNOSTICO`)
- **Ponto exato da spec ou do código onde travou:** `<arquivo:linha / item da spec>`
- **Erro / Exceção / Código de retorno Win32/errno bruto:**
```text
<stack trace, GetLastError / NTSTATUS / dump exato>
```
- **Hipótese de causa raiz & Por que não foi mascarado:** <explicação honesta respeitando o Adendo da Regra 1 e Regra 2 — retorno imediato ao Chat 1.>
