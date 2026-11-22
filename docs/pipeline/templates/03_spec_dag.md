---
cycle_id: "<YYYY-MM-DD>_<slug>"
stage: "03_spec_dag"
author_role: "Chat 4 - Arquiteto de Rota & Especificação Formal"
status: "SPEC_FROZEN" # SPEC_FROZEN | NEED_RESEARCH | BLOCKED_ARCH
based_on:
  - "00_briefing.md"
  - "01_pesquisa.md"
  - "02_filtro.md"
  - ".ufu_project_rules.md"
  - "AGENTS.md"
  - "../.agents/skills/<skill_consultada>/SKILL.md"
  - "<caminhos reais do repositório inspecionados>"
updated_at: "<YYYY-MM-DDTHH:MM:SS>"
---

# Especificação Formal & Ordem no DAG — `<Título do Ciclo>`

## 1. Posição e Dependências no DAG (Regra 8 — Cadência)
- **Pré-requisitos já satisfeitos no repo:** `<módulos/testes existentes>`
- **Sub-etapas ordenadas deste ciclo:**
  1. `<Nó 1 — menor unidade validável isoladamente>`
  2. `<Nó 2 — acoplamento>`
  3. `<Nó 3 — testes reais de integração/estresse>`

## 2. Análise Preliminar de Pontos de Falha (Regra 13 — Chain of Thought)
| Risco / Modo de Falha (OS, Memória, Concorrência, EDR/CFG) | Mitigação Arquitetural Determinística | Comportamento em Caso de Falha (Fail-Closed / Aborto) |
| :--- | :--- | :--- |
| `<ex.: processo alvo termina durante ReadProcessMemory>` | | |

## 3. Especificação Formal de Contratos (Regra 7 & Regra 12)
> *Sem código pronto de produção disfarçado; especificação rigorosa de tipos, layouts, assinaturas e máquinas de estado para execução exata pelo Chat 5.*

### 3.1 Arquivos Alvo (Criar / Alterar)
- **Alterar:** `<caminho/arquivo.py>` (seções/métodos exatos)
- **Criar:** `<caminho/novo_modulo.py>` / `<tests/test_novo.py>`

### 3.2 Estruturas de Dados, Layouts de Memória e Assinaturas
- **Dataclasses / `ctypes.Structure` / Protocolos:**
  - `<NomeEstrutura>`: campos, tipos estritos, `_pack_` / alinhamento x64 em bytes, invariantes.
- **Funções / Métodos Públicos:**
  - `<assinatura(param: tipo) -> retorno>`: pré-condições, pós-condições, exceções explícitas permitidas, limpeza garantida de recursos (`CloseHandle`, `VirtualFreeEx`, locks).

### 3.3 Máquina de Estados e Fluxo Lógico (Tradução em Linguagem Estruturada)
1. <Passo exato 1...>
2. <Passo exato 2...>

## 4. Critérios Objetivos de Aceite e Testes Reais Obrigatórios (Zero Mocks — Regra 1 & 14)
- **Invariante 1:** <O que deve ser provado em execução real (sem `unittest.mock`, `MagicMock`, stubs falsos).>
- **Condições adversariais exigidas na suíte:** <ex.: PID inexistente, buffer desalinhado, hook simulado de forma real/página RO, concorrência entre threads.>
- **Limiar de confiabilidade (Regra 8):** <critério quantitativo real de passagem.>

## 5. Gatilho Mandatório de Bloqueio para o Programador (Chat 5)
Se durante a implementação ou execução real surgir barreira de kernel, erro de runtime, falha de permissão ou incompatibilidade com esta spec, **NÃO improvise contorno nem mock**: grave o diagnóstico bruto em `04_implementacao.md` com `status: BLOCKED_DIAGNOSTICO` e devolva ao **Chat 1**.
