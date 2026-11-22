# Ciclos de Pesquisa & Engenharia — HIVEMIND

Cada nova frente, hipótese ou melhoria ganha uma pasta própria aqui:

`docs/pipeline/ciclos/<YYYY-MM-DD>_<slug-curto>/`

## Fluxo Operacional Padrão (3 Estágios Enxutos)

1. **Estágio 1 — Alinhamento & Contrato (`Chat 1 / Co-PI`):** Definimos o escopo (com `/grill-me` quando houver decisões abertas), inspecionamos o código real e gravamos o contrato em `docs/pipeline/ciclos/<id>/00_briefing.md` (e `03_spec_dag.md` quando houver DAG multi-camada).
2. **Estágio 2 — Implementação + Testes Reais + Revisão Adversarial (Executor único / `/teamwork`):** Faz checkpoint Git local antes de editar, implementa 100% integral (`Regra 11`), roda suíte completa (`-W error::ResourceWarning`) + `tests.test_auditoria_forense_zero_mocks_global` (**`9/9`** travas) e faz revisão crítica do próprio `git diff`. *(Se bater em barreira técnica real, para com `BLOCKED_DIAGNOSTICO` sem inventar mock).*
3. **Estágio 3 — Selagem Git Local & Bancada:** Registra ADR em `docs/pipeline/ADR_LOG.md`, consolida commit/tag local em `work/ufu-development` (**zero** `git push`/`remote`/`gh`) e executa smoke test real com Ollama ativo antes de ir para a bancada Arch Linux.

*(Compatibilidade retroativa: os ciclos históricos gerados no fluxo estendido `00_briefing.md` → `05_auditoria.md` seguem íntegros e validados pelo scanner YAML automático).*
