# Ciclos de Pesquisa & Engenharia — HIVEMIND

Cada nova tarefa, hipótese ou nó do DAG ganha uma pasta própria aqui:

`docs/pipeline/ciclos/<YYYY-MM-DD>_<slug-curto>/`

## Fluxo Operacional (Zero Ctrl+C / Ctrl+V)

1. **Chat 1 (Co-PI):** Planejamos juntos e o Co-PI cria `docs/pipeline/ciclos/<id>/00_briefing.md`.
2. **Chat 2 (Pesquisador Científico):** Envie apenas:
   > `Execute o ciclo docs/pipeline/ciclos/<id>/`
3. **Chat 3 (Filtro Cético):** Após `01_pesquisa.md` ficar `READY_FOR_FILTER`, envie apenas:
   > `Execute o ciclo docs/pipeline/ciclos/<id>/`
4. **Chat 4 (Arquiteto de Rota & Spec):** Após `02_filtro.md` ficar `VIABLE` ou `PARTIAL`, envie apenas:
   > `Execute o ciclo docs/pipeline/ciclos/<id>/`
5. **Chat 7 (Guardião Git Local — Pré-Execução):** Após `03_spec_dag.md` ficar `SPEC_FROZEN`, crie o checkpoint e o branch local de segurança enviando:
   > `Execute o ciclo docs/pipeline/ciclos/<id>/`
6. **Chat 5 (Programador Cirúrgico):** Após o snapshot pré-ciclo do Chat 7, envie apenas:
   > `Execute o ciclo docs/pipeline/ciclos/<id>/`
   *(Se o Programador bater em bloqueio real e marcar `BLOCKED_DIAGNOSTICO` em `04_implementacao.md`, volte para o **Chat 1** dizendo: `Diagnóstico de guerra no ciclo docs/pipeline/ciclos/<id>/`.)*
7. **Chat 6 (Auditor Adversarial & Escriba):** Após `04_implementacao.md` ficar `READY_FOR_AUDIT`, envie apenas:
   > `Execute o ciclo docs/pipeline/ciclos/<id>/`
   *(Se retornar `CHANGES_REQUIRED`, volte ao **Chat 5** com o mesmo comando curto; se retornar `SPEC_FLAW`, volte ao **Chat 1** ou **Chat 4**.)*
8. **Chat 7 (Guardião Git Local — Selagem Pós-Auditoria ou Rollback):** Após `05_auditoria.md` ficar `APPROVED`, envie o mesmo comando no **Chat 7** para revisar higiene e consolidar o commit/tag local em `work/ufu-development` (**nunca** há push online). Caso queira abortar um ciclo problemático, peça ao Chat 7: `Rollback ciclo docs/pipeline/ciclos/<id>/`.
