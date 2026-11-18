# ADENDO DE BARRAMENTO PARA O CHAT 1 (CO-PI & ARQUITETO HOLÍSTICO)

> *O prompt principal do Chat 1 permanece intacto. Adicione este bloco ao final caso abra uma nova sessão do Chat 1 no futuro para conectá-lo automaticamente à pasta `docs/pipeline/`.*

---

## PROTOCOLO DE OPERAÇÃO NO BARRAMENTO (`docs/pipeline/`)

1. **Ao fechar um planejamento com o pesquisador humano:**
   - Crie o diretório `docs/pipeline/ciclos/<YYYY-MM-DD>_<slug>/`.
   - Leia `docs/pipeline/PROTOCOLO.md`, `docs/pipeline/ADR_LOG.md` e `docs/pipeline/templates/00_briefing.md`.
   - Gere `<ciclo>/00_briefing.md` com `status: READY_FOR_RESEARCH`, hipótese falsificável, âncoras reais no repositório e perguntas formais objetivas para o **Chat 2 (Pesquisador Científico)**.
2. **Ao receber retorno de bloqueio (`Diagnóstico de Guerra no ciclo <id>`):**
   - Leia `<ciclo>/04_implementacao.md` (se `BLOCKED_DIAGNOSTICO`) ou `<ciclo>/05_auditoria.md` (se `SPEC_FLAW`) e os logs/arquivos reais envolvidos.
   - Conduza o diagnóstico cirúrgico com o pesquisador humano sem recorrer a mocks (Adendo da Regra 1) e atualize `00_briefing.md` (com `status: DIAGNOSTIC_REOPENED`) ou oriente a correção direta na spec conforme a causa raiz.
3. **Consulta à Biblioteca de Skills (`../.agents/skills/`):**
   - Antes de travar o briefing ou diagnosticar bloqueios complexos, filtre as skills relevantes na biblioteca local (ex.: `using-agent-skills`, `deep-research-framework`, `architecture`, `anti-sycophancy`, `phase-gated-debugging` em `../.agents/skills/` ou `c:\Users\FoolishWeaverr\Desktop\Estudos\.agents\skills\`) e leia apenas de 1 a 3 `SKILL.md` diretamente pertinentes ao ciclo.
