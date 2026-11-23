---
cycle_id: "2026-11-23_ciclo-008"
stage: "00_briefing"
author_role: "Estagio 1 - Alinhamento & Contrato (Arquiteto + Planejamento Curricular)"
status: "APPROVED_FOR_EXECUTION"
based_on:
  - "commit:3c0701e"
  - "ADR-011"
  - "plano_mestre_livros_e_ciclo_008.md"
updated_at: "2026-11-23T14:42:00-03:00"
---

# Briefing — Ciclo 008: Currículo Técnico dos Livros (SHA-256) & Especialidade 1 (*WAHH 2e* Web Surface)

## 1. Objetivo do Ciclo
Estruturar o currículo técnico evolutivo das 17 obras em `Hivemind/Livros/` com rastreabilidade criptográfica SHA-256 e implementar integralmente a **Especialidade 1 (Macro-Fase 1 — Análise/Reconhecimento Web segundo *The Web Application Hacker's Handbook 2nd Edition*)**:

1. **Catálogo Curricular & Skills Modulares:**
   - `Core/especialidades_catalogo.py`: registro imutável (`EspecialidadeLivroSpec`) de todos os 17 PDFs (`16` hashes SHA-256 únicos), classificação (`IMPLEMENTADO`, `PLANEJADO`, `FASE_2_ESTRATEGIAS`, `DUPLICATA`, `BLOQUEADO_ENCRYPT`), `listar_catalogo_livros()`, `resumo_curriculo()` e `formatar_mapa_curricular()`.
   - `Core/skill_registry_especialidades.py` & `Core/skill_registry.py`: catálogo `SKILLS_ANALISE_WEB` (`4` skills `analise_web`) e `sincronizar_especialidades()` preservando estritamente **12 skills semente** no `__init__`.
   - `Core/academia_recon.py`: missão `"mapeamento_web"`, sincronização de especialidades em `sincronizar_ambiente()` e inclusão em `exportar_dataset_chatml()`.

2. **Analisador de Superfície Web Somente-Leitura (`Core/analise_web_superficie.py`):**
   - Biblioteca padrão pura IPv4 (`socket` `AF_INET` explícito + `ssl`, sem dependências externas), `Target Scope Pinning` estrito, prevenção contra XXE (`<!DOCTYPE`/`<!ENTITY` bloqueados em `sitemap.xml`), descarte de soft-404 catch-all, parsing de `robots.txt`, rotas críticas curadas (~61 rotas), `--web-wordlist`, extração HTML (formulários upload/senha, `<script>`, `<meta>`, comentários sensíveis, stack traces, cookies e stack), modos `COMPLETA` (padrão sem travas), `RAPIDA` (`--web-rapido`) e `DESATIVADA` (`--sem-web`), além de `resumir_web_para_llm_e_q4()` para `num_ctx=6144`.
   - Governança dinâmica via `PolicyEngine` (`web_sonda`) e `colony_runtime_config` (`web_max_rotas_crawl`, `web_profundidade_crawl` padrão `0` = aberto/completo).

3. **Correlação $E \times I$, CLI, TUI & Obsidian (`analisador_servidor.py`, `console_soberano.py`, `mother.py`, `main.py`):**
   - Extensão retrocompatível de `EndpointExterno` (`rotas_web_descobertas`, `stack_web`, `superficie_web_resumo`).
   - Pesos `[WEB-*]` e correlação cruzada `[CORRELACAO-WEB-EI]` / `[CORRELACAO-WEB-STACK]` em `CorrelatorExternoInterno`, além de seção `## Superfície Web Mapeada (WAHH 2e)` em `formatar_dossie_obsidian_md()`.
   - Comandos `/especialidades`, `main.py meta curriculo [--json]`, `/dossie <id> --secao web|proto|win|forense|defesa`, `/analisar <alvo> [--web-rapido|--sem-web] [--web-wordlist ...]`, mantendo `_construir_system_prompt_react()` **100% byte-static** (`"probes_internas": []`).
   - Correção pontual em `main.py` (`meta train-recon`: `_construir_config_llm`).

## 2. Critérios de Aceitação
- `test_auditoria_forense_zero_mocks_global.py`: `9/9 OK`.
- `tests/test_ciclo_008_analise_web_e_curriculo.py` + suíte integral `tests/test_*.py` com `-X faulthandler -W error::ResourceWarning`: `0` falhas, `0` erros, `0 ResourceWarning`.
- `hivemind.db`: WAL checkpoint `(0, 0, 0)` e `integrity_check == "ok"`.
- Commit + tag locais exclusivamente em `work/ufu-development` (Air-Gap Git).
