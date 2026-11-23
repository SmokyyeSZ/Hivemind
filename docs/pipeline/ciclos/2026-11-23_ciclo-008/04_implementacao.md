---
cycle_id: "2026-11-23_ciclo-008"
stage: "04_implementacao"
author_role: "Estagio 2 - Implementacao"
status: "COMPLETED"
based_on:
  - "00_briefing.md"
  - "commit:3c0701e"
  - "ADR-012"
updated_at: "2026-11-23T15:10:00-03:00"
---

# Implementação & Verificação — Ciclo 008 (Currículo SHA-256 & Especialidade 1: Análise Web *WAHH 2e*)

## 1. Artefatos Criados e Modificados
- `Core/especialidades_catalogo.py` [NOVO]: `EspecialidadeLivroSpec`, catálogo `CATALOGO_LIVROS_ACERVO` dos `17` PDFs (`16` hashes SHA-256 únicos), `listar_catalogo_livros()`, `resumo_curriculo()` e `formatar_mapa_curricular()`.
- `Core/skill_registry_especialidades.py` [NOVO] & `Core/skill_registry.py`: catálogo `SKILLS_ANALISE_WEB` (`4` skills na categoria `"analise_web"`) e método explícito `SkillRegistry.sincronizar_especialidades()`, preservando estritamente `12` skills canônicas na inicialização (`__init__`).
- `Core/academia_recon.py`: sincronização de especialidades em `sincronizar_ambiente()`, missão `"mapeamento_web"` em `executar_missao()` / `executar_bateria_completa()`, e inclusão de `SKILLS_ANALISE_WEB` na exportação ChatML `exportar_dataset_chatml()`.
- `Core/analise_web_superficie.py` [NOVO]: analisador somente-leitura baseado em *The Web Application Hacker's Handbook (2nd Ed.)* com transporte stdlib IPv4 explícito, suporte a HTTP/1.1 Keep-Alive, `Transfer-Encoding: chunked`, gzip e EOF TLS abrupto, prevenção XXE em `sitemap.xml`, proteção anti-soft-404 (inclusive em `--web-rapido`), higienização CRLF e esquemas case-insensitive/cross-scheme, `Target Scope Pinning`, `PolicyEngine` (`web_sonda` com `consumir_cota=True` por sonda), limites dinâmicos de `colony_runtime_config`, extração HTML (`_ExtratorHTMLSuperficie`) e projeção compacta `resumir_web_para_llm_e_q4()` para orçamento `num_ctx=6144`.
- `Core/policy_engine.py`: inclusão das chaves dinâmicas `web_max_rotas_crawl` e `web_profundidade_crawl` (padrão `0` = modo completo sem travas hardcoded) em `_DEFAULTS_CONFIG_COLONIA`, `ConfigColoniaViva`, `obter_config_colonia()` e `atualizar_config_colonia()`.
- `Core/analisador_servidor.py`: extensão retrocompatível de `EndpointExterno` (`rotas_web_descobertas`, `stack_web`, `superficie_web_resumo`), pesos `[WEB-*]` e correlação cruzada `[CORRELACAO-WEB-EI]` / `[CORRELACAO-WEB-STACK]` em `CorrelatorExternoInterno.correlacionar()`, e seção `## Superfície Web Mapeada (WAHH 2e)` em `formatar_dossie_obsidian_md()`.
- `Core/console_soberano.py`, `Core/tui_colonia.py`, `mother.py`, `main.py`: integração web completa/rápida/desativada/wordlist em `_enriquecer_superficie_externa_tls_http()` (preservando 1 linha por porta, subordinação a veto `http_sonda` e registro auditável de `[WEB-BLOQUEADO-POLITICA]` quando `web_sonda` é vetado), comandos `/especialidades`, `meta curriculo [--json]`, `/dossie <id|alvo> --secao web|proto|win|forense|defesa`, detecção NL normalizada (com/sem acentos), correção `_construir_config_llm` em `meta train-recon`, preservando `_construir_system_prompt_react()` 100% byte-estático.
- `tests/test_ciclo_008_analise_web_e_curriculo.py` [NOVO]: `7` testes integrados Zero-Mocks com servidores HTTP/TLS/Keep-Alive/Ollama loopback, subprocessos CLI reais, WAL real e `-W error::ResourceWarning`.

## 2. Verificação Empírica Executada
- **Compilação sintática (`py_compile`):** módulos alterados e criados compilados com código `0`.
- **CLI & WAL:** `main.py meta curriculo --json` (`17` PDFs, `16` SHA-256 únicos, `17` detectados em disco), `meta sync-recon`, `policy config-set`, `dossie run --web-rapido`, `meta train-recon`, `meta export-dataset`, `db checkpoint` `(0, 0, 0)`, `db integrity` `"ok"`.
- **Suíte Ciclo 007 + Ciclo 008 (`test_ciclo_00*.py`):** `17/17 OK` em `32.016s` (`0 ResourceWarning`).
- **Suíte Completa (`tests/test_*.py` com `-X faulthandler -W error::ResourceWarning`):** **`Ran 226 tests in 241.835s — OK (skipped=8)`** (`0` falhas, `0` erros, `0 ResourceWarning`; skips exclusivos `[LINUX-BANCADA]`).
- **Auditoria Forense AST Zero-Mocks:** **`9/9 OK`**.
