# Changelog

Todas as mudanças relevantes do **HIVEMIND** são documentadas neste arquivo.

O formato segue o padrão [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o versionamento segue [Semantic Versioning](https://semver.org/lang/pt-BR/) (`0.x.y` durante a fase de pesquisa ativa).

## [Unreleased]

### Planejado
- **Benchmark CPU-only:** medição padronizada de latência, consumo de memória e taxa de conclusão em hardware local com `qwen2.5-coder:3b`.
- **Aprendizado por currículo em CTFs:** execução em laboratórios isolados para calibração dos pesos da Tríade ML (Yuki, Nythral e Murphy) e validação do ciclo OODA de ponta a ponta.

---

## [0.3.0] - 2026-12-25

Conclusão da **Fase B** — governança fail-closed em três camadas plugada ao ciclo OODA sem alterar o núcleo central.

### Adicionado
- **Adaptador de política em três camadas (`Core/politica_sintese_adapter.py`):** implementação concreta de `PoliticaExecucaoPort` via `PoliticaSinteseAdapter`, com:
  - **Camada 3 (Hard Deny):** validação determinística de `EnvelopeMandatoMissao`, higiene sintática, `PolicyEngine`, classificação de risco operacional e perfil OPSEC da Murphy (`hard_deny_em_fantasma=True`).
  - **Camada 1 (Auto-aprovado):** execução automática restrita a `argv` puros e não destrutivos dentro do mandato e perfil OPSEC seguro.
  - **Camada 2 (HITL fail-closed):** aprovação humana estrita (`callback_aprovacao -> True`) para scripts, compilação, binários desconhecidos ou escalonamento OPSEC, com auditoria OPSEC-redigida em `policy_audit_log`.
- **Integração OODA e retroalimentação Nythral (`Core/despachante_spores_missao.py`, `Core/servicos_missao.py`):** capacidade plugável `sintetizador_verificacao` com `DRY_RUN` padrão, `CONTROLLED` estritamente opt-in por injeção explícita e feedback estrutural agnóstico em `ml_nythral_sondas_padroes` sem poluir `ml_nythral_receitas`.
- **Testes da Fase B (`tests/test_fase_b_politica_hitl_e_ooda.py`):** 7 testes determinísticos zero-mocks cobrindo todas as camadas de política, integração OODA e invariantes AST/DAG.

### Validado
- **Suíte integral pytest:** `238 aprovados, 34 subtests aprovados` em 183.89s (`0` falhas, `0` `ResourceWarning`).
- **Isolamento do núcleo:** `0` linhas alteradas em `sintetizador_payloads.py`, `sqlite_gateway.py`, `policy_engine.py`, `ml_nythral_ferramentas.py`, `ml_murphy_opsec.py` e `main.py`.

---

## [0.2.0] - 2026-12-25

Marco de consolidação arquitetural, custódia forense (Fase A) e auditoria sem mocks.

### Adicionado
- **Sintetizador de Verificações (Fase A):** módulo `Core/sintetizador_payloads.py` com suporte a `DRY_RUN` padrão, custódia em cofre `0o600` e integridade via `SHA-256`.
- **Auditoria forense zero-mocks:** suíte dedicada (`tests.test_auditoria_forense_zero_mocks_global`) com 10 testes aprovados sob `-W error::ResourceWarning`.
- **Suíte integral de testes:** 231 testes aprovados (17 subtests) validando integridade SQLite (`WAL`), FSM da missão e componentes da Tríade ML.
- **Documentação científica (`README.md`):** estruturação no padrão USENIX Security AE / NeurIPS, incluindo Exemplo Mínimo Reproduzível (MWE), diagrama de arquitetura e tabela de rastreabilidade teórica.

### Alterado
- **Desacoplamento Ports & Adapters:** separação estrita entre núcleo decisório, persistência SQLite e transporte (`SessionTransport`), eliminando acoplamento direto.
- **Desvinculação institucional:** reposicionamento formal do repositório como artefato de pesquisa independente em cibersegurança.

---

## [0.1.0] - 2026-10-15

Protótipo inicial da arquitetura híbrida em ciclo OODA.

### Adicionado
- **MotherMind e Ciclo OODA:** orquestração inicial de hipóteses, evidências e delimitação de contexto externo (separação controle vs. dados).
- **Tríade ML em Python puro (`stdlib`):**
  - **Yuki:** priorização tática situacional.
  - **Nythral:** ranqueamento de ferramentas via LinUCB com memória negativa.
  - **Murphy:** controle de cadência e risco OPSEC calibrado com Brier score.
- **Envelope de Mandato (`EnvelopeMandatoMissao`):** definição criptográfica de alvos, portas e limites operacionais autorizados.
