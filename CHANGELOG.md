# Changelog

Todas as mudanças relevantes do **HIVEMIND** são documentadas neste arquivo.

O formato segue o padrão [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o versionamento segue [Semantic Versioning](https://semver.org/lang/pt-BR/) (`0.x.y` durante a fase de pesquisa ativa).

## [Unreleased] — Fase B (Em andamento)

### Planejado
- **Adaptador de política em três camadas (`PoliticaExecucaoPort`):** implementação concreta de `Hard Deny`, aprovação automática para `argv` seguros e callback humano estrito (`HITL`) para código-fonte, compilação ou elevação de risco OPSEC.
- **Benchmark CPU-only:** medição padronizada de latência, uso de memória e taxa de conclusão em hardware local com `qwen2.5-coder:3b`.

---

## [0.2.0] - 2026-12-25

Marco de consolidação arquitetural, governança fail-closed e auditoria sem mocks.

### Adicionado
- **Sintetizador de Verificações (Fase A):** módulo `Core/sintetizador_payloads.py` com suporte a `DRY_RUN` padrão, custódia em cofre `0o600` e integridade via `SHA-256`.
- **Auditoria forense zero-mocks:** suíte dedicada (`tests.test_auditoria_forense_zero_mocks_global`) com 10 testes aprovados sob `-W error::ResourceWarning`.
- **Suíte integral de testes:** 231 testes aprovados (17 subtests) validando integridade SQLite (`WAL`), FSM da missão e componentes da Tríade ML.
- **Documentação científica (`README.md`):** estruturação no padrão USENIX Security AE / NeurIPS, incluindo Exemplo Mínimo Reproduzível (MWE), diagrama de arquitetura e tabela de rastreabilidade teórica.

### Alterado
- **Desacoplamento Ports & Adapters:** separação estrita entre núcleo decisório, persistência SQLite e transporte (`SessionTransport`), eliminando acoplamento direto.
- 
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
