# Changelog

Todas as mudanças relevantes do **HIVEMIND** são documentadas neste arquivo.

O formato segue o padrão [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o versionamento segue [Semantic Versioning](https://semver.org/lang/pt-BR/) (`0.x.y` durante a fase de pesquisa ativa).

## \[Unreleased\]

### Planejado

* **Aprendizado por currículo em CTFs:** bateria de laboratórios locais isolados para calibração dos pesos da Tríade ML (Yuki, Nythral e Murphy) e formação de memória real.
* **Condição de parada por saturação de informação:** detecção de esgotamento da superfície de ataque para evitar loops sem ganho epistêmico.
* **Destilação e sanitização de memória:** separação entre evidências sensíveis de missão e *skills* táticas verificadas.

---

## \[0.4.0\] - 2026-12-26

Implementação de **Test-Time Compute (TTC) Adaptativo** (Snell et al., ICLR 2025) e correções estruturais de eficiência CPU-only validadas em benchmark E2E real.

### Adicionado

* **Módulo de TTC Adaptativo (`Core/ttc_adaptativo.py`):** 100% Python `stdlib`, implementando:
  * `EstimadorDificuldadeTTC`: combina em `< 10 ms` sinais reais de incerteza da Tríade ML (entropia + margem da Yuki, Mahalanobis LinUCB + largura de Wilson da Nythral, Brier + sinais adversos da Murphy e lacuna CRAG/OOD).
  * `AlocadorOrcamentoTTC`: roteamento *compute-optimal* em três faixas (`BAIXA`, `MEDIA`, `ALTA`) com portão proativo de admissão CPU-only calibrado por throughput real.
  * `VerificadorDeterministicoArbitragem`: oráculo determinístico de 6 checagens (`EnvelopeMandatoMissao`, `PolicyEngine`, vetos da Murphy, catálogo/flags, grounding/anti-delimitador e memória negativa) com revisão sequencial guiada e parada antecipada.
* **Síntese ML determinística nos Tenentes (`Core/conselho_tenentes.py`, `Core/mother_mind.py`):** pareceres Nível 1 resolvidos em `0` chamadas LLM nas faixas `BAIXA` e `MEDIA` (`TTC_TRIADE_ML_DETERMINISTICO`), concentrando o SLM na arbitragem da `MotherMind`.
* **Stream NDJSON cancelável e EMA de throughput (`Core/ollama_adapter.py`):** fechamento ativo de socket por fatia de timeout (`SHUT_RDWR` → `EPIPE`) para cancelar gerações abortadas no servidor Ollama e eliminar travamentos da fila *single-slot* em CPU.
* **Propagação sanitizada de corpo HTTP (`Core/analise_web_superficie.py`, `Core/despachante_spores_missao.py`):** extração segura de trechos textuais de rotas descobertas pela `web_sonda` para o `QuadroEvidenciasMissao`, preservando a separação Controle vs. Dados.
* **Ancoragem determinística ao Envelope e ponte Fase B (`Core/conselho_tenentes.py`, `Core/planejador_estrategia_missao.py`):** `normalizar_argumentos_plano_envelope()` para prevenir perda de porta e contaminação de flags do SLM 3B, além da exposição condicional de `sintetizador_verificacao` quando habilitado e autorizado no Envelope.
* **Novas suítes zero-mocks (`tests/test_correcoes_estruturais_e2e_cpu.py`, `tests/test_ttc_adaptativo_snell2025.py`):** 8 novos testes determinísticos cobrindo propagação HTTP, estimador TTC, portão CPU, stream cancelável e higiene AST.

### Alterado

* **Exposição de incerteza na Nythral (`Core/ml_nythral_ferramentas.py`):** adicionados os campos `incerteza_ucb_norm` e `wilson_largura` em `RecomendacaoFerramentaNythral`.
* **Modo padrão do Conselho (`Core/mother_mind.py`):** `modo_ttc="adaptativo"` ativado por padrão em `deliberar_objetivo()` e `deliberar_ciclo_ooda()`, mantendo `modo_ttc="legado_conselho"` disponível para regressão.

### Validado

* **Suíte integral pytest:** `246 aprovados, 34 subtests aprovados` em 210.35s (`0` falhas, `0` `ResourceWarning`) e auditoria forense `10/10`.
* **Benchmark E2E CPU-only (`AMD Ryzen 5 7520U`, `qwen2.5-coder:3b`):**
  * **Cenário fácil/médio (`timeout=300s`):** `executar_missao` reduzido de `300,15 s` (timeout de fila) para **`53,51 s` (`-82,2%`)** em 1 passe e **`73,62 s` (`-75,5%`)** com revisão guiada via KV-Cache (`19,80 s`), com **`0` timeouts**.
  * **Cenário difícil (OOD `modbus` + WAF/429):** classificado como `ALTA` (`d=0.7339`), rebaixando proativamente sob `180 s` (`34,88 s`, `0` timeouts) e expandindo para `CONSELHO_COMPLETO` sob `600 s` (`186,55 s`, `0` timeouts).
* **Isolamento do núcleo:** `0` linhas alteradas em `sintetizador_payloads.py`, `sqlite_gateway.py`, `politica_sintese_adapter.py`, `policy_engine.py`, `ml_yuki_taticas.py` e `ml_murphy_opsec.py`.

---

## \[0.3.0\] - 2026-12-25

Conclusão da **Fase B** — governança fail-closed em três camadas plugada ao ciclo OODA sem alterar o núcleo central.

### Adicionado

* **Adaptador de política em três camadas (`Core/politica_sintese_adapter.py`):** implementação concreta de `PoliticaExecucaoPort` via `PoliticaSinteseAdapter`, com:
  * **Camada 3 (Hard Deny):** validação determinística de `EnvelopeMandatoMissao`, higiene sintática, `PolicyEngine`, classificação de risco operacional e perfil OPSEC da Murphy (`hard_deny_em_fantasma=True`).
  * **Camada 1 (Auto-aprovado):** execução automática restrita a `argv` puros e não destrutivos dentro do mandato e perfil OPSEC seguro.
  * **Camada 2 (HITL fail-closed):** aprovação humana estrita (`callback_aprovacao -> True`) para scripts, compilação, binários desconhecidos ou escalonamento OPSEC, com auditoria OPSEC-redigida em `policy_audit_log`.
* **Integração OODA e retroalimentação Nythral (`Core/despachante_spores_missao.py`, `Core/servicos_missao.py`):** capacidade plugável `sintetizador_verificacao` com `DRY_RUN` padrão, `CONTROLLED` estritamente opt-in por injeção explícita e feedback estrutural agnóstico em `ml_nythral_sondas_padroes` sem poluir `ml_nythral_receitas`.
* **Testes da Fase B (`tests/test_fase_b_politica_hitl_e_ooda.py`):** 7 testes determinísticos zero-mocks cobrindo todas as camadas de política, integração OODA e invariantes AST/DAG.

### Validado

* **Suíte integral pytest:** `238 aprovados, 34 subtests aprovados` em 183.89s (`0` falhas, `0` `ResourceWarning`).
* **Isolamento do núcleo:** `0` linhas alteradas em `sintetizador_payloads.py`, `sqlite_gateway.py`, `policy_engine.py`, `ml_nythral_ferramentas.py`, `ml_murphy_opsec.py` e `main.py`.

---

## \[0.2.0\] - 2026-12-25

Marco de consolidação arquitetural, custódia forense (Fase A) e auditoria sem mocks.

### Adicionado

* **Sintetizador de Verificações (Fase A):** módulo `Core/sintetizador_payloads.py` com suporte a `DRY_RUN` padrão, custódia em cofre `0o600` e integridade via `SHA-256`.
* **Auditoria forense zero-mocks:** suíte dedicada (`tests.test_auditoria_forense_zero_mocks_global`) com 10 testes aprovados sob `-W error::ResourceWarning`.
* **Suíte integral de testes:** 231 testes aprovados (17 subtests) validando integridade SQLite (`WAL`), FSM da missão e componentes da Tríade ML.
* **Documentação científica (`README.md`):** estruturação no padrão USENIX Security AE / NeurIPS, incluindo Exemplo Mínimo Reproduzível (MWE), diagrama de arquitetura e tabela de rastreabilidade teórica.

### Alterado

* **Desacoplamento Ports & Adapters:** separação estrita entre núcleo decisório, persistência SQLite e transporte (`SessionTransport`), eliminando acoplamento direto.
* **Desvinculação institucional:** reposicionamento formal do repositório como artefato de pesquisa independente em cibersegurança.

---

## \[0.1.0\] - 2026-10-15

Protótipo inicial da arquitetura híbrida em ciclo OODA.

### Adicionado

* **MotherMind e Ciclo OODA:** orquestração inicial de hipóteses, evidências e delimitação de contexto externo (separação controle vs. dados).
* **Tríade ML em Python puro (`stdlib`):**
  * **Yuki:** priorização tática situacional.
  * **Nythral:** ranqueamento de ferramentas via LinUCB com memória negativa.
  * **Murphy:** controle de cadência e risco OPSEC calibrado com Brier score.
* **Envelope de Mandato (`EnvelopeMandatoMissao`):** definição criptográfica de alvos, portas e limites operacionais autorizados.
