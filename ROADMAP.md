# Roadmap: HIVEMIND

Este documento acompanha o que já foi concluído nos marcos recentes, o que faz parte do **plano confirmado de engenharia** e o que está em **pesquisa exploratória** para o longo prazo.

---

## 1. Concluído Recentemente (`v0.3.0` a `v0.5.0`)

* \[x\] **Fase B (Governança em 3 Camadas, `v0.3.0`):** `PoliticaSinteseAdapter` (`Hard Deny` / `Auto` / `HITL` fail-closed) integrado ao ciclo OODA com auditoria OPSEC-redigida.
* \[x\] **Benchmark CPU-only reproduzível (`v0.4.0`):** medições reais em `AMD Ryzen 5 7520U` com `qwen2.5-coder:3b` publicadas no `README.md`.
* \[x\] **Test-Time Compute (TTC) Adaptativo (`v0.4.0`):** implementação fiel a Snell et al. (ICLR 2025) em `Core/ttc_adaptativo.py` com estimador da Tríade ML, portão proativo de admissão CPU, stream NDJSON cancelável e verificador determinístico (`-82,2%` de latência no ciclo fácil/médio, `0` timeouts).
* \[x\] **Memória Adaptativa Pós-Missão: Nemori + A-MEM (`v0.5.0`):** implementação em `Core/memoria_nemori_amem.py` com filtro por erro de predição (ACL 2026), notas atômicas ligadas com evolução auditável (NeurIPS 2025), sanitização anti-poisoning e integração RRF (`0,11 ms` para descartar episódios previsíveis, zero overhead no OODA quente).

---

## 2. Certezas (Plano Confirmado)

Entregas com escopo definido e prioridade direta na arquitetura atual.

### Curto Prazo

* **Aprendizado por currículo em CTFs:** rodar a HIVEMIND em uma bateria de laboratórios locais isolados (4 cenários progressivos) e depois em salas do TryHackMe para gerar quilometragem real, calibrar os pesos da Yuki/Nythral/Murphy e testar a evolução de notas A-MEM entre missões.
* **Refinamento de schema GBNF para arbitragem e destilação 3B:** reforçar restrições estruturais na saída do `qwen2.5-coder:3b` para reduzir reparos internos e evitar falhas de preenchimento (como `decisao="EXECUTAR"` com `acoes_aprovadas=[]`).

### Médio Prazo

* **Condição de parada por saturação de informação:** evitar loops infinitos e *reward hacking* substituindo a parada por "achar bug" por detecção de esgotamento da superfície de ataque (modo de dormência quando a memória negativa satura e não há ganho de evidência).
* **Oráculos determinísticos de validação:** garantir que toda confirmação de vulnerabilidade dependa de prova verificável no Cofre (marcadores canário, diferença real de estado), nunca apenas da afirmação do SLM.

---

## 3. Em Análise (Pesquisa Exploratória / Longo Prazo)

Ideias alinhadas à visão do projeto, mas que dependem de maturação prévia do núcleo e só serão implementadas se fizerem sentido sem quebrar a simplicidade da arquitetura.

* **Evasão e execução sem shell (Tarefas Nativas / BOFs):** substituir comandos `argv` (barulhentos em árvores de processo/EDR) por um novo adaptador de `SessionTransport` baseado em op-codes nativos ou carregamento em memória (BOFs), mantendo o núcleo intacto.
* **Operação assíncrona (C2 / Beacons residentes):** evoluir o modelo de execução para cenários de longa duração com *sleep/jitter* controlado pela Murphy e *kill-date* determinístico, sem exigir que a máquina do operador fique online 24/7.
* **Autonomia controlada em programas VDP / Bug Bounty:** aplicar o agente em escopos públicos autorizados com `EnvelopeMandatoMissao` rígido, focando em PoCs limpas e zero falsos positivos.
