# Roadmap — HIVEMIND

Este documento separa o que já faz parte do **plano confirmado de engenharia** do que são **linhas de pesquisa exploratória** em análise para o longo prazo.

---

## 1. Certezas (Plano Confirmado)

Entregas com escopo definido e prioridade direta na arquitetura atual.

### Curto Prazo
- **Conclusão da Fase B (Governança 3 Camadas):** fechar o adaptador concreto de `PoliticaExecucaoPort` (`Hard Deny` / `Auto` / `HITL`) e cobrir todos os caminhos com testes zero-mocks.
- **Benchmark CPU-only reproduzível:** registrar hardware exato, modelo, latência média, consumo de RAM e taxa de conclusão para preencher a métrica pendente na Seção 5 do `README.md`.

### Médio Prazo
- **Aprendizado por currículo em CTFs:** rodar a HIVEMIND em laboratórios controlados (containers locais e salas isoladas) para gerar quilometragem real, calibrar os pesos da Yuki/Nythral/Murphy e validar o ciclo OODA de ponta a ponta.
- **Condição de parada por saturação de informação:** evitar loops infinitos e *reward hacking* substituindo a parada por "achar bug" por detecção de esgotamento da superfície de ataque (modo de dormência quando a memória negativa satura e não há ganho de evidência).
- **Oráculos determinísticos de validação:** garantir que toda confirmação de vulnerabilidade dependa de prova verificável no Cofre (marcadores canário, diferença real de estado), nunca apenas da afirmação do SLM.

---

## 2. Em Análise (Pesquisa Exploratória — Longo Prazo)

Ideias alinhadas à visão do projeto, mas que dependem de maturação prévia do núcleo e só serão implementadas se fizerem sentido sem quebrar a simplicidade da arquitetura.

- **Evasão e execução sem shell (Tarefas Nativas / BOFs):** substituir comandos `argv` (barulhentos em árvores de processo/EDR) por um novo adaptador de `SessionTransport` baseado em op-codes nativos ou carregamento em memória (BOFs), mantendo o núcleo intacto.
- **Operação assíncrona (C2 / Beacons residentes):** evoluir o modelo de execução para cenários de longa duração com *sleep/jitter* controlado pela Murphy e *kill-date* determinístico, sem exigir que a máquina do operador fique online 24/7.
- **Test-Time Compute adaptativo:** alocar orçamento extra de raciocínio do SLM apenas quando a incerteza da Tríade ML ultrapassar um limiar crítico.
- **Destilação e sanitização de memória:** separar completamente rastros sensíveis de missão (IPs, banners, logs) da memória tática abstrata (pesos, padrões e *skills* validadas), permitindo exportar ou compartilhar conhecimento sem vazamento de OPSEC.
- **Autonomia controlada em programas VDP / Bug Bounty:** aplicar o agente em escopos públicos autorizados com `EnvelopeMandatoMissao` rígido, focando em PoCs limpas e zero falsos positivos.
