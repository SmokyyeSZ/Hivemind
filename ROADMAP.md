# Roadmap: HIVEMIND

Este documento acompanha o que já foi concluído nos marcos recentes, o que faz parte do **plano confirmado de engenharia** e o que está em **pesquisa exploratória** para o longo prazo.

---

## 1. Concluído Recentemente (`v0.3.0` a `v0.5.2`)

* [x] **Fase B (Governança em 3 Camadas, `v0.3.0`):** `PoliticaSinteseAdapter` (`Hard Deny` / `Auto` / `HITL` fail-closed) integrado ao ciclo OODA com auditoria OPSEC-redigida.
* [x] **Benchmark CPU-only reproduzível (`v0.4.0`):** medições reais em `AMD Ryzen 5 7520U` com `qwen2.5-coder:3b` publicadas no `README.md`.
* [x] **Test-Time Compute (TTC) Adaptativo (`v0.4.0`):** implementação fiel a Snell et al. (ICLR 2025) em `Core/ttc_adaptativo.py` com estimador da Tríade ML, portão proativo de admissão CPU, stream NDJSON cancelável e verificador determinístico (`-82,2%` de latência no ciclo fácil/médio, `0` timeouts).
* [x] **Memória Adaptativa Pós-Missão: Nemori + A-MEM (`v0.5.0`):** implementação em `Core/memoria_nemori_amem.py` com filtro por erro de predição (ACL 2026), notas atômicas ligadas com evolução auditável (NeurIPS 2025), sanitização anti-poisoning e integração RRF (`0,11 ms` para descartar episódios previsíveis, zero overhead no OODA quente).
* [x] **Veto de Saturação com Pivô de Casta & Fase B Atômica (`v0.5.2`):** `_avaliar_veto_saturacao_e_pivo` com pivô multi-casta (`SPORE_WEB_VALIDACAO` com `PADRAO` explícito e `SPORE_CLI_RECON` com `nmap --version-intensity 2 --host-timeout 25s`) + `ARTEFATO_ARGV_JSON_SCHEMA` zerando truncamentos JSON no 3B (`275/275` testes, 4 mini-labs *in-vitro* e estreia no TryHackMe).

---

## 2. Certezas (Plano Confirmado)

Entregas com escopo definido e prioridade direta na arquitetura atual.

### Curto Prazo

* **Interface Nativa de Comando e Controle (UI Desktop/TUI) — `Em Planejamento (/plan)`:**
  * **Motivação:** substituir a UI Web (`main.py web`) por um aplicativo nativo fora do navegador, eliminando o atrito operacional de operar missões, `PolicyEngine` e aprovações SHA-256 via comandos manuais no terminal.
  * **Arquitetura:** abas separadas em dois grupos funcionais — **Operação** (`Missão & Controle`, `PolicyEngine`) e **Leitura & Relatórios** (`Relatórios & Dossiês`, `Memória Nemori/A-MEM`, `Tríade ML & Saúde`) — baseada em *Situational Awareness* (Endsley), *Shneiderman Mantra* e *Human-AI Interaction* (Amershi et al.).
  * **Correção paralela:** corrigir o caractere `%` não escapado no `argparse` de `main.py missao executar --help`.

* **Evolução de Armas Ofensivas pós-Teste Real no TryHackMe — `Pendente (após UI Nativa)`:**
  * **Diagnóstico do teste de campo (Pickle Rick — `10.67.132.254`):** a colmeia completou o ciclo OODA sem violações de governança e destilou memória real no A-MEM, mas encerrou em `SEM_ACHADOS_CONFIRMADOS` por 3 gargalos práticos expostos fora de `127.0.0.1`:
    1. *Superfície rasa no `web_sonda`:* identificou `rotas_validas=2` (`/` e `/robots.txt`), mas hoje avalia apenas estrutura (`endpoints_api` e `formularios`). Não extrai comentários HTML (`<!-- ... -->`), não lê o conteúdo textual de `/robots.txt` e não enumera extensões comuns (`.php`, como `/login.php` e `/portal.php`), deixando o `validador_ofensivo` sem vetor de ataque.
    2. *Timeout do `nmap` sob latência de VPN:* quando o pivô para `SPORE_CLI_RECON` dispara sem porta fixa, o scan `-sT -sV` pela VPN (~150–250 ms/pacote) estoura o `OrcamentoTarefa(30s)`.
    3. *Inconsistência de postura no relatório:* missão iniciada com `postura="RED"` exibiu `Postura: BLUE` no cabeçalho do relatório consolidado.
  * **Plano de correção:**
    * Enriquecer `SPORE_WEB_SUPERFICIE` (`web_sonda`) com extração passiva de comentários HTML, parsing de `robots.txt` e enumeração leve de rotas/extensões web comuns (`.php`, `.bak`, painéis de login), propagando pistas estruturadas para o `validador_ofensivo`.
    * Calibrar `SPORE_CLI_RECON` (`nmap`) para ambientes de VPN, restringindo o primeiro contato sem porta explícita a `--top-ports` enxuto (ex.: top 50/100) mantendo `--version-intensity 2 --host-timeout 25s`.
    * Auditar a propagação do campo `postura` entre `iniciar_missao` e `relatorio`.

* **Aprendizado por currículo em CTFs (Em Andamento):** expandir a quilometragem real no TryHackMe após as melhorias acima para calibrar os pesos da Yuki/Nythral/Murphy e validar a evolução contínua de notas A-MEM entre salas.

### Médio Prazo

* **Oráculos determinísticos de validação:** garantir que toda confirmação de vulnerabilidade dependa de prova verificável no Cofre (marcadores canário, diferença real de estado), nunca apenas da afirmação do SLM.
* **Feedback de `stderr` no ciclo de Reflexion (Fase B):** mitigar limitações semânticas de modelos 3B na geração de flags CLI (ex.: `ncat -l` em vez de cliente) realimentando o erro real da execução no ciclo seguinte.

---

## 3. Em Análise (Pesquisa Exploratória / Longo Prazo)

Ideias alinhadas à visão do projeto, mas que dependem de maturação prévia do núcleo e só serão implementadas se fizerem sentido sem quebrar a simplicidade da arquitetura.

* **Evasão e execução sem shell (Tarefas Nativas / BOFs):** substituir comandos `argv` (barulhentos em árvores de processo/EDR) por um novo adaptador de `SessionTransport` baseado em op-codes nativos ou carregamento em memória (BOFs), mantendo o núcleo intacto.
* **Operação assíncrona (C2 / Beacons residentes):** evoluir o modelo de execução para cenários de longa duração com *sleep/jitter* controlado pela Murphy e *kill-date* determinístico, sem exigir que a máquina do operador fique online 24/7.
* **Autonomia controlada em programas VDP / Bug Bounty:** aplicar o agente em escopos públicos autorizados com `EnvelopeMandatoMissao` rígido, focando em PoCs limpas e zero falsos positivos.
