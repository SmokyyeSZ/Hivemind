---
cycle_id: "2026-11-23_ciclo-007"
stage: "00_briefing"
author_role: "Estagio 1 - Alinhamento & Contrato (Arquiteto + Especialista de Campo)"
status: "APPROVED_FOR_EXECUTION"
based_on:
  - "commit:4d51eb2"
  - "ADR-010"
  - "Hivemind/Livros/ (4 livros curados)"
updated_at: "2026-11-23T12:20:00-03:00"
---

# Briefing — Ciclo 007: Expansão Externa (TLS/HTTP), Hardening Interno SSH (Degrau A + B) & Clareza UX (`--ssh`)

## 1. Objetivo do Ciclo
Evoluir a análise unificada **Externa x Interna** do **HIVEMIND** mantendo intactos os invariantes arquiteturais (`Zero Mocks`, `Fail-Fast LLM rc == 4`, `100% Byte-Static KV Cache`, `PolicyEngine` soberano, SQLite WAL íntegro e `Air-Gap Git`), atacando três frentes em pacote único:

1. **Frente 1 — UX Amigável, Clareza do `--ssh` Temporário, Roteamento NL & Fluxo Opção 1:**
   - Banner inicial do Q4 (`Core/tui_colonia.py`) explicando claramente: varredura externa automática com apenas IP/domínio, coleta interna local automática (`127.0.0.1`), requisito **temporário** de `--ssh usuario@host [--chave caminho]` para coleta interna remota (enquanto versões futuras da colônia buscarão acesso autonomamente), e atalhos `/guia`, `/help`, `/expand (F2)`, `/mouse (F3)`.
   - Novo comando `/guia` (alias `/exemplos`) e enriquecimento de `/help` e CLI (`main.py dossie run --ssh`).
   - Correção de roteamento NL vs CLI em `Core/console_soberano.py` via `_eh_comando_cli_sem_barra(head, rest)`, evitando sequestrar frases em linguagem natural iniciadas por `"analisar ..."` ou `"dossie ..."` para o parser CLI estrito.
   - Fluxo **Opção 1** para alvo remoto sem `--ssh`: executa `FASE_EXTERNA` normalmente, evita queimar turno extra forçado do ReAct pedindo `conector_interno`, registra `SEM_CREDENCIAL_SSH` e exibe `[AVISO-SSH]` no stream e no topo do relatório Q4 com comando pronto para copiar (`/analisar <alvo> --ssh usuario@<alvo>`).
   - Diagnósticos `[DICA-SSH]` preservando 100% do `stderr` bruto OpenSSH em falhas de autenticação, timeout ou host key.
   - 1 linha estática de orientação `--ssh` no system prompt mantendo **100% KV cache byte-estático** (`sys_a == sys_b`, literal `"probes_internas": []`).

2. **Frente 2 — Expansão Externa (`TLS/X.509`, `HTTP Security Headers/Cookies/CORS/Métodos`, `REDE_SONDA` passiva):**
   - `Core/analisador_servidor.py`: extensão retrocompatível de `EndpointExterno` (`achados_seguranca`, `detalhes_tls`), ampliação de `parsear_saida_http_cabecalhos()`, e novas funções reais IPv4 stdlib `inspecionar_tls_alvo()` e `inspecionar_http_cabecalhos_alvo()`.
   - `Spores/spore_chassis.py`: em `REDE_SONDA`, manter `ClienteSporeTCP.enviar_comando(..., {"acao": "SONDAR"})` como primário para nós miceliais `NoServidorTCP`, com fallback seguro IPv4 para banner passivo / TLS / `HTTP HEAD` apenas quando a resposta não for JSON micelial válido.
   - `Core/console_soberano.py`: enriquecimento automático pós-`FASE_EXTERNA` (dentro de `escopo_pinado` e `PolicyEngine`) com inspeção TLS/HTTP antes de `CorrelatorExternoInterno.correlacionar()`.

3. **Frente 3 — Expansão Interna SSH + Correlação (`Degrau A` + `Degrau B` — 4 Livros Curados de `Hivemind/Livros/`):**
   - Fontes técnicas aplicadas (excluindo `The Hacker Playbook 3`, cifrado com AES-128 e mantido intacto):
     - *The Web Application Hacker's Handbook (2e)*: cabeçalhos HTTP de segurança, flags de cookies (`Secure`, `HttpOnly`, `SameSite`), CORS (`*` + `Credentials`), métodos perigosos e Basic Auth em cleartext.
     - *Attacking Network Protocols* (`attackingnetworkprotocols_ebook.pdf`): handshake/validação TLS/X.509 e leitura de banners TCP não-miceliais.
     - *Testes de Invasão (Georgia Weidman)*: auditoria `sshd_config`, `sysctl`, contas UID `0` extras, permissões `~/.ssh` e `docker.sock`, exportações NFS permissivas (`/etc/exports`), montagens sem `noexec`/`nosuid`/`nodev`, cron.
     - *The Art of Memory Forensics* (Parte III — Linux) + *Practical Binary Analysis*: integridade de linker/execução (`/etc/ld.so.preload`), interfaces `PROMISC` (`ip -d link show`), sockets raw/packet (`/proc/net/packet`), módulos do kernel (`lsmod`) e estado LSM (`AppArmor`/`SELinux`).
   - Todas as novas sondas registradas em `_SONDAS_INTERNAS_ALLOWLIST` com `argv` estrito (`shell=False`, sem metacharacteres, sem caminho fixo literal proibitivo) e tratamento limpo de ausências opcionais benignas.
   - Extensão retrocompatível de `PosturaInternaSnapshot`, ampliação de `CorrelatorExternoInterno.correlacionar()` com alertas classificados (`[HTTP-*]`, `[TLS-*]`, `[CIS/*]`, `[ATT&CK-*]`) e atualização de `formatar_dossie_obsidian_md()`.

## 2. Critérios de Aceitação & Verificação
- `test_auditoria_forense_zero_mocks_global.py`: `9/9` OK (`-X faulthandler -W error::ResourceWarning`).
- Suíte completa `tests/test_*.py`: `0` falhas, `0` erros, `0 ResourceWarning`, cobrindo cenários reais com sockets loopback TCP/TLS/HTTP e arquivos temporários.
- `test_otimizacao_llm_e_kv_cache.py`: `sys_a == sys_b` preservado.
- `hivemind.db`: `db checkpoint` `(0, 0, 0)` e `db integrity` `"ok"`.
- Commit + tag exclusivamente locais em `work/ufu-development` (Air-Gap Git estrito).
