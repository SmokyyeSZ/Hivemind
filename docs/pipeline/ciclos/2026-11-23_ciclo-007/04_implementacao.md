---
cycle_id: "2026-11-23_ciclo-007"
stage: "04_implementacao"
author_role: "Estagio 2+3 - Implementacao, Auditoria & Validacao Real"
status: "COMPLETED_VERIFIED"
based_on:
  - "00_briefing.md"
  - "commit:4d51eb2"
  - "ADR-011"
updated_at: "2026-11-23T12:47:00-03:00"
---

# Relatório de Implementação — Ciclo 007

## 1. Alterações Entregues

### Frente 1 — UX Amigável, Clareza do `--ssh` Temporário, Roteamento NL & Opção 1
- [Core/tui_colonia.py](file:///C:/Users/FoolishWeaverr/Desktop/Estudos/Hivemind/Hivemind/Core/tui_colonia.py): banner inicial do Q4 reformulado explicando claramente: varredura externa automática com apenas IP/domínio, coleta interna local automática (`127.0.0.1`), requisito **temporário** de `--ssh usuario@alvo` para coleta interna remota (enquanto versões futuras buscarão acesso autonomamente), e atalhos `/guia`, `/help`, `/expand (F2)` e `/mouse (F3)`. Modo observador atualizado para aceitar `/guia` / `/exemplos`.
- [Core/console_soberano.py](file:///C:/Users/FoolishWeaverr/Desktop/Estudos/Hivemind/Hivemind/Core/console_soberano.py):
  - Adicionado `_eh_comando_cli_sem_barra(head, rest)` para impedir sequestro de frases em linguagem natural iniciadas por `"analisar ..."` ou `"dossie ..."` para o parser CLI estrito, mantendo compatibilidade com invocações CLI diretas sem barra (`analisar 127.0.0.1`, `dossie list`).
  - Adicionado comando `/guia` (alias `/exemplos`) e enriquecido `/help`.
  - Implementada **Opção 1** para alvo remoto sem `--ssh`: `executar_plano_cognitivo_multipasso()` preserva `FASE_EXTERNA`, evita gastar turno extra forçado do ReAct pedindo `conector_interno` quando `interno_viavel == False`, registra `SEM_CREDENCIAL_SSH` e exibe `[AVISO-SSH]` tanto no streaming (`callback_progresso`) quanto no resumo e topo do relatório Q4 com comando pronto (`/analisar <alvo> --ssh usuario@<alvo>`).
  - Adicionada 1 linha estática de orientação sobre `--ssh` no `system` prompt mantendo **100% KV cache byte-estático** (`sys_a == sys_b`, literal `"probes_internas": []`).
- [main.py](file:///C:/Users/FoolishWeaverr/Desktop/Estudos/Hivemind/Hivemind/main.py): atualizado help de `dossie run --ssh` explicando tratar-se de requisito temporário para alvos remotos.

### Frente 2 — Expansão Externa (`TLS/X.509`, `HTTP Security Headers/Cookies/CORS/Métodos`, `REDE_SONDA` passiva)
- [Core/analisador_servidor.py](file:///C:/Users/FoolishWeaverr/Desktop/Estudos/Hivemind/Hivemind/Core/analisador_servidor.py):
  - Extensão retrocompatível de `EndpointExterno` com `achados_seguranca: Tuple[str, ...] = ()` e `detalhes_tls: Tuple[str, ...] = ()`.
  - Ampliação de `parsear_saida_http_cabecalhos()` com detecção objetiva de HSTS ausente em HTTPS, CSP/X-Frame-Options/nosniff ausentes, cookies sem `HttpOnly`/`Secure`/`SameSite`, CORS wildcard (`*`) / `* + Credentials: true`, métodos perigosos (`PUT`, `DELETE`, `TRACE`, `CONNECT`), Basic Auth cleartext e banner exposure.
  - Novas funções stdlib IPv4 explícitas `inspecionar_tls_alvo()` (cadeia confiável vs autoassinada, SHA-256 prefix, protocolo TLS, cifra, validade/expiração X.509) e `inspecionar_http_cabecalhos_alvo()` (`HEAD /` + `OPTIONS /`).
  - Propagação de `achados_seguranca` e `detalhes_tls` em `parsear_saida_tcp_sonda()` e união sem sobrescrita no `CorrelatorExternoInterno`.
- [Spores/spore_chassis.py](file:///C:/Users/FoolishWeaverr/Desktop/Estudos/Hivemind/Hivemind/Spores/spore_chassis.py): em `REDE_SONDA`, mantido `ClienteSporeTCP.enviar_comando(..., {"acao": "SONDAR"})` como primário para `NoServidorTCP`, com fallback IPv4 seguro `_sondar_banner_passivo_ipv4()` (banner passivo SSH/SMTP/FTP/POP3 + HTTP `HEAD`/`OPTIONS` + TLS/X.509) para serviços TCP não-miceliais, mantendo recusa imediata em `ConnectionRefusedError`.
- [Core/console_soberano.py](file:///C:/Users/FoolishWeaverr/Desktop/Estudos/Hivemind/Hivemind/Core/console_soberano.py): adicionado `_enriquecer_superficie_externa_tls_http()` ao fim da `FASE_EXTERNA` (governado por Target Scope Pinning e `PolicyEngine`), mais união sem sobrescrita em `_mesclar_endpoint_externo()` e seção `[EXTERNO_TLS_HTTP]` no Q4.

### Frente 3 — Hardening Interno SSH (Degrau A + Degrau B — 4 Livros Curados)
- [Core/analisador_servidor.py](file:///C:/Users/FoolishWeaverr/Desktop/Estudos/Hivemind/Hivemind/Core/analisador_servidor.py):
  - Registradas **18 novas sondas POSIX** na `_SONDAS_INTERNAS_ALLOWLIST` (`shell=False`, validadas via `validar_argv_ssh_seguro`):
    - **Degrau A**: `sshd_config_eff`, `sshd_config_file`, `sysctl_hardening`, `lsm_active`, `mac_apparmor`, `mac_selinux`, `cron_dir`, `cron_user`, `ssh_user_perms`, `passwd_accounts`, `docker_sock_perm`, `containers_podman`, `mounts_security`.
    - **Degrau B**: `exports_nfs`, `ld_so_preload`, `net_promisc`, `packet_sockets`, `kernel_modules`.
  - Proteções críticas implementadas: `sshd -T` exit 255 local sem abortar transporte SSH; ausências opcionais benignas suprimidas de ruído em `erros_nao_fatais` (`_eh_ausencia_opcional_benigna`); detecção de montagens compartilhadas via regex sem literais `"/tmp"`; diagnóstico `[DICA-SSH]` preservando 100% do `stderr` OpenSSH bruto; parser isolado em `_interpretar_saidas_extras_posix()`.
  - Extensão retrocompatível de `PosturaInternaSnapshot` (`sshd_config_resumo`, `sysctl_hardening`, `mac_status`, `contas_privilegiadas`, `montagens_seguranca`, `integridade_host`), ampliação de `CorrelatorExternoInterno.correlacionar()` e callout `[!tip]` + resumo estendido em `formatar_dossie_obsidian_md()`.

## 2. Verificação Objetiva Executada (Zero Mocks & `-W error::ResourceWarning`)
- **Auditoria Forense AST Zero-Mocks:**
  - Comando: `python -X faulthandler -W error::ResourceWarning -u -m unittest Hivemind\Hivemind\tests\test_auditoria_forense_zero_mocks_global.py -v`
  - Resultado: **9/9 OK** (`3.560s`).
- **Suíte Completa (`tests/test_*.py` incluindo novos testes em [test_ciclo_007_expansao_ux.py](file:///C:/Users/FoolishWeaverr/Desktop/Estudos/Hivemind/Hivemind/tests/test_ciclo_007_expansao_ux.py)):**
  - Comando: `python -X faulthandler -W error::ResourceWarning -u -m unittest discover -s Hivemind\Hivemind\tests -t Hivemind\Hivemind -p "test_*.py" -v`
  - Resultado: **`Ran 218 tests in 205.054s` -> `OK (skipped=8)`** (`0` falhas, `0` erros, `0 ResourceWarning`, sendo os 8 skips exclusivamente os testes `[LINUX-BANCADA]` / Win32 nativo em SO oposto).
- **Integridade do Banco `hivemind.db` (WAL):**
  - `db checkpoint`: `busy=0, log_frames=0, checkpointed_frames=0`
  - `db integrity`: `integrity_check="ok"`
