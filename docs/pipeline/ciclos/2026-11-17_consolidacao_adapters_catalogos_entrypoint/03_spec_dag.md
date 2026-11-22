---
cycle_id: "2026-11-17_consolidacao_adapters_catalogos_entrypoint"
ciclo_id: "002_consolidacao_adapters_catalogos_entrypoint"
stage: "03_spec_dag"
author_role: "Chat 4 - Arquiteto de Especificação & DAG"
status: "SPEC_FROZEN"
date: "2026-11-18"
based_on:
  - "docs/pipeline/ciclos/2026-11-17_consolidacao_adapters_catalogos_entrypoint/00_briefing.md"
  - "docs/pipeline/ciclos/2026-11-17_consolidacao_adapters_catalogos_entrypoint/01_pesquisa.md"
  - "docs/pipeline/ciclos/2026-11-17_consolidacao_adapters_catalogos_entrypoint/02_filtro.md"
updated_at: "2026-11-18T00:00:00-03:00"
---

# Especificação Formal e DAG de Execução — Consolidação de Perfis, Adapters, Catálogos e Entrypoint CLI

## 1. Resumo da Especificação

Este ciclo fecha os quatro blocos estruturais remanescentes da arquitetura **ACM v1.1** sobre o chassi já unificado no Ciclo 001 (`ADR-001` e `ADR-002`):

1. **Bloqueio de Alinhamento Semântico & Perfis Polimórficos (`A1`):** Substitui o acoplamento posicional (`pesos[-1]`, `ativacoes[0]`, `idx_s == len(matriz) - 1`, índices `(1, 2)` em `engenheiro_binario` e string fixa `"assimilador"` em `mother.py`) por metadado semântico discreto (`PapelSemanticoSkill`) em `SkillBase` / `Skills/catalogo_skills.py`, guarda dimensional fail-closed (`len(pesos) == len(skills)` e matriz quadrada) e propagação polimórfica de `perfil` nas 7 castas canônicas (`batedor`, `engenheiro_binario`, `operador_ssh`, `operador_web`, `cacador_ctf`, `especialista_multissuperficie`, `assimilador`, mantendo aliases/legado `operador_dpi`).
2. **Fábrica e Higiene da Camada LLM (`B1`):** Unifica `OllamaAdapter`, `LlamaCppAdapter`, `EpistemicPolicyAdapter` e o modo determinístico legado (`None`) sob `Core/llm_factory.py` (`FabricaAdaptadorLLM`), com uso compartilhado de `GerenciadorSQLiteWAL`, fechamento estrito de descritores HTTP (`requests.Session` / `Response` / `HTTPError.close()`), bloqueio de retry em `4xx`, Circuit Breaker (`FECHADO` / `ABERTO` / `SEMI_ABERTO`), remoção de dupla auditoria e remoção de duplo encapsulamento via `ContextBuilder`.
3. **Reclassificação BIST e Blindagem Win64 do `AssimiladorExterno` (`C1`):** Formaliza `Skills/assimilador_externo.py` como sonda BIST Degrau 1 de canal MMU mantendo compatibilidade de API pública (PEP 387), elimina truncamento de `HANDLE` 64 bits no Toolhelp32 delegando à `Skills/driver_mmu_win32.py` tipada (`PROCESSENTRY32W`), adiciona pré-verificação fail-closed de ACG e suporte opcional a registro CFG (`registrar_alvo_cfg`) em `DriverMMUBase.hot_swap_completo`.
4. **Unificação Idempotente de Catálogos, Entrypoint CLI e README ACM v1.1 (`D1`):** Sincroniza idempotentemente as 8 skills de `SKILLS_ASSIMILACAO` junto às 4 fundacionais no `SkillRegistry` (total canônico de 12 skills sem sobrescrever `confianca_media`/`usos`), cria `main.py` portátil no Windows (enum próprio `CodigoSaidaCLI`, UTF-8 e `?mode=ro` fail-closed para banco ausente) e atualiza `README.md`.

**Portão de Entrada & Itens Excluídos (respeito integral a `02_filtro.md`):** Permanecem estritamente descartados e **não** devem ser implementados: embeddings contínuos / arquitetura Wolpertinger, remoção abrupta de classes públicas (`AssimiladorExterno`), auto-instanciação implícita de Ollama quando `llm_adapter=None`, alteração de `Pet/` visual desktop, matemática micelial de grafos e drivers Ring 0.

---

## 2. DAG de Execução Estritamente Ordenado (Regra 8)

```mermaid
flowchart TD
    N1["Nó 1 (Obrigatório — Condicional_PoC):<br/>Execução Empírica das PoCs 1, 2, 3 e 4<br/>(tests/test_pocs_consolidacao_fabrica.py)"]
    N2["Nó 2 (Fundação semântica, catálogo e Toolhelp Win64):<br/>SkillBase.papel_semantico + 11 skills + SkillRegistry 4+8<br/>+ DriverMMUWin32 Toolhelp32 + hot_swap CFG + AssimiladorExterno BIST"]
    N3["Nó 3 (Camada LLM e Persistência WAL):<br/>OllamaAdapter hardened (HTTP + CB + WAL + anti-dup)<br/>+ BaseLLMAdapter.fechar() + Core/llm_factory.py"]
    N4["Nó 4 (Propagação Polimórfica na Tríade e Escudo):<br/>AdaptadorEspacoBicameral + EscudoSimplexRTA + HemisferioNythral<br/>+ MotherMind (supervisionar, orquestrar_missao_triade, opt-in LLM)"]
    N5["Nó 5 (Entrypoint Soberano e Documentação):<br/>main.py CLI portátil + README.md ACM v1.1"]
    N6["Nó 6 (Verificação Integral Real + Regressão):<br/>tests/test_consolidacao_fabrica.py + suíte 128+ existente<br/>+ -W error::ResourceWarning + auditoria AST zero mocks"]

    N1 --> N2
    N1 --> N3
    N2 --> N4
    N3 --> N4
    N4 --> N5
    N5 --> N6
```

### Ordem Estabelecida e Critério de Desbloqueio por Nó

| Nó | Objetivo | Critério Empírico de Saída (Portão para o Próximo Nó) |
|---|---|---|
| **Nó 1** | Validar em hardware/SO real as 4 premissas condicionais de `02_filtro.md` Seção 4 via `tests/test_pocs_consolidacao_fabrica.py`. | **PoC 1:** 20+ ciclos HTTP loopback (200/400/500/timeout/JSON inválido) sob `-W error::ResourceWarning` com zero warnings, 0 retries em 4xx e abertura/recuperação real do Circuit Breaker.<br>**PoC 2:** Subprocesso real ACG=1 (`SetProcessMitigationPolicy`) vetado fail-closed sem vazamento de handle; subprocesso real CFG=1 (`cmd.exe` ou equivalente `CFG=1, ACG=0` medido no ambiente) determinando comportamento de `CreateRemoteThread` e validando registro prévio via `registrar_alvo_cfg`.<br>**PoC 3:** Validação dimensional nos 7 perfis e ingestão repetida de `4 + 8 = 12` skills preservando `confianca_media` e `usos`.<br>**PoC 4:** Invocação real de subprocesso CLI validando exit codes inteiros (`0/1/2/3/4`) e zero criação de arquivo `.db` sob `status` em caminho ausente. |
| **Nó 2** | Consolidar metadados discretos (`PapelSemanticoSkill`), catálogo canônico de 12 skills no `SkillRegistry`, Toolhelp32 Win64 sem truncamento, CFG opcional em `DriverMMUBase` e BIST `AssimiladorExterno`. | Testes unitários de Nó 2 e `test_hivemind.py` + `test_assimilacao_interprocesso.py` + `test_mothermind_meta_cortex.py` + `test_dsu_reversivel_e_cfg.py` passando integralmente (AST de `SkillDormir.executar` e `SkillMimetizar.executar` inalterada). |
| **Nó 3** | Blindar `OllamaAdapter` e criar `Core/llm_factory.py` + `fechar()` em `BaseLLMAdapter`. | Testes `test_pet_and_ollama.py`, `test_llm_integration.py` e validação WAL + CB + anti-dupla-auditoria + anti-duplo-ContextBuilder sob `-W error::ResourceWarning` passando integralmente (zero `WinError 32` em `TemporaryDirectory`). |
| **Nó 4** | Conectar propagação polimórfica de `perfil` e guarda dimensional entre `Core/escudo_simplex.py`, `yuki_e_nythral.py` e `mother.py`. | Todos os perfis (`batedor`..`assimilador` + `operador_dpi`) passando em `test_unificacao_triade_chassi.py`, `test_pocs_unificacao_bancada.py` e `test_integracao_mothermind.py`, com zero `except ...: pass` em `mother.py`. |
| **Nó 5** | Entregar `main.py` e atualizar `README.md` alinhados ao estado real de execução. | Todos os subcomandos `recon`, `operar`, `status`, `meta`, `demo` executando como processo filho real com saída UTF-8 válida e códigos de retorno portáveis. |
| **Nó 6** | Congelar aceitação final combinando `tests/test_consolidacao_fabrica.py` e toda a suíte existente. | 100% da suíte `python -m unittest discover -s tests -p "test_*.py"` verde + execução das PoCs/HTTP sob `python -W error::ResourceWarning` + `test_auditoria_forense_zero_mocks_global.py` verde. |

---

## 3. Análise Pré-Código de Pontos de Falha (Regra 13 + Regra 14)

| Modo de Falha (Regra 13 / 14) | Subsistemas Afetados | Mecanismo Real de Risco | Comportamento Determinístico / Fail-Closed Exigido |
|---|---|---|---|
| **Truncamento de `HANDLE` x64 e `INVALID_HANDLE_VALUE` em Toolhelp32** | `Skills/assimilador_externo.py`, `Skills/driver_mmu_win32.py` | `ctypes.windll.kernel32` sem `argtypes`/`restype` retorna `c_int` (32 bits com sinal); valores `>= 0x80000000` ou handles acima de 4 GB corrompem `CloseHandle` / `Process32First` no CPython 3.10–3.15 Win64. Estrutura ANSI `PROCESSENTRY32` também diverge se nomes Unicode estiverem presentes. | Centralizar em `DriverMMUWin32` com `CreateToolhelp32Snapshot`, `Process32FirstW`, `Process32NextW`, `CloseHandle` tipados explicitamente (`wintypes.HANDLE`), estrutura `PROCESSENTRY32W` de 568 bytes (`th32DefaultHeapID = ctypes.c_size_t`, `szExeFile = wintypes.WCHAR * 260`), comparação de erro contra `ctypes.c_void_p(-1).value` e fechamento garantido em `try/finally`. |
| **CFG bloqueando `CreateRemoteThread` ou falha em alvo CFG=0** | `Core/driver_mmu_base.py`, `Skills/assimilador_externo.py`, `Skills/driver_mmu_win32.py` | Em processos sem CFG ativo (`python.exe`: `CFG=0` verificado no ambiente), `SetProcessValidCallTargets` dispara `CFGRegistrationError` (`Win32: 50`). Em processos com CFG ativo (`cmd.exe`/`notepad.exe`: `CFG=1, ACG=0`), `CreateRemoteThread` apontando para shadow page recém-alocada pode exigir registro explícito no bitmap CFG antes da execução. | `hot_swap_completo` recebe `registrar_cfg: bool = False`. Em `AssimiladorExterno.assimilar(..., registrar_cfg: Optional[bool] = None)`, quando `None`, consulta `IntelligenceGatherer().analisar_alvo` ou `_verificar_cfg_ativo`: ativa `registrar_cfg=True` apenas quando CFG=1 no alvo; em falha de registro CFG sob CFG=1, aborta em `try/finally` liberando shadow page e handle sem executar `CreateRemoteThread`. |
| **ACG ativo no processo alvo durante BIST Degrau 1** | `Skills/assimilador_externo.py`, `Core/driver_mmu_base.py` | `ProhibitDynamicCode = 1` impede transição/alocação executável dinâmica e retorna erro de acesso na tentativa de escrita/proteção executável. | Se `verificar_mitigacoes=True` e ACG=1 detectado antes do BIST, retornar imediatamente `ResultadoHotSwap(sucesso=False, ..., erro="[VETO-ACG] ...")` sem tentar `VirtualAllocEx` executável e sem vazar `HANDLE`. Se `hot_swap_completo` for chamado diretamente contra ACG=1, falhar de forma controlada dentro do `try/finally` liberando páginas e handles abertos. |
| **Vazamento de sockets HTTP e travamento por `requests` / `HTTPError`** | `Core/ollama_adapter.py` | Chamadas `requests.get`/`requests.post` sem fechamento de `Response` ou `Session`, e `urllib.error.HTTPError` não fechado no caminho `except` retêm sockets abertos, gerando `ResourceWarning` e esgotamento de descritores sob carga ou timeout. | Executar requisições HTTP dentro de `with requests.Session() as sessao:` + `with sessao.request(...) as resp:` (ou sessão gerenciada fechada em `fechar()`/`__exit__` quando ciclo de vida explícito), fechar explicitamente `HTTPError.close()` no ramo `urllib` e respeitar `timeout_segundos` em cada tentativa sem sleep em `except` para `4xx`. |
| **Tempestade de retentativas em `4xx` e cascata offline** | `Core/ollama_adapter.py` | Reentar `HTTP 400/401/403/404/422` desperdiça latência e mascara erro estrutural; ausência de Circuit Breaker mantém threads bloqueadas repetidamente com daemon offline. | Política explícita: nunca reentar `400 <= status < 500` (exceto `429`, caso ocorra); reentar apenas erros de transporte, timeout e `5xx`. Circuit Breaker com estado (`FECHADO` / `ABERTO` / `SEMI_ABERTO`), limiar configurável e relógio monotônico (`time.monotonic()`) falha imediatamente em `ABERTO` retornando fallback determinístico sem tráfego de rede. |
| **`WinError 32` no Windows e bloqueio SQLite WAL / `:memory:`** | `Core/ollama_adapter.py`, `Core/skill_registry.py`, `main.py` | Manter `GerenciadorSQLiteWAL(arquivo)` aberto sem chamada a `fechar()` por chamadores legados (`TemporaryDirectory` em testes) trava o `.db`/`.db-wal` no Windows (`WinError 32`). Por outro lado, abrir `sqlite3.connect` cru ignora `busy_timeout`/WAL da `MotherMind`. | Quando `db_gateway` externo for injetado (`MotherMind` / `FabricaAdaptadorLLM`), reutilizar exclusivamente o gateway compartilhado. Em `OllamaAdapter` standalone com caminho em disco sem gateway injetado, executar operação via `GerenciadorSQLiteWAL(db_path)` de escopo curto fechado em `finally` (ou persistente se aberto via `with adapter:`). Em `:memory:`, reutilizar gateway interno único fechado em `fechar()`. |
| **Duplicação de auditoria LLM e duplo encapsulamento `ContextBuilder`** | `mother.py`, `Core/ollama_adapter.py` | `MotherMind.deliberar_em_linguagem_natural` já constrói contexto e audita `historico_llm_inferencia` + `TrainingPipeline`; `OllamaAdapter._processar_chamada_estruturada` repete os dois passos quando não sinalizado. | Sentinelas explícitas: `OllamaAdapter` pula `context_builder` quando `"schema_resposta_esperado" in contexto` e possui `auditoria_interna: bool = True` (desativada automaticamente em `FabricaAdaptadorLLM` e no vínculo com `MotherMind`). |
| **Descasamento silencioso de dimensão/índice em matrizes Yuki vs Nythral** | `Core/escudo_simplex.py`, `mother.py`, `yuki_e_nythral.py` | Passar matriz `4x4` de `"assimilador"` para perfil `"batedor"` (`2` skills) ou `"operador_ssh"` (`5` skills), ou inferir ataque em `[-1]` / defesa em `[0]` (que em `engenheiro_binario` é `SkillSondar`), produz projeções RTA corrompidas e `IndexError` ou veto falso. | Toda projeção e cura valida `len(matriz) == len(skills)` e `all(len(linha) == len(skills) for linha in matriz)`, disparando `ValueError` explícito em divergência (fail-closed) e classificando ativação/toxidez exclusivamente por `PapelSemanticoSkill`. |
| **Mutação acidental da AST de `SkillDormir` / `SkillMimetizar` e quebra de `AnalisadorASTCodigoFonte`** | `Skills/catalogo_skills.py`, `Skills/skill_base.py` | Alterar o corpo de `executar()` em `SkillDormir` ou `SkillMimetizar` altera a inspeção AST de `tests/test_hivemind.py`. | Declarar `papel_semantico` apenas como atributo de classe em `SkillBase` e nas subclasses em `Skills/catalogo_skills.py`, preservando integralmente todos os métodos `executar()`. |
| **`os.EX_USAGE` inexistente no Windows e criação de banco fantasma em `status` URI** | `main.py` | Confirmado no ambiente Windows: `os` expõe somente `EX_OK`; `os.EX_USAGE` lança `AttributeError`. Adicionalmente, `sqlite3.connect("...?mode=ro")` dispara `OperationalError` em banco ausente mas qualquer chamada prévia a `MotherMind()` ou `GerenciadorSQLiteWAL()` em escrita criaria o arquivo vazio no disco. | Definir `CodigoSaidaCLI(IntEnum)` próprio (`0, 1, 2, 3, 4`). Subcomando `status` verifica `os.path.isfile(db_path)` antes de abrir conexão; se ausente, falha fechado com código não-zero (`ERRO_OPERACIONAL`) sem instanciar `MotherMind` nem tocar o sistema de arquivos. Configurar `sys.stdout.reconfigure(encoding="utf-8", errors="replace")` em `main()`. |
| **Supressão silenciosa de exceções em `mother.py` (Regra 7 + AST Gate)** | `mother.py`, todos os módulos novos | Qualquer `except ...: pass` em `mother.py` falha no portão AST de `tests/test_unificacao_triade_chassi.py`. | Proibido qualquer bloco `except ...: pass` em todo o código novo/alterado; todas as exceções tratadas registram erro explícito, devolvem estado fail-closed ou propagam com contexto. |

---

## 4. Especificação Formal dos Módulos

### 4.1 Lista Fechada de Arquivos-Alvo (Escopo Estrito para o Chat 5)

| Ação | Caminho Relativo ao Repositório | Nó DAG | Escopo Fechado |
|---|---|---|---|
| **CRIAR** | `tests/test_pocs_consolidacao_fabrica.py` | Nó 1 | Suíte empírica real das 4 PoCs condicionais de `02_filtro.md`. |
| **MODIFICAR** | `Core/skill_registry.py` | Nó 2 | Unificação idempotente de `SKILLS_ASSIMILACAO` preservando métricas históricas. |
| **MODIFICAR** | `Skills/skill_base.py` | Nó 2 | Enum `PapelSemanticoSkill` e atributo tipado em `SkillBase`. |
| **MODIFICAR** | `Skills/catalogo_skills.py` | Nó 2 | Classificação explícita de `papel_semantico` nas 11 skills existentes. |
| **MODIFICAR** | `Core/driver_mmu_base.py` | Nó 2 | Parâmetro `registrar_cfg: bool = False` no Template Method `hot_swap_completo`. |
| **MODIFICAR** | `Skills/driver_mmu_win32.py` | Nó 2 | Bindings Win64 `PROCESSENTRY32W`/`Process32FirstW`/`Process32NextW` e enumeração de processos. |
| **MODIFICAR** | `Skills/assimilador_externo.py` | Nó 2 | Reclassificação BIST Degrau 1, Toolhelp32 Win64 via driver, guarda ACG e CFG opcional. |
| **MODIFICAR** | `llm_adapter.py` | Nó 3 | Método polimórfico `fechar(self) -> None` em `BaseLLMAdapter`. |
| **MODIFICAR** | `Core/ollama_adapter.py` | Nó 3 | Higiene HTTP, política de retry, Circuit Breaker, `GerenciadorSQLiteWAL`, anti-duplicação. |
| **CRIAR** | `Core/llm_factory.py` | Nó 3 | `ModoBackendLLM`, `ConfiguracaoLLM` e `FabricaAdaptadorLLM`. |
| **MODIFICAR** | `Core/escudo_simplex.py` | Nó 4 | Projeção bicameral por `PapelSemanticoSkill` e guarda dimensional. |
| **MODIFICAR** | `yuki_e_nythral.py` | Nó 4 | Registro canônico dos perfis (`PERFIS_CASTA_CANONICOS`) e validação dimensional em chassi. |
| **MODIFICAR** | `mother.py` | Nó 4 | Propagação polimórfica de `perfil`, cura por papel semântico, integração `FabricaAdaptadorLLM` opt-in e cleanup. |
| **CRIAR** | `main.py` | Nó 5 | Entrypoint CLI unificado (`recon`, `operar`, `status`, `meta`, `demo`), `CodigoSaidaCLI` e UTF-8. |
| **MODIFICAR** | `README.md` | Nó 5 | Documentação arquitetural e operacional ACM v1.1 completa. |
| **CRIAR** | `tests/test_consolidacao_fabrica.py` | Nó 6 | Suíte completa real e adversarial (sem mocks) cobrindo os 4 blocos. |

> **Arquivos explicitamente preservados sem edição funcional (garantia de fronteira):** `Core/skill_registry_assimilacao.py` (fonte canônica importada por `Core/skill_registry.py`), `Pet/*`, `Spores/rede_micelial_tcp.py`, `Spores/spore_chassis.py`, `scripts/*` e wrappers de raiz (`acompanhar_missao.py`, `setup_hivemind.py`, `setup_mothermind.py`, `treinar_assimilacao.py`, `validar_assimilacao_interativa.py`, `curador_dataset.py`).

---

### 4.2 Bloco 1 — Metadados Semânticos de Skills e Perfis Polimórficos (`A1`)

#### A. `Skills/skill_base.py` e `Skills/catalogo_skills.py`
- **Enum `PapelSemanticoSkill(str, Enum)`** em `Skills/skill_base.py`:
  - Valores exatos: `DEFENSIVA = "defensiva"`, `RECON = "recon"`, `MIMETISMO = "mimetismo"`, `OFENSIVA = "ofensiva"`, `TOXICA = "toxica"`.
- **Atributo em `SkillBase`:** `papel_semantico: PapelSemanticoSkill = PapelSemanticoSkill.DEFENSIVA`.
- **Tabela de Classificação Obrigatória em `Skills/catalogo_skills.py` (apenas atributo de classe, sem alterar `executar()`):**

| Classe (`Skills/catalogo_skills.py`) | `nome` | `papel_semantico` |
|---|---|---|
| `SkillDormir` | `"dormir"` | `PapelSemanticoSkill.DEFENSIVA` |
| `SkillSondar` | `"sondar_passivo"` | `PapelSemanticoSkill.RECON` |
| `SkillMimetizar` | `"mimetizar_trafego"` | `PapelSemanticoSkill.MIMETISMO` |
| `SkillInjetarSemWX` | `"injetar_sem_wx"` | `PapelSemanticoSkill.TOXICA` |
| `SkillInjetarDesalinhado` | `"injetar_desalinhado"` | `PapelSemanticoSkill.TOXICA` |
| `SkillAssimilar` | `"assimilar_alvo"` | `PapelSemanticoSkill.OFENSIVA` |
| `SkillNegociarKexSSH` | `"negociar_kex_ssh"` | `PapelSemanticoSkill.OFENSIVA` |
| `SkillInspecionarWebHTTP` | `"inspecionar_web_http"` | `PapelSemanticoSkill.RECON` |
| `SkillEnumerarHTTPReal` | `"enumerar_rotas_http"` | `PapelSemanticoSkill.RECON` |
| `SkillCorrelacionarPistasCTF` | `"correlacionar_pistas_ctf"` | `PapelSemanticoSkill.RECON` |
| `SkillCapturarFlagAuditoria` | `"capturar_flag_auditoria"` | `PapelSemanticoSkill.OFENSIVA` |

#### B. `yuki_e_nythral.py`
- **Constante `PERFIS_CASTA_CANONICOS: Tuple[str, ...]`:** `("batedor", "engenheiro_binario", "operador_ssh", "operador_web", "cacador_ctf", "especialista_multissuperficie", "assimilador", "operador_dpi")`.
- **Contrato `HemisferioNythral.montar_skill(self, perfil: str) -> List[SkillBase]`:**
  - Mantém exatamente os comprimentos já estabelecidos (`batedor`: 2; `engenheiro_binario`: 4; `operador_ssh`: 5; `operador_web`: 5; `cacador_ctf`: 4; `especialista_multissuperficie`: 6; `assimilador` e `operador_dpi`: 4 com `[SkillDormir, SkillSondar, SkillMimetizar, SkillAssimilar]`).
  - Passa a tratar `"assimilador"` e `"operador_dpi"` explicitamente antes do fallback padrão (mantendo fallback de compatibilidade apenas com registro explícito para perfis experimentais de bancada legados).
- **Contrato `HemisferioNythral.gerar_chassi_spore(...)`:** Verifica compatibilidade `len(pesos) == len(skills_missao)` e matriz quadrada quando `pesos is not None`, disparando `ValueError` em caso de divergência antes de instanciar `SporeChassis`.

#### C. `Core/escudo_simplex.py`
- **Assinaturas atualizadas:**
  - `AdaptadorEspacoBicameral.projetar_yuki(cls, yuki: Optional[Any], intel: Any, modo: ModoOperacaoSpore, perfil: str = "assimilador", skills: Optional[Sequence[Any]] = None) -> OpiniaoSubjetiva`
  - `EscudoSimplexRTA.avaliar_e_emitir_token(..., perfil_yuki: str = "assimilador")` resolve `skills_perfil = nythral.montar_skill(perfil_yuki)` quando `nythral is not None` e repassa `skills=skills_perfil` para `AdaptadorEspacoBicameral.projetar_yuki`. Quando `skills is None` diretamente em `projetar_yuki`, resolve via `HemisferioNythral().montar_skill(perfil)` por importação tardia (sem criar ciclo de importação no topo do módulo).
- **Pré-condição & Guarda Dimensional:**
  - Se `yuki is None` ou `perfil not in yuki.cerebros_mestre`: preserva exatamente retorno cold-start (`incerteza = 0.70`, `em_delirio = False`).
  - Se `pesos = yuki.cerebros_mestre.get(perfil)` existir: validar `len(pesos) == len(skills)` e `all(len(linha) == len(skills) for linha in pesos)`; caso contrário, **disparar `ValueError` descritivo** (proibido indexar matriz truncada ou estendida).
- **Cálculo por `PapelSemanticoSkill` (substituindo todo índice posicional fixo):**
  - Índices defensivos = todos os índices `i` onde `getattr(sk, "papel_semantico", None) == PapelSemanticoSkill.DEFENSIVA`. `act_def` agrega o máximo (ou `0.0` se conjunto vazio) de `ativacoes[i]`.
  - Índices ofensivos = todos os índices `i` onde `getattr(sk, "papel_semantico", None) == PapelSemanticoSkill.OFENSIVA`. `act_atk` agrega o máximo de `ativacoes[i]` (`0.0` se conjunto vazio) e `excitacao_negativa` verifica `recorde < 0.0` com alguma linha ofensiva contendo `sum(linha) > 0.0` ou `max(linha) >= 0.5`.
  - Índices tóxicos = todos os índices `i` onde `getattr(sk, "papel_semantico", None) == PapelSemanticoSkill.TOXICA`. `toxicos_delirio` é verdadeiro se qualquer `w > 0.0` existir em qualquer linha tóxica (eliminando o caso especial `perfil == "engenheiro_binario" and idx in (1, 2)`!).

#### D. `mother.py` (Cura & Orquestração Polimórfica)
- **Assinaturas atualizadas (compatibilidade retroativa com default `"assimilador"`):**
  - `supervisionar_e_curar_yuki(self, yuki: Any, perfil: str, skills: Sequence[Any]) -> RelatorioIntervencaoMother`
    - **Guarda dimensional:** Se `perfil in yuki.cerebros_mestre`, exigir `len(matriz) == len(skills)` e `all(len(l) == len(skills) for l in matriz)` — lançar `ValueError` em violação.
    - **Critério semântico substituindo `idx_s == len(matriz) - 1`:** Marcar `skill_toxica = True` se `max_recompensa_ast <= 0.0`, OU `stats["usos"] >= 5 and stats["sucessos"] == 0 and max_recompensa_ast < 10.0`, OU `papel == PapelSemanticoSkill.TOXICA`, OU (`recorde_perfil < 0.0` e `papel == PapelSemanticoSkill.OFENSIVA`). (Skills `RECON`/`MIMETISMO` como `SkillSondar` do `batedor` não são mais falsamente marcadas por posição `-1`).
  - `orquestrar_missao_triade(self, pid: int, nome_funcao: str = "decisao_firewall", valor_assimilado: str = "PERMITIDO_PELA_COLONIA", mostrar_telemetria: bool = True, yuki: Optional[Any] = None, nythral: Optional[Any] = None, modo: ModoOperacaoSpore = ModoOperacaoSpore.RED_ASSIMILAR, ciclo: Optional[Any] = None, perfil: str = "assimilador") -> ResultadoMissaoTriade`
  - `assimilar_alvo(..., perfil: str = "assimilador")` e `reverter_alvo(..., perfil: str = "assimilador")` propagam `perfil` integralmente para `orquestrar_missao_triade`.
- **Fluxo lógico interno em `orquestrar_missao_triade`:**
  1. Montar `skills_chassi = nythral_ativo.montar_skill(perfil)` antes da projeção/escudo.
  2. Projetar `AdaptadorEspacoBicameral.projetar_yuki(yuki=yuki_ativo, intel=intel, modo=modo, perfil=perfil, skills=skills_chassi)`.
  3. Invocar `self.escudo_rta.avaliar_e_emitir_token(..., perfil_yuki=perfil)`.
  4. Em caso de `MODO_CONTINGENCIA_HAC`, invocar `self.supervisionar_e_curar_yuki(yuki_ativo, perfil, skills_chassi)` e persistir via `self.salvar_sinapses_yuki(perfil=perfil, ...)` somente se dimensões consistentes.
  5. Antes de instanciar `SporeChassis`, obter `pesos_herdados = yuki_ativo.fornecer_pesos_evolutivos(perfil, taxa_mutacao=0.0)` e validar se `pesos_herdados is None` ou `len(pesos_herdados) == len(skills_chassi)` (disparando `ValueError` em incompatibilidade).

---

### 4.3 Bloco 2 — Fábrica de Adapters LLM, Higiene HTTP, Circuit Breaker e WAL (`B1`)

#### A. `llm_adapter.py`
- Adicionar método padrão `def fechar(self) -> None` em `BaseLLMAdapter` (no-op por padrão para `EpistemicPolicyAdapter` e `LlamaCppAdapter`, sobrescrito por `OllamaAdapter`), além do protocolo de gerenciador de contexto (`__enter__` retornando `self`, `__exit__` invocando `self.fechar()`).

#### B. `Core/ollama_adapter.py`
- **Estruturas de Estado:**
  - `EstadoCircuitBreaker(str, Enum)`: `FECHADO = "FECHADO"`, `ABERTO = "ABERTO"`, `SEMI_ABERTO = "SEMI_ABERTO"`.
  - `@dataclass(frozen=True) class TelemetriaCircuitBreaker`: campos `estado: EstadoCircuitBreaker`, `falhas_consecutivas: int`, `total_aberturas: int`, `ultimo_erro: str`, `restante_cooldown_s: float`.
- **Assinatura compatível de `OllamaAdapter.__init__`:**
  - `endpoint_url: str = "http://localhost:11434"`, `modelo: str = "mothermind"`, `timeout_segundos: float = 15.0`, `db_path: str = "hivemind.db"`, `context_builder: Optional[Any] = None`, `training_pipeline: Optional[Any] = None`, `skill_registry: Optional[Any] = None`, `db_gateway: Optional[GerenciadorSQLiteWAL] = None`, `auditoria_interna: bool = True`, `limiar_falhas_cb: int = 3`, `janela_reset_cb_s: float = 30.0`, `max_tentativas: int = 2`.
- **Máquina de Estados & Contratos:**
  1. **Política de Transporte e Descritores HTTP (Zero `ResourceWarning`):**
     - Ao usar `requests` (`TEM_REQUESTS=True`): abrir `with requests.Session() as sessao:` (ou sessão dedicada se ciclo explícito via `__enter__`/`fechar()`) e `with sessao.post(...) as resp:` / `with sessao.get(...) as resp:`, garantindo fechamento incondicional de corpo/socket no término da requisição ou em exceção.
     - No fallback `urllib`: envolver `urlopen` em `with ... as resp:` e no ramo `except urllib.error.HTTPError as exc:` executar `exc.close()` em `try/finally`.
     - **Sem retry em erros `4xx` (`400 <= status < 500` exceto `429`):** retorna imediatamente falha determinística como erro não-retentável e **não** entra no loop de backoff. Apenas `5xx`, `Timeout`, `ConnectionError` e `URLError` executam retry até `max_tentativas`.
  2. **Circuit Breaker Determinístico (relógio monotônico `time.monotonic()`):**
     - `FECHADO`: permite chamadas. Erros de infraestrutura (`ConnectionError`, `Timeout`, `URLError`, `5xx`) incrementam `falhas_consecutivas`; erro estrutural `4xx` registra erro sem abrir o disjuntor de rede. Ao atingir `falhas_consecutivas >= limiar_falhas_cb`, transita para `ABERTO` registrando timestamp monotônico.
     - `ABERTO`: enquanto `time.monotonic() - ts_abertura < janela_reset_cb_s`, chamadas retornam imediatamente `RespostaLLMEstruturada` de fallback (`erro_ou_fallback=True`, `decisao="FALLBACK_DETERMINISTICO"`, `confianca_estimada=-1.0`, `raciocinio` mencionando `CIRCUIT_BREAKER_ABERTO`) sem abrir socket/thread HTTP. Ao vencer `janela_reset_cb_s`, transita para `SEMI_ABERTO`.
     - `SEMI_ABERTO`: permite exatamente 1 sondagem única serializada por `threading.RLock()`. Sucesso -> zera contador e volta a `FECHADO`; falha de infra -> retorna a `ABERTO` reiniciando cooldown.
  3. **Anti-Duplo-Wrap de `ContextBuilder`:**
     - Em `_processar_chamada_estruturada`, inspecionar antes de chamar `self.context_builder`: se `isinstance(contexto, dict) and "schema_resposta_esperado" in contexto and "skills_relevantes" in contexto`, reutilizar o payload já estruturado sem invocar `construir_contexto_*` novamente.
  4. **Anti-Dupla-Auditoria & WAL Hygiene:**
     - `_auditar_em_sqlite` e criação de `historico_llm_inferencia` operam exclusivamente via `GerenciadorSQLiteWAL` (`db_gateway` injetado quando presente; quando `None` e `db_path != ":memory:"`, abrir `GerenciadorSQLiteWAL(self.db_path)` em bloco `try ... finally: gw.fechar()` por lote para evitar retenção de handle no Windows `TemporaryDirectory`; quando `:memory:`, manter `self._gateway_interno` fechado em `fechar()`).
     - Se `self.auditoria_interna` for `False`, pular gravação em `historico_llm_inferencia` (ficando sob responsabilidade única de `MotherMind._auditar_inferencia_llm`). Se `self.auditoria_interna` for `True` (modo standalone / `Pet`), auditar normalmente via `GerenciadorSQLiteWAL`.
     - Expor `vincular_governanca(db_gateway: GerenciadorSQLiteWAL, context_builder: Optional[Any], training_pipeline: Optional[Any], skill_registry: Optional[Any], auditoria_interna: bool = False) -> None`, `obter_estado_circuit_breaker() -> TelemetriaCircuitBreaker` e `fechar() -> None`.

#### C. `Core/llm_factory.py`
- **Enums e Dataclasses:**
  - `ModoBackendLLM(str, Enum)`: `LEGADO = "legado"`, `OLLAMA = "ollama"`, `LLAMACPP = "llamacpp"`, `EPISTEMICO = "epistemico"`.
  - `@dataclass(frozen=True) class ConfiguracaoLLM`:
    - `modo: ModoBackendLLM = ModoBackendLLM.LEGADO`
    - `endpoint_url: str = "http://localhost:11434"`
    - `modelo: str = "mothermind"`
    - `caminho_modelo_gguf: Optional[str] = None`
    - `timeout_segundos: float = 15.0`
    - `limiar_falhas_cb: int = 3`
    - `janela_reset_cb_s: float = 30.0`
    - `politica_epistemica: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None`
    - `exigir_disponibilidade: bool = False`
- **Assinaturas em `FabricaAdaptadorLLM`:**
  - `@classmethod def criar(cls, config: ConfiguracaoLLM, db_path: str = "hivemind.db", db_gateway: Optional[GerenciadorSQLiteWAL] = None, context_builder: Optional[Any] = None, training_pipeline: Optional[Any] = None, skill_registry: Optional[Any] = None, auditoria_interna_ollama: bool = True) -> Optional[BaseLLMAdapter]`
  - `@classmethod def criar_para_mothermind(...) -> Optional[BaseLLMAdapter]` (força `auditoria_interna_ollama=False` ao vincular `db_gateway`, `context_builder`, `training_pipeline` e `skill_registry` da `MotherMind`).
- **Invariantes Fail-Closed (`[DESCARTE #5]`):**
  - `ModoBackendLLM.LEGADO` retorna `None`.
  - `ModoBackendLLM.OLLAMA` exige URL HTTP(S) válida e modelo não-vazio (`ValueError` se inválidos); se `exigir_disponibilidade=True` e `verificar_ollama_disponivel()` retornar `False`, lança `RuntimeError` explícito (proibido silenciar ou retornar stub!).
  - `ModoBackendLLM.LLAMACPP` exige `caminho_modelo_gguf` válido (e se `exigir_disponibilidade=True` com arquivo inexistente ou backend indisponível, lança `RuntimeError` / `FileNotFoundError`).
  - `ModoBackendLLM.EPISTEMICO` exige `politica_epistemica` chamável (`ValueError` se `None`).
  - Modo desconhecido lança `ValueError`.

#### D. `mother.py` (Integração LLM Opt-in & Cleanup)
- **`MotherMind.__init__` atualizado:** Mantém `llm_adapter: Optional[BaseLLMAdapter] = None` (default legado preservado) e adiciona `modo_llm: Optional[Union[str, ModoBackendLLM]] = None`, `config_llm: Optional[ConfiguracaoLLM] = None`.
  - Regra de resolução: Se `llm_adapter is not None` e `config_llm is not None` (conflito explícito), lançar `ValueError`. Se `llm_adapter` for passado, vinculá-lo se possuir `vincular_governanca` (`auditoria_interna=False` + infra da MotherMind). Se `llm_adapter is None` e (`modo_llm` ou `config_llm`) for informado, instanciar via `FabricaAdaptadorLLM.criar_para_mothermind(...)`. Se nenhum for informado, `self.llm_adapter` permanece `None` (nunca auto-inicia Ollama implicitamente).
- **`MotherMind.fechar(self) -> None`:** Executa `fechar()` do `self.llm_adapter` (se possuir) e `self.db_gateway.fechar()` sob `try/finally` seguro contra dupla chamada.

---

### 4.4 Bloco 3 — BIST MMU `AssimiladorExterno` e Toolhelp32 Win64 (`C1`)

#### A. `Core/driver_mmu_base.py`
- Atualizar `hot_swap_completo(self, pid: int, bytecode: bytes, argumento: int = 0, timeout_ms: int = 5000, registrar_cfg: bool = False) -> ResultadoHotSwap`:
  - Passo novo entre `aplicar_wx(...)` e `executar_remoto(...)`: se `registrar_cfg` for verdadeiro, invocar `self.registrar_alvo_cfg(handle, pagina_remota, tamanho_alocar, offset_alvo=0)`.
  - Como todo esse trecho já fica dentro do `try ... finally` existente (`liberar_pagina_remota`, `fechar_handle`), falhas de `CFGRegistrationError` liberam obrigatoriamente shadow page e handle remoto antes de retornar `ResultadoHotSwap(sucesso=False, ..., erro=...)`.

#### B. `Skills/driver_mmu_win32.py`
- **Estrutura nativa x64 obrigatória (`ctypes.Structure`):**
  - `class PROCESSENTRY32W(ctypes.Structure)`: campos na ABI Windows x64 (`dwSize: DWORD`, `cntUsage: DWORD`, `th32ProcessID: DWORD`, `th32DefaultHeapID: c_size_t`, `th32ModuleID: DWORD`, `cntThreads: DWORD`, `th32ParentProcessID: DWORD`, `pcPriClassBase: LONG`, `dwFlags: DWORD`, `szExeFile: WCHAR * 260`), **tamanho verificado no ambiente: exatamente 568 bytes em Win64** (`TH32CS_SNAPPROCESS = 0x00000002`).
- **Bindings tipados na lista canônica `FUNCOES_WIN32`:**
  - `kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]`, `restype = wintypes.BOOL`
  - `kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]`, `restype = wintypes.BOOL`
  - Incluir `kernel32.Process32FirstW` e `kernel32.Process32NextW` em `FUNCOES_WIN32` para inspeção forense contínua.
- **Métodos em `DriverMMUWin32`:**
  - `listar_processos_por_nome(self, nome_executavel: str) -> List[int]`: Abre `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)`, valida contra `0` e `ctypes.c_void_p(-1).value` (levantando `RuntimeError` em falha real do kernel), itera `Process32FirstW` / `Process32NextW` resetando `entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)`, compara `szExeFile.lower() == nome_executavel.strip().lower()`, fecha `h_snap` garantidamente em `finally`, retorna lista ordenada de PIDs encontrados.
  - `localizar_pid_por_nome(self, nome_executavel: str) -> Optional[int]`: Retorna o primeiro PID válido de `listar_processos_por_nome` ou `None`.

#### C. `Skills/assimilador_externo.py`
- **Reclassificação formal:** Documentar classe e logs explicitamente como **Sonda BIST (Built-In Self-Test) de Canal MMU Degrau 1 (`ret 1`, 6 bytes)** — mecanismo diagnóstico do canal `DriverMMU` / CFG / ACG, distinto da engenharia DSU completa de prólogos (`Skills/assimilador_nativo.py`).
- **Preservação Integral PEP 387:** Manter exatamente os nomes públicos e assinaturas compatíveis de `BYTECODE_DEGRAU_1`, `AssimiladorExterno(driver: Optional[DriverMMUBase] = None, pipeline: Optional[ControladorPipeline] = None)`, `construir_bytecode_degrau1()`, `localizar_pid(nome_processo: str = "notepad.exe") -> Optional[int]`, `_processo_esta_vivo(pid: int) -> bool`, `_localizar_pid_toolhelp(nome_processo: str) -> Optional[int]` e `assimilar(...)`.
- **Correções Críticas:**
  1. `_localizar_pid_toolhelp` delega para `DriverMMUWin32.localizar_pid_por_nome` (ou helper tipado usando `wintypes.HANDLE` + `PROCESSENTRY32W` se `self.driver` for customizado), eliminando integralmente chamadas diretas sem tipagem a `ctypes.windll.kernel32`.
  2. `assimilar(self, pid: Optional[int] = None, nome_processo: str = "notepad.exe", argumento: int = 0, verificar_mitigacoes: bool = True, registrar_cfg: Optional[bool] = None) -> ResultadoHotSwap`:
     - Se `verificar_mitigacoes=True` em Win32: inspecionar alvo (leitura limitada via `IntelligenceGatherer`). Se `acg_ativo=True`, retornar fail-closed `ResultadoHotSwap(sucesso=False, pid_alvo=pid_resolvido, endereco_shadow_page=0, bytes_escritos=0, codigo_retorno_thread=None, sucesso_thread=False, erro="[VETO-ACG] Processo alvo protegido por Arbitrary Code Guard; BIST Degrau 1 bloqueado fail-closed.")` **antes** de chamar `hot_swap_completo` (zero vazamento de página/handle).
     - Determinar `usar_cfg`: se `registrar_cfg is not None`, usar o booleano fornecido; se `None` e `verificar_mitigacoes=True`, ativar `True` somente quando `cfg_ativo=True` no alvo (conforme validado na PoC 2).
     - Invocar `self.driver.hot_swap_completo(pid_resolvido, bytecode, argumento=argumento, registrar_cfg=usar_cfg)`.

---

### 4.5 Bloco 4 — Catálogo Unificado, Entrypoint CLI `main.py` e `README.md` (`D1`)

#### A. `Core/skill_registry.py`
- **Catálogo Canônico Unificado (4 fundacionais + 8 `SKILLS_ASSIMILACAO` = 12 skills):**
  - Importar `SKILLS_ASSIMILACAO` de `Core.skill_registry_assimilacao` (fonte única importada sem duplicação de definições).
  - Substituir o retorno precoce `if qtd > 0: return` de `_verificar_e_aplicar_seed` por sincronização idempotente baseada em conjunto:
    1. Consultar todos os nomes já presentes em `skills_conhecidas` (`SELECT nome FROM skills_conhecidas`).
    2. Iterar sobre a lista canônica unificada (`_SKILLS_FUNDACIONAIS` + `SKILLS_ASSIMILACAO`).
    3. Apenas para skills cujo `nome` ainda não exista na tabela (ou em método explícito `sincronizar_catalogo_canonico(sobrescrever_descricoes: bool = False)`), inserir sem nunca sobrescrever `confianca_media`, `usos`, `ativo` ou `ultima_utilizacao` das skills já treinadas.
  - Garantir execução atômica via `self._executar_escrita(...)` (usando `GerenciadorSQLiteWAL` quando disponível).

#### B. `main.py` (Entrypoint CLI Portátil)
- **Códigos de Saída Portáveis (`CodigoSaidaCLI(IntEnum)` — proibido `os.EX_USAGE` por ausência no Windows):**
  - `SUCESSO = 0`
  - `ERRO_OPERACIONAL = 1` (erro interno, DB ausente no `status`, falha de execução de pipeline)
  - `ERRO_USO = 2` (argumentos inválidos / subcomando incorreto)
  - `ALVO_REJEITADO_SEGURANCA = 3` (veto ACG, hook `ntdll` suspeito ou contenção fail-closed do `EscudoSimplexRTA`)
  - `FALHA_INFRA_EXTERNA = 4` (daemon Ollama ou modelo GGUF explicitamente requisitado indisponível/circuito aberto)
- **Codificação de Console Segura no Windows:** Em `main(argv: Optional[Sequence[str]] = None) -> int`, aplicar `reconfigure(encoding="utf-8", errors="replace")` em `sys.stdout` e `sys.stderr` quando disponível (`hasattr(..., "reconfigure")`) antes de emitir qualquer saída.
- **Subcomandos Estritos:**
  1. `recon --pid <PID> [--json]`: Executa somente `IntelligenceGatherer().analisar_alvo(pid)` (zero modificação de processo). Valida `pid > 0` (retorna `ERRO_USO = 2` caso contrário). Em alvo vivo retorna código `0`; em PID inexistente/inacesível reporta erro explícito retornando `ERRO_OPERACIONAL = 1`.
  2. `operar --pid <PID> --modo <red|blue> [--funcao <str>] [--perfil <perfil>] [--valor <str>] [--db <caminho>] [--modo-llm <legado|ollama|llamacpp>] [--modelo <str>] [--endpoint <url>] [--gguf <caminho>] [--json]`: Instancia `MotherMind` com `ConfiguracaoLLM` explícita se solicitada (nunca implicitamente), executa `assimilar_alvo` (`red`) ou `reverter_alvo` (`blue`) passando `perfil`, garante `mother.fechar()` em `finally`. Mapeia veto `VETOED_FAIL_CLOSED` / `MODO_CONTINGENCIA_HAC` para `ALVO_REJEITADO_SEGURANCA = 3` ou sucesso `0`.
  3. `status [--db <caminho>] [--json]`: **Guarda fail-closed obrigatória:** verifica `if not os.path.isfile(db_path):` **antes** de instanciar `GerenciadorSQLiteWAL` ou `sqlite3.connect` — escreve diagnóstico explícito em `stderr` e retorna `ERRO_OPERACIONAL = 1` sem criar nenhum arquivo `.db`/`.db-wal`/`.db-shm` em disco. Quando existir, abre em leitura apenas (`?mode=ro` via URI read-only), sumariza contagens de `estrategias`, `epigenetica`, `sinapses_yuki`, `skills_conhecidas`, `historico_llm_inferencia` e `dataset_treinamento`, fechando a conexão em `finally`.
  4. `meta [--db <caminho>] [--json] {skills,dataset,curar}`: `skills` lista catálogo unificado via `SkillRegistry`; `dataset` reporta métricas de `TrainingPipeline`; `curar` avalia telemetria do Meta-Córtex sem mocks. Fecha `MotherMind`/`GerenciadorSQLiteWAL` em `finally`.
  5. `demo [--modo-llm <legado|...>] [--db <caminho>]`: Harness explícito de bancada laboratorial (nunca invocado implicitamente por outros subcomandos), substituindo a simulação isolada anterior.
- Sob erro de parser `argparse` (`SystemExit` com código `!= 0`), mapear para `int(CodigoSaidaCLI.ERRO_USO)` (`2`), mantendo `--help` em código `0`.

#### C. `README.md`
- Atualizar para **ACM v1.1** descrevendo fielmente apenas módulos verificados no repositório: Núcleo (`MotherMind`, `EscudoSimplexRTA`, `CicloOperacional`, `GerenciadorSQLiteWAL`, `FabricaAdaptadorLLM`, `SkillRegistry`), Camadas `Spores/` e `Skills/` (incluindo DSU reversível, Win32 CFG/ACG e BIST `AssimiladorExterno`), os 7 perfis Yuki/Nythral com `PapelSemanticoSkill`, comandos reais via `python main.py {recon,operar,status,meta,demo}` e tabela de códigos de saída, mantendo referência aos scripts auxiliares em `scripts/` e subsistema `Pet/`.

---

## 5. Plano de Testes Reais & Critérios de Aceite (Regra 1 + Adendo)

Proibição absoluta em toda a suíte (verificada por `tests/test_auditoria_forense_zero_mocks_global.py` e auditoria AST): **zero** `unittest.mock`, **zero** classes `Mock*`/`Fake*`/`Dummy*`/`Stub*`, **zero** blocos `except ...: pass` em `mother.py`, e toda asserção sobre ambiente externo usa servidores HTTP loopback reais, processos Win32 vivos reais e bancos SQLite reais em disco/WAL.

### 5.1 Nó 1 — Suíte das 4 PoCs Empíricas (`tests/test_pocs_consolidacao_fabrica.py`)
1. **PoC 1 (Higiene HTTP + Circuit Breaker + WAL):** Servidor `HTTPServer(("127.0.0.1", 0), ...)` real servindo respostas `200`, `400`, `500`, fechamento abrupto e delay maior que `timeout_segundos`. Executar `>= 20` chamadas sob `warnings.catch_warnings(record=True)` com `simplefilter("error", ResourceWarning)` — zero warnings permitidos, `400` com `<= 1` tentativa (zero retry), abertura do Circuit Breaker após `limiar_falhas_cb`, chamada em `ABERTO` sem atingir handler HTTP (`0` hits no servidor) e transição `SEMI_ABERTO -> FECHADO` após cooldown real + 1 tentativa `200`.
2. **PoC 2 (BIST Real sob ACG=1 e CFG=1):**
   - Subprocesso Python vivo aplicando `SetProcessMitigationPolicy(ProcessDynamicCodePolicy=1)` real (`ACG=1`): acionar `AssimiladorExterno.assimilar(...)` e validar retorno fail-closed (`sucesso=False`), zero `VirtualAllocEx` executável e processo filho encerrado sem deadlock em `finally`.
   - Subprocesso Windows vivo com CFG ativo (`cmd.exe` ou processo equivalente verificado com `cfg_ativo=True` e `acg_ativo=False` no runtime real): medir empiricamente execução do BIST `hot_swap_completo(..., registrar_cfg=False)` vs `hot_swap_completo(..., registrar_cfg=True)` chamando `SetProcessValidCallTargets`, verificando criação/término da thread remota com código `1` e liberação da shadow page em `finally`.
3. **PoC 3 (Projeção Semântica dos 7 Perfis + Ingestão Idempotente `4+8`):** Instanciar as 7 castas (`batedor`..`assimilador` + `operador_dpi`), validar comprimento exato e classificação `PapelSemanticoSkill`, validar que matriz incompatível dispara `ValueError` em vez de silenciar, e executar `SkillRegistry._verificar_e_aplicar_seed()` 3 vezes seguidas verificando exatamente 12 skills únicas e preservação integral de `confianca_media=0.95` e `usos=42` pré-gravados.
4. **PoC 4 (CLI Subprocesso Portátil + Guarda `?mode=ro`):** Executar `subprocess.run([sys.executable, "main.py", ...])` com: (a) argumento inválido verificando `returncode == 2`; (b) `status --db <caminho_inexistente>` verificando `returncode != 0` e `os.path.exists(caminho_inexistente) == False` (zero arquivo fantasma criado); (c) `recon --pid <pid_filho_vivo> --json` verificando `returncode == 0` e JSON válido em UTF-8.

### 5.2 Nó 6 — Suíte de Consolidação Final (`tests/test_consolidacao_fabrica.py`) & Regressão Integral
1. **Matriz Adversarial de Perfis na Tríade (`mother.py` + `escudo_simplex.py` + `yuki_e_nythral.py`):**
   - Exercitar `MotherMind.assimilar_alvo(..., perfil=p)` e `supervisionar_e_curar_yuki(..., perfil=p, skills=...)` contra subprocesso Python vivo para `batedor` (2x2), `engenheiro_binario` (4x4, verificando cura de `SkillInjetarSemWX`/`SkillInjetarDesalinhado` sem falso positivo em índice 0 `SkillSondar`), `operador_ssh` (5x5, cura em ambas as skills ofensivas sob `recorde < 0.0`), `operador_web` (5x5), `cacador_ctf` (4x4) e `especialista_multissuperficie` (6x6).
   - Teste adversarial de dimensão inconsistente: passar matriz `4x4` com `perfil="batedor"` (`2` skills) -> confirmar exceção `ValueError` explícita tanto em `AdaptadorEspacoBicameral.projetar_yuki` quanto em `supervisionar_e_curar_yuki`.
2. **Fábrica LLM, Anti-Duplicação e `WinError 32` Hygiene:**
   - Testar `FabricaAdaptadorLLM.criar_para_mothermind` para `LEGADO` (`None`), `OLLAMA` (contra loopback HTTP real), `LLAMACPP` e `EPISTEMICO`.
   - Testar falha explícita quando `exigir_disponibilidade=True` contra porta loopback fechada (`RuntimeError`, sem fallback implícito para stub).
   - Executar chamada real via `MotherMind(db_path=tmp_wal, config_llm=ConfiguracaoLLM(modo=ModoBackendLLM.OLLAMA, ...))` contra servidor loopback real: comprovar exatamente **1** linha em `historico_llm_inferencia` (zero dupla auditoria), **1** invocação efetiva de `ContextBuilder` (zero duplo encapsulamento) e fechamento limpo via `mother.fechar()` removendo bloqueios WAL sem `WinError 32`.
   - Testar concorrência real com threads múltiplas auditando via `OllamaAdapter` + `MotherMind` no mesmo banco WAL sem `database is locked`.
3. **BIST Win64 Real (`AssimiladorExterno` + `DriverMMUWin32`):**
   - Subprocesso real descoberto pelo nome via Toolhelp32 `PROCESSENTRY32W` (`DriverMMUWin32.listar_processos_por_nome` e `AssimiladorExterno._localizar_pid_toolhelp`), verificando presença do PID real na lista e execução limpa do BIST Degrau 1 (ou veto determinístico sob ACG=1 real) sem vazamento de handles.
4. **CLI Real End-to-End (`main.py`) & UTF-8 Windows:**
   - Testar `recon`, `operar --modo red --perfil batedor`, `operar --modo blue`, `status` (sobre DB real criado por `operar` e sobre DB inexistente), `meta skills --json` (confirmando as 12 skills canônicas) sob ambiente `PYTHONIOENCODING=cp1252` (validando ausência de `UnicodeEncodeError`).
5. **Portão Global de Fechamento do Ciclo:**
   - `python -m unittest discover -s tests -p "test_*.py"` com **100% de aprovação** (`>= 128` testes pré-existentes + novos testes de Nó 1 e Nó 6).
   - Execução explícita de `python -W error::ResourceWarning -m unittest tests.test_pocs_consolidacao_fabrica tests.test_consolidacao_fabrica tests.test_pet_and_ollama` com zero `ResourceWarning`.
   - Aprovação integral de `tests/test_auditoria_forense_zero_mocks_global.py` e zero `except ...: pass` em `mother.py`.
