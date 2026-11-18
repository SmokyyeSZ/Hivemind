---
cycle_id: "2026-11-17_consolidacao_adapters_catalogos_entrypoint"
stage: "02_filtro"
author_role: "Chat 3 - Filtro Cético & Ancorador de Código"
status: "PARTIAL" # VIABLE | PARTIAL | REJECTED
based_on:
  - ".ufu_project_rules.md"
  - "../AGENTS.md"
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - "docs/pipeline/templates/02_filtro.md"
  - "docs/pipeline/ciclos/2026-11-17_consolidacao_adapters_catalogos_entrypoint/00_briefing.md"
  - "docs/pipeline/ciclos/2026-11-17_consolidacao_adapters_catalogos_entrypoint/01_pesquisa.md"
  - "mother.py"
  - "yuki_e_nythral.py"
  - "llm_adapter.py"
  - "Core/ollama_adapter.py"
  - "Core/skill_registry.py"
  - "Core/skill_registry_assimilacao.py"
  - "Core/sqlite_gateway.py"
  - "Core/escudo_simplex.py"
  - "Core/context_builder.py"
  - "Core/driver_mmu_base.py"
  - "Core/intelligence_gatherer.py"
  - "Spores/spore_chassis.py"
  - "Spores/cerebro_neural.py"
  - "Skills/skill_base.py"
  - "Skills/catalogo_skills.py"
  - "Skills/assimilador_externo.py"
  - "Skills/driver_mmu_win32.py"
  - "acompanhar_missao.py"
  - "setup_hivemind.py"
  - "setup_mothermind.py"
  - "treinar_assimilacao.py"
  - "validar_assimilacao_interativa.py"
  - "curador_dataset.py"
  - "scripts/setup_mothermind.py"
  - "scripts/treinar_assimilacao.py"
  - "scripts/validar_assimilacao_interativa.py"
  - "scripts/curador_dataset.py"
  - "scripts/demonstrar_assimilacao.py"
  - "Pet/pet_launcher.py"
  - "Pet/pet_terminal.py"
  - "README.md"
  - "tests/test_mothermind_meta_cortex.py"
  - "tests/test_pet_and_ollama.py"
  - "tests/test_assimilacao_interprocesso.py"
  - "tests/test_llm_integration.py"
  - "tests/test_unificacao_triade_chassi.py"
  - "tests/test_auditoria_forense_zero_mocks_global.py"
updated_at: "2026-11-17T22:15:00-03:00"
---

# Veredito do Filtro Cético & Ancoramento no Código — Consolidação Final da Fábrica (`Adapters LLM`, `Catálogos de Skills`, `Perfis Polimórficos` & `Entrypoint Único`)

## 1. Decisão Geral: `PARTIAL`

As 4 rotas principais propostas em `01_pesquisa.md` (**Candidatos A1, B1, C1 e D1**) possuem fundamentação sólida Tier 1/2 (`[E1]`–`[E20]`), eliminam as alternativas frágeis (**A2, B2, C2, D2**) e acoplam diretamente nos módulos reais pós-`ADR-001`/`ADR-002`, mas **exigem cortes cirúrgicos de acoplamento e 4 PoCs empíricas obrigatórias** antes do congelamento (`SPEC_FROZEN`) no Chat 4.

A inspeção direta do repositório e do ambiente local (`Windows 11 x64`, `CPython 3.15.0`, `SQLite 3.53.4`, `requests=True`, `dir(os)` com apenas `EX_OK`) identificou **5 riscos concretos não vistos ou subespecificados** que o Chat 4 precisa travar:
1. **Segundo ponto de indexação posicional oculto em `mother.py#L450-L451`:** além de `Core/escudo_simplex.py#L414-L426` (`pesos[-1]`, `ativacoes[0]`), `MotherMind.supervisionar_e_curar_yuki` também assume `idx_s == len(matriz) - 1` como linha de ataque — o que trataria `sondar_passivo` como skill de ataque no perfil `"batedor"` (`2` skills) e exige redução pelo mesmo metadado semântico da `SkillBase`.
2. **Duplo registro em `historico_llm_inferencia` e duplo empacotamento no `ContextBuilder`:** `MotherMind.orquestrar_missao_triade` (`mother.py#L2361-L2374`) já invoca `self.context_builder.construir_contexto_impasse` e `self._auditar_inferencia_llm`, enquanto `Core/ollama_adapter.py#L249,L269,L287,L335-L343` **também** reenvolve o payload em `ContextBuilder` (`divergencia_yin` ausente no topo do dicionário!) e audita novamente no SQLite.
3. **Bug real de ABI x64 em `Skills/assimilador_externo.py#L169-L186`:** `_localizar_pid_toolhelp` usa `ctypes.windll.kernel32` sem `argtypes`/`restype` em `CreateToolhelp32Snapshot`/`Process32First`/`Process32Next`/`CloseHandle`, truncando `HANDLE` de 64 bits para `c_int` (32 bits) — o que reforça a consolidação imediata sob helper Win64 tipado.
4. **Carga idempotente em bancos pré-existentes:** `SkillRegistry._verificar_e_aplicar_seed` (`Core/skill_registry.py#L238-L240`) retorna imediatamente se `COUNT(*) > 0`; portanto, bancos existentes com apenas as 4 skills iniciais nunca receberiam `SKILLS_ASSIMILACAO` se a verificação não checar explicitamente as skills faltantes.
5. **Leitura de `status` em banco inexistente:** abrir `?mode=ro` (`Core/sqlite_gateway.py#L98`) quando o `.db` não existe lança `OperationalError`, exigindo guarda prévia de existência no subcomando `status` de `main.py` para não criar arquivo fantasma nem quebrar.

---

## 2. Triagem Epistêmica das Fontes e Mecanismos

| Item / Candidato de `01_pesquisa.md` | Veredito (`OURO` \| `CONDICIONAL_POC` \| `DESCARTADO`) | Motivo Técnico / Prova de Impossibilidade ou Risco |
| :--- | :--- | :--- |
| Corpus `[E1]`–`[E20]` (Tier 1 / Tier 2) | `OURO` | Normas IETF/NIST/ACM, CPython/SQLite docs e livros canônicos homologados; zero Tier 0. |
| Pistas Tier 3 `[E21]`, `[E22]` (vazamento `HTTPError` / `requests`) | `CONDICIONAL_POC` | Corroboram `[E7]`/`[E8]` com `[REQUER_POC_BANCADA]`, mas exigem reprodução real em `Python 3.15.0` sob `-W error::ResourceWarning`. |
| **A1.1:** Separação A&A/BDI (`SkillRegistry` declarativo vs. `SkillBase` executável) + carga idempotente de `SKILLS_ASSIMILACAO` | `OURO` | Auditoria integral de `tests/` e `scripts/` confirmou que `test_seed_inicial_skill_registry` exige `>= 1` por categoria base e `scripts/treinar_assimilacao.py` já insere `SKILLS_ASSIMILACAO` em `"assimilacao"`. `SkillRegistry.registrar_skill` preserva `confianca_media` e `usos` em conflito, desde que o seed não dê retorno precoce por `COUNT(*) > 0`. |
| **A1.2:** Projeção polimórfica por `papel_semantico` na `SkillBase` + parametrização de `perfil` em `orquestrar_missao_triade` | `CONDICIONAL_POC` | **Corte de complexidade:** usar apenas metadado discreto (`DEFENSIVA`, `RECON`, `MIMETISMO`, `OFENSIVA`, `TOXICA`) em `SkillBase` + validação `len(pesos) == len(skills)` e compatibilidade `(perfil, modo)` (sem projeção neural contínua tipo *Wolpertinger* `[E4]`/`[E6]`). Requer validação empírica nos 7 perfis reais. |
| **A2:** Classe híbrida única ou *zero-padding* $K_{\max}=6$ | `DESCARTADO` | Mistura dados de prompt/fine-tuning com atuadores `NoVirtual`; linhas zeradas geram `tanh(0)=0.0`, distorcendo `argmax` em `MicroCerebroSpore.decidir_skill`. |
| **B1.1:** Fábrica unificada `BaseLLMAdapter` compartilhando `GerenciadorSQLiteWAL`, `SkillRegistry`, `ContextBuilder` e `TrainingPipeline` | `OURO` | Elimina `sqlite3.connect(self.db_path)` avulso em `Core/ollama_adapter.py#L129`, **com corte obrigatório** contra dupla auditoria em `historico_llm_inferencia`, duplo empacotamento em `ContextBuilder` e preservando `MotherMind(..., llm_adapter=None)` para modo legado. |
| **B1.2:** Higiene HTTP (`with requests...`, `err.close()` em `HTTPError`) + *Circuit Breaker* (`CLOSED/OPEN/HALF-OPEN`) sem retry em `4xx` | `CONDICIONAL_POC` | Confirmado no código que `Core/ollama_adapter.py#L107,L172` chama `requests.get/post` sem `with` (e `requests=True` no ambiente), e `mother.py#L1770-L1774` já aplica `exc.close()` no `urllib`. Exige PoC `-W error::ResourceWarning` e respeito ao contrato de `tests/test_pet_and_ollama.py`. |
| **B2:** Adaptadores desconectados com conexão SQLite própria e sem disjuntor | `DESCARTADO` | Reintroduz contenção `SQLITE_BUSY` fora do `GerenciadorSQLiteWAL` (`ADR-001`) e estoura latência no Plano Lento com daemon offline. |
| **C1:** Reclassificação de `AssimiladorExterno` como Sonda BIST Degrau 1 + helper Win64 único de PID + fachada PEP 387 | `CONDICIONAL_POC` | Corrige bug real de truncamento de `HANDLE` x64 em `Skills/assimilador_externo.py#L169-L186` e elimina duplicação de `Toolhelp32Snapshot`/`.pid`; porém `DriverMMUBase.hot_swap_completo` não chama `registrar_alvo_cfg`, exigindo PoC sob CFG ativo antes de permitir BIST contra alvos protegidos. |
| **C2:** Deleção de `assimilador_externo.py` ou promoção a vetor no `VetorSelector` | `DESCARTADO` | Deletar quebra `tests/test_assimilacao_interprocesso.py#L25`; promover viola a Regra 9 porque `mov eax, 1; ret` não desvia `decisao_firewall`. |
| **D1:** `main.py` CLI (`argparse`, subcomandos `recon`/`operar`/`status`/`meta`/`demo`, `IntEnum` de exit codes portável) + `README.md` fiel | `CONDICIONAL_POC` | Confirmado empiricamente que `os` no Windows possui apenas `os.EX_OK` (`EX_USAGE` inexistente). Exige guarda contra arquivo inexistente no `status` (`?mode=ro`), `reconfigure(encoding="utf-8")` e PoC de execução real via subprocesso. |
| **D2:** Restauração de `HEAD:main.py` antigo ou constantes `os.EX_*` Unix | `DESCARTADO` | `HEAD:main.py` ignorava `CicloOperacional`, `EscudoSimplexRTA` e `GerenciadorSQLiteWAL` e usava fluxo fixo simulado; `os.EX_USAGE` lança `AttributeError` no Windows. |

### Detalhamento do que foi DESCARTADO (Metáforas Vazias, Tier 0/3 sem Lastro ou Incompatíveis com o SO)
- **Candidatos A2, B2, C2 e D2:** Descartados por violação direta de separação A&A (`[E1]`), neutralização de `argmax` em `MicroCerebroSpore`, contenção SQLite fora do gateway WAL (`[E17]`), violação da Regra 9 (`mov eax, 1; ret`), quebra de suíte (`test_assimilacao_interprocesso.py`) e incompatibilidade Win32 (`os.EX_*` `[E14]`).
- **Camada aprendida de projeção contínua (`[E4]` *Wolpertinger* / embeddings de ação):** Cortada pela Navalha de Occam (`[E6]`). Para conjuntos finitos de $2$ a $6$ skills em `HemisferioNythral.montar_skill`, basta atributo discreto explícito de papel funcional em `SkillBase` com agregação determinística sobre as skills reais do perfil.
- **Auto-ativação implícita de `OllamaAdapter` quando `MotherMind(llm_adapter=None)`:** Rejeitada para preservar `test_modo_legado_sem_adapter` (`tests/test_llm_integration.py#L67-L80`) e manter o princípio *air-gapped* determinístico sem tráfego surpresa em testes ou instâncias legadas.
- **Execução automática da Sonda BIST (`AssimiladorExterno`) sobre alvos desconhecidos sem verificação ACG/CFG:** Cortada pela Regra 14; a BIST Degrau 1 só deve rodar mediante invocação diagnóstica explícita e após triagem passiva (`IntelReport`) vetando ACG.

---

## 3. Ancoramento na Base de Código Real do HIVEMIND

*Inspeção direta realizada nos arquivos reais do repositório (com verificação local em `Python 3.15.0` / `SQLite 3.53.4`):*

- **Pontos de acoplamento confirmados:**
  - `mother.py#L178-L215` (`MotherMind.__init__`): já instancia `self.db_gateway = GerenciadorSQLiteWAL(db_path)`, `self.skill_registry`, `self.context_builder` e aceita `llm_adapter: Optional[BaseLLMAdapter]`; ponto exato para receber opcionalmente modo/fábrica LLM (mantendo `None` como padrão legado).
  - `mother.py#L407-L492` (`supervisionar_e_curar_yuki`) e `Core/escudo_simplex.py#L357-L478` (`AdaptadorEspacoBicameral.projetar_yuki`): **ambos** usam indexação posicional rígida (`idx_s == len(matriz) - 1` em `mother.py#L450`; `pesos[-1]`, `ativacoes[0]`, `idx_tox in (1, 2)` em `Core/escudo_simplex.py#L414-L426`) e devem migrar juntos para o mesmo metadado semântico de `SkillBase`.
  - `mother.py#L2286-L2491` (`orquestrar_missao_triade`) e `mother.py#L2494-L2539` (`assimilar_alvo`, `reverter_alvo`): fixam `perfil="assimilador"` em `#L2341`, `#L2402`, `#L2411`, `#L2412` e precisam propagar `perfil: str = "assimilador"` até `supervisionar_e_curar_yuki`, `fornecer_pesos_evolutivos` e `montar_skill`, além de aceitar `ModoOperacaoSpore` coerente com os 7 perfis de `yuki_e_nythral.py#L609-L635`.
  - `Core/skill_registry.py#L28-L365` e `Core/skill_registry_assimilacao.py#L38-L348`: `SkillRegistry` já usa `db_gateway`/`db_lock` e `ON CONFLICT(nome) DO UPDATE` sem zerar `confianca_media` ou `usos` (`#L107-L116`), mas `_verificar_e_aplicar_seed` (`#L238-L240`) retorna cedo quando `COUNT(*) > 0` — exigindo verificação/ingestão idempotente dedicada para garantir as 8 `SKILLS_ASSIMILACAO` mesmo em bancos já povoados.
  - `Core/ollama_adapter.py#L70-L426`: necessita substituição de `sqlite3.connect(self.db_path)` (`#L129`) por `db_gateway: Optional[GerenciadorSQLiteWAL]`, fechamento estrito de `requests.get`/`requests.post` (`#L107,L172`) e de `urllib.error.HTTPError` (`#L195`), disjuntor *Circuit Breaker*, guarda anti-dupla-auditoria quando sob `MotherMind._auditar_inferencia_llm` (`mother.py#L321-L345`) e guarda anti-reempacotamento em `inferir_impasse`/`inferir_homeostase`/`enriquecer_evidencias_bayesianas`/`sintetizar_estrategia` (`#L331-L397`) quando `contexto` já contiver `schema_resposta_esperado` (gerado por `Core/context_builder.py#L124-L278`).
  - `Skills/assimilador_externo.py#L76-L188` e `Skills/driver_mmu_win32.py#L278-L342`: unificar descoberta de PID/verificação de processo usando `ctypes.WinDLL("kernel32", use_last_error=True)` com `argtypes`/`restype` explícitos de 64 bits (corrigindo a falta de declaração em `assimilador_externo.py#L169-L186`) e alinhando a leitura de arquivos `.pid` com `Core/intelligence_gatherer.py#L172-L204`.
  - Raiz do workspace (`acompanhar_missao.py`, `setup_hivemind.py`, `setup_mothermind.py`, `treinar_assimilacao.py`, `validar_assimilacao_interativa.py`, `curador_dataset.py`), `Pet/pet_launcher.py#L87-L92` e `README.md`: âncoras para o novo `main.py` e documentação atualizada sem quebrar wrappers existentes para `scripts/`.

- **Conflitos ou duplicações evitadas:**
  - **Não reinventar wrapper HTTP/sanitizer paralelo:** `mother.py#L1769-L1774` já possui fechamento seguro de `exc.close()`, e `llm_adapter.py#L94-L120` já possui `BaseLLMAdapter.sanitizar_contexto_llm` — a fábrica LLM deve centralizar a criação sem duplicar sanitização nem auditoria.
  - **Não duplicar conexões SQLite fora do `GerenciadorSQLiteWAL`:** `Core/ollama_adapter.py#L129` (quando integrado) e leituras de `main.py status` devem passar por `GerenciadorSQLiteWAL` (e em `scripts/treinar_assimilacao.py#L171-L205`, passar `db_gateway` ou fechar explicitamente após `OllamaAdapter`).
  - **Não criar segunda tabela de skills:** `SKILLS_ASSIMILACAO` entra na tabela `skill_registry` existente sob `categoria="assimilacao"`.
  - **Não tocar no `Pet/` nem em matemática micelial:** `Pet/pet_launcher.py#L87` e `Pet/pet_terminal.py#L166` devem continuar funcionando intactos com `OllamaAdapter(endpoint_url=..., modelo=..., db_path=...)`.

- **Invariantes existentes que não podem ser quebrados:**
  - **AST Zero Mocks & Zero `except: pass`:** `tests/test_auditoria_forense_zero_mocks_global.py` proíbe `unittest.mock`/`patch` e prefixos `Mock`/`Fake`/`Dummy`/`Stub`; `tests/test_unificacao_triade_chassi.py#L701-L712` proíbe handlers `except ...: pass` em `mother.py`.
  - **Contratos de testes legados:**
    - `tests/test_mothermind_meta_cortex.py#L49-L60`: 4 categorias iniciais (`impasse`, `homeostase`, `bayesiano`, `estrategia`) com `>= 1` entrada cada.
    - `tests/test_llm_integration.py#L67-L80`: `MotherMind(db_path=":memory:", silencioso=True)` mantém `llm_adapter is None` e `DETERMINISTICO_LEGADO`.
    - `tests/test_pet_and_ollama.py#L24-L162`: `OllamaAdapter` deve continuar operando autonomamente apenas com `endpoint_url`, `modelo`, `timeout_segundos`, `db_path` (sem exigir `db_gateway` obrigatório) e devolvendo `FALLBACK_DETERMINISTICO` (`confianca_estimada=-1.0`) e `verificar_ollama_disponivel() -> bool`.
    - `tests/test_assimilacao_interprocesso.py#L25,L86-L131` e `scripts/demonstrar_assimilacao.py#L17`: assinaturas públicas de `AssimiladorExterno` (`construir_bytecode_degrau1`, `localizar_pid`, `assimilar`) e `DriverMMUBase.hot_swap_completo` preservadas.
    - `tests/test_hivemind.py` e `tests/test_unificacao_triade_chassi.py`: comportamento de `MicroCerebroSpore`, `SporeChassis.agir(NoVirtual)` e `executar_missao_operacional` nos perfis existentes.
  - **Integridade de dados em `skill_registry`:** sincronização idempotente de `SKILLS_ASSIMILACAO` jamais pode zerar `confianca_media` ou `usos` calibrados anteriormente.

---

## 4. Pré-Requisitos Empíricos Obrigatórios antes do Congelamento (se `CONDICIONAL_POC`)

- [ ] **PoC 1 — Higiene de Descritores HTTP & *Circuit Breaker* em `OllamaAdapter` (`Python 3.15.0`):** Exercitar servidor HTTP loopback real retornando `HTTP 200`, `HTTP 400` e `HTTP 500` sob `warnings.simplefilter("error", ResourceWarning)` cobrindo tanto o caminho `requests` quanto o fallback `urllib` (`HTTPError`), comprovando `0` `ResourceWarning`, ausência de *retry* em `4xx` (`RFC 9110`) e abertura/fechamento do *Circuit Breaker* com falha rápida $< 1\text{ ms}$ em `OPEN`.
- [ ] **PoC 2 — Sonda BIST `AssimiladorExterno` / `DriverMMUBase.hot_swap_completo` sob CFG e ACG reais:** Executar `hot_swap_completo` contra subprocesso real Windows 11 x64 com **ACG ativo** (confirmando bloqueio determinístico em `aplicar_wx`) e contra subprocesso com **CFG ativo** (`ProcessControlFlowGuardPolicy`), medindo se `CreateRemoteThread` sobre página `PAGE_EXECUTE_READ` sem `SetProcessValidCallTargets` falha/derruba o alvo ou requer registro CFG opcional na sonda BIST.
- [ ] **PoC 3 — Projeção Semântica Polimórfica nos 7 Perfis + Ingestão Idempotente de `SKILLS_ASSIMILACAO`:** Validar em bancada que os 7 perfis de `HemisferioNythral.montar_skill` (`batedor`, `engenheiro_binario`, `operador_ssh`, `operador_web`, `cacador_ctf`, `especialista_multissuperficie`, `assimilador`) projetam corretamente em `AdaptadorEspacoBicameral.projetar_yuki` e `MotherMind.supervisionar_e_curar_yuki` sem erro de dimensão, vetam perfil sem skill `OFENSIVA` (`batedor`) em `RED_ASSIMILAR`, e preservam `confianca_media`/`usos` em re-sincronização idempotente do `SkillRegistry`.
- [ ] **PoC 4 — Subprocesso CLI Real de `main.py` (`IntEnum` de Exit Codes e `?mode=ro` Seguro):** Executar `python main.py` via `subprocess.run` com `PYTHONWARNINGS=error::ResourceWarning` validando os subcomandos (`recon`, `operar`, `status`, `meta`), leitura de banco inexistente sem criação de arquivo fantasma e retorno exato dos *exit codes* portáveis (`0`, `1`, `2`, `3`, `4`) em console Windows UTF-8.

---

## 5. Registro de Rejeição (Obrigatório somente se `status == REJECTED`)

- Não aplicável: `status == PARTIAL`. O ciclo segue para o **Chat 4 (Arquiteto de Rota & Especificação)** condicionado à aplicação dos cortes/guardas da Seção 2–3 e execução das 4 PoCs da Seção 4 antes de `SPEC_FROZEN`. Nenhuma entrada `REJEITADA_NO_FILTRO` foi adicionada a `docs/pipeline/ADR_LOG.md`.
