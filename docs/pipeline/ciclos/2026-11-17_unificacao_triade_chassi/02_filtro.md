---
cycle_id: "2026-11-17_unificacao_triade_chassi"
stage: "02_filtro"
author_role: "Chat 3 - Filtro Cético & Ancorador de Código"
status: "PARTIAL" # VIABLE | PARTIAL | REJECTED
based_on:
  - ".ufu_project_rules.md"
  - "../AGENTS.md"
  - "docs/pipeline/PROTOCOLO.md"
  - "docs/pipeline/ADR_LOG.md"
  - "docs/pipeline/templates/02_filtro.md"
  - "docs/pipeline/ciclos/2026-11-17_unificacao_triade_chassi/00_briefing.md"
  - "docs/pipeline/ciclos/2026-11-17_unificacao_triade_chassi/01_pesquisa.md"
  - "mother.py"
  - "yuki_e_nythral.py"
  - "llm_adapter.py"
  - "Spores/spore_chassis.py"
  - "Spores/spore_base.py"
  - "Spores/spore_moldes.py"
  - "Spores/cerebro_neural.py"
  - "Spores/cortex_ia_local.py"
  - "Spores/cordyceps_spore.py"
  - "Core/ciclo_operacional.py"
  - "Core/vetor_selector.py"
  - "Core/epigenetica_updater.py"
  - "Core/intelligence_gatherer.py"
  - "Core/telemetria_stream.py"
  - "Core/context_builder.py"
  - "Core/skill_registry.py"
  - "Core/skill_registry_assimilacao.py"
  - "Core/training_pipeline.py"
  - "Core/hivemind_resolver.py"
  - "Core/payload_builder.py"
  - "Core/driver_mmu_base.py"
  - "Core/pattern_scanner_win32.py"
  - "Core/python_process_detector.py"
  - "Core/python_shellcode_builder.py"
  - "Core/python_code_patcher.py"
  - "Skills/skill_base.py"
  - "Skills/catalogo_skills.py"
  - "Skills/assimilador_nativo.py"
  - "Skills/assimilador_python.py"
  - "Skills/assimilador_externo.py"
  - "Skills/driver_mmu_win32.py"
  - "laboratorio/vitima_laboratorio_v2.py"
  - "tests/test_hivemind.py"
  - "tests/test_integracao_mothermind.py"
  - "tests/test_human_on_the_loop_e_epigenetica.py"
  - "tests/test_dsu_reversivel_e_cfg.py"
  - "tests/test_degrau3b_python.py"
  - "tests/test_hardening_x64_e_ciclo_nativo.py"
  - "tests/test_bugs_criticos.py"
  - "tests/test_llm_integration.py"
  - "tests/test_mothermind_meta_cortex.py"
  - "tests/test_auditoria_forense_zero_mocks_global.py"
updated_at: "2026-11-17T19:55:00-03:00"
---

# Veredito do Filtro Cético & Ancoramento no Código — Unificação da Tríade (`MotherMind + Yuki + Nythral`), `SporeChassis` Polimórfico e Trava Bayesiana Supervisionada

## 1. Decisão Geral: `PARTIAL`

A espinha arquitetural proposta em `01_pesquisa.md` (**Candidatos A1, B1, C1 e D1**) possui lastro sólido em literatura Tier 1/2 (`[E1]`–`[E34]`), rejeita corretamente os anti-padrões perigosos (**A2, B2, C2, D2**) e acopla de forma viável no HIVEMIND **apenas após cortes cirúrgicos de sobre-engenharia/incompatibilidades reais** e **execução obrigatória de 4 PoCs de bancada** antes do congelamento (`SPEC_FROZEN`) no Chat 4.

Em inspeção direta do código-fonte e do runtime real desta máquina (`Python 3.15.0` / `SQLite 3.53.4`, `threadsafety=3`), este crivo detectou **5 incompatibilidades concretas** que derrubariam a unificação se passassem intactas ao Arquiteto:
1. `HemisferioYuki` e `HemisferioNythral` não emitem distribuições de probabilidade sobre o mesmo espaço de ações $A$, tornando $D_{\text{JS}}(P_{\text{Yuki}} \parallel P_{\text{Nythral}})$ indefinida sem adaptador explícito de espaço comum.
2. `SporeChassis` opera hoje estritamente sobre `NoVirtual` com `MicroCerebroSpore(num_sensores=4)` e `SkillBase`, enquanto `CicloOperacional` opera sobre `PID` + `IntelReport` + `AssimiladorNativo`/`AssimiladorPython` — unificar por herança forçada quebraria os testes existentes de `tests/test_hivemind.py`.
3. `Beta(1,1)` com $\Delta_{\max}=1.0$ aplicado indiscriminadamente quebraria o contrato real de imunidade imediata em 1ª geração contra `ALERTA_MORTE` de honeypots (`tests/test_hivemind.py#L86-L110,L517-L530`), e a tabela `epigenetica` de 3 colunas é pré-criada por testes legados (`tests/test_integracao_mothermind.py#L42-L48`).
4. `AssimiladorNativo.desassimilar_nativo` (`Skills/assimilador_nativo.py#L388-L401`) libera `endereco_shadow_page` e `endereco_string_remota` imediatamente após `aplicar_patch_atomico` (risco real de *Use-After-Free*), mas os testes AST e E2E (`tests/test_dsu_reversivel_e_cfg.py#L147-L289`) exigem que `desassimilar_nativo` restaure e libere as 2 páginas antes de retornar sem `SuspendThread` bloqueante sob locks do kernel/loader.
5. O modelo SQLite multi-conexão por thread não funciona em bancos `:memory:` (usados na maioria da suíte em `tests/`), e `python315.dll` ainda exporta `PyEval_InitThreads` (`0x7fff8afa76d8`) junto com `PyThreadState_Ensure` (`0x7fff8aff4190`), enquanto `tests/test_degrau3b_python.py#L34-L66` trava o shellcode 3B em exatos `81` bytes.

---

## 2. Triagem Epistêmica das Fontes e Mecanismos

| Item / Candidato de `01_pesquisa.md` | Veredito (`OURO` \| `CONDICIONAL_POC` \| `DESCARTADO`) | Motivo Técnico / Prova de Impossibilidade ou Risco |
| :--- | :--- | :--- |
| Corpus `[E1]`–`[E34]` (Tier 1 / Tier 2) | `OURO` | Fontes primárias revisadas por pares, manuais Intel/MS Learn/SQLite/CPython e livros homologados em `AGENTS.md`; zero uso de Tier 0. |
| Pistas Tier 3 `[E35]`, `[E36]` (CPython tracker) | `CONDICIONAL_POC` | Marcadas corretamente com `[REQUER_POC_BANCADA]`; só podem sustentar decisões de design após reprodução local em `Python 3.15.0` / `SQLite 3.53.4`. |
| **A1.1:** Arquitetura Simplex-RTA + Shield pré-despacho + SCT (`[E1]`, `[E2]`, `[E4]`, `[E5]`) | `OURO` | Separa corretamente controle adaptativo (`Yuki`/`Nythral`/LLM) de invariantes duros do SO (`acg_ativo`, integridade de capacidades) na `MotherMind` antes da atuação. |
| **A1.2:** Lógica Subjetiva $(b, d, u)$ para falha/ausência de LLM (`[E8]`, `[E9]`) | `OURO` | Mapeia `erro_ou_fallback=True` (`llm_adapter.py#L255`) para incerteza máxima ($u = 1.0$), neutralizando fallback LLM sem travar o fluxo determinístico. |
| **A1.3:** SPRT Log-Odds (`[E6]`) com parâmetros para telemetria Win32 | `CONDICIONAL_POC` | `SporeBase.atualizar_crenca_bayesiana` já opera em *log-odds* equivalente; porém sinais de `IntelReport` não são i.i.d. e exigem calibração em bancada + manutenção de vetos duros não-probabilísticos para ACG. |
| **A1.4:** Divergência $D_{\text{JS}}(P_{\text{Yuki}} \parallel P_{\text{Nythral}})$ direta (`[E10]`) e *Reverse-Switching* (`[E3]`) | `CONDICIONAL_POC` | **Corte de escopo:** `Yuki` (`tanh(W·x)` em skills `NoVirtual`) e `Nythral` (UCB1 escalar em 4 taxas de mutação) não operam no mesmo espaço amostral $A$. Exige adaptador para espaço de decisão comum ou substituição por conflito de opinião $(b,d,u)$, além de janela $K_{\text{estável}}$ calibrada. |
| **A2:** Dempster clássico / média ponderada simples | `DESCARTADO` | Vulnerável ao Paradoxo de Zadeh (`[E8]`, `[E9]`) e permite arrasto de média acima de `0.85` sob conflito grave entre hemisférios. |
| **B1.1:** Separação Plano Lento vs. Plano Rápido via Token de Capacidade HMAC imutável + check PID reuse (`GetProcessTimes`) | `OURO` | Elimina latência LLM (`timeout=30.0s`) do caminho crítico, reutiliza `MotherMind._chave_feromonio` + `TelemetriaStream` e fecha TOCTOU de reuso de PID no Windows. |
| **B1.2:** Polimorfismo Red/Blue no `SporeChassis` conectado ao `CicloOperacional` | `CONDICIONAL_POC` | Viável apenas via **adaptador de contrato/loadout**, preservando a assinatura existente `SporeChassis.agir(NoVirtual)` e `MicroCerebroSpore(num_sensores=4)`. |
| **B1.3:** Quiescência/Epoch no rollback Blue (`desassimilar_nativo`) + escrita atômica de 14 bytes | `CONDICIONAL_POC` | **Corte parcial:** `LOCK CMPXCHG16B` é inaplicável via `WriteProcessMemory` inter-processo em prólogos arbitrários. Estratégia de drenagem antes de `VirtualFreeEx` requer PoC em alvo multithread real preservando retorno síncrono e ordem AST. |
| **B2:** LLM/SQLite síncrono no caminho rápido ou `SuspendThread` global | `DESCARTADO` | Viola separação de planos (`[E11]`–`[E14]`) e cria deadlock determinístico sob *loader/heap locks* (`[E20]`). |
| **C1.1:** Estado conjugado $(s, f)$ Beta-Binomial + $\lambda$ + $\Delta$-cap + CUSUM + separação `TRANSIENT_LOCAL` (`[E26]`, `[E28]`, `[E30]`, `[E31]`) | `CONDICIONAL_POC` | **Corte parcial:** exige preservação da projeção `risco_aprendido` compatível com schema de 3 colunas e regra de bypass de *cold start* para `ALERTA_MORTE` HMAC e mitigações duras de kernel. |
| **C1.2:** Filtro estatístico por quantis Beta (`[E29]`) em missões unitárias | `DESCARTADO` | Inadequado por baixa amostra ($N=1$) no `CicloOperacional` unitário; substituído por classificação causal + validação HMAC/proveniência + $\Delta$-cap (mantendo eventual filtro de quantis apenas para lotes multi-Spore). |
| **C2:** Sobrescrita escalar direta `INSERT OR REPLACE` sem decaimento | `DESCARTADO` | Comprovado no código atual (`Core/epigenetica_updater.py#L71-L75`); permite *belief poisoning* em 1 episódio (`[E26]`). |
| **D1.1:** Ator escritor único (ou `RLock` explícito) + `BEGIN IMMEDIATE` + `busy_timeout` + `synchronous=NORMAL` + `foreign_keys=ON` | `CONDICIONAL_POC` | **Restrição física:** leitores *thread-local* separados só valem para arquivos em disco (`db_path != ":memory:"`); `:memory:` deve rodar estritamente serializado na mesma conexão. Exige PoC de estresse em `SQLite 3.53.4`. |
| **D1.2:** Eliminação de `except Exception: pass` na inicialização de `AssimiladorNativo`/`AssimiladorPython` (`mother.py#L2077-L2089`) | `OURO` | Correção obrigatória pela Regra 7 e princípio *fail-closed* RTA; expõe erro bruto de boot de capacidades. |
| **D1.3:** Revisão C-API CPython 3.13–3.15+ (`Core/python_process_detector.py` e `Vetor 3B`) | `CONDICIONAL_POC` | Inspeção empírica local mostrou que `python315.dll` ainda exporta `PyEval_InitThreads` e `PyThreadState_Ensure`; manter shellcode de 81 bytes e validar comportamento real sem `import threading` prévio e durante `Py_Finalize()` antes de alterar o patcher. |
| **D2:** `check_same_thread=False` sem mutex externo + `BEGIN DEFERRED` | `DESCARTADO` | Deadlock silencioso de upgrade `SHARED -> RESERVED` ignorando `busy_timeout` (`[E32]`) e risco de corrupção de statements/transações entre threads (`[E33]`, `[E35]`). |

### Detalhamento do que foi DESCARTADO (Metáforas Vazias, Tier 0/3 sem Lastro ou Incompatíveis com o SO)
- **Candidatos A2, B2, C2 e D2:** Rejeitados integralmente pelas provas formais em `[E7]`, `[E8]`, `[E9]`, `[E20]`, `[E26]` e `[E32]`.
- **$D_{\text{JS}}(P_{\text{Yuki}} \parallel P_{\text{Nythral}})$ ingênua entre tipos incompatíveis:** Em `yuki_e_nythral.py`, `HemisferioYuki.cerebros_mestre` (`#L33,L40-L73`) mapeia 4 sensores de `NoVirtual` via `tanh(W·x)` para skills simuladas, enquanto `HemisferioNythral` (`#L483-L523`) aplica UCB1 determinístico sobre 4 taxas de mutação `(0.01, 0.04, 0.09, 0.18)` sem produzir vetor de probabilidade sobre skills ou sobre `3A/3B/3C`. Calcular $D_{\text{JS}}$ diretamente entre ambos sem projetá-los primeiro em um espaço discreto comum $A$ de vetores/ações seria teatro matemático.
- **Filtro por quantis de Whitby (`[E29]`) no loop unitário do `CicloOperacional`:** Em execução contra um único PID com 1–3 vetores, não existe população de avaliadores independentes para estimar quantis sem rejeitar observações válidas (*cold start*).
- **Escrita atômica de 14 bytes via `LOCK CMPXCHG16B` em prólogo arbitrário (`01_pesquisa.md#L168`):** Na arquitetura x86-64, `CMPXCHG16B` exige execução local na CPU alvo e operando de memória **alinhado a 16 bytes**, sendo fisicamente inviável sobre endereços de funções arbitrárias via `WriteProcessMemory` inter-processo.
- **Pool de conexões *thread-local* para banco `:memory:`:** Em SQLite, cada chamada `sqlite3.connect(":memory:")` cria uma instância isolada em RAM; abrir conexões adicionais em worker threads quebraria os testes baseados em `:memory:`.
- **Remoção imediata e não testada de `import threading` / alteração do tamanho de `81` bytes do shellcode 3B:** O teste real `tests/test_degrau3b_python.py#L34-L66` valida estritamente `len(sc) == 81` e `sc.count(b"\xff\xd0") == 3`, e a verificação local em `python315.dll` confirmou que `PyEval_InitThreads` segue exportada como símbolo na DLL (`0x7fff8afa76d8`) ao lado de `PyThreadState_Ensure` (`0x7fff8aff4190`). Qualquer mudança no `PythonCodePatcher` ou `PythonShellcodeBuilder` depende da PoC 1.

---

## 3. Ancoramento na Base de Código Real do HIVEMIND

*Inspeção direta realizada nos arquivos reais do repositório (inclusive verificação em runtime local `Python 3.15.0` / `python315.dll` / `SQLite 3.53.4`):*

- **Pontos de acoplamento confirmados:**
  - `mother.py#L164-L290` (`MotherMind.__init__` e `_inicializar_esquema`): ponto único da conexão mestra `self.conexao` / `self.cursor`, onde hoje falta `timeout`, `PRAGMA busy_timeout`, `PRAGMA synchronous = NORMAL`, `threading.RLock`/ator escritor único e migração segura da tabela `epigenetica` (`#L212-L218`).
  - `mother.py#L170,L1738-L1787` (`_chave_feromonio` e `assimilar_pacote`) + `Spores/spore_moldes.py#L46-L55` (`PacotesSpore.assinar`): base criptográfica existente para assinar/verificar Tokens de Capacidade entre Plano Lento e Plano Rápido.
  - `mother.py#L373-L438` (`supervisionar_e_curar_yuki`), `mother.py#L538-L590` (`orquestrar_rede_de_colonias`) e `mother.py#L1922-L1946` (`avaliar_evidencias_bayesianas_assistida`): fronteira onde a governança sobre `HemisferioYuki` e `HemisferioNythral` precisa deixar de ser apenas *post-facto* sobre `NoVirtual` e passar a compor o escudo pré-despacho antes de acionar `CicloOperacional`.
  - `mother.py#L2052-L2124` (`inicializar_ciclo_operacional` e `assimilar_alvo`): ponto exato do corte entre os dois mundos; contém `except Exception: pass` em `#L2082-L2083` e `#L2088-L2089` que deve ser substituído por captura tipada + exposição de estado de falha no escudo/diagnóstico.
  - `Core/ciclo_operacional.py#L47-L58,L61-L317,L459-L502` (`ResultadoMissao`, `CicloOperacional.executar_missao` e `reverter_missao`): já concentra o ciclo operacional real Red (`3A_nativo`, `3B_python`, `3C_aob`) e Blue (`reverter_missao` -> `AssimiladorNativo.desassimilar_nativo`), além do loop de sinais Human-on-the-Loop (`_processar_sinais_operador` `#L505-L580`).
  - `Core/intelligence_gatherer.py#L42-L58,L206-L300,L734-L796` (`IntelReport`, `analisar_alvo`, `_verificar_cfg_ativo`, `_verificar_acg_ativo`): fornece telemetria passiva de mitigações e stubs de 24 bytes para o escudo determinístico e cálculo de risco.
  - `Core/vetor_selector.py#L24-L31,L40-L282` (`VetorPrioritizado`, `VetorSelector.selecionar_vetores`, `_aplicar_anticorpos`, `_consultar_mothermind_llm`): ponto onde a consulta síncrona LLM (`#L170-L171,L266` com `timeout_segundos=2.0`) precisa ser isolada do caminho rápido e o limiar `risco >= 0.90` (`#L218`) acoplado à tabela epigenética evoluída.
  - `Core/epigenetica_updater.py#L19-L150` (`garantir_schema`, `registrar_missao_completa`, `carregar_anticorpos_relevantes`): substitui `INSERT OR REPLACE` (`#L71-L75`) pelo modelo Beta/CUSUM preservando a interface com `TrainingPipeline` (`#L80-L108`).
  - `Skills/assimilador_nativo.py#L116-L139,L252-L257,L355-L440` (`RegistroHookAtivo`, `ResultadoDesassimilacao`, `assimilar_nativo`, `desassimilar_nativo`): ponto de implementação da drenagem/quiescência Blue antes de `liberar_pagina_remota` (`#L396-L401`) e da checagem de CFG (`#L254-L257`, observando que `Skills/driver_mmu_win32.py#L558-L595` registra apenas `offset_alvo=0`, enquanto a Seção B do trampoline começa em `len(secao_hook) == 11`, não alinhado em 16 bytes — conferir se saltos diretos internos ou alvos indiretos exigem padding/alinhamento se CFG estrito atingir a Seção B).
  - `Spores/spore_chassis.py#L8-L75` e `Spores/spore_base.py#L11-L130`: mantêm o chassi e o estado Bayesiano (`LIMIAR_BAYESIANO_ACAO = 0.85`, `LIMIAR_PARANOIA_KILL = 0.80`), devendo receber acoplamento por composição/adaptador de loadout Red/Blue ao `CicloOperacional`.

- **Conflitos ou duplicações evitadas:**
  - **Não criar segundo barramento de filas:** reutilizar `Core/telemetria_stream.py` (`TelemetriaStream`, `NivelTelemetria`, `EventoTelemetria`) para tráfego assíncrono Plano Rápido $\to$ Plano Lento e drenagem de sinais `STATUS` / `OVERRIDE` / `ABORT`.
  - **Não duplicar sanitização nem adaptador LLM:** reutilizar `BaseLLMAdapter.sanitizar_contexto_llm` (`llm_adapter.py#L94-L120`, que já mascara `"token"`, `"chave"`, `"feromonio"`, `"hmac"`, `"opcodes_hex"`, `"shellcode"`), `EpistemicPolicyAdapter` (`#L278-L386`) e `LlamaCppAdapter` (`#L122-L274`).
  - **Não reinventar engenharia de contexto e curadoria:** reutilizar `Core/context_builder.py` (`ContextBuilder`) e `Core/skill_registry.py` (`SkillRegistry`) já presentes e com tabelas criadas em `MotherMind._inicializar_esquema` (`#L263-L289`), atualmente subutilizados pelo fluxo principal da `MotherMind`.
  - **Não reescrever `AnalisadorASTCodigoFonte` sobre `AssimiladorNativo`:** `Spores/cortex_ia_local.py#L31-L78` inspeciona `SkillBase.executar` procurando `estado.` e `ResultadoSkill(...)`; aplicar `supervisionar_e_curar_yuki` cegamente sobre módulos de `Skills/assimilador_*.py` quebraria por ausência dessas assinaturas.

- **Invariantes existentes que não podem ser quebrados:**
  - **Proibição AST Global de Mocks (`tests/test_auditoria_forense_zero_mocks_global.py#L39-L203`):** proibido importar `unittest.mock`/`mock`/`patch`, declarar classes começando com `Mock`, `Fake`, `Dummy` ou `Stub`, ou escrever testes sem asserções reais.
  - **Contrato de Rollback DSU (`tests/test_dsu_reversivel_e_cfg.py#L99-L289`):** na AST de `AssimiladorNativo.desassimilar_nativo`, `aplicar_patch_atomico` deve preceder `liberar_pagina_remota`; ao retornar `sucesso=True`, ambas as páginas (`shadow_page` e `string_remota`) já devem estar liberadas (`MEM_FREE`, `paginas_liberadas == 2`) e o processo alvo (`vitima_sem_simbolos.exe`) deve permanecer vivo voltando a emitir `BLOQUEADO`.
  - **Schema legado de 3 colunas em `epigenetica` (`tests/test_integracao_mothermind.py#L42-L48`, `tests/test_human_on_the_loop_e_epigenetica.py#L160-L211`):** testes criam `(padrao_assinatura, risco_aprendido, observacoes)` manualmente e consultam `MotherMind.extrair_epigenetica() -> Dict[str, float]` (`mother.py#L1980-L1984`) e `MotherMind.cursor` diretamente (`tests/test_llm_integration.py#L26,L38,L111`). Toda extensão de colunas deve fazer migração idempotente (`ALTER TABLE` ou tabela auxiliar vinculada por `padrao_assinatura`) preservando `risco_aprendido` e `self.cursor`.
  - **Imunidade de 1ª geração contra `ALERTA_MORTE` (`tests/test_hivemind.py#L86-L110,L517-L530`):** após um `ALERTA_MORTE` válido de honeypot/armadilha na Geração 1, a Geração 2 (e colônia subsequente) deve enxergar `risco >= 0.80` em `SporeBase.inspecionar_epigenetica` (`Spores/spore_base.py#L114`) e abortar o contato sem morrer.
  - **Shellcode 3B de 81 bytes (`tests/test_degrau3b_python.py#L34-L66`) e W^X estrito:** `PythonShellcodeBuilder.construir_shellcode` deve manter exatamente `81` bytes com `3` chamadas `call rax` enquanto esse teste vigorar; `DriverMMUWin32.aplicar_wx` deve continuar rejeitando `0x40` com `ValueError` (`Skills/driver_mmu_win32.py#L414-L415`).
  - **Compatibilidade de `SporeChassis` (`Spores/spore_chassis.py#L8-L75`) e `MotherMind.assimilar_alvo` (`tests/test_integracao_mothermind.py#L236-L248`):** a assinatura de `SporeChassis.__init__`, `agir(NoVirtual)` e `MotherMind.assimilar_alvo(pid, nome_funcao, ...)` não pode quebrar chamadores e testes existentes.

---

## 4. Pré-Requisitos Empíricos Obrigatórios antes do Congelamento (se `CONDICIONAL_POC`)

- [ ] **PoC 1 — CPython 3.15.0 (`python315.dll`) Thread Estrangeira (`Vetor 3B`):** Executar `AssimiladorPython` via `CreateRemoteThread` contra processo `Python 3.15.0` vivo **sem** `import threading` prévio e sob carga de finalização (`Py_Finalize`), comparando `PyGILState_Ensure` (atual) vs. `PyThreadState_Ensure` (PEP 788), para provar se `AVISO_PYTHON_3_12_PLUS` (`Core/python_process_detector.py#L28-L34`) e o `import threading` em `TEMPLATE_ASSIMILAR_FUNCAO` (`Core/python_code_patcher.py#L32`) devem ser mantidos ou revisados.
- [ ] **PoC 2 — Drenagem / Quiescência no Rollback Blue (`AssimiladorNativo.desassimilar_nativo`):** Reproduzir binário nativo x64 multithread invocando continuamente a função hookada durante `desassimilar_nativo()`, medindo mecanismo seguro pré-`VirtualFreeEx` (ex.: barreira temporal / amostragem passiva de contexto sem `SuspendThread` global bloqueante) que elimine *Use-After-Free* (`0xC0000005`) preservando o retorno síncrono com 2 páginas `MEM_FREE` e a ordem AST exigida em `tests/test_dsu_reversivel_e_cfg.py`.
- [ ] **PoC 3 — Estresse SQLite WAL + `ThreadPoolExecutor` (`Python 3.15.0` / `SQLite 3.53.4`):** Medir latência p95/p99, taxa de `SQLITE_BUSY`/`SQLITE_BUSY_SNAPSHOT` e tamanho do `-wal` (ausência de *checkpoint starvation*) sob 8–16 threads concorrentes simulando `Nythral` + `MotherMind` + `CicloOperacional`, tanto no modo arquivo em disco (ator escritor + leitores curtos WAL + `BEGIN IMMEDIATE`) quanto no modo `:memory:` serializado por `RLock`/ator único.
- [ ] **PoC 4 — Calibração do Escudo Simplex + Beta/CUSUM e Alinhamento de Espaço Bicameral:** Medir sobre os cenários reais do repositório (`vitima_sem_simbolos.exe`, `vitima_laboratorio_v2.py`, ACG=1, CFG=1, `ERROR_ACCESS_DENIED`, stubs `ntdll`, honeypot `ALERTA_MORTE`, fallback LLM) as faixas numéricas de $\lambda$, $\Delta_{\max}$, $(k, h)$ do CUSUM, janela de histerese $K_{\text{estável}}$ e adaptador de espaço comum entre `Yuki`/`Nythral`/`VetorSelector` (ou substituição formal de $D_{\text{JS}}$ por métrica de conflito subjetivo), comprovando zero *liveness collapse* e bloqueio determinístico de delírio sináptico antes da execução.

---

## 5. Registro de Rejeição (Obrigatório somente se `status == REJECTED`)

- Não aplicável: `status == PARTIAL`. O ciclo segue para o **Chat 4 (Arquiteto de Rota & Especificação)** condicionado à aplicação dos cortes da Seção 2, respeito aos invariantes da Seção 3 e execução obrigatória das 4 PoCs da Seção 4 antes de `SPEC_FROZEN`. Nenhuma entrada `REJEITADA_NO_FILTRO` foi adicionada a `docs/pipeline/ADR_LOG.md`.
