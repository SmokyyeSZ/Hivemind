# HIVEMIND

<p align="center"> <a href="https://github.com/SmokyyeSZ/Hivemind"><img src="https://img.shields.io/badge/Pesquisa--Independente-Ciberseguran%C3%A7a-6b21a8?style=for-the-badge&labelColor=07030f" alt="Pesquisa independente em cibersegurança" /></a> <img src="https://img.shields.io/badge/Fail--Closed-3%20Camadas-dc2626?style=for-the-badge&labelColor=07030f" alt="Fail-Closed" /> <img src="https://img.shields.io/badge/Zero--Mocks-Auditoria-991b1b?style=for-the-badge&labelColor=07030f" alt="Zero-Mocks" /> <img src="https://img.shields.io/badge/CPU--Only-SLM%20Local-581c87?style=for-the-badge&labelColor=07030f" alt="CPU-Only" /> <img src="https://img.shields.io/badge/Python-stdlib-4c1d95?style=for-the-badge&labelColor=07030f" alt="Python Stdlib" /> </p>

<img src="https://raw.githubusercontent.com/SmokyyeSZ/SmokyyeSZ/main/assets/divider-crimson.svg" alt="" width="100%" />

<table> <tr> <td width="78%">

## Abstract

O HIVEMIND é um artefato de pesquisa independente em cibersegurança para investigação de arquiteturas híbridas de agentes em ambientes isolados. O problema abordado é como combinar planejamento estratégico em SLM local, separação Ports & Adapters, ciclo OODA, Tríade ML, Test-Time Compute adaptativo, memória adaptativa pós-missão (Nemori + A-MEM), execução governada e custódia forense sem autorizar ações fora de um Envelope explícito. A implementação usa Python com biblioteca padrão no núcleo e na CLI, SQLite WAL, inferência local via Ollama, controles fail-closed de três camadas com aprovação humana e verificação SHA-256, além de um console desktop nativo opcional em `PySide6` estritamente isolado como camada fina *in-process*.

</td> <td width="22%" align="right" valign="top"> <img src="https://raw.githubusercontent.com/SmokyyeSZ/SmokyyeSZ/main/assets/spore-reading.webp?v=1" width="120" alt="Mascote Spore lendo o resumo" /> </td> </tr> </table>

## Visão Geral: Motivação e Funcionamento

### Por que foi criado

Agentes autônomos de cibersegurança atuais costumam depender de GPUs dedicadas ou APIs pagas em nuvem, inviáveis para estudantes e profissionais em início de carreira, expõem contexto sensível a terceiros e delegam barreiras de segurança a filtros probabilísticos do próprio LLM. O HIVEMIND foi concebido como artefato de pesquisa independente em cibersegurança para investigar se é possível alcançar automação controlada de verificações de segurança em hardware acessível (**CPU-only**), deslocando toda a governança de segurança para mecanismos determinísticos fora do modelo de linguagem.

### O que faz

Opera como um orquestrador autônomo de verificação de segurança para laboratórios isolados e cenários de CTF. A partir de um mandato explícito e selado criptograficamente (`EnvelopeMandatoMissao`), o sistema gera hipóteses, seleciona sondas, sintetiza verificações sob demanda, destila apenas episódios surpreendentes em memória estruturada e armazena artefatos e evidências com rastreabilidade forense (`SHA-256` em cofre `0o600`).

### Como faz

Em vez de sobrecarregar um modelo de linguagem pequeno (SLM 3B) com todo o fluxo decisório, adota uma arquitetura híbrida em ciclo OODA com **Test-Time Compute (TTC) Adaptativo**. Decisões repetitivas e quantitativas (priorização tática com **Yuki**, ranqueamento de ferramentas com memória negativa com **Nythral** e cadência/risco OPSEC com **Murphy**) são delegadas a módulos de Machine Learning clássico em Python puro (`stdlib`). O orçamento de inferência do SLM local é alocado dinamicamente conforme a incerteza da Tríade ML, sempre mediado por validação determinística fail-closed e supervisão humana (HITL). No encerramento da missão, o pipeline **Nemori + A-MEM** descarta episódios previsíveis e destila apenas erros de predição em notas atômicas ligadas com evolução auditável.

## 1. Declaração de Escopo Ético e Modelo de Ameaças

O projeto deve ser executado somente em laboratórios isolados ou sistemas para os quais exista autorização explícita. O alvo, as portas, as castas, o nível de privilégio e o risco operacional são definidos pelo `EnvelopeMandatoMissao` e selados pelo SHA-256 da estratégia.

* A implementação separa plano de controle e dados observados. Conteúdo externo é tratado como não confiável e delimitado em blocos isolados antes de chamadas ao LLM e antes de qualquer escrita em memória (defesa anti-poisoning).
* Operações novas podem ser suspensas e escaladas para revisão do operador quando descobrirem alvo, porta, casta ou privilégio fora do Envelope.
* O modo padrão do sintetizador é `DRY_RUN`; `CONTROLLED` exige política externa explícita.
* O adaptador de política em três camadas (Fase B) está implementado em `Core/politica_sintese_adapter.py` e opera com:
  1. **Hard Deny:** alvo, porta, política, metacaracteres, risco, perfil OPSEC (`FANTASMA`) ou binários fora da autorização.
  2. **Aprovação automática:** somente artefatos `argv` seguros, sem código-fonte, dentro do risco máximo e permitidos pelo `PolicyEngine`.
  3. **HITL:** código-fonte, compilação, binário desconhecido ou aumento de perfil OPSEC exige callback humano estrito (`True` explícito).
* O desacoplamento do núcleo impede acesso direto ao SQLite e exige `SessionTransport` + `PolicyEngine` na execução.
* Este documento não estabelece que o projeto possa operar sem configuração ou validação humana; não há uma promessa de segurança contra todas as formas de prompt injection ou excesso de agência.

## 2. Arquitetura do Sistema

```mermaid
flowchart TD
    A["Contexto autorizado<br/>URL · arquivo · texto · dossiê"] --> B["Planejador de estratégia<br/>Envelope + SHA-256"]
    B --> C["FSM da missão<br/>revisar · aprovar · executar"]
    C --> D["Despachante OODA<br/>hipóteses + evidências"]
    D --> T["TTC Adaptativo<br/>Estimador + Portão CPU"]
    T --> E["Conselho dos Tenentes<br/>ML Determinístico ou LLM"]
    E --> E1["Yuki<br/>priorização tática"]
    E --> E2["Nythral<br/>ranking e memória negativa"]
    E --> E3["Murphy<br/>cadência e OPSEC"]
    E1 --> F["MotherMind<br/>arbitragem + verificador"]
    E2 --> F
    E3 --> F
    F --> D
    D --> G["Sintetizador de verificações<br/>JSON estruturado"]
    G --> H["Adaptador de política<br/>Hard Deny · Auto · HITL"]
    H --> I["SessionTransport<br/>PTY local ou SSH"]
    I --> J["Execução ou DRY_RUN"]
    J --> K["Cofre 0o600<br/>artefato + SHA-256 + evidência"]
    D --> M["Pós-Missão: Nemori + A-MEM<br/>Erro de predição · Notas · Links"]
```

O despacho é condicionado pela FSM da missão e pelo `EnvelopeMandatoMissao`. O ciclo OODA registra transições de hipóteses e interrompe a execução ao exceder alvos, portas, castas ou privilégio aprovados. Os componentes principais são implementados em módulos Python independentes:

* **Yuki ML:** motor de táticas em `Core/ml_yuki_taticas.py`, responsável por priorização situacional.
* **Nythral ML:** ranking LinUCB em `Core/ml_nythral_ferramentas.py`, incluindo memória negativa e portão de promoção.
* **Murphy ML:** perfil de OPSEC e cadência em `Core/ml_murphy_opsec.py`.
* **TTC Adaptativo:** estimador de dificuldade, alocador *compute-optimal* com portão CPU e verificador determinístico de arbitragem em `Core/ttc_adaptativo.py`.
* **Memória Adaptativa (Nemori + A-MEM):** segmentação episódica, filtro por erro de predição, notas atômicas ligadas e evolução auditável pós-missão em `Core/memoria_nemori_amem.py` e `Core/memoria_coletiva.py`.
* **MotherMind:** percepção, portão CRAG, conselho, arbitragem e veto de saturação com pivô de casta em `Core/mother_mind.py`.
* **Adaptador de Política:** governança fail-closed em três camadas (`Hard Deny` / `Auto` / `HITL`) em `Core/politica_sintese_adapter.py`.
* **Cofre:** artefatos isolados em `artefatos_missoes/`, diretório `0o700` e arquivo `0o600`, com verificação SHA-256 em `Core/cofre_artefatos.py`.
* **Console Desktop Nativo (`Core/ui_nativa/`):** interface local em `PySide6` (Qt 6) via `python3 main.py app`, isolada por *lazy import* (0 imports de Qt no núcleo ou na CLI), separando **Operação** de **Leitura & Relatórios (`?mode=ro`)**.

<p align="center"> <img src="https://raw.githubusercontent.com/SmokyyeSZ/SmokyyeSZ/main/assets/spore-peeking.webp?v=1" width="132" alt="Mascote Spore observando a arquitetura" /> </p>

## 3. Console Desktop Nativo (`PySide6` / Qt 6)

O HIVEMIND pode ser operado tanto pela CLI 100% `stdlib` quanto pelo console desktop nativo (`python3 main.py app`), que consome os serviços do backend *in-process* (zero servidor HTTP, `~52 MiB` de RSS ocioso) e separa explicitamente ações de mutação/rede das abas de leitura (`?mode=ro` estrito).

### Missão & Controle (Ciclo OODA, DAG, Pre-Flight e HITL)

![HIVEMIND - Missão e Controle](docs/assets/ui_missao_controle.png)

### Memória Adaptativa Nemori / A-MEM & Skills Voyager

![HIVEMIND - Memória Nemori e A-MEM](docs/assets/ui_memoria_amem.png)

### Tríade ML (Murphy, Yuki, Nythral) & Auditoria PolicyEngine

![HIVEMIND - Tríade ML e Saúde](docs/assets/ui_triade_saude.png)

## 4. Requisitos de Ambiente e Hardware

### Hardware

O desenho de validação é **CPU-only**. O benchmark reproduzido na Seção 6 foi medido em um **AMD Ryzen 5 7520U** (8 threads lógicas, 16 GB RAM), consumindo `~47 a 56 MiB` de RSS no processo Python e `~2,6 GiB` de RAM no daemon Ollama com `qwen2.5-coder:3b`.

### Software

* Python 3.10 ou superior.
* SQLite disponível pela biblioteca padrão.
* Sistema POSIX ou Windows compatível, conforme os módulos utilizados.
* Ollama em `127.0.0.1:11434` para operações cognitivas que exigem LLM.
* Dependências externas não são necessárias ao núcleo Python e à CLI; `PySide6` é opcional e exigido apenas para o console nativo (`main.py app`).

### Setup reproduzível

No Linux (exemplo em Arch Linux):

```bash
python3 --version
python3 -m venv .venv
source .venv/bin/activate

# Instalar pacotes do laboratório quando necessário (pyside6 opcional para main.py app)
sudo pacman -S --needed python pyside6 openssh iproute2 nmap curl bind whois tcpdump git

# Ollama local em loopback
OLLAMA_HOST=127.0.0.1:11434 ollama serve
ollama pull qwen2.5-coder:3b
```

No Windows, a utilização requer um ambiente Python com os módulos implementados pela plataforma; o setup exato do Ollama e das ferramentas externas não é padronizado neste README.

## 5. Exemplo Mínimo Reproduzível

Este exemplo cria, em `DRY_RUN`, um artefato `argv` benigno e guarda sua fonte e evidência no Cofre. Nenhuma operação é enviada ao `SessionTransport`.

```python
from Core.cofre_artefatos import CofreArtefatosMissao
from Core.ollama_adapter import OllamaAdapter
from Core.planejador_estrategia_missao import EnvelopeMandatoMissao
from Core.sintetizador_payloads import (
    ArtefatoSintetizado,
    ModoExecucao,
    SintetizadorVerificacaoOODA,
    SolicitacaoSintese,
)

gateway = OllamaAdapter(
    endpoint_url="http://127.0.0.1:11434",
    modelo="qwen2.5-coder:3b",
)
cofre = CofreArtefatosMissao(
    "MWE-DRY-RUN",
    diretorio_cofre="./artefatos_missoes_mwe",
)
envelope = EnvelopeMandatoMissao(
    alvos_autorizados=("127.0.0.1",),
    portas_autorizadas=(3000,),
)

sintetizador = SintetizadorVerificacaoOODA(
    llm_gateway=gateway,
    cofre=cofre,
    envelope=envelope,
)
solicitacao = SolicitacaoSintese(
    missao_id="MWE-DRY-RUN",
    hipotese_id="H-MWE-01",
    alvo="127.0.0.1",
    porta=3000,
    objetivo_verificacao="Confirmar o marcador canário na saída.",
    contexto_observado="Saída local controlada.",
)
artefato = ArtefatoSintetizado(
    linguagem="argv",
    codigo_fonte="",
    argv_compilacao=(),
    argv_execucao=("python3", "-c", "print('HM-CANARY-001')"),
    padrao_esperado=r"HM-CANARY-001",
    justificativa="Verificação canária de custódia em DRY_RUN.",
)

resultado = sintetizador.executar(
    solicitacao,
    artefato,
    sessao=None,
    modo=ModoExecucao.DRY_RUN,
)
print(resultado)
print(cofre.listar_metadados_sem_conteudo())
```

Saída esperada:

```text
ResultadoExecucaoSintese(
  confirmado=False,
  returncode=None,
  modo=ModoExecucao.DRY_RUN,
  erro="",
  saida_resumida="DRY_RUN: artefato custodiado; nenhuma operação foi enviada à sessão."
)
```

A saída real inclui identificadores e hashes gerados pelo cofre. A verificação SHA-256 pode ser feita pela própria API:

```python
for metadado in cofre.listar_metadados_sem_conteudo():
    print(metadado["artefato_id"], metadado["sha256"])
```

O arquivo em `artefatos_missoes_mwe/MWE-DRY-RUN_artefatos.json` e os metadados devem reportar hashes estáveis para os artefatos registrados.

## 6. Validação Experimental e Auditoria

Os comandos abaixo foram verificados no estado atual do repositório.

```bash
python3 main.py db integrity --db hivemind.db --json

python3 -X faulthandler -W error::ResourceWarning -u \
  -m unittest tests.test_auditoria_forense_zero_mocks_global -v

QT_QPA_PLATFORM=offscreen python3 -X faulthandler -W error::ResourceWarning -u \
  -m pytest -q tests/
```

| Verificação | Resultado medido | Evidência |
| --- | ---: | --- |
| Integridade SQLite | `integrity_check = ok` | `python3 main.py db integrity --db hivemind.db --json` |
| Auditoria forense zero-mocks | `10 testes aprovados` | `tests.test_auditoria_forense_zero_mocks_global` |
| Suíte headless UI Nativa (`PySide6`) | `8 testes aprovados` | `tests/test_ui_nativa_pyside6.py` (`QT_QPA_PLATFORM=offscreen`, bancos `0o444` com SHA-256 byte-idêntico e AST zero Qt no núcleo) |
| Suíte integral pytest | `283 aprovados, 34 subtests aprovados` | Execução completa pós-`v0.6.0` em 219.26 s (`0` falhas, `0` `ResourceWarning`) |
| Benchmark CPU-only: TTC fácil/médio (`127.0.0.1:8088`, `timeout=300s`) | **`53,51 s`** (`-82,2%` vs. `300,15 s` sem TTC) · `73,62 s` com revisão KV-Cache · `0` timeouts | Ryzen 5 7520U, `qwen2.5-coder:3b`, faixa `MEDIA` (`d=0.4368`), `TTC_TRIADE_ML_DETERMINISTICO` |
| Benchmark CPU-only: TTC difícil (OOD `modbus` + WAF/`429`) | **`34,88 s`** sob `180 s` (rebaixado CPU) · **`186,55 s`** sob `600 s` (`CONSELHO_COMPLETO`) · `0` timeouts | Ryzen 5 7520U, `qwen2.5-coder:3b`, faixa `ALTA` (`d=0.7339`), stream NDJSON cancelável |
| Validação CPU-only: Memória Nemori + A-MEM (pós-missão) | Rotineiro descartado em **`0,11 ms`** (`0` LLM) · Surpreendente destilado em **`57 a 63 s`** · Evolução `v1 -> v2` + link `COMPLEMENTA`/`CONTRADIZ` | Ryzen 5 7520U, `qwen2.5-coder:3b` (`num_ctx=3072`), RSS `47,30 MiB`, `SkillVoyager` imutável |

As métricas acima correspondem ao estado do checkout analisado (`v0.6.0`). Testes externos e plataformas Windows não estão cobertos por esses números.

## 7. Limitações Conhecidas e Trabalhos Futuros

* Modelos locais de 3B parâmetros possuem capacidade limitada para planejamento, síntese e restrições complexas. Falhas de inferência são contidas pelo `VerificadorDeterministicoArbitragem`, pelo schema atômico `ARTEFATO_ARGV_JSON_SCHEMA`, pela ancoragem ao Envelope e pelo fallback determinístico do pipeline Nemori + A-MEM.
* Sem modelos de embedding neurais externos (restrição 100% stdlib), a ligação de notas A-MEM depende de similaridade lexical/estrutural (BM25F + TF-IDF + Jaccard + sinônimos canônicos).
* O primeiro teste em campo real no TryHackMe (Pickle Rick) expôs limitações práticas de superfície no `web_sonda` (extração de comentários HTML, corpo de `robots.txt` e rotas `.php`/login), timeout de `nmap` sob latência de VPN e inconsistência na propagação do campo `postura` no relatório consolidado — itens priorizados no próximo sprint.
* A qualidade do ranking da Nythral, da entropia da Yuki e da previsão da Murphy depende dos dados reais acumulados e de checkpoints persistidos em laboratórios controlados.

### Roadmap

* Evolução de armas ofensivas pós-TryHackMe (`web_sonda` enriquecido, `nmap` calibrado para VPN e correção da propagação de `postura`).
* Aprendizado por currículo em CTFs isolados (labs locais e TryHackMe) para calibração dos pesos da Tríade ML e formação de memória real.
* Oráculos determinísticos de validação e remoção física da UI Web legada (`Strangler Fig` — Fase 4).
* Evolução de transportes nativos e operação assíncrona (longo prazo).

Veja o histórico de versões em [CHANGELOG.md](CHANGELOG.md) e o plano completo em [ROADMAP.md](ROADMAP.md).

## 8. Rastreabilidade Teórica

| Base teórica | Problema endereçado | Evidência no repositório | Status |
| --- | --- | --- | --- |
| Separação Controle vs. Dados / *Indirect Prompt Injection* (Greshake et al., 2023) | Impedir que conteúdo externo seja interpretado como instrução ou autorização | `Core/leitor_contexto_missao.py`, delimitadores em `Core/mother_mind.py`, `Core/planejador_estrategia_missao.py` e sanitização anti-poisoning em `Core/memoria_nemori_amem.py` | Implementado |
| *Excessive Agency* e controle humano (OWASP LLM Top 10 LLM06/LLM08 & NIST AI RMF, 2023) | Impedir expansão autônoma de alvo, porta, casta ou privilégio | `EnvelopeMandatoMissao`, FSM em `Core/motor_missao_fsm.py`, escalação em `Core/despachante_spores_missao.py` | Implementado |
| HITL em três camadas (OWASP LLM Top 10 LLM06/LLM08 & NIST AI RMF, 2023) | Separar rejeição determinística, execução segura automática e aprovação humana | `Core/politica_sintese_adapter.py` e contrato `PoliticaExecucaoPort` em `Core/sintetizador_payloads.py` (`Hard Deny` / `Auto` / `HITL`) | Implementado |
| LinUCB contextual e ranking Bayesiano (Li et al., 2010) | Ranquear ferramentas e receitas pela evidência acumulada | `Core/ml_nythral_ferramentas.py`, `Core/ml_yuki_taticas.py` e `Core/coordenador_triade_ml.py` | Implementado |
| Murphy preditivo com Brier score (Brier, 1950) | Ajustar cadência e sinalizar risco de detecção sem conteúdo ofensivo codificado no prompt | `Core/ml_murphy_opsec.py` e `Core/ml_blindagem.py` | Implementado |
| CRAG e memória CoALA/ExpeL (Yan et al., 2024; Sumers et al., 2024; Zhao et al., 2024) | Recuperar conhecimento local e avaliar se o contexto é suficiente | `Core/biblioteca_estudo.py`, `Core/memoria_coletiva.py` e `Core/mother_mind.py` | Implementado |
| *Test-Time Compute* (Snell et al., ICLR 2025) | Alocar computação adicional adaptativa ao nível de dificuldade/incerteza com revisão guiada por verificador | `Core/ttc_adaptativo.py`, `Core/conselho_tenentes.py`, `Core/mother_mind.py`, `Core/ollama_adapter.py` e `tests/test_ttc_adaptativo_snell2025.py` | Implementado |
| *Agentic Memory* / A-MEM (Xu et al., NeurIPS 2025) | Estruturar memórias em notas atômicas com links dinâmicos e evolução auditável | `Core/memoria_nemori_amem.py`, `Core/memoria_coletiva.py` (4 tabelas WAL + BM25F/TF-IDF/Jaccard) e `tests/test_nemori_amem_memoria.py` | Implementado |
| *Adaptive Memory Distillation* / Nemori (ACL 2026) | Filtrar episódios previsíveis e destilar apenas erros de predição no pós-missão | `Core/memoria_nemori_amem.py` (`SegmentadorEpisodicoNemori`, `CalculadorErroPredicaoNemori`) e `Core/consolidador_missao.py` | Implementado |
| *Situational Awareness*, *Visual Mantra* e *Human-AI Interaction* (Endsley, 1995; Shneiderman, 1996; Amershi et al., CHI 2019) | Separar operação de leitura (`?mode=ro`), expor Pre-Flight/SHA-256 antes da ação e garantir aprovação HITL fail-closed | `Core/ui_nativa/` (`janela_principal.py`, `aba_missao_controle.py`, `dialogo_hitl.py`, `controlador_operacional.py`) e `tests/test_ui_nativa_pyside6.py` | Implementado |

### Referências

* Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T. e Fritz, M. (2023). *Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection*. AISec.
* OWASP Foundation. (2023). *OWASP Top 10 for Large Language Model Applications*. OWASP.
* National Institute of Standards and Technology. (2023). *Artificial Intelligence Risk Management Framework (AI RMF 1.0)*. NIST.
* Li, L., Chu, W., Langford, J. e Schapire, R. E. (2010). *A Contextual-Bandit Approach to Personalized News Article Recommendation*. WWW.
* Brier, G. W. (1950). *Verification of Forecasts Expressed in Terms of Probability*. Monthly Weather Review.
* Yan, S. Q., Gu, J., Zhu, Y. e Lin, Z. (2024). *Corrective Retrieval Augmented Generation*. arXiv.
* Sumers, T. R., Yao, S., Narasimhan, K. e Griffiths, T. L. (2024). *Cognitive Architectures for Language Agents*. TMLR.
* Zhao, Z., Huang, W., Xu, J., Lin, J. e Chen, X. (2024). *Expel: LLM Agents are Experiential Learners*. AAAI.
* Snell, C., Lee, J., Xu, K. e Kumar, A. (2025). *Scaling LLM Test-Time Compute Optimally can be More Effective than Scaling Model Parameters*. ICLR.
* Xu, W. et al. (2025). *A-MEM: Agentic Memory for LLM Agents*. NeurIPS.
* Nemori (2026). *What Deserves Memory: Adaptive Memory Distillation for LLM Agents*. ACL.
* Endsley, M. R. (1995). *Toward a Theory of Situation Awareness in Dynamic Systems*. Human Factors.
* Shneiderman, B. (1996). *The Eyes Have It: A Task by Data Type Taxonomy for Information Visualizations*. IEEE VL.
* Amershi, S. et al. (2019). *Guidelines for Human-AI Interaction*. CHI.

## Citação

```bibtex
@misc{hivemind_2026,
  title        = {HIVEMIND: Governança Fail-Closed para Sistemas Multiagentes de Pesquisa em Ambientes Isolados},
  author       = {Farias Silva, Kauan},
  year         = {2026},
  howpublished = {Repositório de código-fonte},
  note         = {Projeto de pesquisa independente}
}
```

<img src="https://raw.githubusercontent.com/SmokyyeSZ/SmokyyeSZ/main/assets/divider-crimson.svg" alt="" width="100%" />

<p align="center"> <img src="https://raw.githubusercontent.com/SmokyyeSZ/SmokyyeSZ/main/assets/spore-wave.webp?v=1" width="112" alt="Mascote Spore despedindo-se" /><br /> <code>echo "Stay curious. Read the bytes." && exit</code><br /> <sub><b>Kauan Farias Silva</b> · Pesquisa Independente em Cibersegurança · SmokyyeSZ</sub> </p>
