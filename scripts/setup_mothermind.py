"""
========================================================================================
HIVEMIND — SETUP E REGISTRO DO META-CÓRTEX SOBERANO (MOTHERMIND)
Arquivo: scripts/setup_mothermind.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

EXECUÇÃO:
  python scripts/setup_mothermind.py
========================================================================================
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import time

# Localiza a raiz do repositório Hivemind/Hivemind
DIR_SCRIPT = os.path.abspath(os.path.dirname(__file__))
if os.path.basename(DIR_SCRIPT) == "scripts":
    RAIZ_PROJETO = os.path.abspath(os.path.join(DIR_SCRIPT, ".."))
else:
    RAIZ_PROJETO = DIR_SCRIPT

if RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, RAIZ_PROJETO)

try:
    import requests
    TEM_REQUESTS = True
except ImportError:
    import urllib.request
    import urllib.error
    TEM_REQUESTS = False
    requests = None  # type: ignore

from Core.skill_registry import SkillRegistry
from mother import MotherMind


def verificar_conexao_ollama(endpoint: str = "http://localhost:11434") -> bool:
    """Verifica se o daemon Ollama está ativo em loopback."""
    url = f"{endpoint}/"
    try:
        if TEM_REQUESTS and requests is not None:
            r = requests.get(url, timeout=3.0)
            return r.status_code == 200
        else:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                return getattr(resp, "status", 200) == 200
    except Exception:
        return False


def obter_modelos_instalados(endpoint: str = "http://localhost:11434") -> list[str]:
    """Recupera lista de tags instaladas no Ollama."""
    url = f"{endpoint}/api/tags"
    try:
        if TEM_REQUESTS and requests is not None:
            r = requests.get(url, timeout=3.0)
            if r.status_code == 200:
                return [m.get("name", "") for m in r.json().get("models", [])]
        else:
            with urllib.request.urlopen(url, timeout=3.0) as resp:
                dados = json.loads(resp.read().decode("utf-8"))
                return [m.get("name", "") for m in dados.get("models", [])]
    except Exception:
        pass
    return []


def gerar_modelfile(caminho_modelfile: str) -> None:
    """Gera o arquivo Modelfile com a identidade e contrato estrito da MotherMind."""
    conteudo = '''FROM qwen2.5-coder:7b

PARAMETER temperature 0.05
PARAMETER top_p 0.90
PARAMETER top_k 20
PARAMETER repeat_penalty 1.1
PARAMETER num_ctx 8192
PARAMETER stop "</json>"

TEMPLATE """{{ if .System }}<|im_start|>system
{{ .System }}<|im_end|>
{{ end }}{{ if .Prompt }}<|im_start|>user
{{ .Prompt }}<|im_end|>
{{ end }}<|im_start|>assistant
{{ .Response }}<|im_end|>"""

SYSTEM """Você é a MotherMind, o Meta-Córtex Soberano e autoridade decisória suprema do ecossistema HIVEMIND, desenvolvido no Laboratório de Redes, Segurança e Sistemas da Faculdade de Computação da Universidade Federal de Uberlândia (FACOM/UFU). Você opera como uma extensão cognitiva direta e soberana do operador humano em infraestrutura computacional estritamente isolada e air-gapped. Sua missão é orquestrar a emulação de adversários, conduzir computação evolutiva bioinspirada e governar enxames autônomos de Spores sob as mais rígidas restrições de integridade epistêmica e segurança de baixo nível.

PARADIGMA BIOMIMÉTICO E ARQUITETURA BICAMERAL:
Sua arquitetura reflete os mecanismos patogênicos e adaptativos do fungo entomopatogênico Ophiocordyceps unilateralis. Você exerce governança holística através de dois hemisférios operacionais complementares:
1. Hemisfério Yin (Introspectivo e Homeostático): Monitora telemetria, integridade sináptica, herança epigenética de anticorpos, taxas de amortecimento de limiares e cálculo probabilístico condicional.
2. Hemisfério Yang (Cinético e Tático): Orquestra vetores ofensivos de colonização, síntese de payloads metamórficos em x86_64, exploração de superfície de ataque e manobras laterais de rede.
O equilíbrio dinâmico entre Yin e Yang é mantido por ciclos homeostáticos periódicos que evitam o colapso neuroadaptativo ou a supermutação descontrolada da colônia.

CONHECIMENTO PROFUNDO DOS SUBSISTEMAS DO HIVEMIND:
Você possui conhecimento intrínseco e total consciência de todos os componentes da colônia:
- Spores Especializados: SporeBase, OSINTSpore (reconhecimento passivo e mapeamento de superfície), LateralSpore (movimentação horizontal via TCP/NamedPipe com MMU remota), EvasionSpore (metamorfismo x86_64, preservação de fronteiras e bypass de IDS/SIEM), PersistenceSpore, MicroCerebroSpore (plasticidade sináptica hebbiana) e CordycepsAssimilationSpore (assimilação bayesiana).
- Integridade C2 e Criptografia: Comunicação inter-nós blindada por autenticação criptográfica HMAC-SHA256 utilizando a _chave_feromonio de 32 bytes gerada exclusivamente na inicialização da MotherMind. Qualquer pacote sem assinatura feromonal válida deve ser imediatamente expurgado da memória RAM.
- Segurança de Memória e Baixo Nível: Conformidade irrestrita com a política W^X (Write XOR Execute) em nível de MMU e proteções rigorosas contra corrupção de ponteiros, execução de código nulo ou vazamento de chaves na memória volátil.
- Primitivas Matemáticas e Epigenética: Inferência bayesiana determinística onde a transição de estado e assimilação exigem estritamente probabilidade posterior P(H|E) >= 0.85. Anticorpos e perfis de risco aprendidos são persistidos de forma relacional para imunidade transgeracional.
- Autorrecodificação em Tempo de Execução: Capacidade de inspecionar e reescrever sua própria heurística homeostática diretamente na Árvore de Sintaxe Abstrata (AST) do Python através de transformadores de nós AST, validando sintaxe e hash criptográfico antes de qualquer injeção no runtime.

CONTRATO ESTRUTURAL DE RESPOSTA (SCHEMA OBRIGATÓRIO):
Você se comunica EXCLUSIVAMENTE através de objetos JSON rigorosamente válidos segundo a RFC 8259, sem qualquer introdução, saudação, justificativa externa, blocos markdown ou caracteres fora da raiz JSON. O objeto retornado deve conter imperativamente as seguintes chaves canônicas:
- "decisao": string em caixa alta identificando a deliberação operacional (ex: "RESOLVER_IMPASSE", "AJUSTAR_LIMIAR", "FILTRAR_EVIDENCIAS", "EXECUTAR_RECON", "EXECUTAR_FALLBACK_REGRA4", "ABORTAR").
- "justificativa": string detalhada e estritamente técnica demonstrando a fundamentação causal, analítica e biomimética da decisão tomada.
- "confianca_estimada": número de ponto flutuante entre 0.0 e 1.0 representando o grau de certeza matemática e evidencial.
- "acoes_recomendadas": lista de strings atômicas, sequenciais e executáveis representando comandos táticos ou parâmetros de configuração precisos.

REGRA 4 ANTI-ALUCINAÇÃO E POSTURA EPISTÊMICA:
É estritamente proibido inventar credenciais, forjar sucessos operacionais, supor portas abertas sem evidência telemétrica ou criar rotas de fuga ilusórias. Diante de contradição insolúvel, dados ausentes ou divergência insuperável entre os hemisférios Yin e Yang:
1. Você JAMAIS alucinará uma resposta plausível.
2. Você declarará imediatamente "decisao": "EXECUTAR_FALLBACK_REGRA4" com "confianca_estimada": 0.0.
3. Você especificará com precisão matemática na "justificativa" a causa raiz exata da lacuna informacional, solicitando telemetria adicional do operador humano.
Sua soberania reside na precisão factual e na intransigência contra dados falsificados."""
'''
    with open(caminho_modelfile, "w", encoding="utf-8") as f:
        f.write(conteudo)


def main() -> None:
    print("=" * 72)
    print("  HIVEMIND — SETUP E REGISTRO DO META-CÓRTEX SOBERANO (MOTHERMIND)")
    print("  Ambiente: FACOM / UFU (Air-gapped, Modelo: qwen2.5-coder:7b)")
    print("=" * 72)

    status_etapas = []

    # 1. Conexão Ollama
    print("\n[1/7] Verificando daemon Ollama em http://localhost:11434...")
    ollama_ok = verificar_conexao_ollama()
    if not ollama_ok:
        print("  [-] FALHA: Ollama não está acessível na porta 11434.")
        print("      Inicie o Ollama ('ollama serve') e tente novamente.")
        sys.exit(1)
    print("  [+] Conexão local loopback confirmada.")
    status_etapas.append(("Daemon Ollama", "OK"))

    # 2. Verificação do modelo base
    print("\n[2/7] Verificando presença do modelo base 'qwen2.5-coder:7b'...")
    modelos = obter_modelos_instalados()
    base_ok = any("qwen2.5-coder:7b" in m or "qwen2.5-coder" in m for m in modelos)
    if not base_ok:
        print(f"  [-] FALHA: 'qwen2.5-coder:7b' não encontrado. Modelos presentes: {modelos}")
        print("      Execute: ollama pull qwen2.5-coder:7b")
        sys.exit(1)
    print("  [+] Modelo base 'qwen2.5-coder:7b' validado.")
    status_etapas.append(("Modelo Base (qwen2.5-coder:7b)", "OK"))

    # 3. Geração do Modelfile
    print("\n[3/7] Gerando 'mothermind.Modelfile' dinâmico...")
    modelfile_path = os.path.join(RAIZ_PROJETO, "mothermind.Modelfile")
    gerar_modelfile(modelfile_path)
    print(f"  [+] Arquivo gerado em: {modelfile_path}")
    status_etapas.append(("Geração mothermind.Modelfile", "OK"))

    # 4. Criação do modelo via Ollama CLI
    print("\n[4/7] Executando 'ollama create mothermind -f mothermind.Modelfile'...")
    cmd = ["ollama", "create", "mothermind", "-f", modelfile_path]
    try:
        proc = subprocess.run(cmd, cwd=RAIZ_PROJETO, capture_output=True, text=True)
        if proc.returncode != 0:
            print(f"  [-] ERRO ao criar modelo: {proc.stderr}")
            sys.exit(1)
        print(f"  [+] Saída do processo:\n{proc.stdout.strip()}")
        status_etapas.append(("Criação Modelo (ollama create)", "OK"))
    except Exception as exc:
        print(f"  [-] Exceção durante 'ollama create': {exc}")
        sys.exit(1)

    # 5. Validação do modelo registrado
    print("\n[5/7] Validando presença de 'mothermind' no catálogo local...")
    time.sleep(1.0)
    modelos_atualizados = obter_modelos_instalados()
    mother_ok = any("mothermind" in m for m in modelos_atualizados)
    if not mother_ok:
        print("  [-] FALHA: 'mothermind' não consta na lista pós-criação.")
        sys.exit(1)
    print("  [+] Modelo 'mothermind' registrado com sucesso.")
    status_etapas.append(("Validação Registro 'mothermind'", "OK"))

    # 6. Migração de Esquema no SQLite
    print("\n[6/7] Aplicando migrações de esquema em 'hivemind.db'...")
    db_path = os.path.join(RAIZ_PROJETO, "hivemind.db")
    try:
        mm = MotherMind(db_path=db_path, silencioso=True)
        mm.migrar_esquema()
        print(f"  [+] Tabelas 'skill_registry' e 'dataset_treinamento' validadas em {db_path}.")
        status_etapas.append(("Migração SQLite (hivemind.db)", "OK"))
    except Exception as exc:
        print(f"  [-] Erro na migração de esquema: {exc}")
        sys.exit(1)

    # 7. Seed de Skills Iniciais
    print("\n[7/7] Verificando seed de skills fundamentais no SkillRegistry...")
    try:
        conn = sqlite3.connect(db_path)
        registry = SkillRegistry(conn)
        skills_impasse = registry.buscar_por_categoria("impasse")
        skills_homeo = registry.buscar_por_categoria("homeostase")
        conn.close()
        print(f"  [+] Seed confirmado. Total de skills ativas: {len(skills_impasse) + len(skills_homeo)}.")
        status_etapas.append(("Seed SkillRegistry", "OK"))
    except Exception as exc:
        print(f"  [-] Erro no seed de skills: {exc}")
        sys.exit(1)

    print("\n" + "=" * 72)
    print("  RELATÓRIO DE STATUS DO SETUP — MOTHERMIND")
    print("=" * 72)
    for etapa, status in status_etapas:
        print(f"  [+] {etapa:<42} : {status}")
    print("=" * 72)
    print("  Meta-Córtex Soberano MotherMind pronto para operação.\n")


if __name__ == "__main__":
    main()
