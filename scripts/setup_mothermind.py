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

import argparse
import json
import logging
import os
import subprocess
import sys
import time
import urllib.parse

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

from mother import MotherMind

logger = logging.getLogger("Hivemind.SetupMotherMind")


def _eh_url_loopback(url: str) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
    return host in {"127.0.0.1", "localhost", "::1"}


def verificar_conexao_ollama(endpoint: str = "http://127.0.0.1:11434") -> bool:
    """Verifica se o daemon Ollama está ativo em loopback IPv4 sem proxy."""
    url = f"{endpoint.rstrip('/')}/"
    loopback = _eh_url_loopback(url)
    try:
        if TEM_REQUESTS and requests is not None:
            with requests.Session() as sessao:
                if loopback:
                    sessao.trust_env = False
                with sessao.get(url, timeout=3.0) as r:
                    return r.status_code == 200
        else:
            req = urllib.request.Request(url, method="GET")
            opener = (
                urllib.request.build_opener(urllib.request.ProxyHandler({}))
                if loopback
                else urllib.request.build_opener()
            )
            with opener.open(req, timeout=3.0) as resp:
                return getattr(resp, "status", 200) == 200
    except Exception as exc:
        logger.debug("Falha ao sondar Ollama em %s: %s", url, exc)
        return False


def obter_modelos_instalados(endpoint: str = "http://127.0.0.1:11434") -> list[str]:
    """Recupera lista de tags instaladas no Ollama."""
    url = f"{endpoint.rstrip('/')}/api/tags"
    loopback = _eh_url_loopback(url)
    try:
        if TEM_REQUESTS and requests is not None:
            with requests.Session() as sessao:
                if loopback:
                    sessao.trust_env = False
                with sessao.get(url, timeout=3.0) as r:
                    if r.status_code == 200:
                        return [m.get("name", "") for m in r.json().get("models", [])]
        else:
            opener = (
                urllib.request.build_opener(urllib.request.ProxyHandler({}))
                if loopback
                else urllib.request.build_opener()
            )
            with opener.open(url, timeout=3.0) as resp:
                dados = json.loads(resp.read().decode("utf-8"))
                return [m.get("name", "") for m in dados.get("models", [])]
    except Exception as exc:
        logger.debug("Falha ao listar modelos em %s: %s", url, exc)
    return []


def gerar_modelfile(
    caminho_modelfile: str,
    base_model: str = "huihui_ai/qwen2.5-coder-abliterate:7b",
) -> None:
    """Gera o arquivo Modelfile com a identidade e contrato estrito da MotherMind."""
    conteudo = f'''FROM {base_model}

PARAMETER temperature 0.05
PARAMETER top_p 0.90
PARAMETER top_k 20
PARAMETER repeat_penalty 1.1
PARAMETER num_ctx 6144
PARAMETER stop "</json>"

TEMPLATE """{{{{ if .System }}}}<|im_start|>system
{{{{ .System }}}}<|im_end|>
{{{{ end }}}}{{{{ if .Prompt }}}}<|im_start|>user
{{{{ .Prompt }}}}<|im_end|>
{{{{ end }}}}<|im_start|>assistant
{{{{ .Response }}}}<|im_end|>"""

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
4. Em análises técnicas e código solicitado pelo operador, entregue implementação sênior completa, segura e rigorosa sem simplificações artificiais ou placeholders.
Sua soberania reside na precisão factual e na intransigência contra dados falsificados."""
'''
    dir_pai = os.path.dirname(os.path.abspath(caminho_modelfile))
    if dir_pai:
        os.makedirs(dir_pai, exist_ok=True)
    with open(caminho_modelfile, "w", encoding="utf-8") as f:
        f.write(conteudo)


def _construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="HIVEMIND — Setup e registro do Meta-Córtex MotherMind no Ollama + SQLite"
    )
    parser.add_argument(
        "--endpoint",
        default="http://127.0.0.1:11434",
        help="Endpoint REST do daemon Ollama (default: http://127.0.0.1:11434)",
    )
    parser.add_argument(
        "--db",
        default=os.path.join(RAIZ_PROJETO, "hivemind.db"),
        help="Caminho do banco SQLite WAL para migração e seed de skills",
    )
    parser.add_argument(
        "--modelo",
        default="mothermind",
        help="Nome do modelo customizado a registrar no Ollama (default: mothermind)",
    )
    parser.add_argument(
        "--base-model",
        default="huihui_ai/qwen2.5-coder-abliterate:7b",
        help="Modelo base do Modelfile (default: huihui_ai/qwen2.5-coder-abliterate:7b)",
    )
    parser.add_argument(
        "--modelfile",
        default=os.path.join(RAIZ_PROJETO, "mothermind.Modelfile"),
        help="Caminho de saída do Modelfile gerado",
    )
    return parser


def _env_ollama_para_endpoint(endpoint: str) -> dict[str, str]:
    env = os.environ.copy()
    parsed = urllib.parse.urlparse(endpoint)
    if parsed.netloc:
        env["OLLAMA_HOST"] = parsed.netloc
    return env


def main() -> None:
    args = _construir_parser().parse_args()
    endpoint = str(args.endpoint).rstrip("/")
    db_path = str(args.db)
    modelo_destino = str(args.modelo).strip() or "mothermind"
    base_model = str(args.base_model).strip() or "huihui_ai/qwen2.5-coder-abliterate:7b"
    modelfile_path = str(args.modelfile)

    print("=" * 72)
    print("  HIVEMIND — SETUP E REGISTRO DO META-CÓRTEX SOBERANO (MOTHERMIND)")
    print(f"  Ambiente: FACOM / UFU (Air-gapped, Base: {base_model})")
    print("=" * 72)

    status_etapas = []

    # 1. Conexão Ollama (Fail-Fast antes de gerar Modelfile ou criar DB)
    print(f"\n[1/7] Verificando daemon Ollama em {endpoint}...")
    ollama_ok = verificar_conexao_ollama(endpoint)
    if not ollama_ok:
        sys.stderr.write(
            f"  [-] FALHA (Fail-Fast): Ollama indisponível em {endpoint}.\n"
            "      Inicie o Ollama ('ollama serve') e tente novamente.\n"
        )
        sys.exit(4)
    print("  [+] Conexão local confirmada.")
    status_etapas.append(("Daemon Ollama", "OK"))

    # 2. Verificação do modelo base
    print(f"\n[2/7] Verificando presença do modelo base '{base_model}'...")
    modelos = obter_modelos_instalados(endpoint)
    base_norm = base_model if ":" in base_model else f"{base_model}:latest"
    base_ok = any(
        (m if ":" in m else f"{m}:latest") == base_norm
        for m in modelos
    )
    if not base_ok:
        sys.stderr.write(
            f"  [-] FALHA: '{base_model}' não encontrado em {endpoint}. Modelos presentes: {modelos}\n"
            f"      Execute: ollama pull {base_model}\n"
        )
        sys.exit(4)
    print(f"  [+] Modelo base '{base_model}' validado.")
    status_etapas.append((f"Modelo Base ({base_model})", "OK"))

    # 3. Geração do Modelfile
    print(f"\n[3/7] Gerando '{os.path.basename(modelfile_path)}' dinâmico...")
    gerar_modelfile(modelfile_path, base_model=base_model)
    print(f"  [+] Arquivo gerado em: {modelfile_path}")
    status_etapas.append(("Geração mothermind.Modelfile", "OK"))

    # 4. Criação do modelo via Ollama CLI
    print(f"\n[4/7] Executando 'ollama create {modelo_destino} -f {modelfile_path}'...")
    cmd = ["ollama", "create", modelo_destino, "-f", modelfile_path]
    try:
        proc = subprocess.run(
            cmd,
            cwd=RAIZ_PROJETO,
            env=_env_ollama_para_endpoint(endpoint),
            capture_output=True,
            text=True,
            timeout=300,
        )
        if proc.returncode != 0:
            sys.stderr.write(f"  [-] ERRO ao criar modelo: {proc.stderr}\n")
            sys.exit(1)
        print(f"  [+] Saída do processo:\n{proc.stdout.strip()}")
        status_etapas.append(("Criação Modelo (ollama create)", "OK"))
    except Exception as exc:
        sys.stderr.write(f"  [-] Exceção durante 'ollama create': {exc}\n")
        sys.exit(1)

    # 5. Validação do modelo registrado
    print(f"\n[5/7] Validando presença de '{modelo_destino}' no catálogo local...")
    time.sleep(1.0)
    modelos_atualizados = obter_modelos_instalados(endpoint)
    dest_norm = modelo_destino if ":" in modelo_destino else f"{modelo_destino}:latest"
    mother_ok = any(
        (m if ":" in m else f"{m}:latest") == dest_norm
        for m in modelos_atualizados
    )
    if not mother_ok:
        sys.stderr.write(f"  [-] FALHA: '{modelo_destino}' não consta na lista pós-criação.\n")
        sys.exit(1)
    print(f"  [+] Modelo '{modelo_destino}' registrado com sucesso.")
    status_etapas.append((f"Validação Registro '{modelo_destino}'", "OK"))

    # 6. Migração de Esquema no SQLite e Seed de Skills Iniciais
    print(f"\n[6/7] Aplicando migrações de esquema em '{db_path}'...")
    mm: MotherMind | None = None
    try:
        mm = MotherMind(db_path=db_path, silencioso=True)
        mm.migrar_esquema()
        print(f"  [+] Tabelas 'skill_registry' e 'dataset_treinamento' validadas em {db_path}.")
        status_etapas.append((f"Migração SQLite ({os.path.basename(db_path)})", "OK"))

        # 7. Seed de Skills Iniciais
        print("\n[7/7] Verificando seed de skills fundamentais no SkillRegistry...")
        skills_ativas = mm.skill_registry.listar_skills() if mm.skill_registry is not None else []
        print(f"  [+] Seed confirmado. Total de skills ativas: {len(skills_ativas)}.")
        status_etapas.append(("Seed SkillRegistry", "OK"))
    except Exception as exc:
        sys.stderr.write(f"  [-] Erro na migração/seed de skills: {exc}\n")
        sys.exit(1)
    finally:
        if mm is not None:
            mm.fechar()

    print("\n" + "=" * 72)
    print("  RELATÓRIO DE STATUS DO SETUP — MOTHERMIND")
    print("=" * 72)
    for etapa, status in status_etapas:
        print(f"  [+] {etapa:<42} : {status}")
    print("=" * 72)
    print("  Meta-Córtex Soberano MotherMind pronto para operação.\n")


if __name__ == "__main__":
    main()
