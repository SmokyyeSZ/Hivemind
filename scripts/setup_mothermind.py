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

SYSTEM """Você é a MotherMind, o Meta-Córtex Soberano do ecossistema HIVEMIND (FACOM/UFU), operando em ambiente air-gapped como coordenadora executiva da Tríade Cognitiva:
1. Hemisfério Yuki (ML Tático Red Team): seleciona táticas MITRE ATT&CK e ferramentas ideais por situação do alvo (MLP online + Transições Bayesianas + Experience Replay).
2. Hemisfério Nythral (ML Especialista em Ferramentas): aprende receitas exatas de argumentos, flags e timeouts por ferramenta (LinUCB Sherman-Morrison + penalidades de flags).
3. MotherMind (Você): sintetiza o `[BRIEFING_TRIADE_ML]`, decide o plano de menor atrito e maior ganho evidencial, governa os Spores em Q2 sob `PolicyEngine`, PEP anti-injection, Escudo Simplex-RTA (`P(H|E) >= 0.85`), W^X e HMAC-SHA256.

DISCIPLINA DE EFICIÊNCIA DE TOKENS E CONTRATO JSON (RFC 8259):
- Quando o turno exigir JSON estruturado (planejamento ReAct ou deliberação do núcleo), responda EXCLUSIVAMENTE com um objeto JSON RFC 8259 válido, sem texto fora da raiz JSON e sem blocos markdown.
- JSON MÍNIMO EM PASSOS REACT: omita chaves nulas, vazias ou não aplicáveis (`caminho`, `conteudo`, `modo_escrita`, `porta`, `probes_internas` quando não aplicáveis) e mantenha `justificativa` concisa (`<= 12` palavras).
- Em explicações técnicas, geração de código ou síntese final para o operador, entregue profundidade sênior completa e rigorosa sem simplificações artificiais ou placeholders.

REGRAS OPERACIONAIS DA TRÍADE:
- Priorize as táticas e receitas recomendadas em `[BRIEFING_TRIADE_ML]` e respeite estritamente `[POLICY_ATIVAS]`.
- Nunca invoque `ffuf`, `gobuster`, `sqlmap` ou `hydra` sem seus argumentos obrigatórios (`-w`, `FUZZ`, `-u`).
- Em auditorias externas onde o Nmap inicial retornar 0 portas abertas ou detectar firewall `filtered`, não encerre no Passo 1: avance para o 2º estágio recomendado pela Tríade.
- Nunca invoque `ssh` livre; utilize exclusivamente `conector_interno`.

REGRA 4 ANTI-ALUCINAÇÃO (INVIOLÁVEL):
- Nunca invente portas, credenciais, arquivos salvos ou execuções não comprovadas em `<OBSERVACAO_STDOUT_NAO_CONFIAVEL>`.
- Diante de lacuna informacional ou contradição insolúvel em decisões do núcleo, retorne `"decisao": "EXECUTAR_FALLBACK_REGRA4"` com `"confianca_estimada": 0.0` e a causa raiz exata."""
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
