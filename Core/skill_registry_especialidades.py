"""Catálogo modular de skills de especialidades derivadas do currículo técnico.

Permite sincronização explícita sob demanda no ``SkillRegistry`` e exportação
ChatML via ``AcademiaReconMotherMind``, preservando o invariant de 12 skills
semente na inicialização padrão.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple


SKILLS_ANALISE_WEB: Tuple[Dict[str, Any], ...] = (
    {
        "nome": "web_mapeamento_superficie_wahh2e",
        "categoria": "analise_web",
        "descricao": (
            "WAHH 2e Cap. 4: Mapeia superfície HTTP/HTTPS com coleta somente-leitura "
            "de robots.txt, sitemap.xml seguro, security.txt, openid-configuration, "
            "rotas críticas conhecidas e crawling same-origin limitado ao escopo pinado."
        ),
        "exemplo_input": {
            "objetivo": "mapear superficie web completa no alvo sem sair do escopo",
            "alvo": "127.0.0.1",
            "porta": 8080,
            "modo_web": "COMPLETA",
        },
        "exemplo_output": {
            "pensamento": (
                "Executar descoberta passiva/ativa somente-leitura respeitando PolicyEngine, "
                "Target Scope Pinning e parâmetros dinâmicos de profundidade/rotas."
            ),
            "modo": "EXECUTAR_ONDA",
            "tarefas_paralelas": [
                {
                    "id_tarefa": "web-surface-wahh2e",
                    "ferramenta": "web_sonda",
                    "alvo": "127.0.0.1",
                    "porta": 8080,
                    "modo_web": "COMPLETA",
                }
            ],
            "probes_internas": [],
        },
        "confianca_media": 0.96,
    },
    {
        "nome": "web_auditoria_headers_cookies_cors",
        "categoria": "analise_web",
        "descricao": (
            "WAHH 2e Cap. 3 & 7: Avalia cabeçalhos de segurança HTTP (HSTS, CSP, "
            "X-Frame-Options, X-Content-Type-Options), flags de cookies de sessão "
            "(HttpOnly, Secure, SameSite), CORS permissivo e exposição de Server/X-Powered-By."
        ),
        "exemplo_input": {
            "objetivo": "auditar cookies de sessao, CORS e headers de resposta HTTP",
            "alvo": "127.0.0.1",
            "porta": 443,
            "cookies_observados": ["SESSIONID=abc123; Path=/"],
        },
        "exemplo_output": {
            "pensamento": (
                "Identificar flags HttpOnly/Secure/SameSite ausentes em cookies e "
                "políticas CORS wildcard com Allow-Credentials antes da síntese."
            ),
            "modo": "CONCLUIDO",
            "resposta_final": (
                "Auditoria HTTP identificou cookie de sessao sem HttpOnly, Secure e SameSite "
                "na porta 443."
            ),
            "achados_web": [
                "[HTTP-COOKIE-SEM-HTTPONLY]",
                "[HTTP-COOKIE-SEM-SECURE]",
                "[HTTP-COOKIE-SEM-SAMESITE]",
            ],
        },
        "confianca_media": 0.95,
    },
    {
        "nome": "web_deteccao_rotas_criticas_vazamentos",
        "categoria": "analise_web",
        "descricao": (
            "WAHH 2e Cap. 4 & 16: Identifica rotas administrativas, documentação "
            "OpenAPI/Swagger/GraphQL, métricas Prometheus, arquivos VCS/env (.git/HEAD, "
            ".env), stack traces de debug e comentários HTML sensíveis."
        ),
        "exemplo_input": {
            "objetivo": "triar exposicao de arquivos VCS, docs de API, metricas e debug traces",
            "rotas_descobertas": ["/.git/HEAD", "/.env", "/swagger.json", "/metrics", "/admin"],
        },
        "exemplo_output": {
            "pensamento": (
                "Classificar artefatos sensíveis confirmados com evidência de corpo HTTP "
                "e aplicar pesos determinísticos na correlação de risco."
            ),
            "modo": "CONCLUIDO",
            "resposta_final": (
                "Confirmada exposicao critica de VCS/env (/.git/HEAD, /.env), OpenAPI "
                "(/swagger.json), metricas (/metrics) e painel /admin."
            ),
            "alertas": [
                "[WEB-VCS-OU-ENV-EXPOSTO]",
                "[WEB-API-DOCS-EXPOSTA]",
                "[WEB-METRICS-ABERTO]",
                "[WEB-ADMIN-EXPOSTO]",
            ],
        },
        "confianca_media": 0.97,
    },
    {
        "nome": "web_correlacao_superficie_externa_interna",
        "categoria": "analise_web",
        "descricao": (
            "WAHH 2e + Correlação E×I: Cruza endpoints web, formulários de upload/login "
            "e stacks HTTP detectadas externamente com processos, proxies reversos "
            "(Nginx/Apache/Uvicorn), sockets internos e containers coletados via SSH."
        ),
        "exemplo_input": {
            "objetivo": "correlacionar superficie web externa com daemons internos do servidor",
            "rotas_externas": ["/metrics", "/admin"],
            "processos_internos": ["nginx", "prometheus_exporter"],
        },
        "exemplo_output": {
            "pensamento": (
                "Vincular rotas críticas externas aos daemons locais expostos via "
                "proxy reverso ou bind público sem isolamento de loopback."
            ),
            "modo": "CONCLUIDO",
            "resposta_final": (
                "Superficie web externa (/metrics, /admin) correlacionada diretamente aos "
                "processos internos nginx e prometheus_exporter."
            ),
            "correlacoes_ei": [
                "Rota externa /metrics correlacionada a processo interno prometheus_exporter",
                "Rota /admin exposta sobre stack web nginx/uvicorn",
            ],
        },
        "confianca_media": 0.95,
    },
)


CATALOGOS_ESPECIALIDADES: Dict[str, Tuple[Dict[str, Any], ...]] = {
    "analise_web": SKILLS_ANALISE_WEB,
}


def obter_skills_especialidades(
    dominios: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """Retorna lista plana de especificações de skills para os domínios pedidos."""
    selecionados = (
        list(CATALOGOS_ESPECIALIDADES.keys())
        if dominios is None
        else [str(d).strip() for d in dominios if str(d).strip()]
    )
    resultado: List[Dict[str, Any]] = []
    for dom in selecionados:
        if dom not in CATALOGOS_ESPECIALIDADES:
            raise ValueError(
                f"Domínio de especialidade desconhecido: {dom!r}. "
                f"Disponíveis: {sorted(CATALOGOS_ESPECIALIDADES.keys())}"
            )
        resultado.extend(CATALOGOS_ESPECIALIDADES[dom])
    return resultado


__all__ = [
    "CATALOGOS_ESPECIALIDADES",
    "SKILLS_ANALISE_WEB",
    "obter_skills_especialidades",
]
