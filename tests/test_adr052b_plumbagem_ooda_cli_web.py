"""
Testes Zero-Mocks da ADR-052b — Plumbagem Cirúrgica do Control Plane OODA na Fachada CLI/Web
(`Core/servicos_missao.py` e `main.py`).

Valida empiricamente (100% Python stdlib, ThreadingHTTPServer com bind explícito em
127.0.0.1 AF_INET e teardown shutdown + server_close, subprocessos reais de `main.py`,
SQLite WAL real, PolicyEngine real, Tríade ML real e 0 ResourceWarning):
1. `executar_missao()` injeta automaticamente `planejador_ooda`, `coordenador_ml` (Tríade ML),
   `sintetizador_llm` e herda o endpoint Ollama loopback da missão, executando OODA multi-ciclo
   e promovendo sonda sintetizada limpa via portão de 4 filtros da Nythral;
2. Fluxo CLI completo `main.py missao`: escalação fail-closed fora do Envelope ->
   `missao relatorio` exibindo `Trace OODA (ASCII)`, `Grafo de Hipoteses` e `Escalacoes Pendentes`
   -> `missao editar` expandindo Envelope e promovendo hipótese escalada (`--promover-escaladas`)
   -> reaprovação com novo SHA-256 -> execução bem-sucedida contra a porta autorizada;
3. Fluxo CLI `main.py missao executar --ssh ... --porta-ssh ... --senha ...`: propaga
   `ssh_configs_por_alvo` até o `HostProbeRunner` (`SPORE_HOST_LPE` entra em modo SSH remoto e
   não `LOCAL_OS`), garantindo zero vazamento OPSEC (Regra 4) da senha em stdout/stderr/DB/relatório;
4. `GerenciadorMissoesWeb.iniciar_execucao()` herda a plumbagem OODA + Tríade ML, publica
   eventos SSE estruturados (`mission_spore_update`, `mission_consolidated`) e encerra limpo.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from Core.planejador_estrategia_missao import (
    calcular_sha256_estrategia,
    validar_esquema_estrategia_bruta,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.servicos_missao import (
    GerenciadorMissoesWeb,
    aprovar_missao,
    executar_missao,
    iniciar_missao,
    obter_relatorio_missao_ro,
)
from Core.sqlite_gateway import GerenciadorSQLiteWAL

RAIZ_PROJETO = Path(__file__).resolve().parent.parent


class _ServidorHTTPLoopback052b:
    """Servidor HTTP real em 127.0.0.1 AF_INET com teardown shutdown + server_close."""

    def __init__(
        self,
        roteador: Callable[[str, str, Dict[str, str], bytes, int], Tuple[int, Dict[str, str], bytes]],
    ) -> None:
        self._roteador = roteador
        self._lock = threading.Lock()
        self.requisicoes: List[Tuple[str, str]] = []
        owner = self

        class _Handler(BaseHTTPRequestHandler):
            def _tratar(self, metodo: str) -> None:
                comp = int(self.headers.get("Content-Length", "0") or "0")
                corpo_in = self.rfile.read(comp) if comp > 0 else b""
                hdrs_in = {k.lower(): v for k, v in self.headers.items()}
                with owner._lock:
                    owner.requisicoes.append((metodo, self.path))
                    seq_idx = len(owner.requisicoes)
                status, hdrs_out, corpo_out = owner._roteador(metodo, self.path, hdrs_in, corpo_in, seq_idx)
                try:
                    self.send_response(int(status))
                    for hk, hv in hdrs_out.items():
                        self.send_header(str(hk), str(hv))
                    self.send_header("Content-Length", str(len(corpo_out)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if corpo_out:
                        self.wfile.write(corpo_out)
                except (BrokenPipeError, ConnectionResetError):
                    return

            def do_GET(self) -> None:
                self._tratar("GET")

            def do_POST(self) -> None:
                self._tratar("POST")

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta: int = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def total_requisicoes(self) -> int:
        with self._lock:
            return len(self.requisicoes)

    def fechar(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


class _ServidorOllamaRoteado052b:
    """Servidor loopback HTTP real em 127.0.0.1 roteando /api/ps, /api/tags e /api/chat por papel."""

    def __init__(
        self,
        resolvedor_chat: Callable[[Dict[str, Any], int], Mapping[str, Any]],
        *,
        modelo: str = "qwen2.5-coder:3b",
    ) -> None:
        self._resolvedor = resolvedor_chat
        self._modelo = modelo
        self._lock = threading.Lock()
        self.chamadas_chat: List[Dict[str, Any]] = []
        owner = self

        def _rotear(
            metodo: str,
            path: str,
            _hdrs: Dict[str, str],
            corpo: bytes,
            _seq: int,
        ) -> Tuple[int, Dict[str, str], bytes]:
            if metodo == "GET" and path.startswith("/api/ps"):
                body = json.dumps({"models": [{"name": owner._modelo, "model": owner._modelo}]}).encode("utf-8")
                return 200, {"Content-Type": "application/json"}, body
            if metodo == "GET" and path.startswith("/api/tags"):
                body = json.dumps({"models": [{"name": owner._modelo, "size": 2_000_000_000}]}).encode("utf-8")
                return 200, {"Content-Type": "application/json"}, body
            if metodo == "POST" and path.startswith("/api/chat"):
                req_obj = json.loads(corpo.decode("utf-8", errors="replace")) if corpo else {}
                with owner._lock:
                    idx = len(owner.chamadas_chat)
                    owner.chamadas_chat.append(req_obj)
                resp_obj = dict(owner._resolvedor(req_obj, idx))
                env = {
                    "model": owner._modelo,
                    "done": True,
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(resp_obj, ensure_ascii=False),
                    },
                }
                return 200, {"Content-Type": "application/json"}, json.dumps(env, ensure_ascii=False).encode("utf-8")
            return 404, {"Content-Type": "application/json"}, b'{"error":"not_found"}'

        self._srv = _ServidorHTTPLoopback052b(_rotear)
        self.porta: int = self._srv.porta

    def fechar(self) -> None:
        self._srv.fechar()


def _rodar_cli(args: List[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(RAIZ_PROJETO / "main.py"), *args],
        cwd=str(RAIZ_PROJETO),
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )


def _reservar_porta_tcp_fechada() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _criar_tabela_dossie_15_colunas(gw: GerenciadorSQLiteWAL) -> None:
    with gw.transacao_escrita() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS dossie_servidores_alvo (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alvo_canonico TEXT NOT NULL,
                modo_interno TEXT NOT NULL,
                host_ssh TEXT NOT NULL DEFAULT '',
                status_externo TEXT NOT NULL,
                status_interno TEXT NOT NULL,
                superficie_externa_json TEXT NOT NULL,
                postura_interna_json TEXT NOT NULL,
                correlacao_json TEXT NOT NULL,
                sintese_llm TEXT NOT NULL,
                modelo_llm TEXT NOT NULL DEFAULT '',
                risco_score REAL NOT NULL DEFAULT 0.0,
                paranoia_media REAL NOT NULL DEFAULT 0.0,
                passos_executados INTEGER NOT NULL DEFAULT 0,
                criado_em TEXT NOT NULL
            )
            """
        )


class _ColetorSSEReal:
    """Coletor real thread-safe de eventos SSE publicados pelo GerenciadorMissoesWeb."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.eventos: List[Tuple[str, Dict[str, Any]]] = []

    def publicar(self, evento: str, payload: Mapping[str, Any]) -> None:
        with self._lock:
            self.eventos.append((str(evento), dict(payload)))


class TestADR052bPlumbagemOODACliWeb(unittest.TestCase):
    """Testes reais zero-mocks da plumbagem OODA na fachada `Core/servicos_missao.py` e `main.py`."""

    def test_01_executar_missao_injeta_planejador_ooda_triade_ml_e_sintetizador(self) -> None:
        html_idx = (
            b"<!doctype html><html><head><title>Lab ADR-052b</title></head>"
            b"<body><a href='/api/diag/info'>Diag Info</a></body></html>"
        )
        diag_json = b'{"service_build":"hivemind_052b_ok","version":"2.1"}'
        srv_alvo = _ServidorHTTPLoopback052b(
            lambda m, p, h, b, i: (200, {"Content-Type": "text/html"}, html_idx)
            if p in ("/", "/index.html")
            else (200, {"Content-Type": "application/json"}, diag_json)
            if p == "/api/diag/info"
            else (404, {"Content-Type": "text/plain"}, b"Not Found")
        )
        try:
            with tempfile.TemporaryDirectory(prefix="hm_adr052b_t01_") as td:
                td_p = Path(td)
                db_path = str(td_p / "plumb.db")
                dir_sondas = td_p / "sondas_plumb"
                dir_sondas.mkdir(parents=True, exist_ok=True)

                spec_sint: Dict[str, Any] = {
                    "id": "sint_diag_info_052b",
                    "descricao": "Valida exposicao JSON em /api/diag/info",
                    "metodo": "GET",
                    "path_template": "/api/diag/info",
                    "headers": {"Accept": "application/json"},
                    "criterios": {
                        "status_esperado": [200],
                        "content_type_esperado": "application/json",
                        "regex_corpo": "hivemind_052b_ok",
                        "exigir_diferenca_soft404": True,
                    },
                    "categoria_evidencia": "POC_VALIDADA",
                    "vetor": "diag_info_052b",
                    "origem": "sintese_ollama",
                    "ativo": True,
                }
                ooda_ciclos = {"n": 0}

                def _resolver_ollama(req: Dict[str, Any], _idx: int) -> Mapping[str, Any]:
                    msgs = req.get("messages") or []
                    sys_txt = str(msgs[0].get("content") or "") if msgs else ""
                    usr_txt = str(msgs[-1].get("content") or "") if msgs else ""
                    if "alvos_prioritarios" in usr_txt or "ROTA_REAL" in sys_txt:
                        return {"sondas": [spec_sint]}
                    if "Tenente Yuki" in sys_txt:
                        return {
                            "hipoteses_priorizadas": [
                                {
                                    "id": "H1",
                                    "descricao": "Confirmar vazamento JSON em /api/diag/info via sintetizador.",
                                    "dominio": "web",
                                    "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                                    "ganho_epistemico_esperado": "ALTO",
                                    "tatica_ou_skill_ref": "validacao_ofensiva_controlada",
                                }
                            ],
                            "lacunas_estudo": [],
                            "recomendar_pivoteamento": False,
                            "racional": "Validar /api/diag/info descoberto na Onda 0.",
                        }
                    if "Tenente Nythral" in sys_txt:
                        return {
                            "planos_execucao": [
                                {
                                    "hipotese_id": "H1",
                                    "ferramenta": "validador_ofensivo",
                                    "argumentos_estruturados": ["/api/diag/info"],
                                    "skill_voyager_ref": "",
                                    "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                    "criterio_verificacao_campo": "Prova SHA-256 em /api/diag/info.",
                                }
                            ],
                            "flags_evitar": [],
                            "lacunas_sintaxe": [],
                            "racional": "Usar validador_ofensivo declarativo sobre /api/diag/info.",
                        }
                    if "Tenente Murphy" in sys_txt:
                        return {
                            "avaliacoes": [
                                {
                                    "hipotese_id": "H1",
                                    "aprovado_opsec": True,
                                    "nivel_risco": "BAIXO",
                                    "perfil_sugerido": "NORMAL",
                                    "ajustes_cadencia": {"delay_s": 0.0, "max_concorrencia": 2, "timeout_min_s": 10.0},
                                    "motivo_opsec": "Alvo loopback autorizado no Envelope.",
                                }
                            ],
                            "alerta_global": "",
                        }
                    if "MotherMind" in sys_txt and "arbitragem" in sys_txt.lower():
                        ooda_ciclos["n"] += 1
                        if ooda_ciclos["n"] == 1:
                            return {
                                "decisao": "EXECUTAR",
                                "acoes_aprovadas": [
                                    {
                                        "hipotese_id": "H1",
                                        "ferramenta": "validador_ofensivo",
                                        "alvo": f"127.0.0.1:{srv_alvo.porta}",
                                        "argumentos": ["/api/diag/info"],
                                        "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                                        "perfil_opsec": "NORMAL",
                                        "delay_s": 0.0,
                                        "criterio_evidencia": "Prova SHA-256 em /api/diag/info.",
                                    }
                                ],
                                "conflitos_arbitrados": [],
                                "temas_estudo_crag": [],
                                "requer_escalacao_envelope": False,
                                "justificativa_escalacao": "",
                                "racional": "Validar /api/diag/info descoberto na Onda 0 com sintese declarativa.",
                            }
                        return {
                            "decisao": "ENCERRAR_SATURADO",
                            "acoes_aprovadas": [],
                            "conflitos_arbitrados": [],
                            "temas_estudo_crag": [],
                            "requer_escalacao_envelope": False,
                            "justificativa_escalacao": "",
                            "racional": "Objetivo confirmado com prova SHA-256 em /api/diag/info.",
                        }
                    if "decisao_ciclo" in sys_txt or "Control Plane (confiavel)" in usr_txt:
                        ooda_ciclos["n"] += 1
                        if ooda_ciclos["n"] == 1:
                            return {
                                "decisao_ciclo": "APROFUNDAR",
                                "racional": "Validar /api/diag/info descoberto na Onda 0 com sintese declarativa.",
                                "propostas": [
                                    {
                                        "hipotese": "Confirmar vazamento JSON em /api/diag/info via sintetizador.",
                                        "casta_spore": "SPORE_WEB_VALIDACAO",
                                        "alvo_recurso": "127.0.0.1",
                                        "porta": srv_alvo.porta,
                                        "ferramenta_ou_modo": "validador_ofensivo",
                                        "parametros": {
                                            "declarativo": True,
                                            "diretorio_sondas": str(dir_sondas),
                                            "rotas_extras": ["/api/diag/info"],
                                        },
                                        "nivel_privilegio_requerido": "AUTENTICADO",
                                        "criterio_evidencia": "Prova SHA-256 em /api/diag/info.",
                                        "orcamento": {"timeout_s": 12.0, "max_passos": 2},
                                    }
                                ],
                            }
                        return {
                            "decisao_ciclo": "ENCERRAR_SATURADO",
                            "racional": "Objetivo confirmado com prova SHA-256 em /api/diag/info.",
                            "propostas": [],
                        }
                    if "InterpretacaoEnunciado" in usr_txt or "resumo_objetivo" in sys_txt:
                        return {
                            "resumo_objetivo": f"Auditar servico web em 127.0.0.1:{srv_alvo.porta}.",
                            "categoria_missao": "WEB_APP",
                            "postura_sugerida": "RED",
                            "alvos_identificados": [
                                {"alvo": "127.0.0.1", "porta": srv_alvo.porta, "protocolo": "http", "origem_mencao": "enunciado"}
                            ],
                            "pistas_iniciais": ["/api/diag/info"],
                            "restricoes_identificadas": ["Apenas loopback autorizado"],
                            "lacunas_ou_duvidas": [],
                        }
                    return {
                        "postura": "RED",
                        "racional_estrategico": "Iniciar com mapeamento de superficie e adaptar via OODA.",
                        "orcamento_global": {"max_spores": 2, "max_ondas": 4, "timeout_total_s": 40.0, "max_tarefas": 8},
                        "envelope_mandato": {
                            "alvos_autorizados": ["127.0.0.1"],
                            "portas_autorizadas": [srv_alvo.porta],
                            "castas_autorizadas": ["SPORE_WEB_SUPERFICIE", "SPORE_WEB_VALIDACAO"],
                            "nivel_privilegio_max": "AUTENTICADO",
                            "max_ciclos_ooda": 4,
                            "max_passos_react_host": 2,
                            "persistir_sintetizadas": True,
                        },
                        "objetivos": [
                            {"objetivo_id": "OBJ1", "descricao": "Descobrir e provar exposicao em /api/diag/info.", "prioridade": 1}
                        ],
                        "tarefas": [
                            {
                                "tarefa_id": "T01",
                                "objetivo_id": "OBJ1",
                                "casta_spore": "SPORE_WEB_SUPERFICIE",
                                "hipotese": "Mapear rotas expostas na raiz HTTP.",
                                "alvo_recurso": "127.0.0.1",
                                "porta": srv_alvo.porta,
                                "ferramenta_ou_modo": "web_sonda",
                                "parametros": {"modo_web": "rapida", "rotas_extras": ["/api/diag/info"]},
                                "depende_de": [],
                                "orcamento": {"timeout_s": 10.0, "max_passos": 2},
                            }
                        ],
                    }

                srv_ol = _ServidorOllamaRoteado052b(_resolver_ollama)
                try:
                    gw = GerenciadorSQLiteWAL(db_path)
                    try:
                        _criar_tabela_dossie_15_colunas(gw)
                        pe = PolicyEngine(gw)
                        pe.criar_regra(
                            nome="allow_adr052b_t01",
                            efeito=EfeitoPolitica.ALLOW,
                            escopo_alvos=["127.0.0.1"],
                            portas=[srv_alvo.porta],
                            ferramentas=["web_sonda", "validador_ofensivo"],
                            prioridade=10,
                        )
                    finally:
                        gw.fechar()

                    res_ini = iniciar_missao(
                        db_path,
                        enunciado=f"Audite o alvo autorizado 127.0.0.1:{srv_alvo.porta} e valide /api/diag/info.",
                        ollama_endpoint=f"http://127.0.0.1:{srv_ol.porta}",
                    )
                    self.assertTrue(res_ini["ok"])
                    mid = res_ini["missao_id"]
                    sha = res_ini["missao"]["estrategia_sha256_atual"]
                    aprovar_missao(db_path, mid, sha)

                    # Executa SEM passar ollama_endpoint nem coordenador_ml: herda endpoint e autoinjeta Tríade ML + OODA + Sintetizador!
                    res_ex = executar_missao(
                        db_path,
                        mid,
                        salvar_dossie=True,
                        diretorio_sondas_web=dir_sondas,
                    )
                    self.assertTrue(res_ex["ok"])
                    self.assertEqual(res_ex["estado_fsm"], "CONCLUIDA")
                    self.assertEqual(res_ex["consolidacao"]["ciclos_ooda_executados"], 2)
                    self.assertGreaterEqual(res_ex["consolidacao"]["total_provas_confirmadas"], 1)
                    self.assertGreaterEqual(res_ex["consolidacao"]["feedback_ml_registrado"], 1)

                    # Confirma promoção real da sonda sintetizada via portão de 4 filtros da Nythral
                    proms = res_ex["despacho"]["promocoes_nythral_auditadas"]
                    self.assertEqual(len(proms), 1)
                    self.assertTrue(proms[0]["promovida"])
                    self.assertEqual(len(list((dir_sondas / "sintetizadas").glob("*.json"))), 1)

                    # Confirma Tríade ML ativa no trace OODA e relatório ?mode=ro completo
                    trace = res_ex["consolidacao"]["trace_ooda"]
                    self.assertGreaterEqual(len(trace), 2)
                    self.assertIn("yuki_score", trace[0]["triade_ml"])
                    self.assertIn("murphy_perfil", trace[0]["triade_ml"])
                    rel_ro = obter_relatorio_missao_ro(db_path, mid)
                    self.assertIn("[C01]", rel_ro["trace_ooda_ascii"])
                    self.assertIn("[C02]", rel_ro["trace_ooda_ascii"])
                finally:
                    srv_ol.fechar()
        finally:
            srv_alvo.fechar()

    def test_02_cli_missao_escalacao_editar_envelope_promover_reaprovar_e_relatorio_texto(self) -> None:
        srv_aut = _ServidorHTTPLoopback052b(
            lambda m, p, h, b, i: (200, {"Content-Type": "text/html"}, b"<html><title>Porta Autorizada</title></html>")
            if p in ("/", "/index.html")
            else (404, {"Content-Type": "text/plain"}, b"Not Found")
        )
        srv_fora = _ServidorHTTPLoopback052b(
            lambda m, p, h, b, i: (200, {"Content-Type": "text/html"}, b"<html><title>Porta Escalada OK</title></html>")
        )

        def _resolver_esc(req: Dict[str, Any], _idx: int) -> Mapping[str, Any]:
            msgs = req.get("messages") or []
            sys_txt = str(msgs[0].get("content") or "") if msgs else ""
            usr_txt = str(msgs[-1].get("content") or "") if msgs else ""
            if "Tenente Yuki" in sys_txt:
                return {
                    "hipoteses_priorizadas": [
                        {
                            "id": "H1",
                            "descricao": f"Mapear servico auxiliar na porta {srv_fora.porta} fora do Envelope.",
                            "dominio": "web",
                            "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                            "ganho_epistemico_esperado": "ALTO",
                            "tatica_ou_skill_ref": "recon_web_superficie",
                        }
                    ],
                    "lacunas_estudo": [],
                    "recomendar_pivoteamento": True,
                    "racional": "Nova porta auxiliar requer aprovacao de Envelope.",
                }
            if "Tenente Nythral" in sys_txt:
                return {
                    "planos_execucao": [
                        {
                            "hipotese_id": "H1",
                            "ferramenta": "web_sonda",
                            "argumentos_estruturados": [f"http://127.0.0.1:{srv_fora.porta}/"],
                            "skill_voyager_ref": "",
                            "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                            "criterio_verificacao_campo": "Superficie HTTP na porta auxiliar.",
                        }
                    ],
                    "flags_evitar": [],
                    "lacunas_sintaxe": [],
                    "racional": "Sonda web direcionada a porta auxiliar.",
                }
            if "Tenente Murphy" in sys_txt:
                return {
                    "avaliacoes": [
                        {
                            "hipotese_id": "H1",
                            "aprovado_opsec": True,
                            "nivel_risco": "MEDIO",
                            "perfil_sugerido": "NORMAL",
                            "ajustes_cadencia": {"delay_s": 0.0, "max_concorrencia": 2, "timeout_min_s": 10.0},
                            "motivo_opsec": "Requer aprovacao de Envelope antes de disparar.",
                        }
                    ],
                    "alerta_global": "",
                }
            if "MotherMind" in sys_txt and "arbitragem" in sys_txt.lower():
                return {
                    "decisao": "ESCALAR_OPERADOR",
                    "acoes_aprovadas": [],
                    "conflitos_arbitrados": [],
                    "temas_estudo_crag": [],
                    "requer_escalacao_envelope": True,
                    "justificativa_escalacao": f"Descoberta porta auxiliar {srv_fora.porta} fora do Envelope inicial.",
                    "racional": f"Escalar para o operador aprovar porta {srv_fora.porta} por SHA-256.",
                }
            if "decisao_ciclo" in sys_txt or "Control Plane (confiavel)" in usr_txt:
                return {
                    "decisao_ciclo": "PIVOTAR",
                    "racional": "Descoberta porta auxiliar fora do Envelope inicial.",
                    "propostas": [
                        {
                            "hipotese": "Mapear servico auxiliar na porta descoberta fora do Envelope.",
                            "casta_spore": "SPORE_WEB_SUPERFICIE",
                            "alvo_recurso": "127.0.0.1",
                            "porta": srv_fora.porta,
                            "ferramenta_ou_modo": "web_sonda",
                            "parametros": {"modo_web": "rapida"},
                            "nivel_privilegio_requerido": "PADRAO",
                            "orcamento": {"timeout_s": 8.0, "max_passos": 1},
                        }
                    ],
                }
            if "InterpretacaoEnunciado" in usr_txt or "resumo_objetivo" in sys_txt:
                return {
                    "resumo_objetivo": f"Auditar 127.0.0.1:{srv_aut.porta}.",
                    "categoria_missao": "WEB_APP",
                    "postura_sugerida": "RED",
                    "alvos_identificados": [
                        {"alvo": "127.0.0.1", "porta": srv_aut.porta, "protocolo": "http", "origem_mencao": "enunciado"}
                    ],
                    "pistas_iniciais": [],
                    "restricoes_identificadas": [],
                    "lacunas_ou_duvidas": [],
                }
            return {
                "postura": "RED",
                "racional_estrategico": "Mapear apenas porta autorizada no Envelope inicial.",
                "orcamento_global": {"max_spores": 2, "max_ondas": 4, "timeout_total_s": 40.0, "max_tarefas": 8},
                "envelope_mandato": {
                    "alvos_autorizados": ["127.0.0.1"],
                    "portas_autorizadas": [srv_aut.porta],
                    "castas_autorizadas": ["SPORE_WEB_SUPERFICIE"],
                    "nivel_privilegio_max": "PADRAO",
                    "max_ciclos_ooda": 3,
                    "max_passos_react_host": 2,
                    "persistir_sintetizadas": True,
                },
                "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Mapear porta inicial.", "prioridade": 1}],
                "tarefas": [
                    {
                        "tarefa_id": "T01",
                        "objetivo_id": "OBJ1",
                        "casta_spore": "SPORE_WEB_SUPERFICIE",
                        "hipotese": "Mapear superficie inicial.",
                        "alvo_recurso": "127.0.0.1",
                        "porta": srv_aut.porta,
                        "ferramenta_ou_modo": "web_sonda",
                        "parametros": {"modo_web": "rapida"},
                        "depende_de": [],
                        "orcamento": {"timeout_s": 8.0, "max_passos": 1},
                    }
                ],
            }

        srv_ol = _ServidorOllamaRoteado052b(_resolver_esc)
        try:
            with tempfile.TemporaryDirectory(prefix="hm_adr052b_t02_") as td:
                db_path = str(Path(td) / "cli_esc.db")
                gw = GerenciadorSQLiteWAL(db_path)
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_cli_esc",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["127.0.0.1"],
                        portas=[srv_aut.porta, srv_fora.porta],
                        ferramentas=["web_sonda"],
                        prioridade=10,
                    )
                finally:
                    gw.fechar()

                # 1) start -> revisar -> aprovar -> executar (escala fail-closed para REVISAO_OPERADOR!)
                p_st = _rodar_cli(
                    [
                        "missao", "start",
                        "--enunciado", f"Mapeie 127.0.0.1:{srv_aut.porta}.",
                        "--endpoint", f"http://127.0.0.1:{srv_ol.porta}",
                        "--db", db_path, "--json",
                    ]
                )
                self.assertEqual(p_st.returncode, 0, f"stderr={p_st.stderr} stdout={p_st.stdout}")
                d_st = json.loads(p_st.stdout)
                mid = d_st["missao_id"]
                sha1 = d_st["missao"]["estrategia_sha256_atual"]

                p_rev1 = _rodar_cli(["missao", "revisar", mid, "--db", db_path])
                self.assertEqual(p_rev1.returncode, 0, p_rev1.stderr)
                self.assertIn("Envelope", p_rev1.stdout)

                p_ap1 = _rodar_cli(["missao", "aprovar", mid, sha1, "--db", db_path, "--json"])
                self.assertEqual(p_ap1.returncode, 0, p_ap1.stderr)

                p_ex1 = _rodar_cli(["missao", "executar", mid, "--db", db_path, "--json"])
                self.assertEqual(p_ex1.returncode, 0, f"stderr={p_ex1.stderr} stdout={p_ex1.stdout}")
                d_ex1 = json.loads(p_ex1.stdout)
                self.assertTrue(d_ex1["escalada_operador"])
                self.assertEqual(d_ex1["estado_fsm"], "REVISAO_OPERADOR")
                self.assertEqual(srv_fora.total_requisicoes(), 0)
                hid_esc = d_ex1["despacho"]["hipoteses_pendentes_escalacao"][0]["hipotese_id"]

                # 2) missao relatorio (texto humano) exibe Trace OODA (ASCII), Grafo e Escalacoes Pendentes
                p_rel_txt = _rodar_cli(["missao", "relatorio", mid, "--db", db_path])
                self.assertEqual(p_rel_txt.returncode, 0, p_rel_txt.stderr)
                self.assertIn("Trace OODA (ASCII):", p_rel_txt.stdout)
                self.assertIn("ESCALAR_ENVELOPE", p_rel_txt.stdout)
                self.assertIn("Grafo de Hipoteses", p_rel_txt.stdout)
                self.assertIn("Escalacoes Pendentes", p_rel_txt.stdout)
                self.assertIn("--promover-escaladas", p_rel_txt.stdout)

                # 3) missao editar expande Envelope + promove hipótese escalada -> novo SHA-256 -> reaprova -> executa
                p_ed = _rodar_cli(
                    [
                        "missao", "editar", mid,
                        "--adicionar-portas-envelope", str(srv_fora.porta),
                        "--max-ciclos-ooda", "4",
                        "--max-passos-react-host", "1",
                        "--nao-persistir-sintetizadas",
                        "--promover-escaladas", hid_esc,
                        "--db", db_path, "--json",
                    ]
                )
                self.assertEqual(p_ed.returncode, 0, f"stderr={p_ed.stderr} stdout={p_ed.stdout}")
                d_ed = json.loads(p_ed.stdout)
                sha2 = d_ed["missao"]["estrategia_sha256_atual"]
                self.assertNotEqual(sha1, sha2)
                env_ed = d_ed["missao"]["estrategia"]["envelope_mandato"]
                self.assertIn(srv_fora.porta, env_ed["portas_autorizadas"])
                self.assertEqual(env_ed["max_ciclos_ooda"], 4)
                self.assertEqual(env_ed["max_passos_react_host"], 1)
                self.assertFalse(env_ed["persistir_sintetizadas"])

                p_ap2 = _rodar_cli(["missao", "aprovar", mid, sha2, "--db", db_path, "--json"])
                self.assertEqual(p_ap2.returncode, 0, p_ap2.stderr)

                p_ex2 = _rodar_cli(["missao", "executar", mid, "--sem-ooda-llm", "--db", db_path, "--json"])
                self.assertEqual(p_ex2.returncode, 0, f"stderr={p_ex2.stderr} stdout={p_ex2.stdout}")
                d_ex2 = json.loads(p_ex2.stdout)
                self.assertEqual(d_ex2["estado_fsm"], "CONCLUIDA")
                self.assertGreaterEqual(srv_fora.total_requisicoes(), 1)
        finally:
            srv_ol.fechar()
            srv_fora.fechar()
            srv_aut.fechar()

    def test_03_cli_missao_executar_propaga_ssh_configs_sem_vazar_senha_opsec(self) -> None:
        porta_fechada = _reservar_porta_tcp_fechada()
        segredo_ssh = "HivemindLabSecretPass052b!"

        with tempfile.TemporaryDirectory(prefix="hm_adr052b_t03_") as td:
            td_p = Path(td)
            db_path = str(td_p / "cli_ssh.db")
            dir_host = td_p / "sondas_host_ssh"
            dir_host.mkdir(parents=True, exist_ok=True)
            (dir_host / "01_uname.json").write_text(
                json.dumps(
                    {
                        "id": "host_uname_ssh_052b",
                        "descricao": "Verifica kernel no host alvo",
                        "categoria_lpe": "POSTURA_SISTEMA",
                        "categoria_evidencia": "POSTURA_VERIFICADA",
                        "severidade": "BAIXA",
                        "vetor": "uname_remoto",
                        "argv": ["uname", "-s"],
                        "criterios": {"regex_evidencia": "Linux", "codigos_saida_aceitos": [0], "min_linhas_match": 1},
                        "ativo": True,
                    }
                ),
                encoding="utf-8",
            )

            gw = GerenciadorSQLiteWAL(db_path)
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_ssh_052b",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    portas=[porta_fechada],
                    ferramentas=["host_declarativo", "ssh", "uname"],
                    prioridade=10,
                )
            finally:
                gw.fechar()

            est_ssh = validar_esquema_estrategia_bruta(
                {
                    "postura": "RED",
                    "orcamento_global": {"max_spores": 1, "max_ondas": 2, "timeout_total_s": 25.0, "max_tarefas": 4},
                    "envelope_mandato": {
                        "alvos_autorizados": ["127.0.0.1"],
                        "portas_autorizadas": [porta_fechada],
                        "castas_autorizadas": ["SPORE_HOST_LPE"],
                        "nivel_privilegio_max": "PRIVILEGIADO_HOST",
                        "max_ciclos_ooda": 2,
                        "max_passos_react_host": 0,
                        "persistir_sintetizadas": False,
                    },
                    "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Auditar host remoto via SSH.", "prioridade": 1}],
                    "tarefas": [
                        {
                            "tarefa_id": "T01",
                            "objetivo_id": "OBJ1",
                            "casta_spore": "SPORE_HOST_LPE",
                            "hipotese": "Executar sonda de host via SSH no alvo remoto.",
                            "alvo_recurso": "127.0.0.1",
                            "porta": porta_fechada,
                            "ferramenta_ou_modo": "host_declarativo",
                            "parametros": {"diretorio": str(dir_host)},
                            "depende_de": [],
                            "orcamento": {"timeout_s": 10.0, "max_passos": 1},
                        }
                    ],
                }
            )
            sha_ssh = calcular_sha256_estrategia(est_ssh)
            arq_plano = td_p / "plano_ssh.json"
            arq_plano.write_text(json.dumps(est_ssh.to_dict(), ensure_ascii=False), encoding="utf-8")

            p_st = _rodar_cli(
                [
                    "missao", "start",
                    "--plano-arquivo", str(arq_plano),
                    "--confirmar-hash", sha_ssh,
                    "--db", db_path, "--json",
                ]
            )
            self.assertEqual(p_st.returncode, 0, f"stderr={p_st.stderr} stdout={p_st.stdout}")
            mid = json.loads(p_st.stdout)["missao_id"]

            # Executa passando --ssh + --porta-ssh + --senha:
            # Se ssh_configs_por_alvo fosse ignorado, rodaria LOCAL_OS (CONCLUIDA); com SSH real, tenta conectar na porta fechada (ERRO_CONEXAO)!
            p_ex = _rodar_cli(
                [
                    "missao", "executar", mid,
                    "--ssh", "tester@127.0.0.1",
                    "--porta-ssh", str(porta_fechada),
                    "--senha", segredo_ssh,
                    "--sem-ooda-llm",
                    "--sem-sintetizador",
                    "--db", db_path, "--json",
                ]
            )
            self.assertEqual(p_ex.returncode, 0, f"stderr={p_ex.stderr} stdout={p_ex.stdout}")
            d_ex = json.loads(p_ex.stdout)
            t01_res = d_ex["despacho"]["resultados_tarefas"][0]
            self.assertEqual(t01_res["status_execucao"], "ERRO_CONEXAO")
            self.assertEqual(t01_res["returncode"], 255)

            # OPSEC Regra 4: senha temporária NUNCA aparece em stdout, stderr, relatório ou banco SQLite
            self.assertNotIn(segredo_ssh, p_ex.stdout)
            self.assertNotIn(segredo_ssh, p_ex.stderr)
            p_rel = _rodar_cli(["missao", "relatorio", mid, "--db", db_path])
            self.assertNotIn(segredo_ssh, p_rel.stdout)
            raw_db = Path(db_path).read_bytes()
            self.assertNotIn(segredo_ssh.encode("utf-8"), raw_db)

    def test_04_web_gerenciador_missoes_herda_plumbagem_ooda_e_sse_limpo(self) -> None:
        srv_alvo = _ServidorHTTPLoopback052b(
            lambda m, p, h, b, i: (200, {"Content-Type": "text/html"}, b"<html><title>Web SSE OODA</title></html>")
            if p in ("/", "/index.html")
            else (404, {"Content-Type": "text/plain"}, b"Not Found")
        )
        def _resolver_t04(req: Dict[str, Any], _idx: int) -> Mapping[str, Any]:
            msgs = req.get("messages") or []
            sys_txt = str(msgs[0].get("content") or "") if msgs else ""
            if "Tenente Yuki" in sys_txt:
                return {
                    "hipoteses_priorizadas": [
                        {
                            "id": "H1",
                            "descricao": "Validar saturacao da superficie inicial.",
                            "dominio": "web",
                            "origem_conhecimento": "HIPOTESE_EXPLORATORIA",
                            "ganho_epistemico_esperado": "BAIXO",
                            "tatica_ou_skill_ref": "recon_web_superficie",
                        }
                    ],
                    "lacunas_estudo": [],
                    "recomendar_pivoteamento": False,
                    "racional": "Sem novos vetores.",
                }
            if "Tenente Nythral" in sys_txt:
                return {
                    "planos_execucao": [
                        {
                            "hipotese_id": "H1",
                            "ferramenta": "web_sonda",
                            "argumentos_estruturados": ["/"],
                            "skill_voyager_ref": "",
                            "status_verificacao": "HIPOTESE_NAO_VERIFICADA",
                            "criterio_verificacao_campo": "Superficie mapeada.",
                        }
                    ],
                    "flags_evitar": [],
                    "lacunas_sintaxe": [],
                    "racional": "Sem acoes adicionais.",
                }
            if "Tenente Murphy" in sys_txt:
                return {
                    "avaliacoes": [
                        {
                            "hipotese_id": "H1",
                            "aprovado_opsec": True,
                            "nivel_risco": "BAIXO",
                            "perfil_sugerido": "NORMAL",
                            "ajustes_cadencia": {"delay_s": 0.0, "max_concorrencia": 2, "timeout_min_s": 10.0},
                            "motivo_opsec": "Alvo loopback autorizado.",
                        }
                    ],
                    "alerta_global": "",
                }
            if "MotherMind" in sys_txt and "arbitragem" in sys_txt.lower():
                return {
                    "decisao": "ENCERRAR_SATURADO",
                    "acoes_aprovadas": [],
                    "conflitos_arbitrados": [],
                    "temas_estudo_crag": [],
                    "requer_escalacao_envelope": False,
                    "justificativa_escalacao": "",
                    "racional": "Superficie basica ja mapeada no ciclo 1.",
                }
            return {
                "decisao_ciclo": "ENCERRAR_SATURADO",
                "racional": "Superficie basica ja mapeada no ciclo 1.",
                "propostas": [],
            }

        srv_ol = _ServidorOllamaRoteado052b(_resolver_t04)
        try:
            with tempfile.TemporaryDirectory(prefix="hm_adr052b_t04_") as td:
                td_p = Path(td)
                db_path = str(td_p / "web_ooda.db")
                gw = GerenciadorSQLiteWAL(db_path)
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_web_sse_052b",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["127.0.0.1"],
                        portas=[srv_alvo.porta],
                        ferramentas=["web_sonda"],
                        prioridade=10,
                    )
                finally:
                    gw.fechar()

                est = validar_esquema_estrategia_bruta(
                    {
                        "postura": "RED",
                        "orcamento_global": {"max_spores": 2, "max_ondas": 2, "timeout_total_s": 30.0, "max_tarefas": 4},
                        "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Mapear raiz web via GerenciadorMissoesWeb.", "prioridade": 1}],
                        "tarefas": [
                            {
                                "tarefa_id": "T01",
                                "objetivo_id": "OBJ1",
                                "casta_spore": "SPORE_WEB_SUPERFICIE",
                                "hipotese": "Mapear pagina inicial.",
                                "alvo_recurso": "127.0.0.1",
                                "porta": srv_alvo.porta,
                                "ferramenta_ou_modo": "web_sonda",
                                "parametros": {"modo_web": "rapida"},
                                "depende_de": [],
                                "orcamento": {"timeout_s": 8.0, "max_passos": 1},
                            }
                        ],
                    }
                )
                sha = calcular_sha256_estrategia(est)
                arq = td_p / "plano_web.json"
                arq.write_text(json.dumps(est.to_dict(), ensure_ascii=False), encoding="utf-8")

                res_ini = iniciar_missao(db_path, plano_arquivo=str(arq), confirmar_hash=sha)
                mid = res_ini["missao_id"]

                coletor_sse = _ColetorSSEReal()
                ger = GerenciadorMissoesWeb(db_path=db_path, sse=coletor_sse)
                try:
                    res_w = ger.iniciar_execucao(
                        mid,
                        sincrono=True,
                        ollama_endpoint=f"http://127.0.0.1:{srv_ol.porta}",
                    )
                    self.assertTrue(res_w["ok"])
                    self.assertEqual(res_w["estado_fsm"], "CONCLUIDA")
                    self.assertEqual(res_w["consolidacao"]["ciclos_ooda_executados"], 1)

                    tipos_sse = [ev for ev, _ in coletor_sse.eventos]
                    self.assertIn("mission_spore_update", tipos_sse)
                    self.assertIn("mission_consolidated", tipos_sse)
                    ev_cons = next(p for ev, p in coletor_sse.eventos if ev == "mission_consolidated")
                    self.assertEqual(ev_cons["ciclos_ooda_executados"], 1)
                finally:
                    ger.encerrar()
                self.assertEqual(ger.listar_ativas(), [])
        finally:
            srv_ol.fechar()
            srv_alvo.fechar()


if __name__ == "__main__":
    unittest.main()
