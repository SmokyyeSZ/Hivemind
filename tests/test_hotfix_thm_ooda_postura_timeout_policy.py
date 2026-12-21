"""
Testes Zero-Mocks do Hotfix Cirúrgico Pós-Teste Real (TryHackMe Linux PrivEsc).

Valida empiricamente (100% Python stdlib, ThreadingHTTPServer com bind explícito em
127.0.0.1 AF_INET e teardown shutdown + server_close, subprocessos reais de `main.py`,
SQLite WAL real, PolicyEngine real e 0 ResourceWarning):
1. Propagação de `timeout_llm_s` (CLI `--timeout` -> `servicos_missao` ->
   `DespachanteSporesMissao` -> `PlanejadorEstrategiaMissao.propor_acoes_ciclo_ooda`)
   sem teto hardcoded de 20s, respeitando ainda o teto do orçamento global da missão;
2. Soberania de `--postura RED` / `--postura BLUE` explícita em `main.py missao start`
   e `MotorMissaoFSM` (não sobrescrita por `postura_sugerida` ou `estrategia.postura`
   do LLM, preservada após reload/replanejamento e atualizável via `missao editar`,
   mantendo retrocompatibilidade quando `--postura` for omitida);
3. Desbloqueio real do `HostReactInvestigator` em `SPORE_HOST_LPE` (`react_passos >= 1`
   com `max_passos_react_host=2`), eliminando os tetos artificiais de `10.0s` e `30.0s`
   (`tarefa.orcamento.timeout_s`) e propagando `timeout_llm_s` + `modelo_llm_react`;
4. UX legível de `main.py policy list` em modo texto (listando `id`, `nome`, `efeito`,
   `ativa`, `alvos`, `portas`, `prioridade` por regra) preservando `--json` intacto.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from Core.despachante_spores_missao import (
    DespachanteSporesMissao,
    STATUS_TAREFA_CONCLUIDA,
)
from Core.motor_missao_fsm import MotorMissaoFSM
from Core.planejador_estrategia_missao import (
    PlanejadorEstrategiaMissao,
    calcular_sha256_estrategia,
    validar_esquema_estrategia_bruta,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.servicos_missao import (
    aprovar_missao,
    executar_missao,
    iniciar_missao,
    obter_missao_ro,
)
from Core.sqlite_gateway import GerenciadorSQLiteWAL

RAIZ_PROJETO = Path(__file__).resolve().parent.parent


class _ServidorHTTPLoopbackHotfix:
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

    def fechar(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


class _ServidorOllamaLoopbackHotfix:
    """Servidor Ollama HTTP loopback real em 127.0.0.1 registrando modelos e payloads."""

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
                    "model": str(req_obj.get("model") or owner._modelo),
                    "done": True,
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(resp_obj, ensure_ascii=False),
                    },
                }
                return 200, {"Content-Type": "application/json"}, json.dumps(env, ensure_ascii=False).encode("utf-8")
            return 404, {"Content-Type": "application/json"}, b'{"error":"not_found"}'

        self._srv = _ServidorHTTPLoopbackHotfix(_rotear)
        self.porta: int = self._srv.porta

    def fechar(self) -> None:
        self._srv.fechar()


def _executar_cli(*args: str, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(RAIZ_PROJETO / "main.py"), *args]
    return subprocess.run(
        cmd,
        cwd=str(RAIZ_PROJETO),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _preparar_fsm_aprovada(
    gw: GerenciadorSQLiteWAL,
    pe: PolicyEngine,
    estrategia_obj: Any,
    tmp_dir: Path,
) -> MotorMissaoFSM:
    arq_plano = tmp_dir / f"plano_{estrategia_obj.estrategia_id}.json"
    arq_plano.write_text(json.dumps(estrategia_obj.to_dict(), ensure_ascii=False), encoding="utf-8")
    sha = calcular_sha256_estrategia(estrategia_obj)
    fsm = MotorMissaoFSM(db_gateway=gw, policy_engine=pe, postura=estrategia_obj.postura)
    fsm.aprovar_plano_arquivo_verificado(arq_plano, sha)
    return fsm


class TestHotfixThmOodaPosturaTimeoutPolicy(unittest.TestCase):
    """Cobertura real (zero-mocks) dos 4 hotfixes pós-teste TryHackMe Linux PrivEsc."""

    def test_01_timeout_llm_propagado_planejador_ooda_sem_teto_20s(self) -> None:
        """
        1) `timeout_llm_s=240.0` (e `--timeout 240` em `executar_missao`) é propagado ao
           `PlanejadorEstrategiaMissao.propor_acoes_ciclo_ooda` sem teto hardcoded de 20s;
        2) Quando `orcamento_global.timeout_total_s` for menor que `timeout_llm_s`, o limite
           do orçamento global aprovado continua sendo respeitado;
        3) Valores booleanos em `timeout_llm_s` são rejeitados fail-closed com `ValueError`.
        """
        def _rot_alvo(_m: str, path: str, _h: Dict[str, str], _b: bytes, _s: int) -> Tuple[int, Dict[str, str], bytes]:
            if path in ("/", "/index.html"):
                return 200, {"Content-Type": "text/html"}, b"<html><body><h1>Lab OODA Timeout</h1></body></html>"
            return 404, {"Content-Type": "text/plain"}, b"not found"

        def _rot_ollama(_req: Dict[str, Any], _idx: int) -> Mapping[str, Any]:
            return {
                "decisao_ciclo": "ENCERRAR_SATURADO",
                "racional": "Superficie mapeada sem novos vetores no ciclo 2.",
                "propostas": [],
            }

        srv_alvo = _ServidorHTTPLoopbackHotfix(_rot_alvo)
        srv_ollama = _ServidorOllamaLoopbackHotfix(_rot_ollama)
        try:
            with tempfile.TemporaryDirectory(prefix="hm_hotfix_to_") as td:
                td_p = Path(td)
                db_path = str(td_p / "hotfix_to.db")
                gw = GerenciadorSQLiteWAL(db_path)
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_web_hotfix_to",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["127.0.0.1"],
                        portas=[srv_alvo.porta],
                        ferramentas=["web_sonda"],
                        prioridade=10,
                    )

                    # Caso A: timeout_total_s=300.0 e timeout_llm_s=240.0 -> planejador recebe ~240s (> 20s!)
                    est_300 = validar_esquema_estrategia_bruta(
                        {
                            "postura": "RED",
                            "orcamento_global": {"max_spores": 1, "max_ondas": 2, "timeout_total_s": 300.0, "max_tarefas": 4},
                            "envelope_mandato": {
                                "alvos_autorizados": ["127.0.0.1"],
                                "portas_autorizadas": [srv_alvo.porta],
                                "permitir_alvo_sem_porta": False,
                                "castas_autorizadas": ["SPORE_WEB_SUPERFICIE"],
                                "nivel_privilegio_max": "PADRAO",
                                "max_ciclos_ooda": 2,
                                "max_passos_react_host": 0,
                                "persistir_sintetizadas": False,
                            },
                            "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Mapear superficie web.", "prioridade": 1}],
                            "tarefas": [
                                {
                                    "tarefa_id": "T01",
                                    "objetivo_id": "OBJ1",
                                    "casta_spore": "SPORE_WEB_SUPERFICIE",
                                    "hipotese": "Coletar pagina inicial.",
                                    "alvo_recurso": "127.0.0.1",
                                    "porta": srv_alvo.porta,
                                    "ferramenta_ou_modo": "web_sonda",
                                    "parametros": {"modo_web": "rapida"},
                                    "depende_de": [],
                                    "orcamento": {"timeout_s": 15.0, "max_passos": 2},
                                }
                            ],
                        }
                    )
                    fsm_a = _preparar_fsm_aprovada(gw, pe, est_300, td_p)
                    plan_ooda_a = PlanejadorEstrategiaMissao(
                        ollama_host="127.0.0.1",
                        ollama_porta=srv_ollama.porta,
                        timeout_s=240.0,
                    )
                    desp_a = DespachanteSporesMissao(
                        policy_engine=pe,
                        planejador_ooda=plan_ooda_a,
                        timeout_llm_s=240.0,
                    )
                    res_a = desp_a.despachar(fsm_a)
                    self.assertEqual(res_a.resultados_tarefas[0].status_execucao, STATUS_TAREFA_CONCLUIDA)
                    self.assertGreaterEqual(len(srv_ollama.chamadas_chat), 1)
                    self.assertGreater(plan_ooda_a.ultimo_timeout_efetivo_s, 20.0)
                    self.assertAlmostEqual(plan_ooda_a.ultimo_timeout_efetivo_s, 240.0, delta=2.0)

                    # Caso B: orçamento global mais curto (12s) ainda prevalece sobre timeout_llm_s=240s
                    est_12 = validar_esquema_estrategia_bruta(
                        {
                            **est_300.to_dict(),
                            "estrategia_id": "EST-CURTO12",
                            "orcamento_global": {"max_spores": 1, "max_ondas": 2, "timeout_total_s": 12.0, "max_tarefas": 4},
                        }
                    )
                    fsm_b = _preparar_fsm_aprovada(gw, pe, est_12, td_p)
                    plan_ooda_b = PlanejadorEstrategiaMissao(
                        ollama_host="127.0.0.1",
                        ollama_porta=srv_ollama.porta,
                        timeout_s=240.0,
                    )
                    desp_b = DespachanteSporesMissao(
                        policy_engine=pe,
                        planejador_ooda=plan_ooda_b,
                        timeout_llm_s=240.0,
                    )
                    desp_b.despachar(fsm_b)
                    self.assertGreater(plan_ooda_b.ultimo_timeout_efetivo_s, 0.2)
                    self.assertLessEqual(plan_ooda_b.ultimo_timeout_efetivo_s, 12.0)

                    # Caso C: validação fail-closed para booleano em timeout_llm_s
                    with self.assertRaises(ValueError):
                        DespachanteSporesMissao(policy_engine=pe, timeout_llm_s=True)  # type: ignore[arg-type]

                    # Caso D: execução ponta a ponta via executar_missao(..., timeout_llm_s=240.0)
                    fsm_c = _preparar_fsm_aprovada(
                        gw,
                        pe,
                        validar_esquema_estrategia_bruta({**est_300.to_dict(), "estrategia_id": "EST-SERVICO"}),
                        td_p,
                    )
                    mid_c = fsm_c.missao_id
                finally:
                    gw.fechar()

                plan_ooda_srv = PlanejadorEstrategiaMissao(
                    ollama_host="127.0.0.1",
                    ollama_porta=srv_ollama.porta,
                    timeout_s=240.0,
                )
                res_srv = executar_missao(
                    db_path,
                    mid_c,
                    ollama_endpoint=f"http://127.0.0.1:{srv_ollama.porta}",
                    timeout_llm_s=240.0,
                    motor_ooda="legado_planejador",
                    planejador_ooda=plan_ooda_srv,
                    habilitar_sintetizador=False,
                )
                self.assertTrue(res_srv["ok"])
                self.assertGreater(plan_ooda_srv.ultimo_timeout_efetivo_s, 20.0)
                self.assertAlmostEqual(plan_ooda_srv.ultimo_timeout_efetivo_s, 240.0, delta=2.0)
        finally:
            srv_ollama.fechar()
            srv_alvo.fechar()

    def test_02_postura_explicita_cli_e_fsm_prevalece_sobre_llm_e_persiste(self) -> None:
        """
        1) `main.py missao start --postura RED` mantém `postura=RED` mesmo quando o LLM
           devolve `postura_sugerida="BLUE"` e `estrategia.postura="BLUE"`;
        2) A restrição soberana persiste no SQLite entre processos CLI (`replanejar` continua RED);
        3) `missao editar --postura BLUE` atualiza explicitamente a postura soberana;
        4) Omitir `--postura` em `missao start` preserva retrocompatibilidade (aceita sugestão LLM).
        """
        def _rot_ollama_sempre_blue(req: Dict[str, Any], _idx: int) -> Mapping[str, Any]:
            msgs = req.get("messages") or []
            sys_txt = str(msgs[0].get("content") or "") if msgs else ""
            if "InterpretacaoEnunciado" in sys_txt or "postura_sugerida" in sys_txt:
                return {
                    "resumo_objetivo": "Auditar postura de host Linux PrivEsc em 127.0.0.1:22.",
                    "postura_sugerida": "BLUE",
                    "alvos_identificados": [{"alvo": "127.0.0.1", "porta": 22, "protocolo": "ssh", "origem_mencao": "manual"}],
                    "pistas_iniciais": ["Auditar vetores SUID e sudo."],
                    "restricoes_identificadas": ["Escopo autorizado."],
                    "lacunas_ou_duvidas": [],
                }
            return {
                "postura": "BLUE",
                "racional_estrategico": "Plano sugerido como BLUE pelo modelo.",
                "orcamento_global": {"max_spores": 2, "max_ondas": 3, "timeout_total_s": 300.0, "max_tarefas": 8},
                "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Auditar LPE.", "prioridade": 1}],
                "tarefas": [
                    {
                        "tarefa_id": "T01",
                        "objetivo_id": "OBJ1",
                        "casta_spore": "SPORE_HOST_LPE",
                        "hipotese": "Auditar vetores SUID/sudo no host.",
                        "alvo_recurso": "127.0.0.1",
                        "porta": 22,
                        "ferramenta_ou_modo": "host_declarativo",
                        "parametros": {},
                        "depende_de": [],
                        "orcamento": {"timeout_s": 30.0, "max_passos": 3},
                    }
                ],
            }

        srv_ollama = _ServidorOllamaLoopbackHotfix(_rot_ollama_sempre_blue)
        try:
            with tempfile.TemporaryDirectory(prefix="hm_hotfix_postura_") as td:
                db_path = str(Path(td) / "postura.db")
                ep = f"http://127.0.0.1:{srv_ollama.porta}"

                # A) CLI explícito `--postura RED` prevalece sobre LLM que devolve BLUE
                p_start = _executar_cli(
                    "missao",
                    "start",
                    "--db",
                    db_path,
                    "--enunciado",
                    "Auditar postura de host Linux PrivEsc em 127.0.0.1 porta 22.",
                    "--postura",
                    "RED",
                    "--endpoint",
                    ep,
                    "--json",
                )
                self.assertEqual(p_start.returncode, 0, msg=p_start.stderr)
                out_start = json.loads(p_start.stdout)
                self.assertTrue(out_start["ok"])
                mid_red = out_start["missao_id"]
                self.assertEqual(out_start["missao"]["postura"], "RED")
                self.assertEqual(out_start["missao"]["estrategia"]["postura"], "RED")
                # Sugestão original do LLM permanece auditável na interpretação
                self.assertEqual(out_start["missao"]["interpretacao"]["postura_sugerida"], "BLUE")
                est_reconst = validar_esquema_estrategia_bruta(out_start["missao"]["estrategia"])
                self.assertEqual(
                    out_start["missao"]["estrategia_sha256_atual"],
                    calcular_sha256_estrategia(est_reconst),
                )

                # Leitura RO confirma postura_soberana persistida sem alteração de schema SQLite
                ro_red = obter_missao_ro(db_path, mid_red)["missao"]
                self.assertEqual(ro_red["postura"], "RED")
                self.assertEqual(ro_red["postura_soberana"], "RED")

                # B) Replanejar em novo processo CLI mantém RED mesmo com LLM devolvendo BLUE
                p_replan = _executar_cli(
                    "missao",
                    "replanejar",
                    mid_red,
                    "--db",
                    db_path,
                    "--feedback",
                    "Manter foco em vetores SUID e capabilities.",
                    "--endpoint",
                    ep,
                    "--json",
                )
                self.assertEqual(p_replan.returncode, 0, msg=p_replan.stderr)
                out_rep = json.loads(p_replan.stdout)
                self.assertEqual(out_rep["missao"]["versao_estrategia"], 2)
                self.assertEqual(out_rep["missao"]["postura"], "RED")
                self.assertEqual(out_rep["missao"]["estrategia"]["postura"], "RED")

                # C) Operador altera voluntariamente via `missao editar --postura BLUE`
                p_edit = _executar_cli(
                    "missao",
                    "editar",
                    mid_red,
                    "--db",
                    db_path,
                    "--postura",
                    "BLUE",
                    "--json",
                )
                self.assertEqual(p_edit.returncode, 0, msg=p_edit.stderr)
                out_ed = json.loads(p_edit.stdout)
                self.assertEqual(out_ed["missao"]["postura"], "BLUE")
                self.assertEqual(out_ed["missao"]["estrategia"]["postura"], "BLUE")

                # D) Sem `--postura` na CLI: retrocompatibilidade aceita sugestão BLUE do LLM
                p_auto = _executar_cli(
                    "missao",
                    "start",
                    "--db",
                    db_path,
                    "--enunciado",
                    "Auditar postura defensiva do host em 127.0.0.1 porta 22.",
                    "--endpoint",
                    ep,
                    "--json",
                )
                self.assertEqual(p_auto.returncode, 0, msg=p_auto.stderr)
                out_auto = json.loads(p_auto.stdout)
                self.assertEqual(out_auto["missao"]["postura"], "BLUE")
                self.assertEqual(out_auto["missao"]["estrategia"]["postura"], "BLUE")
        finally:
            srv_ollama.fechar()

    def test_03_spore_host_lpe_react_host_executa_passos_com_timeout_propagado(self) -> None:
        """
        1) `_resolver_orcamento_react_host_s` remove os tetos artificiais de `10.0s` e
           `30.0s` (`tarefa.orcamento.timeout_s`) quando `max_passos_react_host > 0` e
           propaga `timeout_llm_s` limitado apenas pelo prazo global;
        2) Em execução real de `SPORE_HOST_LPE` (`max_passos_react_host=2`, `T01.timeout_s=30.0`,
           `timeout_llm_s=180.0`, `modelo="qwen2.5-coder:3b"`), o `HostReactInvestigator`
           executa passo real somente leitura (`cat <pista_ancorada>`), atinge
           `react_host_passos == 1`, encerra com `CONCLUIDO_LLM` (e NÃO `LLM_INDISPONIVEL`)
           e recebe o modelo propagado da sessão.
        """
        with tempfile.TemporaryDirectory(prefix="hm_hotfix_react_") as td:
            td_p = Path(td)
            arq_pista = td_p / "pista_sudo_lpe.txt"
            arq_pista.write_text("REGRA_AUDITADA_NOPASSWD_TESTE\n", encoding="utf-8")

            dir_host = td_p / "sondas_host"
            dir_host.mkdir(parents=True, exist_ok=True)
            sonda_ls = {
                "id": "host_pista_local_hotfix",
                "descricao": "Lista pista local concreta para ancorar ReAct Host.",
                "categoria_lpe": "SOCKETS_E_PERMISSOES",
                "categoria_evidencia": "POSTURA_VERIFICADA",
                "severidade": "ALTA",
                "vetor": "arquivo_pista_local",
                "argv": ["ls", "-1", str(arq_pista)],
                "criterios": {
                    "regex_evidencia": "pista_sudo_lpe\\.txt",
                    "codigos_saida_aceitos": [0],
                    "min_linhas_match": 1,
                },
                "ativo": True,
            }
            (dir_host / "01_pista_local.json").write_text(json.dumps(sonda_ls), encoding="utf-8")

            modelos_react_vistos: List[str] = []
            estado_react = {"passos_llm": 0}

            def _rot_ollama_react(req: Dict[str, Any], _idx: int) -> Mapping[str, Any]:
                msgs = req.get("messages") or []
                sys_txt = str(msgs[0].get("content") or "") if msgs else ""
                if "Host ReAct" in sys_txt:
                    modelos_react_vistos.append(str(req.get("model") or ""))
                    estado_react["passos_llm"] += 1
                    if estado_react["passos_llm"] == 1:
                        return {
                            "acao": "INVESTIGAR",
                            "raciocinio": "Inspecionar conteudo da pista observada na sonda declarativa.",
                            "objetivo": "Ler arquivo pista ancorado",
                            "argv": ["cat", str(arq_pista)],
                            "alvo_pista": str(arq_pista),
                            "categoria_lpe": "SOCKETS_E_PERMISSOES",
                            "severidade": "ALTA",
                            "tecnica_mitre": "T1548.003",
                            "confirmar_prova": True,
                            "conclusao_final": "",
                        }
                    return {
                        "acao": "CONCLUIR",
                        "raciocinio": "Evidencia complementar coletada com sucesso.",
                        "objetivo": "Encerrar investigacao preservando provas",
                        "argv": [],
                        "alvo_pista": str(arq_pista),
                        "conclusao_final": "Provas declarativas e investigacao ReAct concluidas.",
                    }
                return {
                    "decisao_ciclo": "ENCERRAR_SATURADO",
                    "racional": "Objetivo de host comprovado no ciclo 1.",
                    "propostas": [],
                }

            srv_ollama = _ServidorOllamaLoopbackHotfix(_rot_ollama_react, modelo="qwen2.5-coder:3b")
            try:
                db_path = str(td_p / "react_host.db")
                gw = GerenciadorSQLiteWAL(db_path)
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_host_react_hotfix",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["local"],
                        portas=[],
                        ferramentas=["host_declarativo", "ls", "cat"],
                        prioridade=10,
                    )
                    est_host = validar_esquema_estrategia_bruta(
                        {
                            "postura": "RED",
                            "orcamento_global": {"max_spores": 1, "max_ondas": 2, "timeout_total_s": 300.0, "max_tarefas": 4},
                            "envelope_mandato": {
                                "alvos_autorizados": ["local"],
                                "portas_autorizadas": [],
                                "permitir_alvo_sem_porta": True,
                                "castas_autorizadas": ["SPORE_HOST_LPE"],
                                "nivel_privilegio_max": "PRIVILEGIADO_HOST",
                                "max_ciclos_ooda": 2,
                                "max_passos_react_host": 2,
                                "persistir_sintetizadas": True,
                            },
                            "objetivos": [{"objetivo_id": "OBJ1", "descricao": "Auditar host local e ReAct.", "prioridade": 1}],
                            "tarefas": [
                                {
                                    "tarefa_id": "T01",
                                    "objetivo_id": "OBJ1",
                                    "casta_spore": "SPORE_HOST_LPE",
                                    "hipotese": "Confirmar pista local e aprofundar via ReAct Host.",
                                    "alvo_recurso": "local",
                                    "porta": None,
                                    "ferramenta_ou_modo": "host_declarativo",
                                    "parametros": {"diretorio": str(dir_host)},
                                    "depende_de": [],
                                    "orcamento": {"timeout_s": 30.0, "max_passos": 3},
                                }
                            ],
                        }
                    )
                    # Verifica cálculo de orçamento sem travas de 10s e 30s
                    desp_check = DespachanteSporesMissao(
                        policy_engine=pe,
                        timeout_llm_s=180.0,
                        modelo_llm_react="qwen2.5-coder:3b",
                    )
                    to_total_r, to_llm_r = desp_check._resolver_orcamento_react_host_s(
                        est_host.tarefas[0],
                        max_passos_react_eff=2,
                        restante_global_s=270.0,
                    )
                    self.assertEqual(to_llm_r, 180.0)
                    self.assertEqual(to_total_r, 270.0)

                    fsm_h = _preparar_fsm_aprovada(gw, pe, est_host, td_p)
                    mid_h = fsm_h.missao_id
                finally:
                    gw.fechar()

                res_exec = executar_missao(
                    db_path,
                    mid_h,
                    diretorio_sondas_host=dir_host,
                    ollama_endpoint=f"http://127.0.0.1:{srv_ollama.porta}",
                    modelo="qwen2.5-coder:3b",
                    timeout_llm_s=180.0,
                    habilitar_sintetizador=False,
                )
                self.assertTrue(res_exec["ok"])
                res_t01 = res_exec["despacho"]["resultados_tarefas"][0]
                self.assertEqual(res_t01["status_execucao"], STATUS_TAREFA_CONCLUIDA)
                self.assertEqual(res_t01["react_host_passos"], 1)
                self.assertEqual(res_t01["react_host_motivo_parada"], "CONCLUIDO_LLM")
                self.assertIn("react_passos=1/2", res_t01["resumo_redigido"])
                self.assertGreaterEqual(len(res_t01["provas_confirmadas"]), 2)
                self.assertTrue(modelos_react_vistos)
                self.assertTrue(all(m == "qwen2.5-coder:3b" for m in modelos_react_vistos))
            finally:
                srv_ollama.fechar()

    def test_04_policy_list_modo_texto_detalhado_e_json_intacto(self) -> None:
        """
        1) `main.py policy list` em modo texto exibe `[POLICY-LIST] Total=N` seguido de
           uma linha legível por regra com `id`, `nome`, `efeito`, `ativa`, `alvos`,
           `portas` e `prioridade`;
        2) `main.py policy list --json` permanece 100% intacto;
        3) Banco sem regras exibe `[POLICY-LIST] Total=0`.
        """
        with tempfile.TemporaryDirectory(prefix="hm_hotfix_policy_") as td:
            db_path = str(Path(td) / "policy_ux.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                pe = PolicyEngine(gw)
                # Primeiro testa banco vazio
                p_vazio = _executar_cli("policy", "list", "--db", db_path)
                self.assertEqual(p_vazio.returncode, 0, msg=p_vazio.stderr)
                self.assertEqual(p_vazio.stdout.strip(), "[POLICY-LIST] Total=0")

                r1 = pe.criar_regra(
                    nome="allow_thm_linux_privesc",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["10.64.184.13"],
                    portas=[22],
                    ferramentas=["host_declarativo", "ssh"],
                    prioridade=10,
                    ativa=True,
                )
                r2 = pe.criar_regra(
                    nome="deny_wide_inativa",
                    efeito=EfeitoPolitica.DENY,
                    escopo_alvos=["*"],
                    portas=[],
                    ferramentas=["*"],
                    prioridade=50,
                    ativa=False,
                )
            finally:
                gw.fechar()

            p_txt = _executar_cli("policy", "list", "--db", db_path)
            self.assertEqual(p_txt.returncode, 0, msg=p_txt.stderr)
            linhas = [ln for ln in p_txt.stdout.splitlines() if ln.strip()]
            self.assertEqual(linhas[0], "[POLICY-LIST] Total=2")
            self.assertEqual(len(linhas), 3)

            linha_r1 = next((ln for ln in linhas[1:] if "allow_thm_linux_privesc" in ln), "")
            self.assertIn(f"id={r1.id}", linha_r1)
            self.assertIn("efeito=ALLOW", linha_r1)
            self.assertIn("ativa=True", linha_r1)
            self.assertIn("alvos=10.64.184.13", linha_r1)
            self.assertIn("portas=22", linha_r1)
            self.assertIn("prioridade=10", linha_r1)

            linha_r2 = next((ln for ln in linhas[1:] if "deny_wide_inativa" in ln), "")
            self.assertIn(f"id={r2.id}", linha_r2)
            self.assertIn("efeito=DENY", linha_r2)
            self.assertIn("ativa=False", linha_r2)
            self.assertIn("alvos=*", linha_r2)
            self.assertIn("portas=*", linha_r2)
            self.assertIn("prioridade=50", linha_r2)

            p_json = _executar_cli("policy", "list", "--db", db_path, "--json")
            self.assertEqual(p_json.returncode, 0, msg=p_json.stderr)
            dados_js = json.loads(p_json.stdout)
            self.assertEqual(dados_js["total"], 2)
            self.assertEqual(len(dados_js["regras"]), 2)
            nomes_js = {r["nome"] for r in dados_js["regras"]}
            self.assertEqual(nomes_js, {"allow_thm_linux_privesc", "deny_wide_inativa"})


if __name__ == "__main__":
    unittest.main()
