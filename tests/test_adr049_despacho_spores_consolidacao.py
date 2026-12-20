"""
Testes Zero-Mocks da ADR-049 — Despacho Controlado de Spores via Colônia Viva
+ Consolidação de Missão com Guarda Anti-Contradição.

Valida empiricamente (100% Python stdlib, ThreadingHTTPServer real em 127.0.0.1,
OrquestradorColoniaViva + SporeChassis reais, PolicyEngine real em SQLite WAL,
CoordenadorTriadeML real e backup real de hivemind.db):
1. Bloqueio fail-closed de despacho sem aprovação ou com SHA-256 divergente (0 HTTP requests);
2. Execução em ondas respeitando `depende_de`, `max_spores` e propagação de evidências
   OPSEC-redigidas via `QuadroEvidenciasMissao` com provas `SHA-256` reais;
3. Revalidação fail-closed em runtime do `PolicyEngine` quando regra é revogada/alterada
   após o Pre-Flight (`0` chamadas ao alvo bloqueado e auditoria em `policy_audit_log`);
4. Aborto cooperativo (`stop_event`) durante despacho sem vazamento de threads nem `ResourceWarning`;
5. Consolidação com guarda determinística anti-contradição (negação global, negação por categoria
   e falso cenário limpo sob bloqueios), feedback ML deduplicado e persistência preservando
   exatamente as 15 colunas de `dossie_servidores_alvo`.
"""

from __future__ import annotations

from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, List, Optional, Tuple

from Core.consolidador_missao import (
    ConsolidadorMissao,
    detectar_contradicao_conclusao_missao,
    reconciliar_conclusao_com_evidencias_missao,
)
from Core.coordenador_triade_ml import CoordenadorTriadeML
from Core.ml_murphy_opsec import MotorMLOpsecMurphy
from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
from Core.ml_yuki_taticas import MotorMLTaticasYuki
from Core.despachante_spores_missao import (
    DespachanteSporesMissao,
    ProvaMissaoConsolidada,
    STATUS_TAREFA_ABORTADA,
    STATUS_TAREFA_BLOQUEADA_POLITICA,
    STATUS_TAREFA_CONCLUIDA,
    STATUS_TAREFA_DEPENDENCIA_NAO_ATENDIDA,
)
from Core.motor_missao_fsm import (
    ErroAprovacaoEstrategia,
    EstadoMissaoFSM,
    MotorMissaoFSM,
)
from Core.planejador_estrategia_missao import (
    CastaSporeMissao,
    EstrategiaMissao,
    calcular_sha256_estrategia,
    validar_esquema_estrategia_bruta,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL

RAIZ_PROJETO = Path(__file__).resolve().parent.parent


class _ServidorWebRealMissao:
    """Servidor HTTP real em 127.0.0.1 auditando cada requisição e sua ordem temporal."""

    def __init__(self, *, atraso_s: float = 0.0) -> None:
        self.atraso_s = float(atraso_s)
        self.requisicoes: List[Tuple[float, str]] = []
        self._lock = threading.Lock()
        owner = self

        html_index = (
            "<!doctype html><html><head><title>Alvo Lab ADR-049</title></head>"
            "<body><h1>Lab Servico</h1>"
            "<a href='/metrics'>Prometheus Metrics</a>"
            "<a href='/api/diag/status'>Status</a>"
            "<form action='/login' method='POST'><input name='user'><input type='password' name='pass'></form>"
            "</body></html>"
        ).encode("utf-8")
        metrics_body = (
            "# HELP http_requests_total Total de requisicoes HTTP\n"
            "# TYPE http_requests_total counter\n"
            "http_requests_total{method=\"GET\"} 42\n"
            "process_cpu_seconds_total 12.34\n"
            "go_goroutines 18\n"
        ).encode("utf-8")
        robots_body = b"User-agent: *\nDisallow: /metrics\n"
        status_body = b'{"status":"ok","service":"lab_adr049"}\n'

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                ts = time.monotonic()
                with owner._lock:
                    owner.requisicoes.append((ts, self.path))
                    atraso = owner.atraso_s
                if atraso > 0.0:
                    time.sleep(atraso)
                if self.path in ("/", "/index.html"):
                    self._enviar(200, "text/html; charset=utf-8", html_index)
                elif self.path == "/metrics":
                    self._enviar(200, "text/plain; version=0.0.4", metrics_body)
                elif self.path == "/robots.txt":
                    self._enviar(200, "text/plain; charset=utf-8", robots_body)
                elif self.path == "/api/diag/status":
                    self._enviar(200, "application/json", status_body)
                else:
                    self._enviar(404, "text/plain", b"Not Found")

            def _enviar(self, status: int, ct: str, corpo: bytes) -> None:
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", ct)
                    self.send_header("Content-Length", str(len(corpo)))
                    self.end_headers()
                    self.wfile.write(corpo)
                except (BrokenPipeError, ConnectionResetError):
                    return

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


def _criar_sonda_prometheus_dir(base_dir: Path) -> Path:
    """Copia a receita declarativa real `01_prometheus_metrics_exposicao.json` para validação determinística."""
    d = base_dir / "sondas_web_adr049"
    d.mkdir(parents=True, exist_ok=True)
    orig = RAIZ_PROJETO / "Core" / "sondas_declarativas" / "01_prometheus_metrics_exposicao.json"
    (d / orig.name).write_text(orig.read_text(encoding="utf-8"), encoding="utf-8")
    return d


def _construir_estrategia_web_2_ondas(
    porta: int,
    *,
    dir_sondas: Path,
    incluir_cli_onda1: bool = False,
    max_spores: int = 2,
    timeout_total_s: float = 60.0,
) -> EstrategiaMissao:
    tarefas: List[Dict[str, Any]] = [
        {
            "tarefa_id": "T01",
            "objetivo_id": "OBJ1",
            "casta_spore": CastaSporeMissao.SPORE_WEB_SUPERFICIE.value,
            "hipotese": "Mapear rotas e formularios expostos no servico web.",
            "alvo_recurso": "127.0.0.1",
            "porta": porta,
            "ferramenta_ou_modo": "web_sonda",
            "parametros": {"modo_web": "rapida", "rotas_extras": ["/metrics"]},
            "depende_de": [],
            "orcamento": {"timeout_s": 10.0, "max_passos": 2},
            "criterio_evidencia": "Descoberta de /metrics e formularios.",
        },
        {
            "tarefa_id": "T02",
            "objetivo_id": "OBJ1",
            "casta_spore": CastaSporeMissao.SPORE_WEB_VALIDACAO.value,
            "hipotese": "Validar exposicao de telemetria Prometheus em /metrics com prova SHA-256.",
            "alvo_recurso": "127.0.0.1",
            "porta": porta,
            "ferramenta_ou_modo": "validador_ofensivo",
            "parametros": {"declarativo": True, "diretorio_sondas": str(dir_sondas)},
            "depende_de": ["T01"],
            "orcamento": {"timeout_s": 12.0, "max_passos": 3},
            "criterio_evidencia": "Prova criptografica SHA-256 em /metrics.",
        },
    ]
    if incluir_cli_onda1:
        tarefas.append(
            {
                "tarefa_id": "T03",
                "objetivo_id": "OBJ1",
                "casta_spore": CastaSporeMissao.SPORE_CLI_RECON.value,
                "hipotese": "Coletar identificacao do ambiente local de execucao.",
                "alvo_recurso": "local",
                "porta": None,
                "ferramenta_ou_modo": "uname",
                "parametros": {"argv": ["uname", "-s"]},
                "depende_de": ["T01"],
                "orcamento": {"timeout_s": 5.0, "max_passos": 1},
                "criterio_evidencia": "Saida limpa de uname -s.",
            }
        )
    return validar_esquema_estrategia_bruta(
        {
            "postura": "RED",
            "racional_estrategico": "Onda 0 mapeia superficie web; Onda 1 valida exposicao com provas SHA-256.",
            "orcamento_global": {
                "max_spores": max_spores,
                "max_ondas": 4,
                "timeout_total_s": timeout_total_s,
                "max_tarefas": 8,
            },
            "objetivos": [
                {
                    "objetivo_id": "OBJ1",
                    "descricao": "Validar superficie e exposicao de telemetria no servidor local.",
                    "prioridade": 1,
                    "criterio_sucesso": "Prova SHA-256 confirmada.",
                }
            ],
            "tarefas": tarefas,
        }
    )


def _preparar_fsm_em_revisao_ou_aprovada(
    gw: GerenciadorSQLiteWAL,
    pe: PolicyEngine,
    estrategia: EstrategiaMissao,
    tmp_dir: Path,
    *,
    aprovar: bool,
) -> MotorMissaoFSM:
    """Usa o fluxo legítimo da FSM (`plano_arquivo` + `PRE_FLIGHT_POLICY` + `aprovar_estrategia`)."""
    fsm = MotorMissaoFSM(db_gateway=gw, policy_engine=pe)
    sha = calcular_sha256_estrategia(estrategia)
    if aprovar:
        arq = tmp_dir / f"plano_{fsm.missao_id}.json"
        arq.write_text(json.dumps(estrategia.to_dict(), ensure_ascii=False), encoding="utf-8")
        fsm.aprovar_plano_arquivo_verificado(arq, sha)
        return fsm

    fsm.estrategia = estrategia
    fsm.versao_estrategia = estrategia.versao
    fsm.estrategia_sha256_atual = sha
    fsm.transitar_para(EstadoMissaoFSM.INTERPRETACAO_LLM, "preparo_teste")
    fsm.transitar_para(EstadoMissaoFSM.PLANEJAMENTO_ESTRATEGIA, "preparo_teste")
    fsm.transitar_para(EstadoMissaoFSM.PRE_FLIGHT_POLICY, "preparo_teste")
    fsm.executar_preflight_policy()
    return fsm


def _contar_threads_colonia() -> int:
    return sum(
        1
        for th in threading.enumerate()
        if th.is_alive() and (th.name.startswith("HivemindSpore-") or th.name == "HivemindColoniaActor")
    )


class TestADR049DespachoSporesConsolidacao(unittest.TestCase):
    """Suíte integral zero-mocks da Fase 3 — ADR-049."""

    def test_01_bloqueio_despacho_sem_aprovacao_ou_sha256_divergente(self) -> None:
        srv = _ServidorWebRealMissao()
        try:
            with tempfile.TemporaryDirectory(prefix="hm_adr049_blk_") as td:
                td_p = Path(td)
                dir_sondas = _criar_sonda_prometheus_dir(td_p)
                gw = GerenciadorSQLiteWAL(str(td_p / "blk.db"))
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_adr049_blk",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    portas=[srv.porta],
                    ferramentas=["web_sonda", "validador_ofensivo"],
                    prioridade=10,
                )
                try:
                    est = _construir_estrategia_web_2_ondas(srv.porta, dir_sondas=dir_sondas)
                    desp = DespachanteSporesMissao(policy_engine=pe)

                    # 1) Missão ainda em REVISAO_OPERADOR (não aprovada) -> bloqueio imediato, 0 HTTP requests
                    fsm_nao_aprov = _preparar_fsm_em_revisao_ou_aprovada(gw, pe, est, td_p, aprovar=False)
                    self.assertEqual(fsm_nao_aprov.estado, EstadoMissaoFSM.REVISAO_OPERADOR)
                    with self.assertRaises(ErroAprovacaoEstrategia):
                        desp.despachar(fsm_nao_aprov)
                    self.assertEqual(srv.total_requisicoes(), 0)

                    # 2) Missão aprovada mas estratégia adulterada pós-aprovação (SHA-256 divergente) -> 0 HTTP requests
                    fsm_adult = _preparar_fsm_em_revisao_ou_aprovada(gw, pe, est, td_p, aprovar=True)
                    assert fsm_adult.estrategia is not None
                    t0_adult = replace(fsm_adult.estrategia.tarefas[0], porta=srv.porta + 1)
                    fsm_adult.estrategia = replace(
                        fsm_adult.estrategia,
                        tarefas=(t0_adult,) + fsm_adult.estrategia.tarefas[1:],
                    )
                    with self.assertRaises(ErroAprovacaoEstrategia):
                        desp.despachar(fsm_adult)
                    self.assertEqual(srv.total_requisicoes(), 0)
                finally:
                    gw.fechar()
        finally:
            srv.fechar()

    def test_02_execucao_em_ondas_respeitando_depende_de_e_propagacao_evidencias(self) -> None:
        srv = _ServidorWebRealMissao()
        try:
            with tempfile.TemporaryDirectory(prefix="hm_adr049_ondas_") as td:
                td_p = Path(td)
                dir_sondas = _criar_sonda_prometheus_dir(td_p)
                gw = GerenciadorSQLiteWAL(str(td_p / "ondas.db"))
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_web_ondas",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    portas=[srv.porta],
                    ferramentas=["web_sonda", "validador_ofensivo"],
                    prioridade=10,
                )
                pe.criar_regra(
                    nome="allow_cli_uname",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["local"],
                    portas=[],
                    ferramentas=["uname"],
                    prioridade=11,
                )
                try:
                    est = _construir_estrategia_web_2_ondas(
                        srv.porta, dir_sondas=dir_sondas, incluir_cli_onda1=True, max_spores=2
                    )
                    fsm = _preparar_fsm_em_revisao_ou_aprovada(gw, pe, est, td_p, aprovar=True)

                    eventos: List[Dict[str, Any]] = []
                    desp = DespachanteSporesMissao(policy_engine=pe)
                    res_desp = desp.despachar(fsm, callback_evento=eventos.append)

                    self.assertFalse(res_desp.abortada)
                    self.assertEqual(res_desp.ondas_executadas, 2)
                    self.assertEqual(len(res_desp.resultados_tarefas), 3)

                    por_id = {r.tarefa_id: r for r in res_desp.resultados_tarefas}
                    self.assertEqual(por_id["T01"].status_execucao, STATUS_TAREFA_CONCLUIDA)
                    self.assertEqual(por_id["T02"].status_execucao, STATUS_TAREFA_CONCLUIDA)
                    self.assertEqual(por_id["T03"].status_execucao, STATUS_TAREFA_CONCLUIDA)
                    # Confirma execução via SporeChassis real (DNA gerado)
                    self.assertTrue(bool(por_id["T01"].spore_dna))
                    self.assertTrue(bool(por_id["T02"].spore_dna))
                    self.assertTrue(bool(por_id["T03"].spore_dna))

                    # Ordem estrita de ondas: T01 conclui antes de onda 1 iniciar
                    idx_t01_fim = next(
                        i for i, e in enumerate(eventos) if e.get("tipo") == "tarefa_concluida" and e.get("tarefa_id") == "T01"
                    )
                    idx_onda1 = next(
                        i for i, e in enumerate(eventos) if e.get("tipo") == "onda_iniciada" and e.get("onda") == 1
                    )
                    self.assertLess(idx_t01_fim, idx_onda1)

                    # Propagação tipada de evidências da Onda 0 -> Onda 1
                    self.assertIn("/metrics", por_id["T01"].rotas_descobertas)
                    self.assertIn("rotas_descobertas", por_id["T02"].contexto_propagado_chaves)
                    self.assertIn("upstream_resumos", por_id["T02"].contexto_propagado_chaves)

                    # Prova SHA-256 real confirmada em /metrics
                    self.assertGreaterEqual(len(res_desp.provas_confirmadas), 1)
                    pv0 = res_desp.provas_confirmadas[0]
                    self.assertTrue(pv0.verificada)
                    self.assertEqual(len(pv0.evidencia_sha256), 64)
                    self.assertEqual(pv0.endpoint_ou_sonda, "/metrics")

                    # Persistência atualizada em missao_tarefas_spores
                    rows_db = gw.listar_tarefas_spores_missao(fsm.missao_id, versao_estrategia=1)
                    self.assertEqual(len(rows_db), 3)
                    self.assertTrue(all(r["status_execucao"] == STATUS_TAREFA_CONCLUIDA for r in rows_db))
                finally:
                    gw.fechar()
        finally:
            srv.fechar()

    def test_03_revalidacao_fail_closed_em_runtime_apos_revogacao_pos_preflight(self) -> None:
        srv = _ServidorWebRealMissao()
        try:
            with tempfile.TemporaryDirectory(prefix="hm_adr049_rt_") as td:
                td_p = Path(td)
                dir_sondas = _criar_sonda_prometheus_dir(td_p)
                gw = GerenciadorSQLiteWAL(str(td_p / "rt.db"))
                pe = PolicyEngine(gw)
                regra_id = pe.criar_regra(
                    nome="allow_temporario_preflight",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    portas=[srv.porta],
                    ferramentas=["web_sonda", "validador_ofensivo"],
                    prioridade=10,
                )
                # Regra sentinela fora de escopo mantém default-deny ativo após revogação
                pe.criar_regra(
                    nome="allow_sentinela_outro_alvo",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["192.0.2.99"],
                    portas=[8443],
                    ferramentas=["nmap"],
                    prioridade=100,
                )
                try:
                    est = _construir_estrategia_web_2_ondas(srv.porta, dir_sondas=dir_sondas)
                    # Pre-Flight + aprovação acontecem enquanto a regra ainda está ativa
                    fsm = _preparar_fsm_em_revisao_ou_aprovada(gw, pe, est, td_p, aprovar=True)

                    # Operador revoga a regra entre a revisão e o despacho!
                    pe.editar_regra(regra_id.id, ativa=False)

                    desp = DespachanteSporesMissao(policy_engine=pe)
                    res_desp = desp.despachar(fsm)

                    # ZERO requisições HTTP atingem o servidor alvo
                    self.assertEqual(srv.total_requisicoes(), 0)
                    por_id = {r.tarefa_id: r for r in res_desp.resultados_tarefas}
                    self.assertEqual(por_id["T01"].status_execucao, STATUS_TAREFA_BLOQUEADA_POLITICA)
                    self.assertFalse(por_id["T01"].permitido_politica)
                    self.assertIn("FORA_DO_ESCOPO_ALLOW_ATIVO", por_id["T01"].motivo_politica)
                    # Dependente T02 não executa pois T01 foi bloqueada
                    self.assertEqual(por_id["T02"].status_execucao, STATUS_TAREFA_DEPENDENCIA_NAO_ATENDIDA)
                    self.assertEqual(len(res_desp.bloqueios_politica), 1)

                    # Auditoria registrada em policy_audit_log
                    acoes = gw.executar_leitura(
                        lambda conn: [str(r[0]) for r in conn.execute("SELECT acao FROM policy_audit_log").fetchall()]
                    )
                    self.assertIn("MISSAO_SPORE_RUNTIME_BLOQUEADO", acoes)
                finally:
                    gw.fechar()
        finally:
            srv.fechar()

    def test_04_aborto_cooperativo_sem_vazamento_threads_nem_resourcewarning(self) -> None:
        srv = _ServidorWebRealMissao(atraso_s=0.35)
        threads_antes = _contar_threads_colonia()
        try:
            with tempfile.TemporaryDirectory(prefix="hm_adr049_abort_") as td:
                td_p = Path(td)
                dir_sondas = _criar_sonda_prometheus_dir(td_p)
                gw = GerenciadorSQLiteWAL(str(td_p / "abort.db"))
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_abort",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    portas=[srv.porta],
                    ferramentas=["web_sonda", "validador_ofensivo"],
                    prioridade=10,
                )
                try:
                    est = _construir_estrategia_web_2_ondas(srv.porta, dir_sondas=dir_sondas)
                    fsm = _preparar_fsm_em_revisao_ou_aprovada(gw, pe, est, td_p, aprovar=True)

                    stop_ev = threading.Event()
                    timer_abort = threading.Timer(0.18, stop_ev.set)
                    timer_abort.start()
                    try:
                        desp = DespachanteSporesMissao(policy_engine=pe)
                        res_desp = desp.despachar(fsm, stop_event=stop_ev)
                    finally:
                        timer_abort.cancel()
                        timer_abort.join(timeout=2.0)

                    self.assertTrue(res_desp.abortada)
                    por_id = {r.tarefa_id: r for r in res_desp.resultados_tarefas}
                    self.assertEqual(por_id["T02"].status_execucao, STATUS_TAREFA_ABORTADA)

                    cons = ConsolidadorMissao().consolidar(
                        fsm,
                        res_desp,
                        conclusao_proposta_llm="Alvo limpo, nenhuma vulnerabilidade encontrada.",
                    )
                    self.assertEqual(cons.estado_final_fsm, EstadoMissaoFSM.ABORTADA.value)
                    self.assertEqual(cons.status_consolidado, "ABORTADA")
                    self.assertTrue(cons.foi_reconciliada_anti_contradicao)
                    self.assertIn("interrompida cooperativamente", cons.conclusao_final.lower())
                finally:
                    gw.fechar()
        finally:
            srv.fechar()

        # Confirma ausência de vazamento de threads da Colônia Viva
        self.assertLessEqual(_contar_threads_colonia(), threads_antes)

    def test_05_consolidacao_guarda_anti_contradicao_ml_deduplicado_e_15_colunas_dossie(self) -> None:
        db_orig = RAIZ_PROJETO / "hivemind.db"
        self.assertTrue(db_orig.is_file())
        srv = _ServidorWebRealMissao()
        try:
            with tempfile.TemporaryDirectory(prefix="hm_adr049_cons_") as td:
                td_p = Path(td)
                dir_sondas = _criar_sonda_prometheus_dir(td_p)
                db_copia = str(td_p / "hivemind_cons_adr049.db")

                # Cópia isolada de hivemind.db para validar 15 colunas reais sem mutar o repo
                con_src = sqlite3.connect(f"file:{db_orig}?mode=ro", uri=True)
                con_dst = sqlite3.connect(db_copia)
                try:
                    con_src.backup(con_dst)
                finally:
                    con_dst.close()
                    con_src.close()

                gw = GerenciadorSQLiteWAL(db_copia)
                try:
                    pe = PolicyEngine(gw)
                    pe.criar_regra(
                        nome="allow_cons_adr049",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=["127.0.0.1"],
                        portas=[srv.porta],
                        ferramentas=["web_sonda", "validador_ofensivo"],
                        prioridade=10,
                    )

                    class _PortadorTriadeReal:
                        def __init__(self, gateway: GerenciadorSQLiteWAL) -> None:
                            self.db_gateway = gateway
                            self.yuki = type("_YukiWrap", (), {"ml_taticas": MotorMLTaticasYuki(db_gateway=gateway)})()
                            self.nythral = type(
                                "_NythralWrap", (), {"ml_ferramentas": MotorMLFerramentasNythral(db_gateway=gateway)}
                            )()
                            self.murphy = MotorMLOpsecMurphy(db_gateway=gateway)

                    coord_ml = CoordenadorTriadeML(_PortadorTriadeReal(gw))
                    est = _construir_estrategia_web_2_ondas(srv.porta, dir_sondas=dir_sondas)
                    fsm = _preparar_fsm_em_revisao_ou_aprovada(gw, pe, est, td_p, aprovar=True)
                    desp = DespachanteSporesMissao(policy_engine=pe)
                    res_desp = desp.despachar(fsm)
                    self.assertGreaterEqual(len(res_desp.provas_confirmadas), 1)

                    # 1) Guarda anti-contradição: negação por categoria e falso cenário limpo sob bloqueios
                    contra_cat, mot_cat = detectar_contradicao_conclusao_missao(
                        "O servidor nao possui exposicao de metrics prometheus.",
                        provas_confirmadas=res_desp.provas_confirmadas,
                    )
                    self.assertTrue(contra_cat)
                    self.assertIn("negacao_categoria_confirmada", mot_cat)

                    texto_blk, reconc_blk, mot_blk = reconciliar_conclusao_com_evidencias_missao(
                        "Alvo completamente limpo e sem vulnerabilidades.",
                        provas_confirmadas=(),
                        bloqueios_politica=[{"tarefa_id": "T01", "motivo": "FORA_DO_ESCOPO"}],
                    )
                    self.assertTrue(reconc_blk)
                    self.assertEqual(mot_blk, "falso_cenario_limpo_com_bloqueios_ou_falhas")
                    self.assertIn("PolicyEngine", texto_blk)

                    # 2) Consolidação completa com conclusão contraditória proposta + ML deduplicado + dossiê 15 cols
                    consolidador = ConsolidadorMissao(coordenador_ml=coord_ml)
                    res_cons = consolidador.consolidar(
                        fsm,
                        res_desp,
                        conclusao_proposta_llm="Nenhuma vulnerabilidade encontrada; o alvo esta limpo.",
                        salvar_dossie=True,
                    )
                    self.assertEqual(res_cons.estado_final_fsm, EstadoMissaoFSM.CONCLUIDA.value)
                    self.assertEqual(res_cons.status_consolidado, "PROVAS_CONFIRMADAS")
                    self.assertTrue(res_cons.foi_reconciliada_anti_contradicao)
                    self.assertEqual(res_cons.motivo_reconciliacao, "negacao_global_com_provas_confirmadas")
                    self.assertIn(res_desp.provas_confirmadas[0].evidencia_sha256[:12], res_cons.conclusao_final)
                    self.assertGreater(res_cons.risco_estimado, 0.0)
                    self.assertGreaterEqual(res_cons.feedback_ml_registrado, 1)
                    self.assertIsNotNone(res_cons.dossie_id)

                    # Deduplicação ML: segunda chamada sobre o mesmo despacho não re-treina duplicado
                    self.assertEqual(consolidador._registrar_feedback_ml_deduplicado(res_desp), 0)

                    # 3) Schema intacto: exatamente 15 colunas em dossie_servidores_alvo e 31 tabelas (29 + 2)
                    def _checar_schema(conn: sqlite3.Connection) -> Tuple[str, int, int]:
                        integ = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
                        n_tabs = len(conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall())
                        n_cols = len(conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall())
                        return integ, n_tabs, n_cols

                    integ, n_tabs, n_cols = gw.executar_leitura(_checar_schema)
                    self.assertEqual(integ, "ok")
                    self.assertEqual(n_tabs, 31)
                    self.assertEqual(n_cols, 15)
                finally:
                    gw.fechar()
        finally:
            srv.fechar()

    def test_06_despacho_url_com_porta_explicita_em_ondas_sem_duplicar_porta(self) -> None:
        srv = _ServidorWebRealMissao()
        try:
            with tempfile.TemporaryDirectory(prefix="hm_adr049_urlport_") as td:
                td_p = Path(td)
                dir_sondas = _criar_sonda_prometheus_dir(td_p)
                gw = GerenciadorSQLiteWAL(str(td_p / "urlport.db"))
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="allow_web_urlport",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["127.0.0.1"],
                    portas=[srv.porta],
                    ferramentas=["web_sonda", "validador_ofensivo"],
                    prioridade=10,
                )
                try:
                    # Onda 0 traz URL com porta explícita e porta divergente (80);
                    # Onda 1 traz URL com porta explícita e porta=None.
                    est = validar_esquema_estrategia_bruta(
                        {
                            "postura": "RED",
                            "racional_estrategico": "Despachar tarefas web com URL de porta explicita.",
                            "orcamento_global": {
                                "max_spores": 2,
                                "max_ondas": 3,
                                "timeout_total_s": 60.0,
                                "max_tarefas": 4,
                            },
                            "objetivos": [
                                {
                                    "objetivo_id": "OBJ1",
                                    "descricao": "Validar superficie e exposicao via URL com porta explicita.",
                                    "prioridade": 1,
                                    "criterio_sucesso": "Prova SHA-256 confirmada na porta real.",
                                }
                            ],
                            "tarefas": [
                                {
                                    "tarefa_id": "T01",
                                    "objetivo_id": "OBJ1",
                                    "casta_spore": CastaSporeMissao.SPORE_WEB_SUPERFICIE.value,
                                    "hipotese": "Mapear rotas em URL com porta explicita.",
                                    "alvo_recurso": f"http://127.0.0.1:{srv.porta}",
                                    "porta": 80,
                                    "ferramenta_ou_modo": "web_sonda",
                                    "parametros": {"modo_web": "rapida", "rotas_extras": ["/metrics"]},
                                    "depende_de": [],
                                    "orcamento": {"timeout_s": 10.0, "max_passos": 2},
                                    "criterio_evidencia": "Descoberta de /metrics.",
                                },
                                {
                                    "tarefa_id": "T02",
                                    "objetivo_id": "OBJ1",
                                    "casta_spore": CastaSporeMissao.SPORE_WEB_VALIDACAO.value,
                                    "hipotese": "Validar /metrics usando URL com porta explicita.",
                                    "alvo_recurso": f"http://127.0.0.1:{srv.porta}/metrics",
                                    "porta": None,
                                    "ferramenta_ou_modo": "validador_ofensivo",
                                    "parametros": {"declarativo": True, "diretorio_sondas": str(dir_sondas)},
                                    "depende_de": ["T01"],
                                    "orcamento": {"timeout_s": 12.0, "max_passos": 3},
                                    "criterio_evidencia": "Prova criptografica SHA-256 em /metrics.",
                                },
                            ],
                        }
                    )
                    self.assertEqual(est.tarefas[0].porta, srv.porta)
                    self.assertEqual(est.tarefas[1].porta, srv.porta)

                    fsm = _preparar_fsm_em_revisao_ou_aprovada(gw, pe, est, td_p, aprovar=True)
                    desp = DespachanteSporesMissao(policy_engine=pe)
                    res_desp = desp.despachar(fsm)

                    self.assertFalse(res_desp.abortada)
                    por_id = {r.tarefa_id: r for r in res_desp.resultados_tarefas}
                    self.assertEqual(por_id["T01"].status_execucao, STATUS_TAREFA_CONCLUIDA)
                    self.assertEqual(por_id["T02"].status_execucao, STATUS_TAREFA_CONCLUIDA)
                    self.assertEqual(por_id["T01"].porta, srv.porta)
                    self.assertEqual(por_id["T02"].porta, srv.porta)
                    self.assertNotIn(f":{srv.porta}:{srv.porta}", por_id["T01"].resumo_redigido)
                    self.assertNotIn(f":{srv.porta}:{srv.porta}", por_id["T02"].resumo_redigido)
                    self.assertGreaterEqual(len(res_desp.provas_confirmadas), 1)
                    self.assertEqual(res_desp.provas_confirmadas[0].alvo, "127.0.0.1")
                    self.assertEqual(res_desp.provas_confirmadas[0].porta, srv.porta)
                    # QuadroEvidenciasMissao indexa pela chave canônica 127.0.0.1:<porta> sem duplicar :porta
                    rotas_mapa = res_desp.snapshot_quadro.get("rotas_web_por_alvo") or {}
                    self.assertIn(f"127.0.0.1:{srv.porta}", rotas_mapa)
                    self.assertIn("/metrics", rotas_mapa[f"127.0.0.1:{srv.porta}"])
                    self.assertIn("rotas_descobertas", por_id["T02"].contexto_propagado_chaves)
                finally:
                    gw.fechar()
        finally:
            srv.fechar()


if __name__ == "__main__":
    unittest.main()
