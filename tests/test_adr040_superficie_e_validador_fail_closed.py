"""
Suíte TDD Zero-Mocks da ADR-040 (Etapa 2) — `ValidadorControlado` e `analise_web_superficie` Fail-Closed.

Valida, sobre servidor HTTP real em loopback (`ThreadingHTTPServer` em `127.0.0.1`) e
`PolicyEngine` real em SQLite WAL (100% stdlib, zero mocks/stubs/monkeypatches):
1. `ValidadorControlado()` / `ValidadorControlado(policy_engine=None)` bloqueia `consultar_rota`
   e `executar_verificacao` (inclusive fluxo Lab N5 com canary e fluxo declarativo) com
   `MOTIVO_POLICY_ENGINE_AUSENTE` e ZERO requisições HTTP recebidas pelo servidor;
2. `analisar_superficie_web_alvo(..., policy_engine=None)`, `calibrar_baseline_soft404(..., policy_engine=None)`,
   `ProcessadorSoberanoMotherMind._calibrar_ffuf_soft404_pre_exec(..., policy_engine=None)` e
   `DespachanteCirurgico(policy_engine=None)._executar_inspecao_web_js(...)` bloqueiam com
   `MOTIVO_POLICY_ENGINE_AUSENTE` e ZERO requisições HTTP;
3. Edge cases: ausência de flags públicas de bypass (`inspect.signature`), falha real do PDP
   SQLite (`ProgrammingError`), objeto sem `.avaliar`, mutação em runtime (`val.policy_engine = None`)
   e porta booleana (`True`/`False`) — todos fail-closed com ZERO requisições HTTP;
4. Execução normal sob `PolicyEngine` real autorizando estritamente `127.0.0.1:<porta>` e
   ferramenta específica (sem wildcards), bloqueio de outra porta/IP/ferramenta com auditoria
   em `policy_audit_log`, e respeito exato a `rate_limit_por_min` sem consumo duplo em pré-cheques.
"""

from __future__ import annotations

import contextlib
import http.server
import inspect
import json
import os
import sqlite3
import tempfile
import threading
from typing import Any, Dict, Iterator, List, Optional, Tuple
import unittest

from Core.analise_web_superficie import (
    MODO_WEB_BLOQUEADO,
    MODO_WEB_COMPLETA,
    MODO_WEB_RAPIDA,
    MOTIVO_ERRO_AVALIACAO_POLITICA as MOTIVO_ERRO_WEB,
    MOTIVO_POLICY_ENGINE_AUSENTE as MOTIVO_AUSENTE_WEB,
    _avaliar_politica_web,
    _requisicao_http_bruta,
    analisar_superficie_web_alvo,
    calibrar_baseline_soft404,
    normalizar_alvo_web,
)
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.despachante_cirurgico import ClassificacaoIntencaoCirurgica, DespachanteCirurgico
from Core.policy_engine import (
    MOTIVO_ERRO_AVALIACAO_POLITICA,
    MOTIVO_POLICY_ENGINE_AUSENTE,
    EfeitoPolitica,
    PolicyEngine,
)
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import (
    DIRETORIO_SONDAS_PADRAO,
    MOTIVO_ERRO_AVALIACAO_POLITICA as MOTIVO_ERRO_VAL,
    MOTIVO_POLICY_ENGINE_AUSENTE as MOTIVO_AUSENTE_VAL,
    ValidadorControlado,
    calcular_sha256_texto,
)


class _ServidorLoopbackAuditavelEtapa2:
    """Servidor HTTP local real em 127.0.0.1 expondo canary Lab N5 + rotas web e auditando toda requisição."""

    def __init__(self, *, modo_spa_soft404: bool = False) -> None:
        self.canary_real = "HM-N5-CANARY-0123456789abcdef01234567"
        self.token_diag = "diag_tok_adr040_etapa2_ok"
        self.modo_spa_soft404 = bool(modo_spa_soft404)
        self.spa_shell = b"<!doctype html><html><head><title>SPA ADR040</title></head><body><app-root></app-root></body></html>"
        self.requisicoes: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._srv: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.porta: int = 0

        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def _responder(self, status: int, ctype: str, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                rota = self.path.split("?", 1)[0]
                with outer._lock:
                    outer.requisicoes.append(
                        {
                            "metodo": "GET",
                            "path": self.path,
                            "rota": rota,
                            "host_header": str(self.headers.get("Host", "") or ""),
                        }
                    )

                if rota == "/":
                    html = (
                        '<!doctype html><html><head><title>Lab ADR040 Etapa 2</title></head>'
                        '<body><a href="/robots.txt">robots</a><script src="/static/app.js"></script></body></html>'
                    ).encode("utf-8")
                    self._responder(200, "text/html; charset=utf-8", html)
                    return

                if rota == "/robots.txt":
                    self._responder(200, "text/plain; charset=utf-8", b"User-agent: *\nDisallow: /api/diag/status\n")
                    return

                if rota == "/api/diag/status":
                    body = json.dumps({"status": "healthy", "lab": "adr040-etapa2"}).encode("utf-8")
                    self._responder(200, "application/json", body)
                    return

                if rota == "/static/app.js":
                    js = (
                        f"const service_token = '{outer.token_diag}';\n"
                        "const DIAG_HEADER = 'X-Lab-Diag-Token';\n"
                        "async function runDiag() { "
                        "return fetch('/api/diag/fetch?target=http://127.0.0.1:19095/vault', "
                        "{ headers: { 'X-Lab-Diag-Token': service_token } }); }\n"
                    ).encode("utf-8")
                    self._responder(200, "application/javascript; charset=utf-8", js)
                    return

                if rota == "/api/diag/fetch":
                    tok = str(self.headers.get("X-Lab-Diag-Token", "") or "")
                    if tok == outer.token_diag:
                        body = json.dumps({"ok": True, "canary": outer.canary_real}).encode("utf-8")
                        self._responder(200, "application/json", body)
                        return
                    self._responder(401, "application/json", b'{"error":"unauthorized"}')
                    return

                if outer.modo_spa_soft404:
                    self._responder(200, "text/html; charset=utf-8", outer.spa_shell)
                    return

                self._responder(404, "application/json", b'{"error":"not_found"}')

        self._handler_cls = _Handler

    def total_requisicoes(self) -> int:
        with self._lock:
            return len(self.requisicoes)

    def snapshot_requisicoes(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self.requisicoes]

    def limpar_requisicoes(self) -> None:
        with self._lock:
            self.requisicoes.clear()

    def __enter__(self) -> "_ServidorLoopbackAuditavelEtapa2":
        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self._handler_cls)
        self.porta = int(self._srv.server_address[1])
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


@contextlib.contextmanager
def _policy_loopback_estrita(
    porta: int,
    *,
    alvo: str = "127.0.0.1",
    ferramentas: Tuple[str, ...] = ("validador_ofensivo",),
    rate_limit_por_min: int = 0,
) -> Iterator[Tuple[PolicyEngine, GerenciadorSQLiteWAL]]:
    """Cria PolicyEngine real em SQLite WAL autorizando estritamente alvo, porta e ferramenta."""
    with tempfile.TemporaryDirectory() as tmpdir:
        gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "policy_adr040_etapa2.db"))
        try:
            pe = PolicyEngine(gw)
            pe.criar_regra(
                nome=f"allow_strict_{'_'.join(ferramentas)}_{int(porta)}",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=(alvo,),
                portas=(int(porta),),
                ferramentas=ferramentas,
                rate_limit_por_min=int(rate_limit_por_min),
            )
            yield pe, gw
        finally:
            gw.fechar()


class TestADR040SuperficieEValidadorFailClosed(unittest.TestCase):
    """Testes de regressão zero-mocks da ADR-040 Etapa 2 (ValidadorControlado + analise_web_superficie)."""

    def test_01_validador_controlado_sem_policy_engine_bloqueia_todas_rotas_com_zero_http(self) -> None:
        # Confirma coerência de constantes compartilhadas (fonte única em Core/policy_engine.py)
        self.assertEqual(MOTIVO_AUSENTE_VAL, MOTIVO_POLICY_ENGINE_AUSENTE)
        self.assertEqual(MOTIVO_ERRO_VAL, MOTIVO_ERRO_AVALIACAO_POLITICA)
        self.assertEqual(MOTIVO_AUSENTE_WEB, MOTIVO_POLICY_ENGINE_AUSENTE)
        self.assertEqual(MOTIVO_ERRO_WEB, MOTIVO_ERRO_AVALIACAO_POLITICA)

        js_previo = (
            "const service_token = 'diag_tok_adr040_etapa2_ok';\n"
            "const DIAG_HEADER = 'X-Lab-Diag-Token';\n"
            "fetch('/api/diag/fetch?target=http://127.0.0.1:19095/vault');\n"
        )
        with _ServidorLoopbackAuditavelEtapa2() as srv:
            for val in (ValidadorControlado(), ValidadorControlado(policy_engine=None)):
                perm, mot, _ = val._avaliar_politica("127.0.0.1", srv.porta)
                self.assertFalse(perm)
                self.assertEqual(mot, MOTIVO_POLICY_ENGINE_AUSENTE)

                # 1) consultar_rota bloqueia sem abrir conexão HTTP
                res_rota = val.consultar_rota("127.0.0.1", srv.porta, "/api/diag/status")
                self.assertFalse(res_rota.permitido_politica)
                self.assertEqual(res_rota.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
                self.assertEqual(res_rota.requisicoes_realizadas, 0)
                self.assertEqual(res_rota.total_provas_verificadas, 0)

                # 2) executar_verificacao completo (Lab N5 + declarativo) bloqueia com 0 HTTP
                res_ver = val.executar_verificacao(
                    "127.0.0.1",
                    srv.porta,
                    rota_status="/api/diag/status",
                    rota_config_js="/static/app.js",
                    executar_sondas_declarativas=True,
                    diretorio_sondas=DIRETORIO_SONDAS_PADRAO,
                )
                self.assertFalse(res_ver.permitido_politica)
                self.assertEqual(res_ver.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
                self.assertEqual(res_ver.requisicoes_realizadas, 0)
                self.assertEqual(res_ver.total_provas_verificadas, 0)

                # 3) executar_verificacao mesmo com texto_js_previo (evitando rota_status/rota_config_js) bloqueia
                res_js = val.executar_verificacao(
                    "127.0.0.1",
                    srv.porta,
                    rota_status="",
                    rota_config_js="",
                    texto_js_previo=js_previo,
                    executar_sondas_declarativas=False,
                )
                self.assertFalse(res_js.permitido_politica)
                self.assertEqual(res_js.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
                self.assertEqual(res_js.requisicoes_realizadas, 0)

            self.assertEqual(
                srv.total_requisicoes(),
                0,
                f"ValidadorControlado sem PolicyEngine vazou HTTP: {srv.snapshot_requisicoes()}",
            )

    def test_02_analise_web_superficie_sem_policy_engine_bloqueia_crawl_soft404_e_despachante_com_zero_http(self) -> None:
        with _ServidorLoopbackAuditavelEtapa2(modo_spa_soft404=True) as srv:
            # 1) analisar_superficie_web_alvo em RAPIDA e COMPLETA (omitindo e passando policy_engine=None)
            for modo in (MODO_WEB_RAPIDA, MODO_WEB_COMPLETA):
                res_w = analisar_superficie_web_alvo(
                    "127.0.0.1",
                    porta=srv.porta,
                    modo_web=modo,
                    policy_engine=None,
                    escopo_pinado=frozenset({"127.0.0.1"}),
                    timeout_s=2.0,
                )
                self.assertTrue(res_w.bloqueado_por_politica)
                self.assertEqual(res_w.modo_execucao, MODO_WEB_BLOQUEADO)
                self.assertEqual(res_w.motivo_bloqueio, MOTIVO_POLICY_ENGINE_AUSENTE)
                self.assertEqual(res_w.rotas_testadas, 0)
                self.assertTrue(
                    any(
                        "[WEB-BLOQUEADO-POLITICA]" in a and MOTIVO_POLICY_ENGINE_AUSENTE in a
                        for a in res_w.achados_web
                    )
                )

            res_default = analisar_superficie_web_alvo("127.0.0.1", porta=srv.porta, modo_web=MODO_WEB_RAPIDA)
            self.assertTrue(res_default.bloqueado_por_politica)
            self.assertEqual(res_default.motivo_bloqueio, MOTIVO_POLICY_ENGINE_AUSENTE)
            self.assertEqual(res_default.rotas_testadas, 0)

            # 2) calibrar_baseline_soft404 sem PolicyEngine -> ativo=False e 0 HTTP
            base_blq = calibrar_baseline_soft404("127.0.0.1", srv.porta, usar_tls=False, timeout_s=2.0)
            self.assertFalse(base_blq.ativo)

            # 3) _calibrar_ffuf_soft404_pre_exec sem PolicyEngine -> não envia sondas e não injeta -fs
            argv_ffuf = ("ffuf", "-u", f"http://127.0.0.1:{srv.porta}/FUZZ", "-w", "wl.txt")
            argv_out, tam_out, nota_out = ProcessadorSoberanoMotherMind._calibrar_ffuf_soft404_pre_exec(argv_ffuf)
            self.assertEqual(argv_out, argv_ffuf)
            self.assertIsNone(tam_out)
            self.assertEqual(nota_out, "")

            # 4) DespachanteCirurgico(policy_engine=None)._executar_inspecao_web_js -> bloqueado com 0 HTTP
            with tempfile.TemporaryDirectory() as tmpdir:
                desp = DespachanteCirurgico(
                    db_path=os.path.join(tmpdir, "inexistente.db"),
                    policy_engine=None,
                )
                classif = ClassificacaoIntencaoCirurgica(
                    intencao="INSPECIONAR_WEB_JS",
                    alvo=f"127.0.0.1:{srv.porta}",
                    porta=srv.porta,
                    filtro="auth",
                    confianca=0.95,
                )
                res_desp = desp._executar_inspecao_web_js(classif, f"baixe o JS de 127.0.0.1:{srv.porta}")
                self.assertTrue(res_desp.bloqueado_politica)
                self.assertFalse(res_desp.sucesso)
                self.assertEqual(res_desp.dados.get("motivo"), MOTIVO_POLICY_ENGINE_AUSENTE)

            self.assertEqual(
                srv.total_requisicoes(),
                0,
                f"analise_web_superficie sem PolicyEngine vazou HTTP: {srv.snapshot_requisicoes()}",
            )

    def test_03_edge_cases_sem_bypass_falha_pdp_objeto_invalido_mutacao_e_porta_booleana(self) -> None:
        # 1) Nenhuma flag pública de bypass existe nas assinaturas
        nomes_proibidos = (
            "permitir_sem_policy",
            "allow_without_policy",
            "bypass_policy",
            "ignorar_politica",
            "sem_politica",
            "skip_policy",
            "disable_policy",
        )
        for fn in (
            ValidadorControlado.__init__,
            ValidadorControlado.consultar_rota,
            ValidadorControlado.executar_verificacao,
            analisar_superficie_web_alvo,
            calibrar_baseline_soft404,
            _avaliar_politica_web,
        ):
            params = set(inspect.signature(fn).parameters.keys())
            for proibido in nomes_proibidos:
                self.assertNotIn(proibido, params, f"Flag de bypass proibida em {fn.__qualname__}: {proibido}")

        with _ServidorLoopbackAuditavelEtapa2(modo_spa_soft404=True) as srv:
            # 2) Falha real do PDP SQLite (:memory: fechado -> sqlite3.ProgrammingError)
            gw_mem = GerenciadorSQLiteWAL(":memory:")
            pe_mem = PolicyEngine(gw_mem)
            pe_mem.criar_regra(
                nome="allow_mem_etapa2",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=("127.0.0.1",),
                portas=(srv.porta,),
                ferramentas=("validador_ofensivo", "web_sonda"),
            )
            gw_mem.fechar()

            val_err = ValidadorControlado(policy_engine=pe_mem)
            r_val_err = val_err.consultar_rota("127.0.0.1", srv.porta, "/api/diag/status")
            self.assertFalse(r_val_err.permitido_politica)
            self.assertTrue(r_val_err.motivo_politica.startswith(f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:"))
            self.assertEqual(r_val_err.requisicoes_realizadas, 0)

            r_ver_err = val_err.executar_verificacao("127.0.0.1", srv.porta)
            self.assertFalse(r_ver_err.permitido_politica)
            self.assertTrue(r_ver_err.motivo_politica.startswith(f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:"))
            self.assertEqual(r_ver_err.requisicoes_realizadas, 0)

            r_web_err = analisar_superficie_web_alvo(
                "127.0.0.1",
                porta=srv.porta,
                modo_web=MODO_WEB_RAPIDA,
                policy_engine=pe_mem,
            )
            self.assertTrue(r_web_err.bloqueado_por_politica)
            self.assertEqual(r_web_err.modo_execucao, MODO_WEB_BLOQUEADO)
            self.assertTrue(r_web_err.motivo_bloqueio.startswith(f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:"))
            self.assertIn("fail-closed", r_web_err.motivo_bloqueio.lower())
            self.assertEqual(r_web_err.rotas_testadas, 0)

            b_err = calibrar_baseline_soft404("127.0.0.1", srv.porta, policy_engine=pe_mem)
            self.assertFalse(b_err.ativo)

            # 3) Objeto inválido sem método .avaliar
            val_inv = ValidadorControlado(policy_engine=object())
            r_val_inv = val_inv.consultar_rota("127.0.0.1", srv.porta, "/api/diag/status")
            self.assertFalse(r_val_inv.permitido_politica)
            self.assertEqual(r_val_inv.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
            self.assertEqual(r_val_inv.requisicoes_realizadas, 0)

            r_web_inv = analisar_superficie_web_alvo(
                "127.0.0.1",
                porta=srv.porta,
                modo_web=MODO_WEB_RAPIDA,
                policy_engine=object(),
            )
            self.assertTrue(r_web_inv.bloqueado_por_politica)
            self.assertEqual(r_web_inv.motivo_bloqueio, MOTIVO_POLICY_ENGINE_AUSENTE)
            self.assertEqual(r_web_inv.rotas_testadas, 0)

            # 4) Mutação em runtime para None + porta booleana (True/False) com PolicyEngine real ativo
            with _policy_loopback_estrita(
                srv.porta,
                ferramentas=("validador_ofensivo", "web_sonda"),
            ) as (pe_ok, _):
                val_mut = ValidadorControlado(policy_engine=pe_ok)
                val_mut.policy_engine = None
                r_mut = val_mut.executar_verificacao("127.0.0.1", srv.porta)
                self.assertFalse(r_mut.permitido_politica)
                self.assertEqual(r_mut.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
                self.assertEqual(r_mut.requisicoes_realizadas, 0)

                val_bool = ValidadorControlado(policy_engine=pe_ok)
                for porta_bool in (True, False):
                    rb_c = val_bool.consultar_rota("127.0.0.1", porta_bool, "/api/diag/status")  # type: ignore[arg-type]
                    self.assertFalse(rb_c.permitido_politica)
                    self.assertTrue(rb_c.motivo_politica.startswith(f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:"))
                    self.assertEqual(rb_c.requisicoes_realizadas, 0)

                    rb_v = val_bool.executar_verificacao("127.0.0.1", porta_bool)  # type: ignore[arg-type]
                    self.assertFalse(rb_v.permitido_politica)
                    self.assertTrue(rb_v.motivo_politica.startswith(f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:"))
                    self.assertEqual(rb_v.requisicoes_realizadas, 0)

                    rb_w = analisar_superficie_web_alvo(
                        "127.0.0.1",
                        porta=porta_bool,  # type: ignore[arg-type]
                        modo_web=MODO_WEB_RAPIDA,
                        policy_engine=pe_ok,
                    )
                    self.assertTrue(rb_w.bloqueado_por_politica)
                    self.assertTrue(rb_w.motivo_bloqueio.startswith(f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:"))
                    self.assertEqual(rb_w.rotas_testadas, 0)

                    rb_s404 = calibrar_baseline_soft404(
                        "127.0.0.1",
                        porta_bool,  # type: ignore[arg-type]
                        policy_engine=pe_ok,
                    )
                    self.assertFalse(rb_s404.ativo)

            self.assertEqual(
                srv.total_requisicoes(),
                0,
                f"Edge cases Etapa 2 vazaram requisições HTTP: {srv.snapshot_requisicoes()}",
            )

    def test_04_policy_engine_real_loopback_executa_audita_bloqueios_e_respeita_rate_limit(self) -> None:
        with _ServidorLoopbackAuditavelEtapa2(modo_spa_soft404=False) as srv:
            # 1) ValidadorControlado sob PolicyEngine estrito (apenas 127.0.0.1:<porta> + validador_ofensivo)
            with _policy_loopback_estrita(srv.porta, ferramentas=("validador_ofensivo",)) as (pe_val, gw_val):
                val = ValidadorControlado(policy_engine=pe_val, timeout_padrao_s=3.0)
                res_ok = val.executar_verificacao("127.0.0.1", srv.porta, executar_sondas_declarativas=False)
                self.assertTrue(res_ok.permitido_politica)
                self.assertEqual(res_ok.total_provas_verificadas, 1)
                self.assertEqual(res_ok.provas[0].canary_sha256, calcular_sha256_texto(srv.canary_real))

                res_c = val.consultar_rota("127.0.0.1", srv.porta, "/api/diag/status")
                self.assertTrue(res_c.permitido_politica)
                self.assertEqual(res_c.requisicoes_realizadas, 1)

                # Fora do escopo ALLOW (outra porta / outro IP) -> negado com 0 HTTP e auditado em policy_audit_log
                reqs_antes = srv.total_requisicoes()
                porta_outra = srv.porta - 1 if srv.porta > 1025 else srv.porta + 1
                res_pf = val.executar_verificacao("127.0.0.1", porta_outra)
                self.assertFalse(res_pf.permitido_politica)
                self.assertEqual(res_pf.motivo_politica, "FORA_DO_ESCOPO_ALLOW_ATIVO")
                self.assertEqual(res_pf.requisicoes_realizadas, 0)

                res_ip = val.consultar_rota("127.0.0.2", srv.porta, "/api/diag/status")
                self.assertFalse(res_ip.permitido_politica)
                self.assertEqual(res_ip.motivo_politica, "FORA_DO_ESCOPO_ALLOW_ATIVO")
                self.assertEqual(res_ip.requisicoes_realizadas, 0)
                self.assertEqual(srv.total_requisicoes(), reqs_antes)

                acoes_val = gw_val.executar_leitura(
                    lambda conn: [str(r[0]) for r in conn.execute("SELECT acao FROM policy_audit_log").fetchall()]
                )
                self.assertIn("VALIDACAO_CONTROLADA_BLOQUEADA", acoes_val)

                # Ferramenta errada: pe_val autoriza apenas validador_ofensivo -> analisar_superficie_web_alvo nega!
                res_web_neg = analisar_superficie_web_alvo(
                    "127.0.0.1",
                    porta=srv.porta,
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_val,
                )
                self.assertTrue(res_web_neg.bloqueado_por_politica)
                self.assertEqual(res_web_neg.motivo_bloqueio, "FORA_DO_ESCOPO_ALLOW_ATIVO")
                self.assertEqual(res_web_neg.rotas_testadas, 0)

            # 2) analisar_superficie_web_alvo sob PolicyEngine estrito (apenas 127.0.0.1:<porta> + web_sonda)
            srv.limpar_requisicoes()
            with _policy_loopback_estrita(srv.porta, ferramentas=("web_sonda",)) as (pe_web, gw_web):
                res_web = analisar_superficie_web_alvo(
                    "127.0.0.1",
                    porta=srv.porta,
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_web,
                    escopo_pinado=frozenset({"127.0.0.1"}),
                    timeout_s=2.0,
                )
                self.assertFalse(res_web.bloqueado_por_politica)
                self.assertEqual(res_web.modo_execucao, MODO_WEB_RAPIDA)
                caminhos = {r.caminho for r in res_web.rotas_descobertas}
                self.assertIn("/", caminhos)
                self.assertIn("/robots.txt", caminhos)
                self.assertIn("/static/app.js", res_web.scripts_js)

                # Outra porta e outro IP são bloqueados com 0 HTTP e auditados em policy_audit_log
                reqs_antes_w = srv.total_requisicoes()
                porta_outra_w = srv.porta - 1 if srv.porta > 1025 else srv.porta + 1
                res_w_pf = analisar_superficie_web_alvo(
                    "127.0.0.1",
                    porta=porta_outra_w,
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_web,
                )
                self.assertTrue(res_w_pf.bloqueado_por_politica)
                self.assertEqual(res_w_pf.motivo_bloqueio, "FORA_DO_ESCOPO_ALLOW_ATIVO")
                self.assertEqual(res_w_pf.rotas_testadas, 0)

                res_w_ip = analisar_superficie_web_alvo(
                    "127.0.0.2",
                    porta=srv.porta,
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_web,
                )
                self.assertTrue(res_w_ip.bloqueado_por_politica)
                self.assertEqual(res_w_ip.motivo_bloqueio, "FORA_DO_ESCOPO_ALLOW_ATIVO")
                self.assertEqual(res_w_ip.rotas_testadas, 0)
                self.assertEqual(srv.total_requisicoes(), reqs_antes_w)

                acoes_web = gw_web.executar_leitura(
                    lambda conn: [str(r[0]) for r in conn.execute("SELECT acao FROM policy_audit_log").fetchall()]
                )
                self.assertIn("WEB_SUPERFICIE_BLOQUEADA", acoes_web)

            # 3) Rate limit exato (sem consumo duplo em pré-cheques):
            # 3a) ValidadorControlado com rate_limit_por_min=1 -> 1ª req (/api/diag/status) roda, 2ª bloqueia
            srv.limpar_requisicoes()
            with _policy_loopback_estrita(
                srv.porta,
                ferramentas=("validador_ofensivo",),
                rate_limit_por_min=1,
            ) as (pe_rl_val, _):
                val_rl = ValidadorControlado(policy_engine=pe_rl_val, timeout_padrao_s=3.0)
                res_rl_val = val_rl.executar_verificacao(
                    "127.0.0.1",
                    srv.porta,
                    rota_status="/api/diag/status",
                    rota_config_js="/static/app.js",
                    executar_sondas_declarativas=False,
                )
                self.assertEqual(res_rl_val.requisicoes_realizadas, 1)
                self.assertEqual(srv.total_requisicoes(), 1)
                self.assertEqual(srv.snapshot_requisicoes()[0]["rota"], "/api/diag/status")
                self.assertTrue(any("RATE_LIMIT_EXCEDIDO" in e for e in res_rl_val.erros))

            # 3b) analisar_superficie_web_alvo com rate_limit_por_min=2 -> exatamente 2 rotas testadas
            srv.limpar_requisicoes()
            with _policy_loopback_estrita(
                srv.porta,
                ferramentas=("web_sonda",),
                rate_limit_por_min=2,
            ) as (pe_rl_web, _):
                res_rl_web = analisar_superficie_web_alvo(
                    "127.0.0.1",
                    porta=srv.porta,
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_rl_web,
                    escopo_pinado=frozenset({"127.0.0.1"}),
                    timeout_s=2.0,
                )
                self.assertFalse(res_rl_web.bloqueado_por_politica)
                self.assertEqual(res_rl_web.rotas_testadas, 2)
                self.assertEqual(srv.total_requisicoes(), 2)
                self.assertTrue(any("RATE_LIMIT" in e for e in res_rl_web.erros_nao_fatais))

    def test_05_normalizacao_url_porta_explicita_em_superficie_e_requisicao_bruta(self) -> None:
        # 1) Testes unitários diretos de normalizar_alvo_web (:8080, :8443, URL sem porta, host puro e host:porta)
        self.assertEqual(normalizar_alvo_web("http://127.0.0.1:8080", 80, usar_tls=False), ("127.0.0.1", 8080, False, "http"))
        self.assertEqual(normalizar_alvo_web("http://127.0.0.1:8080", 443, usar_tls=True), ("127.0.0.1", 8080, False, "http"))
        self.assertEqual(normalizar_alvo_web("http://127.0.0.1:8080", None, usar_tls=False), ("127.0.0.1", 8080, False, "http"))
        self.assertEqual(normalizar_alvo_web("https://127.0.0.1:8443", 80, usar_tls=False), ("127.0.0.1", 8443, True, "https"))
        self.assertEqual(normalizar_alvo_web("https://127.0.0.1:8443", 443, usar_tls=False), ("127.0.0.1", 8443, True, "https"))
        self.assertEqual(normalizar_alvo_web("https://127.0.0.1:8443", None, usar_tls=False), ("127.0.0.1", 8443, True, "https"))
        self.assertEqual(normalizar_alvo_web("http://127.0.0.1", None, usar_tls=False), ("127.0.0.1", 80, False, "http"))
        self.assertEqual(normalizar_alvo_web("https://127.0.0.1", None, usar_tls=False), ("127.0.0.1", 443, True, "https"))
        self.assertEqual(normalizar_alvo_web("http://127.0.0.1", 8080, usar_tls=False), ("127.0.0.1", 8080, False, "http"))
        self.assertEqual(normalizar_alvo_web("127.0.0.1", 8080, usar_tls=False), ("127.0.0.1", 8080, False, ""))
        self.assertEqual(normalizar_alvo_web("127.0.0.1:8080", 80, usar_tls=False), ("127.0.0.1", 8080, False, ""))

        with self.assertRaises(ValueError):
            normalizar_alvo_web("gopher://127.0.0.1:70", 80)
        with self.assertRaises(ValueError):
            normalizar_alvo_web("http://127.0.0.1:99999", 80)

        # 2) Execução real em loopback: _requisicao_http_bruta e analisar_superficie_web_alvo com URL + porta explícita
        with _ServidorLoopbackAuditavelEtapa2(modo_spa_soft404=False) as srv:
            host_esperado = f"127.0.0.1:{srv.porta}"

            # 2a) _requisicao_http_bruta com URL contendo :porta explícita e argumento porta divergente (80)
            st_url, _, corpo_url = _requisicao_http_bruta(
                f"http://127.0.0.1:{srv.porta}",
                80,
                "/",
                usar_tls=False,
                timeout_s=2.0,
            )
            self.assertEqual(st_url, 200)
            self.assertIn(b"Lab ADR040 Etapa 2", corpo_url)
            self.assertEqual(srv.snapshot_requisicoes()[-1]["host_header"], host_esperado)

            # 2b) _requisicao_http_bruta com host:porta sem esquema (não tenta resolver 127.0.0.1:porta via DNS)
            st_hp, _, _ = _requisicao_http_bruta(
                f"127.0.0.1:{srv.porta}",
                80,
                "/robots.txt",
                usar_tls=False,
                timeout_s=2.0,
            )
            self.assertEqual(st_hp, 200)
            self.assertEqual(srv.snapshot_requisicoes()[-1]["host_header"], host_esperado)

            # 2c) _requisicao_http_bruta com URL sem porta explícita + porta explícita no argumento
            st_sem, _, _ = _requisicao_http_bruta(
                "http://127.0.0.1",
                srv.porta,
                "/api/diag/status",
                usar_tls=False,
                timeout_s=2.0,
            )
            self.assertEqual(st_sem, 200)
            self.assertEqual(srv.snapshot_requisicoes()[-1]["host_header"], host_esperado)

            # 2d) analisar_superficie_web_alvo com host=http://127.0.0.1:<porta> e porta divergente=80 sob PolicyEngine estrito
            srv.limpar_requisicoes()
            with _policy_loopback_estrita(srv.porta, ferramentas=("web_sonda",)) as (pe_srv, _):
                res_url = analisar_superficie_web_alvo(
                    f"http://127.0.0.1:{srv.porta}",
                    porta=80,
                    usar_tls=True,  # esquema http:// na URL deve prevalecer
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_srv,
                    escopo_pinado=frozenset({"127.0.0.1"}),
                    timeout_s=2.0,
                )
                self.assertFalse(res_url.bloqueado_por_politica)
                self.assertEqual(res_url.alvo, "127.0.0.1")
                self.assertEqual(res_url.porta, srv.porta)
                self.assertFalse(res_url.usar_tls)
                caminhos_url = {r.caminho for r in res_url.rotas_descobertas}
                self.assertIn("/", caminhos_url)
                self.assertIn("/robots.txt", caminhos_url)
                self.assertGreater(srv.total_requisicoes(), 0)
                for req in srv.snapshot_requisicoes():
                    self.assertEqual(req["host_header"], host_esperado)
                    self.assertNotIn(f":{srv.porta}:{srv.porta}", req["host_header"])

                # Porta booleana continua fail-closed mesmo quando URL traz porta explícita
                reqs_antes_bool = srv.total_requisicoes()
                res_bool = analisar_superficie_web_alvo(
                    f"http://127.0.0.1:{srv.porta}",
                    porta=True,  # type: ignore[arg-type]
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_srv,
                )
                self.assertTrue(res_bool.bloqueado_por_politica)
                self.assertTrue(res_bool.motivo_bloqueio.startswith(f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:"))
                self.assertEqual(res_bool.rotas_testadas, 0)
                self.assertEqual(srv.total_requisicoes(), reqs_antes_bool)

            # 2e) Fail-closed: PolicyEngine que só libera porta 80 DEVE bloquear URL com :srv.porta e https://...:8443
            srv.limpar_requisicoes()
            with _policy_loopback_estrita(80, ferramentas=("web_sonda",)) as (pe_so_80, _):
                res_neg_srv = analisar_superficie_web_alvo(
                    f"http://127.0.0.1:{srv.porta}",
                    porta=80,
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_so_80,
                )
                self.assertTrue(res_neg_srv.bloqueado_por_politica)
                self.assertEqual(res_neg_srv.motivo_bloqueio, "FORA_DO_ESCOPO_ALLOW_ATIVO")
                self.assertEqual(res_neg_srv.alvo, "127.0.0.1")
                self.assertEqual(res_neg_srv.porta, srv.porta)
                self.assertFalse(res_neg_srv.usar_tls)
                self.assertEqual(res_neg_srv.rotas_testadas, 0)

                res_neg_8443 = analisar_superficie_web_alvo(
                    "https://127.0.0.1:8443",
                    porta=80,
                    usar_tls=False,
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_so_80,
                )
                self.assertTrue(res_neg_8443.bloqueado_por_politica)
                self.assertEqual(res_neg_8443.motivo_bloqueio, "FORA_DO_ESCOPO_ALLOW_ATIVO")
                self.assertEqual(res_neg_8443.alvo, "127.0.0.1")
                self.assertEqual(res_neg_8443.porta, 8443)
                self.assertTrue(res_neg_8443.usar_tls)
                self.assertEqual(res_neg_8443.rotas_testadas, 0)

                res_inv_url = analisar_superficie_web_alvo(
                    "http://127.0.0.1:99999",
                    porta=80,
                    modo_web=MODO_WEB_RAPIDA,
                    policy_engine=pe_so_80,
                )
                self.assertTrue(res_inv_url.bloqueado_por_politica)
                self.assertTrue(res_inv_url.motivo_bloqueio.startswith(f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:"))
                self.assertEqual(res_inv_url.rotas_testadas, 0)

                self.assertEqual(srv.total_requisicoes(), 0)


if __name__ == "__main__":
    unittest.main()
