"""
Suíte TDD Zero-Mocks da ADR-040 (Etapa 1) — `ProbeRunner` Estritamente Fail-Closed.

Valida, sobre servidor HTTP real em loopback (`ThreadingHTTPServer`) e `PolicyEngine` real
em SQLite WAL (100% stdlib, zero mocks/stubs/monkeypatches):
1. `ProbeRunner(policy_engine=None)` (e `ProbeRunner()` padrão) bloqueia execução de sonda
   individual (simples, multi-step e com placeholder não resolvido) e métodos internos,
   registrando `MOTIVO_POLICY_ENGINE_AUSENTE` com ZERO requisições HTTP no servidor real.
2. `ProbeRunner(policy_engine=None)` bloqueia `executar_catalogo` (com e sem `specs`, e com
   `exigir_diferenca_soft404=True`) abortando antes de calibragem Soft-404 ou I/O de catálogo,
   e `ValidadorControlado(policy_engine=None)` no fluxo declarativo também gera ZERO HTTP.
3. Com `PolicyEngine` real autorizando estritamente o loopback alvo (`127.0.0.1` + porta
   específica + `validador_ofensivo`, sem wildcards), o `ProbeRunner` executa normalmente,
   preserva o isolamento de sessão e cookies entre sondas (`clonar_limpa()`), mantém redação
   OPSEC (Regra 4) e bloqueia portas/IPs fora do escopo autorizado (`FORA_DO_ESCOPO_ALLOW_ATIVO`).
4. Edge cases de endurecimento: ausência de flags públicas de bypass, mutação em runtime
   (`runner.policy_engine = None`), falha real do PDP SQLite (fail-closed com erro de avaliação),
   objeto sem `.avaliar`, `DespachanteCirurgico(policy_engine=None)` e `rate_limit_por_min=1`
   em sonda multi-step (sem consumo duplo de cota na etapa 1 e bloqueio antes da etapa 2).
"""

from __future__ import annotations

import contextlib
import http.server
import inspect
import json
import os
from pathlib import Path
import tempfile
import threading
from typing import Any, Dict, Iterator, List, Optional
import unittest

from Core.despachante_cirurgico import ClassificacaoIntencaoCirurgica, DespachanteCirurgico
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.validacao_controlada import (
    DIRETORIO_SONDAS_PADRAO,
    MOTIVO_ERRO_AVALIACAO_POLITICA,
    MOTIVO_POLICY_ENGINE_AUSENTE,
    EspecificacaoSondaDeclarativa,
    ProbeRunner,
    SessaoHTTPVerificacao,
    ValidadorControlado,
    formatar_resumo_validacao,
    validar_esquema_sonda_declarativa,
)


class _ServidorLoopbackAuditavelADR040:
    """Servidor HTTP local real em 127.0.0.1 registrando integralmente toda requisição recebida."""

    def __init__(self) -> None:
        self.cookie_secreto = "sid_adr040_segredo_98765"
        self.requisicoes: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._srv: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.porta: int = 0

        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return None

            def _responder(
                self,
                status: int,
                ctype: str,
                body: bytes,
                extra_headers: Optional[List[tuple[str, str]]] = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for hk, hv in extra_headers or ():
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                rota = self.path.split("?", 1)[0]
                cookie_hdr = str(self.headers.get("Cookie", "") or "")
                with outer._lock:
                    outer.requisicoes.append(
                        {
                            "metodo": "GET",
                            "path": self.path,
                            "rota": rota,
                            "cookie": cookie_hdr,
                        }
                    )

                if rota == "/metrics":
                    body = b"# HELP adr040_up Status\n# TYPE adr040_up gauge\nadr040_up 1\n"
                    self._responder(200, "text/plain; charset=utf-8", body)
                    return

                if rota == "/api/public":
                    body = json.dumps({"status": "ok", "service": "adr040-lab"}).encode("utf-8")
                    self._responder(200, "application/json", body)
                    return

                if rota == "/api/set-cookie":
                    body = json.dumps({"session_started": True}).encode("utf-8")
                    self._responder(
                        200,
                        "application/json",
                        body,
                        extra_headers=[
                            ("Set-Cookie", f"hm_adr040={outer.cookie_secreto}; Path=/; HttpOnly")
                        ],
                    )
                    return

                if rota == "/api/check-auth":
                    if f"hm_adr040={outer.cookie_secreto}" in cookie_hdr:
                        body = json.dumps({"authenticated": True, "scope": "loopback"}).encode("utf-8")
                        self._responder(200, "application/json", body)
                        return
                    body = json.dumps({"authenticated": False}).encode("utf-8")
                    self._responder(401, "application/json", body)
                    return

                if rota == "/api/echo-cookie":
                    body = json.dumps(
                        {
                            "status": "isolated",
                            "has_cookie": bool(cookie_hdr.strip()),
                        }
                    ).encode("utf-8")
                    self._responder(200, "application/json", body)
                    return

                if rota == "/api/item/1":
                    body = json.dumps({"id": 1, "owner": "alpha", "payload": "record-alpha"}).encode("utf-8")
                    self._responder(200, "application/json", body)
                    return

                if rota == "/api/item/2":
                    body = json.dumps({"id": 2, "owner": "beta", "payload": "record-beta-diferente"}).encode("utf-8")
                    self._responder(200, "application/json", body)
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

    def __enter__(self) -> "_ServidorLoopbackAuditavelADR040":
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
    ferramenta: str = "validador_ofensivo",
    rate_limit_por_min: int = 0,
) -> Iterator[PolicyEngine]:
    """Cria PolicyEngine real em SQLite WAL autorizando estritamente o alvo/porta/ferramenta."""
    with tempfile.TemporaryDirectory() as tmpdir:
        gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "policy_adr040.db"))
        try:
            pe = PolicyEngine(gw)
            pe.criar_regra(
                nome=f"allow_loopback_adr040_{int(porta)}",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=(alvo,),
                portas=(int(porta),),
                ferramentas=(ferramenta,),
                rate_limit_por_min=int(rate_limit_por_min),
            )
            yield pe
        finally:
            gw.fechar()


def _spec_valida(payload: Dict[str, Any]) -> EspecificacaoSondaDeclarativa:
    spec, errs = validar_esquema_sonda_declarativa(payload)
    if errs or spec is None:
        raise AssertionError(f"Spec de teste inválida: {errs}")
    return spec


class TestADR040ProbeRunnerFailClosed(unittest.TestCase):
    """Testes de regressão zero-mocks da ADR-040 (Etapa 1: ProbeRunner estritamente Fail-Closed)."""

    def test_01_sem_policy_engine_bloqueia_sonda_individual_simples_multistep_e_internos_com_zero_http(self) -> None:
        spec_simples = _spec_valida(
            {
                "id": "adr040_api_publica",
                "descricao": "Valida endpoint JSON publico em loopback.",
                "categoria_evidencia": "POC_VALIDADA",
                "vetor": "api_publica_adr040",
                "metodo": "GET",
                "path_template": "/api/public",
                "criterios": {
                    "status_esperado": [200],
                    "content_type_esperado": "application/json",
                    "regex_corpo": '"adr040-lab"',
                    "exigir_diferenca_soft404": True,
                },
            }
        )
        spec_multistep = _spec_valida(
            {
                "id": "adr040_multistep_cookie",
                "descricao": "Fluxo multi-step com etapa opcional e cookie.",
                "categoria_evidencia": "IMPACTO_CONFIRMADO",
                "vetor": "sessao_cookie_adr040",
                "manter_cookies": True,
                "etapas": [
                    {
                        "nome": "iniciar_cookie",
                        "metodo": "GET",
                        "path_template": "/api/set-cookie",
                        "opcional": True,
                        "continuar_ao_falhar": True,
                        "criterios": {"status_esperado": [200], "exigir_diferenca_soft404": False},
                        "gerar_prova": False,
                    },
                    {
                        "nome": "verificar_auth",
                        "metodo": "GET",
                        "path_template": "/api/check-auth",
                        "criterios": {
                            "status_esperado": [200],
                            "content_type_esperado": "application/json",
                            "regex_corpo": '"authenticated"\\s*:\\s*true',
                            "exigir_diferenca_soft404": False,
                        },
                        "gerar_prova": True,
                    },
                ],
            }
        )
        spec_placeholder_vazio = _spec_valida(
            {
                "id": "adr040_placeholder_sem_contexto",
                "descricao": "Placeholder dinamico que nao deve mascarar bloqueio fail-closed.",
                "categoria_evidencia": "POC_VALIDADA",
                "vetor": "placeholder_adr040",
                "metodo": "GET",
                "path_template": "{api_endpoint}",
                "criterios": {
                    "status_esperado": [200],
                    "content_type_esperado": "application/json",
                    "exigir_diferenca_soft404": False,
                },
            }
        )

        with _ServidorLoopbackAuditavelADR040() as srv:
            for runner in (ProbeRunner(), ProbeRunner(policy_engine=None)):
                perm, mot, _ = runner._avaliar_politica("127.0.0.1", srv.porta)
                self.assertFalse(perm)
                self.assertEqual(mot, MOTIVO_POLICY_ENGINE_AUSENTE)

                # 1) Sonda individual simples
                tr_s: List[Dict[str, Any]] = []
                pvs_s, reqs_s, _, errs_s = runner.executar_sonda(
                    spec_simples, "127.0.0.1", srv.porta, trace_execucoes=tr_s
                )
                self.assertEqual(pvs_s, ())
                self.assertEqual(reqs_s, 0)
                self.assertEqual(len(errs_s), 1)
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, errs_s[0])
                self.assertEqual(len(tr_s), 1)
                self.assertEqual(tr_s[0]["motivo"], "politica_negada")
                self.assertEqual(tr_s[0]["motivo_politica"], MOTIVO_POLICY_ENGINE_AUSENTE)
                self.assertEqual(tr_s[0]["status_http"], 0)

                # 2) Sonda individual multi-step (mesmo com opcional=True / continuar_ao_falhar=True)
                tr_ms: List[Dict[str, Any]] = []
                pvs_ms, reqs_ms, _, errs_ms = runner.executar_sonda(
                    spec_multistep, "127.0.0.1", srv.porta, trace_execucoes=tr_ms
                )
                self.assertEqual(pvs_ms, ())
                self.assertEqual(reqs_ms, 0)
                self.assertEqual(len(errs_ms), 1)
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, errs_ms[0])
                self.assertEqual(tr_ms[0]["motivo_politica"], MOTIVO_POLICY_ENGINE_AUSENTE)

                # 3) Sonda com placeholder sem contexto ainda falha por política (antes de expandir caminhos)
                pvs_ph, reqs_ph, _, errs_ph = runner.executar_sonda(
                    spec_placeholder_vazio, "127.0.0.1", srv.porta
                )
                self.assertEqual(pvs_ph, ())
                self.assertEqual(reqs_ph, 0)
                self.assertEqual(len(errs_ph), 1)
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, errs_ph[0])

                # 4) Invocação direta dos métodos internos também é fail-closed
                sess_dir = SessaoHTTPVerificacao()
                pvs_int, reqs_int, _, errs_int = runner._executar_sonda_multistep(
                    spec_multistep,
                    "127.0.0.1",
                    srv.porta,
                    usar_tls=False,
                    pausa=0.0,
                    contexto_alvo=None,
                    sess=sess_dir,
                    baseline_soft404=None,
                )
                self.assertEqual(pvs_int, ())
                self.assertEqual(reqs_int, 0)
                self.assertTrue(any(MOTIVO_POLICY_ENGINE_AUSENTE in e for e in errs_int))

                erros_et: List[str] = []
                sinais_et: Dict[str, Any] = {
                    "http_429": 0,
                    "http_403": 0,
                    "waf_detectado": False,
                    "armadilha_detectada": False,
                }
                ok_et, pv_et, reqs_et, _ = runner._executar_etapa_unica(
                    spec_id=spec_simples.id,
                    spec_desc=spec_simples.descricao,
                    categoria_evidencia=spec_simples.categoria_evidencia,
                    vetor=spec_simples.vetor,
                    metodo="GET",
                    caminho_tpl="/api/public",
                    headers_raw=(),
                    body_json_raw=None,
                    status_esperado=(200,),
                    content_type_esperado="application/json",
                    regex_corpo="",
                    headers_esperados_presentes=(),
                    headers_esperados_ausentes=(),
                    cookie_sem_flags=(),
                    exigir_diferenca_soft404=False,
                    comparar_com_path="",
                    diff_esperado="DIFERENTE",
                    regras_extracao=(),
                    alvo="127.0.0.1",
                    porta=srv.porta,
                    usar_tls=False,
                    pausa=0.0,
                    contexto_alvo=None,
                    sess=sess_dir,
                    baseline_soft404=None,
                    sinais_tot=sinais_et,
                    erros=erros_et,
                    reqs_previos=0,
                    gerar_prova=True,
                )
                self.assertFalse(ok_et)
                self.assertIsNone(pv_et)
                self.assertEqual(reqs_et, 0)
                self.assertTrue(any(MOTIVO_POLICY_ENGINE_AUSENTE in e for e in erros_et))

            self.assertEqual(
                srv.total_requisicoes(),
                0,
                f"Fail-closed violado: servidor recebeu requisições HTTP inesperadas: {srv.snapshot_requisicoes()}",
            )

    def test_02_sem_policy_engine_bloqueia_catalogo_soft404_e_validador_declarativo_com_zero_http(self) -> None:
        spec_soft404 = _spec_valida(
            {
                "id": "adr040_com_soft404",
                "descricao": "Sonda com soft404 habilitado para garantir aborto antes da calibragem.",
                "categoria_evidencia": "POC_VALIDADA",
                "vetor": "api_publica_adr040",
                "metodo": "GET",
                "path_template": "/api/public",
                "criterios": {
                    "status_esperado": [200],
                    "content_type_esperado": "application/json",
                    "exigir_diferenca_soft404": True,
                },
            }
        )

        with _ServidorLoopbackAuditavelADR040() as srv:
            runner = ProbeRunner(policy_engine=None, diretorio_sondas=DIRETORIO_SONDAS_PADRAO)

            # 1) Catálogo explícito com exigir_diferenca_soft404=True -> aborta antes de calibrar Soft-404
            res_specs = runner.executar_catalogo("127.0.0.1", srv.porta, specs=(spec_soft404,))
            self.assertFalse(res_specs.permitido_politica)
            self.assertEqual(res_specs.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
            self.assertEqual(res_specs.requisicoes_realizadas, 0)
            self.assertEqual(res_specs.total_provas_verificadas, 0)
            self.assertEqual(res_specs.sondas_executadas, 0)
            resumo_blq = formatar_resumo_validacao(res_specs)
            self.assertIn("[VALIDACAO-BLOQUEADA]", resumo_blq)
            self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, resumo_blq)

            # 2) Catálogo padrão do disco (specs=None)
            res_padrao = runner.executar_catalogo(
                "127.0.0.1",
                srv.porta,
                contexto_alvo={"rotas_descobertas": ["/metrics", "/api/public"]},
            )
            self.assertFalse(res_padrao.permitido_politica)
            self.assertEqual(res_padrao.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
            self.assertEqual(res_padrao.requisicoes_realizadas, 0)
            self.assertEqual(res_padrao.total_provas_verificadas, 0)

            # 3) ValidadorControlado sem PolicyEngine no fluxo declarativo também não vaza Soft-404 nem probes
            val = ValidadorControlado(policy_engine=None, timeout_padrao_s=3.0)
            res_val = val.executar_verificacao(
                "127.0.0.1",
                srv.porta,
                rota_status="",
                rota_config_js="",
                contexto_dossie={"rotas_descobertas": ["/metrics", "/api/public"]},
                executar_sondas_declarativas=True,
                diretorio_sondas=DIRETORIO_SONDAS_PADRAO,
            )
            self.assertFalse(res_val.permitido_politica)
            self.assertEqual(res_val.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
            self.assertEqual(res_val.requisicoes_realizadas, 0)
            self.assertEqual(res_val.total_provas_verificadas, 0)

            self.assertEqual(
                srv.total_requisicoes(),
                0,
                f"Catálogo/Soft-404 vazou requisições HTTP sem PolicyEngine: {srv.snapshot_requisicoes()}",
            )

    def test_03_policy_engine_real_loopback_executa_preservando_isolamento_sessao_e_cookies(self) -> None:
        spec_cookie_chain = _spec_valida(
            {
                "id": "adr040_cadeia_cookie",
                "descricao": "Obtem Set-Cookie na etapa 1 e valida persistencia na etapa 2 da mesma sonda.",
                "categoria_evidencia": "IMPACTO_CONFIRMADO",
                "vetor": "sessao_cookie_chain",
                "manter_cookies": True,
                "etapas": [
                    {
                        "nome": "obter_cookie",
                        "metodo": "GET",
                        "path_template": "/api/set-cookie",
                        "criterios": {"status_esperado": [200], "exigir_diferenca_soft404": False},
                        "gerar_prova": False,
                    },
                    {
                        "nome": "validar_cookie",
                        "metodo": "GET",
                        "path_template": "/api/check-auth",
                        "criterios": {
                            "status_esperado": [200],
                            "content_type_esperado": "application/json",
                            "regex_corpo": '"authenticated"\\s*:\\s*true',
                            "exigir_diferenca_soft404": False,
                        },
                        "gerar_prova": True,
                    },
                ],
            }
        )
        spec_vizinha = _spec_valida(
            {
                "id": "adr040_vizinha_isolada",
                "descricao": "Segunda sonda no catalogo que NAO deve herdar cookies da sonda anterior.",
                "categoria_evidencia": "POC_VALIDADA",
                "vetor": "isolamento_sessao_adr040",
                "metodo": "GET",
                "path_template": "/api/echo-cookie",
                "criterios": {
                    "status_esperado": [200],
                    "content_type_esperado": "application/json",
                    "regex_corpo": '"has_cookie"\\s*:\\s*false',
                    "exigir_diferenca_soft404": False,
                },
            }
        )
        spec_diff = _spec_valida(
            {
                "id": "adr040_diff_itens",
                "descricao": "Valida Response Diff em sonda individual sob PolicyEngine estrito.",
                "categoria_evidencia": "POC_VALIDADA",
                "vetor": "diff_itens_adr040",
                "metodo": "GET",
                "path_template": "/api/item/1",
                "criterios": {
                    "status_esperado": [200],
                    "content_type_esperado": "application/json",
                    "comparar_com_path": "/api/item/2",
                    "diff_esperado": "DIFERENTE",
                    "exigir_diferenca_soft404": False,
                },
            }
        )

        with _ServidorLoopbackAuditavelADR040() as srv:
            with _policy_loopback_estrita(srv.porta) as pe:
                runner = ProbeRunner(policy_engine=pe, diretorio_sondas=DIRETORIO_SONDAS_PADRAO)
                trace_cat: List[Dict[str, Any]] = []
                res_cat = runner.executar_catalogo(
                    "127.0.0.1",
                    srv.porta,
                    specs=(spec_cookie_chain, spec_vizinha),
                    trace_execucoes=trace_cat,
                )
                self.assertTrue(res_cat.permitido_politica)
                self.assertEqual(res_cat.motivo_politica, f"PERMITIDO_POR_REGRA:allow_loopback_adr040_{srv.porta}")
                self.assertIn("adr040_cadeia_cookie", res_cat.sondas_aprovadas)
                self.assertIn("adr040_vizinha_isolada", res_cat.sondas_aprovadas)
                self.assertEqual(res_cat.total_provas_verificadas, 2)
                self.assertEqual(res_cat.requisicoes_realizadas, 3)

                reqs = srv.snapshot_requisicoes()
                reqs_auth = [r for r in reqs if r["rota"] == "/api/check-auth"]
                reqs_echo = [r for r in reqs if r["rota"] == "/api/echo-cookie"]
                self.assertEqual(len(reqs_auth), 1)
                self.assertIn(srv.cookie_secreto, reqs_auth[0]["cookie"])
                self.assertEqual(len(reqs_echo), 1)
                self.assertNotIn(srv.cookie_secreto, reqs_echo[0]["cookie"])
                self.assertEqual(reqs_echo[0]["cookie"], "")

                # Regra 4 OPSEC: cookie secreto nunca vaza em provas nem traces
                dump_all = json.dumps({"res": res_cat.to_dict(), "trace": trace_cat}, ensure_ascii=False)
                self.assertNotIn(srv.cookie_secreto, dump_all)

                # Sonda individual com comparar_com_path sob a mesma PolicyEngine estrita
                pvs_diff, reqs_diff, _, errs_diff = runner.executar_sonda(spec_diff, "127.0.0.1", srv.porta)
                self.assertEqual(errs_diff, ())
                self.assertEqual(reqs_diff, 2)
                self.assertEqual(len(pvs_diff), 1)
                self.assertTrue(pvs_diff[0].verificada)

                # Alvo fora do escopo ALLOW estrito (outra porta ou outro IP) é negado com 0 requisições
                porta_outra = srv.porta - 1 if srv.porta > 1025 else srv.porta + 1
                res_porta_fora = runner.executar_catalogo("127.0.0.1", porta_outra, specs=(spec_vizinha,))
                self.assertFalse(res_porta_fora.permitido_politica)
                self.assertEqual(res_porta_fora.motivo_politica, "FORA_DO_ESCOPO_ALLOW_ATIVO")
                self.assertEqual(res_porta_fora.requisicoes_realizadas, 0)

                res_ip_fora = runner.executar_catalogo("127.0.0.2", srv.porta, specs=(spec_vizinha,))
                self.assertFalse(res_ip_fora.permitido_politica)
                self.assertEqual(res_ip_fora.motivo_politica, "FORA_DO_ESCOPO_ALLOW_ATIVO")
                self.assertEqual(res_ip_fora.requisicoes_realizadas, 0)

    def test_04_edge_cases_sem_bypass_mutacao_runtime_falha_pdp_despachante_e_rate_limit(self) -> None:
        # 1) Nenhuma flag pública de bypass existe em ProbeRunner
        nomes_proibidos = (
            "permitir_sem_policy",
            "allow_without_policy",
            "bypass_policy",
            "ignorar_politica",
            "sem_politica",
            "skip_policy",
            "disable_policy",
        )
        for metodo in (ProbeRunner.__init__, ProbeRunner.executar_sonda, ProbeRunner.executar_catalogo):
            params = set(inspect.signature(metodo).parameters.keys())
            for proibido in nomes_proibidos:
                self.assertNotIn(proibido, params, f"Flag de bypass proibida em {metodo.__qualname__}: {proibido}")

        spec_pub = _spec_valida(
            {
                "id": "adr040_pub_edge",
                "descricao": "Verifica /api/public.",
                "categoria_evidencia": "POC_VALIDADA",
                "vetor": "api_publica_edge",
                "metodo": "GET",
                "path_template": "/api/public",
                "criterios": {
                    "status_esperado": [200],
                    "content_type_esperado": "application/json",
                    "exigir_diferenca_soft404": False,
                },
            }
        )
        spec_duas_etapas = _spec_valida(
            {
                "id": "adr040_duas_etapas_rl",
                "descricao": "Duas etapas para validar rate_limit_por_min=1 sem desperdicio de cota.",
                "categoria_evidencia": "POC_VALIDADA",
                "vetor": "rate_limit_multistep",
                "etapas": [
                    {
                        "nome": "etapa_1",
                        "metodo": "GET",
                        "path_template": "/api/public",
                        "criterios": {"status_esperado": [200], "exigir_diferenca_soft404": False},
                        "gerar_prova": False,
                    },
                    {
                        "nome": "etapa_2",
                        "metodo": "GET",
                        "path_template": "/metrics",
                        "criterios": {
                            "status_esperado": [200],
                            "content_type_esperado": "text/plain",
                            "regex_corpo": "adr040_up",
                            "exigir_diferenca_soft404": False,
                        },
                        "gerar_prova": True,
                    },
                ],
            }
        )

        with _ServidorLoopbackAuditavelADR040() as srv:
            # 2) Mutação em runtime: policy_engine -> None bloqueia imediatamente com 0 HTTP
            with _policy_loopback_estrita(srv.porta) as pe:
                runner = ProbeRunner(policy_engine=pe)
                runner.policy_engine = None
                res_mut = runner.executar_catalogo("127.0.0.1", srv.porta, specs=(spec_pub,))
                self.assertFalse(res_mut.permitido_politica)
                self.assertEqual(res_mut.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
                self.assertEqual(res_mut.requisicoes_realizadas, 0)

            # 3) Objeto sem método .avaliar -> fail-closed com 0 HTTP
            runner_inv = ProbeRunner(policy_engine=object())
            res_inv = runner_inv.executar_catalogo("127.0.0.1", srv.porta, specs=(spec_pub,))
            self.assertFalse(res_inv.permitido_politica)
            self.assertEqual(res_inv.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
            self.assertEqual(res_inv.requisicoes_realizadas, 0)

            # 4) Falha real do banco SQLite no PDP (conexão :memory: fechada -> sqlite3.ProgrammingError)
            gw_mem = GerenciadorSQLiteWAL(":memory:")
            pe_mem = PolicyEngine(gw_mem)
            pe_mem.criar_regra(
                nome="allow_mem",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=("127.0.0.1",),
                portas=(srv.porta,),
                ferramentas=("validador_ofensivo",),
            )
            gw_mem.fechar()
            runner_err = ProbeRunner(policy_engine=pe_mem)
            res_err = runner_err.executar_catalogo("127.0.0.1", srv.porta, specs=(spec_pub,))
            self.assertFalse(res_err.permitido_politica)
            self.assertTrue(
                res_err.motivo_politica.startswith(f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:"),
                f"Motivo inesperado em falha real do PDP: {res_err.motivo_politica}",
            )
            self.assertEqual(res_err.requisicoes_realizadas, 0)

            # 5) DespachanteCirurgico sem PolicyEngine -> _executar_sonda_pontual bloqueia com 0 HTTP
            with tempfile.TemporaryDirectory() as tmpdir:
                desp = DespachanteCirurgico(
                    db_path=os.path.join(tmpdir, "inexistente.db"),
                    policy_engine=None,
                    diretorio_sondas=DIRETORIO_SONDAS_PADRAO,
                )
                classif = ClassificacaoIntencaoCirurgica(
                    intencao="EXECUTAR_SONDA_PONTUAL",
                    alvo=f"127.0.0.1:{srv.porta}",
                    porta=srv.porta,
                    rota_alvo="/api/public",
                    confianca=0.95,
                )
                res_desp = desp._executar_sonda_pontual(classif, f"teste /api/public em 127.0.0.1:{srv.porta}")
                self.assertTrue(res_desp.bloqueado_politica)
                self.assertFalse(res_desp.sucesso)
                self.assertEqual(res_desp.dados.get("motivo"), MOTIVO_POLICY_ENGINE_AUSENTE)

            # Até aqui, ZERO requisições HTTP podem ter atingido o servidor real!
            self.assertEqual(
                srv.total_requisicoes(),
                0,
                f"Edge cases fail-closed vazaram HTTP: {srv.snapshot_requisicoes()}",
            )

            # 6) Rate limit real (1/min): etapa 1 executa (1 HTTP), etapa 2 é bloqueada antes de ir à rede
            with _policy_loopback_estrita(srv.porta, rate_limit_por_min=1) as pe_rl:
                runner_rl = ProbeRunner(policy_engine=pe_rl)
                tr_rl: List[Dict[str, Any]] = []
                pvs_rl, reqs_rl, _, errs_rl = runner_rl.executar_sonda(
                    spec_duas_etapas,
                    "127.0.0.1",
                    srv.porta,
                    trace_execucoes=tr_rl,
                )
                self.assertEqual(pvs_rl, ())
                self.assertEqual(reqs_rl, 1)
                self.assertEqual(srv.total_requisicoes(), 1)
                self.assertEqual(srv.snapshot_requisicoes()[0]["rota"], "/api/public")
                self.assertTrue(any("RATE_LIMIT_EXCEDIDO" in e for e in errs_rl))
                self.assertTrue(
                    any(
                        t.get("motivo") == "politica_negada"
                        and "RATE_LIMIT_EXCEDIDO" in str(t.get("motivo_politica", ""))
                        for t in tr_rl
                    )
                )


if __name__ == "__main__":
    unittest.main()
