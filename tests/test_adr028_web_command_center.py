"""
tests/test_adr028_web_command_center.py — Suíte Real Zero-Mocks do HIVEMIND Command Center (ADR-028).

Valida integralmente contra servidor HTTP/1.1 + SSE real em `127.0.0.1:0` e SQLite WAL temporário real:
- Hardening localhost (IPv4 loopback estrito, boot token -> cookie HttpOnly/SameSite=Strict, CSRF, Host/Origin, CSP);
- Anti-path-traversal em `/assets/` e `/api/logs/sessions/`;
- APIs read-only (`?mode=ro`): overview, dossiês, grafo, diff entre 2 dossiês, ML/Labs, CVE/Arsenal, Logs JSONL;
- Operações de escrita WAL: PolicyEngine CRUD completo, `colony_runtime_config`, importação CVE local,
  exportação Obsidian Markdown e rollback assinado de checkpoint;
- Modo `--somente-leitura` (bloqueio fail-closed de escritas mantendo leituras e banner tester);
- Stream SSE real (`/api/stream`), CLI `main.py web`, launcher `./hivemind-web` e auditoria anti-XSS (zero innerHTML).
"""

from __future__ import annotations

import http.client
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict, Optional, Tuple

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

from Core.analisador_servidor import (  # noqa: E402
    AchadoCorrelacao,
    DossieServidorAlvo,
    EndpointExterno,
    PosturaInternaSnapshot,
    ResultadoCorrelacao,
    SocketInterno,
    postura_indisponivel_padrao,
)
from Core.base_cve_offline import BaseCVEOffline  # noqa: E402
from Core.logger_operacional import LoggerOperacionalSessao  # noqa: E402
from Core.ml_blindagem import GerenciadorCheckpointsTriadeML  # noqa: E402
from Core.ml_murphy_opsec import MotorMLOpsecMurphy  # noqa: E402
from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral  # noqa: E402
from Core.ml_yuki_taticas import MotorMLTaticasYuki  # noqa: E402
from Core.policy_engine import PolicyEngine  # noqa: E402
from Core.sqlite_gateway import GerenciadorSQLiteWAL  # noqa: E402
from Core.web_command_center import (  # noqa: E402
    HivemindCommandCenterServer,
    criar_servidor_command_center,
    validar_host_loopback_estrito,
)
from mother import MotherMind  # noqa: E402


def _popular_banco_real_teste(db_path: str) -> Dict[str, int]:
    """Cria um SQLite WAL real com 2 dossiês, Tríade ML, checkpoint assinado, Base CVE e PolicyEngine."""
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        # Garante tabela dossie_servidores_alvo usando o mesmo schema do MotherMind
        with gw.transacao_escrita() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dossie_servidores_alvo (
                    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
                    alvo_canonico           TEXT    NOT NULL,
                    modo_interno            TEXT    NOT NULL DEFAULT 'INDISPONIVEL',
                    host_ssh                TEXT    NOT NULL DEFAULT '',
                    status_externo          TEXT    NOT NULL DEFAULT 'OK',
                    status_interno          TEXT    NOT NULL DEFAULT 'INDISPONIVEL',
                    superficie_externa_json TEXT    NOT NULL CHECK(json_valid(superficie_externa_json)),
                    postura_interna_json    TEXT    NOT NULL CHECK(json_valid(postura_interna_json)),
                    correlacao_json         TEXT    NOT NULL CHECK(json_valid(correlacao_json)),
                    sintese_llm             TEXT    NOT NULL DEFAULT '',
                    modelo_llm              TEXT    NOT NULL DEFAULT 'mothermind',
                    risco_score             REAL    NOT NULL DEFAULT 0.0,
                    paranoia_media          REAL    NOT NULL DEFAULT 0.0,
                    passos_executados       INTEGER NOT NULL DEFAULT 0,
                    criado_em               TEXT    NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS historico_llm_metricas (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp  TEXT NOT NULL,
                    modelo     TEXT NOT NULL,
                    load_ms    REAL DEFAULT 0,
                    prompt_tok INTEGER DEFAULT 0,
                    cached_tok INTEGER DEFAULT 0,
                    prompt_ms  REAL DEFAULT 0,
                    eval_tok   INTEGER DEFAULT 0,
                    eval_ms    REAL DEFAULT 0,
                    tok_s      REAL DEFAULT 0,
                    wall_ms    REAL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                INSERT INTO historico_llm_metricas
                (timestamp, modelo, prompt_tok, cached_tok, eval_tok, tok_s, wall_ms)
                VALUES ('2026-12-02 05:00:00', 'mothermind:latest', 1200, 960, 140, 18.5, 4200.0)
                """
            )

        _ = PolicyEngine(gw)
        base_cve = BaseCVEOffline(db_gateway=gw)
        yuki_ml = MotorMLTaticasYuki(db_gateway=gw)
        with gw.transacao_escrita() as conn:
            conn.execute(
                """
                INSERT INTO ml_yuki_experiencias (estado_json, tatica_id, tatica_anterior, recompensa, criado_em)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    json.dumps([0.0] * 14),
                    "recon_portas_inicial",
                    "INICIO",
                    0.85,
                    "2026-12-02 05:00:00",
                ),
            )
        nyth_ml = MotorMLFerramentasNythral(db_gateway=gw)
        murphy_ml = MotorMLOpsecMurphy(db_gateway=gw)
        ckpt_mgr = GerenciadorCheckpointsTriadeML(gw)
        ckpt_id = ckpt_mgr.criar_checkpoint(
            yuki_ml, nyth_ml, murphy_ml=murphy_ml, motivo="teste_adr028", nivel_lab=4
        )

        # Dossiê #1 (baseline mais simples)
        d1 = DossieServidorAlvo(
            id=None,
            alvo_canonico="127.0.0.13",
            modo_interno="EXTERNO_APENAS",
            host_ssh="",
            status_externo="OK",
            status_interno="INDISPONIVEL",
            superficie_externa=(
                EndpointExterno(
                    porta=8080,
                    proto="tcp",
                    estado_porta="open",
                    servico="http",
                    versao="nginx 1.18.0",
                    banner="Server: nginx/1.18.0",
                    rotas_web_descobertas=("/health",),
                ),
            ),
            postura_interna=postura_indisponivel_padrao(modo_coleta="EXTERNO_APENAS"),
            correlacao=ResultadoCorrelacao(
                expostos=(),
                loopback_ocultos=(),
                filtrados=(),
                nat_ou_efemeros=(),
                alertas_hardening=("HTTP sem HTTPS na porta 8080",),
                fatores_risco=(("http_claro", 0.25, "HTTP exposto sem TLS"),),
                risco_score=0.25,
            ),
            sintese_llm="Baseline inicial da bancada 127.0.0.13.",
            modelo_llm="mothermind:latest",
            risco_score=0.25,
            paranoia_media=0.05,
            passos_executados=3,
            criado_em="2026-12-02 04:00:00",
        )

        # Dossiê #2 (com fluxo JS profundo, token redigido, Redis loopback vulnerável e SSH)
        d2 = DossieServidorAlvo(
            id=None,
            alvo_canonico="127.0.0.13",
            modo_interno="LOCAL_OS",
            host_ssh="",
            status_externo="OK",
            status_interno="OK",
            superficie_externa=(
                EndpointExterno(
                    porta=8080,
                    proto="tcp",
                    estado_porta="open",
                    servico="http",
                    versao="nginx 1.18.0",
                    banner="Server: nginx/1.18.0",
                    rotas_web_descobertas=("/health", "/admin/debug"),
                    superficie_web_resumo={
                        "rotas_testadas": 12,
                        "http_2xx_count": 4,
                        "http_403_count": 1,
                        "waf_detectado": False,
                        "fluxo_profundo": {
                            "endpoints_js": [
                                {
                                    "metodo_inferido": "POST",
                                    "rota": "/api/v2/internal/export",
                                    "contexto": "fetch",
                                    "origem_pagina": "/app.js",
                                    "parametros_query": ["format"],
                                }
                            ],
                            "formularios": [
                                {
                                    "metodo": "POST",
                                    "action": "/login",
                                    "campos": ["user", "pass"],
                                    "tem_senha": True,
                                    "tem_hidden": False,
                                    "tem_upload": False,
                                }
                            ],
                            "parametros_entrada": [
                                {"nome": "format", "tipo_campo": "query", "origem": "/app.js"}
                            ],
                            "segredos_redigidos": [
                                {
                                    "tipo": "API_KEY",
                                    "severidade": "CRITICA",
                                    "chave_contexto": "X_INTERNAL_TOKEN",
                                    "origem_pagina": "/app.js",
                                    "valor_redigido": "hm_live_***9f2a",
                                    "tamanho": 32,
                                    "sha256_prefix": "abcdef123456",
                                }
                            ],
                            "comentarios_dev": [
                                {
                                    "linguagem": "js",
                                    "categoria": "dev",
                                    "trecho": "cache backend em 127.0.0.1:19090",
                                }
                            ],
                            "referencias_internas": ["127.0.0.1:19090"],
                            "referencias_css": [],
                        },
                    },
                ),
                EndpointExterno(
                    porta=2222,
                    proto="tcp",
                    estado_porta="open",
                    servico="ssh",
                    versao="OpenSSH 8.9p1 Ubuntu-3ubuntu0.6",
                    banner="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
                ),
            ),
            postura_interna=PosturaInternaSnapshot(
                modo_coleta="LOCAL_OS",
                status_coleta="OK",
                sistema_operacional="Arch Linux",
                kernel="6.12-hardened",
                usuario_atual="auditor",
                uid_ou_priv="uid=1000",
                sudo_nopasswd=False,
                regras_sudo_resumo=(),
                sockets=(
                    SocketInterno(
                        proto="tcp",
                        ip_bind="127.0.0.1",
                        escopo_bind="LOOPBACK",
                        porta=19090,
                        estado="LISTEN",
                        processo="redis-server 6.2.6",
                        pid=4242,
                        usuario="redis",
                    ),
                ),
                processos_resumo=({"pid": 4242, "user": "redis", "comm": "redis-server"},),
                interfaces_resumo=("lo 127.0.0.1/8",),
                rotas_resumo=("127.0.0.0/8 dev lo",),
                erros_nao_fatais=(),
                latencia_total_ms=14.2,
            ),
            correlacao=ResultadoCorrelacao(
                expostos=(),
                loopback_ocultos=(
                    AchadoCorrelacao(
                        categoria="LOOPBACK_OCULTO",
                        proto="tcp",
                        porta=19090,
                        servico_externo="",
                        processo_interno="redis-server 6.2.6",
                        pid=4242,
                        ip_bind="127.0.0.1",
                        escopo_bind="LOOPBACK",
                        severidade="ALTA",
                        motivo="Redis interno em loopback referenciado por JS",
                    ),
                ),
                filtrados=(),
                nat_ou_efemeros=(),
                alertas_hardening=(
                    "HTTP sem HTTPS na porta 8080",
                    "Token interno exposto em /app.js",
                ),
                fatores_risco=(
                    ("token_exposto", 0.50, "Segredo redigido exposto em JS"),
                    ("redis_loopback", 0.30, "Redis 6.2.6 em loopback referenciado por JS"),
                ),
                risco_score=0.80,
            ),
            sintese_llm="Auditoria completa com Redis 6.2.6 interno e segredo redigido em JS.",
            modelo_llm="mothermind:latest",
            risco_score=0.80,
            paranoia_media=0.12,
            passos_executados=7,
            criado_em="2026-12-02 05:10:00",
        )

        ids: Dict[str, int] = {"checkpoint_id": ckpt_id}
        with gw.transacao_escrita() as conn:
            for key, dos in (("d1", d1), ("d2", d2)):
                cur = conn.execute(
                    """
                    INSERT INTO dossie_servidores_alvo (
                        alvo_canonico, modo_interno, host_ssh, status_externo, status_interno,
                        superficie_externa_json, postura_interna_json, correlacao_json,
                        sintese_llm, modelo_llm, risco_score, paranoia_media, passos_executados, criado_em
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        dos.alvo_canonico,
                        dos.modo_interno,
                        dos.host_ssh,
                        dos.status_externo,
                        dos.status_interno,
                        json.dumps([e.to_dict() for e in dos.superficie_externa], ensure_ascii=False),
                        json.dumps(dos.postura_interna.to_dict(), ensure_ascii=False),
                        json.dumps(dos.correlacao.to_dict(), ensure_ascii=False),
                        dos.sintese_llm,
                        dos.modelo_llm,
                        dos.risco_score,
                        dos.paranoia_media,
                        dos.passos_executados,
                        dos.criado_em,
                    ),
                )
                did = int(cur.lastrowid or 0)
                ids[key] = did
                base_cve.correlacionar_e_persistir_dossie(did, dos, conn=conn)
        return ids
    finally:
        gw.fechar()


def _http_req(
    port: int,
    method: str,
    path: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[Any] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        hdrs = dict(headers or {})
        raw_body: Optional[bytes] = None
        if body is not None:
            if isinstance(body, bytes):
                raw_body = body
            else:
                raw_body = json.dumps(body, ensure_ascii=False).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json; charset=utf-8")
        conn.request(method, path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return int(resp.status), resp_hdrs, data
    finally:
        conn.close()


class TestADR028WebCommandCenter(unittest.TestCase):
    """Testes reais zero-mocks para o HIVEMIND Command Center (ADR-028)."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="hm_adr028_")
        self.addCleanup(self._tmpdir.cleanup)
        self.base_dir = Path(self._tmpdir.name)
        self.db_path = str(self.base_dir / "hivemind_test.db")
        self.logs_dir = self.base_dir / "Logs_Operacionais"
        self.vault_dir = self.base_dir / "Vault_HIVEMIND"
        self.seed_ids = _popular_banco_real_teste(self.db_path)

        # Cria uma sessão operacional real JSONL para testar o explorador de logs
        log_sess = LoggerOperacionalSessao(
            modo="teste",
            db_path=self.db_path,
            modelo_llm="mothermind:latest",
            dir_logs=self.logs_dir,
        )
        log_sess.registrar_evento_opsec_murphy(
            tipo_evento="freio_preditivo",
            alvo="127.0.0.13",
            ferramenta="ffuf",
            detalhes={"perfil": "FURTIVO", "prob_prevista": 0.72},
        )
        log_sess.fechar()

        self._servidores: list[HivemindCommandCenterServer] = []
        self._threads: list[threading.Thread] = []

    def tearDown(self) -> None:
        for srv in self._servidores:
            srv.encerrar()
        for t in self._threads:
            t.join(timeout=3.0)

    def _subir_servidor(self, *, modo_somente_leitura: bool = False) -> Tuple[HivemindCommandCenterServer, str, str]:
        srv = criar_servidor_command_center(
            host="127.0.0.1",
            port=0,
            porta_explicita=True,
            db_path=self.db_path,
            modo_somente_leitura=modo_somente_leitura,
            logs_dir=self.logs_dir,
            vault_dir=str(self.vault_dir),
        )
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        t.start()
        self._servidores.append(srv)
        self._threads.append(t)

        # Troca boot token por cookie HttpOnly + obtém CSRF
        st, hdrs, _ = _http_req(srv.porta_ativa, "GET", f"/?token={srv.boot_token}")
        self.assertEqual(st, 303)
        cookie_raw = hdrs.get("set-cookie", "")
        self.assertIn("HttpOnly", cookie_raw)
        self.assertIn("SameSite=Strict", cookie_raw)
        cookie_val = cookie_raw.split(";", 1)[0]

        st_s, _, body_s = _http_req(srv.porta_ativa, "GET", "/api/session", headers={"Cookie": cookie_val})
        self.assertEqual(st_s, 200)
        sess_json = json.loads(body_s.decode("utf-8"))
        return srv, cookie_val, str(sess_json["csrf_token"])

    def test_validar_host_loopback_estrito_bloqueia_nao_loopback(self) -> None:
        self.assertEqual(validar_host_loopback_estrito("127.0.0.1"), "127.0.0.1")
        for host_ruim in ("0.0.0.0", "::", "::1", "192.168.1.50", "8.8.8.8", "example.com"):
            with self.assertRaises(ValueError):
                validar_host_loopback_estrito(host_ruim)

    def test_autenticacao_boot_token_cookie_httponly_e_headers_seguranca(self) -> None:
        srv, cookie, _ = self._subir_servidor()

        # Sem cookie -> 401
        st_anon, _, _ = _http_req(srv.porta_ativa, "GET", "/")
        self.assertEqual(st_anon, 401)
        st_api_anon, _, _ = _http_req(srv.porta_ativa, "GET", "/api/overview")
        self.assertEqual(st_api_anon, 401)

        # Token inválido -> 401
        st_bad, _, _ = _http_req(srv.porta_ativa, "GET", "/?token=token_invalido_xyz")
        self.assertEqual(st_bad, 401)

        # Com cookie válido -> 200 + CSP estrita + anti-framing
        st_ok, hdrs, body = _http_req(srv.porta_ativa, "GET", "/", headers={"Cookie": cookie})
        self.assertEqual(st_ok, 200)
        self.assertIn("default-src 'self'", hdrs.get("content-security-policy", ""))
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")
        self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
        self.assertIn(b"HIVEMIND Command Center", body)

    def test_anti_dns_rebinding_host_origin_e_csrf(self) -> None:
        srv, cookie, csrf = self._subir_servidor()

        # Host malicioso -> 403
        st_host, _, body_host = _http_req(
            srv.porta_ativa,
            "GET",
            "/api/session",
            headers={"Host": "evil.attacker.local:18787", "Cookie": cookie},
        )
        self.assertEqual(st_host, 403)
        self.assertEqual(json.loads(body_host.decode("utf-8")).get("codigo"), "HOST_REJECTED")

        # POST sem CSRF -> 403
        st_no_csrf, _, body_nc = _http_req(
            srv.porta_ativa,
            "POST",
            "/api/policies",
            headers={"Cookie": cookie},
            body={"nome": "regra_sem_csrf", "efeito": "DENY"},
        )
        self.assertEqual(st_no_csrf, 403)
        self.assertEqual(json.loads(body_nc.decode("utf-8")).get("codigo"), "CSRF_INVALID")

        # POST com Origin externo -> 403
        st_orig, _, body_orig = _http_req(
            srv.porta_ativa,
            "POST",
            "/api/policies",
            headers={
                "Cookie": cookie,
                "X-Hivemind-CSRF": csrf,
                "Origin": "http://evil.attacker.local",
            },
            body={"nome": "regra_origin_ruim", "efeito": "DENY"},
        )
        self.assertEqual(st_orig, 403)
        self.assertEqual(json.loads(body_orig.decode("utf-8")).get("codigo"), "ORIGIN_REJECTED")

    def test_anti_path_traversal_em_assets_e_logs(self) -> None:
        srv, cookie, _ = self._subir_servidor()

        st_ok, hdrs_ok, body_ok = _http_req(srv.porta_ativa, "GET", "/assets/app.js", headers={"Cookie": cookie})
        self.assertEqual(st_ok, 200)
        self.assertIn("application/javascript", hdrs_ok.get("content-type", ""))
        self.assertIn(b"bootstrap", body_ok)

        st_trav1, _, _ = _http_req(srv.porta_ativa, "GET", "/assets/..%2F..%2Fmain.py", headers={"Cookie": cookie})
        self.assertEqual(st_trav1, 404)

        st_trav2, _, _ = _http_req(
            srv.porta_ativa, "GET", "/api/logs/sessions/..%2F..%2Fmain.py", headers={"Cookie": cookie}
        )
        self.assertEqual(st_trav2, 400)

    def test_overview_dossies_grafo_diff_e_export_obsidian_reais(self) -> None:
        srv, cookie, csrf = self._subir_servidor()

        # Overview
        st_ov, _, b_ov = _http_req(srv.porta_ativa, "GET", "/api/overview", headers={"Cookie": cookie})
        self.assertEqual(st_ov, 200)
        ov = json.loads(b_ov.decode("utf-8"))
        self.assertEqual(ov["total_dossies"], 2)
        self.assertTrue(ov["db_integridade_ok"])
        self.assertEqual(ov["saude_ml"]["status"], "SAUDAVEL")

        # Lista de dossiês
        st_dl, _, b_dl = _http_req(srv.porta_ativa, "GET", "/api/dossies", headers={"Cookie": cookie})
        self.assertEqual(st_dl, 200)
        dl = json.loads(b_dl.decode("utf-8"))
        self.assertEqual(dl["total"], 2)

        # Grafo do Dossiê #2
        d2_id = self.seed_ids["d2"]
        d1_id = self.seed_ids["d1"]
        st_g, _, b_g = _http_req(srv.porta_ativa, "GET", f"/api/dossies/{d2_id}/grafo", headers={"Cookie": cookie})
        self.assertEqual(st_g, 200)
        gr = json.loads(b_g.decode("utf-8"))
        self.assertGreater(len(gr["grafo"]["nos"]), 5)
        self.assertIn("flowchart LR", gr["mermaid"])
        self.assertGreater(len(gr["cves_offline"]), 0)

        # Diff real D1 -> D2
        st_df, _, b_df = _http_req(
            srv.porta_ativa, "GET", f"/api/dossies/diff?a={d1_id}&b={d2_id}", headers={"Cookie": cookie}
        )
        self.assertEqual(st_df, 200)
        df = json.loads(b_df.decode("utf-8"))
        self.assertAlmostEqual(df["delta_risco_score"], 0.55, places=2)
        self.assertTrue(any(p["chave"] == "tcp/2222" for p in df["portas_adicionadas"]))
        self.assertTrue(any("/api/v2/internal/export" in e for e in df["endpoints_js_adicionados"]))
        self.assertTrue(any("hm_live_***9f2a" in t for t in df["tokens_redigidos_adicionados"]))
        self.assertGreater(len(df["cves_adicionadas"]), 0)

        # Exportação Obsidian real para pasta temporária
        st_ex, _, b_ex = _http_req(
            srv.porta_ativa,
            "POST",
            f"/api/dossies/{d2_id}/export-obsidian",
            headers={"Cookie": cookie, "X-Hivemind-CSRF": csrf},
            body={},
        )
        self.assertEqual(st_ex, 200)
        ex = json.loads(b_ex.decode("utf-8"))
        arq_exp = Path(ex["arquivo_exportado"])
        self.assertTrue(arq_exp.is_file())
        md_txt = arq_exp.read_text(encoding="utf-8")
        self.assertIn("```mermaid", md_txt)
        self.assertIn("CVE-", md_txt)

    def test_cve_banner_tester_regra4_e_importacao_local(self) -> None:
        srv, cookie, csrf = self._subir_servidor()

        # Banner com tag Ubuntu -> POTENCIAL_BACKPORT_DISTRO
        st_b1, _, b_b1 = _http_req(
            srv.porta_ativa,
            "POST",
            "/api/cve/test-banner",
            headers={"Cookie": cookie, "X-Hivemind-CSRF": csrf},
            body={"texto": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"},
        )
        self.assertEqual(st_b1, 200)
        r1 = json.loads(b_b1.decode("utf-8"))
        self.assertGreater(r1["total_matches"], 0)
        self.assertEqual(r1["matches"][0]["confianca_match"], "POTENCIAL_BACKPORT_DISTRO")

        # Banner desconhecido -> 0 matches (Regra 4)
        st_b2, _, b_b2 = _http_req(
            srv.porta_ativa,
            "POST",
            "/api/cve/test-banner",
            headers={"Cookie": cookie, "X-Hivemind-CSRF": csrf},
            body={"texto": "ServicoFantasmaCustom/9.9.9"},
        )
        self.assertEqual(st_b2, 200)
        r2 = json.loads(b_b2.decode("utf-8"))
        self.assertEqual(r2["total_matches"], 0)
        self.assertIn("Regra 4", r2["regra_4_aviso"])

        # Importação local air-gapped de JSON HIVEMIND
        payload_imp = {
            "arquivo": "custom_lab.json",
            "payload": {
                "cves": [
                    {
                        "cve_id": "CVE-2025-99999",
                        "produto": "custom_lab_srv",
                        "aliases": ["custom_lab_srv"],
                        "faixas": [{"min_inc": "1.0.0", "max_exc": "1.5.0"}],
                        "cvss_v3": 8.8,
                        "severidade": "ALTA",
                        "cwe": "CWE-78",
                        "resumo": "Entrada local de teste air-gapped.",
                        "referencias": ["local://lab"],
                    }
                ]
            },
        }
        st_im, _, b_im = _http_req(
            srv.porta_ativa,
            "POST",
            "/api/cve/import",
            headers={"Cookie": cookie, "X-Hivemind-CSRF": csrf},
            body=payload_imp,
        )
        self.assertEqual(st_im, 200)
        rim = json.loads(b_im.decode("utf-8"))
        self.assertEqual(rim["importados"], 1)

        st_sr, _, b_sr = _http_req(
            srv.porta_ativa, "GET", "/api/cve/search?q=CVE-2025-99999", headers={"Cookie": cookie}
        )
        self.assertEqual(st_sr, 200)
        self.assertEqual(json.loads(b_sr.decode("utf-8"))["total"], 1)

    def test_ml_triade_labs_e_rollback_confirmado(self) -> None:
        srv, cookie, csrf = self._subir_servidor()

        st_ml, _, b_ml = _http_req(srv.porta_ativa, "GET", "/api/ml/status", headers={"Cookie": cookie})
        self.assertEqual(st_ml, 200)
        ml = json.loads(b_ml.decode("utf-8"))
        self.assertTrue(ml["yuki"]["status"]["integridade_sha256_ok"])
        self.assertTrue(ml["murphy"]["status"]["integridade_sha256_ok"])
        self.assertEqual(ml["saude"]["status"], "SAUDAVEL")
        self.assertGreaterEqual(len(ml["checkpoints"]), 1)

        st_lb, _, b_lb = _http_req(srv.porta_ativa, "GET", "/api/labs/status", headers={"Cookie": cookie})
        self.assertEqual(st_lb, 200)
        self.assertEqual(len(json.loads(b_lb.decode("utf-8"))["niveis"]), 4)

        # Rollback sem confirmar=True -> 400
        st_no, _, _ = _http_req(
            srv.porta_ativa,
            "POST",
            "/api/ml/rollback",
            headers={"Cookie": cookie, "X-Hivemind-CSRF": csrf},
            body={"checkpoint_id": self.seed_ids["checkpoint_id"]},
        )
        self.assertEqual(st_no, 400)

        # Rollback confirmado -> 200
        st_rb, _, b_rb = _http_req(
            srv.porta_ativa,
            "POST",
            "/api/ml/rollback",
            headers={"Cookie": cookie, "X-Hivemind-CSRF": csrf},
            body={"checkpoint_id": self.seed_ids["checkpoint_id"], "confirmar": True},
        )
        self.assertEqual(st_rb, 200)
        rb = json.loads(b_rb.decode("utf-8"))
        self.assertEqual(rb["checkpoint_id"], self.seed_ids["checkpoint_id"])
        self.assertIn("murphy", rb["motores_restaurados"])

    def test_policy_crud_completo_e_config_colonia(self) -> None:
        srv, cookie, csrf = self._subir_servidor()
        h_mut = {"Cookie": cookie, "X-Hivemind-CSRF": csrf}

        # Create
        st_c, _, b_c = _http_req(
            srv.porta_ativa,
            "POST",
            "/api/policies",
            headers=h_mut,
            body={
                "nome": "regra_web_teste",
                "efeito": "DENY",
                "prioridade": 250,
                "escopo_alvos": "127.0.0.13",
                "portas": "23,2375",
                "ferramentas": "nmap,curl",
                "descricao": "Bloqueio de teste CRUD",
            },
        )
        self.assertEqual(st_c, 201)
        rid = json.loads(b_c.decode("utf-8"))["regra"]["id"]

        # Update + Toggle
        st_u, _, b_u = _http_req(
            srv.porta_ativa,
            "PUT",
            f"/api/policies/{rid}",
            headers=h_mut,
            body={"ativa": False, "prioridade": 300},
        )
        self.assertEqual(st_u, 200)
        reg_u = json.loads(b_u.decode("utf-8"))["regra"]
        self.assertFalse(reg_u["ativa"])
        self.assertEqual(reg_u["prioridade"], 300)

        # Update config colônia
        st_cfg, _, b_cfg = _http_req(
            srv.porta_ativa,
            "PUT",
            "/api/policies/config",
            headers=h_mut,
            body={"max_spores": 6, "web_max_rotas_crawl": 40},
        )
        self.assertEqual(st_cfg, 200)
        cfg_out = json.loads(b_cfg.decode("utf-8"))["config_colonia"]
        self.assertEqual(cfg_out["max_spores"], 6)
        self.assertEqual(cfg_out["web_max_rotas_crawl"], 40)

        # Delete
        st_d, _, _ = _http_req(srv.porta_ativa, "DELETE", f"/api/policies/{rid}", headers=h_mut)
        self.assertEqual(st_d, 200)

        # Clear exige confirmar=true
        st_cl0, _, _ = _http_req(srv.porta_ativa, "POST", "/api/policies/clear", headers=h_mut, body={})
        self.assertEqual(st_cl0, 400)
        st_cl1, _, _ = _http_req(
            srv.porta_ativa, "POST", "/api/policies/clear", headers=h_mut, body={"confirmar": True}
        )
        self.assertEqual(st_cl1, 200)

    def test_modo_somente_leitura_bloqueia_mutacoes_e_permite_leitura(self) -> None:
        srv, cookie, csrf = self._subir_servidor(modo_somente_leitura=True)
        h_mut = {"Cookie": cookie, "X-Hivemind-CSRF": csrf}

        st_ov, _, b_ov = _http_req(srv.porta_ativa, "GET", "/api/overview", headers={"Cookie": cookie})
        self.assertEqual(st_ov, 200)
        self.assertTrue(json.loads(b_ov.decode("utf-8"))["modo_somente_leitura"])

        # Banner tester é somente leitura -> permitido!
        st_bt, _, _ = _http_req(
            srv.porta_ativa, "POST", "/api/cve/test-banner", headers=h_mut, body={"texto": "redis 6.2.6"}
        )
        self.assertEqual(st_bt, 200)

        # Mutações bloqueadas -> 403 READ_ONLY_MODE
        for rota, corpo in (
            ("/api/policies", {"nome": "bloqueada", "efeito": "DENY"}),
            ("/api/ml/rollback", {"confirmar": True}),
            ("/api/cve/import", {"payload": {"cves": []}}),
        ):
            st_blk, _, b_blk = _http_req(srv.porta_ativa, "POST", rota, headers=h_mut, body=corpo)
            self.assertEqual(st_blk, 403, f"Rota {rota} deveria ser bloqueada em --somente-leitura")
            self.assertEqual(json.loads(b_blk.decode("utf-8")).get("codigo"), "READ_ONLY_MODE")

    def test_logs_jsonl_e_sse_stream_reais(self) -> None:
        srv, cookie, _ = self._subir_servidor()

        st_ls, _, b_ls = _http_req(srv.porta_ativa, "GET", "/api/logs/sessions", headers={"Cookie": cookie})
        self.assertEqual(st_ls, 200)
        ls = json.loads(b_ls.decode("utf-8"))
        self.assertGreaterEqual(ls["total_sessoes"], 1)
        arq_j = ls["sessoes"][0]["arquivo_jsonl"]

        st_ev, _, b_ev = _http_req(
            srv.porta_ativa,
            "GET",
            f"/api/logs/sessions/{arq_j}?categoria=MURPHY",
            headers={"Cookie": cookie},
        )
        self.assertEqual(st_ev, 200)
        ev_data = json.loads(b_ev.decode("utf-8"))
        self.assertGreaterEqual(ev_data["exibidos"], 1)
        self.assertEqual(ev_data["eventos"][0]["categoria"], "MURPHY")

        # Stream SSE real recebe evento `hello` e fecha limpo
        sock = socket.create_connection(("127.0.0.1", srv.porta_ativa), timeout=4.0)
        try:
            req_raw = (
                f"GET /api/stream HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{srv.porta_ativa}\r\n"
                f"Cookie: {cookie}\r\n"
                f"Accept: text/event-stream\r\n\r\n"
            ).encode("utf-8")
            sock.sendall(req_raw)
            buf = b""
            while b"event: hello" not in buf and len(buf) < 4096:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                buf += chunk
            self.assertIn(b"text/event-stream", buf)
            self.assertIn(b"event: hello", buf)
        finally:
            sock.close()

    def test_invariantes_zero_innerhtml_launcher_e_cli_web(self) -> None:
        assets_dir = RAIZ_PROJETO / "Core" / "web_assets"
        padroes_proibidos = (
            re.compile(r"\binnerHTML\b"),
            re.compile(r"\bouterHTML\b"),
            re.compile(r"\binsertAdjacentHTML\b"),
            re.compile(r"\bdocument\.write\b"),
            re.compile(r"\beval\s*\("),
        )
        for js_file in sorted(assets_dir.glob("*.js")):
            txt = js_file.read_text(encoding="utf-8")
            for pat in padroes_proibidos:
                self.assertIsNone(
                    pat.search(txt),
                    f"Padrão inseguro '{pat.pattern}' detectado em {js_file.name}",
                )

        html_txt = (assets_dir / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("style=", html_txt)
        self.assertNotIn("<script>", html_txt)

        # Script curto executável `./hivemind-web`
        launcher = RAIZ_PROJETO / "hivemind-web"
        self.assertTrue(launcher.is_file())
        self.assertTrue(os.access(launcher, os.X_OK))
        self.assertIn("main.py", launcher.read_text(encoding="utf-8"))

        # CLI rejeita --host 0.0.0.0
        proc_bad = subprocess.run(
            [
                sys.executable,
                str(RAIZ_PROJETO / "main.py"),
                "web",
                "--host",
                "0.0.0.0",
                "--db",
                self.db_path,
                "--sem-abrir-navegador",
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc_bad.returncode, 2)

        # CLI sobe em porta 0 (modo passivo --somente-leitura), emite JSON com URL autenticada e encerra limpo
        proc_ok = subprocess.run(
            [
                sys.executable,
                str(RAIZ_PROJETO / "main.py"),
                "web",
                "--port",
                "0",
                "--db",
                self.db_path,
                "--somente-leitura",
                "--sem-abrir-navegador",
                "--duracao-s",
                "0.4",
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc_ok.returncode, 0, f"stderr={proc_ok.stderr}")
        boot_json = json.loads(proc_ok.stdout)
        self.assertEqual(boot_json["status"], "ONLINE")
        self.assertEqual(boot_json["host"], "127.0.0.1")
        self.assertIn("/?token=", boot_json["url_autenticada"])


if __name__ == "__main__":
    unittest.main()
