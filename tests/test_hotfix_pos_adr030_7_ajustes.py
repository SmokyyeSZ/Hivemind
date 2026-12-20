"""
Testes reais (zero mocks) dos 7 ajustes cirúrgicos pós-ADR-030:
1. Escopo separado da ferramenta local `escritor_lab` (confinamento estrito em `Artefatos_Lab/`
   sem comparação com IP pinado de rede; bloqueio de `..`, caminhos absolutos externos e symlinks);
2. Curva de calibração em 5 faixas (bins) em `Core/web_assets/charts.js` + zero `innerHTML`;
3. Calibração de risco da Murphy ML (fusão log-odds + Platt scaling stdlib + replay balanceado)
   preservando Brier baixo, teto de risco e integridade SHA-256;
4. Amortecimento de auto-loops negativos (`A -> A`, `R_med < 0`) na Yuki ML;
5. Suavização por amostras, consolidação/poda de `auto_*` e teto de timeout na Nythral ML;
6. Contadores `http_2xx_count` e `http_403_count` sincronizados no `Fluxo Web` (novo e legado);
7. Filtro estrito `pen > 0` em Penalidades de Flag Ativas no Command Center + invariantes globais.
"""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from typing import Any, List, Optional, Tuple

from Core.analisador_servidor import EndpointExterno
from Core.analise_web_superficie import analisar_superficie_web_alvo
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM
from Core.ml_murphy_opsec import ContextoOpsecMurphy, MotorMLOpsecMurphy
from Core.ml_nythral_ferramentas import (
    ContextoFerramentaML,
    MAX_RECEITAS_AUTO_ATIVAS_POR_FERRAMENTA,
    MotorMLFerramentasNythral,
    TIMEOUT_TETO_AUTO_FULLSCAN_S,
    TIMEOUT_TETO_AUTO_PADRAO_S,
    calcular_recompensa_suavizada,
)
from Core.ml_yuki_taticas import EstadoSituacionalAlvo, MotorMLTaticasYuki
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.terminal_harness import CausaErroTerminal
from Core.web_api_dados import obter_status_ml_detalhado_ro
from mother import MotherMind

_RAIZ_PROJETO = Path(__file__).resolve().parent.parent
_SHA256_SYSTEM_PROMPT_ESPERADO = "2d20aa393ec87176ae63ab3135b63d7a4e444f3f1570c22dd4d65a776dcbd2e4"


class _ServidorOllamaSequencialLoopback:
    """Servidor HTTP real em 127.0.0.1:0 para validar o fluxo ReAct completo sem mocks."""

    def __init__(self, respostas: List[str]) -> None:
        self._respostas = list(respostas)
        self._lock = threading.Lock()
        self._srv: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.url: str = ""

    def __enter__(self) -> "_ServidorOllamaSequencialLoopback":
        dono = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/":
                    body = b"Ollama is running"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/api/tags"):
                    body = json.dumps({"models": [{"name": "mothermind"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or "0")
                if tam > 0:
                    self.rfile.read(tam)
                with dono._lock:
                    resp_txt = dono._respostas.pop(0) if dono._respostas else json.dumps(
                        {"modo": "RESPOSTA_DIRETA", "resposta_final": "Concluido."}
                    )
                payload = {
                    "model": "mothermind",
                    "message": {"role": "assistant", "content": resp_txt},
                    "done": True,
                }
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        porta = int(self._srv.server_address[1])
        self.url = f"http://127.0.0.1:{porta}"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


class _ServidorWebRealLoopback:
    """Servidor HTTP loopback real retornando 200, 403 e 404 para validar contadores de Fluxo Web."""

    def __init__(self) -> None:
        self._srv: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.porta: int = 0

    def __enter__(self) -> "_ServidorWebRealLoopback":
        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                rota = self.path.split("?", 1)[0]
                if rota == "/":
                    body = b"<html><head><title>Portal Lab</title></head><body><a href='/openapi.json'>API</a></body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                elif rota == "/robots.txt":
                    body = b"User-agent: *\nDisallow: /admin\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                elif rota == "/openapi.json":
                    body = b'{"openapi":"3.0.0","paths":{"/health":{}}}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                elif rota == "/admin":
                    body = b"Forbidden"
                    self.send_response(403)
                    self.send_header("Content-Type", "text/plain")
                else:
                    body = b"Not Found"
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.porta = int(self._srv.server_address[1])
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


class TestHotfixPosAdr030SeteAjustes(unittest.TestCase):
    """Valida integralmente os 7 ajustes cirúrgicos pós-ADR-030 com execução real."""

    def test_01_escritor_lab_escopo_separado_do_ip_pinado_e_bloqueios_confinamento(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "hm_scope_lab.db")
            fora_abs = os.path.join(td, "fora_absoluto.html")
            respostas = [
                # Turno 1: IP pinado 10.0.99.150, LLM escreve artefatos_lab/10.0.99.150.html no campo alvo
                json.dumps(
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "escritor_lab",
                        "alvo_recurso": "artefatos_lab/10.0.99.150.html",
                        "conteudo": "<h1>Relatorio 10.0.99.150</h1>",
                        "modo_escrita": "sobrescrever",
                        "deseja_mais_passos": True,
                    }
                ),
                json.dumps(
                    {
                        "modo": "RESPOSTA_DIRETA",
                        "resposta_final": "Relatorio salvo em Artefatos_Lab/10.0.99.150.html.",
                    }
                ),
                # Turno 2: path traversal ../fora.html -> SCOPE_VETO
                json.dumps(
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "escritor_lab",
                        "alvo_recurso": "artefatos_lab/../fora.html",
                        "conteudo": "bloqueado",
                        "modo_escrita": "sobrescrever",
                    }
                ),
                # Turno 3: caminho absoluto fora de Artefatos_Lab -> SCOPE_VETO
                json.dumps(
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "escritor_lab",
                        "alvo_recurso": "local",
                        "caminho": fora_abs,
                        "conteudo": "bloqueado",
                        "modo_escrita": "sobrescrever",
                    }
                ),
                # Turno 4: symlink interno apontando para fora -> SCOPE_VETO
                json.dumps(
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "escritor_lab",
                        "alvo_recurso": "local",
                        "caminho": "link_escape/vazou.html",
                        "conteudo": "bloqueado",
                        "modo_escrita": "sobrescrever",
                    }
                ),
                # Turno 5: ferramenta de rede mirando IP diferente do pinado -> continua SCOPE_VETO estrito
                json.dumps(
                    {
                        "modo": "EXECUTAR_PASSO",
                        "ferramenta": "nmap",
                        "alvo_recurso": "10.0.99.200",
                        "args": ["-sT", "-Pn", "-p", "80"],
                    }
                ),
            ]
            with _ServidorOllamaSequencialLoopback(respostas) as srv:
                cfg = ConfiguracaoLLM(
                    modo=ModoBackendLLM.OLLAMA,
                    endpoint_url=srv.url,
                    modelo="mothermind",
                    timeout_segundos=10.0,
                    exigir_disponibilidade=True,
                    validar_tags_boot=False,
                )
                mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
                try:
                    mother.terminal_harness.registrar_ferramenta_interna_escritor_lab()
                    proc = ProcessadorSoberanoMotherMind(mother=mother)

                    # 1) Escrita legítima em artefatos_lab/10.0.99.150.html sob IP pinado 10.0.99.150
                    r_ok = proc.executar_plano_cognitivo_multipasso(
                        "gere um relatorio HTML para 10.0.99.150 em artefatos_lab/10.0.99.150.html"
                    )
                    self.assertTrue(r_ok.executado_autonomamente, msg=r_ok.resumo_texto)
                    self.assertNotEqual(r_ok.modo_motor, "SCOPE_VETO")
                    art_dir = mother.terminal_harness.obter_diretorio_artefatos_lab()
                    arq_esperado = art_dir / "10.0.99.150.html"
                    self.assertTrue(arq_esperado.is_file(), msg=f"Esperado {arq_esperado}")
                    self.assertFalse((art_dir / "artefatos_lab").exists())
                    self.assertEqual(arq_esperado.read_text(encoding="utf-8"), "<h1>Relatorio 10.0.99.150</h1>")

                    # 2) Path traversal bloqueado
                    r_trav = proc.executar_plano_cognitivo_multipasso("salve relatorio para 10.0.99.150")
                    self.assertEqual(r_trav.modo_motor, "SCOPE_VETO")
                    self.assertIn("[SCOPE-VETO]", r_trav.resumo_texto)
                    self.assertFalse((Path(td) / "fora.html").exists())

                    # 3) Caminho absoluto fora de Artefatos_Lab bloqueado
                    r_abs = proc.executar_plano_cognitivo_multipasso("salve relatorio absoluto para 10.0.99.150")
                    self.assertEqual(r_abs.modo_motor, "SCOPE_VETO")
                    self.assertIn("[SCOPE-VETO]", r_abs.resumo_texto)
                    self.assertFalse(Path(fora_abs).exists())

                    # 4) Symlink externo bloqueado
                    dir_externo = Path(td) / "externo_sym"
                    dir_externo.mkdir(exist_ok=True)
                    if hasattr(os, "symlink"):
                        os.symlink(str(dir_externo), str(art_dir / "link_escape"))
                    r_sym = proc.executar_plano_cognitivo_multipasso("salve via symlink para 10.0.99.150")
                    self.assertEqual(r_sym.modo_motor, "SCOPE_VETO")
                    self.assertIn("[SCOPE-VETO]", r_sym.resumo_texto)
                    self.assertFalse((dir_externo / "vazou.html").exists())

                    # 5) Ferramenta de rede continua sob Scope Pinning rigoroso
                    r_net = proc.executar_plano_cognitivo_multipasso("escaneie 10.0.99.150 na porta 80")
                    self.assertEqual(r_net.modo_motor, "SCOPE_VETO")
                    self.assertIn("10.0.99.200", r_net.resumo_texto)
                finally:
                    mother.fechar()

    def test_02_murphy_charts_curva_bins_e_zero_innerhtml(self) -> None:
        assets_dir = _RAIZ_PROJETO / "Core" / "web_assets"
        charts_txt = (assets_dir / "charts.js").read_text(encoding="utf-8")
        self.assertIn("renderCalibrationScatterSVG", charts_txt)
        self.assertIn("murphy-calib-bin-curve", charts_txt)
        self.assertIn("murphy-calib-bin-point", charts_txt)
        self.assertIn("binCount = 5", charts_txt)

        for js_path in sorted(assets_dir.glob("*.js")):
            conteudo = js_path.read_text(encoding="utf-8")
            self.assertNotIn("innerHTML", conteudo, msg=f"innerHTML proibido encontrado em {js_path.name}")
            self.assertNotIn("outerHTML", conteudo, msg=f"outerHTML proibido encontrado em {js_path.name}")
            self.assertNotIn("insertAdjacentHTML", conteudo, msg=f"insertAdjacentHTML proibido em {js_path.name}")

    def test_03_murphy_calibracao_platt_brier_teto_e_retrocompat_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gw = GerenciadorSQLiteWAL(os.path.join(td, "murphy_calib.db"))
            try:
                murphy = MotorMLOpsecMurphy(db_gateway=gw, episodios_warmup=12)
                ctx_limpo = ContextoOpsecMurphy(
                    alvo_remoto=1.0,
                    eh_scanner_portas=1.0,
                    intensidade_concorrencia=0.20,
                    tem_tls_ou_web=0.0,
                    ferramenta="nmap",
                )
                ctx_alto = ContextoOpsecMurphy(
                    alvo_remoto=1.0,
                    eh_fuzzer_web=1.0,
                    intensidade_concorrencia=0.95,
                    tem_tls_ou_web=1.0,
                    waf_observado_alvo=1.0,
                    rate_429_observado_alvo=0.7,
                    paranoia_campo=0.20,
                    ferramenta="ffuf",
                )
                # Sequência desbalanceada realista: rajada alta de detecção seguida de longa cauda limpa
                for _ in range(18):
                    murphy.registrar_observacao_campo(ctx_opsec=ctx_limpo, alvo="127.0.0.13")
                for _ in range(14):
                    murphy.registrar_observacao_campo(
                        ctx_opsec=ctx_alto, alvo="127.0.0.13", http_429=4, waf_detectado=True
                    )
                for _ in range(36):
                    murphy.registrar_observacao_campo(ctx_opsec=ctx_limpo, alvo="127.0.0.13")

                self.assertTrue(murphy.verificar_integridade_sha256())
                p_alto, _, _, _, modo_a = murphy.prever_risco_deteccao(ctx_alto)
                p_limpo, _, _, _, _ = murphy.prever_risco_deteccao(ctx_limpo)
                self.assertEqual(modo_a, "PREDITIVO_ATIVO")
                # Deve romper o antigo teto (~0.68) sem colapsar para a classe majoritária
                self.assertGreaterEqual(p_alto, 0.78, msg=f"Teto baixo demais em alto risco: {p_alto}")
                self.assertLessEqual(p_limpo, 0.22, msg=f"Risco inflado em contexto limpo: {p_limpo}")

                st = murphy.obter_resumo_status()
                self.assertLessEqual(float(st["brier_medio"]), 0.22)
                self.assertIn("calibracao_platt", st)
                diag = murphy.diagnosticar_freio_preditivo(ctx_alto, ctx_limpo)
                self.assertTrue(diag["aprovado"], msg=str(diag))

                # Recarga retrocompatível do mesmo banco WAL preserva SHA-256 e calibração
                murphy_reload = MotorMLOpsecMurphy(db_gateway=gw, episodios_warmup=12)
                self.assertTrue(murphy_reload.verificar_integridade_sha256())
                p_alto_r, _, _, _, _ = murphy_reload.prever_risco_deteccao(ctx_alto)
                self.assertAlmostEqual(p_alto, p_alto_r, places=3)
            finally:
                gw.fechar()

    def test_04_yuki_penalizacao_auto_loop_negativo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gw = GerenciadorSQLiteWAL(os.path.join(td, "yuki_loop.db"))
            try:
                yuki = MotorMLTaticasYuki(db_gateway=gw)
                est_web = EstadoSituacionalAlvo(
                    tem_ip_alvo=1.0,
                    portas_abertas_norm=0.25,
                    tem_http=1.0,
                    postura_red=1.0,
                    fase_ext_feita=1.0,
                    tem_wordlist=True,
                    tatica_anterior="mapeamento_web_wahh2e",
                    taticas_ja_executadas=("recon_portas_inicial", "mapeamento_web_wahh2e"),
                    tem_web_nao_auditada=True,
                )
                for _ in range(12):
                    yuki.registrar_episodio(
                        est_web,
                        "mapeamento_web_wahh2e",
                        recompensa=-0.30,
                        tatica_anterior="mapeamento_web_wahh2e",
                    )
                for _ in range(5):
                    yuki.registrar_episodio(
                        est_web,
                        "validacao_ofensiva_controlada",
                        recompensa=0.75,
                        tatica_anterior="mapeamento_web_wahh2e",
                    )

                st_loop = yuki._transicoes[("mapeamento_web_wahh2e", "mapeamento_web_wahh2e")]
                p_raw = st_loop["alpha"] / (st_loop["alpha"] + st_loop["beta"])
                p_damped = yuki.calcular_p_bayes_transicao(
                    "mapeamento_web_wahh2e", "mapeamento_web_wahh2e", st_loop
                )
                self.assertLess(p_damped, p_raw)
                self.assertLess(p_damped, 0.08, msg=f"Auto-loop negativo pouco amortecido: {p_damped}")

                # Auto-transição com recompensa positiva NÃO é esmagada
                p_pos = yuki.calcular_p_bayes_transicao(
                    "recon_portas_inicial",
                    "recon_portas_inicial",
                    {"usos": 6.0, "alpha": 4.25, "beta": 2.05, "soma_recompensa": 2.4},
                )
                self.assertGreater(p_pos, 0.60)

                recs, _ = yuki.recomendar_taticas(est_web, top_k=3)
                self.assertTrue(recs)
                self.assertNotEqual(
                    recs[0].tatica_id,
                    "mapeamento_web_wahh2e",
                    msg=f"Yuki insistiu no auto-loop negativo: {recs}",
                )
                self.assertTrue(yuki.verificar_integridade_persistida())
            finally:
                gw.fechar()

    def test_05_nythral_suavizacao_poda_auto_e_teto_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            gw = GerenciadorSQLiteWAL(os.path.join(td, "nythral_auto.db"))
            try:
                ny = MotorMLFerramentasNythral(db_gateway=gw)
                ctx = ContextoFerramentaML(alvo_local=1.0, tem_http=1.0, postura_red=1.0)

                # Consolida receita seed padrão com 12 usos reais
                for _ in range(12):
                    ny.registrar_execucao_real(
                        ferramenta="nmap",
                        args_usados=("-sT", "-Pn", "-T4", "--top-ports", "1000"),
                        ctx=ctx,
                        rc=0,
                        causa="SUCESSO",
                        duracao_ms=1200.0,
                        evidencias_novas=2,
                        receita_id="nmap:rapido_top1000",
                        timeout_s=30.0,
                    )

                # Sonda efêmera de porta única > 1024 não deve gerar receita auto_* permanente
                res_ef = ny.registrar_execucao_real(
                    ferramenta="nmap",
                    args_usados=("-p", "34951", "-sT", "-Pn"),
                    ctx=ctx,
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=400.0,
                    evidencias_novas=1,
                    timeout_s=45.0,
                )
                self.assertFalse(res_ef["promovida"])

                # Promove 5 receitas auto_* distintas com timeouts altos na chamada
                variantes: Tuple[Tuple[str, ...], ...] = (
                    ("-sT", "-Pn", "-T4", "-sC"),
                    ("-sT", "-Pn", "-T3", "--reason"),
                    ("-sT", "-Pn", "-T4", "--open"),
                    ("-sT", "-Pn", "-T4", "-O"),
                    ("-sT", "-Pn", "-p-", "--min-rate", "600"),
                )
                for args_v in variantes:
                    ny.registrar_execucao_real(
                        ferramenta="nmap",
                        args_usados=args_v,
                        ctx=ctx,
                        rc=0,
                        causa="SUCESSO",
                        duracao_ms=1800.0,
                        evidencias_novas=3,
                        timeout_s=90.0,
                    )

                # Sem teto fixo artificial de 3 receitas (Opção B — Onda 2): receitas novas com n=1
                # permanecem ativas, mas receita consistentemente falha (n >= 5) é podada por dominância de Wilson
                self.assertIsNone(MAX_RECEITAS_AUTO_ATIVAS_POR_FERRAMENTA)
                ativas_nmap = ny.listar_receitas("nmap", apenas_ativas=True)
                autos_nmap = [r for r in ativas_nmap if r["origem"] != "seed"]
                self.assertGreaterEqual(len(autos_nmap), 5)
                rid_fraca = autos_nmap[-1]["receita_id"]
                for _ in range(6):
                    ny.registrar_execucao_real(
                        ferramenta="nmap",
                        args_usados=tuple(autos_nmap[-1]["args_template"]),
                        ctx=ctx,
                        rc=1,
                        causa="TIMEOUT_OR_STALL",
                        duracao_ms=30000.0,
                        evidencias_novas=0,
                        receita_id=rid_fraca,
                    )
                ativas_pos_poda = ny.listar_receitas("nmap", apenas_ativas=True)
                ids_pos_poda = {r["receita_id"] for r in ativas_pos_poda}
                self.assertNotIn(rid_fraca, ids_pos_poda)
                autos_nmap = [r for r in ativas_pos_poda if r["origem"] != "seed"]
                # Teto de timeout contido nas auto_*
                for r in autos_nmap:
                    teto_esp = TIMEOUT_TETO_AUTO_FULLSCAN_S if "-p-" in r["args_template"] else TIMEOUT_TETO_AUTO_PADRAO_S
                    self.assertLessEqual(float(r["timeout_sugerido_s"]), teto_esp)

                # Receita consolidada (12 usos) supera 1-uso auto_* no ranking suavizado e Wilson Lower Bound
                self.assertEqual(ativas_pos_poda[0]["receita_id"], "nmap:rapido_top1000")
                self.assertGreater(
                    calcular_recompensa_suavizada(0.654, 31, "seed"),
                    calcular_recompensa_suavizada(0.994, 1, "descoberta_llm"),
                )

                # Recomendação LinUCB puro seleciona receita válida ativa de nmap sem offset hardcoded
                ctx_ini = ContextoFerramentaML(alvo_local=1.0, tem_http=0.0, postura_red=1.0)
                rec = ny.recomendar_receita("nmap", ctx_ini, alvo="127.0.0.1", tatica_alvo="recon_portas_inicial")
                self.assertIsNotNone(rec)
                assert rec is not None
                self.assertIn(rec.receita_id, ids_pos_poda)
            finally:
                gw.fechar()

    def test_06_fluxo_web_contadores_2xx_e_403_sincronizados(self) -> None:
        with _ServidorWebRealLoopback() as srv_web:
            with tempfile.TemporaryDirectory(prefix="hm_hotfix_web_") as tmp_pe:
                gw_pe = GerenciadorSQLiteWAL(os.path.join(tmp_pe, "policy_hotfix.db"))
                try:
                    pe = PolicyEngine(gw_pe)
                    pe.criar_regra(
                        nome=f"allow_web_hotfix_{srv_web.porta}",
                        efeito=EfeitoPolitica.ALLOW,
                        escopo_alvos=("127.0.0.1",),
                        portas=(srv_web.porta,),
                        ferramentas=("web_sonda",),
                    )
                    resumo = analisar_superficie_web_alvo(
                        host="127.0.0.1",
                        porta=srv_web.porta,
                        usar_tls=False,
                        modo_web="RAPIDA",
                        policy_engine=pe,
                        timeout_s=2.0,
                    )
                    d_web = resumo.to_dict()
                    self.assertGreaterEqual(int(d_web["http_2xx_count"]), 3)
                    self.assertGreaterEqual(int(d_web["http_403_count"]), 1)
                finally:
                    gw_pe.fechar()

        # Retrocompatibilidade com dossiê já persistido (formato Dossiê #35 sem http_2xx_count)
        legado_raw = {
            "proto": "tcp",
            "porta": 8081,
            "servico": "http",
            "achados_seguranca": [
                "[WEB-API-DOCS-EXPOSTA] Documentacao '/openapi.json' exposta (HTTP 200) na porta 8081/tcp."
            ],
            "superficie_web_resumo": {
                "alvo": "127.0.0.13",
                "porta": 8081,
                "rotas_testadas": 65,
                "rotas_descobertas": [
                    {"caminho": "/", "status_http": 200},
                    {"caminho": "/robots.txt", "status_http": 200},
                    {"caminho": "/openapi.json", "status_http": 200},
                    {"caminho": "/admin", "status_http": 403},
                ],
            },
        }
        ep = EndpointExterno.from_dict(legado_raw)
        sw_norm = ep.to_dict()["superficie_web_resumo"]
        self.assertIsNotNone(sw_norm)
        assert sw_norm is not None
        self.assertEqual(sw_norm["http_2xx_count"], 3)
        self.assertEqual(sw_norm["http_403_count"], 1)

    def test_07_penalidades_flag_ativas_filtra_pen_zero_e_invariantes(self) -> None:
        # Invariante 1: system_prompt byte-estático
        sp = ProcessadorSoberanoMotherMind._construir_system_prompt_react(None)
        self.assertEqual(hashlib.sha256(sp.encode("utf-8")).hexdigest(), _SHA256_SYSTEM_PROMPT_ESPERADO)

        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "pen_filter.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                ny = MotorMLFerramentasNythral(db_gateway=gw)
                with gw.transacao_escrita() as conn:
                    conn.executemany(
                        """
                        INSERT OR REPLACE INTO ml_nythral_flag_penalidades (
                            ferramenta, flag, contexto_tag, falhas, sucessos, penalidade, ultima_causa, atualizado_em
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            ("nmap", "-F", "nonroot", 7, 0, 1.05, "RUNTIME_ERROR", "2026-12-06 00:00:00"),
                            ("ncat", "-p", "nonroot", 1, 0, 0.15, "RUNTIME_ERROR", "2026-12-06 00:00:00"),
                            ("nmap", "--max-retries", "nonroot", 0, 20, 0.0, "", "2026-12-06 00:00:00"),
                            ("nmap", "--min-rate", "nonroot", 0, 20, 0.0, "", "2026-12-06 00:00:00"),
                            ("nmap", "-p", "nonroot", 0, 15, 0.0, "", "2026-12-06 00:00:00"),
                        ],
                    )
                self.assertTrue(ny.verificar_finitude_matrizes())
            finally:
                gw.fechar()

            ml_ro = obter_status_ml_detalhado_ro(db_path)
            pens = ml_ro["nythral"]["penalidades_flags"]
            self.assertEqual(len(pens), 2)
            self.assertEqual(ml_ro["nythral"]["status"]["penalidades_flags_ativas"], 2)
            self.assertTrue(all(float(p["penalidade"]) > 0.0 for p in pens))
            self.assertEqual({(p["ferramenta"], p["flag"]) for p in pens}, {("nmap", "-F"), ("ncat", "-p")})

        # Invariante 2: 15 colunas exatas em dossie_servidores_alvo no hivemind.db
        db_prod = _RAIZ_PROJETO / "hivemind.db"
        if db_prod.is_file():
            conn = sqlite3.connect(f"file:{db_prod}?mode=ro", uri=True)
            try:
                cols = conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()
                self.assertEqual(len(cols), 15)
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
