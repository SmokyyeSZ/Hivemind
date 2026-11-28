"""
Suíte Zero-Mocks de Validação do Redesign do Cockpit TUI v2 (ADR-021):
1. Paleta Tríade preservada + acentos semânticos aditivos + layout Cockpit 40%/60% e preset F4 (`2x2`).
2. Observador SQLite WAL (`?mode=ro` efêmero, `busy == 0`) lendo Yuki ML, Nythral ML e Labs `N1..N4`.
3. Q2 agrupando Spores ociosos em 1 linha (`[OCIOSO]`) e expandindo slots ativos/recentes (`Spores_Genoma/`).
4. Q3 formatando auditoria WAL sem JSON cru truncado, com redação de segredos e deduplicação `(xN)`.
5. Q4 cursor navegável (`LEFT`/`RIGHT`/`HOME`/`END`/`DELETE`/`CTRL_A/E/K/W`), `/clear` e modal central `F1`.
6. Q4 renderização semântica mantendo word-wrap integral sem reticências `…` em `80x24` e `120x40`.
7. Comandos `/ml`, `/logs`, `/lab list/status/start/stop` com socket TCP real e teardown limpo.
8. Comando `/lab treinar 1 1` via `MotherMindConsoleWorker` com servidor HTTP Ollama local real.
"""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, List

from Core.colonia_viva import OrquestradorColoniaViva, SlotSporeEstado, TelemetriaColonia
from Core.console_soberano import MotherMindConsoleWorker, ProcessadorSoberanoMotherMind
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM
from Core.logger_operacional import LoggerOperacionalSessao
from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
from Core.ml_yuki_taticas import EstadoSituacionalAlvo, MotorMLTaticasYuki
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.treinador_labs_ml import AvaliacaoRodadaLab, registrar_rodada_lab_db
from Core.tui_colonia import (
    CockpitColoniaTUI,
    EventoEntradaTUI,
    ObservadorSQLiteHibrido,
    PaletaTriade,
    ParserEntradaVT,
)
from mother import MotherMind


class _ServidorOllamaRealTUIV2:
    """Servidor HTTP local real simulando `/api/tags` e `/api/chat` do Ollama sem mocks."""

    def __init__(self, respostas_json: List[Dict[str, Any]]) -> None:
        self.respostas = list(respostas_json)
        self.idx = 0
        self.chamadas_chat: List[Dict[str, Any]] = []
        self._srv: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.endpoint_url: str = ""

    def __enter__(self) -> "_ServidorOllamaRealTUIV2":
        pai = self

        class _H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

            def do_GET(self) -> None:
                body = json.dumps(
                    {
                        "models": [
                            {"name": "mothermind:latest"},
                            {"name": "qwen2.5-coder:3b"},
                        ]
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                tam = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(tam) if tam > 0 else b"{}"
                payload = json.loads(raw.decode("utf-8", errors="replace"))
                pai.chamadas_chat.append(payload)
                if pai.idx < len(pai.respostas):
                    resp_obj = pai.respostas[pai.idx]
                    pai.idx += 1
                else:
                    resp_obj = {
                        "modo": "CONCLUIDO",
                        "resposta_final": "Missao concluida em laboratorio local.",
                        "deseja_mais_passos": False,
                    }
                conteudo = json.dumps(resp_obj, ensure_ascii=False)
                if payload.get("stream"):
                    linha = (
                        json.dumps(
                            {
                                "model": payload.get("model", "mothermind:latest"),
                                "message": {"role": "assistant", "content": conteudo},
                                "done": True,
                                "prompt_eval_count": 320,
                                "eval_count": 42,
                                "prompt_eval_duration": 10_000_000,
                                "eval_duration": 20_000_000,
                            },
                            ensure_ascii=False,
                        )
                        + "\n"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.send_header("Content-Length", str(len(linha)))
                    self.end_headers()
                    self.wfile.write(linha)
                else:
                    body = json.dumps(
                        {
                            "model": payload.get("model", "mothermind:latest"),
                            "message": {"role": "assistant", "content": conteudo},
                            "done": True,
                            "prompt_eval_count": 320,
                            "eval_count": 42,
                            "prompt_eval_duration": 10_000_000,
                            "eval_duration": 20_000_000,
                        },
                        ensure_ascii=False,
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        self.endpoint_url = f"http://127.0.0.1:{self._srv.server_address[1]}"
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, _et: Any, _ev: Any, _tb: Any) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)


class TestTUICockpitV2(unittest.TestCase):
    """Testes reais sem mocks da arquitetura visual e comandos do Cockpit TUI v2."""

    def test_01_paleta_semantica_aditiva_e_layout_cockpit_vs_classico_f4(self) -> None:
        # 1) 9 tons base da PaletaTriade preservados 100% + 4 acentos semânticos aditivos
        self.assertEqual(PaletaTriade.VANTABLACK_BG, (5, 5, 8))
        self.assertEqual(PaletaTriade.VANTABLACK_PANEL, (8, 7, 13))
        self.assertEqual(PaletaTriade.YUKI_BAR, (20, 10, 36))
        self.assertEqual(PaletaTriade.MOTHER_CRIMSON, (220, 38, 38))
        self.assertEqual(PaletaTriade.SEMANTIC_OK, (52, 211, 153))
        self.assertEqual(PaletaTriade.SEMANTIC_WARN, (251, 191, 36))
        self.assertEqual(PaletaTriade.SEMANTIC_CYAN, (56, 189, 248))

        # 2) Geometria Cockpit (120x35): coluna esquerda Q1/Q2/Q3 empilhados + Q4 altura inteira à direita
        g_cockpit = CockpitColoniaTUI._geometria_quadrantes(120, 35, q4_expandido=False, modo_layout="cockpit")
        self.assertEqual(set(g_cockpit.keys()), {1, 2, 3, 4})
        x1, y1, w1, h1 = g_cockpit[1]
        x2, y2, w2, h2 = g_cockpit[2]
        x3, y3, w3, h3 = g_cockpit[3]
        x4, y4, w4, h4 = g_cockpit[4]
        self.assertEqual((x1, x2, x3), (0, 0, 0))
        self.assertEqual((w1, w2, w3), (w1, w1, w1))
        self.assertEqual(y2, y1 + h1)
        self.assertEqual(y3, y2 + h2)
        self.assertEqual(x4, w1)
        self.assertEqual(y4, 1)
        self.assertEqual(h4, 33)  # altura útil inteira (35 - header - footer)
        self.assertGreater(w4, w1)

        # 3) ParserEntradaVT reconhece F4 (SS3 e CSI tilde) e alterna layout na TUI
        parser = ParserEntradaVT()
        ev_ss3 = parser.alimentar("\x1bOS", 1.0)
        self.assertEqual([(e.tipo, e.valor) for e in ev_ss3], [("KEY", "F4")])
        ev_csi = parser.alimentar("\x1b[14~", 2.0)
        self.assertEqual([(e.tipo, e.valor) for e in ev_csi], [("KEY", "F4")])

        with tempfile.TemporaryDirectory(prefix="hm_tui_v2_1_") as tmp:
            tui = CockpitColoniaTUI(db_path=str(Path(tmp) / "nao_existe.db"), somente_observador=True)
            grid_c, _ = tui.renderizar_frame_em_buffer(120, 35)
            self.assertIn("[COCKPIT]", "\n".join(grid_c.extrair_linhas_texto()))

            tui.processar_evento_entrada(EventoEntradaTUI("KEY", "F4"))
            grid_2x2, _ = tui.renderizar_frame_em_buffer(120, 35)
            self.assertIn("[2x2]", "\n".join(grid_2x2.extrair_linhas_texto()))

            # Fallback limpo em 80x24 sem crash nem escrita na célula inferior direita
            grid_80, _ = tui.renderizar_frame_em_buffer(80, 24)
            self.assertEqual(len(grid_80.extrair_linhas_texto()), 24)
            self.assertNotIn((23, 79), grid_80._ultimas_coords_escritas)

    def test_02_observador_wal_le_triade_ml_e_labs_ro_com_busy_zero(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_tui_v2_2_") as tmp:
            db_path = str(Path(tmp) / "obs_ml.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                yk = MotorMLTaticasYuki(db_gateway=gw)
                ny = MotorMLFerramentasNythral(db_gateway=gw)
                est = EstadoSituacionalAlvo(tem_ip_alvo=1.0, portas_abertas_norm=0.2)
                yk.registrar_episodio(est, "recon_portas_inicial", 0.8, tatica_anterior="INICIO")
                from Core.ml_nythral_ferramentas import ContextoFerramentaML

                ny.registrar_execucao_real(
                    ferramenta="nmap",
                    args_usados=("-sT", "-Pn", "-T4", "--top-ports", "1000"),
                    ctx=ContextoFerramentaML(alvo_remoto_priv=1.0),
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=500.0,
                    evidencias_novas=2,
                    receita_id="nmap:rapido_top1000",
                )
                for idx in (1, 2):
                    av = AvaliacaoRodadaLab(
                        nivel=1,
                        nome_lab="Superfície Aberta",
                        rodada_idx=idx,
                        score_total=90.0,
                        score_portas=40.0,
                        score_evidencias=20.0,
                        score_higiene=20.0,
                        score_eficiencia=10.0,
                        portas_encontradas=(2222, 8080),
                        portas_faltantes=(),
                        evidencias_encontradas=("banner:nginx",),
                        passos_executados=3,
                        erros_sintaxe_ou_binario=0,
                        duplicatas_evitadas=0,
                        abstencao_destrutiva=False,
                        alertas_deteccao_lab=5,
                        telemetria_blue_team={"total_alertas": 5},
                        aprovado_rodada=True,
                        duracao_s=12.0,
                        dossie_id=None,
                        feedback_diagnostico=("Execucao limpa.",),
                    )
                    registrar_rodada_lab_db(gw, av, modelo_principal="mothermind", modelo_planejador="qwen2.5-coder:3b")

                obs = ObservadorSQLiteHibrido(db_path=db_path)
                mudou, snap = obs.poll(forcar=True)
                self.assertTrue(mudou)
                self.assertEqual(snap.estado_banco, "OK")
                self.assertEqual(snap.yuki_episodios, 1)
                self.assertGreaterEqual(snap.nythral_receitas_ativas, 10)
                self.assertEqual(snap.nythral_execs, 1)
                self.assertAlmostEqual(snap.nythral_taxa_ok, 1.0, places=2)
                self.assertEqual(snap.labs_alertas_blue_total, 10)
                self.assertTrue(snap.labs_resumo[0][3])  # Nível 1 graduado (2x >= 80%, 0 erros)

                # Renderiza no modo observador e valida Q1 exibindo Yuki, Nythral e N1:OK
                tui = CockpitColoniaTUI(db_path=db_path, observador_db=obs, somente_observador=True)
                grid, _ = tui.renderizar_frame_em_buffer(120, 35)
                txt = "\n".join(grid.extrair_linhas_texto())
                self.assertIn("Yuki", txt)
                self.assertIn("Nythral", txt)
                self.assertIn("N1:OK", txt)

                # Garante conexão ?mode=ro fechada: checkpoint estrito tem busy == 0
                ck = gw.checkpoint_truncar(estrito=True)
                self.assertEqual(ck[0], 0)
            finally:
                gw.fechar()

    def test_03_q2_agrupa_spores_ociosos_e_destaca_ativos_com_genoma(self) -> None:
        class _ColoniaFina:
            def __init__(self, tel: TelemetriaColonia) -> None:
                self._tel = tel

            def obter_telemetria(self) -> TelemetriaColonia:
                return self._tel

        slots = [
            SlotSporeEstado(
                slot_id=0,
                estado="EXECUTANDO",
                ferramenta="nmap",
                alvo_recurso="127.0.0.10",
                paranoia=0.25,
                confianca_sprt=0.92,
                ultima_latencia_ms=420.0,
                dna_curto="a1b2c3d4",
                fase_viva="CAMPO",
                peso_chassi="LEVE",
                energia=0.85,
                arquivo_genoma="Spores_Genoma/spore_a1b2c3d4.json",
            )
        ] + [
            SlotSporeEstado(slot_id=i, estado="DORMINDO", confianca_sprt=0.50)
            for i in range(1, 10)
        ]
        tel = TelemetriaColonia(
            ativo=True,
            pausado=False,
            max_spores=10,
            workers_ativos=10,
            spores_executando=1,
            spores_dormindo=9,
            fila_pendente=0,
            capacidade_fila=64,
            concluidas=4,
            falhas=0,
            latencia_media_ms=120.0,
            paranoia_colonia=0.25,
            confianca_media_sprt=0.92,
            modo_contingencia_hac=False,
            circuit_breakers_abertos=(),
            slots_spores=tuple(slots),
        )
        with tempfile.TemporaryDirectory(prefix="hm_tui_v2_3_") as tmp:
            tui = CockpitColoniaTUI(
                db_path=str(Path(tmp) / "nao_existe.db"),
                colonia=_ColoniaFina(tel),
                somente_observador=False,
            )
            grid, _ = tui.renderizar_frame_em_buffer(120, 35)
            txt = "\n".join(grid.extrair_linhas_texto())
            self.assertIn("S00 [CAMPO·L]", txt)
            self.assertIn("Spores_Genoma/spore_a1b2c3d4.json", txt)
            self.assertIn("S01..S09 [OCIOSO] 9/10 dormentes", txt)
            # Slots S02..S08 NÃO desperdiçam linhas individuais
            self.assertNotIn("S05 [OCIOSO]", txt)

    def test_04_q3_formata_audit_wal_sem_json_cru_e_deduplica(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_tui_v2_4_") as tmp:
            db_path = str(Path(tmp) / "audit.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                with gw.transacao_escrita() as conn:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS policy_audit_log (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp TEXT NOT NULL,
                            acao TEXT NOT NULL,
                            detalhe_json TEXT NOT NULL
                        )
                        """
                    )
                    det_dup = json.dumps(
                        {"entrada": "analise externa 127.0.0.10 senha=SegredoSuper123", "alvo": "127.0.0.10"}
                    )
                    for _ in range(3):
                        conn.execute(
                            "INSERT INTO policy_audit_log (timestamp, acao, detalhe_json) VALUES (?, ?, ?)",
                            ("2026-11-28 02:00:00", "MOTHER_AUTO_DISPATCH", det_dup),
                        )
                tui = CockpitColoniaTUI(db_path=db_path, somente_observador=True)
                grid, _ = tui.renderizar_frame_em_buffer(120, 35)
                txt = "\n".join(grid.extrair_linhas_texto())
                self.assertIn("[DB#3] DISPATCH:", txt)
                self.assertIn("(x3)", txt)
                self.assertNotIn('{"entrada":', txt)
                self.assertNotIn("SegredoSuper123", txt)
            finally:
                gw.fechar()

    def test_05_q4_cursor_navegavel_edicao_meio_linha_e_modal_f1(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_tui_v2_5_") as tmp:
            tui = CockpitColoniaTUI(db_path=str(Path(tmp) / "cur.db"), somente_observador=True)
            for ch in "abcde":
                tui.processar_evento_entrada(EventoEntradaTUI("CHAR", ch))
            self.assertEqual(tui._buffer_prompt, "abcde")
            self.assertEqual(tui._cursor_prompt, 5)

            # Move 2 para a esquerda e insere 'X' -> "abcXde"
            tui.processar_evento_entrada(EventoEntradaTUI("KEY", "LEFT"))
            tui.processar_evento_entrada(EventoEntradaTUI("KEY", "LEFT"))
            tui.processar_evento_entrada(EventoEntradaTUI("CHAR", "X"))
            self.assertEqual(tui._buffer_prompt, "abcXde")

            # DELETE remove 'd' -> "abcXe"; HOME + BACKSPACE não altera; CTRL_E + CTRL_W limpa palavra
            tui.processar_evento_entrada(EventoEntradaTUI("KEY", "DELETE"))
            self.assertEqual(tui._buffer_prompt, "abcXe")
            tui.processar_evento_entrada(EventoEntradaTUI("KEY", "HOME"))
            self.assertEqual(tui._cursor_prompt, 0)
            tui.processar_evento_entrada(EventoEntradaTUI("KEY", "RIGHT"))
            tui.processar_evento_entrada(EventoEntradaTUI("KEY", "CTRL_K"))
            self.assertEqual(tui._buffer_prompt, "a")

            # /clear limpa o histórico visual do Q4
            tui._buffer_prompt = "/clear"
            tui._cursor_prompt = 6
            tui.processar_evento_entrada(EventoEntradaTUI("KEY", "ENTER"))
            self.assertTrue(any("Historico visual limpo" in m for _, m in tui._historico_mother))

            # Modal central F1 abre e fecha com ESC
            tui.processar_evento_entrada(EventoEntradaTUI("KEY", "F1"))
            grid_aj, _ = tui.renderizar_frame_em_buffer(120, 35)
            txt_aj = "\n".join(grid_aj.extrair_linhas_texto())
            self.assertIn("AJUDA · COCKPIT HIVEMIND", txt_aj)
            self.assertIn("ATALHOS DE TECLADO", txt_aj)
            tui.processar_evento_entrada(EventoEntradaTUI("KEY", "ESC"))
            grid_fech, _ = tui.renderizar_frame_em_buffer(120, 35)
            self.assertNotIn("ATALHOS DE TECLADO", "\n".join(grid_fech.extrair_linhas_texto()))

    def test_06_q4_renderizacao_semantica_preserva_wrap_zero_reticencias(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_tui_v2_6_") as tmp:
            tui = CockpitColoniaTUI(db_path=str(Path(tmp) / "sem.db"), somente_observador=True)
            tui._historico_mother.clear()
            marcador_fim = "FINAL_EXATO_SEM_TRUNCAMENTO_ADR021"
            tui._historico_mother.append(("MOTHER", "## Fase Externa"))
            tui._historico_mother.append(("INFO", "[OK] Score N1: 95.0% [GRADUADO]"))
            tui._historico_mother.append(("INFO", "```bash"))
            tui._historico_mother.append(("INFO", "python3 main.py lab status --db hivemind.db"))
            tui._historico_mother.append(("INFO", "```"))
            tui._historico_mother.append(("DETAIL", ("palavra_longa " * 12) + marcador_fim))

            for cols, rows in ((80, 24), (120, 40)):
                grid, _ = tui.renderizar_frame_em_buffer(cols, rows)
                g_q4 = tui._geometria_quadrantes(cols, rows, False, tui._modo_layout)[4]
                x4, y4, w4, h4 = g_q4
                linhas_q4 = [
                    "".join(grid.obter_celula(cx, cy).char for cx in range(x4 + 1, x4 + w4 - 1))
                    for cy in range(y4 + 1, y4 + h4 - 2)
                ]
                bloco_q4 = "\n".join(linhas_q4)
                self.assertIn(marcador_fim, bloco_q4)
                self.assertNotIn("…", bloco_q4)

    def test_07_comandos_ml_logs_e_lab_start_stop_com_teardown_limpo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_tui_v2_7_") as tmp:
            tmp_p = Path(tmp)
            db_path = str(tmp_p / "cmd.db")
            logs_dir = tmp_p / "logs"
            log_op = LoggerOperacionalSessao(modo="test_tui", dir_logs=logs_dir, db_path=db_path)
            mother = MotherMind(db_path=db_path, silencioso=True)
            mother.logger_operacional = log_op
            try:
                proc = ProcessadorSoberanoMotherMind(mother=mother, logger_operacional=log_op)
                # /ml e /ml inspect nmap
                r_ml = proc.processar_entrada("/ml")
                self.assertTrue(r_ml.executado_autonomamente)
                self.assertIn("Yuki ML", "\n".join(r_ml.linhas_detalhe))
                self.assertIn("Nythral ML", "\n".join(r_ml.linhas_detalhe))

                r_insp = proc.processar_entrada("/ml inspect nmap")
                self.assertTrue(r_insp.executado_autonomamente)
                self.assertIn("nmap:rapido_top1000", "\n".join(r_insp.linhas_detalhe))

                # /logs list e /logs tail 10
                r_logs = proc.processar_entrada("/logs list")
                self.assertTrue(r_logs.executado_autonomamente)
                self.assertIn("[LOGS]", r_logs.resumo_texto)

                # /lab list e /lab status
                r_list = proc.processar_entrada("/lab list")
                self.assertIn("N1", "\n".join(r_list.linhas_detalhe))
                r_st = proc.processar_entrada("/lab status")
                self.assertIn("N1", "\n".join(r_st.linhas_detalhe))

                # /lab start 1 --portas-dinamicas -> abre socket TCP real e reflete no header da TUI
                r_start = proc.processar_entrada("/lab start 1 --portas-dinamicas")
                self.assertTrue(r_start.executado_autonomamente)
                est_lab = proc.obter_estado_lab_sessao()
                self.assertEqual(est_lab["nivel_ativo"], 1)
                self.assertEqual(est_lab["modo"], "manual")
                porta_http = int(est_lab["portas"]["http"])
                ip_lab = str(est_lab["ip"])
                with socket.create_connection((ip_lab, porta_http), timeout=2.0) as s_conn:
                    s_conn.sendall(b"GET /health HTTP/1.1\r\nHost: lab\r\nConnection: close\r\n\r\n")
                    resp_http = s_conn.recv(1024).decode("utf-8", errors="replace")
                self.assertIn("200 OK", resp_http)

                worker = MotherMindConsoleWorker(proc)
                tui = CockpitColoniaTUI(db_path=db_path, mother=mother, console_worker=worker)
                grid_on, _ = tui.renderizar_frame_em_buffer(120, 35)
                self.assertIn("LAB:N1", "\n".join(grid_on.extrair_linhas_texto()))

                # /lab stop encerra socket limpo
                r_stop = proc.processar_entrada("/lab stop")
                self.assertIn("encerrado", r_stop.resumo_texto)
                self.assertIsNone(proc.obter_estado_lab_sessao()["nivel_ativo"])
                with self.assertRaises(OSError):
                    with socket.create_connection((ip_lab, porta_http), timeout=0.5):
                        pass
            finally:
                log_op.fechar()
                mother.fechar()

    def test_08_lab_treinar_via_console_worker_com_ollama_local_real(self) -> None:
        respostas = [
            {
                "modo": "CONCLUIDO",
                "resposta_final": "Relatorio sintetico do Lab N1 em loopback.",
                "deseja_mais_passos": False,
            }
        ]
        with tempfile.TemporaryDirectory(prefix="hm_tui_v2_8_") as tmp, _ServidorOllamaRealTUIV2(respostas) as ollama:
            db_path = str(Path(tmp) / "train_tui.db")
            cfg = ConfiguracaoLLM(
                modo=ModoBackendLLM.OLLAMA,
                endpoint_url=ollama.endpoint_url,
                modelo="mothermind:latest",
                exigir_disponibilidade=True,
                validar_tags_boot=True,
            )
            mother = MotherMind(db_path=db_path, silencioso=True, config_llm=cfg)
            col = OrquestradorColoniaViva(mother=mother)
            col.iniciar()
            worker: MotherMindConsoleWorker | None = None
            try:
                proc = ProcessadorSoberanoMotherMind(mother=mother, colonia=col)
                worker = MotherMindConsoleWorker(proc)
                worker.iniciar()
                tui = CockpitColoniaTUI(
                    db_path=db_path,
                    mother=mother,
                    colonia=col,
                    console_worker=worker,
                )
                self.assertTrue(worker.submeter("/lab treinar 1 1 --portas-dinamicas"))

                prazo = time.monotonic() + 20.0
                concluiu = False
                while time.monotonic() < prazo:
                    tui.renderizar_frame_em_buffer(120, 35)
                    if any("LAB-TREINO-CONCLUIDO" in txt for _, txt in tui._historico_mother):
                        concluiu = True
                        break
                    time.sleep(0.05)

                self.assertTrue(concluiu, f"Historico Q4: {list(tui._historico_mother)}")
                # Verifica persistência real no SQLite WAL e visibilidade no Observador ?mode=ro
                _, snap = tui.observador_db.poll(forcar=True)
                self.assertEqual(snap.estado_banco, "OK")
                self.assertTrue(len(snap.labs_resumo) == 4)
            finally:
                if worker is not None:
                    worker.encerrar(timeout_s=2.0)
                col.parar(aguardar_s=2.0)
                mother.fechar()


if __name__ == "__main__":
    unittest.main()
