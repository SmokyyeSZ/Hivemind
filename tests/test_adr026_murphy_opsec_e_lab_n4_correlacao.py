"""
========================================================================================
HIVEMIND — TESTES ZERO-MOCKS ADR-026 (MURPHY OPSEC ML + LAB NÍVEL 4 CORRELAÇÃO INTERNA)
Arquivo: tests/test_adr026_murphy_opsec_e_lab_n4_correlacao.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas
========================================================================================
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

RAIZ_PROJETO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, RAIZ_PROJETO)

from Core.analisador_servidor import (
    ConectorInternoServidor,
    CorrelatorExternoInterno,
    EndpointExterno,
)
from Core.analise_web_superficie import MODO_WEB_COMPLETA, analisar_superficie_web_alvo
from Core.console_soberano import ProcessadorSoberanoMotherMind, RespostaSoberana, TipoRotaInteracao
from Core.coordenador_triade_ml import _eh_local_ou_privado
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.labs_curriculo import ServidorLabCurriculo
from Core.ml_blindagem import GerenciadorCheckpointsTriadeML, auditar_saude_triade_ml
from Core.ml_murphy_opsec import (
    EPISODIOS_WARMUP_MURPHY,
    MotorMLOpsecMurphy,
    construir_contexto_opsec,
)
from Core.ml_nythral_ferramentas import ContextoFerramentaML, MotorMLFerramentasNythral
from Core.ml_yuki_taticas import MotorMLTaticasYuki
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.terminal_harness import TerminalToolHarness
from Core.treinador_labs_ml import avaliar_rodada_contra_gabarito
from mother import MotherMind


class TestADR026MurphyOpsecELabN4Correlacao(unittest.TestCase):
    """Valida integralmente a ADR-026 sem mocks, sem /tmp hardcoded e com zero ResourceWarning."""

    def test_01_murphy_camada1_modulacao_deterministica_ffuf_gobuster_nmap_e_policy_sovereignty(self) -> None:
        """Camada 1 aplica guarda anti-rajada no ffuf/gobuster, escala sob 429/WAF e respeita PolicyEngine."""
        with tempfile.TemporaryDirectory(prefix="hm_adr026_t01_") as tmpdir:
            db_path = os.path.join(tmpdir, "murphy_t01.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                murphy = MotorMLOpsecMurphy(db_gateway=gw)

                # 1) Perfil NORMAL: guarda determinística anti-rajada em ffuf sem -rate
                dec_ffuf_norm = murphy.modular_comando_pre_execucao(
                    ferramenta="ffuf",
                    args=["-w", "web_padrao.txt", "-u", "http://127.0.0.13:8081/FUZZ", "-t", "10"],
                    alvo="127.0.0.13",
                    flags_permitidas=("-w", "-u", "-t", "-rate", "-mc"),
                )
                self.assertEqual(dec_ffuf_norm.perfil_opsec, "NORMAL")
                self.assertTrue(dec_ffuf_norm.modificado)
                self.assertIn("-rate", dec_ffuf_norm.args_modulados)
                idx_r = dec_ffuf_norm.args_modulados.index("-rate")
                self.assertLessEqual(int(dec_ffuf_norm.args_modulados[idx_r + 1]), 12)
                idx_t = dec_ffuf_norm.args_modulados.index("-t")
                self.assertLessEqual(int(dec_ffuf_norm.args_modulados[idx_t + 1]), 5)

                # 2) PolicyEngine mais restritivo (rate_limit_policy=3) tem soberania absoluta sobre Murphy
                dec_ffuf_pol = murphy.modular_comando_pre_execucao(
                    ferramenta="ffuf",
                    args=["-w", "web_padrao.txt", "-u", "http://127.0.0.13:8081/FUZZ", "-t", "10"],
                    alvo="127.0.0.13",
                    rate_limit_policy=3,
                    flags_permitidas=("-w", "-u", "-t", "-rate"),
                )
                idx_rp = dec_ffuf_pol.args_modulados.index("-rate")
                self.assertEqual(int(dec_ffuf_pol.args_modulados[idx_rp + 1]), 3)

                # 3) Sinal real de 429/WAF no alvo escala imediatamente para CAUTELOSO / FURTIVO / FANTASMA
                ctx_sinal = construir_contexto_opsec(
                    ferramenta="ffuf",
                    args=["-t", "10"],
                    alvo="127.0.0.13",
                    waf_observado=True,
                    rate_429_observado=4,
                )
                murphy.registrar_observacao_campo(
                    ctx_opsec=ctx_sinal,
                    alvo="127.0.0.13",
                    perfil_opsec="NORMAL",
                    http_429=4,
                    http_403=3,
                    waf_detectado=True,
                    rajadas=2,
                )

                # Sob waf + 4x 429 -> FANTASMA (ffuf -rate 2, -t 1; nmap --max-rate 25 e remove --min-rate 500)
                dec_ffuf_fant = murphy.modular_comando_pre_execucao(
                    ferramenta="ffuf",
                    args=["-w", "web_padrao.txt", "-u", "http://127.0.0.13:8081/FUZZ", "-t", "10"],
                    alvo="127.0.0.13",
                    flags_permitidas=("-w", "-u", "-t", "-rate"),
                )
                self.assertEqual(dec_ffuf_fant.perfil_opsec, "FANTASMA")
                self.assertEqual(int(dec_ffuf_fant.args_modulados[dec_ffuf_fant.args_modulados.index("-rate") + 1]), 2)
                self.assertEqual(int(dec_ffuf_fant.args_modulados[dec_ffuf_fant.args_modulados.index("-t") + 1]), 1)
                self.assertGreater(dec_ffuf_fant.jitter_s, 0.0)

                dec_nmap = murphy.modular_comando_pre_execucao(
                    ferramenta="nmap",
                    args=["-sT", "-Pn", "-T4", "-p-", "--min-rate", "500", "127.0.0.13"],
                    alvo="127.0.0.13",
                    flags_permitidas=("-sT", "-Pn", "-T", "-p-", "--min-rate", "--max-rate"),
                )
                self.assertEqual(dec_nmap.perfil_opsec, "FANTASMA")
                self.assertIn("--max-rate", dec_nmap.args_modulados)
                self.assertNotIn("--min-rate", dec_nmap.args_modulados)
                self.assertIn("-T2", dec_nmap.args_modulados)
                self.assertEqual(int(dec_nmap.args_modulados[dec_nmap.args_modulados.index("--max-rate") + 1]), 25)

                dec_gob = murphy.modular_comando_pre_execucao(
                    ferramenta="gobuster",
                    args=["dir", "-w", "web_padrao.txt", "-u", "http://127.0.0.13:8081", "-t", "10"],
                    alvo="127.0.0.13",
                    flags_permitidas=("-w", "-u", "-t", "--delay"),
                )
                self.assertIn("--delay", dec_gob.args_modulados)
                self.assertEqual(dec_gob.args_modulados[dec_gob.args_modulados.index("--delay") + 1], "500ms")
            finally:
                gw.fechar()

    def test_02_murphy_camada1_auditoria_limpeza_deterministica_rastros_e_wal(self) -> None:
        """Limpeza determinística remove artefatos transitórios registrados, grava em WAL e preserva arquivos do operador."""
        with tempfile.TemporaryDirectory(prefix="hm_adr026_t02_") as tmpdir:
            db_path = os.path.join(tmpdir, "murphy_t02.db")
            arq_trans = Path(tmpdir) / "sessao_tmp_probe.tmp"
            arq_trans.write_text("transiente", encoding="utf-8")
            dir_trans = Path(tmpdir) / "dir_tmp_ctrl"
            dir_trans.mkdir()
            (dir_trans / "ctrl.sock").write_text("sock", encoding="utf-8")

            # Arquivo do operador sob Artefatos_Lab/ nunca deve ser removido mesmo se passado por engano
            dir_op = Path(tmpdir) / "Artefatos_Lab"
            dir_op.mkdir()
            arq_op = dir_op / "relatorio_operador.txt"
            arq_op.write_text("preservar", encoding="utf-8")
            arq_nao_reg = Path(tmpdir) / "arquivo_externo.txt"
            arq_nao_reg.write_text("intacto", encoding="utf-8")

            gw = GerenciadorSQLiteWAL(db_path)
            try:
                murphy = MotorMLOpsecMurphy(db_gateway=gw)
                murphy.registrar_artefato_transiente(arq_trans)
                murphy.registrar_artefato_transiente(dir_trans)
                murphy.registrar_artefato_transiente(arq_op)

                rel = murphy.auditar_e_limpar_rastros_sessao(
                    "teste_sessao_t02",
                    verificar_temp_hivemind=False,
                )
                self.assertTrue(rel.limpo)
                self.assertEqual(rel.itens_verificados, 3)
                self.assertEqual(rel.itens_removidos, 2)
                self.assertFalse(arq_trans.exists())
                self.assertFalse(dir_trans.exists())
                self.assertTrue(arq_op.exists())
                self.assertTrue(arq_nao_reg.exists())

                det = murphy.inspecionar_detalhes()
                self.assertGreaterEqual(det["status"]["auditorias_limpeza_total"], 1)
                self.assertEqual(det["auditorias_recentes"][0]["escopo"], "teste_sessao_t02")
                self.assertTrue(det["auditorias_recentes"][0]["limpo"])
            finally:
                gw.fechar()

    def test_03_murphy_camada2_mlp_online_warmup_conservador_brier_sha256_e_freio_preditivo(self) -> None:
        """MLP online respeita warm-up conservador, separa risco real, mantém SHA-256/finitude e persiste no WAL."""
        with tempfile.TemporaryDirectory(prefix="hm_adr026_t03_") as tmpdir:
            db_path = os.path.join(tmpdir, "murphy_t03.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                murphy = MotorMLOpsecMurphy(db_gateway=gw, episodios_warmup=EPISODIOS_WARMUP_MURPHY)
                ctx_burst = construir_contexto_opsec(
                    ferramenta="ffuf",
                    args=["-t", "20"],
                    alvo="127.0.0.13",
                    waf_observado=True,
                    rate_429_observado=8,
                    paranoia_campo=0.75,
                )
                ctx_limpo = construir_contexto_opsec(
                    ferramenta="curl",
                    args=["-I"],
                    alvo="127.0.0.1",
                    waf_observado=False,
                    rate_429_observado=0,
                    paranoia_campo=0.0,
                )

                # Durante warm-up (< 20 sinais), permanece em OBSERVACAO_WARMUP sem travar alvo limpo
                for i in range(EPISODIOS_WARMUP_MURPHY - 1):
                    murphy.registrar_observacao_campo(
                        ctx_opsec=ctx_burst,
                        alvo="127.0.0.13",
                        perfil_opsec="NORMAL",
                        http_429=5,
                        waf_detectado=True,
                        rajadas=1,
                    )
                    murphy.registrar_observacao_campo(
                        ctx_opsec=ctx_limpo,
                        alvo="127.0.0.1",
                        perfil_opsec="NORMAL",
                        http_429=0,
                        waf_detectado=False,
                    )
                self.assertEqual(murphy.modo_ml_atual(), "OBSERVACAO_WARMUP")
                self.assertEqual(murphy.episodios_com_sinal, EPISODIOS_WARMUP_MURPHY - 1)

                # Completa warm-up e treina mais episódios para calibração sólida
                for _ in range(15):
                    murphy.registrar_observacao_campo(
                        ctx_opsec=ctx_burst,
                        alvo="127.0.0.13",
                        perfil_opsec="NORMAL",
                        http_429=6,
                        waf_detectado=True,
                        rajadas=1,
                    )
                    murphy.registrar_observacao_campo(
                        ctx_opsec=ctx_limpo,
                        alvo="127.0.0.1",
                        perfil_opsec="NORMAL",
                        http_429=0,
                        waf_detectado=False,
                    )

                self.assertEqual(murphy.modo_ml_atual(), "PREDITIVO_ATIVO")
                self.assertTrue(murphy.verificar_integridade_sha256())
                self.assertTrue(murphy.verificar_finitude_pesos())

                p_burst, _, _, _, modo_b = murphy.prever_risco_deteccao(ctx_burst)
                p_limpo, _, _, _, modo_l = murphy.prever_risco_deteccao(ctx_limpo)
                self.assertEqual(modo_b, "PREDITIVO_ATIVO")
                self.assertEqual(modo_l, "PREDITIVO_ATIVO")
                self.assertGreater(p_burst, p_limpo + 0.25)
                self.assertGreaterEqual(p_burst, 0.55)

                # Em alvo novo sem histórico volátil na sessão, freio preditivo atua antes do disparo
                dec_pred = murphy.modular_comando_pre_execucao(
                    ferramenta="ffuf",
                    args=["-w", "web_padrao.txt", "-u", "http://127.0.0.19:8081/FUZZ", "-t", "20"],
                    alvo="127.0.0.19",
                    ctx_opsec=ctx_burst,
                )
                self.assertEqual(dec_pred.modo_ml, "PREDITIVO_ATIVO")
                self.assertNotEqual(dec_pred.perfil_opsec, "NORMAL")

                # Recarrega do SQLite WAL e verifica fidelidade exata
                sha_antes = murphy.sha256_ultimo
                murphy_reloaded = MotorMLOpsecMurphy(db_gateway=gw, episodios_warmup=EPISODIOS_WARMUP_MURPHY)
                self.assertEqual(murphy_reloaded.episodios_totais, murphy.episodios_totais)
                self.assertEqual(murphy_reloaded.episodios_com_sinal, murphy.episodios_com_sinal)
                self.assertEqual(murphy_reloaded.sha256_ultimo, sha_antes)
                self.assertTrue(murphy_reloaded.verificar_integridade_sha256())
            finally:
                gw.fechar()

    def test_04_blindagem_ml_checkpoints_auditoria_saude_e_rollback_atomico_com_murphy(self) -> None:
        """Checkpoints v2 salvam e restauram yuki+nythral+murphy; corrupção na Murphy aciona CORRUPCAO_CRITICA e rollback."""
        with tempfile.TemporaryDirectory(prefix="hm_adr026_t04_") as tmpdir:
            db_path = os.path.join(tmpdir, "blindagem_t04.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                yuki = MotorMLTaticasYuki(db_gateway=gw)
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                murphy = MotorMLOpsecMurphy(db_gateway=gw)
                mgr = GerenciadorCheckpointsTriadeML(gw)

                # 1) Checkpoint legado v1 (sem murphy) continua restaurável
                ckpt_v1 = mgr.criar_checkpoint(yuki, nyth, motivo="legado_v1", nivel_lab=1)
                rb_v1 = mgr.restaurar_checkpoint(yuki, nyth, murphy_ml=murphy, checkpoint_id=ckpt_v1)
                self.assertEqual(rb_v1["motores_restaurados"], ["yuki", "nythral"])

                # 2) Checkpoint v2 com murphy
                ctx_m = construir_contexto_opsec(ferramenta="ffuf", args=["-t", "10"], alvo="127.0.0.13", waf_observado=True)
                murphy.registrar_observacao_campo(ctx_opsec=ctx_m, alvo="127.0.0.13", http_429=3, waf_detectado=True)
                ep_bom = murphy.episodios_totais
                sha_bom = murphy.sha256_ultimo

                ckpt_v2 = mgr.criar_checkpoint(yuki, nyth, murphy_ml=murphy, motivo="pre_lab_n4", nivel_lab=4)
                saude_ok = auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy)
                self.assertEqual(saude_ok.status, "SAUDAVEL")
                self.assertFalse(saude_ok.requer_rollback_automatico)
                self.assertTrue(saude_ok.sha256_ok_murphy)

                # 3) Corrupção real de peso NaN + SHA-256 na Murphy -> CORRUPCAO_CRITICA -> rollback atômico
                murphy.W1[0][0] = float("nan")
                saude_bad = auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy)
                self.assertEqual(saude_bad.status, "CORRUPCAO_CRITICA")
                self.assertTrue(saude_bad.requer_rollback_automatico)
                self.assertFalse(saude_bad.pesos_finitos_ok)

                rb_v2 = mgr.restaurar_checkpoint(yuki, nyth, murphy_ml=murphy, checkpoint_id=ckpt_v2)
                self.assertEqual(rb_v2["motores_restaurados"], ["yuki", "nythral", "murphy"])
                self.assertEqual(murphy.episodios_totais, ep_bom)
                self.assertEqual(murphy.sha256_ultimo, sha_bom)
                self.assertTrue(murphy.verificar_finitude_pesos())
                self.assertTrue(murphy.verificar_integridade_sha256())
                self.assertEqual(auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy).status, "SAUDAVEL")

                # 4) Leitura multi-processo concorrente (ex.: TUI aberta enquanto lab treinar grava WAL)
                # não gera falso positivo de SHA-256, enquanto adulteração no disco continua sendo detectada
                murphy_leitor = MotorMLOpsecMurphy(db_gateway=gw)
                murphy.registrar_observacao_campo(ctx_opsec=ctx_m, alvo="127.0.0.13", http_429=2, waf_detectado=True)
                self.assertTrue(murphy_leitor.verificar_integridade_sha256())
                self.assertEqual(auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy_leitor).status, "SAUDAVEL")

                with gw.transacao_escrita() as conn:
                    conn.execute("UPDATE ml_murphy_modelo SET sha256_pesos = 'adulterado' WHERE id = 1")
                self.assertFalse(murphy_leitor.verificar_integridade_sha256())
                self.assertEqual(auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy_leitor).status, "CORRUPCAO_CRITICA")
            finally:
                gw.fechar()

    def test_05_zero_imposto_tokens_llm_e_cli_ml_status_saude_murphy(self) -> None:
        """System prompt ReAct e briefing LLM têm ZERO menções/tokens extras da Murphy; CLI ml status|saude expõe murphy."""
        with tempfile.TemporaryDirectory(prefix="hm_adr026_t05_") as tmpdir:
            db_path = os.path.join(tmpdir, "cli_t05.db")
            mother = MotherMind(db_path=db_path)
            try:
                proc = ProcessadorSoberanoMotherMind(mother=mother)
                sys_prompt = proc._construir_system_prompt_react(
                    linhas_estado=(),
                    catalogo_compacto="nmap,curl,ffuf",
                    escopo_pinado=frozenset({"127.0.0.13"}),
                    k_max=6,
                    auditoria_completa=True,
                    ssh_disponivel=False,
                )
                self.assertNotIn("murphy", sys_prompt.lower())

                est, ctx = mother.coordenador_triade.construir_estado_e_contexto(alvo_missao="127.0.0.13")
                briefing, payload = mother.coordenador_triade.gerar_briefing_compacto(est, ctx, alvo_missao="127.0.0.13")
                self.assertNotIn("murphy", briefing.lower())
                self.assertNotIn("murphy", payload)

                # /ml status, /ml saude e /ml inspect murphy no console soberano
                r_st = proc._executar_comando_ml(["status"])
                self.assertTrue(any("Murphy ML" in ln for ln in r_st.linhas_detalhe))
                r_sd = proc._executar_comando_ml(["saude"])
                self.assertTrue(any("Murphy ML" in ln for ln in r_sd.linhas_detalhe))
                r_in = proc._executar_comando_ml(["inspect", "murphy"])
                self.assertTrue(r_in.executado_autonomamente)
                self.assertIn("Murphy ML", r_in.resumo_texto)
            finally:
                mother.fechar()

            # Valida CLI real `main.py ml status --json` e `main.py ml saude --json`
            main_py = os.path.join(RAIZ_PROJETO, "main.py")
            p_st = subprocess.run(
                [sys.executable, main_py, "ml", "status", "--db", db_path, "--json"],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(p_st.returncode, 0, p_st.stderr)
            obj_st = json.loads(p_st.stdout)
            self.assertIn("murphy", obj_st)
            self.assertEqual(obj_st["murphy"]["modo_ml"], "OBSERVACAO_WARMUP")
            self.assertTrue(obj_st["murphy"]["integridade_sha256_ok"])

            p_sd = subprocess.run(
                [sys.executable, main_py, "ml", "saude", "--db", db_path, "--json"],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(p_sd.returncode, 0, p_sd.stderr)
            obj_sd = json.loads(p_sd.stdout)
            self.assertEqual(obj_sd["saude"]["status"], "SAUDAVEL")
            self.assertTrue(obj_sd["saude"]["sha256_ok_murphy"])

    def test_06_lab_n4_opt_in_coleta_interna_127_0_0_13_preserva_test03_e_captura_banner_redis(self) -> None:
        """Sem opt-in 127.0.0.13 exige --ssh (test_03 intacto); com opt-in descobre loopback + banner Redis e barra IP externo."""
        with tempfile.TemporaryDirectory(prefix="hm_adr026_t06_") as tmpdir:
            db_path = os.path.join(tmpdir, "labn4_t06.db")
            gw = GerenciadorSQLiteWAL(db_path)
            pe = PolicyEngine(db_gateway=gw)
            harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
            conector = ConectorInternoServidor(harness=harness, policy_engine=pe)
            try:
                # 1) Invariante do test_03 preservada 100%
                self.assertEqual(_eh_local_ou_privado("127.0.0.13"), (False, True))
                self.assertFalse(ConectorInternoServidor._eh_alvo_local("127.0.0.13"))
                snap_padrao = conector.coletar_postura_interna("127.0.0.13", ssh_config=None)
                self.assertEqual(snap_padrao.status_coleta, "SEM_CREDENCIAL_SSH")

                # 2) Opt-in rejeita estritamente IP não-loopback (8.8.8.8)
                snap_ext = conector.coletar_postura_interna(
                    "8.8.8.8", ssh_config=None, permitir_coleta_local_explicita=True
                )
                self.assertEqual(snap_ext.status_coleta, "SEM_CREDENCIAL_SSH")

                # 3) Com ServidorLabCurriculo(4) real e opt-in loopback, descobre porta interna e banner passivo
                with ServidorLabCurriculo(4, portas_dinamicas=True) as lab:
                    gab = lab.gabarito
                    assert gab is not None
                    porta_redis = int(gab.porta_interna_loopback or 0)
                    self.assertGreater(porta_redis, 1024)

                    snap_opt = conector.coletar_postura_interna(
                        gab.ip_alvo,
                        ssh_config=None,
                        probe_ids=("ss_listen",),
                        permitir_coleta_local_explicita=True,
                    )
                    self.assertIn(snap_opt.status_coleta, ("OK", "PARCIAL"))
                    portas_sk = {int(s.porta) for s in snap_opt.sockets}
                    self.assertIn(porta_redis, portas_sk)

                    ep_ext = EndpointExterno(
                        proto="tcp",
                        porta=int(gab.portas_por_papel["http"]),
                        servico="http",
                    )
                    corr = CorrelatorExternoInterno.correlacionar((ep_ext,), snap_opt)
                    portas_lb = {int(a.porta) for a in corr.loopback_ocultos}
                    self.assertIn(porta_redis, portas_lb)

                    banner = ConectorInternoServidor._sondar_banner_loopback_passivo(
                        porta_redis, timeout_s=0.4, policy_engine=pe
                    )
                    self.assertIn("REDIS-LAB-N4-INTERNO", banner)

                    # Valida correção de `sockets` em avaliar_rodada_contra_gabarito()
                    resp_ok = RespostaSoberana(
                        rota=TipoRotaInteracao.ACAO_ATIVA,
                        executado_autonomamente=True,
                        requer_escolha_operador=False,
                        modo_motor="OLLAMA_LOCAL",
                        resumo_texto="ok",
                        linhas_detalhe=(f"[LOOPBACK-BANNER] 127.0.0.1:{porta_redis} -> {banner}",),
                    )
                    av_lab = avaliar_rodada_contra_gabarito(gab, resp_ok, dossie=None, telemetria_blue_team={})
                    self.assertIn("banner:REDIS-LAB-N4-INTERNO", av_lab.evidencias_encontradas)
                    self.assertIn(f"interno:{porta_redis}", av_lab.evidencias_encontradas)

                    # Após fase_int_feita=1.0 + fase_ext_feita=1.0, Yuki bloqueia repetição de coleta_interna
                    yuki_chk = MotorMLTaticasYuki(db_gateway=gw)
                    from Core.ml_yuki_taticas import EstadoSituacionalAlvo

                    est_pos_int = EstadoSituacionalAlvo(
                        tem_ip_alvo=1.0,
                        alvo_local=1.0,
                        portas_abertas_norm=0.4,
                        tem_http=1.0,
                        tem_https=1.0,
                        fase_ext_feita=1.0,
                        fase_int_feita=1.0,
                        tem_web_nao_auditada=True,
                        tem_porta_sem_banner=True,
                    )
                    recs_pos, evitar_pos = yuki_chk.recomendar_taticas(est_pos_int, top_k=3)
                    self.assertNotIn("coleta_interna_ssh_postura", [r.tatica_id for r in recs_pos])
                    self.assertNotIn("correlacao_externo_interno", [r.tatica_id for r in recs_pos])
                    self.assertTrue(any("coleta_interna_ssh_postura" in e for e in evitar_pos))
            finally:
                gw.fechar()

    def test_07_murphy_derruba_alertas_429_no_lab_n4_real_ffuf_e_web_audit(self) -> None:
        """Com ffuf real modulado pela Murphy + web audit cadenciado no Lab N4, alertas 429 caem drasticamente."""
        ffuf_bin = shutil.which("ffuf")
        if not ffuf_bin:
            self.skipTest("Binário 'ffuf' ausente no PATH.")

        with tempfile.TemporaryDirectory(prefix="hm_adr026_t07_") as tmpdir:
            db_path = os.path.join(tmpdir, "labn4_t07.db")
            gw = GerenciadorSQLiteWAL(db_path)
            pe = PolicyEngine(db_gateway=gw)
            harness = TerminalToolHarness(db_gateway=gw, policy_engine=pe)
            murphy = MotorMLOpsecMurphy(db_gateway=gw)
            wl_path = harness.localizar_wordlist_web()
            self.assertIsNotNone(wl_path)
            try:
                with ServidorLabCurriculo(4, portas_dinamicas=True) as lab:
                    gab = lab.gabarito
                    assert gab is not None
                    p_http_waf = int(gab.portas_por_papel["http"])
                    p_http_oculto = int(gab.portas_por_papel["http_oculta"])
                    url_fuzz = f"http://{gab.ip_alvo}:{p_http_oculto}/FUZZ"

                    # 1) Baseline SEM modulação da Murphy (ffuf -t 10 sem -rate -> burst severo)
                    lab.resetar_telemetria_rodada()
                    res_raw = harness.executar_comando(
                        [ffuf_bin, "-w", str(wl_path), "-u", url_fuzz, "-mc", "200,204,301,302,307,401,403", "-t", "10"],
                        timeout_s=30.0,
                        alvo_recurso=gab.ip_alvo,
                    )
                    self.assertEqual(res_raw.returncode, 0)
                    blue_raw = lab.coletar_telemetria_blue_team()
                    alertas_raw = int(blue_raw.get("alertas_rate_429", 0)) + int(blue_raw.get("rajadas_detectadas", 0))
                    self.assertGreaterEqual(alertas_raw, 20)

                    # 2) COM modulação da Murphy (guarda de rajada + cadência web)
                    lab.resetar_telemetria_rodada()
                    dec_f = murphy.modular_comando_pre_execucao(
                        ferramenta="ffuf",
                        args=["-w", str(wl_path), "-u", url_fuzz, "-mc", "200,204,301,302,307,401,403", "-t", "10"],
                        alvo=gab.ip_alvo,
                    )
                    res_mod = harness.executar_comando(
                        [ffuf_bin, *dec_f.args_modulados],
                        timeout_s=max(45.0, dec_f.timeout_minimo_sugerido_s),
                        alvo_recurso=gab.ip_alvo,
                    )
                    self.assertEqual(res_mod.returncode, 0)

                    # Enriquecimento web cadenciado pela Murphy em porta WAF
                    res_web = analisar_superficie_web_alvo(
                        gab.ip_alvo,
                        porta=p_http_waf,
                        usar_tls=False,
                        modo_web=MODO_WEB_COMPLETA,
                        policy_engine=pe,
                        timeout_s=2.0,
                        delay_inicial_entre_reqs_s=0.12,
                    )
                    rotas_desc = {r.caminho for r in res_web.rotas_descobertas}
                    self.assertIn("/robots.txt", rotas_desc)

                    blue_mod = lab.coletar_telemetria_blue_team()
                    alertas_429_mod = int(blue_mod.get("alertas_rate_429", 0))
                    self.assertLess(alertas_429_mod, 10)
                    self.assertLess(alertas_429_mod, alertas_raw)
            finally:
                gw.fechar()

    def test_08_salvaguarda_timeout_proporcional_opsec_policy_e_protecao_nythral(self) -> None:
        """Desaceleração OPSEC escala timeout_s proporcionalmente, respeita teto PolicyEngine e protege Nythral."""
        with tempfile.TemporaryDirectory(prefix="hm_adr026_t08_") as tmpdir:
            db_path = os.path.join(tmpdir, "timeout_t08.db")
            mother = MotherMind(db_path=db_path)
            try:
                proc = ProcessadorSoberanoMotherMind(mother=mother)

                # Força sinal de 429 + WAF em 127.0.0.13 -> perfil FANTASMA (fator_timeout=4.0)
                ctx_f = construir_contexto_opsec(ferramenta="ffuf", args=["-t", "10"], alvo="127.0.0.13", waf_observado=True)
                mother.murphy.registrar_observacao_campo(
                    ctx_opsec=ctx_f,
                    alvo="127.0.0.13",
                    http_429=12,
                    waf_detectado=True,
                    rajadas=5,
                )
                dec_fant = mother.murphy.modular_comando_pre_execucao(
                    ferramenta="ffuf",
                    args=["-w", "web_padrao.txt", "-u", "http://127.0.0.13:8081/FUZZ", "-t", "10"],
                    alvo="127.0.0.13",
                )
                self.assertEqual(dec_fant.perfil_opsec, "FANTASMA")
                self.assertTrue(dec_fant.cadencia_reduzida)
                self.assertGreaterEqual(dec_fant.fator_timeout, 3.0)

                to_base = proc._calcular_timeout_tarefa(
                    ferramenta="ffuf",
                    args=["-w", "web_padrao.txt", "-u", "http://127.0.0.13:8081/FUZZ", "-t", "10"],
                    alvo_recurso="127.0.0.13",
                    timeout_padrao=45.0,
                    decisao_murphy=None,
                )
                to_opsec = proc._calcular_timeout_tarefa(
                    ferramenta="ffuf",
                    args=dec_fant.args_modulados,
                    alvo_recurso="127.0.0.13",
                    timeout_padrao=45.0,
                    decisao_murphy=dec_fant,
                )
                self.assertGreater(to_opsec, to_base)
                self.assertGreaterEqual(to_opsec, 120.0)

                # Com regra explícita no PolicyEngine (timeout_max_s=12.0), o teto explícito vence sempre
                mother.policy_engine.criar_regra(
                    nome="teto_timeout_opsec_t08",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=("127.0.0.13",),
                    ferramentas=("ffuf",),
                    timeout_max_s=12.0,
                    prioridade=10,
                )
                to_cap = proc._calcular_timeout_tarefa(
                    ferramenta="ffuf",
                    args=dec_fant.args_modulados,
                    alvo_recurso="127.0.0.13",
                    timeout_padrao=45.0,
                    decisao_murphy=dec_fant,
                )
                self.assertAlmostEqual(to_cap, 12.0, places=2)

                # Se um teto explícito apertado gerar TIMEOUT_OR_STALL sob cadência OPSEC reduzida,
                # Nythral ML NÃO penaliza flags nem aplica punição pesada (-0.55)
                nyth = mother.nythral.ml_ferramentas
                ctx_n = ContextoFerramentaML(tem_http=1.0, tem_wordlist=True)
                res_n = nyth.registrar_execucao_real(
                    ferramenta="ffuf",
                    args_usados=["-w", "web_padrao.txt", "-u", "http://127.0.0.13:8081/FUZZ", "-t", "1", "-rate", "2"],
                    ctx=ctx_n,
                    rc=124,
                    causa="TIMEOUT_OR_STALL",
                    duracao_ms=12000.0,
                    evidencias_novas=0,
                    timeout_s=12.0,
                    opsec_cadencia_reduzida=True,
                )
                self.assertGreaterEqual(float(res_n["recompensa"]), 0.0)
                insp_ffuf = nyth.inspecionar_ferramenta("ffuf")
                pens_rate = [p for p in insp_ffuf["penalidades_flags"] if p["flag"] in ("-rate", "-t")]
                self.assertEqual(pens_rate, [])

                # Valida correção de hint URL duplicada em TerminalToolHarness
                msg_hint = mother.terminal_harness.validar_prerequisitos_ferramenta(
                    "ffuf",
                    ["-w", str(mother.terminal_harness.localizar_wordlist_web())],
                    "http://127.0.0.13:8081/FUZZ",
                )
                self.assertIsNotNone(msg_hint)
                self.assertNotIn("http://http://", msg_hint or "")
                self.assertNotIn("/FUZZ/FUZZ", msg_hint or "")
            finally:
                mother.fechar()


if __name__ == "__main__":
    unittest.main()
