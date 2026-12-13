"""
Suíte de Regressão Zero-Mocks — ADR-040: Integridade SHA-256 no Boot da Murphy ML,
Saúde Completa da Tríade (`INCOMPLETO` + Precedência Determinística), Hidratação
Read-Only da Nythral (`Core/web_api_dados.py`) e Badge `INCOMPLETO` na UI.

Valida 100% em stdlib, zero mocks, sobre SQLite WAL real em diretório temporário:
1. Boot válido da `MotorMLOpsecMurphy` restaura pesos idênticos (inclusive `b2_val == 0.0`)
   e certifica `SAUDAVEL` com a Tríade completa;
2. Adulteração persistida da Murphy no SQLite (peso alterado mantendo hash, hash adulterado,
   hash vazio, JSON corrompido, `NaN`/`Inf` mesmo com hash recalculado, e dimensão inválida)
   é rejeitada ANTES de ativar pesos em memória, preserva estado limpo em memória, sinaliza
   `corrupcao_boot_detectada=True`, faz `verificar_integridade_sha256()` retornar `False`,
   faz `auditar_saude_triade_ml()` retornar `CORRUPCAO_CRITICA`, e se recupera após rollback
   de checkpoint WAL válido;
3. `auditar_saude_triade_ml` exige os 3 motores (`yuki`, `nythral`, `murphy`) para `SAUDAVEL`,
   retorna `INCOMPLETO` listando motores ausentes quando faltar qualquer motor, e aplica a
   precedência determinística `CORRUPCAO_CRITICA > INCOMPLETO > ATENCAO > SAUDAVEL`;
4. `_hidratar_nythral_ro`, `_auditar_saude_ro`, `obter_status_ml_detalhado_ro` e
   `obter_overview_ro` hidratam os 3 motores estritamente em `?mode=ro` sem realizar qualquer
   escrita no SQLite (validado via SHA-256 do arquivo e permissão `0o444`), retornam `SAUDAVEL`
   em banco íntegro e `CORRUPCAO_CRITICA` em adulteração da Murphy ou Nythral;
5. `Core/web_assets/tab_ml_cve_gov.js`, `styles.css`, `app.js` e `tab_ops.js` tratam
   explicitamente `INCOMPLETO` com estilização própria (`badge-cyan`/`callout-cyan`),
   sem cair no fallback vermelho de corrupção crítica e com zero `innerHTML`.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

from Core.ml_blindagem import (
    STATUS_SAUDE_ATENCAO,
    STATUS_SAUDE_CORRUPCAO_CRITICA,
    STATUS_SAUDE_INCOMPLETO,
    STATUS_SAUDE_SAUDAVEL,
    GerenciadorCheckpointsTriadeML,
    auditar_saude_triade_ml,
)
from Core.ml_murphy_opsec import (
    MotorMLOpsecMurphy,
    construir_contexto_opsec,
)
from Core.ml_nythral_ferramentas import (
    ContextoFerramentaML,
    MotorMLFerramentasNythral,
)
from Core.ml_yuki_taticas import EstadoSituacionalAlvo, MotorMLTaticasYuki
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.web_api_dados import (
    _auditar_saude_ro,
    _hidratar_murphy_ro,
    _hidratar_nythral_ro,
    _hidratar_yuki_ro,
    obter_overview_ro,
    obter_status_ml_detalhado_ro,
)

RAIZ_REPO = Path(__file__).resolve().parent.parent


def _sha256_arquivo(caminho: Path) -> str:
    return hashlib.sha256(caminho.read_bytes()).hexdigest()


class TestADR040IntegridadeMurphyESaudeTriade(unittest.TestCase):
    """Testes reais (zero mocks, 0 ResourceWarning) para ADR-040 Murphy Boot + Tríade."""

    def test_01_murphy_boot_valido_restaura_pesos_identicos_e_saudavel(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr040_m_ok_") as tmp:
            db_path = os.path.join(tmp, "triade_ok.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                yuki = MotorMLTaticasYuki(db_gateway=gw)
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                murphy_orig = MotorMLOpsecMurphy(db_gateway=gw)

                # Banco recém-inicializado deve iniciar limpo e saudável com a Tríade completa
                self.assertFalse(murphy_orig.corrupcao_boot_detectada)
                self.assertEqual(murphy_orig.motivo_corrupcao_boot, "")
                self.assertTrue(murphy_orig.verificar_integridade_sha256())
                rel_ini = auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy_orig)
                self.assertEqual(rel_ini.status, STATUS_SAUDE_SAUDAVEL)
                self.assertEqual(rel_ini.motores_ausentes, ())
                self.assertTrue(rel_ini.to_dict()["triade_completa"])

                # Aplica observações reais em campo para alterar pesos e persistir novo SHA-256
                ctx_waf = construir_contexto_opsec(
                    ferramenta="ffuf",
                    args=["-t", "20", "-rate", "25"],
                    alvo="127.0.0.13",
                    waf_observado=True,
                )
                ctx_limpo = construir_contexto_opsec(
                    ferramenta="curl",
                    args=["-I"],
                    alvo="127.0.0.13",
                    waf_observado=False,
                )
                for _ in range(4):
                    murphy_orig.registrar_observacao_campo(
                        ctx_opsec=ctx_waf,
                        alvo="127.0.0.13",
                        http_429=2,
                        waf_detectado=True,
                    )
                    murphy_orig.registrar_observacao_campo(
                        ctx_opsec=ctx_limpo,
                        alvo="127.0.0.13",
                        http_429=0,
                        waf_detectado=False,
                    )

                w1_esp = [list(ln) for ln in murphy_orig.W1]
                b1_esp = list(murphy_orig.b1)
                w2_esp = list(murphy_orig.W2)
                b2_esp = float(murphy_orig.b2)
                ep_tot_esp = int(murphy_orig.episodios_totais)
                ep_sin_esp = int(murphy_orig.episodios_com_sinal)
                sha_esp = str(murphy_orig.sha256_ultimo)

                # Novo boot restaura exatamente os pesos treinados sem erro
                murphy_boot = MotorMLOpsecMurphy(db_gateway=gw)
                self.assertFalse(murphy_boot.corrupcao_boot_detectada)
                self.assertEqual(murphy_boot.motivo_corrupcao_boot, "")
                self.assertEqual(murphy_boot.W1, w1_esp)
                self.assertEqual(murphy_boot.b1, b1_esp)
                self.assertEqual(murphy_boot.W2, w2_esp)
                self.assertAlmostEqual(murphy_boot.b2, b2_esp, places=12)
                self.assertEqual(murphy_boot.episodios_totais, ep_tot_esp)
                self.assertEqual(murphy_boot.episodios_com_sinal, ep_sin_esp)
                self.assertEqual(murphy_boot.sha256_ultimo, sha_esp)
                self.assertTrue(murphy_boot.verificar_integridade_sha256())

                rel_boot = auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy_boot)
                self.assertEqual(rel_boot.status, STATUS_SAUDE_SAUDAVEL)
                self.assertTrue(rel_boot.sha256_ok_murphy)
                self.assertFalse(rel_boot.requer_rollback_automatico)

                # Edge case b2_val == 0.0 (zero falsy) deve carregar íntegro sem desvio de hash
                murphy_orig.b2 = 0.0
                murphy_orig._persistir_modelo()
                murphy_b2_zero = MotorMLOpsecMurphy(db_gateway=gw)
                self.assertFalse(murphy_b2_zero.corrupcao_boot_detectada)
                self.assertEqual(murphy_b2_zero.b2, 0.0)
                self.assertTrue(murphy_b2_zero.verificar_integridade_sha256())
                self.assertEqual(
                    auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy_b2_zero).status,
                    STATUS_SAUDE_SAUDAVEL,
                )
            finally:
                gw.fechar()

    def test_02_murphy_boot_rejeita_payload_adulterado_e_reporta_corrupcao_critica(self) -> None:
        baseline_limpo = MotorMLOpsecMurphy(db_gateway=None)
        ctx_probe = construir_contexto_opsec(
            ferramenta="ffuf",
            args=["-t", "10"],
            alvo="127.0.0.1",
            waf_observado=False,
        )

        cenarios = (
            "peso_alterado_mantendo_hash",
            "hash_adulterado",
            "hash_vazio",
            "json_corrompido",
            "peso_nan_com_hash_recalculado",
            "peso_inf_b2_sqlite",
            "dimensao_invalida",
        )

        for cenario in cenarios:
            with self.subTest(cenario=cenario):
                with tempfile.TemporaryDirectory(prefix=f"hm_adr040_{cenario[:12]}_") as tmp:
                    db_path = os.path.join(tmp, "tamper.db")
                    gw = GerenciadorSQLiteWAL(db_path)
                    try:
                        yuki = MotorMLTaticasYuki(db_gateway=gw)
                        nyth = MotorMLFerramentasNythral(db_gateway=gw)
                        murphy_seed = MotorMLOpsecMurphy(db_gateway=gw)
                        murphy_seed.registrar_observacao_campo(
                            ctx_opsec=ctx_probe,
                            alvo="127.0.0.1",
                            http_429=3,
                            waf_detectado=True,
                        )
                        ckpt_mgr = GerenciadorCheckpointsTriadeML(gw)
                        ckpt_bom = ckpt_mgr.criar_checkpoint(
                            yuki,
                            nyth,
                            murphy_ml=murphy_seed,
                            motivo="pre_tamper",
                            nivel_lab=4,
                        )
                        w1_treinado = [list(ln) for ln in murphy_seed.W1]

                        if cenario == "peso_alterado_mantendo_hash":
                            w1_bad = [list(ln) for ln in w1_treinado]
                            w1_bad[0][0] = 999.123456
                            with gw.transacao_escrita() as conn:
                                conn.execute(
                                    "UPDATE ml_murphy_modelo SET w1_json = ? WHERE id = 1",
                                    (json.dumps(w1_bad, separators=(",", ":")),),
                                )
                        elif cenario == "hash_adulterado":
                            with gw.transacao_escrita() as conn:
                                conn.execute(
                                    "UPDATE ml_murphy_modelo SET sha256_pesos = ? WHERE id = 1",
                                    ("f" * 64,),
                                )
                        elif cenario == "hash_vazio":
                            with gw.transacao_escrita() as conn:
                                conn.execute(
                                    "UPDATE ml_murphy_modelo SET sha256_pesos = '' WHERE id = 1"
                                )
                        elif cenario == "json_corrompido":
                            with gw.transacao_escrita() as conn:
                                conn.execute("PRAGMA ignore_check_constraints = ON")
                                try:
                                    conn.execute(
                                        "UPDATE ml_murphy_modelo SET w1_json = '{corrompido' WHERE id = 1"
                                    )
                                finally:
                                    conn.execute("PRAGMA ignore_check_constraints = OFF")
                        elif cenario == "peso_nan_com_hash_recalculado":
                            w1_nan = [list(ln) for ln in w1_treinado]
                            w1_nan[0][0] = float("nan")
                            sha_nan = MotorMLOpsecMurphy._calcular_sha256_de_campos(
                                w1_nan,
                                murphy_seed.b1,
                                murphy_seed.W2,
                                murphy_seed.b2,
                                murphy_seed.episodios_totais,
                                murphy_seed.episodios_com_sinal,
                            )
                            with gw.transacao_escrita() as conn:
                                conn.execute("PRAGMA ignore_check_constraints = ON")
                                try:
                                    conn.execute(
                                        "UPDATE ml_murphy_modelo SET w1_json = ?, sha256_pesos = ? WHERE id = 1",
                                        (json.dumps(w1_nan, allow_nan=True), sha_nan),
                                    )
                                finally:
                                    conn.execute("PRAGMA ignore_check_constraints = OFF")
                        elif cenario == "peso_inf_b2_sqlite":
                            with gw.transacao_escrita() as conn:
                                conn.execute("UPDATE ml_murphy_modelo SET b2_val = 9e999 WHERE id = 1")
                        elif cenario == "dimensao_invalida":
                            with gw.transacao_escrita() as conn:
                                conn.execute(
                                    "UPDATE ml_murphy_modelo SET w1_json = ? WHERE id = 1",
                                    (json.dumps([[0.1, 0.2]]),),
                                )

                        # Boot sobre banco adulterado não quebra com exceção, mas RECUSA ativar pesos adulterados
                        murphy_boot = MotorMLOpsecMurphy(db_gateway=gw)
                        self.assertTrue(murphy_boot.corrupcao_boot_detectada)
                        self.assertTrue(bool(murphy_boot.motivo_corrupcao_boot))
                        self.assertEqual(murphy_boot.W1, baseline_limpo.W1)
                        self.assertEqual(murphy_boot.b1, baseline_limpo.b1)
                        self.assertEqual(murphy_boot.W2, baseline_limpo.W2)
                        self.assertEqual(murphy_boot.b2, baseline_limpo.b2)
                        self.assertEqual(murphy_boot.episodios_totais, 0)
                        self.assertEqual(murphy_boot.episodios_com_sinal, 0)
                        self.assertTrue(murphy_boot.verificar_finitude_pesos())

                        # Inferência continua numericamente segura (sem contaminar com NaN/Inf/pesos adulterados)
                        prob_f, _, _, _, _ = murphy_boot.prever_risco_deteccao(ctx_probe)
                        self.assertTrue(math.isfinite(prob_f))
                        self.assertGreater(prob_f, 0.0)
                        self.assertLess(prob_f, 1.0)

                        # Verificação de integridade e auditoria da Tríade reportam CORRUPCAO_CRITICA
                        self.assertFalse(murphy_boot.verificar_integridade_sha256())
                        st_m = murphy_boot.obter_resumo_status()
                        self.assertFalse(st_m["integridade_sha256_ok"])
                        self.assertTrue(st_m["corrupcao_boot_detectada"])
                        self.assertTrue(bool(st_m["motivo_corrupcao_boot"]))

                        rel_bad = auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy_boot)
                        self.assertEqual(rel_bad.status, STATUS_SAUDE_CORRUPCAO_CRITICA)
                        self.assertTrue(rel_bad.requer_rollback_automatico)
                        self.assertFalse(rel_bad.sha256_ok_murphy)
                        self.assertTrue(
                            any("boot" in a.lower() or "sha-256" in a.lower() for a in rel_bad.achados)
                        )

                        # Rollback de checkpoint válido recupera a Murphy para SAUDAVEL
                        ckpt_mgr.restaurar_checkpoint(
                            yuki,
                            nyth,
                            murphy_ml=murphy_boot,
                            checkpoint_id=ckpt_bom,
                        )
                        self.assertFalse(murphy_boot.corrupcao_boot_detectada)
                        self.assertEqual(murphy_boot.motivo_corrupcao_boot, "")
                        self.assertTrue(murphy_boot.verificar_integridade_sha256())
                        self.assertEqual(
                            auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy_boot).status,
                            STATUS_SAUDE_SAUDAVEL,
                        )
                    finally:
                        gw.fechar()

    def test_03_saude_triade_exige_tres_motores_incompleto_e_precedencia_severidade(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr040_prec_") as tmp:
            gw = GerenciadorSQLiteWAL(os.path.join(tmp, "prec.db"))
            try:
                yuki = MotorMLTaticasYuki(db_gateway=gw)
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                murphy = MotorMLOpsecMurphy(db_gateway=gw)

                # 1) Tríade completa e saudável -> SAUDAVEL
                rel_full = auditar_saude_triade_ml(yuki, nyth, murphy_ml=murphy)
                self.assertEqual(rel_full.status, STATUS_SAUDE_SAUDAVEL)
                self.assertEqual(rel_full.motores_ausentes, ())
                self.assertTrue(rel_full.to_dict()["triade_completa"])
                self.assertFalse(rel_full.requer_rollback_automatico)

                # 2) Qualquer motor ausente -> INCOMPLETO listando os ausentes (nunca SAUDAVEL)
                combinacoes = (
                    ((yuki, nyth, None), ("murphy",)),
                    ((yuki, None, murphy), ("nythral",)),
                    ((None, nyth, murphy), ("yuki",)),
                    ((yuki, None, None), ("nythral", "murphy")),
                    ((None, None, None), ("yuki", "nythral", "murphy")),
                )
                for (y_arg, n_arg, m_arg), ausentes_esp in combinacoes:
                    rel_inc = auditar_saude_triade_ml(y_arg, n_arg, murphy_ml=m_arg)
                    self.assertEqual(rel_inc.status, STATUS_SAUDE_INCOMPLETO)
                    self.assertEqual(rel_inc.motores_ausentes, ausentes_esp)
                    self.assertFalse(rel_inc.to_dict()["triade_completa"])
                    self.assertEqual(rel_inc.to_dict()["motores_ausentes"], list(ausentes_esp))
                    self.assertFalse(rel_inc.requer_rollback_automatico)
                    for nome_m in ausentes_esp:
                        self.assertTrue(
                            any(nome_m in a.lower() for a in rel_inc.achados),
                            f"Motor ausente '{nome_m}' não diagnosticado em achados: {rel_inc.achados}",
                        )

                # 3) Precedência INCOMPLETO > ATENCAO quando falta motor e há aviso operacional
                rel_inc_warn = auditar_saude_triade_ml(
                    yuki,
                    None,
                    murphy_ml=murphy,
                    episodios_quarentena=2,
                )
                self.assertEqual(rel_inc_warn.status, STATUS_SAUDE_INCOMPLETO)
                self.assertEqual(rel_inc_warn.motores_ausentes, ("nythral",))

                # 4) Tríade completa + aviso operacional -> ATENCAO
                rel_warn = auditar_saude_triade_ml(
                    yuki,
                    nyth,
                    murphy_ml=murphy,
                    episodios_quarentena=2,
                )
                self.assertEqual(rel_warn.status, STATUS_SAUDE_ATENCAO)
                self.assertEqual(rel_warn.motores_ausentes, ())
                self.assertFalse(rel_warn.requer_rollback_automatico)

                # 5) Precedência CORRUPCAO_CRITICA > INCOMPLETO (corrupção em motor presente + outro ausente)
                murphy_corrompida = MotorMLOpsecMurphy(db_gateway=None)
                murphy_corrompida.W1[0][0] = float("nan")
                rel_crit_parc = auditar_saude_triade_ml(None, None, murphy_ml=murphy_corrompida)
                self.assertEqual(rel_crit_parc.status, STATUS_SAUDE_CORRUPCAO_CRITICA)
                self.assertTrue(rel_crit_parc.requer_rollback_automatico)
                self.assertEqual(rel_crit_parc.motores_ausentes, ("yuki", "nythral"))
                self.assertFalse(rel_crit_parc.pesos_finitos_ok)

                yuki_corrompida = MotorMLTaticasYuki(db_gateway=None)
                yuki_corrompida.sha256_ultimo = "adulterado_mem"
                rel_crit_y = auditar_saude_triade_ml(yuki_corrompida, None, murphy_ml=None)
                self.assertEqual(rel_crit_y.status, STATUS_SAUDE_CORRUPCAO_CRITICA)
                self.assertTrue(rel_crit_y.requer_rollback_automatico)
                self.assertEqual(rel_crit_y.motores_ausentes, ("nythral", "murphy"))
            finally:
                gw.fechar()

    def test_04_api_ro_hidrata_nythral_sem_escritas_e_detecta_corrupcao_murphy_e_nythral(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr040_ro_") as tmp:
            db_file = Path(tmp) / "triade_ro.db"
            gw = GerenciadorSQLiteWAL(str(db_file))
            try:
                yuki = MotorMLTaticasYuki(db_gateway=gw)
                nyth = MotorMLFerramentasNythral(db_gateway=gw)
                murphy = MotorMLOpsecMurphy(db_gateway=gw)

                est = EstadoSituacionalAlvo(tem_ip_alvo=1.0, tem_http=1.0, postura_red=1.0)
                yuki.registrar_episodio(est, "recon_portas_inicial", 0.65)
                ctx_n = ContextoFerramentaML(alvo_local=1.0, tem_http=1.0, postura_red=1.0)
                nyth.registrar_execucao_real(
                    ferramenta="curl",
                    args_usados=["-s", "-S", "-I", "-m", "5", "http://127.0.0.1/"],
                    ctx=ctx_n,
                    rc=0,
                    causa="SUCESSO",
                    duracao_ms=42.0,
                )
                nyth.registrar_resultado_sonda_padrao(
                    "GET|ms=0|diff=0|ext=0|crit=json|rota=colecao_ou_raiz|auth=1",
                    prova_confirmada=True,
                    status_http=200,
                )
                ctx_m = construir_contexto_opsec(
                    ferramenta="curl",
                    args=["-I"],
                    alvo="127.0.0.1",
                    waf_observado=False,
                )
                murphy.registrar_observacao_campo(ctx_opsec=ctx_m, alvo="127.0.0.1", http_429=0)
                esperado_ativas = nyth.obter_resumo_status()["receitas_ativas"]
            finally:
                gw.fechar()

            # Consolida WAL para arquivo único antes de validar modo estritamente read-only (0o444)
            conn_flush = sqlite3.connect(str(db_file), isolation_level=None)
            try:
                conn_flush.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                conn_flush.execute("PRAGMA journal_mode=DELETE")
            finally:
                conn_flush.close()

            sha_antes = _sha256_arquivo(db_file)
            tam_antes = db_file.stat().st_size

            # Torna o arquivo estritamente somente leitura no SO (0o444) para provar zero escritas SQLite
            os.chmod(db_file, 0o444)
            try:
                conn_ro = sqlite3.connect(db_file.as_uri() + "?mode=ro", uri=True)
                try:
                    tabs = {
                        str(r[0])
                        for r in conn_ro.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                    }
                    yuki_mem, yuki_info = _hidratar_yuki_ro(conn_ro, tabs)
                    nyth_mem, nyth_info = _hidratar_nythral_ro(conn_ro, tabs)
                    murphy_mem, murphy_info = _hidratar_murphy_ro(conn_ro, tabs)

                    self.assertIsInstance(nyth_mem, MotorMLFerramentasNythral)
                    self.assertIsNone(nyth_mem.db_gateway)
                    self.assertEqual(nyth_mem.obter_resumo_status()["receitas_ativas"], esperado_ativas)
                    self.assertEqual(nyth_mem.obter_resumo_status()["padroes_sondas_aprendidos"], 1)
                    self.assertTrue(nyth_mem.verificar_finitude_matrizes())

                    saude_ro = _auditar_saude_ro(
                        yuki_mem,
                        yuki_info,
                        nyth_mem,
                        nyth_info,
                        murphy_mem,
                        murphy_info,
                    )
                    self.assertEqual(saude_ro["status"], STATUS_SAUDE_SAUDAVEL)
                    self.assertTrue(saude_ro["triade_completa"])
                    self.assertEqual(saude_ro["motores_ausentes"], [])
                    self.assertFalse(saude_ro["requer_rollback_automatico"])

                    # Parcial direto em _auditar_saude_ro com nythral_mem=None deve reportar INCOMPLETO
                    saude_ro_parc = _auditar_saude_ro(
                        yuki_mem,
                        yuki_info,
                        None,
                        nyth_info,
                        murphy_mem,
                        murphy_info,
                    )
                    self.assertEqual(saude_ro_parc["status"], STATUS_SAUDE_INCOMPLETO)
                    self.assertEqual(saude_ro_parc["motores_ausentes"], ["nythral"])
                finally:
                    conn_ro.close()

                det_ro = obter_status_ml_detalhado_ro(str(db_file))
                self.assertEqual(det_ro["saude"]["status"], STATUS_SAUDE_SAUDAVEL)
                self.assertTrue(det_ro["saude"]["triade_completa"])
                self.assertEqual(det_ro["saude"]["motores_ausentes"], [])

                ov_ro = obter_overview_ro(str(db_file), modo_somente_leitura=True)
                self.assertEqual(ov_ro["saude_ml"]["status"], STATUS_SAUDE_SAUDAVEL)
                self.assertEqual(ov_ro["saude_ml"]["motores_ausentes"], [])
            finally:
                os.chmod(db_file, 0o600)

            self.assertEqual(_sha256_arquivo(db_file), sha_antes)
            self.assertEqual(db_file.stat().st_size, tam_antes)
            self.assertFalse(Path(str(db_file) + "-wal").exists())

            # Adulteração nos pesos da Murphy no SQLite -> _auditar_saude_ro & obter_status_ml_detalhado_ro retornam CORRUPCAO_CRITICA
            baseline_m = MotorMLOpsecMurphy(db_gateway=None)
            conn_w = sqlite3.connect(str(db_file))
            try:
                row_w1 = conn_w.execute("SELECT w1_json FROM ml_murphy_modelo WHERE id = 1").fetchone()
                assert row_w1 is not None
                w1_mod = json.loads(str(row_w1[0]))
                w1_mod[0][0] = 777.5
                conn_w.execute(
                    "UPDATE ml_murphy_modelo SET w1_json = ? WHERE id = 1",
                    (json.dumps(w1_mod, separators=(",", ":")),),
                )
                conn_w.commit()
            finally:
                conn_w.close()

            conn_ro_m = sqlite3.connect(db_file.as_uri() + "?mode=ro", uri=True)
            try:
                tabs_m = {
                    str(r[0])
                    for r in conn_ro_m.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                murphy_ro_bad, info_m_bad = _hidratar_murphy_ro(conn_ro_m, tabs_m)
                self.assertTrue(murphy_ro_bad.corrupcao_boot_detectada)
                self.assertEqual(murphy_ro_bad.W1, baseline_m.W1)
                self.assertFalse(info_m_bad["status"]["integridade_sha256_ok"])
            finally:
                conn_ro_m.close()

            det_corrupt_m = obter_status_ml_detalhado_ro(str(db_file))
            self.assertEqual(det_corrupt_m["saude"]["status"], STATUS_SAUDE_CORRUPCAO_CRITICA)
            self.assertFalse(det_corrupt_m["saude"]["sha256_ok_murphy"])
            self.assertTrue(det_corrupt_m["saude"]["requer_rollback_automatico"])

            # Adulteração na Nythral (matriz não-finita no SQLite) também é detectada via hidratação RO
            conn_w2 = sqlite3.connect(str(db_file))
            try:
                conn_w2.execute(
                    "UPDATE ml_nythral_receitas SET a_inv_json = '[[NaN]]' WHERE rowid = (SELECT MIN(rowid) FROM ml_nythral_receitas)"
                )
                conn_w2.commit()
            finally:
                conn_w2.close()

            conn_ro_n = sqlite3.connect(db_file.as_uri() + "?mode=ro", uri=True)
            try:
                tabs_n = {
                    str(r[0])
                    for r in conn_ro_n.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                nyth_ro_bad, nyth_info_bad = _hidratar_nythral_ro(conn_ro_n, tabs_n)
                self.assertFalse(nyth_ro_bad.verificar_finitude_matrizes())
                self.assertFalse(nyth_info_bad["status"]["matrizes_finitas"])
            finally:
                conn_ro_n.close()

    def test_05_ui_tab_ml_cve_gov_trata_incompleto_sem_fallback_vermelho_e_zero_innerhtml(self) -> None:
        tab_ml = (RAIZ_REPO / "Core" / "web_assets" / "tab_ml_cve_gov.js").read_text(encoding="utf-8")
        styles = (RAIZ_REPO / "Core" / "web_assets" / "styles.css").read_text(encoding="utf-8")
        app_js = (RAIZ_REPO / "Core" / "web_assets" / "app.js").read_text(encoding="utf-8")
        tab_ops = (RAIZ_REPO / "Core" / "web_assets" / "tab_ops.js").read_text(encoding="utf-8")

        # 1) tab_ml_cve_gov.js diferencia explicitamente os 4 estados sem mandar INCOMPLETO para badge-crimson
        self.assertIn('sd.status === "SAUDAVEL"', tab_ml)
        self.assertIn('sd.status === "ATENCAO"', tab_ml)
        self.assertIn('sd.status === "INCOMPLETO"', tab_ml)
        self.assertIn('sd.status === "CORRUPCAO_CRITICA"', tab_ml)
        self.assertIn('"badge-cyan"', tab_ml)
        self.assertIn('"callout-cyan"', tab_ml)
        self.assertIn('"badge-neutral"', tab_ml)
        self.assertIn("motores_ausentes", tab_ml)

        # Garante que badge-crimson só é atribuído explicitamente a CORRUPCAO_CRITICA
        idx_inc = tab_ml.index('sd.status === "INCOMPLETO"')
        idx_crit = tab_ml.index('sd.status === "CORRUPCAO_CRITICA"')
        self.assertLess(idx_inc, idx_crit)
        trecho_inc = tab_ml[idx_inc:idx_crit]
        self.assertIn('"badge-cyan"', trecho_inc)
        self.assertNotIn('"badge-crimson"', trecho_inc)

        # 2) styles.css possui estilização dedicada para badge-cyan e callout-cyan
        self.assertIn(".badge-cyan", styles)
        self.assertIn(".callout-cyan", styles)

        # 3) app.js e tab_ops.js não exibem fallback enganoso "OK" quando status está ausente
        self.assertIn('sd.status || "INCOMPLETO"', app_js)
        self.assertIn('sd.status || "INCOMPLETO"', tab_ops)

        # 4) Invariante de segurança XSS: zero innerHTML nos assets tocados
        for nome_a, conteudo in (
            ("tab_ml_cve_gov.js", tab_ml),
            ("app.js", app_js),
            ("tab_ops.js", tab_ops),
        ):
            self.assertNotIn("innerHTML", conteudo, f"innerHTML proibido encontrado em {nome_a}")


if __name__ == "__main__":
    unittest.main()
