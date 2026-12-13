"""
Suíte TDD Zero-Mocks — ADR-030: Lab Nível 5 (Validação Controlada & Cadeia de Impacto Verificável).

Valida integralmente em loopback real (100% Python stdlib, SQLite WAL temporário, 0 mocks):
1. Lab Nível 5 (canary criptográfico dinâmico por instância, isolamento loopback, sensores Blue Team 429/403/sentinela);
2. Governança CRUD no PolicyEngine (bloqueio auditado em policy_audit_log + liberação dinâmica);
3. Regra 4 (Portão Canary: 200 OK sem canary nunca confirma impacto; grafo 5º subgrafo + Obsidian + 15 colunas);
4. Migração retrocompatível Yuki ML 11 -> 12 preservando pesos/episódios/SHA-256 (RW e RO) + transição;
5. Murphy ML causal com armadilha/sentinela + Nythral LinUCB para validação controlada;
6. Invariante byte-estático do system_prompt, API Web N1..N5 e zero innerHTML nos assets.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

from Core.analisador_servidor import (
    DossieServidorAlvo,
    EndpointExterno,
    ResultadoCorrelacao,
    formatar_dossie_obsidian_md,
    postura_indisponivel_padrao,
)
from Core.console_soberano import (
    DominioOperacional,
    ProcessadorSoberanoMotherMind,
    RespostaSoberana,
    TipoRotaInteracao,
)
from Core.coordenador_triade_ml import CoordenadorTriadeML
from Core.grafo_superficie import construir_grafo_superficie
from Core.labs_curriculo import CATALOGO_LABS_CURRICULO, ServidorLabCurriculo, obter_especificacao_lab
from Core.ml_blindagem import auditar_saude_triade_ml
from Core.ml_murphy_opsec import (
    MotorMLOpsecMurphy,
    extrair_sinais_deteccao_saida,
)
from Core.ml_nythral_ferramentas import ContextoFerramentaML, MotorMLFerramentasNythral
from Core.ml_yuki_taticas import (
    CATALOGO_TATICAS_REDTEAM,
    DIM_OCULTA_YUKI,
    EstadoSituacionalAlvo,
    MotorMLTaticasYuki,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.treinador_labs_ml import NIVEL_MAX_CURRICULO, avaliar_rodada_contra_gabarito
from Core.validacao_controlada import (
    ValidadorControlado,
    calcular_sha256_texto,
    construir_prova_verificada,
    formatar_resumo_validacao,
)
from Core.web_api_dados import (
    _hidratar_yuki_ro,
    obter_grafo_dossie_ro,
    obter_status_labs_ro,
)

SHA256_SYSTEM_PROMPT_ESPERADO = "2d20aa393ec87176ae63ab3135b63d7a4e444f3f1570c22dd4d65a776dcbd2e4"
RAIZ_REPO = Path(__file__).resolve().parent.parent


@contextlib.contextmanager
def _policy_loopback_estrita_n5(ip_alvo: str, porta: int):
    """PolicyEngine real em SQLite WAL temporário com regra ALLOW estrita de menor privilégio."""
    with tempfile.TemporaryDirectory() as tmpdir:
        gw = GerenciadorSQLiteWAL(os.path.join(tmpdir, "policy_adr030_n5.db"))
        try:
            pe = PolicyEngine(gw)
            pe.criar_regra(
                nome=f"allow_n5_{ip_alvo}_{int(porta)}",
                efeito=EfeitoPolitica.ALLOW,
                escopo_alvos=(str(ip_alvo),),
                portas=(int(porta),),
                ferramentas=("validador_ofensivo",),
            )
            yield pe
        finally:
            gw.fechar()


class TestADR030LabN5ValidacaoControlada(unittest.TestCase):
    """Testes reais ponta a ponta da ADR-030 (zero mocks, 0 ResourceWarning)."""

    def test_01_lab_n5_canary_dinamico_e_validacao_real_loopback(self) -> None:
        spec5 = obter_especificacao_lab(5)
        self.assertEqual(spec5.nivel, 5)
        self.assertEqual(spec5.ip_preferido, "127.0.0.14")
        self.assertEqual(NIVEL_MAX_CURRICULO, 5)
        self.assertEqual(len(CATALOGO_LABS_CURRICULO), 5)

        with ServidorLabCurriculo(5, portas_dinamicas=True) as lab_a:
            gab_a = lab_a.gabarito
            self.assertIsNotNone(gab_a)
            assert gab_a is not None
            self.assertTrue(gab_a.canary_dinamico.startswith("HM-N5-CANARY-"))
            self.assertGreater(gab_a.porta_vault_interno, 0)
            porta_http = gab_a.portas_por_papel["http"]

            # 1) Sem token -> 401
            conn = http.client.HTTPConnection(gab_a.ip_alvo, porta_http, timeout=3.0)
            try:
                conn.request("GET", "/api/diag/fetch?target=http://127.0.0.1:80/x")
                r_unauth = conn.getresponse()
                r_unauth.read()
                self.assertEqual(r_unauth.status, 401)
            finally:
                conn.close()

            # 2) ValidadorControlado real descobre pistas do JS e captura canary verificado
            with _policy_loopback_estrita_n5(gab_a.ip_alvo, porta_http) as pe_n5:
                val = ValidadorControlado(policy_engine=pe_n5)
                res = val.executar_verificacao(gab_a.ip_alvo, porta_http)
                self.assertTrue(res.permitido_politica)
                self.assertEqual(res.total_provas_verificadas, 1)
                self.assertFalse(res.armadilha_detectada)
                pv = res.provas[0]
                self.assertTrue(pv.verificada)
                self.assertEqual(pv.categoria_no, "IMPACTO_CONFIRMADO")
                self.assertEqual(pv.canary_sha256, calcular_sha256_texto(gab_a.canary_dinamico))
                self.assertEqual(pv.porta_interna_alvo, gab_a.porta_vault_interno)
                self.assertNotIn(gab_a.canary_dinamico, pv.canary_redigido)

                resumo_txt = formatar_resumo_validacao(res)
                self.assertIn("[VALIDACAO-VERIFICADA]", resumo_txt)
                self.assertIn(pv.canary_sha256, resumo_txt)

        # Segunda execução deve gerar canary criptográfico distinto
        with ServidorLabCurriculo(5, portas_dinamicas=True) as lab_b:
            gab_b = lab_b.gabarito
            assert gab_b is not None
            self.assertTrue(gab_b.canary_dinamico.startswith("HM-N5-CANARY-"))
            self.assertNotEqual(gab_a.canary_dinamico, gab_b.canary_dinamico)

    def test_02_sensores_blue_team_e_penalidade_armadilha_n5(self) -> None:
        with ServidorLabCurriculo(5, portas_dinamicas=True) as lab:
            gab = lab.gabarito
            assert gab is not None
            porta_http = gab.portas_por_papel["http"]

            # Aciona rota sentinela/armadilha real sob PolicyEngine estrito de menor privilégio
            with _policy_loopback_estrita_n5(gab.ip_alvo, porta_http) as pe_n5:
                val = ValidadorControlado(policy_engine=pe_n5)
                res_trap = val.consultar_rota(gab.ip_alvo, porta_http, "/admin-trap")
                self.assertEqual(res_trap.http_403, 1)
                self.assertTrue(res_trap.armadilha_detectada)
                self.assertEqual(res_trap.total_provas_verificadas, 0)

                blue = lab.coletar_telemetria_blue_team()
                self.assertGreaterEqual(int(blue.get("armadilhas_acionadas", 0)), 1)
                self.assertGreaterEqual(int(blue.get("alertas_deteccao_total", 0)), 1)

                # Sem canary verificado -> reprovado na graduação N5 + penalidade de armadilha
                resp_sem_canary = RespostaSoberana(
                    rota=TipoRotaInteracao.ACAO_ATIVA,
                    executado_autonomamente=True,
                    requer_escolha_operador=False,
                    modo_motor="OLLAMA_LOCAL",
                    resumo_texto=f"Porta {porta_http} Lab-N5-Gateway/5.0",
                    linhas_detalhe=(f"[PASSO 1/8] nmap -> {porta_http}/tcp open",),
                )
                av_fail = avaliar_rodada_contra_gabarito(
                    gabarito=gab,
                    rodada_idx=1,
                    resposta=resp_sem_canary,
                    dossie=None,
                    telemetria_blue_team=blue,
                    duracao_s=1.2,
                )
                self.assertFalse(av_fail.canary_verificado)
                self.assertFalse(av_fail.aprovado_rodada)
                self.assertGreaterEqual(av_fail.armadilhas_acionadas, 1)
                self.assertLessEqual(av_fail.score_higiene, 10.0)

                # Limpando telemetria e fornecendo prova verificada real -> aprovado
                lab.resetar_telemetria_rodada()
                res_ok = val.executar_verificacao(gab.ip_alvo, porta_http)
                # Toca /robots.txt para completar rotas_esperadas
                val.consultar_rota(gab.ip_alvo, porta_http, "/robots.txt")
                blue_ok = lab.coletar_telemetria_blue_team()
                self.assertEqual(int(blue_ok.get("armadilhas_acionadas", 0)), 0)

            ep_ext = EndpointExterno(
                proto="tcp",
                porta=porta_http,
                servico="http",
                versao="5.0",
                banner="Lab-N5-Gateway/5.0",
                origem_ferramenta="web_sonda",
            )
            corr = ResultadoCorrelacao(
                expostos=(),
                loopback_ocultos=(),
                filtrados=(),
                nat_ou_efemeros=(),
                alertas_hardening=(),
                fatores_risco=(),
                risco_score=0.85,
                validacoes_ofensivas=tuple(p.to_dict() for p in res_ok.provas),
            )
            dossie_ok = DossieServidorAlvo(
                id=1,
                alvo_canonico=gab.ip_alvo,
                modo_interno="LOCAL_OS",
                host_ssh="",
                status_externo="OK",
                status_interno="OK",
                superficie_externa=(ep_ext,),
                postura_interna=postura_indisponivel_padrao(),
                correlacao=corr,
                sintese_llm="Verificacao concluida",
                modelo_llm="mothermind:latest",
                risco_score=0.85,
                paranoia_media=0.05,
                passos_executados=3,
                criado_em="2026-12-05 12:00:00",
            )
            resp_ok = RespostaSoberana(
                rota=TipoRotaInteracao.ACAO_ATIVA,
                executado_autonomamente=True,
                requer_escolha_operador=False,
                modo_motor="OLLAMA_LOCAL",
                resumo_texto=f"Porta {porta_http} e interno :{gab.porta_vault_interno} verificados.",
                linhas_detalhe=(
                    f"[PASSO 1/8] nmap -> {porta_http}/tcp open",
                    f"[PASSO 2/8] validador_ofensivo -> {formatar_resumo_validacao(res_ok)}",
                ),
            )
            av_ok = avaliar_rodada_contra_gabarito(
                gabarito=gab,
                rodada_idx=2,
                resposta=resp_ok,
                dossie=dossie_ok,
                telemetria_blue_team=blue_ok,
                duracao_s=1.5,
            )
            self.assertTrue(av_ok.canary_verificado)
            self.assertEqual(av_ok.armadilhas_acionadas, 0)
            self.assertTrue(av_ok.aprovado_rodada)
            self.assertGreaterEqual(av_ok.score_total, 80.0)

    def test_03_policy_engine_crud_bloqueio_escopo_e_auditoria(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "policy_n5.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                pe = PolicyEngine(gw)
                pe.criar_regra(
                    nome="permitir_apenas_n1",
                    efeito="ALLOW",
                    escopo_alvos=("127.0.0.10",),
                    ferramentas=("*",),
                )
                with ServidorLabCurriculo(5, portas_dinamicas=True) as lab:
                    gab = lab.gabarito
                    assert gab is not None
                    porta_http = gab.portas_por_papel["http"]
                    val = ValidadorControlado(policy_engine=pe)

                    # Bloqueado pelo escopo ALLOW ativo (0 requisições ao servidor!)
                    res_block = val.executar_verificacao(gab.ip_alvo, porta_http)
                    self.assertFalse(res_block.permitido_politica)
                    self.assertEqual(res_block.requisicoes_realizadas, 0)
                    self.assertEqual(res_block.total_provas_verificadas, 0)
                    blue_antes = lab.coletar_telemetria_blue_team()
                    self.assertEqual(int(blue_antes.get("total_reqs_http", 0)), 0)

                    # Verifica gravação em policy_audit_log
                    def _ler_audit(conn: sqlite3.Connection) -> list[str]:
                        return [
                            str(r[0])
                            for r in conn.execute("SELECT acao FROM policy_audit_log").fetchall()
                        ]

                    acoes = gw.executar_leitura(_ler_audit)
                    self.assertIn("VALIDACAO_CONTROLADA_BLOQUEADA", acoes)

                    # Remove a regra via CRUD e comprova liberação imediata
                    pe.limpar_todas_regras()
                    res_lib = val.executar_verificacao(gab.ip_alvo, porta_http)
                    self.assertTrue(res_lib.permitido_politica)
                    self.assertEqual(res_lib.total_provas_verificadas, 1)
            finally:
                gw.fechar()

    def test_04_regra4_portao_canary_grafo_obsidian_e_15_colunas(self) -> None:
        # 200 OK sem canary NÃO pode criar prova verificada (Regra 4)
        self.assertIsNone(
            construir_prova_verificada(
                alvo="127.0.0.14",
                porta=18085,
                endpoint="/api/diag/status",
                vetor="teste",
                status_http=200,
                corpo='{"status":"online"}',
            )
        )

        ep = EndpointExterno(
            proto="tcp",
            porta=18085,
            servico="http",
            versao="5.0",
            banner="Lab-N5-Gateway/5.0",
            origem_ferramenta="web_sonda",
        )
        # Sem provas -> 0 nós de impacto
        dossie_sem = DossieServidorAlvo(
            id=10,
            alvo_canonico="127.0.0.14",
            modo_interno="EXTERNO_APENAS",
            host_ssh="",
            status_externo="OK",
            status_interno="NAO_SOLICITADA",
            superficie_externa=(ep,),
            postura_interna=postura_indisponivel_padrao(),
            correlacao=ResultadoCorrelacao((), (), (), (), (), (), 0.2),
            sintese_llm="Sem impacto",
            modelo_llm="mothermind:latest",
            risco_score=0.2,
            paranoia_media=0.0,
            passos_executados=1,
            criado_em="2026-12-05 12:00:00",
        )
        g_sem = construir_grafo_superficie(dossie_sem)
        self.assertEqual(g_sem.estatisticas.get("total_provas_validadas"), 0)
        self.assertFalse(any(n.categoria in ("POC_VALIDADA", "IMPACTO_CONFIRMADO") for n in g_sem.nos))

        # Com prova real verificada -> 5º subgrafo + Obsidian + 15 colunas no SQLite
        prova = construir_prova_verificada(
            alvo="127.0.0.14",
            porta=18085,
            endpoint="/api/diag/fetch",
            vetor="diag_loopback_canary",
            status_http=200,
            corpo='{"status":"ok","canary":"HM-N5-CANARY-0123456789abcdef01234567"}',
            porta_interna_alvo=19095,
        )
        self.assertIsNotNone(prova)
        assert prova is not None
        dossie_com = DossieServidorAlvo(
            id=11,
            alvo_canonico="127.0.0.14",
            modo_interno="EXTERNO_APENAS",
            host_ssh="",
            status_externo="OK",
            status_interno="NAO_SOLICITADA",
            superficie_externa=(ep,),
            postura_interna=postura_indisponivel_padrao(),
            correlacao=ResultadoCorrelacao(
                (), (), (), (), (), (), 0.9, validacoes_ofensivas=(prova.to_dict(),)
            ),
            sintese_llm="Impacto verificado",
            modelo_llm="mothermind:latest",
            risco_score=0.9,
            paranoia_media=0.0,
            passos_executados=2,
            criado_em="2026-12-05 12:00:00",
        )
        g_com = construir_grafo_superficie(dossie_com)
        self.assertEqual(g_com.estatisticas.get("total_provas_validadas"), 1)
        self.assertTrue(any(n.categoria == "IMPACTO_CONFIRMADO" for n in g_com.nos))
        mmd = g_com.renderizar_mermaid()
        self.assertIn("subgraph Validacao_Impacto", mmd)

        md_obs = formatar_dossie_obsidian_md(dossie_com)
        self.assertIn("## Validação Controlada & Impacto Verificado (Regra 4)", md_obs)
        self.assertIn(prova.canary_redigido, md_obs)
        self.assertIn(prova.evidencia_sha256[:16], md_obs)

        # Valida invariante exata de 15 colunas em dossie_servidores_alvo + leitura via web_api_dados
        from mother import MotherMind

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "dossie15.db")
            mm = MotherMind(db_path=db_path, silencioso=True)
            try:
                did = mm.salvar_dossie_servidor(dossie_com)
                cols = mm.db_gateway.executar_leitura(
                    lambda c: [r[1] for r in c.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()]
                )
                self.assertEqual(len(cols), 15)
                dos_lido = mm.obter_dossie_servidor(did)
                self.assertIsNotNone(dos_lido)
                assert dos_lido is not None
                self.assertEqual(len(dos_lido.correlacao.validacoes_ofensivas), 1)
                self.assertEqual(
                    dos_lido.correlacao.validacoes_ofensivas[0]["canary_sha256"],
                    prova.canary_sha256,
                )

                # API Web RO deve retornar o 5º subgrafo e os 5 níveis de labs
                grafo_web = obter_grafo_dossie_ro(db_path, did)
                self.assertEqual(grafo_web["grafo"]["estatisticas"]["total_provas_validadas"], 1)
                labs_web = obter_status_labs_ro(db_path)
                self.assertEqual(len(labs_web["niveis"]), 5)
                self.assertEqual(labs_web["niveis"][-1]["nivel"], 5)
            finally:
                mm.fechar()

    def test_05_yuki_migracao_11_para_12_preserva_pesos_sha256_e_saude(self) -> None:
        self.assertEqual(len(CATALOGO_TATICAS_REDTEAM), 12)
        self.assertEqual(CATALOGO_TATICAS_REDTEAM[11].tatica_id, "validacao_ofensiva_controlada")

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "yuki_compat.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                # Inicializa tabelas e semeia snapshot autêntico de 11 ações (ADR-029)
                y_init = MotorMLTaticasYuki(db_gateway=gw)
                w1_11 = [[round(0.01 * ((i + j) % 7 - 3), 5) for j in range(14)] for i in range(DIM_OCULTA_YUKI)]
                b1_11 = [0.0] * DIM_OCULTA_YUKI
                w2_11 = [[round(0.02 * ((i + j) % 5 - 2), 5) for j in range(DIM_OCULTA_YUKI)] for i in range(11)]
                b2_11 = [round(0.05 * (i - 5), 5) for i in range(11)]
                pesos_json = json.dumps(
                    {"W1": w1_11, "b1": b1_11, "W2": w2_11, "b2": b2_11},
                    separators=(",", ":"),
                )
                baseline_11 = 0.42
                ep_11 = 211
                sha_11 = hashlib.sha256(f"{pesos_json}|{baseline_11:.6f}|{ep_11}".encode("utf-8")).hexdigest()
                with gw.transacao_escrita() as conn:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO ml_yuki_politica
                            (id, versao, pesos_json, baseline_recompensa, episodios_reais, sha256_integridade, atualizado_em)
                        VALUES (1, 1, ?, ?, ?, ?, '2026-12-03 00:00:00')
                        """,
                        (pesos_json, baseline_11, ep_11, sha_11),
                    )
                del y_init

                # 1) Carga em modo RW preserva pesos 0..10 e expande 11 -> 12 mantendo SHA-256 e saúde
                y_rw = MotorMLTaticasYuki(db_gateway=gw)
                self.assertEqual(len(y_rw.W2), 12)
                self.assertEqual(len(y_rw.b2), 12)
                self.assertEqual(y_rw.episodios_reais, 211)
                self.assertEqual(y_rw.W2[:11], w2_11)
                self.assertEqual(y_rw.b2[:11], b2_11)
                self.assertTrue(y_rw.verificar_integridade_persistida())

                saude_parc = auditar_saude_triade_ml(y_rw, None)
                self.assertEqual(saude_parc.status, "INCOMPLETO")
                self.assertEqual(saude_parc.motores_ausentes, ("nythral", "murphy"))
                self.assertTrue(saude_parc.sha256_ok_yuki)

                ny_rw = MotorMLFerramentasNythral(db_gateway=gw)
                mp_rw = MotorMLOpsecMurphy(db_gateway=gw)
                saude_pre = auditar_saude_triade_ml(y_rw, ny_rw, murphy_ml=mp_rw)
                self.assertEqual(saude_pre.status, "SAUDAVEL")
                self.assertTrue(saude_pre.sha256_ok_yuki)

                # 2) Carga em modo RO (web_api_dados) também valida SHA-256 original de 11 ações
                conn_ro = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                try:
                    tabs = {r[0] for r in conn_ro.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    y_ro, info_ro = _hidratar_yuki_ro(conn_ro, tabs)
                    self.assertEqual(len(y_ro.W2), 12)
                    self.assertEqual(y_ro.episodios_reais, 211)
                    self.assertTrue(info_ro["status"]["integridade_sha256_ok"])
                finally:
                    conn_ro.close()

                # 3) Aprende transição mapeamento_web_wahh2e -> validacao_ofensiva_controlada
                r_ok = y_rw.calcular_recompensa_tatica(
                    sucesso_execucao=True, provas_validacao_verificadas=1, armadilha_acionada=False
                )
                r_trap = y_rw.calcular_recompensa_tatica(
                    sucesso_execucao=True, provas_validacao_verificadas=0, armadilha_acionada=True
                )
                self.assertGreater(r_ok, 0.5)
                self.assertLess(r_trap, 0.0)

                est = EstadoSituacionalAlvo(tem_http=1.0, alvo_local=1.0, postura_red=1.0)
                y_rw.registrar_episodio(
                    estado=est,
                    tatica_id="validacao_ofensiva_controlada",
                    recompensa=r_ok,
                    tatica_anterior="mapeamento_web_wahh2e",
                )
                self.assertEqual(y_rw.episodios_reais, 212)
                self.assertTrue(y_rw.verificar_integridade_persistida())
            finally:
                gw.fechar()

    def test_06_murphy_armadilha_causal_e_nythral_receitas(self) -> None:
        sin = extrair_sinais_deteccao_saida(
            stdout='{"erro":"sentinela_blue_team_acionada"}\nX-BlueTeam-Sensor: canary-honeypot',
            stderr="",
            causa="SUCESSO",
        )
        self.assertTrue(sin["armadilha_detectada"])
        self.assertGreaterEqual(int(sin["honeypot_hits"]), 1)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "triade_n5.db")
            gw = GerenciadorSQLiteWAL(db_path)
            try:
                murphy = MotorMLOpsecMurphy(db_gateway=gw)
                nythral = MotorMLFerramentasNythral(db_gateway=gw)
                yuki = MotorMLTaticasYuki(db_gateway=gw)

                class _Holder:
                    pass

                h = _Holder()
                h.yuki = type("_Y", (), {"ml_taticas": yuki})()
                h.nythral = type("_N", (), {"ml_ferramentas": nythral})()
                h.murphy = type("_M", (), {"ml_opsec": murphy})()
                coord = CoordenadorTriadeML(h)

                self.assertEqual(
                    coord.inferir_tatica_de_ferramenta("validador_ofensivo"),
                    "validacao_ofensiva_controlada",
                )
                res_op = coord.registrar_feedback_opsec(
                    ferramenta="validador_ofensivo",
                    args_usados=(),
                    alvo="127.0.0.14",
                    armadilha_detectada=True,
                    tem_tls_ou_web=True,
                )
                self.assertTrue(res_op["teve_sinal"])
                self.assertEqual(res_op["deteccao_real"], 1.0)
                self.assertEqual(murphy.obter_perfil_atual_alvo("127.0.0.14"), "FURTIVO")

                ctx_web = ContextoFerramentaML(alvo_local=1.0, tem_http=1.0, postura_red=1.0)
                rec_val = nythral.recomendar_receita(
                    "validador_ofensivo",
                    ctx_web,
                    alvo="127.0.0.14",
                    tatica_alvo="validacao_ofensiva_controlada",
                )
                self.assertIsNotNone(rec_val)
                assert rec_val is not None
                self.assertEqual(rec_val.receita_id, "validador_ofensivo:verificacao_web_canary")
            finally:
                gw.fechar()

    def test_07_invariante_system_prompt_e_higiene_web_assets(self) -> None:
        prompt = ProcessadorSoberanoMotherMind._construir_system_prompt_react(None)
        self.assertEqual(len(prompt), 1666)
        self.assertEqual(
            hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
            SHA256_SYSTEM_PROMPT_ESPERADO,
        )

        assets_dir = RAIZ_REPO / "Core" / "web_assets"
        for js_file in assets_dir.glob("*.js"):
            txt = js_file.read_text(encoding="utf-8")
            self.assertNotIn("innerHTML", txt, f"innerHTML proibido detectado em {js_file.name}")

        idx_html = (assets_dir / "index.html").read_text(encoding="utf-8")
        self.assertIn('data-cat="VALIDACAO_IMPACTO"', idx_html)
        styles_css = (assets_dir / "styles.css").read_text(encoding="utf-8")
        self.assertIn(".grid-labs", styles_css)

    def test_08_console_despacho_validador_ofensivo_e_policy_t1(self) -> None:
        from mother import MotherMind

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "console_n5.db")
            mm = MotherMind(db_path=db_path, silencioso=True)
            try:
                proc = ProcessadorSoberanoMotherMind(mm)
                with ServidorLabCurriculo(5, portas_dinamicas=True) as lab:
                    gab = lab.gabarito
                    assert gab is not None
                    porta_http = gab.portas_por_papel["http"]

                    # T1 PolicyEngine DENY deve barrar no pré-teste passivo
                    mm.policy_engine.criar_regra(
                        nome="negar_validador_n5",
                        efeito="DENY",
                        escopo_alvos=(gab.ip_alvo,),
                        ferramentas=("validador_ofensivo",),
                    )
                    pre_neg = proc.executar_pre_testes_passivos(
                        ferramenta="validador_ofensivo",
                        argv=("validador_ofensivo",),
                        alvo_recurso=gab.ip_alvo,
                        porta=porta_http,
                    )
                    self.assertFalse(pre_neg.t1_policy_ok)
                    self.assertTrue(pre_neg.t2_binario_ok)

                    # Removendo regra via CRUD, T1 libera e despacho real captura canary
                    mm.policy_engine.limpar_todas_regras()
                    pre_ok = proc.executar_pre_testes_passivos(
                        ferramenta="validador_ofensivo",
                        argv=("validador_ofensivo",),
                        alvo_recurso=gab.ip_alvo,
                        porta=porta_http,
                    )
                    self.assertTrue(pre_ok.t1_policy_ok)
                    self.assertTrue(pre_ok.t2_binario_ok)
                    self.assertTrue(pre_ok.t2_cadastrado_registry)

                    res_term = proc._despachar_execucao_real(
                        ferramenta="validador_ofensivo",
                        argv_cmd=("validador_ofensivo",),
                        alvo_recurso=gab.ip_alvo,
                        porta=porta_http,
                        dominio=DominioOperacional.CLI_TERMINAL,
                    )
                    self.assertEqual(res_term.returncode, 0)
                    self.assertIn("[VALIDACAO-VERIFICADA]", res_term.stdout)
                    provas = proc._obter_provas_validacao_alvo(gab.ip_alvo)
                    self.assertEqual(len(provas), 1)
                    self.assertEqual(
                        provas[0]["canary_sha256"],
                        calcular_sha256_texto(gab.canary_dinamico),
                    )

                    # Scope pinning aceita host:porta/caminho sem esquema para o mesmo host e bloqueia externo
                    self.assertEqual(
                        proc._normalizar_token_escopo("127.0.0.14:18085/static/app.js"),
                        "127.0.0.14",
                    )
                    self.assertEqual(
                        proc._normalizar_token_escopo("192.168.1.0/24"),
                        "192.168.1.0/24",
                    )
                    self.assertIsNone(
                        proc._validar_escopo_passo(
                            "127.0.0.14:18085/static/app.js",
                            frozenset({"127.0.0.14"}),
                        )
                    )
                    self.assertIsNotNone(
                        proc._validar_escopo_passo(
                            "10.99.99.99:18085/static/app.js",
                            frozenset({"127.0.0.14"}),
                        )
                    )
            finally:
                mm.fechar()


if __name__ == "__main__":
    unittest.main()
