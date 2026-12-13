#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Suíte de Regressão Zero-Mocks — ADR-042:
Integração Operacional do Motor Declarativo de Host na CLI (`main.py host-lpe` e
`dossie run --host-declarativo`), Console Soberano (`/host-lpe`), Correlação de Risco /
Exportação OPSEC (`Core/analisador_servidor.py`) e Feedback na Nythral ML.

100% Python stdlib, zero mocks, zero dublês, zero monkeypatches:
- SQLite WAL real em diretório temporário (`MotherMind` + `PolicyEngine`);
- Fixtures reais no sistema de arquivos (arquivo gravável `0o666` e arquivo com segredos
  sintéticos) determinísticas sem root;
- Execução real in-process (`main.main`) e via subprocesso CLI (`python3 main.py host-lpe`).
"""

from __future__ import annotations

import argparse
from contextlib import redirect_stderr, redirect_stdout
import inspect
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict, Tuple

RAIZ_REPOSITORIO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_REPOSITORIO not in sys.path:
    sys.path.insert(0, RAIZ_REPOSITORIO)

import main as cli_main  # noqa: E402
from Core.analisador_servidor import (  # noqa: E402
    ConectorInternoServidor,
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    PosturaInternaSnapshot,
    formatar_dossie_obsidian_md,
)
from Core.console_soberano import ProcessadorSoberanoMotherMind  # noqa: E402
from Core.ml_blindagem import STATUS_SAUDE_SAUDAVEL, auditar_saude_triade_ml  # noqa: E402
from Core.motor_host_declarativo import (  # noqa: E402
    HostProbeRunner,
    MOTIVO_POLICY_ENGINE_AUSENTE,
    construir_assinatura_nythral_host,
)
from Core.policy_engine import EfeitoPolitica  # noqa: E402
from mother import MotherMind  # noqa: E402


_RE_SHA256_64 = re.compile(r"^[0-9a-f]{64}$")

_SEG_AWS = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYADR042SECRETKEY"
_SEG_AKIA = "AKIAIOSFODNN7ADR042Z"
_SEG_PEM_CORPO = "MIIEowIBAAKCAQEAADR042ChavePrivadaCorpoUltraSecreto777"
_SEG_JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiJvcGVyYWRvcl9hZHIwNDIiLCJyb2xlIjoiYWRtaW4ifQ."
    "AssinaturaSinteticaSecretaADR042XYZ"
)
_SEG_PWD = "SenhaSuperSecretaADR042!#4321"
_SEGS_PROIBIDOS = (
    _SEG_AWS,
    "ADR042SECRETKEY",
    _SEG_AKIA,
    _SEG_PEM_CORPO,
    "ChavePrivadaCorpoUltraSecreto777",
    _SEG_JWT,
    "AssinaturaSinteticaSecretaADR042XYZ",
    _SEG_PWD,
    "SenhaSuperSecretaADR042",
)


def _criar_catalogo_fixtures_reais(tmp_dir: str) -> Tuple[str, str, str]:
    """
    Cria diretório de catálogo JSON determinístico (sem root) com 2 receitas reais:
    1. `host_adr042_cron_gravavel`: detecta arquivo `0o666` via `find`;
    2. `host_adr042_segredos_opsec`: detecta segredos sintéticos via `cat` com redação OPSEC.
    Retorna `(dir_catalogo, caminho_gravavel, caminho_segredos)`.
    """
    dir_cat = os.path.join(tmp_dir, "catalogo_host_adr042")
    dir_cron = os.path.join(tmp_dir, "cron_fixture")
    os.makedirs(dir_cat, mode=0o755)
    os.makedirs(dir_cron, mode=0o755)

    arq_gravavel = os.path.join(dir_cron, "job_lpe_gravavel.sh")
    with open(arq_gravavel, "w", encoding="utf-8") as f_g:
        f_g.write("#!/bin/sh\necho ok\n")
    os.chmod(arq_gravavel, 0o666)

    arq_segredos = os.path.join(tmp_dir, "app_env_adr042.conf")
    with open(arq_segredos, "w", encoding="utf-8") as f_s:
        f_s.write(
            f"AWS_ACCESS_KEY_ID={_SEG_AKIA}\n"
            f"AWS_SECRET_ACCESS_KEY={_SEG_AWS}\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            f"{_SEG_PEM_CORPO}\n"
            "-----END RSA PRIVATE KEY-----\n"
            f"AUTH_JWT={_SEG_JWT}\n"
            f"DB_PASSWORD={_SEG_PWD}\n"
        )
    os.chmod(arq_segredos, 0o600)

    rec1 = {
        "id": "host_adr042_cron_gravavel",
        "descricao": "Detecta arquivo gravavel simulando vetor cron/systemd em fixture.",
        "categoria_lpe": "PERSISTENCIA_AGENDADA",
        "categoria_evidencia": "IMPACTO_CONFIRMADO",
        "severidade": "CRITICA",
        "vetor": "cron_fixture_gravavel",
        "tecnica_mitre": "T1053.003",
        "argv": ["find", dir_cron, "-maxdepth", "2", "-type", "f", "-perm", "-0002"],
        "timeout_s": 4.0,
        "criterios": {
            "regex_evidencia": "job_lpe_gravavel\\.sh$",
            "ignorar_caixa": False,
            "codigos_saida_aceitos": [0, 1],
            "min_linhas_match": 1,
        },
        "origem": "teste_adr042",
        "ativo": True,
    }
    rec2 = {
        "id": "host_adr042_segredos_opsec",
        "descricao": "Detecta exposicao de credenciais em arquivo com redacao OPSEC obrigatoria.",
        "categoria_lpe": "EXPOSICAO_CREDENCIAIS",
        "categoria_evidencia": "POSTURA_VERIFICADA",
        "severidade": "ALTA",
        "vetor": "segredos_fixture_config",
        "tecnica_mitre": "T1552.001",
        "argv": ["cat", arq_segredos],
        "timeout_s": 4.0,
        "criterios": {
            "regex_evidencias": [
                "AWS_SECRET_ACCESS_KEY=",
                "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
                "\\beyJ[A-Za-z0-9_-]{6,}\\.eyJ[A-Za-z0-9_-]{6,}\\.[A-Za-z0-9_-]*",
                "DB_PASSWORD=",
            ],
            "ignorar_caixa": True,
            "codigos_saida_aceitos": [0],
            "min_linhas_match": 1,
        },
        "origem": "teste_adr042",
        "ativo": True,
    }
    with open(os.path.join(dir_cat, "01_cron_fixture.json"), "w", encoding="utf-8") as f1:
        json.dump(rec1, f1, ensure_ascii=False, indent=2)
    with open(os.path.join(dir_cat, "02_segredos_fixture.json"), "w", encoding="utf-8") as f2:
        json.dump(rec2, f2, ensure_ascii=False, indent=2)

    return dir_cat, arq_gravavel, arq_segredos


def _invocar_cli_capturado(argv: list[str]) -> Tuple[int, str, str]:
    buf_out = io.StringIO()
    buf_err = io.StringIO()
    with redirect_stdout(buf_out), redirect_stderr(buf_err):
        rc = cli_main.main(argv)
    return int(rc), buf_out.getvalue(), buf_err.getvalue()


class TestADR042CLIFailClosedEAutorizada(unittest.TestCase):
    """Grupo 1: CLI `main.py host-lpe` e `dossie run --host-declarativo` fail-closed vs. autorizada."""

    def test_parser_flags_retrocompatibilidade_e_zero_bypass(self) -> None:
        parser = cli_main.construir_parser()
        ns_drun_def = parser.parse_args(["dossie", "run", "127.0.0.1"])
        self.assertFalse(ns_drun_def.host_declarativo)
        self.assertIsNone(ns_drun_def.sondas_host)

        ns_drun_on = parser.parse_args(
            ["dossie", "run", "127.0.0.1", "--host-declarativo", "--sondas-host", "s1,s2"]
        )
        self.assertTrue(ns_drun_on.host_declarativo)
        self.assertEqual(ns_drun_on.sondas_host, "s1,s2")

        ns_hl = parser.parse_args(["host-lpe", "local", "--sondas", "a,b", "--salvar-dossie", "--json"])
        self.assertEqual(ns_hl.subcomando, "host-lpe")
        self.assertEqual(ns_hl.modo_host, "local")
        self.assertTrue(ns_hl.salvar_dossie)
        self.assertTrue(ns_hl.json)

        flags_proibidas = {
            "permitir_sem_policy",
            "verificar_politica",
            "bypass_policy",
            "ignorar_politica",
            "skip_policy",
            "shell",
        }
        for fn in (
            cli_main._executar_host_lpe_com_mother,
            cli_main._cmd_host_lpe,
            ProcessadorSoberanoMotherMind._executar_comando_host_lpe,
        ):
            params = set(inspect.signature(fn).parameters.keys())
            self.assertEqual(params.intersection(flags_proibidas), set())

    def test_cli_host_lpe_bloqueada_sem_allow_e_autorizada_com_opsec_zero_vazamento(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr042_cli_") as tmp_dir:
            db_path = os.path.join(tmp_dir, "hivemind_adr042_cli.db")
            dir_cat, _, _ = _criar_catalogo_fixtures_reais(tmp_dir)

            # 1) Regra ALLOW apenas para outro alvo/ferramenta -> local/host_declarativo bloqueado fail-closed
            mother_setup = MotherMind(db_path=db_path, silencioso=True)
            try:
                mother_setup.policy_engine.criar_regra(
                    nome="allow_outro_alvo_only",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["192.0.2.50"],
                    ferramentas=["nmap"],
                    prioridade=10,
                )
            finally:
                mother_setup.fechar()

            rc_bloq, out_bloq, err_bloq = _invocar_cli_capturado(
                [
                    "host-lpe",
                    "local",
                    "--db",
                    db_path,
                    "--catalogo-dir",
                    dir_cat,
                    "--json",
                ]
            )
            self.assertNotEqual(rc_bloq, 0)
            self.assertEqual(rc_bloq, int(cli_main.CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA))
            payload_bloq = json.loads(err_bloq or out_bloq)
            self.assertTrue(payload_bloq.get("bloqueado_por_politica"))
            self.assertEqual(payload_bloq.get("processos_executados"), 0)
            self.assertIn("FORA_DO_ESCOPO_ALLOW_ATIVO", str(payload_bloq.get("motivo_politica", "")))

            # Confirma auditoria gravada em policy_audit_log
            mother_chk = MotherMind(db_path=db_path, silencioso=True)
            try:
                aud_rows = mother_chk.db_gateway.executar_leitura(
                    lambda conn: conn.execute(
                        "SELECT acao, detalhe_json FROM policy_audit_log ORDER BY id DESC LIMIT 20"
                    ).fetchall()
                )
                self.assertTrue(
                    any("BLOQUEAD" in str(r[0]).upper() for r in aud_rows),
                    f"Bloqueio nao auditado em policy_audit_log: {aud_rows}",
                )

                # Testa policy_engine=None + porta booleana diretamente no handler
                pe_orig = mother_chk.policy_engine
                mother_chk.policy_engine = None  # type: ignore[assignment]
                ns_none = argparse.Namespace(
                    db=db_path,
                    json=True,
                    modo_host="local",
                    alvo="local",
                    ssh=None,
                    porta_ssh=22,
                    chave=None,
                    senha=None,
                    senha_arquivo=None,
                    sondas=None,
                    catalogo_dir=dir_cat,
                    salvar_dossie=False,
                )
                buf_o, buf_e = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_o), redirect_stderr(buf_e):
                    rc_none = cli_main._executar_host_lpe_com_mother(mother_chk, ns_none)
                self.assertEqual(rc_none, int(cli_main.CodigoSaidaCLI.ALVO_REJEITADO_SEGURANCA))
                p_none = json.loads(buf_e.getvalue() or buf_o.getvalue())
                self.assertEqual(p_none.get("motivo_politica"), MOTIVO_POLICY_ENGINE_AUSENTE)
                self.assertEqual(p_none.get("processos_executados"), 0)

                mother_chk.policy_engine = pe_orig
                ns_bool = argparse.Namespace(**{**vars(ns_none), "porta_ssh": True})
                buf_o2, buf_e2 = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_o2), redirect_stderr(buf_e2):
                    rc_bool = cli_main._executar_host_lpe_com_mother(mother_chk, ns_bool)
                self.assertEqual(rc_bool, int(cli_main.CodigoSaidaCLI.ERRO_USO))

                # 2) Adiciona regra ALLOW estrita para local + host_declarativo/find/cat
                mother_chk.policy_engine.criar_regra(
                    nome="allow_host_lpe_adr042_estrito",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["local"],
                    ferramentas=["host_declarativo", "find", "cat"],
                    prioridade=5,
                )
            finally:
                mother_chk.fechar()

            # Execução autorizada via subprocesso CLI real (`python3 main.py host-lpe ... --salvar-dossie --json`)
            proc_cli = subprocess.run(
                [
                    sys.executable,
                    os.path.join(RAIZ_REPOSITORIO, "main.py"),
                    "host-lpe",
                    "local",
                    "--db",
                    db_path,
                    "--catalogo-dir",
                    dir_cat,
                    "--salvar-dossie",
                    "--json",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                proc_cli.returncode,
                0,
                f"CLI autorizada falhou (rc={proc_cli.returncode}): stderr={proc_cli.stderr} stdout={proc_cli.stdout}",
            )
            payload_ok = json.loads(proc_cli.stdout)
            self.assertTrue(payload_ok.get("ok"))
            self.assertFalse(payload_ok.get("bloqueado_por_politica"))
            self.assertIsInstance(payload_ok.get("dossie_id"), int)
            self.assertGreater(float(payload_ok.get("risco_score", 0.0)), 0.40)

            res_d = payload_ok["resultado"]
            self.assertEqual(res_d["sondas_executadas"], 2)
            self.assertEqual(res_d["total_provas_verificadas"], 2)
            provas = res_d["provas"]
            self.assertEqual(len(provas), 2)
            for pv in provas:
                self.assertTrue(pv["verificada"])
                self.assertRegex(pv["sha256_evidencia"], _RE_SHA256_64)

            # Regra 4 OPSEC: ZERO vazamentos de segredos brutos na saída CLI completa
            saida_total = proc_cli.stdout + "\n" + proc_cli.stderr
            for seg in _SEGS_PROIBIDOS:
                self.assertNotIn(seg, saida_total, f"Vazamento OPSEC na CLI para {seg!r}")
            self.assertIn("[REDIGIDO_OPSEC]", proc_cli.stdout)
            self.assertIn("[CHAVE_PRIVADA_REDIGIDA_OPSEC]", proc_cli.stdout)


class TestADR042ConsoleSoberanoHostLPE(unittest.TestCase):
    """Grupo 2: Comando `/host-lpe` no Console Soberano fail-closed vs. autorizado."""

    def test_console_host_lpe_fail_closed_e_autorizado_sem_vazamento_opsec(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr042_con_") as tmp_dir:
            db_path = os.path.join(tmp_dir, "hivemind_adr042_con.db")
            dir_cat, _, _ = _criar_catalogo_fixtures_reais(tmp_dir)
            mother = MotherMind(db_path=db_path, silencioso=True)
            try:
                mother.policy_engine.criar_regra(
                    nome="allow_apenas_outro",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["198.51.100.10"],
                    ferramentas=["nmap"],
                    prioridade=10,
                )
                proc = ProcessadorSoberanoMotherMind(mother=mother)

                # 1) Bloqueio fail-closed sem permissão para local/host_declarativo
                resp_bloq = proc.processar_entrada(
                    f"/host-lpe local --catalogo-dir {dir_cat}"
                )
                self.assertFalse(resp_bloq.executado_autonomamente)
                self.assertEqual(resp_bloq.modo_motor, "POLICY_VETO")
                self.assertIn("HOST-LPE-BLOQUEADO", resp_bloq.resumo_texto)
                self.assertIn("FORA_DO_ESCOPO_ALLOW_ATIVO", resp_bloq.resumo_texto)
                self.assertTrue(any("processos_executados=0" in ln for ln in resp_bloq.linhas_detalhe))

                # 2) Bloqueio fail-closed com policy_engine=None
                pe_orig = mother.policy_engine
                mother.policy_engine = None  # type: ignore[assignment]
                resp_none = proc.processar_entrada(f"/host-lpe local --catalogo-dir {dir_cat}")
                self.assertFalse(resp_none.executado_autonomamente)
                self.assertEqual(resp_none.modo_motor, "POLICY_VETO")
                self.assertIn(MOTIVO_POLICY_ENGINE_AUSENTE, resp_none.resumo_texto)
                mother.policy_engine = pe_orig

                # 3) Autorizado sob PolicyEngine estrita com filtro sondas=... e --salvar-dossie
                mother.policy_engine.criar_regra(
                    nome="allow_console_host_lpe",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["local"],
                    ferramentas=["host_declarativo", "find", "cat"],
                    prioridade=5,
                )
                resp_ok = proc.processar_entrada(
                    f"/host-lpe local sondas=host_adr042_cron_gravavel,host_adr042_segredos_opsec "
                    f"--catalogo-dir {dir_cat} --salvar-dossie"
                )
                self.assertTrue(resp_ok.executado_autonomamente)
                self.assertEqual(resp_ok.modo_motor, "HOST_DECLARATIVO")
                self.assertIn("2 prova(s) SHA-256 confirmada(s)", resp_ok.resumo_texto)

                texto_con = resp_ok.resumo_texto + "\n" + "\n".join(resp_ok.linhas_detalhe)
                self.assertIn("host_adr042_cron_gravavel", texto_con)
                self.assertIn("host_adr042_segredos_opsec", texto_con)
                self.assertIn("PERSISTENCIA_AGENDADA/T1053.003", texto_con)
                self.assertIn("EXPOSICAO_CREDENCIAIS/T1552.001", texto_con)
                self.assertIn("dossie_id=#", texto_con)
                self.assertIn("sha256=", texto_con)
                for seg in _SEGS_PROIBIDOS:
                    self.assertNotIn(seg, texto_con, f"Vazamento OPSEC no Console Soberano: {seg!r}")
            finally:
                mother.fechar()


class TestADR042CorrelacaoRiscoDossieEMarkdown(unittest.TestCase):
    """Grupo 3: Impacto determinístico no risco, schema 15 colunas intacto e Markdown OPSEC."""

    def test_correlacao_risco_retrocompatibilidade_persistencia_e_markdown_opsec(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr042_corr_") as tmp_dir:
            db_path = os.path.join(tmp_dir, "hivemind_adr042_corr.db")
            dir_cat, _, _ = _criar_catalogo_fixtures_reais(tmp_dir)
            mother = MotherMind(db_path=db_path, silencioso=True)
            try:
                mother.policy_engine.criar_regra(
                    nome="allow_corr_adr042",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["local"],
                    ferramentas=["conector_interno", "host_declarativo", "id", "find", "cat"],
                    prioridade=5,
                )
                # Schema dossie_servidores_alvo mantém exatamente 15 colunas
                cols = mother.db_gateway.executar_leitura(
                    lambda conn: conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()
                )
                self.assertEqual(len(cols), 15)

                conector = ConectorInternoServidor(
                    harness=mother.terminal_harness,
                    policy_engine=mother.policy_engine,
                )
                snap_sem = conector.coletar_postura_interna(
                    "local",
                    probe_ids=("id",),
                    executar_host_declarativo=False,
                )
                self.assertEqual(snap_sem.provas_host_declarativas, ())

                snap_com = conector.coletar_postura_interna(
                    "local",
                    probe_ids=("id",),
                    executar_host_declarativo=True,
                    diretorio_sondas_host=Path(dir_cat),
                    nythral_ml=mother.nythral.ml_ferramentas,
                )
                self.assertEqual(len(snap_com.provas_host_declarativas), 2)

                correlator = CorrelatorExternoInterno()
                corr_sem = correlator.correlacionar(
                    externos=(),
                    postura=snap_sem,
                )
                corr_com = correlator.correlacionar(
                    externos=(),
                    postura=snap_com,
                )

                # Sem provas LPE -> zero alteração no score legado
                self.assertEqual(corr_sem.risco_score, 0.0)
                self.assertFalse(any("HOST-LPE-VERIFICADO" in a for a in corr_sem.alertas_hardening))

                # Com provas CRITICA (+0.32) + ALTA (+0.22) -> elevação determinística (+0.54)
                self.assertGreater(corr_com.risco_score, corr_sem.risco_score)
                self.assertAlmostEqual(corr_com.risco_score, 0.54, places=4)
                self.assertGreaterEqual(corr_com.score_impacto, 0.54)
                self.assertTrue(any("[HOST-LPE-VERIFICADO]" in a for a in corr_com.alertas_hardening))
                self.assertTrue(
                    any(cod.startswith("host_lpe_verificado:") for cod, _, _ in corr_com.fatores_risco)
                )

                # Deduplicação e rejeição de prova falsa (verificada=False ou sha256 curto)
                prova_dup = dict(snap_com.provas_host_declarativas[0])
                prova_invalida = {
                    "sonda_id": "host_falsa",
                    "verificada": False,
                    "severidade": "CRITICA",
                    "sha256_evidencia": "a" * 64,
                }
                prova_sha_invalido = {
                    "sonda_id": "host_sha_curto",
                    "verificada": True,
                    "severidade": "CRITICA",
                    "sha256_evidencia": "curto123",
                }
                snap_dedup = PosturaInternaSnapshot.from_dict(
                    {
                        **snap_com.to_dict(),
                        "provas_host_declarativas": [
                            *snap_com.provas_host_declarativas,
                            prova_dup,
                            prova_invalida,
                            prova_sha_invalido,
                        ],
                    }
                )
                corr_dedup = correlator.correlacionar(
                    externos=(),
                    postura=snap_dedup,
                )
                self.assertAlmostEqual(corr_dedup.risco_score, corr_com.risco_score, places=4)

                # Persistência WAL e exportação Markdown com zero vazamento de segredos
                dossie = DossieServidorAlvo(
                    id=None,
                    alvo_canonico="local",
                    modo_interno="LOCAL_OS",
                    host_ssh="",
                    status_externo="NAO_EXECUTADA",
                    status_interno=snap_com.status_coleta,
                    superficie_externa=(),
                    postura_interna=snap_com,
                    correlacao=corr_com,
                    sintese_llm="Teste ADR-042 correlação host",
                    modelo_llm="motor_host_declarativo",
                    risco_score=corr_com.risco_score,
                    paranoia_media=0.0,
                    passos_executados=2,
                    criado_em="2026-12-13 00:00:00",
                )
                did = mother.salvar_dossie_servidor(dossie)
                dossie_lido = mother.obter_dossie_servidor(did)
                self.assertIsNotNone(dossie_lido)
                assert dossie_lido is not None
                self.assertAlmostEqual(dossie_lido.risco_score, 0.54, places=4)
                self.assertEqual(len(dossie_lido.postura_interna.provas_host_declarativas), 2)

                md = formatar_dossie_obsidian_md(dossie_lido, incluir_grafo_mermaid=False)
                self.assertIn("Provas Declarativas de Host", md)
                self.assertIn("HOST-LPE-VERIFICADO", md)
                self.assertIn("host_adr042_cron_gravavel", md)
                self.assertIn("host_adr042_segredos_opsec", md)
                for seg in _SEGS_PROIBIDOS:
                    self.assertNotIn(seg, md, f"Vazamento OPSEC no Markdown do dossie: {seg!r}")
            finally:
                mother.fechar()


class TestADR042FeedbackTriadeMLNythral(unittest.TestCase):
    """Grupo 4: Feedback de sondas de host na Nythral sem colisão Web + saúde SAUDAVEL."""

    def test_nythral_separa_host_de_web_penaliza_erro_esquema_e_mantem_triade_saudavel(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr042_ml_") as tmp_dir:
            db_path = os.path.join(tmp_dir, "hivemind_adr042_ml.db")
            dir_cat, _, _ = _criar_catalogo_fixtures_reais(tmp_dir)
            mother = MotherMind(db_path=db_path, silencioso=True)
            try:
                mother.policy_engine.criar_regra(
                    nome="allow_ml_adr042",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["local"],
                    ferramentas=["host_declarativo", "find", "cat"],
                    prioridade=5,
                )
                ny = mother.nythral.ml_ferramentas
                assert ny is not None

                # Registra uma sonda Web GET antes para comprovar ausência total de colisão
                sig_web = {
                    "metodo": "GET",
                    "eh_multistep": False,
                    "usa_response_diff": False,
                    "usa_extracao_var": False,
                    "tipo_criterio": "status_only",
                    "classe_rota": "colecao_ou_raiz",
                    "usa_autenticacao": False,
                }
                res_web_antes = ny.registrar_resultado_sonda_padrao(sig_web, prova_confirmada=False)
                chave_web = res_web_antes["assinatura_chave"]
                self.assertTrue(chave_web.startswith("GET|"))

                # Executa catálogo host real com Nythral acoplada
                runner = HostProbeRunner(
                    policy_engine=mother.policy_engine,
                    harness=mother.terminal_harness,
                    diretorio_sondas=Path(dir_cat),
                    nythral_ml=ny,
                )
                res_host = runner.executar_catalogo(alvo_recurso="local")
                self.assertEqual(res_host.total_provas_verificadas, 2)

                # Verifica assinatura inequívoca HOST| sem distorcer a sonda Web
                padroes = {p["assinatura_chave"]: p for p in ny.listar_padroes_sondas()}
                self.assertEqual(padroes[chave_web]["n_exec"], 1)
                self.assertEqual(padroes[chave_web]["k_provas"], 0)

                sig_cron = construir_assinatura_nythral_host(
                    "host_adr042_cron_gravavel", "PERSISTENCIA_AGENDADA"
                )
                pont_cron = ny.pontuar_candidata_sonda(sig_cron)
                self.assertTrue(pont_cron["assinatura_chave"].startswith("HOST|"))
                self.assertEqual(pont_cron["n_exec"], 1)
                self.assertEqual(pont_cron["k_provas"], 1)
                self.assertIn("crit=host_persistencia_agendada", pont_cron["assinatura_chave"])
                self.assertIn("rota=host_adr042_cron_gravavel", pont_cron["assinatura_chave"])
                self.assertNotIn("host_host_", pont_cron["assinatura_chave"])

                # Propaga erro de esquema de receita de host inválida (2x) -> zera b_nov mesmo com n_exec==0
                receita_invalida = {
                    "id": "host_invalida_esquema_adr042",
                    "descricao": "Receita propositalmente invalida para testar penalizacao.",
                    "categoria_lpe": "POSTURA_SISTEMA",
                    "argv": ["bash", "-c", "id"],
                    "criterios": {"regex_evidencia": "uid="},
                }
                r_err1 = runner.executar_sonda(receita_invalida, alvo_recurso="local")
                self.assertEqual(r_err1.status, "ESQUEMA_INVALIDO")
                sig_err = construir_assinatura_nythral_host("host_invalida_esquema_adr042", "POSTURA_SISTEMA")
                p_err1 = ny.pontuar_candidata_sonda(sig_err)
                self.assertEqual(p_err1["n_exec"], 0)
                self.assertEqual(p_err1["n_erros_esquema"], 1)
                self.assertAlmostEqual(p_err1["b_nov"], 0.125, places=4)

                r_err2 = runner.executar_sonda(receita_invalida, alvo_recurso="local")
                self.assertEqual(r_err2.status, "ESQUEMA_INVALIDO")
                p_err2 = ny.pontuar_candidata_sonda(sig_err)
                self.assertEqual(p_err2["n_exec"], 0)
                self.assertEqual(p_err2["n_erros_esquema"], 2)
                self.assertEqual(p_err2["b_nov"], 0.0)
                self.assertLess(p_err2["score_cand"], p_err1["score_cand"])

                # nythral_ml=None continua 100% seguro
                runner_sem_ny = HostProbeRunner(
                    policy_engine=mother.policy_engine,
                    harness=mother.terminal_harness,
                    diretorio_sondas=Path(dir_cat),
                    nythral_ml=None,
                )
                res_sem_ny = runner_sem_ny.executar_catalogo(alvo_recurso="local")
                self.assertEqual(res_sem_ny.total_provas_verificadas, 2)

                # Auditoria completa da Tríade ML permanece SAUDAVEL
                rel = auditar_saude_triade_ml(
                    mother.yuki.ml_taticas,
                    mother.nythral.ml_ferramentas,
                    murphy_ml=mother.murphy,
                )
                self.assertEqual(rel.status, STATUS_SAUDE_SAUDAVEL)
                self.assertEqual(rel.motores_ausentes, ())
                self.assertTrue(rel.sha256_ok_yuki)
                self.assertTrue(rel.sha256_ok_murphy)
                self.assertTrue(rel.pesos_finitos_ok)
            finally:
                mother.fechar()


if __name__ == "__main__":
    unittest.main()
