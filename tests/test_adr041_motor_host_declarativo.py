#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Suíte de Regressão Zero-Mocks — ADR-041 (Etapa 2/2):
Motor Declarativo de Host (`Core/motor_host_declarativo.py`), Catálogo JSON LPE Linux
(`Core/sondas_host_declarativas/`), Redação OPSEC (Regra 4), Governança Fail-Closed e
Integração Retrocompatível com `ConectorInternoServidor` / `PosturaInternaSnapshot`.

100% Python stdlib, zero mocks, zero dublês, zero monkeypatches:
- SQLite WAL real em diretório temporário (`GerenciadorSQLiteWAL` + `PolicyEngine`);
- Fixtures reais no sistema de arquivos (arquivos graváveis, socket `AF_UNIX` real,
  controle negativo `0o600`, arquivo com segredos sintéticos) determinísticas sem root.
"""

from __future__ import annotations

import inspect
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import unittest
from typing import Any, Dict, Sequence, Tuple

RAIZ_REPOSITORIO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_REPOSITORIO not in sys.path:
    sys.path.insert(0, RAIZ_REPOSITORIO)

from Core.analisador_servidor import (  # noqa: E402
    ConectorInternoServidor,
    ConfigConexaoSSH,
    DossieServidorAlvo,
    PosturaInternaSnapshot,
    ResultadoCorrelacao,
    formatar_dossie_obsidian_md,
    garantir_tabela_dossie_servidores_alvo,
    obter_dossie_servidor_wal,
    salvar_dossie_servidor_wal,
)
from Core.motor_host_declarativo import (  # noqa: E402
    BINARIOS_HOST_ALLOWLIST,
    DIRETORIO_SONDAS_HOST_PADRAO,
    HostProbeRunner,
    MOTIVO_ERRO_AVALIACAO_POLITICA,
    MOTIVO_POLICY_ENGINE_AUSENTE,
    ProvaHostVerificada,
    SondaHostSpec,
    carregar_catalogo_sondas_host,
    redigir_evidencia_host_opsec,
    validar_argv_sonda_host,
    validar_esquema_sonda_host,
)
from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral  # noqa: E402
from Core.policy_engine import EfeitoPolitica, PolicyEngine  # noqa: E402
from Core.sqlite_gateway import GerenciadorSQLiteWAL  # noqa: E402
from Core.terminal_harness import TerminalToolHarness  # noqa: E402


_RE_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def _criar_policy_host_estrita(
    tmp_dir: str,
    *,
    alvo: str = "local",
    ferramentas: Sequence[str] = ("host_declarativo", "stat", "find", "cat", "id", "uname", "conector_interno"),
    rate_limit_por_min: int = 0,
) -> Tuple[GerenciadorSQLiteWAL, PolicyEngine]:
    """Cria `PolicyEngine` real sobre SQLite WAL temporário com regra ALLOW estrita (sem wildcards)."""
    db_path = os.path.join(tmp_dir, "policy_host_adr041.db")
    gw = GerenciadorSQLiteWAL(db_path=db_path)
    try:
        pe = PolicyEngine(gw)
        pe.criar_regra(
            nome="allow_host_adr041_estrito",
            efeito=EfeitoPolitica.ALLOW,
            escopo_alvos=[alvo],
            ferramentas=list(ferramentas),
            rate_limit_por_min=rate_limit_por_min,
            timeout_max_s=10.0,
            prioridade=10,
            descricao="Regra ALLOW estrita de menor privilegio para validacao ADR-041 Etapa 2.",
        )
        return gw, pe
    except Exception:
        gw.fechar()
        raise


def _montar_spec_raw_valida(
    *,
    sonda_id: str = "host_teste_fixture",
    argv: Sequence[str] = ("id",),
    categoria_lpe: str = "POSTURA_SISTEMA",
    severidade: str = "ALTA",
    regex_evidencia: str = "uid=",
    codigos_saida_aceitos: Sequence[int] = (0, 1),
) -> Dict[str, Any]:
    return {
        "id": sonda_id,
        "descricao": "Sonda declarativa de validacao controlada para fixture de teste.",
        "categoria_lpe": categoria_lpe,
        "categoria_evidencia": "POSTURA_VERIFICADA",
        "severidade": severidade,
        "vetor": sonda_id,
        "tecnica_mitre": "T1087",
        "argv": list(argv),
        "timeout_s": 4.0,
        "criterios": {
            "regex_evidencia": regex_evidencia,
            "ignorar_caixa": True,
            "codigos_saida_aceitos": list(codigos_saida_aceitos),
            "min_linhas_match": 1,
        },
        "origem": "teste_adr041",
        "ativo": True,
    }


class TestADR041ValidadorAntiInjecaoECatalogo(unittest.TestCase):
    """Grupo 1: Carregamento íntegro do catálogo JSON e rejeição fail-closed de receitas maliciosas."""

    def test_carregar_catalogo_oficial_integro_zero_erros(self) -> None:
        specs, erros = carregar_catalogo_sondas_host(DIRETORIO_SONDAS_HOST_PADRAO)
        self.assertEqual(erros, (), f"Catalogo oficial apresentou erros inesperados: {erros}")
        self.assertGreaterEqual(len(specs), 6)
        self.assertLessEqual(len(specs), 8)
        ids = {s.id for s in specs}
        self.assertIn("host_identidade_grupos_privilegiados", ids)
        self.assertIn("host_binarios_suid_sgid_anomalos", ids)
        self.assertIn("host_capabilities_linux_sensiveis", ids)
        self.assertIn("host_regras_sudo_nao_interativo", ids)
        self.assertIn("host_cron_systemd_gravaveis", ids)
        self.assertIn("host_sockets_privilegiados_e_permissoes_criticas", ids)
        self.assertIn("host_exposicao_segredos_ambiente", ids)
        for sp in specs:
            self.assertIn(sp.argv[0], BINARIOS_HOST_ALLOWLIST)
            self.assertGreaterEqual(sp.timeout_s, 0.5)
            self.assertLessEqual(sp.timeout_s, 15.0)

    def test_validador_rejeita_shell_true_string_crua_e_binarios_proibidos(self) -> None:
        # shell=True explícito
        raw_shell = _montar_spec_raw_valida()
        raw_shell["shell"] = True
        spec, errs = validar_esquema_sonda_host(raw_shell)
        self.assertIsNone(spec)
        self.assertTrue(any("shell" in e.lower() for e in errs))

        # comando como string crua
        raw_cmd = _montar_spec_raw_valida()
        raw_cmd["comando"] = "id"
        spec, errs = validar_esquema_sonda_host(raw_cmd)
        self.assertIsNone(spec)
        self.assertTrue(any("comando" in e.lower() for e in errs))

        # argv como string única
        raw_str_argv = _montar_spec_raw_valida()
        raw_str_argv["argv"] = "id -a"
        spec, errs = validar_esquema_sonda_host(raw_str_argv)
        self.assertIsNone(spec)
        self.assertTrue(any("lista" in e.lower() for e in errs))

        # Binários proibidos (shells, interpretadores, destrutivos, rede, caminho absoluto)
        for argv_proibido in (
            ["bash", "-c", "id"],
            ["sh", "-c", "id"],
            ["python3", "-c", "print(1)"],
            ["rm", "-rf", "/etc"],
            ["curl", "http://127.0.0.1"],
            ["nc", "127.0.0.1", "80"],
            ["perl", "-e", "print 1"],
            ["/usr/bin/id"],
        ):
            spec_b, errs_b = validar_esquema_sonda_host(_montar_spec_raw_valida(argv=argv_proibido))
            self.assertIsNone(spec_b, f"Binario proibido aceito indevidamente: {argv_proibido}")
            self.assertGreater(len(errs_b), 0)

    def test_validador_rejeita_flags_perigosas_metacaracteres_traversal_e_regex_invalida(self) -> None:
        casos_invalidos = [
            # find -exec / -delete / -ok
            ["find", "/etc", "-exec", "id", ";"],
            ["find", "/etc", "-execdir", "id", "+"],
            ["find", "/etc", "-delete"],
            ["find", "/etc", "-ok", "id", ";"],
            ["find", "/etc", "-fprint", "/var/tmp/out"],
            # sudo fora de -n -l
            ["sudo", "id"],
            ["sudo", "-l"],
            ["sudo", "-u", "root", "-n", "-l"],
            # env com subcomando (GTFOBins)
            ["env", "id"],
            ["env", "-S", "id"],
            # crontab / systemctl mutantes e cat /etc/shadow
            ["crontab", "-r"],
            ["crontab", "-e"],
            ["systemctl", "restart", "sshd"],
            ["cat", "/etc/shadow"],
            # Metacaracteres de shell
            ["ls", "-la", "/etc;id"],
            ["ls", "-la", "/etc|cat"],
            ["ls", "-la", "$(id)"],
            ["ls", "-la", "`id`"],
            ["ls", "-la", "/etc\nid"],
            ["ls", "-la", "/etc\x00"],
            # Path traversal
            ["stat", "/etc/../etc/passwd"],
            ["find", "/var/../etc", "-maxdepth", "1"],
        ]
        for argv_inv in casos_invalidos:
            ok_argv, errs_argv = validar_argv_sonda_host(argv_inv)
            self.assertIsNone(ok_argv, f"argv malicioso aceito indevidamente: {argv_inv}")
            self.assertGreater(len(errs_argv), 0)

        # Regex inválida
        raw_rx_inv = _montar_spec_raw_valida(regex_evidencia="[unclosed_group")
        spec_rx, errs_rx = validar_esquema_sonda_host(raw_rx_inv)
        self.assertIsNone(spec_rx)
        self.assertTrue(any("regex" in e.lower() for e in errs_rx))

        # Regex com risco ReDoS (quantificador aninhado)
        raw_redos = _montar_spec_raw_valida(regex_evidencia="(a+)+$")
        spec_rd, errs_rd = validar_esquema_sonda_host(raw_redos)
        self.assertIsNone(spec_rd)
        self.assertTrue(any("redos" in e.lower() for e in errs_rd))

        # Timeout booleano ou fora de faixa
        for t_inv in (True, False, 0.0, -1.0, 99.0, float("nan")):
            raw_t = _montar_spec_raw_valida()
            raw_t["timeout_s"] = t_inv
            spec_t, errs_t = validar_esquema_sonda_host(raw_t)
            self.assertIsNone(spec_t, f"timeout invalido aceito: {t_inv!r}")
            self.assertGreater(len(errs_t), 0)


class TestADR041GovernancaFailClosedECota(unittest.TestCase):
    """Grupo 2: Fail-closed estrito, ausência de bypass flags, cota única e auditoria SQLite."""

    def test_assinaturas_publicas_sem_flags_de_bypass(self) -> None:
        flags_proibidas = {
            "permitir_sem_policy",
            "verificar_politica",
            "bypass_policy",
            "ignorar_politica",
            "skip_policy",
            "sem_politica",
            "shell",
        }
        for alvo_fn in (
            HostProbeRunner.__init__,
            HostProbeRunner.executar_sonda,
            HostProbeRunner.executar_catalogo,
            ConectorInternoServidor.executar_sondas_host_declarativas,
            ConectorInternoServidor.coletar_postura_interna,
        ):
            params = set(inspect.signature(alvo_fn).parameters.keys())
            inter = params.intersection(flags_proibidas)
            self.assertEqual(inter, set(), f"Flag publica proibida em {alvo_fn.__qualname__}: {inter}")

    def test_policy_none_objeto_invalido_mutacao_porta_bool_e_sqlite_fechado(self) -> None:
        spec_id, errs = validar_esquema_sonda_host(_montar_spec_raw_valida(sonda_id="host_id_fc", argv=["id"]))
        self.assertEqual(errs, ())
        assert spec_id is not None

        # 1. policy_engine=None
        runner_none = HostProbeRunner(policy_engine=None)
        res_s = runner_none.executar_sonda(spec_id, alvo_recurso="local")
        self.assertFalse(res_s.permitido_politica)
        self.assertFalse(res_s.executada)
        self.assertEqual(res_s.status, "BLOQUEADA_POLITICA")
        self.assertEqual(res_s.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)
        self.assertIsNone(res_s.prova)

        res_cat = runner_none.executar_catalogo(alvo_recurso="local", specs_explicitas=[spec_id])
        self.assertFalse(res_cat.permitido_politica)
        self.assertEqual(res_cat.processos_executados, 0)
        self.assertEqual(res_cat.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)

        # 2. Objeto inválido sem .avaliar
        runner_inv = HostProbeRunner(policy_engine=object())  # type: ignore[arg-type]
        res_inv = runner_inv.executar_sonda(spec_id, alvo_recurso="local")
        self.assertFalse(res_inv.permitido_politica)
        self.assertFalse(res_inv.executada)
        self.assertEqual(res_inv.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)

        with tempfile.TemporaryDirectory(prefix="hm_adr041_fc_") as tmp_dir:
            gw, pe = _criar_policy_host_estrita(tmp_dir, alvo="local", ferramentas=("host_declarativo", "id"))
            try:
                runner_ok = HostProbeRunner(policy_engine=pe)

                # 3. Porta booleana (True / False) -> fail-closed sem executar processo
                for porta_bool in (True, False):
                    res_pb = runner_ok.executar_sonda(spec_id, alvo_recurso="local", porta=porta_bool)  # type: ignore[arg-type]
                    self.assertFalse(res_pb.permitido_politica)
                    self.assertFalse(res_pb.executada)
                    self.assertTrue(
                        res_pb.motivo_politica.startswith(f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:ValueError"),
                        f"Motivo inesperado para porta booleana: {res_pb.motivo_politica}",
                    )

                # 4. Mutação em runtime para None
                runner_ok.policy_engine = None
                res_mut = runner_ok.executar_sonda(spec_id, alvo_recurso="local")
                self.assertFalse(res_mut.permitido_politica)
                self.assertFalse(res_mut.executada)
                self.assertEqual(res_mut.motivo_politica, MOTIVO_POLICY_ENGINE_AUSENTE)

                # 5. Falha real do PDP SQLite (:memory: fechado -> ProgrammingError real)
                gw_quebrado = GerenciadorSQLiteWAL(":memory:")
                pe_quebrado = PolicyEngine(gw_quebrado)
                gw_quebrado.fechar()
                runner_err = HostProbeRunner(policy_engine=pe_quebrado)
                res_err = runner_err.executar_sonda(spec_id, alvo_recurso="local")
                self.assertFalse(res_err.permitido_politica)
                self.assertFalse(res_err.executada)
                self.assertTrue(
                    res_err.motivo_politica.startswith(f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:ProgrammingError"),
                    f"Esperado MOTIVO_ERRO_AVALIACAO_POLITICA:ProgrammingError, obtido: {res_err.motivo_politica}",
                )
            finally:
                gw.fechar()

    def test_rate_limit_por_min_1_sem_consumo_duplo_e_auditoria_policy_audit_log(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr041_cota_") as tmp_dir:
            gw, pe = _criar_policy_host_estrita(
                tmp_dir,
                alvo="local",
                ferramentas=("host_declarativo", "id", "uname"),
                rate_limit_por_min=1,
            )
            try:
                spec1, _ = validar_esquema_sonda_host(_montar_spec_raw_valida(sonda_id="host_cota_1", argv=["id"]))
                spec2, _ = validar_esquema_sonda_host(
                    _montar_spec_raw_valida(sonda_id="host_cota_2", argv=["uname", "-s"], regex_evidencia="Linux")
                )
                assert spec1 is not None and spec2 is not None

                runner = HostProbeRunner(policy_engine=pe)
                res_cat = runner.executar_catalogo(
                    alvo_recurso="local",
                    specs_explicitas=[spec1, spec2],
                )
                self.assertTrue(res_cat.permitido_politica)
                self.assertEqual(res_cat.sondas_carregadas, 2)
                self.assertEqual(res_cat.processos_executados, 1)
                self.assertEqual(res_cat.sondas_executadas, 1)
                self.assertEqual(res_cat.sondas_bloqueadas_politica, 1)
                self.assertTrue(res_cat.resultados_sondas[0].executada)
                self.assertFalse(res_cat.resultados_sondas[1].executada)
                self.assertEqual(res_cat.resultados_sondas[1].status, "BLOQUEADA_POLITICA")
                self.assertIn("RATE_LIMIT_EXCEDIDO", res_cat.resultados_sondas[1].motivo_politica)

                # Confirma auditoria real gravada em policy_audit_log
                rows_aud = gw.executar_leitura(
                    lambda conn: conn.execute(
                        "SELECT acao, detalhe_json FROM policy_audit_log ORDER BY id DESC LIMIT 20"
                    ).fetchall()
                )
                bloqueios = [
                    r for r in rows_aud if "BLOQUEADA" in str(r[0]).upper()
                ]
                self.assertGreaterEqual(len(bloqueios), 1)
                self.assertTrue(
                    any("RATE_LIMIT_EXCEDIDO" in str(r[1]) for r in bloqueios),
                    f"RATE_LIMIT_EXCEDIDO nao auditado em policy_audit_log: {bloqueios}",
                )

                # Alvo fora da allowlist estrita é bloqueado com 0 processos
                res_fora = runner.executar_sonda(spec1, alvo_recurso="10.254.254.254")
                self.assertFalse(res_fora.permitido_politica)
                self.assertFalse(res_fora.executada)
                self.assertEqual(res_fora.status, "BLOQUEADA_POLITICA")
            finally:
                gw.fechar()


class TestADR041ExecucaoRealFixturesEDegradacao(unittest.TestCase):
    """Grupo 3: Execução real sobre fixtures determinísticas sem root, controle negativo e degradação."""

    def test_deteccao_real_arquivo_gravavel_e_socket_unix_gravavel_com_controle_negativo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr041_fix_") as tmp_dir:
            gw, pe = _criar_policy_host_estrita(
                tmp_dir,
                alvo="local",
                ferramentas=("host_declarativo", "find", "stat"),
            )
            sock_srv: socket.socket | None = None
            sock_safe: socket.socket | None = None
            try:
                # Fixture 1: script cron/systemd world-writable (0o666) + controle negativo seguro (0o600)
                dir_cron = os.path.join(tmp_dir, "cron_sim")
                os.makedirs(dir_cron, mode=0o755)
                arq_gravavel = os.path.join(dir_cron, "backup_gravavel.sh")
                with open(arq_gravavel, "w", encoding="utf-8") as f_w:
                    f_w.write("#!/bin/sh\necho ok\n")
                os.chmod(arq_gravavel, 0o666)

                dir_seguro = os.path.join(tmp_dir, "cron_seguro")
                os.makedirs(dir_seguro, mode=0o700)
                arq_seguro = os.path.join(dir_seguro, "backup_seguro.sh")
                with open(arq_seguro, "w", encoding="utf-8") as f_s:
                    f_s.write("#!/bin/sh\necho ok\n")
                os.chmod(arq_seguro, 0o600)

                spec_cron_vuln, errs_cv = validar_esquema_sonda_host(
                    _montar_spec_raw_valida(
                        sonda_id="host_fixture_cron_gravavel",
                        argv=["find", dir_cron, "-maxdepth", "2", "-type", "f", "-perm", "-0002"],
                        categoria_lpe="PERSISTENCIA_AGENDADA",
                        severidade="CRITICA",
                        regex_evidencia="backup_gravavel\\.sh$",
                    )
                )
                self.assertEqual(errs_cv, ())
                assert spec_cron_vuln is not None

                spec_cron_safe, errs_cs = validar_esquema_sonda_host(
                    _montar_spec_raw_valida(
                        sonda_id="host_fixture_cron_seguro",
                        argv=["find", dir_seguro, "-maxdepth", "2", "-type", "f", "-perm", "-0002"],
                        categoria_lpe="PERSISTENCIA_AGENDADA",
                        severidade="CRITICA",
                        regex_evidencia="backup_seguro\\.sh$",
                    )
                )
                self.assertEqual(errs_cs, ())
                assert spec_cron_safe is not None

                # Fixture 2: socket AF_UNIX real gravável (0o666) + socket AF_UNIX seguro (0o600)
                sock_vuln_path = os.path.join(tmp_dir, "docker_sim.sock")
                sock_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock_srv.bind(sock_vuln_path)
                sock_srv.listen(1)
                os.chmod(sock_vuln_path, 0o666)

                sock_safe_path = os.path.join(tmp_dir, "seguro_sim.sock")
                sock_safe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock_safe.bind(sock_safe_path)
                sock_safe.listen(1)
                os.chmod(sock_safe_path, 0o600)

                regex_sock_gravavel = r"^[0-7]?[0-7](?:[2367][0-7]|[0-7][2367]),[^,]+,socket,.*\.sock$"
                spec_sock_vuln, errs_sv = validar_esquema_sonda_host(
                    _montar_spec_raw_valida(
                        sonda_id="host_fixture_sock_gravavel",
                        argv=["stat", "-c", "%a,%U:%G,%F,%n", sock_vuln_path],
                        categoria_lpe="SOCKETS_E_PERMISSOES",
                        severidade="CRITICA",
                        regex_evidencia=regex_sock_gravavel,
                    )
                )
                self.assertEqual(errs_sv, ())
                assert spec_sock_vuln is not None

                spec_sock_safe, errs_ss = validar_esquema_sonda_host(
                    _montar_spec_raw_valida(
                        sonda_id="host_fixture_sock_seguro",
                        argv=["stat", "-c", "%a,%U:%G,%F,%n", sock_safe_path],
                        categoria_lpe="SOCKETS_E_PERMISSOES",
                        severidade="CRITICA",
                        regex_evidencia=regex_sock_gravavel,
                    )
                )
                self.assertEqual(errs_ss, ())
                assert spec_sock_safe is not None

                runner = HostProbeRunner(policy_engine=pe)

                # Positivo 1: arquivo gravável
                res_cv = runner.executar_sonda(spec_cron_vuln, alvo_recurso="local")
                self.assertTrue(res_cv.confirmada)
                self.assertEqual(res_cv.status, "CONFIRMADA")
                assert res_cv.prova is not None
                self.assertTrue(res_cv.prova.verificada)
                self.assertRegex(res_cv.prova.sha256_evidencia, _RE_SHA256_HEX)
                self.assertEqual(res_cv.prova.categoria_lpe, "PERSISTENCIA_AGENDADA")
                self.assertIn("backup_gravavel.sh", res_cv.prova.amostra_evidencia)

                # Controle negativo 1: arquivo 0o600 seguro -> 0 falsos positivos
                res_cs = runner.executar_sonda(spec_cron_safe, alvo_recurso="local")
                self.assertTrue(res_cs.executada)
                self.assertFalse(res_cs.confirmada)
                self.assertEqual(res_cs.status, "SEM_ACHADO")
                self.assertIsNone(res_cs.prova)

                # Positivo 2: socket AF_UNIX gravável + determinismo do SHA-256
                res_sv1 = runner.executar_sonda(spec_sock_vuln, alvo_recurso="local")
                res_sv2 = runner.executar_sonda(spec_sock_vuln, alvo_recurso="local")
                self.assertTrue(res_sv1.confirmada)
                self.assertTrue(res_sv2.confirmada)
                assert res_sv1.prova is not None and res_sv2.prova is not None
                self.assertRegex(res_sv1.prova.sha256_evidencia, _RE_SHA256_HEX)
                self.assertEqual(res_sv1.prova.sha256_evidencia, res_sv2.prova.sha256_evidencia)
                self.assertEqual(res_sv1.prova.categoria_lpe, "SOCKETS_E_PERMISSOES")
                self.assertIn("socket", res_sv1.prova.amostra_evidencia)

                # Controle negativo 2: socket AF_UNIX 0o600 seguro -> 0 falsos positivos
                res_ss = runner.executar_sonda(spec_sock_safe, alvo_recurso="local")
                self.assertTrue(res_ss.executada)
                self.assertFalse(res_ss.confirmada)
                self.assertEqual(res_ss.status, "SEM_ACHADO")
                self.assertIsNone(res_ss.prova)
            finally:
                if sock_srv is not None:
                    sock_srv.close()
                if sock_safe is not None:
                    sock_safe.close()
                gw.fechar()

    def test_degradacao_limpa_binario_ausente_e_returncode_nao_zero(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr041_deg_") as tmp_dir:
            gw, pe = _criar_policy_host_estrita(
                tmp_dir,
                alvo="local",
                ferramentas=("host_declarativo", "stat", "getcap"),
            )
            path_original = os.environ.get("PATH", "")
            try:
                runner = HostProbeRunner(policy_engine=pe)

                # 1. Returncode != 0 (caminho inexistente com codigos_saida_aceitos=[0]) -> SEM_ACHADO limpo
                caminho_inex = os.path.join(tmp_dir, "nao_existe_adr041.conf")
                spec_rc, _ = validar_esquema_sonda_host(
                    _montar_spec_raw_valida(
                        sonda_id="host_rc_nao_zero",
                        argv=["stat", "-c", "%a,%n", caminho_inex],
                        regex_evidencia="nao_existe_adr041",
                        codigos_saida_aceitos=(0,),
                    )
                )
                assert spec_rc is not None
                res_rc = runner.executar_sonda(spec_rc, alvo_recurso="local")
                self.assertTrue(res_rc.permitido_politica)
                self.assertTrue(res_rc.executada)
                self.assertFalse(res_rc.confirmada)
                self.assertEqual(res_rc.status, "SEM_ACHADO")
                self.assertIsNone(res_rc.prova)
                self.assertNotEqual(res_rc.returncode, 0)

                # 2. Binário ausente no PATH -> degradação limpa BINARIO_AUSENTE sem exceção
                dir_path_vazio = os.path.join(tmp_dir, "path_vazio")
                os.makedirs(dir_path_vazio, mode=0o700)
                spec_gc, _ = validar_esquema_sonda_host(
                    _montar_spec_raw_valida(
                        sonda_id="host_bin_ausente",
                        argv=["getcap", "-r", tmp_dir],
                        categoria_lpe="CAPABILITIES",
                        regex_evidencia="cap_setuid",
                    )
                )
                assert spec_gc is not None
                os.environ["PATH"] = dir_path_vazio
                try:
                    res_cat = runner.executar_catalogo(alvo_recurso="local", specs_explicitas=[spec_gc])
                finally:
                    os.environ["PATH"] = path_original

                self.assertTrue(res_cat.permitido_politica)
                self.assertEqual(res_cat.sondas_binario_ausente, 1)
                self.assertEqual(res_cat.processos_executados, 0)
                self.assertEqual(res_cat.total_provas_verificadas, 0)
                self.assertEqual(res_cat.resultados_sondas[0].status, "BINARIO_AUSENTE")
                self.assertIsNone(res_cat.resultados_sondas[0].prova)
            finally:
                os.environ["PATH"] = path_original
                gw.fechar()


class TestADR041RedacaoOPSECRegra4(unittest.TestCase):
    """Grupo 4: Redação OPSEC obrigatória (Regra 4) com zero vazamentos de segredos brutos."""

    def test_redacao_opsec_zero_vazamento_em_prova_amostra_e_json(self) -> None:
        segredo_aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYADR041SINTETICO"
        segredo_akia = "AKIAIOSFODNN7ADR041X"
        segredo_pem_corpo = "MIIEowIBAAKCAQEAADR041ChavePrivadaCorpoSecreto999999"
        segredo_jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJhZG1pbl9hZHIwNDEiLCJyb2xlIjoicm9vdCJ9."
            "AssinaturaSecretaSinteticaADR041XYZ"
        )
        segredo_pwd = "SenhaUltraSecretaADR041!98765"
        segredo_shadow = "$6$saltsintetico$HashShadowSinteticoADR041SuperSecreto999999"

        with tempfile.TemporaryDirectory(prefix="hm_adr041_opsec_") as tmp_dir:
            gw, pe = _criar_policy_host_estrita(
                tmp_dir,
                alvo="local",
                ferramentas=("host_declarativo", "cat"),
            )
            try:
                arq_segredos = os.path.join(tmp_dir, "app_secrets_fixture.env")
                conteudo = (
                    f"AWS_ACCESS_KEY_ID={segredo_akia}\n"
                    f"AWS_SECRET_ACCESS_KEY={segredo_aws}\n"
                    "-----BEGIN RSA PRIVATE KEY-----\n"
                    f"{segredo_pem_corpo}\n"
                    "-----END RSA PRIVATE KEY-----\n"
                    f"SESSION_JWT={segredo_jwt}\n"
                    f"PASSWORD={segredo_pwd}\n"
                    f"SHADOW_SAMPLE=root:{segredo_shadow}:19000:0:99999:7:::\n"
                )
                with open(arq_segredos, "w", encoding="utf-8") as f_sec:
                    f_sec.write(conteudo)
                os.chmod(arq_segredos, 0o600)

                raw_spec = {
                    "id": "host_fixture_segredos_opsec",
                    "descricao": "Valida deteccao de segredos expostos com redacao OPSEC integral.",
                    "categoria_lpe": "EXPOSICAO_CREDENCIAIS",
                    "categoria_evidencia": "POSTURA_VERIFICADA",
                    "severidade": "ALTA",
                    "vetor": "segredos_expostos_config",
                    "tecnica_mitre": "T1552.001",
                    "argv": ["cat", arq_segredos],
                    "timeout_s": 3.0,
                    "criterios": {
                        "regex_evidencias": [
                            "AWS_SECRET_ACCESS_KEY=",
                            "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
                            "\\beyJ[A-Za-z0-9_-]{6,}\\.eyJ[A-Za-z0-9_-]{6,}\\.[A-Za-z0-9_-]*",
                            "PASSWORD=",
                            "\\$6\\$",
                        ],
                        "ignorar_caixa": True,
                        "codigos_saida_aceitos": [0],
                        "min_linhas_match": 1,
                    },
                    "origem": "teste_adr041",
                    "ativo": True,
                }
                spec_op, errs_op = validar_esquema_sonda_host(raw_spec)
                self.assertEqual(errs_op, ())
                assert spec_op is not None

                runner = HostProbeRunner(policy_engine=pe)
                res = runner.executar_sonda(spec_op, alvo_recurso="local")
                self.assertTrue(res.confirmada)
                self.assertEqual(res.status, "CONFIRMADA")
                assert res.prova is not None
                self.assertTrue(res.prova.verificada)
                self.assertRegex(res.prova.sha256_evidencia, _RE_SHA256_HEX)
                self.assertGreaterEqual(res.prova.total_matches, 5)

                blob_json = json.dumps(res.to_dict(), ensure_ascii=False)
                for vazamento_proibido in (
                    segredo_aws,
                    "ADR041SINTETICO",
                    segredo_akia,
                    segredo_pem_corpo,
                    "ChavePrivadaCorpoSecreto",
                    segredo_jwt,
                    "AssinaturaSecretaSinteticaADR041XYZ",
                    segredo_pwd,
                    "SenhaUltraSecretaADR041",
                    segredo_shadow,
                    "HashShadowSinteticoADR041",
                ):
                    self.assertNotIn(
                        vazamento_proibido,
                        blob_json,
                        f"VAZAMENTO OPSEC DETECTADO para {vazamento_proibido!r} em: {blob_json}",
                    )
                    self.assertNotIn(vazamento_proibido, res.prova.amostra_evidencia)

                self.assertIn("[REDIGIDO_OPSEC]", blob_json)
                self.assertIn("[CHAVE_PRIVADA_REDIGIDA_OPSEC]", blob_json)

                # Valida também função direta de redação sobre bloco PEM + Bearer + URL cred
                amostra_direta = redigir_evidencia_host_opsec(
                    f"Authorization: Bearer {segredo_jwt}\n"
                    f"https://admin:{segredo_pwd}@db.interno:5432/prod\n"
                    f"-----BEGIN EC PRIVATE KEY-----\n{segredo_pem_corpo}\n-----END EC PRIVATE KEY-----"
                )
                self.assertNotIn(segredo_jwt, amostra_direta)
                self.assertNotIn(segredo_pwd, amostra_direta)
                self.assertNotIn(segredo_pem_corpo, amostra_direta)
                self.assertIn("[CHAVE_PRIVADA_REDIGIDA_OPSEC]", amostra_direta)
            finally:
                gw.fechar()


class TestADR041IntegracaoPosturaInternaEDossie(unittest.TestCase):
    """Grupo 5: Integração retrocompatível com ConectorInternoServidor, PosturaInternaSnapshot e DB."""

    def test_integracao_conector_interno_postura_markdown_nythral_e_schema_15_colunas(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr041_int_") as tmp_dir:
            db_mother = os.path.join(tmp_dir, "mother_host_adr041.db")
            gw = GerenciadorSQLiteWAL(db_mother)
            try:
                garantir_tabela_dossie_servidores_alvo(gw)
                pe = PolicyEngine(gw)
                nythral = MotorMLFerramentasNythral(db_gateway=gw)
                pe.criar_regra(
                    nome="allow_host_int_adr041",
                    efeito=EfeitoPolitica.ALLOW,
                    escopo_alvos=["local"],
                    ferramentas=["conector_interno", "host_declarativo", "id", "uname", "find"],
                    prioridade=10,
                    descricao="Regra ALLOW estrita integracao ADR-041 Etapa 2.",
                )

                # Verifica integridade do schema SQLite: dossie_servidores_alvo mantém exatamente 15 colunas
                cols = gw.executar_leitura(
                    lambda conn: conn.execute("PRAGMA table_info(dossie_servidores_alvo)").fetchall()
                )
                self.assertEqual(len(cols), 15, f"Schema alterado indevidamente: {len(cols)} colunas")

                # Cria fixture real gravável
                dir_fix = os.path.join(tmp_dir, "unidades_sim")
                os.makedirs(dir_fix, mode=0o755)
                unit_gravavel = os.path.join(dir_fix, "svc_gravavel.service")
                with open(unit_gravavel, "w", encoding="utf-8") as f_u:
                    f_u.write("[Unit]\nDescription=Fixture ADR-041\n")
                os.chmod(unit_gravavel, 0o666)

                spec_unit, errs_u = validar_esquema_sonda_host(
                    _montar_spec_raw_valida(
                        sonda_id="host_int_unit_gravavel",
                        argv=["find", dir_fix, "-maxdepth", "2", "-type", "f", "-perm", "-0002"],
                        categoria_lpe="PERSISTENCIA_AGENDADA",
                        severidade="CRITICA",
                        regex_evidencia="svc_gravavel\\.service$",
                    )
                )
                self.assertEqual(errs_u, ())
                assert spec_unit is not None

                harness = TerminalToolHarness(policy_engine=pe)
                conector = ConectorInternoServidor(harness=harness, policy_engine=pe)

                snap = conector.coletar_postura_interna(
                    "local",
                    probe_ids=("id", "uname"),
                    executar_host_declarativo=True,
                    specs_host_explicitas=[spec_unit],
                    nythral_ml=nythral,
                )
                # Também confirma que nythral_ml=None funciona limpo sem erro
                snap_sem_ny = conector.coletar_postura_interna(
                    "local",
                    probe_ids=("id",),
                    executar_host_declarativo=True,
                    specs_host_explicitas=[spec_unit],
                    nythral_ml=None,
                )
                self.assertEqual(len(snap_sem_ny.provas_host_declarativas), 1)
                self.assertEqual(snap.status_coleta, "OK")
                snap_d = snap.to_dict()

                # Preserva chaves legadas essenciais
                for chave_legada in (
                    "modo_coleta",
                    "status_coleta",
                    "sistema_operacional",
                    "kernel",
                    "usuario_atual",
                    "uid_ou_priv",
                    "sockets",
                    "processos_resumo",
                    "configs_e_perms_locais",
                ):
                    self.assertIn(chave_legada, snap_d)

                # Inclui bloco declarativo de host com prova SHA-256 válida
                self.assertEqual(len(snap.provas_host_declarativas), 1)
                prova_d = snap.provas_host_declarativas[0]
                self.assertEqual(prova_d["sonda_id"], "host_int_unit_gravavel")
                self.assertTrue(prova_d["verificada"])
                self.assertRegex(prova_d["sha256_evidencia"], _RE_SHA256_HEX)
                self.assertIsNotNone(snap.resumo_host_declarativo)
                assert snap.resumo_host_declarativo is not None
                self.assertEqual(snap.resumo_host_declarativo["total_provas_verificadas"], 1)

                # Round-trip PosturaInternaSnapshot e retrocompatibilidade com JSON legado
                snap_rt = PosturaInternaSnapshot.from_dict(snap_d)
                self.assertEqual(len(snap_rt.provas_host_declarativas), 1)
                self.assertEqual(
                    snap_rt.provas_host_declarativas[0]["sha256_evidencia"],
                    prova_d["sha256_evidencia"],
                )
                snap_legado_raw = dict(snap_d)
                snap_legado_raw.pop("provas_host_declarativas", None)
                snap_legado_raw.pop("resumo_host_declarativo", None)
                snap_legado = PosturaInternaSnapshot.from_dict(snap_legado_raw)
                self.assertEqual(snap_legado.provas_host_declarativas, ())
                self.assertIsNone(snap_legado.resumo_host_declarativo)

                # Prova round-trip direto em ProvaHostVerificada
                prova_obj = ProvaHostVerificada.from_dict(prova_d)
                self.assertEqual(prova_obj.sha256_evidencia, prova_d["sha256_evidencia"])

                # Renderização Markdown do dossiê inclui seção declarativa de host
                dossie = DossieServidorAlvo(
                    id=41,
                    alvo_canonico="local",
                    modo_interno="LOCAL_OS",
                    host_ssh="",
                    status_externo="OK",
                    status_interno=snap.status_coleta,
                    superficie_externa=(),
                    postura_interna=snap,
                    correlacao=ResultadoCorrelacao(
                        expostos=(),
                        loopback_ocultos=(),
                        filtrados=(),
                        nat_ou_efemeros=(),
                        alertas_hardening=(),
                        fatores_risco=(),
                        risco_score=0.25,
                    ),
                    sintese_llm="Resumo teste ADR-041",
                    modelo_llm="teste-local",
                    risco_score=0.25,
                    paranoia_media=0.1,
                    passos_executados=2,
                    criado_em="2026-12-13 00:00:00",
                )
                dossie_id = salvar_dossie_servidor_wal(gw, dossie)
                dossie_lido = obter_dossie_servidor_wal(gw, dossie_id)
                self.assertIsNotNone(dossie_lido)
                assert dossie_lido is not None
                self.assertEqual(len(dossie_lido.postura_interna.provas_host_declarativas), 1)
                self.assertEqual(
                    dossie_lido.postura_interna.provas_host_declarativas[0]["sha256_evidencia"],
                    prova_d["sha256_evidencia"],
                )
                # Confirma telemetria propagada para a Nythral sem erro
                if nythral is not None and hasattr(nythral, "listar_padroes_sondas"):
                    padroes_ny = nythral.listar_padroes_sondas()
                    self.assertTrue(
                        any("host_int_unit_gravavel" in str(p) for p in padroes_ny),
                        f"Telemetria da sonda host nao registrada na Nythral: {padroes_ny}",
                    )

                md = formatar_dossie_obsidian_md(dossie_lido, incluir_grafo_mermaid=False)
                self.assertIn("Motor Declarativo de Host (ADR-041)", md)
                self.assertIn("host_int_unit_gravavel", md)
                self.assertIn(prova_d["sha256_evidencia"][:16], md)

                # Transporte SSH validado aceita argv allowlisted e rejeita injeção/shell
                cfg_ssh = ConfigConexaoSSH(host="127.0.0.1", usuario="audit", porta=2222)
                argv_ssh = conector.montar_argv_ssh_comando_validado(
                    cfg_ssh, ["stat", "-c", "%a,%U:%G,%F,%n", "/etc/passwd"]
                )
                self.assertEqual(argv_ssh[0], "ssh")
                self.assertIn("BatchMode=yes", argv_ssh)
                self.assertEqual(argv_ssh[-1], "stat -c %a,%U:%G,%F,%n /etc/passwd")

                with self.assertRaises(ValueError):
                    conector.montar_argv_ssh_comando_validado(cfg_ssh, ["bash", "-c", "id"])
                with self.assertRaises(ValueError):
                    conector.montar_argv_ssh_comando_validado(cfg_ssh, ["find", "/etc", "-exec", "id", ";"])
            finally:
                gw.fechar()


if __name__ == "__main__":
    unittest.main()
