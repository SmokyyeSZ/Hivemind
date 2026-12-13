"""
Suíte de regressão zero-mocks do Hotfix Pós-ADR-042 (achados da bancada ao vivo Debian SSH):

1. Redação OPSEC estritamente idempotente (`f(f(x)) == f(x)`), sem colchetes extras
   (`[REDIGIDO_OPSEC]]`), preservando `[JWT_REDIGIDO_OPSEC]` e diretivas `NOPASSWD:` de sudoers;
2. Atribuição correta de `BINARIO_AUSENTE` (`spec.argv[0]`, nunca `'ssh'`) e fallback interno
   controlado `/usr/sbin/getcap` em SSH sem relaxar `validar_argv_sonda_host` e sem consumo
   duplo sob `rate_limit_por_min=1`;
3. Coerência do dossiê Markdown (`formatar_dossie_obsidian_md`) com fichas de reprodução Host LPE
   e classificação de severidade Mermaid (`CRITICA`/`ALTA`) antes do truncamento de rótulos;
4. Ordenação de `fatores_risco` por severidade (`CRITICA > ALTA > ...`) antes do teto `0.55`,
   assinatura Nythral limpa (zero `host_host_`) e inclusão de `"ssh-agent"` na baseline SUID/SGID.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Tuple

RAIZ_PROJETO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if RAIZ_PROJETO not in sys.path:
    sys.path.insert(0, RAIZ_PROJETO)

from Core.analisador_servidor import (
    ConectorInternoServidor,
    ConfigConexaoSSH,
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    PosturaInternaSnapshot,
    formatar_dossie_obsidian_md,
)
from Core.sqlite_gateway import GerenciadorSQLiteWAL
from Core.grafo_superficie import construir_grafo_superficie
from Core.ml_nythral_ferramentas import normalizar_assinatura_estrutural_sonda
from Core.motor_host_declarativo import (
    DIRETORIO_SONDAS_HOST_PADRAO,
    HostProbeRunner,
    calcular_sha256_evidencia_host,
    construir_assinatura_nythral_host,
    redigir_evidencia_host_opsec,
    resolver_caminho_fallback_sbin_ssh,
    validar_argv_sonda_host,
    validar_esquema_sonda_host,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine
from Core.terminal_harness import TerminalToolHarness


def _criar_policy_ssh_estrita(
    tmp_dir: str,
    *,
    porta: int = 2222,
    rate_limit_por_min: int = 0,
) -> Tuple[GerenciadorSQLiteWAL, PolicyEngine]:
    db_path = os.path.join(tmp_dir, "hivemind_hotfix042.db")
    gw = GerenciadorSQLiteWAL(db_path=db_path)
    pe = PolicyEngine(gw)
    pe.criar_regra(
        nome="allow_hotfix042_ssh_estrito",
        efeito=EfeitoPolitica.ALLOW,
        escopo_alvos=["127.0.0.1"],
        portas=[porta],
        ferramentas=["host_declarativo", "ssh"],
        prioridade=10,
        rate_limit_por_min=rate_limit_por_min,
        ativa=True,
    )
    return gw, pe


def _criar_script_executavel(diretorio: str, nome: str, conteudo: str) -> str:
    caminho = os.path.join(diretorio, nome)
    with open(caminho, "w", encoding="utf-8", newline="\n") as f:
        f.write(conteudo)
    os.chmod(caminho, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
    return caminho


class TestHotfixPosADR042OPSECIdempotente(unittest.TestCase):
    """Grupo 1: OPSEC idempotente (`f(f(x)) == f(x)`) e preservação de `NOPASSWD:`."""

    def test_nopasswd_sudoers_preservado_e_idempotente_em_multiplas_passagens(self) -> None:
        casos_sudo = (
            "(root) NOPASSWD: /usr/bin/id",
            "(ALL : ALL) NOPASSWD: ALL",
            "labuser ALL=(root) NOPASSWD: /usr/bin/id",
            "(root) SETENV: NOPASSWD: /usr/bin/env",
            "(root) NOPASSWD:/usr/bin/vim",
        )
        for linha in casos_sudo:
            p1 = redigir_evidencia_host_opsec(linha)
            p2 = redigir_evidencia_host_opsec(p1)
            p3 = redigir_evidencia_host_opsec(p2)
            self.assertEqual(p1, linha)
            self.assertEqual(p2, p1)
            self.assertEqual(p3, p1)
            self.assertNotIn("[REDIGIDO_OPSEC]", p1)

    def test_segredos_redigidos_zero_vazamentos_zero_colchete_duplo_e_idempotencia(self) -> None:
        jwt_sint = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJsYWJ1c2VyIiwicm9sZSI6ImFkbWluIn0."
            "LAB_SYNTH_SIG_4242"
        )
        aws_sint = "LAB_SYNTH_AWS_SECRET_9876543210ABCDEF"
        pwd_sint = "LabSynthPass_99887766!"
        passwd_sint = "SenhaPasswdDireta_7788!"
        mysql_sint = "MysqlSecretPwd_5544!"
        akia_sint = "AKIAIOSFODNN7HOTFIX2"
        pem_corpo = "MIIEowIBAAKCAQEAHOTFIX042CHAVEPRIVADACORPO999999"
        shadow_hash = "$6$saltsintetico$HashShadowSinteticoHotfix042SuperSecreto123"

        bloco = "\n".join(
            [
                f"DB_PASSWORD={pwd_sint}",
                f"AWS_SECRET_ACCESS_KEY={aws_sint}",
                f"API_TOKEN={jwt_sint}",
                f"PASSWD={passwd_sint}",
                f"MYSQL_PWD={mysql_sint}",
                f"AWS_ACCESS_KEY_ID={akia_sint}",
                f"root:{shadow_hash}:19800:0:99999:7:::",
                "-----BEGIN RSA PRIVATE KEY-----",
                pem_corpo,
                "-----END RSA PRIVATE KEY-----",
                "(root) NOPASSWD: /usr/bin/id",
            ]
        )

        p1 = redigir_evidencia_host_opsec(bloco)
        p2 = redigir_evidencia_host_opsec(p1)
        p3 = redigir_evidencia_host_opsec(p2)
        self.assertEqual(p2, p1)
        self.assertEqual(p3, p1)

        # Também testa versão colapsada com " | " (como em `_construir_prova_host`)
        col1 = redigir_evidencia_host_opsec(p1, colapsar_linhas=True)
        col2 = redigir_evidencia_host_opsec(col1, colapsar_linhas=True)
        col3 = redigir_evidencia_host_opsec(col2, colapsar_linhas=True)
        self.assertEqual(col2, col1)
        self.assertEqual(col3, col1)

        for texto_aud in (p1, p3, col1, col3):
            for segredo in (
                jwt_sint,
                "LAB_SYNTH_SIG_4242",
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                aws_sint,
                pwd_sint,
                passwd_sint,
                mysql_sint,
                akia_sint,
                pem_corpo,
                shadow_hash,
            ):
                self.assertNotIn(segredo, texto_aud)
            self.assertNotIn("[REDIGIDO_OPSEC]]", texto_aud)
            self.assertNotIn("[JWT_REDIGIDO_OPSEC]]", texto_aud)
            self.assertIn("DB_PASSWORD=[REDIGIDO_OPSEC]", texto_aud)
            self.assertIn("AWS_SECRET_ACCESS_KEY=[REDIGIDO_OPSEC]", texto_aud)
            self.assertIn("API_TOKEN=[JWT_REDIGIDO_OPSEC]", texto_aud)
            self.assertIn("PASSWD=[REDIGIDO_OPSEC]", texto_aud)
            self.assertIn("MYSQL_PWD=[REDIGIDO_OPSEC]", texto_aud)
            self.assertIn("[CHAVE_PRIVADA_REDIGIDA_OPSEC]", texto_aud)
            self.assertIn("[HASH_SHADOW_REDIGIDO_OPSEC]", texto_aud)
            self.assertIn("(root) NOPASSWD: /usr/bin/id", texto_aud)


class TestHotfixPosADR042BinarioAusenteEFallbackGetcapSSH(unittest.TestCase):
    """Grupo 2: `BINARIO_AUSENTE` com `spec.argv[0]` e retry controlado `/usr/sbin/getcap` no SSH."""

    def test_contratos_validacao_positiva_e_negativa_fallback_sbin(self) -> None:
        # Receitas JSON continuam rejeitando caminhos absolutos em argv[0]
        argv_ok, errs = validar_argv_sonda_host(["/usr/sbin/getcap", "-r", "/usr/bin"])
        self.assertIsNone(argv_ok)
        self.assertTrue(any("sem caminho" in e for e in errs))

        spec_rejeitada, errs_spec = validar_esquema_sonda_host(
            {
                "id": "host_cap_caminho_proibido",
                "descricao": "Nao pode aceitar caminho em receita JSON.",
                "categoria_lpe": "CAPABILITIES",
                "severidade": "ALTA",
                "argv": ["/usr/sbin/getcap", "-r", "/usr/bin"],
                "criterios": {"regex_evidencia": "cap_setuid"},
            }
        )
        self.assertIsNone(spec_rejeitada)
        self.assertTrue(errs_spec)

        # Fallback interno aceita exclusivamente par allowlisted (`getcap` -> `/usr/sbin/getcap`)
        fb_ok = resolver_caminho_fallback_sbin_ssh(["getcap", "-r", "/usr/local/bin"])
        self.assertEqual(fb_ok, ("/usr/sbin/getcap", "-r", "/usr/local/bin"))
        self.assertIsNone(resolver_caminho_fallback_sbin_ssh(["id"]))
        self.assertIsNone(resolver_caminho_fallback_sbin_ssh(["bash", "-c", "id"]))
        self.assertIsNone(resolver_caminho_fallback_sbin_ssh(["/usr/sbin/getcap", "-r", "/usr/bin"]))
        self.assertIsNone(resolver_caminho_fallback_sbin_ssh(["getcap", "-r", "/usr/bin;id"]))

        cfg_ssh = ConfigConexaoSSH(host="127.0.0.1", usuario="labuser", porta=2222)
        conector = ConectorInternoServidor(
            harness=TerminalToolHarness(policy_engine=None),
            policy_engine=None,
        )
        with self.assertRaises(ValueError):
            conector.montar_argv_ssh_comando_validado(cfg_ssh, ["/usr/sbin/getcap", "-r", "/usr/bin"])

        argv_ssh_fb = conector.montar_argv_ssh_fallback_sbin_validado(
            cfg_ssh, ["getcap", "-r", "/usr/local/bin"]
        )
        self.assertEqual(argv_ssh_fb[0], "ssh")
        self.assertEqual(argv_ssh_fb[-1], "/usr/sbin/getcap -r /usr/local/bin")

        for invalido in (
            ["id"],
            ["bash", "-c", "id"],
            ["/usr/sbin/getcap", "-r", "/usr/bin"],
            ["getcap", "-r", "/usr/bin;id"],
        ):
            with self.assertRaises(ValueError):
                conector.montar_argv_ssh_fallback_sbin_validado(cfg_ssh, invalido)

    @unittest.skipIf(sys.platform == "win32", "Teste POSIX de fallback /usr/sbin/getcap via SSH")
    def test_retry_sbin_ssh_sem_consumo_duplo_cota_e_atribuicao_correta_binario_ausente(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_hotfix042_ssh_") as tmp_dir:
            gw, pe = _criar_policy_ssh_estrita(tmp_dir, porta=2222, rate_limit_por_min=1)
            path_orig = os.environ.get("PATH", "")
            try:
                log_calls = os.path.join(tmp_dir, "ssh_calls.log")
                dir_bin_ok = os.path.join(tmp_dir, "bin_ok")
                os.makedirs(dir_bin_ok, mode=0o700)
                _criar_script_executavel(
                    dir_bin_ok,
                    "ssh",
                    f"#!/bin/sh\n"
                    f"for last; do :; done\n"
                    f"printf '%s\\n' \"$last\" >> '{log_calls}'\n"
                    f"case \"$last\" in\n"
                    f"  '/usr/sbin/getcap '*) printf '/usr/local/bin/lab_cap_probe cap_setuid=ep\\n'; exit 0 ;;\n"
                    f"  'getcap '*) printf 'bash: line 1: getcap: command not found\\n' >&2; exit 127 ;;\n"
                    f"  *) printf 'bash: line 1: cmd: command not found\\n' >&2; exit 127 ;;\n"
                    f"esac\n",
                )

                spec_getcap, errs_gc = validar_esquema_sonda_host(
                    {
                        "id": "host_capabilities_linux_sensiveis",
                        "descricao": "Capabilities sensiveis via getcap.",
                        "categoria_lpe": "CAPABILITIES",
                        "categoria_evidencia": "IMPACTO_CONFIRMADO",
                        "severidade": "CRITICA",
                        "vetor": "capabilities_sensiveis",
                        "tecnica_mitre": "T1548",
                        "argv": ["getcap", "-r", "/usr/local/bin"],
                        "timeout_s": 3.0,
                        "criterios": {
                            "regex_evidencia": "cap_setuid",
                            "codigos_saida_aceitos": [0, 1],
                            "min_linhas_match": 1,
                        },
                    }
                )
                self.assertEqual(errs_gc, ())
                assert spec_getcap is not None

                harness_ok = TerminalToolHarness(policy_engine=pe)
                conector = ConectorInternoServidor(harness=harness_ok, policy_engine=pe)
                runner = HostProbeRunner(
                    policy_engine=pe,
                    harness=harness_ok,
                    conector_ssh=conector,
                )
                cfg_ssh = ConfigConexaoSSH(host="127.0.0.1", usuario="labuser", porta=2222)

                os.environ["PATH"] = f"{dir_bin_ok}{os.pathsep}{path_orig}"
                try:
                    res_ok = runner.executar_sonda(spec_getcap, ssh_config=cfg_ssh)
                finally:
                    os.environ["PATH"] = path_orig

                self.assertTrue(res_ok.permitido_politica)
                self.assertEqual(res_ok.status, "CONFIRMADA")
                self.assertIsNotNone(res_ok.prova)
                assert res_ok.prova is not None
                self.assertEqual(len(res_ok.prova.sha256_evidencia), 64)
                self.assertEqual(res_ok.prova.comando_sanitizado, "/usr/sbin/getcap -r /usr/local/bin")
                self.assertIn("cap_setuid=ep", res_ok.prova.amostra_evidencia)

                with open(log_calls, "r", encoding="utf-8") as f_log:
                    chamadas = [ln.strip() for ln in f_log if ln.strip()]
                self.assertEqual(
                    chamadas,
                    [
                        "getcap -r /usr/local/bin",
                        "/usr/sbin/getcap -r /usr/local/bin",
                    ],
                )

                # Cota `rate_limit_por_min=1`: a 1ª sonda (com retry) consumiu exatamente 1 cota;
                # a 2ª sonda imediata deve ser bloqueada por limite de taxa.
                os.environ["PATH"] = f"{dir_bin_ok}{os.pathsep}{path_orig}"
                try:
                    res_cota = runner.executar_sonda(spec_getcap, ssh_config=cfg_ssh)
                finally:
                    os.environ["PATH"] = path_orig
                self.assertFalse(res_cota.permitido_politica)
                self.assertEqual(res_cota.status, "BLOQUEADA_POLITICA")
            finally:
                os.environ["PATH"] = path_orig
                gw.fechar()

            # Cenário negativo: ambos `getcap` e `/usr/sbin/getcap` retornam rc=127 ->
            # degrada para `BINARIO_AUSENTE` citando `'getcap'` (nunca `'ssh'`).
            gw2, pe2 = _criar_policy_ssh_estrita(
                os.path.join(tmp_dir, "sub2") if not os.makedirs(os.path.join(tmp_dir, "sub2"), exist_ok=True) else os.path.join(tmp_dir, "sub2"),
                porta=2222,
                rate_limit_por_min=0,
            )
            try:
                log_127 = os.path.join(tmp_dir, "ssh_127.log")
                dir_bin_127 = os.path.join(tmp_dir, "bin_127")
                os.makedirs(dir_bin_127, mode=0o700)
                _criar_script_executavel(
                    dir_bin_127,
                    "ssh",
                    f"#!/bin/sh\n"
                    f"for last; do :; done\n"
                    f"printf '%s\\n' \"$last\" >> '{log_127}'\n"
                    f"printf 'bash: line 1: command not found\\n' >&2\n"
                    f"exit 127\n",
                )

                spec_id, errs_id = validar_esquema_sonda_host(
                    {
                        "id": "host_id_ausente_teste",
                        "descricao": "Sonda id para testar nao-retry fora da allowlist sbin.",
                        "categoria_lpe": "PRIVILEGIOS_SESSAO",
                        "severidade": "ALTA",
                        "argv": ["id"],
                        "criterios": {"regex_evidencia": "uid="},
                    }
                )
                self.assertEqual(errs_id, ())
                assert spec_id is not None

                harness2 = TerminalToolHarness(policy_engine=pe2)
                conector2 = ConectorInternoServidor(harness=harness2, policy_engine=pe2)
                runner2 = HostProbeRunner(
                    policy_engine=pe2,
                    harness=harness2,
                    conector_ssh=conector2,
                )
                cfg_ssh = ConfigConexaoSSH(host="127.0.0.1", usuario="labuser", porta=2222)

                os.environ["PATH"] = f"{dir_bin_127}{os.pathsep}{path_orig}"
                try:
                    res_gc_miss = runner2.executar_sonda(spec_getcap, ssh_config=cfg_ssh)
                    res_id_miss = runner2.executar_sonda(spec_id, ssh_config=cfg_ssh)
                finally:
                    os.environ["PATH"] = path_orig

                self.assertEqual(res_gc_miss.status, "BINARIO_AUSENTE")
                self.assertEqual(res_gc_miss.returncode, 127)
                self.assertIn("'getcap'", res_gc_miss.detalhe)
                self.assertNotIn("'ssh'", res_gc_miss.detalhe)

                self.assertEqual(res_id_miss.status, "BINARIO_AUSENTE")
                self.assertEqual(res_id_miss.returncode, 127)
                self.assertIn("'id'", res_id_miss.detalhe)
                self.assertNotIn("'ssh'", res_id_miss.detalhe)

                with open(log_127, "r", encoding="utf-8") as f_log2:
                    chamadas_127 = [ln.strip() for ln in f_log2 if ln.strip()]
                # `getcap` faz retries controlados (`/usr/sbin/getcap` -> `/sbin/getcap`); `id` não faz retry
                self.assertEqual(
                    chamadas_127,
                    [
                        "getcap -r /usr/local/bin",
                        "/usr/sbin/getcap -r /usr/local/bin",
                        "/sbin/getcap -r /usr/local/bin",
                        "id",
                    ],
                )
            finally:
                os.environ["PATH"] = path_orig
                gw2.fechar()


class TestHotfixPosADR042MarkdownMermaidRiscoENythral(unittest.TestCase):
    """Grupos 3 e 4: Dossiê Markdown coerente, Mermaid, ordenação de risco, Nythral e baseline SUID."""

    def _criar_prova_host(
        self,
        *,
        sonda_id: str,
        categoria_lpe: str,
        severidade: str,
        mitre: str,
        amostra: str,
        comando: str = "id",
        categoria_evidencia: str = "POSTURA_VERIFICADA",
    ) -> dict:
        sha = calcular_sha256_evidencia_host(f"{sonda_id}:{severidade}:{amostra}")
        return {
            "prova_id": f"host-{sonda_id}-{sha[:12]}",
            "sonda_id": sonda_id,
            "categoria_lpe": categoria_lpe,
            "categoria_evidencia": categoria_evidencia,
            "severidade": severidade,
            "vetor": sonda_id,
            "tecnica_mitre": mitre,
            "alvo": "labuser@127.0.0.1:2222",
            "modo_execucao": "SSH_BATCHMODE",
            "comando_sanitizado": comando,
            "returncode": 0,
            "amostra_evidencia": amostra,
            "linhas_evidencia": [amostra],
            "total_matches": 1,
            "sha256_evidencia": sha,
            "verificada": True,
            "coletado_em": "2026-12-13 07:00:00",
        }

    def test_ordenacao_fatores_risco_prioriza_critica_antes_do_teto_055(self) -> None:
        # 2 provas ALTA listadas ANTES de 2 provas CRITICA
        provas_desordenadas = (
            self._criar_prova_host(
                sonda_id="host_alta_01_grupos",
                categoria_lpe="PRIVILEGIOS_SESSAO",
                severidade="ALTA",
                mitre="T1087",
                amostra="uid=1000(labuser) groups=1000(labuser),4(adm)",
            ),
            self._criar_prova_host(
                sonda_id="host_alta_02_env",
                categoria_lpe="EXPOSICAO_CREDENCIAIS",
                severidade="ALTA",
                mitre="T1552.001",
                amostra="DB_PASSWORD=SegredoNaoDeveVazar999!",
            ),
            self._criar_prova_host(
                sonda_id="host_critica_01_sudo",
                categoria_lpe="SUDOERS",
                severidade="CRITICA",
                mitre="T1548.003",
                amostra="(root) NOPASSWD: /usr/bin/id",
                comando="sudo -n -l",
                categoria_evidencia="IMPACTO_CONFIRMADO",
            ),
            self._criar_prova_host(
                sonda_id="host_critica_02_cron",
                categoria_lpe="PERSISTENCIA_AGENDADA",
                severidade="CRITICA",
                mitre="T1053.003",
                amostra="/etc/cron.d/lab_backup_job",
                comando="find /etc/cron.d -maxdepth 2 -not -type l -perm -0002",
                categoria_evidencia="IMPACTO_CONFIRMADO",
            ),
        )
        post = PosturaInternaSnapshot(
            modo_coleta="SSH_BATCHMODE",
            status_coleta="OK",
            sistema_operacional="Linux",
            kernel="6.1.0",
            usuario_atual="labuser",
            uid_ou_priv="uid=1000(labuser)",
            sudo_nopasswd=None,
            regras_sudo_resumo=(),
            sockets=(),
            processos_resumo=(),
            interfaces_resumo=(),
            rotas_resumo=(),
            erros_nao_fatais=(),
            latencia_total_ms=10.0,
            provas_host_declarativas=provas_desordenadas,
            resumo_host_declarativo={"sondas_executadas": 4, "sondas_bloqueadas_politica": 0},
        )
        corr = CorrelatorExternoInterno().correlacionar((), post)

        self.assertAlmostEqual(corr.risco_score, 0.55, places=4)
        self.assertAlmostEqual(corr.score_impacto, 0.55, places=4)
        self.assertEqual(len(corr.fatores_risco), 2)
        self.assertEqual(corr.fatores_risco[0][0], "host_lpe_verificado:host_critica_01_sudo")
        self.assertAlmostEqual(corr.fatores_risco[0][1], 0.32, places=4)
        self.assertEqual(corr.fatores_risco[1][0], "host_lpe_verificado:host_critica_02_cron")
        self.assertAlmostEqual(corr.fatores_risco[1][1], 0.23, places=4)

        # Todos os 4 alertas permanecem presentes, com OPSEC aplicado e NOPASSWD preservado
        texto_alertas = "\n".join(corr.alertas_hardening)
        self.assertNotIn("SegredoNaoDeveVazar999!", texto_alertas)
        self.assertNotIn("[REDIGIDO_OPSEC]]", texto_alertas)
        self.assertIn("(root) NOPASSWD: /usr/bin/id", texto_alertas)

    def test_markdown_coerente_sem_contradicao_e_mermaid_classifica_alta_e_critica(self) -> None:
        provas = (
            self._criar_prova_host(
                sonda_id="host_identidade_grupos_privilegiados_com_nome_muito_longo",
                categoria_lpe="PRIVILEGIOS_SESSAO",
                severidade="ALTA",
                mitre="T1087",
                amostra="uid=1000(labuser) gid=1000(labuser) groups=1000(labuser),4(adm)",
                comando="id",
            ),
            self._criar_prova_host(
                sonda_id="host_exposicao_segredos_ambiente_com_nome_muito_longo",
                categoria_lpe="EXPOSICAO_CREDENCIAIS",
                severidade="ALTA",
                mitre="T1552.001",
                amostra="DB_PASSWORD=SegredoBrutoSintetico42! | API_TOKEN=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0In0.SIG999",
                comando="env",
            ),
            self._criar_prova_host(
                sonda_id="host_regras_sudo_nao_interativo",
                categoria_lpe="SUDOERS",
                severidade="CRITICA",
                mitre="T1548.003",
                amostra="(root) NOPASSWD: /usr/bin/id",
                comando="sudo -n -l",
                categoria_evidencia="IMPACTO_CONFIRMADO",
            ),
        )
        post = PosturaInternaSnapshot(
            modo_coleta="SSH_BATCHMODE",
            status_coleta="OK",
            sistema_operacional="Linux",
            kernel="6.1.0",
            usuario_atual="labuser",
            uid_ou_priv="uid=1000(labuser)",
            sudo_nopasswd=None,
            regras_sudo_resumo=(),
            sockets=(),
            processos_resumo=(),
            interfaces_resumo=(),
            rotas_resumo=(),
            erros_nao_fatais=(),
            latencia_total_ms=12.0,
            provas_host_declarativas=provas,
            resumo_host_declarativo={"sondas_executadas": 3, "sondas_bloqueadas_politica": 0},
        )
        corr = CorrelatorExternoInterno().correlacionar((), post)
        dossie = DossieServidorAlvo(
            id=99,
            alvo_canonico="127.0.0.1",
            modo_interno="SSH_BATCHMODE",
            host_ssh="127.0.0.1",
            status_externo="NAO_EXECUTADA",
            status_interno="OK",
            superficie_externa=(),
            postura_interna=post,
            correlacao=corr,
            risco_score=corr.risco_score,
            paranoia_media=0.0,
            passos_executados=3,
            modelo_llm="motor_host_declarativo",
            sintese_llm="Teste regressao hotfix pos-ADR-042.",
            criado_em="2026-12-13 07:00:00",
        )

        md = formatar_dossie_obsidian_md(dossie, incluir_grafo_mermaid=True)

        # Zero contradição nas seções de Validação Controlada e Fichas de Reprodução
        self.assertNotIn("Nenhuma validação de impacto confirmada neste dossiê", md)
        self.assertNotIn(
            "Nenhum achado `IMPACTO_VERIFICADO` confirmado para emissão de ficha de reprodução",
            md,
        )
        self.assertIn("HOST_LPE_VERIFICADO", md)
        self.assertIn("#### Achado H01 — `host_regras_sudo_nao_interativo`", md)
        self.assertIn("sudo -n -l", md)
        self.assertIn("(root) NOPASSWD: /usr/bin/id", md)
        self.assertNotIn("SegredoBrutoSintetico42!", md)
        self.assertNotIn("SIG999", md)
        self.assertNotIn("[REDIGIDO_OPSEC]]", md)

        # Grafo Mermaid classifica corretamente nós ALTA e CRITICA mesmo após truncamento de rótulo
        grafo = construir_grafo_superficie(dossie, cves_offline=())
        nos_perm = [n for n in grafo.nos if n.categoria == "PERMISSAO_POSTURA"]
        self.assertEqual(len(nos_perm), 3)
        sev_por_sub = {n.metadados.get("descricao", ""): n.severidade for n in nos_perm}
        self.assertTrue(
            any("host_regras_sudo_nao_interativo" in d and s == "critica" for d, s in sev_por_sub.items())
        )
        self.assertTrue(
            any(
                "host_identidade_grupos_privilegiados_com_nome_muito_longo" in d and s == "alta"
                for d, s in sev_por_sub.items()
            )
        )
        self.assertTrue(
            any(
                "host_exposicao_segredos_ambiente_com_nome_muito_longo" in d and s == "alta"
                for d, s in sev_por_sub.items()
            )
        )
        # Nenhum dos 3 nós (1 CRITICA + 2 ALTA) deve cair em `media`
        self.assertFalse(any(n.severidade == "media" for n in nos_perm))

    def test_assinatura_nythral_sem_host_host_e_baseline_suid_com_ssh_agent(self) -> None:
        sig = construir_assinatura_nythral_host(
            "host_diretorios_path_sistema_gravaveis",
            "PATH_GRAVAVEL",
        )
        chave, campos = normalizar_assinatura_estrutural_sonda(sig)
        self.assertEqual(sig["classe_rota"], "host_diretorios_path_sistema_gravaveis")
        self.assertEqual(sig["tipo_criterio"], "host_path_gravavel")
        self.assertNotIn("host_host_", chave)
        self.assertEqual(campos["classe_rota"], "host_diretorios_path_sistema_gravaveis")
        self.assertTrue(chave.startswith("HOST|"))

        # Também remove prefixo duplicado na categoria e adiciona prefixo quando ausente
        sig2 = construir_assinatura_nythral_host("sonda_custom", "HOST_SUDOERS")
        chave2, _ = normalizar_assinatura_estrutural_sonda(sig2)
        self.assertEqual(sig2["classe_rota"], "host_sonda_custom")
        self.assertEqual(sig2["tipo_criterio"], "host_sudoers")
        self.assertNotIn("host_host_", chave2)

        # Baseline SUID/SGID inclui `ssh-agent` e continua 100% válida no esquema
        caminho_suid = Path(DIRETORIO_SONDAS_HOST_PADRAO) / "02_binarios_suid_sgid_anomalos.json"
        dados_suid = json.loads(caminho_suid.read_text(encoding="utf-8"))
        self.assertIn("ssh-agent", dados_suid["criterios"]["baseline_excluir_basenames"])
        spec_suid, errs_suid = validar_esquema_sonda_host(dados_suid)
        self.assertEqual(errs_suid, ())
        self.assertIsNotNone(spec_suid)


if __name__ == "__main__":
    unittest.main()
