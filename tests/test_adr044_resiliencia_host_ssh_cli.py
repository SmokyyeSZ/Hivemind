"""
Suíte de regressão zero-mocks da ADR-044:
Resiliência de campo em Host/SSH, CLI e Observabilidade (Debian 6 Squeeze / OpenSSH 5.x / Sudo 1.7.x).

Cobertura empírica (100% stdlib, zero mocks, subprocessos reais em tmp_path e SQLite WAL real):
1. Classificação `ERRO_CONEXAO_SSH` em `rc=255` (nunca `SEM_ACHADO`), fail-fast no lote,
   dica `--ssh-legado` para `no matching host key type`, proteção contra dossiê falso
   `risco_score=0.0` e saída `RC=4` (`ok=False` em JSON válido no stdout).
2. Suporte opt-in `--ssh-legado` (desativado por padrão, injeta apenas `HostKeyAlgorithms=+ssh-rsa`
   e `PubkeyAcceptedAlgorithms=+ssh-rsa` quando explicitado, preservando bloqueio de `-F`/ProxyCommand).
3. Fallback não-interativo seguro para Sudo legado (`sudo -n -l` -> `sudo -l`) via SSH e local,
   com prova `SHA-256`, Regra 4 OPSEC e garantia anti-travamento sob prompt de senha.
4. Fallback de binário ausente em `/usr/sbin/<bin>` -> `/sbin/<bin>` (ordem exata, cota única)
   e preservação do nome exato do binário (`'getcap'`, nunca `'ssh'`) quando ausente.
5. Validação estrita de `--db ""` e `--db "   "` em `host-lpe`, `dossie run` e `policy list`
   retornando `RC=2` claro em `stderr` sem `disk I/O error`.
6. Progresso enxuto em `stderr` para `host-lpe --json` e `dossie run --json`, preservando
   `stdout` 100% parseável por `json.loads()` e zero vazamento de `--senha` no `stderr`.
7. Rótulo Mermaid preservando `sev=ALTA` / `sev=CRITICA` / `sev=MEDIA` inteiros mesmo em
   nomes muito longos de sonda.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from Core.analisador_servidor import (  # noqa: E402
    ConectorInternoServidor,
    ConfigConexaoSSH,
    CorrelatorExternoInterno,
    DossieServidorAlvo,
    PosturaInternaSnapshot,
    formatar_dossie_obsidian_md,
    validar_argv_ssh_seguro,
)
from Core.console_soberano import ProcessadorSoberanoMotherMind  # noqa: E402
from Core.grafo_superficie import construir_grafo_superficie  # noqa: E402
from Core.llm_factory import ConfiguracaoLLM, ModoBackendLLM  # noqa: E402
from Core.motor_host_declarativo import (  # noqa: E402
    HostProbeRunner,
    calcular_sha256_evidencia_host,
    redigir_evidencia_host_opsec,
    resolver_argv_fallback_sudo_legado,
    resolver_caminhos_fallback_sbin_ssh,
    validar_esquema_sonda_host,
)
from Core.policy_engine import EfeitoPolitica, PolicyEngine  # noqa: E402
from Core.sqlite_gateway import GerenciadorSQLiteWAL  # noqa: E402
from Core.terminal_harness import TerminalToolHarness  # noqa: E402
from mother import MotherMind  # noqa: E402


def _criar_executavel_python(diretorio: str, nome: str, codigo: str) -> str:
    caminho = os.path.join(diretorio, nome)
    with open(caminho, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"#!{sys.executable}\n{codigo}")
    os.chmod(caminho, stat.S_IRWXU)
    return caminho


def _criar_policy_estrita(
    db_path: str,
    *,
    alvo: str,
    ferramentas: Tuple[str, ...],
    porta: int | None = None,
    rate_limit_por_min: int = 0,
) -> Tuple[GerenciadorSQLiteWAL, PolicyEngine]:
    gw = GerenciadorSQLiteWAL(db_path)
    pe = PolicyEngine(db_gateway=gw)
    pe.criar_regra(
        nome="allow_adr044_estrito",
        efeito=EfeitoPolitica.ALLOW,
        escopo_alvos=(alvo,),
        portas=(porta,) if porta is not None else (),
        ferramentas=ferramentas,
        rate_limit_por_min=rate_limit_por_min,
        prioridade=10,
    )
    return gw, pe


class _ServidorAlvoHTTPADR044:
    """Servidor HTTP real em loopback para validação ponta a ponta de progresso em `dossie run`."""

    def __init__(self) -> None:
        self.requisicoes: List[str] = []
        self._lock = threading.Lock()
        dono = self

        class _HandlerAlvo(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                with dono._lock:
                    dono.requisicoes.append(f"GET {self.path}")
                corpo = b'{"status":"ok","app":"adr044"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(corpo)))
                self.end_headers()
                self.wfile.write(corpo)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerAlvo)
        self.porta = int(self._srv.server_address[1])
        self._thr = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorAlvoHTTPADR044":
        self._thr.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thr.join(timeout=3.0)


class _ServidorOllamaADR044:
    """Servidor HTTP local falando `/api/tags` e `/api/chat` reais do Ollama."""

    def __init__(self, seletor_plano: Callable[[int, List[Dict[str, Any]]], Dict[str, Any]]) -> None:
        self._seletor_plano = seletor_plano
        self.chamadas = 0
        self._lock = threading.Lock()
        dono = self

        class _HandlerOllama(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/api/tags"):
                    raw = json.dumps({"models": [{"name": "mothermind", "model": "mothermind"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                tam = int(self.headers.get("Content-Length", "0") or "0")
                corpo = self.rfile.read(tam) if tam > 0 else b"{}"
                try:
                    req_obj = json.loads(corpo.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    req_obj = {}
                msgs = list(req_obj.get("messages") or [])
                with dono._lock:
                    dono.chamadas += 1
                    idx = dono.chamadas
                plano = dono._seletor_plano(idx, msgs)
                raw = json.dumps(
                    {
                        "model": "mothermind",
                        "message": {"role": "assistant", "content": json.dumps(plano)},
                        "done": True,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOllama)
        self.porta = int(self._srv.server_address[1])
        self._thr = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_ServidorOllamaADR044":
        self._thr.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thr.join(timeout=3.0)


@unittest.skipIf(sys.platform == "win32", "Testes de transporte POSIX SSH/sudo/sbin em Linux")
class TestADR044ErroConexaoSSHESshLegado(unittest.TestCase):
    """Entregáveis 1 e 2: `ERRO_CONEXAO_SSH` (rc=255), fail-fast, RC=4 sem dossiê falso e `--ssh-legado`."""

    def test_01_rc255_classifica_erro_conexao_ssh_fail_fast_sem_dossie_rc4_e_dica_legado(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hm_adr044_rc255_") as tmp_dir:
            db_path = os.path.join(tmp_dir, "lab_rc255.db")
            gw, _ = _criar_policy_estrita(
                db_path,
                alvo="127.0.0.1",
                porta=2222,
                ferramentas=("host_declarativo", "ssh"),
            )
            gw.fechar()

            bin_dir = os.path.join(tmp_dir, "bin")
            os.makedirs(bin_dir, mode=0o700)
            log_ssh = os.path.join(tmp_dir, "ssh_calls.log")
            _criar_executavel_python(
                bin_dir,
                "ssh",
                f"import sys\n"
                f"with open({log_ssh!r}, 'a', encoding='utf-8') as f:\n"
                f"    f.write(' '.join(sys.argv[1:]) + '\\n')\n"
                f"sys.stderr.write('Unable to negotiate with 127.0.0.1 port 2222: no matching host key type found. Their offer: ssh-rsa\\n')\n"
                f"raise SystemExit(255)\n",
            )

            env_cli = dict(os.environ)
            env_cli["PATH"] = f"{bin_dir}{os.pathsep}{env_cli.get('PATH', '')}"

            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "main.py"),
                    "host-lpe",
                    "ssh",
                    "--ssh",
                    "labuser@127.0.0.1",
                    "--porta-ssh",
                    "2222",
                    "--salvar-dossie",
                    "--db",
                    db_path,
                    "--json",
                ],
                cwd=str(ROOT),
                env=env_cli,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )

            # RC=4 (FALHA_INFRA_EXTERNA), nunca 0 e nunca 3 (veto de política)
            self.assertEqual(
                proc.returncode,
                4,
                f"Esperado RC=4, obtido {proc.returncode}. stdout={proc.stdout!r} stderr={proc.stderr!r}",
            )
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ok"])
            self.assertTrue(payload["erro_conexao_ssh"])
            self.assertIsNone(payload["dossie_id"])
            self.assertIn("--ssh-legado", payload["erro"])

            res = payload["resultado"]
            self.assertEqual(res["sondas_executadas"], 0)
            self.assertEqual(res["sondas_erro_conexao"], 1)
            self.assertEqual(res["total_provas_verificadas"], 0)
            self.assertEqual(len(res["resultados_sondas"]), 1)
            self.assertEqual(res["resultados_sondas"][0]["status"], "ERRO_CONEXAO_SSH")
            self.assertNotEqual(res["resultados_sondas"][0]["status"], "SEM_ACHADO")
            self.assertIn("--ssh-legado", res["resultados_sondas"][0]["detalhe"])

            # Fail-fast: executou apenas 1 chamada SSH em vez de repetir as 8 sondas
            with open(log_ssh, "r", encoding="utf-8") as f_log:
                chamadas = [ln.strip() for ln in f_log if ln.strip()]
            self.assertEqual(len(chamadas), 1)

            # Proteção de dossiê: zero registros falsos salvos em dossie_servidores_alvo
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            try:
                qtd_dossies = conn.execute("SELECT COUNT(*) FROM dossie_servidores_alvo").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual(qtd_dossies, 0)

            # Mesmo comportamento no Console Soberano (`/host-lpe ssh ... --salvar-dossie`)
            mother = MotherMind(
                db_path=db_path,
                silencioso=True,
                config_llm=ConfiguracaoLLM(modo=ModoBackendLLM.LEGADO),
            )
            path_orig = os.environ.get("PATH", "")
            try:
                proc_sob = ProcessadorSoberanoMotherMind(mother=mother)
                os.environ["PATH"] = f"{bin_dir}{os.pathsep}{path_orig}"
                resp = proc_sob._executar_comando_host_lpe(
                    ["ssh", "labuser@127.0.0.1", "--porta-ssh", "2222", "--salvar-dossie"]
                )
            finally:
                os.environ["PATH"] = path_orig
                mother.fechar()
            self.assertEqual(resp.modo_motor, "ERRO_CONEXAO_SSH")
            self.assertFalse(resp.executado_autonomamente)
            self.assertIn("--ssh-legado", resp.resumo_texto)

    def test_02_ssh_legado_opt_in_padrao_seguro_e_bloqueio_flags_perigosas(self) -> None:
        conector = ConectorInternoServidor(
            harness=TerminalToolHarness(policy_engine=None),
            policy_engine=None,
        )

        # 1) Padrão seguro: ssh_legado=False não injeta opções criptográficas legadas
        cfg_padrao = ConfigConexaoSSH(host="127.0.0.1", usuario="labuser", porta=2222)
        self.assertFalse(cfg_padrao.ssh_legado)
        argv_def = conector.montar_argv_ssh_comando_validado(cfg_padrao, ["id"])
        self.assertNotIn("HostKeyAlgorithms=+ssh-rsa", argv_def)
        self.assertNotIn("PubkeyAcceptedAlgorithms=+ssh-rsa", argv_def)

        argv_int_def = conector.montar_argv_ssh(cfg_padrao, "id")
        self.assertNotIn("HostKeyAlgorithms=+ssh-rsa", argv_int_def)

        # 2) Opt-in: ssh_legado=True injeta exatamente HostKeyAlgorithms=+ssh-rsa e PubkeyAcceptedAlgorithms=+ssh-rsa
        cfg_leg = ConfigConexaoSSH(host="127.0.0.1", usuario="labuser", porta=2222, ssh_legado=True)
        argv_leg = conector.montar_argv_ssh_comando_validado(cfg_leg, ["id"])
        self.assertIn("HostKeyAlgorithms=+ssh-rsa", argv_leg)
        self.assertIn("PubkeyAcceptedAlgorithms=+ssh-rsa", argv_leg)
        # Revalida diretamente em validar_argv_ssh_seguro
        self.assertEqual(validar_argv_ssh_seguro(argv_leg, exigir_sonda_allowlist=False), argv_leg)

        # 3) Flags perigosas continuam estritamente bloqueadas mesmo combinadas com opções legadas
        for argv_perigoso in (
            ["ssh", "-o", "HostKeyAlgorithms=+ssh-rsa", "-F", "/tmp/evil", "labuser@127.0.0.1", "id"],
            ["ssh", "-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "ProxyCommand=sh", "labuser@127.0.0.1", "id"],
            ["ssh", "-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "LocalCommand=id", "labuser@127.0.0.1", "id"],
            ["ssh", "-o", "HostKeyAlgorithms=+ssh-rsa", "-J", "jump@host", "labuser@127.0.0.1", "id"],
        ):
            with self.assertRaises(ValueError):
                validar_argv_ssh_seguro(argv_perigoso, exigir_sonda_allowlist=False)

        # 4) Ponta a ponta via CLI com `--ssh-legado`: alvo legado aceita somente com as opções ssh-rsa
        with tempfile.TemporaryDirectory(prefix="hm_adr044_legado_cli_") as tmp_dir:
            db_path = os.path.join(tmp_dir, "lab_legado.db")
            gw, _ = _criar_policy_estrita(
                db_path,
                alvo="127.0.0.1",
                porta=2222,
                ferramentas=("host_declarativo", "ssh"),
            )
            gw.fechar()

            bin_dir = os.path.join(tmp_dir, "bin")
            os.makedirs(bin_dir, mode=0o700)
            _criar_executavel_python(
                bin_dir,
                "ssh",
                "import sys\n"
                "args = sys.argv[1:]\n"
                "tem_hk = 'HostKeyAlgorithms=+ssh-rsa' in args\n"
                "tem_pk = 'PubkeyAcceptedAlgorithms=+ssh-rsa' in args\n"
                "if not (tem_hk and tem_pk):\n"
                "    sys.stderr.write('no matching host key type found. Their offer: ssh-rsa\\n')\n"
                "    raise SystemExit(255)\n"
                "cmd = args[-1] if args else ''\n"
                "if cmd == 'id':\n"
                "    sys.stdout.write('uid=1000(debian6) gid=1000(debian6) groups=1000(debian6),4(adm)\\n')\n"
                "    raise SystemExit(0)\n"
                "raise SystemExit(0)\n",
            )

            env_cli = dict(os.environ)
            env_cli["PATH"] = f"{bin_dir}{os.pathsep}{env_cli.get('PATH', '')}"

            proc_ok = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "main.py"),
                    "host-lpe",
                    "ssh",
                    "--ssh",
                    "debian6@127.0.0.1",
                    "--porta-ssh",
                    "2222",
                    "--ssh-legado",
                    "--sondas",
                    "host_identidade_grupos_privilegiados",
                    "--db",
                    db_path,
                    "--json",
                ],
                cwd=str(ROOT),
                env=env_cli,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, f"stderr={proc_ok.stderr!r}")
            dados = json.loads(proc_ok.stdout)
            self.assertTrue(dados["ok"])
            self.assertEqual(dados["resultado"]["total_provas_verificadas"], 1)
            self.assertEqual(dados["resultado"]["resultados_sondas"][0]["status"], "CONFIRMADA")


@unittest.skipIf(sys.platform == "win32", "Testes de transporte POSIX sudo/sbin em Linux")
class TestADR044FallbackSudoLegadoESbin(unittest.TestCase):
    """Entregável 3: fallback `sudo -l` legado não-interativo e fallback `/usr/sbin` -> `/sbin`."""

    def test_01_fallback_sudo_legado_ssh_e_local_com_opsec_e_anti_travamento(self) -> None:
        # Contrato do resolvedor de fallback sudo
        self.assertEqual(resolver_argv_fallback_sudo_legado(["sudo", "-n", "-l"]), ("sudo", "-l"))
        self.assertEqual(resolver_argv_fallback_sudo_legado(["sudo", "-l", "-n"]), ("sudo", "-l"))
        self.assertIsNone(resolver_argv_fallback_sudo_legado(["sudo", "-l"]))
        self.assertIsNone(resolver_argv_fallback_sudo_legado(["sudo", "id"]))
        self.assertIsNone(resolver_argv_fallback_sudo_legado(["id"]))

        spec_sudo, errs = validar_esquema_sonda_host(
            {
                "id": "host_regras_sudo_nao_interativo",
                "descricao": "Verifica regras sudo nao-interativas.",
                "categoria_lpe": "SUDOERS",
                "categoria_evidencia": "IMPACTO_CONFIRMADO",
                "severidade": "CRITICA",
                "vetor": "sudo_regras_permissivas",
                "tecnica_mitre": "T1548.003",
                "argv": ["sudo", "-n", "-l"],
                "timeout_s": 3.0,
                "criterios": {
                    "regex_evidencia": "(?:NOPASSWD|SETENV|LD_PRELOAD|LD_LIBRARY_PATH|env_keep|\\(root\\))",
                    "codigos_saida_aceitos": [0],
                    "min_linhas_match": 1,
                },
            }
        )
        self.assertEqual(errs, ())
        assert spec_sudo is not None

        with tempfile.TemporaryDirectory(prefix="hm_adr044_sudo_") as tmp_dir:
            path_orig = os.environ.get("PATH", "")

            # --- Subcaso A: SSH contra Sudo 1.7.4p4 simulado + cota rate_limit_por_min=1 ---
            gw_ssh, pe_ssh = _criar_policy_estrita(
                os.path.join(tmp_dir, "sudo_ssh.db"),
                alvo="127.0.0.1",
                porta=2222,
                ferramentas=("host_declarativo", "ssh"),
                rate_limit_por_min=1,
            )
            try:
                log_ssh = os.path.join(tmp_dir, "sudo_ssh.log")
                bin_ssh = os.path.join(tmp_dir, "bin_ssh")
                os.makedirs(bin_ssh, mode=0o700)
                _criar_executavel_python(
                    bin_ssh,
                    "ssh",
                    f"import sys\n"
                    f"cmd = sys.argv[-1] if len(sys.argv) > 1 else ''\n"
                    f"with open({log_ssh!r}, 'a', encoding='utf-8') as f:\n"
                    f"    f.write(cmd + '\\n')\n"
                    f"if cmd == 'sudo -n -l':\n"
                    f"    sys.stderr.write('usage: sudo -h | -K | -k | -L | -V\\n')\n"
                    f"    raise SystemExit(1)\n"
                    f"if cmd == 'sudo -l':\n"
                    f"    sys.stdout.write(\n"
                    f"        'Matching Defaults entries for user on host:\\n'\n"
                    f"        '    env_reset, env_keep+=LD_PRELOAD, env_keep+=LD_LIBRARY_PATH\\n'\n"
                    f"        'User user may run the following commands on this host:\\n'\n"
                    f"        '    (root) NOPASSWD: /usr/bin/vim\\n'\n"
                    f"        '    (root) NOPASSWD: /usr/bin/env DB_PASSWORD=SegredoSudoADR044!\\n'\n"
                    f"    )\n"
                    f"    raise SystemExit(0)\n"
                    f"raise SystemExit(1)\n",
                )
                harness_s = TerminalToolHarness(policy_engine=pe_ssh)
                conector_s = ConectorInternoServidor(harness=harness_s, policy_engine=pe_ssh)
                runner_s = HostProbeRunner(policy_engine=pe_ssh, harness=harness_s, conector_ssh=conector_s)
                cfg_ssh = ConfigConexaoSSH(host="127.0.0.1", usuario="debian6", porta=2222)

                os.environ["PATH"] = f"{bin_ssh}{os.pathsep}{path_orig}"
                try:
                    res_s = runner_s.executar_sonda(spec_sudo, ssh_config=cfg_ssh)
                finally:
                    os.environ["PATH"] = path_orig

                self.assertEqual(res_s.status, "CONFIRMADA")
                self.assertTrue(res_s.confirmada)
                self.assertIsNotNone(res_s.prova)
                assert res_s.prova is not None
                self.assertEqual(len(res_s.prova.sha256_evidencia), 64)
                self.assertEqual(res_s.prova.comando_sanitizado, "sudo -l")
                self.assertIn("(root) NOPASSWD: /usr/bin/vim", res_s.prova.amostra_evidencia)
                self.assertIn("LD_PRELOAD", res_s.prova.amostra_evidencia)
                self.assertNotIn("SegredoSudoADR044!", res_s.prova.amostra_evidencia)
                self.assertIn("[REDIGIDO_OPSEC]", res_s.prova.amostra_evidencia)

                with open(log_ssh, "r", encoding="utf-8") as f_ls:
                    cmds_s = [ln.strip() for ln in f_ls if ln.strip()]
                self.assertEqual(cmds_s, ["sudo -n -l", "sudo -l"])

                # Cota rate_limit_por_min=1: a 2ª chamada imediata deve ser bloqueada (1 única cota debitada)
                os.environ["PATH"] = f"{bin_ssh}{os.pathsep}{path_orig}"
                try:
                    res_s2 = runner_s.executar_sonda(spec_sudo, ssh_config=cfg_ssh)
                finally:
                    os.environ["PATH"] = path_orig
                self.assertEqual(res_s2.status, "BLOQUEADA_POLITICA")
            finally:
                os.environ["PATH"] = path_orig
                gw_ssh.fechar()

            # --- Subcaso B: Local (script sudo 1.7.x real confirmando EOF em stdin, sem SSH_ASKPASS e sem travar) ---
            gw_loc, pe_loc = _criar_policy_estrita(
                os.path.join(tmp_dir, "sudo_loc.db"),
                alvo="local",
                ferramentas=("host_declarativo", "sudo"),
            )
            try:
                bin_loc = os.path.join(tmp_dir, "bin_loc")
                os.makedirs(bin_loc, mode=0o700)
                _criar_executavel_python(
                    bin_loc,
                    "sudo",
                    "import os, sys\n"
                    "args = sys.argv[1:]\n"
                    "if '-n' in args:\n"
                    "    sys.stderr.write('usage: sudo -h | -K | -k | -L | -V\\n')\n"
                    "    raise SystemExit(1)\n"
                    "if args == ['-l']:\n"
                    "    # Garante stdin fechado (EOF imediato) e ausência de SSH_ASKPASS\n"
                    "    dados_in = sys.stdin.read()\n"
                    "    assert dados_in == '', f'stdin nao vazio: {dados_in!r}'\n"
                    "    assert 'SSH_ASKPASS' not in os.environ, 'SSH_ASKPASS nao pode vazar para sudo local'\n"
                    "    assert os.environ.get('SUDO_ASKPASS') == '/bin/false'\n"
                    "    sys.stdout.write('    Defaults env_keep+=LD_PRELOAD\\n    (root) NOPASSWD: /usr/bin/id\\n')\n"
                    "    raise SystemExit(0)\n"
                    "raise SystemExit(1)\n",
                )
                runner_loc = HostProbeRunner(policy_engine=pe_loc)
                t0 = time.monotonic()
                os.environ["PATH"] = f"{bin_loc}{os.pathsep}{path_orig}"
                try:
                    res_loc = runner_loc.executar_sonda(spec_sudo, alvo_recurso="local")
                finally:
                    os.environ["PATH"] = path_orig
                self.assertLess(time.monotonic() - t0, 3.0)
                self.assertEqual(res_loc.status, "CONFIRMADA")
                self.assertIsNotNone(res_loc.prova)
                assert res_loc.prova is not None
                self.assertEqual(res_loc.prova.comando_sanitizado, "sudo -l")
                self.assertIn("(root) NOPASSWD: /usr/bin/id", res_loc.prova.amostra_evidencia)

                # --- Subcaso C: sudo -l exigindo senha recebe EOF imediato e NÃO trava ---
                bin_pw = os.path.join(tmp_dir, "bin_pw")
                os.makedirs(bin_pw, mode=0o700)
                _criar_executavel_python(
                    bin_pw,
                    "sudo",
                    "import sys\n"
                    "if '-n' in sys.argv[1:]:\n"
                    "    sys.stderr.write('usage: sudo -h | -K | -k\\n')\n"
                    "    raise SystemExit(1)\n"
                    "pw = sys.stdin.readline()\n"
                    "if not pw:\n"
                    "    sys.stderr.write('sudo: no tty present and no askpass program specified\\n')\n"
                    "    raise SystemExit(1)\n"
                    "raise SystemExit(0)\n",
                )
                t1 = time.monotonic()
                os.environ["PATH"] = f"{bin_pw}{os.pathsep}{path_orig}"
                try:
                    res_pw = runner_loc.executar_sonda(spec_sudo, alvo_recurso="local")
                finally:
                    os.environ["PATH"] = path_orig
                self.assertLess(time.monotonic() - t1, 2.5)
                self.assertEqual(res_pw.status, "SEM_ACHADO")
                self.assertFalse(res_pw.confirmada)
            finally:
                os.environ["PATH"] = path_orig
                gw_loc.fechar()

    def test_02_fallback_sbin_tenta_usr_sbin_e_depois_sbin_preservando_nome_ausente(self) -> None:
        self.assertEqual(
            resolver_caminhos_fallback_sbin_ssh(["getcap", "-r", "/usr/local/bin"]),
            (
                ("/usr/sbin/getcap", "-r", "/usr/local/bin"),
                ("/sbin/getcap", "-r", "/usr/local/bin"),
            ),
        )
        self.assertEqual(resolver_caminhos_fallback_sbin_ssh(["id"]), ())

        spec_gc, errs = validar_esquema_sonda_host(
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
                "criterios": {"regex_evidencia": "cap_setuid", "codigos_saida_aceitos": [0, 1]},
            }
        )
        self.assertEqual(errs, ())
        assert spec_gc is not None

        with tempfile.TemporaryDirectory(prefix="hm_adr044_sbin_") as tmp_dir:
            path_orig = os.environ.get("PATH", "")

            # Subcaso A: getcap e /usr/sbin/getcap ausentes (rc=127), /sbin/getcap presente (rc=0)
            gw, pe = _criar_policy_estrita(
                os.path.join(tmp_dir, "sbin.db"),
                alvo="127.0.0.1",
                porta=2222,
                ferramentas=("host_declarativo", "ssh"),
                rate_limit_por_min=1,
            )
            try:
                log_fb = os.path.join(tmp_dir, "sbin_calls.log")
                bin_sbin = os.path.join(tmp_dir, "bin_sbin")
                os.makedirs(bin_sbin, mode=0o700)
                _criar_executavel_python(
                    bin_sbin,
                    "ssh",
                    f"import sys\n"
                    f"cmd = sys.argv[-1] if len(sys.argv) > 1 else ''\n"
                    f"with open({log_fb!r}, 'a', encoding='utf-8') as f:\n"
                    f"    f.write(cmd + '\\n')\n"
                    f"if cmd.startswith('/sbin/getcap '):\n"
                    f"    sys.stdout.write('/usr/local/bin/probe_cap cap_setuid=ep\\n')\n"
                    f"    raise SystemExit(0)\n"
                    f"sys.stderr.write('sh: getcap: not found\\n')\n"
                    f"raise SystemExit(127)\n",
                )
                harness = TerminalToolHarness(policy_engine=pe)
                conector = ConectorInternoServidor(harness=harness, policy_engine=pe)
                runner = HostProbeRunner(policy_engine=pe, harness=harness, conector_ssh=conector)
                cfg_ssh = ConfigConexaoSSH(host="127.0.0.1", usuario="debian6", porta=2222)

                os.environ["PATH"] = f"{bin_sbin}{os.pathsep}{path_orig}"
                try:
                    res = runner.executar_sonda(spec_gc, ssh_config=cfg_ssh)
                finally:
                    os.environ["PATH"] = path_orig

                self.assertEqual(res.status, "CONFIRMADA")
                self.assertIsNotNone(res.prova)
                assert res.prova is not None
                self.assertEqual(res.prova.comando_sanitizado, "/sbin/getcap -r /usr/local/bin")
                self.assertIn("cap_setuid=ep", res.prova.amostra_evidencia)

                with open(log_fb, "r", encoding="utf-8") as f_fb:
                    chamadas = [ln.strip() for ln in f_fb if ln.strip()]
                self.assertEqual(
                    chamadas,
                    [
                        "getcap -r /usr/local/bin",
                        "/usr/sbin/getcap -r /usr/local/bin",
                        "/sbin/getcap -r /usr/local/bin",
                    ],
                )
            finally:
                os.environ["PATH"] = path_orig
                gw.fechar()

            # Subcaso B: todos os 3 ausentes -> BINARIO_AUSENTE citando 'getcap' (nunca 'ssh')
            gw2, pe2 = _criar_policy_estrita(
                os.path.join(tmp_dir, "sbin_miss.db"),
                alvo="127.0.0.1",
                porta=2222,
                ferramentas=("host_declarativo", "ssh"),
            )
            try:
                bin_miss = os.path.join(tmp_dir, "bin_miss")
                os.makedirs(bin_miss, mode=0o700)
                _criar_executavel_python(
                    bin_miss,
                    "ssh",
                    "import sys\nsys.stderr.write('sh: not found\\n')\nraise SystemExit(127)\n",
                )
                harness2 = TerminalToolHarness(policy_engine=pe2)
                conector2 = ConectorInternoServidor(harness=harness2, policy_engine=pe2)
                runner2 = HostProbeRunner(policy_engine=pe2, harness=harness2, conector_ssh=conector2)
                cfg_ssh2 = ConfigConexaoSSH(host="127.0.0.1", usuario="debian6", porta=2222)

                os.environ["PATH"] = f"{bin_miss}{os.pathsep}{path_orig}"
                try:
                    res_miss = runner2.executar_sonda(spec_gc, ssh_config=cfg_ssh2)
                finally:
                    os.environ["PATH"] = path_orig

                self.assertEqual(res_miss.status, "BINARIO_AUSENTE")
                self.assertIn("'getcap'", res_miss.detalhe)
                self.assertNotIn("'ssh'", res_miss.detalhe)
            finally:
                os.environ["PATH"] = path_orig
                gw2.fechar()


class TestADR044ValidacaoDBCLIProgressoStderrEMermaid(unittest.TestCase):
    """Entregáveis 4, 5 e 6: guarda `--db`, progresso no `stderr` sem poluir JSON, e rótulo Mermaid."""

    def test_01_db_vazio_ou_espacos_retorna_rc2_claro_sem_disk_io_error(self) -> None:
        casos = (
            ["host-lpe", "local", "--db", ""],
            ["host-lpe", "local", "--db", "   "],
            ["host-lpe", "local", "--db", "", "--json"],
            ["dossie", "run", "127.0.0.1", "--db", ""],
            ["dossie", "run", "127.0.0.1", "--db", "   "],
            ["policy", "list", "--db", ""],
            ["policy", "list", "--db", "   "],
            ["policy", "list", "--db", "   ", "--json"],
        )
        for argv in casos:
            proc = subprocess.run(
                [sys.executable, str(ROOT / "main.py"), *argv],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                timeout=20.0,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                2,
                f"Esperado RC=2 para {argv}, obtido {proc.returncode}. stderr={proc.stderr!r}",
            )
            self.assertEqual(proc.stdout.strip(), "", f"stdout deveria estar vazio para {argv}: {proc.stdout!r}")
            self.assertIn("--db", proc.stderr)
            self.assertIn("[ERRO-CLI]", proc.stderr)
            self.assertNotIn("disk I/O error", proc.stderr.lower())

    @unittest.skipIf(sys.platform == "win32", "Teste POSIX de progresso SSH/stderr")
    def test_02_progresso_stderr_em_host_lpe_e_dossie_run_preserva_json_stdout_e_opsec(self) -> None:
        segredo_cli = "SenhaUltraSecretaADR044!#987"

        with tempfile.TemporaryDirectory(prefix="hm_adr044_prog_") as tmp_dir:
            # --- Parte A: host-lpe ssh --json emite progresso em stderr, JSON puro em stdout e 0 vazamento ---
            db_host = os.path.join(tmp_dir, "prog_host.db")
            gw_h, _ = _criar_policy_estrita(
                db_host,
                alvo="127.0.0.1",
                porta=2222,
                ferramentas=("host_declarativo", "ssh"),
            )
            gw_h.fechar()

            bin_dir = os.path.join(tmp_dir, "bin")
            os.makedirs(bin_dir, mode=0o700)
            _criar_executavel_python(
                bin_dir,
                "ssh",
                "import sys\n"
                "cmd = sys.argv[-1] if len(sys.argv) > 1 else ''\n"
                "if cmd == 'id':\n"
                "    sys.stdout.write('uid=1000(lab) gid=1000(lab) groups=1000(lab),4(adm)\\n')\n"
                "raise SystemExit(0)\n",
            )
            env_h = dict(os.environ)
            env_h["PATH"] = f"{bin_dir}{os.pathsep}{env_h.get('PATH', '')}"

            proc_h = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "main.py"),
                    "host-lpe",
                    "ssh",
                    "--ssh",
                    "lab@127.0.0.1",
                    "--porta-ssh",
                    "2222",
                    "--senha",
                    segredo_cli,
                    "--sondas",
                    "host_identidade_grupos_privilegiados",
                    "--db",
                    db_host,
                    "--json",
                ],
                cwd=str(ROOT),
                env=env_h,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            self.assertEqual(proc_h.returncode, 0, f"stderr={proc_h.stderr!r}")
            # Contrato inviolável: stdout é exclusivamente 1 JSON válido
            obj_h = json.loads(proc_h.stdout)
            self.assertTrue(obj_h["ok"])
            self.assertEqual(obj_h["resultado"]["total_provas_verificadas"], 1)
            # Progresso enxuto em stderr (início e fim da sonda)
            self.assertIn("[host-lpe] [1/1] iniciando host_identidade_grupos_privilegiados", proc_h.stderr)
            self.assertIn("[host-lpe] [1/1] host_identidade_grupos_privilegiados -> CONFIRMADA", proc_h.stderr)
            # Regra 4 OPSEC: zero vazamento da senha em stdout ou stderr
            self.assertNotIn(segredo_cli, proc_h.stdout)
            self.assertNotIn(segredo_cli, proc_h.stderr)

            # --- Parte B: dossie run --json emite progresso de passo em stderr e JSON puro em stdout ---
            with _ServidorAlvoHTTPADR044() as srv_alvo:
                def _plano_dossie(n: int, _msgs: List[Dict[str, Any]]) -> Dict[str, Any]:
                    if n == 1:
                        return {
                            "modo": "EXECUTAR_PASSO",
                            "ferramenta": "tcp_sonda",
                            "args": [str(srv_alvo.porta)],
                            "alvo_recurso": "127.0.0.1",
                            "porta": srv_alvo.porta,
                            "dominio": "rede",
                            "deseja_mais_passos": True,
                        }
                    return {
                        "modo": "CONCLUIDO",
                        "resposta_final": "Auditoria concluida com sucesso na porta alvo.",
                        "deseja_mais_passos": False,
                    }

                with _ServidorOllamaADR044(_plano_dossie) as srv_oll:
                    db_dos = os.path.join(tmp_dir, "prog_dossie.db")
                    gw_d, _ = _criar_policy_estrita(
                        db_dos,
                        alvo="127.0.0.1",
                        porta=srv_alvo.porta,
                        ferramentas=("tcp_sonda", "web_sonda", "validador_ofensivo"),
                    )
                    gw_d.fechar()

                    proc_d = subprocess.run(
                        [
                            sys.executable,
                            str(ROOT / "main.py"),
                            "dossie",
                            "run",
                            f"127.0.0.1:{srv_alvo.porta}",
                            "--sem-web",
                            "--passos",
                            "3",
                            "--db",
                            db_dos,
                            "--modo-llm",
                            "ollama",
                            "--endpoint",
                            f"http://127.0.0.1:{srv_oll.porta}",
                            "--modelo",
                            "mothermind",
                            "--json",
                        ],
                        cwd=str(ROOT),
                        capture_output=True,
                        text=True,
                        timeout=45.0,
                        check=False,
                    )
                    self.assertEqual(proc_d.returncode, 0, f"stderr={proc_d.stderr!r}")
                    obj_d = json.loads(proc_d.stdout)
                    self.assertTrue(obj_d.get("executado_autonomamente"))
                    self.assertIn("[dossie:run] [PASSO 1/", proc_d.stderr)
                    self.assertIn("tcp_sonda", proc_d.stderr)

    def test_03_rotulo_mermaid_preserva_severidade_inteira_em_nomes_longos(self) -> None:
        def _prova(sonda_id: str, cat: str, sev: str, mitre: str, amostra: str) -> Dict[str, Any]:
            am_red = redigir_evidencia_host_opsec(amostra, colapsar_linhas=True)
            sha = calcular_sha256_evidencia_host(f"{sonda_id}:{am_red}")
            return {
                "prova_id": f"host-{sonda_id}-{sha[:12]}",
                "sonda_id": sonda_id,
                "categoria_lpe": cat,
                "categoria_evidencia": "IMPACTO_CONFIRMADO" if sev == "CRITICA" else "POSTURA_VERIFICADA",
                "severidade": sev,
                "vetor": sonda_id,
                "tecnica_mitre": mitre,
                "alvo": "10.10.10.10",
                "modo_execucao": "SSH_BATCHMODE",
                "comando_sanitizado": "sudo -l",
                "returncode": 0,
                "amostra_evidencia": am_red,
                "linhas_evidencia": [am_red],
                "total_matches": 1,
                "sha256_evidencia": sha,
                "verificada": True,
                "coletado_em": "2026-12-13 16:30:00",
            }

        provas = (
            _prova(
                "host_identidade_grupos_privilegiados_com_nome_muito_longo_debian6_squeeze",
                "PRIVILEGIOS_SESSAO",
                "ALTA",
                "T1087",
                "uid=1000(user) groups=1000(user),4(adm)",
            ),
            _prova(
                "host_regras_sudo_nao_interativo_com_nome_muito_longo_legado_1_7_4p4",
                "SUDOERS",
                "CRITICA",
                "T1548.003",
                "(root) NOPASSWD: /usr/bin/vim",
            ),
            _prova(
                "host_postura_arquivos_configuracao_legiveis_com_nome_extenso_auditoria",
                "POSTURA_SISTEMA",
                "MEDIA",
                "T1082",
                "/etc/cron.d/job_exemplo",
            ),
        )
        post = PosturaInternaSnapshot(
            modo_coleta="SSH_BATCHMODE",
            status_coleta="OK",
            sistema_operacional="Linux",
            kernel="2.6.32-5-amd64",
            usuario_atual="user",
            uid_ou_priv="uid=1000(user)",
            sudo_nopasswd=None,
            regras_sudo_resumo=(),
            sockets=(),
            processos_resumo=(),
            interfaces_resumo=(),
            rotas_resumo=(),
            erros_nao_fatais=(),
            latencia_total_ms=15.0,
            provas_host_declarativas=provas,
            resumo_host_declarativo={"sondas_executadas": 3, "sondas_bloqueadas_politica": 0},
        )
        corr = CorrelatorExternoInterno().correlacionar((), post)
        dossie = DossieServidorAlvo(
            id=144,
            alvo_canonico="10.10.10.10",
            modo_interno="SSH_BATCHMODE",
            host_ssh="10.10.10.10",
            status_externo="NAO_EXECUTADA",
            status_interno="OK",
            superficie_externa=(),
            postura_interna=post,
            correlacao=corr,
            risco_score=corr.risco_score,
            paranoia_media=0.0,
            passos_executados=3,
            modelo_llm="motor_host_declarativo",
            sintese_llm="Teste Mermaid ADR-044.",
            criado_em="2026-12-13 16:30:00",
        )

        grafo = construir_grafo_superficie(dossie, cves_offline=())
        mermaid = grafo.renderizar_mermaid(direcao="LR", max_nos=48)
        md = formatar_dossie_obsidian_md(dossie, incluir_grafo_mermaid=True)

        self.assertIn('/ sev=ALTA"]', mermaid)
        self.assertIn('/ sev=CRITICA"]', mermaid)
        self.assertIn('/ sev=MEDIA"]', mermaid)
        self.assertNotIn('sev=AL"]', mermaid)
        self.assertNotIn('sev=CRI"]', mermaid)
        self.assertNotIn('sev=AL...', mermaid)
        self.assertIn('/ sev=ALTA"]', md)
        self.assertIn('/ sev=CRITICA"]', md)

    def test_04_loglevel_info_preserva_stderr_negociacao_ssh_e_dica_ssh_legado(self) -> None:
        """Hotfix pós-ADR-044: LogLevel=INFO não silencia 'Unable to negotiate' no OpenSSH 10.x."""
        with tempfile.TemporaryDirectory(prefix="hm_hotfix_ssh_ll_") as tmp_dir:
            gw, pe = _criar_policy_estrita(
                os.path.join(tmp_dir, "ssh_ll.db"),
                alvo="127.0.0.1",
                porta=2222,
                ferramentas=("host_declarativo", "ssh"),
            )
            try:
                harness = TerminalToolHarness(policy_engine=pe)
                conector = ConectorInternoServidor(harness=harness, policy_engine=pe)
                cfg_padrao = ConfigConexaoSSH(host="127.0.0.1", usuario="labuser", porta=2222)

                argv_sonda = conector.montar_argv_ssh(cfg_padrao, "id")
                argv_host = conector.montar_argv_ssh_comando_validado(cfg_padrao, ["id"])
                for argv_cur in (argv_sonda, argv_host):
                    self.assertIn("LogLevel=INFO", argv_cur)
                    self.assertNotIn("LogLevel=ERROR", argv_cur)
                    self.assertNotIn("LogLevel=QUIET", argv_cur)
                    self.assertNotIn("-q", argv_cur)

                from Core.motor_host_declarativo import _classificar_erro_transporte_ssh
                from Core.terminal_harness import (
                    CausaErroTerminal,
                    ClassificacaoCausaEpigenetica,
                    ResultadoExecucaoTerminal,
                )

                res_warn_and_kex = ResultadoExecucaoTerminal(
                    comando=argv_host,
                    binario="ssh",
                    returncode=255,
                    stdout="",
                    stderr=(
                        "Warning: Permanently added '[10.65.176.80]:22' (RSA) to the list of known hosts.\n"
                        "Unable to negotiate with 10.65.176.80 port 22: no matching host key type found. Their offer: ssh-rsa\n"
                    ),
                    duracao_ms=50.0,
                    timed_out=False,
                    causa=CausaErroTerminal.RUNTIME_ERROR,
                    classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                    flags_invalidas_detectadas=(),
                    arvore_encerrada_limpa=True,
                )
                eh_err, eh_leg, diag = _classificar_erro_transporte_ssh(res_warn_and_kex, ssh_legado=False)
                self.assertTrue(eh_err)
                self.assertTrue(eh_leg)
                self.assertIn("no matching host key type", diag.lower())
                self.assertIn("--ssh-legado", diag)
                self.assertNotIn("Permanently added", diag)

                res_vazio = ResultadoExecucaoTerminal(
                    comando=argv_host,
                    binario="ssh",
                    returncode=255,
                    stdout="",
                    stderr="",
                    duracao_ms=50.0,
                    timed_out=False,
                    causa=CausaErroTerminal.RUNTIME_ERROR,
                    classe_epigenetica=ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL,
                    flags_invalidas_detectadas=(),
                    arvore_encerrada_limpa=True,
                )
                eh_err_v, eh_leg_v, diag_v = _classificar_erro_transporte_ssh(res_vazio, ssh_legado=False)
                self.assertTrue(eh_err_v)
                self.assertFalse(eh_leg_v)
                self.assertIn("rc=255", diag_v)
                self.assertNotIn("--ssh-legado", diag_v)
            finally:
                gw.fechar()

            # Prova real contra binário `ssh` do SO + socket TCP loopback simulando OpenSSH 5.5p1 (apenas ssh-rsa)
            ssh_real = shutil.which("ssh")
            if ssh_real:
                def _ssh_str(b: bytes) -> bytes:
                    return struct.pack(">I", len(b)) + b

                payload = b"\x14" + os.urandom(16)
                for item in (
                    b"diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,curve25519-sha256",
                    b"ssh-rsa",
                    b"aes128-ctr,aes256-ctr",
                    b"aes128-ctr,aes256-ctr",
                    b"hmac-sha2-256,hmac-sha1",
                    b"hmac-sha2-256,hmac-sha1",
                    b"none",
                    b"none",
                    b"",
                    b"",
                ):
                    payload += _ssh_str(item)
                payload += b"\x00" + struct.pack(">I", 0)
                pad_len = 8 - ((len(payload) + 5) % 8)
                if pad_len < 4:
                    pad_len += 8
                pkt_kex = struct.pack(">IB", len(payload) + pad_len + 1, pad_len) + payload + (b"\x00" * pad_len)

                srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv_sock.bind(("127.0.0.1", 0))
                srv_sock.listen(2)
                porta_ssh_sim = int(srv_sock.getsockname()[1])

                def _servir_banner_rsa() -> None:
                    try:
                        srv_sock.settimeout(4.0)
                        conn_s, _ = srv_sock.accept()
                        with conn_s:
                            conn_s.settimeout(2.0)
                            conn_s.sendall(b"SSH-2.0-OpenSSH_5.5p1 Debian-6+squeeze8\r\n")
                            try:
                                conn_s.recv(4096)
                            except OSError:
                                pass
                            conn_s.sendall(pkt_kex)
                            try:
                                conn_s.recv(4096)
                            except OSError:
                                pass
                    except OSError:
                        return

                thr = threading.Thread(target=_servir_banner_rsa, daemon=True)
                thr.start()
                gw_real, pe_real = _criar_policy_estrita(
                    os.path.join(tmp_dir, "ssh_real_kex.db"),
                    alvo="127.0.0.1",
                    porta=porta_ssh_sim,
                    ferramentas=("host_declarativo", "ssh"),
                )
                try:
                    h_real = TerminalToolHarness(policy_engine=pe_real)
                    c_real = ConectorInternoServidor(harness=h_real, policy_engine=pe_real)
                    runner_real = HostProbeRunner(policy_engine=pe_real, harness=h_real, conector_ssh=c_real)
                    cfg_real = ConfigConexaoSSH(
                        host="127.0.0.1",
                        usuario="labuser",
                        porta=porta_ssh_sim,
                        connect_timeout_s=4,
                        known_hosts_file=os.devnull,
                        ssh_legado=False,
                    )
                    res_cat = runner_real.executar_catalogo(
                        ssh_config=cfg_real,
                        sonda_ids=("host_identidade_grupos_privilegiados", "host_regras_sudo_nao_interativo"),
                    )
                    self.assertEqual(res_cat.sondas_executadas, 0)
                    self.assertEqual(res_cat.sondas_erro_conexao, 1)
                    self.assertEqual(len(res_cat.resultados_sondas), 1)
                    r0 = res_cat.resultados_sondas[0]
                    self.assertEqual(r0.status, "ERRO_CONEXAO_SSH")
                    self.assertEqual(r0.returncode, 255)
                    self.assertIn("--ssh-legado", r0.detalhe)
                    self.assertTrue(
                        ("no matching host key type" in r0.detalhe.lower())
                        or ("unable to negotiate" in r0.detalhe.lower()),
                        msg=f"Esperado motivo real da negociacao SSH no detalhe: {r0.detalhe!r}",
                    )
                finally:
                    srv_sock.close()
                    thr.join(timeout=3.0)
                    gw_real.fechar()


if __name__ == "__main__":
    unittest.main()
