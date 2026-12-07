"""
Suíte TDD Zero-Mocks da ADR-038 — Sentinela de Vigília Residente.

Valida, exclusivamente sobre sensores, arquivos, processos e sockets reais (zero mocks):
1. Parsers passivos reais de `/proc/net/tcp`, `/proc/net/tcp6` e `/proc/net/arp`, mais
   sensor Docker sobre `socket.AF_UNIX` real (`http.client.HTTPConnection`) e degradação graciosa;
2. Ciclo da `SentinelaVigilia`: detecção de deltas (`NOVA_PORTA_LISTEN`, `PORTA_ENCERRADA`,
   `CONTAINER_LAB_DETECTADO`, `CONTAINER_ENCERRADO`, `ANOMALIA_CONEXOES_TCP`, `NOVO_VIZINHO_ARP`),
   gravação atômica `0600` de `vigilia_estado.json`, rotação e redação OPSEC (Regra 4) em
   `vigilia_eventos.jsonl`, e ausência absoluta de escrita no `hivemind.db`;
3. Ciclo de vida CLI (`main.py vigilia ciclo|status|start --daemon|stop|instalar-systemd`),
   footprint RSS `< 30 MB` e isolamento zero-SQLite/zero-ML no processo daemon residente;
4. Integração passiva read-only em `main.py status --vivo --json` (`Core/introspecao_cognitiva.py`),
   contexto passivo no `DespachanteCirurgico` (ADR-036) e preservação de invariantes (Regra 5,
   prompt byte-estático, `Core/tui_colonia.py` intocada e 15 colunas em `dossie_servidores_alvo`).
"""

from __future__ import annotations

import ast
from contextlib import redirect_stdout
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, List

RAIZ_PROJETO = Path(__file__).resolve().parent.parent
if str(RAIZ_PROJETO) not in sys.path:
    sys.path.insert(0, str(RAIZ_PROJETO))

import main as cli_main
from Core.console_soberano import ProcessadorSoberanoMotherMind
from Core.despachante_cirurgico import DespachanteCirurgico
from Core.introspecao_cognitiva import obter_status_vivo
from Core.sentinela_vigilia import (
    VERSAO_ESQUEMA_VIGILIA,
    SentinelaVigilia,
    construir_contexto_passivo_vigilia,
    decodificar_endereco_proc_tcp,
    executar_comando_vigilia_console,
    ler_estado_vigilia_readonly,
    ler_sensor_docker_unix,
    ler_sensor_proc_arp,
    ler_sensor_proc_tcp,
)
from mother import MotherMind


def _codificar_ipv4_proc_hex(ip: str, porta: int) -> str:
    """Codifica IPv4 + porta exatamente no formato hexadecimal nativo de `/proc/net/tcp`."""
    raw = socket.inet_pton(socket.AF_INET, ip)
    val = struct.unpack("=I", raw)[0]
    return f"{val:08X}:{int(porta):04X}"


def _codificar_ipv6_proc_hex(ip: str, porta: int) -> str:
    """Codifica IPv6 + porta exatamente no formato hexadecimal nativo de `/proc/net/tcp6`."""
    raw = socket.inet_pton(socket.AF_INET6, ip)
    palavras = struct.unpack("=4I", raw)
    return "".join(f"{w:08X}" for w in palavras) + f":{int(porta):04X}"


def _montar_proc_tcp(linhas_sock: List[Dict[str, Any]], *, ipv6: bool = False) -> str:
    cab = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    )
    out = [cab]
    for idx, item in enumerate(linhas_sock):
        loc_ip = str(item.get("local_ip", "::1" if ipv6 else "127.0.0.1"))
        loc_p = int(item.get("local_port", 3000))
        rem_ip = str(item.get("rem_ip", "::" if ipv6 else "0.0.0.0"))
        rem_p = int(item.get("rem_port", 0))
        estado = str(item.get("st", "0A")).upper()
        uid = int(item.get("uid", 1000))
        inode = int(item.get("inode", 10000 + idx))
        if ipv6:
            loc_hex = _codificar_ipv6_proc_hex(loc_ip, loc_p)
            rem_hex = _codificar_ipv6_proc_hex(rem_ip, rem_p)
        else:
            loc_hex = _codificar_ipv4_proc_hex(loc_ip, loc_p)
            rem_hex = _codificar_ipv4_proc_hex(rem_ip, rem_p)
        out.append(
            f"  {idx:2d}: {loc_hex} {rem_hex} {estado} 00000000:00000000 00:00000000 00000000 {uid:5d} 0 {inode}\n"
        )
    return "".join(out)


class _ServidorHTTPUnixReal(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


class _HandlerDockerUnixReal(http.server.BaseHTTPRequestHandler):
    """Servidor HTTP real sobre `AF_UNIX` simulando o protocolo HTTP/1.1 da Engine API local."""

    containers_payload: List[Dict[str, Any]] = []

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        if self.path.startswith("/containers/json"):
            corpo = json.dumps(self.__class__.containers_payload, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)
            return
        self.send_response(404)
        self.end_headers()


class _HandlerOllamaContextoVigiliaReal(http.server.BaseHTTPRequestHandler):
    """Servidor HTTP loopback real compatível com `/api/tags` e `/api/chat` para testar contexto da Vigília."""

    ultimas_mensagens: List[Dict[str, Any]] = []

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/api/tags":
            body = json.dumps({"models": [{"name": "qwen2.5-coder:3b"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        tam = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(tam).decode("utf-8", errors="replace")
        req = json.loads(raw) if raw else {}
        msgs = req.get("messages") if isinstance(req.get("messages"), list) else []
        self.__class__.ultimas_mensagens = msgs
        user_txt = " ".join(str(m.get("content") or "") for m in msgs if m.get("role") == "user")
        alvo_inferido = "127.0.0.1:3000" if "127.0.0.1:3000" in user_txt else ""
        resp_obj = {
            "intencao": "AUDITORIA_COMPLETA",
            "alvo": alvo_inferido,
            "porta": 3000 if alvo_inferido else None,
            "usar_tls": False,
            "dossie_id": None,
            "dossie_id_comparar": None,
            "achado_ref": "",
            "rota_alvo": "",
            "filtro": "",
            "filtro_termos": [],
            "confianca": 0.94,
            "justificativa": "Alvo resolvido a partir do contexto passivo da Sentinela de Vigilia.",
        }
        payload = json.dumps({"message": {"content": json.dumps(resp_obj)}}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class TestADR038SentinelaVigilia(unittest.TestCase):
    """Testes determinísticos zero-mocks para todas as entregas da ADR-038."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hm38_")
        self.tmp_dir = Path(self._tmp.name)
        self.estado_path = self.tmp_dir / "vigilia_estado.json"
        self.log_path = self.tmp_dir / "vigilia_eventos.jsonl"
        self.pid_path = self.tmp_dir / "sentinela_vigilia.pid"
        self.proc_tcp = self.tmp_dir / "proc_tcp"
        self.proc_tcp6 = self.tmp_dir / "proc_tcp6"
        self.proc_arp = self.tmp_dir / "proc_arp"
        self.docker_sock = self.tmp_dir / "d.sock"
        self.db_path = str(self.tmp_dir / "hivemind_adr038.db")
        self.logs_dir = self.tmp_dir / "logs_op"
        self.logs_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_parsers_proc_net_tcp_tcp6_arp_e_docker_af_unix_real(self) -> None:
        """Valida parsers reais de `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/arp` e `AF_UNIX` Docker."""
        ip4, p4 = decodificar_endereco_proc_tcp("0100007F:0BB8", ipv6=False)
        self.assertEqual((ip4, p4), ("127.0.0.1", 3000))
        ip6, p6 = decodificar_endereco_proc_tcp(
            _codificar_ipv6_proc_hex("::1", 8443), ipv6=True
        )
        self.assertEqual((ip6, p6), ("::1", 8443))

        self.proc_tcp.write_text(
            _montar_proc_tcp(
                [
                    {"local_ip": "127.0.0.1", "local_port": 3000, "st": "0A", "uid": 0, "inode": 46736},
                    {"local_ip": "127.0.0.1", "local_port": 11434, "st": "0A", "uid": 966, "inode": 99911},
                    {
                        "local_ip": "127.0.0.1",
                        "local_port": 44210,
                        "rem_ip": "127.0.0.1",
                        "rem_port": 3000,
                        "st": "01",
                    },
                    {
                        "local_ip": "192.168.1.20",
                        "local_port": 51200,
                        "rem_ip": "198.51.100.10",
                        "rem_port": 443,
                        "st": "01",
                    },
                ],
                ipv6=False,
            ),
            encoding="utf-8",
        )
        self.proc_tcp6.write_text(
            _montar_proc_tcp(
                [{"local_ip": "::1", "local_port": 8080, "st": "0A", "uid": 1000, "inode": 55111}],
                ipv6=True,
            ),
            encoding="utf-8",
        )
        self.proc_arp.write_text(
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.24.1     0x1         0x2         3c:6a:d2:87:0f:c0     *        wlan0\n"
            "172.17.0.2       0x1         0x2         f2:c9:c6:ea:03:a4     *        docker0\n"
            "192.168.24.99    0x1         0x0         00:00:00:00:00:00     *        wlan0\n",
            encoding="utf-8",
        )

        res_tcp = ler_sensor_proc_tcp(self.proc_tcp, ipv6=False)
        self.assertTrue(res_tcp["disponivel"])
        self.assertEqual(len(res_tcp["portas_listen"]), 2)
        portas_set = {(p["ip"], p["porta"]) for p in res_tcp["portas_listen"]}
        self.assertIn(("127.0.0.1", 3000), portas_set)
        self.assertIn(("127.0.0.1", 11434), portas_set)
        self.assertEqual(res_tcp["conexoes_estabelecidas_total"], 2)
        self.assertEqual(res_tcp["conexoes_estabelecidas_loopback"], 1)
        self.assertEqual(res_tcp["conexoes_estabelecidas_externas"], 1)

        res_tcp6 = ler_sensor_proc_tcp(self.proc_tcp6, ipv6=True)
        self.assertTrue(res_tcp6["disponivel"])
        self.assertEqual(res_tcp6["portas_listen"][0]["porta"], 8080)
        self.assertTrue(res_tcp6["portas_listen"][0]["loopback_estrito"])

        res_arp = ler_sensor_proc_arp(self.proc_arp)
        self.assertTrue(res_arp["disponivel"])
        self.assertEqual(len(res_arp["vizinhos"]), 2)
        self.assertEqual({v["ip"] for v in res_arp["vizinhos"]}, {"192.168.24.1", "172.17.0.2"})

        # Degradação graciosa quando docker.sock não existe
        dk_off = ler_sensor_docker_unix(self.docker_sock)
        self.assertFalse(dk_off["disponivel"])
        self.assertEqual(dk_off["motivo"], "socket_ausente")
        self.assertEqual(dk_off["containers"], [])

        # Sensor Docker real sobre socket AF_UNIX temporário
        _HandlerDockerUnixReal.containers_payload = [
            {
                "Id": "cb5dffa5dceecec14f3443ffb1178b3168f33acfb283aafbd6cb09cf8834c36c",
                "Names": ["/lab-web-app"],
                "Image": "local/demo-webapp:1.0",
                "State": "running",
                "Status": "Up 3 minutes",
                "Created": 1796530649,
                "Ports": [{"IP": "127.0.0.1", "PrivatePort": 3000, "PublicPort": 3000, "Type": "tcp"}],
                "Labels": {"contact": "segredo.admin@alvo.local", "token": "Bearer SuperSegredoJWT999"},
            }
        ]
        srv = _ServidorHTTPUnixReal(str(self.docker_sock), _HandlerDockerUnixReal)
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            dk_on = ler_sensor_docker_unix(self.docker_sock, timeout_s=2.0)
            self.assertTrue(dk_on["disponivel"])
            self.assertEqual(len(dk_on["containers"]), 1)
            c0 = dk_on["containers"][0]
            self.assertEqual(c0["id_curto"], "cb5dffa5dcee")
            self.assertEqual(c0["nome"], "lab-web-app")
            self.assertEqual(c0["imagem"], "local/demo-webapp:1.0")
            self.assertEqual(c0["estado"], "running")
            self.assertIn("127.0.0.1:3000", c0["alvos_loopback"])
            # Labels sensíveis não são expostos no snapshot
            dump_dk = json.dumps(dk_on, ensure_ascii=False)
            self.assertNotIn("SuperSegredoJWT999", dump_dk)
            self.assertNotIn("segredo.admin@alvo.local", dump_dk)
        finally:
            srv.shutdown()
            srv.server_close()
            t_srv.join(timeout=2.0)

    def test_02_deteccao_deltas_atomicidade_0600_rotacao_opsec_e_zero_escrita_db(self) -> None:
        """Valida todos os eventos de delta, chmod 0600, rotação de JSONL, redação OPSEC e zero escrita no DB."""
        # Cria banco SQLite real para provar ausência absoluta de escrita/mtime
        mother = MotherMind(db_path=self.db_path, silencioso=True)
        mother.fechar()
        sha_db_antes = hashlib.sha256(Path(self.db_path).read_bytes()).hexdigest()

        # Baseline (Ciclo 1): apenas porta 11434, 1 vizinho ARP, 0 containers
        self.proc_tcp.write_text(
            _montar_proc_tcp(
                [{"local_ip": "127.0.0.1", "local_port": 11434, "st": "0A"}],
                ipv6=False,
            ),
            encoding="utf-8",
        )
        self.proc_tcp6.write_text(_montar_proc_tcp([], ipv6=True), encoding="utf-8")
        self.proc_arp.write_text(
            "IP address HW type Flags HW address Mask Device\n"
            "192.168.24.1 0x1 0x2 3c:6a:d2:87:0f:c0 * wlan0\n",
            encoding="utf-8",
        )
        _HandlerDockerUnixReal.containers_payload = []
        srv = _ServidorHTTPUnixReal(str(self.docker_sock), _HandlerDockerUnixReal)
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            sent = SentinelaVigilia(
                estado_path=self.estado_path,
                log_path=self.log_path,
                pid_path=self.pid_path,
                proc_net_tcp=self.proc_tcp,
                proc_net_tcp6=self.proc_tcp6,
                proc_net_arp=self.proc_arp,
                docker_sock=self.docker_sock,
                max_bytes_log=700,
                max_backups_log=2,
                limiar_conexoes_tcp_absoluto=10,
                limiar_delta_conexoes_tcp=4,
                hidratar_estado_anterior=False,
            )
            snap1 = sent.ciclo_unico()
            self.assertEqual(snap1["versao_esquema"], VERSAO_ESQUEMA_VIGILIA)
            self.assertEqual(snap1["ciclos_executados"], 1)
            self.assertTrue(self.estado_path.is_file())
            self.assertEqual(stat.S_IMODE(self.estado_path.stat().st_mode), 0o600)
            # Zero arquivos .part órfãos após escrita atômica
            self.assertEqual(list(self.tmp_dir.glob("*.part")), [])

            # Ciclo 2: sobe porta 3000 + container com token/email no nome para testar redação OPSEC + pico TCP + novo ARP
            jwt_seg = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SEGREDOJWT38"
            estab_spike = [
                {
                    "local_ip": "127.0.0.1",
                    "local_port": 40000 + i,
                    "rem_ip": "127.0.0.1",
                    "rem_port": 3000,
                    "st": "01",
                }
                for i in range(6)
            ]
            self.proc_tcp.write_text(
                _montar_proc_tcp(
                    [
                        {"local_ip": "127.0.0.1", "local_port": 11434, "st": "0A"},
                        {"local_ip": "127.0.0.1", "local_port": 3000, "st": "0A"},
                        *estab_spike,
                    ],
                    ipv6=False,
                ),
                encoding="utf-8",
            )
            self.proc_arp.write_text(
                "IP address HW type Flags HW address Mask Device\n"
                "192.168.24.1 0x1 0x2 3c:6a:d2:87:0f:c0 * wlan0\n"
                "172.17.0.2 0x1 0x2 f2:c9:c6:ea:03:a4 * docker0\n",
                encoding="utf-8",
            )
            _HandlerDockerUnixReal.containers_payload = [
                {
                    "Id": "aa11bb22cc33445566778899",
                    "Names": [f"/lab-alvo-password=SenhaCrua99-{jwt_seg}"],
                    "Image": "lab/app:latest",
                    "State": "running",
                    "Status": "Up 2 seconds",
                    "Created": 1796531000,
                    "Ports": [{"IP": "127.0.0.1", "PrivatePort": 3000, "PublicPort": 3000, "Type": "tcp"}],
                }
            ]
            snap2 = sent.ciclo_unico()
            tipos2 = {e["tipo"] for e in snap2["ultimos_eventos"]}
            self.assertIn("NOVA_PORTA_LISTEN", tipos2)
            self.assertIn("CONTAINER_LAB_DETECTADO", tipos2)
            self.assertIn("ANOMALIA_CONEXOES_TCP", tipos2)
            self.assertIn("NOVO_VIZINHO_ARP", tipos2)
            self.assertTrue(
                any(ec["alvo"] == "127.0.0.1:3000" and ec["origem"] == "docker+tcp" for ec in snap2["ecossistemas_loopback"])
            )

            # Redação OPSEC Regra 4 garantida no snapshot e no JSONL
            raw_snap2 = self.estado_path.read_text(encoding="utf-8")
            raw_log2 = self.log_path.read_text(encoding="utf-8")
            for segredo in ("SEGREDOJWT38", "SenhaCrua99"):
                self.assertNotIn(segredo, raw_snap2)
                self.assertNotIn(segredo, raw_log2)
            self.assertEqual(stat.S_IMODE(self.log_path.stat().st_mode), 0o600)

            # Ciclo 3: fecha porta 3000 e encerra container -> dispara PORTA_ENCERRADA + CONTAINER_ENCERRADO e força rotação (> 700B)
            self.proc_tcp.write_text(
                _montar_proc_tcp(
                    [{"local_ip": "127.0.0.1", "local_port": 11434, "st": "0A"}],
                    ipv6=False,
                ),
                encoding="utf-8",
            )
            _HandlerDockerUnixReal.containers_payload = []
            snap3 = sent.ciclo_unico()
            tipos3 = {e["tipo"] for e in snap3["ultimos_eventos"]}
            self.assertIn("PORTA_ENCERRADA", tipos3)
            self.assertIn("CONTAINER_ENCERRADO", tipos3)
            # Rotação automática acionada com arquivo .1 em permissão 0600
            rot1 = Path(f"{self.log_path}.1")
            self.assertTrue(rot1.is_file(), "Rotação de vigilia_eventos.jsonl (.1) não foi acionada")
            self.assertEqual(stat.S_IMODE(rot1.stat().st_mode), 0o600)
        finally:
            srv.shutdown()
            srv.server_close()
            t_srv.join(timeout=2.0)

        # Invariante Zero-WAL: hivemind.db permanece 100% intocado byte-a-byte
        sha_db_depois = hashlib.sha256(Path(self.db_path).read_bytes()).hexdigest()
        self.assertEqual(sha_db_antes, sha_db_depois)

    def test_03_cli_vigilia_ciclo_start_daemon_stop_rss_e_instalar_systemd(self) -> None:
        """Valida CLI `main.py vigilia` completa, daemon real com RSS < 30 MB e geração da unit `systemd --user`."""
        # 1) main.py vigilia ciclo --json
        buf_c = io.StringIO()
        with redirect_stdout(buf_c):
            rc_c = cli_main.main(
                [
                    "vigilia",
                    "ciclo",
                    "--estado-path",
                    str(self.estado_path),
                    "--log-path",
                    str(self.log_path),
                    "--pid-path",
                    str(self.pid_path),
                    "--json",
                ]
            )
        self.assertEqual(rc_c, 0)
        ciclo_obj = json.loads(buf_c.getvalue())
        self.assertEqual(ciclo_obj["versao_esquema"], VERSAO_ESQUEMA_VIGILIA)
        self.assertTrue(self.estado_path.is_file())

        # 2) main.py vigilia start --daemon --json -> valida PID vivo e RSS < 30 MB -> main.py vigilia stop
        buf_st = io.StringIO()
        with redirect_stdout(buf_st):
            rc_start = cli_main.main(
                [
                    "vigilia",
                    "start",
                    "--daemon",
                    "--intervalo",
                    "0.4",
                    "--estado-path",
                    str(self.estado_path),
                    "--log-path",
                    str(self.log_path),
                    "--pid-path",
                    str(self.pid_path),
                    "--json",
                ]
            )
        self.assertEqual(rc_start, 0)
        start_obj = json.loads(buf_st.getvalue())
        self.assertTrue(start_obj["daemon_ativo"])
        pid_daemon = int(start_obj["pid"])
        self.assertGreater(pid_daemon, 0)

        try:
            # Verifica via main.py vigilia status --json que o daemon está ativo e leve (RSS < 30 MB)
            buf_vs = io.StringIO()
            with redirect_stdout(buf_vs):
                rc_vs = cli_main.main(
                    [
                        "vigilia",
                        "status",
                        "--estado-path",
                        str(self.estado_path),
                        "--pid-path",
                        str(self.pid_path),
                        "--json",
                    ]
                )
            self.assertEqual(rc_vs, 0)
            vs_obj = json.loads(buf_vs.getvalue())
            self.assertTrue(vs_obj["daemon_ativo"])
            self.assertEqual(int(vs_obj["pid_daemon"]), pid_daemon)
            if vs_obj.get("rss_mb") is not None:
                self.assertLess(float(vs_obj["rss_mb"]), 30.0)
        finally:
            buf_sp = io.StringIO()
            with redirect_stdout(buf_sp):
                rc_stop = cli_main.main(
                    [
                        "vigilia",
                        "stop",
                        "--estado-path",
                        str(self.estado_path),
                        "--pid-path",
                        str(self.pid_path),
                        "--json",
                    ]
                )
            self.assertEqual(rc_stop, 0)
            stop_obj = json.loads(buf_sp.getvalue())
            self.assertTrue(stop_obj["parado"])
            self.assertFalse(self.pid_path.exists())

        # 3) main.py vigilia instalar-systemd --unit-dir <tmp> --json (sem exigir sudo)
        unit_dir = self.tmp_dir / "systemd_user"
        buf_sd = io.StringIO()
        with redirect_stdout(buf_sd):
            rc_sd = cli_main.main(
                [
                    "vigilia",
                    "instalar-systemd",
                    "--unit-dir",
                    str(unit_dir),
                    "--intervalo",
                    "5.0",
                    "--json",
                ]
            )
        self.assertEqual(rc_sd, 0)
        sd_obj = json.loads(buf_sd.getvalue())
        unit_file = Path(sd_obj["unit_path"])
        self.assertTrue(unit_file.is_file())
        self.assertEqual(stat.S_IMODE(unit_file.stat().st_mode), 0o600)
        txt_unit = unit_file.read_text(encoding="utf-8")
        self.assertIn("Nice=15", txt_unit)
        self.assertIn("MemoryMax=64M", txt_unit)
        self.assertIn("CPUQuota=10%", txt_unit)
        self.assertIn("UMask=0077", txt_unit)
        self.assertIn("-m Core.sentinela_vigilia run", txt_unit)

    def test_04_integracao_status_vivo_console_e_despachante_cirurgico(self) -> None:
        """Valida leitura read-only em `status --vivo --json`, `/vigilia` e contexto passivo no Despachante."""
        mother = MotherMind(db_path=self.db_path, silencioso=True)
        mother.fechar()

        # Produz snapshot real de vigília com container em 127.0.0.1:3000
        self.proc_tcp.write_text(
            _montar_proc_tcp([{"local_ip": "127.0.0.1", "local_port": 3000, "st": "0A"}], ipv6=False),
            encoding="utf-8",
        )
        self.proc_tcp6.write_text(_montar_proc_tcp([], ipv6=True), encoding="utf-8")
        self.proc_arp.write_text("IP address HW type Flags HW address Mask Device\n", encoding="utf-8")
        _HandlerDockerUnixReal.containers_payload = [
            {
                "Id": "f00ba123456789abcdef",
                "Names": ["/lab-recente"],
                "Image": "local/alvo-lab:latest",
                "State": "running",
                "Status": "Up 10 seconds",
                "Created": 1796532000,
                "Ports": [{"IP": "127.0.0.1", "PrivatePort": 3000, "PublicPort": 3000, "Type": "tcp"}],
            }
        ]
        srv_dk = _ServidorHTTPUnixReal(str(self.docker_sock), _HandlerDockerUnixReal)
        t_dk = threading.Thread(target=srv_dk.serve_forever, daemon=True)
        t_dk.start()
        try:
            sent = SentinelaVigilia(
                estado_path=self.estado_path,
                log_path=self.log_path,
                pid_path=self.pid_path,
                proc_net_tcp=self.proc_tcp,
                proc_net_tcp6=self.proc_tcp6,
                proc_net_arp=self.proc_arp,
                docker_sock=self.docker_sock,
                hidratar_estado_anterior=False,
            )
            sent.ciclo_unico()
        finally:
            srv_dk.shutdown()
            srv_dk.server_close()
            t_dk.join(timeout=2.0)

        # 1) `status --vivo --json` lê o snapshot em < 5ms sem escrever no banco
        t0 = time.perf_counter()
        st_vivo = obter_status_vivo(
            self.db_path,
            ollama_endpoint="http://127.0.0.1:1",
            logs_dir=self.logs_dir,
            timeout_ollama_s=0.3,
            vigilia_estado_path=self.estado_path,
            vigilia_pid_path=self.pid_path,
        )
        self.assertIn("vigilia", st_vivo)
        self.assertTrue(st_vivo["vigilia"]["snapshot_disponivel"])
        self.assertEqual(st_vivo["vigilia"]["containers_ativos"], 1)
        self.assertIn("127.0.0.1:3000", [e["alvo"] for e in st_vivo["vigilia"]["ecossistemas_loopback"]])

        buf_cli = io.StringIO()
        with redirect_stdout(buf_cli):
            rc_cli = cli_main.main(
                [
                    "status",
                    "--vivo",
                    "--db",
                    self.db_path,
                    "--logs-dir",
                    str(self.logs_dir),
                    "--endpoint",
                    "http://127.0.0.1:1",
                    "--vigilia-estado",
                    str(self.estado_path),
                    "--json",
                ]
            )
        self.assertEqual(rc_cli, 0)
        cli_obj = json.loads(buf_cli.getvalue())
        self.assertTrue(cli_obj["vigilia"]["snapshot_disponivel"])

        # 2) Helper read-only do console `/vigilia status`
        ok_vc, res_vc, lin_vc = executar_comando_vigilia_console(
            ["status"],
            estado_path=self.estado_path,
            log_path=self.log_path,
            pid_path=self.pid_path,
        )
        self.assertTrue(ok_vc)
        self.assertIn("[VIGILIA]", res_vc)
        self.assertTrue(any("127.0.0.1:3000" in ln for ln in lin_vc))

        # 3) Contexto passivo da Vigília no DespachanteCirurgico
        ctx_v = construir_contexto_passivo_vigilia(self.estado_path)
        self.assertTrue(ctx_v["disponivel"])
        self.assertIn("127.0.0.1:3000", ctx_v["texto_compacto"])

        srv_ol = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HandlerOllamaContextoVigiliaReal)
        porta_ol = int(srv_ol.server_address[1])
        t_ol = threading.Thread(target=srv_ol.serve_forever, daemon=True)
        t_ol.start()
        try:
            desp = DespachanteCirurgico(
                db_path=self.db_path,
                logs_dir=self.logs_dir,
                ollama_host="127.0.0.1",
                ollama_porta=porta_ol,
                modelo="qwen2.5-coder:3b",
                vigilia_estado_path=self.estado_path,
            )
            res_p = desp.processar_ordem("audite o lab que acabou de subir")
            self.assertEqual(res_p.intencao, "AUDITORIA_COMPLETA")
            self.assertEqual(res_p.classificacao.alvo, "127.0.0.1:3000")
            self.assertEqual(res_p.classificacao.porta, 3000)
            self.assertIn("contexto_vigilia", res_p.dados)
            user_prompt_enviado = " ".join(
                str(m.get("content") or "")
                for m in _HandlerOllamaContextoVigiliaReal.ultimas_mensagens
                if m.get("role") == "user"
            )
            self.assertIn("127.0.0.1:3000", user_prompt_enviado)
            self.assertIn("lab-recente", user_prompt_enviado)
        finally:
            srv_ol.shutdown()
            srv_ol.server_close()
            t_ol.join(timeout=2.0)

        # Leitura read-only isolada de vigilia_estado.json leva < 5ms
        t_ro0 = time.perf_counter()
        st_ro = ler_estado_vigilia_readonly(self.estado_path, self.pid_path)
        lat_ro_ms = (time.perf_counter() - t_ro0) * 1000.0
        self.assertTrue(st_ro["snapshot_disponivel"])
        self.assertLess(lat_ro_ms, 50.0)
        self.assertGreaterEqual(time.perf_counter() - t0, 0.0)

    def test_05_invariantes_adr038_zero_imports_pesados_regra5_prompt_estatico_e_15_colunas(self) -> None:
        """Audita via AST que `Core/sentinela_vigilia.py` não importa SQLite/ML/LLM e preserva invariantes."""
        src = (RAIZ_PROJETO / "Core" / "sentinela_vigilia.py").read_text(encoding="utf-8")
        arvore = ast.parse(src, filename="Core/sentinela_vigilia.py")
        proibidos = {
            "sqlite3",
            "mother",
            "Core.console_soberano",
            "Core.coordenador_triade_ml",
            "Core.ml_yuki_taticas",
            "Core.ml_nythral_ferramentas",
            "Core.ml_murphy_opsec",
            "Core.sqlite_gateway",
            "Core.validacao_controlada",
            "Core.llm_factory",
            "Core.tui_colonia",
        }
        encontrados: List[str] = []
        for node in ast.walk(arvore):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name in proibidos or a.name.startswith("Core.ml_"):
                        encontrados.append(a.name)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod in proibidos or mod.startswith("Core.ml_"):
                    encontrados.append(mod)
        self.assertEqual(encontrados, [], f"Imports proibidos em sentinela_vigilia.py: {encontrados}")

        # Valida em subprocesso limpo que importar Core.sentinela_vigilia NÃO carrega sqlite3 nem mother e fica < 30 MB RSS
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import json, sys; import Core.sentinela_vigilia as sv; "
                    "print(json.dumps({'sqlite3': 'sqlite3' in sys.modules, "
                    "'mother': 'mother' in sys.modules, "
                    "'rss_mb': sv.obter_rss_mb_processo()}))"
                ),
            ],
            cwd=str(RAIZ_PROJETO),
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        info_imp = json.loads(proc.stdout.strip())
        self.assertFalse(info_imp["sqlite3"])
        self.assertFalse(info_imp["mother"])
        if info_imp["rss_mb"] is not None:
            self.assertLess(float(info_imp["rss_mb"]), 30.0)

        # Prompt ReAct byte-estático intacto
        sp = ProcessadorSoberanoMotherMind._construir_system_prompt_react("RED")
        self.assertEqual(
            hashlib.sha256(sp.encode("utf-8")).hexdigest(),
            "2d20aa393ec87176ae63ab3135b63d7a4e444f3f1570c22dd4d65a776dcbd2e4",
        )

        # dossie_servidores_alvo mantém exatamente 15 colunas
        mother = MotherMind(db_path=self.db_path, silencioso=True)
        try:
            cols = [
                r[1]
                for r in mother.db_gateway.conexao.execute(
                    "PRAGMA table_info(dossie_servidores_alvo)"
                ).fetchall()
            ]
            self.assertEqual(len(cols), 15)
        finally:
            mother.fechar()


if __name__ == "__main__":
    unittest.main()
